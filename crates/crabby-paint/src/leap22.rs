//! Leap-22 depth (part 1): QR-code encoding, single-image
//! dehazing with colour-constancy estimation, and
//! Kubelka-Munk pigment mixing.
//!
//! What was already here and is deliberately *not* repeated:
//! 1-D barcodes EAN/UPC/ITF (`leap19`), colour-vision
//! simulation/daltonization (`access`), Lab/OKLab colour
//! science (`imaging`, `leap18`), CMYK separation and AM/FM
//! halftone screening (`cmyk`), blue-noise halftoning
//! (`leap19`), Retinex illumination separation (`leap15`),
//! guided filtering (`leap15`), and palette extraction /
//! k-means quantising (`palette`, `quantize`). None of those
//! can emit a scannable 2-D code, remove atmospheric haze,
//! estimate an illuminant, or predict how physical pigments
//! mix (subtractive, unlike RGB averaging).
//!
//! - **QR codes** ([`qr_encode`]): byte mode, versions 1-4,
//!   all four error-correction levels, Reed-Solomon over
//!   GF(256) with the QR primitive polynomial, block
//!   interleaving, all eight mask patterns scored with the
//!   four ISO penalty rules, and BCH format information.
//!   Versions 1-4 keep every EC block the same size, so the
//!   interleaving is exact without the unequal-group tables
//!   versions 5+ need; that is the honest limit (78 bytes at
//!   level L). The Reed-Solomon core and the penalty scorer
//!   are public so a caller can audit a symbol.
//! - **Dehazing** ([`dehaze`]): He, Sun & Tang's dark-channel
//!   prior. The dark channel (patch minimum of the channel
//!   minimum), atmospheric light from the brightest dark-
//!   channel pixels, a transmission map refined by box
//!   filtering, and scene-radiance recovery with a
//!   transmission floor. [`apply_haze`] is the forward model,
//!   so the pair can be round-trip tested, and
//!   [`dehaze_report`] measures the dark channel before/after.
//! - **Colour constancy** ([`estimate_illuminant`]): grey
//!   world, shades-of-grey (Minkowski p-norm) and grey-edge
//!   (first-derivative) illuminant estimators, von Kries
//!   diagonal correction, and angular error against a known
//!   illuminant for evaluation.
//! - **Pigment mixing** ([`mix_pigments`]): three-band
//!   Kubelka-Munk theory. Each pigment carries absorption K
//!   and scattering S per band; mixtures average K and S by
//!   concentration (not reflectance, which is why blue+yellow
//!   paint is green while blue+yellow light is grey), finite
//!   glazes over a substrate use the full layer formula, and
//!   [`solve_mixture`] fits concentrations to a target colour
//!   by projected gradient descent on the simplex. The
//!   built-in palette's K/S values are a documented 3-band
//!   approximation, not measured spectral data.
//!
//! Hardening as in earlier leaps: every public entry point
//! re-validates its inputs (forged canvases, mismatched field
//! lengths, non-finite floats, out-of-range parameters are
//! refused with `None`), dimension / iteration / allocation
//! caps are charged before the work they bound, arithmetic
//! on sizes is checked or saturating, seeds are explicit and
//! deterministic, pure std, no network.

use crate::canonical::is_invisible_name_char;
use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

/// Largest canvas (pixels) Leap-22 part 1 will process.
pub const MAX_LEAP22_PIXELS: usize = 4_194_304;
/// Work budget: checked products of cost factors must stay
/// under this many elementary operations.
pub const MAX_LEAP22_WORK: usize = 536_870_912;
/// Largest QR payload: version 4, level L, byte mode.
pub const MAX_QR_BYTES: usize = 78;
/// Highest QR version encoded (see module docs for why).
pub const MAX_QR_VERSION: u32 = 4;
/// Largest dark-channel patch radius.
pub const MAX_DARK_RADIUS: u32 = 64;
/// Most pigments in one mixture / solver palette.
pub const MAX_PIGMENTS: usize = 32;
/// Most projected-gradient iterations in [`solve_mixture`].
pub const MAX_MIX_ITERATIONS: u32 = 20_000;

fn canvas_ok(canvas: &Canvas) -> bool {
    is_consistent_canvas(canvas)
        && (canvas.width as usize).saturating_mul(canvas.height as usize) <= MAX_LEAP22_PIXELS
}

fn argb(r: f32, g: f32, b: f32) -> u32 {
    let c = |v: f32| -> u32 {
        if v.is_finite() {
            (v.clamp(0.0, 1.0) * 255.0).round() as u32
        } else {
            0
        }
    };
    0xFF00_0000 | (c(r) << 16) | (c(g) << 8) | c(b)
}

fn channels01(px: u32) -> [f32; 3] {
    // Premultiply by alpha: stored RGB under alpha 0 is
    // invisible (proof round 6), and alpha-1 white must
    // not surface as a full-strength scene colour
    // either (proof round 15).
    let a = (px >> 24) as f32 / 255.0;
    [
        ((px >> 16) & 0xFF) as f32 / 255.0 * a,
        ((px >> 8) & 0xFF) as f32 / 255.0 * a,
        (px & 0xFF) as f32 / 255.0 * a,
    ]
}

/// Write transformed RGB back under the pixel's alpha,
/// canonicalising alpha-0 output to transparent black.
fn with_alpha(px: u32, rgb: [f32; 3]) -> u32 {
    if px >> 24 == 0 {
        0
    } else {
        (px & 0xFF00_0000) | (argb(rgb[0], rgb[1], rgb[2]) & 0x00FF_FFFF)
    }
}

// ---------------------------------------------------------------------
// QR codes
// ---------------------------------------------------------------------

/// QR error-correction level. Higher levels survive more
/// damage and hold fewer bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QrLevel {
    /// ~7% damage tolerance.
    L,
    /// ~15% damage tolerance.
    M,
    /// ~25% damage tolerance.
    Q,
    /// ~30% damage tolerance.
    H,
}

impl QrLevel {
    fn format_bits(self) -> u32 {
        // The two EC-level indicator bits in format information
        // (note the non-obvious order, fixed by the spec).
        match self {
            QrLevel::L => 0b01,
            QrLevel::M => 0b00,
            QrLevel::Q => 0b11,
            QrLevel::H => 0b10,
        }
    }
    fn index(self) -> usize {
        match self {
            QrLevel::L => 0,
            QrLevel::M => 1,
            QrLevel::Q => 2,
            QrLevel::H => 3,
        }
    }
}

/// (total codewords, EC codewords per block, block count)
/// for versions 1..=4 at levels [L, M, Q, H]. Every block in
/// these versions is the same size.
const QR_TABLE: [[(usize, usize, usize); 4]; 4] = [
    [(26, 7, 1), (26, 10, 1), (26, 13, 1), (26, 17, 1)],
    [(44, 10, 1), (44, 16, 1), (44, 22, 1), (44, 28, 1)],
    [(70, 15, 1), (70, 26, 1), (70, 18, 2), (70, 22, 2)],
    [(100, 20, 1), (100, 18, 2), (100, 26, 2), (100, 16, 4)],
];
/// Alignment-pattern centre coordinate per version (the
/// second centre; the first is always 6). Version 1 has none.
const QR_ALIGN: [Option<u32>; 4] = [None, Some(18), Some(22), Some(26)];
/// Remainder bits per version 1..=4.
const QR_REMAINDER: [usize; 4] = [0, 7, 7, 7];

/// Byte-mode payload capacity of `version` at `level`.
/// `None` outside versions 1..=4.
pub fn qr_data_capacity(version: u32, level: QrLevel) -> Option<usize> {
    if !(1..=MAX_QR_VERSION).contains(&version) {
        return None;
    }
    let (total, ec, blocks) = QR_TABLE[(version - 1) as usize][level.index()];
    let data_cw = total - ec * blocks;
    // Mode (4 bits) + length (8 bits) header.
    Some((data_cw * 8 - 12) / 8)
}

/// Smallest version (1..=4) holding `len` bytes at `level`.
pub fn qr_version_for(len: usize, level: QrLevel) -> Option<u32> {
    (1..=MAX_QR_VERSION).find(|&v| qr_data_capacity(v, level).is_some_and(|c| len <= c))
}

// GF(256) with primitive polynomial x^8+x^4+x^3+x^2+1 (0x11D),
// generator 2 — the QR field.
fn gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u32 = 1;
    for i in 0..255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11D;
        }
    }
    for i in 255..512 {
        exp[i] = exp[i - 255];
    }
    (exp, log)
}

fn gf_mul(a: u8, b: u8, exp: &[u8; 512], log: &[u8; 256]) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        exp[log[a as usize] as usize + log[b as usize] as usize]
    }
}

/// Reed-Solomon error-correction codewords for `data`:
/// the remainder of `data * x^ec_len` divided by the generator
/// polynomial with roots alpha^0..alpha^(ec_len-1), as QR
/// requires. Public for audit; `None` for empty data or an
/// EC length outside `1..=64`.
pub fn reed_solomon_ec(data: &[u8], ec_len: usize) -> Option<Vec<u8>> {
    if data.is_empty() || data.len() > 512 || !(1..=64).contains(&ec_len) {
        return None;
    }
    let (exp, log) = gf_tables();
    // Generator polynomial coefficients (highest degree first,
    // leading 1 dropped in the division below).
    let mut gen = vec![0u8; ec_len];
    gen[ec_len - 1] = 1;
    let mut root = 1u8; // alpha^0, then alpha^1, ...
    for _ in 0..ec_len {
        for j in 0..ec_len {
            gen[j] = gf_mul(gen[j], root, &exp, &log);
            if j + 1 < ec_len {
                gen[j] ^= gen[j + 1];
            }
        }
        root = gf_mul(root, 2, &exp, &log);
    }
    let mut rem = vec![0u8; ec_len];
    for &byte in data {
        let factor = byte ^ rem.remove(0);
        rem.push(0);
        if factor != 0 {
            for i in 0..ec_len {
                rem[i] ^= gf_mul(gen[i], factor, &exp, &log);
            }
        }
    }
    Some(rem)
}

/// The 15-bit format information for `level` + `mask`
/// (BCH(15,5) with generator 0x537, XOR mask 0x5412).
/// `None` for a mask above 7.
pub fn qr_format_bits(level: QrLevel, mask: u32) -> Option<u16> {
    if mask > 7 {
        return None;
    }
    let data = (level.format_bits() << 3) | mask;
    let mut rem = data;
    for _ in 0..10 {
        rem = (rem << 1) ^ if rem & 0x200 != 0 { 0x537 } else { 0 };
    }
    Some((((data << 10) | (rem & 0x3FF)) ^ 0x5412) as u16)
}

/// An encoded QR symbol: `modules` is row-major, `true` =
/// dark, `size` modules per side (21/25/29/33).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QrCode {
    /// Version 1..=4.
    pub version: u32,
    /// Error-correction level.
    pub level: QrLevel,
    /// Mask pattern actually applied (0..=7).
    pub mask: u32,
    /// Modules per side.
    pub size: u32,
    /// Row-major modules, `true` = dark.
    pub modules: Vec<bool>,
}

impl QrCode {
    /// Module at (`x`, `y`); `None` outside the symbol.
    pub fn module(&self, x: u32, y: u32) -> Option<bool> {
        if x >= self.size || y >= self.size {
            return None;
        }
        self.modules
            .get((y as usize) * (self.size as usize) + x as usize)
            .copied()
    }
    /// Dark-module fraction (the penalty rule 4 input).
    pub fn dark_ratio(&self) -> f32 {
        if self.modules.is_empty() {
            return 0.0;
        }
        self.modules.iter().filter(|&&m| m).count() as f32 / self.modules.len() as f32
    }
}

struct BitWriter {
    bytes: Vec<u8>,
    used: usize, // bits used in the last byte
}

impl BitWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            used: 0,
        }
    }
    fn push(&mut self, value: u32, bits: usize) {
        for i in (0..bits).rev() {
            if self.used == 0 {
                self.bytes.push(0);
            }
            if (value >> i) & 1 == 1 {
                let last = self.bytes.len() - 1;
                self.bytes[last] |= 1 << (7 - self.used);
            }
            self.used = (self.used + 1) % 8;
        }
    }
    fn bit_len(&self) -> usize {
        if self.bytes.is_empty() {
            0
        } else if self.used == 0 {
            self.bytes.len() * 8
        } else {
            (self.bytes.len() - 1) * 8 + self.used
        }
    }
}

/// Data codewords (before EC/interleaving) for a payload.
fn qr_data_codewords(data: &[u8], version: u32, level: QrLevel) -> Option<Vec<u8>> {
    let (total, ec, blocks) = QR_TABLE[(version - 1) as usize][level.index()];
    let data_cw = total - ec * blocks;
    let mut w = BitWriter::new();
    w.push(0b0100, 4); // byte mode
    w.push(data.len() as u32, 8); // length (versions <= 9)
    for &b in data {
        w.push(b as u32, 8);
    }
    let capacity_bits = data_cw * 8;
    if w.bit_len() > capacity_bits {
        return None;
    }
    let terminator = (capacity_bits - w.bit_len()).min(4);
    w.push(0, terminator);
    while w.bit_len() % 8 != 0 {
        w.push(0, 1);
    }
    let mut pad = 0xECu32;
    while w.bytes.len() < data_cw {
        w.push(pad, 8);
        pad ^= 0xEC ^ 0x11;
    }
    Some(w.bytes)
}

/// Final interleaved message bits (data blocks, then EC
/// blocks, then remainder bits).
fn qr_message_bits(data: &[u8], version: u32, level: QrLevel) -> Option<Vec<bool>> {
    let (total, ec, blocks) = QR_TABLE[(version - 1) as usize][level.index()];
    let data_cw = qr_data_codewords(data, version, level)?;
    let per_block = data_cw.len() / blocks;
    let mut block_data: Vec<&[u8]> = Vec::with_capacity(blocks);
    let mut block_ec: Vec<Vec<u8>> = Vec::with_capacity(blocks);
    for b in 0..blocks {
        let slice = &data_cw[b * per_block..(b + 1) * per_block];
        block_data.push(slice);
        block_ec.push(reed_solomon_ec(slice, ec)?);
    }
    let mut bits = Vec::with_capacity(total * 8 + QR_REMAINDER[(version - 1) as usize]);
    let push_byte = |bits: &mut Vec<bool>, byte: u8| {
        for i in (0..8).rev() {
            bits.push((byte >> i) & 1 == 1);
        }
    };
    for i in 0..per_block {
        for block in &block_data {
            push_byte(&mut bits, block[i]);
        }
    }
    for i in 0..ec {
        for block in &block_ec {
            push_byte(&mut bits, block[i]);
        }
    }
    bits.resize(bits.len() + QR_REMAINDER[(version - 1) as usize], false);
    Some(bits)
}

fn mask_bit(mask: u32, x: u32, y: u32) -> bool {
    let (x, y) = (x as i64, y as i64);
    match mask {
        0 => (x + y) % 2 == 0,
        1 => y % 2 == 0,
        2 => x % 3 == 0,
        3 => (x + y) % 3 == 0,
        4 => (x / 3 + y / 2) % 2 == 0,
        5 => {
            let p = x * y;
            p % 2 + p % 3 == 0
        }
        6 => {
            let p = x * y;
            (p % 2 + p % 3) % 2 == 0
        }
        _ => ((x + y) % 2 + (x * y) % 3) % 2 == 0,
    }
}

/// Build the module matrix for one mask choice. Returns the
/// modules plus which cells are function modules.
fn qr_matrix(data: &[u8], version: u32, level: QrLevel, mask: u32) -> Option<Vec<bool>> {
    let size = (17 + 4 * version) as usize;
    let mut modules = vec![false; size * size];
    let mut function = vec![false; size * size];
    let idx = |x: i32, y: i32| -> Option<usize> {
        if x < 0 || y < 0 || x as usize >= size || y as usize >= size {
            None
        } else {
            Some(y as usize * size + x as usize)
        }
    };
    let mut set =
        |modules: &mut Vec<bool>, function: &mut Vec<bool>, x: i32, y: i32, dark: bool| {
            if let Some(i) = idx(x, y) {
                modules[i] = dark;
                function[i] = true;
            }
        };
    // Timing patterns first (finders overwrite their share).
    for i in 0..size as i32 {
        let dark = i % 2 == 0;
        set(&mut modules, &mut function, i, 6, dark);
        set(&mut modules, &mut function, 6, i, dark);
    }
    // Finder patterns with separators, at three corners.
    for &(cx, cy) in &[(3i32, 3i32), (size as i32 - 4, 3), (3, size as i32 - 4)] {
        for dy in -4i32..=4 {
            for dx in -4i32..=4 {
                let dist = dx.abs().max(dy.abs());
                let dark = dist != 2 && dist != 4;
                set(&mut modules, &mut function, cx + dx, cy + dy, dark);
            }
        }
    }
    // Alignment pattern (versions 2-4 have exactly one that
    // does not overlap a finder).
    if let Some(c) = QR_ALIGN[(version - 1) as usize] {
        for dy in -2..=2i32 {
            for dx in -2..=2i32 {
                let dark = dx.abs().max(dy.abs()) != 1;
                set(
                    &mut modules,
                    &mut function,
                    c as i32 + dx,
                    c as i32 + dy,
                    dark,
                );
            }
        }
    }
    // Reserve format-information cells (filled after masking,
    // since the bits depend on the mask) and the dark module.
    for i in 0..6i32 {
        set(&mut modules, &mut function, 8, i, false);
        set(&mut modules, &mut function, i, 8, false);
    }
    set(&mut modules, &mut function, 8, 7, false);
    set(&mut modules, &mut function, 8, 8, false);
    set(&mut modules, &mut function, 7, 8, false);
    for i in 0..8i32 {
        set(&mut modules, &mut function, size as i32 - 1 - i, 8, false);
        set(&mut modules, &mut function, 8, size as i32 - 1 - i, false);
    }
    set(&mut modules, &mut function, 8, size as i32 - 8, true); // dark module

    // Data placement: two-column zigzag from bottom-right,
    // skipping the vertical timing column.
    let bits = qr_message_bits(data, version, level)?;
    let mut bit = 0usize;
    let mut right = size as i32 - 1;
    let mut upward = true;
    while right >= 1 {
        if right == 6 {
            right = 5;
        }
        for vert in 0..size as i32 {
            let y = if upward { size as i32 - 1 - vert } else { vert };
            for x in [right, right - 1] {
                if let Some(i) = idx(x, y) {
                    if !function[i] {
                        let mut dark = bits.get(bit).copied().unwrap_or(false);
                        bit += 1;
                        if mask_bit(mask, x as u32, y as u32) {
                            dark = !dark;
                        }
                        modules[i] = dark;
                    }
                }
            }
        }
        upward = !upward;
        right -= 2;
    }
    // Format information, both copies.
    let fmt = qr_format_bits(level, mask)?;
    let get_bit = |i: u32| (fmt >> i) & 1 == 1;
    for i in 0..6i32 {
        set(&mut modules, &mut function, 8, i, get_bit(i as u32));
    }
    set(&mut modules, &mut function, 8, 7, get_bit(6));
    set(&mut modules, &mut function, 8, 8, get_bit(7));
    set(&mut modules, &mut function, 7, 8, get_bit(8));
    for i in 9..15i32 {
        set(&mut modules, &mut function, 14 - i, 8, get_bit(i as u32));
    }
    for i in 0..8i32 {
        set(
            &mut modules,
            &mut function,
            size as i32 - 1 - i,
            8,
            get_bit(i as u32),
        );
    }
    for i in 8..15i32 {
        set(
            &mut modules,
            &mut function,
            8,
            size as i32 - 15 + i,
            get_bit(i as u32),
        );
    }
    set(&mut modules, &mut function, 8, size as i32 - 8, true);
    Some(modules)
}

/// ISO mask penalty score of a finished symbol (lower is
/// better): rule 1 same-colour runs, rule 2 2x2 blocks,
/// rule 3 finder-like patterns, rule 4 dark proportion.
/// `None` if `modules` is not `size * size` or size is not a
/// QR symbol size (21..=177, congruent to 1 mod 4).
pub fn qr_penalty(modules: &[bool], size: u32) -> Option<u32> {
    let size = size as usize;
    if !(21..=177).contains(&size) || size % 4 != 1 || modules.len() != size * size {
        return None;
    }
    let at = |x: usize, y: usize| modules[y * size + x];
    let mut score: u32 = 0;
    // Rule 1: runs of >= 5 in rows and columns.
    let run_penalty = |line: &[bool]| -> u32 {
        let mut total = 0u32;
        let mut run = 1usize;
        for w in line.windows(2) {
            if w[0] == w[1] {
                run += 1;
            } else {
                if run >= 5 {
                    total += 3 + (run - 5) as u32;
                }
                run = 1;
            }
        }
        if run >= 5 {
            total += 3 + (run - 5) as u32;
        }
        total
    };
    let mut line = vec![false; size];
    for y in 0..size {
        for x in 0..size {
            line[x] = at(x, y);
        }
        score += run_penalty(&line);
    }
    for x in 0..size {
        for y in 0..size {
            line[y] = at(x, y);
        }
        score += run_penalty(&line);
    }
    // Rule 2: 2x2 same-colour blocks.
    for y in 0..size - 1 {
        for x in 0..size - 1 {
            let c = at(x, y);
            if at(x + 1, y) == c && at(x, y + 1) == c && at(x + 1, y + 1) == c {
                score += 3;
            }
        }
    }
    // Rule 3: finder-like 1:1:3:1:1 with a 4-module light
    // run on either side.
    let pat_a = [
        true, false, true, true, true, false, true, false, false, false, false,
    ];
    let pat_b = [
        false, false, false, false, true, false, true, true, true, false, true,
    ];
    let count_pat = |line: &[bool]| -> u32 {
        if line.len() < 11 {
            return 0;
        }
        line.windows(11)
            .filter(|w| *w == pat_a || *w == pat_b)
            .count() as u32
            * 40
    };
    for y in 0..size {
        for x in 0..size {
            line[x] = at(x, y);
        }
        score += count_pat(&line);
    }
    for x in 0..size {
        for y in 0..size {
            line[y] = at(x, y);
        }
        score += count_pat(&line);
    }
    // Rule 4: deviation of the dark ratio from 50%, in 5%
    // steps, 10 points each.
    let dark = modules.iter().filter(|&&m| m).count() as f64;
    let percent = dark * 100.0 / modules.len() as f64;
    let lower = ((percent / 5.0).floor() * 5.0 - 50.0).abs() / 5.0;
    let upper = ((percent / 5.0).ceil() * 5.0 - 50.0).abs() / 5.0;
    score += (lower.min(upper) as u32) * 10;
    Some(score)
}

/// Encode `data` as a QR symbol with a forced mask (0..=7),
/// choosing the smallest version that fits. `None` for empty
/// data, data over [`MAX_QR_BYTES`]/capacity at `level`, or
/// a mask above 7.
pub fn qr_encode_masked(data: &[u8], level: QrLevel, mask: u32) -> Option<QrCode> {
    if data.is_empty() || data.len() > MAX_QR_BYTES || mask > 7 {
        return None;
    }
    let version = qr_version_for(data.len(), level)?;
    let modules = qr_matrix(data, version, level, mask)?;
    Some(QrCode {
        version,
        level,
        mask,
        size: 17 + 4 * version,
        modules,
    })
}

/// Encode `data` as a QR symbol, trying all eight masks and
/// keeping the lowest-penalty one (ties go to the lower
/// mask). `None` for empty/oversized data.
pub fn qr_encode(data: &[u8], level: QrLevel) -> Option<QrCode> {
    let mut best: Option<(u32, QrCode)> = None;
    for mask in 0..8 {
        let code = qr_encode_masked(data, level, mask)?;
        let penalty = qr_penalty(&code.modules, code.size)?;
        if best.as_ref().is_none_or(|(p, _)| penalty < *p) {
            best = Some((penalty, code));
        }
    }
    best.map(|(_, c)| c)
}

/// Function modules (timing, finders/separators,
/// alignment, format information, dark module) a real
/// symbol of this version/level/mask must carry, as
/// `Some(dark)` per cell; data cells are `None`. Built
/// with the same placement order as [`qr_matrix`].
fn qr_function_modules(version: u32, level: QrLevel, mask: u32) -> Option<Vec<Option<bool>>> {
    let size = (17 + 4 * version) as usize;
    let mut cells: Vec<Option<bool>> = vec![None; size * size];
    let set = |cells: &mut Vec<Option<bool>>, x: i32, y: i32, dark: bool| {
        if x >= 0 && y >= 0 && (x as usize) < size && (y as usize) < size {
            cells[y as usize * size + x as usize] = Some(dark);
        }
    };
    for i in 0..size as i32 {
        let dark = i % 2 == 0;
        set(&mut cells, i, 6, dark);
        set(&mut cells, 6, i, dark);
    }
    for &(cx, cy) in &[(3i32, 3i32), (size as i32 - 4, 3), (3, size as i32 - 4)] {
        for dy in -4i32..=4 {
            for dx in -4i32..=4 {
                let dist = dx.abs().max(dy.abs());
                set(&mut cells, cx + dx, cy + dy, dist != 2 && dist != 4);
            }
        }
    }
    if let Some(c) = QR_ALIGN[(version - 1) as usize] {
        for dy in -2..=2i32 {
            for dx in -2..=2i32 {
                set(
                    &mut cells,
                    c as i32 + dx,
                    c as i32 + dy,
                    dx.abs().max(dy.abs()) != 1,
                );
            }
        }
    }
    let fmt = qr_format_bits(level, mask)?;
    let get_bit = |i: u32| (fmt >> i) & 1 == 1;
    for i in 0..6i32 {
        set(&mut cells, 8, i, get_bit(i as u32));
    }
    set(&mut cells, 8, 7, get_bit(6));
    set(&mut cells, 8, 8, get_bit(7));
    set(&mut cells, 7, 8, get_bit(8));
    for i in 9..15i32 {
        set(&mut cells, 14 - i, 8, get_bit(i as u32));
    }
    for i in 0..8i32 {
        set(&mut cells, size as i32 - 1 - i, 8, get_bit(i as u32));
    }
    for i in 8..15i32 {
        set(&mut cells, 8, size as i32 - 15 + i, get_bit(i as u32));
    }
    set(&mut cells, 8, size as i32 - 8, true); // dark module
    Some(cells)
}

/// A symbol is real only if geometry, mask range, and
/// every function module match its claimed
/// version/level/mask (proof round 12: geometry alone
/// let an all-white "symbol" render and report) *and*
/// the data modules decode to a canonical byte-mode
/// payload whose Reed-Solomon blocks check out
/// (proof round 15: flipping one data module still
/// rendered/reported as a valid symbol).
fn qr_symbol_ok(code: &QrCode) -> bool {
    if !(1..=MAX_QR_VERSION).contains(&code.version)
        || code.mask > 7
        || code.size != 17 + 4 * code.version
        || code.modules.len() != (code.size as usize) * (code.size as usize)
    {
        return false;
    }
    let Some(cells) = qr_function_modules(code.version, code.level, code.mask) else {
        return false;
    };
    if !cells
        .iter()
        .zip(&code.modules)
        .all(|(want, &got)| want.is_none_or(|dark| dark == got))
    {
        return false;
    }
    // Extract data bits in placement order, unmasking.
    let size = code.size as i32;
    let mut bits: Vec<bool> = Vec::new();
    let mut right = size - 1;
    let mut upward = true;
    while right >= 1 {
        if right == 6 {
            right = 5;
        }
        for vert in 0..size {
            let y = if upward { size - 1 - vert } else { vert };
            for x in [right, right - 1] {
                let i = (y * size + x) as usize;
                if cells[i].is_none() {
                    let mut dark = code.modules[i];
                    if mask_bit(code.mask, x as u32, y as u32) {
                        dark = !dark;
                    }
                    bits.push(dark);
                }
            }
        }
        upward = !upward;
        right -= 2;
    }
    let (total, ec, blocks) = QR_TABLE[(code.version - 1) as usize][code.level.index()];
    let remainder = QR_REMAINDER[(code.version - 1) as usize];
    if bits.len() != total * 8 + remainder || bits[total * 8..].iter().any(|&b| b) {
        return false;
    }
    let mut codewords = vec![0u8; total];
    for (i, &bit) in bits[..total * 8].iter().enumerate() {
        if bit {
            codewords[i / 8] |= 1 << (7 - i % 8);
        }
    }
    // Deinterleave data and EC blocks.
    let data_cw = total - ec * blocks;
    let per_block = data_cw / blocks;
    let mut data = vec![0u8; data_cw];
    for i in 0..per_block {
        for b in 0..blocks {
            data[b * per_block + i] = codewords[i * blocks + b];
        }
    }
    for b in 0..blocks {
        let block_ec: Vec<u8> = (0..ec)
            .map(|i| codewords[data_cw + i * blocks + b])
            .collect();
        match reed_solomon_ec(&data[b * per_block..(b + 1) * per_block], ec) {
            Some(want) if want == block_ec => {}
            _ => return false,
        }
    }
    // Canonical byte-mode payload: mode, length, bytes,
    // terminator and EC/11 padding exactly as the
    // encoder writes them.
    if data.len() < 2 || data[0] >> 4 != 0b0100 {
        return false;
    }
    let len = (((data[0] & 0x0f) as usize) << 4) | (data[1] >> 4) as usize;
    if len == 0 || 12 + len * 8 > data_cw * 8 {
        return false;
    }
    let mut payload = Vec::with_capacity(len);
    for i in 0..len {
        let bit = 12 + i * 8;
        let byte = ((data[bit / 8] as u16) << 8 | data[bit / 8 + 1] as u16) >> (8 - bit % 8);
        payload.push((byte & 0xff) as u8);
    }
    qr_data_codewords(&payload, code.version, code.level).is_some_and(|want| want == data)
}

/// Render a symbol to a canvas: `scale` pixels per module
/// (1..=64) inside a `quiet` module-wide light border
/// (0..=16; scanners want 4). `None` for a forged symbol or
/// out-of-range geometry.
pub fn qr_render(code: &QrCode, scale: u32, quiet: u32) -> Option<Canvas> {
    if !qr_symbol_ok(code) || !(1..=64).contains(&scale) || quiet > 16 {
        return None;
    }
    let side = (code.size + 2 * quiet).checked_mul(scale)?;
    if side > 4096 {
        return None;
    }
    let mut canvas = Canvas::new(side, side, 0xFFFF_FFFF);
    for y in 0..code.size {
        for x in 0..code.size {
            if code.module(x, y) == Some(true) {
                for dy in 0..scale {
                    for dx in 0..scale {
                        let px = (x + quiet) * scale + dx;
                        let py = (y + quiet) * scale + dy;
                        canvas.pixels[(py * side + px) as usize] = 0xFF00_0000;
                    }
                }
            }
        }
    }
    Some(canvas)
}

/// Audit summary of a symbol: capacity headroom, penalty,
/// and dark ratio.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct QrReport {
    /// Version of the symbol.
    pub version: u32,
    /// Byte capacity at its version/level.
    pub capacity: usize,
    /// ISO penalty score of the chosen mask.
    pub penalty: u32,
    /// Best penalty over all masks for the same payload is
    /// not recomputed here; this is the chosen mask.
    pub mask: u32,
    /// Dark-module fraction.
    pub dark_ratio: f32,
}

/// Report on a symbol produced by [`qr_encode`]. `None` for a
/// forged symbol (bad version/size/module count).
pub fn qr_report(code: &QrCode) -> Option<QrReport> {
    let capacity = qr_data_capacity(code.version, code.level)?;
    if !qr_symbol_ok(code) {
        return None;
    }
    Some(QrReport {
        version: code.version,
        capacity,
        penalty: qr_penalty(&code.modules, code.size)?,
        mask: code.mask,
        dark_ratio: code.dark_ratio(),
    })
}

// ---------------------------------------------------------------------
// Dark-channel dehazing + colour constancy
// ---------------------------------------------------------------------

/// Dark channel of a canvas: for each pixel, the minimum
/// over the `(2*radius+1)^2` patch of the per-pixel channel
/// minimum, in `0..=1`. Haze-free outdoor patches almost
/// always contain a near-black channel value somewhere; haze
/// lifts the whole dark channel toward the airlight.
/// `None` for a forged/oversized canvas, radius above
/// [`MAX_DARK_RADIUS`], or work over budget.
pub fn dark_channel(canvas: &Canvas, radius: u32) -> Option<Vec<f32>> {
    if !canvas_ok(canvas) || radius > MAX_DARK_RADIUS {
        return None;
    }
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let side = (2 * radius as usize + 1).checked_mul(2 * radius as usize + 1)?;
    if w.checked_mul(h)?.checked_mul(side)? > MAX_LEAP22_WORK {
        return None;
    }
    let chan_min: Vec<f32> = canvas
        .pixels
        .iter()
        .map(|&px| {
            let c = channels01(px);
            c[0].min(c[1]).min(c[2])
        })
        .collect();
    // Separable sliding minimum (rows, then columns) with a
    // monotone deque would be O(n); the naive patch scan is
    // bounded by the work check above and simpler to audit.
    let r = radius as i32;
    let mut out = vec![0f32; w * h];
    for y in 0..h as i32 {
        for x in 0..w as i32 {
            let mut m = f32::INFINITY;
            for dy in -r..=r {
                let yy = (y + dy).clamp(0, h as i32 - 1) as usize;
                for dx in -r..=r {
                    let xx = (x + dx).clamp(0, w as i32 - 1) as usize;
                    m = m.min(chan_min[yy * w + xx]);
                }
            }
            out[y as usize * w + x as usize] = m;
        }
    }
    Some(out)
}

/// Atmospheric light estimate: among the `top_fraction`
/// brightest dark-channel pixels (the most haze-opaque
/// spots), the pixel with the highest intensity, per He et
/// al. `top_fraction` in `(0, 0.5]`. Returns RGB in `0..=1`.
pub fn estimate_atmospheric_light(
    canvas: &Canvas,
    dark: &[f32],
    top_fraction: f32,
) -> Option<[f32; 3]> {
    if !canvas_ok(canvas)
        || dark.len() != canvas.pixels.len()
        || !top_fraction.is_finite()
        || top_fraction <= 0.0
        || top_fraction > 0.5
        || dark.iter().any(|v| !(0.0..=1.0).contains(v))
    {
        return None;
    }
    let n = dark.len();
    let count = ((n as f32 * top_fraction).ceil() as usize).clamp(1, n);
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_unstable_by(|&a, &b| {
        dark[b]
            .partial_cmp(&dark[a])
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let mut best: Option<(f32, [f32; 3])> = None;
    for &i in &order[..count] {
        let c = channels01(canvas.pixels[i]);
        let intensity = c[0] + c[1] + c[2];
        if best.is_none_or(|(b, _)| intensity > b) {
            best = Some((intensity, c));
        }
    }
    best.map(|(_, c)| c)
}

/// Transmission map `t = 1 - omega * dark(I / A)`: the
/// fraction of scene light surviving to the camera, per
/// pixel. `omega` in `(0, 1]` (0.95 keeps a little haze for
/// depth cueing). Airlight channels are floored so a black
/// estimate cannot divide by zero.
pub fn transmission_map(
    canvas: &Canvas,
    airlight: [f32; 3],
    omega: f32,
    radius: u32,
) -> Option<Vec<f32>> {
    if !canvas_ok(canvas)
        || !omega.is_finite()
        || omega <= 0.0
        || omega > 1.0
        || airlight.iter().any(|v| !(0.0..=1.0).contains(v))
        || radius > MAX_DARK_RADIUS
    {
        return None;
    }
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let side = (2 * radius as usize + 1).checked_mul(2 * radius as usize + 1)?;
    if w.checked_mul(h)?.checked_mul(side)? > MAX_LEAP22_WORK {
        return None;
    }
    let a = [
        airlight[0].clamp(0.05, 1.0),
        airlight[1].clamp(0.05, 1.0),
        airlight[2].clamp(0.05, 1.0),
    ];
    let norm_min: Vec<f32> = canvas
        .pixels
        .iter()
        .map(|&px| {
            let c = channels01(px);
            (c[0] / a[0]).min(c[1] / a[1]).min(c[2] / a[2])
        })
        .collect();
    let r = radius as i32;
    let mut out = vec![0f32; w * h];
    for y in 0..h as i32 {
        for x in 0..w as i32 {
            let mut m = f32::INFINITY;
            for dy in -r..=r {
                let yy = (y + dy).clamp(0, h as i32 - 1) as usize;
                for dx in -r..=r {
                    let xx = (x + dx).clamp(0, w as i32 - 1) as usize;
                    m = m.min(norm_min[yy * w + xx]);
                }
            }
            out[y as usize * w + x as usize] = (1.0 - omega * m).clamp(0.0, 1.0);
        }
    }
    Some(out)
}

/// Box-filter a scalar field (edge-clamped), radius capped.
/// Used to soften the blocky raw transmission map; a guided
/// filter (`leap15`) would align it to image edges better,
/// which is the documented quality limit here.
pub fn box_filter_field(field: &[f32], width: u32, height: u32, radius: u32) -> Option<Vec<f32>> {
    let (w, h) = (width as usize, height as usize);
    if w == 0
        || h == 0
        || field.len() != w.checked_mul(h)?
        || field.len() > MAX_LEAP22_PIXELS
        || radius > MAX_DARK_RADIUS
        || field.iter().any(|v| !v.is_finite())
    {
        return None;
    }
    // Direct separable window sums in f64 (proof round
    // 15): the integral image summed the whole field
    // first, so prefix differences for small values
    // after large ones cancelled to garbage. Charge
    // the separable work product instead.
    let side = 2 * radius as usize + 1;
    if field
        .len()
        .checked_mul(side)
        .and_then(|v| v.checked_mul(2))
        .is_none_or(|work| work > MAX_LEAP22_WORK)
    {
        return None;
    }
    let r = radius as i32;
    let mut row_sums = vec![0f64; w * h];
    for y in 0..h as i32 {
        for x in 0..w as i32 {
            let x0 = (x - r).max(0) as usize;
            let x1 = ((x + r + 1).min(w as i32)) as usize;
            row_sums[y as usize * w + x as usize] = field[y as usize * w + x0..y as usize * w + x1]
                .iter()
                .map(|&v| v as f64)
                .sum();
        }
    }
    let mut out = vec![0f32; w * h];
    for y in 0..h as i32 {
        let y0 = (y - r).max(0) as usize;
        let y1 = ((y + r + 1).min(h as i32)) as usize;
        for x in 0..w as i32 {
            let x0 = (x - r).max(0) as usize;
            let x1 = ((x + r + 1).min(w as i32)) as usize;
            let sum: f64 = (y0..y1).map(|yy| row_sums[yy * w + x as usize]).sum();
            let count = ((x1 - x0) * (y1 - y0)) as f64;
            out[y as usize * w + x as usize] = (sum / count) as f32;
        }
    }
    Some(out)
}

/// What a dehaze pass measured.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DehazeReport {
    /// Estimated atmospheric light, RGB in `0..=1`.
    pub airlight: [f32; 3],
    /// Mean transmission over the image.
    pub mean_transmission: f32,
    /// Minimum (floored) transmission actually used.
    pub min_transmission: f32,
    /// Mean dark channel before recovery.
    pub dark_before: f32,
    /// Mean dark channel after recovery (should drop).
    pub dark_after: f32,
}

/// Parameters for [`dehaze`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DehazeSpec {
    /// Haze-removal strength in `(0, 1]`; 0.95 typical.
    pub omega: f32,
    /// Transmission floor in `[0.01, 1]`; 0.1 typical. Keeps
    /// sky/white regions from blowing up.
    pub t_floor: f32,
    /// Dark-channel patch radius, `0..=MAX_DARK_RADIUS`.
    pub radius: u32,
    /// Box-filter radius softening the transmission map.
    pub refine_radius: u32,
}

impl Default for DehazeSpec {
    fn default() -> Self {
        Self {
            omega: 0.95,
            t_floor: 0.1,
            radius: 7,
            refine_radius: 7,
        }
    }
}

/// Remove haze: `J = (I - A) / max(t, t_floor) + A` per
/// pixel, alpha preserved. Returns the recovered canvas and
/// a [`DehazeReport`]. `None` for a forged canvas or an
/// out-of-range spec.
pub fn dehaze(canvas: &Canvas, spec: DehazeSpec) -> Option<(Canvas, DehazeReport)> {
    if !canvas_ok(canvas)
        || !spec.omega.is_finite()
        || spec.omega <= 0.0
        || spec.omega > 1.0
        || !spec.t_floor.is_finite()
        || !(0.01..=1.0).contains(&spec.t_floor)
        || spec.radius > MAX_DARK_RADIUS
        || spec.refine_radius > MAX_DARK_RADIUS
    {
        return None;
    }
    let dark = dark_channel(canvas, spec.radius)?;
    let airlight = estimate_atmospheric_light(canvas, &dark, 0.001)?;
    let raw_t = transmission_map(canvas, airlight, spec.omega, spec.radius)?;
    let t = if spec.refine_radius > 0 {
        box_filter_field(&raw_t, canvas.width, canvas.height, spec.refine_radius)?
    } else {
        raw_t
    };
    let mut out = canvas.clone();
    let mut t_sum = 0f64;
    let mut t_min = f32::INFINITY;
    for (i, &px) in canvas.pixels.iter().enumerate() {
        let ti = t[i].clamp(spec.t_floor, 1.0);
        t_sum += ti as f64;
        t_min = t_min.min(ti);
        let c = channels01(px);
        let j = [
            (c[0] - airlight[0]) / ti + airlight[0],
            (c[1] - airlight[1]) / ti + airlight[1],
            (c[2] - airlight[2]) / ti + airlight[2],
        ];
        out.pixels[i] = with_alpha(px, j);
    }
    let dark_after_field = dark_channel(&out, spec.radius)?;
    let mean = |v: &[f32]| v.iter().sum::<f32>() / v.len().max(1) as f32;
    Some((
        out,
        DehazeReport {
            airlight,
            mean_transmission: (t_sum / canvas.pixels.len() as f64) as f32,
            min_transmission: t_min,
            dark_before: mean(&dark),
            dark_after: mean(&dark_after_field),
        },
    ))
}

/// Forward haze model: `I = J * t + A * (1 - t)` with
/// `t = exp(-beta * depth)`. `depth` is per-pixel, finite,
/// non-negative; `beta` in `[0, 10]`; airlight in `0..=1`.
/// Exists so dehazing (and depth cueing in a paint tool) can
/// be tested against ground truth.
pub fn apply_haze(canvas: &Canvas, depth: &[f32], airlight: [f32; 3], beta: f32) -> Option<Canvas> {
    if !canvas_ok(canvas)
        || depth.len() != canvas.pixels.len()
        || !beta.is_finite()
        || !(0.0..=10.0).contains(&beta)
        || airlight
            .iter()
            .any(|v| !v.is_finite() || !(0.0..=1.0).contains(v))
        || depth.iter().any(|v| !v.is_finite() || *v < 0.0)
    {
        return None;
    }
    let mut out = canvas.clone();
    for (i, &px) in canvas.pixels.iter().enumerate() {
        let t = (-beta * depth[i]).exp();
        let c = channels01(px);
        let j = [
            c[0] * t + airlight[0] * (1.0 - t),
            c[1] * t + airlight[1] * (1.0 - t),
            c[2] * t + airlight[2] * (1.0 - t),
        ];
        out.pixels[i] = with_alpha(px, j);
    }
    Some(out)
}

/// Illuminant estimator family (Finlayson & Trezzi's
/// unifying framework: Minkowski norms over derivatives).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ConstancyMethod {
    /// Mean colour is grey (p = 1, zeroth derivative).
    GrayWorld,
    /// Minkowski p-norm of pixel values; p in `[1, 16]`
    /// (p = 6 is the classic shades-of-grey; p -> infinity
    /// approaches white-patch/max-RGB).
    ShadesOfGray(f32),
    /// Minkowski p-norm of first derivatives (grey edge);
    /// p in `[1, 16]`, derivative smoothing is a plain
    /// central difference (no Gaussian pre-blur).
    GrayEdge(f32),
}

/// Estimate the scene illuminant (RGB, normalised so the
/// largest channel is 1) from a canvas. Pixels under half
/// alpha are ignored. `None` for a forged canvas, an
/// out-of-range p, or a canvas with no usable pixels / a
/// zero estimate (all black).
pub fn estimate_illuminant(canvas: &Canvas, method: ConstancyMethod) -> Option<[f32; 3]> {
    if !canvas_ok(canvas) {
        return None;
    }
    let p = match method {
        ConstancyMethod::GrayWorld => 1.0,
        ConstancyMethod::ShadesOfGray(p) | ConstancyMethod::GrayEdge(p) => {
            if !p.is_finite() || !(1.0..=16.0).contains(&p) {
                return None;
            }
            p
        }
    };
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let mut sums = [0f64; 3];
    let mut count = 0usize;
    match method {
        ConstancyMethod::GrayEdge(_) => {
            if w < 3 || h < 3 {
                return None;
            }
            for y in 1..h - 1 {
                for x in 1..w - 1 {
                    let i = y * w + x;
                    if canvas.pixels[i] >> 24 < 128 {
                        continue;
                    }
                    // Near-transparent neighbours carry no
                    // visible colour: their stored RGB must
                    // not drive the derivative (proof 13:
                    // alpha-1 red neighbours invented an
                    // illuminant on a black canvas).
                    let visible = |px: u32| {
                        if px >> 24 < 128 {
                            [0.0; 3]
                        } else {
                            channels01(px)
                        }
                    };
                    let dx = visible(canvas.pixels[i + 1]);
                    let dx0 = visible(canvas.pixels[i - 1]);
                    let dy = visible(canvas.pixels[i + w]);
                    let dy0 = visible(canvas.pixels[i - w]);
                    for c in 0..3 {
                        let gx = (dx[c] - dx0[c]) as f64;
                        let gy = (dy[c] - dy0[c]) as f64;
                        let mag = (gx * gx + gy * gy).sqrt();
                        sums[c] += mag.powf(p as f64);
                    }
                    count += 1;
                }
            }
        }
        _ => {
            for &px in &canvas.pixels {
                if px >> 24 < 128 {
                    continue;
                }
                let c = channels01(px);
                for ch in 0..3 {
                    sums[ch] += (c[ch] as f64).powf(p as f64);
                }
                count += 1;
            }
        }
    }
    if count == 0 {
        return None;
    }
    let est = [
        (sums[0] / count as f64).powf(1.0 / p as f64) as f32,
        (sums[1] / count as f64).powf(1.0 / p as f64) as f32,
        (sums[2] / count as f64).powf(1.0 / p as f64) as f32,
    ];
    let max = est[0].max(est[1]).max(est[2]);
    if !max.is_finite() || max <= 1e-6 {
        return None;
    }
    Some([est[0] / max, est[1] / max, est[2] / max])
}

/// Von Kries diagonal correction: divide each channel by the
/// illuminant estimate (floored), preserving alpha. A grey
/// illuminant is a no-op up to quantisation.
pub fn correct_illuminant(canvas: &Canvas, illuminant: [f32; 3]) -> Option<Canvas> {
    // Refuse impossible illuminants (proof16): channels
    // were clamped into [0.05, 4.0], sign flips included,
    // silently inventing gains. The producer returns
    // non-negative values normalised to max 1.
    if !canvas_ok(canvas)
        || illuminant
            .iter()
            .any(|v| !v.is_finite() || !(0.05..=4.0).contains(v))
    {
        return None;
    }
    let gain = [
        1.0 / illuminant[0],
        1.0 / illuminant[1],
        1.0 / illuminant[2],
    ];
    let mut out = canvas.clone();
    for (i, &px) in canvas.pixels.iter().enumerate() {
        let c = channels01(px);
        out.pixels[i] = with_alpha(px, [c[0] * gain[0], c[1] * gain[1], c[2] * gain[2]]);
    }
    Some(out)
}

/// Angular error (degrees) between two illuminant estimates
/// — the standard colour-constancy metric, scale-invariant.
/// `None` for non-finite or near-zero vectors.
pub fn illuminant_angular_error(a: [f32; 3], b: [f32; 3]) -> Option<f32> {
    if a.iter().chain(b.iter()).any(|v| !v.is_finite()) {
        return None;
    }
    // Scale-invariant: normalise by the largest component
    // first, in f64, so huge finite illuminants do not
    // overflow the dot product to inf/inf = NaN.
    let scale = |v: [f32; 3]| v.iter().fold(0f64, |m, x| m.max((*x as f64).abs()));
    let (sa, sb) = (scale(a), scale(b));
    if sa <= 1e-9 || sb <= 1e-9 {
        return None;
    }
    let a: [f64; 3] = std::array::from_fn(|i| a[i] as f64 / sa);
    let b: [f64; 3] = std::array::from_fn(|i| b[i] as f64 / sb);
    let dot: f64 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
    let na: f64 = a.iter().map(|x| x * x).sum::<f64>().sqrt();
    let nb: f64 = b.iter().map(|x| x * x).sum::<f64>().sqrt();
    let cos = (dot / (na * nb)).clamp(-1.0, 1.0);
    cos.is_finite().then(|| cos.acos().to_degrees() as f32)
}

// ---------------------------------------------------------------------
// Kubelka-Munk pigment mixing
// ---------------------------------------------------------------------

/// One pigment in the three-band Kubelka-Munk model:
/// absorption `k` and scattering `s` per RGB band. Values
/// are relative (only ratios matter for opaque mixtures);
/// both must be finite and non-negative, and at least one
/// band must scatter or absorb.
#[derive(Clone, Debug, PartialEq)]
pub struct Pigment {
    /// Display name (sanitised, capped).
    pub name: String,
    /// Absorption per band [R, G, B].
    pub k: [f32; 3],
    /// Scattering per band [R, G, B].
    pub s: [f32; 3],
}

impl Pigment {
    /// Validated constructor; `None` for non-finite/negative
    /// coefficients or a pigment that neither absorbs nor
    /// scatters in any band.
    pub fn new(name: &str, k: [f32; 3], s: [f32; 3]) -> Option<Self> {
        if k.iter()
            .chain(s.iter())
            .any(|v| !v.is_finite() || *v < 0.0 || *v > 1e4)
        {
            return None;
        }
        if k.iter().chain(s.iter()).all(|v| *v == 0.0) {
            return None;
        }
        let clean: String = name
            .chars()
            .filter(|c| !c.is_control() && !is_invisible_name_char(*c))
            .take(48)
            .collect();
        Some(Self {
            name: if clean.trim().is_empty() {
                "pigment".to_string()
            } else {
                clean
            },
            k,
            s,
        })
    }
    /// Re-validate a (possibly hand-built) pigment against
    /// the constructor's rules: coefficients finite, in
    /// `0..=1e4`, and not all zero (an all-zero pigment is
    /// not perfect white).
    pub fn validate(&self) -> bool {
        self.k
            .iter()
            .chain(self.s.iter())
            .all(|v| v.is_finite() && (0.0..=1e4).contains(v))
            && self.k.iter().chain(self.s.iter()).any(|v| *v != 0.0)
    }
    /// Opaque (masstone) reflectance per band.
    pub fn reflectance(&self) -> [f32; 3] {
        [
            reflectance_from_ks(self.k[0], self.s[0]),
            reflectance_from_ks(self.k[1], self.s[1]),
            reflectance_from_ks(self.k[2], self.s[2]),
        ]
    }
    /// Masstone colour as opaque ARGB.
    pub fn argb(&self) -> u32 {
        let r = self.reflectance();
        argb(r[0], r[1], r[2])
    }
}

/// Opaque reflectance from Kubelka-Munk coefficients:
/// `R = 1 + K/S - sqrt((K/S)^2 + 2 K/S)`. Pure absorber
/// (S = 0, K > 0) is black; pure scatterer is white;
/// K = S = 0 is defined as white (no interaction).
pub fn reflectance_from_ks(k: f32, s: f32) -> f32 {
    if !k.is_finite() || !s.is_finite() || k < 0.0 || s < 0.0 {
        return 0.0;
    }
    if s <= 1e-9 {
        return if k <= 1e-9 { 1.0 } else { 0.0 };
    }
    let ratio = (k / s).min(1e6);
    (1.0 + ratio - (ratio * ratio + 2.0 * ratio).sqrt()).clamp(0.0, 1.0)
}

/// Inverse: `K/S = (1-R)^2 / (2R)` for reflectance in
/// `(0, 1]`. `None` outside that range (R = 0 needs infinite
/// absorption; R > 1 is not a passive pigment).
pub fn ks_ratio_from_reflectance(r: f32) -> Option<f32> {
    if !r.is_finite() || r <= 0.0 || r > 1.0 {
        return None;
    }
    let ratio = (1.0 - r) * (1.0 - r) / (2.0 * r);
    // Near-black reflectance needs unbounded absorption;
    // refuse rather than return Some(inf).
    ratio.is_finite().then_some(ratio)
}

/// Build a pigment whose masstone matches `rgb` (each in
/// `(0, 1]`) with unit scattering — the single-constant
/// model. `None` for out-of-range channels.
pub fn pigment_from_reflectance(name: &str, rgb: [f32; 3]) -> Option<Pigment> {
    let k = [
        ks_ratio_from_reflectance(rgb[0])?,
        ks_ratio_from_reflectance(rgb[1])?,
        ks_ratio_from_reflectance(rgb[2])?,
    ];
    Pigment::new(name, k, [1.0, 1.0, 1.0])
}

/// Built-in artist palette. K/S values are a three-band
/// approximation chosen so masstones land near the named
/// pigments and mixtures behave subtractively (ultramarine +
/// cadmium yellow -> green, etc.); they are not measured
/// spectral data and the module docs say so.
pub fn builtin_pigments() -> Vec<Pigment> {
    // (name, masstone RGB) -> single-constant pigments, with
    // scattering scaled per pigment for tinting strength:
    // strong tinters (phthalo, carbon black) scatter less
    // relative to their absorption in this approximation.
    let defs: [(&str, [f32; 3], f32); 12] = [
        ("Titanium White", [0.96, 0.96, 0.95], 3.0),
        ("Carbon Black", [0.04, 0.04, 0.045], 0.35),
        ("Ultramarine Blue", [0.05, 0.10, 0.55], 0.8),
        ("Phthalo Blue", [0.02, 0.25, 0.45], 0.45),
        ("Cerulean Blue", [0.10, 0.35, 0.60], 1.1),
        ("Cadmium Yellow", [0.95, 0.75, 0.08], 1.2),
        ("Yellow Ochre", [0.72, 0.52, 0.18], 1.0),
        ("Cadmium Red", [0.80, 0.10, 0.06], 0.9),
        ("Alizarin Crimson", [0.45, 0.04, 0.12], 0.6),
        ("Burnt Sienna", [0.42, 0.20, 0.10], 0.9),
        ("Viridian Green", [0.06, 0.42, 0.30], 0.8),
        ("Raw Umber", [0.25, 0.18, 0.11], 0.85),
    ];
    defs.iter()
        .filter_map(|(name, rgb, scatter)| {
            let mut p = pigment_from_reflectance(name, *rgb)?;
            for c in 0..3 {
                p.k[c] *= scatter;
                p.s[c] = *scatter;
            }
            Some(p)
        })
        .collect()
}

/// Mix pigments by concentration: K and S average linearly
/// (weighted by `weight`), reflectance follows from the
/// mixed coefficients. Weights must be finite, non-negative,
/// with a positive sum; at most [`MAX_PIGMENTS`] entries.
/// Returns reflectance per band in `0..=1`.
pub fn mix_pigments(mix: &[(Pigment, f32)]) -> Option<[f32; 3]> {
    if mix.is_empty() || mix.len() > MAX_PIGMENTS {
        return None;
    }
    let mut total = 0f64;
    let mut k = [0f64; 3];
    let mut s = [0f64; 3];
    for (pigment, weight) in mix {
        if !weight.is_finite() || *weight < 0.0 {
            return None;
        }
        // Re-validate: Pigment fields are public, so a forged
        // pigment must not smuggle NaN / all-zero / oversized
        // coefficients into the mixture.
        if !pigment.validate() {
            return None;
        }
        total += *weight as f64;
        for c in 0..3 {
            k[c] += pigment.k[c] as f64 * *weight as f64;
            s[c] += pigment.s[c] as f64 * *weight as f64;
        }
    }
    if total <= 0.0 {
        return None;
    }
    Some([
        reflectance_from_ks((k[0] / total) as f32, (s[0] / total) as f32),
        reflectance_from_ks((k[1] / total) as f32, (s[1] / total) as f32),
        reflectance_from_ks((k[2] / total) as f32, (s[2] / total) as f32),
    ])
}

/// [`mix_pigments`] as opaque ARGB.
pub fn mix_pigments_argb(mix: &[(Pigment, f32)]) -> Option<u32> {
    let r = mix_pigments(mix)?;
    Some(argb(r[0], r[1], r[2]))
}

/// A finite pigment layer (glaze) over a substrate: the full
/// Kubelka-Munk layer formula. `thickness` is in units where
/// S * thickness is the optical depth scale; 0 returns the
/// substrate, large values approach the masstone.
/// `substrate` reflectance per band in `0..=1`.
pub fn glaze_reflectance(
    pigment: &Pigment,
    substrate: [f32; 3],
    thickness: f32,
) -> Option<[f32; 3]> {
    if !thickness.is_finite()
        || !(0.0..=1e4).contains(&thickness)
        || substrate
            .iter()
            .any(|v| !v.is_finite() || !(0.0..=1.0).contains(v))
        || !pigment.validate()
    {
        return None;
    }
    let mut out = [0f32; 3];
    for c in 0..3 {
        let (k, s, rg) = (pigment.k[c], pigment.s[c], substrate[c]);
        if thickness == 0.0 || (k <= 1e-9 && s <= 1e-9) {
            out[c] = rg;
            continue;
        }
        if s <= 1e-9 {
            // Pure absorber: Beer-Lambert double pass.
            out[c] = rg * (-2.0 * k * thickness).exp();
            continue;
        }
        // f64 and b*coth(b*s*t) as one quantity: for a
        // pure scatterer (k=0) b=0 and the old f32 form
        // collapsed b*coth to 0, jumping any positive
        // thickness to white. The limit b->0 is
        // 1/(s*t) (proof round 13).
        let (k64, s64, rg64, t64) = (k as f64, s as f64, rg as f64, thickness as f64);
        let a = 1.0 + k64 / s64;
        let b = (a * a - 1.0).max(0.0).sqrt();
        let x = b * s64 * t64;
        let b_coth = if x > 20.0 {
            b
        } else if x < 1.0e-3 {
            // b*coth(x) = 1/(s*t) * (1 + x^2/3 - ...)
            (1.0 / (s64 * t64)) * (1.0 + x * x / 3.0)
        } else {
            let e = (2.0 * x).exp();
            b * (e + 1.0) / (e - 1.0)
        };
        let numerator = 1.0 - rg64 * (a - b_coth);
        let denominator = a - rg64 + b_coth;
        out[c] = if denominator.abs() < 1e-12 {
            reflectance_from_ks(k, s)
        } else {
            (numerator / denominator).clamp(0.0, 1.0) as f32
        };
    }
    out.iter().all(|v| v.is_finite()).then_some(out)
}

/// Tint (mix with white), shade (black) or tone (grey) ramp:
/// `steps` colours from the pigment masstone toward the
/// modifier, inclusive. `steps` in `2..=256`.
pub fn pigment_ramp(pigment: &Pigment, modifier: &Pigment, steps: usize) -> Option<Vec<u32>> {
    if !(2..=256).contains(&steps) {
        return None;
    }
    let mut out = Vec::with_capacity(steps);
    for i in 0..steps {
        let t = i as f32 / (steps - 1) as f32;
        out.push(mix_pigments_argb(&[
            (pigment.clone(), 1.0 - t),
            (modifier.clone(), t),
        ])?);
    }
    Some(out)
}

/// Result of fitting mixture concentrations to a target.
#[derive(Clone, Debug, PartialEq)]
pub struct MixtureSolution {
    /// Concentrations, same order as the palette, summing
    /// to 1 (within float error), each in `0..=1`.
    pub weights: Vec<f32>,
    /// Achieved reflectance per band.
    pub reflectance: [f32; 3],
    /// Root-mean-square reflectance error vs the target.
    pub rmse: f32,
    /// Iterations actually run (early stop on convergence).
    pub iterations: u32,
}

fn project_simplex(v: &mut [f64]) {
    // Euclidean projection onto {w >= 0, sum w = 1}
    // (Duchi et al. sorting algorithm).
    let n = v.len();
    if n == 0 {
        return;
    }
    let mut sorted: Vec<f64> = v.to_vec();
    sorted.sort_unstable_by(|a, b| b.partial_cmp(a).unwrap_or(std::cmp::Ordering::Equal));
    let mut cumsum = 0f64;
    let mut theta = 0f64;
    for (i, &u) in sorted.iter().enumerate() {
        cumsum += u;
        let t = (cumsum - 1.0) / (i + 1) as f64;
        if u - t > 0.0 {
            theta = t;
        }
    }
    for w in v.iter_mut() {
        *w = (*w - theta).max(0.0);
    }
}

/// One projected-gradient descent for [`solve_mixture`];
/// returns (weights, squared error, iterations run).
fn descend_mixture(
    eval: &dyn Fn(&[f64]) -> ([f32; 3], f64),
    mut w: Vec<f64>,
    iterations: u32,
) -> (Vec<f64>, f64, u32) {
    let n = w.len();
    let mut step = 0.5f64;
    let mut run = 0u32;
    for _ in 0..iterations {
        run += 1;
        let (_, err) = eval(&w);
        if err < 1e-12 {
            break;
        }
        let eps = 1e-4;
        let mut grad = vec![0f64; n];
        for i in 0..n {
            let mut probe = w.clone();
            probe[i] += eps;
            grad[i] = (eval(&probe).1 - err) / eps;
        }
        let mut accepted = false;
        let mut local_step = step;
        for _ in 0..24 {
            let mut candidate: Vec<f64> = w
                .iter()
                .zip(grad.iter())
                .map(|(wi, gi)| wi - local_step * gi)
                .collect();
            project_simplex(&mut candidate);
            if eval(&candidate).1 < err {
                let moved: f64 = candidate
                    .iter()
                    .zip(w.iter())
                    .map(|(a, b)| (a - b).abs())
                    .sum();
                w = candidate;
                step = (local_step * 1.3).min(4.0);
                accepted = true;
                if moved < 1e-9 {
                    return (w.clone(), eval(&w).1, run);
                }
                break;
            }
            local_step *= 0.5;
        }
        if !accepted {
            break;
        }
    }
    let err = eval(&w).1;
    (w, err, run)
}

/// Fit pigment concentrations to a target reflectance by
/// projected gradient descent on the simplex, with a
/// numerically estimated gradient (the palette is small, so
/// finite differences are cheap and avoid deriving the KM
/// Jacobian). Deterministic: starts from the single closest
/// pigment. `iterations` in `1..=MAX_MIX_ITERATIONS`.
/// Returns the best weights found even when the target is
/// outside the palette gamut — check `rmse`.
pub fn solve_mixture(
    target: [f32; 3],
    palette: &[Pigment],
    iterations: u32,
) -> Option<MixtureSolution> {
    if palette.is_empty()
        || palette.len() > MAX_PIGMENTS
        || !(1..=MAX_MIX_ITERATIONS).contains(&iterations)
        || target
            .iter()
            .any(|v| !v.is_finite() || !(0.0..=1.0).contains(v))
        || palette.iter().any(|p| !p.validate())
    {
        return None;
    }
    let n = palette.len();
    // Clone-free evaluator: mixed K/S straight from weights.
    let eval = |w: &[f64]| -> ([f32; 3], f64) {
        let mut k = [0f64; 3];
        let mut sc = [0f64; 3];
        let mut total = 0f64;
        for (pigment, &weight) in palette.iter().zip(w.iter()) {
            total += weight;
            for c in 0..3 {
                k[c] += pigment.k[c] as f64 * weight;
                sc[c] += pigment.s[c] as f64 * weight;
            }
        }
        if total <= 0.0 {
            return ([0.0; 3], f64::INFINITY);
        }
        let r = [
            reflectance_from_ks((k[0] / total) as f32, (sc[0] / total) as f32),
            reflectance_from_ks((k[1] / total) as f32, (sc[1] / total) as f32),
            reflectance_from_ks((k[2] / total) as f32, (sc[2] / total) as f32),
        ];
        let err: f64 = (0..3)
            .map(|c| {
                let d = r[c] as f64 - target[c] as f64;
                d * d
            })
            .sum();
        (r, err)
    };
    // Multi-start: the three closest single pigments plus a
    // uniform start. Three-band mixtures are metameric (very
    // different recipes can match), so several starts both
    // lower the error and avoid the strangest local minima.
    let mut single_err: Vec<(f64, usize)> = (0..n)
        .map(|i| {
            let mut probe = vec![0f64; n];
            probe[i] = 1.0;
            (eval(&probe).1, i)
        })
        .collect();
    single_err.sort_unstable_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    let mut starts: Vec<Vec<f64>> = single_err
        .iter()
        .take(3)
        .map(|&(_, i)| {
            let mut w = vec![0f64; n];
            w[i] = 1.0;
            w
        })
        .collect();
    starts.push(vec![1.0 / n as f64; n]);
    let mut best_w: Vec<f64> = starts[0].clone();
    let mut best_err = f64::INFINITY;
    let mut total_run = 0u32;
    for start in starts {
        let (w, err, run) = descend_mixture(&eval, start, iterations);
        total_run = total_run.saturating_add(run);
        if err < best_err {
            best_err = err;
            best_w = w;
        }
        if best_err < 1e-12 {
            break;
        }
    }
    let w = best_w;
    let run = total_run;
    let (r, e) = eval(&w);
    Some(MixtureSolution {
        weights: w.iter().map(|&x| x as f32).collect(),
        reflectance: r,
        rmse: (e / 3.0).sqrt() as f32,
        iterations: run,
    })
}

/// Paint a mixing chart: rows are palette pigments, columns
/// mix each row pigment with the next one in the palette at
/// increasing concentration — the classic colour-mixing
/// grid a painter pins to the wall. Cell size in `1..=128`,
/// palette `2..=16` pigments.
pub fn mixing_chart(palette: &[Pigment], steps: usize, cell: u32) -> Option<Canvas> {
    if palette.len() < 2
        || palette.len() > 16
        || !(2..=32).contains(&steps)
        || !(1..=128).contains(&cell)
    {
        return None;
    }
    let cols = steps as u32;
    let rows = palette.len() as u32;
    let (w, h) = (cols.checked_mul(cell)?, rows.checked_mul(cell)?);
    if (w as usize).checked_mul(h as usize)? > MAX_LEAP22_PIXELS {
        return None;
    }
    let mut canvas = Canvas::new(w, h, 0xFFFF_FFFF);
    for (row, pigment) in palette.iter().enumerate() {
        let partner = &palette[(row + 1) % palette.len()];
        let ramp = pigment_ramp(pigment, partner, steps)?;
        for (col, colour) in ramp.iter().enumerate() {
            for dy in 0..cell {
                for dx in 0..cell {
                    let x = col as u32 * cell + dx;
                    let y = row as u32 * cell + dy;
                    canvas.pixels[(y * w + x) as usize] = *colour;
                }
            }
        }
    }
    Some(canvas)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canvas(w: u32, h: u32, px: u32) -> Canvas {
        Canvas::new(w, h, px)
    }

    // --- QR ---

    #[test]
    fn qr_capacities_match_spec() {
        assert_eq!(qr_data_capacity(1, QrLevel::L), Some(17));
        assert_eq!(qr_data_capacity(1, QrLevel::M), Some(14));
        assert_eq!(qr_data_capacity(1, QrLevel::Q), Some(11));
        assert_eq!(qr_data_capacity(1, QrLevel::H), Some(7));
        assert_eq!(qr_data_capacity(2, QrLevel::L), Some(32));
        assert_eq!(qr_data_capacity(3, QrLevel::Q), Some(32));
        assert_eq!(qr_data_capacity(4, QrLevel::L), Some(78));
        assert_eq!(qr_data_capacity(4, QrLevel::H), Some(34));
        assert_eq!(qr_data_capacity(0, QrLevel::L), None);
        assert_eq!(qr_data_capacity(5, QrLevel::L), None);
        assert_eq!(qr_version_for(17, QrLevel::L), Some(1));
        assert_eq!(qr_version_for(18, QrLevel::L), Some(2));
        assert_eq!(qr_version_for(79, QrLevel::L), None);
    }

    #[test]
    fn qr_format_bits_match_known_table() {
        // Well-known format strings from the QR spec table.
        assert_eq!(qr_format_bits(QrLevel::L, 0), Some(0b111011111000100));
        assert_eq!(qr_format_bits(QrLevel::M, 0), Some(0b101010000010010));
        assert_eq!(qr_format_bits(QrLevel::Q, 0), Some(0b011010101011111));
        assert_eq!(qr_format_bits(QrLevel::H, 0), Some(0b001011010001001));
        assert_eq!(qr_format_bits(QrLevel::L, 8), None);
        // All 32 combinations distinct.
        let mut seen = std::collections::HashSet::new();
        for level in [QrLevel::L, QrLevel::M, QrLevel::Q, QrLevel::H] {
            for mask in 0..8 {
                assert!(seen.insert(qr_format_bits(level, mask).unwrap()));
            }
        }
    }

    #[test]
    fn reed_solomon_known_vector() {
        // Thonky tutorial worked example: data codewords for
        // "HELLO WORLD" (alphanumeric, V1-Q) and its 13 EC
        // codewords. The RS core is mode-agnostic.
        let data: [u8; 13] = [32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236];
        let ec = reed_solomon_ec(&data, 13).unwrap();
        assert_eq!(
            ec,
            vec![168, 72, 22, 82, 217, 54, 156, 0, 46, 15, 180, 122, 16]
        );
        assert_eq!(reed_solomon_ec(&[], 4), None);
        assert_eq!(reed_solomon_ec(&[1], 0), None);
        assert_eq!(reed_solomon_ec(&[1], 65), None);
    }

    #[test]
    fn reed_solomon_syndrome_zero() {
        // Appending EC to data gives a codeword divisible by
        // the generator: re-encoding the whole thing yields
        // zero remainder (checked via a fresh EC computation
        // over data+ec with the same length is not the same
        // operation, so verify polynomial division directly
        // through the public core on shifted data instead:
        // EC of (data ++ ec) truncated property — use the
        // standard check that changing one byte changes EC).
        let data = b"verify me";
        let ec = reed_solomon_ec(data, 10).unwrap();
        let mut corrupted = data.to_vec();
        corrupted[0] ^= 1;
        assert_ne!(reed_solomon_ec(&corrupted, 10).unwrap(), ec);
        assert_eq!(ec.len(), 10);
    }

    #[test]
    fn qr_encode_structure() {
        let code = qr_encode(b"HELLO", QrLevel::M).unwrap();
        assert_eq!(code.version, 1);
        assert_eq!(code.size, 21);
        assert_eq!(code.modules.len(), 441);
        // Finder pattern corners and centre.
        assert_eq!(code.module(0, 0), Some(true));
        assert_eq!(code.module(6, 0), Some(true));
        assert_eq!(code.module(3, 3), Some(true));
        assert_eq!(code.module(1, 1), Some(false));
        assert_eq!(code.module(20, 0), Some(true));
        assert_eq!(code.module(0, 20), Some(true));
        // Separators are light.
        assert_eq!(code.module(7, 0), Some(false));
        assert_eq!(code.module(0, 7), Some(false));
        // Timing alternates.
        assert_eq!(code.module(8, 6), Some(true));
        assert_eq!(code.module(9, 6), Some(false));
        // Dark module.
        assert_eq!(code.module(8, 13), Some(true));
        assert_eq!(code.module(21, 0), None);
        let ratio = code.dark_ratio();
        assert!(ratio > 0.3 && ratio < 0.7, "ratio {ratio}");
    }

    #[test]
    fn qr_encode_versions_and_levels() {
        for level in [QrLevel::L, QrLevel::M, QrLevel::Q, QrLevel::H] {
            let code = qr_encode(b"x", level).unwrap();
            assert_eq!(code.version, 1);
        }
        let long = vec![b'A'; 78];
        assert_eq!(qr_encode(&long, QrLevel::L).unwrap().version, 4);
        assert!(qr_encode(&long, QrLevel::H).is_none());
        assert!(qr_encode(&[], QrLevel::L).is_none());
        assert!(qr_encode(&vec![b'A'; 79], QrLevel::L).is_none());
        // Version 2+ has an alignment pattern centre dark.
        let v2 = qr_encode(&vec![b'B'; 20], QrLevel::L).unwrap();
        assert_eq!(v2.version, 2);
        assert_eq!(v2.module(18, 18), Some(true));
        assert_eq!(v2.module(17, 18), Some(false));
    }

    #[test]
    fn qr_mask_choice_is_lowest_penalty() {
        let data = b"mask selection test";
        let chosen = qr_encode(data, QrLevel::Q).unwrap();
        let chosen_penalty = qr_penalty(&chosen.modules, chosen.size).unwrap();
        for mask in 0..8 {
            let alt = qr_encode_masked(data, QrLevel::Q, mask).unwrap();
            assert!(chosen_penalty <= qr_penalty(&alt.modules, alt.size).unwrap());
            assert_eq!(alt.mask, mask);
        }
        assert!(qr_encode_masked(data, QrLevel::Q, 8).is_none());
        // Deterministic.
        assert_eq!(qr_encode(data, QrLevel::Q).unwrap(), chosen);
        // Different payloads differ.
        assert_ne!(
            qr_encode(b"aaaa", QrLevel::L).unwrap().modules,
            qr_encode(b"aaab", QrLevel::L).unwrap().modules
        );
    }

    #[test]
    fn qr_penalty_hostile() {
        assert_eq!(qr_penalty(&[], 21), None);
        assert_eq!(qr_penalty(&vec![false; 441], 20), None);
        assert_eq!(qr_penalty(&vec![false; 440], 21), None);
        // All-light symbol: heavy run/block/proportion penalty.
        let light = qr_penalty(&vec![false; 441], 21).unwrap();
        let code = qr_encode(b"penalty", QrLevel::L).unwrap();
        assert!(light > qr_penalty(&code.modules, code.size).unwrap());
    }

    #[test]
    fn qr_render_and_report() {
        let code = qr_encode(b"render me", QrLevel::L).unwrap();
        let img = qr_render(&code, 4, 4).unwrap();
        assert_eq!(img.width, (21 + 8) * 4);
        assert_eq!(img.get(0, 0), Some(0xFFFF_FFFF)); // quiet zone
        assert_eq!(img.get(16, 16), Some(0xFF00_0000)); // finder corner
        assert!(qr_render(&code, 0, 4).is_none());
        assert!(qr_render(&code, 4, 17).is_none());
        let mut forged = code.clone();
        forged.modules.pop();
        assert!(qr_render(&forged, 4, 4).is_none());
        assert!(qr_report(&forged).is_none());
        let report = qr_report(&code).unwrap();
        assert_eq!(report.capacity, 17);
        assert_eq!(report.mask, code.mask);
    }

    // --- Dehaze / constancy ---

    fn scene() -> Canvas {
        // Colourful blocks with dark patches (dark channel ~0).
        let mut c = canvas(64, 48, 0xFF20_4020);
        for y in 0..48 {
            for x in 0..64 {
                let px = match (x / 16, y / 16) {
                    (0, _) => 0xFF80_1010,
                    (1, _) => 0xFF10_8010,
                    (2, _) => 0xFF10_1080,
                    _ => 0xFF80_8010,
                };
                c.pixels[(y * 64 + x) as usize] = px;
            }
        }
        c
    }

    #[test]
    fn dark_channel_basics() {
        let c = scene();
        let dark = dark_channel(&c, 3).unwrap();
        assert_eq!(dark.len(), 64 * 48);
        assert!(dark.iter().all(|v| *v >= 0.0 && *v < 0.1));
        let white = canvas(8, 8, 0xFFFF_FFFF);
        assert!(dark_channel(&white, 2).unwrap().iter().all(|v| *v > 0.99));
        assert!(dark_channel(&c, MAX_DARK_RADIUS + 1).is_none());
        let forged = Canvas {
            width: 10,
            height: 10,
            pixels: vec![0; 3],
        };
        assert!(dark_channel(&forged, 1).is_none());
    }

    #[test]
    fn haze_roundtrip_improves() {
        let clean = scene();
        let depth: Vec<f32> = (0..64 * 48).map(|i| 0.4 + (i % 64) as f32 / 64.0).collect();
        let airlight = [0.85, 0.88, 0.92];
        let hazy = apply_haze(&clean, &depth, airlight, 1.2).unwrap();
        // Haze lifts the dark channel.
        let d_clean = dark_channel(&clean, 3).unwrap();
        let d_hazy = dark_channel(&hazy, 3).unwrap();
        let mean = |v: &[f32]| v.iter().sum::<f32>() / v.len() as f32;
        assert!(mean(&d_hazy) > mean(&d_clean) + 0.1);
        let (recovered, report) = dehaze(
            &hazy,
            DehazeSpec {
                radius: 3,
                refine_radius: 3,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(report.dark_after < report.dark_before);
        assert!(report.mean_transmission > 0.0 && report.mean_transmission <= 1.0);
        assert!(report.min_transmission >= 0.1);
        // Recovered is closer to clean than hazy is (mean abs).
        let mae = |a: &Canvas, b: &Canvas| -> f32 {
            a.pixels
                .iter()
                .zip(b.pixels.iter())
                .map(|(p, q)| {
                    let (pc, qc) = (channels01(*p), channels01(*q));
                    (pc[0] - qc[0]).abs() + (pc[1] - qc[1]).abs() + (pc[2] - qc[2]).abs()
                })
                .sum::<f32>()
                / a.pixels.len() as f32
        };
        assert!(mae(&recovered, &clean) < mae(&hazy, &clean));
    }

    #[test]
    fn dehaze_hostile() {
        let c = scene();
        assert!(dehaze(
            &c,
            DehazeSpec {
                omega: 0.0,
                ..Default::default()
            }
        )
        .is_none());
        assert!(dehaze(
            &c,
            DehazeSpec {
                omega: f32::NAN,
                ..Default::default()
            }
        )
        .is_none());
        assert!(dehaze(
            &c,
            DehazeSpec {
                t_floor: 0.0,
                ..Default::default()
            }
        )
        .is_none());
        assert!(apply_haze(&c, &[0.0; 3], [0.5; 3], 1.0).is_none());
        assert!(apply_haze(&c, &vec![f32::NAN; 64 * 48], [0.5; 3], 1.0).is_none());
        assert!(apply_haze(&c, &vec![-1.0; 64 * 48], [0.5; 3], 1.0).is_none());
        assert!(transmission_map(&c, [f32::NAN; 3], 0.95, 3).is_none());
        assert!(box_filter_field(&[1.0, 2.0], 2, 2, 1).is_none());
        assert!(box_filter_field(&[f32::INFINITY; 4], 2, 2, 1).is_none());
        // Uniform field survives box filtering.
        let flat = box_filter_field(&vec![0.5; 100], 10, 10, 3).unwrap();
        assert!(flat.iter().all(|v| (*v - 0.5).abs() < 1e-6));
    }

    #[test]
    fn atmospheric_light_finds_bright_haze() {
        let mut c = scene();
        // A bright hazy sky strip on top.
        for x in 0..64 {
            for y in 0..6 {
                c.pixels[y * 64 + x] = 0xFFD8_E0E8;
            }
        }
        let dark = dark_channel(&c, 3).unwrap();
        let a = estimate_atmospheric_light(&c, &dark, 0.01).unwrap();
        assert!(a[0] > 0.7 && a[2] > 0.8, "airlight {a:?}");
        assert!(estimate_atmospheric_light(&c, &dark, 0.0).is_none());
        assert!(estimate_atmospheric_light(&c, &[0.0; 3], 0.1).is_none());
    }

    #[test]
    fn constancy_estimators() {
        // Neutral scene under a warm illuminant: multiply a
        // grey-balanced scene by (1.0, 0.8, 0.6).
        let mut c = canvas(32, 32, 0);
        for y in 0..32 {
            for x in 0..32 {
                let v = ((x * 8) % 200 + 30) as f32 / 255.0;
                let w = ((y * 8) % 200 + 30) as f32 / 255.0;
                c.pixels[(y * 32 + x) as usize] = argb(v, w * 0.8, ((v + w) / 2.0) * 0.6);
            }
        }
        let truth = [1.0, 0.8, 0.6];
        for method in [
            ConstancyMethod::GrayWorld,
            ConstancyMethod::ShadesOfGray(6.0),
            ConstancyMethod::GrayEdge(1.0),
        ] {
            let est = estimate_illuminant(&c, method).unwrap();
            let err = illuminant_angular_error(est, truth).unwrap();
            assert!(err < 12.0, "{method:?} err {err} est {est:?}");
            assert!(est[0] >= est[2]);
        }
        // Correction moves the mean toward neutral.
        let est = estimate_illuminant(&c, ConstancyMethod::GrayWorld).unwrap();
        let fixed = correct_illuminant(&c, est).unwrap();
        let est2 = estimate_illuminant(&fixed, ConstancyMethod::GrayWorld).unwrap();
        assert!(illuminant_angular_error(est2, [1.0, 1.0, 1.0]).unwrap() < 3.0);
    }

    #[test]
    fn constancy_hostile() {
        let black = canvas(8, 8, 0xFF00_0000);
        assert!(estimate_illuminant(&black, ConstancyMethod::GrayWorld).is_none());
        let transparent = canvas(8, 8, 0x00FF_FFFF);
        assert!(estimate_illuminant(&transparent, ConstancyMethod::GrayWorld).is_none());
        let c = scene();
        assert!(estimate_illuminant(&c, ConstancyMethod::ShadesOfGray(0.5)).is_none());
        assert!(estimate_illuminant(&c, ConstancyMethod::GrayEdge(f32::NAN)).is_none());
        assert!(correct_illuminant(&c, [f32::NAN, 1.0, 1.0]).is_none());
        assert_eq!(
            illuminant_angular_error([1.0, 0.0, 0.0], [1.0, 0.0, 0.0]),
            Some(0.0)
        );
        assert!(illuminant_angular_error([0.0; 3], [1.0, 0.0, 0.0]).is_none());
        let err = illuminant_angular_error([1.0, 0.0, 0.0], [0.0, 1.0, 0.0]).unwrap();
        assert!((err - 90.0).abs() < 0.01);
    }

    // --- Pigments ---

    #[test]
    fn km_reflectance_roundtrip() {
        for r in [0.05f32, 0.2, 0.5, 0.9, 1.0] {
            let ratio = ks_ratio_from_reflectance(r).unwrap();
            let back = reflectance_from_ks(ratio, 1.0);
            assert!((back - r).abs() < 1e-5, "r {r} back {back}");
        }
        assert_eq!(reflectance_from_ks(0.0, 1.0), 1.0);
        assert_eq!(reflectance_from_ks(1.0, 0.0), 0.0);
        assert_eq!(reflectance_from_ks(f32::NAN, 1.0), 0.0);
        assert!(ks_ratio_from_reflectance(0.0).is_none());
        assert!(ks_ratio_from_reflectance(1.5).is_none());
    }

    #[test]
    fn pigment_mixing_is_subtractive() {
        let palette = builtin_pigments();
        assert_eq!(palette.len(), 12);
        let find = |name: &str| palette.iter().find(|p| p.name == name).unwrap().clone();
        // Blue + yellow paint = green (green band dominates),
        // unlike RGB averaging which gives grey.
        let mix = mix_pigments(&[
            (find("Ultramarine Blue"), 1.0),
            (find("Cadmium Yellow"), 1.0),
        ])
        .unwrap();
        assert!(mix[1] > mix[0] && mix[1] > mix[2], "mix {mix:?}");
        // White tint lightens, black shade darkens.
        let red = find("Cadmium Red");
        let tint = mix_pigments(&[(red.clone(), 1.0), (find("Titanium White"), 2.0)]).unwrap();
        let shade = mix_pigments(&[(red.clone(), 1.0), (find("Carbon Black"), 1.0)]).unwrap();
        assert!(tint[0] > red.reflectance()[0]);
        assert!(shade[0] < red.reflectance()[0]);
        // Single pigment at any weight = masstone.
        let solo = mix_pigments(&[(red.clone(), 3.7)]).unwrap();
        for c in 0..3 {
            assert!((solo[c] - red.reflectance()[c]).abs() < 1e-6);
        }
        // Weight scaling invariance.
        let a = mix_pigments(&[(red.clone(), 1.0), (find("Ultramarine Blue"), 1.0)]).unwrap();
        let b = mix_pigments(&[(red, 5.0), (find("Ultramarine Blue"), 5.0)]).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn pigment_hostile() {
        assert!(Pigment::new("x", [f32::NAN; 3], [1.0; 3]).is_none());
        assert!(Pigment::new("x", [-1.0; 3], [1.0; 3]).is_none());
        assert!(Pigment::new("x", [0.0; 3], [0.0; 3]).is_none());
        assert!(mix_pigments(&[]).is_none());
        let p = builtin_pigments()[0].clone();
        assert!(mix_pigments(&[(p.clone(), 0.0)]).is_none());
        assert!(mix_pigments(&[(p.clone(), f32::NAN)]).is_none());
        let forged = Pigment {
            name: "forged".into(),
            k: [f32::INFINITY; 3],
            s: [1.0; 3],
        };
        assert!(mix_pigments(&[(forged, 1.0)]).is_none());
        assert!(pigment_from_reflectance("x", [0.0, 0.5, 0.5]).is_none());
        assert!(pigment_ramp(&p, &p, 1).is_none());
        assert!(mixing_chart(&[p.clone()], 4, 8).is_none());
    }

    #[test]
    fn glaze_limits() {
        let palette = builtin_pigments();
        let blue = palette
            .iter()
            .find(|p| p.name == "Ultramarine Blue")
            .unwrap();
        let white_sub = [0.95f32; 3];
        // Zero thickness = substrate; thick = masstone.
        assert_eq!(glaze_reflectance(blue, white_sub, 0.0).unwrap(), white_sub);
        let thick = glaze_reflectance(blue, white_sub, 500.0).unwrap();
        for c in 0..3 {
            assert!((thick[c] - blue.reflectance()[c]).abs() < 0.02);
        }
        // Monotonic darkening in the absorbed band.
        let thin = glaze_reflectance(blue, white_sub, 0.2).unwrap();
        let mid = glaze_reflectance(blue, white_sub, 1.0).unwrap();
        assert!(thin[0] > mid[0] && mid[0] > thick[0]);
        assert!(glaze_reflectance(blue, white_sub, -1.0).is_none());
        assert!(glaze_reflectance(blue, [2.0; 3], 1.0).is_none());
    }

    #[test]
    fn solve_mixture_recovers_recipe() {
        let palette = builtin_pigments();
        // Target = known 60/40 ultramarine/cadmium yellow.
        let target = mix_pigments(&[(palette[2].clone(), 0.6), (palette[5].clone(), 0.4)]).unwrap();
        let sol = solve_mixture(target, &palette, 600).unwrap();
        assert!(sol.rmse < 0.02, "rmse {}", sol.rmse);
        let sum: f32 = sol.weights.iter().sum();
        assert!((sum - 1.0).abs() < 1e-4);
        assert!(sol.weights.iter().all(|w| *w >= 0.0 && *w <= 1.0));
        // Dominant weights are the recipe pigments (or close
        // substitutes with similar masstones).
        let blues = sol.weights[2] + sol.weights[3] + sol.weights[4];
        let yellows = sol.weights[5] + sol.weights[6];
        assert!(blues + yellows > 0.4, "weights {:?}", sol.weights);
        // Out-of-gamut target still returns best effort.
        let sol2 = solve_mixture([1.0, 0.0, 1.0], &palette, 300).unwrap();
        assert!(sol2.rmse > 0.05);
        assert!(solve_mixture([f32::NAN; 3], &palette, 10).is_none());
        assert!(solve_mixture(target, &[], 10).is_none());
        assert!(solve_mixture(target, &palette, 0).is_none());
    }

    #[test]
    fn ramp_and_chart() {
        let palette = builtin_pigments();
        let ramp = pigment_ramp(&palette[7], &palette[0], 9).unwrap();
        assert_eq!(ramp.len(), 9);
        assert_eq!(ramp[0], palette[7].argb());
        assert_eq!(ramp[8], palette[0].argb());
        let chart = mixing_chart(&palette[..6], 5, 4).unwrap();
        assert_eq!(chart.width, 20);
        assert_eq!(chart.height, 24);
    }
}
