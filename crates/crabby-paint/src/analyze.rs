//! Image analysis, print planning + batch planning
//! (Paint Leap-7).
//!
//! Existing depth covers histograms/statistics (`canvas`,
//! `imaging`), Sobel edge-detect (destructive, `canvas`)
//! and export-preset sizing (`studio`). Missing:
//!
//! - **Perceptual hashes** ([`average_hash`],
//!   [`difference_hash`], [`perceptual_hash`]): 64-bit
//!   aHash/dHash/pHash (32x32 DCT-II, low-frequency 8x8 vs
//!   median) for duplicate/similar-image detection, plus
//!   [`hamming_distance`] and a similarity verdict.
//! - **Histogram equalisation** ([`equalize_histogram`])
//!   and **CLAHE** ([`clahe`], contrast-limited adaptive
//!   equalisation over tiles with bilinear blending of the
//!   tile mappings) — the tone tools auto-levels is not.
//! - **Canny edge detection** ([`canny_edges`]): Gaussian
//!   smoothing, Sobel gradients, non-maximum suppression,
//!   double threshold + hysteresis — a real edge map, not
//!   the destructive Sobel magnitude filter. Plus
//!   [`laplacian_edges`] and edge-density statistics.
//! - **Print planning** ([`plan_print`]): paper sizes
//!   (A-series, Letter, Legal, Tabloid), orientation,
//!   margins, fit/fill/stretch, effective DPI and a
//!   quality verdict, poster tiling (rows/cols + overlap)
//!   via [`plan_poster`].
//! - **Batch planning** ([`plan_batch`]): validate a list
//!   of resize/convert/rename operations against a set of
//!   input images *before* running anything — output
//!   names from a template, collisions detected, size
//!   estimates, per-item errors instead of a mid-batch
//!   surprise. Planning only; execution is the host's.
//!
//! Hostile-input rules: inconsistent canvases refused,
//! parameters refused, allocations bounded by
//! the canvas caps, no panics, deterministic (no RNG).

use crate::canonical::is_format_control;
use crate::canvas::{Canvas, MAX_CANVAS_DIM};
use crate::imaging::is_consistent_canvas;

/// Most images in one batch plan.
pub const MAX_BATCH_ITEMS: usize = 4096;
/// Longest batch name template.
pub const MAX_TEMPLATE_CHARS: usize = 256;
/// Largest canvas analysis will process (Canny holds
/// several float planes; 8192x8192 would be >1 GB).
pub const MAX_ANALYZE_PIXELS: usize = 16_777_216;
/// Most operations in one batch plan.
pub const MAX_BATCH_OPS: usize = 64;

fn usable(canvas: &Canvas) -> bool {
    is_consistent_canvas(canvas) && canvas.pixels.len() <= MAX_ANALYZE_PIXELS
}

fn luma(px: u32) -> f32 {
    let r = ((px >> 16) & 0xff) as f32;
    let g = ((px >> 8) & 0xff) as f32;
    let b = (px & 0xff) as f32;
    // Composite over white so transparency hashes stably.
    let a = (px >> 24) as f32 / 255.0;
    let mix = |c: f32| c * a + 255.0 * (1.0 - a);
    0.299 * mix(r) + 0.587 * mix(g) + 0.114 * mix(b)
}

/// Box-sample the canvas luma down/up to `w`x`h` cells
/// (area average; exact for integer ratios).
fn luma_grid(canvas: &Canvas, w: usize, h: usize) -> Vec<f32> {
    let (cw, ch) = (canvas.width as usize, canvas.height as usize);
    let mut out = vec![0f32; w * h];
    for gy in 0..h {
        let y0 = gy * ch / h;
        let y1 = ((gy + 1) * ch / h).max(y0 + 1).min(ch);
        for gx in 0..w {
            let x0 = gx * cw / w;
            let x1 = ((gx + 1) * cw / w).max(x0 + 1).min(cw);
            let mut sum = 0f32;
            let mut n = 0u32;
            for y in y0..y1 {
                for x in x0..x1 {
                    sum += luma(canvas.pixels[y * cw + x]);
                    n += 1;
                }
            }
            out[gy * w + gx] = sum / n.max(1) as f32;
        }
    }
    out
}

/// 64-bit average hash: 8x8 luma cells vs their mean.
pub fn average_hash(canvas: &Canvas) -> Option<u64> {
    if !usable(canvas) {
        return None;
    }
    let grid = luma_grid(canvas, 8, 8);
    let mean = grid.iter().sum::<f32>() / 64.0;
    let mut hash = 0u64;
    for (i, &v) in grid.iter().enumerate() {
        if v >= mean {
            hash |= 1u64 << i;
        }
    }
    Some(hash)
}

/// 64-bit difference hash: horizontal gradients of a 9x8
/// luma grid (robust to brightness/contrast shifts).
pub fn difference_hash(canvas: &Canvas) -> Option<u64> {
    if !usable(canvas) {
        return None;
    }
    let grid = luma_grid(canvas, 9, 8);
    let mut hash = 0u64;
    let mut bit = 0;
    for y in 0..8 {
        for x in 0..8 {
            if grid[y * 9 + x] > grid[y * 9 + x + 1] {
                hash |= 1u64 << bit;
            }
            bit += 1;
        }
    }
    Some(hash)
}

/// 64-bit perceptual hash: 32x32 luma, DCT-II, top-left
/// 8x8 low frequencies (DC excluded from the median, as
/// usual) thresholded at their median.
pub fn perceptual_hash(canvas: &Canvas) -> Option<u64> {
    if !usable(canvas) {
        return None;
    }
    let grid = luma_grid(canvas, 32, 32);
    // Separable DCT-II, only the 8x8 low-frequency block.
    let mut rows = vec![0f32; 32 * 8];
    for y in 0..32 {
        for u in 0..8 {
            let mut sum = 0f32;
            for x in 0..32 {
                sum += grid[y * 32 + x]
                    * ((2 * x + 1) as f32 * u as f32 * std::f32::consts::PI / 64.0).cos();
            }
            rows[y * 8 + u] = sum;
        }
    }
    let mut block = [0f32; 64];
    for v in 0..8 {
        for u in 0..8 {
            let mut sum = 0f32;
            for y in 0..32 {
                sum += rows[y * 8 + u]
                    * ((2 * y + 1) as f32 * v as f32 * std::f32::consts::PI / 64.0).cos();
            }
            block[v * 8 + u] = sum;
        }
    }
    let mut sorted: Vec<f32> = block[1..].to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let median = sorted[sorted.len() / 2];
    let mut hash = 0u64;
    for (i, &v) in block.iter().enumerate() {
        if v > median {
            hash |= 1u64 << i;
        }
    }
    Some(hash)
}

pub fn hamming_distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Similarity {
    /// Hamming distance 0.
    Identical,
    /// <= 5 bits: near-duplicate (re-encode/resize).
    NearDuplicate,
    /// <= 10 bits: probably the same image, edited.
    Similar,
    /// > 10 bits: different images.
    Different,
}

pub fn hash_similarity(a: u64, b: u64) -> Similarity {
    match hamming_distance(a, b) {
        0 => Similarity::Identical,
        1..=5 => Similarity::NearDuplicate,
        6..=10 => Similarity::Similar,
        _ => Similarity::Different,
    }
}

// ------------------------------------------------------- equalisation

/// Global histogram equalisation on luma, applied as a
/// per-channel scale so hue is preserved (grey in = grey
/// out). Alpha untouched. Flat images are returned as-is.
pub fn equalize_histogram(canvas: &Canvas) -> Option<Canvas> {
    if !usable(canvas) {
        return None;
    }
    let mut hist = [0u64; 256];
    for &px in &canvas.pixels {
        if px >> 24 != 0 {
            hist[luma(px).round().clamp(0.0, 255.0) as usize] += 1;
        }
    }
    let total: u64 = hist.iter().sum();
    // Early returns canonicalise alpha-0 like the main
    // path: cloning verbatim preserved invisible stored
    // RGB into exports/filters (proof round 11).
    let canonical_clone = |canvas: &Canvas| Canvas {
        width: canvas.width,
        height: canvas.height,
        pixels: canvas
            .pixels
            .iter()
            .map(|&px| if px >> 24 == 0 { 0 } else { px })
            .collect(),
    };
    if total == 0 {
        return Some(canonical_clone(canvas));
    }
    let cdf_min = hist.iter().find(|&&c| c > 0).copied().unwrap_or(0);
    if cdf_min == total {
        return Some(canonical_clone(canvas)); // single luma value
    }
    let mut lut = [0u8; 256];
    let mut cdf = 0u64;
    for (i, slot) in lut.iter_mut().enumerate() {
        cdf += hist[i];
        let v = (cdf.saturating_sub(cdf_min)) as f64 / (total - cdf_min) as f64 * 255.0;
        *slot = v.round().clamp(0.0, 255.0) as u8;
    }
    Some(map_luma_lut(canvas, &lut))
}

fn map_luma_lut(canvas: &Canvas, lut: &[u8; 256]) -> Canvas {
    let pixels = canvas
        .pixels
        .iter()
        .map(|&px| {
            if px >> 24 == 0 {
                return 0; // canonical transparent
            }
            let old = luma(px);
            let new = lut[old.round().clamp(0.0, 255.0) as usize] as f32;
            scale_color(px, old, new)
        })
        .collect();
    Canvas {
        width: canvas.width,
        height: canvas.height,
        pixels,
    }
}

fn scale_color(px: u32, old_luma: f32, new_luma: f32) -> u32 {
    let alpha = px & 0xff00_0000;
    if old_luma < 0.5 {
        let v = new_luma.round().clamp(0.0, 255.0) as u32;
        return alpha | (v << 16) | (v << 8) | v;
    }
    let scale = new_luma / old_luma;
    let chan = |shift: u32| {
        ((((px >> shift) & 0xff) as f32 * scale)
            .round()
            .clamp(0.0, 255.0) as u32)
            << shift
    };
    alpha | chan(16) | chan(8) | chan(0)
}

/// CLAHE: contrast-limited adaptive histogram equalisation.
/// `tiles` is the grid edge (`1..=32`, no more than the
/// image size), `clip_limit` caps each tile histogram bin
/// at that multiple of the average bin count (`1..=64`)
/// with excess redistributed evenly. Out-of-range
/// parameters are refused, not clamped/defaulted
/// (proof20). Tile mappings are bilinearly blended.
pub fn clahe(canvas: &Canvas, tiles: u32, clip_limit: f32) -> Option<Canvas> {
    if !usable(canvas)
        || !(1..=32).contains(&tiles)
        || tiles > canvas.width
        || tiles > canvas.height
        || !(1.0..=64.0).contains(&clip_limit)
    {
        return None;
    }
    let tiles = tiles as usize;
    let clip = clip_limit;
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    // Per-tile LUTs.
    let mut luts: Vec<[u8; 256]> = Vec::with_capacity(tiles * tiles);
    for ty in 0..tiles {
        for tx in 0..tiles {
            let x0 = tx * w / tiles;
            let x1 = ((tx + 1) * w / tiles).max(x0 + 1);
            let y0 = ty * h / tiles;
            let y1 = ((ty + 1) * h / tiles).max(y0 + 1);
            let mut hist = [0f32; 256];
            let mut n = 0f32;
            for y in y0..y1 {
                for x in x0..x1 {
                    let px = canvas.pixels[y * w + x];
                    if px >> 24 != 0 {
                        hist[luma(px).round().clamp(0.0, 255.0) as usize] += 1.0;
                        n += 1.0;
                    }
                }
            }
            if n == 0.0 {
                luts.push(std::array::from_fn(|i| i as u8));
                continue;
            }
            let cap = (clip * n / 256.0).max(1.0);
            let mut excess = 0f32;
            for bin in hist.iter_mut() {
                if *bin > cap {
                    excess += *bin - cap;
                    *bin = cap;
                }
            }
            let share = excess / 256.0;
            let mut lut = [0u8; 256];
            let mut cdf = 0f32;
            for (i, slot) in lut.iter_mut().enumerate() {
                cdf += hist[i] + share;
                *slot = (cdf / n * 255.0).round().clamp(0.0, 255.0) as u8;
            }
            luts.push(lut);
        }
    }
    // Bilinear blend of neighbouring tile LUT outputs.
    let tile_w = w as f32 / tiles as f32;
    let tile_h = h as f32 / tiles as f32;
    let mut pixels = Vec::with_capacity(canvas.pixels.len());
    for y in 0..h {
        for x in 0..w {
            let px = canvas.pixels[y * w + x];
            if px >> 24 == 0 {
                pixels.push(0);
                continue;
            }
            let old = luma(px);
            let bin = old.round().clamp(0.0, 255.0) as usize;
            // Position in tile-centre coordinates.
            let fx = ((x as f32 + 0.5) / tile_w - 0.5).clamp(0.0, (tiles - 1) as f32);
            let fy = ((y as f32 + 0.5) / tile_h - 0.5).clamp(0.0, (tiles - 1) as f32);
            let (tx0, ty0) = (fx.floor() as usize, fy.floor() as usize);
            let (tx1, ty1) = ((tx0 + 1).min(tiles - 1), (ty0 + 1).min(tiles - 1));
            let (ax, ay) = (fx - tx0 as f32, fy - ty0 as f32);
            let sample = |tx: usize, ty: usize| luts[ty * tiles + tx][bin] as f32;
            let top = sample(tx0, ty0) * (1.0 - ax) + sample(tx1, ty0) * ax;
            let bottom = sample(tx0, ty1) * (1.0 - ax) + sample(tx1, ty1) * ax;
            let new = top * (1.0 - ay) + bottom * ay;
            pixels.push(scale_color(px, old, new));
        }
    }
    Canvas::from_pixels(canvas.width, canvas.height, pixels)
}

// ------------------------------------------------------------ edges

#[derive(Clone, Debug, PartialEq)]
pub struct EdgeMap {
    pub width: u32,
    pub height: u32,
    /// Row-major edge flags.
    pub edges: Vec<bool>,
    pub edge_count: usize,
    /// edge_count / total pixels.
    pub density: f32,
}

impl EdgeMap {
    /// Render as a black-on-white canvas (or inverted).
    pub fn to_canvas(&self, invert: bool) -> Option<Canvas> {
        // Hand-built maps may disagree with their geometry
        // or their own count/density; never hand back an
        // inconsistent canvas as success (proof20).
        let count = self.edges.iter().filter(|&&e| e).count();
        let total = self.width as u64 * self.height as u64;
        if self.width == 0
            || self.height == 0
            || self.width > MAX_CANVAS_DIM
            || self.height > MAX_CANVAS_DIM
            || self.edges.len() > MAX_ANALYZE_PIXELS
            || self.edges.len() as u64 != total
            || self.edge_count != count
            || !self.density.is_finite()
            || (self.density - count as f32 / total as f32).abs() > 1e-6
        {
            return None;
        }
        let pixels = self
            .edges
            .iter()
            .map(|&e| {
                if e != invert {
                    0xff00_0000
                } else {
                    0xffff_ffff
                }
            })
            .collect();
        Canvas::from_pixels(self.width, self.height, pixels)
    }
}

/// Canny edge detection. Thresholds are gradient magnitudes
/// in Sobel units (a hard black/white step gives ~1020);
/// `low <= high`, both in `0..=2040`, else refused
/// (proof20). Images smaller than 3x3 yield an empty map.
pub fn canny_edges(canvas: &Canvas, low: f32, high: f32) -> Option<EdgeMap> {
    if !usable(canvas)
        || !(0.0..=2040.0).contains(&low)
        || !(0.0..=2040.0).contains(&high)
        || low > high
    {
        return None;
    }
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let mut edges = vec![false; w * h];
    if w < 3 || h < 3 {
        return Some(EdgeMap {
            width: canvas.width,
            height: canvas.height,
            edges,
            edge_count: 0,
            density: 0.0,
        });
    }
    // Luma plane + 3x3 Gaussian-ish blur [1 2 1]^2 / 16.
    let raw: Vec<f32> = canvas.pixels.iter().map(|&px| luma(px)).collect();
    let mut blur = vec![0f32; w * h];
    for y in 0..h {
        for x in 0..w {
            let mut sum = 0f32;
            for dy in -1i32..=1 {
                for dx in -1i32..=1 {
                    let sx = (x as i32 + dx).clamp(0, w as i32 - 1) as usize;
                    let sy = (y as i32 + dy).clamp(0, h as i32 - 1) as usize;
                    let weight = match (dx.abs(), dy.abs()) {
                        (0, 0) => 4.0,
                        (1, 1) => 1.0,
                        _ => 2.0,
                    };
                    sum += raw[sy * w + sx] * weight;
                }
            }
            blur[y * w + x] = sum / 16.0;
        }
    }
    // Sobel gradients.
    let mut mag = vec![0f32; w * h];
    let mut dir = vec![0u8; w * h]; // 0=E-W, 1=NE-SW, 2=N-S, 3=NW-SE
    for y in 1..h - 1 {
        for x in 1..w - 1 {
            let p =
                |dx: i32, dy: i32| blur[(y as i32 + dy) as usize * w + (x as i32 + dx) as usize];
            let gx = (p(1, -1) + 2.0 * p(1, 0) + p(1, 1)) - (p(-1, -1) + 2.0 * p(-1, 0) + p(-1, 1));
            let gy = (p(-1, 1) + 2.0 * p(0, 1) + p(1, 1)) - (p(-1, -1) + 2.0 * p(0, -1) + p(1, -1));
            let idx = y * w + x;
            mag[idx] = (gx * gx + gy * gy).sqrt();
            let angle = gy.atan2(gx).to_degrees().rem_euclid(180.0);
            dir[idx] = if !(22.5..157.5).contains(&angle) {
                0
            } else if angle < 67.5 {
                3
            } else if angle < 112.5 {
                2
            } else {
                1
            };
        }
    }
    // Non-maximum suppression.
    let mut thin = vec![0f32; w * h];
    for y in 1..h - 1 {
        for x in 1..w - 1 {
            let idx = y * w + x;
            let (dx, dy): (i32, i32) = match dir[idx] {
                0 => (1, 0),
                1 => (1, -1),
                2 => (0, 1),
                _ => (1, 1),
            };
            let a = mag[(y as i32 + dy) as usize * w + (x as i32 + dx) as usize];
            let b = mag[(y as i32 - dy) as usize * w + (x as i32 - dx) as usize];
            if mag[idx] >= a && mag[idx] >= b {
                thin[idx] = mag[idx];
            }
        }
    }
    // Double threshold + hysteresis (flood from strong).
    let mut state = vec![0u8; w * h]; // 1=weak, 2=edge
    let mut stack: Vec<usize> = Vec::new();
    for (i, &m) in thin.iter().enumerate() {
        if m >= high && m > 0.0 {
            state[i] = 2;
            stack.push(i);
        } else if m >= low && m > 0.0 {
            state[i] = 1;
        }
    }
    while let Some(idx) = stack.pop() {
        let (x, y) = (idx % w, idx / w);
        for dy in -1i32..=1 {
            for dx in -1i32..=1 {
                let (nx, ny) = (x as i32 + dx, y as i32 + dy);
                if nx < 0 || ny < 0 || nx >= w as i32 || ny >= h as i32 {
                    continue;
                }
                let nidx = ny as usize * w + nx as usize;
                if state[nidx] == 1 {
                    state[nidx] = 2;
                    stack.push(nidx);
                }
            }
        }
    }
    let mut edge_count = 0usize;
    for (i, &s) in state.iter().enumerate() {
        if s == 2 {
            edges[i] = true;
            edge_count += 1;
        }
    }
    Some(EdgeMap {
        width: canvas.width,
        height: canvas.height,
        edges,
        edge_count,
        density: edge_count as f32 / (w * h) as f32,
    })
}

/// Laplacian zero-crossing-ish edges: |4-neighbour Laplacian|
/// above `threshold` (`0..=1020`, else refused, proof20).
pub fn laplacian_edges(canvas: &Canvas, threshold: f32) -> Option<EdgeMap> {
    if !usable(canvas) || !(0.0..=1020.0).contains(&threshold) {
        return None;
    }
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let raw: Vec<f32> = canvas.pixels.iter().map(|&px| luma(px)).collect();
    let mut edges = vec![false; w * h];
    let mut edge_count = 0usize;
    if w >= 3 && h >= 3 {
        for y in 1..h - 1 {
            for x in 1..w - 1 {
                let idx = y * w + x;
                let lap =
                    4.0 * raw[idx] - raw[idx - 1] - raw[idx + 1] - raw[idx - w] - raw[idx + w];
                if lap.abs() >= threshold && threshold > 0.0 {
                    edges[idx] = true;
                    edge_count += 1;
                }
            }
        }
    }
    Some(EdgeMap {
        width: canvas.width,
        height: canvas.height,
        edges,
        edge_count,
        density: if w * h == 0 {
            0.0
        } else {
            edge_count as f32 / (w * h) as f32
        },
    })
}

// ------------------------------------------------------------ print

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaperSize {
    A5,
    A4,
    A3,
    Letter,
    Legal,
    Tabloid,
}

impl PaperSize {
    pub fn label(self) -> &'static str {
        match self {
            PaperSize::A5 => "A5",
            PaperSize::A4 => "A4",
            PaperSize::A3 => "A3",
            PaperSize::Letter => "Letter",
            PaperSize::Legal => "Legal",
            PaperSize::Tabloid => "Tabloid",
        }
    }
    /// (width, height) in millimetres, portrait.
    pub fn mm(self) -> (f32, f32) {
        match self {
            PaperSize::A5 => (148.0, 210.0),
            PaperSize::A4 => (210.0, 297.0),
            PaperSize::A3 => (297.0, 420.0),
            PaperSize::Letter => (215.9, 279.4),
            PaperSize::Legal => (215.9, 355.6),
            PaperSize::Tabloid => (279.4, 431.8),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrintFit {
    /// Whole image inside the printable area (letterbox).
    Fit,
    /// Fill the printable area, cropping overflow.
    Fill,
    /// Stretch to the printable area (distorts).
    Stretch,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PrintPlan {
    pub paper: PaperSize,
    pub landscape: bool,
    /// Printable area after margins, mm.
    pub printable_mm: (f32, f32),
    /// Printed image size, mm.
    pub image_mm: (f32, f32),
    /// Offset of the image within the printable area, mm.
    pub offset_mm: (f32, f32),
    /// Effective resolution at the printed size.
    pub effective_dpi: (f32, f32),
    /// Source pixels cropped away (Fill only), per axis total.
    pub cropped_px: (u32, u32),
    /// >=300 excellent, >=200 good, >=150 fair, else poor.
    pub quality: &'static str,
}

/// Plan printing a `width`x`height` image. Margins are mm
/// per side and must leave a positive printable area;
/// out-of-range margins are refused (proof20).
pub fn plan_print(
    width: u32,
    height: u32,
    paper: PaperSize,
    landscape: bool,
    margin_mm: f32,
    fit: PrintFit,
) -> Option<PrintPlan> {
    if width == 0 || height == 0 || width > MAX_CANVAS_DIM || height > MAX_CANVAS_DIM {
        return None;
    }
    let (pw, ph) = paper.mm();
    let (pw, ph) = if landscape { (ph, pw) } else { (pw, ph) };
    if !(0.0..=(pw.min(ph) / 2.0 - 1.0).max(0.0)).contains(&margin_mm) {
        return None;
    }
    let margin = margin_mm;
    let printable = (pw - 2.0 * margin, ph - 2.0 * margin);
    let (iw, ih) = (width as f32, height as f32);
    let (image_mm, cropped_px) = match fit {
        PrintFit::Fit => {
            let scale = (printable.0 / iw).min(printable.1 / ih);
            ((iw * scale, ih * scale), (0, 0))
        }
        PrintFit::Fill => {
            let scale = (printable.0 / iw).max(printable.1 / ih);
            let visible_w = printable.0 / scale;
            let visible_h = printable.1 / scale;
            (
                printable,
                (
                    (iw - visible_w).round().max(0.0) as u32,
                    (ih - visible_h).round().max(0.0) as u32,
                ),
            )
        }
        PrintFit::Stretch => (printable, (0, 0)),
    };
    // Fill crops: effective DPI is visible pixels over
    // printable size (uniform both axes), not full image
    // pixels over the printable box.
    let dpi = if fit == PrintFit::Fill {
        let scale = (printable.0 / iw).max(printable.1 / ih);
        let d = 25.4 / scale;
        (d, d)
    } else {
        (iw / (image_mm.0 / 25.4), ih / (image_mm.1 / 25.4))
    };
    let min_dpi = dpi.0.min(dpi.1);
    let quality = if min_dpi >= 300.0 {
        "excellent"
    } else if min_dpi >= 200.0 {
        "good"
    } else if min_dpi >= 150.0 {
        "fair"
    } else {
        "poor"
    };
    Some(PrintPlan {
        paper,
        landscape,
        printable_mm: printable,
        image_mm,
        offset_mm: (
            (printable.0 - image_mm.0) / 2.0,
            (printable.1 - image_mm.1) / 2.0,
        ),
        effective_dpi: dpi,
        cropped_px,
        quality,
    })
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PosterPlan {
    pub cols: u32,
    pub rows: u32,
    pub sheets: u32,
    /// Source-pixel size of one sheet's slice (before overlap).
    pub slice_px: (u32, u32),
    pub overlap_px: u32,
    pub effective_dpi: f32,
}

/// Plan a poster: image printed at `target_width_mm` wide
/// across sheets of `paper` (portrait), with `overlap_mm`
/// glue overlap between sheets.
pub fn plan_poster(
    width: u32,
    height: u32,
    paper: PaperSize,
    margin_mm: f32,
    target_width_mm: f32,
    overlap_mm: f32,
) -> Option<PosterPlan> {
    if width == 0 || height == 0 || width > MAX_CANVAS_DIM || height > MAX_CANVAS_DIM {
        return None;
    }
    if !target_width_mm.is_finite() || target_width_mm <= 0.0 || target_width_mm > 100_000.0 {
        return None;
    }
    let (pw, ph) = paper.mm();
    if !(0.0..=(pw.min(ph) / 2.0 - 1.0).max(0.0)).contains(&margin_mm) {
        return None;
    }
    let margin = margin_mm;
    let printable = (pw - 2.0 * margin, ph - 2.0 * margin);
    if !(0.0..=printable.0.min(printable.1) / 2.0).contains(&overlap_mm) {
        return None;
    }
    let overlap = overlap_mm;
    let target_height_mm = target_width_mm * height as f32 / width as f32;
    let sheets_for = |target: f32, printable: f32| -> u32 {
        if target <= printable {
            1
        } else {
            1 + ((target - printable) / (printable - overlap)).ceil() as u32
        }
    };
    let cols = sheets_for(target_width_mm, printable.0);
    let rows = sheets_for(target_height_mm, printable.1);
    if cols > 100 || rows > 100 {
        // A clamped plan would claim the target size at
        // the target DPI while covering a fraction of it.
        return None;
    }
    Some(PosterPlan {
        cols,
        rows,
        sheets: cols * rows,
        slice_px: (width.div_ceil(cols), height.div_ceil(rows)),
        overlap_px: (overlap / target_width_mm * width as f32).round() as u32,
        effective_dpi: width as f32 / (target_width_mm / 25.4),
    })
}

// ------------------------------------------------------------ batch

#[derive(Clone, Debug, PartialEq)]
pub struct BatchInput {
    pub name: String,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub enum BatchOp {
    /// Resize to fit within the box, keeping aspect.
    ResizeFit { max_width: u32, max_height: u32 },
    /// Resize to exactly this size (distorts).
    ResizeExact { width: u32, height: u32 },
    /// Scale by a factor (`0.01..=16`; outside is a
    /// per-item error, as is a result past the canvas cap).
    Scale { factor: f32 },
    /// Convert format (extension label, e.g. "png").
    Convert { format: String },
}

#[derive(Clone, Debug, PartialEq)]
pub struct BatchItemPlan {
    pub input_name: String,
    pub output_name: String,
    pub output_width: u32,
    pub output_height: u32,
    /// Rough uncompressed RGBA size estimate.
    pub estimated_bytes: u64,
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct BatchPlan {
    pub items: Vec<BatchItemPlan>,
    pub ok: usize,
    pub failed: usize,
    /// Output names that collide with an earlier item.
    pub collisions: Vec<String>,
    pub total_estimated_bytes: u64,
}

fn sanitize_stem(name: &str) -> String {
    // Strip directory + extension, keep a safe stem.
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let stem = base.rsplit_once('.').map(|(s, _)| s).unwrap_or(base);
    let cleaned: String = stem
        .chars()
        .take(128)
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '-' | '_' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim().to_string();
    if trimmed.is_empty() {
        "image".to_string()
    } else {
        trimmed
    }
}

/// Windows reserved device names: `CON.png` is not a
/// plain file there, whatever the extension.
pub(crate) fn is_reserved_device_name(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (upper.len() == 4
            && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && upper.as_bytes()[3].is_ascii_digit()
            && upper.as_bytes()[3] != b'0')
}

/// Validate + plan a batch. Template placeholders: `{name}`
/// (sanitised stem), `{index}` (1-based), `{index:03}`
/// (zero-padded, width 1..=9), `{w}`/`{h}` (output size),
/// `{ext}` (output extension). Unknown placeholders are a
/// per-item error, not a panic. Ops apply in order; the
/// last Convert wins for the extension.
pub fn plan_batch(inputs: &[BatchInput], ops: &[BatchOp], template: &str) -> BatchPlan {
    // Caps refuse/report, never silently truncate (proof
    // round 10): dropped inputs count as failed, over-cap
    // ops/template are per-item errors. A plan that covers
    // 4096 of 4097 inputs must not read as complete.
    let dropped_inputs = inputs.len().saturating_sub(MAX_BATCH_ITEMS);
    let inputs = &inputs[..inputs.len().min(MAX_BATCH_ITEMS)];
    let ops_over_cap = ops.len() > MAX_BATCH_OPS;
    let ops = &ops[..ops.len().min(MAX_BATCH_OPS)];
    let template_over_cap = template.chars().count() > MAX_TEMPLATE_CHARS;
    let template: String = template.chars().take(MAX_TEMPLATE_CHARS).collect();
    let mut items = Vec::with_capacity(inputs.len());
    let mut seen: Vec<String> = Vec::new();
    let mut collisions = Vec::new();
    let (mut ok, mut failed, mut total) = (0usize, dropped_inputs, 0u64);
    for (index, input) in inputs.iter().enumerate() {
        let mut error: Option<String> = None;
        if ops_over_cap {
            error = Some(format!("more than {MAX_BATCH_OPS} batch ops"));
        } else if template_over_cap {
            error = Some(format!("template exceeds {MAX_TEMPLATE_CHARS} characters"));
        }
        let (mut w, mut h) = (input.width, input.height);
        if w == 0 || h == 0 || w > MAX_CANVAS_DIM || h > MAX_CANVAS_DIM {
            error = Some(format!("input size {w}x{h} is outside the canvas cap"));
        }
        // An extension that is present but invalid (spaces,
        // over-long, trailing dot, format chars) is a
        // per-item error, not a silent relabel to .png
        // (proof round 12); only a name with no extension
        // at all takes the png default. A leading-dot
        // hidden name (".png") has no extension.
        let base = input.name.rsplit(['/', '\\']).next().unwrap_or(&input.name);
        let mut ext = match base.rsplit_once('.') {
            Some((stem, e)) if !stem.is_empty() => {
                let lower = e.to_ascii_lowercase();
                if e.is_empty() || e.len() > 8 || !e.chars().all(|c| c.is_ascii_alphanumeric()) {
                    if error.is_none() {
                        error = Some(format!("bad input extension in {:?}", input.name));
                    }
                    "png".to_string()
                } else {
                    lower
                }
            }
            _ => "png".to_string(),
        };
        for op in ops {
            if error.is_some() {
                break;
            }
            match op {
                BatchOp::ResizeFit {
                    max_width,
                    max_height,
                } => {
                    if *max_width == 0
                        || *max_height == 0
                        || *max_width > MAX_CANVAS_DIM
                        || *max_height > MAX_CANVAS_DIM
                    {
                        error = Some("resize-fit box is outside the canvas cap".into());
                        break;
                    }
                    let scale = (*max_width as f32 / w as f32).min(*max_height as f32 / h as f32);
                    if scale < 1.0 {
                        w = ((w as f32 * scale).round() as u32).max(1);
                        h = ((h as f32 * scale).round() as u32).max(1);
                    }
                }
                BatchOp::ResizeExact { width, height } => {
                    if *width == 0
                        || *height == 0
                        || *width > MAX_CANVAS_DIM
                        || *height > MAX_CANVAS_DIM
                    {
                        error = Some(format!(
                            "resize target {width}x{height} is outside the canvas cap"
                        ));
                        break;
                    }
                    w = *width;
                    h = *height;
                }
                BatchOp::Scale { factor } => {
                    if !(0.01..=16.0).contains(factor) {
                        error = Some(format!("scale factor {factor} is outside 0.01..=16"));
                        break;
                    }
                    let nw = (w as f32 * factor).round();
                    let nh = (h as f32 * factor).round();
                    if nw < 1.0
                        || nh < 1.0
                        || nw > MAX_CANVAS_DIM as f32
                        || nh > MAX_CANVAS_DIM as f32
                    {
                        error = Some("scaled size is outside the canvas cap".into());
                        break;
                    }
                    w = nw as u32;
                    h = nh as u32;
                }
                BatchOp::Convert { format } => {
                    // Exact spelling (proof25): optional
                    // single leading dot plus an ASCII
                    // extension. Trimming/stripping repaired
                    // "..png", " png" into a different plan.
                    let bare = format.strip_prefix('.').unwrap_or(format);
                    let f = bare.to_ascii_lowercase();
                    if f.is_empty() || f.len() > 8 || !f.bytes().all(|b| b.is_ascii_alphanumeric())
                    {
                        error = Some(format!("bad output format {format:?}"));
                        break;
                    }
                    ext = f;
                }
            }
        }
        let stem = sanitize_stem(&input.name);
        let output_name = match render_template(&template, &stem, index + 1, w, h, &ext) {
            Ok(name) => name,
            Err(e) => {
                if error.is_none() {
                    error = Some(e);
                }
                format!("{stem}.{ext}")
            }
        };
        // Collisions are filesystem-real: case-insensitive
        // filesystems cannot hold `A.png` and `a.png`, and
        // Windows strips trailing dots/spaces. Reserved
        // device names are not plain files either.
        // Unicode case folding, not ASCII-only: Ä.png and
        // ä.png collide on case-insensitive filesystems
        // too (proof round 12).
        let collision_key = output_name.trim_end_matches(['.', ' ']).to_lowercase();
        let stem = output_name
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end_matches(['.', ' ']);
        if is_reserved_device_name(stem) && error.is_none() {
            error = Some(format!(
                "output name {output_name} is a reserved device name"
            ));
        }
        if seen.contains(&collision_key) {
            collisions.push(output_name.clone());
            if error.is_none() {
                error = Some(format!(
                    "output name {output_name} collides with an earlier item"
                ));
            }
        } else {
            seen.push(collision_key);
        }
        let estimated = w as u64 * h as u64 * 4;
        if error.is_none() {
            ok += 1;
            total = total.saturating_add(estimated);
        } else {
            failed += 1;
        }
        items.push(BatchItemPlan {
            input_name: input.name.clone(),
            output_name,
            output_width: w,
            output_height: h,
            estimated_bytes: estimated,
            error,
        });
    }
    BatchPlan {
        items,
        ok,
        failed,
        collisions,
        total_estimated_bytes: total,
    }
}

fn render_template(
    template: &str,
    stem: &str,
    index: usize,
    w: u32,
    h: u32,
    ext: &str,
) -> Result<String, String> {
    if template.trim().is_empty() {
        return Ok(format!("{stem}.{ext}"));
    }
    let mut out = String::new();
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let Some(close) = rest[open..].find('}') else {
            return Err("template has an unclosed placeholder".into());
        };
        let key = &rest[open + 1..open + close];
        match key {
            "name" => out.push_str(stem),
            "index" => out.push_str(&index.to_string()),
            "w" => out.push_str(&w.to_string()),
            "h" => out.push_str(&h.to_string()),
            "ext" => out.push_str(ext),
            _ => {
                if let Some(pad) = key.strip_prefix("index:0") {
                    // Canonical single digit only (proof25):
                    // {index:003} is not {index:03}.
                    let width: usize = if pad.len() == 1 {
                        pad.parse()
                            .ok()
                            .filter(|&n| (1..=9).contains(&n))
                            .ok_or_else(|| format!("bad template placeholder {{{key}}}"))?
                    } else {
                        return Err(format!("bad template placeholder {{{key}}}"));
                    };
                    out.push_str(&format!("{index:0width$}"));
                } else {
                    return Err(format!("unknown template placeholder {{{key}}}"));
                }
            }
        }
        rest = &rest[open + close + 1..];
    }
    out.push_str(rest);
    // A template without {ext} still gets the extension,
    // unless it already ends with it.
    let suffix = format!(".{ext}");
    if !out.to_ascii_lowercase().ends_with(&suffix) {
        out.push_str(&suffix);
    }
    // No path separators in output names, ever.
    let out = out.replace(['/', '\\'], "_");
    // Template literal text is caller-controlled: control
    // or format characters, a dot/space-only stem, or a
    // name past the 255-byte filesystem limit must be a
    // per-item error, not a planned ok (proof round 12).
    if out.chars().any(|c| c.is_control() || is_format_control(c)) {
        return Err("template output contains control/format characters".into());
    }
    if out.len() > 255 {
        return Err("template output exceeds 255 bytes".into());
    }
    let stem = out.split('.').next().unwrap_or("");
    if stem.trim_matches(['.', ' ']).is_empty() {
        return Err("template output has no file stem".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gradient(w: u32, h: u32) -> Canvas {
        // Coarse 8x8 cell pattern with well-spread values:
        // resizing between multiples of 8 reproduces the
        // same cells exactly, so all three hashes must
        // agree closely (smooth ramps sit on the aHash
        // mean threshold and flip bits when resampled).
        let mut c = Canvas::new(w, h, 0xff00_0000);
        for y in 0..h {
            for x in 0..w {
                let (cx, cy) = (x * 8 / w, y * 8 / h);
                let v = 30 + (cx * 53 + cy * 97 + cx * cy * 29) % 200;
                c.pixels[(y * w + x) as usize] = 0xff00_0000 | (v << 16) | (v << 8) | v;
            }
        }
        c
    }

    #[test]
    fn hashes_identify_duplicates_and_edits() {
        let a = gradient(64, 64);
        let b = gradient(32, 32); // same image, smaller
        for hash in [average_hash, difference_hash, perceptual_hash] {
            let (ha, hb) = (hash(&a).unwrap(), hash(&b).unwrap());
            assert!(
                hamming_distance(ha, hb) <= 5,
                "distance {}",
                hamming_distance(ha, hb)
            );
            assert_eq!(hash_similarity(ha, ha), Similarity::Identical);
        }
        // Inverted gradient is a different image.
        let mut inv = gradient(64, 64);
        inv.invert();
        assert_eq!(
            hash_similarity(perceptual_hash(&a).unwrap(), perceptual_hash(&inv).unwrap()),
            Similarity::Different
        );
        // Brightness shift keeps dHash stable.
        let mut bright = gradient(64, 64);
        // Darken (brightening would clip highlights and
        // legitimately flip some gradient signs).
        bright.adjust_brightness_contrast(-0.05, 1.0);
        assert!(
            hamming_distance(
                difference_hash(&a).unwrap(),
                difference_hash(&bright).unwrap()
            ) <= 5
        );
        let bad = Canvas {
            width: 2,
            height: 2,
            pixels: vec![0],
        };
        assert!(average_hash(&bad).is_none());
    }

    #[test]
    fn equalisation_and_clahe_spread_tones() {
        // Dark, low-contrast image: luma in 40..=60.
        let mut c = Canvas::new(32, 32, 0xff28_2828);
        for (i, px) in c.pixels.iter_mut().enumerate() {
            let v = 40 + (i % 21) as u32;
            *px = 0xff00_0000 | (v << 16) | (v << 8) | v;
        }
        let eq = equalize_histogram(&c).unwrap();
        let lumas: Vec<f32> = eq.pixels.iter().map(|&p| luma(p)).collect();
        assert!(lumas.iter().cloned().fold(0f32, f32::max) > 240.0);
        assert!(lumas.iter().cloned().fold(255f32, f32::min) < 15.0);
        let adaptive = clahe(&c, 4, 4.0).unwrap();
        let lumas: Vec<f32> = adaptive.pixels.iter().map(|&p| luma(p)).collect();
        // Clip limit bounds the stretch by design; the
        // range still widens well past the original 40..=60.
        assert!(lumas.iter().cloned().fold(0f32, f32::max) > 110.0);
        // Flat image unchanged; hostile params refused.
        let flat = Canvas::new(8, 8, 0xff40_4040);
        assert_eq!(equalize_histogram(&flat).unwrap().pixels, flat.pixels);
        assert!(clahe(&c, 0, f32::NAN).is_none());
        assert!(clahe(&c, u32::MAX, f32::INFINITY).is_none());
    }

    #[test]
    fn canny_finds_step_edge_not_flat() {
        let mut c = Canvas::new(32, 32, 0xff00_0000);
        for y in 0..32 {
            for x in 16..32 {
                c.pixels[y * 32 + x] = 0xffff_ffff;
            }
        }
        let map = canny_edges(&c, 50.0, 150.0).unwrap();
        assert!(
            map.edge_count >= 28 && map.edge_count <= 70,
            "{}",
            map.edge_count
        );
        // Edges hug the boundary column.
        for y in 0..32 {
            for x in 0..32 {
                if map.edges[y * 32 + x] {
                    assert!((14..=17).contains(&x), "edge at {x},{y}");
                }
            }
        }
        let flat = canny_edges(&Canvas::new(16, 16, 0xff80_8080), 50.0, 150.0).unwrap();
        assert_eq!(flat.edge_count, 0);
        let lap = laplacian_edges(&c, 60.0).unwrap();
        assert!(lap.edge_count > 0);
        // Tiny image: empty map; bad thresholds refused.
        assert_eq!(
            canny_edges(&Canvas::new(2, 2, 0), 50.0, 150.0)
                .unwrap()
                .edge_count,
            0
        );
        assert!(canny_edges(&Canvas::new(2, 2, 0), f32::NAN, f32::NAN).is_none());
    }

    #[test]
    fn print_and_poster_plans() {
        // 2480x3508 (~A4 @300dpi) fits A4 well.
        let plan = plan_print(2480, 3508, PaperSize::A4, false, 10.0, PrintFit::Fit).unwrap();
        assert_eq!(plan.cropped_px, (0, 0));
        assert!(plan.effective_dpi.0 > 250.0);
        assert_eq!(plan.quality, "excellent");
        // Square image Fill on portrait A4: height fills,
        // width crops.
        let fill = plan_print(1000, 1000, PaperSize::A4, false, 10.0, PrintFit::Fill).unwrap();
        assert!(fill.cropped_px.0 > 0 && fill.cropped_px.1 == 0);
        // Tiny image prints poorly.
        let tiny = plan_print(100, 100, PaperSize::A4, false, 10.0, PrintFit::Fit).unwrap();
        assert_eq!(tiny.quality, "poor");
        assert!(plan_print(0, 10, PaperSize::A4, false, 10.0, PrintFit::Fit).is_none());
        // Poster: 800mm wide on A4 portrait needs several cols.
        let poster = plan_poster(4000, 3000, PaperSize::A4, 10.0, 800.0, 10.0).unwrap();
        assert!(poster.cols >= 4 && poster.rows >= 2);
        assert_eq!(poster.sheets, poster.cols * poster.rows);
        assert!(plan_poster(100, 100, PaperSize::A4, 10.0, f32::NAN, 10.0).is_none());
    }

    #[test]
    fn batch_plan_validates_and_names() {
        let inputs = vec![
            BatchInput {
                name: "photos/Cat.PNG".into(),
                width: 4000,
                height: 3000,
            },
            BatchInput {
                name: "dog.jpg".into(),
                width: 800,
                height: 600,
            },
            BatchInput {
                name: "broken.png".into(),
                width: 0,
                height: 10,
            },
        ];
        let ops = [
            BatchOp::ResizeFit {
                max_width: 1024,
                max_height: 1024,
            },
            BatchOp::Convert {
                format: "webp".into(),
            },
        ];
        let plan = plan_batch(&inputs, &ops, "{name}-{index:03}-{w}x{h}");
        assert_eq!(plan.ok, 2);
        assert_eq!(plan.failed, 1);
        assert_eq!(plan.items[0].output_name, "Cat-001-1024x768.webp");
        assert_eq!(plan.items[1].output_name, "dog-002-800x600.webp");
        assert!(plan.items[2].error.is_some());
        // Collisions detected.
        let dup = plan_batch(
            &inputs[..2],
            &[BatchOp::Convert {
                format: "png".into(),
            }],
            "same",
        );
        assert_eq!(dup.collisions.len(), 1);
        assert_eq!(dup.failed, 1);
        // Unknown placeholder is an error, not a panic.
        let bad = plan_batch(&inputs[..1], &[], "{nope}");
        assert!(bad.items[0].error.is_some());
        // Path traversal in names is neutralised.
        let evil = plan_batch(
            &[BatchInput {
                name: "../../etc/passwd".into(),
                width: 10,
                height: 10,
            }],
            &[],
            "{name}",
        );
        assert!(!evil.items[0].output_name.contains('/'));
    }
}
