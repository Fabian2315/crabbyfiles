//! Dense optical flow and motion tools (Paint Leap-13).
//!
//! `register` aligns whole frames by translation and
//! `pro_tools` diffs animation frames, but nothing estimated
//! a per-pixel motion field between two frames. This module
//! adds the classic estimators and the things you do with a
//! flow field once you have one:
//!
//! - **[`lucas_kanade`]**: dense Lucas–Kanade. Spatial and
//!   temporal gradients feed a structure tensor summed over a
//!   window with integral images, then a regularised 2x2
//!   solve per pixel. Aperture-limited pixels (flat or
//!   straight-edge neighbourhoods) fall back toward zero
//!   flow instead of exploding.
//! - **[`horn_schunck`]**: global Horn–Schunck with a
//!   smoothness weight, iterated with the four-neighbour
//!   average — denser and smoother than Lucas–Kanade, at the
//!   cost of blurring motion boundaries.
//! - **[`block_matching`]**: exhaustive block search (the
//!   codec-style motion estimator) returning one motion
//!   vector per block with its mean absolute difference.
//! - **Using a field**: [`warp_by_flow`] resamples a canvas
//!   along a field, [`interpolate_frames`] synthesises an
//!   in-between frame for animation, [`flow_to_canvas`]
//!   renders the standard hue = direction / saturation =
//!   speed colour wheel, [`forward_backward_error`] +
//!   [`occlusion_mask`] flag pixels whose forward and
//!   backward flows disagree (occlusions), and
//!   [`divergence`]/[`curl`] expose expansion and rotation.
//!
//! Hostile-input rules: both frames must be consistent and
//! the same size, pixel and work counts are capped, window /
//! search / iteration parameters are clamped, non-finite
//! parameters are refused or sanitised, and no input panics.

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

/// Most pixels in one flow estimation.
pub const MAX_FLOW_PIXELS: usize = 4_194_304;
/// Largest Lucas–Kanade window radius.
pub const MAX_FLOW_WINDOW: u32 = 16;
/// Most Horn–Schunck iterations.
pub const MAX_FLOW_ITERATIONS: u32 = 2_000;
/// Largest block-matching search radius.
pub const MAX_SEARCH_RADIUS: u32 = 64;
/// Largest block-matching block side.
pub const MAX_BLOCK_SIDE: u32 = 128;
/// Flow components are clamped to this magnitude (pixels).
pub const MAX_FLOW_MAGNITUDE: f32 = 4_096.0;

/// A dense flow field: `u`/`v` are the x/y displacement in
/// pixels for every pixel, row-major.
#[derive(Clone, Debug, PartialEq)]
pub struct FlowField {
    pub width: u32,
    pub height: u32,
    pub u: Vec<f32>,
    pub v: Vec<f32>,
}

/// Summary statistics of a flow field.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FlowStats {
    pub mean_u: f32,
    pub mean_v: f32,
    pub mean_speed: f32,
    pub max_speed: f32,
    /// Fraction of pixels moving faster than 0.5 px.
    pub moving_fraction: f32,
}

/// One block-matching motion vector.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MotionVector {
    /// Block origin in the first frame.
    pub x: u32,
    pub y: u32,
    pub block: u32,
    /// Displacement of the best match in the second frame.
    pub dx: i32,
    pub dy: i32,
    /// Mean absolute luma difference of the best match.
    pub mad: f32,
}

impl FlowField {
    /// A zero field, or `None` for absurd dimensions.
    pub fn zeros(width: u32, height: u32) -> Option<Self> {
        let n = checked_pixels(width, height)?;
        Some(Self {
            width,
            height,
            u: vec![0.0; n],
            v: vec![0.0; n],
        })
    }

    /// Flow at a pixel; `(0, 0)` outside the field or for a
    /// forged entry outside producer range (proof18:
    /// clamping 1e30 to the magnitude cap fabricated a
    /// max-speed vector).
    pub fn at(&self, x: u32, y: u32) -> (f32, f32) {
        if x >= self.width || y >= self.height {
            return (0.0, 0.0);
        }
        let i = y as usize * self.width as usize + x as usize;
        match (self.u.get(i), self.v.get(i)) {
            (Some(&u), Some(&v)) if flow_ok(u) && flow_ok(v) => (u, v),
            _ => (0.0, 0.0),
        }
    }

    /// Whole-field producer invariant: dimensions in cap,
    /// vectors exactly sized, every component finite and
    /// within the magnitude cap.
    fn is_valid(&self) -> bool {
        match checked_pixels(self.width, self.height) {
            Some(n) => {
                self.u.len() == n
                    && self.v.len() == n
                    && self.u.iter().chain(&self.v).all(|&x| flow_ok(x))
            }
            None => false,
        }
    }

    /// Bilinearly sampled flow at fractional coordinates.
    /// Outside the pixel-centre hull the answer is `(0, 0)`,
    /// not edge flow smeared arbitrarily far out (proof18).
    pub fn sample(&self, x: f32, y: f32) -> (f32, f32) {
        if self.width == 0
            || self.height == 0
            || !x.is_finite()
            || !y.is_finite()
            || x < 0.0
            || y < 0.0
            || x > (self.width - 1) as f32
            || y > (self.height - 1) as f32
        {
            return (0.0, 0.0);
        }
        let (x0, y0) = (x.floor() as u32, y.floor() as u32);
        let (x1, y1) = ((x0 + 1).min(self.width - 1), (y0 + 1).min(self.height - 1));
        let (fx, fy) = (x - x0 as f32, y - y0 as f32);
        // A forged corner voids the sample rather than
        // mixing the surviving corners as if complete.
        for (cx, cy) in [(x0, y0), (x1, y0), (x0, y1), (x1, y1)] {
            let i = cy as usize * self.width as usize + cx as usize;
            match (self.u.get(i), self.v.get(i)) {
                (Some(&u), Some(&v)) if flow_ok(u) && flow_ok(v) => {}
                _ => return (0.0, 0.0),
            }
        }
        let (a, b, c, d) = (
            self.at(x0, y0),
            self.at(x1, y0),
            self.at(x0, y1),
            self.at(x1, y1),
        );
        let mix = |p: f32, q: f32, r: f32, s: f32| {
            p * (1.0 - fx) * (1.0 - fy) + q * fx * (1.0 - fy) + r * (1.0 - fx) * fy + s * fx * fy
        };
        (mix(a.0, b.0, c.0, d.0), mix(a.1, b.1, c.1, d.1))
    }

    /// The reversed field (negated vectors). Note this is an
    /// approximation of the true backward flow, not a
    /// re-estimation.
    pub fn negated(&self) -> Self {
        // A forged field negates to a zero field of the
        // declared shape, not to a sanitised/truncated
        // field that still looks estimated (proof18).
        if !self.is_valid() {
            return Self::zeros(self.width, self.height).unwrap_or(Self {
                width: 0,
                height: 0,
                u: Vec::new(),
                v: Vec::new(),
            });
        }
        Self {
            width: self.width,
            height: self.height,
            u: self.u.iter().map(|&x| -x).collect(),
            v: self.v.iter().map(|&x| -x).collect(),
        }
    }

    /// Statistics over the whole field.
    pub fn stats(&self) -> FlowStats {
        // Forged truncated vectors are not whole-field
        // statistics (proof17).
        let n = match checked_pixels(self.width, self.height) {
            Some(n) if self.is_valid() => n,
            _ => 0,
        };
        if n == 0 {
            return FlowStats {
                mean_u: 0.0,
                mean_v: 0.0,
                mean_speed: 0.0,
                max_speed: 0.0,
                moving_fraction: 0.0,
            };
        }
        let (mut su, mut sv, mut ss, mut max, mut moving) =
            (0.0f64, 0.0f64, 0.0f64, 0.0f32, 0usize);
        for i in 0..n {
            let (u, v) = (self.u[i], self.v[i]);
            let speed = u.hypot(v);
            su += u as f64;
            sv += v as f64;
            ss += speed as f64;
            max = max.max(speed);
            if speed > 0.5 {
                moving += 1;
            }
        }
        FlowStats {
            mean_u: (su / n as f64) as f32,
            mean_v: (sv / n as f64) as f32,
            mean_speed: (ss / n as f64) as f32,
            max_speed: max,
            moving_fraction: moving as f32 / n as f32,
        }
    }
}

fn flow_ok(x: f32) -> bool {
    x.is_finite() && x.abs() <= MAX_FLOW_MAGNITUDE
}

fn sanitize(x: f32) -> f32 {
    if x.is_finite() {
        x.clamp(-MAX_FLOW_MAGNITUDE, MAX_FLOW_MAGNITUDE)
    } else {
        0.0
    }
}

fn checked_pixels(width: u32, height: u32) -> Option<usize> {
    let n = (width as u64).checked_mul(height as u64)?;
    if width == 0
        || height == 0
        || width > crate::canvas::MAX_CANVAS_DIM
        || height > crate::canvas::MAX_CANVAS_DIM
        || n > MAX_FLOW_PIXELS as u64
    {
        return None;
    }
    usize::try_from(n).ok()
}

fn pair(a: &Canvas, b: &Canvas) -> Option<(usize, usize, usize)> {
    if !is_consistent_canvas(a) || !is_consistent_canvas(b) {
        return None;
    }
    if a.width != b.width || a.height != b.height {
        return None;
    }
    let n = checked_pixels(a.width, a.height)?;
    Some((a.width as usize, a.height as usize, n))
}

fn luma(canvas: &Canvas) -> Vec<f32> {
    canvas
        .pixels
        .iter()
        .map(|&px| {
            // Alpha-weighted: invisible stored RGB creates no
            // apparent motion.
            let a = ((px >> 24) & 0xff) as f32 / 255.0;
            let r = ((px >> 16) & 0xff) as f32;
            let g = ((px >> 8) & 0xff) as f32;
            let b = (px & 0xff) as f32;
            (0.299 * r + 0.587 * g + 0.114 * b) / 255.0 * a
        })
        .collect()
}

/// Central-difference gradients of a luma field
/// (one-sided at borders), plus temporal derivative.
fn gradients(a: &[f32], b: &[f32], w: usize, h: usize) -> (Vec<f32>, Vec<f32>, Vec<f32>) {
    let n = w * h;
    let (mut ix, mut iy, mut it) = (vec![0.0; n], vec![0.0; n], vec![0.0; n]);
    for y in 0..h {
        for x in 0..w {
            let i = y * w + x;
            let xl = if x == 0 { i } else { i - 1 };
            let xr = if x + 1 >= w { i } else { i + 1 };
            let yu = if y == 0 { i } else { i - w };
            let yd = if y + 1 >= h { i } else { i + w };
            // Average the two frames' spatial gradients: the
            // brightness-constancy equation is centred between
            // frames, which halves the bias on larger motion.
            // One-sided at borders: edge replication inside
            // a central difference halves the derivative.
            let sx = if w <= 1 {
                0.0
            } else if x == 0 || x + 1 >= w {
                0.5
            } else {
                0.25
            };
            let sy = if h <= 1 {
                0.0
            } else if y == 0 || y + 1 >= h {
                0.5
            } else {
                0.25
            };
            ix[i] = sx * ((a[xr] - a[xl]) + (b[xr] - b[xl]));
            iy[i] = sy * ((a[yd] - a[yu]) + (b[yd] - b[yu]));
            it[i] = b[i] - a[i];
        }
    }
    (ix, iy, it)
}

/// Summed-area table with a one-pixel zero border.
fn integral(field: &[f32], w: usize, h: usize) -> Vec<f64> {
    let mut sat = vec![0.0f64; (w + 1) * (h + 1)];
    for y in 0..h {
        let mut row = 0.0f64;
        for x in 0..w {
            row += field[y * w + x] as f64;
            sat[(y + 1) * (w + 1) + x + 1] = sat[y * (w + 1) + x + 1] + row;
        }
    }
    sat
}

fn box_sum(sat: &[f64], w: usize, h: usize, x: usize, y: usize, r: usize) -> f64 {
    let x0 = x.saturating_sub(r);
    let y0 = y.saturating_sub(r);
    let x1 = (x + r + 1).min(w);
    let y1 = (y + r + 1).min(h);
    let s = |xx: usize, yy: usize| sat[yy * (w + 1) + xx];
    s(x1, y1) - s(x0, y1) - s(x1, y0) + s(x0, y0)
}

/// Dense Lucas–Kanade flow from `a` to `b`.
///
/// `window_radius` is the structure-tensor summation radius
/// (at most [`MAX_FLOW_WINDOW`]); larger windows handle
/// larger motion but blur boundaries. `lambda` regularises
/// the 2x2 solve (Tikhonov); pass a small positive value
/// such as `1e-3`. Non-finite `lambda` is refused.
pub fn lucas_kanade(a: &Canvas, b: &Canvas, window_radius: u32, lambda: f32) -> Option<FlowField> {
    if !lambda.is_finite() || lambda < 0.0 || window_radius > MAX_FLOW_WINDOW {
        return None;
    }
    let (w, h, n) = pair(a, b)?;
    let (la, lb) = (luma(a), luma(b));
    let (ix, iy, it) = gradients(&la, &lb, w, h);
    let products: Vec<Vec<f32>> = [
        ix.iter().map(|&x| x * x).collect(),
        ix.iter().zip(&iy).map(|(&x, &y)| x * y).collect(),
        iy.iter().map(|&y| y * y).collect(),
        ix.iter().zip(&it).map(|(&x, &t)| x * t).collect(),
        iy.iter().zip(&it).map(|(&y, &t)| y * t).collect(),
    ]
    .into_iter()
    .collect();
    let sats: Vec<Vec<f64>> = products.iter().map(|p| integral(p, w, h)).collect();
    let r = window_radius as usize;
    let lam = lambda as f64;
    let (mut u, mut v) = (vec![0.0f32; n], vec![0.0f32; n]);
    for y in 0..h {
        for x in 0..w {
            let sxx = box_sum(&sats[0], w, h, x, y, r) + lam;
            let sxy = box_sum(&sats[1], w, h, x, y, r);
            let syy = box_sum(&sats[2], w, h, x, y, r) + lam;
            let sxt = box_sum(&sats[3], w, h, x, y, r);
            let syt = box_sum(&sats[4], w, h, x, y, r);
            let det = sxx * syy - sxy * sxy;
            if det.abs() < 1e-12 {
                continue;
            }
            // [sxx sxy; sxy syy] [u;v] = -[sxt;syt]
            let i = y * w + x;
            u[i] = sanitize(((-sxt * syy + syt * sxy) / det) as f32);
            v[i] = sanitize(((sxt * sxy - syt * sxx) / det) as f32);
        }
    }
    Some(FlowField {
        width: a.width,
        height: a.height,
        u,
        v,
    })
}

/// Horn–Schunck global flow from `a` to `b`.
///
/// `alpha` weights smoothness against the brightness
/// constraint (typical `0.01..=1.0` for luma in `0..=1`);
/// `iterations` is at most [`MAX_FLOW_ITERATIONS`] and
/// the total work is capped. Non-finite `alpha` is refused.
pub fn horn_schunck(a: &Canvas, b: &Canvas, alpha: f32, iterations: u32) -> Option<FlowField> {
    if !alpha.is_finite() || alpha <= 0.0 || iterations == 0 || iterations > MAX_FLOW_ITERATIONS {
        return None;
    }
    let (w, h, n) = pair(a, b)?;
    let iters = iterations as usize;
    if n.checked_mul(iters).map_or(true, |work| work > 268_435_456) {
        return None;
    }
    let (la, lb) = (luma(a), luma(b));
    let (ix, iy, it) = gradients(&la, &lb, w, h);
    let (mut u, mut v) = (vec![0.0f32; n], vec![0.0f32; n]);
    let (mut ub, mut vb) = (vec![0.0f32; n], vec![0.0f32; n]);
    // f64: alpha*alpha over/underflows f32 for extreme
    // finite alpha, laundering NaN updates to zero flow.
    let alpha2 = alpha as f64 * alpha as f64;
    for _ in 0..iters {
        // Four-neighbour average of the current estimate.
        for y in 0..h {
            for x in 0..w {
                let i = y * w + x;
                let l = if x == 0 { i } else { i - 1 };
                let r = if x + 1 >= w { i } else { i + 1 };
                let up = if y == 0 { i } else { i - w };
                let dn = if y + 1 >= h { i } else { i + w };
                ub[i] = 0.25 * (u[l] + u[r] + u[up] + u[dn]);
                vb[i] = 0.25 * (v[l] + v[r] + v[up] + v[dn]);
            }
        }
        for i in 0..n {
            let denom = alpha2 + (ix[i] as f64).powi(2) + (iy[i] as f64).powi(2);
            let p =
                (ix[i] as f64 * ub[i] as f64 + iy[i] as f64 * vb[i] as f64 + it[i] as f64) / denom;
            u[i] = sanitize((ub[i] as f64 - ix[i] as f64 * p) as f32);
            v[i] = sanitize((vb[i] as f64 - iy[i] as f64 * p) as f32);
        }
    }
    Some(FlowField {
        width: a.width,
        height: a.height,
        u,
        v,
    })
}

/// Exhaustive block matching from `a` to `b`: the frame is
/// tiled into `block`-sided squares and each is
/// matched within `search_radius` pixels in `b` by mean
/// absolute luma difference. Ties prefer the smallest
/// displacement, so static regions report `(0, 0)`.
pub fn block_matching(
    a: &Canvas,
    b: &Canvas,
    block: u32,
    search_radius: u32,
) -> Option<Vec<MotionVector>> {
    if block == 0 || block > MAX_BLOCK_SIDE || search_radius > MAX_SEARCH_RADIUS {
        return None;
    }
    let (w, h, _) = pair(a, b)?;
    let block = block as usize;
    let radius = search_radius as i32;
    let blocks_x = w.div_ceil(block);
    let blocks_y = h.div_ceil(block);
    let candidates = (2 * radius as usize + 1).checked_pow(2)?;
    let work = blocks_x
        .checked_mul(blocks_y)?
        .checked_mul(candidates)?
        .checked_mul(block.checked_mul(block)?)?;
    if work > 536_870_912 {
        return None;
    }
    let (la, lb) = (luma(a), luma(b));
    let mut out = Vec::with_capacity(blocks_x * blocks_y);
    for by in 0..blocks_y {
        for bx in 0..blocks_x {
            let (x0, y0) = (bx * block, by * block);
            let bw = block.min(w - x0);
            let bh = block.min(h - y0);
            let mut best = (f32::INFINITY, i32::MAX, 0i32, 0i32);
            for dy in -radius..=radius {
                for dx in -radius..=radius {
                    // Candidates whose block rect leaves the
                    // frame are skipped, not scored with a
                    // fabricated out-of-frame penalty that a
                    // half-missing block can still win with
                    // (proof17). (0, 0) is always in frame.
                    if (x0 as i32 + dx) < 0
                        || (y0 as i32 + dy) < 0
                        || (x0 + bw) as i32 + dx > w as i32
                        || (y0 + bh) as i32 + dy > h as i32
                    {
                        continue;
                    }
                    let mut sad = 0.0f32;
                    for yy in 0..bh {
                        for xx in 0..bw {
                            let sx = (x0 + xx) as i32 + dx;
                            let sy = (y0 + yy) as i32 + dy;
                            let other = (la[(y0 + yy) * w + x0 + xx]
                                - lb[sy as usize * w + sx as usize])
                                .abs();
                            sad += other;
                        }
                    }
                    let mad = sad / (bw * bh) as f32;
                    let dist = dx * dx + dy * dy;
                    if mad < best.0 - 1e-9 || ((mad - best.0).abs() <= 1e-9 && dist < best.1) {
                        best = (mad, dist, dx, dy);
                    }
                }
            }
            out.push(MotionVector {
                x: x0 as u32,
                y: y0 as u32,
                block: block as u32,
                dx: best.2,
                dy: best.3,
                mad: best.0,
            });
        }
    }
    Some(out)
}

/// Box-blur a flow field — the cheap way to tame Lucas–Kanade noise
/// before warping with it.
pub fn smooth_flow(flow: &FlowField, radius: u32, passes: u32) -> Option<FlowField> {
    let (w, h) = (flow.width as usize, flow.height as usize);
    let n = checked_pixels(flow.width, flow.height)?;
    if flow.u.len() != n || flow.v.len() != n || !flow.is_valid() {
        return None;
    }
    if radius > MAX_FLOW_WINDOW || passes == 0 || passes > 16 {
        return None;
    }
    let r = radius as usize;
    let mut cur = flow.clone();
    if r == 0 {
        return Some(cur);
    }
    for _ in 0..passes {
        let sat_u = integral(&cur.u, w, h);
        let sat_v = integral(&cur.v, w, h);
        let (mut u, mut v) = (vec![0.0f32; n], vec![0.0f32; n]);
        for y in 0..h {
            for x in 0..w {
                let count = ((x + r + 1).min(w) - x.saturating_sub(r))
                    * ((y + r + 1).min(h) - y.saturating_sub(r));
                let i = y * w + x;
                u[i] = (box_sum(&sat_u, w, h, x, y, r) / count as f64) as f32;
                v[i] = (box_sum(&sat_v, w, h, x, y, r) / count as f64) as f32;
            }
        }
        cur.u = u;
        cur.v = v;
    }
    Some(cur)
}

/// Bilinear sample; `None` outside the pixel-centre hull
/// extended by half a pixel. Edge-clamping invented
/// opaque content arbitrarily far out of frame (proof17).
fn sample_canvas(canvas: &Canvas, x: f32, y: f32) -> Option<[f32; 4]> {
    let (w, h) = (canvas.width, canvas.height);
    if !x.is_finite()
        || !y.is_finite()
        || x < -0.5
        || y < -0.5
        || x > (w - 1) as f32 + 0.5
        || y > (h - 1) as f32 + 0.5
    {
        return None;
    }
    let x = x.clamp(0.0, (w - 1) as f32);
    let y = y.clamp(0.0, (h - 1) as f32);
    let (x0, y0) = (x.floor() as u32, y.floor() as u32);
    let (x1, y1) = ((x0 + 1).min(w - 1), (y0 + 1).min(h - 1));
    let (fx, fy) = (x - x0 as f32, y - y0 as f32);
    let px = |xx: u32, yy: u32| {
        // Premultiplied RGB: bilinear weights must not pull
        // stored RGB out of transparent pixels into a halo.
        // `pack` unpremultiplies.
        let p = canvas.pixels[yy as usize * w as usize + xx as usize];
        let a = ((p >> 24) & 0xff) as f32;
        let k = a / 255.0;
        [
            a,
            ((p >> 16) & 0xff) as f32 * k,
            ((p >> 8) & 0xff) as f32 * k,
            (p & 0xff) as f32 * k,
        ]
    };
    let (a, b, c, d) = (px(x0, y0), px(x1, y0), px(x0, y1), px(x1, y1));
    let mut out = [0.0f32; 4];
    for k in 0..4 {
        out[k] = a[k] * (1.0 - fx) * (1.0 - fy)
            + b[k] * fx * (1.0 - fy)
            + c[k] * (1.0 - fx) * fy
            + d[k] * fx * fy;
    }
    Some(out)
}

/// Pack premultiplied `[a, r, g, b]` (0..=255 scale) back to
/// straight ARGB, canonicalising alpha 0 to `0`.
fn pack(ch: [f32; 4]) -> u32 {
    let c = |x: f32| -> u32 {
        if x.is_finite() {
            x.round().clamp(0.0, 255.0) as u32
        } else {
            0
        }
    };
    if !(ch[0] > 0.5) {
        return 0;
    }
    let un = 255.0 / ch[0];
    (c(ch[0]) << 24) | (c(ch[1] * un) << 16) | (c(ch[2] * un) << 8) | c(ch[3] * un)
}

/// Resample `canvas` along `flow`: output pixel `(x, y)`
/// samples the source at `(x - scale*u, y - scale*v)`, so a
/// field estimated `a -> b` with `scale = 1` reconstructs
/// approximately `b` from `a`. Bilinear; sources out of
/// frame yield transparent, not smeared edge pixels.
pub fn warp_by_flow(canvas: &Canvas, flow: &FlowField, scale: f32) -> Option<Canvas> {
    if !is_consistent_canvas(canvas) || !(-8.0..=8.0).contains(&scale) {
        return None;
    }
    if canvas.width != flow.width || canvas.height != flow.height {
        return None;
    }
    // A forged field with truncated vectors is corrupt, not
    // zero flow: refuse instead of returning the identity.
    let n = checked_pixels(canvas.width, canvas.height)?;
    if flow.u.len() != n || flow.v.len() != n || !flow.is_valid() {
        return None;
    }
    let mut out = Canvas::new(canvas.width, canvas.height, 0);
    for y in 0..canvas.height {
        for x in 0..canvas.width {
            let (u, v) = flow.at(x, y);
            let ch = sample_canvas(canvas, x as f32 - scale * u, y as f32 - scale * v);
            out.pixels[y as usize * canvas.width as usize + x as usize] = ch.map_or(0, pack);
        }
    }
    Some(out)
}

/// Synthesise the frame at fraction `t` between `a` and
/// `b`, given the `a -> b` flow: each output pixel blends
/// `a` sampled backward along the flow with `b` sampled
/// forward, weighted by `t` in `0..=1`;
/// `t = 0` returns `a`, `t = 1` returns `b` (both up to
/// resampling at the identity).
pub fn interpolate_frames(a: &Canvas, b: &Canvas, flow_ab: &FlowField, t: f32) -> Option<Canvas> {
    if !(0.0..=1.0).contains(&t) {
        return None;
    }
    let (_, _, n) = pair(a, b)?;
    if flow_ab.width != a.width || flow_ab.height != a.height {
        return None;
    }
    if flow_ab.u.len() != n || flow_ab.v.len() != n || !flow_ab.is_valid() {
        return None;
    }
    let mut out = Canvas::new(a.width, a.height, 0);
    for y in 0..a.height {
        for x in 0..a.width {
            let (u, v) = flow_ab.at(x, y);
            let ca = sample_canvas(a, x as f32 - t * u, y as f32 - t * v);
            let cb = sample_canvas(b, x as f32 + (1.0 - t) * u, y as f32 + (1.0 - t) * v);
            // Renormalise over in-frame sources; both out
            // of frame is transparent, not edge smear.
            let wa = if ca.is_some() { 1.0 - t } else { 0.0 };
            let wb = if cb.is_some() { t } else { 0.0 };
            out.pixels[y as usize * a.width as usize + x as usize] = if wa + wb > 0.0 {
                let mut ch = [0.0f32; 4];
                for k in 0..4 {
                    ch[k] =
                        (ca.map_or(0.0, |c| c[k]) * wa + cb.map_or(0.0, |c| c[k]) * wb) / (wa + wb);
                }
                pack(ch)
            } else {
                0
            };
        }
    }
    Some(out)
}

/// Render the colour wheel: hue is flow direction,
/// saturation grows with speed (full at `max_speed`, or at
/// the field maximum when `max_speed <= 0`), zero flow is
/// white. This is the standard Middlebury-style view.
pub fn flow_to_canvas(flow: &FlowField, max_speed: f32) -> Option<Canvas> {
    // Non-finite max_speed refused, not defaulted to the
    // field maximum (proof25); finite <= 0 keeps the
    // documented fallback.
    if !max_speed.is_finite() {
        return None;
    }
    let n = checked_pixels(flow.width, flow.height)?;
    if flow.u.len() != n || flow.v.len() != n || !flow.is_valid() {
        return None;
    }
    let max_speed = if max_speed.is_finite() && max_speed > 0.0 {
        max_speed
    } else {
        flow.stats().max_speed.max(1e-6)
    };
    let mut out = Canvas::new(flow.width, flow.height, 0xffff_ffff);
    for i in 0..n {
        let (u, v) = (flow.u[i], flow.v[i]);
        let speed = u.hypot(v);
        let sat = (speed / max_speed).clamp(0.0, 1.0);
        // Screen y is down; negate v so up-motion points up
        // the wheel.
        let hue = (-v).atan2(u).to_degrees().rem_euclid(360.0);
        out.pixels[i] = hsv_to_argb(hue, sat, 1.0);
    }
    Some(out)
}

fn hsv_to_argb(hue: f32, sat: f32, val: f32) -> u32 {
    let c = val * sat;
    let x = c * (1.0 - ((hue / 60.0) % 2.0 - 1.0).abs());
    let m = val - c;
    let (r, g, b) = match (hue / 60.0) as i32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    pack([255.0, (r + m) * 255.0, (g + m) * 255.0, (b + m) * 255.0])
}

/// Per-pixel forward–backward consistency error: for each
/// pixel, follow the forward flow into the second frame,
/// sample the backward flow there, and measure how far the
/// round trip lands from the start. Large error means the
/// pixel is occluded or the estimate failed there.
pub fn forward_backward_error(forward: &FlowField, backward: &FlowField) -> Option<Vec<f32>> {
    if forward.width != backward.width || forward.height != backward.height {
        return None;
    }
    let n = checked_pixels(forward.width, forward.height)?;
    if forward.u.len() != n
        || forward.v.len() != n
        || backward.u.len() != n
        || backward.v.len() != n
        || !forward.is_valid()
        || !backward.is_valid()
    {
        return None;
    }
    let mut out = vec![0.0f32; n];
    for y in 0..forward.height {
        for x in 0..forward.width {
            let (u, v) = forward.at(x, y);
            let (dx, dy) = (x as f32 + u, y as f32 + v);
            let (bu, bv) = backward.sample(dx, dy);
            // Out-of-frame destinations add their overshoot:
            // clamping the backward sample to the edge let
            // an exiting vector report zero error / no
            // occlusion. The error is not capped either —
            // a cap made thresholds above it never occlude.
            let ox = (-dx).max(dx - (forward.width - 1) as f32).max(0.0);
            let oy = (-dy).max(dy - (forward.height - 1) as f32).max(0.0);
            out[y as usize * forward.width as usize + x as usize] =
                (u + bu).hypot(v + bv) + ox.hypot(oy);
        }
    }
    Some(out)
}

/// Boolean occlusion mask from the forward–backward error
/// at `threshold` pixels (non-finite threshold refused).
pub fn occlusion_mask(
    forward: &FlowField,
    backward: &FlowField,
    threshold: f32,
) -> Option<Vec<bool>> {
    if !threshold.is_finite() || threshold < 0.0 {
        return None;
    }
    Some(
        forward_backward_error(forward, backward)?
            .into_iter()
            .map(|e| e > threshold)
            .collect(),
    )
}

fn derivative(field: &[f32], w: usize, h: usize, along_x: bool) -> Vec<f32> {
    let mut out = vec![0.0f32; w * h];
    for y in 0..h {
        for x in 0..w {
            let i = y * w + x;
            // One-sided at borders (edge replication in a
            // central difference halves boundary values).
            out[i] = if along_x {
                if w <= 1 {
                    0.0
                } else if x == 0 {
                    sanitize(field[i + 1]) - sanitize(field[i])
                } else if x + 1 >= w {
                    sanitize(field[i]) - sanitize(field[i - 1])
                } else {
                    0.5 * (sanitize(field[i + 1]) - sanitize(field[i - 1]))
                }
            } else if h <= 1 {
                0.0
            } else if y == 0 {
                sanitize(field[i + w]) - sanitize(field[i])
            } else if y + 1 >= h {
                sanitize(field[i]) - sanitize(field[i - w])
            } else {
                0.5 * (sanitize(field[i + w]) - sanitize(field[i - w]))
            };
        }
    }
    out
}

/// Divergence `du/dx + dv/dy` per pixel: positive where
/// motion expands (approaching), negative where it
/// contracts.
pub fn divergence(flow: &FlowField) -> Option<Vec<f32>> {
    let (w, h) = (flow.width as usize, flow.height as usize);
    let n = checked_pixels(flow.width, flow.height)?;
    if flow.u.len() != n || flow.v.len() != n || !flow.is_valid() {
        return None;
    }
    let dudx = derivative(&flow.u, w, h, true);
    let dvdy = derivative(&flow.v, w, h, false);
    Some(dudx.iter().zip(&dvdy).map(|(&a, &b)| a + b).collect())
}

/// Curl `dv/dx - du/dy` per pixel: signed rotation of the
/// motion field (positive = counter-clockwise in image
/// coordinates with y down, i.e. visually clockwise).
pub fn curl(flow: &FlowField) -> Option<Vec<f32>> {
    let (w, h) = (flow.width as usize, flow.height as usize);
    let n = checked_pixels(flow.width, flow.height)?;
    if flow.u.len() != n || flow.v.len() != n || !flow.is_valid() {
        return None;
    }
    let dvdx = derivative(&flow.v, w, h, true);
    let dudy = derivative(&flow.u, w, h, false);
    Some(dvdx.iter().zip(&dudy).map(|(&a, &b)| a - b).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Smooth two-frequency pattern, shifted by (dx, dy).
    fn shifted(w: u32, h: u32, dx: f32, dy: f32) -> Canvas {
        let mut c = Canvas::new(w, h, 0xff00_0000);
        for y in 0..h {
            for x in 0..w {
                let (fx, fy) = (x as f32 - dx, y as f32 - dy);
                let val = 128.0
                    + 55.0 * (fx * 0.35).sin() * (fy * 0.21).cos()
                    + 40.0 * ((fx + fy) * 0.13).sin();
                let g = val.round().clamp(0.0, 255.0) as u32;
                c.pixels[(y * w + x) as usize] = 0xff00_0000 | (g << 16) | (g << 8) | g;
            }
        }
        c
    }

    fn interior_mean(flow: &FlowField) -> (f32, f32) {
        let (mut su, mut sv, mut n) = (0.0f32, 0.0f32, 0usize);
        for y in 10..flow.height - 10 {
            for x in 10..flow.width - 10 {
                let (u, v) = flow.at(x, y);
                su += u;
                sv += v;
                n += 1;
            }
        }
        (su / n as f32, sv / n as f32)
    }

    #[test]
    fn lucas_kanade_recovers_translation() {
        let a = shifted(64, 64, 0.0, 0.0);
        let b = shifted(64, 64, 1.0, -1.0);
        let flow = lucas_kanade(&a, &b, 4, 1e-4).unwrap();
        let (mu, mv) = interior_mean(&flow);
        assert!((mu - 1.0).abs() < 0.35, "mean u {mu}");
        assert!((mv + 1.0).abs() < 0.35, "mean v {mv}");
        // Identical frames: no motion.
        let still = lucas_kanade(&a, &a, 4, 1e-4).unwrap();
        assert!(still.stats().max_speed < 1e-4);
    }

    #[test]
    fn horn_schunck_recovers_direction() {
        let a = shifted(48, 48, 0.0, 0.0);
        let b = shifted(48, 48, 1.0, 0.0);
        let flow = horn_schunck(&a, &b, 0.05, 200).unwrap();
        let (mu, mv) = interior_mean(&flow);
        assert!(mu > 0.4 && mu < 1.6, "mean u {mu}");
        assert!(mv.abs() < 0.4, "mean v {mv}");
    }

    #[test]
    fn block_matching_finds_exact_shift() {
        // Deterministic pseudo-random texture, shifted by
        // (3, -2) with edge replication in the source.
        let (w, h) = (64u32, 64u32);
        let mut seed = 0x1234_5678u32;
        let mut rand = move || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            (seed >> 24) as u32
        };
        let tex: Vec<u32> = (0..w * h).map(|_| rand()).collect();
        let frame = |dx: i32, dy: i32| {
            let mut c = Canvas::new(w, h, 0xff00_0000);
            for y in 0..h as i32 {
                for x in 0..w as i32 {
                    let sx = (x - dx).clamp(0, w as i32 - 1) as u32;
                    let sy = (y - dy).clamp(0, h as i32 - 1) as u32;
                    let g = tex[(sy * w + sx) as usize];
                    c.pixels[(y as u32 * w + x as u32) as usize] =
                        0xff00_0000 | (g << 16) | (g << 8) | g;
                }
            }
            c
        };
        let vectors = block_matching(&frame(0, 0), &frame(3, -2), 16, 6).unwrap();
        assert_eq!(vectors.len(), 16);
        // Interior blocks match exactly.
        let centre = vectors.iter().find(|m| m.x == 16 && m.y == 16).unwrap();
        assert_eq!((centre.dx, centre.dy), (3, -2));
        assert!(centre.mad < 1e-6);
        // Static pair: zero vectors win ties.
        let still = block_matching(&frame(0, 0), &frame(0, 0), 16, 4).unwrap();
        assert!(still.iter().all(|m| m.dx == 0 && m.dy == 0));
    }

    #[test]
    fn warp_and_interpolate_endpoints() {
        let a = shifted(32, 32, 0.0, 0.0);
        let b = shifted(32, 32, 2.0, 0.0);
        let zero = FlowField::zeros(32, 32).unwrap();
        assert_eq!(warp_by_flow(&a, &zero, 1.0).unwrap().pixels, a.pixels);
        let mut flow = FlowField::zeros(32, 32).unwrap();
        flow.u.iter_mut().for_each(|u| *u = 2.0);
        let warped = warp_by_flow(&a, &flow, 1.0).unwrap();
        // Interior matches b (both are the pattern at x-2).
        for y in 4..28 {
            for x in 6..28 {
                assert_eq!(warped.pixels[y * 32 + x], b.pixels[y * 32 + x]);
            }
        }
        assert_eq!(
            interpolate_frames(&a, &b, &flow, 0.0).unwrap().pixels,
            a.pixels
        );
        assert_eq!(
            interpolate_frames(&a, &b, &flow, 1.0).unwrap().pixels,
            b.pixels
        );
        let mid = interpolate_frames(&a, &b, &flow, 0.5).unwrap();
        assert_ne!(mid.pixels, a.pixels);
    }

    #[test]
    fn colour_wheel_and_consistency() {
        let mut flow = FlowField::zeros(4, 1).unwrap();
        flow.u = vec![0.0, 1.0, 0.0, -1.0];
        flow.v = vec![0.0, 0.0, -1.0, 0.0];
        let wheel = flow_to_canvas(&flow, 1.0).unwrap();
        assert_eq!(wheel.pixels[0], 0xffff_ffff); // still = white
        assert_eq!(wheel.pixels[1], 0xffff_0000); // right = red
        assert_ne!(wheel.pixels[2], wheel.pixels[3]);
        // Perfectly consistent pair: zero error, no occlusion.
        let fwd = lucas_kanade(
            &shifted(32, 32, 0.0, 0.0),
            &shifted(32, 32, 1.0, 0.0),
            3,
            1e-4,
        )
        .unwrap();
        let err = forward_backward_error(&fwd, &fwd.negated()).unwrap();
        // Negation is only an approximate backward field
        // (sampled at the displaced position), so the mean
        // error is small but edge pixels can approach 1.
        let mean_err = err.iter().sum::<f32>() / err.len() as f32;
        assert!(mean_err < 0.35, "mean err {mean_err}");
        // Same-direction "backward" flow is all error.
        let mask = occlusion_mask(&fwd, &fwd, 0.5).unwrap();
        assert!(mask.iter().filter(|&&m| m).count() > mask.len() / 2);
    }

    #[test]
    fn divergence_and_curl_of_analytic_fields() {
        // Expansion u = 0.1*(x-16), v = 0.1*(y-16): div = 0.2.
        let mut flow = FlowField::zeros(33, 33).unwrap();
        for y in 0..33 {
            for x in 0..33 {
                flow.u[y * 33 + x] = 0.1 * (x as f32 - 16.0);
                flow.v[y * 33 + x] = 0.1 * (y as f32 - 16.0);
            }
        }
        let div = divergence(&flow).unwrap();
        assert!((div[16 * 33 + 16] - 0.2).abs() < 1e-5);
        assert!(curl(&flow).unwrap()[16 * 33 + 16].abs() < 1e-5);
        // Rotation u = -0.1*(y-16), v = 0.1*(x-16): curl = 0.2.
        for y in 0..33 {
            for x in 0..33 {
                flow.u[y * 33 + x] = -0.1 * (y as f32 - 16.0);
                flow.v[y * 33 + x] = 0.1 * (x as f32 - 16.0);
            }
        }
        assert!((curl(&flow).unwrap()[16 * 33 + 16] - 0.2).abs() < 1e-5);
        assert!(divergence(&flow).unwrap()[16 * 33 + 16].abs() < 1e-5);
    }

    #[test]
    fn hostile_inputs_refused_not_panicking() {
        let a = Canvas::new(16, 16, 0xff80_8080);
        let wrong = Canvas::new(8, 16, 0);
        assert!(lucas_kanade(&a, &wrong, 4, 1e-3).is_none());
        assert!(lucas_kanade(&a, &a, u32::MAX, f32::NAN).is_none());
        assert!(horn_schunck(&a, &a, f32::INFINITY, 10).is_none());
        let big = Canvas::new(512, 512, 0xff80_8080);
        assert!(horn_schunck(&big, &big, 0.1, u32::MAX).is_none()); // work cap
        assert!(block_matching(&a, &wrong, 8, 4).is_none());
        let mut broken = a.clone();
        broken.pixels.truncate(3);
        assert!(lucas_kanade(&broken, &a, 4, 1e-3).is_none());
        let flow = FlowField::zeros(16, 16).unwrap();
        assert!(warp_by_flow(&a, &flow, f32::NAN).is_none());
        assert!(interpolate_frames(&a, &a, &flow, f32::INFINITY).is_none());
        let mut nan_flow = flow.clone();
        nan_flow.u[0] = f32::NAN;
        // NaN components refuse the forged field (proof18).
        assert!(warp_by_flow(&a, &nan_flow, 1.0).is_none());
        assert!(smooth_flow(&nan_flow, 2, 1).is_none());
    }
}
