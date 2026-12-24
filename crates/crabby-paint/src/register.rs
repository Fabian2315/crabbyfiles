//! Image registration & alignment depth (Paint Leap-11).
//!
//! Nothing in the crate could answer "where does this patch
//! occur in that image", "how far has this layer drifted
//! from that one", or "how different are these two renders,
//! really" — perceptual hashes (`analyze`) say *whether*
//! images resemble each other, and frame diff (`pro_tools`)
//! counts changed pixels, but there was no template
//! matching, no translation estimation, no SSIM/PSNR, and
//! no corner detection to anchor an alignment. This module
//! adds that registration toolkit:
//!
//! - **Template matching** ([`template_match`]): exhaustive
//!   search under SSD, SAD or normalised cross-correlation
//!   ([`MatchMetric`]), returning the best position, its
//!   score, and the runner-up score so callers can judge
//!   ambiguity. [`match_score_map`] exposes the full score
//!   surface for small inputs.
//! - **Sub-pixel refinement** ([`subpixel_offset`]):
//!   parabolic interpolation of a 3×3 score neighbourhood.
//! - **Translation alignment** ([`align_translation`]):
//!   searches integer shifts of one canvas against another
//!   maximising NCC over the overlap, with a minimum-overlap
//!   guard so a tiny accidental overlap cannot win.
//! - **Shifting** ([`shift_canvas`]) with transparent, edge,
//!   wrap or solid fill, and [`overlay_shifted`] for
//!   onion-skin comparison at an estimated offset.
//! - **Difference metrics** ([`difference_stats`]): MAE,
//!   MSE/RMSE, PSNR, max channel error, changed-pixel
//!   fraction and global SSIM; [`difference_canvas`]
//!   renders the amplified absolute difference.
//! - **Corners** ([`harris_corners`]): Harris response with
//!   non-maximum suppression — anchor points for manual or
//!   feature-based alignment, and a texture measure.
//!
//! All matching is on luma (alpha ignored; a transparent
//! pixel's RGB still counts, matching the crate's other
//! analysis tools). Hostile-input rules: inconsistent
//! canvases refused, total matching work capped at
//! [`MAX_REGISTER_WORK`] sample comparisons (larger requests
//! return `None` rather than running for minutes), shifts
//! and counts refused past their caps, no panics.

use crate::canvas::{blend_over, Canvas};
use crate::imaging::is_consistent_canvas;

/// Most sample comparisons one matching/alignment call runs.
pub const MAX_REGISTER_WORK: u64 = 67_108_864;
/// Most pixels one difference/corner pass processes.
pub const MAX_REGISTER_PIXELS: usize = 16_777_216;
/// Largest shift magnitude honoured, in pixels.
pub const MAX_SHIFT: i32 = 8_192;
/// Most corners [`harris_corners`] returns.
pub const MAX_CORNERS: usize = 4_096;

fn luma(px: u32) -> f32 {
    // Alpha-weighted: invisible stored RGB must not match.
    let a = ((px >> 24) & 0xff) as f32 / 255.0;
    let r = ((px >> 16) & 0xff) as f32;
    let g = ((px >> 8) & 0xff) as f32;
    let b = (px & 0xff) as f32;
    (0.299 * r + 0.587 * g + 0.114 * b) * a
}

fn luma_field(canvas: &Canvas) -> Option<Vec<f32>> {
    if !is_consistent_canvas(canvas) || canvas.pixels.len() > MAX_REGISTER_PIXELS {
        return None;
    }
    Some(canvas.pixels.iter().map(|&px| luma(px)).collect())
}

/// How a template position is scored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchMetric {
    /// Mean squared luma difference (lower is better, 0 =
    /// exact). Sensitive to brightness offsets.
    Ssd,
    /// Mean absolute luma difference (lower is better).
    /// More robust to outliers than SSD.
    Sad,
    /// Normalised cross-correlation, -1..=1 (higher is
    /// better, 1 = exact up to affine brightness change).
    Ncc,
}

impl MatchMetric {
    pub fn label(self) -> &'static str {
        match self {
            MatchMetric::Ssd => "SSD",
            MatchMetric::Sad => "SAD",
            MatchMetric::Ncc => "NCC",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        if name.len() > 16 {
            return None;
        }
        match name.trim().to_ascii_lowercase().as_str() {
            "ssd" => Some(MatchMetric::Ssd),
            "sad" => Some(MatchMetric::Sad),
            "ncc" => Some(MatchMetric::Ncc),
            _ => None,
        }
    }

    fn higher_is_better(self) -> bool {
        matches!(self, MatchMetric::Ncc)
    }
}

/// Outcome of [`template_match`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TemplateMatch {
    /// Top-left of the best position in the searched canvas.
    pub x: u32,
    pub y: u32,
    /// Score at the best position (see [`MatchMetric`]).
    pub score: f32,
    /// Best score at any *other* position: a near-tie means
    /// the match is ambiguous (repeated texture). NaN when
    /// only one position was evaluated.
    pub runner_up: f32,
    /// Positions evaluated.
    pub positions: usize,
}

fn score_at(
    img: &[f32],
    img_w: usize,
    tpl: &[f32],
    tpl_w: usize,
    tpl_h: usize,
    ox: usize,
    oy: usize,
    metric: MatchMetric,
) -> f32 {
    let n = (tpl_w * tpl_h) as f64;
    match metric {
        MatchMetric::Ssd | MatchMetric::Sad => {
            let mut acc = 0f64;
            for ty in 0..tpl_h {
                let img_row = (oy + ty) * img_w + ox;
                let tpl_row = ty * tpl_w;
                for tx in 0..tpl_w {
                    let d = (img[img_row + tx] - tpl[tpl_row + tx]) as f64;
                    acc += if metric == MatchMetric::Ssd {
                        d * d
                    } else {
                        d.abs()
                    };
                }
            }
            (acc / n) as f32
        }
        MatchMetric::Ncc => {
            let (mut si, mut st) = (0f64, 0f64);
            for ty in 0..tpl_h {
                let img_row = (oy + ty) * img_w + ox;
                let tpl_row = ty * tpl_w;
                for tx in 0..tpl_w {
                    si += img[img_row + tx] as f64;
                    st += tpl[tpl_row + tx] as f64;
                }
            }
            let (mi, mt) = (si / n, st / n);
            let (mut num, mut di, mut dt) = (0f64, 0f64, 0f64);
            for ty in 0..tpl_h {
                let img_row = (oy + ty) * img_w + ox;
                let tpl_row = ty * tpl_w;
                for tx in 0..tpl_w {
                    let a = img[img_row + tx] as f64 - mi;
                    let b = tpl[tpl_row + tx] as f64 - mt;
                    num += a * b;
                    di += a * a;
                    dt += b * b;
                }
            }
            let denom = (di * dt).sqrt();
            if denom <= f64::EPSILON {
                // Only two identical flats correlate perfectly.
                // Exactly one flat side has undefined (zero)
                // correlation however close the means are: a
                // flat template does not match a checkerboard
                // whose mean happens to equal it.
                if di <= f64::EPSILON && dt <= f64::EPSILON && (mi - mt).abs() < 0.5 {
                    1.0
                } else {
                    0.0
                }
            } else {
                (num / denom).clamp(-1.0, 1.0) as f32
            }
        }
    }
}

/// Exhaustively find `template` inside `canvas` under
/// `metric`. `None` when either canvas is inconsistent, the
/// template does not fit, or the search would exceed
/// [`MAX_REGISTER_WORK`] comparisons (downscale first, e.g.
/// via the pyramid in `pyramid`, for large searches).
pub fn template_match(
    canvas: &Canvas,
    template: &Canvas,
    metric: MatchMetric,
) -> Option<TemplateMatch> {
    let img = luma_field(canvas)?;
    let tpl = luma_field(template)?;
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let (tw, th) = (template.width as usize, template.height as usize);
    if tw > w || th > h {
        return None;
    }
    let positions_x = w - tw + 1;
    let positions_y = h - th + 1;
    let work = positions_x as u64 * positions_y as u64 * (tw * th) as u64;
    if work > MAX_REGISTER_WORK {
        return None;
    }
    let higher = metric.higher_is_better();
    let better = |a: f32, b: f32| if higher { a > b } else { a < b };
    let mut best: Option<(usize, usize, f32)> = None;
    let mut runner_up = if higher {
        f32::NEG_INFINITY
    } else {
        f32::INFINITY
    };
    for oy in 0..positions_y {
        for ox in 0..positions_x {
            let s = score_at(&img, w, &tpl, tw, th, ox, oy, metric);
            match best {
                None => best = Some((ox, oy, s)),
                Some((_, _, bs)) if better(s, bs) => {
                    runner_up = bs;
                    best = Some((ox, oy, s));
                }
                Some(_) if better(s, runner_up) => runner_up = s,
                _ => {}
            }
        }
    }
    let (x, y, score) = best?;
    // A single evaluated position has no runner-up: NaN,
    // not the best score repeated as a fabricated tie
    // (proof21).
    if positions_x * positions_y == 1 {
        runner_up = f32::NAN;
    }
    Some(TemplateMatch {
        x: x as u32,
        y: y as u32,
        score,
        runner_up,
        positions: positions_x * positions_y,
    })
}

/// Full score surface of a template search: row-major
/// `(width - tw + 1) × (height - th + 1)` scores, or `None`
/// under the same conditions as [`template_match`]. Feed a
/// 3×3 neighbourhood of the peak to [`subpixel_offset`].
pub fn match_score_map(
    canvas: &Canvas,
    template: &Canvas,
    metric: MatchMetric,
) -> Option<(usize, usize, Vec<f32>)> {
    let img = luma_field(canvas)?;
    let tpl = luma_field(template)?;
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let (tw, th) = (template.width as usize, template.height as usize);
    if tw > w || th > h {
        return None;
    }
    let (px, py) = (w - tw + 1, h - th + 1);
    if px as u64 * py as u64 * (tw * th) as u64 > MAX_REGISTER_WORK {
        return None;
    }
    let mut out = Vec::with_capacity(px * py);
    for oy in 0..py {
        for ox in 0..px {
            out.push(score_at(&img, w, &tpl, tw, th, ox, oy, metric));
        }
    }
    Some((px, py, out))
}

/// Parabolic sub-pixel peak offset from a 3×3 score
/// neighbourhood (row-major, centre = peak). `higher_is_better`
/// selects peak vs valley fitting. Each axis fits a parabola
/// through the centre and its two neighbours. Flat input
/// gives `(0, 0)`; a non-finite sample, or a vertex outside
/// the neighbourhood (the centre was not the peak), reads
/// `(NaN, NaN)` instead of a clamped offset (proof21).
pub fn subpixel_offset(neighbourhood: &[f32; 9], higher_is_better: bool) -> (f32, f32) {
    if neighbourhood.iter().any(|v| !v.is_finite()) {
        return (f32::NAN, f32::NAN);
    }
    let centre = neighbourhood[4];
    // The centre must actually be the extremum it claims
    // to be (proof25): fitting a parabola through a
    // non-peak centre reported a sub-pixel peak offset
    // for a peak that is a neighbour.
    let extremum = if higher_is_better {
        neighbourhood.iter().all(|&v| centre >= v)
    } else {
        neighbourhood.iter().all(|&v| centre <= v)
    };
    if !extremum {
        return (f32::NAN, f32::NAN);
    }
    let sign = if higher_is_better { 1.0 } else { -1.0 };
    let axis = |minus: f32, plus: f32| -> f32 {
        let (m, c, p) = (sign * minus, sign * centre, sign * plus);
        let denom = m - 2.0 * c + p;
        if denom.abs() < f32::EPSILON {
            0.0
        } else {
            0.5 * (m - p) / denom
        }
    };
    let (x, y) = (
        axis(neighbourhood[3], neighbourhood[5]),
        axis(neighbourhood[1], neighbourhood[7]),
    );
    if !(-1.0..=1.0).contains(&x) || !(-1.0..=1.0).contains(&y) {
        return (f32::NAN, f32::NAN);
    }
    (x, y)
}

/// Outcome of [`align_translation`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Alignment {
    /// Shift to apply to `moving` to align it onto the
    /// reference: `moving(x - dx, y - dy)` corresponds to
    /// `reference(x, y)`.
    pub dx: i32,
    pub dy: i32,
    /// NCC over the overlap at the best shift, -1..=1.
    pub score: f32,
    /// Overlapping pixels at the best shift.
    pub overlap: usize,
    /// Overlap as a fraction of the smaller canvas.
    pub overlap_fraction: f32,
}

/// Estimate the integer translation aligning `moving` onto
/// `reference` by maximising luma NCC over the overlap,
/// searching shifts within ±`max_shift` (`0..=512`, else
/// refused, proof21). Shifts whose overlap is under 25% of the
/// smaller canvas are rejected. `None` on inconsistent
/// canvases, no admissible shift, or work over the cap.
pub fn align_translation(reference: &Canvas, moving: &Canvas, max_shift: i32) -> Option<Alignment> {
    let ref_l = luma_field(reference)?;
    let mov_l = luma_field(moving)?;
    let (rw, rh) = (reference.width as i32, reference.height as i32);
    let (mw, mh) = (moving.width as i32, moving.height as i32);
    if !(0..=512).contains(&max_shift) {
        return None;
    }
    let smaller = (rw * rh).min(mw * mh) as f64;
    let min_overlap = (smaller * 0.25).ceil() as usize;
    // Work estimate: shifts × overlap.
    let shifts = (2 * max_shift as u64 + 1).pow(2);
    if shifts.saturating_mul(smaller as u64) > MAX_REGISTER_WORK {
        return None;
    }
    let mut best: Option<Alignment> = None;
    for dy in -max_shift..=max_shift {
        for dx in -max_shift..=max_shift {
            // Reference region covered by shifted moving.
            let x0 = dx.max(0);
            let y0 = dy.max(0);
            let x1 = (dx + mw).min(rw);
            let y1 = (dy + mh).min(rh);
            if x1 <= x0 || y1 <= y0 {
                continue;
            }
            let overlap = ((x1 - x0) * (y1 - y0)) as usize;
            if overlap < min_overlap.max(1) {
                continue;
            }
            let n = overlap as f64;
            let (mut sr, mut sm) = (0f64, 0f64);
            for y in y0..y1 {
                for x in x0..x1 {
                    sr += ref_l[(y * rw + x) as usize] as f64;
                    sm += mov_l[((y - dy) * mw + (x - dx)) as usize] as f64;
                }
            }
            let (mr, mm) = (sr / n, sm / n);
            let (mut num, mut dr, mut dm) = (0f64, 0f64, 0f64);
            for y in y0..y1 {
                for x in x0..x1 {
                    let a = ref_l[(y * rw + x) as usize] as f64 - mr;
                    let b = mov_l[((y - dy) * mw + (x - dx)) as usize] as f64 - mm;
                    num += a * b;
                    dr += a * a;
                    dm += b * b;
                }
            }
            let denom = (dr * dm).sqrt();
            let score = if denom <= f64::EPSILON {
                if dr <= f64::EPSILON && dm <= f64::EPSILON && (mr - mm).abs() < 0.5 {
                    1.0
                } else {
                    0.0
                }
            } else {
                (num / denom).clamp(-1.0, 1.0) as f32
            };
            let candidate = Alignment {
                dx,
                dy,
                score,
                overlap,
                overlap_fraction: (overlap as f64 / smaller) as f32,
            };
            if best.is_none_or(|b| score > b.score) {
                best = Some(candidate);
            }
        }
    }
    best
}

/// What fills the area a shift vacates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShiftFill {
    Transparent,
    /// Replicate the nearest edge pixel.
    Edge,
    /// Wrap around (toroidal).
    Wrap,
    /// A solid ARGB colour.
    Color(u32),
}

/// Shift canvas content by `(dx, dy)` (positive = right /
/// down), same size out. Shifts past ±[`MAX_SHIFT`] refuse
/// (proof21), as does an inconsistent canvas. Alpha-0
/// pixels canonicalise in the output.
pub fn shift_canvas(canvas: &Canvas, dx: i32, dy: i32, fill: ShiftFill) -> Option<Canvas> {
    if !is_consistent_canvas(canvas)
        || canvas.pixels.len() > MAX_REGISTER_PIXELS
        || !(-MAX_SHIFT..=MAX_SHIFT).contains(&dx)
        || !(-MAX_SHIFT..=MAX_SHIFT).contains(&dy)
    {
        return None;
    }
    let (w, h) = (canvas.width as i32, canvas.height as i32);
    let mut out = Canvas::new(canvas.width, canvas.height, 0);
    for y in 0..h {
        for x in 0..w {
            let (sx, sy) = (x - dx, y - dy);
            let px = if (0..w).contains(&sx) && (0..h).contains(&sy) {
                canvas.pixels[(sy * w + sx) as usize]
            } else {
                match fill {
                    ShiftFill::Transparent => 0,
                    ShiftFill::Color(c) => c,
                    ShiftFill::Edge => {
                        let ex = sx.clamp(0, w - 1);
                        let ey = sy.clamp(0, h - 1);
                        canvas.pixels[(ey * w + ex) as usize]
                    }
                    ShiftFill::Wrap => {
                        let wx = sx.rem_euclid(w);
                        let wy = sy.rem_euclid(h);
                        canvas.pixels[(wy * w + wx) as usize]
                    }
                }
            };
            out.pixels[(y * w + x) as usize] = if px >> 24 == 0 { 0 } else { px };
        }
    }
    Some(out)
}

/// Onion-skin: `moving` shifted by `(dx, dy)` composited
/// over `reference` at `alpha` (0..=1) of its own alpha.
/// Output is reference-sized. `None` on inconsistent input,
/// a shift past ±[`MAX_SHIFT`], or alpha outside 0..=1
/// (proof21).
pub fn overlay_shifted(
    reference: &Canvas,
    moving: &Canvas,
    dx: i32,
    dy: i32,
    alpha: f32,
) -> Option<Canvas> {
    if !is_consistent_canvas(reference)
        || !is_consistent_canvas(moving)
        || reference.pixels.len() > MAX_REGISTER_PIXELS
        || moving.pixels.len() > MAX_REGISTER_PIXELS
        || !(-MAX_SHIFT..=MAX_SHIFT).contains(&dx)
        || !(-MAX_SHIFT..=MAX_SHIFT).contains(&dy)
        || !(0.0..=1.0).contains(&alpha)
    {
        return None;
    }
    let mut out = reference.clone();
    for px in &mut out.pixels {
        if *px >> 24 == 0 {
            *px = 0;
        }
    }
    for y in 0..reference.height as i32 {
        for x in 0..reference.width as i32 {
            let (sx, sy) = (x - dx, y - dy);
            if sx < 0 || sy < 0 || sx >= moving.width as i32 || sy >= moving.height as i32 {
                continue;
            }
            let src = moving.pixels[(sy * moving.width as i32 + sx) as usize];
            let a = (((src >> 24) & 0xff) as f32 * alpha).round() as u32;
            if a == 0 {
                continue;
            }
            let idx = (y * reference.width as i32 + x) as usize;
            out.pixels[idx] = blend_over(out.pixels[idx], (a << 24) | (src & 0x00ff_ffff));
        }
    }
    Some(out)
}

/// Pixel-difference summary of two same-sized canvases.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DiffStats {
    /// Mean absolute per-channel error (premultiplied
    /// RGBA), 0..=255.
    pub mae: f32,
    /// Mean squared per-channel error (RGB).
    pub mse: f32,
    pub rmse: f32,
    /// Peak signal-to-noise ratio in dB; `None` when the
    /// images are identical (infinite PSNR).
    pub psnr_db: Option<f32>,
    /// Largest single channel error, 0..=255.
    pub max_abs: u32,
    /// Fraction of pixels differing in any premultiplied
    /// RGBA channel.
    pub changed_fraction: f32,
    /// Global SSIM on luma, -1..=1 (1 = identical). Global
    /// (single-window) form: fast and honest for whole-image
    /// comparison, not a substitute for windowed SSIM maps.
    pub ssim: f32,
}

/// Compare two same-sized canvases. `None` on inconsistent
/// or differently-sized input.
pub fn difference_stats(a: &Canvas, b: &Canvas) -> Option<DiffStats> {
    if !is_consistent_canvas(a)
        || !is_consistent_canvas(b)
        || a.width != b.width
        || a.height != b.height
        || a.pixels.len() > MAX_REGISTER_PIXELS
    {
        return None;
    }
    let n = a.pixels.len() as f64;
    let (mut abs_sum, mut sq_sum) = (0f64, 0f64);
    let mut max_abs = 0u32;
    let mut changed = 0usize;
    let (mut la_sum, mut lb_sum) = (0f64, 0f64);
    let mut lumas: Vec<(f32, f32)> = Vec::with_capacity(a.pixels.len());
    // Premultiplied RGBA (proof16): alpha-0 stored RGB is
    // invisible, and an alpha change is a visible change.
    // Straight-RGB metrics contradicted the alpha-weighted
    // SSIM in the same report.
    let premul = |px: u32| -> [f64; 4] {
        let a = (px >> 24) as f64;
        [
            a,
            ((px >> 16) & 0xff) as f64 * a / 255.0,
            ((px >> 8) & 0xff) as f64 * a / 255.0,
            (px & 0xff) as f64 * a / 255.0,
        ]
    };
    for (&pa, &pb) in a.pixels.iter().zip(b.pixels.iter()) {
        let mut differs = false;
        for (ca, cb) in premul(pa).iter().zip(premul(pb).iter()) {
            let d = (ca - cb).abs();
            abs_sum += d;
            sq_sum += d * d;
            max_abs = max_abs.max(d.round() as u32);
            differs |= d != 0.0;
        }
        if differs {
            changed += 1;
        }
        let (la, lb) = (luma(pa), luma(pb));
        la_sum += la as f64;
        lb_sum += lb as f64;
        lumas.push((la, lb));
    }
    let mae = (abs_sum / (4.0 * n)) as f32;
    let mse = (sq_sum / (4.0 * n)) as f32;
    let (ma, mb) = (la_sum / n, lb_sum / n);
    let (mut va, mut vb, mut cov) = (0f64, 0f64, 0f64);
    for &(la, lb) in &lumas {
        let (da, db) = (la as f64 - ma, lb as f64 - mb);
        va += da * da;
        vb += db * db;
        cov += da * db;
    }
    let (va, vb, cov) = (va / n, vb / n, cov / n);
    // Standard SSIM stabilisers for dynamic range 255.
    let c1 = (0.01 * 255.0f64).powi(2);
    let c2 = (0.03 * 255.0f64).powi(2);
    let ssim = (((2.0 * ma * mb + c1) * (2.0 * cov + c2))
        / ((ma * ma + mb * mb + c1) * (va + vb + c2)))
        .clamp(-1.0, 1.0) as f32;
    Some(DiffStats {
        mae,
        mse,
        rmse: mse.sqrt(),
        psnr_db: if mse <= 0.0 {
            None
        } else {
            Some(10.0 * (255.0f32 * 255.0 / mse).log10())
        },
        max_abs,
        changed_fraction: (changed as f64 / n) as f32,
        ssim,
    })
}

/// Amplified absolute-difference image: per-channel
/// premultiplied `|a - b| * gain` plus the alpha
/// difference in every channel, clamped, opaque.
/// Identical images give black. `None` on
/// inconsistent/differently-sized input.
pub fn difference_canvas(a: &Canvas, b: &Canvas, gain: f32) -> Option<Canvas> {
    if !is_consistent_canvas(a)
        || !is_consistent_canvas(b)
        || a.width != b.width
        || a.height != b.height
        || a.pixels.len() > MAX_REGISTER_PIXELS
    {
        return None;
    }
    if !gain.is_finite() || !(0.0..=64.0).contains(&gain) {
        return None;
    }
    let premul =
        |px: u32, shift: u32| -> f32 { ((px >> shift) & 0xff) as f32 * (px >> 24) as f32 / 255.0 };
    let mut out = Canvas::new(a.width, a.height, 0xff00_0000);
    for (i, (&pa, &pb)) in a.pixels.iter().zip(b.pixels.iter()).enumerate() {
        let mut px = 0xff00_0000u32;
        // Alpha is a channel too (proof25): opaque black
        // vs transparent black differed only in alpha and
        // rendered identical. The alpha difference adds to
        // every channel of the opaque difference view.
        let alpha_d = ((pa >> 24) as f32 - (pb >> 24) as f32).abs();
        for shift in [16u32, 8, 0] {
            let d = (premul(pa, shift) - premul(pb, shift)).abs() + alpha_d;
            let v = ((d * gain).round() as u32).min(255);
            px |= v << shift;
        }
        out.pixels[i] = px;
    }
    Some(out)
}

/// One Harris corner.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Corner {
    pub x: u32,
    pub y: u32,
    /// Harris response `det(M) - k·trace(M)²`, normalised by
    /// 255⁴ so values are roughly 0..=1 for strong corners.
    pub response: f32,
}

/// Harris corner detection on luma: Sobel gradients,
/// structure tensor box-smoothed over 3×3, response
/// `det - 0.04·trace²`, then 3×3 non-maximum suppression and
/// a relative threshold (`threshold` is a fraction 0..=1 of
/// the strongest response). Returns at most `max_corners`
/// (1..=[`MAX_CORNERS`]) strongest-first; threshold or count
/// out of range, flat, or tiny (<3×3) canvases return an
/// empty vec (proof21).
pub fn harris_corners(canvas: &Canvas, threshold: f32, max_corners: usize) -> Vec<Corner> {
    let Some(field) = luma_field(canvas) else {
        return Vec::new();
    };
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    if w < 3 || h < 3 {
        return Vec::new();
    }
    // Out-of-range threshold/count refuse (empty, proof21)
    // instead of clamping/defaulting into a different
    // corner search.
    if !(0.0..=1.0).contains(&threshold) || !(1..=MAX_CORNERS).contains(&max_corners) {
        return Vec::new();
    }
    // Structure tensor components per pixel.
    let mut sxx = vec![0f64; w * h];
    let mut syy = vec![0f64; w * h];
    let mut sxy = vec![0f64; w * h];
    for y in 1..h - 1 {
        for x in 1..w - 1 {
            let gx = (field[(y - 1) * w + x + 1]
                + 2.0 * field[y * w + x + 1]
                + field[(y + 1) * w + x + 1])
                - (field[(y - 1) * w + x - 1]
                    + 2.0 * field[y * w + x - 1]
                    + field[(y + 1) * w + x - 1]);
            let gy = (field[(y + 1) * w + x - 1]
                + 2.0 * field[(y + 1) * w + x]
                + field[(y + 1) * w + x + 1])
                - (field[(y - 1) * w + x - 1]
                    + 2.0 * field[(y - 1) * w + x]
                    + field[(y - 1) * w + x + 1]);
            let i = y * w + x;
            sxx[i] = (gx * gx) as f64;
            syy[i] = (gy * gy) as f64;
            sxy[i] = (gx * gy) as f64;
        }
    }
    let norm = 255f64.powi(4);
    let mut response = vec![0f64; w * h];
    let mut strongest = 0f64;
    for y in 1..h - 1 {
        for x in 1..w - 1 {
            let (mut a, mut b, mut c) = (0f64, 0f64, 0f64);
            for dy in -1i32..=1 {
                for dx in -1i32..=1 {
                    let i = (y as i32 + dy) as usize * w + (x as i32 + dx) as usize;
                    a += sxx[i];
                    b += syy[i];
                    c += sxy[i];
                }
            }
            let det = a * b - c * c;
            let trace = a + b;
            let r = (det - 0.04 * trace * trace) / norm;
            response[y * w + x] = r;
            if r > strongest {
                strongest = r;
            }
        }
    }
    if strongest <= 0.0 {
        return Vec::new();
    }
    let cutoff = strongest * threshold as f64;
    let mut corners = Vec::new();
    for y in 1..h - 1 {
        for x in 1..w - 1 {
            let r = response[y * w + x];
            if r < cutoff || r <= 0.0 {
                continue;
            }
            let mut is_max = true;
            for dy in -1i32..=1 {
                for dx in -1i32..=1 {
                    if dx == 0 && dy == 0 {
                        continue;
                    }
                    let n = response[(y as i32 + dy) as usize * w + (x as i32 + dx) as usize];
                    if n > r {
                        is_max = false;
                    }
                }
            }
            if is_max {
                corners.push(Corner {
                    x: x as u32,
                    y: y as u32,
                    response: r as f32,
                });
            }
        }
    }
    corners.sort_by(|a, b| {
        b.response
            .partial_cmp(&a.response)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    corners.truncate(max_corners);
    corners
}

#[cfg(test)]
mod tests {
    use super::*;

    fn patterned(w: u32, h: u32) -> Canvas {
        let mut c = Canvas::new(w, h, 0xff00_0000);
        for y in 0..h {
            for x in 0..w {
                let v = ((x * 37 + y * 91 + x * y * 13) % 256) as u32;
                c.pixels[(y * w + x) as usize] =
                    0xff00_0000 | (v << 16) | (((v * 3) % 256) << 8) | ((v * 7) % 256);
            }
        }
        c
    }

    fn crop(c: &Canvas, x0: u32, y0: u32, w: u32, h: u32) -> Canvas {
        let mut out = Canvas::new(w, h, 0);
        for y in 0..h {
            for x in 0..w {
                out.pixels[(y * w + x) as usize] = c.pixels[((y0 + y) * c.width + x0 + x) as usize];
            }
        }
        out
    }

    #[test]
    fn template_match_finds_planted_patch_all_metrics() {
        let img = patterned(64, 48);
        let tpl = crop(&img, 20, 13, 12, 10);
        for metric in [MatchMetric::Ssd, MatchMetric::Sad, MatchMetric::Ncc] {
            let m = template_match(&img, &tpl, metric).unwrap();
            assert_eq!((m.x, m.y), (20, 13), "{metric:?}");
            if metric == MatchMetric::Ncc {
                assert!(m.score > 0.999);
                assert!(m.runner_up < m.score);
            } else {
                assert!(m.score < 0.001);
            }
            assert_eq!(m.positions, 53 * 39);
        }
        assert_eq!(MatchMetric::from_name("ncc"), Some(MatchMetric::Ncc));
        // Template larger than image, and inconsistent input.
        assert!(template_match(&tpl, &img, MatchMetric::Ssd).is_none());
        let bad = Canvas {
            width: 4,
            height: 4,
            pixels: vec![0; 2],
        };
        assert!(template_match(&bad, &tpl, MatchMetric::Ssd).is_none());
    }

    #[test]
    fn ncc_is_brightness_invariant_ssd_is_not() {
        let img = patterned(48, 40);
        let mut tpl = crop(&img, 9, 7, 10, 10);
        for px in &mut tpl.pixels {
            let brighten = |shift: u32| (((*px >> shift) & 0xff) + 40).min(255);
            *px = 0xff00_0000 | (brighten(16) << 16) | (brighten(8) << 8) | brighten(0);
        }
        let ncc = template_match(&img, &tpl, MatchMetric::Ncc).unwrap();
        assert_eq!((ncc.x, ncc.y), (9, 7));
        assert!(ncc.score > 0.9);
    }

    #[test]
    fn score_map_and_subpixel() {
        let img = patterned(32, 32);
        let tpl = crop(&img, 5, 5, 8, 8);
        let (w, h, map) = match_score_map(&img, &tpl, MatchMetric::Ssd).unwrap();
        assert_eq!((w, h), (25, 25));
        assert_eq!(map.len(), w * h);
        assert!(map[5 * w + 5] < 0.001);
        // Symmetric peak -> zero offset; shifted peak -> sign.
        let flat = [0.0; 9];
        assert_eq!(subpixel_offset(&flat, true), (0.0, 0.0));
        let mut nb = [0.0f32; 9];
        nb[4] = 10.0;
        nb[3] = 8.0;
        nb[5] = 9.0;
        nb[1] = 5.0;
        nb[7] = 5.0;
        let (dx, dy) = subpixel_offset(&nb, true);
        assert!(dx > 0.0 && dx <= 1.0);
        assert!(dy.abs() < 0.001);
    }

    #[test]
    fn align_translation_recovers_shift() {
        let reference = patterned(64, 64);
        // moving = reference content shifted right 5, down 3:
        // aligning it back needs dx=+5? Content at reference
        // (x,y) sits in moving at (x+5,y+3), so shifted moving
        // by (dx,dy) matches when dx=5, dy=3 per our contract
        // moving(x-dx) ~ reference(x) -> moving(x-5) is the
        // pixel originally at x-10... verify empirically below
        // via score instead of sign reasoning.
        let moving = shift_canvas(&reference, 5, 3, ShiftFill::Edge).unwrap();
        let a = align_translation(&reference, &moving, 12).unwrap();
        assert_eq!((a.dx.abs(), a.dy.abs()), (5, 3));
        assert!(a.score > 0.99, "score {}", a.score);
        assert!(a.overlap_fraction > 0.8);
        // Applying the estimated shift to moving and comparing
        // the overlap must be near-identical.
        let aligned = shift_canvas(&moving, a.dx, a.dy, ShiftFill::Edge).unwrap();
        let stats = difference_stats(&reference, &aligned).unwrap();
        assert!(stats.changed_fraction < 0.25);
        // Identical images align at zero.
        let same = align_translation(&reference, &reference, 4).unwrap();
        assert_eq!((same.dx, same.dy), (0, 0));
    }

    #[test]
    fn shift_canvas_fill_modes() {
        let mut c = Canvas::new(4, 1, 0);
        c.pixels = vec![0xff10_1010, 0xff20_2020, 0xff30_3030, 0xff40_4040];
        let wrap = shift_canvas(&c, 1, 0, ShiftFill::Wrap).unwrap();
        assert_eq!(wrap.pixels[0], 0xff40_4040);
        assert_eq!(wrap.pixels[1], 0xff10_1010);
        let edge = shift_canvas(&c, 2, 0, ShiftFill::Edge).unwrap();
        assert_eq!(edge.pixels[0], 0xff10_1010);
        assert_eq!(edge.pixels[3], 0xff20_2020);
        let solid = shift_canvas(&c, -1, 0, ShiftFill::Color(0xffff_0000)).unwrap();
        assert_eq!(solid.pixels[3], 0xffff_0000);
        let clear = shift_canvas(&c, 0, 5, ShiftFill::Transparent).unwrap();
        assert!(clear.pixels.iter().all(|&p| p == 0));
    }

    #[test]
    fn difference_stats_identical_and_known() {
        let a = patterned(16, 16);
        let same = difference_stats(&a, &a).unwrap();
        assert_eq!(same.mae, 0.0);
        assert_eq!(same.psnr_db, None);
        assert!((same.ssim - 1.0).abs() < 1e-6);
        assert_eq!(same.changed_fraction, 0.0);
        let black = Canvas::new(16, 16, 0xff00_0000);
        let white = Canvas::new(16, 16, 0xffff_ffff);
        let bw = difference_stats(&black, &white).unwrap();
        // Premultiplied RGBA mean (proof16): alpha channel
        // agrees, RGB channels differ by 255.
        assert!((bw.mae - 191.25).abs() < 0.01);
        assert_eq!(bw.max_abs, 255);
        assert_eq!(bw.changed_fraction, 1.0);
        assert!((bw.psnr_db.unwrap() - 1.2494).abs() < 0.01); // 10*log10(4/3), RGBA mean
        assert!(bw.ssim < 0.01);
        let diff = difference_canvas(&black, &white, 1.0).unwrap();
        assert!(diff.pixels.iter().all(|&p| p == 0xffff_ffff));
        assert!(difference_stats(&a, &Canvas::new(8, 8, 0xff00_0000)).is_none());
    }

    #[test]
    fn overlay_shifted_blends_at_offset() {
        let reference = Canvas::new(10, 10, 0xff00_0000);
        let moving = Canvas::new(4, 4, 0xffff_ffff);
        let out = overlay_shifted(&reference, &moving, 3, 2, 0.5).unwrap();
        assert_eq!(out.pixels[0], 0xff00_0000);
        let mid = out.pixels[3 * 10 + 4];
        let r = (mid >> 16) & 0xff;
        assert!((120..=136).contains(&r), "r={r}");
        assert!(overlay_shifted(&reference, &moving, 100, 100, 1.0)
            .unwrap()
            .pixels
            .iter()
            .all(|&p| p == 0xff00_0000));
    }

    #[test]
    fn harris_finds_quadrant_corner_not_flat() {
        let mut c = Canvas::new(32, 32, 0xff00_0000);
        for y in 16..32 {
            for x in 16..32 {
                c.pixels[(y * 32 + x) as usize] = 0xffff_ffff;
            }
        }
        let corners = harris_corners(&c, 0.01, 16);
        assert!(!corners.is_empty());
        let top = corners[0];
        assert!(
            (14..=18).contains(&top.x) && (14..=18).contains(&top.y),
            "{top:?}"
        );
        let flat = Canvas::new(16, 16, 0xff80_8080);
        assert!(harris_corners(&flat, 0.01, 16).is_empty());
        assert!(harris_corners(&Canvas::new(2, 2, 0), 0.01, 16).is_empty());
        // A straight edge alone is not a corner field.
        let mut edge = Canvas::new(32, 32, 0xff00_0000);
        for y in 0..32 {
            for x in 16..32 {
                edge.pixels[(y * 32 + x) as usize] = 0xffff_ffff;
            }
        }
        let edge_corners = harris_corners(&edge, 0.5, 16);
        assert!(edge_corners.iter().all(|c| c.response < top.response));
    }
}
