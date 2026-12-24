//! Raster canvas: ARGB pixel buffer with brush stamps, strokes,
//! shapes, flood fill, transforms and a bounded undo history.
//!
//! Pixels are `0xAARRGGBB`, matching the engine framebuffer.
//! Painting blends source-over using the colour's alpha, so a
//! translucent brush builds up like real paint. Alpha erase
//! (`erase_stamp`) removes paint towards transparency for
//! upper layers; the UI paints the background colour when
//! erasing on the Background layer.
//!
//! Layers/selection live in `document`; typed text rasterizes
//! via `text_tool`. Honest limits: PNG export uses the shared suite-ui
//! encoder (filtered, compressed), BMP export is 32-bit uncompressed.

/// A `width` x `height` rectangle centred on `sel` (within a
/// pixel when the size difference is odd). Truncating
/// division keeps the anchor stable: rotating a rectangle
/// four times, or CW then CCW, returns to the exact origin
/// instead of drifting a pixel per turn.
fn centred(sel: crate::document::Selection, width: u32, height: u32) -> crate::document::Selection {
    // i64: a hostile selection width past i32::MAX wrapped
    // the centring offset when cast straight to i32.
    let clamp_i32 = |v: i64| v.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
    crate::document::Selection {
        x: clamp_i32(sel.x as i64 + (sel.width as i64 - width as i64) / 2),
        y: clamp_i32(sel.y as i64 + (sel.height as i64 - height as i64) / 2),
        width,
        height,
    }
}

/// Largest canvas dimension (either axis). `Canvas::new`
/// and `Canvas::from_pixels` refuse beyond it (proof21:
/// `new` reads as the empty 0x0 refusal canvas), so a canvas
/// is at most 8192x8192 and every `width as i32` / index
/// computation in this module stays in range.
pub const MAX_CANVAS_DIM: u32 = 8192;

/// Clamp `v` to `lo..=hi`, mapping NaN to `fallback` (plain
/// `f32::clamp` propagates NaN, which then poisons geometry
/// and colour math instead of being refused).
pub(crate) fn clamp_or(v: f32, lo: f32, hi: f32, fallback: f32) -> f32 {
    if v.is_nan() {
        fallback
    } else {
        v.clamp(lo, hi)
    }
}

/// Liang-Barsky clip of segment a->b to an axis-aligned rect.
/// Returns the surviving parameter range, or `None` when the
/// segment misses the rect entirely. Non-finite endpoints miss.
/// Computed in f64: with f32, a segment starting at x=-1e9 has
/// its entry parameter rounded to exactly 1.0 and the visible
/// part is lost.
pub(crate) fn clip_segment(
    ax: f32,
    ay: f32,
    bx: f32,
    by: f32,
    min_x: f32,
    min_y: f32,
    max_x: f32,
    max_y: f32,
) -> Option<(f64, f64)> {
    if ![ax, ay, bx, by].iter().all(|v| v.is_finite()) {
        return None;
    }
    let (ax, ay, bx, by) = (ax as f64, ay as f64, bx as f64, by as f64);
    let (min_x, min_y, max_x, max_y) = (min_x as f64, min_y as f64, max_x as f64, max_y as f64);
    let (dx, dy) = (bx - ax, by - ay);
    let (mut t0, mut t1) = (0.0f64, 1.0f64);
    for (p, q) in [
        (-dx, ax - min_x),
        (dx, max_x - ax),
        (-dy, ay - min_y),
        (dy, max_y - ay),
    ] {
        if p == 0.0 {
            if q < 0.0 {
                return None;
            }
        } else {
            let t = q / p;
            if p < 0.0 {
                t0 = t0.max(t);
            } else {
                t1 = t1.min(t);
            }
            if t0 > t1 {
                return None;
            }
        }
    }
    Some((t0, t1))
}

/// Blend `src` over `dst` (both ARGB, non-premultiplied).
pub fn blend_over(dst: u32, src: u32) -> u32 {
    let sa = (src >> 24) & 0xff;
    if sa == 0 {
        // Canonical transparent black: stored RGB under
        // alpha 0 is invisible and must not survive a
        // no-op blend as a colour (proof21).
        return if dst >> 24 == 0 { 0 } else { dst };
    }
    if sa == 0xff {
        return src;
    }
    let da = (dst >> 24) & 0xff;
    // Exact premultiplied source-over, scaled by 255 so no
    // intermediate truncates: the previous form truncated
    // the backdrop term and the output alpha separately,
    // which for two alpha-1 white pixels produced a channel
    // value of 509 that bled into the neighbouring channel
    // when shifted. Denominator is out_alpha * 255.
    let denom = sa * 0xff + da * (0xff - sa);
    let out_a = (denom + 0x7f) / 0xff;
    let chan = |shift: u32| -> u32 {
        let s = (src >> shift) & 0xff;
        let d = (dst >> shift) & 0xff;
        let numer = s * sa * 0xff + d * da * (0xff - sa);
        ((numer + denom / 2) / denom).min(0xff)
    };
    (out_a << 24) | (chan(16) << 16) | (chan(8) << 8) | chan(0)
}

/// Interpolate two ARGB colours (t in 0..=1), premultiplied
/// so invisible stored RGB cannot tint the mix. Outside
/// that range reads transparent black (proof21).
pub fn lerp_color(a: u32, b: u32, t: f32) -> u32 {
    if !(0.0..=1.0).contains(&t) {
        return 0;
    }
    let premult = |c: u32| {
        let alpha = (c >> 24) as f32 / 255.0;
        [
            (c >> 24) as f32,
            ((c >> 16) & 0xff) as f32 * alpha,
            ((c >> 8) & 0xff) as f32 * alpha,
            (c & 0xff) as f32 * alpha,
        ]
    };
    let (pa, pb) = (premult(a), premult(b));
    let mut out = [0f32; 4];
    for i in 0..4 {
        out[i] = pa[i] + (pb[i] - pa[i]) * t;
    }
    if out[0] < 0.5 {
        return 0;
    }
    let alpha = out[0] / 255.0;
    let chan = |v: f32| ((v / alpha).round().clamp(0.0, 255.0)) as u32;
    ((out[0].round() as u32) << 24) | (chan(out[1]) << 16) | (chan(out[2]) << 8) | chan(out[3])
}

/// RGB (0..=255 per channel) to HSV: hue 0..360,
/// saturation/value 0..1. A channel past 255 reads
/// `(NaN, NaN, NaN)` instead of clamping (proof21).
pub fn rgb_to_hsv(r: u32, g: u32, b: u32) -> (f32, f32, f32) {
    if r > 255 || g > 255 || b > 255 {
        return (f32::NAN, f32::NAN, f32::NAN);
    }
    let (r, g, b) = (r as f32 / 255.0, g as f32 / 255.0, b as f32 / 255.0);
    let max = r.max(g).max(b);
    let min = r.min(g).min(b);
    let d = max - min;
    let hue = if d < f32::EPSILON {
        0.0
    } else if max == r {
        60.0 * (((g - b) / d) % 6.0)
    } else if max == g {
        60.0 * ((b - r) / d + 2.0)
    } else {
        60.0 * ((r - g) / d + 4.0)
    };
    let hue = if hue < 0.0 { hue + 360.0 } else { hue };
    let sat = if max < f32::EPSILON { 0.0 } else { d / max };
    (hue, sat, max)
}

/// HSV (finite hue degrees, wrapped; saturation/value
/// 0..=1) to opaque ARGB. Out-of-range saturation/value or
/// a non-finite hue reads transparent black (proof21).
pub fn hsv_to_argb(hue: f32, sat: f32, val: f32) -> u32 {
    if !hue.is_finite() || !(0.0..=1.0).contains(&sat) || !(0.0..=1.0).contains(&val) {
        return 0;
    }
    let h = hue.rem_euclid(360.0) / 60.0;
    let c = val * sat;
    let x = c * (1.0 - (h % 2.0 - 1.0).abs());
    let m = val - c;
    let (r, g, b) = match h as i32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let chan = |v: f32| ((v + m) * 255.0).round() as u32;
    0xff00_0000 | (chan(r) << 16) | (chan(g) << 8) | chan(b)
}

/// Colour harmonies for a base colour: complementary, analogous
/// pair and triadic pair, as opaque ARGB values.
pub fn harmonies(color: u32) -> [u32; 5] {
    if color >> 24 == 0 {
        // Invisible stored RGB has no harmonies (proof21).
        return [0; 5];
    }
    let (h, s, v) = rgb_to_hsv((color >> 16) & 0xff, (color >> 8) & 0xff, color & 0xff);
    [
        hsv_to_argb(h + 180.0, s, v),
        hsv_to_argb(h + 30.0, s, v),
        hsv_to_argb(h - 30.0, s, v),
        hsv_to_argb(h + 120.0, s, v),
        hsv_to_argb(h + 240.0, s, v),
    ]
}

/// A transform applied to the *contents* of a rectangular
/// selection on one canvas (see [`Canvas::transform_region`]).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SelectionTransform {
    FlipHorizontal,
    FlipVertical,
    Rotate90Cw,
    Rotate90Ccw,
    /// Free-angle rotation about the selection centre, in
    /// degrees, positive clockwise (screen coordinates).
    /// Bilinear resampling in premultiplied alpha; the
    /// rotated fragment is composited over its bounding box
    /// so anti-aliased edges blend and the uncovered corners
    /// leave what was there untouched. Multiples of 90
    /// degrees canonicalise to the exact flip/rotate paths
    /// (see [`SelectionTransform::canonical`]); a non-finite
    /// angle is refused.
    Rotate(f32),
    /// Uniform scale about the selection centre (0.5 halves,
    /// 2.0 doubles). Bilinear resampling in premultiplied
    /// alpha, so transparent pixels do not bleed their RGB
    /// into opaque neighbours.
    Scale(f32),
    /// Resample the contents into exactly this destination
    /// rectangle (drag-handle scaling; may be non-uniform).
    /// Same premultiplied-alpha bilinear resampling as
    /// `Scale`, and the same refusal when the destination
    /// would leave the canvas.
    ScaleTo(crate::document::Selection),
    /// Shift the contents by whole pixels (arrow-key nudge).
    Move(i32, i32),
    /// Horizontal shear about the selection centre, in
    /// degrees: rows shift sideways proportionally to their
    /// distance from the centre row (positive shifts
    /// lower rows right, upper rows left). Bilinear premultiplied resampling, composited
    /// over the widened bounding box like free-angle
    /// rotation. Non-finite angles and |angle| >= 80 degrees
    /// (tan explodes, fragment would be mostly empty) are
    /// refused.
    SkewHorizontal(f32),
    /// Vertical shear about the selection centre, in
    /// degrees: columns shift down proportionally to their
    /// distance from the centre column (positive shifts
    /// right-hand columns down). Same resampling,
    /// compositing and refusal rules as `SkewHorizontal`.
    SkewVertical(f32),
}

impl SelectionTransform {
    /// The exact-path form of this transform: a free-angle
    /// rotation by a multiple of 90 degrees becomes the
    /// matching lossless flip/rotate (0 degrees becomes a
    /// zero move), so `Rotate(90.0)` is pixel-identical to
    /// `Rotate90Cw` instead of a resampled near-copy. Other
    /// transforms (including non-finite angles, refused
    /// downstream) pass through unchanged. Canvas, mask and
    /// text handling all canonicalise first so the three
    /// stay in agreement.
    pub fn canonical(self) -> Self {
        if let SelectionTransform::Rotate(degrees) = self {
            if degrees.is_finite() {
                let quarter = degrees.rem_euclid(360.0) / 90.0;
                if (quarter - quarter.round()).abs() < 1e-4 {
                    return match quarter.round() as i32 % 4 {
                        0 => SelectionTransform::Move(0, 0),
                        1 => SelectionTransform::Rotate90Cw,
                        // 180 degrees: both flips, as one
                        // transform the canvas/mask/text arms
                        // already agree on via Rotate(180)
                        // staying free-angle would resample;
                        // FlipHorizontal+Vertical has no single
                        // variant, so keep the angle and let
                        // the resampler's exact-multiple grid
                        // alignment handle it losslessly.
                        2 => SelectionTransform::Rotate(180.0),
                        _ => SelectionTransform::Rotate90Ccw,
                    };
                }
            }
        }
        self
    }
}

/// Normalize a levels black/white pair: both clamp to
/// 0..=1 and white stays at least one 8-bit step above
/// black, so the stretch never divides by ~zero. Shared by
/// `Canvas::adjust_levels` and the adjustment layer so the
/// destructive and non-destructive paths agree exactly.
/// Callers refuse non-finite input before this.
pub(crate) fn sanitize_levels(black: f32, white: f32) -> (f32, f32) {
    let black = black.clamp(0.0, 254.0 / 255.0);
    let white = white.clamp(black + 1.0 / 255.0, 1.0);
    (black, white)
}

/// Gamma clamp shared by canvas/adjustment paths.
pub(crate) fn sanitize_gamma(gamma: f32) -> f32 {
    gamma.clamp(0.1, 10.0)
}

/// Posterize level-count clamp shared by canvas/adjustment.
pub(crate) fn sanitize_posterize_levels(levels: u32) -> u32 {
    levels.clamp(2, 255)
}

/// Tone histogram of a canvas: per-channel and Rec.709 luma
/// bin counts over pixels with alpha > 0. `counted` is the
/// number of such pixels (each bin array sums to it);
/// `transparent` counts the fully transparent remainder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Histogram {
    pub red: [u32; 256],
    pub green: [u32; 256],
    pub blue: [u32; 256],
    pub luma: [u32; 256],
    pub counted: u64,
    pub transparent: u64,
}

impl Default for Histogram {
    fn default() -> Self {
        Self {
            red: [0; 256],
            green: [0; 256],
            blue: [0; 256],
            luma: [0; 256],
            counted: 0,
            transparent: 0,
        }
    }
}

impl Histogram {
    /// Lowest/highest luma bin with any counted pixel, or
    /// `None` when nothing was counted.
    pub fn luma_range(&self) -> Option<(u8, u8)> {
        // Derive from the bins, not the pub `counted` field:
        // a forged histogram (counted disagreeing with the
        // bins) must not hide or invent a range.
        let lo = self.luma.iter().position(|&c| c > 0)? as u8;
        let hi = 255 - self.luma.iter().rev().position(|&c| c > 0)? as u8;
        Some((lo, hi))
    }

    /// Mean luma of counted pixels (0.0 when none).
    pub fn mean_luma(&self) -> f32 {
        // Denominator is the bin total, not the pub
        // `counted` field: counted=1 beside a full 255 bin
        // reported a mean luma near 1e9.
        let total: u64 = self.luma.iter().map(|&c| c as u64).sum();
        if total == 0 {
            return 0.0;
        }
        let sum: u64 = self
            .luma
            .iter()
            .enumerate()
            .map(|(i, &c)| i as u64 * c as u64)
            .sum();
        sum as f32 / total as f32
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Canvas {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u32>,
}

impl Canvas {
    /// A `width` x `height` canvas filled with `background`.
    /// Dimensions outside `1..=MAX_CANVAS_DIM` read as the
    /// empty 0x0 refusal canvas instead of clamping to a
    /// different size (proof21); `background` is stored as
    /// given (callers canonicalise alpha-0 colours).
    pub fn new(width: u32, height: u32, background: u32) -> Self {
        if width == 0 || height == 0 || width > MAX_CANVAS_DIM || height > MAX_CANVAS_DIM {
            return Self {
                width: 0,
                height: 0,
                pixels: Vec::new(),
            };
        }
        Self {
            width,
            height,
            pixels: vec![background; (width * height) as usize],
        }
    }

    pub fn from_pixels(width: u32, height: u32, pixels: Vec<u32>) -> Option<Self> {
        // Checked in u64: `width * height` in u32 wraps (e.g.
        // 65536x65536 -> 0), which used to accept a huge canvas
        // backed by an empty buffer that panicked on first use.
        let expected = width as u64 * height as u64;
        if width == 0
            || height == 0
            || width > MAX_CANVAS_DIM
            || height > MAX_CANVAS_DIM
            || pixels.len() as u64 != expected
        {
            return None;
        }
        Some(Self {
            width,
            height,
            pixels,
        })
    }

    /// True when the pixel buffer exactly backs the declared
    /// geometry (both dimensions non-zero). The fields are
    /// pub, so hand-built/hostile canvases can disagree;
    /// geometry-indexing operations check this (or index
    /// through `get`/`set`) instead of panicking.
    pub fn buffer_matches(&self) -> bool {
        self.width > 0
            && self.height > 0
            && self.width as u64 * self.height as u64 == self.pixels.len() as u64
    }

    /// [`Canvas::buffer_matches`] plus the dimension cap
    /// every constructor enforces.
    pub fn is_consistent(&self) -> bool {
        self.width <= MAX_CANVAS_DIM && self.height <= MAX_CANVAS_DIM && self.buffer_matches()
    }

    pub fn get(&self, x: i32, y: i32) -> Option<u32> {
        if x < 0 || y < 0 || x as u64 >= self.width as u64 || y as u64 >= self.height as u64 {
            return None;
        }
        // u64 index + checked lookup: a truncated buffer or a
        // dimension past i32::MAX must not panic or wrap.
        self.pixels
            .get((y as u64 * self.width as u64 + x as u64) as usize)
            .copied()
    }

    pub fn set(&mut self, x: i32, y: i32, color: u32) {
        if x < 0 || y < 0 || x as u64 >= self.width as u64 || y as u64 >= self.height as u64 {
            return;
        }
        let i = (y as u64 * self.width as u64 + x as u64) as usize;
        if let Some(px) = self.pixels.get_mut(i) {
            *px = blend_over(*px, color);
        }
    }

    pub fn clear(&mut self, color: u32) {
        for px in &mut self.pixels {
            *px = color;
        }
    }

    /// Round brush stamp. `radius` must be finite and
    /// positive, `hardness` in 0..=1 (1 is a hard edge,
    /// lower values feather the rim by scaling alpha);
    /// anything else paints nothing (proof21).
    pub fn stamp(&mut self, cx: f32, cy: f32, radius: f32, color: u32, hardness: f32) {
        if !cx.is_finite()
            || !cy.is_finite()
            || !radius.is_finite()
            || radius <= 0.0
            || !(0.0..=1.0).contains(&hardness)
        {
            return;
        }
        let r = radius;
        // Intersect the stamp bbox with the canvas: a huge
        // radius or far-off centre must not iterate (or hang
        // on) coordinates that can never be painted.
        let x0 = ((cx - r - 1.0).floor() as i32).max(0);
        let x1 = ((cx + r + 1.0).ceil() as i32).min(self.width as i32 - 1);
        let y0 = ((cy - r - 1.0).floor() as i32).max(0);
        let y1 = ((cy + r + 1.0).ceil() as i32).min(self.height as i32 - 1);
        let base_alpha = (color >> 24) & 0xff;
        for y in y0..=y1 {
            for x in x0..=x1 {
                let dx = x as f32 + 0.5 - cx;
                let dy = y as f32 + 0.5 - cy;
                let dist = (dx * dx + dy * dy).sqrt();
                if dist > r {
                    continue;
                }
                let feather = if hardness >= 0.99 {
                    1.0
                } else {
                    let inner = r * hardness.min(0.99);
                    if dist <= inner {
                        1.0
                    } else {
                        1.0 - (dist - inner) / (r - inner).max(0.001)
                    }
                };
                let a = (base_alpha as f32 * feather).round() as u32;
                if a > 0 {
                    self.set(x, y, (color & 0x00ff_ffff) | (a << 24));
                }
            }
        }
    }

    /// Stroke from a to b, stamping along the segment so fast
    /// mouse movement leaves no gaps.
    pub fn stroke(
        &mut self,
        ax: f32,
        ay: f32,
        bx: f32,
        by: f32,
        radius: f32,
        color: u32,
        hardness: f32,
    ) {
        if !radius.is_finite() || radius <= 0.0 || !(0.0..=1.0).contains(&hardness) {
            return;
        }
        let r = radius;
        // Clip to the canvas grown by the radius first: a
        // segment from far off-canvas (or with non-finite
        // endpoints) otherwise steps billions of stamps that
        // paint nothing before reaching the visible part.
        let Some((t0, t1)) = clip_segment(
            ax,
            ay,
            bx,
            by,
            -r - 1.0,
            -r - 1.0,
            self.width as f32 + r + 1.0,
            self.height as f32 + r + 1.0,
        ) else {
            return;
        };
        let dist =
            ((bx as f64 - ax as f64).powi(2) + (by as f64 - ay as f64).powi(2)).sqrt() * (t1 - t0);
        let step = (r * 0.35).max(0.6) as f64;
        let steps = (dist / step).ceil().max(1.0) as i32;
        for i in 0..=steps {
            let t = t0 + (t1 - t0) * i as f64 / steps as f64;
            self.stamp(
                (ax as f64 + (bx as f64 - ax as f64) * t) as f32,
                (ay as f64 + (by as f64 - ay as f64) * t) as f32,
                r,
                color,
                hardness,
            );
        }
    }

    pub fn line_shape(&mut self, ax: f32, ay: f32, bx: f32, by: f32, width: f32, color: u32) {
        if !width.is_finite() || width <= 0.0 {
            return;
        }
        self.stroke(ax, ay, bx, by, width / 2.0, color, 1.0);
    }

    pub fn rect_shape(
        &mut self,
        x0: i32,
        y0: i32,
        x1: i32,
        y1: i32,
        width: f32,
        color: u32,
        filled: bool,
    ) {
        let (xa, xb) = (x0.min(x1), x0.max(x1));
        let (ya, yb) = (y0.min(y1), y0.max(y1));
        if filled {
            // Clip the loop to the canvas; the drag box may be
            // far larger than (or entirely off) the canvas.
            for y in ya.max(0)..=yb.min(self.height as i32 - 1) {
                for x in xa.max(0)..=xb.min(self.width as i32 - 1) {
                    self.set(x, y, color);
                }
            }
        } else {
            if !width.is_finite() || width <= 0.0 {
                return;
            }
            let w = width;
            self.line_shape(xa as f32, ya as f32, xb as f32, ya as f32, w, color);
            self.line_shape(xb as f32, ya as f32, xb as f32, yb as f32, w, color);
            self.line_shape(xb as f32, yb as f32, xa as f32, yb as f32, w, color);
            self.line_shape(xa as f32, yb as f32, xa as f32, ya as f32, w, color);
        }
    }

    pub fn ellipse_shape(
        &mut self,
        x0: i32,
        y0: i32,
        x1: i32,
        y1: i32,
        width: f32,
        color: u32,
        filled: bool,
    ) {
        let (xa, xb) = (x0.min(x1) as f32, x0.max(x1) as f32);
        let (ya, yb) = (y0.min(y1) as f32, y0.max(y1) as f32);
        let (cx, cy) = ((xa + xb) / 2.0, (ya + yb) / 2.0);
        let (rx, ry) = (((xb - xa) / 2.0).max(0.5), ((yb - ya) / 2.0).max(0.5));
        if filled {
            for y in (ya as i32).max(0)..=(yb as i32).min(self.height as i32 - 1) {
                for x in (xa as i32).max(0)..=(xb as i32).min(self.width as i32 - 1) {
                    let nx = (x as f32 + 0.5 - cx) / rx;
                    let ny = (y as f32 + 0.5 - cy) / ry;
                    if nx * nx + ny * ny <= 1.0 {
                        self.set(x, y, color);
                    }
                }
            }
        } else {
            // Stamp along the parametric curve.
            let circumference = std::f32::consts::PI * (rx + ry);
            // Cap the sample count: segments between samples
            // are stroked, so a huge ellipse stays continuous
            // (and near-straight across the canvas) without
            // billions of samples.
            let steps = (circumference * 2.0).ceil().clamp(24.0, 32768.0) as i32;
            let mut prev: Option<(f32, f32)> = None;
            for i in 0..=steps {
                let a = i as f32 / steps as f32 * std::f32::consts::TAU;
                let pt = (cx + a.cos() * rx, cy + a.sin() * ry);
                if let Some((px, py)) = prev {
                    self.line_shape(px, py, pt.0, pt.1, width, color);
                }
                prev = Some(pt);
            }
        }
    }

    /// Flood fill from (x, y): replaces the connected region
    /// whose colour is within `tolerance` (per channel) of the
    /// seed colour. Returns pixels changed.
    ///
    /// Scanline span fill: each horizontal run is filled in
    /// one pass and only run starts are queued, so the work
    /// stack stays proportional to the number of runs rather
    /// than pushing every pixel's four neighbours (which on a
    /// large uniform canvas queued several entries per pixel).
    /// Tolerance is always measured against the seed colour,
    /// never the neighbouring pixel, so a slow gradient cannot
    /// leak the fill across the whole image.
    pub fn flood_fill(&mut self, x: i32, y: i32, color: u32, tolerance: u8) -> usize {
        // A hand-built canvas whose buffer disagrees with
        // its dimensions would index out of bounds below.
        if self.width == 0
            || self.height == 0
            || self.width > MAX_CANVAS_DIM
            || self.height > MAX_CANVAS_DIM
            || self.pixels.len() as u64 != self.width as u64 * self.height as u64
        {
            return 0;
        }
        let Some(seed) = self.get(x, y) else {
            return 0;
        };
        // Alpha-0 stored RGB is not a colour (proof round
        // 12): canonicalise seed, candidates and the fill
        // colour, as selection_mask::from_color does, so
        // one transparent region is one region.
        let canon = |px: u32| if px >> 24 == 0 { 0 } else { px };
        let seed = canon(seed);
        let color = canon(color);
        let close = |px: u32| -> bool {
            let px = canon(px);
            [24u32, 16, 8, 0].iter().all(|shift| {
                let a = ((px >> shift) & 0xff) as i32;
                let b = ((seed >> shift) & 0xff) as i32;
                (a - b).abs() <= tolerance as i32
            })
        };
        let (w, h) = (self.width as i32, self.height as i32);
        // A filled pixel may still be within tolerance of the
        // seed (when `color` is), so "already filled" cannot be
        // inferred from the pixel value alone.
        let mut visited = vec![false; self.pixels.len()];
        let mut stack = vec![(x, y)];
        let mut changed = 0usize;
        while let Some((sx, sy)) = stack.pop() {
            if sy < 0 || sy >= h {
                continue;
            }
            // Walk to the left edge of this run.
            let mut lx = sx;
            while lx >= 0 {
                let i = (sy * w + lx) as usize;
                if visited[i] || !close(self.pixels[i]) {
                    break;
                }
                lx -= 1;
            }
            lx += 1;
            let mut span_up = false;
            let mut span_down = false;
            let mut cx = lx;
            while cx < w {
                let i = (sy * w + cx) as usize;
                if visited[i] || !close(self.pixels[i]) {
                    break;
                }
                visited[i] = true;
                if self.pixels[i] != color {
                    changed += 1;
                }
                self.pixels[i] = color;
                // Queue one seed per contiguous run above/below.
                if sy > 0 {
                    let above = ((sy - 1) * w + cx) as usize;
                    let open = !visited[above] && close(self.pixels[above]);
                    if open && !span_up {
                        stack.push((cx, sy - 1));
                        span_up = true;
                    } else if !open {
                        span_up = false;
                    }
                }
                if sy + 1 < h {
                    let below = ((sy + 1) * w + cx) as usize;
                    let open = !visited[below] && close(self.pixels[below]);
                    if open && !span_down {
                        stack.push((cx, sy + 1));
                        span_down = true;
                    } else if !open {
                        span_down = false;
                    }
                }
                cx += 1;
            }
        }
        changed
    }

    /// Resize keeping the top-left anchored; new area gets
    /// `background`. Dimensions outside
    /// `1..=MAX_CANVAS_DIM` refuse unmutated (proof21).
    pub fn resize(&mut self, width: u32, height: u32, background: u32) {
        if width == 0 || height == 0 || width > MAX_CANVAS_DIM || height > MAX_CANVAS_DIM {
            return;
        }
        let mut next = Canvas::new(width, height, background);
        let copy_w = width.min(self.width);
        let copy_h = height.min(self.height);
        for y in 0..copy_h {
            for x in 0..copy_w {
                // Through `get`: a truncated source keeps the
                // pixels it has instead of panicking.
                if let Some(src) = self.get(x as i32, y as i32) {
                    next.pixels[(y * width + x) as usize] = src;
                }
            }
        }
        *self = next;
    }

    /// Resize keeping the old image at (`offset_x`,
    /// `offset_y`) in the new canvas (negative offsets crop
    /// the top/left). New area is `background`. Dimensions
    /// outside 1..=MAX_CANVAS_DIM refuse as in `resize`.
    pub fn resize_anchored(
        &mut self,
        width: u32,
        height: u32,
        background: u32,
        offset_x: i32,
        offset_y: i32,
    ) {
        if width == 0 || height == 0 || width > MAX_CANVAS_DIM || height > MAX_CANVAS_DIM {
            return;
        }
        let mut next = Canvas::new(width, height, background);
        // Iterate the destination and map back, in i64:
        // iterating forged source dims (pub fields, e.g.
        // 2e9 x 8192 over an empty buffer) hung for
        // ~1e13 iterations despite the bounded destination.
        for dy in 0..height as i64 {
            let y = dy - offset_y as i64;
            if y < 0 || y >= self.height as i64 {
                continue;
            }
            for dx in 0..width as i64 {
                let x = dx - offset_x as i64;
                if x < 0 || x >= self.width as i64 {
                    continue;
                }
                if let Some(src) = self.get(x as i32, y as i32) {
                    next.pixels[(dy as u32 * width + dx as u32) as usize] = src;
                }
            }
        }
        *self = next;
    }

    pub fn flip_horizontal(&mut self) {
        if !self.buffer_matches() {
            return;
        }
        let w = self.width as usize;
        for y in 0..self.height as usize {
            self.pixels[y * w..(y + 1) * w].reverse();
        }
    }

    pub fn flip_vertical(&mut self) {
        if !self.buffer_matches() {
            return;
        }
        let w = self.width as usize;
        let h = self.height as usize;
        for y in 0..h / 2 {
            for x in 0..w {
                self.pixels.swap(y * w + x, (h - 1 - y) * w + x);
            }
        }
    }

    pub fn rotate_90_cw(&mut self) {
        // A truncated buffer would index past the end (and
        // then swap dimensions into a still-broken canvas).
        if !self.buffer_matches()
            && !(self.pixels.is_empty() && (self.width == 0 || self.height == 0))
        {
            return;
        }
        let (w, h) = (self.width, self.height);
        let mut next = vec![0u32; self.pixels.len()];
        for y in 0..h {
            for x in 0..w {
                // (x, y) -> (h-1-y, x) in an h-wide, w-tall canvas.
                next[(x * h + (h - 1 - y)) as usize] = self.pixels[(y * w + x) as usize];
            }
        }
        self.width = h;
        self.height = w;
        self.pixels = next;
    }

    pub fn rotate_90_ccw(&mut self) {
        // A truncated buffer would index past the end (and
        // then swap dimensions into a still-broken canvas).
        if !self.buffer_matches()
            && !(self.pixels.is_empty() && (self.width == 0 || self.height == 0))
        {
            return;
        }
        let (w, h) = (self.width, self.height);
        let mut next = vec![0u32; self.pixels.len()];
        for y in 0..h {
            for x in 0..w {
                // (x, y) -> (y, w-1-x) in an h-wide, w-tall canvas.
                next[((w - 1 - x) * h + y) as usize] = self.pixels[(y * w + x) as usize];
            }
        }
        self.width = h;
        self.height = w;
        self.pixels = next;
    }

    /// Bilinear resample to `width` x `height` (each in
    /// `1..=MAX_CANVAS_DIM`), in premultiplied alpha.
    /// Destination pixel centres map back into source
    /// space, so halving averages each 2x2 block and
    /// doubling stays smooth without ringing. An
    /// inconsistent source or out-of-range destination
    /// reads as the empty refusal canvas (proof21).
    pub fn scaled(&self, width: u32, height: u32) -> Canvas {
        if !self.is_consistent()
            || width == 0
            || height == 0
            || width > MAX_CANVAS_DIM
            || height > MAX_CANVAS_DIM
        {
            return Canvas::new(0, 0, 0);
        }
        let (dw, dh) = (width, height);
        let mut out = Canvas::new(dw, dh, 0);
        for dy in 0..dh {
            let sy = ((dy as f32 + 0.5) * self.height as f32 / dh as f32 - 0.5)
                .clamp(0.0, (self.height - 1) as f32);
            let y0 = sy.floor() as u32;
            let y1 = (y0 + 1).min(self.height - 1);
            let fy = sy - y0 as f32;
            for dx in 0..dw {
                let sx = ((dx as f32 + 0.5) * self.width as f32 / dw as f32 - 0.5)
                    .clamp(0.0, (self.width - 1) as f32);
                let x0 = sx.floor() as u32;
                let x1 = (x0 + 1).min(self.width - 1);
                let fx = sx - x0 as f32;
                // Premultiplied sums: [a, r*a, g*a, b*a] / 255.
                let mut acc = [0f32; 4];
                for (px, weight) in [
                    (
                        self.get(x0 as i32, y0 as i32).unwrap_or(0),
                        (1.0 - fx) * (1.0 - fy),
                    ),
                    (self.get(x1 as i32, y0 as i32).unwrap_or(0), fx * (1.0 - fy)),
                    (self.get(x0 as i32, y1 as i32).unwrap_or(0), (1.0 - fx) * fy),
                    (self.get(x1 as i32, y1 as i32).unwrap_or(0), fx * fy),
                ] {
                    let a = ((px >> 24) & 0xff) as f32;
                    acc[0] += a * weight;
                    for (i, shift) in [16u32, 8, 0].iter().enumerate() {
                        acc[i + 1] += ((px >> shift) & 0xff) as f32 * a / 255.0 * weight;
                    }
                }
                let a = acc[0].round().clamp(0.0, 255.0) as u32;
                let px = if a == 0 {
                    0
                } else {
                    let chan = |v: f32| (v * 255.0 / acc[0]).round().clamp(0.0, 255.0) as u32;
                    (a << 24) | (chan(acc[1]) << 16) | (chan(acc[2]) << 8) | chan(acc[3])
                };
                out.pixels[(dy * dw + dx) as usize] = px;
            }
        }
        out
    }

    /// Rotate by `degrees` (positive clockwise, screen
    /// coordinates) about the centre, returning the smallest
    /// axis-aligned canvas that holds the result. Inverse
    /// mapping with bilinear sampling in premultiplied
    /// alpha; samples outside the source are transparent,
    /// so edges anti-alias and the bounding-box corners are
    /// transparent. A non-finite angle, an inconsistent
    /// source, or a result past the dimension cap reads as
    /// the empty refusal canvas (proof21), never a cropped
    /// or 1x1 fake.
    pub fn rotated(&self, degrees: f32) -> Canvas {
        if !degrees.is_finite() || !self.is_consistent() {
            return Canvas::new(0, 0, 0);
        }
        // Normalise first (proof round 12): a huge finite
        // angle overflowed to_radians to inf, sin_cos to
        // NaN, and dimensions collapsed to 1x1.
        let rad = degrees.rem_euclid(360.0).to_radians();
        let (sin, cos) = rad.sin_cos();
        let (w, h) = (self.width as f32, self.height as f32);
        // The epsilon keeps exact multiples of 90 degrees
        // from growing a spurious pixel row/column to
        // floating-point dust in sin/cos.
        let dw = ((w * cos.abs() + h * sin.abs()) - 1e-4).ceil().max(1.0) as u32;
        let dh = ((w * sin.abs() + h * cos.abs()) - 1e-4).ceil().max(1.0) as u32;
        if dw > MAX_CANVAS_DIM || dh > MAX_CANVAS_DIM {
            return Canvas::new(0, 0, 0);
        }
        let mut out = Canvas::new(dw, dh, 0);
        // Pixel-centre convention: centres of source and
        // destination coincide.
        let (scx, scy) = ((w - 1.0) / 2.0, (h - 1.0) / 2.0);
        let (dcx, dcy) = ((dw as f32 - 1.0) / 2.0, (dh as f32 - 1.0) / 2.0);
        for dy in 0..dh {
            for dx in 0..dw {
                let (ox, oy) = (dx as f32 - dcx, dy as f32 - dcy);
                // Inverse of the clockwise rotation.
                let sx = scx + ox * cos + oy * sin;
                let sy = scy - ox * sin + oy * cos;
                let x0 = sx.floor() as i32;
                let y0 = sy.floor() as i32;
                let (fx, fy) = (sx - x0 as f32, sy - y0 as f32);
                // Premultiplied sums, as in `scaled`; neighbours
                // outside the source contribute nothing, which
                // is what fades the alpha at the edges.
                let mut acc = [0f32; 4];
                for (px, weight) in [
                    (self.get(x0, y0), (1.0 - fx) * (1.0 - fy)),
                    (self.get(x0 + 1, y0), fx * (1.0 - fy)),
                    (self.get(x0, y0 + 1), (1.0 - fx) * fy),
                    (self.get(x0 + 1, y0 + 1), fx * fy),
                ] {
                    let Some(px) = px else { continue };
                    let a = ((px >> 24) & 0xff) as f32;
                    acc[0] += a * weight;
                    for (i, shift) in [16u32, 8, 0].iter().enumerate() {
                        acc[i + 1] += ((px >> shift) & 0xff) as f32 * a / 255.0 * weight;
                    }
                }
                let a = acc[0].round().clamp(0.0, 255.0) as u32;
                out.pixels[(dy * dw + dx) as usize] = if a == 0 {
                    0
                } else {
                    let chan = |v: f32| (v * 255.0 / acc[0]).round().clamp(0.0, 255.0) as u32;
                    (a << 24) | (chan(acc[1]) << 16) | (chan(acc[2]) << 8) | chan(acc[3])
                };
            }
        }
        out
    }

    /// Shear by `degrees` about the centre, returning the
    /// smallest axis-aligned canvas that holds the result.
    /// Horizontal shear shifts each row sideways by
    /// tan(degrees) * (row - centre row); vertical shear
    /// shifts each column down likewise. Inverse mapping
    /// with bilinear sampling in premultiplied alpha, as in
    /// `rotated`; samples outside the source are
    /// transparent. A non-finite or >= 80 degree angle, an
    /// inconsistent source, or a result past the dimension
    /// cap reads as the empty refusal canvas (proof21).
    pub fn skewed(&self, horizontal: bool, degrees: f32) -> Canvas {
        if !degrees.is_finite() || degrees.abs() >= 80.0 || !self.is_consistent() {
            return Canvas::new(0, 0, 0);
        }
        let t = degrees.to_radians().tan();
        let (w, h) = (self.width as f32, self.height as f32);
        let (dw, dh) = if horizontal {
            (
                ((w + t.abs() * (h - 1.0)) - 1e-4).ceil().max(1.0) as u32,
                self.height,
            )
        } else {
            (
                self.width,
                ((h + t.abs() * (w - 1.0)) - 1e-4).ceil().max(1.0) as u32,
            )
        };
        if dw > MAX_CANVAS_DIM || dh > MAX_CANVAS_DIM {
            return Canvas::new(0, 0, 0);
        }
        let mut out = Canvas::new(dw, dh, 0);
        let (scx, scy) = ((w - 1.0) / 2.0, (h - 1.0) / 2.0);
        let (dcx, dcy) = ((dw as f32 - 1.0) / 2.0, (dh as f32 - 1.0) / 2.0);
        for dy in 0..dh {
            for dx in 0..dw {
                let (ox, oy) = (dx as f32 - dcx, dy as f32 - dcy);
                // Inverse shear: undo the row/column shift.
                let (sx, sy) = if horizontal {
                    (scx + ox - t * oy, scy + oy)
                } else {
                    (scx + ox, scy + oy - t * ox)
                };
                let x0 = sx.floor() as i32;
                let y0 = sy.floor() as i32;
                let (fx, fy) = (sx - x0 as f32, sy - y0 as f32);
                let mut acc = [0f32; 4];
                for (px, weight) in [
                    (self.get(x0, y0), (1.0 - fx) * (1.0 - fy)),
                    (self.get(x0 + 1, y0), fx * (1.0 - fy)),
                    (self.get(x0, y0 + 1), (1.0 - fx) * fy),
                    (self.get(x0 + 1, y0 + 1), fx * fy),
                ] {
                    let Some(px) = px else { continue };
                    let a = ((px >> 24) & 0xff) as f32;
                    acc[0] += a * weight;
                    for (i, shift) in [16u32, 8, 0].iter().enumerate() {
                        acc[i + 1] += ((px >> shift) & 0xff) as f32 * a / 255.0 * weight;
                    }
                }
                let a = acc[0].round().clamp(0.0, 255.0) as u32;
                out.pixels[(dy * dw + dx) as usize] = if a == 0 {
                    0
                } else {
                    let chan = |v: f32| (v * 255.0 / acc[0]).round().clamp(0.0, 255.0) as u32;
                    (a << 24) | (chan(acc[1]) << 16) | (chan(acc[2]) << 8) | chan(acc[3])
                };
            }
        }
        out
    }

    pub fn invert(&mut self) {
        for px in &mut self.pixels {
            // Fully transparent pixels stay canonical
            // transparent black: stored RGB is invisible and
            // must not be inverted into a visible-looking
            // stored colour (proof round 5).
            *px = if *px >> 24 == 0 {
                0
            } else {
                (*px & 0xff00_0000) | (!*px & 0x00ff_ffff)
            };
        }
    }

    pub fn grayscale(&mut self) {
        for px in &mut self.pixels {
            if *px >> 24 == 0 {
                *px = 0;
                continue;
            }
            let (r, g, b) = (
                ((*px >> 16) & 0xff) as f32,
                ((*px >> 8) & 0xff) as f32,
                (*px & 0xff) as f32,
            );
            let lum = (0.2126 * r + 0.7152 * g + 0.0722 * b).round() as u32;
            *px = (*px & 0xff00_0000) | (lum << 16) | (lum << 8) | lum;
        }
    }

    /// Simple 3x3 box blur, one pass. Averaged in
    /// premultiplied alpha (like `scaled`), so the RGB stored
    /// in fully transparent pixels cannot tint opaque
    /// neighbours; a fully transparent neighbourhood stays
    /// transparent black.
    pub fn blur(&mut self) {
        if !self.buffer_matches() {
            return;
        }
        let (w, h) = (self.width as i32, self.height as i32);
        let src = self.pixels.clone();
        let sample = |x: i32, y: i32| -> u32 {
            let x = x.clamp(0, w - 1);
            let y = y.clamp(0, h - 1);
            src[(y * w + x) as usize]
        };
        for y in 0..h {
            for x in 0..w {
                // [sum a, sum r*a, sum g*a, sum b*a]
                let mut sums = [0u32; 4];
                for dy in -1..=1 {
                    for dx in -1..=1 {
                        let px = sample(x + dx, y + dy);
                        let a = (px >> 24) & 0xff;
                        sums[0] += a;
                        for (i, shift) in [16u32, 8, 0].iter().enumerate() {
                            sums[i + 1] += ((px >> shift) & 0xff) * a;
                        }
                    }
                }
                let a = (sums[0] + 4) / 9;
                // Rounded alpha 0 is canonical transparent,
                // not stored RGB under alpha 0 (proof 12).
                self.pixels[(y * w + x) as usize] = if a == 0 {
                    0
                } else {
                    let chan = |v: u32| ((v + sums[0] / 2) / sums[0]).min(255);
                    (a << 24) | (chan(sums[1]) << 16) | (chan(sums[2]) << 8) | chan(sums[3])
                };
            }
        }
    }
    /// Erase alpha towards transparency (upper layers). `strength`
    /// 0..1 is the fraction of alpha removed at the stamp centre.
    pub fn erase_stamp(&mut self, cx: f32, cy: f32, radius: f32, strength: f32) {
        if !cx.is_finite()
            || !cy.is_finite()
            || !radius.is_finite()
            || radius <= 0.0
            || !(0.0..=1.0).contains(&strength)
        {
            return;
        }
        let r = radius;
        let x0 = ((cx - r - 1.0).floor() as i32).max(0);
        let x1 = ((cx + r + 1.0).ceil() as i32).min(self.width as i32 - 1);
        let y0 = ((cy - r - 1.0).floor() as i32).max(0);
        let y1 = ((cy + r + 1.0).ceil() as i32).min(self.height as i32 - 1);
        for y in y0..=y1 {
            for x in x0..=x1 {
                let dx = x as f32 + 0.5 - cx;
                let dy = y as f32 + 0.5 - cy;
                if (dx * dx + dy * dy).sqrt() > r {
                    continue;
                }
                let i = (y as u64 * self.width as u64 + x as u64) as usize;
                let Some(&px) = self.pixels.get(i) else {
                    continue;
                };
                let a = ((px >> 24) & 0xff) as f32 * (1.0 - strength);
                self.pixels[i] = if a < 0.5 {
                    0
                } else {
                    (px & 0x00ff_ffff) | ((a.round() as u32) << 24)
                };
            }
        }
    }

    pub fn erase_stroke(&mut self, ax: f32, ay: f32, bx: f32, by: f32, radius: f32) {
        if !radius.is_finite() || radius <= 0.0 {
            return;
        }
        let r = radius;
        let Some((t0, t1)) = clip_segment(
            ax,
            ay,
            bx,
            by,
            -r - 1.0,
            -r - 1.0,
            self.width as f32 + r + 1.0,
            self.height as f32 + r + 1.0,
        ) else {
            return;
        };
        let dist =
            ((bx as f64 - ax as f64).powi(2) + (by as f64 - ay as f64).powi(2)).sqrt() * (t1 - t0);
        let steps = (dist / (r * 0.35).max(0.6) as f64).ceil().max(1.0) as i32;
        for i in 0..=steps {
            let t = t0 + (t1 - t0) * i as f64 / steps as f64;
            self.erase_stamp(
                (ax as f64 + (bx as f64 - ax as f64) * t) as f32,
                (ay as f64 + (by as f64 - ay as f64) * t) as f32,
                r,
                1.0,
            );
        }
    }

    /// Airbrush: deterministic pseudo-random speckle inside the
    /// radius (xorshift seeded by the caller, so strokes are
    /// reproducible in tests). `density` is dots per stamp.
    #[allow(clippy::too_many_arguments)]
    pub fn spray(
        &mut self,
        cx: f32,
        cy: f32,
        radius: f32,
        color: u32,
        density: u32,
        seed: &mut u64,
    ) {
        // Negative radius and over-cap density refuse
        // whole (seed unconsumed) instead of abs()/truncating
        // into a different spray (proof21).
        if !cx.is_finite()
            || !cy.is_finite()
            || !radius.is_finite()
            || radius < 0.0
            || density > (1 << 20)
        {
            return;
        }
        if *seed == 0 {
            *seed = 0x9e37_79b9_7f4a_7c15;
        }
        let mut next = move || {
            let mut s = *seed;
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            *seed = s;
            (s >> 32) as u32
        };
        for _ in 0..density {
            // Rejection-sample a point in the disc.
            let (dx, dy) = loop {
                let dx = (next() % 2001) as f32 / 1000.0 - 1.0;
                let dy = (next() % 2001) as f32 / 1000.0 - 1.0;
                if dx * dx + dy * dy <= 1.0 {
                    break (dx, dy);
                }
            };
            self.set(
                (cx + dx * radius).round() as i32,
                (cy + dy * radius).round() as i32,
                color,
            );
        }
    }

    /// Filled or outlined triangle inside the drag box
    /// (apex top-centre, base along the bottom edge).
    #[allow(clippy::too_many_arguments)]
    pub fn triangle_shape(
        &mut self,
        x0: i32,
        y0: i32,
        x1: i32,
        y1: i32,
        width: f32,
        color: u32,
        filled: bool,
    ) {
        let (xa, xb) = (x0.min(x1) as f32, x0.max(x1) as f32);
        let (ya, yb) = (y0.min(y1) as f32, y0.max(y1) as f32);
        let apex = ((xa + xb) / 2.0, ya);
        if filled {
            self.polygon_shape(&[apex, (xa, yb), (xb, yb)], color);
        } else {
            self.line_shape(apex.0, apex.1, xa, yb, width, color);
            self.line_shape(xa, yb, xb, yb, width, color);
            self.line_shape(xb, yb, apex.0, apex.1, width, color);
        }
    }

    /// Filled polygon (even-odd scanline fill).
    pub fn polygon_shape(&mut self, points: &[(f32, f32)], color: u32) {
        // Point cap charged before the scan: rows x points
        // was unbounded work on a hostile list (proof21).
        if points.len() < 3
            || points.len() > 100_000
            || points.iter().any(|p| !p.0.is_finite() || !p.1.is_finite())
        {
            return;
        }
        // Scan only rows the canvas has, however large the
        // polygon's bounding box is.
        let min_y = (points.iter().map(|p| p.1).fold(f32::MAX, f32::min).floor() as i32).max(0);
        let max_y = (points.iter().map(|p| p.1).fold(f32::MIN, f32::max).ceil() as i32)
            .min(self.height as i32 - 1);
        for y in min_y..=max_y {
            let cy = y as f32 + 0.5;
            let mut nodes: Vec<f32> = Vec::new();
            for i in 0..points.len() {
                let (ax, ay) = points[i];
                let (bx, by) = points[(i + 1) % points.len()];
                if (ay <= cy && by > cy) || (by <= cy && ay > cy) {
                    nodes.push(ax + (cy - ay) / (by - ay) * (bx - ax));
                }
            }
            nodes.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            for pair in nodes.as_chunks::<2>().0 {
                let x_start = (pair[0].ceil() as i32).max(0);
                let x_end = (pair[1].ceil() as i32).min(self.width as i32);
                for x in x_start..x_end {
                    if (x as f32) < pair[1] {
                        self.set(x, y, color);
                    }
                }
            }
        }
    }

    /// Five-point star inside the drag box.
    #[allow(clippy::too_many_arguments)]
    pub fn star_shape(
        &mut self,
        x0: i32,
        y0: i32,
        x1: i32,
        y1: i32,
        width: f32,
        color: u32,
        filled: bool,
    ) {
        // i64 intermediates: drag-box extremes overflow i32
        // in `(min + max)` / `(x1 - x0)` arithmetic.
        let cx = (x0.min(x1) as i64 + x0.max(x1) as i64) as f32 / 2.0;
        let cy = (y0.min(y1) as i64 + y0.max(y1) as i64) as f32 / 2.0;
        let outer = ((x1 as i64 - x0 as i64)
            .abs()
            .min((y1 as i64 - y0 as i64).abs())) as f32
            / 2.0;
        let inner = outer * 0.45;
        let mut pts = Vec::with_capacity(10);
        for i in 0..10 {
            let r = if i % 2 == 0 { outer } else { inner };
            let a = -std::f32::consts::FRAC_PI_2 + i as f32 * std::f32::consts::TAU / 10.0;
            pts.push((cx + a.cos() * r, cy + a.sin() * r));
        }
        if filled {
            self.polygon_shape(&pts, color);
        } else {
            for i in 0..10 {
                let a = pts[i];
                let b = pts[(i + 1) % 10];
                self.line_shape(a.0, a.1, b.0, b.1, width, color);
            }
        }
    }

    /// Rounded rectangle inside the drag box; corner radius is a
    /// quarter of the shorter side.
    #[allow(clippy::too_many_arguments)]
    pub fn rounded_rect_shape(
        &mut self,
        x0: i32,
        y0: i32,
        x1: i32,
        y1: i32,
        width: f32,
        color: u32,
        filled: bool,
    ) {
        let (xa, xb) = (x0.min(x1) as f32, x0.max(x1) as f32);
        let (ya, yb) = (y0.min(y1) as f32, y0.max(y1) as f32);
        let r = ((xb - xa).min(yb - ya) / 4.0).max(1.0);
        let inside = |x: f32, y: f32, inset: f32| -> bool {
            let (xa, xb, ya, yb) = (xa + inset, xb - inset, ya + inset, yb - inset);
            let rr = (r - inset).max(0.0);
            if x < xa || x > xb || y < ya || y > yb {
                return false;
            }
            let cx = x.clamp(xa + rr, xb - rr);
            let cy = y.clamp(ya + rr, yb - rr);
            (x - cx).powi(2) + (y - cy).powi(2) <= rr * rr + 0.5
        };
        if !filled && (!width.is_finite() || width <= 0.0) {
            return;
        }
        for y in (ya as i32).max(0)..=(yb as i32).min(self.height as i32 - 1) {
            for x in (xa as i32).max(0)..=(xb as i32).min(self.width as i32 - 1) {
                let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);
                if inside(fx, fy, 0.0) && (filled || !inside(fx, fy, width)) {
                    self.set(x, y, color);
                }
            }
        }
    }

    /// Linear gradient fill of a rectangle, `from` at the start
    /// edge to `to` at the end edge (horizontal or vertical).
    #[allow(clippy::too_many_arguments)]
    pub fn gradient_rect(
        &mut self,
        x0: i32,
        y0: i32,
        x1: i32,
        y1: i32,
        from: u32,
        to: u32,
        vertical: bool,
    ) {
        let (xa, xb) = (x0.min(x1), x0.max(x1));
        let (ya, yb) = (y0.min(y1), y0.max(y1));
        let span = if vertical {
            (yb as i64 - ya as i64).max(1)
        } else {
            (xb as i64 - xa as i64).max(1)
        } as f32;
        for y in ya.max(0)..=yb.min(self.height as i32 - 1) {
            for x in xa.max(0)..=xb.min(self.width as i32 - 1) {
                let t = if vertical {
                    (y as i64 - ya as i64) as f32 / span
                } else {
                    (x as i64 - xa as i64) as f32 / span
                };
                self.set(x, y, lerp_color(from, to, t));
            }
        }
    }

    /// Copy a region out as its own canvas (selection copy).
    pub fn copy_region(&self, sel: crate::document::Selection) -> Option<Canvas> {
        let sel = sel.clipped(self.width, self.height)?;
        // A selection clipped to a hostile oversized canvas
        // can exceed the canvas cap; `Canvas::new` would
        // clamp the output and the stride would no longer
        // match the selection. Refuse instead.
        if sel.width > MAX_CANVAS_DIM || sel.height > MAX_CANVAS_DIM {
            return None;
        }
        let mut out = Canvas::new(sel.width, sel.height, 0);
        for y in 0..sel.height as i32 {
            for x in 0..sel.width as i32 {
                if let Some(px) = self.get(sel.x + x, sel.y + y) {
                    out.pixels[(y as u32 * out.width + x as u32) as usize] = px;
                }
            }
        }
        Some(out)
    }

    /// Replace a region with a solid colour (selection delete/cut).
    pub fn fill_region(&mut self, sel: crate::document::Selection, color: u32) {
        if let Some(sel) = sel.clipped(self.width, self.height) {
            for y in sel.y as i64..sel.y as i64 + sel.height as i64 {
                for x in sel.x as i64..sel.x as i64 + sel.width as i64 {
                    let i = (y * self.width as i64 + x) as usize;
                    if let Some(px) = self.pixels.get_mut(i) {
                        *px = color;
                    }
                }
            }
        }
    }

    /// Paste a fragment with its top-left at (x, y), blending alpha.
    pub fn paste(&mut self, src: &Canvas, x: i32, y: i32) {
        // Iterate only the source/destination intersection:
        // a hostile source declaring u32::MAX dimensions
        // must not loop over coordinates that can never land.
        let sx0 = (-(x as i64)).max(0);
        let sy0 = (-(y as i64)).max(0);
        let sx1 = (self.width as i64 - x as i64).min(src.width as i64);
        let sy1 = (self.height as i64 - y as i64).min(src.height as i64);
        for sy in sy0..sy1 {
            for sx in sx0..sx1 {
                if let Some(px) = src.get(sx as i32, sy as i32) {
                    self.set((x as i64 + sx) as i32, (y as i64 + sy) as i32, px);
                }
            }
        }
    }

    /// Crop to a selection (canvas shrinks to the region).
    pub fn crop(&mut self, sel: crate::document::Selection) -> bool {
        match self.copy_region(sel) {
            Some(region) => {
                *self = region;
                true
            }
            None => false,
        }
    }

    /// Transform the contents of `sel` in place and return the
    /// selection's new rectangle.
    ///
    /// Semantics, deliberately simple and lossless where the
    /// transform allows: the clipped region is lifted out, the
    /// original rectangle is cleared to `clear` (the caller
    /// passes the background colour on the bottom layer and
    /// transparent above it, as cut/delete do), and the
    /// transformed fragment *replaces* pixels in its new
    /// bounding box — it is not alpha-blended over what was
    /// there, so flips/rotations/moves preserve every pixel
    /// exactly, semi-transparent ones included. Rotate and
    /// uniform scale keep the selection centre (within a
    /// pixel); `ScaleTo` lands in its destination rectangle
    /// (the drag-handle case); move shifts by whole pixels.
    ///
    /// Free-angle rotation is the one exception to replace
    /// semantics: its fragment is composited over the
    /// bounding box (after the origin is cleared), so
    /// anti-aliased edges blend with what is underneath and
    /// the uncovered corners are left untouched instead of
    /// being wiped to transparent.
    ///
    /// Returns `None` *without mutating* when the selection
    /// misses the canvas, the scale factor is not finite and
    /// positive, the rotation angle is not finite, or the
    /// transformed bounding box would leave the canvas —
    /// contents are never silently clipped.
    pub fn transform_region(
        &mut self,
        sel: crate::document::Selection,
        transform: SelectionTransform,
        clear: u32,
    ) -> Option<crate::document::Selection> {
        let transform = transform.canonical();
        let sel = sel.clipped(self.width, self.height)?;
        // Refuse before resampling: a hostile ScaleTo/Rotate/
        // Skew must not allocate a huge fragment only to be
        // refused for leaving the canvas (and rotated/skewed
        // clamp at MAX_CANVAS_DIM, which would silently crop
        // instead of refusing).
        let dest_dims: Option<(u32, u32)> = match transform {
            SelectionTransform::Rotate(degrees) if degrees.is_finite() && degrees != 180.0 => {
                let rad = degrees.rem_euclid(360.0).to_radians();
                let (sin, cos) = rad.sin_cos();
                let (w, h) = (sel.width as f32, sel.height as f32);
                Some((
                    ((w * cos.abs() + h * sin.abs()) - 1e-4).ceil().max(1.0) as u32,
                    ((w * sin.abs() + h * cos.abs()) - 1e-4).ceil().max(1.0) as u32,
                ))
            }
            SelectionTransform::SkewHorizontal(degrees)
                if degrees.is_finite() && degrees.abs() < 80.0 =>
            {
                let t = degrees.to_radians().tan().abs();
                Some((
                    ((sel.width as f32 + t * (sel.height as f32 - 1.0)) - 1e-4)
                        .ceil()
                        .max(1.0) as u32,
                    sel.height,
                ))
            }
            SelectionTransform::SkewVertical(degrees)
                if degrees.is_finite() && degrees.abs() < 80.0 =>
            {
                let t = degrees.to_radians().tan().abs();
                Some((
                    sel.width,
                    ((sel.height as f32 + t * (sel.width as f32 - 1.0)) - 1e-4)
                        .ceil()
                        .max(1.0) as u32,
                ))
            }
            SelectionTransform::Scale(factor) if factor.is_finite() && factor > 0.0 => Some((
                ((sel.width as f32 * factor).round() as u32).max(1),
                ((sel.height as f32 * factor).round() as u32).max(1),
            )),
            SelectionTransform::ScaleTo(dest) => Some((dest.width, dest.height)),
            _ => None,
        };
        if let Some((dw, dh)) = dest_dims {
            if dw > self.width || dh > self.height {
                return None;
            }
            if let SelectionTransform::ScaleTo(dest) = transform {
                if dest.x < 0
                    || dest.y < 0
                    || dest.x as i64 + dest.width as i64 > self.width as i64
                    || dest.y as i64 + dest.height as i64 > self.height as i64
                {
                    return None;
                }
            } else {
                let dest = centred(sel, dw, dh);
                if dest.x < 0
                    || dest.y < 0
                    || dest.x as i64 + dest.width as i64 > self.width as i64
                    || dest.y as i64 + dest.height as i64 > self.height as i64
                {
                    return None;
                }
            }
        }
        let mut frag = self.copy_region(sel)?;
        let mut composite = false;
        let dest = match transform {
            SelectionTransform::FlipHorizontal => {
                frag.flip_horizontal();
                sel
            }
            SelectionTransform::FlipVertical => {
                frag.flip_vertical();
                sel
            }
            SelectionTransform::Rotate90Cw => {
                frag.rotate_90_cw();
                centred(sel, frag.width, frag.height)
            }
            SelectionTransform::Rotate90Ccw => {
                frag.rotate_90_ccw();
                centred(sel, frag.width, frag.height)
            }
            SelectionTransform::Rotate(degrees) => {
                if !degrees.is_finite() {
                    return None;
                }
                if degrees == 180.0 {
                    // Exact both-flips; resampling would blend
                    // semi-transparent pixels over the cleared
                    // origin instead of replacing them.
                    frag.flip_horizontal();
                    frag.flip_vertical();
                    sel
                } else {
                    frag = frag.rotated(degrees);
                    composite = true;
                    centred(sel, frag.width, frag.height)
                }
            }
            SelectionTransform::Scale(factor) => {
                if !factor.is_finite() || factor <= 0.0 {
                    return None;
                }
                let nw = (sel.width as f32 * factor).round();
                let nh = (sel.height as f32 * factor).round();
                if nw > self.width as f32 || nh > self.height as f32 {
                    return None;
                }
                frag = frag.scaled((nw as u32).max(1), (nh as u32).max(1));
                centred(sel, frag.width, frag.height)
            }
            SelectionTransform::ScaleTo(dest) => {
                if dest.width == 0 || dest.height == 0 {
                    return None;
                }
                frag = frag.scaled(dest.width, dest.height);
                dest
            }
            SelectionTransform::SkewHorizontal(degrees)
            | SelectionTransform::SkewVertical(degrees) => {
                if !degrees.is_finite() || degrees.abs() >= 80.0 {
                    return None;
                }
                frag = frag.skewed(
                    matches!(transform, SelectionTransform::SkewHorizontal(_)),
                    degrees,
                );
                composite = true;
                centred(sel, frag.width, frag.height)
            }
            SelectionTransform::Move(dx, dy) => crate::document::Selection {
                x: sel.x.checked_add(dx)?,
                y: sel.y.checked_add(dy)?,
                width: sel.width,
                height: sel.height,
            },
        };
        // A refused resample (empty fragment) must not
        // clear the origin and report a 0x0 success.
        if frag.width == 0 || frag.height == 0 || dest.width == 0 || dest.height == 0 {
            return None;
        }
        // The whole bounding box must stay on the canvas.
        if dest.x < 0
            || dest.y < 0
            || dest.x as i64 + dest.width as i64 > self.width as i64
            || dest.y as i64 + dest.height as i64 > self.height as i64
        {
            return None;
        }
        self.fill_region(sel, clear);
        for y in 0..frag.height as i32 {
            for x in 0..frag.width as i32 {
                if let Some(px) = frag.get(x, y) {
                    let i =
                        ((dest.y + y) as u64 * self.width as u64 + (dest.x + x) as u64) as usize;
                    if let Some(dst) = self.pixels.get_mut(i) {
                        *dst = if composite { blend_over(*dst, px) } else { px };
                    }
                }
            }
        }
        Some(dest)
    }

    /// Brightness (-1..=1) and contrast (0..=3, 1 =
    /// unchanged). Outside those ranges refuses unmutated
    /// (proof21).
    pub fn adjust_brightness_contrast(&mut self, brightness: f32, contrast: f32) {
        if !(-1.0..=1.0).contains(&brightness) || !(0.0..=3.0).contains(&contrast) {
            return;
        }
        for px in &mut self.pixels {
            if *px >> 24 == 0 {
                *px = 0;
                continue;
            }
            let mut out = *px & 0xff00_0000;
            for shift in [16u32, 8, 0] {
                let v = ((*px >> shift) & 0xff) as f32 / 255.0;
                let v = ((v - 0.5) * contrast + 0.5 + brightness).clamp(0.0, 1.0);
                out |= ((v * 255.0).round() as u32) << shift;
            }
            *px = out;
        }
    }

    /// Saturation scale in 0..=4 (0 = grayscale, 1 =
    /// unchanged, >1 vivid); outside refuses (proof21).
    pub fn adjust_saturation(&mut self, scale: f32) {
        if !(0.0..=4.0).contains(&scale) {
            return;
        }
        for px in &mut self.pixels {
            if *px >> 24 == 0 {
                *px = 0;
                continue;
            }
            let (r, g, b) = (
                ((*px >> 16) & 0xff) as f32,
                ((*px >> 8) & 0xff) as f32,
                (*px & 0xff) as f32,
            );
            let lum = 0.2126 * r + 0.7152 * g + 0.0722 * b;
            let adj = |v: f32| (lum + (v - lum) * scale).clamp(0.0, 255.0).round() as u32;
            *px = (*px & 0xff00_0000) | (adj(r) << 16) | (adj(g) << 8) | adj(b);
        }
    }

    pub fn sepia(&mut self) {
        for px in &mut self.pixels {
            if *px >> 24 == 0 {
                *px = 0;
                continue;
            }
            let (r, g, b) = (
                ((*px >> 16) & 0xff) as f32,
                ((*px >> 8) & 0xff) as f32,
                (*px & 0xff) as f32,
            );
            let out_r = (0.393 * r + 0.769 * g + 0.189 * b).clamp(0.0, 255.0) as u32;
            let out_g = (0.349 * r + 0.686 * g + 0.168 * b).clamp(0.0, 255.0) as u32;
            let out_b = (0.272 * r + 0.534 * g + 0.131 * b).clamp(0.0, 255.0) as u32;
            *px = (*px & 0xff00_0000) | (out_r << 16) | (out_g << 8) | out_b;
        }
    }

    /// 3x3 sharpen convolution (centre 5, neighbours -1),
    /// computed on premultiplied RGB so transparent pixels'
    /// stored colour cannot halo opaque neighbours. Alpha
    /// itself is preserved; fully transparent pixels stay
    /// transparent black.
    pub fn sharpen(&mut self) {
        if !self.buffer_matches() {
            return;
        }
        let (w, h) = (self.width as i32, self.height as i32);
        let src = self.pixels.clone();
        let sample =
            |x: i32, y: i32| -> u32 { src[(y.clamp(0, h - 1) * w + x.clamp(0, w - 1)) as usize] };
        // Premultiplied channel value (0..=255*255).
        let premul =
            |px: u32, shift: u32| -> i32 { (((px >> shift) & 0xff) * ((px >> 24) & 0xff)) as i32 };
        for y in 0..h {
            for x in 0..w {
                let c = sample(x, y);
                let a = (c >> 24) & 0xff;
                if a == 0 {
                    self.pixels[(y * w + x) as usize] = 0;
                    continue;
                }
                let mut out = c & 0xff00_0000;
                for shift in [16u32, 8, 0] {
                    let v = 5 * premul(c, shift)
                        - premul(sample(x - 1, y), shift)
                        - premul(sample(x + 1, y), shift)
                        - premul(sample(x, y - 1), shift)
                        - premul(sample(x, y + 1), shift);
                    // Unpremultiply by the centre alpha.
                    let chan = (v / a as i32).clamp(0, 255) as u32;
                    out |= chan << shift;
                }
                self.pixels[(y * w + x) as usize] = out;
            }
        }
    }
    /// Levels stretch: input `black`..=`white` maps to
    /// 0..=1 per channel, alpha preserved. Both points in
    /// 0..=1 with `white` at least one 8-bit step above
    /// `black`; anything else refuses unmutated (proof21)
    /// instead of being normalised into a different stretch.
    pub fn adjust_levels(&mut self, black: f32, white: f32) {
        if !(0.0..=1.0).contains(&black)
            || !(0.0..=1.0).contains(&white)
            || white - black < 1.0 / 255.0 - 1e-7
        {
            return;
        }
        let (black, white) = sanitize_levels(black, white);
        for px in &mut self.pixels {
            if *px >> 24 == 0 {
                *px = 0;
                continue;
            }
            let mut out = *px & 0xff00_0000;
            for shift in [16u32, 8, 0] {
                let v = ((*px >> shift) & 0xff) as f32 / 255.0;
                let v = ((v - black) / (white - black)).clamp(0.0, 1.0);
                out |= ((v * 255.0).round() as u32) << shift;
            }
            *px = out;
        }
    }

    /// Gamma correction: `v^(1/gamma)` per channel, alpha
    /// preserved. Gamma above 1 brightens midtones, below 1
    /// darkens them; gamma in 0.1..=10, else refused
    /// unmutated (proof21).
    pub fn adjust_gamma(&mut self, gamma: f32) {
        if !(0.1..=10.0).contains(&gamma) {
            return;
        }
        let inv = 1.0 / gamma;
        for px in &mut self.pixels {
            if *px >> 24 == 0 {
                *px = 0;
                continue;
            }
            let mut out = *px & 0xff00_0000;
            for shift in [16u32, 8, 0] {
                let v = ((*px >> shift) & 0xff) as f32 / 255.0;
                out |= ((v.powf(inv) * 255.0).round() as u32) << shift;
            }
            *px = out;
        }
    }

    /// Posterize: quantize each channel to `levels` evenly
    /// spaced values (2..=255; 2 is a per-channel threshold at
    /// mid-grey, 255 is nearly identity). Alpha preserved.
    /// Levels outside 2..=255 refuse unmutated (proof21).
    pub fn posterize(&mut self, levels: u32) {
        if !(2..=255).contains(&levels) {
            return;
        }
        let step = 255.0 / (levels - 1) as f32;
        for px in &mut self.pixels {
            if *px >> 24 == 0 {
                *px = 0;
                continue;
            }
            let mut out = *px & 0xff00_0000;
            for shift in [16u32, 8, 0] {
                let v = ((*px >> shift) & 0xff) as f32;
                out |= (((v / step).round() * step).round() as u32) << shift;
            }
            *px = out;
        }
    }

    /// Threshold: Rec.709 luma at or above `level` (0..=255)
    /// becomes white, below becomes black; alpha preserved.
    /// A level past 255 refuses unmutated (proof21).
    pub fn threshold(&mut self, level: u32) {
        if level > 255 {
            return;
        }
        let level = level as f32;
        for px in &mut self.pixels {
            if *px >> 24 == 0 {
                *px = 0;
                continue;
            }
            let (r, g, b) = (
                ((*px >> 16) & 0xff) as f32,
                ((*px >> 8) & 0xff) as f32,
                (*px & 0xff) as f32,
            );
            let lum = (0.2126 * r + 0.7152 * g + 0.0722 * b).round();
            let v = if lum >= level { 255u32 } else { 0 };
            *px = (*px & 0xff00_0000) | (v << 16) | (v << 8) | v;
        }
    }

    /// Per-channel and luma histograms over pixels with
    /// alpha > 0 (fully transparent pixels are counted
    /// separately, never by their stored RGB, which is
    /// meaningless). Partial-alpha pixels count once at their
    /// stored colour — this is a tone readout, not a
    /// premultiplied composite statistic.
    pub fn histogram(&self) -> Histogram {
        let mut hist = Histogram::default();
        for &px in &self.pixels {
            if px >> 24 == 0 {
                hist.transparent += 1;
                continue;
            }
            let (r, g, b) = (
                ((px >> 16) & 0xff) as usize,
                ((px >> 8) & 0xff) as usize,
                (px & 0xff) as usize,
            );
            hist.red[r] += 1;
            hist.green[g] += 1;
            hist.blue[b] += 1;
            let lum = (0.2126 * r as f32 + 0.7152 * g as f32 + 0.0722 * b as f32).round() as usize;
            hist.luma[lum.min(255)] += 1;
            hist.counted += 1;
        }
        hist
    }

    /// Auto levels: stretch the luma range actually present
    /// (clipping `clip_fraction` of counted pixels from each
    /// tail, 0..=0.25) to full range, applying the same
    /// stretch to every channel so hue shifts stay small.
    /// Returns the `(black, white)` luma points used, or
    /// `None` — changing nothing — when there is nothing to
    /// stretch (no visible pixels, a flat image, or a clip
    /// outside 0..=0.25, proof21). An already-full-range image returns
    /// `Some((0, 255))` and is left pixel-identical.
    pub fn auto_levels(&mut self, clip_fraction: f32) -> Option<(u8, u8)> {
        if !(0.0..=0.25).contains(&clip_fraction) {
            return None;
        }
        let clip = clip_fraction;
        let hist = self.histogram();
        if hist.counted == 0 {
            return None;
        }
        let tail = (hist.counted as f64 * clip as f64).floor() as u64;
        let mut acc = 0u64;
        let mut lo = 0usize;
        while lo < 255 && acc + hist.luma[lo] as u64 <= tail {
            acc += hist.luma[lo] as u64;
            lo += 1;
        }
        let mut acc = 0u64;
        let mut hi = 255usize;
        while hi > 0 && acc + hist.luma[hi] as u64 <= tail {
            acc += hist.luma[hi] as u64;
            hi -= 1;
        }
        if hi <= lo {
            return None;
        }
        self.adjust_levels(lo as f32 / 255.0, hi as f32 / 255.0);
        Some((lo as u8, hi as u8))
    }

    /// Emboss: 3x3 directional relief kernel over luma,
    /// centred on mid-grey. Computed on premultiplied luma
    /// normalized by the centre alpha (like `sharpen`), so
    /// stored RGB in transparent pixels cannot emboss opaque
    /// neighbours; alpha is preserved and fully transparent
    /// pixels stay transparent black. Also available
    /// non-destructively as `Adjustment::Emboss`.
    pub fn emboss(&mut self) {
        self.luma_kernel([[-2, -1, 0], [-1, 0, 1], [0, 1, 2]], 128.0);
    }

    /// Edge detect: Sobel gradient magnitude over luma as a
    /// grayscale image (flat areas go black, edges brighten).
    /// Same premultiplied/alpha rules as [`Canvas::emboss`].
    /// Also `Adjustment::EdgeDetect`.
    pub fn edge_detect(&mut self) {
        if !self.buffer_matches() {
            return;
        }
        let (w, h) = (self.width as i32, self.height as i32);
        let src = self.pixels.clone();
        let premul_luma = |x: i32, y: i32| -> i32 {
            let px = src[(y.clamp(0, h - 1) * w + x.clamp(0, w - 1)) as usize];
            let a = (px >> 24) & 0xff;
            let lum = 0.2126 * ((px >> 16) & 0xff) as f32
                + 0.7152 * ((px >> 8) & 0xff) as f32
                + 0.0722 * (px & 0xff) as f32;
            (lum * a as f32).round() as i32
        };
        for y in 0..h {
            for x in 0..w {
                let c = src[(y * w + x) as usize];
                let a = (c >> 24) & 0xff;
                if a == 0 {
                    self.pixels[(y * w + x) as usize] = 0;
                    continue;
                }
                let gx = -premul_luma(x - 1, y - 1)
                    - 2 * premul_luma(x - 1, y)
                    - premul_luma(x - 1, y + 1)
                    + premul_luma(x + 1, y - 1)
                    + 2 * premul_luma(x + 1, y)
                    + premul_luma(x + 1, y + 1);
                let gy = -premul_luma(x - 1, y - 1)
                    - 2 * premul_luma(x, y - 1)
                    - premul_luma(x + 1, y - 1)
                    + premul_luma(x - 1, y + 1)
                    + 2 * premul_luma(x, y + 1)
                    + premul_luma(x + 1, y + 1);
                // Unpremultiply by centre alpha; Sobel sums
                // reach 4*255 at a hard edge, so /4 keeps a
                // full black-to-white step at 255.
                let mag = ((gx as f32).hypot(gy as f32) / (4.0 * a as f32)).clamp(0.0, 255.0);
                let v = mag.round() as u32;
                self.pixels[(y * w + x) as usize] = (c & 0xff00_0000) | (v << 16) | (v << 8) | v;
            }
        }
    }

    /// Shared 3x3 luma convolution for `emboss`: output is
    /// `bias + kernel . premultiplied-luma / centre-alpha` as
    /// grayscale, alpha preserved, transparent stays black.
    fn luma_kernel(&mut self, kernel: [[i32; 3]; 3], bias: f32) {
        if !self.buffer_matches() {
            return;
        }
        let (w, h) = (self.width as i32, self.height as i32);
        let src = self.pixels.clone();
        let premul_luma = |x: i32, y: i32| -> i32 {
            let px = src[(y.clamp(0, h - 1) * w + x.clamp(0, w - 1)) as usize];
            let a = (px >> 24) & 0xff;
            let lum = 0.2126 * ((px >> 16) & 0xff) as f32
                + 0.7152 * ((px >> 8) & 0xff) as f32
                + 0.0722 * (px & 0xff) as f32;
            (lum * a as f32).round() as i32
        };
        for y in 0..h {
            for x in 0..w {
                let c = src[(y * w + x) as usize];
                let a = (c >> 24) & 0xff;
                if a == 0 {
                    self.pixels[(y * w + x) as usize] = 0;
                    continue;
                }
                let mut sum = 0i32;
                for (dy, row) in kernel.iter().enumerate() {
                    for (dx, &k) in row.iter().enumerate() {
                        if k != 0 {
                            sum += k * premul_luma(x + dx as i32 - 1, y + dy as i32 - 1);
                        }
                    }
                }
                let v = (bias + sum as f32 / a as f32).clamp(0.0, 255.0).round() as u32;
                self.pixels[(y * w + x) as usize] = (c & 0xff00_0000) | (v << 16) | (v << 8) | v;
            }
        }
    }

    /// Gaussian blur with standard deviation `sigma` pixels
    /// (0.1..=32; outside refuses unmutated, proof21), separable
    /// and premultiplied like [`Canvas::blur`], so the RGB
    /// stored in transparent pixels cannot tint opaque
    /// neighbours and edges fade alpha instead of darkening.
    /// Unlike the fixed 3x3 box `blur`, the radius is real:
    /// sigma 4 spreads a hard edge over roughly 25 pixels.
    /// Also `Adjustment::GaussianBlur`.
    pub fn gaussian_blur(&mut self, sigma: f32) {
        if !(0.1..=32.0).contains(&sigma) || self.width == 0 || self.height == 0 {
            return;
        }
        let radius = (sigma * 3.0).ceil() as i32;
        let mut kernel: Vec<f32> = (-radius..=radius)
            .map(|i| (-(i as f32 * i as f32) / (2.0 * sigma * sigma)).exp())
            .collect();
        let ksum: f32 = kernel.iter().sum();
        for k in &mut kernel {
            *k /= ksum;
        }
        let (w, h) = (self.width as i32, self.height as i32);
        if self.pixels.len() as u64 != w as u64 * h as u64 {
            return;
        }
        // Premultiplied float buffer: [a, r*a/255, g*a/255, b*a/255].
        let premul = |px: u32| -> [f32; 4] {
            let a = ((px >> 24) & 0xff) as f32;
            [
                a,
                ((px >> 16) & 0xff) as f32 * a / 255.0,
                ((px >> 8) & 0xff) as f32 * a / 255.0,
                (px & 0xff) as f32 * a / 255.0,
            ]
        };
        let src: Vec<[f32; 4]> = self.pixels.iter().map(|&px| premul(px)).collect();
        let mut tmp = vec![[0f32; 4]; src.len()];
        for y in 0..h {
            for x in 0..w {
                let mut acc = [0f32; 4];
                for (ki, dx) in (-radius..=radius).enumerate() {
                    let sx = (x + dx).clamp(0, w - 1);
                    let v = src[(y * w + sx) as usize];
                    for ch in 0..4 {
                        acc[ch] += v[ch] * kernel[ki];
                    }
                }
                tmp[(y * w + x) as usize] = acc;
            }
        }
        for y in 0..h {
            for x in 0..w {
                let mut acc = [0f32; 4];
                for (ki, dy) in (-radius..=radius).enumerate() {
                    let sy = (y + dy).clamp(0, h - 1);
                    let v = tmp[(sy * w + x) as usize];
                    for ch in 0..4 {
                        acc[ch] += v[ch] * kernel[ki];
                    }
                }
                let a = acc[0].round().clamp(0.0, 255.0) as u32;
                self.pixels[(y * w + x) as usize] = if a == 0 || acc[0] <= 0.0 {
                    0
                } else {
                    let chan = |v: f32| (v * 255.0 / acc[0]).round().clamp(0.0, 255.0) as u32;
                    (a << 24) | (chan(acc[1]) << 16) | (chan(acc[2]) << 8) | chan(acc[3])
                };
            }
        }
    }

    /// Median filter with square radius `radius` (1..=3,
    /// so up to a 7x7 window; outside refuses, proof21):
    /// each channel takes the
    /// median of its neighbourhood, which removes salt-and-
    /// pepper noise and stray specks while keeping hard
    /// edges sharp (unlike blur). A pixel whose median alpha
    /// is 0 becomes transparent black. Also `Adjustment::Median`.
    pub fn median_filter(&mut self, radius: u32) {
        if !(1..=3).contains(&radius) {
            return;
        }
        let radius = radius as i32;
        let (w, h) = (self.width as i32, self.height as i32);
        if w == 0 || h == 0 || self.pixels.len() as u64 != w as u64 * h as u64 {
            return;
        }
        let src = self.pixels.clone();
        let cap = ((2 * radius + 1) * (2 * radius + 1)) as usize;
        let mut alphas: Vec<u32> = Vec::with_capacity(cap);
        // Colour channels median over visible pixels only:
        // the stored RGB of fully transparent neighbours is
        // meaningless and must not drag the median (the same
        // premultiplied doctrine blur/gaussian follow).
        let mut channels: [Vec<u32>; 3] = [
            Vec::with_capacity(cap),
            Vec::with_capacity(cap),
            Vec::with_capacity(cap),
        ];
        for y in 0..h {
            for x in 0..w {
                alphas.clear();
                for channel in &mut channels {
                    channel.clear();
                }
                for dy in -radius..=radius {
                    for dx in -radius..=radius {
                        let sx = (x + dx).clamp(0, w - 1);
                        let sy = (y + dy).clamp(0, h - 1);
                        let px = src[(sy * w + sx) as usize];
                        alphas.push(px >> 24);
                        if px >> 24 != 0 {
                            for (i, shift) in [16u32, 8, 0].iter().enumerate() {
                                channels[i].push((px >> shift) & 0xff);
                            }
                        }
                    }
                }
                alphas.sort_unstable();
                let alpha = alphas[alphas.len() / 2];
                self.pixels[(y * w + x) as usize] = if alpha == 0 || channels[0].is_empty() {
                    0
                } else {
                    let mut out = alpha << 24;
                    for (i, shift) in [16u32, 8, 0].iter().enumerate() {
                        channels[i].sort_unstable();
                        out |= channels[i][channels[i].len() / 2] << shift;
                    }
                    out
                };
            }
        }
    }

    /// Add deterministic pseudo-random noise: each channel of
    /// each non-transparent pixel moves by a uniform amount
    /// in `-amount..=amount` (amount 0 = no-op). `seed` makes
    /// the result reproducible (same seed + same canvas =
    /// same noise, which tests and undo snapshots rely on);
    /// `monochrome` applies one offset to all channels (film
    /// grain) instead of independent colour noise. Alpha is
    /// preserved and transparent pixels are untouched.
    pub fn add_noise(&mut self, amount: u8, seed: u64, monochrome: bool) {
        if amount == 0 {
            return;
        }
        // xorshift64*; a zero seed is remapped so the state
        // cannot stick at zero.
        let mut state = if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        };
        let mut next = move || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d)
        };
        let span = 2 * amount as u64 + 1;
        for px in &mut self.pixels {
            let a = (*px >> 24) & 0xff;
            if a == 0 {
                continue;
            }
            let mono = (next() % span) as i32 - amount as i32;
            let mut out = a << 24;
            for shift in [16u32, 8, 0] {
                let delta = if monochrome {
                    mono
                } else {
                    (next() % span) as i32 - amount as i32
                };
                let v = (((*px >> shift) & 0xff) as i32 + delta).clamp(0, 255) as u32;
                out |= v << shift;
            }
            *px = out;
        }
    }

    /// Vignette: darken towards the corners. `strength`
    /// 0..=1 is how dark the corners get (1 = black),
    /// `feather` 0..=1 controls how far in the falloff
    /// starts (0 = only the extreme corners, 1 = from the
    /// centre). Outside those ranges refuses unmutated
    /// (proof21). Alpha is preserved; transparent pixels
    /// stay transparent black.
    pub fn vignette(&mut self, strength: f32, feather: f32) {
        if !(0.0..=1.0).contains(&strength) || !(0.0..=1.0).contains(&feather) {
            return;
        }
        if strength == 0.0 || !self.buffer_matches() {
            return;
        }
        let (w, h) = (self.width as f32, self.height as f32);
        let (cx, cy) = (w / 2.0, h / 2.0);
        let max_r = ((cx * cx + cy * cy).sqrt()).max(1.0);
        // Falloff runs from `inner` (no darkening) to the
        // corner (full strength), smoothstepped.
        let inner = 1.0 - feather;
        for y in 0..self.height as i32 {
            for x in 0..self.width as i32 {
                let i = (y as u32 * self.width + x as u32) as usize;
                let px = self.pixels[i];
                if px >> 24 == 0 {
                    // Canonical transparent black, as the doc
                    // promises; stored RGB must not survive.
                    self.pixels[i] = 0;
                    continue;
                }
                let r = (((x as f32 + 0.5 - cx).powi(2) + (y as f32 + 0.5 - cy).powi(2)).sqrt()
                    / max_r)
                    .clamp(0.0, 1.0);
                let t = if r <= inner {
                    0.0
                } else {
                    let u = (r - inner) / (1.0 - inner).max(1e-6);
                    u * u * (3.0 - 2.0 * u)
                };
                let factor = 1.0 - strength * t;
                let mut out = px & 0xff00_0000;
                for shift in [16u32, 8, 0] {
                    let v = (((px >> shift) & 0xff) as f32 * factor).round() as u32;
                    out |= v.min(255) << shift;
                }
                self.pixels[i] = out;
            }
        }
    }

    /// Pixelate: replace each `block`x`block` tile (block
    /// in 2..=256, else refused, proof21; edge tiles are
    /// smaller) with its
    /// premultiplied average colour, like `blur`'s averaging,
    /// so transparent pixels' stored RGB cannot tint a tile.
    /// A fully transparent tile stays transparent black.
    /// Also `Adjustment::Pixelate`.
    pub fn pixelate(&mut self, block: u32) {
        if !(2..=256).contains(&block) {
            return;
        }
        let (w, h) = (self.width, self.height);
        if !self.buffer_matches() {
            return;
        }
        let src = self.pixels.clone();
        let mut ty = 0;
        while ty < h {
            let y1 = (ty + block).min(h);
            let mut tx = 0;
            while tx < w {
                let x1 = (tx + block).min(w);
                // [sum a, sum r*a, sum g*a, sum b*a, count]
                let mut sums = [0u64; 5];
                for y in ty..y1 {
                    for x in tx..x1 {
                        let px = src[(y * w + x) as usize];
                        let a = ((px >> 24) & 0xff) as u64;
                        sums[0] += a;
                        for (i, shift) in [16u32, 8, 0].iter().enumerate() {
                            sums[i + 1] += ((px >> shift) & 0xff) as u64 * a;
                        }
                        sums[4] += 1;
                    }
                }
                let a = ((sums[0] + sums[4] / 2) / sums[4]).min(255);
                let fill = if a == 0 {
                    0
                } else {
                    let chan = |v: u64| ((v + sums[0] / 2) / sums[0]).min(255);
                    ((a as u32) << 24)
                        | ((chan(sums[1]) as u32) << 16)
                        | ((chan(sums[2]) as u32) << 8)
                        | (chan(sums[3]) as u32)
                };
                for y in ty..y1 {
                    for x in tx..x1 {
                        self.pixels[(y * w + x) as usize] = fill;
                    }
                }
                tx = x1;
            }
            ty = y1;
        }
    }
}

/// Bounded undo/redo over whole-canvas snapshots. The byte cap
/// keeps memory predictable on large canvases: oldest snapshots
/// drop first.
#[derive(Clone, Debug)]
pub struct History {
    undo: Vec<Canvas>,
    redo: Vec<Canvas>,
    pub cap_bytes: usize,
}

impl Default for History {
    fn default() -> Self {
        Self::new(64 * 1024 * 1024)
    }
}

impl History {
    pub fn new(cap_bytes: usize) -> Self {
        Self {
            undo: Vec::new(),
            redo: Vec::new(),
            cap_bytes,
        }
    }
    fn bytes(stack: &[Canvas]) -> usize {
        stack
            .iter()
            .map(|c| c.pixels.len().saturating_mul(4))
            .fold(0usize, usize::saturating_add)
    }
    fn trim(&mut self) {
        // Entry cap as well as the byte cap (mirroring
        // DocHistory): tiny snapshots are so small the byte
        // cap alone would retain millions of entries, and
        // the redo stack counts against the same budget.
        const MAX_HISTORY_ENTRIES: usize = 256;
        while self.undo.len() > MAX_HISTORY_ENTRIES {
            self.undo.remove(0);
        }
        while self.redo.len() > MAX_HISTORY_ENTRIES {
            self.redo.remove(0);
        }
        loop {
            let total = Self::bytes(&self.undo).saturating_add(Self::bytes(&self.redo));
            // The byte cap is exact (proof21): a single
            // snapshot larger than the cap is dropped, not
            // retained as a budget exception.
            if total <= self.cap_bytes || (self.undo.is_empty() && self.redo.is_empty()) {
                break;
            }
            if !self.undo.is_empty() {
                self.undo.remove(0);
            } else {
                self.redo.remove(0);
            }
        }
    }
    /// Snapshot before a change; clears the redo stack. An
    /// inconsistent canvas is not snapshotted (proof21):
    /// undoing onto hostile geometry is not a state.
    pub fn push(&mut self, current: &Canvas) {
        if !current.is_consistent() {
            return;
        }
        self.undo.push(current.clone());
        self.redo.clear();
        self.trim();
    }
    pub fn undo(&mut self, current: &mut Canvas) -> bool {
        if !current.is_consistent() {
            return false;
        }
        match self.undo.pop() {
            Some(prev) => {
                self.redo.push(current.clone());
                *current = prev;
                self.trim();
                true
            }
            None => false,
        }
    }
    pub fn redo(&mut self, current: &mut Canvas) -> bool {
        if !current.is_consistent() {
            return false;
        }
        match self.redo.pop() {
            Some(next) => {
                self.undo.push(current.clone());
                *current = next;
                self.trim();
                true
            }
            None => false,
        }
    }
    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }
    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }
    pub fn undo_depth(&self) -> usize {
        self.undo.len()
    }
    pub fn redo_depth(&self) -> usize {
        self.redo.len()
    }
}

/// 32-bit BMP (BITMAPINFOHEADER, bottom-up BGRA). Uncompressed.
pub fn encode_bmp(canvas: &Canvas) -> Vec<u8> {
    let (w, h) = (canvas.width, canvas.height);
    // Hostile hand-built canvas: `w * h * 4` overflowed u32
    // and the pixel indexing panicked. Refuse with an
    // empty encoding rather than a corrupt file.
    if w == 0
        || h == 0
        || w > MAX_CANVAS_DIM
        || h > MAX_CANVAS_DIM
        || canvas.pixels.len() as u64 != w as u64 * h as u64
    {
        return Vec::new();
    }
    let pixel_bytes = (w as usize) * (h as usize) * 4;
    let file_size = 54 + pixel_bytes;
    let mut out = Vec::with_capacity(file_size);
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&(file_size as u32).to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&54u32.to_le_bytes());
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(w as i32).to_le_bytes());
    out.extend_from_slice(&(h as i32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    out.extend_from_slice(&(pixel_bytes as u32).to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes()); // 72 DPI
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    for y in (0..h).rev() {
        for x in 0..w {
            let px = canvas.pixels[(y * w + x) as usize];
            // Alpha-0 stored RGB is invisible; do not write
            // it into the file as a colour (proof21).
            let px = if px >> 24 == 0 { 0 } else { px };
            out.extend_from_slice(&[
                (px & 0xff) as u8,
                ((px >> 8) & 0xff) as u8,
                ((px >> 16) & 0xff) as u8,
                ((px >> 24) & 0xff) as u8,
            ]);
        }
    }
    out
}

/// Decode image bytes with the engine decoder (PNG/JPEG/GIF/
/// WebP/BMP as supported by `render`) into a canvas.
pub fn decode_to_canvas(bytes: &[u8]) -> Result<Canvas, String> {
    let img = render::decode_image(bytes).map_err(|e| format!("cannot decode image: {e:?}"))?;
    Canvas::from_pixels(img.width, img.height, img.pixels)
        .ok_or_else(|| "decoded image has inconsistent dimensions".into())
}

/// Seeded demo artwork, drawn with the canvas primitives
/// themselves. The UI labels demo mode.
pub fn demo_artwork() -> Canvas {
    let (w, h) = (960u32, 640u32);
    let mut c = Canvas::new(w, h, 0xffffffff);
    // Sky gradient.
    for y in 0..h {
        let t = y as f32 / h as f32;
        let (r, g, b) = (
            (135.0 + (240.0 - 135.0) * t) as u32,
            (190.0 + (225.0 - 190.0) * t) as u32,
            (235.0 + (200.0 - 235.0) * t) as u32,
        );
        let color = 0xff00_0000 | (r << 16) | (g << 8) | b;
        for x in 0..w {
            c.pixels[(y * w + x) as usize] = color;
        }
    }
    // Sun with soft halo.
    c.stamp(790.0, 120.0, 95.0, 0x55f7c948, 0.0);
    c.ellipse_shape(740, 70, 840, 170, 1.0, 0xfff7c948, true);
    // Clouds.
    for (cx, cy, r) in [
        (180.0, 110.0, 46.0),
        (235.0, 95.0, 58.0),
        (295.0, 112.0, 42.0),
        (560.0, 80.0, 38.0),
        (610.0, 68.0, 48.0),
    ] {
        c.stamp(cx, cy, r, 0xe6ffffff, 0.35);
    }
    // Hills.
    c.ellipse_shape(-260, 380, 560, 760, 1.0, 0xff7fb069, true);
    c.ellipse_shape(420, 420, 1220, 800, 1.0, 0xff5a9367, true);
    c.rect_shape(0, 560, 959, 639, 1.0, 0xff4c8055, true);
    // House.
    c.rect_shape(150, 400, 330, 540, 1.0, 0xfff3e5cf, true);
    c.rect_shape(150, 400, 330, 540, 4.0, 0xff8a5a3b, false);
    // Roof (triangle via strokes).
    for i in 0..46 {
        let t = i as f32 / 46.0;
        c.line_shape(
            240.0 - 115.0 * (1.0 - t),
            400.0 - 78.0 * t,
            240.0 + 115.0 * (1.0 - t),
            400.0 - 78.0 * t,
            3.0,
            0xffc8553d,
        );
    }
    c.rect_shape(218, 462, 262, 540, 1.0, 0xff8a5a3b, true);
    c.rect_shape(168, 428, 202, 462, 1.0, 0xffbfe3f0, true);
    c.rect_shape(168, 428, 202, 462, 3.0, 0xff8a5a3b, false);
    c.rect_shape(280, 428, 314, 462, 1.0, 0xffbfe3f0, true);
    c.rect_shape(280, 428, 314, 462, 3.0, 0xff8a5a3b, false);
    // Tree.
    c.rect_shape(688, 452, 706, 545, 1.0, 0xff7a4a2b, true);
    for (cx, cy, r) in [
        (697.0, 400.0, 62.0),
        (655.0, 432.0, 44.0),
        (740.0, 432.0, 44.0),
    ] {
        c.stamp(cx, cy, r, 0xff3e7c4f, 0.55);
    }
    // Path.
    for i in 0..40 {
        let t = i as f32 / 40.0;
        c.stamp(
            240.0 + 60.0 * t,
            545.0 + 90.0 * t,
            12.0 + 22.0 * t,
            0xffe3d3ae,
            0.6,
        );
    }
    // Crab in the foreground.
    let crab = 0xfff06423;
    c.ellipse_shape(430, 520, 560, 592, 1.0, crab, true);
    c.ellipse_shape(398, 478, 452, 532, 1.0, crab, true);
    c.ellipse_shape(538, 478, 592, 532, 1.0, crab, true);
    for i in 0..3 {
        let dy = i as f32 * 20.0;
        c.line_shape(438.0, 545.0 + dy, 392.0, 575.0 + dy, 9.0, crab);
        c.line_shape(552.0, 545.0 + dy, 598.0, 575.0 + dy, 9.0, crab);
    }
    c.line_shape(472.0, 524.0, 466.0, 492.0, 6.0, crab);
    c.line_shape(518.0, 524.0, 524.0, 492.0, 6.0, crab);
    c.ellipse_shape(456, 478, 478, 500, 1.0, crab, true);
    c.ellipse_shape(514, 478, 536, 500, 1.0, crab, true);
    c.ellipse_shape(462, 484, 472, 494, 1.0, 0xffffffff, true);
    c.ellipse_shape(520, 484, 530, 494, 1.0, 0xffffffff, true);
    // Flowers.
    for (fx, fy, col) in [
        (90.0, 590.0, 0xffe4572e),
        (130.0, 612.0, 0xfff2c14e),
        (640.0, 600.0, 0xffe4572e),
        (760.0, 585.0, 0xffd166),
        (850.0, 615.0, 0xffe4572e),
        (360.0, 605.0, 0xfff2c14e),
    ] {
        c.stamp(fx, fy, 7.0, col, 0.8);
        c.stamp(fx, fy, 3.0, 0xffffffff, 1.0);
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    const RED: u32 = 0xffff_0000;
    const WHITE: u32 = 0xffff_ffff;
    const BLACK: u32 = 0xff00_0000;

    #[test]
    fn blend_and_stamp() {
        assert_eq!(blend_over(WHITE, RED), RED);
        assert_eq!(blend_over(WHITE, 0x00ff_0000), WHITE);
        let half_red = blend_over(WHITE, 0x80ff_0000);
        assert_eq!((half_red >> 16) & 0xff, 0xff);
        assert!(((half_red >> 8) & 0xff) < 0x90);
        let mut c = Canvas::new(40, 40, WHITE);
        c.stamp(20.0, 20.0, 6.0, RED, 1.0);
        assert_eq!(c.get(20, 20), Some(RED));
        assert_eq!(c.get(0, 0), Some(WHITE));
        // Stroke leaves no gaps.
        c.stroke(2.0, 35.0, 38.0, 35.0, 2.0, BLACK, 1.0);
        for x in 3..38 {
            assert_eq!(c.get(x, 35), Some(BLACK), "gap at {x}");
        }
    }

    #[test]
    fn shapes_and_fill() {
        let mut c = Canvas::new(60, 60, WHITE);
        c.rect_shape(10, 10, 49, 49, 2.0, BLACK, false);
        assert_eq!(c.get(10, 10), Some(BLACK));
        assert_eq!(c.get(30, 30), Some(WHITE));
        let changed = c.flood_fill(30, 30, RED, 0);
        assert!(changed > 1000);
        assert_eq!(c.get(30, 30), Some(RED));
        assert_eq!(c.get(2, 2), Some(WHITE)); // outside the box untouched
        assert_eq!(c.flood_fill(30, 30, RED, 0), 0); // same colour no-op
        c.ellipse_shape(20, 20, 40, 40, 1.0, BLACK, true);
        assert_eq!(c.get(30, 30), Some(BLACK));
    }

    #[test]
    fn transforms_and_filters() {
        let mut c = Canvas::new(4, 2, WHITE);
        c.set(0, 0, RED);
        c.flip_horizontal();
        assert_eq!(c.get(3, 0), Some(RED));
        c.rotate_90_cw();
        assert_eq!((c.width, c.height), (2, 4));
        c.invert();
        assert_eq!(c.get(1, 3).map(|p| p & 0xffffff), Some(0x00ffff));
        c.grayscale();
        let px = c.get(0, 0).unwrap();
        assert_eq!((px >> 16) & 0xff, (px >> 8) & 0xff);
        c.resize(8, 8, BLACK);
        assert_eq!((c.width, c.height), (8, 8));
        assert_eq!(c.get(7, 7), Some(BLACK));
    }

    #[test]
    fn history_undo_redo_and_cap() {
        let mut c = Canvas::new(10, 10, WHITE);
        let mut h = History::new(10 * 10 * 4 * 2); // room for ~2 snapshots
        for i in 0..5 {
            h.push(&c);
            c.set(i, 0, RED);
        }
        assert!(h.undo_depth() <= 2);
        assert!(h.undo(&mut c));
        assert!(h.can_redo());
        assert!(h.redo(&mut c));
        assert_eq!(c.get(4, 0), Some(RED));
    }

    #[test]
    fn bmp_and_decode_roundtrip() {
        let c = demo_artwork();
        let bmp = encode_bmp(&c);
        assert_eq!(&bmp[..2], b"BM");
        assert_eq!(bmp.len(), 54 + (960 * 640 * 4) as usize);
        let back = decode_to_canvas(&bmp).expect("engine decodes our bmp");
        assert_eq!((back.width, back.height), (960, 640));
        assert_eq!(back.pixels, c.pixels);
        // PNG roundtrip through the shared writer.
        let png = crate::png::encode_png_rgba(&c.pixels, c.width, c.height);
        let back = decode_to_canvas(&png).expect("engine decodes our png");
        assert_eq!(back.pixels, c.pixels);
    }
    #[test]
    fn new_shapes_spray_gradient() {
        let mut c = Canvas::new(80, 80, WHITE);
        c.triangle_shape(10, 10, 70, 70, 2.0, RED, true);
        assert_eq!(c.get(40, 60), Some(RED));
        assert_eq!(c.get(12, 12), Some(WHITE)); // outside the apex
        c.clear(WHITE);
        c.star_shape(10, 10, 70, 70, 2.0, RED, true);
        assert_eq!(c.get(40, 40), Some(RED));
        c.clear(WHITE);
        c.rounded_rect_shape(10, 10, 70, 50, 3.0, RED, false);
        assert_eq!(c.get(40, 10), Some(RED));
        assert_eq!(c.get(40, 30), Some(WHITE));
        assert_eq!(c.get(10, 10), Some(WHITE)); // rounded corner cut
        c.gradient_rect(0, 0, 79, 10, BLACK, WHITE, false);
        assert_eq!(c.get(0, 5), Some(BLACK));
        assert_eq!(c.get(79, 5), Some(WHITE));
        let mid = c.get(40, 5).unwrap();
        assert!(((mid >> 16) & 0xff) > 100 && ((mid >> 16) & 0xff) < 155);
        // Spray is deterministic for a given seed and stays in radius.
        let mut a = Canvas::new(60, 60, WHITE);
        let mut b = Canvas::new(60, 60, WHITE);
        let (mut s1, mut s2) = (42u64, 42u64);
        a.spray(30.0, 30.0, 12.0, RED, 200, &mut s1);
        b.spray(30.0, 30.0, 12.0, RED, 200, &mut s2);
        assert_eq!(a.pixels, b.pixels);
        assert_eq!(a.get(2, 2), Some(WHITE));
        assert!(a.pixels.iter().filter(|p| **p == RED).count() > 50);
    }

    #[test]
    fn selection_copy_paste_crop_erase() {
        use crate::document::Selection;
        let mut c = Canvas::new(20, 20, WHITE);
        c.rect_shape(2, 2, 6, 6, 1.0, RED, true);
        let sel = Selection::from_corners(2, 2, 6, 6);
        let frag = c.copy_region(sel).unwrap();
        assert_eq!((frag.width, frag.height), (5, 5));
        c.paste(&frag, 12, 12);
        assert_eq!(c.get(14, 14), Some(RED));
        c.fill_region(sel, WHITE);
        assert_eq!(c.get(4, 4), Some(WHITE));
        assert!(c.crop(Selection::from_corners(12, 12, 16, 16)));
        assert_eq!((c.width, c.height), (5, 5));
        // Alpha erase removes paint instead of painting background.
        let mut layer = Canvas::new(10, 10, RED);
        layer.erase_stamp(5.0, 5.0, 3.0, 1.0);
        assert_eq!(layer.get(5, 5), Some(0));
        assert_eq!(layer.get(0, 0), Some(RED));
    }

    #[test]
    fn adjustments_and_colour_math() {
        let mut c = Canvas::new(4, 4, 0xff80_8080);
        c.adjust_brightness_contrast(0.2, 1.0);
        assert!(((c.get(0, 0).unwrap() >> 16) & 0xff) > 0x80);
        let mut c = Canvas::new(4, 4, RED);
        c.adjust_saturation(0.0);
        let px = c.get(0, 0).unwrap();
        assert_eq!((px >> 16) & 0xff, (px >> 8) & 0xff);
        let mut c = Canvas::new(4, 4, WHITE);
        c.sepia();
        let px = c.get(0, 0).unwrap();
        assert!(((px >> 16) & 0xff) >= ((px >> 8) & 0xff));
        assert!(((px >> 8) & 0xff) > (px & 0xff));
        // HSV roundtrip.
        let (h, s, v) = rgb_to_hsv(240, 100, 35);
        let back = hsv_to_argb(h, s, v);
        for shift in [16u32, 8, 0] {
            let d = ((back >> shift) & 0xff) as i32 - ((0xfff0_6423u32 >> shift) & 0xff) as i32;
            assert!(d.abs() <= 1, "channel {shift} off by {d}");
        }
        assert_eq!(lerp_color(BLACK, WHITE, 0.0), BLACK);
        assert_eq!(harmonies(RED).len(), 5);
        // Sharpen increases a step edge contrast.
        let mut c = Canvas::new(6, 3, WHITE);
        c.rect_shape(0, 0, 2, 2, 1.0, 0xff40_4040, true);
        c.sharpen();
        assert!(((c.get(2, 1).unwrap() >> 16) & 0xff) < 0x40);
    }

    #[test]
    fn selection_transform_flip_rotate_move_exact() {
        use crate::document::Selection;
        // 3x2 pattern with a semi-transparent pixel: flips,
        // rotations and moves must preserve pixels exactly
        // (replace, not alpha-blend over the cleared area).
        let a = 0xff10_2030;
        let b = 0x80ff_0000;
        let d = 0xff00_ff00;
        let e = 0xff00_00ff;
        let mut c = Canvas::from_pixels(8, 8, vec![WHITE; 64]).unwrap();
        let sel = Selection {
            x: 2,
            y: 2,
            width: 3,
            height: 2,
        };
        for (x, y, px) in [
            (2, 2, a),
            (3, 2, b),
            (4, 2, d),
            (2, 3, e),
            (3, 3, RED),
            (4, 3, BLACK),
        ] {
            c.pixels[(y * 8 + x) as usize] = px;
        }
        // Flip horizontal mirrors within the same rectangle.
        assert_eq!(
            c.transform_region(sel, SelectionTransform::FlipHorizontal, WHITE),
            Some(sel)
        );
        assert_eq!(c.get(2, 2), Some(d));
        assert_eq!(c.get(3, 2), Some(b), "semi-transparent pixel exact");
        assert_eq!(c.get(4, 2), Some(a));
        assert_eq!(c.get(2, 3), Some(BLACK));
        // Flip vertical, then rotate CW: 3x2 becomes 2x3,
        // centred on the old rectangle (x 2..5, y 2..4 ->
        // x 2..4, y 2..5), vacated cells cleared.
        assert_eq!(
            c.transform_region(sel, SelectionTransform::FlipVertical, WHITE),
            Some(sel)
        );
        let rotated = c
            .transform_region(sel, SelectionTransform::Rotate90Cw, WHITE)
            .unwrap();
        assert_eq!(
            rotated,
            Selection {
                x: 2,
                y: 2,
                width: 2,
                height: 3
            }
        );
        assert_eq!(c.get(4, 2), Some(WHITE), "vacated column cleared");
        // Rotating CCW from there restores the 3x2 rectangle.
        let back = c
            .transform_region(rotated, SelectionTransform::Rotate90Ccw, WHITE)
            .unwrap();
        assert_eq!(back, sel);
        // Move shifts contents and the rectangle together.
        let moved = c
            .transform_region(sel, SelectionTransform::Move(2, 3), WHITE)
            .unwrap();
        assert_eq!(
            moved,
            Selection {
                x: 4,
                y: 5,
                width: 3,
                height: 2
            }
        );
        assert_eq!(c.get(2, 2), Some(WHITE), "source cleared");
        assert_ne!(c.get(4, 5), Some(WHITE));
    }

    #[test]
    fn selection_transform_scale_and_refusals() {
        use crate::document::Selection;
        // Halving a 4x4 half-red/half-white block averages
        // cleanly; doubling a solid block stays solid and
        // centred, clearing the ring it shrank from / grows
        // over only inside its bounding box.
        let mut c = Canvas::new(16, 16, WHITE);
        c.rect_shape(4, 4, 7, 7, 1.0, RED, true);
        let sel = Selection {
            x: 4,
            y: 4,
            width: 4,
            height: 4,
        };
        let half = c
            .transform_region(sel, SelectionTransform::Scale(0.5), WHITE)
            .unwrap();
        assert_eq!(
            half,
            Selection {
                x: 5,
                y: 5,
                width: 2,
                height: 2
            }
        );
        assert_eq!(c.get(5, 5), Some(RED));
        assert_eq!(c.get(4, 4), Some(WHITE), "shrunk-from ring cleared");
        let double = c
            .transform_region(half, SelectionTransform::Scale(2.0), WHITE)
            .unwrap();
        assert_eq!(double, sel);
        assert_eq!(c.get(4, 4), Some(RED));
        assert_eq!(c.get(7, 7), Some(RED));
        assert_eq!(c.get(3, 3), Some(WHITE), "outside bbox untouched");

        // Premultiplied scaling: transparent red must not tint
        // the opaque white it averages with.
        let frag = Canvas::from_pixels(2, 1, vec![0x00ff_0000, WHITE]).unwrap();
        let px = frag.scaled(1, 1).get(0, 0).unwrap();
        assert_eq!(px >> 24, 0x80);
        assert_eq!(px & 0x00ff_ffff, 0x00ff_ffff, "no red bleed: {px:08x}");

        // Refusals never mutate: off-canvas move, oversize
        // scale, bad factors, selection missing the canvas.
        let before = c.pixels.clone();
        assert_eq!(
            c.transform_region(sel, SelectionTransform::Move(20, 0), WHITE),
            None
        );
        assert_eq!(
            c.transform_region(sel, SelectionTransform::Move(-5, 0), WHITE),
            None
        );
        assert_eq!(
            c.transform_region(sel, SelectionTransform::Scale(8.0), WHITE),
            None
        );
        for factor in [0.0, -1.0, f32::NAN, f32::INFINITY] {
            assert_eq!(
                c.transform_region(sel, SelectionTransform::Scale(factor), WHITE),
                None,
                "factor {factor}"
            );
        }
        assert_eq!(
            c.transform_region(
                Selection {
                    x: 40,
                    y: 40,
                    width: 4,
                    height: 4
                },
                SelectionTransform::FlipHorizontal,
                WHITE
            ),
            None
        );
        assert_eq!(c.pixels, before, "refused transforms do not mutate");

        // A partly off-canvas selection transforms its clipped
        // part and reports the clipped rectangle.
        let mut c = Canvas::new(6, 6, WHITE);
        c.pixels[0] = RED;
        let clipped = c
            .transform_region(
                Selection {
                    x: -2,
                    y: 0,
                    width: 4,
                    height: 1,
                },
                SelectionTransform::FlipHorizontal,
                WHITE,
            )
            .unwrap();
        assert_eq!(
            clipped,
            Selection {
                x: 0,
                y: 0,
                width: 2,
                height: 1
            }
        );
        assert_eq!(c.get(1, 0), Some(RED));
    }

    #[test]
    fn scale_to_nonuniform_resamples_and_clears_origin() {
        use crate::document::Selection;
        // 4x2 pattern scaled into an offset 8x2 destination:
        // width doubles, height is unchanged, origin clears.
        let mut c = Canvas::new(16, 16, WHITE);
        let sel = Selection {
            x: 2,
            y: 2,
            width: 4,
            height: 2,
        };
        for (x, y, px) in [
            (2, 2, RED),
            (5, 2, BLACK),
            (2, 3, 0xff00_ff00),
            (5, 3, 0xff00_00ff),
        ] {
            c.pixels[(y * 16 + x) as usize] = px;
        }
        let dest = Selection {
            x: 6,
            y: 8,
            width: 8,
            height: 2,
        };
        assert_eq!(
            c.transform_region(sel, SelectionTransform::ScaleTo(dest), WHITE),
            Some(dest)
        );
        // Corner pixels survive the resample exactly (opaque).
        assert_eq!(c.get(6, 8), Some(RED));
        assert_eq!(c.get(13, 8), Some(BLACK));
        assert_eq!(c.get(6, 9), Some(0xff00_ff00));
        assert_eq!(c.get(13, 9), Some(0xff00_00ff));
        // Origin cleared, outside the destination untouched.
        assert_eq!(c.get(2, 2), Some(WHITE));
        assert_eq!(c.get(5, 3), Some(WHITE));
        assert_eq!(c.get(5, 8), Some(WHITE));
        assert_eq!(c.get(14, 8), Some(WHITE));
    }

    #[test]
    fn scale_to_same_rect_is_identity() {
        use crate::document::Selection;
        let mut c = Canvas::new(8, 8, WHITE);
        let sel = Selection {
            x: 2,
            y: 2,
            width: 3,
            height: 2,
        };
        for (x, y, px) in [(2, 2, RED), (4, 2, BLACK), (3, 3, 0xff12_3456)] {
            c.pixels[(y * 8 + x) as usize] = px;
        }
        let before = c.pixels.clone();
        assert_eq!(
            c.transform_region(sel, SelectionTransform::ScaleTo(sel), WHITE),
            Some(sel)
        );
        assert_eq!(c.pixels, before, "same-rect scale-to is the identity");
    }

    #[test]
    fn scale_to_outside_canvas_refused_without_mutation() {
        use crate::document::Selection;
        let mut c = Canvas::new(8, 8, WHITE);
        c.pixels[2 * 8 + 2] = RED;
        let sel = Selection {
            x: 2,
            y: 2,
            width: 3,
            height: 2,
        };
        let before = c.pixels.clone();
        for dest in [
            Selection {
                x: 6,
                y: 2,
                width: 3,
                height: 2,
            },
            Selection {
                x: -1,
                y: 2,
                width: 3,
                height: 2,
            },
            Selection {
                x: 2,
                y: 7,
                width: 3,
                height: 2,
            },
            Selection {
                x: 2,
                y: 2,
                width: 0,
                height: 2,
            },
            Selection {
                x: 2,
                y: 2,
                width: 3,
                height: 0,
            },
        ] {
            assert_eq!(
                c.transform_region(sel, SelectionTransform::ScaleTo(dest), WHITE),
                None,
                "dest {dest:?}"
            );
        }
        assert_eq!(c.pixels, before, "refused scale-to does not mutate");
    }

    #[test]
    fn scale_to_1x1() {
        use crate::document::Selection;
        // Downscaling a solid block to a single pixel keeps
        // the colour and reports the 1x1 destination.
        let mut c = Canvas::new(8, 8, WHITE);
        c.rect_shape(2, 2, 5, 5, 1.0, RED, true);
        let sel = Selection {
            x: 2,
            y: 2,
            width: 4,
            height: 4,
        };
        let dest = Selection {
            x: 6,
            y: 6,
            width: 1,
            height: 1,
        };
        assert_eq!(
            c.transform_region(sel, SelectionTransform::ScaleTo(dest), WHITE),
            Some(dest)
        );
        assert_eq!(c.get(6, 6), Some(RED));
        assert_eq!(c.get(2, 2), Some(WHITE), "origin cleared");
    }

    #[test]
    fn selection_transform_free_angle_rotate() {
        use crate::document::Selection;
        // Multiples of 90 degrees are pixel-identical to the
        // exact paths, semi-transparent pixels included.
        let pattern = |c: &mut Canvas| {
            c.pixels[(2 * 8 + 2) as usize] = 0xff10_2030;
            c.pixels[(2 * 8 + 3) as usize] = 0x80ff_0000;
            c.pixels[(3 * 8 + 4) as usize] = RED;
        };
        let sel = Selection {
            x: 2,
            y: 2,
            width: 3,
            height: 2,
        };
        for (degrees, exact) in [
            (90.0, SelectionTransform::Rotate90Cw),
            (-90.0, SelectionTransform::Rotate90Ccw),
            (450.0, SelectionTransform::Rotate90Cw),
        ] {
            let mut a = Canvas::new(8, 8, WHITE);
            pattern(&mut a);
            let mut b = a.clone();
            assert_eq!(
                a.transform_region(sel, SelectionTransform::Rotate(degrees), WHITE),
                b.transform_region(sel, exact, WHITE),
                "{degrees} dest"
            );
            assert_eq!(a.pixels, b.pixels, "{degrees} pixels exact");
        }
        // 180 is exact both-flips; 0/360 are identity.
        let mut c = Canvas::new(8, 8, WHITE);
        pattern(&mut c);
        let before = c.pixels.clone();
        assert_eq!(
            c.transform_region(sel, SelectionTransform::Rotate(360.0), WHITE),
            Some(sel)
        );
        assert_eq!(c.pixels, before, "360 identity");
        c.transform_region(sel, SelectionTransform::Rotate(180.0), WHITE)
            .unwrap();
        assert_eq!(c.get(4, 3), Some(0xff10_2030), "180 maps (2,2)->(4,3)");
        assert_eq!(c.get(3, 3), Some(0x80ff_0000), "semi-transparent exact");
        assert_eq!(c.get(2, 2), Some(RED));

        // 45 degrees: bbox grows to ceil(4*sqrt2)=6, centre
        // stays, corners composite (surroundings untouched,
        // not wiped), interior stays solid, edges anti-alias.
        let mut c = Canvas::new(16, 16, WHITE);
        c.rect_shape(6, 6, 9, 9, 1.0, RED, true);
        let sel = Selection {
            x: 6,
            y: 6,
            width: 4,
            height: 4,
        };
        let dest = c
            .transform_region(sel, SelectionTransform::Rotate(45.0), WHITE)
            .unwrap();
        assert_eq!(
            dest,
            Selection {
                x: 5,
                y: 5,
                width: 6,
                height: 6
            }
        );
        assert_eq!(c.get(5, 5), Some(WHITE), "uncovered corner untouched");
        assert_eq!(c.get(10, 10), Some(WHITE), "uncovered corner untouched");
        assert_eq!(c.get(7, 7), Some(RED), "centre solid");
        let tip = c.get(8, 5).unwrap();
        assert_ne!(tip, WHITE, "diamond tip reaches top centre: {tip:08x}");
        assert_eq!(tip >> 16 & 0xff, 0xff, "tip is red-family: {tip:08x}");
        let edge = c.get(7, 5).unwrap();
        assert_ne!(edge, WHITE, "edge pixel anti-aliased: {edge:08x}");
        assert_ne!(edge, RED, "edge pixel anti-aliased: {edge:08x}");

        // Rotating back by the opposite angle roughly
        // restores a solid block (resampling is lossy, so
        // pin the centre and the bbox, not every pixel).
        let back = c
            .transform_region(dest, SelectionTransform::Rotate(-45.0), WHITE)
            .unwrap();
        assert_eq!(
            c.get(
                back.x + back.width as i32 / 2,
                back.y + back.height as i32 / 2
            ),
            Some(RED)
        );

        // Refusals never mutate: non-finite angle, and a
        // rotation whose bbox would leave the canvas.
        let before = c.pixels.clone();
        for degrees in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            assert_eq!(
                c.transform_region(sel, SelectionTransform::Rotate(degrees), WHITE),
                None,
                "degrees {degrees}"
            );
        }
        assert_eq!(
            c.transform_region(
                Selection {
                    x: 0,
                    y: 0,
                    width: 4,
                    height: 4
                },
                SelectionTransform::Rotate(45.0),
                WHITE
            ),
            None,
            "bbox would leave the canvas"
        );
        assert_eq!(c.pixels, before, "refused rotations do not mutate");

        // Direction: a marker right of centre moves below
        // centre under +90-equivalent small CW rotation, and
        // above centre under CCW. Use 45 degrees on a wide
        // bar so the marker's quadrant is unambiguous.
        let mut c = Canvas::new(21, 21, WHITE);
        c.rect_shape(4, 9, 16, 11, 1.0, RED, true);
        let sel = Selection {
            x: 4,
            y: 9,
            width: 13,
            height: 3,
        };
        let dest = c
            .transform_region(sel, SelectionTransform::Rotate(45.0), WHITE)
            .unwrap();
        // Right end of the bar swings down: bottom-right of
        // the bbox is red, top-right is not.
        assert_eq!(
            c.get(
                dest.x + dest.width as i32 - 3,
                dest.y + dest.height as i32 - 3
            ),
            Some(RED),
            "CW: right end down"
        );
        assert_eq!(
            c.get(dest.x + dest.width as i32 - 3, dest.y + 1),
            Some(WHITE)
        );
    }

    #[test]
    fn selection_skew_shears_and_refuses_hostile_angles() {
        // 45-degree horizontal shear of a 4x4 block widens
        // the bbox by (h-1)*tan = 3, centre stays; lower
        // rows shift right, upper rows left.
        let mut c = Canvas::new(20, 20, WHITE);
        c.rect_shape(8, 8, 11, 11, 1.0, RED, true);
        let sel = crate::document::Selection {
            x: 8,
            y: 8,
            width: 4,
            height: 4,
        };
        let dest = c
            .transform_region(sel, SelectionTransform::SkewHorizontal(45.0), WHITE)
            .unwrap();
        assert_eq!(
            dest,
            crate::document::Selection {
                x: 7,
                y: 8,
                width: 7,
                height: 4
            }
        );
        assert_eq!(c.get(7, 8), Some(RED), "top row shifted left");
        assert_eq!(c.get(13, 11), Some(RED), "bottom row shifted right");
        assert_eq!(c.get(13, 8), Some(WHITE), "top-right corner uncovered");
        assert_eq!(c.get(7, 11), Some(WHITE), "bottom-left corner uncovered");
        // Vertical shear is the transpose.
        let mut c = Canvas::new(20, 20, WHITE);
        c.rect_shape(8, 8, 11, 11, 1.0, RED, true);
        let dest = c
            .transform_region(sel, SelectionTransform::SkewVertical(45.0), WHITE)
            .unwrap();
        assert_eq!(
            dest,
            crate::document::Selection {
                x: 8,
                y: 7,
                width: 4,
                height: 7
            }
        );
        assert_eq!(c.get(8, 7), Some(RED), "left column shifted up");
        assert_eq!(c.get(11, 13), Some(RED), "right column shifted down");
        // Zero degrees is identity; hostile angles and a
        // bbox leaving the canvas refuse without mutating.
        let mut c = Canvas::new(8, 8, WHITE);
        c.set(2, 2, RED);
        let sel = crate::document::Selection {
            x: 2,
            y: 2,
            width: 4,
            height: 4,
        };
        let before = c.pixels.clone();
        assert_eq!(
            c.transform_region(sel, SelectionTransform::SkewHorizontal(0.0), WHITE),
            Some(sel)
        );
        for bad in [f32::NAN, f32::INFINITY, 80.0, -90.0] {
            assert_eq!(
                c.transform_region(sel, SelectionTransform::SkewVertical(bad), WHITE),
                None,
                "degrees {bad}"
            );
        }
        assert_eq!(
            c.transform_region(
                crate::document::Selection {
                    x: 0,
                    y: 0,
                    width: 4,
                    height: 4
                },
                SelectionTransform::SkewHorizontal(45.0),
                WHITE
            ),
            None,
            "bbox would leave the canvas"
        );
        assert_eq!(c.pixels, before, "identity + refusals do not mutate");
    }

    #[test]
    fn from_pixels_and_resize_dimension_guards() {
        // u32 wrap: 65536*65536 == 0 used to accept an empty
        // buffer as a huge canvas.
        assert!(Canvas::from_pixels(65536, 65536, Vec::new()).is_none());
        assert!(Canvas::from_pixels(8193, 1, vec![0; 8193]).is_none());
        assert!(Canvas::from_pixels(0, 4, Vec::new()).is_none());
        assert!(Canvas::from_pixels(4, 4, vec![0; 15]).is_none());
        assert!(Canvas::from_pixels(4, 4, vec![0; 16]).is_some());
        // Resize past the cap refuses unmutated (proof21).
        let mut c = Canvas::new(4, 4, WHITE);
        c.set(0, 0, RED);
        c.resize(100_000, 2, BLACK);
        assert_eq!((c.width, c.height), (4, 4));
        assert_eq!(c.get(0, 0), Some(RED));
    }

    #[test]
    fn hostile_geometry_is_clipped_not_hung() {
        let mut c = Canvas::new(20, 20, WHITE);
        // Non-finite centres/radii paint nothing (NaN used to
        // fall through the distance check and paint at 0,0).
        c.stamp(f32::NAN, 10.0, 5.0, RED, 1.0);
        c.stamp(10.0, 10.0, f32::INFINITY, RED, 1.0);
        c.erase_stamp(f32::NAN, f32::NAN, 5.0, 1.0);
        c.stroke(f32::NAN, 0.0, 10.0, 10.0, 2.0, RED, 1.0);
        assert!(c.pixels.iter().all(|p| *p == WHITE));
        // Huge radius still paints the canvas it covers.
        c.stamp(10.0, 10.0, 1.0e9, RED, 1.0);
        assert_eq!(c.get(0, 0), Some(RED));
        // A stroke entering from far off-canvas paints its
        // visible part; one missing entirely paints nothing.
        let mut c = Canvas::new(20, 20, WHITE);
        c.stroke(-1.0e9, 10.0, 10.0, 10.0, 1.5, RED, 1.0);
        assert_eq!(c.get(5, 10), Some(RED));
        c.stroke(-1.0e9, -1.0e9, -5.0e8, -5.0e8, 1.5, BLACK, 1.0);
        assert!(c.pixels.iter().all(|p| *p != BLACK));
        // Shape drag boxes far beyond the canvas clip their
        // loops (and i32-extreme boxes do not overflow).
        let mut c = Canvas::new(10, 10, WHITE);
        c.rect_shape(i32::MIN, i32::MIN, i32::MAX, i32::MAX, 1.0, RED, true);
        assert!(c.pixels.iter().all(|p| *p == RED));
        c.clear(WHITE);
        c.gradient_rect(i32::MIN, 0, i32::MAX, 9, BLACK, WHITE, false);
        c.ellipse_shape(
            -1_000_000, -1_000_000, 1_000_000, 1_000_000, 2.0, RED, false,
        );
        c.star_shape(i32::MIN, i32::MIN, i32::MAX, i32::MAX, 2.0, RED, true);
        c.polygon_shape(&[(-1.0e9, -1.0e9), (1.0e9, -1.0e9), (0.0, 1.0e9)], RED);
        assert_eq!(c.get(5, 5), Some(RED));
        let mut seed = 7u64;
        c.spray(f32::NAN, 5.0, 4.0, BLACK, 100, &mut seed);
        assert!(c.pixels.iter().all(|p| *p != BLACK));
        // Paste at i32 extremes does not overflow.
        let frag = Canvas::new(2, 2, BLACK);
        c.paste(&frag, i32::MAX, i32::MAX);
    }

    #[test]
    fn flood_fill_seed_tolerance_and_diagonal_barrier() {
        // Tolerance is vs the seed: a 0,10,20,... ramp with
        // tolerance 15 fills only the first two steps, it does
        // not leak step-by-step across the ramp.
        let mut px = Vec::new();
        for i in 0..10u32 {
            px.push(0xff00_0000 | (i * 10) << 16 | (i * 10) << 8 | (i * 10));
        }
        let mut c = Canvas::from_pixels(10, 1, px).unwrap();
        assert_eq!(c.flood_fill(0, 0, RED, 15), 2);
        assert_ne!(c.get(2, 0), Some(RED));
        // 4-connectivity: a diagonal wall does not leak.
        let mut c = Canvas::new(5, 5, WHITE);
        for i in 0..5 {
            c.pixels[(i * 5 + i) as usize] = BLACK;
        }
        let changed = c.flood_fill(4, 0, RED, 0);
        assert_eq!(changed, 10);
        assert_eq!(c.get(0, 4), Some(WHITE));
    }

    #[test]
    fn flood_fill_stays_inside_an_enclosed_region() {
        let mut c = Canvas::from_pixels(
            6,
            6,
            [
                [WHITE, WHITE, WHITE, WHITE, WHITE, WHITE],
                [WHITE, BLACK, BLACK, BLACK, BLACK, WHITE],
                [WHITE, BLACK, WHITE, WHITE, BLACK, WHITE],
                [WHITE, BLACK, WHITE, WHITE, BLACK, WHITE],
                [WHITE, BLACK, BLACK, BLACK, BLACK, WHITE],
                [WHITE, WHITE, WHITE, WHITE, WHITE, WHITE],
            ]
            .concat(),
        )
        .unwrap();

        assert_eq!(c.flood_fill(2, 2, RED, 0), 4, "2×2 interior");
        assert_eq!(
            c.pixels,
            [
                [WHITE, WHITE, WHITE, WHITE, WHITE, WHITE],
                [WHITE, BLACK, BLACK, BLACK, BLACK, WHITE],
                [WHITE, BLACK, RED, RED, BLACK, WHITE],
                [WHITE, BLACK, RED, RED, BLACK, WHITE],
                [WHITE, BLACK, BLACK, BLACK, BLACK, WHITE],
                [WHITE, WHITE, WHITE, WHITE, WHITE, WHITE],
            ]
            .concat(),
            "only the interior should change"
        );
    }

    #[test]
    fn flood_fill_four_connected_cannot_leak_through_a_diagonal_gap() {
        let mut rows = [
            [WHITE, WHITE, WHITE, WHITE, WHITE],
            [WHITE, WHITE, BLACK, BLACK, WHITE],
            [WHITE, BLACK, WHITE, BLACK, WHITE],
            [WHITE, BLACK, BLACK, BLACK, WHITE],
            [WHITE, WHITE, WHITE, WHITE, WHITE],
        ];
        let mut c = Canvas::from_pixels(5, 5, rows.concat()).unwrap();

        // The missing corner (1, 1) touches the seed (2, 2) only diagonally.
        assert_eq!(c.flood_fill(2, 2, RED, 0), 1, "diagonal gap");
        let mut expected = rows;
        expected[2][2] = RED;
        assert_eq!(c.pixels, expected.concat(), "diagonal gap must stay white");

        // Move the gap one pixel so it shares an edge with the seed.
        rows[1].swap(1, 2);
        let mut c = Canvas::from_pixels(5, 5, rows.concat()).unwrap();
        assert_eq!(c.flood_fill(2, 2, RED, 0), 18, "orthogonal gap");
        assert_eq!(
            c.pixels,
            [
                [RED, RED, RED, RED, RED],
                [RED, BLACK, RED, BLACK, RED],
                [RED, BLACK, RED, BLACK, RED],
                [RED, BLACK, BLACK, BLACK, RED],
                [RED, RED, RED, RED, RED],
            ]
            .concat(),
            "the fill should reach the exterior through the orthogonal gap"
        );
    }

    #[test]
    fn flood_fill_seed_on_boundary_recolours_the_boundary() {
        let mut c = Canvas::from_pixels(
            4,
            4,
            [
                [BLACK, BLACK, BLACK, BLACK],
                [BLACK, WHITE, WHITE, BLACK],
                [BLACK, WHITE, WHITE, BLACK],
                [BLACK, BLACK, BLACK, BLACK],
            ]
            .concat(),
        )
        .unwrap();

        assert_eq!(c.flood_fill(0, 1, RED, 0), 12, "boundary pixels");
        assert_eq!(
            c.pixels,
            [
                [RED, RED, RED, RED],
                [RED, WHITE, WHITE, RED],
                [RED, WHITE, WHITE, RED],
                [RED, RED, RED, RED],
            ]
            .concat(),
            "the enclosed pixels should stay white"
        );
    }

    #[test]
    fn flood_fill_tolerance_is_inclusive_per_channel_and_seed_relative() {
        const FIRST_STEP: u32 = 0xff0a_0503;
        const SECOND_STEP: u32 = 0xff14_0a06;
        // Red sets the threshold at 10 for one step and 20 from the seed
        // to the last pixel. Green and blue also change along the ramp.
        for (tolerance, count, expected) in [
            (9, 1, [RED, FIRST_STEP, SECOND_STEP]),
            (10, 2, [RED, RED, SECOND_STEP]),
            (11, 2, [RED, RED, SECOND_STEP]),
        ] {
            let mut c = Canvas::from_pixels(3, 1, vec![BLACK, FIRST_STEP, SECOND_STEP]).unwrap();
            assert_eq!(
                c.flood_fill(0, 0, RED, tolerance),
                count,
                "tolerance {tolerance}"
            );
            assert_eq!(c.pixels, expected, "ramp at tolerance {tolerance}");
        }
    }

    #[test]
    fn flood_fill_reaches_all_edges_with_replacement_inside_tolerance() {
        // The replacement remains eligible under the seed-relative threshold.
        let mut c = Canvas::new(30, 30, 0xff64_6464);
        let replacement = 0xff6e_6e6e;
        assert_eq!(c.flood_fill(15, 15, replacement, 20), 900, "entire canvas");
        assert_eq!(c.pixels, vec![replacement; 900], "all edges and interior");
    }

    #[test]
    fn flood_fill_single_pixel_counts_only_actual_changes() {
        let mut c = Canvas::new(1, 1, WHITE);
        assert_eq!(c.flood_fill(0, 0, RED, 0), 1, "first fill");
        assert_eq!(c.flood_fill(0, 0, RED, 0), 0, "same-colour refill");
        assert_eq!(c.pixels, [RED], "single pixel after refill");
    }

    #[test]
    fn blur_and_sharpen_ignore_transparent_rgb() {
        // Transparent red beside opaque white: premultiplied
        // blur must not pink-tint the white.
        let mut c = Canvas::from_pixels(3, 1, vec![0x00ff_0000, WHITE, WHITE]).unwrap();
        c.blur();
        let px = c.get(1, 0).unwrap();
        let (r, g, b) = ((px >> 16) & 0xff, (px >> 8) & 0xff, px & 0xff);
        assert_eq!((r, g, b), (255, 255, 255), "no red bleed: {px:08x}");
        assert!(px >> 24 < 255, "alpha averaged down");
        // Fully transparent stays transparent black.
        let mut c = Canvas::new(3, 3, 0x00ff_0000);
        c.blur();
        assert!(c.pixels.iter().all(|p| *p == 0));
        c.sharpen();
        assert!(c.pixels.iter().all(|p| *p == 0));
        // Non-finite adjustments refuse instead of blackening.
        let mut c = Canvas::new(2, 2, RED);
        c.adjust_brightness_contrast(f32::NAN, 1.0);
        c.adjust_saturation(f32::INFINITY);
        assert!(c.pixels.iter().all(|p| *p == RED));
        // Colour math refuses NaN (0 sentinel, proof21).
        assert_eq!(lerp_color(BLACK, WHITE, f32::NAN), 0);
        assert_eq!(hsv_to_argb(f32::NAN, f32::NAN, f32::NAN), 0);
    }

    #[test]
    fn levels_gamma_posterize_threshold_math_and_refusals() {
        // Levels: 0.25..0.75 stretch, ends clamp, alpha kept.
        let mut c = Canvas::from_pixels(
            4,
            1,
            vec![0xff40_4040, 0x8080_8080, 0xffc0_c0c0, 0xffff_ffff],
        )
        .unwrap();
        c.adjust_levels(0.25, 0.75);
        assert_eq!(c.pixels[0], 0xff01_0101);
        assert_eq!(c.pixels[1], 0x8081_8181);
        assert_eq!(c.pixels[2], 0xffff_ffff);
        assert_eq!(c.pixels[3], 0xffff_ffff);
        // Inverted/equal/non-finite points refuse (proof21).
        let mut c = Canvas::new(1, 1, 0xff80_8080);
        c.adjust_levels(f32::NAN, 1.0);
        assert_eq!(c.pixels[0], 0xff80_8080);
        c.adjust_levels(0.9, 0.1);
        assert_eq!(c.pixels[0], 0xff80_8080, "inverted levels refuse");
        // Gamma: 1.0 identity, >1 brightens midtones, <1 darkens.
        let mut c = Canvas::new(1, 1, 0xff40_4040);
        c.adjust_gamma(1.0);
        assert_eq!(c.pixels[0], 0xff40_4040);
        c.adjust_gamma(2.2);
        assert!(c.pixels[0] & 0xff > 0x40, "gamma 2.2 brightens");
        let mut c = Canvas::new(1, 1, 0xff40_4040);
        c.adjust_gamma(0.5);
        assert!(c.pixels[0] & 0xff < 0x40, "gamma 0.5 darkens");
        c.adjust_gamma(f32::INFINITY);
        let after = c.pixels[0];
        c.adjust_gamma(f32::NAN);
        assert_eq!(c.pixels[0], after);
        // Posterize 4: channels snap to 0/85/170/255.
        let mut c =
            Canvas::from_pixels(3, 1, vec![0xff10_7f_c8, 0xff00_80_ff, 0x802a_2a_2a]).unwrap();
        c.posterize(4);
        assert_eq!(c.pixels[0], 0xff00_55_aa);
        assert_eq!(c.pixels[1], 0xff00_aa_ff);
        assert_eq!(c.pixels[2], 0x8000_0000);
        // Out-of-range counts refuse (proof21).
        let mut c = Canvas::new(1, 1, 0xffc8_c8_c8);
        c.posterize(0);
        assert_eq!(c.pixels[0], 0xffc8_c8_c8);
        // Threshold by luma, alpha preserved.
        let mut c = Canvas::from_pixels(3, 1, vec![0xff00_0000, 0x80ff_ffff, 0xff80_8080]).unwrap();
        c.threshold(128);
        assert_eq!(c.pixels, vec![0xff00_0000, 0x80ff_ffff, 0xffff_ffff]);
        let mut c = Canvas::new(1, 1, 0xff80_8080);
        c.threshold(129);
        assert_eq!(c.pixels[0], 0xff00_0000);
    }

    #[test]
    fn histogram_counts_visible_pixels_and_auto_levels_stretches() {
        let c = Canvas::from_pixels(
            4,
            1,
            vec![0x00ff_0000, 0xff40_4040, 0xff80_8080, 0xff40_4040],
        )
        .unwrap();
        let hist = c.histogram();
        assert_eq!(hist.counted, 3);
        assert_eq!(hist.transparent, 1);
        assert_eq!(hist.luma[0x40], 2);
        assert_eq!(hist.red[0x80], 1);
        assert_eq!(hist.luma.iter().sum::<u32>(), 3);
        assert_eq!(hist.luma_range(), Some((0x40, 0x80)));
        assert!((hist.mean_luma() - (0x40 as f32 * 2.0 + 0x80 as f32) / 3.0).abs() < 0.01);
        // Empty histogram is honest.
        let hist = Canvas::new(2, 2, 0).histogram();
        assert_eq!(hist.luma_range(), None);
        assert_eq!(hist.mean_luma(), 0.0);
        // Auto levels stretches the present range to full.
        let mut c = Canvas::from_pixels(2, 1, vec![0xff40_4040, 0xff80_8080]).unwrap();
        assert_eq!(c.auto_levels(0.0), Some((0x40, 0x80)));
        assert_eq!(c.pixels, vec![0xff00_0000, 0xffff_ffff]);
        // Flat / transparent / non-finite: None, no change.
        let mut flat = Canvas::new(2, 2, 0xff40_4040);
        assert_eq!(flat.auto_levels(0.0), None);
        assert!(flat.pixels.iter().all(|p| *p == 0xff40_4040));
        let mut clear = Canvas::new(2, 2, 0x00ff_0000);
        assert_eq!(clear.auto_levels(0.0), None);
        assert_eq!(flat.auto_levels(f32::NAN), None);
        // Tail clip ignores a lone outlier pixel.
        let mut pixels = vec![0xff40_4040; 50];
        pixels.extend([0xff80_8080; 49]);
        pixels.push(0xffff_ffff);
        let mut c = Canvas::from_pixels(10, 10, pixels).unwrap();
        assert_eq!(c.auto_levels(0.05), Some((0x40, 0x80)));
    }

    #[test]
    fn emboss_edge_and_pixelate_effects_and_alpha_rules() {
        // Flat opaque embosses to mid-grey; transparent stays 0
        // and its stored RGB cannot leak into neighbours.
        let mut c = Canvas::new(3, 3, 0xff80_8080);
        c.emboss();
        assert!(c.pixels.iter().all(|p| *p == 0xff80_8080));
        let mut c = Canvas::from_pixels(3, 1, vec![0x00ff_0000, WHITE, WHITE]).unwrap();
        c.emboss();
        assert_eq!(c.pixels[0], 0);
        let px = c.pixels[1];
        assert_eq!((px >> 16) & 0xff, px & 0xff, "grayscale, no red bleed");
        // Edge detect: flat is black, a hard step lights up.
        let mut c = Canvas::new(3, 3, WHITE);
        c.edge_detect();
        assert!(c.pixels.iter().all(|p| *p == 0xff00_0000));
        let mut c = Canvas::from_pixels(3, 1, vec![0xff00_0000, 0xff00_0000, 0xffff_ffff]).unwrap();
        c.edge_detect();
        assert_eq!(c.pixels[0], 0xff00_0000);
        assert!(
            c.pixels[1] & 0xff > 200,
            "step edge bright: {:08x}",
            c.pixels[1]
        );
        let mut c = Canvas::new(2, 2, 0x00ff_0000);
        c.edge_detect();
        assert!(c.pixels.iter().all(|p| *p == 0));
        // Pixelate averages tiles premultiplied; edge tiles
        // shrink; block clamps instead of panicking.
        let mut c = Canvas::from_pixels(3, 1, vec![0xff00_0000, 0xffff_ffff, 0xff00_00ff]).unwrap();
        c.pixelate(2);
        assert_eq!(c.pixels[0], 0xff80_8080);
        assert_eq!(c.pixels[1], 0xff80_8080);
        assert_eq!(c.pixels[2], 0xff00_00ff, "partial tile is itself");
        let mut c = Canvas::from_pixels(2, 1, vec![0x00ff_0000, WHITE]).unwrap();
        c.pixelate(2);
        assert_eq!(c.pixels[0], c.pixels[1]);
        assert!(c.pixels[0] >> 24 < 255, "alpha averaged");
        assert_eq!(c.pixels[0] & 0xff, 255, "no transparent-red tint");
        // Block 0 refuses unmutated (proof21).
        let mut c = Canvas::from_pixels(2, 1, vec![0x00ff_0000, WHITE]).unwrap();
        c.pixelate(0);
        assert_eq!(c.pixels, vec![0x00ff_0000, WHITE]);
    }

    #[test]
    fn gaussian_median_noise_vignette_effects() {
        // Gaussian: a hard edge spreads smoothly and wider
        // with larger sigma; flat stays flat; NaN is a no-op.
        let edge = |sigma: f32| {
            let mut c = Canvas::new(41, 5, 0xff00_0000);
            c.rect_shape(21, 0, 40, 4, 1.0, WHITE, true);
            c.gaussian_blur(sigma);
            c
        };
        let small = edge(0.5);
        let big = edge(4.0);
        let at = |c: &Canvas, x: i32| (c.get(x, 2).unwrap() & 0xff) as i32;
        assert!(at(&small, 14) < 5 && at(&big, 14) > 5, "wider spread");
        assert!((at(&big, 20) - 128).abs() < 25, "edge midpoint");
        assert!(
            at(&big, 0) < at(&big, 10) && at(&big, 10) < at(&big, 20),
            "monotonic"
        );
        let mut flat = Canvas::new(9, 9, 0xff33_6699);
        flat.gaussian_blur(3.0);
        assert!(flat.pixels.iter().all(|p| *p == 0xff33_6699));
        let mut nan = Canvas::new(4, 4, WHITE);
        nan.gaussian_blur(f32::NAN);
        assert!(nan.pixels.iter().all(|p| *p == WHITE));
        nan.gaussian_blur(1.0e9); // sigma clamps, no hang
                                  // Premultiplied: transparent red cannot tint white.
        let mut c = Canvas::from_pixels(3, 1, vec![0x00ff_0000, WHITE, WHITE]).unwrap();
        c.gaussian_blur(1.0);
        let px = c.pixels[1];
        assert_eq!((px >> 16) & 0xff, px & 0xff, "no red bleed: {px:08x}");

        // Median removes a lone speck, keeps a hard edge.
        let mut c = Canvas::new(9, 9, WHITE);
        c.pixels[40] = 0xff00_0000;
        c.median_filter(1);
        assert!(c.pixels.iter().all(|p| *p == WHITE), "speck removed");
        let mut c = Canvas::new(10, 4, 0xff00_0000);
        c.rect_shape(5, 0, 9, 3, 1.0, WHITE, true);
        c.median_filter(1);
        assert_eq!(c.get(4, 2), Some(0xff00_0000), "edge stays sharp");
        assert_eq!(c.get(5, 2), Some(WHITE));
        c.median_filter(999); // radius clamps

        // Noise: deterministic per seed, bounded, alpha kept,
        // transparent untouched, monochrome moves channels
        // together, amount 0 is a no-op.
        let mut a = Canvas::new(16, 16, 0xff80_8080);
        let mut b = a.clone();
        a.add_noise(20, 42, false);
        b.add_noise(20, 42, false);
        assert_eq!(a.pixels, b.pixels, "same seed, same noise");
        assert!(a.pixels.iter().any(|p| *p != 0xff80_8080));
        for p in &a.pixels {
            assert_eq!(p >> 24, 0xff);
            for shift in [16u32, 8, 0] {
                let v = ((p >> shift) & 0xff) as i32;
                assert!((108..=148).contains(&v), "bounded {v}");
            }
        }
        let mut mono = Canvas::new(8, 8, 0xff80_8080);
        mono.add_noise(30, 7, true);
        assert!(mono
            .pixels
            .iter()
            .all(|p| ((p >> 16) & 0xff) == ((p >> 8) & 0xff) && ((p >> 8) & 0xff) == (p & 0xff)));
        let mut t = Canvas::new(4, 4, 0x00ff_0000);
        t.add_noise(50, 1, false);
        assert!(t.pixels.iter().all(|p| *p == 0x00ff_0000));
        let mut z = Canvas::new(4, 4, WHITE);
        z.add_noise(0, 1, false);
        assert!(z.pixels.iter().all(|p| *p == WHITE));

        // Vignette: centre untouched at low feather, corners
        // darken with strength, NaN/zero are no-ops.
        let mut c = Canvas::new(41, 41, WHITE);
        c.vignette(1.0, 0.5);
        assert_eq!(c.get(20, 20), Some(WHITE), "centre untouched");
        assert!(c.get(0, 0).unwrap() & 0xff < 30, "corner dark");
        let mid = c.get(20, 2).unwrap() & 0xff;
        assert!(mid > (c.get(0, 0).unwrap() & 0xff) && mid < 255);
        let mut c = Canvas::new(8, 8, WHITE);
        c.vignette(f32::NAN, 0.5);
        c.vignette(0.0, 0.5);
        assert!(c.pixels.iter().all(|p| *p == WHITE));
    }

    // ---- proof/depth round: seeded + hostile-input tests ----

    fn proof_rng(state: &mut u64) -> u64 {
        let mut s = *state;
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        *state = s;
        s
    }

    fn proof_canvas(w: u32, h: u32, seed: u64, alpha_mode: u32) -> Canvas {
        let mut state = seed | 1;
        let pixels = (0..w * h)
            .map(|_| {
                let v = proof_rng(&mut state) as u32;
                match alpha_mode {
                    0 => v | 0xff00_0000,
                    1 => v,
                    _ => {
                        if v % 3 == 0 {
                            v & 0x00ff_ffff
                        } else {
                            v | 0xff00_0000
                        }
                    }
                }
            })
            .collect();
        Canvas::from_pixels(w, h, pixels).unwrap()
    }

    #[test]
    fn proof_inconsistent_canvas_never_panics() {
        // Hand-built hostile canvas: declared 4x4, buffer of 3.
        // Every geometry/filter entry point must refuse or
        // degrade, never index past the buffer.
        let hostile = || Canvas {
            width: 4,
            height: 4,
            pixels: vec![RED, WHITE, BLACK],
        };
        let mut c = hostile();
        assert_eq!(c.get(0, 0), Some(RED));
        assert_eq!(c.get(3, 3), None);
        c.set(3, 3, BLUE_TEST);
        c.set(0, 0, BLUE_TEST);
        for f in [
            (|c: &mut Canvas| c.blur()) as fn(&mut Canvas),
            |c| c.sharpen(),
            |c| c.emboss(),
            |c| c.edge_detect(),
            |c| c.pixelate(2),
            |c| c.pixelate(u32::MAX),
            |c| c.vignette(1.0, 1.0),
            |c| c.gaussian_blur(2.0),
            |c| c.median_filter(2),
            |c| c.flip_horizontal(),
            |c| c.flip_vertical(),
            |c| c.rotate_90_cw(),
            |c| c.rotate_90_ccw(),
            |c| c.stamp(1.0, 1.0, 2.0, RED, 1.0),
            |c| c.erase_stamp(1.0, 1.0, 2.0, 1.0),
            |c| {
                c.flood_fill(0, 0, RED, 0);
            },
        ] {
            let mut c = hostile();
            f(&mut c);
        }
        // Region ops on the hostile canvas.
        let mut c = hostile();
        let sel = crate::document::Selection {
            x: 0,
            y: 0,
            width: 4,
            height: 4,
        };
        if let Some(region) = c.copy_region(sel) {
            assert_eq!(region.get(0, 0), Some(RED));
            assert_eq!(region.get(3, 3), Some(0));
        }
        c.fill_region(sel, RED);
        assert!(c
            .transform_region(
                crate::document::Selection {
                    x: 0,
                    y: 0,
                    width: 2,
                    height: 2
                },
                SelectionTransform::FlipHorizontal,
                0,
            )
            .is_some());
        // Resize keeps the pixels that exist, invents none.
        let mut c = hostile();
        c.resize(2, 2, BLACK);
        assert_eq!(c.get(0, 0), Some(RED));
        assert_eq!(c.get(1, 1), Some(0xff00_0000));
        let mut c = hostile();
        c.resize_anchored(6, 6, BLACK, 1, 1);
        assert_eq!(c.get(1, 1), Some(RED));
        // Resamplers refuse inconsistent sources like
        // `scaled`: empty canvas, not a 1x1 fake (proof21).
        assert!(hostile().rotated(30.0).pixels.is_empty());
        assert!(hostile().skewed(true, 20.0).pixels.is_empty());
        assert!(hostile().scaled(2, 2).pixels.is_empty());
        // Paste of a hostile-dimension source is clipped to
        // the destination intersection, not iterated forever.
        let src = Canvas {
            width: u32::MAX,
            height: u32::MAX,
            pixels: vec![RED],
        };
        let mut dst = Canvas::new(2, 2, WHITE);
        dst.paste(&src, 0, 0);
        assert_eq!(dst.get(0, 0), Some(RED));
        assert_eq!(dst.get(1, 1), Some(WHITE));
        // Zero-dimension hand-built canvases.
        for (w, h) in [(0, 0), (0, 5), (5, 0)] {
            let mut c = Canvas {
                width: w,
                height: h,
                pixels: Vec::new(),
            };
            c.blur();
            c.sharpen();
            c.emboss();
            c.edge_detect();
            c.pixelate(4);
            c.vignette(0.5, 0.5);
            c.flip_horizontal();
            c.flip_vertical();
            c.rotate_90_cw();
            c.rotate_90_ccw();
            assert_eq!(c.get(0, 0), None);
        }
    }

    const BLUE_TEST: u32 = 0xff00_00ff;

    #[test]
    fn proof_median_ignores_transparent_stored_rgb() {
        // Corners fully transparent with stored white; the
        // visible cross is dark greys. The centre median must
        // come from visible pixels only (10), not be dragged
        // up by meaningless transparent RGB.
        let grey = |v: u32| 0xff00_0000 | (v << 16) | (v << 8) | v;
        let mut c = Canvas::from_pixels(
            3,
            3,
            vec![
                0x00ff_ffff,
                grey(0),
                0x00ff_ffff,
                grey(0),
                grey(30),
                grey(10),
                0x00ff_ffff,
                grey(20),
                0x00ff_ffff,
            ],
        )
        .unwrap();
        c.median_filter(1);
        assert_eq!(c.get(1, 1), Some(grey(10)));
    }

    #[test]
    fn proof_vignette_canonicalises_transparent() {
        let mut c = Canvas::new(5, 5, 0x00ff_0000);
        c.vignette(1.0, 1.0);
        assert!(c.pixels.iter().all(|&p| p == 0), "{:08x?}", c.pixels);
    }

    #[test]
    fn proof_history_entry_cap_bounds_tiny_snapshots() {
        // Byte cap alone retains unbounded 1x1 snapshots.
        let mut h = History::new(usize::MAX / 2);
        let c = Canvas::new(1, 1, RED);
        for _ in 0..600 {
            h.push(&c);
        }
        assert!(h.undo_depth() <= 256, "undo depth {}", h.undo_depth());
        let mut cur = c.clone();
        let mut undos = 0;
        while h.undo(&mut cur) {
            undos += 1;
        }
        assert!(undos <= 256);
        let mut redos = 0;
        while h.redo(&mut cur) {
            redos += 1;
        }
        assert!(redos <= 256, "redo retained {redos}");
    }

    #[test]
    fn proof_blend_over_seeded_invariants() {
        // Two alpha-1 white pixels build to alpha 2 white;
        // the old truncating form produced channel 509 and
        // bled it into the neighbouring channel.
        assert_eq!(blend_over(0x01ff_ffff, 0x01ff_ffff), 0x02ff_ffff);
        assert_eq!(blend_over(0x01ff_0000, 0x0100_00ff), 0x027f_0080);
        let mut state = 0x1234_5678_9abc_def1u64;
        for _ in 0..4000 {
            let dst = proof_rng(&mut state) as u32;
            let src = proof_rng(&mut state) as u32;
            let out = blend_over(dst, src);
            let (da, sa, oa) = (dst >> 24, src >> 24, out >> 24);
            assert!(oa >= sa && oa >= da, "alpha {da} {sa} -> {oa}");
            assert!(oa <= 255);
            if sa == 0 {
                // Over nothing, dst survives; clear-over-clear
                // canonicalises to 0 (proof21).
                assert_eq!(out, if da == 0 { 0 } else { dst });
            }
            if sa == 255 {
                assert_eq!(out, src);
            }
            if da == 0 && sa > 0 {
                // Over transparency the source colour survives.
                assert_eq!(out & 0x00ff_ffff, src & 0x00ff_ffff);
                assert_eq!(oa, sa);
            }
            // Colour is a premultiplied average: within the
            // two endpoint channels (rounding slack 1).
            if da > 0 && sa > 0 {
                for shift in [16u32, 8, 0] {
                    let d = ((dst >> shift) & 0xff) as i32;
                    let s = ((src >> shift) & 0xff) as i32;
                    let o = ((out >> shift) & 0xff) as i32;
                    assert!(
                        o >= d.min(s) - 1 && o <= d.max(s) + 1,
                        "chan {d} {s} -> {o}"
                    );
                }
            }
            // Lerp endpoints (alpha-0 endpoints canonicalise
            // to 0); out-of-range t refuses (proof21).
            assert_eq!(lerp_color(dst, src, 0.0), if da == 0 { 0 } else { dst });
            assert_eq!(lerp_color(dst, src, 1.0), if sa == 0 { 0 } else { src });
            assert_eq!(lerp_color(dst, src, f32::NAN), 0);
            assert_eq!(lerp_color(dst, src, f32::INFINITY), 0);
            assert_eq!(lerp_color(dst, src, f32::NEG_INFINITY), 0);
        }
    }

    #[test]
    fn proof_neighbourhood_filters_flat_and_transparent_invariants() {
        // Flat colours (incl. semi-transparent) are fixed
        // points of averaging filters; emboss/edge have their
        // documented flat responses; alpha is preserved by
        // sharpen/emboss/edge/vignette.
        for flat in [0xff33_6699u32, 0x8033_6699, 0x01ff_ffff, WHITE, BLACK] {
            for f in [
                (|c: &mut Canvas| c.blur()) as fn(&mut Canvas),
                |c| c.sharpen(),
                |c| c.gaussian_blur(1.7),
                |c| c.median_filter(2),
                |c| c.pixelate(3),
            ] {
                let mut c = Canvas::new(7, 5, flat);
                f(&mut c);
                assert!(
                    c.pixels.iter().all(|&p| p == flat),
                    "flat {flat:08x} -> {:08x}",
                    c.pixels[0]
                );
            }
            let mut c = Canvas::new(7, 5, flat);
            c.emboss();
            assert!(c
                .pixels
                .iter()
                .all(|&p| p == (flat & 0xff00_0000) | 0x0080_8080));
            let mut c = Canvas::new(7, 5, flat);
            c.edge_detect();
            assert!(c.pixels.iter().all(|&p| p == flat & 0xff00_0000));
        }
        // Stored RGB in fully transparent pixels is inert for
        // every neighbourhood filter: poisoning it changes
        // nothing versus canonical transparent black.
        for seed in [1u64, 42, 999] {
            let poisoned = proof_canvas(9, 7, seed, 2);
            let mut clean = poisoned.clone();
            for p in &mut clean.pixels {
                if *p >> 24 == 0 {
                    *p = 0;
                }
            }
            for f in [
                (|c: &mut Canvas| c.blur()) as fn(&mut Canvas),
                |c| c.sharpen(),
                |c| c.emboss(),
                |c| c.edge_detect(),
                |c| c.gaussian_blur(1.3),
                |c| c.median_filter(1),
                |c| c.median_filter(3),
                |c| c.pixelate(3),
                |c| c.vignette(0.8, 0.7),
            ] {
                let (mut a, mut b) = (poisoned.clone(), clean.clone());
                f(&mut a);
                f(&mut b);
                assert_eq!(a.pixels, b.pixels, "transparent RGB leaked, seed {seed}");
            }
        }
    }

    #[test]
    fn proof_auto_levels_and_histogram_seeded() {
        for seed in [3u64, 17, 12345] {
            let base = proof_canvas(16, 11, seed, 1);
            let hist = base.histogram();
            assert_eq!(hist.counted + hist.transparent, base.pixels.len() as u64);
            for bins in [&hist.red, &hist.green, &hist.blue, &hist.luma] {
                assert_eq!(bins.iter().map(|&n| n as u64).sum::<u64>(), hist.counted);
            }
            if hist.counted > 0 {
                let (lo, hi) = hist.luma_range().unwrap();
                assert!(lo <= hi);
                let mean = hist.mean_luma();
                assert!(mean >= lo as f32 && mean <= hi as f32);
            }
            // Out-of-range clip refuses without mutating
            // (proof21).
            for clip in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 9.0, -3.0] {
                let mut c = base.clone();
                assert_eq!(c.auto_levels(clip), None);
                assert_eq!(c.pixels, base.pixels);
            }
            // Alpha always preserved by the stretch.
            let mut c = base.clone();
            if let Some((lo, hi)) = c.auto_levels(0.05) {
                assert!(lo < hi);
                for (before, after) in base.pixels.iter().zip(&c.pixels) {
                    assert_eq!(before >> 24, after >> 24);
                }
            }
        }
        // Flat / empty / full-range honest answers.
        let mut flat = Canvas::new(4, 4, 0xff40_4040);
        assert_eq!(flat.auto_levels(0.0), None);
        assert!(flat.pixels.iter().all(|&p| p == 0xff40_4040));
        let mut empty = Canvas::new(4, 4, 0x00ff_ffff);
        assert_eq!(empty.auto_levels(0.0), None);
        let mut full = Canvas::from_pixels(2, 1, vec![BLACK, WHITE]).unwrap();
        assert_eq!(full.auto_levels(0.0), Some((0, 255)));
        assert_eq!(full.pixels, vec![BLACK, WHITE]);
    }

    #[test]
    fn proof_geometry_transforms_seeded_roundtrips() {
        for seed in [5u64, 77, 31337] {
            let base = proof_canvas(7, 5, seed, 0);
            let mut c = base.clone();
            c.flip_horizontal();
            c.flip_horizontal();
            assert_eq!(c.pixels, base.pixels);
            let mut c = base.clone();
            c.flip_vertical();
            c.flip_vertical();
            assert_eq!(c.pixels, base.pixels);
            let mut c = base.clone();
            for _ in 0..4 {
                c.rotate_90_cw();
            }
            assert_eq!((c.width, c.height), (7, 5));
            assert_eq!(c.pixels, base.pixels);
            let mut c = base.clone();
            c.rotate_90_cw();
            c.rotate_90_ccw();
            assert_eq!(c.pixels, base.pixels);
            // Same-size resample / zero rotation / zero skew
            // are identities on opaque pixels.
            assert_eq!(base.scaled(7, 5).pixels, base.pixels);
            assert_eq!(base.rotated(0.0).pixels, base.pixels);
            assert_eq!(base.skewed(true, 0.0).pixels, base.pixels);
            assert_eq!(base.skewed(false, 0.0).pixels, base.pixels);
            // Hostile resample parameters refuse to the
            // empty canvas (proof21).
            assert!(base.rotated(f32::NAN).pixels.is_empty());
            assert!(base.rotated(f32::INFINITY).pixels.is_empty());
            assert!(base.skewed(true, 80.0).pixels.is_empty());
            assert!(base.skewed(false, -179.0).pixels.is_empty());
            let s = base.scaled(0, u32::MAX);
            assert_eq!((s.width, s.height), (0, 0));
        }
    }

    #[test]
    fn proof_selection_transform_hostile_params_refuse_without_mutating() {
        let base = proof_canvas(8, 6, 9, 0);
        let sel = crate::document::Selection {
            x: 1,
            y: 1,
            width: 4,
            height: 3,
        };
        for t in [
            SelectionTransform::Scale(f32::NAN),
            SelectionTransform::Scale(f32::INFINITY),
            SelectionTransform::Scale(0.0),
            SelectionTransform::Scale(-2.0),
            SelectionTransform::Scale(1.0e9),
            SelectionTransform::Rotate(f32::NAN),
            SelectionTransform::Rotate(f32::INFINITY),
            SelectionTransform::SkewHorizontal(80.0),
            SelectionTransform::SkewVertical(-80.0),
            SelectionTransform::SkewHorizontal(f32::NAN),
            SelectionTransform::Move(i32::MAX, 0),
            SelectionTransform::Move(0, i32::MIN),
            SelectionTransform::ScaleTo(crate::document::Selection {
                x: 0,
                y: 0,
                width: 0,
                height: 3,
            }),
            SelectionTransform::ScaleTo(crate::document::Selection {
                x: 6,
                y: 0,
                width: 4,
                height: 3,
            }),
            SelectionTransform::ScaleTo(crate::document::Selection {
                x: -1,
                y: 0,
                width: 4,
                height: 3,
            }),
        ] {
            let mut c = base.clone();
            assert_eq!(c.transform_region(sel, t, 0), None, "{t:?}");
            assert_eq!(c.pixels, base.pixels, "{t:?} mutated on refusal");
        }
        // Selection missing the canvas entirely.
        let mut c = base.clone();
        assert_eq!(
            c.transform_region(
                crate::document::Selection {
                    x: 100,
                    y: 100,
                    width: 4,
                    height: 4
                },
                SelectionTransform::FlipHorizontal,
                0
            ),
            None
        );
        assert_eq!(c.pixels, base.pixels);
    }

    #[test]
    fn proof_brush_and_shape_hostile_geometry_terminates() {
        let mut c = Canvas::new(8, 8, WHITE);
        for v in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 1.0e30, -1.0e30] {
            c.stamp(v, v, v, RED, v);
            c.stroke(v, 0.0, 0.0, v, v, RED, v);
            c.line_shape(v, v, -v, -v, v, RED);
            c.erase_stamp(v, v, v, v);
            c.erase_stroke(v, 0.0, 8.0, v, v);
            let mut seed = 1u64;
            c.spray(v, v, v, RED, u32::MAX, &mut seed);
        }
        // Extreme drag boxes for every shape.
        for filled in [true, false] {
            c.rect_shape(i32::MIN, i32::MIN, i32::MAX, i32::MAX, 2.0, RED, filled);
            c.ellipse_shape(i32::MIN, 0, i32::MAX, 8, 2.0, RED, filled);
            c.triangle_shape(i32::MIN, i32::MIN, i32::MAX, i32::MAX, 2.0, RED, filled);
            c.star_shape(i32::MIN, i32::MIN, i32::MAX, i32::MAX, 2.0, RED, filled);
            c.rounded_rect_shape(0, 0, i32::MAX, i32::MAX, 1.0e30, RED, filled);
            c.gradient_rect(i32::MIN, i32::MIN, i32::MAX, i32::MAX, RED, WHITE, filled);
        }
        c.polygon_shape(&[(1.0e30, -1.0e30), (-1.0e30, 4.0), (4.0, 1.0e30)], RED);
        c.polygon_shape(&[(f32::NAN, 0.0), (1.0, 1.0), (2.0, 0.0)], RED);
        assert_eq!((c.width, c.height, c.pixels.len()), (8, 8, 64));
    }

    #[test]
    fn proof_hsv_roundtrip_and_hostile_inputs() {
        let mut state = 0xfeed_face_1234_5678u64;
        for _ in 0..2000 {
            let v = proof_rng(&mut state) as u32;
            let (r, g, b) = ((v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff);
            let (h, s, val) = rgb_to_hsv(r, g, b);
            assert!((0.0..360.0).contains(&h) || h == 0.0, "hue {h}");
            assert!((0.0..=1.0).contains(&s) && (0.0..=1.0).contains(&val));
            let back = hsv_to_argb(h, s, val);
            for (shift, want) in [(16u32, r), (8, g), (0, b)] {
                let got = ((back >> shift) & 0xff) as i32;
                assert!((got - want as i32).abs() <= 1, "{r},{g},{b} -> {back:08x}");
            }
            assert_eq!(hsv_to_argb(h + 360.0, s, val), back);
            assert_eq!(hsv_to_argb(h - 720.0, s, val), back);
        }
        // Hostile HSV refuses (proof21).
        assert_eq!(hsv_to_argb(f32::NAN, f32::NAN, f32::NAN), 0);
        assert_eq!(hsv_to_argb(f32::INFINITY, 9.0, 9.0), 0);
        let (h, s, v) = rgb_to_hsv(u32::MAX, u32::MAX, u32::MAX);
        assert!(h.is_nan() && s.is_nan() && v.is_nan());
        assert_eq!(harmonies(0x0012_3456), [0; 5]);
    }

    #[test]
    fn proof_per_pixel_adjustments_hostile_params() {
        let base = proof_canvas(6, 4, 21, 1);
        // Non-finite parameters refuse without mutating.
        for f in [
            (|c: &mut Canvas| c.adjust_brightness_contrast(f32::NAN, 1.0)) as fn(&mut Canvas),
            |c| c.adjust_brightness_contrast(0.0, f32::INFINITY),
            |c| c.adjust_saturation(f32::NAN),
            |c| c.adjust_levels(f32::NAN, 1.0),
            |c| c.adjust_levels(0.0, f32::INFINITY),
            |c| c.adjust_gamma(f32::NAN),
            |c| c.adjust_gamma(f32::INFINITY),
        ] {
            let mut c = base.clone();
            f(&mut c);
            assert_eq!(c.pixels, base.pixels);
        }
        // Extreme finite parameters refuse unmutated
        // (proof21).
        for hostile in [
            (|c: &mut Canvas| c.adjust_brightness_contrast(9.0, 99.0)) as fn(&mut Canvas),
            |c| c.adjust_saturation(1.0e9),
            |c| c.adjust_gamma(1.0e9),
            |c| c.posterize(0),
            |c| c.threshold(u32::MAX),
        ] {
            let mut a = base.clone();
            hostile(&mut a);
            assert_eq!(a.pixels, base.pixels);
        }
        // Invert is an involution on visible pixels; fully
        // transparent pixels canonicalise to transparent
        // black on the first pass (proof round 5), so the
        // round trip lands on the canonicalised base.
        // Grayscale is idempotent.
        let mut c = base.clone();
        c.invert();
        c.invert();
        let canonical: Vec<u32> = base
            .pixels
            .iter()
            .map(|&px| if px >> 24 == 0 { 0 } else { px })
            .collect();
        assert_eq!(c.pixels, canonical);
        let mut c = base.clone();
        c.grayscale();
        let once = c.pixels.clone();
        c.grayscale();
        assert_eq!(c.pixels, once);
    }

    #[test]
    fn proof_blend_over_alpha_buildup_and_history_depths() {
        // Repeatedly stamping the same semi-transparent colour
        // builds alpha monotonically toward opaque and never
        // overshoots the colour.
        let mut px = 0u32;
        let mut last_alpha = 0;
        for _ in 0..40 {
            px = blend_over(px, 0x2040_80c0);
            assert!(px >> 24 >= last_alpha);
            last_alpha = px >> 24;
        }
        // 8-bit alpha asymptotes just below opaque; the
        // colour converges exactly.
        assert!((250..=254).contains(&(px >> 24)), "{px:08x}");
        assert_eq!(px & 0x00ff_ffff, 0x0040_80c0);
        // History depths are observable and capped both ways.
        let mut h = History::new(usize::MAX / 2);
        let c = Canvas::new(1, 1, RED);
        for _ in 0..300 {
            h.push(&c);
        }
        assert_eq!(h.undo_depth(), 256);
        let mut cur = c.clone();
        while h.undo(&mut cur) {}
        assert_eq!(h.redo_depth(), 256);
        assert_eq!(h.undo_depth(), 0);
    }
}
