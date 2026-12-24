//! Studio tools for Crabby Paint (Leap-4): the drawing aids a
//! mainstream paint app is expected to have that the earlier
//! leaps had not reached, as pure functions over a [`Canvas`]
//! so they are unit-testable without a window:
//!
//! - **Symmetry painting**: vertical / horizontal / quad mirror
//!   and radial (kaleidoscope) copies of a stamp or stroke about
//!   an axis point.
//! - **Arrow and Bézier shapes**: a shaft with a filled
//!   arrowhead at either/both ends, and quadratic/cubic Bézier
//!   curve strokes (the curve tool classic Paint has).
//! - **Clone stamp and smudge**: copy pixels from a source point
//!   with a soft round brush, and drag colour along a path.
//! - **Trim and border**: autocrop to the content bounds
//!   (transparent or a chosen background colour, with padding)
//!   and add a solid border on any side.
//! - **Snap and export sizing**: snap a point to a grid and/or
//!   guide lines, and compute/apply export-preset dimensions
//!   (percent scale, max dimension, exact, fit-within) without
//!   distorting aspect where the preset promises not to.
//!
//! Honest limits: symmetry/clone/smudge/arrow/Bézier are library
//! + agent-API tools in this leap, not yet GUI toolbar tools;
//! clone is a single fixed-offset stamp (no aligned-source
//! stroke tracking in the GUI sense — callers pass each stamp's
//! source/destination), smudge carries one picked-up colour
//! (no per-pixel brush reservoir), and export presets size the
//! flattened canvas (they do not change the document).
//!
//! Hostile-input safety: non-finite coordinates/parameters are
//! rejected or clamped, point/guide lists are capped before
//! scanning, radii/widths/sectors/padding are clamped, all
//! dimension arithmetic is checked against
//! [`MAX_CANVAS_DIM`], and every canvas-mutating entry point
//! first verifies the canvas invariant (public fields can
//! present dimensions that disagree with the pixel buffer).

use crate::canvas::{blend_over, Canvas, MAX_CANVAS_DIM};
use crate::document::Selection;

/// Most points one symmetric/smudge stroke will process.
pub const MAX_STUDIO_POINTS: usize = 100_000;
/// Most stamps one smudge stroke lays.
pub const MAX_SMUDGE_STAMPS: usize = 262_144;
/// Stamp-area budget for one smudge stroke.
pub const MAX_SMUDGE_WORK: u64 = 268_435_456;
/// Most guide lines scanned per axis in [`snap_point`].
pub const MAX_GUIDES: usize = 4_096;
/// Radial symmetry sector bounds.
pub const MIN_RADIAL_SECTORS: u8 = 2;
pub const MAX_RADIAL_SECTORS: u8 = 16;
/// Largest brush radius the studio stamps will use.
pub const MAX_STUDIO_RADIUS: f32 = 256.0;
/// Largest padding [`trim`] will keep around the content.
pub const MAX_TRIM_PADDING: u32 = 4_096;
/// Largest Bézier subdivision a curve stroke will lay.
pub const MAX_BEZIER_SEGMENTS: u32 = 512;

/// The canvas invariant every mutating studio tool relies on.
fn consistent(canvas: &Canvas) -> bool {
    canvas.width >= 1
        && canvas.height >= 1
        && canvas.width <= MAX_CANVAS_DIM
        && canvas.height <= MAX_CANVAS_DIM
        && canvas.pixels.len() as u64 == canvas.width as u64 * canvas.height as u64
}

fn finite2(x: f32, y: f32) -> bool {
    x.is_finite() && y.is_finite()
}

// ----------------------------------------------------------------
// Symmetry painting
// ----------------------------------------------------------------

/// How a stamp/stroke is mirrored about an axis point.
/// `Vertical` mirrors across the vertical line through the axis
/// (left-right copies), `Horizontal` across the horizontal line,
/// `Quad` does both (four copies), and `Radial(n)` rotates the
/// copy around the axis in `n` sectors (kaleidoscope).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymmetryMode {
    Off,
    Vertical,
    Horizontal,
    Quad,
    Radial(u8),
}

impl SymmetryMode {
    /// True for `Radial(n)` with `n` in
    /// `MIN_RADIAL_SECTORS..=MAX_RADIAL_SECTORS`, and for
    /// every other mode. Consumers refuse an invalid mode
    /// instead of applying the sanitised sector count
    /// (proof21).
    pub(crate) fn is_valid(self) -> bool {
        match self {
            SymmetryMode::Radial(n) => (MIN_RADIAL_SECTORS..=MAX_RADIAL_SECTORS).contains(&n),
            _ => true,
        }
    }

    /// Sector count clamped into the supported range; other
    /// modes pass through unchanged. Explicit sanitising
    /// for callers who want it; consumers refuse instead.
    pub fn sanitized(self) -> Self {
        match self {
            SymmetryMode::Radial(n) => {
                SymmetryMode::Radial(n.clamp(MIN_RADIAL_SECTORS, MAX_RADIAL_SECTORS))
            }
            other => other,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SymmetryMode::Off => "Off",
            SymmetryMode::Vertical => "Vertical",
            SymmetryMode::Horizontal => "Horizontal",
            SymmetryMode::Quad => "Quad",
            SymmetryMode::Radial(_) => "Radial",
        }
    }

    /// Next mode in the toolbar cycle (radial keeps its sector
    /// count, defaulting to 6 when entered from `Quad`).
    pub fn next(self) -> Self {
        match self {
            SymmetryMode::Off => SymmetryMode::Vertical,
            SymmetryMode::Vertical => SymmetryMode::Horizontal,
            SymmetryMode::Horizontal => SymmetryMode::Quad,
            SymmetryMode::Quad => SymmetryMode::Radial(6),
            SymmetryMode::Radial(_) => SymmetryMode::Off,
        }
    }

    /// Number of copies one input point produces (before
    /// de-duplication of points lying on an axis).
    pub fn copies(self) -> usize {
        if !self.is_valid() {
            return 0;
        }
        match self {
            SymmetryMode::Off => 1,
            SymmetryMode::Vertical | SymmetryMode::Horizontal => 2,
            SymmetryMode::Quad => 4,
            SymmetryMode::Radial(n) => n as usize,
        }
    }
}

/// Copies without de-duplication, in a stable transform
/// order (stroke pairing relies on index correspondence).
fn symmetry_points_raw(
    mode: SymmetryMode,
    axis_x: f32,
    axis_y: f32,
    x: f32,
    y: f32,
) -> Vec<(f32, f32)> {
    let (dx, dy) = (x - axis_x, y - axis_y);
    match mode {
        SymmetryMode::Off => vec![(x, y)],
        SymmetryMode::Vertical => vec![(x, y), (axis_x - dx, y)],
        SymmetryMode::Horizontal => vec![(x, y), (x, axis_y - dy)],
        SymmetryMode::Quad => vec![
            (x, y),
            (axis_x - dx, y),
            (x, axis_y - dy),
            (axis_x - dx, axis_y - dy),
        ],
        SymmetryMode::Radial(n) => (0..n)
            .map(|i| {
                let a = i as f32 / n as f32 * std::f32::consts::TAU;
                let (s, c) = a.sin_cos();
                (axis_x + dx * c - dy * s, axis_y + dx * s + dy * c)
            })
            .collect(),
    }
}

/// All symmetric copies of `(x, y)` about the axis point
/// `(axis_x, axis_y)`, de-duplicated (a point on the mirror
/// line, or at the radial centre, yields one copy, so alpha
/// does not pile up there). Non-finite input or an invalid
/// radial sector count yields no points (proof21).
pub fn symmetry_points(
    mode: SymmetryMode,
    axis_x: f32,
    axis_y: f32,
    x: f32,
    y: f32,
) -> Vec<(f32, f32)> {
    if !mode.is_valid() || !finite2(axis_x, axis_y) || !finite2(x, y) {
        return Vec::new();
    }
    let raw = symmetry_points_raw(mode, axis_x, axis_y, x, y);
    let mut out: Vec<(f32, f32)> = Vec::with_capacity(raw.len());
    for p in raw {
        if !out
            .iter()
            .any(|q| (q.0 - p.0).abs() < 0.01 && (q.1 - p.1).abs() < 0.01)
        {
            out.push(p);
        }
    }
    out
}

/// Stamp the brush at every symmetric copy of `(x, y)`.
/// Returns the number of stamps laid.
pub fn stamp_symmetric(
    canvas: &mut Canvas,
    mode: SymmetryMode,
    axis_x: f32,
    axis_y: f32,
    x: f32,
    y: f32,
    radius: f32,
    color: u32,
    hardness: f32,
) -> usize {
    if !consistent(canvas)
        || !mode.is_valid()
        || !(0.5..=MAX_STUDIO_RADIUS).contains(&radius)
        || !(0.0..=1.0).contains(&hardness)
    {
        return 0;
    }
    let pts = symmetry_points(mode, axis_x, axis_y, x, y);
    for (px, py) in &pts {
        canvas.stamp(*px, *py, radius, color, hardness);
    }
    pts.len()
}

/// Stroke a polyline with every symmetric copy drawn. Each
/// segment's endpoints are transformed together, so radial
/// copies are true rotations of the stroke, not dot trails.
/// Returns the number of segments drawn (input segments times
/// copies, after axis de-duplication per segment). An invalid
/// mode/radius/hardness, a point list past
/// [`MAX_STUDIO_POINTS`], or any non-finite point refuses
/// whole and unmutated (proof21).
pub fn stroke_symmetric(
    canvas: &mut Canvas,
    mode: SymmetryMode,
    axis_x: f32,
    axis_y: f32,
    points: &[(f32, f32)],
    radius: f32,
    color: u32,
    hardness: f32,
) -> usize {
    if !consistent(canvas)
        || !mode.is_valid()
        || !(0.5..=MAX_STUDIO_RADIUS).contains(&radius)
        || !(0.0..=1.0).contains(&hardness)
        || !finite2(axis_x, axis_y)
        || points.len() > MAX_STUDIO_POINTS
        || points.iter().any(|&(x, y)| !finite2(x, y))
    {
        return 0;
    }
    let pts = points;
    // Work budget (proof round 7): segments x symmetry
    // copies x steps x stamp area was uncharged (smudge
    // already budgets this product). Refuse the whole
    // stroke past the cap rather than drawing a prefix.
    {
        let copies = symmetry_points_raw(mode, axis_x, axis_y, 0.0, 0.0).len() as u64;
        let stamp_area = ((2.0 * radius + 1.0) * (2.0 * radius + 1.0)) as u64;
        let mut work: u64 = 0;
        for pair in pts.windows(2) {
            let (a, b) = (pair[0], pair[1]);
            if !finite2(a.0, a.1) || !finite2(b.0, b.1) {
                continue;
            }
            let len = (b.0 - a.0).hypot(b.1 - a.1) as u64;
            let steps = (len / radius.max(1.0) as u64).max(1);
            work = work.saturating_add(steps.saturating_mul(copies).saturating_mul(stamp_area));
            if work > MAX_SMUDGE_WORK {
                return 0;
            }
        }
        if pts.len() == 1 && copies.saturating_mul(stamp_area) > MAX_SMUDGE_WORK {
            return 0;
        }
    }
    if pts.len() == 1 {
        return stamp_symmetric(
            canvas, mode, axis_x, axis_y, pts[0].0, pts[0].1, radius, color, hardness,
        );
    }
    let mut drawn = 0usize;
    for pair in pts.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        if !finite2(a.0, a.1) || !finite2(b.0, b.1) {
            continue;
        }
        let starts = symmetry_points_raw(mode, axis_x, axis_y, a.0, a.1);
        let ends = symmetry_points_raw(mode, axis_x, axis_y, b.0, b.1);
        // Pair by transform index; skip a copy whose segment
        // duplicates one already drawn for this input segment
        // (segment lying on a mirror axis), so alpha does not
        // pile up there.
        let mut done: Vec<((f32, f32), (f32, f32))> = Vec::with_capacity(starts.len());
        for (s, e) in starts.iter().zip(ends.iter()) {
            let seg = (*s, *e);
            let dup = done.iter().any(|d| {
                (d.0 .0 - seg.0 .0).abs() < 0.01
                    && (d.0 .1 - seg.0 .1).abs() < 0.01
                    && (d.1 .0 - seg.1 .0).abs() < 0.01
                    && (d.1 .1 - seg.1 .1).abs() < 0.01
            });
            if dup {
                continue;
            }
            done.push(seg);
            canvas.stroke(s.0, s.1, e.0, e.1, radius, color, hardness);
            drawn += 1;
        }
    }
    drawn
}

// ----------------------------------------------------------------
// Arrow and Bézier shapes
// ----------------------------------------------------------------

/// Which ends of an arrow carry a head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArrowHeads {
    End,
    Start,
    Both,
}

/// Filled arrowhead triangle for a tip at `(tip_x, tip_y)`
/// pointing away from `(from_x, from_y)`: `[tip, base_left,
/// base_right]`. `head_len` is tip-to-base distance along the
/// shaft, `head_half_width` the half-width of the base.
/// Returns `None` for a degenerate/non-finite direction,
/// `head_len` outside `1..=1024` or longer than the shaft,
/// or `head_half_width` outside `0.5..=512` (proof21).
pub fn arrow_head_points(
    from_x: f32,
    from_y: f32,
    tip_x: f32,
    tip_y: f32,
    head_len: f32,
    head_half_width: f32,
) -> Option<[(f32, f32); 3]> {
    if !finite2(from_x, from_y) || !finite2(tip_x, tip_y) {
        return None;
    }
    let (dx, dy) = (tip_x - from_x, tip_y - from_y);
    let len = (dx * dx + dy * dy).sqrt();
    if !len.is_finite() || len < 0.5 {
        return None;
    }
    if !(1.0..=1024.0).contains(&head_len)
        || head_len > len
        || !(0.5..=512.0).contains(&head_half_width)
    {
        return None;
    }
    let half = head_half_width;
    let (ux, uy) = (dx / len, dy / len);
    let (bx, by) = (tip_x - ux * head_len, tip_y - uy * head_len);
    let (px, py) = (-uy, ux);
    Some([
        (tip_x, tip_y),
        (bx + px * half, by + py * half),
        (bx - px * half, by - py * half),
    ])
}

/// Draw an arrow from `(ax, ay)` to `(bx, by)`: a shaft of
/// `width` (0.5..=256) plus filled head(s) of the given
/// length/half-width (see [`arrow_head_points`]). Returns
/// false (drawing nothing) for a degenerate arrow or any
/// out-of-range parameter (proof21: no defaulted heads).
#[allow(clippy::too_many_arguments)]
pub fn arrow_shape(
    canvas: &mut Canvas,
    ax: f32,
    ay: f32,
    bx: f32,
    by: f32,
    width: f32,
    head_len: f32,
    head_half_width: f32,
    heads: ArrowHeads,
    color: u32,
) -> bool {
    if !consistent(canvas)
        || !finite2(ax, ay)
        || !finite2(bx, by)
        || !(0.5..=256.0).contains(&width)
    {
        return false;
    }
    let end_head = arrow_head_points(ax, ay, bx, by, head_len, head_half_width);
    let start_head = arrow_head_points(bx, by, ax, ay, head_len, head_half_width);
    // The requested head(s) must be drawable; a head that
    // only fits by clamping refuses the whole arrow.
    let heads_ok = match heads {
        ArrowHeads::End => end_head.is_some(),
        ArrowHeads::Start => start_head.is_some(),
        ArrowHeads::Both => end_head.is_some() && start_head.is_some(),
    };
    if !heads_ok {
        return false;
    }
    canvas.line_shape(ax, ay, bx, by, width, color);
    if matches!(heads, ArrowHeads::End | ArrowHeads::Both) {
        if let Some(tri) = end_head {
            canvas.polygon_shape(&tri, color);
        }
    }
    if matches!(heads, ArrowHeads::Start | ArrowHeads::Both) {
        if let Some(tri) = start_head {
            canvas.polygon_shape(&tri, color);
        }
    }
    true
}

fn bezier_segments_auto(control_len: f32, requested: u32) -> u32 {
    if requested > 0 {
        return requested;
    }
    // Roughly one segment per 4px of control-polygon length.
    ((control_len / 4.0).ceil() as u32).clamp(8, MAX_BEZIER_SEGMENTS)
}

/// Sampled points of a quadratic Bézier (`p0`, control `c`,
/// `p1`), endpoints included. `segments` 0 = auto from length;
/// past [`MAX_BEZIER_SEGMENTS`] refuses (proof21).
/// Non-finite input yields no points.
pub fn quadratic_bezier_points(
    p0: (f32, f32),
    c: (f32, f32),
    p1: (f32, f32),
    segments: u32,
) -> Vec<(f32, f32)> {
    if !finite2(p0.0, p0.1)
        || !finite2(c.0, c.1)
        || !finite2(p1.0, p1.1)
        || segments > MAX_BEZIER_SEGMENTS
    {
        return Vec::new();
    }
    let approx = ((c.0 - p0.0).hypot(c.1 - p0.1) + (p1.0 - c.0).hypot(p1.1 - c.1)).min(1e7);
    let n = bezier_segments_auto(approx, segments);
    (0..=n)
        .map(|i| {
            let t = i as f32 / n as f32;
            let u = 1.0 - t;
            (
                u * u * p0.0 + 2.0 * u * t * c.0 + t * t * p1.0,
                u * u * p0.1 + 2.0 * u * t * c.1 + t * t * p1.1,
            )
        })
        .collect()
}

/// Sampled points of a cubic Bézier (`p0`, controls `c0`/`c1`,
/// `p1`), endpoints included. Same segment rules as
/// [`quadratic_bezier_points`].
pub fn cubic_bezier_points(
    p0: (f32, f32),
    c0: (f32, f32),
    c1: (f32, f32),
    p1: (f32, f32),
    segments: u32,
) -> Vec<(f32, f32)> {
    if !finite2(p0.0, p0.1)
        || !finite2(c0.0, c0.1)
        || !finite2(c1.0, c1.1)
        || !finite2(p1.0, p1.1)
        || segments > MAX_BEZIER_SEGMENTS
    {
        return Vec::new();
    }
    let approx = ((c0.0 - p0.0).hypot(c0.1 - p0.1)
        + (c1.0 - c0.0).hypot(c1.1 - c0.1)
        + (p1.0 - c1.0).hypot(p1.1 - c1.1))
    .min(1e7);
    let n = bezier_segments_auto(approx, segments);
    (0..=n)
        .map(|i| {
            let t = i as f32 / n as f32;
            let u = 1.0 - t;
            (
                u * u * u * p0.0
                    + 3.0 * u * u * t * c0.0
                    + 3.0 * u * t * t * c1.0
                    + t * t * t * p1.0,
                u * u * u * p0.1
                    + 3.0 * u * u * t * c0.1
                    + 3.0 * u * t * t * c1.1
                    + t * t * t * p1.1,
            )
        })
        .collect()
}

fn stroke_polyline(canvas: &mut Canvas, pts: &[(f32, f32)], width: f32, color: u32) -> usize {
    if !(0.5..=256.0).contains(&width) {
        return 0;
    }
    let mut drawn = 0usize;
    for pair in pts.windows(2) {
        canvas.line_shape(pair[0].0, pair[0].1, pair[1].0, pair[1].1, width, color);
        drawn += 1;
    }
    drawn
}

/// Stroke a quadratic Bézier curve. Returns segments drawn.
pub fn draw_quadratic_bezier(
    canvas: &mut Canvas,
    p0: (f32, f32),
    c: (f32, f32),
    p1: (f32, f32),
    width: f32,
    color: u32,
    segments: u32,
) -> usize {
    if !consistent(canvas) {
        return 0;
    }
    let pts = quadratic_bezier_points(p0, c, p1, segments);
    stroke_polyline(canvas, &pts, width, color)
}

/// Stroke a cubic Bézier curve. Returns segments drawn.
pub fn draw_cubic_bezier(
    canvas: &mut Canvas,
    p0: (f32, f32),
    c0: (f32, f32),
    c1: (f32, f32),
    p1: (f32, f32),
    width: f32,
    color: u32,
    segments: u32,
) -> usize {
    if !consistent(canvas) {
        return 0;
    }
    let pts = cubic_bezier_points(p0, c0, c1, p1, segments);
    stroke_polyline(canvas, &pts, width, color)
}

// ----------------------------------------------------------------
// Clone stamp and smudge
// ----------------------------------------------------------------

/// Soft round falloff weight at distance `dist` from a stamp
/// centre: 1 inside the hard core, easing to 0 at the rim.
fn falloff(dist: f32, radius: f32, hardness: f32) -> f32 {
    if dist > radius {
        return 0.0;
    }
    let inner = radius * hardness.min(0.99);
    if dist <= inner {
        1.0
    } else {
        1.0 - (dist - inner) / (radius - inner).max(f32::EPSILON)
    }
}

fn scale_alpha(color: u32, factor: f32) -> u32 {
    let a = ((color >> 24) & 0xff) as f32;
    let a = (a * factor).round() as u32;
    if a == 0 {
        return 0;
    }
    (a << 24) | (color & 0x00ff_ffff)
}

/// Clone-stamp: copy the disc around `(src_x, src_y)` onto
/// `(dst_x, dst_y)` with a soft round brush, blended at
/// `opacity` (0..=1). The source is snapshotted before any
/// pixel is written, so overlapping source/destination discs
/// copy the original art instead of smearing feedback.
/// Source pixels outside the canvas paint nothing (the
/// destination keeps its old colour there). Returns pixels
/// whose value actually changed.
#[allow(clippy::too_many_arguments)]
pub fn clone_stamp(
    canvas: &mut Canvas,
    src_x: f32,
    src_y: f32,
    dst_x: f32,
    dst_y: f32,
    radius: f32,
    opacity: f32,
    hardness: f32,
) -> usize {
    if !consistent(canvas)
        || !finite2(src_x, src_y)
        || !finite2(dst_x, dst_y)
        || !(0.5..=MAX_STUDIO_RADIUS).contains(&radius)
        || !(0.0..=1.0).contains(&opacity)
        || !(0.0..=1.0).contains(&hardness)
    {
        return 0;
    }
    if opacity <= 0.0 {
        return 0;
    }
    let source = canvas.pixels.clone();
    let (w, h) = (canvas.width as i32, canvas.height as i32);
    let x0 = ((dst_x - radius - 1.0).floor() as i32).max(0);
    let x1 = ((dst_x + radius + 1.0).ceil() as i32).min(w - 1);
    let y0 = ((dst_y - radius - 1.0).floor() as i32).max(0);
    let y1 = ((dst_y + radius + 1.0).ceil() as i32).min(h - 1);
    let mut changed = 0usize;
    for y in y0..=y1 {
        for x in x0..=x1 {
            let dx = x as f32 + 0.5 - dst_x;
            let dy = y as f32 + 0.5 - dst_y;
            let weight = falloff((dx * dx + dy * dy).sqrt(), radius, hardness) * opacity;
            if weight <= 0.0 {
                continue;
            }
            let sx = (src_x + dx).floor() as i32;
            let sy = (src_y + dy).floor() as i32;
            if sx < 0 || sy < 0 || sx >= w || sy >= h {
                continue;
            }
            let src = source[(sy * w + sx) as usize];
            let i = (y * w + x) as usize;
            let blended = blend_over(canvas.pixels[i], scale_alpha(src, weight));
            if blended != canvas.pixels[i] {
                canvas.pixels[i] = blended;
                changed += 1;
            }
        }
    }
    changed
}

/// Smudge: drag colour along a polyline. The brush picks up
/// the colour under its centre and lays it down at `strength`
/// (0..=1) as it moves, continuously re-mixing the carried
/// colour with what it passes over — the classic finger-smudge
/// behaviour, with one carried colour rather than a per-pixel
/// reservoir. Returns stamps laid. Invalid parameters, an
/// over-cap point list, or any non-finite point refuses
/// whole and unmutated (proof21).
/// Premultiplied colour lerp: straight interpolation
/// lets a transparent pixel's stored RGB tint the mix.
fn lerp_premultiplied(a: u32, b: u32, t: f32) -> u32 {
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

pub fn smudge_stroke(
    canvas: &mut Canvas,
    points: &[(f32, f32)],
    radius: f32,
    strength: f32,
    hardness: f32,
) -> usize {
    if !consistent(canvas)
        || !(0.5..=MAX_STUDIO_RADIUS).contains(&radius)
        || !(0.0..=1.0).contains(&strength)
        || !(0.0..=1.0).contains(&hardness)
        || points.len() > MAX_STUDIO_POINTS
        || points.iter().any(|&(x, y)| !finite2(x, y))
    {
        return 0;
    }
    // Run on a probe: a stroke that exceeds a cap
    // refuses whole and unmutated instead of painting
    // a prefix and reporting its stamp count (proof 11).
    let mut probe = canvas.clone();
    let (stamps, completed) = smudge_stroke_inner(&mut probe, points, radius, strength, hardness);
    if completed {
        *canvas = probe;
        stamps
    } else {
        0
    }
}

fn smudge_stroke_inner(
    canvas: &mut Canvas,
    points: &[(f32, f32)],
    radius: f32,
    strength: f32,
    hardness: f32,
) -> (usize, bool) {
    if strength <= 0.0 {
        return (0, true);
    }
    let pts = points;
    let mut carry: Option<u32> = None;
    let mut prev: Option<(f32, f32)> = None;
    let mut stamps = 0usize;
    // Total budget: points x steps-per-segment x stamp area
    // is a product; each factor alone was capped, the
    // product was not.
    let stamp_cost = ((2.0 * radius + 1.0) * (2.0 * radius + 1.0)) as u64;
    let mut work = 0u64;
    // Interpolation steps are charged even when fully
    // off-canvas: an alternating far-off-canvas zigzag
    // ran millions of uncharged steps (proof round 11).
    const MAX_SMUDGE_STEPS: u64 = 4_194_304;
    let mut steps_total = 0u64;
    for &(x, y) in pts {
        if !finite2(x, y) {
            carry = None;
            prev = None;
            continue;
        }
        // Interpolate between samples so fast motion smudges
        // a continuous trail, at half-radius steps.
        let steps = match prev {
            Some((px, py)) => {
                let needed = (((x - px).hypot(y - py)) / (radius * 0.5).max(1.0)).ceil();
                // Past the per-segment cap the stamps would
                // be sparse gaps reported as a continuous
                // smudge: refuse whole (proof21).
                if needed > 4096.0 {
                    return (0, false);
                }
                (needed as u32).max(1)
            }
            None => 1,
        };
        steps_total += steps as u64;
        if steps_total > MAX_SMUDGE_STEPS {
            return (0, false);
        }
        for i in 1..=steps {
            let t = i as f32 / steps as f32;
            let (sx, sy) = match prev {
                Some((px, py)) => (px + (x - px) * t, py + (y - py) * t),
                None => (x, y),
            };
            // Canonicalise alpha-0: invisible stored RGB
            // must not be picked up into the carry.
            let under = canvas.get(sx.floor() as i32, sy.floor() as i32).map(|c| {
                if c >> 24 == 0 {
                    0
                } else {
                    c
                }
            });
            match (carry, under) {
                (None, Some(c)) => carry = Some(c),
                (Some(carried), Some(c)) => {
                    // Lay the carried colour down, then mix
                    // what is now underneath back into it.
                    if stamps >= MAX_SMUDGE_STAMPS || work + stamp_cost > MAX_SMUDGE_WORK {
                        return (0, false);
                    }
                    work += stamp_cost;
                    canvas.stamp(sx, sy, radius, scale_alpha(carried, strength), hardness);
                    stamps += 1;
                    let now = canvas
                        .get(sx.floor() as i32, sy.floor() as i32)
                        .map(|c| if c >> 24 == 0 { 0 } else { c })
                        .unwrap_or(c);
                    carry = Some(lerp_premultiplied(carried, now, 0.5));
                }
                (Some(_), None) => {}
                (None, None) => {}
            }
        }
        prev = Some((x, y));
    }
    (stamps, true)
}

// ----------------------------------------------------------------
// Trim and border
// ----------------------------------------------------------------

/// What counts as empty margin for [`content_bounds`]/[`trim`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrimMode {
    /// Pixels with alpha 0 are empty.
    Transparent,
    /// Pixels within `tolerance` (per channel, alpha included)
    /// of `color` are empty.
    Color { color: u32, tolerance: u8 },
}

fn is_empty_pixel(px: u32, mode: TrimMode) -> bool {
    // Alpha-0 stored RGB is invisible on both sides:
    // transparent-red margins are empty when the empty
    // colour is transparent (proof round 11).
    let canon = |c: u32| if c >> 24 == 0 { 0 } else { c };
    let px = canon(px);
    match mode {
        TrimMode::Transparent => (px >> 24) & 0xff == 0,
        TrimMode::Color { color, tolerance } => [24u32, 16, 8, 0].iter().all(|shift| {
            let color = canon(color);
            let a = ((px >> shift) & 0xff) as i32;
            let b = ((color >> shift) & 0xff) as i32;
            (a - b).abs() <= tolerance as i32
        }),
    }
}

/// Bounding box of the non-empty content, as a [`Selection`]
/// (`x`,`y` = top-left, `width`,`height` = size). `None` when the whole
/// canvas is empty (or inconsistent).
pub fn content_bounds(canvas: &Canvas, mode: TrimMode) -> Option<Selection> {
    if !consistent(canvas) {
        return None;
    }
    let (w, h) = (canvas.width as i32, canvas.height as i32);
    let (mut min_x, mut min_y) = (w, h);
    let (mut max_x, mut max_y) = (-1i32, -1i32);
    for y in 0..h {
        for x in 0..w {
            if !is_empty_pixel(canvas.pixels[(y * w + x) as usize], mode) {
                min_x = min_x.min(x);
                min_y = min_y.min(y);
                max_x = max_x.max(x);
                max_y = max_y.max(y);
            }
        }
    }
    if max_x < 0 {
        return None;
    }
    Some(Selection {
        x: min_x,
        y: min_y,
        width: (max_x - min_x + 1) as u32,
        height: (max_y - min_y + 1) as u32,
    })
}

/// Autocrop the canvas to its content bounds, keeping up to
/// `padding` pixels of margin on each side (clamped to the
/// canvas; past [`MAX_TRIM_PADDING`] refuses, proof21).
/// Returns true when the
/// canvas changed size. An all-empty canvas is left untouched
/// (trimming it to nothing would destroy the document size),
/// as is a canvas whose content already fills it.
pub fn trim(canvas: &mut Canvas, mode: TrimMode, padding: u32) -> bool {
    if padding > MAX_TRIM_PADDING {
        return false;
    }
    let Some(bounds) = content_bounds(canvas, mode) else {
        return false;
    };
    let pad = padding as i32;
    let x0 = (bounds.x - pad).max(0);
    let y0 = (bounds.y - pad).max(0);
    let x1 = (bounds.x + bounds.width as i32 - 1 + pad).min(canvas.width as i32 - 1);
    let y1 = (bounds.y + bounds.height as i32 - 1 + pad).min(canvas.height as i32 - 1);
    if x0 == 0 && y0 == 0 && x1 == canvas.width as i32 - 1 && y1 == canvas.height as i32 - 1 {
        return false;
    }
    let (nw, nh) = ((x1 - x0 + 1) as u32, (y1 - y0 + 1) as u32);
    let mut out = Canvas::new(nw, nh, 0);
    for y in 0..nh as i32 {
        for x in 0..nw as i32 {
            out.pixels[(y * nw as i32 + x) as usize] =
                canvas.pixels[((y + y0) * canvas.width as i32 + (x + x0)) as usize];
        }
    }
    *canvas = out;
    true
}

/// Add a solid border of the given widths (top, right, bottom,
/// left) around the canvas. Returns false, changing nothing,
/// when all widths are zero or the result would exceed
/// [`MAX_CANVAS_DIM`] on either axis (checked arithmetic — a
/// hostile width cannot wrap the dimension).
pub fn add_border(
    canvas: &mut Canvas,
    top: u32,
    right: u32,
    bottom: u32,
    left: u32,
    color: u32,
) -> bool {
    if !consistent(canvas) || (top == 0 && right == 0 && bottom == 0 && left == 0) {
        return false;
    }
    let nw = canvas
        .width
        .checked_add(left)
        .and_then(|w| w.checked_add(right));
    let nh = canvas
        .height
        .checked_add(top)
        .and_then(|h| h.checked_add(bottom));
    let (Some(nw), Some(nh)) = (nw, nh) else {
        return false;
    };
    if nw > MAX_CANVAS_DIM || nh > MAX_CANVAS_DIM {
        return false;
    }
    let color = if color >> 24 == 0 { 0 } else { color };
    let mut out = Canvas::new(nw, nh, color);
    for y in 0..canvas.height as i32 {
        for x in 0..canvas.width as i32 {
            out.pixels[((y + top as i32) * nw as i32 + (x + left as i32)) as usize] =
                canvas.pixels[(y * canvas.width as i32 + x) as usize];
        }
    }
    *canvas = out;
    true
}

// ----------------------------------------------------------------
// Snap and export sizing
// ----------------------------------------------------------------

/// Result of [`snap_point`]: the (possibly adjusted) point and
/// whether each axis actually snapped.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SnapResult {
    pub x: f32,
    pub y: f32,
    pub snapped_x: bool,
    pub snapped_y: bool,
}

fn snap_axis(value: f32, grid: Option<f32>, guides: &[f32], threshold: f32) -> (f32, bool) {
    // Guides win over the grid: an explicit guide is a stronger
    // signal than the background grid.
    let mut best: Option<(f32, f32)> = None; // (distance, guide)
    for &g in guides {
        let d = (g - value).abs();
        if d <= threshold && best.map(|(bd, _)| d < bd).unwrap_or(true) {
            best = Some((d, g));
        }
    }
    if let Some((_, g)) = best {
        return (g, true);
    }
    if let Some(spacing) = grid {
        let snapped = (value / spacing).round() * spacing;
        if (snapped - value).abs() <= threshold {
            return (snapped, true);
        }
    }
    (value, false)
}

/// Snap `(x, y)` to guide lines and/or a square grid.
/// `threshold` is the maximum snap distance in pixels
/// (0..=256; 0 disables snapping unless exactly on a
/// guide/grid line), grid spacing at least 1, at most
/// [`MAX_GUIDES`] finite guides per axis. Anything else
/// reads as the NaN refusal result (proof21) instead of
/// clamping/truncating/skipping into a different snap.
pub fn snap_point(
    x: f32,
    y: f32,
    grid_spacing: Option<f32>,
    guides_x: &[f32],
    guides_y: &[f32],
    threshold: f32,
) -> SnapResult {
    let guides_ok =
        |guides: &[f32]| guides.len() <= MAX_GUIDES && guides.iter().all(|g| g.is_finite());
    if !finite2(x, y)
        || !(0.0..=256.0).contains(&threshold)
        || grid_spacing.is_some_and(|spacing| !spacing.is_finite() || spacing < 1.0)
        || !guides_ok(guides_x)
        || !guides_ok(guides_y)
    {
        return SnapResult {
            x: f32::NAN,
            y: f32::NAN,
            snapped_x: false,
            snapped_y: false,
        };
    }
    let (sx, snapped_x) = snap_axis(x, grid_spacing, guides_x, threshold);
    let (sy, snapped_y) = snap_axis(y, grid_spacing, guides_y, threshold);
    SnapResult {
        x: sx,
        y: sy,
        snapped_x,
        snapped_y,
    }
}

/// Export size preset for the flattened canvas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportPreset {
    /// Export at document size.
    Original,
    /// Scale by a percentage (1..=800), aspect preserved.
    ScalePercent(u32),
    /// Longest side becomes at most this many pixels (never
    /// upscales), aspect preserved.
    MaxDimension(u32),
    /// Exactly this size (aspect may distort — caller's call).
    Exact { width: u32, height: u32 },
    /// Largest aspect-preserved size fitting inside the box
    /// (may upscale).
    FitWithin { width: u32, height: u32 },
}

impl ExportPreset {
    pub fn label(self) -> &'static str {
        match self {
            ExportPreset::Original => "Original size",
            ExportPreset::ScalePercent(_) => "Scale percent",
            ExportPreset::MaxDimension(_) => "Max dimension",
            ExportPreset::Exact { .. } => "Exact size",
            ExportPreset::FitWithin { .. } => "Fit within",
        }
    }
}

/// Output dimensions for exporting a `width`x`height` canvas
/// under `preset`. `None` for a zero/oversized source or a
/// preset that cannot produce a legal size (zero target, or a
/// result past [`MAX_CANVAS_DIM`], or a side rounding to
/// zero). Aspect-preserved modes round to the nearest pixel.
pub fn export_size(width: u32, height: u32, preset: ExportPreset) -> Option<(u32, u32)> {
    if width == 0 || height == 0 || width > MAX_CANVAS_DIM || height > MAX_CANVAS_DIM {
        return None;
    }
    let scaled = |factor: f64| -> Option<(u32, u32)> {
        if !factor.is_finite() || factor <= 0.0 {
            return None;
        }
        let w = (width as f64 * factor).round();
        let h = (height as f64 * factor).round();
        // A side rounding to 0 on an extreme aspect ratio
        // refuses (proof21): clamping it to 1 distorts the
        // aspect by an order of magnitude while reporting
        // an aspect-preserved size.
        if w < 1.0 || h < 1.0 || w > MAX_CANVAS_DIM as f64 || h > MAX_CANVAS_DIM as f64 {
            return None;
        }
        Some((w as u32, h as u32))
    };
    match preset {
        ExportPreset::Original => Some((width, height)),
        ExportPreset::ScalePercent(pct) => {
            if pct == 0 || pct > 800 {
                return None;
            }
            scaled(pct as f64 / 100.0)
        }
        ExportPreset::MaxDimension(max) => {
            if max == 0 || max > MAX_CANVAS_DIM {
                return None;
            }
            let longest = width.max(height);
            if longest <= max {
                Some((width, height))
            } else {
                scaled(max as f64 / longest as f64)
            }
        }
        ExportPreset::Exact {
            width: w,
            height: h,
        } => {
            if w == 0 || h == 0 || w > MAX_CANVAS_DIM || h > MAX_CANVAS_DIM {
                None
            } else {
                Some((w, h))
            }
        }
        ExportPreset::FitWithin {
            width: w,
            height: h,
        } => {
            if w == 0 || h == 0 || w > MAX_CANVAS_DIM || h > MAX_CANVAS_DIM {
                return None;
            }
            let factor = (w as f64 / width as f64).min(h as f64 / height as f64);
            scaled(factor)
        }
    }
}

/// The canvas resampled to its export-preset size (bilinear,
/// premultiplied — [`Canvas::scaled`]). `None` when
/// [`export_size`] refuses. The document canvas is untouched.
pub fn export_scaled(canvas: &Canvas, preset: ExportPreset) -> Option<Canvas> {
    if !consistent(canvas) {
        return None;
    }
    let (w, h) = export_size(canvas.width, canvas.height, preset)?;
    if w == canvas.width && h == canvas.height {
        return Some(canvas.clone());
    }
    Some(canvas.scaled(w, h))
}

#[cfg(test)]
mod tests {
    use super::*;

    const RED: u32 = 0xffff_0000;
    const BLUE: u32 = 0xff00_00ff;
    const WHITE: u32 = 0xffff_ffff;
    const BLACK: u32 = 0xff00_0000;

    fn painted(canvas: &Canvas, color: u32) -> usize {
        canvas.pixels.iter().filter(|&&p| p == color).count()
    }

    // -- symmetry ------------------------------------------------

    #[test]
    fn symmetry_points_mirror_and_dedup_on_axis() {
        assert_eq!(
            symmetry_points(SymmetryMode::Vertical, 50.0, 50.0, 60.0, 20.0),
            vec![(60.0, 20.0), (40.0, 20.0)]
        );
        assert_eq!(
            symmetry_points(SymmetryMode::Horizontal, 50.0, 50.0, 60.0, 20.0),
            vec![(60.0, 20.0), (60.0, 80.0)]
        );
        assert_eq!(
            symmetry_points(SymmetryMode::Quad, 50.0, 50.0, 60.0, 20.0).len(),
            4
        );
        // On the mirror line: one copy, no alpha pile-up.
        assert_eq!(
            symmetry_points(SymmetryMode::Vertical, 50.0, 50.0, 50.0, 20.0).len(),
            1
        );
        assert_eq!(
            symmetry_points(SymmetryMode::Quad, 50.0, 50.0, 50.0, 50.0).len(),
            1
        );
        assert!(symmetry_points(SymmetryMode::Quad, f32::NAN, 0.0, 1.0, 1.0).is_empty());
        assert!(symmetry_points(SymmetryMode::Quad, 0.0, 0.0, f32::INFINITY, 1.0).is_empty());
    }

    #[test]
    fn symmetry_radial_rotates_and_clamps_sectors() {
        // (Name kept; hostile sectors now refuse, proof21.)
        let pts = symmetry_points(SymmetryMode::Radial(4), 50.0, 50.0, 60.0, 50.0);
        assert_eq!(pts.len(), 4);
        assert!((pts[1].0 - 50.0).abs() < 0.01 && (pts[1].1 - 60.0).abs() < 0.01);
        assert!((pts[2].0 - 40.0).abs() < 0.01 && (pts[2].1 - 50.0).abs() < 0.01);
        // Hostile sector counts refuse in consumers; the
        // explicit sanitized() helper still clamps.
        assert_eq!(SymmetryMode::Radial(0).sanitized(), SymmetryMode::Radial(2));
        assert_eq!(SymmetryMode::Radial(255).copies(), 0);
        assert!(symmetry_points(SymmetryMode::Radial(255), 50.0, 50.0, 60.0, 50.0).is_empty());
        assert_eq!(SymmetryMode::Off.next(), SymmetryMode::Vertical);
        assert_eq!(SymmetryMode::Radial(6).next(), SymmetryMode::Off);
    }

    #[test]
    fn stamp_and_stroke_symmetric_paint_all_copies() {
        let mut c = Canvas::new(101, 101, WHITE);
        let n = stamp_symmetric(
            &mut c,
            SymmetryMode::Quad,
            50.0,
            50.0,
            70.0,
            30.0,
            3.0,
            RED,
            1.0,
        );
        assert_eq!(n, 4);
        for (x, y) in [(70, 30), (30, 30), (70, 70), (30, 70)] {
            assert_eq!(c.get(x, y), Some(RED), "copy at {x},{y}");
        }
        let mut c = Canvas::new(101, 101, WHITE);
        let segs = stroke_symmetric(
            &mut c,
            SymmetryMode::Vertical,
            50.0,
            50.0,
            &[(60.0, 10.0), (60.0, 90.0)],
            2.0,
            BLUE,
            1.0,
        );
        assert_eq!(segs, 2);
        assert_eq!(c.get(60, 50), Some(BLUE));
        assert_eq!(c.get(40, 50), Some(BLUE));
        // Segment on the axis draws once.
        let segs = stroke_symmetric(
            &mut c,
            SymmetryMode::Vertical,
            50.0,
            50.0,
            &[(50.0, 10.0), (50.0, 90.0)],
            2.0,
            BLUE,
            1.0,
        );
        assert_eq!(segs, 1);
    }

    #[test]
    fn stroke_symmetric_quad_on_axis_pairs_correctly() {
        // Start on the vertical axis only: the horizontal copy
        // must connect to the horizontal mirror of the end,
        // not to its vertical mirror.
        let mut c = Canvas::new(101, 101, WHITE);
        let segs = stroke_symmetric(
            &mut c,
            SymmetryMode::Quad,
            50.0,
            50.0,
            &[(50.0, 20.0), (80.0, 20.0)],
            1.5,
            RED,
            1.0,
        );
        assert_eq!(segs, 4);
        assert_eq!(c.get(65, 20), Some(RED));
        assert_eq!(c.get(35, 20), Some(RED));
        assert_eq!(c.get(65, 80), Some(RED));
        assert_eq!(c.get(35, 80), Some(RED));
    }

    // -- arrow / bézier ------------------------------------------

    #[test]
    fn arrow_head_geometry_points_along_shaft() {
        let tri = arrow_head_points(0.0, 50.0, 100.0, 50.0, 20.0, 10.0).unwrap();
        assert_eq!(tri[0], (100.0, 50.0));
        assert_eq!(tri[1], (80.0, 60.0));
        assert_eq!(tri[2], (80.0, 40.0));
        assert!(arrow_head_points(5.0, 5.0, 5.0, 5.0, 20.0, 10.0).is_none());
        assert!(arrow_head_points(f32::NAN, 0.0, 10.0, 0.0, 20.0, 10.0).is_none());
        // Head longer than the shaft refuses (proof21).
        assert!(arrow_head_points(0.0, 0.0, 10.0, 0.0, 9999.0, 5.0).is_none());
    }

    #[test]
    fn arrow_shape_paints_shaft_and_heads() {
        let mut c = Canvas::new(120, 101, WHITE);
        assert!(arrow_shape(
            &mut c,
            10.0,
            50.0,
            110.0,
            50.0,
            4.0,
            20.0,
            12.0,
            ArrowHeads::End,
            RED
        ));
        assert_eq!(c.get(60, 50), Some(RED), "shaft");
        assert_eq!(c.get(100, 50), Some(RED), "head centre");
        assert_eq!(c.get(95, 58), Some(RED), "head wing");
        assert_eq!(c.get(15, 58), Some(WHITE), "no start head");
        let mut c = Canvas::new(120, 101, WHITE);
        assert!(arrow_shape(
            &mut c,
            10.0,
            50.0,
            110.0,
            50.0,
            4.0,
            20.0,
            12.0,
            ArrowHeads::Both,
            RED
        ));
        assert_eq!(c.get(25, 58), Some(RED), "start head wing");
        assert!(!arrow_shape(
            &mut c,
            10.0,
            10.0,
            10.0,
            10.0,
            4.0,
            20.0,
            12.0,
            ArrowHeads::End,
            RED
        ));
    }

    #[test]
    fn bezier_points_hit_endpoints_and_bulge_to_control() {
        let pts = quadratic_bezier_points((0.0, 100.0), (50.0, 0.0), (100.0, 100.0), 10);
        assert_eq!(pts.len(), 11);
        assert_eq!(pts[0], (0.0, 100.0));
        assert_eq!(pts[10], (100.0, 100.0));
        // Midpoint of a quadratic is halfway to the control.
        assert!((pts[5].0 - 50.0).abs() < 0.01 && (pts[5].1 - 50.0).abs() < 0.01);
        let pts = cubic_bezier_points((0.0, 0.0), (0.0, 100.0), (100.0, 100.0), (100.0, 0.0), 4);
        assert_eq!(pts.len(), 5);
        assert!((pts[2].0 - 50.0).abs() < 0.01 && (pts[2].1 - 75.0).abs() < 0.01);
        assert!(quadratic_bezier_points((f32::NAN, 0.0), (0.0, 0.0), (1.0, 1.0), 4).is_empty());
        // Segment requests past the cap refuse (proof21).
        assert!(
            quadratic_bezier_points((0.0, 0.0), (50.0, 50.0), (100.0, 0.0), u32::MAX).is_empty()
        );
    }

    #[test]
    fn bezier_draw_paints_curve_not_chord() {
        let mut c = Canvas::new(101, 101, WHITE);
        let n = draw_quadratic_bezier(
            &mut c,
            (0.0, 100.0),
            (50.0, 0.0),
            (100.0, 100.0),
            3.0,
            BLUE,
            32,
        );
        assert_eq!(n, 32);
        assert_eq!(c.get(50, 50), Some(BLUE), "curve apex");
        assert_eq!(c.get(50, 98), Some(WHITE), "chord stays clean");
        let mut c = Canvas::new(101, 101, WHITE);
        assert!(
            draw_cubic_bezier(
                &mut c,
                (0.0, 50.0),
                (30.0, 0.0),
                (70.0, 100.0),
                (100.0, 50.0),
                3.0,
                RED,
                0
            ) > 0
        );
        assert!(painted(&c, RED) > 50);
    }

    // -- clone / smudge ------------------------------------------

    #[test]
    fn clone_stamp_copies_disc_and_respects_opacity() {
        let mut c = Canvas::new(100, 50, WHITE);
        c.rect_shape(10, 10, 30, 30, 1.0, RED, true);
        let changed = clone_stamp(&mut c, 20.0, 20.0, 70.0, 20.0, 8.0, 1.0, 1.0);
        assert!(changed > 100);
        assert_eq!(c.get(70, 20), Some(RED));
        assert_eq!(c.get(70, 45), Some(WHITE), "outside disc untouched");
        // Half opacity over white gives a pink, not full red.
        let mut c = Canvas::new(100, 50, WHITE);
        c.rect_shape(10, 10, 30, 30, 1.0, RED, true);
        clone_stamp(&mut c, 20.0, 20.0, 70.0, 20.0, 8.0, 0.5, 1.0);
        let px = c.get(70, 20).unwrap();
        assert_ne!(px, RED);
        assert!((px & 0xff) > 100, "blue channel lifted: {px:08x}");
    }

    #[test]
    fn clone_stamp_overlap_uses_snapshot_not_feedback() {
        // Source and destination overlap: a left-to-right
        // feedback copy would smear the red edge rightwards.
        let mut c = Canvas::new(60, 20, WHITE);
        c.rect_shape(0, 0, 19, 19, 1.0, RED, true);
        clone_stamp(&mut c, 15.0, 10.0, 25.0, 10.0, 9.0, 1.0, 1.0);
        // Destination x=33 maps to source x=23 (white).
        assert_eq!(c.get(33, 10), Some(WHITE));
        assert_eq!(c.get(28, 10), Some(RED));
        // Off-canvas source paints nothing; hostile input no-op.
        let before = c.pixels.clone();
        assert_eq!(
            clone_stamp(&mut c, -500.0, -500.0, 30.0, 10.0, 8.0, 1.0, 1.0),
            0
        );
        assert_eq!(
            clone_stamp(&mut c, f32::NAN, 0.0, 30.0, 10.0, 8.0, 1.0, 1.0),
            0
        );
        assert_eq!(c.pixels, before);
    }

    #[test]
    fn smudge_drags_colour_along_path() {
        let mut c = Canvas::new(100, 40, WHITE);
        c.rect_shape(0, 0, 20, 39, 1.0, BLACK, true);
        let stamps = smudge_stroke(&mut c, &[(10.0, 20.0), (80.0, 20.0)], 6.0, 0.9, 1.0);
        assert!(stamps > 5);
        // Just past the black edge the white is darkened.
        let px = c.get(30, 20).unwrap();
        assert!((px & 0xff) < 200, "smudged dark: {px:08x}");
        // Far end stays (nearly) white: the carried colour
        // re-mixes toward what it passes over.
        let far = c.get(85, 20).unwrap();
        assert!((far & 0xff) > (px & 0xff));
        assert_eq!(smudge_stroke(&mut c, &[(f32::NAN, 0.0)], 6.0, 0.9, 1.0), 0);
        assert_eq!(smudge_stroke(&mut c, &[(10.0, 10.0)], 6.0, 0.0, 1.0), 0);
    }

    // -- trim / border -------------------------------------------

    #[test]
    fn content_bounds_and_trim_transparent() {
        let mut c = Canvas::new(50, 40, 0);
        c.rect_shape(10, 8, 29, 27, 1.0, RED, true);
        let b = content_bounds(&c, TrimMode::Transparent).unwrap();
        assert_eq!((b.x, b.y, b.width, b.height), (10, 8, 20, 20));
        assert!(trim(&mut c, TrimMode::Transparent, 0));
        assert_eq!((c.width, c.height), (20, 20));
        assert_eq!(c.get(0, 0), Some(RED));
        // Already tight: no change.
        assert!(!trim(&mut c, TrimMode::Transparent, 0));
    }

    #[test]
    fn trim_by_colour_with_padding_and_empty_canvas() {
        let mut c = Canvas::new(50, 40, WHITE);
        c.rect_shape(20, 15, 24, 19, 1.0, BLUE, true);
        assert!(trim(
            &mut c,
            TrimMode::Color {
                color: WHITE,
                tolerance: 0
            },
            5
        ));
        assert_eq!((c.width, c.height), (15, 15));
        assert_eq!(c.get(5, 5), Some(BLUE));
        // All-empty: untouched, size preserved.
        let mut empty = Canvas::new(30, 30, 0);
        assert!(content_bounds(&empty, TrimMode::Transparent).is_none());
        assert!(!trim(&mut empty, TrimMode::Transparent, 0));
        assert_eq!((empty.width, empty.height), (30, 30));
        // Padding clamps to the canvas, never past it.
        let mut c = Canvas::new(20, 20, 0);
        c.set(10, 10, RED);
        assert!(!trim(&mut c, TrimMode::Transparent, u32::MAX));
        assert_eq!((c.width, c.height), (20, 20));
    }

    #[test]
    fn add_border_offsets_content_and_checks_overflow() {
        let mut c = Canvas::new(10, 10, RED);
        assert!(add_border(&mut c, 2, 3, 4, 5, BLUE));
        assert_eq!((c.width, c.height), (18, 16));
        assert_eq!(c.get(0, 0), Some(BLUE));
        assert_eq!(c.get(5, 2), Some(RED));
        assert_eq!(c.get(17, 15), Some(BLUE));
        assert!(!add_border(&mut c, 0, 0, 0, 0, BLUE));
        let before = (c.width, c.height);
        assert!(!add_border(&mut c, u32::MAX, 0, 0, 0, BLUE));
        assert!(!add_border(&mut c, 0, MAX_CANVAS_DIM, 0, 0, BLUE));
        assert_eq!((c.width, c.height), before);
    }

    // -- snap / export -------------------------------------------

    #[test]
    fn snap_prefers_guides_then_grid() {
        let r = snap_point(47.0, 103.0, Some(10.0), &[48.0], &[], 4.0);
        assert_eq!(r.x, 48.0, "guide beats grid line at 50");
        assert!(r.snapped_x);
        assert_eq!(r.y, 100.0, "grid snap");
        assert!(r.snapped_y);
        // Outside threshold: no snap.
        let r = snap_point(44.0, 44.0, Some(10.0), &[48.0], &[], 2.0);
        assert_eq!((r.x, r.y), (44.0, 44.0));
        assert!(!r.snapped_x && !r.snapped_y);
        // Nearest guide wins; a non-finite guide refuses
        // the whole snap (proof21).
        let r = snap_point(50.0, 0.0, None, &[44.0, 53.0], &[], 8.0);
        assert_eq!(r.x, 53.0);
        let r = snap_point(50.0, 0.0, None, &[f32::NAN, 53.0], &[], 8.0);
        assert!(r.x.is_nan() && r.y.is_nan());
        let r = snap_point(f32::NAN, 1.0, Some(10.0), &[], &[], 4.0);
        assert!(!r.snapped_x && r.x.is_nan());
    }

    #[test]
    fn export_size_presets_preserve_aspect() {
        assert_eq!(
            export_size(800, 600, ExportPreset::Original),
            Some((800, 600))
        );
        assert_eq!(
            export_size(800, 600, ExportPreset::ScalePercent(50)),
            Some((400, 300))
        );
        assert_eq!(
            export_size(800, 600, ExportPreset::ScalePercent(150)),
            Some((1200, 900))
        );
        assert_eq!(
            export_size(800, 600, ExportPreset::MaxDimension(400)),
            Some((400, 300))
        );
        // Max dimension never upscales.
        assert_eq!(
            export_size(100, 50, ExportPreset::MaxDimension(400)),
            Some((100, 50))
        );
        assert_eq!(
            export_size(
                800,
                600,
                ExportPreset::FitWithin {
                    width: 400,
                    height: 400
                }
            ),
            Some((400, 300))
        );
        assert_eq!(
            export_size(
                800,
                600,
                ExportPreset::Exact {
                    width: 333,
                    height: 222
                }
            ),
            Some((333, 222))
        );
        // Extreme aspect: short side rounding to 0 refuses
        // instead of clamping to a distorted 1 (proof21).
        assert_eq!(export_size(8000, 10, ExportPreset::MaxDimension(100)), None);
    }

    #[test]
    fn export_size_refuses_hostile_presets() {
        assert_eq!(export_size(0, 600, ExportPreset::Original), None);
        assert_eq!(export_size(800, 600, ExportPreset::ScalePercent(0)), None);
        assert_eq!(
            export_size(800, 600, ExportPreset::ScalePercent(u32::MAX)),
            None
        );
        // 800% of 8000 exceeds the canvas cap.
        assert_eq!(
            export_size(8000, 6000, ExportPreset::ScalePercent(800)),
            None
        );
        assert_eq!(export_size(800, 600, ExportPreset::MaxDimension(0)), None);
        assert_eq!(
            export_size(
                800,
                600,
                ExportPreset::Exact {
                    width: 0,
                    height: 10
                }
            ),
            None
        );
        assert_eq!(
            export_size(
                800,
                600,
                ExportPreset::FitWithin {
                    width: u32::MAX,
                    height: 10
                }
            ),
            None
        );
    }

    #[test]
    fn export_scaled_resamples_without_touching_source() {
        let mut c = Canvas::new(40, 20, WHITE);
        c.rect_shape(0, 0, 19, 19, 1.0, RED, true);
        let out = export_scaled(&c, ExportPreset::ScalePercent(50)).unwrap();
        assert_eq!((out.width, out.height), (20, 10));
        assert_eq!(out.get(2, 5), Some(RED));
        assert_eq!(out.get(18, 5), Some(WHITE));
        assert_eq!((c.width, c.height), (40, 20));
        let same = export_scaled(&c, ExportPreset::Original).unwrap();
        assert_eq!(same.pixels, c.pixels);
        assert!(export_scaled(&c, ExportPreset::ScalePercent(0)).is_none());
    }

    #[test]
    fn inconsistent_canvas_is_refused_everywhere() {
        let mut c = Canvas {
            width: 100,
            height: 100,
            pixels: vec![WHITE; 10],
        };
        assert_eq!(
            stamp_symmetric(
                &mut c,
                SymmetryMode::Quad,
                5.0,
                5.0,
                6.0,
                6.0,
                2.0,
                RED,
                1.0
            ),
            0
        );
        assert!(!arrow_shape(
            &mut c,
            0.0,
            0.0,
            9.0,
            9.0,
            2.0,
            5.0,
            3.0,
            ArrowHeads::End,
            RED
        ));
        assert_eq!(clone_stamp(&mut c, 1.0, 1.0, 5.0, 5.0, 2.0, 1.0, 1.0), 0);
        assert_eq!(
            smudge_stroke(&mut c, &[(1.0, 1.0), (5.0, 5.0)], 2.0, 0.5, 1.0),
            0
        );
        assert!(content_bounds(&c, TrimMode::Transparent).is_none());
        assert!(!trim(&mut c, TrimMode::Transparent, 0));
        assert!(!add_border(&mut c, 1, 1, 1, 1, BLUE));
        assert!(export_scaled(&c, ExportPreset::Original).is_none());
        assert_eq!(c.pixels.len(), 10, "nothing mutated");
    }
}
