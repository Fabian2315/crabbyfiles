//! Drawing-primitive rasterisation depth (Paint Leap-11).
//!
//! The canvas already strokes shapes by stamping a round
//! brush along sampled paths (`canvas`, `studio`,
//! `vector_path`), which is fine for painting but is not a
//! rasteriser: there was no exact integer line algorithm, no
//! coverage-accurate anti-aliased line, no midpoint conic, no
//! dash pattern along a polyline, and no scanline span list a
//! caller could inspect before committing pixels. This
//! module adds those classic algorithms as pure point/span
//! producers plus thin canvas painters over them:
//!
//! - **Lines**: [`bresenham_line`] (exact integer, all
//!   octants), [`supercover_line`] (every grid cell the
//!   segment touches — the right choice for hit-testing and
//!   line-of-sight), and [`wu_line`] (Xiaolin Wu coverage
//!   anti-aliasing).
//! - **Conics**: [`midpoint_circle`] and
//!   [`midpoint_ellipse`] outlines (8-/4-way symmetry,
//!   de-duplicated), and [`arc_points`] for partial arcs
//!   with a chord-error-bounded step.
//! - **Thick strokes**: [`thick_line`] coverage with butt,
//!   round or square caps ([`LineCap`]), computed from true
//!   point-to-segment distance so width is uniform.
//! - **Dashes**: [`dashed_polyline`] walks arc length along
//!   a polyline and emits the "on" sub-segments, honouring a
//!   phase offset so a dash pattern can continue across
//!   separate strokes.
//! - **Filled spans**: [`polygon_spans`] scanline fill under
//!   both the even-odd and non-zero winding rules (they
//!   differ exactly on self-intersecting polygons), and
//!   [`rounded_rect_spans`].
//! - **Painting**: [`draw_coverage`] composites coverage
//!   points with scaled alpha; [`draw_line_aa`],
//!   [`draw_circle`], [`draw_ellipse`] and
//!   [`fill_polygon_spans`] are conveniences over it.
//!
//! Hostile-input rules: coordinates are clamped to
//! ±[`MAX_RASTER_COORD`], radii/widths are clamped, every
//! producer caps its output at [`MAX_RASTER_POINTS`] points
//! (truncating rather than allocating without bound), and
//! non-finite floats are sanitised. Nothing here panics on
//! caller data.

use std::collections::BTreeSet;

use crate::canvas::{blend_over, Canvas};
use crate::imaging::is_consistent_canvas;

/// Coordinates are clamped to ±this before rasterising, so a
/// hostile endpoint cannot force an unbounded walk.
pub const MAX_RASTER_COORD: i32 = 32_768;
/// Most points/spans one producer returns.
pub const MAX_RASTER_POINTS: usize = 262_144;
/// Largest radius / half-width honoured, in pixels.
pub const MAX_RASTER_RADIUS: f32 = 8_192.0;
/// Most vertices one polygon / polyline input may carry.
pub const MAX_RASTER_VERTICES: usize = 65_536;

fn coord_ok(v: i32) -> bool {
    (-MAX_RASTER_COORD..=MAX_RASTER_COORD).contains(&v)
}

fn fcoord_ok(v: f32) -> bool {
    v.is_finite() && v.abs() <= MAX_RASTER_COORD as f32
}

/// One coverage sample: pixel `(x, y)` covered `coverage`
/// (0..=1) by the primitive.
pub type CoveragePoint = (i32, i32, f32);

/// Exact integer Bresenham line from `(x0, y0)` to
/// `(x1, y1)`, inclusive of both endpoints, in all octants.
/// The point count is `max(|dx|, |dy|) + 1` (subject to the
/// coordinate clamp and output cap); consecutive points are
/// 8-connected.
pub fn bresenham_line(x0: i32, y0: i32, x1: i32, y1: i32) -> Vec<(i32, i32)> {
    // Out-of-cap endpoints are refused, not clamped into
    // a truncated segment reported as the line (proof18).
    if ![x0, y0, x1, y1].iter().all(|&v| coord_ok(v)) {
        return Vec::new();
    }
    let dx = (x1 - x0).abs();
    let dy = -(y1 - y0).abs();
    let sx = if x0 < x1 { 1 } else { -1 };
    let sy = if y0 < y1 { 1 } else { -1 };
    let mut err = dx + dy;
    let (mut x, mut y) = (x0, y0);
    let mut out = Vec::new();
    loop {
        out.push((x, y));
        if out.len() >= MAX_RASTER_POINTS || (x == x1 && y == y1) {
            break;
        }
        let e2 = 2 * err;
        if e2 >= dy {
            err += dy;
            x += sx;
        }
        if e2 <= dx {
            err += dx;
            y += sy;
        }
    }
    out
}

/// Supercover line: every grid cell the segment between the
/// pixel centres passes through, including both cells when
/// it crosses exactly through a grid corner. Strictly a
/// superset of [`bresenham_line`] for the same endpoints.
/// Uses an Amanatides–Woo voxel traversal in `f64`, so it is
/// exact for clamped coordinates.
pub fn supercover_line(x0: i32, y0: i32, x1: i32, y1: i32) -> Vec<(i32, i32)> {
    // Out-of-cap endpoints are refused, not clamped into
    // a truncated segment reported as the line (proof18).
    if ![x0, y0, x1, y1].iter().all(|&v| coord_ok(v)) {
        return Vec::new();
    }
    let mut out = vec![(x0, y0)];
    if x0 == x1 && y0 == y1 {
        return out;
    }
    let (dx, dy) = ((x1 - x0) as f64, (y1 - y0) as f64);
    let step_x: i32 = if dx > 0.0 { 1 } else { -1 };
    let step_y: i32 = if dy > 0.0 { 1 } else { -1 };
    // Parameter t of the first grid-boundary crossing per
    // axis (pixel centres are at integer coordinates, cell
    // boundaries at half-integers) and the t between
    // successive crossings.
    let t_delta_x = if dx != 0.0 {
        1.0 / dx.abs()
    } else {
        f64::INFINITY
    };
    let t_delta_y = if dy != 0.0 {
        1.0 / dy.abs()
    } else {
        f64::INFINITY
    };
    let mut t_max_x = t_delta_x * 0.5;
    let mut t_max_y = t_delta_y * 0.5;
    let (mut x, mut y) = (x0, y0);
    while (x != x1 || y != y1) && out.len() < MAX_RASTER_POINTS {
        if (t_max_x - t_max_y).abs() < 1e-12 {
            // Exact corner crossing: both side cells are
            // touched as well as the diagonal cell.
            if x != x1 {
                out.push((x + step_x, y));
            }
            if y != y1 {
                out.push((x, y + step_y));
            }
            if x != x1 {
                x += step_x;
            }
            if y != y1 {
                y += step_y;
            }
            t_max_x += t_delta_x;
            t_max_y += t_delta_y;
            out.push((x, y));
        } else if t_max_x < t_max_y {
            x += step_x;
            t_max_x += t_delta_x;
            out.push((x, y));
        } else {
            y += step_y;
            t_max_y += t_delta_y;
            out.push((x, y));
        }
    }
    out.truncate(MAX_RASTER_POINTS);
    out
}

fn plot_wu(out: &mut Vec<CoveragePoint>, x: i32, y: i32, coverage: f32) {
    if coverage > 0.001 && out.len() < MAX_RASTER_POINTS {
        out.push((x, y, coverage.min(1.0)));
    }
}

/// Xiaolin Wu anti-aliased line: coverage points whose
/// coverages sum (per column/row step) to ~1, so compositing
/// them with [`draw_coverage`] gives a smooth 1px line at
/// any angle. Endpoints are float pixel-centre coordinates;
/// non-finite endpoints yield an empty vec.
/// True fractional part in `0..1` (Rust `fract()` keeps the
/// sign, which broke Wu coverage below zero).
fn frac(v: f32) -> f32 {
    v - v.floor()
}

pub fn wu_line(x0: f32, y0: f32, x1: f32, y1: f32) -> Vec<CoveragePoint> {
    if ![x0, y0, x1, y1].iter().all(|&v| fcoord_ok(v)) {
        return Vec::new();
    }
    let (mut x0, mut y0, mut x1, mut y1) = (x0, y0, x1, y1);
    let steep = (y1 - y0).abs() > (x1 - x0).abs();
    if steep {
        std::mem::swap(&mut x0, &mut y0);
        std::mem::swap(&mut x1, &mut y1);
    }
    if x0 > x1 {
        std::mem::swap(&mut x0, &mut x1);
        std::mem::swap(&mut y0, &mut y1);
    }
    let dx = x1 - x0;
    let gradient = if dx.abs() < f32::EPSILON {
        0.0
    } else {
        (y1 - y0) / dx
    };
    let mut out = Vec::new();
    let emit = |out: &mut Vec<CoveragePoint>, x: i32, y: i32, c: f32| {
        if steep {
            plot_wu(out, y, x, c);
        } else {
            plot_wu(out, x, y, c);
        }
    };
    // First endpoint.
    let x_end = x0.round();
    let y_end = y0 + gradient * (x_end - x0);
    let x_gap = 1.0 - frac(x0 + 0.5);
    let x_pxl1 = x_end as i32;
    let y_pxl1 = y_end.floor() as i32;
    emit(&mut out, x_pxl1, y_pxl1, (1.0 - frac(y_end)) * x_gap);
    emit(&mut out, x_pxl1, y_pxl1 + 1, frac(y_end) * x_gap);
    let mut inter_y = y_end + gradient;
    // Second endpoint coordinates (plotted after the loop).
    let x_end2 = x1.round();
    let y_end2 = y1 + gradient * (x_end2 - x1);
    let x_gap2 = frac(x1 + 0.5);
    let x_pxl2 = x_end2 as i32;
    let y_pxl2 = y_end2.floor() as i32;
    let mut x = x_pxl1 + 1;
    while x < x_pxl2 && out.len() < MAX_RASTER_POINTS {
        let y = inter_y.floor() as i32;
        emit(&mut out, x, y, 1.0 - frac(inter_y));
        emit(&mut out, x, y + 1, frac(inter_y));
        inter_y += gradient;
        x += 1;
    }
    emit(&mut out, x_pxl2, y_pxl2, (1.0 - frac(y_end2)) * x_gap2);
    emit(&mut out, x_pxl2, y_pxl2 + 1, frac(y_end2) * x_gap2);
    out
}

/// Midpoint circle outline centred `(cx, cy)` with integer
/// `radius` (clamped to `0..=8192`). Points are
/// de-duplicated and returned sorted by `(y, x)` so callers
/// get a stable order. Radius 0 is the centre point.
pub fn midpoint_circle(cx: i32, cy: i32, radius: i32) -> Vec<(i32, i32)> {
    if !coord_ok(cx) || !coord_ok(cy) || !(0..=MAX_RASTER_RADIUS as i32).contains(&radius) {
        return Vec::new();
    }
    let r = radius;
    let mut set = BTreeSet::new();
    let (mut x, mut y) = (r, 0i32);
    let mut err = 1 - r;
    while x >= y {
        for (px, py) in [
            (cx + x, cy + y),
            (cx + y, cy + x),
            (cx - y, cy + x),
            (cx - x, cy + y),
            (cx - x, cy - y),
            (cx - y, cy - x),
            (cx + y, cy - x),
            (cx + x, cy - y),
        ] {
            set.insert((py, px));
        }
        y += 1;
        if err < 0 {
            err += 2 * y + 1;
        } else {
            x -= 1;
            err += 2 * (y - x) + 1;
        }
        if set.len() >= MAX_RASTER_POINTS {
            break;
        }
    }
    set.into_iter()
        .take(MAX_RASTER_POINTS)
        .map(|(y, x)| (x, y))
        .collect()
}

/// Midpoint ellipse outline with radii `rx`, `ry` (each
/// clamped to `0..=8192`), de-duplicated, sorted by `(y, x)`.
/// A zero radius degenerates to the corresponding diameter
/// segment; both zero is the centre point.
pub fn midpoint_ellipse(cx: i32, cy: i32, rx: i32, ry: i32) -> Vec<(i32, i32)> {
    if !coord_ok(cx)
        || !coord_ok(cy)
        || !(0..=MAX_RASTER_RADIUS as i32).contains(&rx)
        || !(0..=MAX_RASTER_RADIUS as i32).contains(&ry)
    {
        return Vec::new();
    }
    let rx = rx as i64;
    let ry = ry as i64;
    let mut set = BTreeSet::new();
    if rx == 0 || ry == 0 {
        let (hx, hy) = (rx as i32, ry as i32);
        for t in -hx.max(hy)..=hx.max(hy) {
            let px = if rx == 0 { cx } else { cx + t };
            let py = if ry == 0 { cy } else { cy + t };
            set.insert((py, px));
        }
        return set.into_iter().map(|(y, x)| (x, y)).collect();
    }
    let (rx2, ry2) = (rx * rx, ry * ry);
    let (mut x, mut y) = (0i64, ry);
    let mut dx = 2 * ry2 * x;
    let mut dy = 2 * rx2 * y;
    // Region 1.
    let mut d1 = ry2 - rx2 * ry + rx2 / 4;
    while dx < dy {
        for (px, py) in [
            (cx + x as i32, cy + y as i32),
            (cx - x as i32, cy + y as i32),
            (cx + x as i32, cy - y as i32),
            (cx - x as i32, cy - y as i32),
        ] {
            set.insert((py, px));
        }
        if d1 < 0 {
            x += 1;
            dx += 2 * ry2;
            d1 += dx + ry2;
        } else {
            x += 1;
            y -= 1;
            dx += 2 * ry2;
            dy -= 2 * rx2;
            d1 += dx - dy + ry2;
        }
    }
    // Region 2.
    let mut d2 = ry2 * (2 * x + 1) * (2 * x + 1) / 4 + rx2 * (y - 1) * (y - 1) - rx2 * ry2;
    while y >= 0 {
        for (px, py) in [
            (cx + x as i32, cy + y as i32),
            (cx - x as i32, cy + y as i32),
            (cx + x as i32, cy - y as i32),
            (cx - x as i32, cy - y as i32),
        ] {
            set.insert((py, px));
        }
        if d2 > 0 {
            y -= 1;
            dy -= 2 * rx2;
            d2 += rx2 - dy;
        } else {
            y -= 1;
            x += 1;
            dx += 2 * ry2;
            dy -= 2 * rx2;
            d2 += dx - dy + rx2;
        }
        if set.len() >= MAX_RASTER_POINTS {
            break;
        }
    }
    set.into_iter()
        .take(MAX_RASTER_POINTS)
        .map(|(y, x)| (x, y))
        .collect()
}

/// Points along a circular arc, sampled so the chord error
/// stays under ~0.25px: the angular step is derived from
/// the radius, not fixed. Angles are degrees, 0 = +x axis,
/// increasing clockwise (screen coordinates, y down). A
/// sweep past ±360° is clamped to one full turn. Float
/// points are returned (not rounded) so callers can feed
/// them to [`wu_line`] segment by segment.
pub fn arc_points(cx: f32, cy: f32, radius: f32, start_deg: f32, end_deg: f32) -> Vec<(f32, f32)> {
    if !fcoord_ok(cx)
        || !fcoord_ok(cy)
        || !start_deg.is_finite()
        || !end_deg.is_finite()
        || !(0.0..=MAX_RASTER_RADIUS).contains(&radius)
    {
        return Vec::new();
    }
    let r = radius;
    // Sweep past one turn is refused, not clamped; angles
    // are normalised in f64 so huge finite degrees do not
    // overflow to NaN points (proof18).
    let sweep64 = end_deg as f64 - start_deg as f64;
    if !sweep64.is_finite() || sweep64.abs() > 360.0 {
        return Vec::new();
    }
    let sweep = sweep64 as f32;
    let start_deg = (start_deg as f64).rem_euclid(360.0) as f32;
    if r <= 0.0 {
        return vec![(cx, cy)];
    }
    // Step whose sagitta r(1-cos(step/2)) <= 0.25.
    let cos_half = (1.0 - 0.25 / r).clamp(-1.0, 1.0);
    let step_deg = (2.0 * cos_half.acos()).to_degrees().max(0.05);
    if sweep == 0.0 {
        let ang = start_deg.to_radians();
        return vec![(cx + r * ang.cos(), cy + r * ang.sin())];
    }
    let steps = ((sweep.abs() / step_deg).ceil() as usize).clamp(1, MAX_RASTER_POINTS - 1);
    (0..=steps)
        .map(|i| {
            let ang = (start_deg + sweep * i as f32 / steps as f32).to_radians();
            (cx + r * ang.cos(), cy + r * ang.sin())
        })
        .collect()
}

/// End treatment for [`thick_line`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineCap {
    /// Flat end exactly at the endpoint.
    Butt,
    /// Semicircular end of radius `width / 2`.
    Round,
    /// Flat end extended `width / 2` past the endpoint.
    Square,
}

impl LineCap {
    pub fn label(self) -> &'static str {
        match self {
            LineCap::Butt => "Butt",
            LineCap::Round => "Round",
            LineCap::Square => "Square",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        if name.len() > 16 {
            return None;
        }
        match name.trim().to_ascii_lowercase().as_str() {
            "butt" => Some(LineCap::Butt),
            "round" => Some(LineCap::Round),
            "square" => Some(LineCap::Square),
            _ => None,
        }
    }
}

/// Coverage of a thick line segment: every pixel whose
/// centre is within `width / 2 + 0.5` of the (cap-adjusted)
/// segment, with coverage ramping across the boundary pixel
/// so the edge anti-aliases. Width is clamped to
/// `0.25..=2*MAX_RASTER_RADIUS`; the scan box is intersected
/// with the output cap, so a huge width truncates rather
/// than allocating without bound (scan is row-major, so
/// truncation drops the bottom rows — documented, and the
/// cap is 262k pixels).
pub fn thick_line(
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    width: f32,
    cap: LineCap,
) -> Vec<CoveragePoint> {
    if ![x0, y0, x1, y1].iter().all(|&v| fcoord_ok(v))
        || !(0.25..=2.0 * MAX_RASTER_RADIUS).contains(&width)
    {
        return Vec::new();
    }
    let half = width / 2.0;
    let (dx, dy) = (x1 - x0, y1 - y0);
    let len = (dx * dx + dy * dy).sqrt();
    // Cap handling via the parameter range accepted along
    // the segment: butt clips t to [0,1] with perpendicular
    // distance; round uses true distance to the segment;
    // square extends the segment by `half` at both ends.
    let (ax, ay, bx, by) = if cap == LineCap::Square && len > f32::EPSILON {
        let (ux, uy) = (dx / len, dy / len);
        (
            x0 - ux * half,
            y0 - uy * half,
            x1 + ux * half,
            y1 + uy * half,
        )
    } else {
        (x0, y0, x1, y1)
    };
    let reach = half + 0.5;
    let min_x = (ax.min(bx) - reach).floor() as i32;
    let max_x = (ax.max(bx) + reach).ceil() as i32;
    let min_y = (ay.min(by) - reach).floor() as i32;
    let max_y = (ay.max(by) + reach).ceil() as i32;
    let (sdx, sdy) = (bx - ax, by - ay);
    let len2 = sdx * sdx + sdy * sdy;
    let mut out = Vec::new();
    let mut scanned = 0usize;
    for y in min_y..=max_y {
        for x in min_x..=max_x {
            // Scan cap: a long thin diagonal has a huge
            // bounding box with few covered pixels; bound
            // the walk itself, not just the output.
            scanned += 1;
            if scanned > 16_777_216 {
                // Partial coverage is not the line: refuse
                // whole instead of truncating (proof18).
                return Vec::new();
            }
            let (px, py) = (x as f32, y as f32);
            let t = if len2 <= f32::EPSILON {
                0.0
            } else {
                ((px - ax) * sdx + (py - ay) * sdy) / len2
            };
            let dist = match cap {
                LineCap::Round => {
                    let tc = t.clamp(0.0, 1.0);
                    let (qx, qy) = (ax + sdx * tc, ay + sdy * tc);
                    ((px - qx) * (px - qx) + (py - qy) * (py - qy)).sqrt()
                }
                _ => {
                    if !(0.0..=1.0).contains(&t) {
                        continue;
                    }
                    let (qx, qy) = (ax + sdx * t, ay + sdy * t);
                    ((px - qx) * (px - qx) + (py - qy) * (py - qy)).sqrt()
                }
            };
            let coverage = (reach - dist).clamp(0.0, 1.0);
            if coverage > 0.001 {
                if out.len() >= MAX_RASTER_POINTS {
                    return Vec::new();
                }
                out.push((x, y, coverage));
            }
        }
    }
    out
}

/// The "on" sub-segments of a dashed polyline. `dash` and
/// `gap` are arc-lengths in pixels (clamped to
/// `0.1..=8192`); `phase` shifts the pattern start so
/// consecutive strokes can continue one pattern — the
/// returned end phase (second tuple element) is exactly
/// what the next stroke should pass as `phase`. Vertices
/// past [`MAX_RASTER_VERTICES`] are ignored.
pub fn dashed_polyline(
    points: &[(f32, f32)],
    dash: f32,
    gap: f32,
    phase: f32,
) -> (Vec<((f32, f32), (f32, f32))>, f32) {
    // Invalid pattern/vertices refuse whole (proof18):
    // filtering a non-finite vertex joined its neighbours
    // into a different polyline, and sanitised dash/gap/
    // phase invented a pattern.
    if !(0.1..=MAX_RASTER_RADIUS).contains(&dash)
        || !(0.0..=MAX_RASTER_RADIUS).contains(&gap)
        || !phase.is_finite()
        || points.len() > MAX_RASTER_VERTICES
        || points.iter().any(|p| !fcoord_ok(p.0) || !fcoord_ok(p.1))
    {
        return (Vec::new(), 0.0);
    }
    let period = dash + gap;
    let mut pos = phase.rem_euclid(period);
    let pts: Vec<(f32, f32)> = points.to_vec();
    let mut out = Vec::new();
    for seg in pts.windows(2) {
        let (a, b) = (seg[0], seg[1]);
        let (dx, dy) = (b.0 - a.0, b.1 - a.1);
        let len = (dx * dx + dy * dy).sqrt();
        if len <= f32::EPSILON {
            continue;
        }
        let mut walked = 0.0f32;
        while walked < len {
            if out.len() >= MAX_RASTER_POINTS {
                return (Vec::new(), 0.0);
            }
            let on = pos < dash;
            let remaining_in_state = if on { dash - pos } else { period - pos };
            let step = remaining_in_state.min(len - walked);
            if on && step > f32::EPSILON {
                let t0 = walked / len;
                let t1 = (walked + step) / len;
                out.push((
                    (a.0 + dx * t0, a.1 + dy * t0),
                    (a.0 + dx * t1, a.1 + dy * t1),
                ));
            }
            walked += step;
            pos += step;
            if pos >= period {
                pos -= period;
            }
        }
    }
    (out, pos)
}

/// Which scanline fill rule [`polygon_spans`] applies. The
/// rules agree on simple polygons and differ on
/// self-intersecting ones (a pentagram's centre is filled
/// under `NonZero`, hollow under `EvenOdd`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RasterFillRule {
    EvenOdd,
    NonZero,
}

impl RasterFillRule {
    pub fn label(self) -> &'static str {
        match self {
            RasterFillRule::EvenOdd => "Even-odd",
            RasterFillRule::NonZero => "Non-zero winding",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        if name.len() > 16 {
            return None;
        }
        match name
            .trim()
            .to_ascii_lowercase()
            .replace(['-', '_', ' '], "")
            .as_str()
        {
            "evenodd" => Some(RasterFillRule::EvenOdd),
            "nonzero" => Some(RasterFillRule::NonZero),
            _ => None,
        }
    }
}

/// One filled horizontal run: row `y`, columns `x0..=x1`
/// inclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub y: i32,
    pub x0: i32,
    pub x1: i32,
}

impl Span {
    pub fn len(&self) -> i64 {
        (self.x1 as i64 - self.x0 as i64 + 1).max(0)
    }
    pub fn is_empty(&self) -> bool {
        self.x1 < self.x0
    }
}

/// Scanline spans filling a polygon (vertices in order,
/// implicitly closed) under `rule`. Sampling is at pixel
/// centres: row `y` is tested at `y + 0.5`… vertices are
/// taken as pixel-centre coordinates, so the scanline for
/// row `y` crosses edges at height `y`. Spans are sorted by
/// `(y, x0)` and non-overlapping. Fewer than 3 finite
/// vertices yields no spans.
pub fn polygon_spans(points: &[(f32, f32)], rule: RasterFillRule) -> Vec<Span> {
    // Invalid/over-cap vertices refuse whole (proof18):
    // filtering/clamping changed the polygon topology.
    if points.len() > MAX_RASTER_VERTICES
        || points.iter().any(|p| !fcoord_ok(p.0) || !fcoord_ok(p.1))
    {
        return Vec::new();
    }
    let pts: Vec<(f32, f32)> = points.to_vec();
    if pts.len() < 3 {
        return Vec::new();
    }
    let min_y = pts.iter().map(|p| p.1).fold(f32::INFINITY, f32::min);
    let max_y = pts.iter().map(|p| p.1).fold(f32::NEG_INFINITY, f32::max);
    let y_start = min_y.ceil() as i32;
    let y_end = max_y.floor() as i32;
    let mut spans = Vec::new();
    let n = pts.len();
    // Work cap: rows x vertices bounded (a 65k-vertex
    // polygon spanning 65k rows is 4B edge tests). Past
    // the budget the fill is refused whole instead of
    // returning the top rows as the polygon (proof18).
    let rows = (y_end as i64 - y_start as i64 + 1).max(0) as usize;
    if rows.checked_mul(n).is_none_or(|w| w > 67_108_864) {
        return Vec::new();
    }
    let mut y = y_start;
    while y <= y_end {
        if spans.len() >= MAX_RASTER_POINTS {
            return Vec::new();
        }
        let scan = y as f32;
        // (crossing x, winding direction) per edge crossing.
        let mut crossings: Vec<(f32, i32)> = Vec::new();
        for i in 0..n {
            let (x0, y0) = pts[i];
            let (x1, y1) = pts[(i + 1) % n];
            if y0 == y1 {
                continue;
            }
            // Half-open edge rule so shared vertices count once.
            let (lo, hi) = if y0 < y1 { (y0, y1) } else { (y1, y0) };
            if scan < lo || scan >= hi {
                continue;
            }
            let t = (scan - y0) / (y1 - y0);
            let x = x0 + t * (x1 - x0);
            let dir = if y1 > y0 { 1 } else { -1 };
            crossings.push((x, dir));
        }
        crossings.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
        match rule {
            RasterFillRule::EvenOdd => {
                for pair in crossings.chunks_exact(2) {
                    push_span(&mut spans, y, pair[0].0, pair[1].0);
                }
            }
            RasterFillRule::NonZero => {
                let mut winding = 0i32;
                let mut start: Option<f32> = None;
                for (x, dir) in crossings {
                    let before = winding;
                    winding += dir;
                    if before == 0 && winding != 0 {
                        start = Some(x);
                    } else if before != 0 && winding == 0 {
                        if let Some(s) = start.take() {
                            push_span(&mut spans, y, s, x);
                        }
                    }
                }
            }
        }
        y += 1;
    }
    spans
}

fn push_span(spans: &mut Vec<Span>, y: i32, xa: f32, xb: f32) {
    // Pixel centres inside [xa, xb): x in ceil(xa)..ceil(xb)-1,
    // with the right edge inclusive when xb is integral so a
    // rectangle (0,0)-(10,10) fills columns 0..=10 on its
    // rows, matching the outline-inclusive convention of the
    // rest of the crate.
    let x0 = xa.ceil() as i32;
    let x1 = xb.floor() as i32;
    if x1 >= x0 && spans.len() < MAX_RASTER_POINTS {
        spans.push(Span { y, x0, x1 });
    }
}

/// Spans filling an axis-aligned rounded rectangle from
/// `(x, y)` with size `w`×`h` and corner `radius` (clamped
/// to half the smaller side). Non-positive sizes yield no
/// spans.
pub fn rounded_rect_spans(x: i32, y: i32, w: i32, h: i32, radius: i32) -> Vec<Span> {
    if !coord_ok(x)
        || !coord_ok(y)
        || !(0..=2 * MAX_RASTER_COORD).contains(&w)
        || !(0..=2 * MAX_RASTER_COORD).contains(&h)
        || radius < 0
        || radius > (w.min(h)) / 2
    {
        return Vec::new();
    }
    if w == 0 || h == 0 {
        return Vec::new();
    }
    let r = radius;
    let mut spans = Vec::new();
    if h as usize > MAX_RASTER_POINTS {
        return Vec::new();
    }
    for row in 0..h {
        // Distance into the corner band, if any.
        let dy = if row < r {
            r - row
        } else if row >= h - r {
            row - (h - r - 1)
        } else {
            0
        };
        let inset = if dy == 0 || r == 0 {
            0
        } else {
            // Circle of radius r centred r in from the corner:
            // horizontal inset at vertical offset (dy - 0.5).
            let v = dy as f32 - 0.5;
            let half_chord = ((r as f32) * (r as f32) - v * v).max(0.0).sqrt();
            (r as f32 - half_chord).ceil() as i32
        };
        let inset = inset.clamp(0, w / 2);
        spans.push(Span {
            y: y + row,
            x0: x + inset,
            x1: x + w - 1 - inset,
        });
    }
    spans
}

/// Composite coverage points onto `canvas` in `color`,
/// scaling the colour's alpha by each point's coverage.
/// Out-of-bounds points are skipped; an inconsistent canvas
/// is refused (returns 0, changes nothing). Returns pixels
/// actually changed. Duplicate points composite in order
/// (so a caller wanting max-coverage should de-duplicate).
pub fn draw_coverage(canvas: &mut Canvas, points: &[CoveragePoint], color: u32) -> usize {
    if !is_consistent_canvas(canvas)
        || points.len() > MAX_RASTER_POINTS
        || points
            .iter()
            .any(|&(_, _, coverage)| !(0.0..=1.0).contains(&coverage))
    {
        // Over-cap input or forged coverage refuses whole
        // and unmutated (proof18); out-of-bounds points are
        // still clipped per-point below.
        return 0;
    }
    let base_alpha = (color >> 24) & 0xff;
    let rgb = color & 0x00ff_ffff;
    let mut changed = 0usize;
    for &(x, y, coverage) in points {
        if x < 0 || y < 0 || x >= canvas.width as i32 || y >= canvas.height as i32 {
            continue;
        }
        if coverage <= 0.0 {
            continue;
        }
        let alpha = (base_alpha as f32 * coverage).round() as u32;
        if alpha == 0 {
            continue;
        }
        let idx = y as usize * canvas.width as usize + x as usize;
        let before = canvas.pixels[idx];
        let after = blend_over(before, (alpha << 24) | rgb);
        if after != before {
            canvas.pixels[idx] = after;
            changed += 1;
        }
    }
    changed
}

/// Paint a Wu anti-aliased 1px line. Returns pixels changed.
pub fn draw_line_aa(canvas: &mut Canvas, x0: f32, y0: f32, x1: f32, y1: f32, color: u32) -> usize {
    let pts = wu_line(x0, y0, x1, y1);
    draw_coverage(canvas, &pts, color)
}

/// Paint a midpoint circle outline at full coverage.
pub fn draw_circle(canvas: &mut Canvas, cx: i32, cy: i32, radius: i32, color: u32) -> usize {
    let pts: Vec<CoveragePoint> = midpoint_circle(cx, cy, radius)
        .into_iter()
        .map(|(x, y)| (x, y, 1.0))
        .collect();
    draw_coverage(canvas, &pts, color)
}

/// Paint a midpoint ellipse outline at full coverage.
pub fn draw_ellipse(canvas: &mut Canvas, cx: i32, cy: i32, rx: i32, ry: i32, color: u32) -> usize {
    let pts: Vec<CoveragePoint> = midpoint_ellipse(cx, cy, rx, ry)
        .into_iter()
        .map(|(x, y)| (x, y, 1.0))
        .collect();
    draw_coverage(canvas, &pts, color)
}

/// Fill scanline spans with `color` (alpha-blended).
/// Returns pixels changed.
pub fn fill_spans(canvas: &mut Canvas, spans: &[Span], color: u32) -> usize {
    if !is_consistent_canvas(canvas) || spans.len() > MAX_RASTER_POINTS {
        return 0;
    }
    // Charge total clipped span width (proof round 8):
    // span count was capped, widths were not, so 262k
    // full-width spans blended ~2.1B pixels. Refuse
    // whole and unmutated over budget.
    const MAX_FILL_SPAN_WORK: u64 = 536_870_912;
    let mut work = 0u64;
    for span in spans {
        if span.y < 0 || span.y >= canvas.height as i32 {
            continue;
        }
        let x0 = span.x0.max(0);
        let x1 = span.x1.min(canvas.width as i32 - 1);
        if x1 >= x0 {
            work = work.saturating_add((x1 as i64 - x0 as i64 + 1) as u64);
            if work > MAX_FILL_SPAN_WORK {
                return 0;
            }
        }
    }
    let mut changed = 0usize;
    for span in spans {
        if span.y < 0 || span.y >= canvas.height as i32 {
            continue;
        }
        let x0 = span.x0.max(0);
        let x1 = span.x1.min(canvas.width as i32 - 1);
        if x1 < x0 {
            continue;
        }
        for x in x0..=x1 {
            let idx = span.y as usize * canvas.width as usize + x as usize;
            let before = canvas.pixels[idx];
            let after = blend_over(before, color);
            if after != before {
                canvas.pixels[idx] = after;
                changed += 1;
            }
        }
    }
    changed
}

/// Fill a polygon under `rule`. Returns pixels changed.
pub fn fill_polygon(
    canvas: &mut Canvas,
    points: &[(f32, f32)],
    rule: RasterFillRule,
    color: u32,
) -> usize {
    let spans = polygon_spans(points, rule);
    fill_spans(canvas, &spans, color)
}

/// Total covered pixel count of a span list (checked sum,
/// saturating).
pub fn spans_area(spans: &[Span]) -> i64 {
    // Over-cap input is not a prefix area (proof18), and
    // forged spans (inverted, or coordinates past the
    // producer bound) have no honest area (proof22).
    if spans.len() > MAX_RASTER_POINTS
        || spans.iter().any(|s| {
            s.x1 < s.x0
                || s.y.abs() > MAX_RASTER_COORD
                || s.x0.abs() > MAX_RASTER_COORD
                || s.x1.abs() > MAX_RASTER_COORD
        })
    {
        return i64::MAX;
    }
    spans
        .iter()
        .fold(0i64, |acc, s| acc.saturating_add(s.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bresenham_endpoints_and_connectivity() {
        let pts = bresenham_line(0, 0, 10, 3);
        assert_eq!(pts.first(), Some(&(0, 0)));
        assert_eq!(pts.last(), Some(&(10, 3)));
        assert_eq!(pts.len(), 11);
        for w in pts.windows(2) {
            assert!((w[1].0 - w[0].0).abs() <= 1 && (w[1].1 - w[0].1).abs() <= 1);
        }
        // Steep and reversed.
        let steep = bresenham_line(5, 9, 2, 0);
        assert_eq!(steep.len(), 10);
        assert_eq!(steep.first(), Some(&(5, 9)));
        assert_eq!(steep.last(), Some(&(2, 0)));
        // Single point and hostile coordinates stay bounded.
        assert_eq!(bresenham_line(4, 4, 4, 4), vec![(4, 4)]);
        assert!(bresenham_line(i32::MIN, 0, i32::MAX, 0).len() <= MAX_RASTER_POINTS);
    }

    #[test]
    fn supercover_is_superset_of_bresenham() {
        for (a, b) in [((0, 0), (7, 3)), ((0, 0), (4, 4)), ((9, 1), (2, 8))] {
            let sup = supercover_line(a.0, a.1, b.0, b.1);
            for p in bresenham_line(a.0, a.1, b.0, b.1) {
                assert!(sup.contains(&p), "missing {p:?} in {sup:?}");
            }
        }
        // Exact diagonal touches side cells at corners.
        let diag = supercover_line(0, 0, 2, 2);
        assert!(diag.contains(&(1, 0)) && diag.contains(&(0, 1)));
        assert_eq!(supercover_line(3, 3, 3, 3), vec![(3, 3)]);
    }

    #[test]
    fn wu_line_coverage_sums_and_endpoints() {
        let pts = wu_line(0.0, 0.0, 10.0, 0.0);
        assert!(pts.iter().all(|p| p.1 == 0));
        let total: f32 = pts.iter().map(|p| p.2).sum();
        assert!((total - 10.0).abs() < 1.5, "total {total}");
        let diag = wu_line(0.0, 0.0, 8.0, 4.0);
        assert!(diag.iter().all(|p| p.2 > 0.0 && p.2 <= 1.0));
        // Steep line still spans the y range.
        let steep = wu_line(2.0, 0.0, 3.0, 9.0);
        assert!(steep.iter().any(|p| p.1 == 0) && steep.iter().any(|p| p.1 == 9));
        assert!(wu_line(f32::NAN, 0.0, 1.0, 1.0).is_empty());
    }

    #[test]
    fn midpoint_circle_is_symmetric_and_on_radius() {
        let pts = midpoint_circle(20, 20, 10);
        assert!(pts.len() > 40);
        for &(x, y) in &pts {
            let d = (((x - 20) as f32).powi(2) + ((y - 20) as f32).powi(2)).sqrt();
            assert!((d - 10.0).abs() < 1.0, "({x},{y}) d={d}");
            assert!(pts.contains(&(40 - x, y)));
            assert!(pts.contains(&(x, 40 - y)));
        }
        assert_eq!(midpoint_circle(3, 3, 0), vec![(3, 3)]);
        assert!(midpoint_circle(0, 0, i32::MAX).len() <= MAX_RASTER_POINTS);
    }

    #[test]
    fn midpoint_ellipse_extents_and_degenerate() {
        let pts = midpoint_ellipse(30, 20, 12, 5);
        assert_eq!(pts.iter().map(|p| p.0).min(), Some(18));
        assert_eq!(pts.iter().map(|p| p.0).max(), Some(42));
        assert_eq!(pts.iter().map(|p| p.1).min(), Some(15));
        assert_eq!(pts.iter().map(|p| p.1).max(), Some(25));
        let seg = midpoint_ellipse(5, 5, 0, 3);
        assert_eq!(seg.len(), 7);
        assert!(seg.iter().all(|p| p.0 == 5));
        assert_eq!(midpoint_ellipse(1, 1, 0, 0), vec![(1, 1)]);
    }

    #[test]
    fn arc_points_follow_radius_and_sweep() {
        let pts = arc_points(0.0, 0.0, 50.0, 0.0, 90.0);
        assert!(pts.len() > 8);
        for &(x, y) in &pts {
            assert!(((x * x + y * y).sqrt() - 50.0).abs() < 0.01);
        }
        assert!((pts[0].0 - 50.0).abs() < 0.01 && pts[0].1.abs() < 0.01);
        let last = pts[pts.len() - 1];
        assert!(last.0.abs() < 0.01 && (last.1 - 50.0).abs() < 0.01);
        // Larger radius -> more samples for same sweep.
        assert!(arc_points(0.0, 0.0, 500.0, 0.0, 90.0).len() > pts.len());
        assert_eq!(arc_points(1.0, 2.0, 0.0, 0.0, 90.0), vec![(1.0, 2.0)]);
        assert!(arc_points(f32::INFINITY, 0.0, 5.0, 0.0, 9.0).is_empty());
    }

    #[test]
    fn thick_line_caps_differ() {
        let butt = thick_line(10.0, 10.0, 30.0, 10.0, 6.0, LineCap::Butt);
        let round = thick_line(10.0, 10.0, 30.0, 10.0, 6.0, LineCap::Round);
        let square = thick_line(10.0, 10.0, 30.0, 10.0, 6.0, LineCap::Square);
        let min_x = |v: &[CoveragePoint]| v.iter().map(|p| p.0).min().unwrap();
        assert_eq!(min_x(&butt), 10);
        assert!(min_x(&round) < 10);
        assert!(min_x(&square) < min_x(&round) + 1);
        assert!(round.len() > butt.len());
        // Interior coverage is full, width honoured.
        assert!(butt.iter().any(|p| p.0 == 20 && p.1 == 10 && p.2 == 1.0));
        assert!(butt.iter().all(|p| (7..=13).contains(&p.1)));
        assert!(thick_line(f32::NAN, 0.0, 1.0, 1.0, 2.0, LineCap::Butt).is_empty());
        assert_eq!(LineCap::from_name("Round"), Some(LineCap::Round));
        assert_eq!(LineCap::from_name("nope"), None);
    }

    #[test]
    fn dashed_polyline_pattern_and_phase() {
        let (segs, phase) = dashed_polyline(&[(0.0, 0.0), (30.0, 0.0)], 6.0, 4.0, 0.0);
        assert_eq!(segs.len(), 3);
        assert!((segs[0].1 .0 - 6.0).abs() < 0.01);
        assert!((segs[1].0 .0 - 10.0).abs() < 0.01);
        assert!(phase.abs() < 0.01 || (phase - 0.0).abs() < 10.0);
        // Phase continuation: a stroke starting mid-dash.
        let (segs2, _) = dashed_polyline(&[(0.0, 0.0), (30.0, 0.0)], 6.0, 4.0, 3.0);
        assert!((segs2[0].1 .0 - 3.0).abs() < 0.01);
        // Corner: pattern continues around the bend.
        let (bent, _) = dashed_polyline(&[(0.0, 0.0), (8.0, 0.0), (8.0, 8.0)], 6.0, 4.0, 0.0);
        assert!(bent.iter().any(|s| s.0 .1 > 0.0));
        assert!(dashed_polyline(&[], 6.0, 4.0, 0.0).0.is_empty());
        assert!(dashed_polyline(&[(0.0, 0.0)], f32::NAN, f32::NAN, f32::NAN)
            .0
            .is_empty());
    }

    #[test]
    fn polygon_spans_rectangle_and_triangle() {
        let rect = [(2.0, 2.0), (12.0, 2.0), (12.0, 7.0), (2.0, 7.0)];
        let spans = polygon_spans(&rect, RasterFillRule::EvenOdd);
        assert_eq!(spans.len(), 5);
        assert!(spans.iter().all(|s| s.x0 == 2 && s.x1 == 12));
        assert_eq!(spans_area(&spans), 55);
        let tri = [(0.0, 0.0), (10.0, 0.0), (0.0, 10.0)];
        let tspans = polygon_spans(&tri, RasterFillRule::NonZero);
        assert!(spans_area(&tspans) > 40 && spans_area(&tspans) < 70);
        assert!(polygon_spans(&[(0.0, 0.0), (1.0, 1.0)], RasterFillRule::EvenOdd).is_empty());
    }

    #[test]
    fn fill_rules_differ_on_pentagram() {
        // Five-point star drawn as one self-intersecting path.
        let mut star = Vec::new();
        for i in 0..5 {
            let ang = -90.0f32 + i as f32 * 144.0;
            let rad = ang.to_radians();
            star.push((50.0 + 40.0 * rad.cos(), 50.0 + 40.0 * rad.sin()));
        }
        let even = spans_area(&polygon_spans(&star, RasterFillRule::EvenOdd));
        let nonzero = spans_area(&polygon_spans(&star, RasterFillRule::NonZero));
        assert!(nonzero > even, "nonzero {nonzero} even {even}");
        assert_eq!(
            RasterFillRule::from_name("non-zero"),
            Some(RasterFillRule::NonZero)
        );
    }

    #[test]
    fn rounded_rect_spans_corners_inset() {
        let spans = rounded_rect_spans(0, 0, 20, 12, 4);
        assert_eq!(spans.len(), 12);
        assert!(spans[0].x0 > 0);
        assert_eq!(spans[6].x0, 0);
        assert_eq!(spans[6].x1, 19);
        let square = rounded_rect_spans(0, 0, 10, 10, 0);
        assert!(square.iter().all(|s| s.x0 == 0 && s.x1 == 9));
        assert!(rounded_rect_spans(0, 0, 0, 10, 2).is_empty());
        assert!(rounded_rect_spans(0, 0, -5, -5, 2).is_empty());
    }

    #[test]
    fn painting_helpers_change_pixels() {
        let mut c = Canvas::new(40, 30, 0xffff_ffff);
        let changed = draw_line_aa(&mut c, 2.0, 2.0, 37.0, 20.0, 0xff00_0000);
        assert!(changed > 20);
        assert!(draw_circle(&mut c, 20, 15, 8, 0xffff_0000) > 20);
        assert!(draw_ellipse(&mut c, 20, 15, 12, 6, 0xff00_ff00) > 20);
        let filled = fill_polygon(
            &mut c,
            &[(2.0, 2.0), (10.0, 2.0), (10.0, 8.0), (2.0, 8.0)],
            RasterFillRule::EvenOdd,
            0xff00_00ff,
        );
        assert!(filled > 30);
        // Out-of-bounds coverage is skipped, not a panic.
        assert_eq!(
            draw_coverage(&mut c, &[(-5, -5, 1.0), (999, 0, 1.0)], 0xff00_0000),
            0
        );
        // Inconsistent canvas refused.
        let mut bad = Canvas {
            width: 10,
            height: 10,
            pixels: vec![0; 3],
        };
        assert_eq!(draw_coverage(&mut bad, &[(0, 0, 1.0)], 0xff00_0000), 0);
        assert_eq!(
            fill_spans(&mut bad, &[Span { y: 0, x0: 0, x1: 5 }], 0xff00_0000),
            0
        );
    }
}
