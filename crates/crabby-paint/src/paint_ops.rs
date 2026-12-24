//! Brush dynamics and gradient fills for Crabby Paint.
//!
//! The base [`Canvas::stamp`]/`stroke` are fixed-radius. This module
//! adds the dynamics a drawing app is expected to have, as pure
//! functions over a canvas so they are unit-testable without a window:
//!
//! - **Pressure** (stylus, 0..=1; mouse reports 1.0) can drive radius
//!   and/or opacity.
//! - **Velocity thinning**: fast strokes taper, like ink/marker tools.
//! - **Spacing**: stamps are interpolated along the path at a fraction
//!   of the radius, so fast pointer motion leaves no gaps and slow
//!   motion does not pile up alpha.
//! - **Taper**: optional fade-in/out over the first/last fraction of
//!   the stroke's arc length.
//! - **Stabilizer**: exponential smoothing of incoming points
//!   (pull-string lite) for shaky hands / trackpads.
//! - **Gradient fill**: linear (any angle) and radial, multi-stop,
//!   optionally clipped to a [`Selection`].
//!
//! Honest limits: no tilt/rotation dynamics, no textured tips, and
//! pressure is only as real as the platform layer reports it.
//! Parameters outside their documented ranges are refused
//! (proof24; [`BrushDynamics::clamped`] is the explicit
//! repair opt-in), non-finite coordinates are skipped rather
//! than poisoning the canvas, and a
//! single dynamic stroke lays at most [`MAX_STROKE_STAMPS`]
//! stamps, so hostile point lists cannot hang the app.

use crate::canvas::{blend_over, clamp_or, clip_segment, Canvas};
use crate::document::Selection;
use crate::imaging::is_consistent_canvas;

/// One sampled pointer point along a stroke.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StrokePoint {
    pub x: f32,
    pub y: f32,
    /// Stylus pressure 0..=1 (1.0 for mouse/touch without pressure).
    pub pressure: f32,
    /// Milliseconds since the previous point (for velocity). 0 = unknown.
    pub dt_ms: f32,
}

impl StrokePoint {
    pub fn new(x: f32, y: f32) -> Self {
        Self {
            x,
            y,
            pressure: 1.0,
            dt_ms: 0.0,
        }
    }
    pub fn with_pressure(x: f32, y: f32, pressure: f32, dt_ms: f32) -> Self {
        Self {
            x,
            y,
            pressure: clamp_or(pressure, 0.0, 1.0, 0.0),
            dt_ms: if dt_ms.is_finite() {
                dt_ms.max(0.0)
            } else {
                0.0
            },
        }
    }
}

/// Dynamic brush parameters. Defaults = the plain fixed brush.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BrushDynamics {
    pub radius: f32,
    pub hardness: f32,
    /// Overall opacity multiplier 0..=1.
    pub opacity: f32,
    /// Stamp spacing as a fraction of radius (0.05..=1.0).
    pub spacing: f32,
    /// 0 = pressure ignored for size, 1 = radius scales fully with it.
    pub pressure_size: f32,
    /// 0 = pressure ignored for opacity, 1 = alpha scales fully with it.
    pub pressure_opacity: f32,
    /// 0..=1: how much fast movement thins the stroke.
    pub velocity_thinning: f32,
    /// Fraction of arc length over which the stroke tapers in (0..=0.5).
    pub taper_in: f32,
    /// Fraction of arc length over which the stroke tapers out (0..=0.5).
    pub taper_out: f32,
    /// Minimum radius factor, so pressure 0 still leaves a hairline
    /// instead of vanishing (mainstream brushes keep a floor).
    pub min_factor: f32,
}

impl Default for BrushDynamics {
    fn default() -> Self {
        Self {
            radius: 6.0,
            hardness: 0.85,
            opacity: 1.0,
            spacing: 0.25,
            pressure_size: 0.0,
            pressure_opacity: 0.0,
            velocity_thinning: 0.0,
            taper_in: 0.0,
            taper_out: 0.0,
            min_factor: 0.08,
        }
    }
}

impl BrushDynamics {
    pub fn clamped(self) -> Self {
        // NaN fields fall back to the plain-brush defaults
        // instead of propagating into radius/alpha.
        let d = BrushDynamics::default();
        Self {
            radius: clamp_or(self.radius, 0.5, 256.0, d.radius),
            hardness: clamp_or(self.hardness, 0.0, 1.0, d.hardness),
            opacity: clamp_or(self.opacity, 0.0, 1.0, d.opacity),
            spacing: clamp_or(self.spacing, 0.05, 1.0, d.spacing),
            pressure_size: clamp_or(self.pressure_size, 0.0, 1.0, d.pressure_size),
            pressure_opacity: clamp_or(self.pressure_opacity, 0.0, 1.0, d.pressure_opacity),
            velocity_thinning: clamp_or(self.velocity_thinning, 0.0, 1.0, d.velocity_thinning),
            taper_in: clamp_or(self.taper_in, 0.0, 0.5, d.taper_in),
            taper_out: clamp_or(self.taper_out, 0.0, 0.5, d.taper_out),
            min_factor: clamp_or(self.min_factor, 0.0, 1.0, d.min_factor),
        }
    }

    /// True when every field is already inside its
    /// documented range, i.e. `clamped()` would not change
    /// it. Consumers refuse an invalid dynamics instead of
    /// silently applying the clamped different brush
    /// (proof24).
    pub(crate) fn is_valid(self) -> bool {
        self.clamped() == self
    }

    /// Radius/alpha factors for one stamp. Invalid dynamics
    /// or arguments refuse as `(NaN, NaN)` (proof24).
    /// `speed_px_per_ms` is the local pointer speed, `arc_frac` the
    /// 0..=1 position along the whole stroke (for taper).
    pub fn factors(&self, pressure: f32, speed_px_per_ms: f32, arc_frac: f32) -> (f32, f32) {
        if !self.is_valid()
            || !(0.0..=1.0).contains(&pressure)
            || !speed_px_per_ms.is_finite()
            || speed_px_per_ms < 0.0
            || !(0.0..=1.0).contains(&arc_frac)
        {
            return (f32::NAN, f32::NAN);
        }
        let d = *self;
        let p = pressure;
        let size_p = 1.0 - d.pressure_size + d.pressure_size * p;
        let alpha_p = 1.0 - d.pressure_opacity + d.pressure_opacity * p;
        // Velocity: 0 px/ms = full, >= 4 px/ms = maximally thinned.
        let v = (speed_px_per_ms / 4.0).clamp(0.0, 1.0);
        let size_v = 1.0 - d.velocity_thinning * 0.75 * v;
        // Taper envelopes (smoothstep-ish linear ramps).
        let mut taper = 1.0f32;
        if d.taper_in > 0.0 && arc_frac < d.taper_in {
            taper = taper.min(arc_frac / d.taper_in);
        }
        if d.taper_out > 0.0 && arc_frac > 1.0 - d.taper_out {
            taper = taper.min((1.0 - arc_frac) / d.taper_out);
        }
        let taper = taper.clamp(0.0, 1.0);
        let radius =
            (d.radius * size_p * size_v * (d.min_factor + (1.0 - d.min_factor) * taper)).max(0.4);
        let alpha = (d.opacity * alpha_p * taper).clamp(0.0, 1.0);
        (radius, alpha)
    }
}

/// Exponential point stabilizer: each output point moves a fraction
/// `1 - smoothing` of the way to the raw point. `smoothing` 0 = raw,
/// approaching 1 = very lazy (call [`Stabilizer::finish`] on pen-up
/// to flush the tail so the stroke ends where the user lifted).
#[derive(Clone, Copy, Debug)]
pub struct Stabilizer {
    pub smoothing: f32,
    current: Option<(f32, f32)>,
}

impl Stabilizer {
    pub fn new(smoothing: f32) -> Self {
        // Stored as given: sanitising here hid the bad
        // request from push/finish, which refuse an
        // out-of-range smoothing as NaN/empty (proof24).
        Self {
            smoothing,
            current: None,
        }
    }
    fn smoothing_valid(&self) -> bool {
        (0.0..=0.95).contains(&self.smoothing)
    }
    pub fn push(&mut self, x: f32, y: f32) -> (f32, f32) {
        if !self.smoothing_valid() {
            return (f32::NAN, f32::NAN);
        }
        if !x.is_finite() || !y.is_finite() {
            // Never let a non-finite sample poison the state:
            // report the last good point (or the sample itself
            // when there is none, so callers can skip it).
            return self.current.unwrap_or((x, y));
        }
        // `smoothing` is a public field; re-validate on use.
        let k = 1.0 - self.smoothing;
        let out = match self.current {
            None => (x, y),
            // f64 step: opposite-extreme coordinates
            // overflowed the f32 difference to infinity.
            Some((cx, cy)) => (
                (cx as f64 + (x as f64 - cx as f64) * k as f64) as f32,
                (cy as f64 + (y as f64 - cy as f64) * k as f64) as f32,
            ),
        };
        self.current = Some(out);
        out
    }
    /// Remaining points to reach (x, y) exactly, for pen-up flush.
    pub fn finish(&mut self, x: f32, y: f32) -> Vec<(f32, f32)> {
        if !self.smoothing_valid() {
            return Vec::new();
        }
        if !x.is_finite() || !y.is_finite() {
            self.current = None;
            return Vec::new();
        }
        let mut pts = Vec::new();
        // Iterate to the endpoint, not a fixed 64 points:
        // at smoothing 0.95 a long stroke's flush was
        // truncated tens of thousands of pixels short and
        // the tail silently lost (proof24). The cap only
        // bounds pathological opposite-extreme coordinates;
        // smoothing 0.95 needs ~1.8k steps across the whole
        // finite f32 range.
        for _ in 0..8192 {
            let (cx, cy) = self.push(x, y);
            pts.push((cx, cy));
            if (cx - x).abs() < 0.05 && (cy - y).abs() < 0.05 {
                break;
            }
            // f32 spacing near a large endpoint can exceed
            // the remaining step, stalling convergence short
            // of it; snap the last sub-pixel remainder exact.
            if (cx as f64 - x as f64).abs() < 1.0 && (cy as f64 - y as f64).abs() < 1.0 {
                pts.push((x, y));
                break;
            }
        }
        self.current = None;
        pts
    }
    pub fn reset(&mut self) {
        self.current = None;
    }
}

/// Most stamps one dynamic stroke will lay. A full diagonal
/// of the largest canvas at minimum spacing needs ~23k, so
/// this only bites on hostile/runaway point lists.
pub const MAX_STROKE_STAMPS: usize = 262_144;

/// Most canvas-clipped stamp-bbox pixels one dynamic stroke
/// will visit. Stamp count and radius were capped
/// separately; their product was not (262k radius-256
/// stamps is ~69B pixel visits). Over-budget strokes are
/// refused whole and unmutated (proof round 8).
pub const MAX_STROKE_WORK: u64 = 536_870_912;

/// Most stamp-grid attempts (including zero-alpha and
/// off-canvas attempts that lay nothing) one dynamic
/// stroke will walk. Attempts returned before either
/// budget above was charged, so a hostile point list
/// could walk the grid unboundedly while laying nothing
/// (proof round 12). Over-budget strokes refuse whole
/// and unmutated, like the other budgets.
pub const MAX_STROKE_ATTEMPTS: usize = 1_048_576;

/// Draw a dynamic stroke through `points`, interpolating stamps at
/// the configured spacing. Returns the number of stamps actually
/// laid (zero-alpha taper stamps are not counted). A single point
/// is a dot (taper does not erase a deliberate dot: arc fraction
/// is treated as mid-stroke).
///
/// Segments with non-finite endpoints are skipped, and each
/// segment is clipped to the canvas grown by the brush radius
/// before interpolating, so a stroke that starts far off-canvas
/// still paints its visible part promptly instead of stepping
/// through empty space. The endpoint stamp is not duplicated
/// when interpolation already landed on it (which used to
/// double-darken translucent stroke ends). Stamps are
/// planned and charged against [`MAX_STROKE_WORK`] before
/// painting; an over-budget stroke returns 0 unmutated.
pub fn stroke_dynamic(
    canvas: &mut Canvas,
    points: &[StrokePoint],
    color: u32,
    dynamics: BrushDynamics,
) -> usize {
    // Invalid dynamics / forged point fields refuse whole
    // and unmutated instead of painting the clamped/defaulted
    // different stroke (proof24). Non-finite coordinates keep
    // their pinned skip-segment behaviour.
    if !dynamics.is_valid()
        || points
            .iter()
            .any(|p| !(0.0..=1.0).contains(&p.pressure) || !p.dt_ms.is_finite() || p.dt_ms < 0.0)
    {
        return 0;
    }
    let d = dynamics;
    if points.is_empty()
        || points.len() > 1_048_576
        || d.opacity <= 0.0
        || color >> 24 == 0
        || !canvas.is_consistent()
    {
        return 0;
    }
    // Cumulative arc length for taper fractions. Non-finite
    // segments contribute no length and are skipped below.
    // Arc lengths in f64: at 1e9 coordinates an f32 arc
    // cannot even represent one spacing step, so the stamp
    // grid would stop advancing.
    let mut seg_len = Vec::with_capacity(points.len());
    let mut total = 0.0f64;
    for w in points.windows(2) {
        let l = ((w[1].x as f64 - w[0].x as f64).powi(2) + (w[1].y as f64 - w[0].y as f64).powi(2))
            .sqrt();
        let l = if l.is_finite() { l } else { 0.0 };
        seg_len.push(l);
        total += l;
    }
    let mut stamps = 0usize;
    // Plan first, paint after: the stamps x stamp-area
    // product is charged against MAX_STROKE_WORK before
    // the canvas is touched, so an over-budget stroke
    // refuses whole instead of drawing a prefix.
    let mut plan: Vec<(f32, f32, f32, u32)> = Vec::new();
    let mut work = 0u64;
    let over_budget = std::cell::Cell::new(false);
    // Stamp-cap truncation refuses whole like the work
    // budget: painting a prefix and returning the cap
    // reported partial work as success (proof 11).
    let truncated = std::cell::Cell::new(false);
    let (cw, ch) = (canvas.width as f64, canvas.height as f64);
    // Returns whether a stamp was planned; caller counts.
    let mut stamp_at =
        |x: f32, y: f32, pressure: f32, speed: f32, arc: f64, stamps_so_far: usize| -> bool {
            if over_budget.get() || truncated.get() {
                return false;
            }
            let frac = if total > 0.0 {
                (arc / total) as f32
            } else {
                0.5
            };
            let (radius, alpha) = d.factors(pressure, speed, frac);
            if alpha <= 0.003 {
                return false;
            }
            let base_a = ((color >> 24) & 0xff) as f32;
            let a = (base_a * alpha).round() as u32;
            if a == 0 {
                return false;
            }
            let x0 = (x as f64 - radius as f64).floor().max(0.0);
            let x1 = (x as f64 + radius as f64).ceil().min(cw);
            let y0 = (y as f64 - radius as f64).floor().max(0.0);
            let y1 = (y as f64 + radius as f64).ceil().min(ch);
            // A stamp whose clipped footprint is empty
            // paints nothing and must not count (an
            // off-canvas dot reported 1 stamp laid).
            if x1 <= x0 || y1 <= y0 {
                return false;
            }
            if stamps_so_far >= MAX_STROKE_STAMPS {
                truncated.set(true);
                return false;
            }
            let area = ((x1 - x0).max(0.0) * (y1 - y0).max(0.0)) as u64;
            work = work.saturating_add(area);
            if work > MAX_STROKE_WORK {
                over_budget.set(true);
                return false;
            }
            plan.push((x, y, radius, (color & 0x00ff_ffff) | (a << 24)));
            true
        };
    let step = (d.radius * d.spacing).max(0.5) as f64;
    let margin = d.radius + 1.0;
    let mut attempts = 0usize;
    let mut arc = 0.0f64;
    // Arc distance of the next interpolated stamp; the first
    // stamp sits at arc 0 (or is skipped by taper/clipping).
    let mut next = 0.0f64;
    let mut last_stamped_arc = f64::NEG_INFINITY;
    for (i, w) in points.windows(2).enumerate() {
        let (a, b) = (w[0], w[1]);
        let len = seg_len[i];
        if len <= 0.0 {
            continue;
        }
        let speed = if b.dt_ms.is_finite() && b.dt_ms > 0.0 {
            // Saturate the computed speed: a huge segment in
            // a tiny dt overflowed f32 to infinity, which
            // factors() now refuses (proof24).
            ((len / b.dt_ms as f64) as f32).min(1.0e6)
        } else {
            0.0
        };
        if let Some((t0, t1)) = clip_segment(
            a.x,
            a.y,
            b.x,
            b.y,
            -margin,
            -margin,
            canvas.width as f32 + margin,
            canvas.height as f32 + margin,
        ) {
            // Jump the stamp grid to the visible part of the
            // segment, keeping the spacing phase.
            let visible_start = arc + t0 * len;
            if next < visible_start {
                next = (visible_start / step).ceil() * step;
            }
            let visible_end = arc + t1 * len;
            while next <= visible_end {
                attempts += 1;
                if attempts > MAX_STROKE_ATTEMPTS {
                    // Stamps so far exist only in `plan`;
                    // the canvas is painted after planning,
                    // so returning here discards the whole
                    // stroke unmutated, painted prefix
                    // included.
                    return 0;
                }
                let t = (next - arc) / len;
                let x = (a.x as f64 + (b.x as f64 - a.x as f64) * t) as f32;
                let y = (a.y as f64 + (b.y as f64 - a.y as f64) * t) as f32;
                let pa = clamp_or(a.pressure, 0.0, 1.0, 0.0);
                let pb = clamp_or(b.pressure, 0.0, 1.0, 0.0);
                if stamp_at(x, y, pa + (pb - pa) * t as f32, speed, next, stamps) {
                    stamps += 1;
                    last_stamped_arc = next;
                }
                next += step;
                if over_budget.get() || truncated.get() {
                    return 0;
                }
            }
        }
        arc += len;
    }
    // Land a final stamp at the exact end point, unless the
    // grid already put one there (or taper erased it).
    if points.len() == 1 || total <= 0.0 {
        // A dot: one point, or several coincident points.
        let p = points[0];
        if p.x.is_finite() && p.y.is_finite() {
            if stamp_at(p.x, p.y, p.pressure, 0.0, 0.0, stamps) {
                stamps += 1;
            }
        }
    } else if (total - last_stamped_arc).abs() > 1e-4 {
        let last = points[points.len() - 1];
        if last.x.is_finite() && last.y.is_finite() {
            if stamp_at(last.x, last.y, last.pressure, 0.0, total, stamps) {
                stamps += 1;
            }
        }
    }
    if over_budget.get() || truncated.get() {
        return 0;
    }
    for (x, y, radius, stamp_color) in plan {
        canvas.stamp(x, y, radius, stamp_color, d.hardness);
    }
    stamps
}

/// Gradient shape.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum GradientKind {
    /// `angle_deg`: 0 = left-to-right, 90 = top-to-bottom.
    Linear { angle_deg: f32 },
    /// Centered on the fill region, radius = half the diagonal.
    Radial,
    /// Angular sweep around the region centre: `t` is the
    /// clockwise angle from `angle_deg` (0 = pointing right,
    /// 90 = pointing down, screen coordinates), divided by
    /// 360. The seam at the start angle is a hard edge unless
    /// the first/last stops match.
    Conic { angle_deg: f32 },
    /// Diamond: `t` follows Manhattan distance from the
    /// centre, so iso-colour lines are diamonds.
    Diamond,
}

/// How a gradient parameter outside 0..=1 (or scaled by
/// `cycles` in [`gradient_fill_ex`]) maps back into range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GradientRepeat {
    /// Ends extend flat (the classic single gradient).
    Clamp,
    /// Sawtooth tiling: `t` wraps every cycle.
    Repeat,
    /// Mirrored tiling: alternate cycles run backwards, so
    /// there is no seam at cycle boundaries.
    Reflect,
}

impl GradientRepeat {
    /// Map a raw gradient parameter into 0..=1.
    pub fn map(self, t: f32) -> f32 {
        if !t.is_finite() {
            return 0.0;
        }
        match self {
            GradientRepeat::Clamp => t.clamp(0.0, 1.0),
            GradientRepeat::Repeat => t.rem_euclid(1.0),
            GradientRepeat::Reflect => {
                let m = t.rem_euclid(2.0);
                if m <= 1.0 {
                    m
                } else {
                    2.0 - m
                }
            }
        }
    }
}

/// Stops sorted by position. A non-finite or out-of-range
/// position refuses the whole gradient (`None`) instead of
/// being dropped/clamped into a different one (proof24).
/// Sorted once per fill: sampling used to re-sort (and
/// allocate) for every pixel.
fn sorted_stops(stops: &[(f32, u32)]) -> Option<Vec<(f32, u32)>> {
    if stops.iter().any(|(p, _)| !(0.0..=1.0).contains(p)) {
        return None;
    }
    let mut sorted: Vec<(f32, u32)> = stops.to_vec();
    sorted.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    Some(sorted)
}

/// Premultiplied interpolation: a transparent stop's stored
/// RGB contributes nothing to semi-transparent samples, and
/// alpha-0 results canonicalise to 0.
fn lerp_premul(c0: u32, c1: u32, t: f32) -> u32 {
    let t = t.clamp(0.0, 1.0);
    let chan = |shift: u32| -> f32 {
        let a0 = ((c0 >> 24) & 0xff) as f32 / 255.0;
        let a1 = ((c1 >> 24) & 0xff) as f32 / 255.0;
        let v0 = ((c0 >> shift) & 0xff) as f32 * a0;
        let v1 = ((c1 >> shift) & 0xff) as f32 * a1;
        v0 + (v1 - v0) * t
    };
    let a =
        ((c0 >> 24) & 0xff) as f32 + (((c1 >> 24) & 0xff) as f32 - ((c0 >> 24) & 0xff) as f32) * t;
    if a <= 0.5 {
        return 0;
    }
    let un = 255.0 / a;
    let pack = |v: f32| (v * un).round().clamp(0.0, 255.0) as u32;
    ((a.round().clamp(0.0, 255.0) as u32) << 24)
        | (pack(chan(16)) << 16)
        | (pack(chan(8)) << 8)
        | pack(chan(0))
}

fn sample_sorted(sorted: &[(f32, u32)], t: f32) -> u32 {
    if sorted.is_empty() || !t.is_finite() {
        return 0;
    }
    let t = t.clamp(0.0, 1.0);
    if t <= sorted[0].0 {
        let c = sorted[0].1;
        return if c >> 24 == 0 { 0 } else { c };
    }
    if t >= sorted[sorted.len() - 1].0 {
        let c = sorted[sorted.len() - 1].1;
        return if c >> 24 == 0 { 0 } else { c };
    }
    // Binary search for the segment containing t.
    let idx = sorted.partition_point(|(p, _)| *p <= t);
    let (p1, c1) = sorted[idx];
    let (p0, c0) = sorted[idx - 1];
    let span = (p1 - p0).max(1e-6);
    lerp_premul(c0, c1, (t - p0) / span)
}

/// Sample a multi-stop gradient at `t` (0..=1). Stops are
/// `(position, argb)` with positions in `0..=1`; they are
/// sorted and the ends extend flat. Empty stops, an invalid
/// stop position, or a non-finite `t` = transparent black.
pub fn gradient_color(stops: &[(f32, u32)], t: f32) -> u32 {
    match sorted_stops(stops) {
        Some(sorted) => sample_sorted(&sorted, t),
        None => 0,
    }
}

/// Fill the canvas (or a selection within it) with a gradient,
/// alpha-blended over existing pixels. Returns pixels written.
/// A non-finite angle fills nothing.
pub fn gradient_fill(
    canvas: &mut Canvas,
    selection: Option<Selection>,
    stops: &[(f32, u32)],
    kind: GradientKind,
) -> usize {
    gradient_fill_ex(
        canvas,
        selection,
        stops,
        kind,
        GradientRepeat::Clamp,
        1.0,
        false,
    )
}

/// [`gradient_fill`] with tiling and dithering depth:
/// `cycles` scales the gradient parameter before `repeat`
/// maps it back into 0..=1 (so `Repeat` with 4 cycles tiles
/// the stops four times across the region; `cycles` outside
/// 0.01..=64 refuses whole and unmutated, proof24). With
/// `dither`, a 4x4 Bayer ordered-dither offset of up to one
/// 8-bit step is added to the parameter, breaking up the
/// visible banding a smooth gradient shows on an 8-bit
/// canvas. For [`GradientKind::Conic`], `cycles` multiplies
/// the sweep (values above 1 wrap the stops around the
/// circle more than once).
pub fn gradient_fill_ex(
    canvas: &mut Canvas,
    selection: Option<Selection>,
    stops: &[(f32, u32)],
    kind: GradientKind,
    repeat: GradientRepeat,
    cycles: f32,
    dither: bool,
) -> usize {
    if !is_consistent_canvas(canvas) {
        return 0;
    }
    let angle = match kind {
        GradientKind::Linear { angle_deg } | GradientKind::Conic { angle_deg } => Some(angle_deg),
        _ => None,
    };
    if let Some(angle_deg) = angle {
        if !angle_deg.is_finite() {
            return 0;
        }
    }
    if !(0.01..=64.0).contains(&cycles) {
        return 0;
    }
    let Some(sorted) = sorted_stops(stops) else {
        return 0;
    };
    if sorted.is_empty() {
        return 0;
    }
    let region = match selection {
        Some(sel) => match sel.clipped(canvas.width, canvas.height) {
            Some(r) => r,
            None => return 0,
        },
        None => Selection {
            x: 0,
            y: 0,
            width: canvas.width,
            height: canvas.height,
        },
    };
    let (rw, rh) = (region.width as f32, region.height as f32);
    let (cx, cy) = (region.x as f32 + rw / 2.0, region.y as f32 + rh / 2.0);
    let (sin, cos) = match kind {
        GradientKind::Linear { angle_deg } => angle_deg.to_radians().sin_cos(),
        _ => (0.0, 1.0),
    };
    // Projection extent of the region corners on the gradient axis.
    let extent = (rw * cos.abs() + rh * sin.abs()).max(1.0);
    let max_r = ((rw / 2.0).powi(2) + (rh / 2.0).powi(2)).sqrt().max(1.0);
    // Manhattan extent for the diamond kind.
    let max_m = (rw / 2.0 + rh / 2.0).max(1.0);
    // 4x4 Bayer matrix, entries 0..=15.
    const BAYER: [[f32; 4]; 4] = [
        [0.0, 8.0, 2.0, 10.0],
        [12.0, 4.0, 14.0, 6.0],
        [3.0, 11.0, 1.0, 9.0],
        [15.0, 7.0, 13.0, 5.0],
    ];
    let mut written = 0;
    for y in region.y..region.y + region.height as i32 {
        for x in region.x..region.x + region.width as i32 {
            let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
            let raw_t = match kind {
                GradientKind::Linear { .. } => 0.5 + ((px - cx) * cos + (py - cy) * sin) / extent,
                GradientKind::Radial => ((px - cx).powi(2) + (py - cy).powi(2)).sqrt() / max_r,
                GradientKind::Diamond => ((px - cx).abs() + (py - cy).abs()) / max_m,
                GradientKind::Conic { angle_deg } => {
                    // Clockwise from the start angle (screen
                    // coordinates: y grows downwards).
                    let a = (py - cy).atan2(px - cx).to_degrees();
                    (a - angle_deg).rem_euclid(360.0) / 360.0
                }
            };
            let mut t = repeat.map(raw_t * cycles);
            if dither {
                // Offset by up to half an 8-bit step either
                // way, in parameter space.
                let b = BAYER[(y.rem_euclid(4)) as usize][(x.rem_euclid(4)) as usize];
                t = (t + (b / 15.0 - 0.5) / 255.0).clamp(0.0, 1.0);
            }
            let color = sample_sorted(&sorted, t);
            if (color >> 24) & 0xff > 0 {
                let i = (y as u32 * canvas.width + x as u32) as usize;
                canvas.pixels[i] = blend_over(canvas.pixels[i], color);
                written += 1;
            }
        }
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLACK: u32 = 0xff00_0000;
    const WHITE: u32 = 0xffff_ffff;

    #[test]
    fn pressure_drives_radius_and_alpha() {
        let d = BrushDynamics {
            radius: 10.0,
            pressure_size: 1.0,
            pressure_opacity: 1.0,
            ..Default::default()
        };
        let (r_full, a_full) = d.factors(1.0, 0.0, 0.5);
        let (r_half, a_half) = d.factors(0.5, 0.0, 0.5);
        assert!((r_full - 10.0).abs() < 0.01 && (a_full - 1.0).abs() < 0.01);
        assert!((r_half - 5.0).abs() < 0.01 && (a_half - 0.5).abs() < 0.01);
        // No pressure mapping = fixed brush regardless of pressure.
        let fixed = BrushDynamics::default();
        assert_eq!(fixed.factors(0.1, 0.0, 0.5), fixed.factors(1.0, 0.0, 0.5));
    }

    #[test]
    fn velocity_thins_and_taper_fades_ends() {
        let d = BrushDynamics {
            radius: 10.0,
            velocity_thinning: 1.0,
            taper_in: 0.25,
            taper_out: 0.25,
            ..Default::default()
        };
        let (slow, _) = d.factors(1.0, 0.0, 0.5);
        let (fast, _) = d.factors(1.0, 8.0, 0.5);
        assert!(fast < slow * 0.4, "slow {slow} fast {fast}");
        let (_, a_start) = d.factors(1.0, 0.0, 0.0);
        let (_, a_mid) = d.factors(1.0, 0.0, 0.5);
        let (_, a_end) = d.factors(1.0, 0.0, 1.0);
        assert_eq!(a_start, 0.0);
        assert_eq!(a_mid, 1.0);
        assert_eq!(a_end, 0.0);
    }

    #[test]
    fn dynamic_stroke_has_no_gaps_and_respects_spacing() {
        // Two far-apart samples: interpolation must fill the middle.
        let mut c = Canvas::new(120, 40, WHITE);
        let pts = [StrokePoint::new(5.0, 20.0), StrokePoint::new(115.0, 20.0)];
        let stamps = stroke_dynamic(&mut c, &pts, BLACK, BrushDynamics::default());
        assert!(stamps > 20, "stamps {stamps}");
        for x in 10..110 {
            assert_ne!(c.get(x, 20), Some(WHITE), "gap at {x}");
        }
        // A dot still paints.
        let mut c2 = Canvas::new(20, 20, WHITE);
        assert_eq!(
            stroke_dynamic(
                &mut c2,
                &[StrokePoint::new(10.0, 10.0)],
                BLACK,
                BrushDynamics::default()
            ),
            1
        );
        assert_eq!(c2.get(10, 10), Some(BLACK));
        // Empty / zero-opacity strokes paint nothing.
        assert_eq!(
            stroke_dynamic(&mut c2, &[], BLACK, BrushDynamics::default()),
            0
        );
    }

    #[test]
    fn stabilizer_smooths_and_flushes_to_endpoint() {
        let mut s = Stabilizer::new(0.75);
        assert_eq!(s.push(0.0, 0.0), (0.0, 0.0));
        let (x, _) = s.push(100.0, 0.0);
        assert!(x < 30.0, "smoothed x {x}");
        let tail = s.finish(100.0, 0.0);
        let (lx, ly) = *tail.last().unwrap();
        assert!((lx - 100.0).abs() < 0.1 && ly.abs() < 0.1);
        // Zero smoothing is identity.
        let mut raw = Stabilizer::new(0.0);
        assert_eq!(raw.push(3.0, 4.0), (3.0, 4.0));
        assert_eq!(raw.push(9.0, 1.0), (9.0, 1.0));
    }

    #[test]
    fn gradient_stops_and_fills() {
        let stops = [(0.0, BLACK), (0.5, 0xffff_0000), (1.0, WHITE)];
        assert_eq!(gradient_color(&stops, 0.0), BLACK);
        assert_eq!(gradient_color(&stops, 0.5), 0xffff_0000);
        assert_eq!(gradient_color(&stops, 1.0), WHITE);
        // Unsorted stops and out-of-range t are handled.
        let shuffled = [(1.0, WHITE), (0.0, BLACK)];
        assert_eq!(gradient_color(&shuffled, -1.0), BLACK);
        assert_eq!(gradient_color(&shuffled, 2.0), WHITE);
        assert_eq!(gradient_color(&[], 0.5), 0);

        let mut c = Canvas::new(100, 10, WHITE);
        let n = gradient_fill(
            &mut c,
            None,
            &[(0.0, BLACK), (1.0, WHITE)],
            GradientKind::Linear { angle_deg: 0.0 },
        );
        assert_eq!(n, 1000);
        let left = c.get(0, 5).unwrap() & 0xff;
        let mid = c.get(50, 5).unwrap() & 0xff;
        let right = c.get(99, 5).unwrap() & 0xff;
        assert!(
            left < 10 && (110..145).contains(&mid) && right > 245,
            "{left} {mid} {right}"
        );

        // Radial: center = first stop, corners approach the last.
        let mut c2 = Canvas::new(41, 41, WHITE);
        gradient_fill(
            &mut c2,
            None,
            &[(0.0, BLACK), (1.0, WHITE)],
            GradientKind::Radial,
        );
        assert!(c2.get(20, 20).unwrap() & 0xff < 20);
        assert!(c2.get(0, 0).unwrap() & 0xff > 230);

        // Selection clips the fill.
        let mut c3 = Canvas::new(20, 20, WHITE);
        let sel = Selection::from_corners(0, 0, 9, 19);
        gradient_fill(
            &mut c3,
            Some(sel),
            &[(0.0, BLACK), (1.0, BLACK)],
            GradientKind::Radial,
        );
        assert_eq!(c3.get(5, 10), Some(BLACK));
        assert_eq!(c3.get(15, 10), Some(WHITE));
    }
    #[test]
    fn dynamic_stroke_clips_counts_and_caps() {
        // Entering from far off-canvas paints the visible part
        // with a bounded stamp count.
        let mut c = Canvas::new(40, 20, WHITE);
        let pts = [StrokePoint::new(-1.0e9, 10.0), StrokePoint::new(20.0, 10.0)];
        let stamps = stroke_dynamic(&mut c, &pts, BLACK, BrushDynamics::default());
        assert!(stamps > 0 && stamps < 1000, "stamps {stamps}");
        assert_eq!(c.get(10, 10), Some(BLACK));
        // Non-finite points/parameters paint nothing and the
        // count only includes stamps actually laid.
        let mut c = Canvas::new(20, 20, WHITE);
        assert_eq!(
            stroke_dynamic(
                &mut c,
                &[StrokePoint::new(f32::NAN, 10.0)],
                BLACK,
                BrushDynamics::default()
            ),
            0
        );
        assert!(c.pixels.iter().all(|p| *p == WHITE));
        let nan_dyn = BrushDynamics {
            radius: f32::NAN,
            opacity: f32::NAN,
            ..Default::default()
        };
        let (r, a) = nan_dyn.factors(f32::NAN, f32::NAN, f32::NAN);
        assert!(r.is_nan() && a.is_nan(), "invalid factors refuse (proof24)");
        // Coincident points still make a dot.
        let mut c = Canvas::new(20, 20, WHITE);
        assert_eq!(
            stroke_dynamic(
                &mut c,
                &[StrokePoint::new(10.0, 10.0), StrokePoint::new(10.0, 10.0)],
                BLACK,
                BrushDynamics::default()
            ),
            1
        );
        assert_eq!(c.get(10, 10), Some(BLACK));
        // Endpoint is not double-stamped: a translucent stroke
        // whose grid lands exactly on the end has the same end
        // alpha as a single stamp there.
        let d = BrushDynamics {
            radius: 4.0,
            spacing: 1.0, // step = radius; length 20 lands on grid,
            // and the previous stamp cannot reach the end pixel
            ..Default::default()
        };
        let mut c = Canvas::new(40, 20, WHITE);
        stroke_dynamic(
            &mut c,
            &[StrokePoint::new(5.0, 10.0), StrokePoint::new(25.0, 10.0)],
            0x8000_0000,
            d,
        );
        let mut single = Canvas::new(40, 20, WHITE);
        single.stamp(25.0, 10.0, 4.0, 0x8000_0000, d.hardness);
        assert_eq!(c.get(25, 10), single.get(25, 10));
        // Runaway point list is capped.
        let mut c = Canvas::new(64, 64, WHITE);
        let pts: Vec<StrokePoint> = (0..5000)
            .map(|i| {
                if i % 2 == 0 {
                    StrokePoint::new(2.0, 32.0)
                } else {
                    StrokePoint::new(62.0, 32.0)
                }
            })
            .collect();
        let stamps = stroke_dynamic(
            &mut c,
            &pts,
            BLACK,
            BrushDynamics {
                radius: 0.5,
                spacing: 0.05,
                ..Default::default()
            },
        );
        assert!(stamps <= MAX_STROKE_STAMPS, "stamps {stamps}");
    }

    #[test]
    fn stabilizer_and_gradient_sanitise_non_finite() {
        // Invalid smoothing refuses as NaN, state untouched
        // (proof24); a valid stabilizer still skips
        // non-finite samples without poisoning its state.
        let mut bad = Stabilizer::new(f32::NAN);
        let (x, y) = bad.push(3.0, 4.0);
        assert!(x.is_nan() && y.is_nan());
        assert!(bad.finish(3.0, 4.0).is_empty());
        let mut s = Stabilizer::new(0.0);
        assert_eq!(s.push(3.0, 4.0), (3.0, 4.0));
        assert_eq!(s.push(f32::NAN, 0.0), (3.0, 4.0), "state not poisoned");
        assert_eq!(s.push(9.0, 1.0), (9.0, 1.0));
        assert!(s.finish(f32::INFINITY, 0.0).is_empty());
        // Gradient: NaN angle / NaN stops / NaN t paint nothing.
        let mut c = Canvas::new(10, 10, WHITE);
        assert_eq!(
            gradient_fill(
                &mut c,
                None,
                &[(0.0, BLACK), (1.0, WHITE)],
                GradientKind::Linear {
                    angle_deg: f32::NAN
                }
            ),
            0
        );
        assert!(c.pixels.iter().all(|p| *p == WHITE));
        assert_eq!(gradient_color(&[(f32::NAN, BLACK)], 0.5), 0);
        assert_eq!(gradient_color(&[(0.0, BLACK), (1.0, WHITE)], f32::NAN), 0);
        // Duplicate-position stops form a hard edge.
        let stops = [(0.0, BLACK), (0.5, BLACK), (0.5, WHITE), (1.0, WHITE)];
        assert_eq!(gradient_color(&stops, 0.49), BLACK);
        assert_eq!(gradient_color(&stops, 0.51), WHITE);
    }

    #[test]
    fn gradient_conic_diamond_repeat_reflect_dither() {
        let stops = [(0.0, BLACK), (1.0, WHITE)];
        // Conic from angle 0 (pointing right), clockwise:
        // right is the start (black), down is a quarter turn,
        // left a half, up three quarters.
        let mut c = Canvas::new(41, 41, WHITE);
        gradient_fill(&mut c, None, &stops, GradientKind::Conic { angle_deg: 0.0 });
        let right = c.get(38, 20).unwrap() & 0xff;
        let down = c.get(20, 38).unwrap() & 0xff;
        let left = c.get(2, 20).unwrap() & 0xff;
        let up = c.get(20, 2).unwrap() & 0xff;
        assert!(right < 20 && (50..80).contains(&down), "{right} {down}");
        assert!((110..145).contains(&left) && up > 175, "{left} {up}");
        // Non-finite conic angle fills nothing.
        let mut c = Canvas::new(10, 10, WHITE);
        assert_eq!(
            gradient_fill(
                &mut c,
                None,
                &stops,
                GradientKind::Conic {
                    angle_deg: f32::INFINITY
                }
            ),
            0
        );
        // Diamond: centre black, corners white, edge midpoint
        // halfway (Manhattan), unlike radial.
        let mut c = Canvas::new(41, 41, WHITE);
        gradient_fill(&mut c, None, &stops, GradientKind::Diamond);
        assert!(c.get(20, 20).unwrap() & 0xff < 20);
        assert!(c.get(0, 0).unwrap() & 0xff > 230);
        let edge = c.get(20, 0).unwrap() & 0xff;
        assert!((110..145).contains(&edge), "edge {edge}");

        // Repeat tiles: 4 cycles across 100px, so x=2 and
        // x=27 (one cycle = 25px) match, and each tile starts
        // dark again.
        let mut c = Canvas::new(100, 4, WHITE);
        gradient_fill_ex(
            &mut c,
            None,
            &stops,
            GradientKind::Linear { angle_deg: 0.0 },
            GradientRepeat::Repeat,
            4.0,
            false,
        );
        assert_eq!(c.get(2, 2), c.get(27, 2));
        assert!(c.get(1, 2).unwrap() & 0xff < 40);
        assert!(c.get(24, 2).unwrap() & 0xff > 200);
        // Reflect mirrors instead of seaming: the tile
        // boundary is continuous.
        let mut c = Canvas::new(100, 4, WHITE);
        gradient_fill_ex(
            &mut c,
            None,
            &stops,
            GradientKind::Linear { angle_deg: 0.0 },
            GradientRepeat::Reflect,
            2.0,
            false,
        );
        let before = (c.get(49, 2).unwrap() & 0xff) as i32;
        let after = (c.get(50, 2).unwrap() & 0xff) as i32;
        assert!((before - after).abs() < 20, "{before} {after}");
        assert!(before > 200, "reflect peak at boundary");
        // Repeat mapping itself, incl. negative parameters.
        assert_eq!(GradientRepeat::Repeat.map(1.25), 0.25);
        assert_eq!(GradientRepeat::Repeat.map(-0.25), 0.75);
        assert_eq!(GradientRepeat::Reflect.map(1.25), 0.75);
        assert_eq!(GradientRepeat::Reflect.map(-0.25), 0.25);
        assert_eq!(GradientRepeat::Clamp.map(2.0), 1.0);
        assert_eq!(GradientRepeat::Repeat.map(f32::NAN), 0.0);
        // Hostile cycles refuse whole and unmutated (proof24).
        let mut c = Canvas::new(10, 2, WHITE);
        assert_eq!(
            gradient_fill_ex(
                &mut c,
                None,
                &stops,
                GradientKind::Linear { angle_deg: 0.0 },
                GradientRepeat::Repeat,
                f32::NAN,
                false
            ),
            0
        );
        assert!(c.pixels.iter().all(|p| *p == WHITE));
        // Dither perturbs banding but stays within a step or
        // two of the undithered value everywhere.
        let mut plain = Canvas::new(64, 16, WHITE);
        let mut dith = Canvas::new(64, 16, WHITE);
        gradient_fill(
            &mut plain,
            None,
            &stops,
            GradientKind::Linear { angle_deg: 0.0 },
        );
        gradient_fill_ex(
            &mut dith,
            None,
            &stops,
            GradientKind::Linear { angle_deg: 0.0 },
            GradientRepeat::Clamp,
            1.0,
            true,
        );
        let mut differs = 0;
        for (a, b) in plain.pixels.iter().zip(&dith.pixels) {
            let d = ((a & 0xff) as i32 - (b & 0xff) as i32).abs();
            assert!(d <= 2, "dither step {d}");
            if d > 0 {
                differs += 1;
            }
        }
        assert!(differs > 0, "dither actually perturbs");
    }
}
