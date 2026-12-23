//! Graphing analysis for expressions in `x`: discontinuity-aware
//! sampling, root finding, extrema, numeric derivative,
//! definite integrals and multi-function intersections. Pure functions over the expression
//! engine; the Graphing tab is a thin view over these.
//!
//! Honest limits: everything here is numeric, not symbolic.
//! Roots are sign changes refined by bisection, plus
//! tangential touches (same-sign local minima of |f| that
//! refine to zero, like intersections). Intersections report
//! tangential touches (local minima of the difference that
//! refine to zero), so two curves that kiss without crossing
//! are listed; a near-miss whose gap stays above the numeric
//! tolerance is not. A vertical asymptote also changes
//! sign; candidate roots whose refined value is not near zero
//! are rejected, but a very steep genuine root can look the
//! same. Integrals are adaptive Simpson estimates and can be
//! wrong for functions with spikes narrower than the sampling.
//! Crossings narrower than a grid cell can be missed, and a
//! function that is zero across most of the range reports no
//! roots (it is coincident with the axis, not a list of points).

use crate::engine::{evaluate_with_x, AngleMode};
use crate::numeric::{secant_intercept, ScaledFloat};

/// Longest expression the graph analysis will evaluate.
/// Every entry point here re-evaluates the expression
/// hundreds to thousands of times (sampling grid, root
/// bisection, adaptive Simpson), so an unbounded expression
/// is re-tokenised per sample — the numeric solvers cap
/// theirs at the same 4096 bytes, and the agent facade and
/// Graphing tab are stricter still.
pub const MAX_GRAPH_EXPRESSION_BYTES: usize = 4096;

fn f(expr: &str, x: f64) -> Option<f64> {
    if expr.len() > MAX_GRAPH_EXPRESSION_BYTES {
        return None;
    }
    evaluate_with_x(expr, AngleMode::Rad, x)
        .ok()
        .filter(|v| v.is_finite())
}

/// Maximum grid intervals [`sample_series`] will evaluate,
/// however large `n` is: sampling is a view concern and an
/// unbounded `n` must not become an unbounded allocation.
pub const MAX_GRAPH_SAMPLES: usize = 8192;
/// Maximum rows [`value_table`] will produce.
pub const MAX_TABLE_ROWS: usize = 4096;
/// Hard cap on points from adaptive sampling refinement.
const MAX_ADAPTIVE_SAMPLES: usize = 32768;

fn valid_range(lo: f64, hi: f64) -> bool {
    lo.is_finite() && hi.is_finite() && hi > lo
}

/// Overflow-safe interpolation: `lo + (hi - lo) * t` overflows
/// for opposite-signed huge bounds, this form does not.
fn lerp(lo: f64, hi: f64, t: f64) -> f64 {
    lo * (1.0 - t) + hi * t
}

fn grid_x(lo: f64, hi: f64, i: usize, n: usize) -> f64 {
    if i == 0 {
        lo
    } else if i == n {
        hi
    } else {
        lerp(lo, hi, i as f64 / n as f64)
    }
}

/// One plotted point; `y: None` breaks the polyline there
/// (undefined, non-finite, or a jump too large to be a slope).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Sample {
    pub x: f64,
    pub y: Option<f64>,
}

/// Sample `expr` at `n + 1` evenly spaced points in `[lo, hi]`
/// (`n` capped at [`MAX_GRAPH_SAMPLES`]; non-finite or empty
/// ranges sample nothing). Segments that jump by more than
/// `jump` times the visible y-span, bend sharply, or cross a
/// domain edge are adaptively subdivided (bounded by an
/// internal point cap) so steep continuous curves gain points
/// instead of breaking, while a segment that still jumps at
/// the finest subdivision is flagged as a discontinuity: a
/// preceding `None` sample at the same x tells renderers to
/// lift the pen instead of drawing across an asymptote. A
/// non-positive or non-finite `y_span` falls back to a span
/// of 1 rather than disabling break detection.
pub fn sample_series(expr: &str, lo: f64, hi: f64, n: usize, y_span: f64) -> Vec<Sample> {
    if n == 0 || !valid_range(lo, hi) {
        return Vec::new();
    }
    let n = n.min(MAX_GRAPH_SAMPLES);
    let jump = if y_span.is_finite() && y_span > 0.0 {
        (y_span * 4.0).min(f64::MAX)
    } else {
        4.0
    };
    let mut out = Vec::with_capacity(n + 2);
    let mut prev_x = lo;
    let mut prev_y = f(expr, lo);
    out.push(Sample { x: lo, y: prev_y });
    for i in 1..=n {
        let x = grid_x(lo, hi, i, n);
        let y = f(expr, x);
        refine_segment(expr, prev_x, prev_y, x, y, jump, 10, &mut out);
        prev_x = x;
        prev_y = y;
    }
    out
}

/// Append the interior and right endpoint of one segment,
/// subdividing first when it jumps, bends, or crosses between
/// defined and undefined. At the depth/point cap a still-
/// jumping segment gets a break marker before its endpoint.
#[allow(clippy::too_many_arguments)]
fn refine_segment(
    expr: &str,
    x0: f64,
    y0: Option<f64>,
    x1: f64,
    y1: Option<f64>,
    jump: f64,
    depth: u32,
    out: &mut Vec<Sample>,
) {
    if depth > 0 && out.len() < MAX_ADAPTIVE_SAMPLES {
        let xm = lerp(x0, x1, 0.5);
        if xm > x0 && xm < x1 {
            let ym = f(expr, xm);
            let subdivide = match (y0, ym, y1) {
                (Some(a), Some(m), Some(b)) => {
                    (b - a).abs() > jump || (m - (a / 2.0 + b / 2.0)).abs() > jump * 0.25
                }
                // Defined/undefined mix: locate the domain
                // edge (or hole) instead of guessing it.
                (None, None, None) => false,
                _ => true,
            };
            if subdivide {
                refine_segment(expr, x0, y0, xm, ym, jump, depth - 1, out);
                refine_segment(expr, xm, ym, x1, y1, jump, depth - 1, out);
                return;
            }
        }
    }
    if let (Some(a), Some(b)) = (y0, y1) {
        if (b - a).abs() > jump {
            out.push(Sample { x: x1, y: None });
        }
    }
    out.push(Sample { x: x1, y: y1 });
}

/// Roots in `[lo, hi]`: sign changes on a fine grid, refined by
/// bisection. Exact grid zeros count (a run of them counts
/// once, at its start); a function zero at most grid points is
/// coincident with the axis and reports no roots. Asymptote
/// and jump-discontinuity sign changes are rejected when the
/// refined value does not collapse relative to the bracket's
/// endpoint magnitudes, so a steep genuine root is kept while
/// `floor(x) - 0.5` jumping over zero is not a root.
pub fn find_roots(expr: &str, lo: f64, hi: f64) -> Vec<f64> {
    const GRID: usize = 2000;
    if !valid_range(lo, hi) {
        return Vec::new();
    }
    let ys: Vec<Option<f64>> = (0..=GRID)
        .map(|i| f(expr, grid_x(lo, hi, i, GRID)))
        .collect();
    let finite = ys.iter().filter(|y| y.is_some()).count();
    let zeros = ys.iter().filter(|y| **y == Some(0.0)).count();
    if finite > 0 && zeros * 2 > finite {
        return Vec::new();
    }
    let mut roots: Vec<f64> = Vec::new();
    for i in 0..=GRID {
        let x = grid_x(lo, hi, i, GRID);
        if ys[i] == Some(0.0) {
            if i == 0 || ys[i - 1] != Some(0.0) {
                roots.push(x);
            }
            continue;
        }
        if i == 0 {
            continue;
        }
        if let (Some(py), Some(cy)) = (ys[i - 1], ys[i]) {
            if py != 0.0 && (py < 0.0) != (cy < 0.0) {
                if let Some(root) = bisect(expr, grid_x(lo, hi, i - 1, GRID), x, py, cy) {
                    roots.push(root);
                }
            }
        }
    }
    // Tangential roots: same-sign local minima of |f| that
    // refine to zero ((x-1.373)^2 off-grid). Same acceptance
    // as intersection touches, against the axis.
    for i in 1..GRID {
        let (Some(a), Some(b), Some(c)) = (ys[i - 1], ys[i], ys[i + 1]) else {
            continue;
        };
        if b == 0.0 || (a < 0.0) != (b < 0.0) || (c < 0.0) != (b < 0.0) {
            continue;
        }
        let (am, a0, ap) = (a.abs(), b.abs(), c.abs());
        if a0 > am || a0 > ap || (a0 == am && a0 == ap) {
            continue;
        }
        if let Some(touch) = refine_tangent(
            expr,
            "0",
            grid_x(lo, hi, i - 1, GRID),
            grid_x(lo, hi, i + 1, GRID),
            am.max(ap),
            if b < 0.0 { -1.0 } else { 1.0 },
        ) {
            roots.push(touch);
        }
    }
    roots.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    // Dedup tolerance scales with the search range: an
    // absolute 1e-9 floor merged distinct roots across a
    // whole 3e-12-wide range into one.
    let dedup_tol = 1e-9
        * (hi / 2.0 - lo / 2.0)
            .abs()
            .max(roots.iter().fold(0.0f64, |m, r| m.max(r.abs())) * 1e-3);
    roots.dedup_by(|a, b| (*a - *b).abs() <= dedup_tol);
    roots
}

fn bisect(expr: &str, mut a: f64, mut b: f64, fa: f64, fb: f64) -> Option<f64> {
    let scale = fa.abs().max(fb.abs());
    let mut fa = fa;
    // Acceptance is relative: at a true root the refined value
    // collapses far below the bracket's starting magnitudes,
    // however steep (or tiny) the crossing; at a pole or jump
    // it does not. No absolute floor: scaling a jump by 1e-13
    // must not turn it into a root.
    let accept = |v: f64| v == 0.0 || v.abs() <= 1e-6 * scale;
    for _ in 0..100 {
        let mid = lerp(a, b, 0.5);
        if mid <= a || mid >= b {
            break;
        }
        match f(expr, mid) {
            Some(fm) => {
                if accept(fm) && (b - a) <= 1e-9 * (1.0 + mid.abs()) {
                    return Some(mid);
                }
                if fm == 0.0 {
                    return Some(mid);
                }
                if (fa < 0.0) == (fm < 0.0) {
                    a = mid;
                    fa = fm;
                } else {
                    b = mid;
                }
            }
            None => {
                // Undefined at the midpoint (isolated hole or
                // domain edge): probe the quarter points and
                // keep whichever sub-bracket still brackets a
                // sign change, instead of giving up on a root
                // that may sit beside the hole.
                let mut narrowed = false;
                for t in [0.25, 0.75] {
                    let q = lerp(a, b, t);
                    if let Some(fq) = f(expr, q) {
                        if fq == 0.0 {
                            return Some(q);
                        }
                        if (fa < 0.0) == (fq < 0.0) {
                            a = q;
                            fa = fq;
                        } else {
                            b = q;
                        }
                        narrowed = true;
                        break;
                    }
                }
                if !narrowed {
                    return None;
                }
            }
        }
    }
    let mid = lerp(a, b, 0.5);
    match f(expr, mid) {
        Some(v) if accept(v) => Some(mid),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtremumKind {
    Minimum,
    Maximum,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Extremum {
    pub x: f64,
    pub y: f64,
    pub kind: ExtremumKind,
}

/// Local extrema in `(lo, hi)`: grid points below/above both
/// neighbours, refined by ternary search on the function
/// itself (robust where the derivative is noisy). Flat
/// stretches and endpoints are not reported, and a refined
/// point whose neighbours are more extreme (a pole the
/// ternary search climbed) is rejected, not reported.
pub fn find_extrema(expr: &str, lo: f64, hi: f64) -> Vec<Extremum> {
    const GRID: usize = 1000;
    if !valid_range(lo, hi) {
        return Vec::new();
    }
    let step = hi / GRID as f64 - lo / GRID as f64;
    let ys: Vec<Option<f64>> = (0..=GRID)
        .map(|i| f(expr, grid_x(lo, hi, i, GRID)))
        .collect();
    let mut out = Vec::new();
    for i in 1..GRID {
        let (Some(a), Some(b), Some(c)) = (ys[i - 1], ys[i], ys[i + 1]) else {
            continue;
        };
        let kind = if b < a && b < c {
            ExtremumKind::Minimum
        } else if b > a && b > c {
            ExtremumKind::Maximum
        } else {
            continue;
        };
        let x0 = grid_x(lo, hi, i - 1, GRID);
        let x1 = grid_x(lo, hi, i + 1, GRID);
        let x = ternary(expr, x0, x1, kind == ExtremumKind::Minimum);
        if let Some(y) = f(expr, x) {
            // Pole guard: ternary search happily climbs a
            // vertical asymptote (1/abs(x - c)) and would
            // report a huge finite "maximum" beside it. At a
            // genuine extremum neither neighbour is more
            // extreme; beside a pole the neighbour toward it
            // always is. Undefined neighbours also reject.
            let h = step * 1e-3;
            let tol = 1e-6 * (1.0 + y.abs());
            // Ternary search can also land closer to the pole
            // than the neighbour probe, making y astronomically
            // more extreme than every sampled grid value; a
            // genuine refined extremum stays within a generous
            // multiple of the bracket's sampled variation.
            let variation = 1.0 + b.abs() + (a - b).abs() + (c - b).abs();
            let exploded = match kind {
                ExtremumKind::Minimum => y < b - 100.0 * variation,
                ExtremumKind::Maximum => y > b + 100.0 * variation,
            };
            let genuine = !exploded
                && [x - h, x + h].iter().all(|&nx| match f(expr, nx) {
                    Some(ny) => match kind {
                        ExtremumKind::Minimum => ny >= y - tol,
                        ExtremumKind::Maximum => ny <= y + tol,
                    },
                    None => false,
                });
            if genuine
                && out
                    .last()
                    .map(|e: &Extremum| (e.x - x).abs() > step * 0.5)
                    .unwrap_or(true)
            {
                out.push(Extremum { x, y, kind });
            }
        }
    }
    out
}

fn ternary(expr: &str, mut a: f64, mut b: f64, minimize: bool) -> f64 {
    for _ in 0..80 {
        let m1 = a * (2.0 / 3.0) + b / 3.0;
        let m2 = a / 3.0 + b * (2.0 / 3.0);
        let (Some(v1), Some(v2)) = (f(expr, m1), f(expr, m2)) else {
            break;
        };
        if (v1 < v2) == minimize {
            b = m2;
        } else {
            a = m1;
        }
    }
    a / 2.0 + b / 2.0
}

/// Numeric derivative at `x` (central difference, step scaled
/// to `x`, shrunk when the one-sided slopes disagree).
/// `None` where the function is undefined at or near `x`, and
/// at kinks/jumps (`abs(x)` at 0, `floor(x)` at an integer)
/// where the one-sided slopes never agree: the central
/// difference there is a plausible-looking lie (0 at a kink,
/// ~1/(2h) at a jump), so it is refused instead.
pub fn derivative(expr: &str, x: f64) -> Option<f64> {
    if !x.is_finite() {
        return None;
    }
    let fx = f(expr, x)?;
    let base = 1e-6 * x.abs().max(1.0);
    let mut first_gap: Option<f64> = None;
    let mut last: Option<(f64, f64, f64)> = None; // (central, gap, slope scale)
    for shrink in [1.0, 0.1, 0.01, 0.001] {
        let h = base * shrink;
        let (a, b) = (f(expr, x - h)?, f(expr, x + h)?);
        let left = (fx - a) / h;
        let right = (b - fx) / h;
        if !left.is_finite() || !right.is_finite() {
            return None;
        }
        let gap = (right - left).abs();
        let scale = left.abs().max(right.abs());
        let central = (b - a) / (2.0 * h);
        // Relative only, no absolute floor: a scaled kink
        // (1e-12*abs(x) at 0, gap 2e-12) is still a kink
        // however small its slopes.
        if gap <= 0.02 * scale {
            return Some(central);
        }
        if first_gap.is_none() {
            first_gap = Some(gap);
        }
        last = Some((central, gap, scale));
    }
    // One-sided slopes still disagree at the finest step. A
    // smooth extremum's gap shrinks with h (x^2 at 0: gap
    // 2h, a thousandfold over the shrink range); a kink's
    // gap is constant and a jump's grows. Accept only a gap
    // that is negligible relative to the slopes, or one that
    // demonstrably shrank with h to negligible absolute size.
    match (last, first_gap) {
        (Some((central, gap, scale)), first_gap)
            if gap <= 1e-7 * scale
                || (gap <= 0.01 * first_gap.unwrap_or(gap) && gap <= 1e-7 * (1.0 + scale)) =>
        {
            Some(central)
        }
        _ => None,
    }
}

/// Simpson estimate over one segment, scaled: the width
/// `(b - a)` and the weighted integrand sum can each
/// overflow f64 (huge range with a tiny integrand, or a
/// huge integrand over a narrow range) although their
/// product is finite.
fn simpson_segment(a: f64, b: f64, fa: f64, fm: f64, fb: f64) -> ScaledFloat {
    let width = ScaledFloat::from_f64(b).sub(ScaledFloat::from_f64(a));
    let sum = ScaledFloat::from_f64(fa)
        .add(ScaledFloat::from_f64(fm).mul_f64(4.0))
        .add(ScaledFloat::from_f64(fb));
    width.mul(sum).div_f64(6.0)
}

/// Definite integral over `[lo, hi]` by adaptive Simpson's
/// rule, with the tolerance scaled to the integral's
/// magnitude and a hard evaluation budget. `None` for
/// non-finite bounds, if the function is undefined at a
/// sample the rule needs (e.g. `1/x` across 0), on overflow
/// of the true integral, or when the budget runs out
/// (wildly oscillatory integrands) rather than a fake
/// number or a hang.
pub fn integrate(expr: &str, lo: f64, hi: f64) -> Option<f64> {
    integrate_scaled(expr, lo, hi)?.to_f64()
}

/// [`integrate`] keeping the scaled result, so callers
/// like [`average_value`] can divide by a width that
/// itself overflows f64.
fn integrate_scaled(expr: &str, lo: f64, hi: f64) -> Option<ScaledFloat> {
    if !lo.is_finite() || !hi.is_finite() {
        return None;
    }
    if lo == hi {
        return Some(ScaledFloat::zero());
    }
    if hi < lo {
        return integrate_scaled(expr, hi, lo).map(|v| v.neg());
    }
    let (fa, fb, fm) = match (f(expr, lo), f(expr, hi), f(expr, lerp(lo, hi, 0.5))) {
        (Some(a), Some(b), Some(m)) => (a, b, m),
        // Endpoint singularity (1/sqrt(x), ln(x) at 0): try
        // tanh-sinh, which never evaluates the endpoints.
        // Interior undefined (midpoint) stays refused, so
        // 1/x across 0 is never a principal-value fake.
        (_, _, Some(_)) => return integrate_tanh_sinh(expr, lo, hi),
        _ => return None,
    };
    let whole = simpson_segment(lo, hi, fa, fm, fb);
    // Absolute 1e-10 would subdivide a large integral to the
    // depth cap everywhere; scale with the integrand size so
    // the accuracy asked for is relative. No absolute floor:
    // a 1.0 term in the scale accepted a 1e-150 integrand at
    // the first subdivision however wrong it was relatively.
    // (A zero scale means every sample is zero; eps is then
    // zero and any nonzero delta subdivides.)
    let width = ScaledFloat::from_f64(hi).sub(ScaledFloat::from_f64(lo));
    let max_f = fa.abs().max(fm.abs()).max(fb.abs());
    let scale = [whole.abs(), width.mul_f64(max_f)]
        .into_iter()
        .max_by(|a, b| a.cmp_abs(*b))
        .unwrap_or_else(ScaledFloat::zero);
    let eps = scale.mul_f64(1e-10);
    let mut budget = 100_000usize;
    adapt(expr, lo, hi, fa, fm, fb, whole, eps, 20, &mut budget)
}

/// Tanh-sinh (double-exponential) quadrature for convergent
/// improper integrals with endpoint singularities. Nodes
/// cluster at the endpoints without evaluating them; levels
/// refine until successive estimates agree relatively, and a
/// divergent integral (1/x on [0,1]) never agrees, so it is
/// refused rather than reported. Any undefined interior node
/// refuses the whole integral.
fn integrate_tanh_sinh(expr: &str, lo: f64, hi: f64) -> Option<ScaledFloat> {
    let mid = lerp(lo, hi, 0.5);
    let half = hi / 2.0 - lo / 2.0;
    let mut prev: Option<ScaledFloat> = None;
    let mut prev_diff: Option<ScaledFloat> = None;
    for level in 0..11 {
        let h = 0.5 / (1u32 << level) as f64;
        let mut sum = ScaledFloat::zero();
        let mut abs_sum = ScaledFloat::zero();
        let mut k = 0i32;
        loop {
            // Symmetric nodes t = +/- k*h, |t| <= 3.5.
            let t = k as f64 * h;
            if t > 3.5 {
                break;
            }
            for sign in if k == 0 {
                [1.0].as_slice()
            } else {
                [1.0, -1.0].as_slice()
            } {
                let t = sign * t;
                let sinh_t = t.sinh();
                let u = (std::f64::consts::FRAC_PI_2 * sinh_t).tanh();
                let x = mid + half * u;
                if x <= lo || x >= hi {
                    continue;
                }
                // dx/dt = half * (pi/2 cosh t) / cosh^2(pi/2 sinh t);
                // the half-width factor stays scaled so a huge
                // range with a tiny integrand does not overflow
                // through dx/dt alone.
                let cosh_term = (std::f64::consts::FRAC_PI_2 * sinh_t).cosh();
                let factor = std::f64::consts::FRAC_PI_2 * t.cosh() / (cosh_term * cosh_term);
                if factor == 0.0 {
                    continue;
                }
                let term = ScaledFloat::from_f64(f(expr, x)?)
                    .mul(ScaledFloat::from_f64(half))
                    .mul_f64(factor);
                sum = sum.add(term);
                abs_sum = abs_sum.add(term.abs());
            }
            k += 1;
        }
        let est = sum.mul_f64(h);
        if let Some(p) = prev {
            let diff = est.sub(p);
            // Relative to the integrand's own scale (the
            // absolute-term sum, so cancellation to a near-zero
            // integral still converges), never an absolute 1.0
            // floor: that accepted the first level outright
            // for a 1e-150 integrand.
            let scale = abs_sum.mul_f64(h);
            let tol = |rel: f64| scale.mul_f64(rel);
            if diff.cmp_abs(tol(1e-12)) != std::cmp::Ordering::Greater {
                return Some(est);
            }
            // Geometric error decay: Richardson-extrapolate
            // once successive diffs shrink by a stable ratio,
            // instead of refining until rounding noise.
            if let Some(pd) = prev_diff {
                if !pd.is_zero() {
                    if let Some(ratio) = diff.div(pd).to_f64() {
                        if (0.0..0.9).contains(&ratio)
                            && diff.cmp_abs(tol(1e-7)) != std::cmp::Ordering::Greater
                        {
                            return Some(est.add(diff.mul_f64(ratio / (1.0 - ratio))));
                        }
                    }
                }
            }
            prev_diff = Some(diff);
        }
        prev = Some(est);
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn adapt(
    expr: &str,
    a: f64,
    b: f64,
    fa: f64,
    fm: f64,
    fb: f64,
    whole: ScaledFloat,
    eps: ScaledFloat,
    depth: u32,
    budget: &mut usize,
) -> Option<ScaledFloat> {
    if *budget == 0 {
        return None;
    }
    *budget -= 1;
    let m = lerp(a, b, 0.5);
    let (lm, rm) = (lerp(a, m, 0.5), lerp(m, b, 0.5));
    let (flm, frm) = (f(expr, lm)?, f(expr, rm)?);
    let left = simpson_segment(a, m, fa, flm, fm);
    let right = simpson_segment(m, b, fm, frm, fb);
    let delta = left.add(right).sub(whole);
    if depth == 0 || delta.cmp_abs(eps.mul_f64(15.0)) != std::cmp::Ordering::Greater {
        return Some(left.add(right).add(delta.div_f64(15.0)));
    }
    Some(
        adapt(
            expr,
            a,
            m,
            fa,
            flm,
            fm,
            left,
            eps.mul_f64(0.5),
            depth - 1,
            budget,
        )?
        .add(adapt(
            expr,
            m,
            b,
            fm,
            frm,
            fb,
            right,
            eps.mul_f64(0.5),
            depth - 1,
            budget,
        )?),
    )
}

/// Numeric second derivative at `x` (central second
/// difference at shrinking steps). Successive estimates must
/// agree: at a kink (`abs(x)` at 0) or jump the estimate
/// diverges like 1/h as the step shrinks, so it is refused
/// instead of reporting a huge plausible-looking number.
/// `None` where the function is undefined at or near `x`.
pub fn second_derivative(expr: &str, x: f64) -> Option<f64> {
    if !x.is_finite() {
        return None;
    }
    let fx = f(expr, x)?;
    let base = 1e-4 * x.abs().max(1.0);
    let mut prev: Option<f64> = None;
    for shrink in [1.0, 0.5, 0.25, 0.125] {
        let h = base * shrink;
        // Scaled arithmetic: h*h overflows for |x| > ~1e154,
        // making every estimate finite/inf = 0, and successive
        // zeros agreed into a fabricated zero derivative.
        let est = ScaledFloat::from_f64(f(expr, x + h)?)
            .sub(ScaledFloat::from_f64(fx).mul_f64(2.0))
            .add(ScaledFloat::from_f64(f(expr, x - h)?))
            .div_f64(h)
            .div_f64(h)
            .to_f64()?;
        if !est.is_finite() {
            return None;
        }
        if let Some(p) = prev {
            // Agreement to 0.1% relative, with an absolute
            // floor so a genuinely zero second derivative
            // (x^4 at 0, estimates ~h^2) is accepted as ~0.
            // The floor only applies while estimates shrink:
            // a kink's estimates grow like 1/h however small
            // the kink is scaled (1e-12*abs(x) at 0), and an
            // absolute floor alone accepted those.
            if (est - p).abs() <= 1e-3 * est.abs().max(p.abs())
                || ((est - p).abs() <= 1e-6 && est.abs() <= p.abs())
            {
                return Some(est);
            }
        }
        prev = Some(est);
    }
    None
}

/// Tangent line at `x` as (slope, intercept), from
/// [`derivative`]. `None` exactly where the derivative is:
/// undefined points, kinks and jumps have no tangent line
/// here, rather than a fabricated one. The intercept is
/// formed in scaled arithmetic, and when `slope * x`
/// itself overflows (or `f(x)` cannot even be evaluated
/// because the expression overflows at the point, as in
/// `2*x - 3e307` at `x = 1e308`) the line is recovered
/// from secant pairs approaching `x` from toward zero,
/// extrapolated to the point.
pub fn tangent_line(expr: &str, x: f64) -> Option<(f64, f64)> {
    if !x.is_finite() {
        return None;
    }
    let slope = derivative(expr, x);
    let y = f(expr, x);
    if let (Some(slope), Some(y)) = (slope, y) {
        let intercept = ScaledFloat::from_f64(y)
            .sub(ScaledFloat::from_f64(slope).mul(ScaledFloat::from_f64(x)));
        if (slope * x).is_finite() {
            return Some((slope, intercept.to_f64()?));
        }
        // slope * x overflows: the derivative's rounding
        // error, amplified by x, would swamp the intercept,
        // so prefer the secant extrapolation when it works.
        if let Some(line) = tangent_via_secants(expr, x, false) {
            return Some(line);
        }
        return Some((slope, intercept.to_f64()?));
    }
    // f(x) itself unavailable (expression overflow at the
    // point) at a large |x|: secant pairs between x/2 and
    // x may still determine the tangent. When f(x) is
    // available but the derivative refused, that is a kink
    // or jump and stays refused.
    if y.is_none() && x.abs() > 1.0 {
        // Only when the secant values themselves are at
        // overflow scale: |x| > 1 alone is not evidence of
        // overflow, and an ordinary jump discontinuity
        // (abs(x-2)/(x-2) at 2) otherwise fabricates a
        // tangent from one-sided secants.
        return tangent_via_secants(expr, x, true);
    }
    None
}

/// Tangent line from secant pairs `(x(1-d), x(1-d/2))` for
/// `d = 1/2, 1/4, 1/8`, extrapolated to `d = 0`. Secant
/// slope and intercept are smooth functions of `d` for a
/// smooth `f`, so polynomial extrapolation recovers the
/// tangent even though neither `f(x)` nor `slope * x` is
/// representable. When successive estimates already agree
/// to rounding level, the closest pair is used directly:
/// extrapolation would only amplify rounding there.
fn tangent_via_secants(expr: &str, x: f64, require_huge_values: bool) -> Option<(f64, f64)> {
    let mut slopes: Vec<(f64, ScaledFloat)> = Vec::new();
    let mut intercepts: Vec<(f64, ScaledFloat)> = Vec::new();
    for k in 1..=3 {
        let d = 0.5f64.powi(k);
        let (a, b) = (x * (1.0 - d), x * (1.0 - d / 2.0));
        if a == b || b == x {
            continue;
        }
        let (fa, fb) = match (f(expr, a), f(expr, b)) {
            (Some(fa), Some(fb)) => (fa, fb),
            _ => continue,
        };
        if require_huge_values && fa.abs().max(fb.abs()) <= 1e100 {
            continue;
        }
        let (sa, sb) = (ScaledFloat::from_f64(a), ScaledFloat::from_f64(b));
        let (sfa, sfb) = (ScaledFloat::from_f64(fa), ScaledFloat::from_f64(fb));
        let run = sb.sub(sa);
        slopes.push((d, sfb.sub(sfa).div(run)));
        // Secant intercept (b*fa - a*fb) / (b - a): both
        // products overflow f64 at these magnitudes, and
        // their rounding would swamp the cancellation, so
        // it is formed exactly in integer mantissas.
        intercepts.push((d, secant_intercept(a, b, fa, fb)));
    }
    if slopes.len() < 2 {
        return None;
    }
    // Guard against a pole at x: secant estimates there
    // diverge as the pairs close in instead of converging.
    for estimates in [&slopes, &intercepts] {
        if estimates.len() == 3 {
            let d1 = estimates[1].1.sub(estimates[0].1).abs();
            let d2 = estimates[2].1.sub(estimates[1].1).abs();
            let allowance = d1.mul_f64(2.0).add(
                ScaledFloat::from_f64(1.0)
                    .add(estimates[2].1.abs())
                    .mul_f64(1e-9),
            );
            if d2.cmp_abs(allowance) == std::cmp::Ordering::Greater {
                return None;
            }
        }
    }
    let extrapolate = |estimates: &[(f64, ScaledFloat)]| -> ScaledFloat {
        let last = estimates[estimates.len() - 1].1;
        let prev = estimates[estimates.len() - 2].1;
        // Already converged to rounding level: the error of
        // the closest secant is about the last step change,
        // and extrapolation would amplify rounding instead.
        let scale = if last.cmp_abs(prev) == std::cmp::Ordering::Less {
            prev.abs()
        } else {
            last.abs()
        };
        if last.sub(prev).cmp_abs(scale.mul_f64(1e-13)) != std::cmp::Ordering::Greater {
            return last;
        }
        // Lagrange extrapolation to d = 0.
        let mut total = ScaledFloat::zero();
        for (i, (di, value)) in estimates.iter().enumerate() {
            let mut weight = 1.0;
            for (j, (dj, _)) in estimates.iter().enumerate() {
                if i != j {
                    weight *= -dj / (di - dj);
                }
            }
            total = total.add(value.mul_f64(weight));
        }
        total
    };
    Some((
        extrapolate(&slopes).to_f64()?,
        extrapolate(&intercepts).to_f64()?,
    ))
}

/// Average (mean) value of the function over `[lo, hi]`:
/// the definite integral divided by the width. A zero-width
/// interval averages to the point value. `None` exactly
/// where [`integrate`] refuses. The division is scaled, so
/// a width that overflows f64 (opposite-signed huge bounds)
/// still averages correctly.
pub fn average_value(expr: &str, lo: f64, hi: f64) -> Option<f64> {
    if !lo.is_finite() || !hi.is_finite() {
        return None;
    }
    if lo == hi {
        return f(expr, lo);
    }
    let width = ScaledFloat::from_f64(hi).sub(ScaledFloat::from_f64(lo));
    integrate_scaled(expr, lo, hi)?.div(width).to_f64()
}

/// Arc length of the graph over `[lo, hi]` by adaptive
/// polyline subdivision: a segment is split until the two
/// half-segments stop adding length, so kinks (`abs(x)`)
/// and steep-but-finite stretches are measured, while a
/// vertical asymptote (undefined midpoint, or length that
/// keeps growing past the evaluation budget) is refused.
/// Honest limit: a jump discontinuity is measured as the
/// vertical segment joining its sides, since the polyline
/// cannot distinguish it from a very steep slope.
pub fn arc_length(expr: &str, lo: f64, hi: f64) -> Option<f64> {
    if !lo.is_finite() || !hi.is_finite() {
        return None;
    }
    if lo == hi {
        return f(expr, lo).map(|_| 0.0);
    }
    let (lo, hi) = if hi < lo { (hi, lo) } else { (lo, hi) };
    let (flo, fhi) = (f(expr, lo)?, f(expr, hi)?);
    let coarse = (hi - lo).hypot(fhi - flo);
    if !coarse.is_finite() {
        return None;
    }
    let mut budget = 100_000usize;
    arc_rec(
        expr,
        lo,
        flo,
        hi,
        fhi,
        40,
        // Relative to the coarse length, no absolute floor:
        // a 1e-12-scale arc needs 1e-12-scale tolerance, not
        // acceptance of its first chord sum.
        1e-9 * coarse / (hi - lo),
        &mut budget,
    )
}

#[allow(clippy::too_many_arguments)]
fn arc_rec(
    expr: &str,
    a: f64,
    fa: f64,
    b: f64,
    fb: f64,
    depth: u32,
    tol: f64,
    budget: &mut usize,
) -> Option<f64> {
    if *budget == 0 {
        return None;
    }
    *budget -= 1;
    let m = lerp(a, b, 0.5);
    if m <= a || m >= b {
        // Interval exhausted at f64 resolution.
        return Some((b - a).hypot(fb - fa));
    }
    let fm = f(expr, m)?;
    let left = (m - a).hypot(fm - fa);
    let right = (b - m).hypot(fb - fm);
    let refined = left + right;
    if !refined.is_finite() {
        return None;
    }
    // Tolerance is a density: a segment may contribute
    // error in proportion to its width, so the total stays
    // bounded however the subdivision distributes. The
    // first levels always split: a midpoint that happens
    // to land on the chord (sin over a full period) must
    // not accept the chord sum for the whole arc.
    if depth == 0 || (depth <= 34 && refined - (b - a).hypot(fb - fa) <= tol * (b - a)) {
        return Some(refined);
    }
    Some(
        arc_rec(expr, a, fa, m, fm, depth - 1, tol, budget)?
            + arc_rec(expr, m, fm, b, fb, depth - 1, tol, budget)?,
    )
}

/// Inflection points in `(lo, hi)`: sign changes of the
/// numeric second derivative on a grid, refined by bisection
/// on the second derivative itself. A candidate is kept only
/// if the function is defined there and the concavity signs
/// on either side genuinely differ, so a pole (`1/x` at 0,
/// where f'' also changes sign) and a flat touch (`x^4` at
/// 0, where it does not) are both excluded. Returns (x, y)
/// pairs. Same grid limits as [`find_roots`]: concavity
/// flips narrower than a grid cell can be missed.
pub fn find_inflections(expr: &str, lo: f64, hi: f64) -> Vec<(f64, f64)> {
    const GRID: usize = 1000;
    if !valid_range(lo, hi) {
        return Vec::new();
    }
    let step = hi / GRID as f64 - lo / GRID as f64;
    let seconds: Vec<Option<f64>> = (0..=GRID)
        .map(|i| second_derivative(expr, grid_x(lo, hi, i, GRID)))
        .collect();
    let mut out: Vec<(f64, f64)> = Vec::new();
    // Exact-zero grid points (x^3 at 0 on a symmetric range)
    // with opposite concavity either side are inflections the
    // sign-change scan below would skip over.
    for i in 1..GRID {
        if seconds[i] != Some(0.0) {
            continue;
        }
        let (Some(sl), Some(sr)) = (seconds[i - 1], seconds[i + 1]) else {
            continue;
        };
        if sl == 0.0 || sr == 0.0 || (sl < 0.0) == (sr < 0.0) {
            continue;
        }
        let x = grid_x(lo, hi, i, GRID);
        if let Some(y) = f(expr, x) {
            out.push((x, y));
        }
    }
    for i in 0..GRID {
        let (Some(sa), Some(sb)) = (seconds[i], seconds[i + 1]) else {
            continue;
        };
        if sa == 0.0 || sb == 0.0 || (sa < 0.0) == (sb < 0.0) {
            continue;
        }
        let (mut a, mut b) = (grid_x(lo, hi, i, GRID), grid_x(lo, hi, i + 1, GRID));
        let mut fa = sa;
        let mut ok = true;
        for _ in 0..60 {
            let m = lerp(a, b, 0.5);
            match second_derivative(expr, m) {
                Some(sm) if sm != 0.0 => {
                    if (sm < 0.0) == (fa < 0.0) {
                        a = m;
                        fa = sm;
                    } else {
                        b = m;
                    }
                }
                Some(_) => {
                    a = m;
                    b = m;
                    break;
                }
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        let x = lerp(a, b, 0.5);
        // Verify: defined here, opposite concavity either side.
        let delta = step * 0.25;
        let (Some(y), Some(sl), Some(sr)) = (
            f(expr, x),
            second_derivative(expr, x - delta),
            second_derivative(expr, x + delta),
        ) else {
            continue;
        };
        if sl == 0.0 || sr == 0.0 || (sl < 0.0) == (sr < 0.0) {
            continue;
        }
        if out
            .last()
            .map(|(px, _)| (px - x).abs() > step * 0.5)
            .unwrap_or(true)
        {
            out.push((x, y));
        }
    }
    out.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    out
}

/// Value table: `rows + 1` (x, y) pairs across `[lo, hi]`
/// (`rows` capped at [`MAX_TABLE_ROWS`]), y `None` where
/// undefined. Empty for a non-finite or empty range. For the
/// trace/table view.
pub fn value_table(expr: &str, lo: f64, hi: f64, rows: usize) -> Vec<(f64, Option<f64>)> {
    if !valid_range(lo, hi) {
        return Vec::new();
    }
    if rows == 0 {
        return vec![(lo, f(expr, lo))];
    }
    let rows = rows.min(MAX_TABLE_ROWS);
    (0..=rows)
        .map(|i| {
            let x = grid_x(lo, hi, i, rows);
            (x, f(expr, x))
        })
        .collect()
}

/// Format a summary value without lying about scale: tiny
/// non-zero values are not rounded to "0" and huge ones use
/// scientific notation instead of hundreds of digits.
fn fmt_summary(v: f64) -> String {
    if v == 0.0 {
        return "0".to_string();
    }
    if v.abs() >= 1e7 || v.abs() < 1e-4 {
        let s = format!("{v:.4e}");
        let (mantissa, exp) = s.split_once('e').unwrap_or((s.as_str(), ""));
        let mantissa = mantissa.trim_end_matches('0').trim_end_matches('.');
        return format!("{mantissa}e{exp}");
    }
    format!("{v:.4}")
        .trim_end_matches('0')
        .trim_end_matches('.')
        .to_string()
}

/// One-line analysis summary for the Graphing tab status area:
/// roots, extrema and the integral over the visible range.
/// Parts that cannot be computed are omitted, never invented;
/// a function with no finite values in range says so instead
/// of claiming it merely has no roots.
pub fn analysis_summary(expr: &str, lo: f64, hi: f64) -> String {
    if !valid_range(lo, hi) {
        return "No finite values in range".into();
    }
    let fmt = fmt_summary;
    let mut parts = Vec::new();
    let roots = find_roots(expr, lo, hi);
    if !roots.is_empty() {
        let shown: Vec<String> = roots.iter().take(4).map(|r| fmt(*r)).collect();
        let more = if roots.len() > 4 { ", …" } else { "" };
        parts.push(format!("roots x = {}{more}", shown.join(", ")));
    }
    let extrema = find_extrema(expr, lo, hi);
    if !extrema.is_empty() {
        let shown: Vec<String> = extrema
            .iter()
            .take(3)
            .map(|e| {
                format!(
                    "{} ({}, {})",
                    if e.kind == ExtremumKind::Minimum {
                        "min"
                    } else {
                        "max"
                    },
                    fmt(e.x),
                    fmt(e.y)
                )
            })
            .collect();
        let more = if extrema.len() > 3 {
            format!(", +{} more", extrema.len() - 3)
        } else {
            String::new()
        };
        parts.push(format!("{}{more}", shown.join(", ")));
    }
    let inflections = find_inflections(expr, lo, hi);
    if !inflections.is_empty() {
        let shown: Vec<String> = inflections
            .iter()
            .take(3)
            .map(|(x, y)| format!("({}, {})", fmt(*x), fmt(*y)))
            .collect();
        let more = if inflections.len() > 3 {
            format!(", +{} more", inflections.len() - 3)
        } else {
            String::new()
        };
        parts.push(format!("inflection {}{more}", shown.join(", ")));
    }
    if let Some(area) = integrate(expr, lo, hi) {
        parts.push(format!("integral {}..{} = {}", fmt(lo), fmt(hi), fmt(area)));
        // Scaled division: `hi - lo` overflows for
        // opposite-signed huge bounds, which silently dropped
        // a representable average from the summary.
        let width = ScaledFloat::from_f64(hi).sub(ScaledFloat::from_f64(lo));
        if !width.is_zero() {
            if let Some(avg) = ScaledFloat::from_f64(area).div(width).to_f64() {
                parts.push(format!("average {}", fmt(avg)));
            }
        }
    }
    if parts.is_empty() {
        // Distinguish "defined but unremarkable" from "no
        // finite values here at all" (invalid expression or
        // wholly outside the domain) with a coarse probe.
        let any_finite = (0..=64).any(|i| f(expr, grid_x(lo, hi, i, 64)).is_some());
        if any_finite {
            "No roots or extrema in range".into()
        } else {
            "No finite values in range".into()
        }
    } else {
        parts.join("  ·  ")
    }
}

// ---------- multi-function graphing ----------

/// Maximum simultaneous functions on the Graphing tab.
pub const MAX_GRAPH_FUNCTIONS: usize = 4;

/// One graphed function slot: an expression in `x` plus its
/// visibility. Colour is a view concern (theme tokens), keyed
/// by slot index, so it is not stored here.
#[derive(Clone, Debug, PartialEq)]
pub struct GraphFunction {
    pub expr: String,
    pub visible: bool,
}

impl GraphFunction {
    pub fn new(expr: impl Into<String>) -> Self {
        Self {
            expr: expr.into(),
            visible: true,
        }
    }
    /// Slot label, e.g. `y1` for index 0.
    pub fn label(index: usize) -> String {
        format!("y{}", index.saturating_add(1))
    }
}

/// Graphing-tab state: up to [`MAX_GRAPH_FUNCTIONS`] functions,
/// the selected slot (editing / trace / analysis follow it)
/// and the symmetric x range `[-range, range]`.
#[derive(Clone, Debug, PartialEq)]
pub struct GraphState {
    pub functions: Vec<GraphFunction>,
    pub selected: usize,
    pub range: f64,
}

impl Default for GraphState {
    fn default() -> Self {
        Self::new()
    }
}

impl GraphState {
    pub fn new() -> Self {
        Self {
            functions: vec![GraphFunction::new("sin(x) + x/4")],
            selected: 0,
            range: 10.0,
        }
    }

    /// Seeded demo: three visible curves that intersect each
    /// other plus a fourth, hidden, asymptote example, so the
    /// legend / toggle / intersection UI is visible at once.
    pub fn demo() -> Self {
        Self {
            functions: vec![
                GraphFunction::new("sin(x) + x/4"),
                GraphFunction::new("cos(x)"),
                GraphFunction::new("x^2/8 - 2"),
                GraphFunction {
                    expr: "1/x".into(),
                    visible: false,
                },
            ],
            selected: 0,
            range: 10.0,
        }
    }

    pub fn selected_expr(&self) -> &str {
        self.functions
            .get(self.selected)
            .map(|f| f.expr.as_str())
            .unwrap_or("")
    }

    pub fn selected_expr_mut(&mut self) -> &mut String {
        // Hand-built/persisted state may have no slots or a
        // selection past the end; repair instead of panicking
        // on the index.
        if self.functions.is_empty() {
            self.functions.push(GraphFunction::new(""));
            self.selected = 0;
        }
        self.selected = self.selected.min(self.functions.len() - 1);
        &mut self.functions[self.selected].expr
    }

    pub fn set_selected_expr(&mut self, expr: impl Into<String>) {
        *self.selected_expr_mut() = expr.into();
    }

    pub fn select(&mut self, index: usize) -> bool {
        if index < self.functions.len() {
            self.selected = index;
            true
        } else {
            false
        }
    }

    pub fn toggle_visible(&mut self, index: usize) -> Option<bool> {
        let f = self.functions.get_mut(index)?;
        f.visible = !f.visible;
        Some(f.visible)
    }

    /// Append a function and select it. `false` at the cap.
    pub fn add_function(&mut self, expr: impl Into<String>) -> bool {
        if self.functions.len() >= MAX_GRAPH_FUNCTIONS {
            return false;
        }
        self.functions.push(GraphFunction::new(expr));
        self.selected = self.functions.len() - 1;
        true
    }

    /// Remove the selected function. Keeps at least one slot.
    pub fn remove_selected(&mut self) -> bool {
        if self.functions.len() <= 1 {
            return false;
        }
        // Normalise a hand-built out-of-bounds selection
        // instead of panicking in `remove`.
        self.selected = self.selected.min(self.functions.len() - 1);
        self.functions.remove(self.selected);
        self.selected = self.selected.min(self.functions.len() - 1);
        true
    }

    pub fn visible_count(&self) -> usize {
        self.functions
            .iter()
            .filter(|f| f.visible && !f.expr.trim().is_empty())
            .count()
    }
}

/// Sample every visible, non-empty function; hidden slots are
/// omitted entirely and slots past [`MAX_GRAPH_FUNCTIONS`]
/// are ignored, so a hand-built over-cap list cannot turn
/// into unbounded sampling work. Returns `(slot index,
/// samples)` pairs so the view can colour by slot.
pub fn sample_visible(
    functions: &[GraphFunction],
    lo: f64,
    hi: f64,
    n: usize,
    y_span: f64,
) -> Vec<(usize, Vec<Sample>)> {
    functions
        .iter()
        .take(MAX_GRAPH_FUNCTIONS)
        .enumerate()
        .filter(|(_, f)| f.visible && !f.expr.trim().is_empty())
        .map(|(i, f)| (i, sample_series(&f.expr, lo, hi, n, y_span)))
        .collect()
}

/// Trace readout for the selected function at `x`:
/// `(slot, y, numeric derivative)`. Derivative is `None`
/// where it cannot be estimated; the whole readout is `None`
/// where the selected function is undefined at `x`.
pub fn trace_selected(state: &GraphState, x: f64) -> Option<(usize, f64, Option<f64>)> {
    let expr = state.selected_expr();
    if expr.trim().is_empty() {
        return None;
    }
    let y = f(expr, x)?;
    Some((state.selected, y, derivative(expr, x)))
}

/// A numerically located intersection of two visible slots.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Intersection {
    pub x: f64,
    pub y: f64,
    pub first: usize,
    pub second: usize,
}

fn diff(a: &str, b: &str, x: f64) -> Option<f64> {
    // Both values are finite, but their difference can
    // overflow to +-inf (curves near +1e308 and -1e308).
    // An infinite difference poisoned every scale guard in
    // the bisection (thresholds became inf, so a jump
    // discontinuity "collapsed" into a fabricated
    // intersection). Clamp to the f64 range: the sign and
    // the huge magnitude are what the guards need.
    Some((f(a, x)? - f(b, x)?).clamp(-f64::MAX, f64::MAX))
}

/// Continuity guard for a candidate crossing at `x`: the
/// difference just either side must have collapsed well below
/// the bracket's initial magnitude. At a jump discontinuity or
/// asymptote it stays at (or grows beyond) that magnitude, so
/// the candidate is rejected instead of reported as a root.
fn collapsed(a: &str, b: &str, x: f64, initial_scale: f64) -> bool {
    collapsed_in(a, b, x, initial_scale, None)
}

/// Like [`collapsed`], but at a range endpoint only the
/// interior side must collapse: an exact intersection at a
/// domain edge (sqrt(x) vs 0 at x=0 on [0,4]) is genuine even
/// though the exterior probe is undefined.
fn collapsed_in(a: &str, b: &str, x: f64, initial_scale: f64, range: Option<(f64, f64)>) -> bool {
    let h = 1e-6 * (1.0 + x.abs());
    // The rounding floor scales with the values themselves:
    // an absolute floor let a 1e-13-scaled jump "collapse".
    let probe = |x: f64| -> Option<bool> {
        let (fa, fb) = (f(a, x)?, f(b, x)?);
        let limit = (0.25 * initial_scale).max(1e-9 * fa.abs().max(fb.abs()));
        Some((fa - fb).abs() <= limit)
    };
    let left = probe(x - h);
    let right = probe(x + h);
    match (left, right, range) {
        (Some(l), Some(r), _) => l && r,
        (None, Some(r), Some((lo, _))) if x <= lo => r,
        (Some(l), None, Some((_, hi))) if x >= hi => l,
        _ => false,
    }
}

fn bisect_diff(a: &str, b: &str, mut lo: f64, mut hi: f64, dlo: f64, dhi: f64) -> Option<f64> {
    let initial_scale = dlo.abs().max(dhi.abs());
    let mut dlo = dlo;
    for _ in 0..80 {
        let mid = lo / 2.0 + hi / 2.0;
        // Undefined inside the bracket: a pole / domain edge,
        // not a crossing we can honestly locate.
        let dm = diff(a, b, mid)?;
        if dm == 0.0 {
            return collapsed(a, b, mid, initial_scale).then_some(mid);
        }
        // Difference exploding as the bracket shrinks is an
        // asymptote signature; a genuine crossing collapses.
        if dm.abs() > 100.0 * initial_scale {
            return None;
        }
        if (hi - lo) < 1e-11 * (1.0 + mid.abs()) {
            let ok = dm.abs()
                <= (1e-7 * initial_scale).max(
                    1e-12
                        * f(a, mid)
                            .unwrap_or(0.0)
                            .abs()
                            .max(f(b, mid).unwrap_or(0.0).abs()),
                )
                && collapsed(a, b, mid, initial_scale);
            return ok.then_some(mid);
        }
        if (dlo < 0.0) == (dm < 0.0) {
            lo = mid;
            dlo = dm;
        } else {
            hi = mid;
        }
    }
    let mid = lo / 2.0 + hi / 2.0;
    match diff(a, b, mid) {
        Some(dm)
            if dm.abs()
                <= (1e-7 * initial_scale).max(
                    1e-12
                        * f(a, mid)
                            .unwrap_or(0.0)
                            .abs()
                            .max(f(b, mid).unwrap_or(0.0).abs()),
                )
                && collapsed(a, b, mid, initial_scale) =>
        {
            Some(mid)
        }
        _ => None,
    }
}

/// Refine a candidate tangential touch: ternary search for
/// the minimum of `|a - b|` on `[lo, hi]` (the two grid cells
/// around a local minimum of the sampled difference). Returns
/// the touch point only when the refined gap collapses to
/// ~0 relative to the value there and the continuity guard
/// passes, so a near-miss (curves that approach but never
/// meet) and a pole/domain edge are rejected, not reported.
/// Undefined samples inside the bracket reject the candidate.
fn refine_tangent(
    a: &str,
    b: &str,
    bracket_lo: f64,
    bracket_hi: f64,
    scale: f64,
    sign: f64,
) -> Option<f64> {
    let (mut lo, mut hi) = (bracket_lo, bracket_hi);
    for _ in 0..70 {
        let m1 = lo * (2.0 / 3.0) + hi / 3.0;
        let m2 = lo / 3.0 + hi * (2.0 / 3.0);
        let v1 = diff(a, b, m1)?.abs();
        let v2 = diff(a, b, m2)?.abs();
        if v1 < v2 {
            hi = m2;
        } else {
            lo = m1;
        }
    }
    let mut x = lo / 2.0 + hi / 2.0;
    // A smooth touch is a double root: |difference| is flat
    // there, so ternary search alone locates x only to about
    // sqrt(eps) (~1e-8). The derivative of the difference
    // crosses zero linearly at the touch, so bisect on its
    // sign over the original bracket when the endpoint signs
    // bracket a minimum (difference above zero) or maximum
    // (below zero). Falls back to the ternary point when the
    // derivative does not bracket (kinks the central
    // difference cannot sign, domain edges, noise).
    let deriv = |x: f64| -> Option<f64> {
        let h = 1e-6 * (1.0 + x.abs());
        Some((diff(a, b, x + h)? - diff(a, b, x - h)?) / (2.0 * h))
    };
    if let (Some(dlo), Some(dhi)) = (deriv(bracket_lo), deriv(bracket_hi)) {
        if dlo * sign < 0.0 && dhi * sign > 0.0 {
            let (mut lo, mut hi) = (bracket_lo, bracket_hi);
            for _ in 0..70 {
                let mid = lo / 2.0 + hi / 2.0;
                match deriv(mid) {
                    Some(dm) if dm * sign < 0.0 => lo = mid,
                    Some(_) => hi = mid,
                    None => break,
                }
            }
            let cand = lo / 2.0 + hi / 2.0;
            // Keep whichever point actually closes the gap
            // further; derivative bisection can wander on a
            // noisy difference.
            if let (Some(g_cand), Some(g_x)) = (diff(a, b, cand), diff(a, b, x)) {
                if g_cand.abs() <= g_x.abs() {
                    x = cand;
                }
            }
        }
    }
    let gap = diff(a, b, x)?.abs();
    let y = f(a, x)?;
    // Absolute bound rejects near misses (x^2+1e-6); relative
    // bound rejects scaled near misses ((x^2+1)/1e12, whose
    // whole difference is ~1e-12) that an absolute-only or
    // y-scaled tolerance would report as a touch.
    if gap <= 1e-9
        && gap <= 1e-7 * scale
        && gap <= 1e-9 * (1.0 + y.abs())
        && collapsed(a, b, x, scale)
    {
        Some(x)
    } else {
        None
    }
}

/// Intersections of every pair of visible, non-empty functions
/// in `[lo, hi]`, sorted by x. Numeric only: sign changes of
/// the difference on a 1000-cell grid, refined by bisection
/// (x tolerance ~1e-11 relative), plus tangential touches
/// (same-sign local minima of `|f - g|`, ternary/derivative
/// refined, accepted only at `|f - g| <= 1e-9` and
/// `<= 1e-7` of the neighbouring magnitude; see
/// `refine_tangent`). Honest limits: coincident functions
/// (difference ~0 across the grid) are not listed as
/// infinitely many points, crossings/touches narrower than a
/// grid cell can be missed, a touch at a range endpoint is
/// only found when it is exact there, and sign changes at
/// asymptotes / jump discontinuities are rejected by the
/// magnitude + continuity guards rather than reported.
pub fn find_intersections(functions: &[GraphFunction], lo: f64, hi: f64) -> Vec<Intersection> {
    const GRID: usize = 1000;
    if !valid_range(lo, hi) {
        return Vec::new();
    }
    let visible: Vec<usize> = functions
        .iter()
        .take(MAX_GRAPH_FUNCTIONS)
        .enumerate()
        .filter(|(_, f)| f.visible && !f.expr.trim().is_empty())
        .map(|(i, _)| i)
        .collect();
    // Pre-sample each visible function once for all pairs.
    let sampled: Vec<Vec<Option<f64>>> = visible
        .iter()
        .map(|&i| {
            (0..=GRID)
                .map(|k| f(&functions[i].expr, grid_x(lo, hi, k, GRID)))
                .collect()
        })
        .collect();
    let mut out: Vec<Intersection> = Vec::new();
    for p in 0..visible.len() {
        for q in (p + 1)..visible.len() {
            let (i, j) = (visible[p], visible[q]);
            let (a, b) = (&functions[i].expr, &functions[j].expr);
            let ds: Vec<Option<f64>> = sampled[p]
                .iter()
                .zip(&sampled[q])
                .map(|(u, v)| match (u, v) {
                    (Some(u), Some(v)) => Some((u - v).clamp(-f64::MAX, f64::MAX)),
                    _ => None,
                })
                .collect();
            // Coincident on the grid: not a list of points.
            // "Tiny" is relative to the functions' own
            // magnitude: 1e-13*x vs -1e-13*x crosses at 0 and
            // must not be skipped as coincident.
            let magnitude = sampled[p]
                .iter()
                .chain(&sampled[q])
                .filter_map(|v| *v)
                .map(f64::abs)
                .fold(0.0, f64::max);
            let finite = ds.iter().filter(|d| d.is_some()).count();
            let tiny = ds
                .iter()
                .filter(|d| matches!(d, Some(v) if v.abs() <= 1e-12 * magnitude))
                .count();
            if finite > 0 && tiny * 2 > finite {
                continue;
            }
            let push = |x: f64, out: &mut Vec<Intersection>| {
                if let Some(y) = f(a, x) {
                    if !out.iter().any(|e: &Intersection| {
                        e.first == i && e.second == j && (e.x - x).abs() < 1e-7
                    }) {
                        out.push(Intersection {
                            x,
                            y,
                            first: i,
                            second: j,
                        });
                    }
                }
            };
            for k in 0..=GRID {
                let x = grid_x(lo, hi, k, GRID);
                if ds[k] == Some(0.0) {
                    // Exact grid crossing/touch: require finite
                    // neighbours that have collapsed toward it,
                    // so a pole sampled as 0 by one side cannot
                    // fake a point.
                    let scale = [k.checked_sub(1), (k + 1 <= GRID).then_some(k + 1)]
                        .into_iter()
                        .flatten()
                        .filter_map(|n| ds[n])
                        .map(f64::abs)
                        .fold(0.0, f64::max);
                    if scale > 0.0 && collapsed_in(a, b, x, scale, Some((lo, hi))) {
                        push(x, &mut out);
                    }
                }
                if k == GRID {
                    break;
                }
                if let (Some(d0), Some(d1)) = (ds[k], ds[k + 1]) {
                    if d0 != 0.0 && d1 != 0.0 && (d0 < 0.0) != (d1 < 0.0) {
                        let x1 = grid_x(lo, hi, k + 1, GRID);
                        if let Some(root) = bisect_diff(a, b, x, x1, d0, d1) {
                            push(root, &mut out);
                        }
                    }
                }
            }
            // Tangential touches: interior grid points where
            // |difference| is a same-sign local minimum (the
            // curves approach, kiss and separate without a
            // sign change). Refined and gap-checked, so
            // near-misses stay unreported. A plateau of equal
            // minima (touch midway between two samples)
            // qualifies at both samples and dedups in `push`;
            // a flat constant difference never qualifies.
            for k in 1..GRID {
                let (Some(dm), Some(d0), Some(dp)) = (ds[k - 1], ds[k], ds[k + 1]) else {
                    continue;
                };
                if d0 == 0.0 || (dm < 0.0) != (d0 < 0.0) || (dp < 0.0) != (d0 < 0.0) {
                    continue;
                }
                let (am, a0, ap) = (dm.abs(), d0.abs(), dp.abs());
                if a0 > am || a0 > ap || (a0 == am && a0 == ap) {
                    continue;
                }
                if let Some(touch) = refine_tangent(
                    a,
                    b,
                    grid_x(lo, hi, k - 1, GRID),
                    grid_x(lo, hi, k + 1, GRID),
                    am.max(ap),
                    if d0 < 0.0 { -1.0 } else { 1.0 },
                ) {
                    push(touch, &mut out);
                }
            }
        }
    }
    out.sort_by(|u, v| u.x.partial_cmp(&v.x).unwrap_or(std::cmp::Ordering::Equal));
    out
}

/// One-line intersection list for the Graphing tab, e.g.
/// `y1=y2 at (0.71, 0.76); y1=y3 at (-1.41, -1.75)`.
pub fn intersection_summary(points: &[Intersection]) -> String {
    if points.is_empty() {
        return "No intersections of visible functions in range".into();
    }
    // Same formatter as analysis_summary: small/huge values
    // keep their scale in scientific notation instead of
    // rounding to 0 or printing full decimal.
    let fmt = fmt_summary;
    let shown: Vec<String> = points
        .iter()
        .take(4)
        .map(|e| {
            format!(
                "{}={} at ({}, {})",
                GraphFunction::label(e.first),
                GraphFunction::label(e.second),
                fmt(e.x),
                fmt(e.y)
            )
        })
        .collect();
    let more = if points.len() > 4 {
        format!("; +{} more", points.len() - 4)
    } else {
        String::new()
    };
    format!("Intersections: {}{more}", shown.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f64, b: f64, tol: f64) {
        assert!((a - b).abs() < tol, "{a} != {b} (tol {tol})");
    }

    #[test]
    fn roots_of_polynomial_and_sine() {
        let r = find_roots("x^2 - 4", -10.0, 10.0);
        assert_eq!(r.len(), 2, "{r:?}");
        close(r[0], -2.0, 1e-9);
        close(r[1], 2.0, 1e-9);
        let r = find_roots("sin(x)", -7.0, 7.0);
        assert_eq!(r.len(), 5, "{r:?}"); // -2pi..2pi
        close(r[2], 0.0, 1e-9);
        // Touching root is not a sign change: not reported.
        assert!(find_roots("x^2", -1.0, 1.0).len() <= 1);
        assert!(find_roots("x^2 + 1", -5.0, 5.0).is_empty());
    }

    #[test]
    fn asymptote_is_not_a_root() {
        // 1/x changes sign at 0 but has no root.
        assert!(find_roots("1/x", -2.0, 2.0).is_empty());
        assert!(find_roots("tan(x)", -1.0, 1.0).len() == 1); // only x=0
    }

    #[test]
    fn extrema_found_and_refined() {
        let e = find_extrema("x^2 - 4x + 3", -5.0, 5.0);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, ExtremumKind::Minimum);
        close(e[0].x, 2.0, 1e-6);
        close(e[0].y, -1.0, 1e-6);
        let e = find_extrema("sin(x)", 0.0, 6.3);
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].kind, ExtremumKind::Maximum);
        close(e[0].x, std::f64::consts::FRAC_PI_2, 1e-5);
        assert!(find_extrema("2x + 1", -5.0, 5.0).is_empty());
    }

    #[test]
    fn derivative_and_integral() {
        close(derivative("x^3", 2.0).unwrap(), 12.0, 1e-4);
        close(derivative("sin(x)", 0.0).unwrap(), 1.0, 1e-6);
        // Integral of x^2 from 0..3 = 9; sin 0..pi = 2.
        close(integrate("x^2", 0.0, 3.0).unwrap(), 9.0, 1e-8);
        close(
            integrate("sin(x)", 0.0, std::f64::consts::PI).unwrap(),
            2.0,
            1e-8,
        );
        close(integrate("x", 3.0, 0.0).unwrap(), -4.5, 1e-9);
        assert_eq!(integrate("x", 1.0, 1.0), Some(0.0));
        // Undefined across the interval: honest None.
        assert!(integrate("1/x", -1.0, 1.0).is_none());
        assert!(integrate("sqrt(x)", -1.0, 4.0).is_none());
    }

    #[test]
    fn sampling_breaks_at_discontinuities() {
        let s = sample_series("1/x", -1.0, 1.0, 100, 2.0);
        assert!(s.iter().any(|p| p.y.is_none()), "asymptote break present");
        let s = sample_series("x^2", -2.0, 2.0, 10, 4.0);
        assert_eq!(s.len(), 11);
        assert!(s.iter().all(|p| p.y.is_some()));
        let t = value_table("x^2", 0.0, 2.0, 2);
        assert_eq!(t.len(), 3);
        close(t[2].1.unwrap(), 4.0, 1e-12);
    }

    #[test]
    fn summary_mentions_roots_and_integral() {
        let s = analysis_summary("x^2 - 4", -5.0, 5.0);
        assert!(s.contains("roots"), "{s}");
        assert!(s.contains("integral"), "{s}");
        assert!(analysis_summary("x^2 + 1", -1.0, 1.0).contains("min"));
    }
    fn funcs(exprs: &[&str]) -> Vec<GraphFunction> {
        exprs.iter().map(|e| GraphFunction::new(*e)).collect()
    }

    #[test]
    fn intersections_of_pairs() {
        // x^2 = 2x at x = 0 and x = 2.
        let pts = find_intersections(&funcs(&["x^2", "2x"]), -5.0, 5.0);
        assert_eq!(pts.len(), 2, "{pts:?}");
        close(pts[0].x, 0.0, 1e-9);
        close(pts[1].x, 2.0, 1e-9);
        close(pts[1].y, 4.0, 1e-9);
        assert_eq!((pts[0].first, pts[0].second), (0, 1));
        // sin = cos at pi/4 in [0, pi].
        let pts = find_intersections(&funcs(&["sin(x)", "cos(x)"]), 0.0, 3.2);
        assert_eq!(pts.len(), 1, "{pts:?}");
        close(pts[0].x, std::f64::consts::FRAC_PI_4, 1e-9);
        // Parallel lines never meet; coincident lines are not
        // reported as a flood of points.
        assert!(find_intersections(&funcs(&["x + 1", "x + 2"]), -5.0, 5.0).is_empty());
        assert!(find_intersections(&funcs(&["x + 1", "x + 1"]), -5.0, 5.0).is_empty());
        // Summary names the slots.
        let s = intersection_summary(&find_intersections(&funcs(&["x", "-x"]), -2.0, 2.0));
        assert!(s.contains("y1=y2 at (0, 0)"), "{s}");
    }

    #[test]
    fn asymptote_and_jump_are_not_intersections() {
        // 1/x crosses y=0 in sign only, at its pole.
        assert!(find_intersections(&funcs(&["1/x", "0"]), -2.0, 2.0).is_empty());
        // tan(x) = 0 only at x=0 in [-2, 2]; the poles at
        // +/-pi/2 are sign changes, not intersections.
        let pts = find_intersections(&funcs(&["tan(x)", "0"]), -2.0, 2.0);
        assert_eq!(pts.len(), 1, "{pts:?}");
        close(pts[0].x, 0.0, 1e-9);
        // floor(x) jumps over 0.5 at x=1 without equalling it.
        assert!(find_intersections(&funcs(&["floor(x)", "0.5"]), -2.0, 3.0).is_empty());
        // 1/x = x has genuine crossings at +/-1 despite the pole.
        let pts = find_intersections(&funcs(&["1/x", "x"]), -3.0, 3.0);
        assert_eq!(pts.len(), 2, "{pts:?}");
        close(pts[0].x, -1.0, 1e-9);
        close(pts[1].x, 1.0, 1e-9);
    }

    #[test]
    fn tangential_touches_are_found_off_grid() {
        // Ranges offset so no grid point lands on the touch:
        // the sign-change scan alone would miss both.
        let pts = find_intersections(&funcs(&["x^2", "0"]), -4.713, 5.287);
        assert_eq!(pts.len(), 1, "{pts:?}");
        close(pts[0].x, 0.0, 1e-9);
        close(pts[0].y, 0.0, 1e-9);
        let pts = find_intersections(&funcs(&["(x-1)^2", "0"]), -3.713, 6.287);
        assert_eq!(pts.len(), 1, "{pts:?}");
        close(pts[0].x, 1.0, 1e-9);
        // Touch from below, and a V-shaped (non-smooth) touch.
        let pts = find_intersections(&funcs(&["-(x+2)^2", "0"]), -6.713, 3.287);
        assert_eq!(pts.len(), 1, "{pts:?}");
        close(pts[0].x, -2.0, 1e-9);
        let pts = find_intersections(&funcs(&["abs(x-0.37)", "0"]), -4.713, 5.287);
        assert_eq!(pts.len(), 1, "{pts:?}");
        close(pts[0].x, 0.37, 1e-9);
        // A touch and a crossing in the same pair, each once:
        // (x-1)^2 (x+2) touches at x=1, crosses at x=-2.
        let pts = find_intersections(&funcs(&["(x-1)^2*(x+2)", "0"]), -4.713, 5.287);
        assert_eq!(pts.len(), 2, "{pts:?}");
        close(pts[0].x, -2.0, 1e-9);
        close(pts[1].x, 1.0, 1e-9);
    }

    #[test]
    fn near_misses_and_asymptotes_are_not_touches() {
        // Minimum 1e-6 above zero: a near miss, not a touch.
        assert!(find_intersections(&funcs(&["x^2+0.000001", "0"]), -4.713, 5.287).is_empty());
        // Scaled near miss: minimum 1e-12, but that is the
        // whole magnitude of the difference, not a collapse.
        assert!(
            find_intersections(&funcs(&["(x^2+1)/1000000000000", "0"]), -4.713, 5.287).is_empty()
        );
        // Pole with one sign both sides: |1/x^2| has no local
        // minimum near zero, and nothing is reported.
        assert!(find_intersections(&funcs(&["1/x^2", "0"]), -2.0, 2.0).is_empty());
        // Jump over the line without equalling it.
        assert!(find_intersections(&funcs(&["floor(x)", "0.5"]), -2.713, 3.287).is_empty());
    }

    #[test]
    fn tangential_touches_are_found_without_a_grid_point() {
        // (x-1.373)^2+1 kisses y=1 at x=1.373; on [-5,5] the
        // 1000-cell grid steps by 0.01, so no grid point lands
        // on the touch and there is no sign change. Previously
        // missed entirely.
        let pts = find_intersections(&funcs(&["(x-1.373)^2+1", "1"]), -5.0, 5.0);
        assert_eq!(pts.len(), 1, "{pts:?}");
        close(pts[0].x, 1.373, 1e-9);
        close(pts[0].y, 1.0, 1e-9);
        // Touch from below: -(x+2.313)^2 meets y=0.
        let pts = find_intersections(&funcs(&["-(x+2.313)^2", "0"]), -5.0, 5.0);
        assert_eq!(pts.len(), 1, "{pts:?}");
        close(pts[0].x, -2.313, 1e-9);
        close(pts[0].y, 0.0, 1e-9);
        // Cusp touch: abs(x-0.731) meets y=0 (V, not smooth).
        let pts = find_intersections(&funcs(&["abs(x-0.731)", "0"]), -3.0, 3.0);
        assert_eq!(pts.len(), 1, "{pts:?}");
        close(pts[0].x, 0.731, 1e-9);
        // sin(x) kisses y=1 at pi/2 without crossing.
        let pts = find_intersections(&funcs(&["sin(x)", "1"]), 0.0, 6.3);
        assert_eq!(pts.len(), 1, "{pts:?}");
        close(pts[0].x, std::f64::consts::FRAC_PI_2, 1e-9);
        close(pts[0].y, 1.0, 1e-9);
        // Steep scaled touch still collapses to zero gap.
        let pts = find_intersections(&funcs(&["1000*(x-1.373)^2+2", "2"]), -5.0, 5.0);
        assert_eq!(pts.len(), 1, "{pts:?}");
        close(pts[0].x, 1.373, 1e-7);
        // Touch midway between two grid samples (plateau of
        // equal minima) is reported once, not twice.
        let pts = find_intersections(&funcs(&["(x-1.375)^2+1", "1"]), -5.0, 5.0);
        assert_eq!(pts.len(), 1, "{pts:?}");
        close(pts[0].x, 1.375, 1e-9);
    }

    #[test]
    fn near_misses_are_not_tangential_intersections() {
        // Real gaps, however small on screen, are not touches:
        // the refined minimum gap stays well above tolerance.
        assert!(find_intersections(&funcs(&["(x-1.373)^2+1.01", "1"]), -5.0, 5.0).is_empty());
        assert!(find_intersections(&funcs(&["(x-1.373)^2+1.0001", "1"]), -5.0, 5.0).is_empty());
        assert!(find_intersections(&funcs(&["x^2+1", "0"]), -5.0, 5.0).is_empty());
        assert!(find_intersections(&funcs(&["sin(x)", "1.001"]), 0.0, 6.3).is_empty());
        // Curves that approach an asymptote of the other
        // without meeting: 1/x vs a large constant has a
        // genuine crossing, but exp-style approach does not
        // fake a touch. 2^-x approaches 0, never meets it.
        assert!(find_intersections(&funcs(&["2^(-x)", "0"]), -2.0, 10.0).is_empty());
    }

    #[test]
    fn hidden_functions_are_excluded_everywhere() {
        let mut fs = funcs(&["x", "-x", "x^2"]);
        fs[1].visible = false;
        let pts = find_intersections(&fs, -3.0, 3.0);
        // Only y1=y3 remains: x = x^2 at 0 and 1.
        assert_eq!(pts.len(), 2, "{pts:?}");
        assert!(pts.iter().all(|p| p.first == 0 && p.second == 2));
        let sampled = sample_visible(&fs, -1.0, 1.0, 10, 2.0);
        assert_eq!(
            sampled.iter().map(|(i, _)| *i).collect::<Vec<_>>(),
            vec![0, 2]
        );
        assert!(sampled.iter().all(|(_, s)| s.len() == 11));
    }

    #[test]
    fn graph_state_caps_at_four_and_traces_selected() {
        let mut st = GraphState::new();
        assert!(st.add_function("cos(x)"));
        assert!(st.add_function("x^2/8 - 2"));
        assert!(st.add_function("1/x"));
        assert!(!st.add_function("tan(x)"), "cap is {MAX_GRAPH_FUNCTIONS}");
        assert_eq!(st.functions.len(), MAX_GRAPH_FUNCTIONS);
        assert_eq!(st.selected, 3);
        // Trace follows the selected slot, not slot 0.
        let (slot, y, slope) = trace_selected(&st, 2.0).unwrap();
        assert_eq!(slot, 3);
        close(y, 0.5, 1e-12);
        close(slope.unwrap(), -0.25, 1e-6);
        assert!(st.select(1));
        let (slot, y, _) = trace_selected(&st, 0.0).unwrap();
        assert_eq!(slot, 1);
        close(y, 1.0, 1e-12);
        // Toggle + remove keep selection in bounds.
        assert_eq!(st.toggle_visible(1), Some(false));
        assert_eq!(st.visible_count(), 3);
        assert!(st.remove_selected());
        assert_eq!(st.functions.len(), 3);
        assert!(st.selected < 3);
        // Demo seeds the multi-graph screenshot state.
        let demo = GraphState::demo();
        assert_eq!(demo.functions.len(), 4);
        assert_eq!(demo.visible_count(), 3);
        assert!(!find_intersections(&demo.functions, -10.0, 10.0).is_empty());
    }
    #[test]
    fn sampling_is_capped_adaptive_and_guarded() {
        // Unbounded n is capped, not an unbounded allocation.
        let s = sample_series("x", 0.0, 1.0, usize::MAX, 1.0);
        assert_eq!(s.len(), MAX_GRAPH_SAMPLES + 1);
        // Non-finite ranges sample nothing; a NaN y-span does
        // not disable discontinuity breaks.
        assert!(sample_series("x", f64::NEG_INFINITY, 1.0, 10, 1.0).is_empty());
        assert!(sample_series("x", 0.0, f64::INFINITY, 10, 1.0).is_empty());
        let s = sample_series("1/x", -1.0, 1.0, 100, f64::NAN);
        assert!(s.iter().any(|p| p.y.is_none()));
        // Adaptive refinement: a coarse grid over an asymptote
        // gains points near the pole and still breaks; a steep
        // continuous curve gains points instead of breaking.
        let s = sample_series("1/x", -1.0, 1.0, 10, 2.0);
        assert!(s.len() > 11, "{}", s.len());
        assert!(s.iter().any(|p| p.y.is_none()));
        let s = sample_series("exp(3x)", 0.0, 2.0, 4, 1.0);
        assert!(s.len() > 5, "{}", s.len());
        assert!(s.iter().all(|p| p.y.is_some()), "{s:?}");
        // Domain edge is located, not guessed: sqrt samples
        // approach 0 from the right on a coarse grid.
        let s = sample_series("sqrt(x)", -1.0, 1.0, 4, 2.0);
        let first_defined = s.iter().filter_map(|p| p.y.map(|_| p.x)).next().unwrap();
        assert!(first_defined < 0.01, "{first_defined}");
    }

    #[test]
    fn roots_reject_jumps_zero_function_and_keep_steep() {
        // Coincident with the axis: not 2001 roots.
        assert!(find_roots("0", -1.0, 1.0).is_empty());
        assert!(find_roots("x - x", -1.0, 1.0).is_empty());
        // Jump over zero is not a root.
        assert!(find_roots("floor(x) - 0.5", -2.0, 3.0).is_empty());
        // Steep genuine root survives the relative test.
        let r = find_roots("1000000*(x - 0.1234567)", -1.0, 1.0);
        assert_eq!(r.len(), 1, "{r:?}");
        close(r[0], 0.1234567, 1e-9);
        assert!(find_roots("x", f64::NAN, 1.0).is_empty());
        assert!(find_extrema("x^2", 0.0, f64::INFINITY).is_empty());
    }

    #[test]
    fn pole_is_not_an_extremum() {
        assert!(find_extrema("1/abs(x - 0.0007)", -1.0, 1.0).is_empty());
        assert!(find_extrema("-1/abs(x - 0.0007)", -1.0, 1.0).is_empty());
        // Genuine sharp peak is still reported.
        let e = find_extrema("exp(-100x^2)", -1.0, 1.0);
        assert_eq!(e.len(), 1, "{e:?}");
        assert_eq!(e[0].kind, ExtremumKind::Maximum);
        close(e[0].y, 1.0, 1e-6);
    }

    #[test]
    fn derivative_refuses_kinks_jumps_and_poles() {
        assert!(derivative("abs(x)", 0.0).is_none());
        assert!(derivative("floor(x)", 1.0).is_none());
        assert!(derivative("1/x", 0.0).is_none());
        assert!(derivative("x^2", f64::INFINITY).is_none());
        close(derivative("x^2", 0.0).unwrap(), 0.0, 1e-9);
        close(derivative("abs(x)", 2.0).unwrap(), 1.0, 1e-9);
        close(derivative("1/x", 2.0).unwrap(), -0.25, 1e-6);
    }

    #[test]
    fn integral_scales_and_guards() {
        assert!(integrate("x", f64::INFINITY, f64::INFINITY).is_none());
        assert!(integrate("x", 0.0, f64::INFINITY).is_none());
        // Large integral: relative tolerance, not depth-cap
        // subdivision everywhere. Integral of exp 0..700.
        let v = integrate("exp(x)", 0.0, 700.0).unwrap();
        let expect = 700f64.exp() - 1.0;
        assert!((v / expect - 1.0).abs() < 1e-6, "{v} vs {expect}");
        // Jump discontinuity still integrates honestly:
        // floor(x) on 0..3 = 0 + 1 + 2.
        close(integrate("floor(x)", 0.0, 3.0).unwrap(), 3.0, 1e-6);
    }

    #[test]
    fn table_caps_and_summary_honesty() {
        assert_eq!(
            value_table("x", 0.0, 1.0, usize::MAX).len(),
            MAX_TABLE_ROWS + 1
        );
        assert!(value_table("x", 0.0, f64::NAN, 4).is_empty());
        assert_eq!(
            analysis_summary("sqrt(x)", -5.0, -1.0),
            "No finite values in range"
        );
        let s = analysis_summary("x - 12345678", 0.0, 20_000_000.0);
        assert!(s.contains("1.2346e7"), "{s}");
        let s = analysis_summary("sin(x)", 0.0, 30.0);
        assert!(s.contains("more"), "{s}");
    }

    #[test]
    fn hand_built_graph_state_does_not_panic() {
        let mut st = GraphState {
            functions: Vec::new(),
            selected: 7,
            range: 10.0,
        };
        st.set_selected_expr("x^2");
        assert_eq!(st.functions.len(), 1);
        assert_eq!(st.selected_expr(), "x^2");
        let mut st = GraphState {
            functions: funcs(&["x", "x^2", "cos(x)"]),
            selected: 99,
            range: 10.0,
        };
        assert!(st.remove_selected());
        assert_eq!(st.functions.len(), 2);
        assert!(st.selected < 2);
        // Over-cap function lists sample only the first slots.
        let many = funcs(&["x", "x", "x", "x", "x", "x"]);
        assert_eq!(
            sample_visible(&many, -1.0, 1.0, 4, 2.0).len(),
            MAX_GRAPH_FUNCTIONS
        );
    }
    #[test]
    fn tangential_roots_and_endpoint_intersection() {
        let roots = find_roots("(x-1.373)^2", -5.0, 5.0);
        assert_eq!(roots.len(), 1, "{roots:?}");
        close(roots[0], 1.373, 1e-6);
        // Near-miss is not a root.
        assert!(find_roots("(x-1.373)^2+0.001", -5.0, 5.0).is_empty());
        // Exact intersection at a domain edge.
        let pts = find_intersections(
            &[GraphFunction::new("sqrt(x)"), GraphFunction::new("0")],
            0.0,
            4.0,
        );
        assert_eq!(pts.len(), 1, "{pts:?}");
        close(pts[0].x, 0.0, 1e-9);
        // Over-cap function list is bounded like sample_visible.
        let many: Vec<GraphFunction> = (0..20)
            .map(|i| GraphFunction::new(format!("x+{i}")))
            .collect();
        let pts = find_intersections(&many, -1.0, 1.0);
        assert!(pts.iter().all(|p| p.second < MAX_GRAPH_FUNCTIONS));
        // Huge opposite-signed range does not degenerate.
        let pts = find_intersections(
            &[GraphFunction::new("x"), GraphFunction::new("0")],
            -1e308,
            1e308,
        );
        assert_eq!(pts.len(), 1, "{pts:?}");
    }

    #[test]
    fn scaled_kink_and_improper_integrals() {
        assert!(derivative("0.0001*abs(x)", 0.0).is_none());
        close(integrate("1/sqrt(x)", 0.0, 1.0).unwrap(), 2.0, 1e-8);
        close(integrate("ln(x)", 0.0, 1.0).unwrap(), -1.0, 1e-8);
        // Divergent endpoint singularity refused.
        assert!(integrate("1/x", 0.0, 1.0).is_none());
        // Undefined on part of the interval still refused.
        assert!(integrate("sqrt(x)", -1.0, 4.0).is_none());
        // Small intersection keeps its scale in the summary.
        let s = intersection_summary(&[Intersection {
            x: 0.00004,
            y: 1.0,
            first: 0,
            second: 1,
        }]);
        assert!(s.contains("4e-5"), "{s}");
    }

    #[test]
    fn calculus_depth_second_tangent_average_arc_inflection() {
        // Second derivative.
        close(second_derivative("x^3", 2.0).unwrap(), 12.0, 1e-4);
        close(second_derivative("sin(x)", 0.0).unwrap(), 0.0, 1e-6);
        close(
            second_derivative("exp(x)", 1.0).unwrap(),
            std::f64::consts::E,
            1e-5,
        );
        close(second_derivative("x^4", 0.0).unwrap(), 0.0, 1e-6);
        assert!(second_derivative("abs(x)", 0.0).is_none());
        assert!(second_derivative("sqrt(x)", -1.0).is_none());
        // Tangent line: x^2 at x=3 is y = 6x - 9.
        let (slope, intercept) = tangent_line("x^2", 3.0).unwrap();
        close(slope, 6.0, 1e-5);
        close(intercept, -9.0, 1e-4);
        assert!(tangent_line("abs(x)", 0.0).is_none());
        // Average value: x^2 on [0, 3] averages 3; sin on
        // [0, pi] averages 2/pi; reversed bounds agree.
        close(average_value("x^2", 0.0, 3.0).unwrap(), 3.0, 1e-9);
        close(
            average_value("sin(x)", 0.0, std::f64::consts::PI).unwrap(),
            2.0 / std::f64::consts::PI,
            1e-9,
        );
        close(average_value("x^2", 3.0, 0.0).unwrap(), 3.0, 1e-9);
        close(average_value("x^2", 2.0, 2.0).unwrap(), 4.0, 1e-12);
        assert!(average_value("1/x", -1.0, 1.0).is_none());
        // Arc length: 3-4-5 line, kinked abs, quarter circle
        // sqrt(1-x^2) on [0,1] is pi/2, sqrt(x) on [0,1] is
        // (1/4)(sqrt(5) + asinh(2)) * ... known value below.
        close(arc_length("4x/3", 0.0, 3.0).unwrap(), 5.0, 1e-9);
        close(
            arc_length("abs(x)", -1.0, 1.0).unwrap(),
            2.0 * 2.0f64.sqrt(),
            1e-9,
        );
        close(
            arc_length("sqrt(1-x^2)", 0.0, 1.0).unwrap(),
            std::f64::consts::FRAC_PI_2,
            1e-6,
        );
        close(
            arc_length("sqrt(x)", 0.0, 1.0).unwrap(),
            1.478_942_857_544_597_8,
            1e-6,
        );
        close(arc_length("x", 2.0, 2.0).unwrap(), 0.0, 1e-15);
        assert!(arc_length("1/x", -1.0, 1.0).is_none());
        assert!(arc_length("sqrt(x)", -1.0, 1.0).is_none());
        // Inflections: x^3 at 0, sin at 0 and pi, none for x^4
        // (touch, no sign change) or 1/x (pole, not a point).
        let inf = find_inflections("x^3", -2.0, 2.0);
        assert_eq!(inf.len(), 1, "{inf:?}");
        close(inf[0].0, 0.0, 1e-6);
        close(inf[0].1, 0.0, 1e-9);
        let inf = find_inflections("sin(x)", -0.5, 4.0);
        assert_eq!(inf.len(), 2, "{inf:?}");
        close(inf[0].0, 0.0, 1e-6);
        close(inf[1].0, std::f64::consts::PI, 1e-6);
        assert!(find_inflections("x^4", -1.0, 1.0).is_empty());
        assert!(find_inflections("1/x", -1.0, 1.0).is_empty());
        assert!(find_inflections("x^2", -1.0, 1.0).is_empty());
        // Summary wiring mentions inflection and average.
        let s = analysis_summary("x^3", -2.0, 2.0);
        assert!(s.contains("inflection"), "{s}");
        assert!(s.contains("average"), "{s}");
    }
}
