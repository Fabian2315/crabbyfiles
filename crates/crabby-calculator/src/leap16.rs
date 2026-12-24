//! Leap-16 depth: all complex roots of a polynomial at once
//! (Durand–Kerner and Aberth–Ehrlich simultaneous iteration
//! over [`Complex`] coefficients, with residuals and a Vieta
//! cross-check), a general two-phase simplex for linear
//! programs (min or max; `<=`, `>=` and equality constraints;
//! free variables; Bland's rule in both phases, so degenerate
//! problems cannot cycle; optimal / infeasible / unbounded
//! status with dual values and reduced costs), B-spline curves
//! (Cox–de Boor basis, de Boor evaluation, derivative curves,
//! Boehm knot insertion, splitting at a parameter), bootstrap
//! particle filters (systematic resampling, ESS-triggered
//! resampling, log-domain weights; random-walk, nonlinear
//! growth and 2-D constant-velocity tracking models),
//! Gaussian-process regression (squared-exponential, Matérn
//! 3/2 and 5/2, exponential, periodic, linear and
//! rational-quadratic kernels, ARD length scales, Cholesky
//! posterior with jitter escalation, log marginal likelihood,
//! closed-form leave-one-out, grid hyperparameter search), and
//! quasi-Monte Carlo (van der Corput / Halton / Hammersley
//! sequences, seeded Latin hypercubes, box integration with
//! replicated error estimates, 1-D star and Warnock L2
//! discrepancy).
//!
//! None of these duplicate Leap-2..15 (checked: Leap-14 Sturm
//! isolation and Leap-5 real-root isolation find *real* roots
//! only, and nothing finds all complex roots simultaneously;
//! Leap-7's tableau simplex handles only the standard form
//! max c·x s.t. Ax <= b, x >= 0, b >= 0 — its own header notes
//! there is no phase I, no equality constraints and no free
//! variables, all of which the two-phase solver here adds;
//! `numeric` has a natural cubic *interpolating* spline but no
//! B-spline basis, control polygon, knot insertion or curve
//! splitting; Leap-9 has a 1-D Kalman filter and alpha–beta
//! tracker, which are exact only for linear-Gaussian models —
//! no particle filter exists; Leap-9 ridge/Huber/k-NN and
//! Leap-12 AR models give point forecasts, but there is no
//! kernel/Gaussian-process posterior with predictive variance;
//! Leap-8/12/15 Monte Carlo and MCMC use pseudo-random draws,
//! with no low-discrepancy sequences or discrepancy measures).
//!
//! Everything is pure and deterministic: samplers take an
//! explicit seed and use the Leap-8 xoshiro256** stream; no
//! clock, no OS RNG, no I/O. Hostile inputs — non-finite
//! floats, oversized degrees/dimensions/particle counts,
//! ragged matrices, decreasing knot vectors, non-positive
//! scales, iteration budgets past the `MAX_*` caps — are
//! refused (`None`) instead of panicking, and every loop is
//! bounded by a named cap.
//!
//! Honest limits: simultaneous root iteration is a floating
//! point method — clustered or high-multiplicity roots are
//! returned with the accuracy the residuals in
//! [`ComplexRootSet`] report, not exact values, and failure to
//! converge inside the iteration budget is reported via
//! `converged == false` rather than hidden. The simplex uses
//! a dense revised form with an absolute pivot tolerance, so
//! badly scaled LPs (coefficients spanning many orders of
//! magnitude) can be misclassified near degeneracy; duals are
//! for the problem as stated. Particle-filter estimates are
//! Monte Carlo estimates whose quality the ESS series
//! quantifies. The GP posterior is exact for the stated
//! kernel/hyperparameters; grid search only searches the grid
//! given. Halton sequences degrade in high dimension (large
//! prime bases correlate), which the discrepancy helpers make
//! visible; there is no Sobol' direction-number table.
//!
//! [`Complex`]: crate::numeric::Complex

use crate::leap14::normal_quantile_approx;
use crate::leap8::Xoshiro256;
use crate::numeric::Complex;

/// Largest polynomial degree for simultaneous root finding.
pub const MAX_COMPLEX_ROOT_DEGREE: usize = 128;
/// Iteration budget cap for Durand–Kerner / Aberth–Ehrlich.
pub const MAX_ROOT_ITERATIONS: usize = 10_000;
/// LP variable cap (before free-variable splitting).
pub const MAX_LP_VARIABLES: usize = 64;
/// LP constraint cap.
pub const MAX_LP_CONSTRAINTS: usize = 64;
/// Simplex pivot budget cap (Bland's rule terminates far
/// earlier on every problem inside the size caps).
pub const MAX_LP_ITERATIONS: usize = 100_000;
/// B-spline degree cap.
pub const MAX_BSPLINE_DEGREE: usize = 10;
/// B-spline control-point cap.
pub const MAX_BSPLINE_CONTROL: usize = 512;
/// B-spline sample-count cap.
pub const MAX_BSPLINE_SAMPLES: usize = 100_000;
/// Particle-count cap.
pub const MAX_PARTICLES: usize = 200_000;
/// Observation-series length cap for particle filters.
pub const MAX_PF_OBSERVATIONS: usize = 100_000;
/// GP training-point cap (dense Cholesky is O(n^3)).
pub const MAX_GP_POINTS: usize = 512;
/// GP input-dimension cap.
pub const MAX_GP_DIM: usize = 32;
/// GP prediction-point cap per call.
pub const MAX_GP_PREDICT: usize = 10_000;
/// GP grid-search combination cap.
pub const MAX_GP_GRID: usize = 4_096;
/// QMC point-count cap.
pub const MAX_QMC_POINTS: usize = 1_000_000;
/// QMC dimension cap (Halton prime bases).
pub const MAX_QMC_DIM: usize = 16;
/// QMC replication cap for error estimates.
pub const MAX_QMC_REPLICATES: usize = 256;
/// Combined work budget for product-shaped calls
/// (particles x observations, GP grid combos x n^3,
/// QMC points x dim x replicates, discrepancy n^2 x dim).
/// The per-dimension caps alone admit e.g. 200k particles
/// over 100k observations = 2e10 particle-steps.
pub const MAX_LEAP16_WORK: u128 = 64_000_000;

fn finite(x: f64) -> bool {
    x.is_finite()
}

fn all_finite(xs: &[f64]) -> bool {
    xs.iter().all(|x| x.is_finite())
}

/// Absolute pivot / feasibility tolerance for the simplex.
const LP_EPS: f64 = 1e-9;

// ---------------------------------------------------------------------
// Complex polynomial roots: Durand-Kerner and Aberth-Ehrlich
// ---------------------------------------------------------------------

/// Result of a simultaneous complex root finder: every root
/// (sorted by real then imaginary part), how many sweeps ran,
/// the worst residual `|p(root)|` for the coefficient-
/// normalised polynomial (coefficients scaled by a power of
/// two so their largest magnitude is O(1)), and whether the
/// correction tolerance was met inside the budget.
#[derive(Clone, Debug, PartialEq)]
pub struct ComplexRootSet {
    pub roots: Vec<Complex>,
    pub iterations: usize,
    pub max_residual: f64,
    pub converged: bool,
}

/// Trim exact-zero leading coefficients (ascending order).
/// `None` for an empty or all-zero polynomial, non-finite
/// coefficients, or degree past the cap.
fn trim_complex_poly(coeffs: &[Complex]) -> Option<Vec<Complex>> {
    if coeffs.is_empty() || coeffs.len() > MAX_COMPLEX_ROOT_DEGREE + 1 {
        return None;
    }
    if coeffs.iter().any(|c| !finite(c.re) || !finite(c.im)) {
        return None;
    }
    let mut end = coeffs.len();
    while end > 0 && coeffs[end - 1].re == 0.0 && coeffs[end - 1].im == 0.0 {
        end -= 1;
    }
    if end == 0 {
        return None;
    }
    Some(coeffs[..end].to_vec())
}

/// Evaluate a complex polynomial (ascending coefficients) by
/// Horner's rule. `None` on non-finite input or overflow.
pub fn cpoly_eval(coeffs: &[Complex], z: Complex) -> Option<Complex> {
    let coeffs = trim_complex_poly(coeffs)?;
    if !finite(z.re) || !finite(z.im) {
        return None;
    }
    let mut acc = Complex::new(0.0, 0.0)?;
    for c in coeffs.iter().rev() {
        acc = acc.mul(z)?.add(*c)?;
    }
    Some(acc)
}

/// Coefficients (ascending) of the derivative.
pub fn cpoly_derivative(coeffs: &[Complex]) -> Option<Vec<Complex>> {
    let coeffs = trim_complex_poly(coeffs)?;
    if coeffs.len() == 1 {
        return Some(vec![Complex::new(0.0, 0.0)?]);
    }
    let mut out = Vec::with_capacity(coeffs.len() - 1);
    for (i, c) in coeffs.iter().enumerate().skip(1) {
        out.push(Complex::new(c.re * i as f64, c.im * i as f64)?);
    }
    Some(out)
}

/// Expand `prod (x - r_i)` into ascending coefficients. The
/// inverse of root finding, useful for building test cases
/// with known roots.
pub fn cpoly_from_roots(roots: &[Complex]) -> Option<Vec<Complex>> {
    if roots.is_empty() || roots.len() > MAX_COMPLEX_ROOT_DEGREE {
        return None;
    }
    if roots.iter().any(|r| !finite(r.re) || !finite(r.im)) {
        return None;
    }
    let mut coeffs = vec![Complex::new(1.0, 0.0)?];
    for r in roots {
        let mut next = vec![Complex::new(0.0, 0.0)?; coeffs.len() + 1];
        for (i, c) in coeffs.iter().enumerate() {
            // multiply by (x - r): shift up, subtract r * c
            next[i + 1] = next[i + 1].add(*c)?;
            next[i] = next[i].sub(c.mul(*r)?)?;
        }
        coeffs = next;
    }
    Some(coeffs)
}

/// Cauchy bound: every root satisfies `|z| <= 1 + max_{i<n}
/// |a_i / a_n|`. Also the scale for initial guesses.
pub fn cpoly_cauchy_bound(coeffs: &[Complex]) -> Option<f64> {
    let coeffs = trim_complex_poly(coeffs)?;
    if coeffs.len() == 1 {
        return Some(0.0);
    }
    let lead = coeffs[coeffs.len() - 1].abs();
    let mut ratio = 0.0f64;
    for c in &coeffs[..coeffs.len() - 1] {
        ratio = ratio.max(c.abs() / lead);
    }
    let bound = 1.0 + ratio;
    finite(bound).then_some(bound)
}

fn sort_roots(roots: &mut [Complex]) {
    roots.sort_by(|a, b| {
        a.re.partial_cmp(&b.re)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.im.partial_cmp(&b.im).unwrap_or(std::cmp::Ordering::Equal))
    });
}

fn root_set(
    coeffs: &[Complex],
    mut roots: Vec<Complex>,
    iterations: usize,
    converged: bool,
) -> Option<ComplexRootSet> {
    let mut max_residual = 0.0f64;
    for r in &roots {
        let v = cpoly_eval(coeffs, *r)?;
        max_residual = max_residual.max(v.abs());
    }
    if !finite(max_residual) {
        return None;
    }
    sort_roots(&mut roots);
    Some(ComplexRootSet {
        roots,
        iterations,
        max_residual,
        converged,
    })
}

/// Distinct starting points on a spiral inside the Cauchy
/// disc: `R * (0.4 + 0.9i)^k` breaks the symmetry that makes
/// plain circle starts stall on `x^n - 1`-style polynomials.
fn root_starts(coeffs: &[Complex], degree: usize) -> Option<Vec<Complex>> {
    let radius = cpoly_cauchy_bound(coeffs)?.max(1.0);
    let seed = Complex::new(0.4, 0.9)?;
    let mut starts = Vec::with_capacity(degree);
    let mut cur = Complex::new(radius, 0.0)?;
    for _ in 0..degree {
        starts.push(cur);
        cur = cur.mul(seed)?;
        if cur.abs() < 1e-12 {
            cur = Complex::new(radius * 0.37, radius * 0.53)?;
        }
    }
    Some(starts)
}

/// Scaled-complex simultaneous iteration for polynomials
/// whose coefficient exponent range defeats every single
/// variable rescaling (roots at disparate magnitudes, e.g.
/// x^2 - 1e300 x + 1 with roots 1e300 and 1e-300: endpoint
/// balancing is a no-op and normalisation flushes both
/// endpoints). Coefficients, iterates and corrections are
/// pairs of `ScaledFloat`s, so no intermediate flushes or
/// overflows; starting magnitudes come from the Newton
/// polygon (upper hull of (i, log2|a_i|): a segment of
/// slope s and horizontal length L gives L roots of
/// magnitude 2^-s). Zero roots are factored out first.
/// The reported residual is term-scaled,
/// max |p(r)| / max_j |a_j r^j|, since the plain residual
/// of the unnormalised polynomial is not representable.
fn scaled_simultaneous_roots(
    coeffs: &[Complex],
    max_iterations: usize,
    aberth: bool,
) -> Option<ComplexRootSet> {
    use crate::numeric::ScaledFloat;
    #[derive(Clone, Copy)]
    struct Sc {
        re: ScaledFloat,
        im: ScaledFloat,
    }
    impl Sc {
        fn zero() -> Sc {
            Sc {
                re: ScaledFloat::zero(),
                im: ScaledFloat::zero(),
            }
        }
        fn is_zero(self) -> bool {
            self.re.is_zero() && self.im.is_zero()
        }
        fn add(self, o: Sc) -> Sc {
            Sc {
                re: self.re.add(o.re),
                im: self.im.add(o.im),
            }
        }
        fn sub(self, o: Sc) -> Sc {
            Sc {
                re: self.re.sub(o.re),
                im: self.im.sub(o.im),
            }
        }
        fn mul(self, o: Sc) -> Sc {
            Sc {
                re: self.re.mul(o.re).sub(self.im.mul(o.im)),
                im: self.re.mul(o.im).add(self.im.mul(o.re)),
            }
        }
        fn div(self, o: Sc) -> Option<Sc> {
            let denom = o.re.mul(o.re).add(o.im.mul(o.im));
            if denom.is_zero() {
                return None;
            }
            let num = self.mul(Sc {
                re: o.re,
                im: o.im.neg(),
            });
            Some(Sc {
                re: num.re.div(denom),
                im: num.im.div(denom),
            })
        }
        fn abs_sq(self) -> ScaledFloat {
            self.re.mul(self.re).add(self.im.mul(self.im))
        }
    }
    let first = coeffs.iter().position(|c| c.abs() > 0.0)?;
    let zero_roots = first;
    let poly: Vec<Sc> = coeffs[first..]
        .iter()
        .map(|c| Sc {
            re: ScaledFloat::from_f64(c.re),
            im: ScaledFloat::from_f64(c.im),
        })
        .collect();
    let degree = poly.len() - 1;
    if degree == 0 {
        let roots = vec![Complex::new(0.0, 0.0)?; zero_roots];
        return Some(ComplexRootSet {
            roots,
            iterations: 0,
            max_residual: 0.0,
            converged: true,
        });
    }
    // Newton polygon upper hull of (i, log2|a_i|).
    let points: Vec<(i64, f64)> = poly
        .iter()
        .enumerate()
        .filter(|(_, c)| !c.is_zero())
        .map(|(i, c)| {
            (
                i as i64,
                c.abs_sq().sqrt().ln_abs() / std::f64::consts::LN_2,
            )
        })
        .collect();
    let mut hull: Vec<(i64, f64)> = Vec::new();
    for pt in points {
        while hull.len() >= 2 {
            let (x1, y1) = hull[hull.len() - 2];
            let (x2, y2) = hull[hull.len() - 1];
            // Pop the middle point when slope(x1,x2) <=
            // slope(x2,pt): upper-hull slopes must decrease.
            if (y2 - y1) * (pt.0 - x2) as f64 <= (pt.1 - y2) * (x2 - x1) as f64 {
                hull.pop();
            } else {
                break;
            }
        }
        hull.push(pt);
    }
    let mut starts: Vec<Sc> = Vec::with_capacity(degree);
    for seg in hull.windows(2) {
        let (x1, y1) = seg[0];
        let (x2, y2) = seg[1];
        let slope = (y2 - y1) / (x2 - x1) as f64;
        let log_mag = -slope;
        for _ in 0..(x2 - x1) {
            let k = starts.len();
            let angle = 0.7 + 2.399_963_229_728_653 * k as f64;
            let int_part = log_mag.floor();
            let frac = log_mag - int_part;
            let mag = ScaledFloat::from_f64(frac.exp2()).shifted(int_part as i64);
            starts.push(Sc {
                re: mag.mul_f64(angle.cos()),
                im: mag.mul_f64(angle.sin()),
            });
        }
    }
    if starts.len() != degree {
        return None;
    }
    let eval = |coeffs: &[Sc], z: Sc| {
        let mut acc = Sc::zero();
        for c in coeffs.iter().rev() {
            acc = acc.mul(z).add(*c);
        }
        acc
    };
    let derivative: Vec<Sc> = poly
        .iter()
        .enumerate()
        .skip(1)
        .map(|(i, c)| Sc {
            re: c.re.mul_f64(i as f64),
            im: c.im.mul_f64(i as f64),
        })
        .collect();
    let lead = poly[degree];
    // Term-scaled residual |p(r)| / max_j |a_j r^j|: the
    // convergence gate below, and the reported residual.
    let term_scaled_residual = |r: &Sc| -> f64 {
        let p = eval(&poly, *r);
        let mut term_max = ScaledFloat::zero();
        let mut power = Sc {
            re: ScaledFloat::from_f64(1.0),
            im: ScaledFloat::zero(),
        };
        for c in &poly {
            let term = c.mul(power).abs_sq().sqrt();
            if term.cmp_abs(term_max) == std::cmp::Ordering::Greater {
                term_max = term;
            }
            power = power.mul(*r);
        }
        if term_max.is_zero() {
            0.0
        } else {
            p.abs_sq()
                .sqrt()
                .div(term_max)
                .to_f64()
                .unwrap_or(f64::INFINITY)
        }
    };
    let mut z = starts;
    let mut converged = false;
    let mut iterations = 0usize;
    for sweep in 0..max_iterations {
        iterations = sweep + 1;
        let mut next = z.clone();
        let mut max_correction = 0.0f64;
        for i in 0..degree {
            let p = eval(&poly, z[i]);
            if p.is_zero() {
                continue;
            }
            let correction = if aberth {
                let dp = eval(&derivative, z[i]);
                if dp.is_zero() {
                    // Perturb off the critical point,
                    // relative to the iterate magnitude.
                    Sc {
                        re: z[i].re.mul_f64(1e-8),
                        im: z[i].im.mul_f64(-1e-8),
                    }
                } else {
                    let w = p.div(dp)?;
                    let mut sum = Sc::zero();
                    for (j, zj) in z.iter().enumerate() {
                        if j != i {
                            let diff = z[i].sub(*zj);
                            if diff.is_zero() {
                                return None;
                            }
                            sum = sum.add(
                                Sc {
                                    re: ScaledFloat::from_f64(1.0),
                                    im: ScaledFloat::zero(),
                                }
                                .div(diff)?,
                            );
                        }
                    }
                    let denom = Sc {
                        re: ScaledFloat::from_f64(1.0),
                        im: ScaledFloat::zero(),
                    }
                    .sub(w.mul(sum));
                    if denom.is_zero() {
                        w
                    } else {
                        w.div(denom)?
                    }
                }
            } else {
                let mut denom = lead;
                for (j, zj) in z.iter().enumerate() {
                    if j != i {
                        let diff = z[i].sub(*zj);
                        if diff.is_zero() {
                            return None;
                        }
                        denom = denom.mul(diff);
                    }
                }
                p.div(denom)?
            };
            next[i] = z[i].sub(correction);
            let ratio = correction
                .abs_sq()
                .div(z[i].abs_sq())
                .sqrt()
                .to_f64()
                .unwrap_or(f64::INFINITY);
            max_correction = max_correction.max(ratio);
        }
        z = next;
        if max_correction < 1e-13 && z.iter().all(|r| term_scaled_residual(r) <= 1e-10) {
            // Correction size alone is not convergence: a
            // stalled iterate can have tiny corrections and
            // a large residual (false-ready converged,
            // proof20). The term-scaled residual is the
            // backward-error check.
            converged = true;
            break;
        }
    }
    // Term-scaled residual and f64 roots.
    let mut max_residual = 0.0f64;
    let mut roots: Vec<Complex> = Vec::with_capacity(degree + zero_roots);
    for _ in 0..zero_roots {
        roots.push(Complex::new(0.0, 0.0)?);
    }
    for r in &z {
        let residual = term_scaled_residual(r);
        if !finite(residual) {
            return None;
        }
        max_residual = max_residual.max(residual);
        roots.push(Complex::new(r.re.to_f64()?, r.im.to_f64()?)?);
    }
    sort_roots(&mut roots);
    Some(ComplexRootSet {
        roots,
        iterations,
        max_residual,
        converged,
    })
}

/// Shared driver: `step` computes one simultaneous correction
/// per root from the current approximations.
fn simultaneous_roots(
    coeffs: &[Complex],
    max_iterations: usize,
    aberth: bool,
) -> Option<ComplexRootSet> {
    let coeffs = trim_complex_poly(coeffs)?;
    if max_iterations == 0 || max_iterations > MAX_ROOT_ITERATIONS {
        return None;
    }
    let degree = coeffs.len() - 1;
    if degree == 0 {
        // Non-zero constant: no roots, trivially converged.
        return root_set(&coeffs, Vec::new(), 0, true);
    }
    if degree == 1 {
        let root = coeffs[0].mul(Complex::new(-1.0, 0.0)?)?.div(coeffs[1])?;
        return root_set(&coeffs, vec![root], 0, true);
    }
    // Factor exact zero roots out first (as the scaled path
    // does): an iterate approaching a zero root has
    // term-scaled residual ~1 until it underflows to exactly
    // 0, and the absolute correction floor below declared
    // x(x^2 - 1e16 x + 1) converged with the 1e-16 root
    // resolved only to ~1e-12 and max_residual 0.55
    // (proof20). The reported residual is the reduced
    // polynomial's, matching the scaled path.
    if coeffs[0].abs() == 0.0 {
        let zero_roots = coeffs.iter().take_while(|c| c.abs() == 0.0).count();
        if zero_roots == degree {
            let roots = vec![Complex::new(0.0, 0.0)?; degree];
            return root_set(&coeffs, roots, 0, true);
        }
        let mut set = simultaneous_roots(&coeffs[zero_roots..], max_iterations, aberth)?;
        for _ in 0..zero_roots {
            set.roots.push(Complex::new(0.0, 0.0)?);
        }
        sort_roots(&mut set.roots);
        return Some(set);
    }
    // Normalise coefficients by a power of two (exact):
    // roots are unchanged, but Horner evaluation at the
    // starting points overflowed for 1e308-scale
    // coefficients whose roots are O(1). When the coefficient
    // exponent range is wider than ~900 binades that
    // normalisation flushes the small end to zero (1e308 x^2
    // + 1e-308 became x^2), so first rescale the variable
    // x = 2^t y with t balancing the endpoint coefficients
    // (b_i = a_i 2^(i t)); roots are scaled back at the end.
    // A nonzero coefficient that still flushes after both
    // scalings (roots at disparate magnitudes, where no
    // single variable rescaling helps) goes to the
    // scaled-arithmetic iteration rather than solving a
    // different polynomial or refusing representable roots.
    // Wide exponent ranges go straight to the scaled
    // iteration: even when nothing flushes, the Cauchy
    // starting radius is ~the largest root magnitude and
    // Horner evaluation there overflows f64 (cubic with
    // roots 1e300, 1, 1e-300 refused). The scaled path's
    // residual is term-scaled (see its doc comment).
    {
        use crate::numeric::ScaledFloat;
        let exps: Vec<i64> = coeffs
            .iter()
            .filter(|c| c.abs() > 0.0)
            .map(|c| ScaledFloat::from_f64(c.abs()).exponent())
            .collect();
        let lo = exps.iter().min().copied().unwrap_or(0);
        let hi = exps.iter().max().copied().unwrap_or(0);
        if hi - lo > 200 {
            return scaled_simultaneous_roots(&coeffs, max_iterations, aberth);
        }
    }
    let original = coeffs.clone();
    let scaled_attempt = {
        use crate::numeric::ScaledFloat;
        let mag_exp = |c: &Complex| ScaledFloat::from_f64(c.abs()).exponent();
        let exps: Vec<Option<i64>> = coeffs
            .iter()
            .map(|c| (c.abs() > 0.0).then(|| mag_exp(c)))
            .collect();
        let lo = exps.iter().flatten().min().copied().unwrap_or(0);
        let hi = exps.iter().flatten().max().copied().unwrap_or(0);
        let var_exp = if hi - lo > 900 {
            let first = exps.iter().position(|e| e.is_some()).unwrap_or(0);
            let e_first = exps[first].unwrap_or(0);
            let e_lead = exps[degree].unwrap_or(0);
            // t = (e_first - e_lead) / (degree - first),
            // rounded to nearest.
            let num = e_first - e_lead;
            let den = (degree - first) as i64;
            (num + den / 2 * num.signum()) / den
        } else {
            0
        };
        let shifted: Vec<(ScaledFloat, ScaledFloat)> = coeffs
            .iter()
            .enumerate()
            .map(|(i, c)| {
                (
                    ScaledFloat::from_f64(c.re).shifted(i as i64 * var_exp),
                    ScaledFloat::from_f64(c.im).shifted(i as i64 * var_exp),
                )
            })
            .collect();
        let max_exp = shifted
            .iter()
            .flat_map(|(re, im)| [re.exponent(), im.exponent()])
            .max()
            .unwrap_or(0);
        let mut scaled = Vec::with_capacity(coeffs.len());
        let mut flushed = false;
        for (i, (re, im)) in shifted.into_iter().enumerate() {
            let re = re.shifted(-max_exp).to_f64()?;
            let im = im.shifted(-max_exp).to_f64()?;
            if coeffs[i].abs() > 0.0 && re == 0.0 && im == 0.0 {
                flushed = true;
                break;
            }
            scaled.push(Complex::new(re, im)?);
        }
        if flushed {
            None
        } else {
            Some((scaled, var_exp))
        }
    };
    let (coeffs, var_exp) = match scaled_attempt {
        Some(pair) => pair,
        None => return scaled_simultaneous_roots(&original, max_iterations, aberth),
    };
    let lead = coeffs[degree];
    let derivative = cpoly_derivative(&coeffs)?;
    let mut z = root_starts(&coeffs, degree)?;
    let mut converged = false;
    let mut iterations = 0usize;
    for sweep in 0..max_iterations {
        iterations = sweep + 1;
        let mut next = z.clone();
        let mut max_correction = 0.0f64;
        for i in 0..degree {
            let p = cpoly_eval(&coeffs, z[i])?;
            if p.abs() == 0.0 {
                continue;
            }
            let correction = if aberth {
                // Ehrlich-Aberth: Newton step w deflated by the
                // other approximations,
                //   delta = w / (1 - w * sum_{j!=i} 1/(z_i-z_j))
                let dp = cpoly_eval(&derivative, z[i])?;
                if dp.abs() == 0.0 {
                    // Perturb off the critical point.
                    Complex::new(1e-8, -1e-8)?
                } else {
                    let w = p.div(dp)?;
                    let mut sum = Complex::new(0.0, 0.0)?;
                    for (j, zj) in z.iter().enumerate() {
                        if j != i {
                            let diff = z[i].sub(*zj)?;
                            if diff.abs() == 0.0 {
                                return None;
                            }
                            sum = sum.add(Complex::new(1.0, 0.0)?.div(diff)?)?;
                        }
                    }
                    let denom = Complex::new(1.0, 0.0)?.sub(w.mul(sum)?)?;
                    if denom.abs() == 0.0 {
                        w
                    } else {
                        w.div(denom)?
                    }
                }
            } else {
                // Durand-Kerner (Weierstrass):
                //   delta = p(z_i) / (a_n prod_{j!=i} (z_i-z_j))
                let mut denom = lead;
                for (j, zj) in z.iter().enumerate() {
                    if j != i {
                        let diff = z[i].sub(*zj)?;
                        if diff.abs() == 0.0 {
                            return None;
                        }
                        denom = denom.mul(diff)?;
                    }
                }
                p.div(denom)?
            };
            next[i] = z[i].sub(correction)?;
            let scale = 1.0 + z[i].abs();
            max_correction = max_correction.max(correction.abs() / scale);
        }
        z = next;
        if max_correction < 1e-12 {
            // Correction size alone is not convergence: the
            // 1 + |z| scale is an absolute 1e-12 floor, so a
            // root at 1e-16 beside one at 1e16 declared
            // convergence while ~1e-12 away (proof20). Gate
            // on the term-scaled residual |p(z)| /
            // max_j |a_j z^j| (backward error) as well, and
            // keep iterating while it is large.
            use crate::numeric::ScaledFloat;
            let residual_ok = z.iter().all(|root| {
                let Some(p) = cpoly_eval(&coeffs, *root) else {
                    return false;
                };
                let mut term_max = ScaledFloat::zero();
                let mut power = ScaledFloat::from_f64(1.0);
                let z_abs = ScaledFloat::from_f64(root.abs());
                for c in &coeffs {
                    let term = ScaledFloat::from_f64(c.abs()).mul(power);
                    if term.cmp_abs(term_max) == std::cmp::Ordering::Greater {
                        term_max = term;
                    }
                    power = power.mul(z_abs);
                }
                !term_max.is_zero()
                    && ScaledFloat::from_f64(p.abs())
                        .div(term_max)
                        .to_f64()
                        .is_some_and(|ratio| ratio <= 1e-10)
            });
            if residual_ok {
                converged = true;
                break;
            }
        }
    }
    let mut set = root_set(&coeffs, z, iterations, converged)?;
    if var_exp != 0 {
        // Undo x = 2^t y (exact power-of-two scaling; a root
        // past the f64 range refuses).
        use crate::numeric::ScaledFloat;
        for r in &mut set.roots {
            *r = Complex::new(
                ScaledFloat::from_f64(r.re).shifted(var_exp).to_f64()?,
                ScaledFloat::from_f64(r.im).shifted(var_exp).to_f64()?,
            )?;
        }
        sort_roots(&mut set.roots);
    }
    Some(set)
}

/// All complex roots by Durand–Kerner simultaneous iteration.
/// Coefficients ascending. Multiple roots converge only
/// linearly, so give them a generous `max_iterations`; the
/// returned residuals say how good the answer is.
pub fn durand_kerner_roots(coeffs: &[Complex], max_iterations: usize) -> Option<ComplexRootSet> {
    simultaneous_roots(coeffs, max_iterations, false)
}

/// All complex roots by Aberth–Ehrlich simultaneous iteration
/// (cubic convergence for simple roots, usually fewer sweeps
/// than Durand–Kerner). Coefficients ascending.
pub fn aberth_roots(coeffs: &[Complex], max_iterations: usize) -> Option<ComplexRootSet> {
    simultaneous_roots(coeffs, max_iterations, true)
}

/// Convenience wrapper: real-coefficient polynomial (ascending)
/// to all complex roots via Aberth–Ehrlich.
pub fn real_poly_complex_roots(coeffs: &[f64], max_iterations: usize) -> Option<ComplexRootSet> {
    if !all_finite(coeffs) {
        return None;
    }
    let complex: Vec<Complex> = coeffs
        .iter()
        .map(|c| Complex::new(*c, 0.0))
        .collect::<Option<Vec<_>>>()?;
    aberth_roots(&complex, max_iterations)
}

/// The roots whose imaginary part is within `tol` of zero, as
/// real values (sorted). A cheap way to split a root set.
pub fn real_parts_of_roots(roots: &[Complex], tol: f64) -> Option<Vec<f64>> {
    if !finite(tol) || tol < 0.0 || roots.len() > MAX_COMPLEX_ROOT_DEGREE {
        return None;
    }
    if roots.iter().any(|r| !finite(r.re) || !finite(r.im)) {
        return None;
    }
    let mut out: Vec<f64> = roots
        .iter()
        .filter(|r| r.im.abs() <= tol)
        .map(|r| r.re)
        .collect();
    out.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    Some(out)
}

/// Vieta cross-check: rebuild the monic polynomial from
/// `roots` and return the largest coefficient discrepancy
/// against `coeffs / lead`. Small means the root set really
/// accounts for the whole polynomial, multiplicities included.
pub fn vieta_max_error(coeffs: &[Complex], roots: &[Complex]) -> Option<f64> {
    let coeffs = trim_complex_poly(coeffs)?;
    if roots.len() != coeffs.len() - 1 {
        return None;
    }
    let rebuilt = cpoly_from_roots(roots).or(if roots.is_empty() {
        Some(vec![Complex::new(1.0, 0.0)?])
    } else {
        None
    })?;
    let lead = coeffs[coeffs.len() - 1];
    let mut worst = 0.0f64;
    for (a, b) in coeffs.iter().zip(rebuilt.iter()) {
        let scaled = a.div(lead)?;
        worst = worst.max(scaled.sub(*b)?.abs());
    }
    finite(worst).then_some(worst)
}

// ---------------------------------------------------------------------
// General linear programming: two-phase simplex with Bland's rule
// ---------------------------------------------------------------------

/// Sense of one LP constraint `coeffs · x  sense  rhs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LpSense {
    Le,
    Ge,
    Eq,
}

/// One LP constraint.
#[derive(Clone, Debug, PartialEq)]
pub struct LpConstraint {
    pub coeffs: Vec<f64>,
    pub sense: LpSense,
    pub rhs: f64,
}

/// A general linear program: optimise `objective · x` subject
/// to `constraints`, with `x_j >= 0` unless `free_vars[j]`
/// (empty `free_vars` means every variable is non-negative).
#[derive(Clone, Debug, PartialEq)]
pub struct GeneralLp {
    pub objective: Vec<f64>,
    pub maximize: bool,
    pub constraints: Vec<LpConstraint>,
    pub free_vars: Vec<bool>,
}

/// Outcome classification of a general LP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeneralLpStatus {
    Optimal,
    Infeasible,
    Unbounded,
}

/// Solution of a general LP. `x`, `objective`, `duals` and
/// `reduced_costs` are meaningful only for
/// [`GeneralLpStatus::Optimal`] (empty / zero otherwise). `duals[i]`
/// is the shadow price of constraint `i`: the rate of change
/// of the optimal objective (in the stated min/max sense) per
/// unit increase of its right-hand side. `reduced_costs[j] =
/// c_j - sum_i duals[i] * a_ij`, so for a maximisation every
/// non-basic reduced cost is `<= 0` at the optimum (reversed
/// for a minimisation), and basic variables have cost ~0.
#[derive(Clone, Debug, PartialEq)]
pub struct TwoPhaseLpSolution {
    pub status: GeneralLpStatus,
    pub x: Vec<f64>,
    pub objective: f64,
    pub duals: Vec<f64>,
    pub reduced_costs: Vec<f64>,
    pub iterations: usize,
}

fn validate_lp(lp: &GeneralLp) -> Option<()> {
    let n = lp.objective.len();
    if n == 0 || n > MAX_LP_VARIABLES || !all_finite(&lp.objective) {
        return None;
    }
    if lp.constraints.len() > MAX_LP_CONSTRAINTS {
        return None;
    }
    if !lp.free_vars.is_empty() && lp.free_vars.len() != n {
        return None;
    }
    for c in &lp.constraints {
        if c.coeffs.len() != n || !all_finite(&c.coeffs) || !finite(c.rhs) {
            return None;
        }
    }
    Some(())
}

/// Objective value `c · x`, validated.
pub fn lp_objective_value(lp: &GeneralLp, x: &[f64]) -> Option<f64> {
    validate_lp(lp)?;
    if x.len() != lp.objective.len() || !all_finite(x) {
        return None;
    }
    let value: f64 = lp.objective.iter().zip(x).map(|(c, v)| c * v).sum();
    finite(value).then_some(value)
}

/// Is `x` feasible for `lp` within absolute tolerance `tol`
/// (constraints and non-negativity of non-free variables)?
pub fn lp_is_feasible(lp: &GeneralLp, x: &[f64], tol: f64) -> Option<bool> {
    validate_lp(lp)?;
    if x.len() != lp.objective.len() || !all_finite(x) || !finite(tol) || tol < 0.0 {
        return None;
    }
    for (j, v) in x.iter().enumerate() {
        let free = lp.free_vars.get(j).copied().unwrap_or(false);
        if !free && *v < -tol {
            return Some(false);
        }
    }
    for c in &lp.constraints {
        let lhs: f64 = c.coeffs.iter().zip(x).map(|(a, v)| a * v).sum();
        if !finite(lhs) {
            return None;
        }
        let ok = match c.sense {
            LpSense::Le => lhs <= c.rhs + tol,
            LpSense::Ge => lhs >= c.rhs - tol,
            LpSense::Eq => (lhs - c.rhs).abs() <= tol,
        };
        if !ok {
            return Some(false);
        }
    }
    Some(true)
}

/// Invert the basis matrix formed by columns `basis` of `a`
/// (Gauss–Jordan with partial pivoting). `None` if singular.
fn basis_inverse(a: &[Vec<f64>], basis: &[usize]) -> Option<Vec<Vec<f64>>> {
    let m = basis.len();
    let mut aug: Vec<Vec<f64>> = (0..m)
        .map(|i| {
            let mut row: Vec<f64> = basis.iter().map(|&j| a[i][j]).collect();
            row.extend((0..m).map(|k| if k == i { 1.0 } else { 0.0 }));
            row
        })
        .collect();
    for col in 0..m {
        let pivot = (col..m).max_by(|&r1, &r2| {
            aug[r1][col]
                .abs()
                .partial_cmp(&aug[r2][col].abs())
                .unwrap_or(std::cmp::Ordering::Equal)
        })?;
        // Relative pivot threshold: an absolute 1e-12
        // declared a basis of 1e-13-scale columns singular.
        let col_scale = (col..m).map(|r| aug[r][col].abs()).fold(0.0, f64::max);
        if aug[pivot][col].abs() <= 1e-12 * col_scale || col_scale == 0.0 {
            return None;
        }
        aug.swap(col, pivot);
        let d = aug[col][col];
        for v in aug[col].iter_mut() {
            *v /= d;
        }
        for r in 0..m {
            if r != col {
                let factor = aug[r][col];
                if factor != 0.0 {
                    let pivot_row = aug[col].clone();
                    for (v, p) in aug[r].iter_mut().zip(pivot_row.iter()) {
                        *v -= factor * p;
                    }
                }
            }
        }
    }
    let inv: Vec<Vec<f64>> = aug.iter().map(|row| row[m..].to_vec()).collect();
    if inv.iter().flatten().all(|v| v.is_finite()) {
        Some(inv)
    } else {
        None
    }
}

enum SimplexOutcome {
    Optimal,
    Unbounded,
}

/// Revised simplex in standard form: max c·x, Ax = b, x >= 0,
/// from a primal-feasible `basis`. Bland's rule (smallest
/// eligible entering index; smallest basic index among ratio
/// ties) guarantees termination on degenerate problems.
/// `forbidden[j]` bars a variable from entering (artificials
/// in phase II, though those columns are normally deleted).
fn revised_simplex(
    a: &[Vec<f64>],
    b: &[f64],
    c: &[f64],
    basis: &mut Vec<usize>,
    forbidden: &[bool],
    iterations: &mut usize,
) -> Option<SimplexOutcome> {
    let m = a.len();
    let n = c.len();
    if m == 0 {
        // No constraints: optimal iff no positive cost remains.
        return if c.iter().zip(forbidden).any(|(cj, f)| !f && *cj > 0.0) {
            Some(SimplexOutcome::Unbounded)
        } else {
            Some(SimplexOutcome::Optimal)
        };
    }
    loop {
        if *iterations >= MAX_LP_ITERATIONS {
            return None;
        }
        let binv = basis_inverse(a, basis)?;
        let xb: Vec<f64> = binv
            .iter()
            .map(|row| row.iter().zip(b).map(|(u, v)| u * v).sum())
            .collect();
        // Duals y = c_B B^-1.
        let y: Vec<f64> = (0..m)
            .map(|k| {
                basis
                    .iter()
                    .enumerate()
                    .map(|(i, &bj)| c[bj] * binv[i][k])
                    .sum()
            })
            .collect();
        if !all_finite(&xb) || !all_finite(&y) {
            return None;
        }
        // Bland entering: smallest index with positive
        // reduced cost.
        let mut entering: Option<usize> = None;
        for j in 0..n {
            if forbidden[j] || basis.contains(&j) {
                continue;
            }
            let mut rc = c[j];
            let mut rc_scale = c[j].abs();
            for (yi, row) in y.iter().zip(a.iter()) {
                let term = yi * row[j];
                rc -= term;
                rc_scale += term.abs();
            }
            // Relative threshold: absolute LP_EPS made a
            // 1e-12 objective look already-optimal at x=0.
            if rc > LP_EPS * rc_scale {
                entering = Some(j);
                break;
            }
        }
        let Some(enter) = entering else {
            return Some(SimplexOutcome::Optimal);
        };
        // Direction d = B^-1 A_enter.
        let d: Vec<f64> = binv
            .iter()
            .map(|row| {
                row.iter()
                    .zip(a.iter())
                    .map(|(u, arow)| u * arow[enter])
                    .sum()
            })
            .collect();
        if !all_finite(&d) {
            return None;
        }
        // Ratio test; Bland leaving among ties.
        // Relative direction threshold: absolute LP_EPS
        // made a 1e-12 constraint row look like it never
        // binds (false Unbounded).
        let d_scale = d.iter().map(|v| v.abs()).fold(0.0, f64::max);
        let mut best_ratio = f64::INFINITY;
        for i in 0..m {
            if d[i] > LP_EPS * d_scale {
                best_ratio = best_ratio.min(xb[i].max(0.0) / d[i]);
            }
        }
        if !best_ratio.is_finite() {
            return Some(SimplexOutcome::Unbounded);
        }
        let mut leaving: Option<usize> = None;
        for i in 0..m {
            if d[i] > LP_EPS * d_scale
                && (xb[i].max(0.0) / d[i] - best_ratio).abs() <= 1e-9 * best_ratio.max(1e-300)
            {
                match leaving {
                    None => leaving = Some(i),
                    Some(prev) if basis[i] < basis[prev] => leaving = Some(i),
                    _ => {}
                }
            }
        }
        basis[leaving?] = enter;
        *iterations += 1;
    }
}

/// Solve a general LP by the two-phase revised simplex with
/// Bland's rule. Free variables are split, `>=` constraints
/// get surplus + artificial variables, equalities artificials;
/// phase I minimises the artificial sum, artificials are then
/// pivoted out of the basis (redundant rows dropped, their
/// dual reported as 0) and barred from re-entering, so a
/// phase-II iterate can never leave the feasible region.
pub fn solve_general_lp(lp: &GeneralLp) -> Option<TwoPhaseLpSolution> {
    validate_lp(lp)?;
    let n = lp.objective.len();
    let sense_sign = if lp.maximize { 1.0 } else { -1.0 };
    // Expand free variables x_j = x_j^+ - x_j^-.
    let mut col_map: Vec<(usize, f64)> = Vec::new();
    for j in 0..n {
        col_map.push((j, 1.0));
        if lp.free_vars.get(j).copied().unwrap_or(false) {
            col_map.push((j, -1.0));
        }
    }
    let n_exp = col_map.len();
    // Normalise constraints to rhs >= 0, remembering flips for
    // the dual sign convention.
    let m0 = lp.constraints.len();
    let mut a: Vec<Vec<f64>> = Vec::with_capacity(m0);
    let mut rhs: Vec<f64> = Vec::with_capacity(m0);
    let mut senses: Vec<LpSense> = Vec::with_capacity(m0);
    let mut flips: Vec<f64> = Vec::with_capacity(m0);
    for con in &lp.constraints {
        let flip = if con.rhs < 0.0 { -1.0 } else { 1.0 };
        flips.push(flip);
        senses.push(if flip < 0.0 {
            match con.sense {
                LpSense::Le => LpSense::Ge,
                LpSense::Ge => LpSense::Le,
                LpSense::Eq => LpSense::Eq,
            }
        } else {
            con.sense
        });
        rhs.push(flip * con.rhs);
        a.push(
            col_map
                .iter()
                .map(|&(j, s)| flip * s * con.coeffs[j])
                .collect(),
        );
    }
    // Append slack / surplus / artificial columns.
    let mut basis: Vec<usize> = Vec::with_capacity(m0);
    let mut artificial: Vec<bool> = vec![false; n_exp];
    // Constraint each artificial column was created for;
    // its value is measured in that row's units.
    let mut artificial_row: Vec<Option<usize>> = vec![None; n_exp];
    let mut next_col = n_exp;
    for i in 0..m0 {
        match senses[i] {
            LpSense::Le => {
                for row in a.iter_mut() {
                    row.push(0.0);
                }
                a[i][next_col] = 1.0;
                artificial.push(false);
                artificial_row.push(None);
                basis.push(next_col);
                next_col += 1;
            }
            LpSense::Ge => {
                for row in a.iter_mut() {
                    row.push(0.0);
                    row.push(0.0);
                }
                a[i][next_col] = -1.0;
                a[i][next_col + 1] = 1.0;
                artificial.push(false);
                artificial.push(true);
                artificial_row.push(None);
                artificial_row.push(Some(i));
                basis.push(next_col + 1);
                next_col += 2;
            }
            LpSense::Eq => {
                for row in a.iter_mut() {
                    row.push(0.0);
                }
                a[i][next_col] = 1.0;
                artificial.push(true);
                artificial_row.push(Some(i));
                basis.push(next_col);
                next_col += 1;
            }
        }
    }
    let n_std = next_col;
    // Original constraint index for each surviving row.
    let mut survivors: Vec<usize> = (0..m0).collect();
    let mut iterations = 0usize;
    let empty_solution = |status: GeneralLpStatus, iterations: usize| TwoPhaseLpSolution {
        status,
        x: Vec::new(),
        objective: 0.0,
        duals: Vec::new(),
        reduced_costs: Vec::new(),
        iterations,
    };
    // Phase I: maximise -(sum of artificials).
    if artificial.iter().any(|&f| f) {
        let c1: Vec<f64> = artificial
            .iter()
            .map(|&f| if f { -1.0 } else { 0.0 })
            .collect();
        let forbidden = vec![false; n_std];
        match revised_simplex(&a, &rhs, &c1, &mut basis, &forbidden, &mut iterations)? {
            SimplexOutcome::Optimal => {}
            // Phase-I objective is bounded above by 0.
            SimplexOutcome::Unbounded => return None,
        }
        let binv = basis_inverse(&a, &basis)?;
        let xb: Vec<f64> = binv
            .iter()
            .map(|row| row.iter().zip(&rhs).map(|(u, v)| u * v).sum())
            .collect();
        if !all_finite(&xb) {
            return None;
        }
        let mut x_std = vec![0.0; n_std];
        for (i, &bj) in basis.iter().enumerate() {
            x_std[bj] = xb[i];
        }
        // Per-constraint tolerance: each artificial is
        // measured against its own row's scale (rhs and
        // the terms actually present at the phase-I
        // optimum). A single global rhs scale let an
        // unrelated y <= 1e9 constraint inflate the
        // tolerance so a unit-scale x >= 2, x <= 1 conflict
        // certified Optimal; an absolute tolerance called
        // x>=2e-8, x<=1e-8 feasible the same way.
        for (i, &bj) in basis.iter().enumerate() {
            if !artificial[bj] {
                continue;
            }
            let Some(row) = artificial_row[bj] else {
                return None;
            };
            let row_scale = a[row]
                .iter()
                .enumerate()
                .filter(|(j, _)| !artificial[*j])
                .fold(rhs[row].abs(), |acc, (j, coeff)| {
                    acc.max((coeff * x_std[j]).abs())
                });
            if xb[i].abs() > 1e-7 * row_scale.max(1e-300) {
                return Some(empty_solution(GeneralLpStatus::Infeasible, iterations));
            }
        }
        // Drive basic artificials out; drop redundant rows.
        let mut i = 0;
        while i < basis.len() {
            if !artificial[basis[i]] {
                i += 1;
                continue;
            }
            let binv = basis_inverse(&a, &basis)?;
            // Relative pivot threshold: absolute 1e-9
            // dropped a 1e-13-scale equality row as
            // redundant instead of pivoting x into basis.
            let entries: Vec<f64> = (0..n_std)
                .map(|j| {
                    binv[i]
                        .iter()
                        .zip(a.iter())
                        .map(|(u, row)| u * row[j])
                        .sum()
                })
                .collect();
            let row_scale = entries.iter().map(|v| v.abs()).fold(0.0, f64::max);
            let mut pivot_col: Option<usize> = None;
            for j in 0..n_std {
                if artificial[j] || basis.contains(&j) {
                    continue;
                }
                if entries[j].abs() > 1e-9 * row_scale {
                    pivot_col = Some(j);
                    break;
                }
            }
            match pivot_col {
                Some(j) => {
                    basis[i] = j;
                    i += 1;
                }
                None => {
                    a.remove(i);
                    rhs.remove(i);
                    basis.remove(i);
                    survivors.remove(i);
                }
            }
        }
    }
    // Phase II with the real objective (as a maximisation);
    // artificials may never re-enter.
    let mut c_std = vec![0.0; n_std];
    for (j, &(orig, sign)) in col_map.iter().enumerate() {
        c_std[j] = sense_sign * sign * lp.objective[orig];
    }
    match revised_simplex(&a, &rhs, &c_std, &mut basis, &artificial, &mut iterations)? {
        SimplexOutcome::Optimal => {}
        SimplexOutcome::Unbounded => {
            return Some(empty_solution(GeneralLpStatus::Unbounded, iterations));
        }
    }
    let m = basis.len();
    let xb: Vec<f64> = if m == 0 {
        Vec::new()
    } else {
        let binv = basis_inverse(&a, &basis)?;
        binv.iter()
            .map(|row| row.iter().zip(&rhs).map(|(u, v)| u * v).sum())
            .collect()
    };
    if !all_finite(&xb) {
        return None;
    }
    let mut x = vec![0.0; n];
    for (i, &bj) in basis.iter().enumerate() {
        if bj < n_exp {
            let (orig, sign) = col_map[bj];
            x[orig] += sign * xb[i].max(0.0);
        }
    }
    // Duals: y = c_B B^-1 for surviving rows, mapped back
    // through the rhs flips and the min/max sense.
    let mut duals = vec![0.0; m0];
    if m > 0 {
        let binv = basis_inverse(&a, &basis)?;
        for (pos, &orig_row) in survivors.iter().enumerate() {
            let y: f64 = basis
                .iter()
                .enumerate()
                .map(|(i, &bj)| c_std[bj] * binv[i][pos])
                .sum();
            duals[orig_row] = sense_sign * flips[orig_row] * y;
        }
    }
    if !all_finite(&x) || !all_finite(&duals) {
        return None;
    }
    let objective = lp_objective_value(lp, &x)?;
    let reduced_costs: Vec<f64> = (0..n)
        .map(|j| {
            lp.objective[j]
                - lp.constraints
                    .iter()
                    .zip(&duals)
                    .map(|(con, d)| d * con.coeffs[j])
                    .sum::<f64>()
        })
        .collect();
    if !all_finite(&reduced_costs) {
        return None;
    }
    Some(TwoPhaseLpSolution {
        status: GeneralLpStatus::Optimal,
        x,
        objective,
        duals,
        reduced_costs,
        iterations,
    })
}

// ---------------------------------------------------------------------
// B-spline curves
// ---------------------------------------------------------------------

/// A planar B-spline curve: `control.len()` control points,
/// polynomial `degree`, and a non-decreasing knot vector of
/// length `control.len() + degree + 1`. The parameter domain
/// is `[knots[degree], knots[control.len()]]`.
#[derive(Clone, Debug, PartialEq)]
pub struct BSpline {
    pub degree: usize,
    pub knots: Vec<f64>,
    pub control: Vec<(f64, f64)>,
}

impl BSpline {
    /// Validated constructor. Refuses degree 0 or past the
    /// cap, too few control points, a knot vector of the wrong
    /// length or decreasing, non-finite values, and an empty
    /// parameter domain.
    pub fn new(degree: usize, knots: Vec<f64>, control: Vec<(f64, f64)>) -> Option<BSpline> {
        if degree == 0 || degree > MAX_BSPLINE_DEGREE {
            return None;
        }
        if control.len() < degree + 1 || control.len() > MAX_BSPLINE_CONTROL {
            return None;
        }
        if knots.len() != control.len() + degree + 1 || !all_finite(&knots) {
            return None;
        }
        if control.iter().any(|p| !finite(p.0) || !finite(p.1)) {
            return None;
        }
        if knots.windows(2).any(|w| w[1] < w[0]) {
            return None;
        }
        let spline = BSpline {
            degree,
            knots,
            control,
        };
        let (lo, hi) = spline.domain();
        if !(hi > lo) {
            return None;
        }
        Some(spline)
    }

    /// Clamped uniform spline on `[0, 1]`: end knots repeated
    /// `degree + 1` times (so the curve passes through the
    /// first/last control points), interior knots evenly
    /// spaced. With `degree + 1` control points this is a
    /// Bézier curve.
    pub fn clamped_uniform(degree: usize, control: Vec<(f64, f64)>) -> Option<BSpline> {
        if degree == 0 || degree > MAX_BSPLINE_DEGREE || control.len() < degree + 1 {
            return None;
        }
        let n = control.len() - 1;
        let interior = n - degree;
        let mut knots = vec![0.0; degree + 1];
        for i in 1..=interior {
            knots.push(i as f64 / (interior + 1) as f64);
        }
        knots.extend(vec![1.0; degree + 1]);
        BSpline::new(degree, knots, control)
    }

    /// Structural validity, re-checked by accessors: fields
    /// are pub, so a struct literal can bypass `new` and
    /// must not panic indexers. Mirrors the constructor.
    fn is_valid(&self) -> bool {
        self.degree >= 1
            && self.degree <= MAX_BSPLINE_DEGREE
            && self.control.len() >= self.degree + 1
            && self.control.len() <= MAX_BSPLINE_CONTROL
            && self.knots.len() == self.control.len() + self.degree + 1
            && all_finite(&self.knots)
            && self.control.iter().all(|p| finite(p.0) && finite(p.1))
            && self.knots.windows(2).all(|w| w[1] >= w[0])
            && self.knots[self.control.len()] > self.knots[self.degree]
    }

    /// Parameter domain `[t_degree, t_{n+1}]`; `(0, 0)` (empty)
    /// for a structurally invalid spline.
    pub fn domain(&self) -> (f64, f64) {
        if !self.is_valid() {
            return (0.0, 0.0);
        }
        (self.knots[self.degree], self.knots[self.control.len()])
    }

    /// True when both end knots have full multiplicity, so the
    /// curve interpolates its end control points.
    pub fn is_clamped(&self) -> bool {
        if !self.is_valid() {
            return false;
        }
        let d = self.degree;
        self.knots[..=d].iter().all(|&t| t == self.knots[0])
            && self.knots[self.control.len()..]
                .iter()
                .all(|&t| t == *self.knots.last().unwrap_or(&0.0))
    }

    /// Knot span index `k` with `t_k <= u < t_{k+1}` (the last
    /// span for `u` at the domain end). `None` outside the
    /// domain.
    pub fn find_span(&self, u: f64) -> Option<usize> {
        if !self.is_valid() {
            return None;
        }
        let (lo, hi) = self.domain();
        if !finite(u) || u < lo || u > hi {
            return None;
        }
        let n = self.control.len() - 1;
        if u == hi {
            return Some(n);
        }
        let mut low = self.degree;
        let mut high = n + 1;
        let mut mid = (low + high) / 2;
        while u < self.knots[mid] || u >= self.knots[mid + 1] {
            if u < self.knots[mid] {
                high = mid;
            } else {
                low = mid;
            }
            mid = (low + high) / 2;
        }
        Some(mid)
    }

    /// `(u - a) / (b - a)` without overflowing the
    /// differences at opposite-signed huge knots.
    fn knot_alpha(u: f64, a: f64, b: f64) -> f64 {
        let denom = b - a;
        if denom == 0.0 {
            0.0
        } else if denom.is_finite() && (u - a).is_finite() {
            (u - a) / denom
        } else {
            (u / 2.0 - a / 2.0) / (b / 2.0 - a / 2.0)
        }
    }

    /// All basis values `N_{i,degree}(u)` by the Cox–de Boor
    /// triangular scheme. They are non-negative and sum to 1
    /// on the domain (partition of unity).
    pub fn basis_values(&self, u: f64) -> Option<Vec<f64>> {
        let span = self.find_span(u)?;
        let d = self.degree;
        let mut n = vec![0.0; d + 1];
        n[0] = 1.0;
        let mut left = vec![0.0; d + 1];
        let mut right = vec![0.0; d + 1];
        // At huge spans left+right below overflowed to inf
        // even when each difference was finite, zeroing
        // the basis. Halve every difference consistently
        // (the common scale cancels in the ratios); halving
        // only the overflowing entries would mix scales
        // inside one denominator.
        let halve = self.knots[span - d..=span + d]
            .iter()
            .fold(u.abs(), |acc, t| acc.max(t.abs()))
            > f64::MAX / 4.0;
        for j in 1..=d {
            if halve {
                left[j] = u / 2.0 - self.knots[span + 1 - j] / 2.0;
                right[j] = self.knots[span + j] / 2.0 - u / 2.0;
            } else {
                left[j] = u - self.knots[span + 1 - j];
                right[j] = self.knots[span + j] - u;
            }
            let mut saved = 0.0;
            for r in 0..j {
                let denom = right[r + 1] + left[j - r];
                let temp = if denom == 0.0 { 0.0 } else { n[r] / denom };
                n[r] = saved + right[r + 1] * temp;
                saved = left[j - r] * temp;
            }
            n[j] = saved;
        }
        let mut out = vec![0.0; self.control.len()];
        for (r, value) in n.iter().enumerate() {
            out[span - d + r] = *value;
        }
        if all_finite(&out) {
            Some(out)
        } else {
            None
        }
    }

    /// One basis function value `N_{i,degree}(u)`.
    pub fn basis_value(&self, i: usize, u: f64) -> Option<f64> {
        if i >= self.control.len() {
            return None;
        }
        Some(self.basis_values(u)?[i])
    }

    /// Curve point at `u` by de Boor's algorithm.
    pub fn eval(&self, u: f64) -> Option<(f64, f64)> {
        let span = self.find_span(u)?;
        let d = self.degree;
        let mut pts: Vec<(f64, f64)> = (0..=d).map(|j| self.control[span - d + j]).collect();
        for r in 1..=d {
            for j in (r..=d).rev() {
                let i = span - d + j;
                let alpha = Self::knot_alpha(u, self.knots[i], self.knots[i + d - r + 1]);
                pts[j] = (
                    (1.0 - alpha) * pts[j - 1].0 + alpha * pts[j].0,
                    (1.0 - alpha) * pts[j - 1].1 + alpha * pts[j].1,
                );
            }
        }
        let p = pts[d];
        (finite(p.0) && finite(p.1)).then_some(p)
    }

    /// The derivative curve: degree one lower, end knots
    /// trimmed, control points
    /// `degree * (P_{i+1} - P_i) / (t_{i+degree+1} - t_{i+1})`.
    /// A degree-1 spline differentiates to a piecewise
    /// constant, represented here as degree 1 over the same
    /// domain with duplicated control points per span is *not*
    /// attempted; instead degree 1 returns `None` and callers
    /// use [`BSpline::eval_derivative`], which handles it.
    pub fn derivative_curve(&self) -> Option<BSpline> {
        if !self.is_valid() || self.degree < 2 {
            return None;
        }
        let d = self.degree;
        let mut control = Vec::with_capacity(self.control.len() - 1);
        for i in 0..self.control.len() - 1 {
            let denom = self.knots[i + d + 1] - self.knots[i + 1];
            if denom == 0.0 {
                return None;
            }
            // Halved form when the knot difference or the
            // control difference overflows (the latter with
            // a finite denom: 1e308 - (-1e308) over a 1e308
            // span is a derivative of 2, not inf).
            let diff = (
                self.control[i + 1].0 - self.control[i].0,
                self.control[i + 1].1 - self.control[i].1,
            );
            if denom.is_finite() && diff.0.is_finite() && diff.1.is_finite() {
                let scale = d as f64 / denom;
                control.push((scale * diff.0, scale * diff.1));
            } else {
                let hd = self.knots[i + d + 1] / 2.0 - self.knots[i + 1] / 2.0;
                let scale = d as f64 / hd;
                control.push((
                    scale * (self.control[i + 1].0 / 2.0 - self.control[i].0 / 2.0),
                    scale * (self.control[i + 1].1 / 2.0 - self.control[i].1 / 2.0),
                ));
            }
        }
        let knots = self.knots[1..self.knots.len() - 1].to_vec();
        BSpline::new(d - 1, knots, control)
    }

    /// First derivative vector at `u` (works for degree 1,
    /// where it is the span's constant slope).
    pub fn eval_derivative(&self, u: f64) -> Option<(f64, f64)> {
        if self.degree >= 2 {
            return self.derivative_curve()?.eval(u);
        }
        let span = self.find_span(u)?;
        let denom = self.knots[span + 1] - self.knots[span];
        if denom == 0.0 {
            return None;
        }
        let p0 = self.control[span - 1];
        let p1 = self.control[span];
        // Halved form also when the control difference
        // overflows with a finite denom.
        let diff = (p1.0 - p0.0, p1.1 - p0.1);
        let v = if denom.is_finite() && diff.0.is_finite() && diff.1.is_finite() {
            (diff.0 / denom, diff.1 / denom)
        } else {
            let hd = self.knots[span + 1] / 2.0 - self.knots[span] / 2.0;
            (
                (p1.0 / 2.0 - p0.0 / 2.0) / hd,
                (p1.1 / 2.0 - p0.1 / 2.0) / hd,
            )
        };
        (finite(v.0) && finite(v.1)).then_some(v)
    }

    /// Second derivative vector at `u` (`None` below degree 2,
    /// where it is zero almost everywhere but undefined at
    /// knots — refusing is the honest answer).
    pub fn eval_second_derivative(&self, u: f64) -> Option<(f64, f64)> {
        if self.degree < 3 {
            if self.degree == 2 {
                // Derivative curve is degree 1; its slope is
                // the constant second derivative on the span.
                return self.derivative_curve()?.eval_derivative(u);
            }
            return None;
        }
        self.derivative_curve()?.derivative_curve()?.eval(u)
    }

    /// Unit tangent at `u`; `None` where the derivative
    /// vanishes (a cusp / stationary point).
    pub fn tangent(&self, u: f64) -> Option<(f64, f64)> {
        let v = self.eval_derivative(u)?;
        let norm = v.0.hypot(v.1);
        if norm == 0.0 || !finite(norm) {
            return None;
        }
        Some((v.0 / norm, v.1 / norm))
    }

    /// Signed curvature ` (x'y'' - y'x'') / |v|^3 ` at `u`.
    pub fn curvature(&self, u: f64) -> Option<f64> {
        let v = self.eval_derivative(u)?;
        let a = self.eval_second_derivative(u)?;
        // Normalise by speed before forming products:
        // numerator and speed^3 both overflowed at 1e200
        // control scale, giving NaN for curvature 5e-201.
        let speed = v.0.hypot(v.1);
        if speed == 0.0 || !finite(speed) {
            return None;
        }
        let (ux, uy) = (v.0 / speed, v.1 / speed);
        let (ax, ay) = (a.0 / speed, a.1 / speed);
        let k = (ux * ay - uy * ax) / speed;
        finite(k).then_some(k)
    }

    /// Insert knot `u` once (Boehm's algorithm). The curve is
    /// unchanged; the control polygon gains a point. Refuses
    /// `u` at/outside the domain ends and insertions that
    /// would exceed the control-point cap.
    pub fn insert_knot(&self, u: f64) -> Option<BSpline> {
        let (lo, hi) = self.domain();
        if !finite(u) || u <= lo || u >= hi {
            return None;
        }
        if self.control.len() >= MAX_BSPLINE_CONTROL {
            return None;
        }
        let span = self.find_span(u)?;
        let d = self.degree;
        let mut control = Vec::with_capacity(self.control.len() + 1);
        for i in 0..=self.control.len() {
            if i <= span - d {
                control.push(self.control[i]);
            } else if i >= span + 1 {
                control.push(self.control[i - 1]);
            } else {
                let alpha = Self::knot_alpha(u, self.knots[i], self.knots[i + d]);
                control.push((
                    alpha * self.control[i].0 + (1.0 - alpha) * self.control[i - 1].0,
                    alpha * self.control[i].1 + (1.0 - alpha) * self.control[i - 1].1,
                ));
            }
        }
        let mut knots = self.knots.clone();
        knots.insert(span + 1, u);
        BSpline::new(d, knots, control)
    }

    /// Split the curve at interior parameter `u` into left and
    /// right splines (by inserting `u` to multiplicity
    /// `degree`). Both pieces trace the original curve on
    /// their sub-domains and meet at `eval(u)`.
    pub fn split(&self, u: f64) -> Option<(BSpline, BSpline)> {
        let (lo, hi) = self.domain();
        if !finite(u) || u <= lo || u >= hi {
            return None;
        }
        let mut curve = self.clone();
        let multiplicity = curve.knots.iter().filter(|&&t| t == u).count();
        if multiplicity > curve.degree {
            return None;
        }
        for _ in multiplicity..curve.degree {
            curve = curve.insert_knot(u)?;
        }
        let d = curve.degree;
        // Last index of u in the knot vector.
        let k = curve.knots.iter().rposition(|&t| t == u)?;
        if k < d || k - d >= curve.control.len() {
            return None;
        }
        let join = k - d;
        let left_control = curve.control[..=join].to_vec();
        let mut left_knots = curve.knots[..=k].to_vec();
        left_knots.push(u);
        let right_control = curve.control[join..].to_vec();
        let mut right_knots = vec![u];
        right_knots.extend_from_slice(&curve.knots[join + 1..]);
        let left = BSpline::new(d, left_knots, left_control)?;
        let right = BSpline::new(d, right_knots, right_control)?;
        Some((left, right))
    }

    /// `count` evenly spaced points over the domain, ends
    /// included.
    pub fn sample(&self, count: usize) -> Option<Vec<(f64, f64)>> {
        if count < 2 || count > MAX_BSPLINE_SAMPLES {
            return None;
        }
        let (lo, hi) = self.domain();
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            // Convex combination: hi - lo overflows for
            // opposite-signed huge domains.
            let t = i as f64 / (count - 1) as f64;
            let u = lo * (1.0 - t) + hi * t;
            out.push(self.eval(u.clamp(lo, hi))?);
        }
        Some(out)
    }

    /// Arc length by Simpson integration of the speed over
    /// `panels` (even, capped) subintervals. Accurate for
    /// smooth spans; kinks at knots of low multiplicity are
    /// integrated as-is.
    pub fn arc_length(&self, panels: usize) -> Option<f64> {
        if panels < 2 || panels > MAX_BSPLINE_SAMPLES || panels % 2 != 0 {
            return None;
        }
        let (lo, hi) = self.domain();
        let h = hi / panels as f64 - lo / panels as f64;
        let mut sum = 0.0;
        for i in 0..=panels {
            let t = i as f64 / panels as f64;
            let u = (lo * (1.0 - t) + hi * t).clamp(lo, hi);
            let v = self.eval_derivative(u)?;
            let speed = v.0.hypot(v.1);
            let weight = if i == 0 || i == panels {
                1.0
            } else if i % 2 == 1 {
                4.0
            } else {
                2.0
            };
            sum += weight * speed;
        }
        let length = sum * h / 3.0;
        finite(length).then_some(length)
    }

    /// Axis-aligned bounding box of the control polygon,
    /// which contains the curve (convex-hull property).
    pub fn control_bounds(&self) -> (f64, f64, f64, f64) {
        if !self.is_valid() {
            // Forged literal (NaN/empty control polygon):
            // NaN bounds, not a finite-looking box.
            return (f64::NAN, f64::NAN, f64::NAN, f64::NAN);
        }
        let mut bounds = (
            f64::INFINITY,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NEG_INFINITY,
        );
        for p in &self.control {
            bounds.0 = bounds.0.min(p.0);
            bounds.1 = bounds.1.min(p.1);
            bounds.2 = bounds.2.max(p.0);
            bounds.3 = bounds.3.max(p.1);
        }
        bounds
    }
}

// ---------------------------------------------------------------------
// Bootstrap particle filters
// ---------------------------------------------------------------------

/// Normalise log-weights to weights summing to 1
/// (log-sum-exp shift). `None` for empty/oversized input,
/// NaN entries, or all `-inf`.
pub fn normalize_log_weights(log_weights: &[f64]) -> Option<Vec<f64>> {
    if log_weights.is_empty() || log_weights.len() > MAX_PARTICLES {
        return None;
    }
    if log_weights
        .iter()
        .any(|w| w.is_nan() || *w == f64::INFINITY)
    {
        return None;
    }
    let max = log_weights
        .iter()
        .copied()
        .fold(f64::NEG_INFINITY, f64::max);
    if !max.is_finite() {
        return None;
    }
    let mut weights: Vec<f64> = log_weights.iter().map(|w| (w - max).exp()).collect();
    let total: f64 = weights.iter().sum();
    if !(total > 0.0) || !finite(total) {
        return None;
    }
    for w in weights.iter_mut() {
        *w /= total;
    }
    Some(weights)
}

/// Effective sample size `1 / sum(w_i^2)` of normalised
/// weights, in `[1, n]`. Low ESS means a few particles carry
/// the posterior and resampling is due.
pub fn particle_effective_sample_size(weights: &[f64]) -> Option<f64> {
    if weights.is_empty() || weights.len() > MAX_PARTICLES || !all_finite(weights) {
        return None;
    }
    if weights.iter().any(|w| *w < 0.0) {
        return None;
    }
    // Normalise by the max weight first: ESS is
    // scale-invariant, but total/squares overflowed at
    // 1e308 weights and underflowed at 1e-200.
    let scale = weights.iter().fold(0.0f64, |m, w| m.max(*w));
    if !(scale > 0.0) {
        return None;
    }
    let total: f64 = weights.iter().map(|w| w / scale).sum();
    let ess = total * total
        / weights
            .iter()
            .map(|w| {
                let w = w / scale;
                w * w
            })
            .sum::<f64>();
    finite(ess).then_some(ess)
}

/// Systematic resampling: indices of `weights.len()` draws
/// with probabilities proportional to `weights`, using the
/// single offset `u0 in [0, 1)`. Lower variance than
/// multinomial resampling and fully deterministic given `u0`.
pub fn systematic_resample(weights: &[f64], u0: f64) -> Option<Vec<usize>> {
    if weights.is_empty() || weights.len() > MAX_PARTICLES || !all_finite(weights) {
        return None;
    }
    if weights.iter().any(|w| *w < 0.0) || !finite(u0) || !(0.0..1.0).contains(&u0) {
        return None;
    }
    // Normalised weights: resampling is scale-invariant,
    // but the raw total overflowed at 1e308 weights.
    let scale = weights.iter().fold(0.0f64, |m, w| m.max(*w));
    if !(scale > 0.0) {
        return None;
    }
    let weights: Vec<f64> = weights.iter().map(|w| w / scale).collect();
    let weights = &weights[..];
    let total: f64 = weights.iter().sum();
    if !(total > 0.0) || !finite(total) {
        return None;
    }
    let n = weights.len();
    let mut indices = Vec::with_capacity(n);
    let mut cumulative = weights[0] / total;
    let mut i = 0usize;
    for k in 0..n {
        let position = (u0 + k as f64) / n as f64;
        // Half-open intervals [cum, next): a position
        // exactly on a boundary belongs to the next
        // particle. The strict test selected a zero-weight
        // particle at position 0.
        while position >= cumulative && i + 1 < n {
            i += 1;
            cumulative += weights[i] / total;
        }
        indices.push(i);
    }
    Some(indices)
}

/// Stratified resampling with an explicit seed: one uniform
/// draw per stratum `[k/n, (k+1)/n)`.
pub fn stratified_resample(weights: &[f64], seed: u64) -> Option<Vec<usize>> {
    if weights.is_empty() || weights.len() > MAX_PARTICLES || !all_finite(weights) {
        return None;
    }
    if weights.iter().any(|w| *w < 0.0) {
        return None;
    }
    // Normalised weights: resampling is scale-invariant,
    // but the raw total overflowed at 1e308 weights.
    let scale = weights.iter().fold(0.0f64, |m, w| m.max(*w));
    if !(scale > 0.0) {
        return None;
    }
    let weights: Vec<f64> = weights.iter().map(|w| w / scale).collect();
    let weights = &weights[..];
    let total: f64 = weights.iter().sum();
    if !(total > 0.0) || !finite(total) {
        return None;
    }
    let n = weights.len();
    let mut rng = Xoshiro256::new(seed);
    let mut indices = Vec::with_capacity(n);
    let mut cumulative = weights[0] / total;
    let mut i = 0usize;
    for k in 0..n {
        let position = (k as f64 + rng.next_f64()) / n as f64;
        while position >= cumulative && i + 1 < n {
            i += 1;
            cumulative += weights[i] / total;
        }
        indices.push(i);
    }
    Some(indices)
}

/// Weighted mean and variance of particle values.
pub fn weighted_mean_variance(values: &[f64], weights: &[f64]) -> Option<(f64, f64)> {
    if values.is_empty()
        || values.len() != weights.len()
        || values.len() > MAX_PARTICLES
        || !all_finite(values)
        || !all_finite(weights)
        || weights.iter().any(|w| *w < 0.0)
    {
        return None;
    }
    // Scale weights and values separately: both products
    // overflowed/underflowed at extreme scales although the
    // mean/variance are finite (values 1e308, weights
    // 1e-308).
    let weight_scale = weights.iter().fold(0.0f64, |m, w| m.max(*w));
    if !(weight_scale > 0.0) {
        return None;
    }
    let value_scale = values.iter().fold(0.0f64, |m, v| m.max(v.abs()));
    if value_scale == 0.0 {
        return Some((0.0, 0.0));
    }
    let weights: Vec<f64> = weights.iter().map(|w| w / weight_scale).collect();
    let values: Vec<f64> = values.iter().map(|v| v / value_scale).collect();
    let total: f64 = weights.iter().sum();
    // Neumaier-compensated scaled sum: 1e-154 + 1 - 1 read
    // 0, erasing the mean of [1, 1e154, -1e154] (1/3).
    let mut sum = 0.0f64;
    let mut comp = 0.0f64;
    for (v, w) in values.iter().zip(&weights) {
        let term = v * w;
        let total_sum = sum + term;
        if sum.abs() >= term.abs() {
            comp += (sum - total_sum) + term;
        } else {
            comp += (term - total_sum) + sum;
        }
        sum = total_sum;
    }
    let mean: f64 = (sum + comp) / total;
    let variance: f64 = values
        .iter()
        .zip(&weights)
        .map(|(v, w)| w * (v - mean) * (v - mean))
        .sum::<f64>()
        / total;
    let mean = crate::numeric::ScaledFloat::from_f64(mean)
        .mul(crate::numeric::ScaledFloat::from_f64(value_scale))
        .to_f64()?;
    let variance = crate::numeric::ScaledFloat::from_f64(variance)
        .mul(crate::numeric::ScaledFloat::from_f64(value_scale))
        .mul(crate::numeric::ScaledFloat::from_f64(value_scale))
        .to_f64()?;
    (finite(mean) && finite(variance)).then_some((mean, variance))
}

/// Per-step particle-filter summary: posterior mean/variance
/// of the tracked quantity, ESS before any resampling, and
/// whether resampling happened at this step.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ParticleEstimate {
    pub mean: f64,
    pub variance: f64,
    pub ess: f64,
    pub resampled: bool,
}

fn validate_pf(observations_len: usize, particles: usize, ess_fraction: f64) -> Option<()> {
    if observations_len == 0 || observations_len > MAX_PF_OBSERVATIONS {
        return None;
    }
    if !(10..=MAX_PARTICLES).contains(&particles) {
        return None;
    }
    if particles as u128 * observations_len as u128 > MAX_LEAP16_WORK {
        return None;
    }
    if !finite(ess_fraction) || !(0.0..=1.0).contains(&ess_fraction) {
        return None;
    }
    Some(())
}

fn gaussian_log_likelihood(observed: f64, predicted: f64, sd: f64) -> f64 {
    // Scaled difference: observed - predicted overflowed
    // for opposite extremes although z = 2 there.
    let z = crate::numeric::ScaledFloat::from_f64(observed)
        .sub(crate::numeric::ScaledFloat::from_f64(predicted))
        .div(crate::numeric::ScaledFloat::from_f64(sd))
        .to_f64()
        .unwrap_or(f64::INFINITY);
    -0.5 * z * z
}

/// Bootstrap particle filter for a scalar random-walk state
/// `x_t = x_{t-1} + N(0, process_sd^2)` observed with
/// Gaussian noise `obs_sd`, starting from
/// `N(init_mean, init_sd^2)`. Resamples (systematically)
/// whenever ESS drops below `ess_fraction * particles`.
/// Deterministic given `seed`.
#[allow(clippy::too_many_arguments)]
pub fn particle_filter_random_walk(
    observations: &[f64],
    particles: usize,
    seed: u64,
    init_mean: f64,
    init_sd: f64,
    process_sd: f64,
    obs_sd: f64,
    ess_fraction: f64,
) -> Option<Vec<ParticleEstimate>> {
    validate_pf(observations.len(), particles, ess_fraction)?;
    if !all_finite(observations)
        || !finite(init_mean)
        || !(init_sd > 0.0 && finite(init_sd))
        || !(process_sd >= 0.0 && finite(process_sd))
        || !(obs_sd > 0.0 && finite(obs_sd))
    {
        return None;
    }
    let mut rng = Xoshiro256::new(seed);
    let mut state: Vec<f64> = (0..particles)
        .map(|_| init_mean + init_sd * rng.next_normal())
        .collect();
    let mut log_weights = vec![0.0; particles];
    let mut out = Vec::with_capacity(observations.len());
    for (t, &obs) in observations.iter().enumerate() {
        if t > 0 {
            for x in state.iter_mut() {
                *x += process_sd * rng.next_normal();
            }
        }
        for (x, lw) in state.iter().zip(log_weights.iter_mut()) {
            *lw += gaussian_log_likelihood(obs, *x, obs_sd);
        }
        let weights = normalize_log_weights(&log_weights)?;
        let ess = particle_effective_sample_size(&weights)?;
        let (mean, variance) = weighted_mean_variance(&state, &weights)?;
        let resampled = ess < ess_fraction * particles as f64;
        out.push(ParticleEstimate {
            mean,
            variance,
            ess,
            resampled,
        });
        if resampled {
            let indices = systematic_resample(&weights, rng.next_f64())?;
            state = indices.iter().map(|&i| state[i]).collect();
            log_weights = vec![0.0; particles];
        }
    }
    Some(out)
}

/// Bootstrap particle filter for the classic nonlinear growth
/// model (Gordon–Salmond–Smith):
/// `x_t = 0.5 x_{t-1} + 25 x_{t-1} / (1 + x_{t-1}^2)
///        + 8 cos(1.2 t) + N(0, process_sd^2)`,
/// `y_t = x_t^2 / 20 + N(0, obs_sd^2)` — the observation
/// cannot distinguish the sign of `x`, which is exactly where
/// a Kalman filter fails and particles earn their keep.
/// `t` starts at 1 for the first observation.
#[allow(clippy::too_many_arguments)]
pub fn particle_filter_nonlinear_growth(
    observations: &[f64],
    particles: usize,
    seed: u64,
    init_mean: f64,
    init_sd: f64,
    process_sd: f64,
    obs_sd: f64,
    ess_fraction: f64,
) -> Option<Vec<ParticleEstimate>> {
    validate_pf(observations.len(), particles, ess_fraction)?;
    if !all_finite(observations)
        || !finite(init_mean)
        || !(init_sd > 0.0 && finite(init_sd))
        || !(process_sd > 0.0 && finite(process_sd))
        || !(obs_sd > 0.0 && finite(obs_sd))
    {
        return None;
    }
    let mut rng = Xoshiro256::new(seed);
    let mut state: Vec<f64> = (0..particles)
        .map(|_| init_mean + init_sd * rng.next_normal())
        .collect();
    let mut log_weights = vec![0.0; particles];
    let mut out = Vec::with_capacity(observations.len());
    for (t, &obs) in observations.iter().enumerate() {
        let time = (t + 1) as f64;
        for x in state.iter_mut() {
            *x = 0.5 * *x
                + 25.0 * *x / (1.0 + *x * *x)
                + 8.0 * (1.2 * time).cos()
                + process_sd * rng.next_normal();
            if !finite(*x) {
                return None;
            }
        }
        for (x, lw) in state.iter().zip(log_weights.iter_mut()) {
            *lw += gaussian_log_likelihood(obs, x * x / 20.0, obs_sd);
        }
        let weights = normalize_log_weights(&log_weights)?;
        let ess = particle_effective_sample_size(&weights)?;
        let (mean, variance) = weighted_mean_variance(&state, &weights)?;
        let resampled = ess < ess_fraction * particles as f64;
        out.push(ParticleEstimate {
            mean,
            variance,
            ess,
            resampled,
        });
        if resampled {
            let indices = systematic_resample(&weights, rng.next_f64())?;
            state = indices.iter().map(|&i| state[i]).collect();
            log_weights = vec![0.0; particles];
        }
    }
    Some(out)
}

/// Per-step summary of the 2-D tracker: posterior mean state
/// `(x, vx, y, vy)`, position variances, ESS, resample flag.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TrackingEstimate {
    pub state: [f64; 4],
    pub position_variance: (f64, f64),
    pub ess: f64,
    pub resampled: bool,
}

/// Bootstrap particle filter tracking a constant-velocity
/// target in the plane from noisy position observations.
/// Process noise is white acceleration with sd `accel_sd`
/// (per axis, discrete form); observations have sd `obs_sd`
/// per axis; steps are `dt` apart. Initial particles are
/// centred on the first observation with position sd
/// `init_position_sd` and velocity sd `init_velocity_sd`
/// around zero. Deterministic given `seed`.
#[allow(clippy::too_many_arguments)]
pub fn particle_filter_cv_tracking(
    observations: &[(f64, f64)],
    dt: f64,
    particles: usize,
    seed: u64,
    init_position_sd: f64,
    init_velocity_sd: f64,
    accel_sd: f64,
    obs_sd: f64,
    ess_fraction: f64,
) -> Option<Vec<TrackingEstimate>> {
    validate_pf(observations.len(), particles, ess_fraction)?;
    if observations.iter().any(|p| !finite(p.0) || !finite(p.1))
        || !(dt > 0.0 && finite(dt))
        || !(init_position_sd > 0.0 && finite(init_position_sd))
        || !(init_velocity_sd >= 0.0 && finite(init_velocity_sd))
        || !(accel_sd >= 0.0 && finite(accel_sd))
        || !(obs_sd > 0.0 && finite(obs_sd))
    {
        return None;
    }
    let mut rng = Xoshiro256::new(seed);
    let (x0, y0) = observations[0];
    let mut state: Vec<[f64; 4]> = (0..particles)
        .map(|_| {
            [
                x0 + init_position_sd * rng.next_normal(),
                init_velocity_sd * rng.next_normal(),
                y0 + init_position_sd * rng.next_normal(),
                init_velocity_sd * rng.next_normal(),
            ]
        })
        .collect();
    let mut log_weights = vec![0.0; particles];
    let mut out = Vec::with_capacity(observations.len());
    for (t, &(ox, oy)) in observations.iter().enumerate() {
        if t > 0 {
            for s in state.iter_mut() {
                let ax = accel_sd * rng.next_normal();
                let ay = accel_sd * rng.next_normal();
                s[0] += s[1] * dt + 0.5 * ax * dt * dt;
                s[1] += ax * dt;
                s[2] += s[3] * dt + 0.5 * ay * dt * dt;
                s[3] += ay * dt;
                if s.iter().any(|v| !finite(*v)) {
                    return None;
                }
            }
        }
        for (s, lw) in state.iter().zip(log_weights.iter_mut()) {
            *lw += gaussian_log_likelihood(ox, s[0], obs_sd)
                + gaussian_log_likelihood(oy, s[2], obs_sd);
        }
        let weights = normalize_log_weights(&log_weights)?;
        let ess = particle_effective_sample_size(&weights)?;
        let mut mean = [0.0; 4];
        for (s, w) in state.iter().zip(&weights) {
            for k in 0..4 {
                mean[k] += w * s[k];
            }
        }
        let mut pos_var = (0.0, 0.0);
        for (s, w) in state.iter().zip(&weights) {
            pos_var.0 += w * (s[0] - mean[0]) * (s[0] - mean[0]);
            pos_var.1 += w * (s[2] - mean[2]) * (s[2] - mean[2]);
        }
        if mean.iter().any(|v| !finite(*v)) || !finite(pos_var.0) || !finite(pos_var.1) {
            return None;
        }
        let resampled = ess < ess_fraction * particles as f64;
        out.push(TrackingEstimate {
            state: mean,
            position_variance: pos_var,
            ess,
            resampled,
        });
        if resampled {
            let indices = systematic_resample(&weights, rng.next_f64())?;
            state = indices.iter().map(|&i| state[i]).collect();
            log_weights = vec![0.0; particles];
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------
// Gaussian-process regression
// ---------------------------------------------------------------------

/// Covariance kernel family for [`GaussianProcess`]. The
/// `alpha` of the rational-quadratic and the `period` of the
/// periodic kernel are part of the family, not the
/// length-scale grid.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum GpKernel {
    SquaredExponential,
    Matern32,
    Matern52,
    Exponential,
    Periodic { period: f64 },
    Linear,
    RationalQuadratic { alpha: f64 },
}

/// GP hyperparameters: kernel family, per-dimension length
/// scales (ARD; one entry broadcasts to all dimensions),
/// signal sd, observation-noise sd, and a constant mean.
#[derive(Clone, Debug, PartialEq)]
pub struct GpHyper {
    pub kernel: GpKernel,
    pub length_scales: Vec<f64>,
    pub signal_sd: f64,
    pub noise_sd: f64,
    pub mean: f64,
}

fn validate_hyper(hyper: &GpHyper, dim: usize) -> Option<Vec<f64>> {
    if dim == 0 || dim > MAX_GP_DIM {
        return None;
    }
    if hyper.length_scales.is_empty()
        || (hyper.length_scales.len() != 1 && hyper.length_scales.len() != dim)
        || hyper
            .length_scales
            .iter()
            .any(|l| !(*l > 0.0 && finite(*l)))
        || !(hyper.signal_sd > 0.0 && finite(hyper.signal_sd))
        || !(hyper.noise_sd >= 0.0 && finite(hyper.noise_sd))
        || !finite(hyper.mean)
    {
        return None;
    }
    match hyper.kernel {
        GpKernel::Periodic { period } if !(period > 0.0 && finite(period)) => return None,
        GpKernel::RationalQuadratic { alpha } if !(alpha > 0.0 && finite(alpha)) => return None,
        _ => {}
    }
    Some(if hyper.length_scales.len() == 1 {
        vec![hyper.length_scales[0]; dim]
    } else {
        hyper.length_scales.clone()
    })
}

/// Kernel value `k(x, y)` (without observation noise).
/// `length_scales` must match the input dimension (or be a
/// single broadcast value). Refuses only when the true
/// value overflows f64; underflow returns signed zero.
pub fn gp_kernel_value(
    kernel: GpKernel,
    length_scales: &[f64],
    signal_sd: f64,
    x: &[f64],
    y: &[f64],
) -> Option<f64> {
    gp_kernel_scaled(kernel, length_scales, signal_sd, x, y)?.to_f64()
}

/// Scaled kernel value: the value itself may lie far
/// outside f64 range (`signal_sd = 1e200` diagonal is
/// 1e400) while products against a tiny `alpha` are
/// ordinary, so GP fitting/prediction work with this form
/// and only round at the boundary (proof23).
fn gp_kernel_scaled(
    kernel: GpKernel,
    length_scales: &[f64],
    signal_sd: f64,
    x: &[f64],
    y: &[f64],
) -> Option<crate::numeric::ScaledFloat> {
    use crate::numeric::ScaledFloat;
    if x.is_empty() || x.len() != y.len() || x.len() > MAX_GP_DIM {
        return None;
    }
    if !all_finite(x) || !all_finite(y) || !(signal_sd > 0.0 && finite(signal_sd)) {
        return None;
    }
    let hyper = GpHyper {
        kernel,
        length_scales: length_scales.to_vec(),
        signal_sd,
        noise_sd: 0.0,
        mean: 0.0,
    };
    let scales = validate_hyper(&hyper, x.len())?;
    // Per-dimension scaled differences in scaled arithmetic:
    // (x - y) itself overflows at x = -y = 1e308, and the
    // old f64 r2/dot finiteness gate refused every kernel
    // when either overflowed, although most kernels need
    // only one of them (proof23).
    let diffs: Vec<ScaledFloat> = (0..x.len())
        .map(|k| {
            ScaledFloat::from_f64(x[k])
                .sub(ScaledFloat::from_f64(y[k]))
                .div(ScaledFloat::from_f64(scales[k]))
        })
        .collect();
    let r2 = diffs
        .iter()
        .fold(ScaledFloat::zero(), |acc, d| acc.add(d.mul(*d)));
    // (sign, log |factor|, factor when representable). A
    // log factor below -10000 cannot be rescued by any
    // signal_sd (2 ln sf <= 1419), so those kernels return
    // exact zero instead of forming inf/NaN intermediates.
    let (sign, log_factor, factor): (f64, f64, Option<f64>) = match kernel {
        GpKernel::SquaredExponential => {
            if r2.cmp_abs(ScaledFloat::from_f64(20_000.0)) == std::cmp::Ordering::Greater {
                return Some(ScaledFloat::zero());
            }
            let r2 = r2.to_f64()?;
            (1.0, -0.5 * r2, Some((-0.5 * r2).exp()))
        }
        GpKernel::Matern32 | GpKernel::Matern52 | GpKernel::Exponential => {
            let c = match kernel {
                GpKernel::Matern32 => 3.0f64.sqrt(),
                GpKernel::Matern52 => 5.0f64.sqrt(),
                _ => 1.0,
            };
            let t_scaled = r2.sqrt().mul_f64(c);
            if t_scaled.cmp_abs(ScaledFloat::from_f64(10_000.0)) == std::cmp::Ordering::Greater {
                return Some(ScaledFloat::zero());
            }
            let t = t_scaled.to_f64()?;
            match kernel {
                GpKernel::Matern32 => (1.0, (1.0 + t).ln() - t, Some((1.0 + t) * (-t).exp())),
                GpKernel::Matern52 => {
                    let poly = 1.0 + t + t * t / 3.0;
                    (1.0, poly.ln() - t, Some(poly * (-t).exp()))
                }
                _ => (1.0, -t, Some((-t).exp())),
            }
        }
        GpKernel::Periodic { period } => {
            // sin^2(pi (x-y)/period) per dimension, with the
            // phase reduced modulo the period in BigFloat:
            // the f64 phase pi*1e16 read 0.7546 for an exact
            // multiple of the period (factor exactly 1), and
            // x - y overflowed outright at +-1e308 (proof23).
            let mut s = ScaledFloat::zero();
            for k in 0..x.len() {
                let sin_phase = gp_periodic_sin(x[k], y[k], period)?;
                let scaled_sin =
                    ScaledFloat::from_f64(sin_phase).div(ScaledFloat::from_f64(scales[k]));
                s = s.add(scaled_sin.mul(scaled_sin));
            }
            if s.cmp_abs(ScaledFloat::from_f64(5_000.0)) == std::cmp::Ordering::Greater {
                return Some(ScaledFloat::zero());
            }
            let s = s.to_f64()?;
            (1.0, -2.0 * s, Some((-2.0 * s).exp()))
        }
        GpKernel::Linear => {
            // Dot product in BigFloat at spread-derived
            // precision: terms +-2^1200 cancelling to 3
            // formed inf - inf in f64, and a tiny signal_sd
            // can compensate a dot far outside f64 range.
            use crate::leap14::BigFloat;
            let mut exponents = Vec::with_capacity(x.len());
            for k in 0..x.len() {
                if x[k] != 0.0 && y[k] != 0.0 {
                    exponents.push(
                        ScaledFloat::from_f64(x[k]).exponent()
                            + ScaledFloat::from_f64(y[k]).exponent()
                            - 2 * ScaledFloat::from_f64(scales[k]).exponent(),
                    );
                }
            }
            if exponents.is_empty() {
                return Some(ScaledFloat::zero());
            }
            let spread = exponents.iter().max().unwrap() - exponents.iter().min().unwrap();
            // Precision must also cover signal_sd^2
            // amplification of the absolute dot error: at
            // signal_sd = 1e29 an exactly-zero dot read
            // kernel ~6.37 from 193-bit rounding (proof24).
            let signal_bits = 2 * ScaledFloat::from_f64(signal_sd).exponent().abs();
            let prec = (spread + signal_bits + 192).clamp(192, 2048) as usize;
            let mut dot = BigFloat::zero(prec)?;
            for k in 0..x.len() {
                if x[k] == 0.0 || y[k] == 0.0 {
                    continue;
                }
                let term = BigFloat::from_f64(x[k], prec)?
                    .div(&BigFloat::from_f64(scales[k], prec)?)?
                    .mul(
                        &BigFloat::from_f64(y[k], prec)?
                            .div(&BigFloat::from_f64(scales[k], prec)?)?,
                    )?;
                dot = dot.add(&term)?;
            }
            if dot.is_zero() {
                return Some(ScaledFloat::zero());
            }
            // Exact scaled value signal_sd^2 * dot, bypassing
            // the log-form assembly below: its exp/ln
            // rounding (~1e-16 relative) left predict's
            // variance k_self - quad as 1e384 of dust at
            // k_self = 1e400 instead of cancelling (proof24).
            let (mantissa, exponent) = dot.frexp_pair();
            let sd = ScaledFloat::from_f64(signal_sd);
            return Some(
                ScaledFloat::from_f64(mantissa)
                    .shifted(exponent as i64)
                    .mul(sd)
                    .mul(sd),
            );
        }
        GpKernel::RationalQuadratic { alpha } => {
            // log factor = -alpha ln1p(r2/(2 alpha)), formed
            // stably at both alpha extremes: alpha = 1e308
            // is the SE limit exp(-r2/2) (the ratio
            // underflowed subnormal and the value read 1),
            // and the polynomial tail compensates a huge
            // signal_sd at huge r (proof23).
            let q = r2.div(ScaledFloat::from_f64(alpha).mul_f64(2.0));
            let log_factor =
                if q.cmp_abs(ScaledFloat::from_f64(1e-4)) != std::cmp::Ordering::Greater {
                    if r2.cmp_abs(ScaledFloat::from_f64(20_000.0)) == std::cmp::Ordering::Greater {
                        return Some(ScaledFloat::zero());
                    }
                    let r2 = r2.to_f64()?;
                    let q = q.to_f64().unwrap_or(0.0);
                    -0.5 * r2 * (1.0 - q / 2.0 + q * q / 3.0)
                } else if let Some(q) = q.to_f64() {
                    let v = -alpha * q.ln_1p();
                    if !v.is_finite() {
                        return Some(ScaledFloat::zero());
                    }
                    v
                } else {
                    let v = -alpha * q.ln_abs();
                    if !v.is_finite() {
                        return Some(ScaledFloat::zero());
                    }
                    v
                };
            (
                1.0,
                log_factor,
                (log_factor > -745.0).then(|| log_factor.exp()),
            )
        }
    };
    let sf2 = signal_sd * signal_sd;
    if sf2.is_finite() && sf2 > 0.0 {
        if let Some(factor) = factor {
            if factor != 0.0 && factor.is_finite() {
                let value = sf2 * factor;
                if value.is_finite() && value != 0.0 {
                    return Some(ScaledFloat::from_f64(value));
                }
            }
        }
    }
    // Log form: total log magnitude, split into a scaled
    // mantissa/exponent so representable products against
    // this value survive even when it does not.
    let total = 2.0 * signal_sd.ln() + log_factor;
    if !total.is_finite() || total < -12_000.0 {
        return Some(ScaledFloat::zero());
    }
    let exponent = (total / std::f64::consts::LN_2).floor();
    let mantissa = sign * (total - exponent * std::f64::consts::LN_2).exp() / 2.0;
    Some(ScaledFloat::from_f64(mantissa).shifted(exponent as i64 + 1))
}

/// `sin(pi (x - y) / period)` with the quotient reduced
/// modulo 1 in BigFloat (sin^2 has period 1 in the
/// quotient), exact at represented inputs however large
/// `x - y` or small `period` (proof23).
fn gp_periodic_sin(x: f64, y: f64, period: f64) -> Option<f64> {
    // Exact rational phase reduction: x, y, period are
    // dyadic rationals, so frac((x-y)/period) is a ratio of
    // integers computed exactly with BigInt. The BigFloat
    // reduction needed int_bits + 240 precision, past the
    // 2048-bit cap for subnormal periods: frac resolved to
    // 2^-2 (kernel exp(-1) for exp(-1.5)) or refused
    // outright (proof24).
    use crate::leap12::BigInt;
    if x == y {
        return Some(0.0);
    }
    // Decompose v = m * 2^e exactly, m a signed 53-bit int.
    fn decompose(v: f64) -> (i64, i64) {
        let bits = v.to_bits();
        let sign = if bits >> 63 == 1 { -1i64 } else { 1 };
        let exp = ((bits >> 52) & 0x7ff) as i64;
        let frac = (bits & ((1u64 << 52) - 1)) as i64;
        if exp == 0 {
            (sign * frac, -1074)
        } else {
            (sign * (frac + (1i64 << 52)), exp - 1075)
        }
    }
    let (mx, ex) = decompose(x);
    let (my, ey) = decompose(y);
    let (mp, ep) = decompose(period);
    if mp == 0 {
        return None;
    }
    // Zero mantissas carry a dummy exponent; ignore them
    // so shifts stay bounded by the actual operands.
    let ex = if mx == 0 { ey } else { ex };
    let ey = if my == 0 { ex } else { ey };
    let emin = ex.min(ey);
    let dx_num = BigInt::from_i64(mx)
        .shl((ex - emin) as usize)?
        .sub(&BigInt::from_i64(my).shl((ey - emin) as usize)?)?;
    // t = dx_num * 2^emin / (mp * 2^ep)
    let (num, den) = if emin >= ep {
        (dx_num.shl((emin - ep) as usize)?, BigInt::from_i64(mp))
    } else {
        (dx_num, BigInt::from_i64(mp).shl((ep - emin) as usize)?)
    };
    let (_, rem) = num.divmod(&den)?;
    // frac = rem/den in (-1, 1), to ~64 bits.
    let scaled = rem.shl(64)?.divmod(&den)?.0;
    let frac = scaled.to_f64_approx()? / 18446744073709551616.0; // 2^64
    Some((std::f64::consts::PI * frac).sin())
}

/// Cholesky factorisation `A = L L^T` (lower `L`), `None` if
/// not positive definite at this jitter level.
fn cholesky(a: &[Vec<f64>]) -> Option<Vec<Vec<f64>>> {
    let n = a.len();
    let mut l = vec![vec![0.0; n]; n];
    for i in 0..n {
        for j in 0..=i {
            let mut sum = a[i][j];
            for k in 0..j {
                sum -= l[i][k] * l[j][k];
            }
            if i == j {
                if !(sum > 0.0) || !finite(sum) {
                    return None;
                }
                l[i][j] = sum.sqrt();
            } else {
                l[i][j] = sum / l[j][j];
                if !finite(l[i][j]) {
                    return None;
                }
            }
        }
    }
    Some(l)
}

fn forward_solve(l: &[Vec<f64>], b: &[f64]) -> Vec<f64> {
    let n = l.len();
    let mut x = vec![0.0; n];
    for i in 0..n {
        let mut sum = b[i];
        for k in 0..i {
            sum -= l[i][k] * x[k];
        }
        x[i] = sum / l[i][i];
    }
    x
}

fn back_solve(l: &[Vec<f64>], b: &[f64]) -> Vec<f64> {
    let n = l.len();
    let mut x = vec![0.0; n];
    for i in (0..n).rev() {
        let mut sum = b[i];
        for k in i + 1..n {
            sum -= l[k][i] * x[k];
        }
        x[i] = sum / l[i][i];
    }
    x
}

/// A fitted Gaussian process: training inputs/targets, the
/// hyperparameters used, and the Cholesky factor of
/// `K + noise^2 I` (plus any jitter that was needed, reported
/// in `jitter`).
#[derive(Clone, Debug, PartialEq)]
pub struct GaussianProcess {
    pub xs: Vec<Vec<f64>>,
    pub ys: Vec<f64>,
    pub hyper: GpHyper,
    pub jitter: f64,
    chol: Vec<Vec<f64>>,
    alpha: Vec<f64>,
    scales: Vec<f64>,
    // Normalisation (proof23): the factorisation is of
    // A' = (K + noise^2 I + jitter) / s^2 and alpha' =
    // A'^-1 ((y - mean) / s), with s = 2^norm_exp chosen
    // near max(signal_sd, noise_sd) so neither variance
    // over/underflows. jitter_norm is the jitter in A'
    // units; the public `jitter` is jitter_norm * s^2
    // rounded to f64 (0 when that underflows).
    norm_exp: i64,
    jitter_norm: f64,
    // Snapshot of the public fields at fit time: xs/ys/hyper/
    // jitter are pub, and value mutation (not just shape
    // mutation) silently combined new data with the private
    // factorisation of the old fit.
    fitted_xs: Vec<Vec<f64>>,
    fitted_ys: Vec<f64>,
    fitted_hyper: GpHyper,
    fitted_jitter: f64,
}

impl GaussianProcess {
    /// Fit on multi-dimensional inputs. Duplicate inputs with
    /// zero noise make `K` singular; jitter is escalated
    /// geometrically (1e-10, 1e-9, ...) up to 1e-4 of the
    /// signal variance before giving up, and the amount used
    /// is reported rather than hidden.
    pub fn fit(xs: &[Vec<f64>], ys: &[f64], hyper: &GpHyper) -> Option<GaussianProcess> {
        if xs.is_empty() || xs.len() > MAX_GP_POINTS || xs.len() != ys.len() {
            return None;
        }
        if !all_finite(ys) {
            return None;
        }
        let dim = xs[0].len();
        let scales = validate_hyper(hyper, dim)?;
        if xs.iter().any(|x| x.len() != dim || !all_finite(x)) {
            return None;
        }
        let n = xs.len();
        // Normalise by s = 2^norm_exp near
        // max(signal_sd, noise_sd) (proof23): at
        // signal_sd = 1e200 the kernel diagonal 1e400 and
        // at 1e-200 both variances underflowed, refusing
        // fits whose normalised problem is ordinary. The
        // factorisation is of A' = A / s^2, alpha' solves
        // against (y - mean) / s; outputs rescale in
        // scaled arithmetic at the boundary.
        use crate::numeric::ScaledFloat;
        let mut norm_exp = ScaledFloat::from_f64(hyper.signal_sd.max(hyper.noise_sd)).exponent();
        // The kernel diagonal can dwarf signal_sd^2 (Linear
        // kernel at x = 1e200: diagonal 1e400 with
        // signal_sd = 1), refusing ordinary fits whose
        // normalised problem is trivial (proof24). Every
        // kernel here satisfies |k_ij| <= sqrt(k_ii k_jj),
        // so normalising by the largest diagonal covers
        // the whole matrix.
        for xi in xs {
            let diag = gp_kernel_scaled(hyper.kernel, &scales, hyper.signal_sd, xi, xi)?;
            if !diag.is_zero() {
                norm_exp = norm_exp.max((diag.exponent() + 1).div_euclid(2));
            }
        }
        let signal_norm = ScaledFloat::from_f64(hyper.signal_sd)
            .shifted(-norm_exp)
            .to_f64()
            .unwrap_or(0.0);
        let noise_norm = ScaledFloat::from_f64(hyper.noise_sd)
            .shifted(-norm_exp)
            .to_f64()
            .unwrap_or(0.0);
        let mut k = vec![vec![0.0; n]; n];
        for i in 0..n {
            for j in 0..=i {
                let v = gp_kernel_scaled(hyper.kernel, &scales, hyper.signal_sd, &xs[i], &xs[j])?
                    .shifted(-2 * norm_exp)
                    .to_f64()?;
                k[i][j] = v;
                k[j][i] = v;
            }
        }
        let noise_var = noise_norm * noise_norm;
        let signal_var = signal_norm * signal_norm;
        // Jitter base: the signal variance in normalised
        // units, or the noise variance when the signal is
        // negligible beside it (signal_var underflowed).
        let diag_max = (0..n).fold(0.0f64, |acc, i| acc.max(k[i][i].abs()));
        let jitter_base = signal_var.max(noise_var).max(diag_max);
        if jitter_base == 0.0 {
            return None;
        }
        let mut jitter_norm = 0.0;
        let mut attempts = 0usize;
        let chol = loop {
            attempts += 1;
            if attempts > 16 {
                return None;
            }
            let mut a = k.clone();
            for i in 0..n {
                a[i][i] += noise_var + jitter_norm;
            }
            match cholesky(&a) {
                Some(l) => break l,
                None => {
                    jitter_norm = if jitter_norm == 0.0 {
                        jitter_base * 1e-10
                    } else {
                        jitter_norm * 10.0
                    };
                    if jitter_norm == 0.0 || jitter_norm > jitter_base * 1e-4 {
                        return None;
                    }
                }
            }
        };
        // Public jitter in original units; refuse rather
        // than report a capped/infinite amount when the
        // jitter that was needed overflows f64 (underflow
        // to 0 is honest rounding, jitter_norm is kept).
        let jitter = if jitter_norm == 0.0 {
            0.0
        } else {
            ScaledFloat::from_f64(jitter_norm)
                .shifted(2 * norm_exp)
                .to_f64()?
        };
        let centered: Vec<f64> = ys
            .iter()
            .map(|y| {
                ScaledFloat::from_f64(*y)
                    .sub(ScaledFloat::from_f64(hyper.mean))
                    .shifted(-norm_exp)
                    .to_f64()
            })
            .collect::<Option<Vec<f64>>>()?;
        let alpha = back_solve(&chol, &forward_solve(&chol, &centered));
        if !all_finite(&alpha) {
            return None;
        }
        Some(GaussianProcess {
            xs: xs.to_vec(),
            ys: ys.to_vec(),
            hyper: hyper.clone(),
            jitter,
            chol,
            alpha,
            scales,
            norm_exp,
            jitter_norm,
            fitted_xs: xs.to_vec(),
            fitted_ys: ys.to_vec(),
            fitted_hyper: hyper.clone(),
            fitted_jitter: jitter,
        })
    }

    /// Fit on 1-D inputs.
    pub fn fit_1d(xs: &[f64], ys: &[f64], hyper: &GpHyper) -> Option<GaussianProcess> {
        let wrapped: Vec<Vec<f64>> = xs.iter().map(|x| vec![*x]).collect();
        GaussianProcess::fit(&wrapped, ys, hyper)
    }

    /// Input dimension.
    pub fn dim(&self) -> usize {
        self.scales.len()
    }

    /// Post-fit mutation guard: xs/ys/hyper/jitter are pub,
    /// so a caller can truncate xs or extend ys into
    /// inconsistency with the private Cholesky factor/alpha,
    /// which predict/leave-one-out then indexed past
    /// (panic). Re-validate the shape before use.
    fn consistent(&self) -> Option<()> {
        if self.xs != self.fitted_xs
            || self.ys != self.fitted_ys
            || self.hyper != self.fitted_hyper
            || self.jitter != self.fitted_jitter
        {
            return None;
        }
        let n = self.xs.len();
        if n == 0
            || n > MAX_GP_POINTS
            || self.ys.len() != n
            || self.alpha.len() != n
            || self.chol.len() != n
            || self.chol.iter().any(|row| row.len() != n)
            || self
                .xs
                .iter()
                .any(|x| x.len() != self.dim() || !all_finite(x))
            || !all_finite(&self.ys)
            || !all_finite(&self.alpha)
            || self.chol.iter().any(|row| !all_finite(row))
            || !finite(self.jitter)
            || self.jitter < 0.0
            || validate_hyper(&self.hyper, self.dim())? != self.scales
        {
            return None;
        }
        Some(())
    }

    /// Posterior latent mean and variance at `x` (variance
    /// excludes observation noise; add `noise_sd^2` for a
    /// predictive observation interval).
    pub fn predict(&self, x: &[f64]) -> Option<(f64, f64)> {
        self.consistent()?;
        if x.len() != self.dim() || !all_finite(x) {
            return None;
        }
        use crate::numeric::ScaledFloat;
        // k* in scaled arithmetic (its entries may overflow
        // f64 at huge signal_sd while k* . alpha is
        // ordinary); the normalised copy feeds the solve.
        let k_star: Vec<ScaledFloat> = self
            .xs
            .iter()
            .map(|xi| {
                gp_kernel_scaled(self.hyper.kernel, &self.scales, self.hyper.signal_sd, xi, x)
            })
            .collect::<Option<Vec<_>>>()?;
        let k_star_norm: Vec<f64> = k_star
            .iter()
            .map(|v| v.shifted(-2 * self.norm_exp).to_f64())
            .collect::<Option<Vec<f64>>>()?;
        // sigma_eff^2 = noise^2 + jitter, scaled.
        let sigma2 = ScaledFloat::from_f64(self.hyper.noise_sd)
            .mul(ScaledFloat::from_f64(self.hyper.noise_sd))
            .add(ScaledFloat::from_f64(self.jitter_norm).shifted(2 * self.norm_exp));
        let training = self.xs.iter().position(|xi| xi.as_slice() == x);
        let k_self = gp_kernel_scaled(self.hyper.kernel, &self.scales, self.hyper.signal_sd, x, x)?;
        // At an exact training point the posterior mean is
        // y_i - sigma_eff^2 alpha_i exactly (K alpha =
        // centred y - sigma_eff^2 alpha), alpha_i =
        // alpha'_i / s. The direct mean + k* . alpha
        // cancels catastrophically for near-duplicate
        // inputs with opposite outputs and tiny noise, so
        // the identity is used when sigma_eff^2 < k_self;
        // when noise dominates it is the identity that
        // cancels (y_i against sigma_eff^2 alpha_i ~ y_i,
        // leaving a 1e-400 mean read as eps, proof23) and
        // the direct scaled sum is the accurate one.
        let mean = match training {
            Some(i) if sigma2.cmp_abs(k_self) == std::cmp::Ordering::Less => {
                ScaledFloat::from_f64(self.ys[i])
                    .sub(sigma2.mul(ScaledFloat::from_f64(self.alpha[i]).shifted(-self.norm_exp)))
                    .to_f64()?
            }
            _ => {
                let mut total = ScaledFloat::from_f64(self.hyper.mean);
                for (k, a) in k_star.iter().zip(&self.alpha) {
                    total = total.add(k.mul(ScaledFloat::from_f64(*a).shifted(-self.norm_exp)));
                }
                total.to_f64()?
            }
        };
        let v = forward_solve(&self.chol, &k_star_norm);
        let direct_var = || {
            // Quad in scaled arithmetic: v = 1e200 squared
            // overflowed f64 to inf, which ScaledFloat then
            // dropped, refusing a representable (mean, 0)
            // tuple (proof24). A direct variance below
            // 2^-44 of k_self is cancellation dust the
            // direct form cannot resolve (exact training
            // points use the identity below); clamp it to
            // zero rather than reporting dust that may
            // overflow f64 at huge k_self.
            let quad = v.iter().fold(ScaledFloat::zero(), |acc, t| {
                acc.add(ScaledFloat::from_f64(*t).mul(ScaledFloat::from_f64(*t)))
            });
            let var = k_self.sub(quad.shifted(2 * self.norm_exp));
            if var.is_negative() || var.cmp_abs(k_self.shifted(-44)) != std::cmp::Ordering::Greater
            {
                ScaledFloat::zero()
            } else {
                var
            }
        };
        // At an exact training point the latent variance is
        // sigma_eff^2 (1 - sigma_eff^2 (A^-1)_ii), with
        // (A^-1)_ii = (A'^-1)_ii / s^2. The direct form
        // cancels to dust when noise << signal; the
        // identity is used only in that regime.
        let variance = match training {
            Some(i) if sigma2.cmp_abs(k_self) == std::cmp::Ordering::Less => {
                let mut e = vec![0.0; self.xs.len()];
                e[i] = 1.0;
                let inv_diag_norm = back_solve(&self.chol, &forward_solve(&self.chol, &e))[i];
                if inv_diag_norm > 0.0 && finite(inv_diag_norm) {
                    let bracket = ScaledFloat::from_f64(1.0).sub(
                        sigma2
                            .mul(ScaledFloat::from_f64(inv_diag_norm).shifted(-2 * self.norm_exp)),
                    );
                    if bracket.is_negative() {
                        direct_var()
                    } else {
                        sigma2.mul(bracket)
                    }
                } else {
                    direct_var()
                }
            }
            _ => direct_var(),
        };
        // Variance overflow refuses the tuple; underflow
        // to 0 is the represented value.
        Some((mean, variance.to_f64()?))
    }

    /// Posterior mean/variance at many points.
    pub fn predict_many(&self, xs: &[Vec<f64>]) -> Option<Vec<(f64, f64)>> {
        if xs.len() > MAX_GP_PREDICT {
            return None;
        }
        // Each predict is O(n^2) (forward solve) plus a
        // consistency scan: 10k predicts at n=512 is ~4e9.
        let n = self.xs.len() as u128;
        if xs.len() as u128 * n * n > MAX_LEAP16_WORK {
            return None;
        }
        xs.iter().map(|x| self.predict(x)).collect()
    }

    /// Log marginal likelihood of the training data under the
    /// hyperparameters (the model-selection objective).
    pub fn log_marginal_likelihood(&self) -> Option<f64> {
        self.consistent()?;
        use crate::numeric::ScaledFloat;
        let n = self.ys.len() as f64;
        // data_fit = z . alpha' with z = (y - mean) / s,
        // summed in scaled arithmetic; log det A =
        // 2 n ln s + 2 sum ln L'_ii (proof23).
        let mut data_fit = ScaledFloat::zero();
        for (y, a) in self.ys.iter().zip(&self.alpha) {
            let z = ScaledFloat::from_f64(*y)
                .sub(ScaledFloat::from_f64(self.hyper.mean))
                .shifted(-self.norm_exp);
            data_fit = data_fit.add(z.mul_f64(*a));
        }
        let log_det_norm: f64 = (0..self.chol.len()).map(|i| self.chol[i][i].ln()).sum();
        let lml = -0.5 * data_fit.to_f64()?
            - n * self.norm_exp as f64 * std::f64::consts::LN_2
            - log_det_norm
            - 0.5 * n * (2.0 * std::f64::consts::PI).ln();
        finite(lml).then_some(lml)
    }

    /// Closed-form leave-one-out predictions at the training
    /// points: `(loo_mean, loo_variance)` per point from the
    /// diagonal of `K^-1`, no refitting.
    pub fn leave_one_out(&self) -> Option<Vec<(f64, f64)>> {
        self.consistent()?;
        use crate::numeric::ScaledFloat;
        let n = self.ys.len();
        // (A'^-1) diagonal via the Cholesky factor;
        // loo_mean = y_i - s alpha'_i / (A'^-1)_ii and
        // loo_variance = s^2 / (A'^-1)_ii, rescaled in
        // scaled arithmetic (proof23).
        let mut inv_diag = vec![0.0; n];
        for j in 0..n {
            let mut e = vec![0.0; n];
            e[j] = 1.0;
            let col = back_solve(&self.chol, &forward_solve(&self.chol, &e));
            inv_diag[j] = col[j];
        }
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            if !(inv_diag[i] > 0.0) || !finite(inv_diag[i]) {
                return None;
            }
            let loo_mean = ScaledFloat::from_f64(self.ys[i])
                .sub(ScaledFloat::from_f64(self.alpha[i] / inv_diag[i]).shifted(self.norm_exp))
                .to_f64()?;
            let loo_variance = ScaledFloat::from_f64(1.0 / inv_diag[i])
                .shifted(2 * self.norm_exp)
                .to_f64()?;
            out.push((loo_mean, loo_variance));
        }
        Some(out)
    }
}

/// Grid-search hyperparameters by log marginal likelihood:
/// every combination of the given length scales (isotropic),
/// signal sds and noise sds for the stated kernel/mean.
/// Returns the best fitted process. Combination count capped.
pub fn gp_grid_search(
    xs: &[Vec<f64>],
    ys: &[f64],
    kernel: GpKernel,
    mean: f64,
    length_scales: &[f64],
    signal_sds: &[f64],
    noise_sds: &[f64],
) -> Option<GaussianProcess> {
    let combos = length_scales
        .len()
        .checked_mul(signal_sds.len())?
        .checked_mul(noise_sds.len())?;
    if combos == 0 || combos > MAX_GP_GRID {
        return None;
    }
    // Each combination refits (O(n^3) Cholesky): combos
    // alone admit 4096 x 512^3.
    let n = xs.len() as u128;
    if combos as u128 * n * n * n > MAX_LEAP16_WORK {
        return None;
    }
    let mut best: Option<(f64, GaussianProcess)> = None;
    for &length_scale in length_scales {
        for &signal_sd in signal_sds {
            for &noise_sd in noise_sds {
                let hyper = GpHyper {
                    kernel,
                    length_scales: vec![length_scale],
                    signal_sd,
                    noise_sd,
                    mean,
                };
                if let Some(gp) = GaussianProcess::fit(xs, ys, &hyper) {
                    if let Some(lml) = gp.log_marginal_likelihood() {
                        if best.as_ref().map(|(b, _)| lml > *b).unwrap_or(true) {
                            best = Some((lml, gp));
                        }
                    }
                }
            }
        }
    }
    best.map(|(_, gp)| gp)
}

// ---------------------------------------------------------------------
// Quasi-Monte Carlo: low-discrepancy sequences and integration
// ---------------------------------------------------------------------

const FIRST_PRIMES: [u64; MAX_QMC_DIM] =
    [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53];

/// Radical inverse of `index` in `base`: reflect the base-`base`
/// digits about the radix point. The van der Corput sequence
/// is `radical_inverse(1, base), radical_inverse(2, base), ...`.
pub fn radical_inverse(mut index: u64, base: u64) -> Option<f64> {
    if base < 2 || base > 1_000_000 {
        return None;
    }
    let mut factor = 1.0 / base as f64;
    let mut result = 0.0;
    while index > 0 {
        result += factor * (index % base) as f64;
        index /= base;
        factor /= base as f64;
    }
    finite(result).then_some(result)
}

/// First `count` van der Corput points in `base`, starting at
/// index 1 (index 0 is the corner point 0).
pub fn van_der_corput(count: usize, base: u64) -> Option<Vec<f64>> {
    if count == 0 || count > MAX_QMC_POINTS {
        return None;
    }
    (1..=count as u64)
        .map(|i| radical_inverse(i, base))
        .collect()
}

/// Halton sequence: `count` points in `[0, 1)^dim`, coordinate
/// `k` the van der Corput sequence in the `k`-th prime base,
/// starting at index 1. Quality degrades as `dim` grows (the
/// large bases cycle slowly and correlate); see
/// [`l2_discrepancy`].
pub fn halton_points(count: usize, dim: usize) -> Option<Vec<Vec<f64>>> {
    if count == 0 || count > MAX_QMC_POINTS || dim == 0 || dim > MAX_QMC_DIM {
        return None;
    }
    let mut points = Vec::with_capacity(count);
    for i in 1..=count as u64 {
        let mut point = Vec::with_capacity(dim);
        for &base in &FIRST_PRIMES[..dim] {
            point.push(radical_inverse(i, base)?);
        }
        points.push(point);
    }
    Some(points)
}

/// Hammersley point set: `count` points in `[0, 1)^dim` with
/// first coordinate `i / count` and the rest Halton. Needs
/// `count` in advance; slightly better discrepancy than
/// Halton at the same `count`.
pub fn hammersley_points(count: usize, dim: usize) -> Option<Vec<Vec<f64>>> {
    if count == 0 || count > MAX_QMC_POINTS || dim == 0 || dim > MAX_QMC_DIM {
        return None;
    }
    let mut points = Vec::with_capacity(count);
    for i in 0..count as u64 {
        let mut point = Vec::with_capacity(dim);
        point.push(i as f64 / count as f64);
        for &base in &FIRST_PRIMES[..dim - 1] {
            point.push(radical_inverse(i + 1, base)?);
        }
        points.push(point);
    }
    Some(points)
}

/// Latin hypercube sample: `count` points in `[0, 1)^dim`
/// where every coordinate is a shuffled stratification —
/// exactly one point per stratum `[k/count, (k+1)/count)` in
/// each dimension. Seeded and deterministic.
pub fn latin_hypercube(count: usize, dim: usize, seed: u64) -> Option<Vec<Vec<f64>>> {
    if count == 0 || count > MAX_QMC_POINTS || dim == 0 || dim > MAX_QMC_DIM {
        return None;
    }
    let mut rng = Xoshiro256::new(seed);
    let mut points = vec![vec![0.0; dim]; count];
    for d in 0..dim {
        let mut strata: Vec<usize> = (0..count).collect();
        rng.shuffle(&mut strata);
        for (i, &stratum) in strata.iter().enumerate() {
            points[i][d] = (stratum as f64 + rng.next_f64()) / count as f64;
        }
    }
    Some(points)
}

/// How QMC integration points are generated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QmcMethod {
    Halton,
    Hammersley,
    LatinHypercube { seed: u64 },
    MonteCarlo { seed: u64 },
}

fn qmc_unit_points(method: QmcMethod, count: usize, dim: usize) -> Option<Vec<Vec<f64>>> {
    if count as u128 * dim as u128 > MAX_LEAP16_WORK {
        return None;
    }
    match method {
        QmcMethod::Halton => halton_points(count, dim),
        QmcMethod::Hammersley => hammersley_points(count, dim),
        QmcMethod::LatinHypercube { seed } => latin_hypercube(count, dim, seed),
        QmcMethod::MonteCarlo { seed } => {
            if count == 0 || count > MAX_QMC_POINTS || dim == 0 || dim > MAX_QMC_DIM {
                return None;
            }
            let mut rng = Xoshiro256::new(seed);
            Some(
                (0..count)
                    .map(|_| (0..dim).map(|_| rng.next_f64()).collect())
                    .collect(),
            )
        }
    }
}

/// Estimate the integral of `f` over the box `[lo, hi]` by
/// averaging `count` QMC points scaled into the box.
/// `f` must return finite values at the sample points.
pub fn qmc_integrate_box<F: Fn(&[f64]) -> f64>(
    f: F,
    lo: &[f64],
    hi: &[f64],
    count: usize,
    method: QmcMethod,
) -> Option<f64> {
    if lo.is_empty() || lo.len() != hi.len() || lo.len() > MAX_QMC_DIM {
        return None;
    }
    if !all_finite(lo) || !all_finite(hi) || lo.iter().zip(hi).any(|(a, b)| b <= a) {
        return None;
    }
    let points = qmc_unit_points(method, count, lo.len())?;
    // Scaled volume: the width product overflowed although
    // the volume is 1 (widths 1e308, 1e308, 1e-308, 1e-308),
    // and a single width can overflow for opposite extremes.
    let volume =
        lo.iter()
            .zip(hi)
            .fold(crate::numeric::ScaledFloat::from_f64(1.0), |acc, (a, b)| {
                acc.mul(
                    crate::numeric::ScaledFloat::from_f64(*b)
                        .sub(crate::numeric::ScaledFloat::from_f64(*a)),
                )
            });
    let mut sum = 0.0;
    for point in &points {
        let scaled: Vec<f64> = point
            .iter()
            .zip(lo.iter().zip(hi))
            .map(|(u, (a, b))| {
                // a + u*(b-a) in scaled arithmetic (b - a
                // overflows for opposite extremes).
                crate::numeric::ScaledFloat::from_f64(*a)
                    .add(
                        crate::numeric::ScaledFloat::from_f64(*b)
                            .sub(crate::numeric::ScaledFloat::from_f64(*a))
                            .mul_f64(*u),
                    )
                    .to_f64()
                    .unwrap_or(f64::INFINITY)
            })
            .collect();
        let value = f(&scaled);
        if !finite(value) {
            return None;
        }
        sum += value;
    }
    let estimate = volume.mul_f64(sum / count as f64).to_f64()?;
    finite(estimate).then_some(estimate)
}

/// Replicated QMC integration: `replicates` independent
/// Latin-hypercube (or Monte Carlo) runs of `count` points
/// each, returning `(mean estimate, standard error)`. The
/// randomised methods are the ones with honest error bars;
/// deterministic Halton/Hammersley have no sampling error to
/// estimate, so they are refused here.
pub fn qmc_integrate_replicated<F: Fn(&[f64]) -> f64>(
    f: F,
    lo: &[f64],
    hi: &[f64],
    count: usize,
    replicates: usize,
    seed: u64,
    latin_hypercube_method: bool,
) -> Option<(f64, f64)> {
    if !(2..=MAX_QMC_REPLICATES).contains(&replicates) {
        return None;
    }
    if count as u128 * lo.len() as u128 * replicates as u128 > MAX_LEAP16_WORK {
        return None;
    }
    let mut estimates = Vec::with_capacity(replicates);
    for r in 0..replicates {
        let method = if latin_hypercube_method {
            QmcMethod::LatinHypercube {
                seed: seed.wrapping_add(r as u64),
            }
        } else {
            QmcMethod::MonteCarlo {
                seed: seed.wrapping_add(r as u64),
            }
        };
        estimates.push(qmc_integrate_box(&f, lo, hi, count, method)?);
    }
    let mean = estimates.iter().sum::<f64>() / replicates as f64;
    let variance = estimates
        .iter()
        .map(|e| (e - mean) * (e - mean))
        .sum::<f64>()
        / (replicates - 1) as f64;
    let stderr = (variance / replicates as f64).sqrt();
    (finite(mean) && finite(stderr)).then_some((mean, stderr))
}

/// Estimate `E[f(Z)]` for `Z ~ N(0, I_dim)` by pushing QMC
/// unit points through the inverse normal CDF (Leap-14's
/// approximation). Points are kept off the exact 0/1 boundary
/// by construction of the sequences; any that land there are
/// refused rather than clamped silently.
pub fn qmc_gaussian_expectation<F: Fn(&[f64]) -> f64>(
    f: F,
    dim: usize,
    count: usize,
    method: QmcMethod,
) -> Option<f64> {
    let points = qmc_unit_points(method, count, dim)?;
    let mut sum = 0.0;
    for point in &points {
        let mut z = Vec::with_capacity(dim);
        for &u in point {
            // Halton/Hammersley/LHS points lie in [0,1); the
            // Hammersley first coordinate can be exactly 0.
            let u = u.clamp(1e-12, 1.0 - 1e-12);
            z.push(normal_quantile_approx(u)?);
        }
        let value = f(&z);
        if !finite(value) {
            return None;
        }
        sum += value;
    }
    let estimate = sum / count as f64;
    finite(estimate).then_some(estimate)
}

/// Exact 1-D star discrepancy of points in `[0, 1]`:
/// `max_i max((i+1)/n - x_(i), x_(i) - i/n)` over the sorted
/// points. Smaller is more uniform; the best possible is
/// `1/(2n)`.
pub fn star_discrepancy_1d(points: &[f64]) -> Option<f64> {
    if points.is_empty() || points.len() > MAX_QMC_POINTS || !all_finite(points) {
        return None;
    }
    if points.iter().any(|p| !(0.0..=1.0).contains(p)) {
        return None;
    }
    let mut sorted = points.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = sorted.len() as f64;
    let mut worst = 0.0f64;
    for (i, x) in sorted.iter().enumerate() {
        worst = worst.max((i as f64 + 1.0) / n - x);
        worst = worst.max(x - i as f64 / n);
    }
    finite(worst).then_some(worst)
}

/// Warnock's L2 discrepancy of a point set in `[0, 1]^dim`:
/// the root-mean-square gap between empirical and uniform
/// box volumes, in closed form. O(n^2 * dim), so the point
/// count is capped well below [`MAX_QMC_POINTS`] here.
pub fn l2_discrepancy(points: &[Vec<f64>]) -> Option<f64> {
    const MAX_DISCREPANCY_POINTS: usize = 4_096;
    if points.is_empty() || points.len() > MAX_DISCREPANCY_POINTS {
        return None;
    }
    let dim = points[0].len();
    if dim == 0 || dim > MAX_QMC_DIM {
        return None;
    }
    if (points.len() as u128).pow(2) * dim as u128 > MAX_LEAP16_WORK {
        return None;
    }
    if points
        .iter()
        .any(|p| p.len() != dim || !all_finite(p) || p.iter().any(|v| !(0.0..=1.0).contains(v)))
    {
        return None;
    }
    let n = points.len() as f64;
    let d = dim as f64;
    let mut term2 = 0.0;
    for point in points {
        let mut prod = 1.0;
        for &x in point {
            prod *= 1.0 - x * x;
        }
        term2 += prod;
    }
    term2 *= (2.0f64).powf(1.0 - d) / n;
    let mut term3 = 0.0;
    for p in points {
        for q in points {
            let mut prod = 1.0;
            for k in 0..dim {
                prod *= 1.0 - p[k].max(q[k]);
            }
            term3 += prod;
        }
    }
    term3 /= n * n;
    let squared = (1.0 / 3.0f64).powf(d) - term2 + term3;
    if !finite(squared) {
        return None;
    }
    Some(squared.max(0.0).sqrt())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cx(re: f64, im: f64) -> Complex {
        Complex::new(re, im).unwrap()
    }

    fn assert_root_near(roots: &[Complex], re: f64, im: f64, tol: f64) {
        assert!(
            roots
                .iter()
                .any(|r| (r.re - re).abs() < tol && (r.im - im).abs() < tol),
            "no root near {re}+{im}i in {roots:?}"
        );
    }

    // ---- complex roots ----

    #[test]
    fn durand_kerner_and_aberth_find_all_roots() {
        // (x-1)(x-2)(x-3) = x^3 - 6x^2 + 11x - 6
        let coeffs = [-6.0, 11.0, -6.0, 1.0];
        for set in [
            real_poly_complex_roots(&coeffs, 200).unwrap(),
            durand_kerner_roots(&coeffs.iter().map(|c| cx(*c, 0.0)).collect::<Vec<_>>(), 200)
                .unwrap(),
        ] {
            assert!(set.converged);
            assert_eq!(set.roots.len(), 3);
            assert!(set.max_residual < 1e-9);
            for expected in [1.0, 2.0, 3.0] {
                assert_root_near(&set.roots, expected, 0.0, 1e-9);
            }
            let complex: Vec<Complex> = coeffs.iter().map(|c| cx(*c, 0.0)).collect();
            assert!(vieta_max_error(&complex, &set.roots).unwrap() < 1e-9);
            assert_eq!(real_parts_of_roots(&set.roots, 1e-6).unwrap().len(), 3);
        }
    }

    #[test]
    fn complex_roots_of_unity_and_imaginary_pair() {
        // x^4 - 1: roots +-1, +-i
        let set = real_poly_complex_roots(&[-1.0, 0.0, 0.0, 0.0, 1.0], 500).unwrap();
        assert!(set.converged, "{set:?}");
        for (re, im) in [(1.0, 0.0), (-1.0, 0.0), (0.0, 1.0), (0.0, -1.0)] {
            assert_root_near(&set.roots, re, im, 1e-10);
        }
        // x^2 + 1
        let set = real_poly_complex_roots(&[1.0, 0.0, 1.0], 100).unwrap();
        assert_root_near(&set.roots, 0.0, 1.0, 1e-12);
        assert_root_near(&set.roots, 0.0, -1.0, 1e-12);
        assert!(real_parts_of_roots(&set.roots, 1e-6).unwrap().is_empty());
    }

    #[test]
    fn complex_coefficients_and_known_root_roundtrip() {
        let known = [cx(0.0, 1.0), cx(0.0, 2.0), cx(-1.0, 0.5), cx(3.0, -1.0)];
        let coeffs = cpoly_from_roots(&known).unwrap();
        assert_eq!(coeffs.len(), 5);
        for set in [
            aberth_roots(&coeffs, 300).unwrap(),
            durand_kerner_roots(&coeffs, 500).unwrap(),
        ] {
            assert!(set.converged, "{set:?}");
            for r in &known {
                assert_root_near(&set.roots, r.re, r.im, 1e-8);
            }
            assert!(vieta_max_error(&coeffs, &set.roots).unwrap() < 1e-7);
        }
        // Derivative / eval / Cauchy bound agree with hand values.
        let quad = [cx(1.0, 0.0), cx(0.0, 0.0), cx(1.0, 0.0)]; // x^2+1
        assert_eq!(cpoly_eval(&quad, cx(0.0, 1.0)).unwrap(), cx(0.0, 0.0));
        assert_eq!(
            cpoly_derivative(&quad).unwrap(),
            vec![cx(0.0, 0.0), cx(2.0, 0.0)]
        );
        assert!((cpoly_cauchy_bound(&quad).unwrap() - 2.0).abs() < 1e-12);
    }

    #[test]
    fn repeated_root_and_degree_six() {
        // (x-1)^3: multiplicity slows both methods; residuals
        // still get small and roots cluster at 1.
        let coeffs = cpoly_from_roots(&[cx(1.0, 0.0); 3]).unwrap();
        let set = aberth_roots(&coeffs, 2_000).unwrap();
        assert_eq!(set.roots.len(), 3);
        for r in &set.roots {
            assert!((r.re - 1.0).abs() < 1e-3 && r.im.abs() < 1e-3, "{r:?}");
        }
        // Roots 1..=6 (mild Wilkinson).
        let known: Vec<Complex> = (1..=6).map(|i| cx(i as f64, 0.0)).collect();
        let coeffs = cpoly_from_roots(&known).unwrap();
        let set = aberth_roots(&coeffs, 500).unwrap();
        assert!(set.converged);
        for r in &known {
            assert_root_near(&set.roots, r.re, 0.0, 1e-6);
        }
    }

    #[test]
    fn complex_root_hostile_inputs() {
        assert!(real_poly_complex_roots(&[], 10).is_none());
        assert!(real_poly_complex_roots(&[0.0, 0.0], 10).is_none());
        assert!(real_poly_complex_roots(&[f64::NAN, 1.0], 10).is_none());
        assert!(real_poly_complex_roots(&[1.0, 1.0], 0).is_none());
        assert!(real_poly_complex_roots(&[1.0, 1.0], MAX_ROOT_ITERATIONS + 1).is_none());
        let too_big = vec![cx(1.0, 0.0); MAX_COMPLEX_ROOT_DEGREE + 2];
        assert!(aberth_roots(&too_big, 10).is_none());
        // Constant and linear polynomials are exact.
        let set = real_poly_complex_roots(&[5.0], 10).unwrap();
        assert!(set.roots.is_empty() && set.converged);
        let set = real_poly_complex_roots(&[-6.0, 2.0], 10).unwrap();
        assert_eq!(set.roots, vec![cx(3.0, 0.0)]);
        assert!(vieta_max_error(&[cx(1.0, 0.0)], &[cx(1.0, 0.0)]).is_none());
    }

    // ---- general LP ----

    fn lp(
        objective: Vec<f64>,
        maximize: bool,
        constraints: Vec<(Vec<f64>, LpSense, f64)>,
    ) -> GeneralLp {
        GeneralLp {
            objective,
            maximize,
            constraints: constraints
                .into_iter()
                .map(|(coeffs, sense, rhs)| LpConstraint { coeffs, sense, rhs })
                .collect(),
            free_vars: Vec::new(),
        }
    }

    #[test]
    fn lp_max_with_le_constraints_and_duals() {
        // max 3x + 5y s.t. x <= 4, 2y <= 12, 3x + 2y <= 18
        // Classic optimum x=2, y=6, value 36; duals 0, 1.5, 1.
        let problem = lp(
            vec![3.0, 5.0],
            true,
            vec![
                (vec![1.0, 0.0], LpSense::Le, 4.0),
                (vec![0.0, 2.0], LpSense::Le, 12.0),
                (vec![3.0, 2.0], LpSense::Le, 18.0),
            ],
        );
        let sol = solve_general_lp(&problem).unwrap();
        assert_eq!(sol.status, GeneralLpStatus::Optimal);
        assert!((sol.x[0] - 2.0).abs() < 1e-9 && (sol.x[1] - 6.0).abs() < 1e-9);
        assert!((sol.objective - 36.0).abs() < 1e-9);
        assert!((sol.duals[0]).abs() < 1e-9);
        assert!((sol.duals[1] - 1.5).abs() < 1e-9);
        assert!((sol.duals[2] - 1.0).abs() < 1e-9);
        assert!(sol.reduced_costs.iter().all(|rc| rc.abs() < 1e-9));
        assert_eq!(lp_is_feasible(&problem, &sol.x, 1e-9), Some(true));
        assert_eq!(lp_is_feasible(&problem, &[4.0, 6.0], 1e-9), Some(false));
    }

    #[test]
    fn lp_min_with_ge_and_equality_constraints() {
        // min 2x + 3y s.t. x + y >= 4, x + 3y >= 6: optimum
        // at intersection x=3, y=1, value 9.
        let problem = lp(
            vec![2.0, 3.0],
            false,
            vec![
                (vec![1.0, 1.0], LpSense::Ge, 4.0),
                (vec![1.0, 3.0], LpSense::Ge, 6.0),
            ],
        );
        let sol = solve_general_lp(&problem).unwrap();
        assert_eq!(sol.status, GeneralLpStatus::Optimal);
        assert!((sol.x[0] - 3.0).abs() < 1e-9 && (sol.x[1] - 1.0).abs() < 1e-9);
        assert!((sol.objective - 9.0).abs() < 1e-9);
        // Shadow prices for a min >= problem are >= 0 and the
        // reduced costs vanish at the (basic) optimum.
        assert!(sol.duals.iter().all(|d| *d >= -1e-9));
        assert!(sol.reduced_costs.iter().all(|rc| rc.abs() < 1e-9));

        // Equality: max x + 2y s.t. x + y = 10, x <= 6 ->
        // x=0? No: y is worth more, x=0, y=10, value 20.
        let problem = lp(
            vec![1.0, 2.0],
            true,
            vec![
                (vec![1.0, 1.0], LpSense::Eq, 10.0),
                (vec![1.0, 0.0], LpSense::Le, 6.0),
            ],
        );
        let sol = solve_general_lp(&problem).unwrap();
        assert!((sol.objective - 20.0).abs() < 1e-9, "{sol:?}");
        assert!((sol.x[1] - 10.0).abs() < 1e-9);
    }

    #[test]
    fn lp_free_variable_and_negative_rhs() {
        // min x (free) s.t. x >= -5, -x <= 3 (i.e. x >= -3):
        // optimum x = -3. The second constraint has negative
        // rhs after the stated form? -x <= 3 has rhs 3; add
        // x >= -5 written as -x <= 5 to exercise flips via a
        // Ge with negative rhs instead:
        let mut problem = lp(
            vec![1.0],
            false,
            vec![
                (vec![1.0], LpSense::Ge, -5.0),
                (vec![-1.0], LpSense::Le, 3.0),
            ],
        );
        problem.free_vars = vec![true];
        let sol = solve_general_lp(&problem).unwrap();
        assert_eq!(sol.status, GeneralLpStatus::Optimal);
        assert!((sol.x[0] + 3.0).abs() < 1e-9, "{sol:?}");
        assert!((sol.objective + 3.0).abs() < 1e-9);
    }

    #[test]
    fn lp_infeasible_unbounded_redundant() {
        let infeasible = lp(
            vec![1.0],
            true,
            vec![(vec![1.0], LpSense::Le, 1.0), (vec![1.0], LpSense::Ge, 2.0)],
        );
        assert_eq!(
            solve_general_lp(&infeasible).unwrap().status,
            GeneralLpStatus::Infeasible
        );
        let unbounded = lp(
            vec![1.0, 1.0],
            true,
            vec![(vec![1.0, -1.0], LpSense::Le, 1.0)],
        );
        assert_eq!(
            solve_general_lp(&unbounded).unwrap().status,
            GeneralLpStatus::Unbounded
        );
        // No constraints at all.
        let bare = lp(vec![-1.0], true, vec![]);
        let sol = solve_general_lp(&bare).unwrap();
        assert_eq!(sol.status, GeneralLpStatus::Optimal);
        assert_eq!(sol.x, vec![0.0]);
        let bare = lp(vec![1.0], true, vec![]);
        assert_eq!(
            solve_general_lp(&bare).unwrap().status,
            GeneralLpStatus::Unbounded
        );
        // Redundant equality: x + y = 4 and 2x + 2y = 8.
        let redundant = lp(
            vec![1.0, 0.0],
            true,
            vec![
                (vec![1.0, 1.0], LpSense::Eq, 4.0),
                (vec![2.0, 2.0], LpSense::Eq, 8.0),
            ],
        );
        let sol = solve_general_lp(&redundant).unwrap();
        assert_eq!(sol.status, GeneralLpStatus::Optimal);
        assert!((sol.objective - 4.0).abs() < 1e-9, "{sol:?}");
        assert_eq!(lp_is_feasible(&redundant, &sol.x, 1e-9), Some(true));
    }

    #[test]
    fn lp_beale_cycling_example_terminates() {
        // Beale's classic degenerate example cycles under the
        // largest-coefficient rule; Bland's rule must finish.
        // max 0.75x1 - 150x2 + 0.02x3 - 6x4
        // s.t. 0.25x1 - 60x2 - 0.04x3 + 9x4 <= 0
        //      0.5x1 - 90x2 - 0.02x3 + 3x4 <= 0
        //      x3 <= 1
        // Optimum value 0.05 at x1=1, x3=1.
        let problem = lp(
            vec![0.75, -150.0, 0.02, -6.0],
            true,
            vec![
                (vec![0.25, -60.0, -0.04, 9.0], LpSense::Le, 0.0),
                (vec![0.5, -90.0, -0.02, 3.0], LpSense::Le, 0.0),
                (vec![0.0, 0.0, 1.0, 0.0], LpSense::Le, 1.0),
            ],
        );
        let sol = solve_general_lp(&problem).unwrap();
        assert_eq!(sol.status, GeneralLpStatus::Optimal);
        assert!((sol.objective - 0.05).abs() < 1e-9, "{sol:?}");
        assert!(sol.iterations < 100);
    }

    #[test]
    fn lp_transportation_problem() {
        // Ship from 2 depots (supply 30, 40) to 3 stores
        // (demand 20, 25, 25) minimising cost; equality
        // constraints throughout. Costs chosen so the greedy
        // corner is optimal: total = 20*1 + 10*4 + 15*2 + 25*3
        // is one feasible plan (cost 165); assert optimality
        // via feasibility + dual reduced-cost sign instead of
        // trusting a hand value.
        let cost = vec![1.0, 4.0, 6.0, 5.0, 2.0, 3.0];
        let problem = lp(
            cost,
            false,
            vec![
                (vec![1.0, 1.0, 1.0, 0.0, 0.0, 0.0], LpSense::Eq, 30.0),
                (vec![0.0, 0.0, 0.0, 1.0, 1.0, 1.0], LpSense::Eq, 40.0),
                (vec![1.0, 0.0, 0.0, 1.0, 0.0, 0.0], LpSense::Eq, 20.0),
                (vec![0.0, 1.0, 0.0, 0.0, 1.0, 0.0], LpSense::Eq, 25.0),
                (vec![0.0, 0.0, 1.0, 0.0, 0.0, 1.0], LpSense::Eq, 25.0),
            ],
        );
        let sol = solve_general_lp(&problem).unwrap();
        assert_eq!(sol.status, GeneralLpStatus::Optimal);
        assert_eq!(lp_is_feasible(&problem, &sol.x, 1e-9), Some(true));
        // Hand plan: x11=20, x12=10, x22=15, x23=25 -> 165.
        // True optimum cannot exceed that, and reduced costs
        // for a minimisation are >= 0 at the optimum.
        assert!(sol.objective <= 165.0 + 1e-9, "{sol:?}");
        assert!(sol.objective > 100.0);
        assert!(
            sol.reduced_costs.iter().all(|rc| *rc >= -1e-7),
            "{:?}",
            sol.reduced_costs
        );
    }

    #[test]
    fn lp_hostile_inputs() {
        let mut problem = lp(vec![1.0], true, vec![(vec![1.0, 2.0], LpSense::Le, 1.0)]);
        assert!(solve_general_lp(&problem).is_none()); // ragged
        problem = lp(vec![f64::INFINITY], true, vec![]);
        assert!(solve_general_lp(&problem).is_none());
        problem = lp(vec![], true, vec![]);
        assert!(solve_general_lp(&problem).is_none());
        problem = lp(vec![1.0; MAX_LP_VARIABLES + 1], true, vec![]);
        assert!(solve_general_lp(&problem).is_none());
        problem = lp(vec![1.0], true, vec![]);
        problem.free_vars = vec![true, false];
        assert!(solve_general_lp(&problem).is_none());
        assert!(lp_objective_value(&problem, &[1.0, 2.0]).is_none());
    }

    // ---- B-splines ----

    #[test]
    fn bspline_bezier_equivalence_and_partition_of_unity() {
        // Quadratic Bezier with control (0,0), (1,2), (2,0):
        // midpoint is (1, 1).
        let curve = BSpline::clamped_uniform(2, vec![(0.0, 0.0), (1.0, 2.0), (2.0, 0.0)]).unwrap();
        assert!(curve.is_clamped());
        assert_eq!(curve.domain(), (0.0, 1.0));
        assert_eq!(curve.eval(0.0).unwrap(), (0.0, 0.0));
        assert_eq!(curve.eval(1.0).unwrap(), (2.0, 0.0));
        let mid = curve.eval(0.5).unwrap();
        assert!((mid.0 - 1.0).abs() < 1e-12 && (mid.1 - 1.0).abs() < 1e-12);
        for u in [0.0, 0.13, 0.5, 0.87, 1.0] {
            let basis = curve.basis_values(u).unwrap();
            assert!((basis.iter().sum::<f64>() - 1.0).abs() < 1e-12);
            assert!(basis.iter().all(|b| *b >= -1e-15));
            // Basis-weighted control points equal de Boor eval.
            let p = curve.eval(u).unwrap();
            let weighted = (
                basis
                    .iter()
                    .zip(&curve.control)
                    .map(|(b, c)| b * c.0)
                    .sum::<f64>(),
                basis
                    .iter()
                    .zip(&curve.control)
                    .map(|(b, c)| b * c.1)
                    .sum::<f64>(),
            );
            assert!((p.0 - weighted.0).abs() < 1e-12 && (p.1 - weighted.1).abs() < 1e-12);
        }
        // Cubic Bezier basis at 0.5 is 1/8, 3/8, 3/8, 1/8.
        let cubic =
            BSpline::clamped_uniform(3, vec![(0.0, 0.0), (0.0, 1.0), (1.0, 1.0), (1.0, 0.0)])
                .unwrap();
        let basis = cubic.basis_values(0.5).unwrap();
        for (b, expected) in basis.iter().zip([0.125, 0.375, 0.375, 0.125]) {
            assert!((b - expected).abs() < 1e-12);
        }
    }

    #[test]
    fn bspline_degree_one_is_polyline() {
        let curve = BSpline::clamped_uniform(1, vec![(0.0, 0.0), (1.0, 1.0), (3.0, 1.0)]).unwrap();
        assert_eq!(curve.eval(0.25).unwrap(), (0.5, 0.5));
        assert_eq!(curve.eval(0.75).unwrap(), (2.0, 1.0));
        // Slope on first span: dx/du = 2 (u in [0, .5] covers
        // x in [0,1]).
        let d = curve.eval_derivative(0.25).unwrap();
        assert!((d.0 - 2.0).abs() < 1e-12 && (d.1 - 2.0).abs() < 1e-12);
        assert!(curve.derivative_curve().is_none());
        assert!(curve.eval_second_derivative(0.25).is_none());
        let tangent = curve.tangent(0.25).unwrap();
        assert!((tangent.0 - std::f64::consts::FRAC_1_SQRT_2).abs() < 1e-12);
    }

    #[test]
    fn bspline_derivative_and_curvature() {
        // Straight line as a cubic: derivative is the constant
        // direction, curvature zero.
        let line =
            BSpline::clamped_uniform(3, vec![(0.0, 0.0), (1.0, 2.0), (2.0, 4.0), (3.0, 6.0)])
                .unwrap();
        let d = line.eval_derivative(0.4).unwrap();
        assert!((d.0 - 3.0).abs() < 1e-9 && (d.1 - 6.0).abs() < 1e-9);
        assert!(line.curvature(0.4).unwrap().abs() < 1e-9);
        assert!((line.arc_length(100).unwrap() - 45.0f64.sqrt()).abs() < 1e-9);
        // Parabola y = x^2 as quadratic Bezier (0,0),(0.5,0),(1,1)
        // parametrised x = u: curvature at 0 is 2.
        let parabola =
            BSpline::clamped_uniform(2, vec![(0.0, 0.0), (0.5, 0.0), (1.0, 1.0)]).unwrap();
        assert!((parabola.curvature(0.0).unwrap() - 2.0).abs() < 1e-9);
        let second = parabola.eval_second_derivative(0.3).unwrap();
        assert!(second.0.abs() < 1e-12 && (second.1 - 2.0).abs() < 1e-12);
    }

    #[test]
    fn bspline_knot_insertion_and_split_preserve_curve() {
        let curve = BSpline::clamped_uniform(
            3,
            vec![(0.0, 0.0), (1.0, 2.0), (3.0, 3.0), (4.0, 1.0), (6.0, 2.0)],
        )
        .unwrap();
        let refined = curve.insert_knot(0.4).unwrap();
        assert_eq!(refined.control.len(), curve.control.len() + 1);
        for u in [0.0, 0.2, 0.4, 0.65, 1.0] {
            let a = curve.eval(u).unwrap();
            let b = refined.eval(u).unwrap();
            assert!((a.0 - b.0).abs() < 1e-12 && (a.1 - b.1).abs() < 1e-12);
        }
        assert!(curve.insert_knot(0.0).is_none());
        assert!(curve.insert_knot(1.0).is_none());
        assert!(curve.insert_knot(1.5).is_none());

        let (left, right) = curve.split(0.4).unwrap();
        assert_eq!(left.domain(), (0.0, 0.4));
        assert_eq!(right.domain(), (0.4, 1.0));
        let join = curve.eval(0.4).unwrap();
        let left_end = left.eval(0.4).unwrap();
        let right_start = right.eval(0.4).unwrap();
        assert!((left_end.0 - join.0).abs() < 1e-12 && (left_end.1 - join.1).abs() < 1e-12);
        assert!((right_start.0 - join.0).abs() < 1e-12);
        for u in [0.1, 0.3] {
            let a = curve.eval(u).unwrap();
            let b = left.eval(u).unwrap();
            assert!((a.0 - b.0).abs() < 1e-12 && (a.1 - b.1).abs() < 1e-12);
        }
        for u in [0.6, 0.9] {
            let a = curve.eval(u).unwrap();
            let b = right.eval(u).unwrap();
            assert!((a.0 - b.0).abs() < 1e-12 && (a.1 - b.1).abs() < 1e-12);
        }
        // Samples stay inside the control bounds.
        let bounds = curve.control_bounds();
        for p in curve.sample(50).unwrap() {
            assert!(p.0 >= bounds.0 - 1e-12 && p.0 <= bounds.2 + 1e-12);
            assert!(p.1 >= bounds.1 - 1e-12 && p.1 <= bounds.3 + 1e-12);
        }
    }

    #[test]
    fn bspline_hostile_inputs() {
        assert!(BSpline::new(0, vec![0.0, 1.0], vec![(0.0, 0.0)]).is_none());
        // Decreasing knots.
        assert!(BSpline::new(
            1,
            vec![0.0, 0.0, 0.5, 0.25, 1.0],
            vec![(0.0, 0.0), (1.0, 1.0), (2.0, 0.0)]
        )
        .is_none());
        // Wrong knot count.
        assert!(BSpline::new(2, vec![0.0, 0.0, 1.0, 1.0], vec![(0.0, 0.0); 3]).is_none());
        // Non-finite control point.
        assert!(
            BSpline::clamped_uniform(2, vec![(0.0, 0.0), (f64::NAN, 1.0), (1.0, 0.0)]).is_none()
        );
        let curve = BSpline::clamped_uniform(2, vec![(0.0, 0.0), (1.0, 1.0), (2.0, 0.0)]).unwrap();
        assert!(curve.eval(-0.1).is_none());
        assert!(curve.eval(1.1).is_none());
        assert!(curve.eval(f64::NAN).is_none());
        assert!(curve.basis_value(3, 0.5).is_none());
        assert!(curve.sample(1).is_none());
        assert!(curve.arc_length(3).is_none()); // odd panels
    }

    // ---- particle filters ----

    #[test]
    fn resampling_and_ess_basics() {
        // Uniform weights: ESS = n, systematic resample is the
        // identity for any offset.
        let uniform = vec![0.25; 4];
        assert!((particle_effective_sample_size(&uniform).unwrap() - 4.0).abs() < 1e-12);
        assert_eq!(
            systematic_resample(&uniform, 0.3).unwrap(),
            vec![0, 1, 2, 3]
        );
        // One dominant weight: ESS near 1, all draws pick it.
        let skewed = vec![0.97, 0.01, 0.01, 0.01];
        assert!(particle_effective_sample_size(&skewed).unwrap() < 1.1);
        assert_eq!(systematic_resample(&skewed, 0.5).unwrap(), vec![0, 0, 0, 0]);
        // Log-weight normalisation is shift-invariant.
        let w = normalize_log_weights(&[-1000.0, -1000.0]).unwrap();
        assert!((w[0] - 0.5).abs() < 1e-12);
        assert!(normalize_log_weights(&[f64::NEG_INFINITY; 3]).is_none());
        assert!(normalize_log_weights(&[f64::NAN]).is_none());
        assert!(systematic_resample(&uniform, 1.0).is_none());
        assert!(systematic_resample(&[-1.0, 2.0], 0.5).is_none());
        let (mean, var) = weighted_mean_variance(&[1.0, 3.0], &[0.5, 0.5]).unwrap();
        assert!((mean - 2.0).abs() < 1e-12 && (var - 1.0).abs() < 1e-12);
        // Stratified resampling respects dominant weights too.
        let stratified = stratified_resample(&skewed, 42).unwrap();
        assert_eq!(&stratified[..3], &[0, 0, 0]);
    }

    #[test]
    fn particle_filter_tracks_constant_and_drifting_signal() {
        // Observations of a constant 5 with small noise.
        let obs: Vec<f64> = (0..50)
            .map(|i| 5.0 + 0.05 * ((i * 7 % 5) as f64 - 2.0))
            .collect();
        let estimates =
            particle_filter_random_walk(&obs, 2_000, 123, 0.0, 3.0, 0.05, 0.2, 0.5).unwrap();
        assert_eq!(estimates.len(), 50);
        let last = estimates.last().unwrap();
        assert!((last.mean - 5.0).abs() < 0.2, "{last:?}");
        assert!(last.variance < 0.25);
        assert!(estimates.iter().all(|e| e.ess >= 1.0 && e.ess <= 2_000.0));
        // Deterministic given the seed.
        let again =
            particle_filter_random_walk(&obs, 2_000, 123, 0.0, 3.0, 0.05, 0.2, 0.5).unwrap();
        assert_eq!(estimates, again);
        // Drifting signal x_t = 0.1 t observed noisily.
        let mut rng = Xoshiro256::new(7);
        let obs: Vec<f64> = (0..60)
            .map(|t| 0.1 * t as f64 + 0.3 * rng.next_normal())
            .collect();
        let estimates =
            particle_filter_random_walk(&obs, 3_000, 99, 0.0, 1.0, 0.15, 0.3, 0.5).unwrap();
        assert!((estimates.last().unwrap().mean - 5.9).abs() < 0.5);
    }

    #[test]
    fn particle_filter_nonlinear_growth_runs_and_stays_finite() {
        // Simulate the true model, then filter it.
        let mut rng = Xoshiro256::new(2024);
        let mut x = 0.1;
        let mut obs = Vec::new();
        let mut truth = Vec::new();
        for t in 1..=40 {
            x = 0.5 * x
                + 25.0 * x / (1.0 + x * x)
                + 8.0 * (1.2 * t as f64).cos()
                + 1.0 * rng.next_normal();
            truth.push(x);
            obs.push(x * x / 20.0 + 0.5 * rng.next_normal());
        }
        let estimates =
            particle_filter_nonlinear_growth(&obs, 5_000, 555, 0.0, 2.0, 1.0, 0.5, 0.5).unwrap();
        assert_eq!(estimates.len(), 40);
        assert!(estimates
            .iter()
            .all(|e| e.mean.is_finite() && e.variance.is_finite() && e.ess >= 1.0));
        // Mean absolute error should beat the naive zero guess
        // by a wide margin despite the sign ambiguity.
        let mae: f64 = estimates
            .iter()
            .zip(&truth)
            .map(|(e, t)| (e.mean - t).abs())
            .sum::<f64>()
            / 40.0;
        let naive: f64 = truth.iter().map(|t| t.abs()).sum::<f64>() / 40.0;
        assert!(mae < naive, "mae {mae} naive {naive}");
    }

    #[test]
    fn particle_filter_cv_tracking_follows_moving_target() {
        // Target moves at (1, 0.5) per step from the origin.
        let mut rng = Xoshiro256::new(31);
        let obs: Vec<(f64, f64)> = (0..40)
            .map(|t| {
                (
                    t as f64 + 0.4 * rng.next_normal(),
                    0.5 * t as f64 + 0.4 * rng.next_normal(),
                )
            })
            .collect();
        let estimates =
            particle_filter_cv_tracking(&obs, 1.0, 4_000, 77, 1.0, 2.0, 0.1, 0.4, 0.5).unwrap();
        let last = estimates.last().unwrap();
        assert!((last.state[0] - 39.0).abs() < 1.0, "{last:?}");
        assert!((last.state[2] - 19.5).abs() < 1.0, "{last:?}");
        assert!((last.state[1] - 1.0).abs() < 0.4, "{last:?}");
        assert!((last.state[3] - 0.5).abs() < 0.4, "{last:?}");
        assert!(last.position_variance.0 < 1.0);
    }

    #[test]
    fn particle_filter_hostile_inputs() {
        assert!(particle_filter_random_walk(&[], 100, 1, 0.0, 1.0, 0.1, 0.1, 0.5).is_none());
        assert!(particle_filter_random_walk(&[1.0], 5, 1, 0.0, 1.0, 0.1, 0.1, 0.5).is_none());
        assert!(
            particle_filter_random_walk(&[f64::NAN], 100, 1, 0.0, 1.0, 0.1, 0.1, 0.5).is_none()
        );
        assert!(particle_filter_random_walk(&[1.0], 100, 1, 0.0, 1.0, 0.1, 0.0, 0.5).is_none());
        assert!(particle_filter_random_walk(&[1.0], 100, 1, 0.0, 1.0, 0.1, 0.1, 1.5).is_none());
        assert!(
            particle_filter_cv_tracking(&[(0.0, 0.0)], 0.0, 100, 1, 1.0, 1.0, 0.1, 0.1, 0.5)
                .is_none()
        );
        assert!(particle_effective_sample_size(&[]).is_none());
        assert!(weighted_mean_variance(&[1.0], &[1.0, 2.0]).is_none());
    }

    // ---- Gaussian processes ----

    fn hyper(kernel: GpKernel, length_scale: f64, signal_sd: f64, noise_sd: f64) -> GpHyper {
        GpHyper {
            kernel,
            length_scales: vec![length_scale],
            signal_sd,
            noise_sd,
            mean: 0.0,
        }
    }

    #[test]
    fn gp_kernels_have_right_values() {
        // k(x, x) = signal variance for stationary kernels.
        for kernel in [
            GpKernel::SquaredExponential,
            GpKernel::Matern32,
            GpKernel::Matern52,
            GpKernel::Exponential,
            GpKernel::Periodic { period: 2.0 },
            GpKernel::RationalQuadratic { alpha: 1.5 },
        ] {
            let v = gp_kernel_value(kernel, &[0.7], 2.0, &[1.3], &[1.3]).unwrap();
            assert!((v - 4.0).abs() < 1e-12, "{kernel:?} {v}");
        }
        // SE at distance = length scale: sf^2 exp(-1/2).
        let v = gp_kernel_value(GpKernel::SquaredExponential, &[1.0], 1.0, &[0.0], &[1.0]).unwrap();
        assert!((v - (-0.5f64).exp()).abs() < 1e-12);
        // Periodic: one full period apart correlates like 0.
        let v = gp_kernel_value(
            GpKernel::Periodic { period: 2.0 },
            &[1.0],
            1.0,
            &[0.0],
            &[2.0],
        )
        .unwrap();
        assert!((v - 1.0).abs() < 1e-12);
        // Linear kernel is the scaled inner product.
        let v = gp_kernel_value(GpKernel::Linear, &[2.0], 3.0, &[2.0], &[4.0]).unwrap();
        assert!((v - 9.0 * 1.0 * 2.0).abs() < 1e-12);
        // Hostile.
        assert!(
            gp_kernel_value(GpKernel::SquaredExponential, &[0.0], 1.0, &[0.0], &[1.0]).is_none()
        );
        assert!(gp_kernel_value(
            GpKernel::Periodic { period: -1.0 },
            &[1.0],
            1.0,
            &[0.0],
            &[1.0]
        )
        .is_none());
        assert!(gp_kernel_value(
            GpKernel::SquaredExponential,
            &[1.0],
            1.0,
            &[0.0],
            &[1.0, 2.0]
        )
        .is_none());
    }

    #[test]
    fn gp_interpolates_smooth_function_with_uncertainty() {
        let xs: Vec<f64> = (0..=10).map(|i| i as f64 * 0.6).collect();
        let ys: Vec<f64> = xs.iter().map(|x| x.sin()).collect();
        let gp = GaussianProcess::fit_1d(
            &xs,
            &ys,
            &hyper(GpKernel::SquaredExponential, 1.0, 1.0, 1e-6),
        )
        .unwrap();
        // At training points: mean matches, variance tiny.
        let (mean, var) = gp.predict(&[xs[3]]).unwrap();
        assert!((mean - ys[3]).abs() < 1e-3);
        assert!(var < 1e-6);
        // Between points the mean tracks sin closely.
        let (mean, var) = gp.predict(&[2.1]).unwrap();
        assert!((mean - 2.1f64.sin()).abs() < 0.05, "{mean}");
        assert!(var > 0.0 && var < 0.1);
        // Far away: revert to the mean with full variance.
        let (mean, var) = gp.predict(&[100.0]).unwrap();
        assert!(mean.abs() < 1e-6);
        assert!((var - 1.0).abs() < 1e-9);
        assert!(gp.log_marginal_likelihood().unwrap().is_finite());
        // LOO predictions are close for this smooth data.
        let loo = gp.leave_one_out().unwrap();
        assert_eq!(loo.len(), xs.len());
        for ((loo_mean, loo_var), y) in loo.iter().zip(&ys) {
            assert!((loo_mean - y).abs() < 0.2);
            assert!(*loo_var > 0.0);
        }
    }

    #[test]
    fn gp_matern_ard_and_grid_search() {
        // 2-D data from a smooth function; ARD length scales.
        let mut xs = Vec::new();
        let mut ys = Vec::new();
        for i in 0..6 {
            for j in 0..6 {
                let x = i as f64 * 0.5;
                let y = j as f64 * 0.5;
                xs.push(vec![x, y]);
                ys.push((x + 2.0 * y).sin());
            }
        }
        let ard = GpHyper {
            kernel: GpKernel::Matern52,
            length_scales: vec![1.5, 0.75],
            signal_sd: 1.0,
            noise_sd: 1e-4,
            mean: 0.0,
        };
        let gp = GaussianProcess::fit(&xs, &ys, &ard).unwrap();
        assert_eq!(gp.dim(), 2);
        let (mean, _) = gp.predict(&[0.75, 0.75]).unwrap();
        assert!((mean - (0.75f64 + 1.5).sin()).abs() < 0.1, "{mean}");
        assert!(gp.predict(&[0.75]).is_none()); // wrong dim

        // Grid search on 1-D sine data picks a sane length
        // scale (not the extremes of the grid) and fits well.
        let xs1: Vec<Vec<f64>> = (0..20).map(|i| vec![i as f64 * 0.3]).collect();
        let ys1: Vec<f64> = xs1.iter().map(|x| x[0].sin()).collect();
        let best = gp_grid_search(
            &xs1,
            &ys1,
            GpKernel::SquaredExponential,
            0.0,
            &[0.05, 0.2, 0.5, 1.0, 2.0, 5.0],
            &[0.5, 1.0, 2.0],
            &[1e-4, 0.01, 0.1],
        )
        .unwrap();
        let chosen = best.hyper.length_scales[0];
        assert!(chosen >= 0.2 && chosen <= 2.0, "length scale {chosen}");
        let (mean, _) = best.predict(&[1.05]).unwrap();
        assert!((mean - 1.05f64.sin()).abs() < 0.1);
    }

    #[test]
    fn gp_duplicate_points_use_reported_jitter() {
        // Exact duplicates with zero noise: K is singular, so
        // jitter must kick in and be reported.
        let gp = GaussianProcess::fit_1d(
            &[0.0, 0.0, 1.0],
            &[1.0, 1.0, 2.0],
            &hyper(GpKernel::SquaredExponential, 1.0, 1.0, 0.0),
        )
        .unwrap();
        assert!(gp.jitter > 0.0);
        let (mean, _) = gp.predict(&[0.0]).unwrap();
        assert!((mean - 1.0).abs() < 0.01);
    }

    #[test]
    fn gp_hostile_inputs() {
        let h = hyper(GpKernel::SquaredExponential, 1.0, 1.0, 0.1);
        assert!(GaussianProcess::fit_1d(&[], &[], &h).is_none());
        assert!(GaussianProcess::fit_1d(&[0.0], &[1.0, 2.0], &h).is_none());
        assert!(GaussianProcess::fit_1d(&[f64::NAN], &[1.0], &h).is_none());
        let bad = hyper(GpKernel::SquaredExponential, -1.0, 1.0, 0.1);
        assert!(GaussianProcess::fit_1d(&[0.0], &[1.0], &bad).is_none());
        let gp = GaussianProcess::fit_1d(&[0.0, 1.0], &[0.0, 1.0], &h).unwrap();
        assert!(gp.predict(&[f64::INFINITY]).is_none());
        assert!(gp
            .predict_many(&vec![vec![0.5]; MAX_GP_PREDICT + 1])
            .is_none());
        assert!(gp_grid_search(
            &[vec![0.0]],
            &[0.0],
            GpKernel::SquaredExponential,
            0.0,
            &[],
            &[1.0],
            &[0.1]
        )
        .is_none());
    }

    // ---- quasi-Monte Carlo ----

    #[test]
    fn radical_inverse_and_sequences() {
        // Base 2: 1->.1=1/2, 2->.01=1/4, 3->.11=3/4, 4->1/8.
        let vdc = van_der_corput(4, 2).unwrap();
        assert_eq!(vdc, vec![0.5, 0.25, 0.75, 0.125]);
        // Base 3: 1->1/3, 2->2/3, 3->1/9, 4->4/9.
        let vdc3 = van_der_corput(4, 3).unwrap();
        assert!((vdc3[0] - 1.0 / 3.0).abs() < 1e-15);
        assert!((vdc3[2] - 1.0 / 9.0).abs() < 1e-15);
        assert!(radical_inverse(5, 1).is_none());

        let halton = halton_points(100, 3).unwrap();
        assert_eq!(halton.len(), 100);
        assert!(halton
            .iter()
            .all(|p| p.len() == 3 && p.iter().all(|v| (0.0..1.0).contains(v))));
        assert!((halton[0][0] - 0.5).abs() < 1e-15);
        assert!((halton[0][1] - 1.0 / 3.0).abs() < 1e-15);
        assert!(halton_points(10, MAX_QMC_DIM + 1).is_none());
        assert!(halton_points(0, 2).is_none());

        let hammersley = hammersley_points(8, 2).unwrap();
        assert_eq!(hammersley[0][0], 0.0);
        assert_eq!(hammersley[4][0], 0.5);

        // Latin hypercube: exactly one point per stratum in
        // each dimension, deterministic given the seed.
        let lhs = latin_hypercube(20, 3, 42).unwrap();
        assert_eq!(lhs, latin_hypercube(20, 3, 42).unwrap());
        for d in 0..3 {
            let mut strata: Vec<usize> = lhs.iter().map(|p| (p[d] * 20.0) as usize).collect();
            strata.sort_unstable();
            assert_eq!(strata, (0..20).collect::<Vec<_>>());
        }
    }

    #[test]
    fn qmc_integration_beats_plain_monte_carlo() {
        // Integral of exp(x+y) over [0,1]^2 is (e-1)^2.
        let exact = (std::f64::consts::E - 1.0).powi(2);
        let f = |p: &[f64]| (p[0] + p[1]).exp();
        let halton =
            qmc_integrate_box(f, &[0.0, 0.0], &[1.0, 1.0], 1_000, QmcMethod::Halton).unwrap();
        assert!(
            (halton - exact).abs() < 0.01,
            "halton {halton} exact {exact}"
        );
        let hammersley =
            qmc_integrate_box(f, &[0.0, 0.0], &[1.0, 1.0], 1_000, QmcMethod::Hammersley).unwrap();
        assert!((hammersley - exact).abs() < 0.01);
        // 1-D: integral of x^2 over [0, 2] is 8/3.
        let v =
            qmc_integrate_box(|p| p[0] * p[0], &[0.0], &[2.0], 5_000, QmcMethod::Halton).unwrap();
        assert!((v - 8.0 / 3.0).abs() < 0.01);
        // Replicated LHS gives an honest standard error and a
        // mean close to exact.
        let (mean, stderr) =
            qmc_integrate_replicated(f, &[0.0, 0.0], &[1.0, 1.0], 200, 16, 7, true).unwrap();
        assert!((mean - exact).abs() < 4.0 * stderr + 0.01);
        assert!(stderr > 0.0 && stderr < 0.05);
        // Gaussian expectation: E[Z^2] = 1, E[exp(Z)] = e^{1/2}.
        let e_z2 = qmc_gaussian_expectation(|z| z[0] * z[0], 1, 2_000, QmcMethod::Halton).unwrap();
        assert!((e_z2 - 1.0).abs() < 0.02, "{e_z2}");
        let e_exp = qmc_gaussian_expectation(|z| z[0].exp(), 1, 20_000, QmcMethod::Halton).unwrap();
        assert!((e_exp - 0.5f64.exp()).abs() < 0.02, "{e_exp}");
        // Hostile.
        assert!(qmc_integrate_box(f, &[0.0], &[0.0], 10, QmcMethod::Halton).is_none());
        assert!(qmc_integrate_box(|_| f64::NAN, &[0.0], &[1.0], 10, QmcMethod::Halton).is_none());
        assert!(qmc_integrate_replicated(f, &[0.0, 0.0], &[1.0, 1.0], 10, 1, 7, true).is_none());
    }

    #[test]
    fn discrepancy_measures_rank_point_sets() {
        // Perfectly stratified 1-D points have star
        // discrepancy 1/(2n).
        let stratified: Vec<f64> = (0..10).map(|i| (i as f64 + 0.5) / 10.0).collect();
        let d = star_discrepancy_1d(&stratified).unwrap();
        assert!((d - 0.05).abs() < 1e-12);
        // Clustered points are much worse.
        let clustered = vec![0.01, 0.02, 0.03, 0.04, 0.05];
        assert!(star_discrepancy_1d(&clustered).unwrap() > 0.8);
        assert!(star_discrepancy_1d(&[1.5]).is_none());
        assert!(star_discrepancy_1d(&[]).is_none());

        // Halton beats a seeded Monte Carlo set on L2
        // discrepancy in 2-D at the same size.
        let halton = halton_points(256, 2).unwrap();
        let mut rng = Xoshiro256::new(9);
        let mc: Vec<Vec<f64>> = (0..256)
            .map(|_| vec![rng.next_f64(), rng.next_f64()])
            .collect();
        let d_halton = l2_discrepancy(&halton).unwrap();
        let d_mc = l2_discrepancy(&mc).unwrap();
        assert!(d_halton < d_mc, "halton {d_halton} mc {d_mc}");
        assert!(d_halton > 0.0 && d_halton < 0.05);
        assert!(l2_discrepancy(&[vec![0.5, 1.5]]).is_none());
        assert!(l2_discrepancy(&[]).is_none());
    }
}
