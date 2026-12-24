//! Leap-18 depth: spectral methods (Chebyshev differentiation
//! matrices, Clenshaw–Curtis quadrature, Chebyshev collocation
//! boundary-value solves, Fourier spectral differentiation /
//! filtering / exact linear-PDE evolution), nonlinear
//! optimisation depth (BFGS and L-BFGS with a strong-Wolfe
//! line search, Levenberg–Marquardt nonlinear least squares,
//! Powell's direction-set method), computational geometry
//! depth (Bowyer–Watson Delaunay triangulation, clipped
//! Voronoi cells, ear-clipping polygon triangulation,
//! Sutherland–Hodgman polygon clipping), dependence and
//! extremes (Gaussian / Clayton / Gumbel / Frank copulas with
//! Kendall-tau calibration, conditional distributions and
//! seeded sampling; GEV and generalised-Pareto distributions
//! with probability-weighted-moment fits and return levels),
//! and stochastic differential equations (Euler–Maruyama and
//! Milstein schemes, exact GBM / Ornstein–Uhlenbeck / CIR
//! transitions, Brownian bridges, antithetic variates and a
//! strong-convergence estimator).
//!
//! None of these duplicate Leap-2..17 (checked: Leap-11 has
//! Chebyshev *series* — fit/evaluate/differentiate coefficients
//! — but no differentiation matrix, collocation solve,
//! Clenshaw–Curtis weights or Fourier spectral calculus, and
//! Leap-12 PDEs are finite-difference; Leap-9 optimisation is
//! Nelder–Mead / gradient / coordinate descent and Leap-15 is
//! proximal convex methods, neither keeps a quasi-Newton
//! curvature model, solves nonlinear least squares by
//! Levenberg–Marquardt, or runs Powell directions; Leap-8
//! geometry is hull / point-in-polygon / Bézier / closest pair
//! with no Delaunay, Voronoi, polygon triangulation or
//! clipping; no copula or extreme-value code exists — the
//! applied Gumbel helpers are the univariate maxima law only,
//! not the Gumbel copula or a GEV fit; Leap-12/15/16 stochastic
//! code is HMMs, MCMC and particle filters, none integrates
//! an SDE or builds a Brownian bridge).
//!
//! Everything is pure and deterministic: seeded sampling uses
//! the Leap-8 SplitMix64 stream, never the clock or OS.
//! Hostile inputs — non-finite or overflow-magnitude floats,
//! dimensions / steps / paths past the caps, work products
//! that would do unbounded computation, degenerate or
//! self-intersecting polygons, duplicate points, parameters
//! outside their mathematical domain (a copula argument
//! outside `[0, 1]`, a GEV shape with the data outside its
//! support, a negative variance) — are refused (`None`)
//! instead of panicking, wrapping, or silently returning a
//! plausible-looking `0`/`1`. Caps are checked before any
//! allocation or loop sized by the input. Honest limits:
//! spectral accuracy assumes smooth (analytic) solutions —
//! collocation of a merely continuous right-hand side
//! converges only algebraically and the residual report says
//! so; quasi-Newton methods find local minima and the line
//! search can legitimately fail on non-smooth objectives
//! (reported, not hidden); Delaunay uses `f64` incircle tests,
//! so points cocircular to within rounding may triangulate
//! either diagonal (both are valid Delaunay triangulations);
//! copula/EVT fits are moment/PWM estimators, not maximum
//! likelihood, and say so; SDE schemes are strong order 1/2
//! (Euler–Maruyama) and 1 (Milstein) only under the usual
//! Lipschitz/growth conditions on the caller's coefficients,
//! which the code cannot verify — it does verify every
//! produced state is finite.

use crate::leap8::{Point, SplitMix64};
use crate::numeric::{fft, Complex};

/// Largest Chebyshev collocation order (points = order + 1).
pub const MAX_CHEB_ORDER: usize = 256;
/// Largest Fourier spectral length (power of two).
pub const MAX_FOURIER_LEN: usize = 65_536;
/// Largest optimisation dimension.
pub const MAX_NLOPT_DIM: usize = 512;
/// Most optimisation iterations a caller may request.
pub const MAX_NLOPT_ITERATIONS: usize = 100_000;
/// Optimisation work budget (iterations × dimension²).
pub const MAX_OPT_WORK: u64 = 400_000_000;
/// Most points in a Delaunay/Voronoi construction.
pub const MAX_GEOM_POINTS: usize = 4_096;
/// Most vertices in a polygon operation.
pub const MAX_POLYGON_VERTICES: usize = 8_192;
/// Most samples in a copula/EVT/SDE sampling call.
pub const MAX_SAMPLES: usize = 1_000_000;
/// Most observations in an EVT fit.
pub const MAX_EVT_OBSERVATIONS: usize = 100_000;
/// Most SDE time steps in one path.
pub const MAX_SDE_STEPS: usize = 1_000_000;
/// Most SDE paths in one ensemble call.
pub const MAX_SDE_PATHS: usize = 100_000;
/// SDE combined work budget (paths × steps).
pub const MAX_SDE_WORK: u64 = 200_000_000;

fn fin(x: f64) -> Option<f64> {
    x.is_finite().then_some(x)
}

fn check_slice(v: &[f64], max: usize) -> Option<()> {
    (!v.is_empty() && v.len() <= max && v.iter().all(|x| x.is_finite())).then_some(())
}

/// Dot product in scaled arithmetic, largest terms first:
/// dividing each side by its max (the old form) flushed
/// disparate terms ([1e308, 1e-308] . [1e-308, 1e308] read
/// 0, not 2), and the result itself may overflow f64
/// (grad . -grad for grad ~ 1e200) although ratios and
/// comparisons against it are representable (proof21).
fn dot_scaled(a: &[f64], b: &[f64]) -> crate::numeric::ScaledFloat {
    use crate::numeric::ScaledFloat;
    let mut terms: Vec<ScaledFloat> = a
        .iter()
        .zip(b)
        .map(|(x, y)| ScaledFloat::from_f64(*x).mul_f64(*y))
        .collect();
    terms.sort_by(|u, v| v.exponent().cmp(&u.exponent()));
    terms
        .into_iter()
        .fold(ScaledFloat::zero(), |acc, t| acc.add(t))
}

fn dot(a: &[f64], b: &[f64]) -> f64 {
    if a.iter().chain(b).any(|v| !v.is_finite()) {
        return f64::NAN;
    }
    let d = dot_scaled(a, b);
    d.to_f64().unwrap_or_else(|| {
        if d.is_negative() {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        }
    })
}

/// Ratio of two scaled values as f64 (`None` if the ratio
/// itself is unrepresentable or the denominator is zero).
fn scaled_ratio(num: crate::numeric::ScaledFloat, den: crate::numeric::ScaledFloat) -> Option<f64> {
    if den.is_zero() {
        return None;
    }
    num.div(den).to_f64()
}

fn norm2(a: &[f64]) -> f64 {
    let scale = a.iter().fold(0.0f64, |s, v| s.max(v.abs()));
    if scale == 0.0 || !scale.is_finite() {
        return scale;
    }
    scale * a.iter().map(|v| (v / scale).powi(2)).sum::<f64>().sqrt()
}

/// Deterministic seeded RNG: SplitMix64 uniforms plus
/// Box–Muller normals (same construction as Leap-15).
struct Rng {
    sm: SplitMix64,
    spare: Option<f64>,
}

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng {
            sm: SplitMix64::new(seed),
            spare: None,
        }
    }

    /// Uniform in `[0, 1)` with 53 random bits.
    fn uniform(&mut self) -> f64 {
        (self.sm.next_u64() >> 11) as f64 * (1.0 / 9_007_199_254_740_992.0)
    }

    /// Uniform in `(0, 1)` — never an endpoint, so `ln` and
    /// quantile functions of it stay finite.
    fn uniform_open(&mut self) -> f64 {
        loop {
            let u = self.uniform();
            if u > 0.0 {
                return u;
            }
        }
    }

    /// Standard normal (Box–Muller, spare cached).
    fn normal(&mut self) -> f64 {
        if let Some(z) = self.spare.take() {
            return z;
        }
        let u1 = 1.0 - self.uniform();
        let u2 = self.uniform();
        let r = (-2.0 * u1.ln()).sqrt();
        let theta = std::f64::consts::TAU * u2;
        self.spare = Some(r * theta.sin());
        r * theta.cos()
    }
}

/// Dense linear solve by Gaussian elimination with partial
/// pivoting. `a` is row-major `n × n`; returns `None` for a
/// (numerically) singular system rather than garbage.
fn solve_linear(a: &[Vec<f64>], b: &[f64]) -> Option<Vec<f64>> {
    let n = b.len();
    if n == 0 || a.len() != n || a.iter().any(|r| r.len() != n) {
        return None;
    }
    if a.iter().flatten().chain(b).any(|v| !v.is_finite()) {
        return None;
    }
    let mut m: Vec<Vec<f64>> = a.to_vec();
    let mut x: Vec<f64> = b.to_vec();
    // Row equilibration: a system mixing O(1) boundary rows
    // with 1e-300 interior rows (collocation on a huge
    // interval) is well conditioned after row scaling, but
    // the absolute pivot floor refused it.
    for i in 0..n {
        let row_scale = m[i].iter().fold(0.0f64, |s, v| s.max(v.abs()));
        if row_scale > 0.0 && row_scale != 1.0 {
            for v in &mut m[i] {
                *v /= row_scale;
            }
            x[i] /= row_scale;
        }
    }
    let scale = m.iter().flatten().fold(0.0f64, |s, v| s.max(v.abs()));
    for col in 0..n {
        let mut pivot = col;
        for row in col + 1..n {
            if m[row][col].abs() > m[pivot][col].abs() {
                pivot = row;
            }
        }
        if m[pivot][col].abs() <= 1e-14 * scale {
            return None;
        }
        m.swap(col, pivot);
        x.swap(col, pivot);
        let d = m[col][col];
        for row in col + 1..n {
            let f = m[row][col] / d;
            if f == 0.0 {
                continue;
            }
            for k in col..n {
                m[row][k] -= f * m[col][k];
            }
            x[row] -= f * x[col];
        }
    }
    for col in (0..n).rev() {
        let mut s = x[col];
        for k in col + 1..n {
            s -= m[col][k] * x[k];
        }
        x[col] = fin(s / m[col][col])?;
    }
    Some(x)
}

// =====================================================================
// Spectral methods
// =====================================================================

/// Chebyshev–Lobatto points `x_j = cos(pi j / n)`, `j = 0..=n`,
/// descending from `1` to `-1`. Internal: Leap-11 already
/// exposes Chebyshev extrema; what is new here is everything
/// built on the grid.
fn cheb_points(n: usize) -> Option<Vec<f64>> {
    if n == 0 || n > MAX_CHEB_ORDER {
        return None;
    }
    let mut x = Vec::with_capacity(n + 1);
    for j in 0..=n {
        x.push((std::f64::consts::PI * j as f64 / n as f64).cos());
    }
    x[0] = 1.0;
    x[n] = -1.0;
    Some(x)
}

/// Chebyshev differentiation matrix on the Lobatto grid of
/// order `n` (Trefethen's `cheb`): if `u` holds values at
/// [`cheb_lobatto_grid`]`(n)`, then `D u` holds the derivative
/// of the interpolating polynomial at the same points. The
/// diagonal uses the negative-sum trick, which keeps row sums
/// at zero (constants differentiate to exactly ~0) and is
/// markedly more accurate than the closed form. `None` for
/// `n == 0` or past [`MAX_CHEB_ORDER`].
pub fn cheb_differentiation_matrix(n: usize) -> Option<Vec<Vec<f64>>> {
    let x = cheb_points(n)?;
    let c: Vec<f64> = (0..=n)
        .map(|j| {
            let end = if j == 0 || j == n { 2.0 } else { 1.0 };
            end * if j % 2 == 0 { 1.0 } else { -1.0 }
        })
        .collect();
    let mut d = vec![vec![0.0; n + 1]; n + 1];
    for i in 0..=n {
        let mut row_sum = 0.0;
        for j in 0..=n {
            if i != j {
                d[i][j] = (c[i] / c[j]) / (x[i] - x[j]);
                row_sum += d[i][j];
            }
        }
        d[i][i] = -row_sum;
    }
    if d.iter().flatten().any(|v| !v.is_finite()) {
        return None;
    }
    Some(d)
}

/// The Chebyshev–Lobatto grid the differentiation matrix and
/// collocation solver use, exposed so callers can sample a
/// function on exactly the right points. (Leap-11's
/// `chebyshev_extrema` returns the same set; this name pins
/// the ordering contract — descending, endpoints exact — that
/// the Leap-18 spectral functions rely on.)
pub fn cheb_lobatto_grid(n: usize) -> Option<Vec<f64>> {
    cheb_points(n)
}

/// Apply a differentiation matrix (or any square matrix given
/// as rows) to a vector, with shape/finiteness validation.
pub fn spectral_matvec(a: &[Vec<f64>], v: &[f64]) -> Option<Vec<f64>> {
    let n = v.len();
    if n == 0 || n > MAX_CHEB_ORDER + 1 || a.len() != n {
        return None;
    }
    if a.iter().any(|r| r.len() != n) || v.iter().any(|x| !x.is_finite()) {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    for row in a {
        if row.iter().any(|x| !x.is_finite()) {
            return None;
        }
        out.push(fin(dot(row, v))?);
    }
    Some(out)
}

/// Barycentric interpolation of values `u` on the order-`n`
/// Lobatto grid at an arbitrary `x in [-1, 1]` (second
/// barycentric formula; exact node hits return the nodal
/// value). Outside `[-1, 1]` is refused rather than
/// extrapolated — polynomial extrapolation past the grid is
/// how spectral codes silently produce nonsense.
pub fn cheb_barycentric_eval(u: &[f64], x: f64) -> Option<f64> {
    if u.len() < 2 || u.len() > MAX_CHEB_ORDER + 1 || !x.is_finite() || x.abs() > 1.0 {
        return None;
    }
    if u.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let n = u.len() - 1;
    let grid = cheb_points(n)?;
    // Scale values: near a node the weights are huge and
    // w * u overflowed for a constant 1e308 interpolant.
    let scale = u.iter().fold(0.0f64, |s, v| s.max(v.abs()));
    if scale == 0.0 {
        return Some(0.0);
    }
    let mut num = 0.0;
    let mut den = 0.0;
    for j in 0..=n {
        if (x - grid[j]).abs() < 1e-15 {
            return fin(u[j]);
        }
        let end = if j == 0 || j == n { 0.5 } else { 1.0 };
        let w = end * if j % 2 == 0 { 1.0 } else { -1.0 } / (x - grid[j]);
        num += w * (u[j] / scale);
        den += w;
    }
    fin(num / den * scale)
}

/// Clenshaw–Curtis quadrature weights for the order-`n`
/// Lobatto grid on `[-1, 1]`: `sum_j w_j f(x_j)` integrates
/// the interpolant exactly and converges spectrally for
/// smooth `f`. Computed by the standard cosine-series formula
/// (Waldvogel); weights are positive and sum to 2.
pub fn clenshaw_curtis_weights(n: usize) -> Option<Vec<f64>> {
    if n == 0 || n > MAX_CHEB_ORDER {
        return None;
    }
    let theta: Vec<f64> = (0..=n)
        .map(|j| std::f64::consts::PI * j as f64 / n as f64)
        .collect();
    let mut w = vec![0.0; n + 1];
    for (j, wj) in w.iter_mut().enumerate() {
        let mut s = 0.0;
        let mut k = 1usize;
        while 2 * k < n {
            s += (2.0 * k as f64 * theta[j]).cos() / (4.0 * (k * k) as f64 - 1.0);
            k += 1;
        }
        let mut val = 1.0 - 2.0 * s;
        if n % 2 == 0 {
            val -= (n as f64 * theta[j]).cos() / ((n * n) as f64 - 1.0);
        }
        let end = if j == 0 || j == n { 0.5 } else { 1.0 };
        *wj = end * 2.0 / n as f64 * val;
    }
    if w.iter().any(|v| !v.is_finite()) {
        return None;
    }
    Some(w)
}

/// Integrate sampled values on the Lobatto grid over
/// `[a, b]` by Clenshaw–Curtis. `u[j]` must be the value at
/// the affine image of `cheb_lobatto_grid(n)[j]` in `[a, b]`.
pub fn clenshaw_curtis_integrate(u: &[f64], a: f64, b: f64) -> Option<f64> {
    if u.len() < 2 || u.len() > MAX_CHEB_ORDER + 1 {
        return None;
    }
    if !a.is_finite() || !b.is_finite() || a >= b || u.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let w = clenshaw_curtis_weights(u.len() - 1)?;
    // Apply the (possibly tiny) values before the interval
    // width, and form the half-width without b - a overflow:
    // [-1e308, 1e308] with 1e-308 values integrates to ~2.
    let half = 0.5 * b - 0.5 * a;
    // If even the magnitude bound half * sum|w| * max|u|
    // overflows, a finite answer would rest entirely on
    // cancellation the quadrature cannot certify: refuse
    // (a clamped odd function on [-1e308, 1e308] must not
    // launder into a fabricated finite integral).
    let u_max = u.iter().fold(0.0f64, |s, v| s.max(v.abs()));
    if !(half * u_max * 2.0).is_finite() {
        return None;
    }
    fin(dot(&w, u) * half)
}

/// Result of a Chebyshev collocation boundary-value solve.
#[derive(Clone, Debug, PartialEq)]
pub struct CollocationSolution {
    /// Grid points in `[a, b]`, descending from `b` to `a`
    /// (the Lobatto ordering).
    pub x: Vec<f64>,
    /// Solution values at `x`.
    pub u: Vec<f64>,
    /// Max absolute residual of the differential equation at
    /// the interior collocation points, recomputed from the
    /// returned `u` — an honesty check, not the solver's
    /// internal estimate.
    pub max_residual: f64,
}

/// Solve the linear two-point boundary-value problem
/// `u'' + p(x) u' + q(x) u = f(x)` on `[a, b]` with Dirichlet
/// values `u(a) = ua`, `u(b) = ub`, by Chebyshev collocation
/// of order `n`. `p`, `q`, `f` are sampled by the caller on
/// the affine image of `cheb_lobatto_grid(n)` (descending
/// from `b`), so no closure evaluation order is hidden.
/// Spectral accuracy for smooth coefficients; a singular
/// collocation system (e.g. `q` at an eigenvalue of the
/// Dirichlet Laplacian) is `None`, never a least-squares
/// fudge.
pub fn cheb_collocation_bvp(
    n: usize,
    a: f64,
    b: f64,
    p: &[f64],
    q: &[f64],
    f: &[f64],
    ua: f64,
    ub: f64,
) -> Option<CollocationSolution> {
    if n < 2 || n > MAX_CHEB_ORDER {
        return None;
    }
    if !a.is_finite() || !b.is_finite() || a >= b || !ua.is_finite() || !ub.is_finite() {
        return None;
    }
    let m = n + 1;
    for v in [p, q, f] {
        if v.len() != m || v.iter().any(|x| !x.is_finite()) {
            return None;
        }
    }
    let grid = cheb_points(n)?;
    let half = 0.5 * b - 0.5 * a;
    let mid = 0.5 * a + 0.5 * b;
    let x: Vec<f64> = grid.iter().map(|t| mid + half * t).collect();
    // Differentiation matrices scaled to [a, b]: d/dx = D/half.
    let d1 = cheb_differentiation_matrix(n)?;
    let mut d2 = vec![vec![0.0; m]; m];
    for i in 0..m {
        for k in 0..m {
            if d1[i][k] == 0.0 {
                continue;
            }
            for j in 0..m {
                d2[i][j] += d1[i][k] * d1[k][j];
            }
        }
    }
    let s1 = 1.0 / half;
    let s2 = s1 * s1;
    let mut mat = vec![vec![0.0; m]; m];
    let mut rhs = vec![0.0; m];
    // Row 0 is x = b, row n is x = a (descending grid).
    mat[0][0] = 1.0;
    rhs[0] = ub;
    mat[n][n] = 1.0;
    rhs[n] = ua;
    for i in 1..n {
        for j in 0..m {
            mat[i][j] = s2 * d2[i][j] + p[i] * s1 * d1[i][j];
        }
        mat[i][i] += q[i];
        rhs[i] = f[i];
    }
    let u = solve_linear(&mat, &rhs)?;
    // Recompute the residual from the returned values.
    let du = spectral_matvec(&d1, &u)?;
    let ddu = spectral_matvec(&d2, &u)?;
    let mut max_residual = 0.0f64;
    for i in 1..n {
        let r = (s2 * ddu[i] + p[i] * s1 * du[i] + q[i] * u[i] - f[i]).abs();
        if !r.is_finite() {
            return None;
        }
        max_residual = max_residual.max(r);
    }
    Some(CollocationSolution { x, u, max_residual })
}

/// Wavenumbers for a length-`n` Fourier grid on `[0, period)`:
/// `2 pi / period * [0, 1, ..., n/2-1, -n/2, ..., -1]`, the
/// FFT bin ordering. The Nyquist mode keeps its negative sign;
/// differentiation zeroes it (see below).
pub fn fourier_wavenumbers(n: usize, period: f64) -> Option<Vec<f64>> {
    if n < 2 || n > MAX_FOURIER_LEN || !n.is_power_of_two() {
        return None;
    }
    if !period.is_finite() || period <= 0.0 {
        return None;
    }
    let base = fin(std::f64::consts::TAU / period)?;
    let mut k = Vec::with_capacity(n);
    for j in 0..n {
        let mode = if j < n / 2 {
            j as f64
        } else {
            j as f64 - n as f64
        };
        k.push(fin(base * mode)?);
    }
    Some(k)
}

/// Scale for the Fourier helpers: the unscaled FFT DC bin
/// overflowed on constant 1e308 signals (2e308 = inf),
/// refusing a derivative of 0 / identity evolution. All
/// four transforms are linear and scale-equivariant, so
/// run them on u/scale and rescale the output.
fn fourier_scale(u: &[f64]) -> f64 {
    u.iter().fold(0.0f64, |s, v| s.max(v.abs()))
}

fn fourier_input(u: &[f64], scale: f64) -> Vec<Complex> {
    if scale == 0.0 {
        return u.iter().map(|_| Complex { re: 0.0, im: 0.0 }).collect();
    }
    u.iter()
        .map(|&re| Complex {
            re: re / scale,
            im: 0.0,
        })
        .collect()
}

fn fourier_output(back: &[Complex], scale: f64) -> Option<Vec<f64>> {
    let out: Vec<f64> = back.iter().map(|z| z.re * scale).collect();
    out.iter().all(|v| v.is_finite()).then_some(out)
}

/// Spectral derivative of real samples on a uniform periodic
/// grid: FFT, multiply by `i k`, inverse FFT. The Nyquist
/// mode is zeroed (its derivative is not representable on the
/// grid; keeping it would alias a sawtooth into the result).
/// `order` is 1 or 2. Length must be a power of two.
pub fn fourier_spectral_derivative(u: &[f64], period: f64, order: usize) -> Option<Vec<f64>> {
    let n = u.len();
    if order != 1 && order != 2 {
        return None;
    }
    check_slice(u, MAX_FOURIER_LEN)?;
    if n < 2 || !n.is_power_of_two() {
        return None;
    }
    let k = fourier_wavenumbers(n, period)?;
    let scale = fourier_scale(u);
    let input = fourier_input(u, scale);
    let mut spec = fft(&input, false)?;
    for j in 0..n {
        if j == n / 2 {
            spec[j] = Complex { re: 0.0, im: 0.0 };
        } else if order == 1 {
            // Multiply by i k.
            spec[j] = Complex {
                re: -k[j] * spec[j].im,
                im: k[j] * spec[j].re,
            };
        } else {
            let s = -k[j] * k[j];
            spec[j] = Complex {
                re: s * spec[j].re,
                im: s * spec[j].im,
            };
        }
        if !spec[j].re.is_finite() || !spec[j].im.is_finite() {
            return None;
        }
    }
    let back = fft(&spec, true)?;
    fourier_output(&back, scale)
}

/// Exact evolution of the periodic heat equation
/// `u_t = alpha u_xx` for time `t >= 0`: each Fourier mode is
/// damped by `exp(-alpha k^2 t)`. No time-stepping error at
/// all — the only error is the spatial truncation of the
/// input samples. Negative `alpha` (backward heat equation,
/// ill-posed) and negative `t` are refused.
pub fn fourier_heat_evolve(u: &[f64], period: f64, alpha: f64, t: f64) -> Option<Vec<f64>> {
    let n = u.len();
    check_slice(u, MAX_FOURIER_LEN)?;
    if n < 2 || !n.is_power_of_two() {
        return None;
    }
    if !alpha.is_finite() || alpha < 0.0 || !t.is_finite() || t < 0.0 {
        return None;
    }
    let k = fourier_wavenumbers(n, period)?;
    let scale = fourier_scale(u);
    let input = fourier_input(u, scale);
    let mut spec = fft(&input, false)?;
    for j in 0..n {
        // alpha * k^2 can overflow, and inf * t(=0) is NaN:
        // form the exponent so t = 0 / alpha = 0 is identity
        // and overflow saturates to full damping.
        let exponent = if alpha == 0.0 || t == 0.0 || k[j] == 0.0 {
            0.0
        } else {
            -((alpha * t) * k[j]) * k[j]
        };
        let damp = exponent.exp();
        spec[j] = Complex {
            re: damp * spec[j].re,
            im: damp * spec[j].im,
        };
    }
    let back = fft(&spec, true)?;
    fourier_output(&back, scale)
}

/// Exact evolution of the periodic advection equation
/// `u_t + c u_x = 0` for time `t` (either sign): each mode is
/// phase-shifted by `exp(-i c k t)`. Equivalent to sampling
/// the trigonometric interpolant at `x - c t`.
pub fn fourier_advection_evolve(u: &[f64], period: f64, speed: f64, t: f64) -> Option<Vec<f64>> {
    let n = u.len();
    check_slice(u, MAX_FOURIER_LEN)?;
    if n < 2 || !n.is_power_of_two() {
        return None;
    }
    if !speed.is_finite() || !t.is_finite() {
        return None;
    }
    let k = fourier_wavenumbers(n, period)?;
    let scale = fourier_scale(u);
    let input = fourier_input(u, scale);
    let mut spec = fft(&input, false)?;
    for j in 0..n {
        let phase = -speed * k[j] * t;
        let (c, s) = (phase.cos(), phase.sin());
        spec[j] = Complex {
            re: c * spec[j].re - s * spec[j].im,
            im: s * spec[j].re + c * spec[j].im,
        };
        if !spec[j].re.is_finite() || !spec[j].im.is_finite() {
            return None;
        }
    }
    let back = fft(&spec, true)?;
    fourier_output(&back, scale)
}

/// Exponential spectral filter: mode `k` is multiplied by
/// `exp(-strength * (|k| / k_max)^power)`. `strength = 36`
/// (the classic Hou–Li choice) damps the highest mode to
/// ~`2e-16` while leaving low modes essentially untouched —
/// the standard cure for Gibbs oscillations in spectral PDE
/// codes. `power` must be a positive even-ish exponent
/// (any positive finite value is accepted).
pub fn fourier_exponential_filter(u: &[f64], strength: f64, power: f64) -> Option<Vec<f64>> {
    let n = u.len();
    check_slice(u, MAX_FOURIER_LEN)?;
    if n < 2 || !n.is_power_of_two() {
        return None;
    }
    if !strength.is_finite() || strength < 0.0 || !power.is_finite() || power <= 0.0 {
        return None;
    }
    let scale = fourier_scale(u);
    let input = fourier_input(u, scale);
    let mut spec = fft(&input, false)?;
    let kmax = (n / 2) as f64;
    for j in 0..n {
        let mode = if j <= n / 2 { j as f64 } else { (n - j) as f64 };
        let damp = (-strength * (mode / kmax).powf(power)).exp();
        spec[j] = Complex {
            re: damp * spec[j].re,
            im: damp * spec[j].im,
        };
    }
    let back = fft(&spec, true)?;
    fourier_output(&back, scale)
}

/// Solve the periodic Poisson equation `-u'' = f` spectrally
/// (mean-zero `u`): mode `k != 0` is divided by `k^2`. The
/// compatibility condition is checked honestly — a right-hand
/// side whose mean is not ~0 relative to its scale has no
/// periodic solution and is refused instead of silently
/// dropping the mean.
pub fn fourier_poisson_solve(f: &[f64], period: f64) -> Option<Vec<f64>> {
    let n = f.len();
    check_slice(f, MAX_FOURIER_LEN)?;
    if n < 2 || !n.is_power_of_two() {
        return None;
    }
    let k = fourier_wavenumbers(n, period)?;
    // Relative to the data scale (no absolute floor: a
    // 1e-300 mean on 1e-300 data is fully incompatible), and
    // summed scaled so opposite extremes do not overflow.
    let scale = f.iter().fold(0.0f64, |s, v| s.max(v.abs()));
    if scale > 0.0 {
        let mean_scaled = f.iter().map(|v| v / scale).sum::<f64>() / n as f64;
        if mean_scaled.abs() > 1e-9 {
            return None;
        }
    }
    // Scale before the FFT: butterflies overflow on
    // opposite-extreme data whose solution is representable.
    let f_scale = if scale > 0.0 { scale } else { 1.0 };
    let input: Vec<Complex> = f
        .iter()
        .map(|&re| Complex {
            re: re / f_scale,
            im: 0.0,
        })
        .collect();
    let mut spec = fft(&input, false)?;
    spec[0] = Complex { re: 0.0, im: 0.0 };
    for j in 1..n {
        let s = 1.0 / (k[j] * k[j]);
        spec[j] = Complex {
            re: s * spec[j].re,
            im: s * spec[j].im,
        };
        if !spec[j].re.is_finite() || !spec[j].im.is_finite() {
            return None;
        }
    }
    let back = fft(&spec, true)?;
    let out: Vec<f64> = back.iter().map(|z| z.re * f_scale).collect();
    out.iter().all(|v| v.is_finite()).then_some(out)
}

// =====================================================================
// Nonlinear optimisation: BFGS / L-BFGS / Levenberg–Marquardt / Powell
// =====================================================================

/// Outcome of a quasi-Newton / direction-set minimisation.
#[derive(Clone, Debug, PartialEq)]
pub struct QuasiNewtonResult {
    /// Best point found.
    pub x: Vec<f64>,
    /// Objective value at `x`.
    pub fx: f64,
    /// Gradient norm at `x` (analytic if supplied, else the
    /// finite-difference gradient used internally).
    pub grad_norm: f64,
    /// Iterations actually performed.
    pub iterations: usize,
    /// Objective evaluations used (line search included).
    pub evaluations: usize,
    /// True when the gradient tolerance was met; false when
    /// the iteration budget ran out first. A `false` here is
    /// reported, never disguised as convergence.
    pub converged: bool,
}

fn check_opt_inputs(x0: &[f64], max_iter: usize, tol: f64) -> Option<()> {
    check_slice(x0, MAX_NLOPT_DIM)?;
    if max_iter == 0 || max_iter > MAX_NLOPT_ITERATIONS {
        return None;
    }
    if !tol.is_finite() || tol <= 0.0 {
        return None;
    }
    let work = (max_iter as u64).checked_mul((x0.len() as u64).pow(2))?;
    if work > MAX_OPT_WORK {
        return None;
    }
    Some(())
}

/// Central-difference gradient. The step starts at
/// `eps^(1/3) * |x_i|` (the old absolute `max(1, |x_i|)`
/// floor probed 6e-6 even at x = 1e-9, reading ~-0.14 for
/// a -4e-9 gradient of a 1e-9-scale feature, proof21) and
/// grows by decades, up to the old floor, while the f
/// difference is within 2^40 ulps of the f magnitude (so
/// exp at x = 1e-12 still gets a step whose difference
/// clears rounding). A probe outside the objective's
/// domain shrinks the step instead of refusing outright;
/// only a step that underflows against `x_i` itself, or an
/// objective undefined at every probed scale, refuses.
pub fn finite_difference_gradient<F: Fn(&[f64]) -> Option<f64>>(
    f: &F,
    x: &[f64],
) -> Option<Vec<f64>> {
    check_slice(x, MAX_NLOPT_DIM)?;
    const C: f64 = 6.055_454_452_393_343e-6; // eps^(1/3)
    let mut g = Vec::with_capacity(x.len());
    let mut probe = x.to_vec();
    for i in 0..x.len() {
        let h_max = C * x[i].abs().max(1.0);
        let mut h = if x[i] != 0.0 { C * x[i].abs() } else { C };
        let mut value = None;
        let mut fallback = None;
        for _ in 0..400 {
            if x[i] + h == x[i] || x[i] - h == x[i] {
                break;
            }
            probe[i] = x[i] + h;
            let fp = f(&probe).and_then(fin);
            probe[i] = x[i] - h;
            let fm = f(&probe).and_then(fin);
            probe[i] = x[i];
            match (fp, fm) {
                (Some(fp), Some(fm)) => {
                    let diff = fp - fm;
                    let ulp = f64::EPSILON * fp.abs().max(fm.abs());
                    if diff.abs() <= ulp * 2f64.powi(40) && h < h_max {
                        // Usable estimate if growing the step
                        // leaves the domain (symmetric minimum
                        // inside a narrow domain, proof21).
                        fallback = fin(diff / (2.0 * h));
                        h = (h * 10.0).min(h_max);
                        continue;
                    }
                    value = fin(diff / (2.0 * h));
                    break;
                }
                _ => {
                    if fallback.is_some() {
                        value = fallback;
                        break;
                    }
                    h *= 0.1;
                }
            }
        }
        g.push(value?);
    }
    Some(g)
}

/// Strong-Wolfe line search (Nocedal & Wright Algorithms
/// 3.5/3.6, bisection zoom). Returns `(alpha, f_new, g_new,
/// evals)` or `None` when no acceptable step exists within
/// the evaluation budget — for a genuine descent direction on
/// a smooth objective that means the objective is lying about
/// its gradient, and the caller stops rather than guessing.
///
/// Alpha is uncapped (proof21: the old 1e8 cap stranded
/// objectives whose minimising alpha is 5e19 or 5e199, and
/// zoom's absolute 1e-14 width floor refused alpha ~ 5e-33);
/// expansion/zoom budgets cover the full f64 exponent range,
/// an evaluation failure (domain boundary, overflow) shrinks
/// or brackets instead of refusing, and the directional
/// derivatives are compared in scaled arithmetic
/// (grad . dir overflowed for grad ~ 1e200).
#[allow(clippy::too_many_arguments)]
fn wolfe_line_search<F, G>(
    f: &F,
    g: &G,
    x: &[f64],
    fx: f64,
    grad: &[f64],
    dir: &[f64],
) -> Option<(f64, f64, Vec<f64>, usize)>
where
    F: Fn(&[f64]) -> Option<f64>,
    G: Fn(&[f64]) -> Option<Vec<f64>>,
{
    use crate::numeric::ScaledFloat;
    const C1: f64 = 1e-4;
    const C2: f64 = 0.9;
    let dphi0 = dot_scaled(grad, dir);
    if !dphi0.is_finite() || dphi0.is_zero() || !dphi0.is_negative() {
        return None;
    }
    let eval_at = |alpha: f64| -> Option<(Vec<f64>, f64, Vec<f64>)> {
        let mut xt = Vec::with_capacity(x.len());
        for i in 0..x.len() {
            xt.push(fin(x[i] + alpha * dir[i])?);
        }
        let ft = fin(f(&xt)?)?;
        let gt = g(&xt)?;
        if gt.len() != x.len() || gt.iter().any(|v| !v.is_finite()) {
            return None;
        }
        Some((xt, ft, gt))
    };
    // Armijo: ft <= fx + C1 * alpha * dphi0, in scaled form.
    let armijo_ok = |alpha: f64, ft: f64| -> bool {
        let rhs = ScaledFloat::from_f64(fx).add(dphi0.mul_f64(C1).mul_f64(alpha));
        let diff = ScaledFloat::from_f64(ft).sub(rhs);
        diff.is_negative() || diff.is_zero()
    };
    let curvature_ok = |gt: &[f64]| -> bool {
        let dphi = dot_scaled(gt, dir);
        dphi.abs().cmp_abs(dphi0.abs().mul_f64(C2)) != std::cmp::Ordering::Greater
    };
    // Zoom between alo (best so far, satisfies Armijo) and ahi.
    let zoom = |mut alo: f64,
                mut flo: f64,
                mut glo: Vec<f64>,
                mut ahi: f64,
                evals: &mut usize|
     -> Option<(f64, f64, Vec<f64>)> {
        for _ in 0..2400 {
            let width = (ahi - alo).abs();
            if width <= 1e-14 * alo.abs().max(ahi.abs()) {
                break;
            }
            let alpha = alo / 2.0 + ahi / 2.0;
            if alpha == alo || alpha == ahi {
                break;
            }
            let evaluated = eval_at(alpha);
            *evals += 1;
            let (_, ft, gt) = match evaluated {
                Some(v) => v,
                None => {
                    // Domain boundary / overflow inside the
                    // bracket: shrink toward alo.
                    ahi = alpha;
                    continue;
                }
            };
            if !armijo_ok(alpha, ft) || ft > flo {
                ahi = alpha;
            } else {
                if curvature_ok(&gt) {
                    return Some((alpha, ft, gt));
                }
                let dphi = dot_scaled(&gt, dir);
                // dphi * (ahi - alo) >= 0: the minimiser is
                // back toward alo, so flip the bracket end.
                if (ahi > alo && !dphi.is_negative())
                    || (ahi < alo && (dphi.is_negative() || dphi.is_zero()))
                {
                    ahi = alo;
                }
                alo = alpha;
                flo = ft;
                glo = gt;
            }
        }
        // Accept the best Armijo point found if it at least
        // decreases; curvature may be unattainable at machine
        // precision near a minimiser.
        if flo < fx {
            Some((alo, flo, glo))
        } else {
            None
        }
    };
    let mut evals = 0usize;
    let mut alpha_prev = 0.0;
    let mut f_prev = fx;
    let mut g_prev = grad.to_vec();
    let mut alpha = 1.0;
    // Backtrack the first probe into the domain if needed.
    while eval_at(alpha).is_none() {
        evals += 1;
        alpha *= 0.5;
        if alpha == 0.0 || evals > 2400 {
            return None;
        }
    }
    for i in 0..2400 {
        let evaluated = eval_at(alpha);
        evals += 1;
        let (_, ft, gt) = match evaluated {
            Some(v) => v,
            None => {
                // Past a domain boundary / overflow: the
                // minimiser is bracketed before alpha.
                if alpha_prev == 0.0 {
                    return None;
                }
                let (a, fv, gv) = zoom(alpha_prev, f_prev, g_prev, alpha, &mut evals)?;
                return Some((a, fv, gv, evals));
            }
        };
        if !armijo_ok(alpha, ft) || (i > 0 && ft > f_prev) {
            let (a, fv, gv) = zoom(alpha_prev, f_prev, g_prev, alpha, &mut evals)?;
            return Some((a, fv, gv, evals));
        }
        if curvature_ok(&gt) {
            return Some((alpha, ft, gt, evals));
        }
        let dphi = dot_scaled(&gt, dir);
        if !dphi.is_negative() {
            let (a, fv, gv) = zoom(alpha, ft, gt, alpha_prev, &mut evals)?;
            return Some((a, fv, gv, evals));
        }
        alpha_prev = alpha;
        f_prev = ft;
        g_prev = gt;
        alpha *= 2.0;
        if !alpha.is_finite() {
            // Alpha overflowed: bracket against the last
            // finite probe instead of refusing.
            let (a, fv, gv) = zoom(alpha_prev, f_prev, g_prev, f64::MAX, &mut evals)?;
            return Some((a, fv, gv, evals));
        }
    }
    None
}

/// BFGS quasi-Newton minimisation with analytic gradient.
/// The inverse-Hessian approximation is kept positive
/// definite by the strong-Wolfe curvature condition; a
/// non-positive curvature pair (possible only through
/// rounding) resets the model to scaled identity rather than
/// corrupting it. Dimension capped at [`MAX_NLOPT_DIM`]
/// (dense `n × n` model); use [`lbfgs_minimize`] beyond that.
pub fn bfgs_minimize<F, G>(
    f: F,
    g: G,
    x0: &[f64],
    max_iter: usize,
    tol: f64,
) -> Option<QuasiNewtonResult>
where
    F: Fn(&[f64]) -> Option<f64>,
    G: Fn(&[f64]) -> Option<Vec<f64>>,
{
    check_opt_inputs(x0, max_iter, tol)?;
    let n = x0.len();
    let mut x = x0.to_vec();
    let mut fx = fin(f(&x)?)?;
    let mut grad = g(&x)?;
    if grad.len() != n || grad.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let mut evals = 1usize;
    // Inverse Hessian approximation, row-major.
    let mut h_inv: Vec<Vec<f64>> = (0..n)
        .map(|i| (0..n).map(|j| if i == j { 1.0 } else { 0.0 }).collect())
        .collect();
    let mut iterations = 0usize;
    let mut converged = norm2(&grad) <= tol;
    while !converged && iterations < max_iter {
        let mut dir: Vec<f64> = h_inv.iter().map(|row| -dot(row, &grad)).collect::<Vec<_>>();
        if dir.iter().any(|v| !v.is_finite()) || dot(&grad, &dir) >= 0.0 {
            // Model went bad: fall back to steepest descent.
            for (i, row) in h_inv.iter_mut().enumerate() {
                for (j, v) in row.iter_mut().enumerate() {
                    *v = if i == j { 1.0 } else { 0.0 };
                }
            }
            dir = grad.iter().map(|v| -v).collect();
        }
        let (alpha, f_new, g_new, used) = wolfe_line_search(&f, &g, &x, fx, &grad, &dir)?;
        evals += used;
        let s: Vec<f64> = dir.iter().map(|d| alpha * d).collect();
        let y: Vec<f64> = g_new.iter().zip(&grad).map(|(a, b)| a - b).collect();
        let ys = dot_scaled(&y, &s);
        let ys_floor = crate::numeric::ScaledFloat::from_f64(norm2(&s))
            .mul_f64(norm2(&y))
            .mul_f64(1e-14);
        if !ys.is_negative() && !ys.is_zero() && ys.cmp_abs(ys_floor) == std::cmp::Ordering::Greater
        {
            // BFGS inverse update:
            // H <- (I - rho s y^T) H (I - rho y s^T) + rho s s^T
            let rho = match scaled_ratio(crate::numeric::ScaledFloat::from_f64(1.0), ys) {
                Some(r) => r,
                None => {
                    // rho unrepresentable: keep the old model
                    // rather than corrupting it.
                    for i in 0..n {
                        x[i] += s[i];
                    }
                    fx = f_new;
                    grad = g_new;
                    iterations += 1;
                    converged = norm2(&grad) <= tol;
                    continue;
                }
            };
            let hy: Vec<f64> = h_inv.iter().map(|row| dot(row, &y)).collect();
            let yhy = dot(&y, &hy);
            let coeff = rho * rho * yhy + rho;
            // Extreme-scale curvature pairs: the update terms
            // are O(1) cancelling to H entries ~1e-200 (or
            // yHy overflows outright), so form the update in
            // BigFloat instead of refusing / corrupting H.
            // The trigger is exponent *spread* among s, y and
            // H, not absolute exponent (proof22): a rotated
            // quadratic with eigenvalue ratio 1e28 has s = O(1),
            // y = O(1e14) -- exponents under 50 -- yet f64
            // update rounding (~10 ulps in near-singular H)
            // killed the line search within 6 iterations.
            let exponents: Vec<i64> = s
                .iter()
                .chain(&y)
                .chain(h_inv.iter().flatten())
                .filter(|v| **v != 0.0)
                .map(|v| crate::numeric::ScaledFloat::from_f64(*v).exponent())
                .collect();
            let spread = match (exponents.iter().max(), exponents.iter().min()) {
                (Some(hi), Some(lo)) => hi - lo,
                _ => 0,
            };
            let extreme = spread > 40 || exponents.iter().any(|e| e.abs() > 200);
            if extreme || !coeff.is_finite() || hy.iter().any(|v| !v.is_finite()) {
                use crate::leap14::BigFloat;
                let prec = 1024usize;
                let bf = |v: f64| BigFloat::from_f64(v, prec);
                let ys_bf = {
                    let mut acc = BigFloat::zero(prec).unwrap();
                    for i in 0..n {
                        acc = acc
                            .add(&bf(y[i]).unwrap().mul(&bf(s[i]).unwrap()).unwrap())
                            .unwrap();
                    }
                    acc
                };
                let rho_bf = BigFloat::one(prec).unwrap().div(&ys_bf).unwrap();
                let hy_bf: Vec<BigFloat> = h_inv
                    .iter()
                    .map(|row| {
                        let mut acc = BigFloat::zero(prec).unwrap();
                        for j in 0..n {
                            acc = acc
                                .add(&bf(row[j]).unwrap().mul(&bf(y[j]).unwrap()).unwrap())
                                .unwrap();
                        }
                        acc
                    })
                    .collect();
                let yhy_bf = {
                    let mut acc = BigFloat::zero(prec).unwrap();
                    for i in 0..n {
                        acc = acc.add(&bf(y[i]).unwrap().mul(&hy_bf[i]).unwrap()).unwrap();
                    }
                    acc
                };
                let coeff_bf = rho_bf
                    .mul(&rho_bf)
                    .unwrap()
                    .mul(&yhy_bf)
                    .unwrap()
                    .add(&rho_bf)
                    .unwrap();
                let mut new_h = vec![vec![0.0; n]; n];
                let mut representable = true;
                for i in 0..n {
                    for j in 0..n {
                        let term = coeff_bf
                            .mul(&bf(s[i]).unwrap())
                            .unwrap()
                            .mul(&bf(s[j]).unwrap())
                            .unwrap()
                            .sub(
                                &rho_bf
                                    .mul(&bf(s[i]).unwrap())
                                    .unwrap()
                                    .mul(&hy_bf[j])
                                    .unwrap(),
                            )
                            .unwrap()
                            .sub(
                                &rho_bf
                                    .mul(&hy_bf[i])
                                    .unwrap()
                                    .mul(&bf(s[j]).unwrap())
                                    .unwrap(),
                            )
                            .unwrap();
                        match bf(h_inv[i][j]).unwrap().add(&term).unwrap().to_f64() {
                            Some(v) => new_h[i][j] = v,
                            None => representable = false,
                        }
                    }
                }
                if representable {
                    h_inv = new_h;
                }
                // Unrepresentable H entries: keep the old
                // model rather than refusing the whole solve.
            } else {
                for i in 0..n {
                    for j in 0..n {
                        h_inv[i][j] +=
                            coeff * s[i] * s[j] - rho * s[i] * hy[j] - rho * hy[i] * s[j];
                    }
                }
                if h_inv.iter().flatten().any(|v| !v.is_finite()) {
                    return None;
                }
            }
        }
        for i in 0..n {
            x[i] += s[i];
        }
        fx = f_new;
        grad = g_new;
        iterations += 1;
        converged = norm2(&grad) <= tol;
    }
    Some(QuasiNewtonResult {
        x,
        fx,
        grad_norm: norm2(&grad),
        iterations,
        evaluations: evals,
        converged,
    })
}

/// BFGS with a finite-difference gradient, for objectives
/// without an analytic gradient. Costs `2n` evaluations per
/// gradient; the result's `grad_norm` is the differenced one.
pub fn bfgs_minimize_numeric<F: Fn(&[f64]) -> Option<f64>>(
    f: F,
    x0: &[f64],
    max_iter: usize,
    tol: f64,
) -> Option<QuasiNewtonResult> {
    bfgs_minimize(&f, |x| finite_difference_gradient(&f, x), x0, max_iter, tol)
}

/// L-BFGS minimisation: the two-loop recursion over the last
/// `memory` curvature pairs, `O(memory · n)` per iteration
/// and no dense matrix — the right tool when `n` is large or
/// the objective is cheap. `memory` in `1..=50`.
pub fn lbfgs_minimize<F, G>(
    f: F,
    g: G,
    x0: &[f64],
    memory: usize,
    max_iter: usize,
    tol: f64,
) -> Option<QuasiNewtonResult>
where
    F: Fn(&[f64]) -> Option<f64>,
    G: Fn(&[f64]) -> Option<Vec<f64>>,
{
    check_opt_inputs(x0, max_iter, tol)?;
    if memory == 0 || memory > 50 {
        return None;
    }
    let n = x0.len();
    let mut x = x0.to_vec();
    let mut fx = fin(f(&x)?)?;
    let mut grad = g(&x)?;
    if grad.len() != n || grad.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let mut evals = 1usize;
    let mut s_hist: Vec<Vec<f64>> = Vec::new();
    let mut y_hist: Vec<Vec<f64>> = Vec::new();
    let mut iterations = 0usize;
    let mut converged = norm2(&grad) <= tol;
    while !converged && iterations < max_iter {
        // Two-loop recursion for dir = -H_k grad, in
        // BigFloat (proof22): alpha/beta/gamma were already
        // scaled-dot ratios (proof21), but the q/r updates
        // in raw f64 cancelled catastrophically at moderate
        // scales -- a rotated quadratic with eigenvalue ratio
        // 1e16 stalled at grad_norm 1.4e-5 although exact
        // two-loop arithmetic converges in 5 iterations.
        // memory <= 50 and n <= MAX_NLOPT_DIM bound the cost.
        let m = s_hist.len();
        let dir_bf = (|| -> Option<Vec<f64>> {
            use crate::leap14::BigFloat;
            let prec = 320usize;
            let bf = |v: f64| BigFloat::from_f64(v, prec);
            let dot_bf = |a: &[f64], b: &[BigFloat]| -> Option<BigFloat> {
                let mut acc = BigFloat::zero(prec)?;
                for (ai, bi) in a.iter().zip(b) {
                    if *ai != 0.0 {
                        acc = acc.add(&bf(*ai)?.mul(bi)?)?;
                    }
                }
                Some(acc)
            };
            let dot_ff = |a: &[f64], b: &[f64]| -> Option<BigFloat> {
                let mut acc = BigFloat::zero(prec)?;
                for (ai, bi) in a.iter().zip(b) {
                    if *ai != 0.0 && *bi != 0.0 {
                        acc = acc.add(&bf(*ai)?.mul(&bf(*bi)?)?)?;
                    }
                }
                Some(acc)
            };
            let mut q: Vec<BigFloat> = grad.iter().map(|v| bf(*v)).collect::<Option<Vec<_>>>()?;
            let mut alphas: Vec<BigFloat> = Vec::with_capacity(m);
            let mut ys_dots: Vec<BigFloat> = Vec::with_capacity(m);
            for i in (0..m).rev() {
                let ys = dot_ff(&y_hist[i], &s_hist[i])?;
                if ys.is_zero() {
                    return None;
                }
                let alpha = dot_bf(&s_hist[i], &q)?.div(&ys)?;
                for j in 0..n {
                    if y_hist[i][j] != 0.0 {
                        q[j] = q[j].sub(&alpha.mul(&bf(y_hist[i][j])?)?)?;
                    }
                }
                alphas.push(alpha);
                ys_dots.push(ys);
            }
            alphas.reverse();
            ys_dots.reverse();
            let gamma = if m > 0 {
                let yy = dot_ff(&y_hist[m - 1], &y_hist[m - 1])?;
                if yy.is_zero() {
                    return None;
                }
                dot_ff(&s_hist[m - 1], &y_hist[m - 1])?.div(&yy)?
            } else {
                BigFloat::one(prec)?
            };
            if gamma.signum() <= 0 {
                return None;
            }
            let mut r: Vec<BigFloat> =
                q.iter().map(|v| gamma.mul(v)).collect::<Option<Vec<_>>>()?;
            for i in 0..m {
                let beta = dot_bf(&y_hist[i], &r)?.div(&ys_dots[i])?;
                let coeff = alphas[i].sub(&beta)?;
                for j in 0..n {
                    if s_hist[i][j] != 0.0 {
                        r[j] = r[j].add(&coeff.mul(&bf(s_hist[i][j])?)?)?;
                    }
                }
            }
            r.iter()
                .map(|v| v.neg().to_f64())
                .collect::<Option<Vec<f64>>>()
        })();
        let mut dir: Vec<f64> = match dir_bf {
            Some(d) => d,
            None => {
                // Unrepresentable direction / degenerate pair:
                // reset to steepest descent rather than refuse.
                s_hist.clear();
                y_hist.clear();
                grad.iter().map(|v| -v).collect()
            }
        };
        if dir.iter().any(|v| !v.is_finite()) || dot(&grad, &dir) >= 0.0 {
            s_hist.clear();
            y_hist.clear();
            dir = grad.iter().map(|v| -v).collect();
        }
        let (alpha, f_new, g_new, used) = wolfe_line_search(&f, &g, &x, fx, &grad, &dir)?;
        evals += used;
        let s: Vec<f64> = dir.iter().map(|d| alpha * d).collect();
        let y: Vec<f64> = g_new.iter().zip(&grad).map(|(a, b)| a - b).collect();
        let ys = dot_scaled(&y, &s);
        let ys_floor = crate::numeric::ScaledFloat::from_f64(norm2(&s))
            .mul_f64(norm2(&y))
            .mul_f64(1e-14);
        if !ys.is_negative() && !ys.is_zero() && ys.cmp_abs(ys_floor) == std::cmp::Ordering::Greater
        {
            s_hist.push(s.clone());
            y_hist.push(y);
            if s_hist.len() > memory {
                s_hist.remove(0);
                y_hist.remove(0);
            }
        }
        for i in 0..n {
            x[i] += s[i];
        }
        fx = f_new;
        grad = g_new;
        iterations += 1;
        converged = norm2(&grad) <= tol;
    }
    Some(QuasiNewtonResult {
        x,
        fx,
        grad_norm: norm2(&grad),
        iterations,
        evaluations: evals,
        converged,
    })
}

/// Outcome of a Levenberg–Marquardt least-squares solve.
#[derive(Clone, Debug, PartialEq)]
pub struct LevenbergResult {
    /// Best parameters found.
    pub x: Vec<f64>,
    /// Residual vector at `x`.
    pub residuals: Vec<f64>,
    /// `0.5 * ||residuals||^2`.
    pub cost: f64,
    /// Iterations performed.
    pub iterations: usize,
    /// True when the gradient `J^T r` met the tolerance.
    pub converged: bool,
}

/// Dense linear solve in scaled arithmetic (partial
/// pivoting by magnitude): entries and rhs may lie far
/// outside f64 range although the solution is ordinary.
fn solve_scaled(
    a: &[Vec<crate::numeric::ScaledFloat>],
    b: &[crate::numeric::ScaledFloat],
) -> Option<Vec<crate::numeric::ScaledFloat>> {
    use std::cmp::Ordering;
    let n = b.len();
    if n == 0 || a.len() != n || a.iter().any(|r| r.len() != n) {
        return None;
    }
    let mut m: Vec<Vec<crate::numeric::ScaledFloat>> = a.to_vec();
    let mut x: Vec<crate::numeric::ScaledFloat> = b.to_vec();
    for col in 0..n {
        let mut pivot = col;
        for row in col + 1..n {
            if m[row][col].cmp_abs(m[pivot][col]) == Ordering::Greater {
                pivot = row;
            }
        }
        if m[pivot][col].is_zero() || !m[pivot][col].is_finite() {
            return None;
        }
        m.swap(col, pivot);
        x.swap(col, pivot);
        let d = m[col][col];
        for row in col + 1..n {
            let f = m[row][col].div(d);
            if !f.is_zero() {
                for k in col..n {
                    m[row][k] = m[row][k].sub(f.mul(m[col][k]));
                }
                x[row] = x[row].sub(f.mul(x[col]));
            }
        }
    }
    let mut out = vec![crate::numeric::ScaledFloat::zero(); n];
    for col in (0..n).rev() {
        let mut sum = x[col];
        for k in col + 1..n {
            sum = sum.sub(m[col][k].mul(out[k]));
        }
        out[col] = sum.div(m[col][col]);
        if !out[col].is_finite() {
            return None;
        }
    }
    Some(out)
}

/// Levenberg–Marquardt nonlinear least squares: minimise
/// `0.5 ||r(x)||^2` given residuals `r` and Jacobian `J`
/// (rows = residuals). Marquardt diagonal scaling
/// (`J^T J + lambda diag(J^T J)`) interpolates between
/// Gauss–Newton near the solution and gradient descent far
/// from it; `lambda` adapts by the actual/predicted reduction
/// ratio. Requires at least as many residuals as parameters
/// is *not* imposed — underdetermined systems still get the
/// damped step, which is the minimum-norm-flavoured one.
///
/// Columns of J are equilibrated by exact powers of two and
/// the normal equations, cost and gradient norm are formed
/// in scaled arithmetic (proof21): raw J^T J overflowed at
/// |J| ~ 1e200 (refusal) and underflowed at |J| ~ 1e-200,
/// where J^T r read exactly 0 at the start point and the
/// solve reported false `converged` 3 units from the root;
/// the absolute 1e-12 damping floor likewise swamped a
/// 1e-300 column beside a 1e300 one. `tol` still applies to
/// the original ||J^T r||. Scaled cost comparisons let the
/// iteration traverse a region whose cost is past f64 range
/// toward a finite optimum, but a final cost that is itself
/// unrepresentable still refuses (proof8 contract).
pub fn levenberg_marquardt<R, J>(
    residuals: R,
    jacobian: J,
    x0: &[f64],
    max_iter: usize,
    tol: f64,
) -> Option<LevenbergResult>
where
    R: Fn(&[f64]) -> Option<Vec<f64>>,
    J: Fn(&[f64]) -> Option<Vec<Vec<f64>>>,
{
    use crate::numeric::ScaledFloat;
    use std::cmp::Ordering;
    check_opt_inputs(x0, max_iter, tol)?;
    let n = x0.len();
    let mut x = x0.to_vec();
    let mut r = residuals(&x)?;
    if r.is_empty() || r.len() > MAX_NLOPT_DIM * 4 || r.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let m = r.len();
    let cost_of = |r: &[f64]| {
        r.iter()
            .fold(ScaledFloat::zero(), |acc, v| {
                let s = ScaledFloat::from_f64(*v);
                acc.add(s.mul(s))
            })
            .mul_f64(0.5)
    };
    let mut cost = cost_of(&r);
    let mut lambda = 1e-3f64;
    let mut iterations = 0usize;
    let mut converged = false;
    while iterations < max_iter {
        let jac = jacobian(&x)?;
        if jac.len() != m || jac.iter().any(|row| row.len() != n) {
            return None;
        }
        if jac.iter().flatten().any(|v| !v.is_finite()) {
            return None;
        }
        // Column equilibration shifts (exact powers of two).
        let shifts: Vec<i64> = (0..n)
            .map(|j| {
                let col_max = jac.iter().fold(0.0f64, |acc, row| acc.max(row[j].abs()));
                if col_max > 0.0 {
                    -ScaledFloat::from_f64(col_max).exponent()
                } else {
                    0
                }
            })
            .collect();
        let js: Vec<Vec<ScaledFloat>> = jac
            .iter()
            .map(|row| {
                (0..n)
                    .map(|j| ScaledFloat::from_f64(row[j]).shifted(shifts[j]))
                    .collect()
            })
            .collect();
        // Normal equations and gradient in scaled arithmetic.
        let mut jtj = vec![vec![ScaledFloat::zero(); n]; n];
        let mut jtr = vec![ScaledFloat::zero(); n];
        for row in 0..m {
            for i in 0..n {
                jtr[i] = jtr[i].add(js[row][i].mul_f64(r[row]));
                for j in 0..n {
                    jtj[i][j] = jtj[i][j].add(js[row][i].mul(js[row][j]));
                }
            }
        }
        // Original gradient norm: jtr_j = 2^-shift_j * jtr'_j.
        let grad_sq = (0..n).fold(ScaledFloat::zero(), |acc, j| {
            let g = jtr[j].shifted(-shifts[j]);
            acc.add(g.mul(g))
        });
        let tol_sq = ScaledFloat::from_f64(tol).mul_f64(tol);
        if grad_sq.cmp_abs(tol_sq) != Ordering::Greater {
            converged = true;
            break;
        }
        let mut accepted = false;
        for _ in 0..50 {
            let mut damped = jtj.clone();
            for i in 0..n {
                let diag = if jtj[i][i].is_zero() {
                    ScaledFloat::from_f64(1.0)
                } else {
                    jtj[i][i]
                };
                damped[i][i] = damped[i][i].add(diag.mul_f64(lambda));
            }
            let neg_g: Vec<ScaledFloat> = jtr.iter().map(|v| v.neg()).collect();
            let step_scaled = match solve_scaled(&damped, &neg_g) {
                Some(s) => s,
                None => {
                    lambda *= 10.0;
                    if lambda > 1e12 {
                        return None;
                    }
                    continue;
                }
            };
            // Unscale the step: step_j = 2^shift_j * step'_j.
            let step: Option<Vec<f64>> = (0..n)
                .map(|j| step_scaled[j].shifted(shifts[j]).to_f64())
                .collect();
            let step = match step {
                Some(s) => s,
                None => {
                    lambda *= 10.0;
                    if lambda > 1e12 {
                        return None;
                    }
                    continue;
                }
            };
            let mut x_new = Vec::with_capacity(n);
            let mut ok = true;
            for i in 0..n {
                match fin(x[i] + step[i]) {
                    Some(v) => x_new.push(v),
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                lambda *= 10.0;
                continue;
            }
            let r_new = match residuals(&x_new) {
                Some(v) if v.len() == m && v.iter().all(|t| t.is_finite()) => v,
                _ => {
                    lambda *= 10.0;
                    if lambda > 1e12 {
                        return None;
                    }
                    continue;
                }
            };
            let cost_new = cost_of(&r_new);
            if cost_new.cmp_abs(cost) == Ordering::Less {
                // Predicted reduction for the gain ratio, in
                // scaled (equilibrated) coordinates, where it
                // equals the original-coordinate value.
                let mut pred = ScaledFloat::zero();
                for i in 0..n {
                    let mut jtj_step = ScaledFloat::zero();
                    for j in 0..n {
                        jtj_step = jtj_step.add(jtj[i][j].mul(step_scaled[j]));
                    }
                    pred = pred.sub(
                        step_scaled[i]
                            .mul(jtr[i])
                            .add(step_scaled[i].mul(jtj_step).mul_f64(0.5)),
                    );
                }
                let rho = if !pred.is_negative() && !pred.is_zero() {
                    scaled_ratio(cost.sub(cost_new), pred).unwrap_or(1.0)
                } else {
                    1.0
                };
                x = x_new;
                r = r_new;
                cost = cost_new;
                accepted = true;
                if rho > 0.75 {
                    lambda = (lambda / 3.0).max(1e-12);
                } else if rho < 0.25 {
                    lambda *= 2.0;
                }
                break;
            }
            lambda *= 10.0;
            if lambda > 1e12 {
                break;
            }
        }
        iterations += 1;
        if !accepted {
            // No damped step improves: at a (possibly local)
            // minimum to working precision. Report honestly
            // via converged only if the gradient is small.
            break;
        }
    }
    Some(LevenbergResult {
        x,
        residuals: r,
        cost: cost.to_f64()?,
        iterations,
        converged,
    })
}

/// Powell's direction-set method (derivative-free): cyclic
/// line minimisations along a set of directions that is
/// progressively replaced by the net displacement, building
/// conjugate directions on quadratics without ever evaluating
/// a gradient. Line searches are Brent-style parabolic/golden
/// searches on a bracket grown from the current point.
/// `grad_norm` in the result is a finite-difference gradient
/// at the answer, for comparability with BFGS.
pub fn powell_minimize<F: Fn(&[f64]) -> Option<f64>>(
    f: F,
    x0: &[f64],
    max_iter: usize,
    tol: f64,
) -> Option<QuasiNewtonResult> {
    check_opt_inputs(x0, max_iter, tol)?;
    let n = x0.len();
    let mut x = x0.to_vec();
    let mut fx = fin(f(&x)?)?;
    let mut evals = 1usize;
    let mut dirs: Vec<Vec<f64>> = (0..n)
        .map(|i| (0..n).map(|j| if i == j { 1.0 } else { 0.0 }).collect())
        .collect();

    // Line minimisation along dir from x: bracket by expansion
    // then golden-section. Returns (alpha, f_new, evals).
    // Alpha is uncapped and the first probe shrinks into the
    // objective's domain (proof21: the 1e8 bracket cap
    // refused a minimiser at 1e12, and a fixed alpha = 1
    // probe refused an objective defined only on
    // [-1e-6, 1e-6]); an evaluation failure during expansion
    // brackets against the domain boundary.
    fn line_min<F: Fn(&[f64]) -> Option<f64>>(
        f: &F,
        x: &[f64],
        fx: f64,
        dir: &[f64],
    ) -> Option<(f64, f64, usize)> {
        let mut evals = 0usize;
        let phi = |alpha: f64, evals: &mut usize| -> Option<f64> {
            let mut xt = Vec::with_capacity(x.len());
            for i in 0..x.len() {
                xt.push(fin(x[i] + alpha * dir[i])?);
            }
            *evals += 1;
            fin(f(&xt)?)
        };
        // First probe: shrink alpha = 1 into the domain.
        let mut step = 1.0;
        let mut fb = phi(step, &mut evals);
        while fb.is_none() {
            step *= 0.5;
            if step == 0.0 {
                return None;
            }
            fb = phi(step, &mut evals);
        }
        let mut fb = fb.unwrap();
        let mut a = 0.0;
        let mut fa = fx;
        let mut b = step;
        if fb > fa {
            // Try the other way before concluding.
            match phi(-step, &mut evals) {
                Some(f_neg) if f_neg < fa => {
                    b = -step;
                    fb = f_neg;
                }
                Some(f_neg) => {
                    // Minimum bracketed in (-step, step).
                    a = -step;
                    fa = f_neg;
                }
                None => {
                    // Domain ends on the negative side within
                    // one step; bracket (0, step) still holds
                    // a descent-free interval to search.
                    a = 0.0;
                    fa = fx;
                }
            }
        }
        if fb < fa {
            loop {
                let c = b + 1.618_034 * (b - a);
                if !c.is_finite() {
                    // Bracket against the last finite probe.
                    let (lo, hi) = if a < b { (a, f64::MAX) } else { (f64::MIN, a) };
                    return golden(f, x, dir, lo, hi, evals);
                }
                match phi(c, &mut evals) {
                    Some(fc) if fc < fb => {
                        a = b;
                        b = c;
                        fb = fc;
                        if evals > 2400 {
                            return None;
                        }
                    }
                    _ => {
                        // Function rose, or the domain ended:
                        // bracket is (min(a,c), max(a,c)) with
                        // b inside.
                        let (lo, hi) = if a < c { (a, c) } else { (c, a) };
                        return golden(f, x, dir, lo, hi, evals);
                    }
                }
            }
        }
        golden(f, x, dir, a.min(b), a.max(b), evals)
    }

    fn golden<F: Fn(&[f64]) -> Option<f64>>(
        f: &F,
        x: &[f64],
        dir: &[f64],
        mut lo: f64,
        mut hi: f64,
        mut evals: usize,
    ) -> Option<(f64, f64, usize)> {
        let phi = |alpha: f64, evals: &mut usize| -> Option<f64> {
            let mut xt = Vec::with_capacity(x.len());
            for i in 0..x.len() {
                xt.push(fin(x[i] + alpha * dir[i])?);
            }
            *evals += 1;
            fin(f(&xt)?)
        };
        // Undefined points read as +inf so the bracket shrinks
        // away from the domain boundary; the returned point
        // itself is verified defined below.
        let phi_inf =
            |alpha: f64, evals: &mut usize| -> f64 { phi(alpha, evals).unwrap_or(f64::INFINITY) };
        let gr = (5.0f64.sqrt() - 1.0) / 2.0;
        let mut c = hi - gr * (hi - lo);
        let mut d = lo + gr * (hi - lo);
        if !c.is_finite() || !d.is_finite() {
            // Bracket endpoints at f64 extremes: probe by
            // halving toward the finite side instead.
            c = lo / 2.0 + hi / 2.0;
            d = c;
        }
        let mut fc = phi_inf(c, &mut evals);
        let mut fd = phi_inf(d, &mut evals);
        for _ in 0..600 {
            // Relative width floor (proof21: the absolute
            // 1e-12 floor stopped three orders above a
            // 1e-9-scale minimiser).
            if hi - lo <= 4.0 * f64::EPSILON * lo.abs().max(hi.abs()).max(1e-300) {
                break;
            }
            if fc < fd {
                hi = d;
                d = c;
                fd = fc;
                c = hi - gr * (hi - lo);
                fc = phi_inf(c, &mut evals);
            } else {
                lo = c;
                c = d;
                fc = fd;
                d = lo + gr * (hi - lo);
                fd = phi_inf(d, &mut evals);
            }
        }
        // Best defined point among the final probes/midpoint.
        let mid = lo / 2.0 + hi / 2.0;
        let mut best: Option<(f64, f64)> = None;
        for alpha in [mid, c, d, lo, hi] {
            if let Some(fv) = phi(alpha, &mut evals) {
                if best.is_none_or(|(_, bf)| fv < bf) {
                    best = Some((alpha, fv));
                }
            }
        }
        let (alpha, fv) = best?;
        Some((alpha, fv, evals))
    }

    let mut iterations = 0usize;
    let mut converged = false;
    while iterations < max_iter {
        let x_start = x.clone();
        let f_start = fx;
        let mut biggest_drop = 0.0;
        let mut biggest_idx = 0usize;
        for i in 0..n {
            let (alpha, f_new, used) = line_min(&f, &x, fx, &dirs[i])?;
            evals += used;
            if f_new < fx {
                if fx - f_new > biggest_drop {
                    biggest_drop = fx - f_new;
                    biggest_idx = i;
                }
                for j in 0..n {
                    x[j] += alpha * dirs[i][j];
                }
                fx = f_new;
            }
        }
        iterations += 1;
        let displacement: Vec<f64> = x.iter().zip(&x_start).map(|(a, b)| a - b).collect();
        let step_norm = norm2(&displacement);
        if step_norm <= tol * (1.0 + norm2(&x)) && (f_start - fx).abs() <= tol {
            converged = true;
            break;
        }
        // Powell's replacement test (guards against linearly
        // dependent direction sets).
        let mut x_extrap: Vec<f64> = x.iter().zip(&displacement).map(|(a, d)| a + d).collect();
        if x_extrap.iter().any(|v| !v.is_finite()) {
            break;
        }
        let f_extrap = match f(&x_extrap) {
            Some(v) if v.is_finite() => v,
            _ => break,
        };
        evals += 1;
        let replace = f_extrap < f_start
            && 2.0 * (f_start - 2.0 * fx + f_extrap) * (f_start - fx - biggest_drop).powi(2)
                < biggest_drop * (f_start - f_extrap).powi(2);
        if replace && step_norm > 0.0 {
            let (alpha, f_new, used) = line_min(&f, &x, fx, &displacement)?;
            evals += used;
            if f_new < fx {
                for j in 0..n {
                    x[j] += alpha * displacement[j];
                }
                fx = f_new;
            }
            dirs[biggest_idx] = displacement.iter().map(|d| d / step_norm).collect();
            // Keep the new direction last (rotate).
            let new_dir = dirs.remove(biggest_idx);
            dirs.push(new_dir);
        }
        let _ = &mut x_extrap;
    }
    let grad = finite_difference_gradient(&f, &x)?;
    Some(QuasiNewtonResult {
        x,
        fx,
        grad_norm: norm2(&grad),
        iterations,
        evaluations: evals,
        converged,
    })
}

// =====================================================================
// Computational geometry: Delaunay / Voronoi / triangulation / clipping
// =====================================================================

/// Most points in a Voronoi construction (the half-plane
/// construction is `O(n^2)` in the point count).
pub const MAX_VORONOI_POINTS: usize = 2_000;
/// Largest coordinate magnitude accepted by the geometry
/// code: incircle determinants raise coordinates to the
/// fourth power, and past this the `f64` tests stop being
/// meaningful rather than merely imprecise.
pub const MAX_COORDINATE: f64 = 1e9;

fn check_points(points: &[Point], max: usize) -> Option<()> {
    if points.is_empty() || points.len() > max {
        return None;
    }
    if points.iter().any(|p| {
        !p.x.is_finite()
            || !p.y.is_finite()
            || p.x.abs() > MAX_COORDINATE
            || p.y.abs() > MAX_COORDINATE
    }) {
        return None;
    }
    Some(())
}

fn cross2(o: Point, a: Point, b: Point) -> f64 {
    (a.x - o.x) * (b.y - o.y) - (a.y - o.y) * (b.x - o.x)
}

/// Circumcentre and circumradius of triangle `abc`. `None`
/// for collinear (or coincident) points — the circumcircle
/// is genuinely undefined there, not a huge finite circle.
pub fn circumcircle(a: Point, b: Point, c: Point) -> Option<(Point, f64)> {
    check_points(&[a, b, c], 3)?;
    // Translate to `a` and scale by the largest offset:
    // untranslated squared coordinates cancel for a small
    // triangle far from the origin, and underflow for a
    // tiny one.
    let (bx, by) = (b.x - a.x, b.y - a.y);
    let (cx, cy) = (c.x - a.x, c.y - a.y);
    let scale = bx.abs().max(by.abs()).max(cx.abs()).max(cy.abs());
    if scale == 0.0 {
        return None;
    }
    let (bx, by, cx, cy) = (bx / scale, by / scale, cx / scale, cy / scale);
    let d = 2.0 * (bx * cy - by * cx);
    if d == 0.0 || !d.is_finite() {
        return None;
    }
    let b2 = bx * bx + by * by;
    let c2 = cx * cx + cy * cy;
    let ux = (cy * b2 - by * c2) / d;
    let uy = (bx * c2 - cx * b2) / d;
    let centre = Point {
        x: fin(a.x + ux * scale)?,
        y: fin(a.y + uy * scale)?,
    };
    let radius = fin(centre.distance(a))?;
    Some((centre, radius))
}

/// Barycentric coordinates of `p` with respect to triangle
/// `abc`: `(alpha, beta, gamma)` with
/// `p = alpha a + beta b + gamma c`, `alpha+beta+gamma = 1`.
/// Negative components mean `p` is outside, opposite that
/// vertex — returned honestly, not clamped. `None` for a
/// degenerate triangle.
pub fn barycentric_coordinates(p: Point, a: Point, b: Point, c: Point) -> Option<(f64, f64, f64)> {
    check_points(&[p, a, b, c], 4)?;
    // Scale all offsets by their largest magnitude: the
    // coordinates are scale-invariant, but raw cross
    // products underflow for a tiny triangle.
    let pts = [p, a, b, c];
    let scale = pts
        .iter()
        .flat_map(|q| [(q.x - a.x).abs(), (q.y - a.y).abs()])
        .fold(0.0f64, f64::max);
    if scale == 0.0 {
        return None;
    }
    let rel = |q: Point| Point {
        x: (q.x - a.x) / scale,
        y: (q.y - a.y) / scale,
    };
    let (p, a, b, c) = (rel(p), rel(a), rel(b), rel(c));
    let denom = cross2(a, b, c);
    if denom == 0.0 || !denom.is_finite() {
        return None;
    }
    let alpha = cross2(p, b, c) / denom;
    let beta = cross2(a, p, c) / denom;
    let gamma = cross2(a, b, p) / denom;
    Some((fin(alpha)?, fin(beta)?, fin(gamma)?))
}

/// Incircle determinant: for a counter-clockwise triangle
/// `abc`, positive iff `d` lies strictly inside its
/// circumcircle. Translated to `d` for numerical stability.
fn incircle(a: Point, b: Point, c: Point, d: Point) -> f64 {
    let ax = a.x - d.x;
    let ay = a.y - d.y;
    let bx = b.x - d.x;
    let by = b.y - d.y;
    let cx = c.x - d.x;
    let cy = c.y - d.y;
    let a2 = ax * ax + ay * ay;
    let b2 = bx * bx + by * by;
    let c2 = cx * cx + cy * cy;
    ax * (by * c2 - b2 * cy) - ay * (bx * c2 - b2 * cx) + a2 * (bx * cy - by * cx)
}

/// Translate to the bounding-box corner and scale by the
/// span, so orientation/incircle determinants neither
/// underflow (a 1e-200 square read as collinear) nor
/// overflow at extreme coordinates. Indices are unchanged.
fn normalized_points(points: &[Point]) -> Vec<Point> {
    let (mut min_x, mut min_y) = (f64::INFINITY, f64::INFINITY);
    let (mut max_x, mut max_y) = (f64::NEG_INFINITY, f64::NEG_INFINITY);
    for p in points {
        min_x = min_x.min(p.x);
        min_y = min_y.min(p.y);
        max_x = max_x.max(p.x);
        max_y = max_y.max(p.y);
    }
    let span = (max_x - min_x).max(max_y - min_y);
    if !(span > 0.0) || !span.is_finite() {
        return points.to_vec();
    }
    points
        .iter()
        .map(|p| Point {
            x: (p.x - min_x) / span,
            y: (p.y - min_y) / span,
        })
        .collect()
}

/// Delaunay triangulation of a point set by Bowyer–Watson
/// insertion: triangles are index triples into `points`,
/// counter-clockwise, with the empty-circumcircle property.
/// Exact duplicate points are refused (they have no
/// well-defined triangulation); fewer than 3 points is
/// refused; an all-collinear set honestly returns an empty
/// triangulation. Cocircular quadruples may take either
/// diagonal — both satisfy the Delaunay condition.
pub fn delaunay_triangulation(points: &[Point]) -> Option<Vec<[usize; 3]>> {
    check_points(points, MAX_GEOM_POINTS)?;
    let scaled = normalized_points(points);
    let points = &scaled[..];
    let n = points.len();
    if n < 3 {
        return None;
    }
    // Reject exact duplicates (sorted scan).
    let mut sorted: Vec<(u64, u64)> = points
        .iter()
        .map(|p| ((p.x + 0.0).to_bits(), (p.y + 0.0).to_bits()))
        .collect();
    sorted.sort_unstable();
    if sorted.windows(2).any(|w| w[0] == w[1]) {
        return None;
    }
    // All collinear?
    let p0 = points[0];
    let p1 = *points.iter().max_by(|a, b| {
        a.distance(p0)
            .partial_cmp(&b.distance(p0))
            .unwrap_or(std::cmp::Ordering::Equal)
    })?;
    if points.iter().all(|&p| cross2(p0, p1, p) == 0.0) {
        return Some(Vec::new());
    }
    // Supertriangle comfortably containing the bounding box.
    let (mut min_x, mut min_y) = (f64::INFINITY, f64::INFINITY);
    let (mut max_x, mut max_y) = (f64::NEG_INFINITY, f64::NEG_INFINITY);
    for p in points {
        min_x = min_x.min(p.x);
        min_y = min_y.min(p.y);
        max_x = max_x.max(p.x);
        max_y = max_y.max(p.y);
    }
    let cx = 0.5 * (min_x + max_x);
    let cy = 0.5 * (min_y + max_y);
    let r = ((max_x - min_x).max(max_y - min_y) * 10.0).max(1.0);
    let mut pts: Vec<Point> = points.to_vec();
    pts.push(Point {
        x: cx - 2.0 * r,
        y: cy - r,
    });
    pts.push(Point {
        x: cx,
        y: cy + 2.0 * r,
    });
    pts.push(Point {
        x: cx + 2.0 * r,
        y: cy - r,
    });
    if pts.iter().any(|p| !p.x.is_finite() || !p.y.is_finite()) {
        return None;
    }
    let orient = |pts: &[Point], t: [usize; 3]| cross2(pts[t[0]], pts[t[1]], pts[t[2]]);
    let mut tris: Vec<[usize; 3]> = vec![[n, n + 1, n + 2]];
    if orient(&pts, tris[0]) < 0.0 {
        tris[0].swap(1, 2);
    }
    for idx in 0..n {
        let p = pts[idx];
        // Cavity: triangles whose circumcircle contains p.
        let mut cavity: Vec<[usize; 3]> = Vec::new();
        let mut kept: Vec<[usize; 3]> = Vec::with_capacity(tris.len());
        for t in tris.drain(..) {
            if incircle(pts[t[0]], pts[t[1]], pts[t[2]], p) > 0.0 {
                cavity.push(t);
            } else {
                kept.push(t);
            }
        }
        if cavity.is_empty() {
            return None; // p outside supertriangle: cannot happen
        }
        // Boundary edges of the cavity (directed, appearing once).
        let mut boundary: Vec<(usize, usize)> = Vec::new();
        for t in &cavity {
            for e in [(t[0], t[1]), (t[1], t[2]), (t[2], t[0])] {
                if let Some(pos) = boundary.iter().position(|&b| b == (e.1, e.0)) {
                    boundary.remove(pos);
                } else {
                    boundary.push(e);
                }
            }
        }
        for (a, b) in boundary {
            let t = [a, b, idx];
            if orient(&pts, t).abs() > 0.0 {
                kept.push(t);
            }
        }
        tris = kept;
        if tris.len() > 4 * n + 16 {
            return None; // structural invariant broken
        }
    }
    let mut out: Vec<[usize; 3]> = Vec::new();
    for t in tris {
        if t.iter().any(|&i| i >= n) {
            continue;
        }
        if orient(&pts, t) == 0.0 {
            continue;
        }
        let mut t = t;
        if orient(&pts, t) < 0.0 {
            t.swap(1, 2);
        }
        out.push(t);
    }
    Some(out)
}

/// Verify the Delaunay empty-circle property of a candidate
/// triangulation (every triangle counter-clockwise or
/// clockwise consistently oriented by absolute test, no other
/// point strictly inside any circumcircle). Indices out of
/// range or repeated within a triangle are refused (`None`);
/// a merely wrong triangulation returns `Some(false)`.
pub fn delaunay_is_valid(points: &[Point], tris: &[[usize; 3]]) -> Option<bool> {
    check_points(points, MAX_GEOM_POINTS)?;
    let scaled = normalized_points(points);
    let points = &scaled[..];
    if tris.len() > 4 * points.len() + 16 {
        return None;
    }
    for t in tris {
        if t.iter().any(|&i| i >= points.len()) || t[0] == t[1] || t[1] == t[2] || t[0] == t[2] {
            return None;
        }
        let (a, b, c) = (points[t[0]], points[t[1]], points[t[2]]);
        let area2 = cross2(a, b, c);
        if area2 == 0.0 {
            return Some(false);
        }
        let (a, b, c) = if area2 < 0.0 { (a, c, b) } else { (a, b, c) };
        for (i, &p) in points.iter().enumerate() {
            if i == t[0] || i == t[1] || i == t[2] {
                continue;
            }
            // Relative tolerance: cocircular points are legal.
            let det = incircle(a, b, c, p);
            // No absolute floor: points are prescaled to unit
            // span, and a 1.0 floor waved through a centre
            // point strictly inside the circumcircle of a
            // 1e-10 square.
            let scale = a.distance(p) * b.distance(p) * c.distance(p);
            if det > 1e-9 * scale * scale {
                return Some(false);
            }
        }
    }
    // Coverage: the empty-circle check alone vacuously
    // accepts an empty or partial triangle set. A real
    // triangulation uses every point, is edge-manifold
    // (each undirected edge in one or two triangles, the
    // single ones on the convex hull), and its triangle
    // areas sum to the hull area.
    {
        let mut sorted: Vec<(u64, u64)> = points
            .iter()
            .map(|p| ((p.x + 0.0).to_bits(), (p.y + 0.0).to_bits()))
            .collect();
        sorted.sort_unstable();
        if sorted.windows(2).any(|w| w[0] == w[1]) {
            return Some(false);
        }
    }
    // Convex hull (monotone chain, extreme points only).
    let hull: Vec<Point> = {
        let mut idx: Vec<usize> = (0..points.len()).collect();
        idx.sort_by(|&a, &b| {
            points[a]
                .x
                .total_cmp(&points[b].x)
                .then(points[a].y.total_cmp(&points[b].y))
        });
        let mut lower: Vec<usize> = Vec::new();
        for &i in &idx {
            while lower.len() >= 2
                && cross2(
                    points[lower[lower.len() - 2]],
                    points[lower[lower.len() - 1]],
                    points[i],
                ) <= 0.0
            {
                lower.pop();
            }
            lower.push(i);
        }
        let mut upper: Vec<usize> = Vec::new();
        for &i in idx.iter().rev() {
            while upper.len() >= 2
                && cross2(
                    points[upper[upper.len() - 2]],
                    points[upper[upper.len() - 1]],
                    points[i],
                ) <= 0.0
            {
                upper.pop();
            }
            upper.push(i);
        }
        lower.pop();
        upper.pop();
        lower.into_iter().chain(upper).map(|i| points[i]).collect()
    };
    let hull_area = if hull.len() < 3 {
        0.0
    } else {
        signed_area2(&hull).abs() / 2.0
    };
    if hull_area == 0.0 {
        // All collinear (or fewer than 3 points): the empty
        // triangulation is the honest one.
        return Some(tris.is_empty());
    }
    if tris.is_empty() {
        return Some(false);
    }
    let mut used = vec![false; points.len()];
    let mut edge_counts: std::collections::BTreeMap<(usize, usize), usize> =
        std::collections::BTreeMap::new();
    let mut area_sum = 0.0f64;
    for t in tris {
        for &i in t {
            used[i] = true;
        }
        area_sum += cross2(points[t[0]], points[t[1]], points[t[2]]).abs() / 2.0;
        for (a, b) in [(t[0], t[1]), (t[1], t[2]), (t[2], t[0])] {
            *edge_counts.entry((a.min(b), a.max(b))).or_insert(0) += 1;
        }
    }
    if used.iter().any(|&u| !u) {
        return Some(false);
    }
    if (area_sum - hull_area).abs() > 1e-9 * hull_area + 1e-12 {
        return Some(false);
    }
    for (&(a, b), &count) in &edge_counts {
        if count > 2 {
            return Some(false);
        }
        if count == 1 {
            // Boundary edge: its midpoint must lie on a
            // hull segment.
            let mid = Point {
                x: 0.5 * (points[a].x + points[b].x),
                y: 0.5 * (points[a].y + points[b].y),
            };
            let on_hull = (0..hull.len()).any(|i| {
                let h0 = hull[i];
                let h1 = hull[(i + 1) % hull.len()];
                let seg_len = h0.distance(h1);
                cross2(h0, h1, mid).abs() <= 1e-9 * seg_len.max(1e-300)
                    && mid.x >= h0.x.min(h1.x) - 1e-9
                    && mid.x <= h0.x.max(h1.x) + 1e-9
                    && mid.y >= h0.y.min(h1.y) - 1e-9
                    && mid.y <= h0.y.max(h1.y) + 1e-9
            });
            if !on_hull {
                return Some(false);
            }
        }
    }
    Some(true)
}

/// Voronoi cells of `points`, each clipped to the axis-aligned
/// box `[lo, hi]`, by successive half-plane (bisector)
/// clipping. Cell `i` is the (possibly empty, if `points[i]`
/// lies far outside the box) convex polygon of locations in
/// the box nearest to `points[i]`; vertices are
/// counter-clockwise. Duplicate points are refused — their
/// cells are not well-defined. Cost is `O(n^2)` half-planes,
/// hence [`MAX_VORONOI_POINTS`].
pub fn voronoi_cells(points: &[Point], lo: Point, hi: Point) -> Option<Vec<Vec<Point>>> {
    check_points(points, MAX_VORONOI_POINTS)?;
    check_points(&[lo, hi], 2)?;
    if lo.x >= hi.x || lo.y >= hi.y {
        return None;
    }
    let mut sorted: Vec<(u64, u64)> = points
        .iter()
        .map(|p| ((p.x + 0.0).to_bits(), (p.y + 0.0).to_bits()))
        .collect();
    sorted.sort_unstable();
    if sorted.windows(2).any(|w| w[0] == w[1]) {
        return None;
    }
    let mut cells = Vec::with_capacity(points.len());
    for (i, &pi) in points.iter().enumerate() {
        let mut cell = vec![
            Point { x: lo.x, y: lo.y },
            Point { x: hi.x, y: lo.y },
            Point { x: hi.x, y: hi.y },
            Point { x: lo.x, y: hi.y },
        ];
        for (j, &pj) in points.iter().enumerate() {
            if i == j || cell.is_empty() {
                continue;
            }
            // Keep {x : |x-pi| <= |x-pj|}, i.e.
            // (pj-pi)·(x - midpoint) <= 0. Forming the rhs as
            // (|pj|^2 - |pi|^2)/2 cancelled catastrophically
            // far from the origin and left a strip belonging
            // to neither cell.
            let nx = pj.x - pi.x;
            let ny = pj.y - pi.y;
            let mx = pi.x / 2.0 + pj.x / 2.0;
            let my = pi.y / 2.0 + pj.y / 2.0;
            let mut next: Vec<Point> = Vec::with_capacity(cell.len() + 1);
            for k in 0..cell.len() {
                let cur = cell[k];
                let nxt = cell[(k + 1) % cell.len()];
                let d_cur = nx * (cur.x - mx) + ny * (cur.y - my);
                let d_nxt = nx * (nxt.x - mx) + ny * (nxt.y - my);
                if d_cur <= 0.0 {
                    next.push(cur);
                }
                if (d_cur < 0.0 && d_nxt > 0.0) || (d_cur > 0.0 && d_nxt < 0.0) {
                    let t = d_cur / (d_cur - d_nxt);
                    let ix = cur.x + t * (nxt.x - cur.x);
                    let iy = cur.y + t * (nxt.y - cur.y);
                    if !ix.is_finite() || !iy.is_finite() {
                        return None;
                    }
                    next.push(Point { x: ix, y: iy });
                }
            }
            cell = next;
        }
        // Drop consecutive duplicates from clipping dust.
        cell.dedup_by(|a, b| a.x == b.x && a.y == b.y);
        if cell.len() > 1 && cell[0] == cell[cell.len() - 1] {
            cell.pop();
        }
        cells.push(cell);
    }
    Some(cells)
}

fn signed_area2(polygon: &[Point]) -> f64 {
    // Translate to the first vertex first: untranslated
    // shoelace terms ~1e18 cancelled to exactly 0 for a
    // unit square at the 1e9 coordinate cap, refusing it
    // as degenerate.
    let o = polygon[0];
    let mut s = 0.0;
    for i in 0..polygon.len() {
        let a = polygon[i];
        let b = polygon[(i + 1) % polygon.len()];
        s += (a.x - o.x) * (b.y - o.y) - (b.x - o.x) * (a.y - o.y);
    }
    s
}

fn segments_intersect(p1: Point, p2: Point, p3: Point, p4: Point) -> bool {
    let d1 = cross2(p3, p4, p1);
    let d2 = cross2(p3, p4, p2);
    let d3 = cross2(p1, p2, p3);
    let d4 = cross2(p1, p2, p4);
    let sign = |v: f64| {
        if v > 0.0 {
            1
        } else if v < 0.0 {
            -1
        } else {
            0
        }
    };
    if sign(d1) * sign(d2) < 0 && sign(d3) * sign(d4) < 0 {
        return true;
    }
    // Touching / collinear overlap also counts: a simple
    // polygon's non-adjacent edges must not meet at all.
    let on = |a: Point, b: Point, p: Point| {
        cross2(a, b, p) == 0.0
            && p.x >= a.x.min(b.x)
            && p.x <= a.x.max(b.x)
            && p.y >= a.y.min(b.y)
            && p.y <= a.y.max(b.y)
    };
    (d1 == 0.0 && on(p3, p4, p1))
        || (d2 == 0.0 && on(p3, p4, p2))
        || (d3 == 0.0 && on(p1, p2, p3))
        || (d4 == 0.0 && on(p1, p2, p4))
}

/// Whether a polygon (vertices in order, either orientation,
/// no repeated closing vertex) is simple: no two
/// non-adjacent edges meet, and no vertex repeats. `O(n^2)`,
/// capped at [`MAX_POLYGON_VERTICES`]. Degenerate input
/// (fewer than 3 vertices, non-finite) is `None`, not
/// `Some(false)` — the question itself is ill-posed there.
pub fn polygon_is_simple(polygon: &[Point]) -> Option<bool> {
    check_points(polygon, MAX_POLYGON_VERTICES)?;
    let n = polygon.len();
    if n < 3 {
        return None;
    }
    for i in 0..n {
        if polygon[i] == polygon[(i + 1) % n] {
            return Some(false);
        }
        for j in i + 1..n {
            if polygon[i] == polygon[j] {
                return Some(false);
            }
        }
    }
    for i in 0..n {
        for j in i + 1..n {
            // Adjacent edges share a vertex legitimately.
            if j == i + 1 || (i == 0 && j == n - 1) {
                continue;
            }
            if segments_intersect(
                polygon[i],
                polygon[(i + 1) % n],
                polygon[j],
                polygon[(j + 1) % n],
            ) {
                return Some(false);
            }
        }
    }
    Some(true)
}

/// Triangulate a simple polygon by ear clipping. Returns
/// index triples into `polygon`, counter-clockwise, whose
/// areas sum to the polygon's area. Either input orientation
/// is accepted; collinear consecutive vertices are absorbed
/// (they contribute no triangle). Self-intersecting polygons
/// are refused — ear clipping them would produce a
/// plausible-looking but meaningless answer. `O(n^2)`.
pub fn ear_clip_triangulation(polygon: &[Point]) -> Option<Vec<[usize; 3]>> {
    check_points(polygon, MAX_POLYGON_VERTICES)?;
    if polygon.len() < 3 {
        return None;
    }
    if polygon_is_simple(polygon)? != true {
        return None;
    }
    let area2 = signed_area2(polygon);
    if area2 == 0.0 || !area2.is_finite() {
        return None;
    }
    // Work counter-clockwise; keep original indices.
    let mut idx: Vec<usize> = (0..polygon.len()).collect();
    if area2 < 0.0 {
        idx.reverse();
    }
    // Absorb collinear consecutive vertices.
    let mut changed = true;
    while changed && idx.len() > 3 {
        changed = false;
        for k in 0..idx.len() {
            let a = polygon[idx[(k + idx.len() - 1) % idx.len()]];
            let b = polygon[idx[k]];
            let c = polygon[idx[(k + 1) % idx.len()]];
            if cross2(a, b, c) == 0.0 {
                idx.remove(k);
                changed = true;
                break;
            }
        }
    }
    if idx.len() < 3 {
        return None;
    }
    let point_in_tri = |p: Point, a: Point, b: Point, c: Point| -> bool {
        // Strictly inside (boundary does not block an ear
        // unless it is a reflex vertex, handled by caller
        // checking all vertices with >= on one side).
        cross2(a, b, p) > 0.0 && cross2(b, c, p) > 0.0 && cross2(c, a, p) > 0.0
    };
    let mut tris: Vec<[usize; 3]> = Vec::with_capacity(idx.len() - 2);
    let mut guard = 0usize;
    while idx.len() > 3 {
        guard += 1;
        if guard > idx.len() * idx.len() + 16 {
            return None;
        }
        let m = idx.len();
        let mut clipped = false;
        for k in 0..m {
            let ia = idx[(k + m - 1) % m];
            let ib = idx[k];
            let ic = idx[(k + 1) % m];
            let (a, b, c) = (polygon[ia], polygon[ib], polygon[ic]);
            if cross2(a, b, c) <= 0.0 {
                continue; // reflex or collinear: not an ear tip
            }
            let blocked = idx
                .iter()
                .any(|&iv| iv != ia && iv != ib && iv != ic && point_in_tri(polygon[iv], a, b, c));
            if blocked {
                continue;
            }
            tris.push([ia, ib, ic]);
            idx.remove(k);
            clipped = true;
            break;
        }
        if !clipped {
            return None; // no ear: numeric degeneracy
        }
    }
    tris.push([idx[0], idx[1], idx[2]]);
    Some(tris)
}

/// Clip a subject polygon against a *convex* clip polygon
/// (Sutherland–Hodgman). Either orientation of either polygon
/// is accepted; the result keeps the subject's orientation
/// and may be empty (disjoint) — an empty result is a real
/// answer, distinct from refusal. A non-convex or degenerate
/// clip polygon is refused, since Sutherland–Hodgman would
/// silently compute the wrong region for it.
pub fn clip_polygon_convex(subject: &[Point], clip: &[Point]) -> Option<Vec<Point>> {
    check_points(subject, MAX_POLYGON_VERTICES)?;
    check_points(clip, MAX_POLYGON_VERTICES)?;
    if subject.len() < 3 || clip.len() < 3 {
        return None;
    }
    let clip_area2 = signed_area2(clip);
    if clip_area2 == 0.0 || !clip_area2.is_finite() {
        return None;
    }
    // Convexity: all turns the same sign (collinear
    // allowed) AND total turning +-2pi. Same-sign turns
    // alone accept a pentagram (turning number 2, total
    // turning 4pi), whose Sutherland-Hodgman result is
    // not clipping against the star region.
    let orient_sign = if clip_area2 > 0.0 { 1.0 } else { -1.0 };
    let mut turning = 0.0f64;
    let mut prev_edge: Option<(f64, f64)> = None;
    for i in 0..clip.len() {
        let a = clip[i];
        let b = clip[(i + 1) % clip.len()];
        let c = clip[(i + 2) % clip.len()];
        if cross2(a, b, c) * orient_sign < 0.0 {
            return None;
        }
        let edge = (b.x - a.x, b.y - a.y);
        if edge.0 == 0.0 && edge.1 == 0.0 {
            continue;
        }
        if let Some(prev) = prev_edge {
            let cross = prev.0 * edge.1 - prev.1 * edge.0;
            let dot = prev.0 * edge.0 + prev.1 * edge.1;
            turning += cross.atan2(dot);
        }
        prev_edge = Some(edge);
    }
    // Close the loop back to the first edge.
    if let Some(prev) = prev_edge {
        for i in 0..clip.len() {
            let a = clip[i];
            let b = clip[(i + 1) % clip.len()];
            let edge = (b.x - a.x, b.y - a.y);
            if edge.0 == 0.0 && edge.1 == 0.0 {
                continue;
            }
            let cross = prev.0 * edge.1 - prev.1 * edge.0;
            let dot = prev.0 * edge.0 + prev.1 * edge.1;
            turning += cross.atan2(dot);
            break;
        }
    }
    if (turning.abs() - std::f64::consts::TAU).abs() > 1e-6 {
        return None;
    }
    let mut output: Vec<Point> = subject.to_vec();
    for i in 0..clip.len() {
        if output.is_empty() {
            break;
        }
        let a = clip[i];
        let b = clip[(i + 1) % clip.len()];
        // Inside = left of edge a->b for CCW clip (sign flips
        // the test for CW).
        let inside = |p: Point| cross2(a, b, p) * orient_sign >= 0.0;
        let mut next: Vec<Point> = Vec::with_capacity(output.len() + 1);
        for k in 0..output.len() {
            let cur = output[k];
            let nxt = output[(k + 1) % output.len()];
            let cur_in = inside(cur);
            let nxt_in = inside(nxt);
            if cur_in {
                next.push(cur);
            }
            if cur_in != nxt_in {
                // Segment cur->nxt crosses the clip edge line.
                let d_cur = cross2(a, b, cur);
                let d_nxt = cross2(a, b, nxt);
                let t = d_cur / (d_cur - d_nxt);
                let ix = cur.x + t * (nxt.x - cur.x);
                let iy = cur.y + t * (nxt.y - cur.y);
                if !ix.is_finite() || !iy.is_finite() {
                    return None;
                }
                next.push(Point { x: ix, y: iy });
            }
        }
        output = next;
        if output.len() > MAX_POLYGON_VERTICES + clip.len() {
            return None;
        }
    }
    output.dedup_by(|a, b| a.x == b.x && a.y == b.y);
    if output.len() > 1 && output[0] == output[output.len() - 1] {
        output.pop();
    }
    Some(output)
}

// =====================================================================
// Copulas and extreme-value distributions
// =====================================================================

use crate::leap14::{normal_cdf_approx, normal_quantile_approx};

/// A bivariate copula: the dependence structure of a pair
/// `(U, V)` with uniform margins, separated from the margins
/// themselves (Sklar's theorem). Parameters are validated on
/// every call, since the enum's fields are public and can be
/// forged into invalid states.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Copula {
    /// `C(u, v) = u v`.
    Independence,
    /// Gaussian copula with correlation `rho in (-1, 1)`.
    /// The endpoints are the Fréchet bounds below, not a
    /// Gaussian copula, and are refused here.
    Gaussian { rho: f64 },
    /// Clayton copula, `theta > 0`: lower-tail dependence.
    Clayton { theta: f64 },
    /// Gumbel copula, `theta >= 1`: upper-tail dependence.
    Gumbel { theta: f64 },
    /// Frank copula, `theta != 0` (either sign; no tail
    /// dependence).
    Frank { theta: f64 },
    /// `C(u, v) = min(u, v)` — perfect positive dependence.
    Comonotonic,
    /// `C(u, v) = max(u + v - 1, 0)` — perfect negative
    /// dependence.
    Countermonotonic,
}

fn check_unit(u: f64, v: f64, open: bool) -> Option<()> {
    let ok = |t: f64| {
        t.is_finite()
            && if open {
                t > 0.0 && t < 1.0
            } else {
                (0.0..=1.0).contains(&t)
            }
    };
    (ok(u) && ok(v)).then_some(())
}

/// `ln(u^-theta + v^-theta - 1)` without forming the
/// powers: with `a = -theta ln u`, `b = -theta ln v`, the
/// sum is `e^a + e^b - 1`, evaluated by log-sum-exp for
/// large `a, b` and by `ln1p(expm1 a + expm1 b)` for small
/// ones (tiny-theta accuracy).
fn clayton_ln_s(theta: f64, u: f64, v: f64) -> f64 {
    let a = -theta * u.ln();
    let b = -theta * v.ln();
    let m = a.max(b);
    if m > 40.0 {
        m + ((a - m).exp() + (b - m).exp() - (-m).exp()).ln()
    } else {
        (a.exp_m1() + b.exp_m1()).ln_1p()
    }
}

/// `ln|e^x - 1|` without overflow for large `|x|`.
fn ln_abs_expm1(x: f64) -> f64 {
    if x > 40.0 {
        x + (-x).exp().ln_1p()
    } else if x < -40.0 {
        (-x.exp()).ln_1p()
    } else {
        x.exp_m1().abs().ln()
    }
}

/// `ln|N|` for the Frank kernel
/// `N = e^{-s(u+v)} - e^{-su} - e^{-sv} + e^{-s}` by signed
/// log-sum-exp: the raw expm1 products overflowed to
/// inf/inf at |theta| = 1000 although CDF/pdf/conditional
/// are ordinary there.
fn frank_ln_abs_n(s: f64, u: f64, v: f64) -> f64 {
    let terms = [
        (1.0, -s * (u + v)),
        (-1.0, -s * u),
        (-1.0, -s * v),
        (1.0, -s),
    ];
    let m = terms.iter().fold(f64::NEG_INFINITY, |m, t| m.max(t.1));
    let sum: f64 = terms.iter().map(|t| t.0 * (t.1 - m).exp()).sum();
    m + sum.abs().ln()
}

impl Copula {
    /// Whether the parameters are in their mathematical
    /// domain.
    pub fn is_valid(&self) -> bool {
        match *self {
            Copula::Independence | Copula::Comonotonic | Copula::Countermonotonic => true,
            Copula::Gaussian { rho } => rho.is_finite() && rho.abs() < 1.0,
            Copula::Clayton { theta } => theta.is_finite() && theta > 0.0,
            Copula::Gumbel { theta } => theta.is_finite() && theta >= 1.0,
            Copula::Frank { theta } => theta.is_finite() && theta != 0.0,
        }
    }

    /// Copula CDF `C(u, v) = P(U <= u, V <= v)` for
    /// `u, v in [0, 1]`. Outside the unit square is refused,
    /// not clamped — a margin value outside `[0, 1]` means
    /// the caller's CDF is broken and hiding that helps no one.
    pub fn cdf(&self, u: f64, v: f64) -> Option<f64> {
        if !self.is_valid() {
            return None;
        }
        check_unit(u, v, false)?;
        if u == 0.0 || v == 0.0 {
            return Some(0.0);
        }
        if u == 1.0 {
            return Some(v);
        }
        if v == 1.0 {
            return Some(u);
        }
        let c = match *self {
            Copula::Independence => u * v,
            Copula::Comonotonic => u.min(v),
            Copula::Countermonotonic => (u + v - 1.0).max(0.0),
            Copula::Gaussian { rho } => {
                let h = normal_quantile_approx(u)?;
                let k = normal_quantile_approx(v)?;
                bivariate_normal_cdf(h, k, rho)?
            }
            Copula::Clayton { theta } => {
                // Log-space: u^-theta overflows for large
                // theta (C read 0, not the comonotonic limit),
                // and s - 1 cancels for tiny theta (C read 1,
                // not independence). With a = -theta ln u,
                // b = -theta ln v: C = exp(-logsumexp(a,b,
                // log(1 - e^-max)) / theta) via expm1.
                let a = -theta * u.ln();
                let b = -theta * v.ln();
                let m = a.max(b);
                if m > 40.0 {
                    let s = (a - m).exp() + (b - m).exp() - (-m).exp();
                    (-(m + s.ln()) / theta).exp()
                } else {
                    // expm1/ln_1p keeps the tiny-theta limit.
                    (-(a.exp_m1() + b.exp_m1()).ln_1p() / theta).exp()
                }
            }
            Copula::Gumbel { theta } => {
                // Scale by max(x, y): x^theta overflows for
                // large theta (C read 1, not min(u, v)).
                let x = -u.ln();
                let y = -v.ln();
                let m = x.max(y);
                let inner = m * ((x / m).powf(theta) + (y / m).powf(theta)).powf(1.0 / theta);
                (-inner).exp()
            }
            Copula::Frank { theta } => {
                if theta > 100.0 {
                    // ln(1 + R) = ln|N| - ln|e^-theta - 1|.
                    -(frank_ln_abs_n(theta, u, v) - ln_abs_expm1(-theta)) / theta
                } else if theta < -100.0 {
                    let t = -theta;
                    let ln_r = ln_abs_expm1(t * u) + ln_abs_expm1(t * v) - ln_abs_expm1(t);
                    // softplus(ln_r) / t, stably.
                    if ln_r > 0.0 {
                        (ln_r + (-ln_r).exp().ln_1p()) / t
                    } else {
                        ln_r.exp().ln_1p() / t
                    }
                } else {
                    // expm1/ln_1p: the naive form cancels to
                    // -0 for tiny theta instead of independence.
                    let num = (-theta * u).exp_m1() * (-theta * v).exp_m1();
                    let den = (-theta).exp_m1();
                    -(num / den).ln_1p() / theta
                }
            }
        };
        // Guard against rounding dust just outside [0, 1],
        // but a materially out-of-range value is a bug or an
        // overflow: refuse it.
        if !c.is_finite() || c < -1e-9 || c > 1.0 + 1e-9 {
            return None;
        }
        Some(c.clamp(0.0, 1.0))
    }

    /// Copula density `c(u, v)` on the open unit square.
    /// `None` for the Fréchet bounds, which have no density
    /// (all mass sits on a diagonal) — returning a large
    /// finite number there would be a lie.
    pub fn pdf(&self, u: f64, v: f64) -> Option<f64> {
        if !self.is_valid() {
            return None;
        }
        check_unit(u, v, true)?;
        let c = match *self {
            Copula::Independence => 1.0,
            Copula::Comonotonic | Copula::Countermonotonic => return None,
            Copula::Gaussian { rho } => {
                let x = normal_quantile_approx(u)?;
                let y = normal_quantile_approx(v)?;
                // (1-rho)(1+rho) and (x-y)^2 + 2(1-rho)xy:
                // 1 - rho^2 and x^2 - 2 rho xy + y^2 both
                // cancelled at rho = 1 - 1e-13, x = y.
                let one_minus_r2 = (1.0 - rho) * (1.0 + rho);
                let quad = (x - y) * (x - y) + 2.0 * (1.0 - rho) * x * y;
                let exponent = -quad / (2.0 * one_minus_r2) + 0.5 * (x * x + y * y);
                exponent.exp() / one_minus_r2.sqrt()
            }
            Copula::Clayton { theta } => {
                // Log-space like cdf: raw powers overflowed
                // to inf*0 = NaN at large theta although
                // the density is ordinary (theta = 10000,
                // u = v = 1/2 gives pdf ~ 5000).
                let ln_s = clayton_ln_s(theta, u, v);
                ((1.0 + theta).ln()
                    + (-1.0 - theta) * (u.ln() + v.ln())
                    + (-2.0 - 1.0 / theta) * ln_s)
                    .exp()
            }
            Copula::Gumbel { theta } => {
                // Log form with max-scaled a (as in cdf):
                // x^theta underflowed at large theta with
                // x, y < 1, reading a = 0 and pdf NaN.
                let x = -u.ln();
                let y = -v.ln();
                let m = x.max(y);
                let a = m * ((x / m).powf(theta) + (y / m).powf(theta)).powf(1.0 / theta);
                (-a - u.ln() - v.ln()
                    + (theta - 1.0) * (x.ln() + y.ln())
                    + (1.0 - 2.0 * theta) * a.ln()
                    + (a + theta - 1.0).ln())
                .exp()
            }
            Copula::Frank { theta } => {
                if theta.abs() > 100.0 {
                    // Log form (inner = -N): raw products
                    // overflowed/underflowed to inf/inf or
                    // 0/0 at |theta| = 1000.
                    (theta.abs().ln() + ln_abs_expm1(-theta)
                        - theta * (u + v)
                        - 2.0 * frank_ln_abs_n(theta, u, v))
                    .exp()
                } else {
                    // expm1: 1 - exp(-theta) rounded to 0 at
                    // tiny theta, reading the density 0/0
                    // instead of the independence limit 1.
                    let a = -(-theta).exp_m1();
                    let num = theta * a * (-theta * (u + v)).exp();
                    let inner = a - (-(-theta * u).exp_m1()) * (-(-theta * v).exp_m1());
                    num / (inner * inner)
                }
            }
        };
        if c.is_finite() && c >= 0.0 {
            Some(c)
        } else {
            None
        }
    }

    /// Conditional CDF `P(V <= v | U = u) = dC/du`. This is
    /// the function conditional-inversion sampling inverts,
    /// and the right way to ask "given this margin is at its
    /// `u` quantile, where is the other?".
    pub fn conditional_cdf(&self, v: f64, u: f64) -> Option<f64> {
        if !self.is_valid() {
            return None;
        }
        check_unit(u, v, true)?;
        let c = match *self {
            Copula::Independence => v,
            Copula::Comonotonic => {
                if v >= u {
                    1.0
                } else {
                    0.0
                }
            }
            Copula::Countermonotonic => {
                if v >= 1.0 - u {
                    1.0
                } else {
                    0.0
                }
            }
            Copula::Gaussian { rho } => {
                let x = normal_quantile_approx(u)?;
                let y = normal_quantile_approx(v)?;
                normal_cdf_approx((y - rho * x) / ((1.0 - rho) * (1.0 + rho)).sqrt())?
            }
            Copula::Clayton { theta } => {
                let ln_s = clayton_ln_s(theta, u, v);
                ((-theta - 1.0) * u.ln() + (-1.0 / theta - 1.0) * ln_s).exp()
            }
            Copula::Gumbel { theta } => {
                // Log form with max-scaled a, as in pdf.
                let x = -u.ln();
                let y = -v.ln();
                let m = x.max(y);
                let a = m * ((x / m).powf(theta) + (y / m).powf(theta)).powf(1.0 / theta);
                (-a + (1.0 - theta) * a.ln() + (theta - 1.0) * x.ln() - u.ln()).exp()
            }
            Copula::Frank { theta } => {
                if theta.abs() > 100.0 {
                    // Log form: denominator is exactly N.
                    (-theta * u + ln_abs_expm1(-theta * v) - frank_ln_abs_n(theta, u, v)).exp()
                } else {
                    // expm1: den cancelled to 0 at tiny theta.
                    let eu = (-theta * u).exp();
                    let den = (-theta).exp_m1() + (-theta * u).exp_m1() * (-theta * v).exp_m1();
                    eu * (-theta * v).exp_m1() / den
                }
            }
        };
        if !c.is_finite() || c < -1e-9 || c > 1.0 + 1e-9 {
            return None;
        }
        Some(c.clamp(0.0, 1.0))
    }

    /// Kendall's tau of the copula (concordance minus
    /// discordance probability), in closed form where one
    /// exists. Frank uses the first Debye function by
    /// numerical quadrature.
    pub fn kendall_tau(&self) -> Option<f64> {
        if !self.is_valid() {
            return None;
        }
        let tau = match *self {
            Copula::Independence => 0.0,
            Copula::Comonotonic => 1.0,
            Copula::Countermonotonic => -1.0,
            Copula::Gaussian { rho } => 2.0 / std::f64::consts::PI * rho.asin(),
            Copula::Clayton { theta } => theta / (theta + 2.0),
            Copula::Gumbel { theta } => (theta - 1.0) / theta,
            Copula::Frank { theta } => {
                let sign = theta.signum();
                let t = theta.abs();
                if t < 0.05 {
                    // Series t/9 - t^3/900 + t^5/52920: the
                    // Debye form cancels ~4/t against itself
                    // (terms 4e8 at t = 1e-8, tau ~ 1e-9).
                    sign * t * (1.0 / 9.0 + t * t * (-1.0 / 900.0 + t * t / 52920.0))
                } else {
                    sign * (1.0 - 4.0 / t + 4.0 * debye1(t)? / t)
                }
            }
        };
        fin(tau)
    }

    /// Spearman's rho where a closed form exists (Gaussian,
    /// Fréchet bounds, independence). Clayton/Gumbel/Frank
    /// Spearman has no elementary form and returns `None`
    /// rather than a quadrature the caller did not ask for.
    pub fn spearman_rho(&self) -> Option<f64> {
        if !self.is_valid() {
            return None;
        }
        match *self {
            Copula::Independence => Some(0.0),
            Copula::Comonotonic => Some(1.0),
            Copula::Countermonotonic => Some(-1.0),
            Copula::Gaussian { rho } => fin(6.0 / std::f64::consts::PI * (rho / 2.0).asin()),
            _ => None,
        }
    }

    /// `(lower, upper)` tail-dependence coefficients:
    /// `lambda_L = lim P(V<=u | U<=u)` as `u -> 0`, and the
    /// upper analogue. The whole point of Clayton vs Gumbel
    /// vs Gaussian: a Gaussian copula has *zero* tail
    /// dependence at any correlation below 1, which is why it
    /// understated joint crashes.
    pub fn tail_dependence(&self) -> Option<(f64, f64)> {
        if !self.is_valid() {
            return None;
        }
        let pair = match *self {
            Copula::Independence | Copula::Gaussian { .. } | Copula::Frank { .. } => (0.0, 0.0),
            Copula::Clayton { theta } => (2.0f64.powf(-1.0 / theta), 0.0),
            Copula::Gumbel { theta } => (
                0.0,
                // 2 - 2^(1/theta) = -2 expm1(-(theta-1)/theta ln 2):
                // no cancellation at theta near 1.
                -2.0 * (-(theta - 1.0) / theta * std::f64::consts::LN_2).exp_m1(),
            ),
            Copula::Comonotonic => (1.0, 1.0),
            Copula::Countermonotonic => (0.0, 0.0),
        };
        Some(pair)
    }

    /// Calibrate a Clayton copula to a target Kendall tau in
    /// `(0, 1)`. Tau outside the family's range is refused —
    /// Clayton cannot express negative dependence at all.
    pub fn clayton_from_tau(tau: f64) -> Option<Copula> {
        if !tau.is_finite() || tau <= 0.0 || tau >= 1.0 {
            return None;
        }
        Some(Copula::Clayton {
            theta: fin(2.0 * tau / (1.0 - tau))?,
        })
    }

    /// Calibrate a Gumbel copula to a target Kendall tau in
    /// `[0, 1)`.
    pub fn gumbel_from_tau(tau: f64) -> Option<Copula> {
        if !tau.is_finite() || tau < 0.0 || tau >= 1.0 {
            return None;
        }
        Some(Copula::Gumbel {
            theta: fin(1.0 / (1.0 - tau))?,
        })
    }

    /// Calibrate a Gaussian copula to a target Kendall tau in
    /// `(-1, 1)`.
    pub fn gaussian_from_tau(tau: f64) -> Option<Copula> {
        if !tau.is_finite() || tau.abs() >= 1.0 {
            return None;
        }
        Some(Copula::Gaussian {
            rho: fin((std::f64::consts::PI * tau / 2.0).sin())?,
        })
    }

    /// Calibrate a Frank copula to a target Kendall tau in
    /// `(-1, 1)` by bisection on the (monotone) tau(theta)
    /// relation.
    pub fn frank_from_tau(tau: f64) -> Option<Copula> {
        if !tau.is_finite() || tau.abs() >= 1.0 || tau == 0.0 {
            return None;
        }
        let sign = tau.signum();
        let target = tau.abs();
        // Expand the bracket until it actually contains the
        // target: tau(200) is only ~0.98, so a fixed cap
        // silently returned theta=200 for tau=0.999.
        let (mut lo, mut hi) = (1e-9f64, 200.0f64);
        while (Copula::Frank { theta: hi }).kendall_tau()? < target {
            hi *= 4.0;
            if hi > 1e13 {
                return None;
            }
        }
        for _ in 0..100 {
            let mid = 0.5 * (lo + hi);
            let t = Copula::Frank { theta: mid }.kendall_tau()?;
            if t < target {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        let result = Copula::Frank {
            theta: sign * 0.5 * (lo + hi),
        };
        // Never hand back a calibration that missed.
        if (result.kendall_tau()? - tau).abs() > 1e-9 {
            return None;
        }
        Some(result)
    }

    /// Seeded sample of `count` pairs `(u, v)` from the
    /// copula. Archimedean families use Marshall–Olkin
    /// frailty sampling (gamma for Clayton, positive-stable
    /// for Gumbel); Frank uses conditional inversion;
    /// Gaussian uses correlated normals. Same seed, same
    /// sample, everywhere.
    pub fn sample(&self, seed: u64, count: usize) -> Option<Vec<(f64, f64)>> {
        if !self.is_valid() || count == 0 || count > MAX_SAMPLES {
            return None;
        }
        let mut rng = Rng::new(seed);
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let pair = match *self {
                Copula::Independence => (rng.uniform_open(), rng.uniform_open()),
                Copula::Comonotonic => {
                    let u = rng.uniform_open();
                    (u, u)
                }
                Copula::Countermonotonic => {
                    let u = rng.uniform_open();
                    (u, 1.0 - u)
                }
                Copula::Gaussian { rho } => {
                    let z1 = rng.normal();
                    let z2 = rng.normal();
                    let x = z1;
                    let y = rho * z1 + (1.0 - rho * rho).sqrt() * z2;
                    (
                        normal_cdf_approx(x)?.clamp(1e-12, 1.0 - 1e-12),
                        normal_cdf_approx(y)?.clamp(1e-12, 1.0 - 1e-12),
                    )
                }
                Copula::Clayton { theta } => {
                    // Frailty G ~ Gamma(1/theta, 1); U = (1+E/G)^(-1/theta)
                    // with E exponential (Marshall–Olkin).
                    let g = gamma_sample(&mut rng, 1.0 / theta)?;
                    let e1 = -rng.uniform_open().ln();
                    let e2 = -rng.uniform_open().ln();
                    (
                        (1.0 + e1 / g).powf(-1.0 / theta),
                        (1.0 + e2 / g).powf(-1.0 / theta),
                    )
                }
                Copula::Gumbel { theta } => {
                    // Frailty S positive stable with index 1/theta.
                    let s = positive_stable_sample(&mut rng, 1.0 / theta)?;
                    let e1 = -rng.uniform_open().ln();
                    let e2 = -rng.uniform_open().ln();
                    (
                        (-(e1 / s).powf(1.0 / theta)).exp(),
                        (-(e2 / s).powf(1.0 / theta)).exp(),
                    )
                }
                Copula::Frank { .. } => {
                    let u = rng.uniform_open();
                    let w = rng.uniform_open();
                    // Invert conditional_cdf(v | u) = w by bisection.
                    let (mut lo, mut hi) = (1e-12f64, 1.0 - 1e-12);
                    for _ in 0..80 {
                        let mid = 0.5 * (lo + hi);
                        if self.conditional_cdf(mid, u)? < w {
                            lo = mid;
                        } else {
                            hi = mid;
                        }
                    }
                    (u, 0.5 * (lo + hi))
                }
            };
            if !(pair.0 > 0.0 && pair.0 < 1.0 && pair.1 > 0.0 && pair.1 < 1.0) {
                return None;
            }
            out.push(pair);
        }
        Some(out)
    }
}

/// First Debye function `D1(t) = (1/t) int_0^t s/(e^s - 1) ds`
/// by adaptive Simpson quadrature. The integrand tends to 1
/// at 0 (handled explicitly) and decays exponentially.
fn debye1(t: f64) -> Option<f64> {
    if !t.is_finite() || t <= 0.0 {
        return None;
    }
    let f = |s: f64| {
        if s < 1e-8 {
            1.0 - s / 2.0
        } else if s > 700.0 {
            0.0
        } else {
            s / (s.exp() - 1.0)
        }
    };
    let integral = adaptive_simpson(&f, 0.0, t.min(50.0), 1e-12, 24)?;
    fin(integral / t)
}

fn adaptive_simpson<F: Fn(f64) -> f64>(
    f: &F,
    a: f64,
    b: f64,
    eps: f64,
    depth: usize,
) -> Option<f64> {
    fn simpson<F: Fn(f64) -> f64>(f: &F, a: f64, b: f64) -> f64 {
        (b - a) / 6.0 * (f(a) + 4.0 * f(0.5 * (a + b)) + f(b))
    }
    fn rec<F: Fn(f64) -> f64>(
        f: &F,
        a: f64,
        b: f64,
        eps: f64,
        whole: f64,
        depth: usize,
    ) -> Option<f64> {
        let mid = 0.5 * (a + b);
        let left = simpson(f, a, mid);
        let right = simpson(f, mid, b);
        if !left.is_finite() || !right.is_finite() {
            return None;
        }
        if depth == 0 || (left + right - whole).abs() <= 15.0 * eps {
            return fin(left + right + (left + right - whole) / 15.0);
        }
        let l = rec(f, a, mid, eps / 2.0, left, depth - 1)?;
        let r = rec(f, mid, b, eps / 2.0, right, depth - 1)?;
        fin(l + r)
    }
    rec(f, a, b, eps, simpson(f, a, b), depth)
}

/// Bivariate standard normal CDF `P(X <= h, Y <= k)` with
/// correlation `rho`, by conditioning:
/// `int phi(x) Phi((k - rho x)/sqrt(1-rho^2)) dx`.
/// Accuracy is bounded by the Leap-14 normal CDF
/// approximation (~1e-7), which is documented rather than
/// hidden.
pub fn bivariate_normal_cdf(h: f64, k: f64, rho: f64) -> Option<f64> {
    if !h.is_finite() || !k.is_finite() || !rho.is_finite() || rho.abs() >= 1.0 {
        return None;
    }
    if h <= -10.0 || k <= -10.0 {
        return Some(0.0);
    }
    let s = (1.0 - rho * rho).sqrt();
    let integrand = |x: f64| {
        let phi = (-0.5 * x * x).exp() / (2.0 * std::f64::consts::PI).sqrt();
        // Clamp before the CDF: (k - rho*x)/s overflows to
        // inf for rho near 1 and huge k, the CDF refused
        // inf, and unwrap_or(0.0) turned a saturated 1 into
        // 0. Beyond +-40 the CDF is 0/1 to f64 precision.
        let z = ((k - rho * x) / s).clamp(-40.0, 40.0);
        phi * normal_cdf_approx(z).unwrap_or(if z > 0.0 { 1.0 } else { 0.0 })
    };
    let hi = h.min(10.0);
    let val = adaptive_simpson(&integrand, -10.0, hi, 1e-11, 24)?;
    if !val.is_finite() || val < -1e-9 || val > 1.0 + 1e-9 {
        return None;
    }
    Some(val.clamp(0.0, 1.0))
}

/// Gamma(shape, 1) sample by Marsaglia–Tsang (with the
/// shape < 1 boost). Deterministic given the RNG stream.
fn gamma_sample(rng: &mut Rng, shape: f64) -> Option<f64> {
    if !shape.is_finite() || shape <= 0.0 {
        return None;
    }
    if shape < 1.0 {
        let g = gamma_sample(rng, shape + 1.0)?;
        return fin(g * rng.uniform_open().powf(1.0 / shape));
    }
    let d = shape - 1.0 / 3.0;
    let c = 1.0 / (9.0 * d).sqrt();
    for _ in 0..10_000 {
        let x = rng.normal();
        let v = (1.0 + c * x).powi(3);
        if v <= 0.0 {
            continue;
        }
        let u = rng.uniform_open();
        if u.ln() < 0.5 * x * x + d * (1.0 - v + v.ln()) {
            return fin(d * v);
        }
    }
    None
}

/// Positive stable sample with index `alpha in (0, 1)` and
/// Laplace transform `exp(-t^alpha)`, by Chambers–Mallows–
/// Stuck. `alpha = 1` degenerates to the constant 1.
fn positive_stable_sample(rng: &mut Rng, alpha: f64) -> Option<f64> {
    if !alpha.is_finite() || alpha <= 0.0 || alpha > 1.0 {
        return None;
    }
    if alpha == 1.0 {
        return Some(1.0);
    }
    let theta = std::f64::consts::PI * (rng.uniform_open() - 0.5);
    let w = -rng.uniform_open().ln();
    let a = (alpha * (theta + std::f64::consts::FRAC_PI_2)).sin() / theta.cos().powf(1.0 / alpha);
    let b = ((theta - alpha * (theta + std::f64::consts::FRAC_PI_2)).cos() / w)
        .powf((1.0 - alpha) / alpha);
    let s = a * b;
    if s.is_finite() && s > 0.0 {
        Some(s)
    } else {
        None
    }
}

/// Lanczos gamma function for positive arguments (the EVT
/// PWM fits need `Gamma(1 + k)` for `k > -1`).
fn gamma_fn(x: f64) -> Option<f64> {
    if !x.is_finite() || x <= 0.0 {
        return None;
    }
    const COEF: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if x < 0.5 {
        // Reflection.
        let g = gamma_fn(1.0 - x)?;
        return fin(std::f64::consts::PI / ((std::f64::consts::PI * x).sin() * g));
    }
    let x = x - 1.0;
    let mut acc = COEF[0];
    for (i, c) in COEF.iter().enumerate().skip(1) {
        acc += c / (x + i as f64);
    }
    let t = x + 7.5;
    fin((2.0 * std::f64::consts::PI).sqrt() * t.powf(x + 0.5) * (-t).exp() * acc)
}

/// Generalised extreme-value parameters (Coles convention):
/// location `mu`, scale `sigma > 0`, shape `xi`
/// (`xi > 0` Fréchet/heavy tail, `xi = 0` Gumbel,
/// `xi < 0` Weibull/bounded tail).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GevParams {
    pub mu: f64,
    pub sigma: f64,
    pub xi: f64,
}

impl GevParams {
    pub fn is_valid(&self) -> bool {
        self.mu.is_finite() && self.sigma.is_finite() && self.sigma > 0.0 && self.xi.is_finite()
    }

    /// `log t` where `t = [1 + xi (x-mu)/sigma]^(-1/xi)`,
    /// support-checked. Working in log space keeps the far
    /// tails distinguishable: `t` itself overflows there,
    /// and conflating that with outside-support flipped
    /// the CDF to 1 in the lower tail for `xi < 0`.
    fn log_t_of(&self, x: f64) -> Option<f64> {
        if !self.is_valid() || !x.is_finite() {
            return None;
        }
        // Scaled z and w = xi*z: x - mu and xi*z each
        // overflowed for opposite extremes / huge xi, and
        // the refusal was read as outside-support, flipping
        // the CDF to the wrong endpoint.
        let z = crate::numeric::ScaledFloat::from_f64(x)
            .sub(crate::numeric::ScaledFloat::from_f64(self.mu))
            .div(crate::numeric::ScaledFloat::from_f64(self.sigma));
        if self.xi == 0.0 {
            // Saturate log t at a magnitude the CDF/pdf
            // branches already treat as the tail limit.
            return Some(match z.to_f64() {
                Some(z) => -z,
                None if z.is_negative() => 1e308,
                None => -1e308,
            });
        }
        let w = z.mul(crate::numeric::ScaledFloat::from_f64(self.xi));
        if w.is_negative()
            && w.cmp_abs(crate::numeric::ScaledFloat::from_f64(1.0)) != std::cmp::Ordering::Less
        {
            return None; // outside the support (w <= -1)
        }
        let log_base = match w.to_f64() {
            Some(w) if w.abs() < 0.5 => w.ln_1p(),
            Some(w) if w > 0.0 => w.ln() + (1.0 / w).ln_1p(),
            Some(w) => (1.0 + w).ln(),
            // |w| past f64 range (only w > 0 reaches here):
            // ln(1 + w) = ln w to f64 precision.
            None => w.ln_abs(),
        };
        fin(-log_base / self.xi)
    }

    /// GEV CDF. Outside the support the CDF is honestly 0 or
    /// 1 (below/above the endpoint), which is the correct
    /// probability — unlike the density, which is 0 there.
    pub fn cdf(&self, x: f64) -> Option<f64> {
        if !self.is_valid() || !x.is_finite() {
            return None;
        }
        match self.log_t_of(x) {
            // exp(-t): t huge (log t large) saturates to 0,
            // t tiny saturates to 1; neither is an error.
            Some(log_t) => {
                if log_t > 50.0 {
                    Some(0.0)
                } else {
                    fin((-log_t.exp()).exp())
                }
            }
            None => {
                // Outside support: xi > 0 means a lower
                // endpoint (x below it => CDF 0); xi < 0 an
                // upper endpoint (x above it => CDF 1).
                if self.xi > 0.0 {
                    Some(0.0)
                } else {
                    Some(1.0)
                }
            }
        }
    }

    /// GEV density; 0 outside the support.
    pub fn pdf(&self, x: f64) -> Option<f64> {
        if !self.is_valid() || !x.is_finite() {
            return None;
        }
        let log_d = match self.log_pdf(x) {
            Some(v) => v,
            None => return Some(0.0),
        };
        let density = log_d.exp();
        if density.is_finite() && density >= 0.0 {
            Some(density)
        } else {
            None
        }
    }

    /// Log density; `None` outside the support. Finite in
    /// tails where the density itself under/overflows.
    fn log_pdf(&self, x: f64) -> Option<f64> {
        let log_t = self.log_t_of(x)?;
        // log pdf = -log sigma + (xi+1) log t - t, with the
        // t term saturating: log t > 50 makes it -inf, which
        // fin() below refuses honestly.
        let t = if log_t > 700.0 {
            f64::INFINITY
        } else {
            log_t.exp()
        };
        fin(-self.sigma.ln() + (self.xi + 1.0) * log_t - t)
    }

    /// GEV quantile at `p in (0, 1)`.
    pub fn quantile(&self, p: f64) -> Option<f64> {
        if !self.is_valid() || !p.is_finite() || p <= 0.0 || p >= 1.0 {
            return None;
        }
        let y = -p.ln();
        if self.xi == 0.0 {
            return fin(self.mu - self.sigma * y.ln());
        }
        // expm1 form: (y^-xi - 1)/xi cancels to 0 for tiny
        // xi, erasing the Gumbel limit term.
        fin(self.mu + self.sigma * (-self.xi * y.ln()).exp_m1() / self.xi)
    }

    /// Mean — `None` for `xi >= 1`, where it does not exist.
    /// Returning a large finite number there would be exactly
    /// the silent-domain-erasure this crate refuses to do.
    pub fn mean(&self) -> Option<f64> {
        if !self.is_valid() || self.xi >= 1.0 {
            return None;
        }
        if self.xi == 0.0 {
            // Euler–Mascheroni.
            return fin(self.mu + self.sigma * 0.577_215_664_901_532_9);
        }
        // (Gamma(1-xi) - 1)/xi cancels for tiny xi (and
        // 1 - xi rounds to 1 below 1e-16, erasing the
        // Euler-Mascheroni term). Series for small |xi|:
        // ln Gamma(1-xi) = gamma*xi + sum zeta(n) xi^n / n.
        if self.xi.abs() <= 0.01 {
            let x = self.xi;
            let lg = x
                * (0.577_215_664_901_532_9
                    + x * (std::f64::consts::PI.powi(2) / 12.0
                        + x * (1.202_056_903_159_594_2 / 3.0
                            + x * std::f64::consts::PI.powi(4) / 360.0)));
            return fin(self.mu + self.sigma * lg.exp_m1() / x);
        }
        let lg = crate::engine::lgamma(1.0 - self.xi).ok()?;
        fin(self.mu + self.sigma * lg.exp_m1() / self.xi)
    }

    /// Variance — `None` for `xi >= 1/2`, where it does not
    /// exist.
    pub fn variance(&self) -> Option<f64> {
        if !self.is_valid() || self.xi >= 0.5 {
            return None;
        }
        if self.xi == 0.0 {
            return fin(self.sigma * self.sigma * std::f64::consts::PI.powi(2) / 6.0);
        }
        // Gamma(1-2xi) - Gamma(1-xi)^2 cancels catastrophically
        // for tiny xi (variance read negative at xi = 1e-8),
        // and lgamma differences are not accurate enough at
        // that scale either. Series for small |xi| from
        // ln Gamma(1+t) = -gamma t + sum (-1)^n zeta(n) t^n/n:
        // bracket/xi^2 = exp(2 gamma xi + B) * expm1(D)/xi^2
        // with B = 2 sum zeta(n) xi^n/n and
        // D = sum zeta(n) (2^n - 2) xi^n/n.
        if self.xi.abs() <= 0.01 {
            let x = self.xi;
            let z2 = std::f64::consts::PI.powi(2) / 6.0;
            let z3 = 1.202_056_903_159_594_2;
            let z4 = std::f64::consts::PI.powi(4) / 90.0;
            let b = x * x * (z2 + x * (2.0 * z3 / 3.0 + x * z4 / 2.0));
            let d = x
                * x
                * (z2 + x * (7.0 * z3 / 3.0 + x * (3.5 * z4 + x * 6.0 * 1.036_927_755_143_37)));
            let f = (2.0 * 0.577_215_664_901_532_9 * x + b).exp() * d.exp_m1() / (x * x);
            return fin(self.sigma * self.sigma * f);
        }
        let lg1 = crate::engine::lgamma(1.0 - self.xi).ok()?;
        let lg2 = crate::engine::lgamma(1.0 - 2.0 * self.xi).ok()?;
        let bracket = (2.0 * lg1).exp() * (lg2 - 2.0 * lg1).exp_m1();
        fin(self.sigma * self.sigma * bracket / (self.xi * self.xi))
    }

    /// Return level for return period `period > 1` (in blocks):
    /// the level exceeded in any given block with probability
    /// `1 / period`.
    pub fn return_level(&self, period: f64) -> Option<f64> {
        if !period.is_finite() || period <= 1.0 || !self.is_valid() {
            return None;
        }
        // y = -ln(1 - 1/period) formed directly: 1 - 1/period
        // rounds to exactly 1 for period > 2^53 and the
        // quantile refused a finite return level.
        let y = -(-1.0 / period).ln_1p();
        if self.xi == 0.0 {
            return fin(self.mu - self.sigma * y.ln());
        }
        fin(self.mu + self.sigma * (-self.xi * y.ln()).exp_m1() / self.xi)
    }

    /// Log-likelihood of `data` under these parameters.
    /// `None` if any observation lies outside the support
    /// (likelihood zero, log undefined — not `-inf` dressed
    /// up as a number the caller might average).
    pub fn log_likelihood(&self, data: &[f64]) -> Option<f64> {
        if !self.is_valid() {
            return None;
        }
        check_slice(data, MAX_EVT_OBSERVATIONS)?;
        // Sum log densities directly: the density itself
        // under/overflows in tails where the log is finite.
        let mut ll = 0.0;
        for &x in data {
            ll += self.log_pdf(x)?;
        }
        fin(ll)
    }
}

/// Fit a GEV distribution by probability-weighted moments
/// (Hosking–Wallis–Wood), the standard small-sample
/// alternative to maximum likelihood for block maxima.
/// Requires at least 5 observations. This is a PWM fit, not
/// MLE, and the shape estimate uses Hosking's polynomial
/// approximation — both documented so nobody mistakes it for
/// an exact estimator.
pub fn gev_fit_pwm(data: &[f64]) -> Option<GevParams> {
    check_slice(data, MAX_EVT_OBSERVATIONS)?;
    let n = data.len();
    if n < 5 {
        return None;
    }
    // Shift/scale first: PWM sums overflow at 1e308 data
    // scale though the fit is shift/scale-equivariant.
    let shift = data[0];
    let scale = data.iter().fold(0.0f64, |s, v| s.max((v - shift).abs()));
    if scale == 0.0 || !scale.is_finite() {
        return None;
    }
    let mut sorted: Vec<f64> = data.iter().map(|v| (v - shift) / scale).collect();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    // Unbiased PWM estimators b0, b1, b2.
    let mut b = [0.0f64; 3];
    for (i, &x) in sorted.iter().enumerate() {
        // i is 0-based; order statistic i+1 of n.
        let w1 = i as f64 / (n - 1) as f64;
        let w2 = if n > 2 {
            (i as f64 * (i as f64 - 1.0)) / ((n - 1) as f64 * (n - 2) as f64)
        } else {
            0.0
        };
        b[0] += x;
        b[1] += w1 * x;
        b[2] += w2 * x;
    }
    for v in &mut b {
        *v /= n as f64;
    }
    let denom = 3.0 * b[2] - b[0];
    if denom == 0.0 {
        return None;
    }
    let c = (2.0 * b[1] - b[0]) / denom - 2.0f64.ln() / 3.0f64.ln();
    // Hosking's k (his sign convention: k = -xi in Coles).
    let k = 7.8590 * c + 2.9554 * c * c;
    if !k.is_finite() || k <= -0.5 {
        // PWM shape approximation is unreliable / gamma
        // arguments leave their domain.
        return None;
    }
    let (mu, sigma) = if k.abs() < 1e-8 {
        let sigma = (2.0 * b[1] - b[0]) / 2.0f64.ln();
        (b[0] - 0.577_215_664_901_532_9 * sigma, sigma)
    } else {
        let g = gamma_fn(1.0 + k)?;
        let sigma = k * (2.0 * b[1] - b[0]) / (g * (1.0 - 2.0f64.powf(-k)));
        let mu = b[0] + sigma * (g - 1.0) / k;
        (mu, sigma)
    };
    let params = GevParams {
        mu: fin(shift + mu * scale)?,
        sigma: fin(sigma * scale)?,
        xi: fin(-k)?,
    };
    params.is_valid().then_some(params)
}

/// Generalised Pareto parameters for threshold exceedances
/// `y = x - u >= 0`: scale `sigma > 0`, shape `xi` (same
/// sign convention as the GEV — peaks-over-threshold and
/// block-maxima shapes estimate the same quantity).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GpdParams {
    pub sigma: f64,
    pub xi: f64,
}

impl GpdParams {
    pub fn is_valid(&self) -> bool {
        self.sigma.is_finite() && self.sigma > 0.0 && self.xi.is_finite()
    }

    /// GPD CDF at exceedance `y`. Negative `y` is refused
    /// (it is not an exceedance); past a finite upper endpoint
    /// (`xi < 0`) the CDF is honestly 1.
    pub fn cdf(&self, y: f64) -> Option<f64> {
        if !self.is_valid() || !y.is_finite() || y < 0.0 {
            return None;
        }
        if self.xi == 0.0 {
            // expm1: 1 - exp(-tiny) cancelled to 0.
            return fin(-(-y / self.sigma).exp_m1());
        }
        // Scaled w = xi*y/sigma: xi*y overflowed before the
        // division, saturating the CDF to 1.
        let w_scaled = crate::numeric::ScaledFloat::from_f64(self.xi)
            .mul(crate::numeric::ScaledFloat::from_f64(y))
            .div(crate::numeric::ScaledFloat::from_f64(self.sigma));
        if w_scaled.is_negative()
            && w_scaled.cmp_abs(crate::numeric::ScaledFloat::from_f64(1.0))
                != std::cmp::Ordering::Less
        {
            return Some(1.0);
        }
        // 1 - base^(-1/xi) via expm1 of the log: base rounds
        // to 1 for tiny xi*y/sigma and the CDF read 0.
        let log_base = match w_scaled.to_f64() {
            Some(w) if w.abs() < 0.5 => w.ln_1p(),
            Some(w) if w > 0.0 => w.ln() + (1.0 / w).ln_1p(),
            Some(w) => (1.0 + w).ln(),
            None => w_scaled.ln_abs(),
        };
        fin(-(-log_base / self.xi).exp_m1())
    }

    /// GPD density at exceedance `y` (0 past the endpoint).
    pub fn pdf(&self, y: f64) -> Option<f64> {
        if !self.is_valid() || !y.is_finite() || y < 0.0 {
            return None;
        }
        if self.xi == 0.0 {
            return fin((-y / self.sigma).exp() / self.sigma);
        }
        let w_scaled = crate::numeric::ScaledFloat::from_f64(self.xi)
            .mul(crate::numeric::ScaledFloat::from_f64(y))
            .div(crate::numeric::ScaledFloat::from_f64(self.sigma));
        if w_scaled.is_negative()
            && w_scaled.cmp_abs(crate::numeric::ScaledFloat::from_f64(1.0))
                != std::cmp::Ordering::Less
        {
            return Some(0.0);
        }
        let log_base = match w_scaled.to_f64() {
            Some(w) if w.abs() < 0.5 => w.ln_1p(),
            Some(w) if w > 0.0 => w.ln() + (1.0 / w).ln_1p(),
            Some(w) => (1.0 + w).ln(),
            None => w_scaled.ln_abs(),
        };
        let d = ((-1.0 / self.xi - 1.0) * log_base - self.sigma.ln()).exp();
        if d.is_finite() && d >= 0.0 {
            Some(d)
        } else {
            None
        }
    }

    /// GPD quantile at `p in (0, 1)` (an exceedance amount).
    pub fn quantile(&self, p: f64) -> Option<f64> {
        if !self.is_valid() || !p.is_finite() || p <= 0.0 || p >= 1.0 {
            return None;
        }
        // ln(1-p) via ln_1p: (1-p).ln() is 0 for p < 1e-16,
        // zeroing the quantile.
        let log1mp = (-p).ln_1p();
        if self.xi == 0.0 {
            return fin(-self.sigma * log1mp);
        }
        fin(self.sigma * (-self.xi * log1mp).exp_m1() / self.xi)
    }

    /// Mean exceedance — `None` for `xi >= 1`.
    pub fn mean(&self) -> Option<f64> {
        if !self.is_valid() || self.xi >= 1.0 {
            return None;
        }
        // 1 - xi overflowed to inf at xi = -1e308, reporting
        // a mean of 0; form the ratio in scaled arithmetic.
        let one = crate::numeric::ScaledFloat::from_f64(1.0);
        crate::numeric::ScaledFloat::from_f64(self.sigma)
            .div(one.sub(crate::numeric::ScaledFloat::from_f64(self.xi)))
            .to_f64()
    }

    /// Variance — `None` for `xi >= 1/2`.
    pub fn variance(&self) -> Option<f64> {
        if !self.is_valid() || self.xi >= 0.5 {
            return None;
        }
        // sigma^2 overflowed before a huge denominator (very
        // negative xi) could shrink it; scaled arithmetic
        // keeps every factor in range.
        let sf = crate::numeric::ScaledFloat::from_f64;
        let one = sf(1.0);
        let d1 = one.sub(sf(self.xi));
        let d2 = one.sub(sf(self.xi).mul_f64(2.0));
        sf(self.sigma)
            .mul(sf(self.sigma))
            .div(d1.mul(d1).mul(d2))
            .to_f64()
    }

    /// Return level: the level exceeded once per `period`
    /// observations on average, given threshold `u` exceeded
    /// with probability `exceedance_prob` per observation.
    /// Requires `period * exceedance_prob > 1` (otherwise the
    /// "return level" is below the threshold and the GPD fit
    /// says nothing about it).
    pub fn return_level(&self, threshold: f64, exceedance_prob: f64, period: f64) -> Option<f64> {
        if !self.is_valid()
            || !threshold.is_finite()
            || !exceedance_prob.is_finite()
            || exceedance_prob <= 0.0
            || exceedance_prob > 1.0
            || !period.is_finite()
            || period <= 1.0
        {
            return None;
        }
        let m = period * exceedance_prob;
        if m <= 1.0 {
            return None;
        }
        if self.xi == 0.0 {
            return fin(threshold + self.sigma * m.ln());
        }
        fin(threshold + self.sigma * (self.xi * m.ln()).exp_m1() / self.xi)
    }
}

/// Fit a GPD to threshold exceedances by probability-weighted
/// moments (Hosking–Wallis). All values must be `>= 0` and at
/// least 5 of them; a fit landing on `sigma <= 0` is refused.
pub fn gpd_fit_pwm(exceedances: &[f64]) -> Option<GpdParams> {
    check_slice(exceedances, MAX_EVT_OBSERVATIONS)?;
    let n = exceedances.len();
    if n < 5 || exceedances.iter().any(|&y| y < 0.0) {
        return None;
    }
    let scale = exceedances.iter().fold(0.0f64, |s, v| s.max(v.abs()));
    if scale == 0.0 {
        return None;
    }
    let mut sorted: Vec<f64> = exceedances.iter().map(|v| v / scale).collect();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mut b0 = 0.0;
    let mut b1 = 0.0;
    for (i, &y) in sorted.iter().enumerate() {
        b0 += y;
        // b1 = E[Y (1-F)] estimator: weight (n-1-i)/(n-1).
        b1 += (n - 1 - i) as f64 / (n - 1) as f64 * y;
    }
    b0 /= n as f64;
    b1 /= n as f64;
    let denom = b0 - 2.0 * b1;
    if denom == 0.0 || b0 <= 0.0 {
        return None;
    }
    let xi = 2.0 - b0 / denom;
    let sigma = 2.0 * b0 * b1 / denom;
    let params = GpdParams {
        sigma: fin(sigma * scale)?,
        xi: fin(xi)?,
    };
    params.is_valid().then_some(params)
}

/// Hill estimator of the tail index `alpha` (so the EVT shape
/// is `xi = 1/alpha`) from the `k` largest of `data`, which
/// must be positive. Returns `alpha`; a non-positive estimate
/// (data with no heavy tail in the top `k`) is refused
/// rather than returned as a negative "index".
pub fn hill_tail_index(data: &[f64], k: usize) -> Option<f64> {
    check_slice(data, MAX_EVT_OBSERVATIONS)?;
    let n = data.len();
    if k == 0 || k >= n || data.iter().any(|&x| x <= 0.0) {
        return None;
    }
    let mut sorted = data.to_vec();
    sorted.sort_by(|a, b| b.partial_cmp(a).unwrap_or(std::cmp::Ordering::Equal));
    let threshold = sorted[k];
    let mut s = 0.0;
    for &x in &sorted[..k] {
        // ln x - ln threshold: the ratio itself overflows
        // for x = 1e308 over a subnormal threshold.
        s += x.ln() - threshold.ln();
    }
    let xi_hat = s / k as f64;
    if xi_hat <= 0.0 || !xi_hat.is_finite() {
        return None;
    }
    fin(1.0 / xi_hat)
}

// =====================================================================
// Stochastic differential equations
// =====================================================================

fn check_sde(x0: f64, t0: f64, t1: f64, steps: usize) -> Option<f64> {
    if !x0.is_finite() || !t0.is_finite() || !t1.is_finite() || t1 <= t0 {
        return None;
    }
    if steps == 0 || steps > MAX_SDE_STEPS {
        return None;
    }
    fin((t1 - t0) / steps as f64)
}

/// Euler–Maruyama path for the scalar SDE
/// `dX = a(t, X) dt + b(t, X) dW` from `x0` at `t0` to `t1`
/// in `steps` steps (strong order 1/2, weak order 1).
/// Returns `steps + 1` values including `x0`. The Brownian
/// increments come from the seeded stream, so the path is
/// reproducible; a coefficient returning a non-finite value
/// anywhere on the path refuses the whole path.
pub fn sde_euler_maruyama<A, B>(
    drift: A,
    diffusion: B,
    x0: f64,
    t0: f64,
    t1: f64,
    steps: usize,
    seed: u64,
) -> Option<Vec<f64>>
where
    A: Fn(f64, f64) -> Option<f64>,
    B: Fn(f64, f64) -> Option<f64>,
{
    let dt = check_sde(x0, t0, t1, steps)?;
    let sqrt_dt = dt.sqrt();
    let mut rng = Rng::new(seed);
    let mut path = Vec::with_capacity(steps + 1);
    let mut x = x0;
    path.push(x);
    for i in 0..steps {
        let t = t0 + i as f64 * dt;
        let a = fin(drift(t, x)?)?;
        let b = fin(diffusion(t, x)?)?;
        x = fin(x + a * dt + b * sqrt_dt * rng.normal())?;
        path.push(x);
    }
    Some(path)
}

/// Milstein path for `dX = a dt + b dW` with diffusion
/// derivative `b' = db/dx` supplied: the extra
/// `0.5 b b' ((dW)^2 - dt)` term raises the strong order to
/// 1. For additive noise (`b' = 0`) it reduces to
/// Euler–Maruyama exactly.
pub fn sde_milstein<A, B, D>(
    drift: A,
    diffusion: B,
    diffusion_deriv: D,
    x0: f64,
    t0: f64,
    t1: f64,
    steps: usize,
    seed: u64,
) -> Option<Vec<f64>>
where
    A: Fn(f64, f64) -> Option<f64>,
    B: Fn(f64, f64) -> Option<f64>,
    D: Fn(f64, f64) -> Option<f64>,
{
    let dt = check_sde(x0, t0, t1, steps)?;
    let sqrt_dt = dt.sqrt();
    let mut rng = Rng::new(seed);
    let mut path = Vec::with_capacity(steps + 1);
    let mut x = x0;
    path.push(x);
    for i in 0..steps {
        let t = t0 + i as f64 * dt;
        let a = fin(drift(t, x)?)?;
        let b = fin(diffusion(t, x)?)?;
        let db = fin(diffusion_deriv(t, x)?)?;
        let dw = sqrt_dt * rng.normal();
        x = fin(x + a * dt + b * dw + 0.5 * b * db * (dw * dw - dt))?;
        path.push(x);
    }
    Some(path)
}

/// Summary statistics of an SDE terminal-value ensemble.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SdeEnsemble {
    pub mean: f64,
    pub variance: f64,
    /// Standard error of the mean, `sqrt(variance / paths)`.
    pub std_error: f64,
    pub min: f64,
    pub max: f64,
    pub paths: usize,
}

fn ensemble_stats(values: &[f64]) -> Option<SdeEnsemble> {
    if values.is_empty() || values.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let n = values.len() as f64;
    // Scaled moments: the raw sum overflows for an ensemble
    // of 1e308 values whose mean/variance are representable.
    let scale = values.iter().fold(0.0f64, |s, v| s.max(v.abs()));
    if scale == 0.0 {
        return Some(SdeEnsemble {
            mean: 0.0,
            variance: 0.0,
            std_error: 0.0,
            min: 0.0,
            max: 0.0,
            paths: values.len(),
        });
    }
    let mean_scaled = values.iter().map(|v| v / scale).sum::<f64>() / n;
    let mean = mean_scaled * scale;
    let variance = if values.len() > 1 {
        let var_scaled = values
            .iter()
            .map(|v| (v / scale - mean_scaled).powi(2))
            .sum::<f64>()
            / (n - 1.0);
        var_scaled * scale * scale
    } else {
        0.0
    };
    Some(SdeEnsemble {
        mean: fin(mean)?,
        variance: fin(variance)?,
        std_error: fin((variance / n).sqrt())?,
        min: values.iter().fold(f64::INFINITY, |a, &b| a.min(b)),
        max: values.iter().fold(f64::NEG_INFINITY, |a, &b| a.max(b)),
        paths: values.len(),
    })
}

/// Terminal-value ensemble statistics for Euler–Maruyama over
/// `paths` independent seeded paths. With `antithetic`, each
/// path is paired with the path driven by the negated
/// Brownian increments (variance reduction for monotone
/// payoffs); `paths` must then be even, and the reported
/// standard error is computed from the pair averages, which
/// is the honest one for the antithetic estimator.
pub fn sde_terminal_ensemble<A, B>(
    drift: A,
    diffusion: B,
    x0: f64,
    t0: f64,
    t1: f64,
    steps: usize,
    paths: usize,
    seed: u64,
    antithetic: bool,
) -> Option<SdeEnsemble>
where
    A: Fn(f64, f64) -> Option<f64>,
    B: Fn(f64, f64) -> Option<f64>,
{
    let dt = check_sde(x0, t0, t1, steps)?;
    if paths == 0 || paths > MAX_SDE_PATHS || (antithetic && paths % 2 != 0) {
        return None;
    }
    let work = (paths as u64).checked_mul(steps as u64)?;
    if work > MAX_SDE_WORK {
        return None;
    }
    let sqrt_dt = dt.sqrt();
    let mut rng = Rng::new(seed);
    let run = |signs: &[f64]| -> Option<f64> {
        let mut x = x0;
        for (i, &z) in signs.iter().enumerate() {
            let t = t0 + i as f64 * dt;
            let a = fin(drift(t, x)?)?;
            let b = fin(diffusion(t, x)?)?;
            x = fin(x + a * dt + b * sqrt_dt * z)?;
        }
        Some(x)
    };
    let mut values = Vec::with_capacity(paths);
    if antithetic {
        let mut pair_averages = Vec::with_capacity(paths / 2);
        for _ in 0..paths / 2 {
            let zs: Vec<f64> = (0..steps).map(|_| rng.normal()).collect();
            let plus = run(&zs)?;
            let neg: Vec<f64> = zs.iter().map(|z| -z).collect();
            let minus = run(&neg)?;
            values.push(plus);
            values.push(minus);
            pair_averages.push(0.5 * (plus + minus));
        }
        let mut stats = ensemble_stats(&values)?;
        let pair_stats = ensemble_stats(&pair_averages)?;
        stats.std_error = pair_stats.std_error;
        Some(stats)
    } else {
        for _ in 0..paths {
            let zs: Vec<f64> = (0..steps).map(|_| rng.normal()).collect();
            values.push(run(&zs)?);
        }
        ensemble_stats(&values)
    }
}

/// Exact geometric Brownian motion path
/// `dX = mu X dt + sigma X dW`, `x0 > 0`, by the closed-form
/// transition `X(t+dt) = X(t) exp((mu - sigma^2/2) dt +
/// sigma sqrt(dt) Z)` — no discretisation error at the grid
/// points, and positivity is preserved exactly (unlike
/// Euler–Maruyama, which can cross zero).
pub fn gbm_exact_path(
    mu: f64,
    sigma: f64,
    x0: f64,
    t1: f64,
    steps: usize,
    seed: u64,
) -> Option<Vec<f64>> {
    if !mu.is_finite() || !sigma.is_finite() || sigma < 0.0 || x0 <= 0.0 {
        return None;
    }
    let dt = check_sde(x0, 0.0, t1, steps)?;
    let mut rng = Rng::new(seed);
    let mut path = Vec::with_capacity(steps + 1);
    let mut x = x0;
    path.push(x);
    for _ in 0..steps {
        let z = rng.normal();
        x = fin(x * ((mu - 0.5 * sigma * sigma) * dt + sigma * dt.sqrt() * z).exp())?;
        if x <= 0.0 {
            return None;
        }
        path.push(x);
    }
    Some(path)
}

/// Exact GBM terminal mean and variance:
/// `E[X_T] = x0 e^{mu T}`,
/// `Var = x0^2 e^{2 mu T} (e^{sigma^2 T} - 1)`.
pub fn gbm_mean_variance(mu: f64, sigma: f64, x0: f64, t: f64) -> Option<(f64, f64)> {
    if !mu.is_finite()
        || !sigma.is_finite()
        || sigma < 0.0
        || x0 <= 0.0
        || !t.is_finite()
        || t < 0.0
    {
        return None;
    }
    // Log-form fallback when exp(mu t) over/underflows
    // against a compensating x0; variance as
    // (mean * sqrt(expm1(sigma^2 t)))^2 so x0^2 cannot
    // overflow before the exponential shrinks it, and
    // expm1 keeps tiny-sigma variance from cancelling.
    let mean = {
        let direct = x0 * (mu * t).exp();
        if direct.is_finite() && direct > 0.0 {
            direct
        } else {
            (x0.ln() + mu * t).exp()
        }
    };
    let z = (sigma * t.sqrt()).powi(2);
    // z itself underflowed to 0 for sigma sqrt(t) < 1e-162
    // although mean^2 * z is representable: sqrt(expm1(z))
    // ~ sigma sqrt(t) there, formed without squaring.
    let root = if z < 1e-8 {
        sigma * t.sqrt() * (1.0 + z / 4.0)
    } else {
        z.exp_m1().sqrt()
    };
    let scaled = mean * root;
    let var = scaled * scaled;
    Some((fin(mean)?, fin(var)?))
}

/// Exact Ornstein–Uhlenbeck transition moments for
/// `dX = theta (mu - X) dt + sigma dW`, `theta > 0`:
/// `E[X_{t+dt} | X_t] = mu + (X_t - mu) e^{-theta dt}`,
/// `Var = sigma^2 (1 - e^{-2 theta dt}) / (2 theta)`.
/// The stationary variance is the `dt -> infinity` limit,
/// `sigma^2 / (2 theta)`.
pub fn ou_transition_moments(
    theta: f64,
    mu: f64,
    sigma: f64,
    x: f64,
    dt: f64,
) -> Option<(f64, f64)> {
    if !theta.is_finite()
        || theta <= 0.0
        || !mu.is_finite()
        || !sigma.is_finite()
        || sigma < 0.0
        || !x.is_finite()
        || !dt.is_finite()
        || dt < 0.0
    {
        return None;
    }
    let decay = (-theta * dt).exp();
    // Lerp form: x - mu overflowed for opposite extremes.
    // 1 - decay via expm1: it rounded to 0 at theta*dt ~
    // 1e-17, erasing a representable mean-reversion term.
    let mean = mu * (-(-theta * dt).exp_m1()) + x * decay;
    // Var = sigma^2 * g with g = (1 - e^{-2 theta dt}) /
    // (2 theta), formed via expm1 (tiny theta*dt
    // cancelled to 0) and applied as (sigma*sqrt(g))^2
    // (sigma^2 overflowed at sigma = 1e200).
    let w = theta * dt;
    let g = if w < 1.0 {
        if w == 0.0 {
            dt
        } else {
            dt * (-(-2.0 * w).exp_m1()) / (2.0 * w)
        }
    } else {
        (-(-2.0 * w).exp_m1()) / (2.0 * theta)
    };
    let scaled = sigma * g.sqrt();
    let var = scaled * scaled;
    Some((fin(mean)?, fin(var)?))
}

/// Exact-discretisation OU path (Gaussian transitions, so
/// the grid values are exact samples of the process).
pub fn ou_exact_path(
    theta: f64,
    mu: f64,
    sigma: f64,
    x0: f64,
    t1: f64,
    steps: usize,
    seed: u64,
) -> Option<Vec<f64>> {
    let dt = check_sde(x0, 0.0, t1, steps)?;
    // Validates theta/mu/sigma.
    ou_transition_moments(theta, mu, sigma, x0, dt)?;
    let mut rng = Rng::new(seed);
    let mut path = Vec::with_capacity(steps + 1);
    let mut x = x0;
    path.push(x);
    for _ in 0..steps {
        let (mean, var) = ou_transition_moments(theta, mu, sigma, x, dt)?;
        x = fin(mean + var.sqrt() * rng.normal())?;
        path.push(x);
    }
    Some(path)
}

/// CIR square-root diffusion path
/// `dX = kappa (theta - X) dt + sigma sqrt(X) dW` (the Heston
/// variance process) by the *exact* transition: conditional
/// on `X_t = x`, `X_{t+dt} = c * Y` where `Y` is non-central
/// chi-squared with `d = 4 kappa theta / sigma^2` degrees of
/// freedom and non-centrality
/// `4 kappa e^{-kappa dt} x / (sigma^2 (1 - e^{-kappa dt}))`,
/// `c = sigma^2 (1 - e^{-kappa dt}) / (4 kappa)`, sampled by
/// the Poisson mixture of central chi-squareds. No
/// discretisation error and no reflection bias — schemes
/// that reflect or truncate at zero measurably inflate the
/// mean exactly in the Feller-violating regime
/// (`2 kappa theta < sigma^2`) where the process hits zero.
/// `x0 >= 0`, `kappa, theta > 0`, `sigma >= 0` (`sigma = 0`
/// is the deterministic mean-reversion path).
pub fn cir_path(
    kappa: f64,
    theta: f64,
    sigma: f64,
    x0: f64,
    t1: f64,
    steps: usize,
    seed: u64,
) -> Option<Vec<f64>> {
    if !kappa.is_finite()
        || kappa <= 0.0
        || !theta.is_finite()
        || theta <= 0.0
        || !sigma.is_finite()
        || sigma < 0.0
        || x0 < 0.0
    {
        return None;
    }
    let dt = check_sde(x0, 0.0, t1, steps)?;
    let mut rng = Rng::new(seed);
    let mut path = Vec::with_capacity(steps + 1);
    let mut x = x0;
    path.push(x);
    if sigma == 0.0 {
        let decay = (-kappa * dt).exp();
        for _ in 0..steps {
            x = fin(theta + (x - theta) * decay)?;
            path.push(x);
        }
        return Some(path);
    }
    let decay = (-kappa * dt).exp();
    // -expm1: 1 - exp(-kappa dt) rounded to 0 at
    // kappa dt = 1e-17, refusing a valid tiny step.
    // Scaled: sigma^2 over/underflowed at extreme sigma
    // although c and d are representable.
    let one_minus_decay = -(-kappa * dt).exp_m1();
    let sf = crate::numeric::ScaledFloat::from_f64;
    let sigma2 = sf(sigma).mul(sf(sigma));
    let c = sigma2
        .mul(sf(one_minus_decay))
        .div(sf(kappa))
        .div(sf(4.0))
        .to_f64()
        .unwrap_or(f64::NAN);
    let d = sf(kappa)
        .mul(sf(theta))
        .mul(sf(4.0))
        .div(sigma2)
        .to_f64()
        .unwrap_or(f64::NAN);
    if !c.is_finite() || c <= 0.0 || !d.is_finite() || d <= 0.0 {
        return None;
    }
    for _ in 0..steps {
        let lambda = sf(kappa)
            .mul(sf(decay))
            .mul(sf(x))
            .mul(sf(4.0))
            .div(sigma2.mul(sf(one_minus_decay)))
            .to_f64()
            .unwrap_or(f64::NAN);
        if !lambda.is_finite() || lambda < 0.0 {
            return None;
        }
        let j = poisson_sample(&mut rng, 0.5 * lambda)?;
        // Y | J ~ chi2_{d + 2J} = 2 * Gamma((d + 2J)/2, 1).
        let y = 2.0 * gamma_sample(&mut rng, 0.5 * (d + 2.0 * j))?;
        x = fin(c * y)?;
        if x < 0.0 {
            return None;
        }
        path.push(x);
    }
    Some(path)
}

/// Poisson sample: Knuth's product method for small means,
/// a rounded normal approximation for large ones (relative
/// error negligible where it is used, in the CIR mixture).
fn poisson_sample(rng: &mut Rng, mean: f64) -> Option<f64> {
    if !mean.is_finite() || mean < 0.0 {
        return None;
    }
    if mean == 0.0 {
        return Some(0.0);
    }
    if mean < 30.0 {
        let limit = (-mean).exp();
        let mut k = 0.0;
        let mut prod = 1.0;
        loop {
            prod *= rng.uniform_open();
            if prod <= limit {
                return Some(k);
            }
            k += 1.0;
            if k > 10_000.0 {
                return None;
            }
        }
    }
    let approx = mean + mean.sqrt() * rng.normal();
    fin(approx.round().max(0.0))
}

/// Brownian motion path on `[0, t1]` with `steps` increments
/// (`steps + 1` values, starting at 0).
pub fn brownian_motion_path(t1: f64, steps: usize, seed: u64) -> Option<Vec<f64>> {
    let dt = check_sde(0.0, 0.0, t1, steps)?;
    let mut rng = Rng::new(seed);
    let mut path = Vec::with_capacity(steps + 1);
    let mut w = 0.0;
    path.push(w);
    for _ in 0..steps {
        w = fin(w + dt.sqrt() * rng.normal())?;
        path.push(w);
    }
    Some(path)
}

/// Brownian bridge: sample `W` at interior `times`
/// (strictly increasing, inside `(t0, t1)`) conditional on
/// `W(t0) = w0`, `W(t1) = w1`, by recursive conditional
/// bisection — so the joint law across times is correct, not
/// just each marginal. The conditional variance at `t` given
/// segment endpoints `(a, wa)`, `(b, wb)` is
/// `(t-a)(b-t)/(b-a)`, vanishing at the endpoints as it must.
pub fn brownian_bridge(
    t0: f64,
    w0: f64,
    t1: f64,
    w1: f64,
    times: &[f64],
    seed: u64,
) -> Option<Vec<f64>> {
    if !t0.is_finite() || !t1.is_finite() || t1 <= t0 || !w0.is_finite() || !w1.is_finite() {
        return None;
    }
    if times.is_empty() || times.len() > MAX_SDE_STEPS {
        return None;
    }
    if times.iter().any(|&t| !t.is_finite() || t <= t0 || t >= t1)
        || times.windows(2).any(|w| w[1] <= w[0])
    {
        return None;
    }
    let mut rng = Rng::new(seed);
    let mut out = vec![0.0; times.len()];
    // Explicit stack of (lo_idx, hi_idx, a, wa, b, wb) segments
    // over the index range [lo, hi) of `times`.
    let mut stack: Vec<(usize, usize, f64, f64, f64, f64)> = vec![(0, times.len(), t0, w0, t1, w1)];
    while let Some((lo, hi, a, wa, b, wb)) = stack.pop() {
        if lo >= hi {
            continue;
        }
        let mid = (lo + hi) / 2;
        let t = times[mid];
        let mean = wa + (wb - wa) * (t - a) / (b - a);
        let var = (t - a) * (b - t) / (b - a);
        let value = fin(mean + var.sqrt() * rng.normal())?;
        out[mid] = value;
        stack.push((lo, mid, a, wa, t, value));
        stack.push((mid + 1, hi, t, value, b, wb));
    }
    Some(out)
}

/// Approximate Ito integral `int_0^T f(W_t) dW_t` by the
/// left-point sum (the Ito definition), or with
/// `midpoint = true` the Stratonovich-flavoured midpoint sum
/// — the two differ by the correction `0.5 int f'(W_t) dt`,
/// which the tests exhibit for `f(w) = w` (Ito gives
/// `(W_T^2 - T)/2`, Stratonovich `W_T^2/2`).
pub fn ito_integral_approx<F: Fn(f64) -> Option<f64>>(
    f: F,
    t1: f64,
    steps: usize,
    seed: u64,
    midpoint: bool,
) -> Option<f64> {
    let dt = check_sde(0.0, 0.0, t1, steps)?;
    let mut rng = Rng::new(seed);
    let mut w = 0.0;
    let mut sum = 0.0;
    for _ in 0..steps {
        let dw = dt.sqrt() * rng.normal();
        let at = if midpoint { w + 0.5 * dw } else { w };
        sum += fin(f(at)?)? * dw;
        w += dw;
        if !sum.is_finite() || !w.is_finite() {
            return None;
        }
    }
    fin(sum)
}

/// Strong-convergence study for Euler–Maruyama on GBM: for
/// each level `l = 0..levels`, step count
/// `base_steps * 2^l`, the RMS terminal error against the
/// exact solution driven by the *same* Brownian increments
/// (aggregated from the finest grid), averaged over `paths`.
/// The RMS error should decay like `dt^{1/2}` — the returned
/// pairs `(steps, rms_error)` let the caller verify the rate
/// instead of trusting it.
pub fn sde_strong_convergence_gbm(
    mu: f64,
    sigma: f64,
    x0: f64,
    t1: f64,
    base_steps: usize,
    levels: usize,
    paths: usize,
    seed: u64,
) -> Option<Vec<(usize, f64)>> {
    if !mu.is_finite() || !sigma.is_finite() || sigma < 0.0 || x0 <= 0.0 {
        return None;
    }
    if base_steps == 0 || levels == 0 || levels > 20 || paths == 0 || paths > MAX_SDE_PATHS {
        return None;
    }
    let finest = base_steps.checked_shl((levels - 1) as u32)?;
    check_sde(x0, 0.0, t1, finest)?;
    let work = (paths as u64).checked_mul(finest as u64)?;
    if work > MAX_SDE_WORK {
        return None;
    }
    let dt_fine = t1 / finest as f64;
    let mut rng = Rng::new(seed);
    let mut sq_err = vec![0.0f64; levels];
    for _ in 0..paths {
        let increments: Vec<f64> = (0..finest).map(|_| dt_fine.sqrt() * rng.normal()).collect();
        let w_total: f64 = increments.iter().sum();
        let exact = x0 * ((mu - 0.5 * sigma * sigma) * t1 + sigma * w_total).exp();
        if !exact.is_finite() {
            return None;
        }
        for level in 0..levels {
            let steps = base_steps << level;
            let block = finest / steps;
            let dt = t1 / steps as f64;
            let mut x = x0;
            for s in 0..steps {
                let dw: f64 = increments[s * block..(s + 1) * block].iter().sum();
                x += mu * x * dt + sigma * x * dw;
                if !x.is_finite() {
                    return None;
                }
            }
            sq_err[level] += (x - exact).powi(2);
        }
    }
    let mut out = Vec::with_capacity(levels);
    for level in 0..levels {
        out.push((
            base_steps << level,
            fin((sq_err[level] / paths as f64).sqrt())?,
        ));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(a: f64, b: f64, tol: f64) -> bool {
        (a - b).abs() <= tol
    }

    fn pt(x: f64, y: f64) -> Point {
        Point { x, y }
    }

    // ---- spectral ----

    #[test]
    fn cheb_diff_matrix_differentiates_polynomials() {
        let n = 16;
        let x = cheb_lobatto_grid(n).unwrap();
        let d = cheb_differentiation_matrix(n).unwrap();
        // u = x^3 - 2x, u' = 3x^2 - 2 exactly for n >= 3.
        let u: Vec<f64> = x.iter().map(|t| t.powi(3) - 2.0 * t).collect();
        let du = spectral_matvec(&d, &u).unwrap();
        for (t, v) in x.iter().zip(&du) {
            assert!(approx(*v, 3.0 * t * t - 2.0, 1e-10), "{t} {v}");
        }
        // Constants differentiate to zero (negative-sum trick).
        let dc = spectral_matvec(&d, &vec![3.0; n + 1]).unwrap();
        assert!(dc.iter().all(|v| v.abs() < 1e-12));
        assert!(cheb_differentiation_matrix(0).is_none());
        assert!(cheb_differentiation_matrix(MAX_CHEB_ORDER + 1).is_none());
    }

    #[test]
    fn cheb_barycentric_and_clenshaw_curtis() {
        let n = 32;
        let x = cheb_lobatto_grid(n).unwrap();
        let u: Vec<f64> = x.iter().map(|t| t.exp()).collect();
        assert!(approx(
            cheb_barycentric_eval(&u, 0.3).unwrap(),
            0.3f64.exp(),
            1e-12
        ));
        assert_eq!(cheb_barycentric_eval(&u, 1.0).unwrap(), u[0]);
        assert!(cheb_barycentric_eval(&u, 1.5).is_none()); // no extrapolation
        let w = clenshaw_curtis_weights(n).unwrap();
        assert!(approx(w.iter().sum::<f64>(), 2.0, 1e-13));
        assert!(w.iter().all(|v| *v > 0.0));
        // int_{-1}^{1} e^x dx = e - 1/e; mapped to [0, 2]: e^2 - 1.
        let u2: Vec<f64> = x.iter().map(|t| (t + 1.0).exp()).collect();
        assert!(approx(
            clenshaw_curtis_integrate(&u2, 0.0, 2.0).unwrap(),
            2.0f64.exp() - 1.0,
            1e-11
        ));
        assert!(clenshaw_curtis_integrate(&u2, 2.0, 0.0).is_none());
    }

    #[test]
    fn collocation_bvp_recovers_known_solution() {
        // u'' - u = 0 on [-1, 1], u = cosh(x) / cosh(1) scaled:
        // use u = e^x: u'' + 0 u' - u = 0, u(-1)=e^-1, u(1)=e.
        let n = 24;
        let zeros = vec![0.0; n + 1];
        let neg_one = vec![-1.0; n + 1];
        let sol = cheb_collocation_bvp(
            n,
            -1.0,
            1.0,
            &zeros,
            &neg_one,
            &zeros,
            (-1.0f64).exp(),
            1.0f64.exp(),
        )
        .unwrap();
        for (x, u) in sol.x.iter().zip(&sol.u) {
            assert!(approx(*u, x.exp(), 1e-10), "{x} {u}");
        }
        assert!(sol.max_residual < 1e-8);
        // u'' = -pi^2 sin(pi x) on [0,1], u = sin(pi x).
        let n = 32;
        let grid = cheb_lobatto_grid(n).unwrap();
        let xs: Vec<f64> = grid.iter().map(|t| 0.5 * (t + 1.0)).collect();
        let f: Vec<f64> = xs
            .iter()
            .map(|x| -std::f64::consts::PI.powi(2) * (std::f64::consts::PI * x).sin())
            .collect();
        let sol = cheb_collocation_bvp(
            n,
            0.0,
            1.0,
            &vec![0.0; n + 1],
            &vec![0.0; n + 1],
            &f,
            0.0,
            0.0,
        )
        .unwrap();
        for (x, u) in sol.x.iter().zip(&sol.u) {
            assert!(approx(*u, (std::f64::consts::PI * x).sin(), 1e-9));
        }
        // Hostile: wrong lengths, reversed interval.
        assert!(cheb_collocation_bvp(
            8,
            1.0,
            -1.0,
            &zeros[..9],
            &zeros[..9],
            &zeros[..9],
            0.0,
            0.0
        )
        .is_none());
        assert!(cheb_collocation_bvp(
            8,
            -1.0,
            1.0,
            &zeros[..5],
            &zeros[..9],
            &zeros[..9],
            0.0,
            0.0
        )
        .is_none());
    }

    #[test]
    fn fourier_spectral_derivative_and_evolution() {
        let n = 64;
        let period = std::f64::consts::TAU;
        let u: Vec<f64> = (0..n)
            .map(|j| (3.0 * period * j as f64 / n as f64).sin())
            .collect();
        let du = fourier_spectral_derivative(&u, period, 1).unwrap();
        for j in 0..n {
            let x = period * j as f64 / n as f64;
            assert!(approx(du[j], 3.0 * (3.0 * x).cos(), 1e-10));
        }
        let ddu = fourier_spectral_derivative(&u, period, 2).unwrap();
        for j in 0..n {
            assert!(approx(ddu[j], -9.0 * u[j], 1e-9));
        }
        assert!(fourier_spectral_derivative(&u, period, 3).is_none());
        assert!(fourier_spectral_derivative(&u[..63], period, 1).is_none());
        // Heat: mode 3 decays by exp(-alpha * 9 * t).
        let heated = fourier_heat_evolve(&u, period, 0.1, 0.5).unwrap();
        let damp = (-0.1f64 * 9.0 * 0.5).exp();
        for j in 0..n {
            assert!(approx(heated[j], damp * u[j], 1e-11));
        }
        assert!(fourier_heat_evolve(&u, period, -0.1, 0.5).is_none());
        // Advection by c*t = one grid cell shifts the samples.
        let shift = period / n as f64;
        let moved = fourier_advection_evolve(&u, period, 1.0, shift).unwrap();
        for j in 0..n {
            assert!(approx(moved[j], u[(j + n - 1) % n], 1e-10));
        }
        // Poisson: -u'' = 9 sin(3x) => u = sin(3x).
        let f: Vec<f64> = u.iter().map(|v| 9.0 * v).collect();
        let sol = fourier_poisson_solve(&f, period).unwrap();
        for j in 0..n {
            assert!(approx(sol[j], u[j], 1e-10));
        }
        // Non-zero mean RHS has no periodic solution: refused.
        let bad: Vec<f64> = f.iter().map(|v| v + 1.0).collect();
        assert!(fourier_poisson_solve(&bad, period).is_none());
        // Filter leaves low modes, kills Nyquist noise.
        let mut noisy = u.clone();
        for j in 0..n {
            noisy[j] += if j % 2 == 0 { 0.5 } else { -0.5 };
        }
        let filtered = fourier_exponential_filter(&noisy, 36.0, 8.0).unwrap();
        for j in 0..n {
            assert!(approx(filtered[j], u[j], 1e-6));
        }
    }

    // ---- optimisation ----

    fn rosenbrock(x: &[f64]) -> Option<f64> {
        Some((1.0 - x[0]).powi(2) + 100.0 * (x[1] - x[0] * x[0]).powi(2))
    }
    fn rosenbrock_grad(x: &[f64]) -> Option<Vec<f64>> {
        Some(vec![
            -2.0 * (1.0 - x[0]) - 400.0 * x[0] * (x[1] - x[0] * x[0]),
            200.0 * (x[1] - x[0] * x[0]),
        ])
    }

    #[test]
    fn bfgs_and_lbfgs_solve_rosenbrock() {
        let r = bfgs_minimize(rosenbrock, rosenbrock_grad, &[-1.2, 1.0], 500, 1e-10).unwrap();
        assert!(r.converged, "{r:?}");
        assert!(approx(r.x[0], 1.0, 1e-6) && approx(r.x[1], 1.0, 1e-6));
        assert!(r.fx < 1e-12);
        let r = lbfgs_minimize(rosenbrock, rosenbrock_grad, &[-1.2, 1.0], 5, 500, 1e-10).unwrap();
        assert!(r.converged, "{r:?}");
        assert!(approx(r.x[0], 1.0, 1e-6) && approx(r.x[1], 1.0, 1e-6));
        // Numeric-gradient BFGS on a quadratic bowl.
        let r = bfgs_minimize_numeric(
            |x: &[f64]| Some((x[0] - 3.0).powi(2) + 4.0 * (x[1] + 1.0).powi(2)),
            &[0.0, 0.0],
            100,
            1e-8,
        )
        .unwrap();
        assert!(approx(r.x[0], 3.0, 1e-5) && approx(r.x[1], -1.0, 1e-5));
        // Hostile inputs.
        assert!(bfgs_minimize(rosenbrock, rosenbrock_grad, &[f64::NAN, 0.0], 10, 1e-6).is_none());
        assert!(bfgs_minimize(rosenbrock, rosenbrock_grad, &[0.0, 0.0], 0, 1e-6).is_none());
        assert!(lbfgs_minimize(rosenbrock, rosenbrock_grad, &[0.0, 0.0], 0, 10, 1e-6).is_none());
        // Undefined objective is a refusal, not a fake optimum.
        assert!(bfgs_minimize(|_| None, rosenbrock_grad, &[0.0, 0.0], 10, 1e-6).is_none());
    }

    #[test]
    fn bfgs_quadratic_converges_in_few_iterations() {
        // Ill-conditioned quadratic: BFGS builds the inverse
        // Hessian and finishes in O(n) iterations.
        let f = |x: &[f64]| Some(0.5 * (x[0] * x[0] + 100.0 * x[1] * x[1]));
        let g = |x: &[f64]| Some(vec![x[0], 100.0 * x[1]]);
        let r = bfgs_minimize(f, g, &[1.0, 1.0], 50, 1e-12).unwrap();
        assert!(r.converged && r.iterations <= 10, "{r:?}");
        assert!(norm2(&r.x) < 1e-9);
    }

    #[test]
    fn levenberg_marquardt_fits_exponential() {
        // Data from y = 2.5 exp(-0.7 t), fit (a, b) in a exp(-b t).
        let ts: Vec<f64> = (0..12).map(|i| i as f64 * 0.4).collect();
        let ys: Vec<f64> = ts.iter().map(|t| 2.5 * (-0.7 * t).exp()).collect();
        let residuals = |x: &[f64]| -> Option<Vec<f64>> {
            Some(
                ts.iter()
                    .zip(&ys)
                    .map(|(t, y)| x[0] * (-x[1] * t).exp() - y)
                    .collect(),
            )
        };
        let jacobian = |x: &[f64]| -> Option<Vec<Vec<f64>>> {
            Some(
                ts.iter()
                    .map(|t| vec![(-x[1] * t).exp(), -x[0] * t * (-x[1] * t).exp()])
                    .collect(),
            )
        };
        let r = levenberg_marquardt(residuals, jacobian, &[1.0, 0.1], 100, 1e-12).unwrap();
        assert!(approx(r.x[0], 2.5, 1e-7), "{r:?}");
        assert!(approx(r.x[1], 0.7, 1e-7), "{r:?}");
        assert!(r.cost < 1e-20);
    }

    #[test]
    fn powell_minimizes_without_gradient() {
        let r = powell_minimize(rosenbrock, &[-1.2, 1.0], 200, 1e-10).unwrap();
        assert!(approx(r.x[0], 1.0, 1e-4), "{r:?}");
        assert!(approx(r.x[1], 1.0, 1e-4), "{r:?}");
        assert!(r.fx < 1e-8);
        let r = powell_minimize(
            |x: &[f64]| Some((x[0] - 2.0).powi(2) + (x[1] + 3.0).powi(2) + (x[2] - 1.0).powi(2)),
            &[0.0, 0.0, 0.0],
            50,
            1e-12,
        )
        .unwrap();
        assert!(approx(r.x[0], 2.0, 1e-6));
        assert!(approx(r.x[1], -3.0, 1e-6));
        assert!(approx(r.x[2], 1.0, 1e-6));
    }

    #[test]
    fn finite_difference_gradient_accuracy() {
        let g = finite_difference_gradient(&|x: &[f64]| Some(x[0].sin() * x[1].exp()), &[0.5, 1.0])
            .unwrap();
        assert!(approx(g[0], 0.5f64.cos() * 1.0f64.exp(), 1e-8));
        assert!(approx(g[1], 0.5f64.sin() * 1.0f64.exp(), 1e-8));
    }

    // ---- geometry ----

    #[test]
    fn delaunay_square_plus_centre() {
        let pts = vec![
            pt(0.0, 0.0),
            pt(1.0, 0.0),
            pt(1.0, 1.0),
            pt(0.0, 1.0),
            pt(0.5, 0.5),
        ];
        let tris = delaunay_triangulation(&pts).unwrap();
        assert_eq!(tris.len(), 4);
        assert_eq!(delaunay_is_valid(&pts, &tris).unwrap(), true);
        // Areas tile the unit square.
        let area: f64 = tris
            .iter()
            .map(|t| 0.5 * cross2(pts[t[0]], pts[t[1]], pts[t[2]]).abs())
            .sum();
        assert!(approx(area, 1.0, 1e-12));
        // Duplicates and tiny inputs refused; collinear is empty.
        assert!(delaunay_triangulation(&[pt(0.0, 0.0), pt(0.0, 0.0), pt(1.0, 1.0)]).is_none());
        assert!(delaunay_triangulation(&[pt(0.0, 0.0), pt(1.0, 1.0)]).is_none());
        assert_eq!(
            delaunay_triangulation(&[pt(0.0, 0.0), pt(1.0, 1.0), pt(2.0, 2.0)]).unwrap(),
            Vec::<[usize; 3]>::new()
        );
        assert!(delaunay_triangulation(&[pt(f64::NAN, 0.0), pt(1.0, 0.0), pt(0.0, 1.0)]).is_none());
    }

    #[test]
    fn delaunay_random_points_valid_and_tiles_hull() {
        let mut rng = Rng::new(42);
        let pts: Vec<Point> = (0..60)
            .map(|_| pt(rng.uniform() * 10.0, rng.uniform() * 10.0))
            .collect();
        let tris = delaunay_triangulation(&pts).unwrap();
        assert_eq!(delaunay_is_valid(&pts, &tris).unwrap(), true);
        // Euler: T = 2n - 2 - h where h = hull vertices.
        let hull = crate::leap8::convex_hull(&pts).unwrap();
        assert_eq!(tris.len(), 2 * pts.len() - 2 - hull.len());
    }

    #[test]
    fn voronoi_cells_tile_the_box() {
        let pts = vec![
            pt(0.25, 0.25),
            pt(0.75, 0.25),
            pt(0.75, 0.75),
            pt(0.25, 0.75),
        ];
        let cells = voronoi_cells(&pts, pt(0.0, 0.0), pt(1.0, 1.0)).unwrap();
        assert_eq!(cells.len(), 4);
        let total: f64 = cells.iter().map(|c| 0.5 * signed_area2(c).abs()).sum();
        assert!(approx(total, 1.0, 1e-12));
        for (cell, p) in cells.iter().zip(&pts) {
            // Each site lies in its own cell (area ~0.25 each).
            assert!(approx(0.5 * signed_area2(cell).abs(), 0.25, 1e-12));
            let _ = p;
        }
        assert!(voronoi_cells(&pts, pt(1.0, 1.0), pt(0.0, 0.0)).is_none());
        assert!(
            voronoi_cells(&[pt(0.0, 0.0), pt(0.0, 0.0)], pt(-1.0, -1.0), pt(1.0, 1.0)).is_none()
        );
    }

    #[test]
    fn ear_clip_and_polygon_clipping() {
        // L-shaped hexagon, area 3.
        let poly = vec![
            pt(0.0, 0.0),
            pt(2.0, 0.0),
            pt(2.0, 1.0),
            pt(1.0, 1.0),
            pt(1.0, 2.0),
            pt(0.0, 2.0),
        ];
        assert_eq!(polygon_is_simple(&poly).unwrap(), true);
        let tris = ear_clip_triangulation(&poly).unwrap();
        assert_eq!(tris.len(), 4);
        let area: f64 = tris
            .iter()
            .map(|t| 0.5 * cross2(poly[t[0]], poly[t[1]], poly[t[2]]))
            .sum();
        assert!(approx(area, 3.0, 1e-12));
        // Clockwise input works too.
        let mut cw = poly.clone();
        cw.reverse();
        let tris = ear_clip_triangulation(&cw).unwrap();
        let area: f64 = tris
            .iter()
            .map(|t| 0.5 * cross2(cw[t[0]], cw[t[1]], cw[t[2]]))
            .sum();
        assert!(approx(area, 3.0, 1e-12));
        // Bowtie is not simple and is refused.
        let bowtie = vec![pt(0.0, 0.0), pt(1.0, 1.0), pt(1.0, 0.0), pt(0.0, 1.0)];
        assert_eq!(polygon_is_simple(&bowtie).unwrap(), false);
        assert!(ear_clip_triangulation(&bowtie).is_none());
        // Clip unit square by a shifted square: overlap 0.25.
        let subject = vec![pt(0.0, 0.0), pt(1.0, 0.0), pt(1.0, 1.0), pt(0.0, 1.0)];
        let clip = vec![pt(0.5, 0.5), pt(1.5, 0.5), pt(1.5, 1.5), pt(0.5, 1.5)];
        let out = clip_polygon_convex(&subject, &clip).unwrap();
        assert!(approx(0.5 * signed_area2(&out).abs(), 0.25, 1e-12));
        // Disjoint clip: empty, not an error.
        let far = vec![pt(5.0, 5.0), pt(6.0, 5.0), pt(6.0, 6.0), pt(5.0, 6.0)];
        assert!(clip_polygon_convex(&subject, &far).unwrap().is_empty());
        // Non-convex clip refused.
        assert!(clip_polygon_convex(&subject, &poly).is_none());
    }

    #[test]
    fn circumcircle_and_barycentric() {
        let (centre, radius) = circumcircle(pt(0.0, 0.0), pt(2.0, 0.0), pt(0.0, 2.0)).unwrap();
        assert!(approx(centre.x, 1.0, 1e-12) && approx(centre.y, 1.0, 1e-12));
        assert!(approx(radius, 2.0f64.sqrt(), 1e-12));
        assert!(circumcircle(pt(0.0, 0.0), pt(1.0, 1.0), pt(2.0, 2.0)).is_none());
        let (a, b, c) =
            barycentric_coordinates(pt(0.25, 0.25), pt(0.0, 0.0), pt(1.0, 0.0), pt(0.0, 1.0))
                .unwrap();
        assert!(approx(a + b + c, 1.0, 1e-12));
        assert!(approx(b, 0.25, 1e-12) && approx(c, 0.25, 1e-12));
        // Outside point: negative coordinate, not clamped.
        let (a, _, _) =
            barycentric_coordinates(pt(1.0, 1.0), pt(0.0, 0.0), pt(1.0, 0.0), pt(0.0, 1.0))
                .unwrap();
        assert!(a < 0.0);
    }

    // ---- copulas / EVT ----

    #[test]
    fn copula_margins_and_bounds() {
        let copulas = [
            Copula::Independence,
            Copula::Gaussian { rho: 0.6 },
            Copula::Clayton { theta: 2.0 },
            Copula::Gumbel { theta: 2.0 },
            Copula::Frank { theta: 5.0 },
            Copula::Frank { theta: -5.0 },
            Copula::Comonotonic,
            Copula::Countermonotonic,
        ];
        for c in copulas {
            assert!(approx(c.cdf(0.3, 1.0).unwrap(), 0.3, 1e-9), "{c:?}");
            assert!(approx(c.cdf(1.0, 0.7).unwrap(), 0.7, 1e-9), "{c:?}");
            assert_eq!(c.cdf(0.0, 0.7).unwrap(), 0.0);
            // Fréchet–Hoeffding bounds.
            let v = c.cdf(0.3, 0.7).unwrap();
            assert!(v >= 0.0 && v <= 0.3 + 1e-9, "{c:?} {v}");
            assert!(c.cdf(1.5, 0.5).is_none());
            assert!(c.cdf(f64::NAN, 0.5).is_none());
        }
        // Independence factorises; comonotonic is min.
        assert!(approx(
            Copula::Independence.cdf(0.3, 0.7).unwrap(),
            0.21,
            1e-15
        ));
        assert!(approx(
            Copula::Comonotonic.cdf(0.3, 0.7).unwrap(),
            0.3,
            1e-15
        ));
        assert!(Copula::Comonotonic.pdf(0.3, 0.7).is_none());
        assert!(Copula::Gaussian { rho: 1.0 }.cdf(0.5, 0.5).is_none());
        assert!(Copula::Clayton { theta: -1.0 }.cdf(0.5, 0.5).is_none());
        assert!(Copula::Gumbel { theta: 0.5 }.cdf(0.5, 0.5).is_none());
    }

    #[test]
    fn copula_conditional_matches_cdf_derivative() {
        // conditional_cdf(v|u) = dC/du, checked numerically —
        // this pins every family's formula independently.
        let copulas = [
            Copula::Gaussian { rho: -0.4 },
            Copula::Clayton { theta: 1.5 },
            Copula::Gumbel { theta: 1.8 },
            Copula::Frank { theta: 4.0 },
            Copula::Frank { theta: -4.0 },
        ];
        for c in copulas {
            let (u, v) = (0.35, 0.65);
            let h = 1e-6;
            let numeric = (c.cdf(u + h, v).unwrap() - c.cdf(u - h, v).unwrap()) / (2.0 * h);
            let analytic = c.conditional_cdf(v, u).unwrap();
            assert!(
                approx(numeric, analytic, 1e-4),
                "{c:?} {numeric} {analytic}"
            );
            // Density integrates the conditional: d/dv cond = pdf.
            let numeric_pdf = (c.conditional_cdf(v + h, u).unwrap()
                - c.conditional_cdf(v - h, u).unwrap())
                / (2.0 * h);
            assert!(approx(numeric_pdf, c.pdf(u, v).unwrap(), 1e-3), "{c:?}");
        }
    }

    #[test]
    fn copula_tau_calibration_round_trips() {
        for tau in [0.2, 0.5, 0.8] {
            assert!(approx(
                Copula::clayton_from_tau(tau)
                    .unwrap()
                    .kendall_tau()
                    .unwrap(),
                tau,
                1e-12
            ));
            assert!(approx(
                Copula::gumbel_from_tau(tau).unwrap().kendall_tau().unwrap(),
                tau,
                1e-12
            ));
            assert!(approx(
                Copula::gaussian_from_tau(tau)
                    .unwrap()
                    .kendall_tau()
                    .unwrap(),
                tau,
                1e-12
            ));
            assert!(approx(
                Copula::frank_from_tau(tau).unwrap().kendall_tau().unwrap(),
                tau,
                1e-6
            ));
        }
        assert!(approx(
            Copula::frank_from_tau(-0.4).unwrap().kendall_tau().unwrap(),
            -0.4,
            1e-6
        ));
        assert!(Copula::clayton_from_tau(-0.2).is_none());
        assert!(Copula::gaussian_from_tau(1.0).is_none());
        // Tail dependence: Clayton lower, Gumbel upper, Gaussian none.
        let (lo, hi) = Copula::Clayton { theta: 2.0 }.tail_dependence().unwrap();
        assert!(approx(lo, 2.0f64.powf(-0.5), 1e-12) && hi == 0.0);
        let (lo, hi) = Copula::Gumbel { theta: 2.0 }.tail_dependence().unwrap();
        assert!(lo == 0.0 && approx(hi, 2.0 - 2.0f64.sqrt(), 1e-12));
        assert_eq!(
            Copula::Gaussian { rho: 0.99 }.tail_dependence().unwrap(),
            (0.0, 0.0)
        );
        // Known bivariate normal value: P(X<=0,Y<=0) = 1/4 + asin(rho)/(2pi).
        let rho = 0.5;
        let v = bivariate_normal_cdf(0.0, 0.0, rho).unwrap();
        assert!(approx(
            v,
            0.25 + rho.asin() / (2.0 * std::f64::consts::PI),
            1e-6
        ));
    }

    #[test]
    fn copula_sampling_recovers_tau() {
        // Empirical Kendall tau of a seeded sample vs theory.
        fn empirical_tau(sample: &[(f64, f64)]) -> f64 {
            let n = sample.len();
            let mut concordant = 0i64;
            let mut discordant = 0i64;
            for i in 0..n {
                for j in i + 1..n {
                    let s = (sample[i].0 - sample[j].0) * (sample[i].1 - sample[j].1);
                    if s > 0.0 {
                        concordant += 1;
                    } else if s < 0.0 {
                        discordant += 1;
                    }
                }
            }
            (concordant - discordant) as f64 / (n * (n - 1) / 2) as f64
        }
        for c in [
            Copula::Clayton { theta: 2.0 },
            Copula::Gumbel { theta: 2.0 },
            Copula::Gaussian { rho: 0.7 },
            Copula::Frank { theta: 5.0 },
        ] {
            let sample = c.sample(7, 800).unwrap();
            assert!(sample
                .iter()
                .all(|&(u, v)| u > 0.0 && u < 1.0 && v > 0.0 && v < 1.0));
            let tau_hat = empirical_tau(&sample);
            let tau = c.kendall_tau().unwrap();
            assert!(approx(tau_hat, tau, 0.06), "{c:?} {tau_hat} {tau}");
        }
        assert!(Copula::Independence.sample(1, 0).is_none());
        assert!(Copula::Independence.sample(1, MAX_SAMPLES + 1).is_none());
    }

    #[test]
    fn gev_distribution_and_domain_honesty() {
        let g = GevParams {
            mu: 1.0,
            sigma: 2.0,
            xi: 0.2,
        };
        for p in [0.1, 0.5, 0.9, 0.99] {
            let q = g.quantile(p).unwrap();
            assert!(approx(g.cdf(q).unwrap(), p, 1e-10));
        }
        // Lower endpoint mu - sigma/xi = -9: CDF 0 below, pdf 0.
        assert_eq!(g.cdf(-10.0).unwrap(), 0.0);
        assert_eq!(g.pdf(-10.0).unwrap(), 0.0);
        assert!(g.log_likelihood(&[0.0, -10.0]).is_none());
        // Gumbel limit.
        let g0 = GevParams {
            mu: 0.0,
            sigma: 1.0,
            xi: 0.0,
        };
        assert!(approx(g0.cdf(0.0).unwrap(), (-1.0f64).exp(), 1e-12));
        assert!(approx(g0.mean().unwrap(), 0.577_215_664_901_532_9, 1e-12));
        // Moments that do not exist are None, never large numbers.
        assert!(GevParams {
            mu: 0.0,
            sigma: 1.0,
            xi: 1.0
        }
        .mean()
        .is_none());
        assert!(GevParams {
            mu: 0.0,
            sigma: 1.0,
            xi: 0.5
        }
        .variance()
        .is_none());
        assert!(GevParams {
            mu: 0.0,
            sigma: -1.0,
            xi: 0.0
        }
        .cdf(0.0)
        .is_none());
        // Return level increases with period.
        assert!(g.return_level(100.0).unwrap() > g.return_level(10.0).unwrap());
        assert!(g.return_level(1.0).is_none());
    }

    #[test]
    fn gev_and_gpd_pwm_fits_recover_parameters() {
        // Deterministic quantile sample from known parameters.
        let truth = GevParams {
            mu: 3.0,
            sigma: 1.5,
            xi: 0.15,
        };
        let n = 400;
        let data: Vec<f64> = (0..n)
            .map(|i| truth.quantile((i as f64 + 0.5) / n as f64).unwrap())
            .collect();
        let fit = gev_fit_pwm(&data).unwrap();
        assert!(approx(fit.mu, 3.0, 0.15), "{fit:?}");
        assert!(approx(fit.sigma, 1.5, 0.15), "{fit:?}");
        assert!(approx(fit.xi, 0.15, 0.08), "{fit:?}");
        assert!(gev_fit_pwm(&data[..4]).is_none());

        let truth = GpdParams {
            sigma: 2.0,
            xi: 0.25,
        };
        let data: Vec<f64> = (0..400)
            .map(|i| truth.quantile((i as f64 + 0.5) / 400.0).unwrap())
            .collect();
        let fit = gpd_fit_pwm(&data).unwrap();
        assert!(approx(fit.sigma, 2.0, 0.2), "{fit:?}");
        assert!(approx(fit.xi, 0.25, 0.08), "{fit:?}");
        assert!(gpd_fit_pwm(&[-1.0, 1.0, 2.0, 3.0, 4.0]).is_none());
        // GPD quantile/CDF round trip and return level.
        assert!(approx(
            truth.cdf(truth.quantile(0.9).unwrap()).unwrap(),
            0.9,
            1e-12
        ));
        let rl = truth.return_level(10.0, 0.05, 1000.0).unwrap();
        assert!(rl > 10.0);
        assert!(truth.return_level(10.0, 0.001, 100.0).is_none()); // below threshold
        assert!(GpdParams {
            sigma: 1.0,
            xi: 1.0
        }
        .mean()
        .is_none());
        // Hill estimator on a Pareto quantile sample: alpha = 2.
        let pareto: Vec<f64> = (0..1000)
            .map(|i| (1.0 - (i as f64 + 0.5) / 1000.0).powf(-0.5))
            .collect();
        let alpha = hill_tail_index(&pareto, 100).unwrap();
        assert!(approx(alpha, 2.0, 0.3), "{alpha}");
        assert!(hill_tail_index(&pareto, 0).is_none());
        assert!(hill_tail_index(&[-1.0, 2.0, 3.0], 1).is_none());
    }

    // ---- SDE ----

    #[test]
    fn euler_maruyama_and_milstein_paths() {
        // dX = -X dt (no noise): exponential decay.
        let path =
            sde_euler_maruyama(|_, x| Some(-x), |_, _| Some(0.0), 1.0, 0.0, 1.0, 1000, 3).unwrap();
        assert_eq!(path.len(), 1001);
        assert!(approx(*path.last().unwrap(), (-1.0f64).exp(), 1e-3));
        // Same seed, same path.
        let again =
            sde_euler_maruyama(|_, x| Some(-x), |_, _| Some(0.0), 1.0, 0.0, 1.0, 1000, 3).unwrap();
        assert_eq!(path, again);
        // Milstein with additive noise equals Euler–Maruyama
        // on the same stream.
        let em =
            sde_euler_maruyama(|_, x| Some(-x), |_, _| Some(0.5), 1.0, 0.0, 1.0, 100, 9).unwrap();
        let mi = sde_milstein(
            |_, x| Some(-x),
            |_, _| Some(0.5),
            |_, _| Some(0.0),
            1.0,
            0.0,
            1.0,
            100,
            9,
        )
        .unwrap();
        assert_eq!(em, mi);
        // Hostile: reversed time, zero steps, undefined drift.
        assert!(
            sde_euler_maruyama(|_, x| Some(-x), |_, _| Some(0.0), 1.0, 1.0, 0.0, 10, 1).is_none()
        );
        assert!(
            sde_euler_maruyama(|_, x| Some(-x), |_, _| Some(0.0), 1.0, 0.0, 1.0, 0, 1).is_none()
        );
        assert!(sde_euler_maruyama(|_, _| None, |_, _| Some(0.0), 1.0, 0.0, 1.0, 10, 1).is_none());
    }

    #[test]
    fn gbm_ou_cir_exact_paths_and_moments() {
        let path = gbm_exact_path(0.1, 0.3, 100.0, 1.0, 252, 5).unwrap();
        assert!(path.iter().all(|x| *x > 0.0));
        assert!(gbm_exact_path(0.1, 0.3, -1.0, 1.0, 10, 5).is_none());
        let (mean, var) = gbm_mean_variance(0.1, 0.3, 100.0, 1.0).unwrap();
        assert!(approx(mean, 100.0 * 0.1f64.exp(), 1e-9));
        assert!(var > 0.0);
        // Ensemble mean of exact GBM tracks the analytic mean.
        let stats = sde_terminal_ensemble(
            |_, x| Some(0.1 * x),
            |_, x| Some(0.3 * x),
            100.0,
            0.0,
            1.0,
            200,
            4000,
            11,
            true,
        )
        .unwrap();
        assert!(
            approx(stats.mean, mean, 4.0 * stats.std_error + 0.5),
            "{stats:?}"
        );
        assert!(sde_terminal_ensemble(
            |_, x| Some(x),
            |_, _| Some(1.0),
            1.0,
            0.0,
            1.0,
            10,
            3,
            1,
            true
        )
        .is_none());
        // OU stationary variance sigma^2/(2 theta) = 0.25.
        let (_, var) = ou_transition_moments(2.0, 0.0, 1.0, 5.0, 100.0).unwrap();
        assert!(approx(var, 0.25, 1e-12));
        let path = ou_exact_path(2.0, 1.0, 0.5, 0.0, 5.0, 500, 13).unwrap();
        assert_eq!(path.len(), 501);
        assert!(ou_exact_path(-1.0, 0.0, 1.0, 0.0, 1.0, 10, 1).is_none());
        // CIR stays non-negative and mean-reverts near theta.
        let path = cir_path(1.0, 0.04, 0.3, 0.04, 10.0, 10_000, 17).unwrap();
        assert!(path.iter().all(|x| *x >= 0.0));
        let tail_mean: f64 = path[5000..].iter().sum::<f64>() / 5001.0;
        assert!(approx(tail_mean, 0.04, 0.02), "{tail_mean}");
        assert!(cir_path(1.0, 0.04, 0.3, -0.1, 1.0, 10, 1).is_none());
    }

    #[test]
    fn brownian_bridge_and_ito_correction() {
        let times: Vec<f64> = (1..10).map(|i| i as f64 / 10.0).collect();
        let bridge = brownian_bridge(0.0, 0.0, 1.0, 0.0, &times, 21).unwrap();
        assert_eq!(bridge.len(), 9);
        // Deterministic given the seed.
        assert_eq!(
            bridge,
            brownian_bridge(0.0, 0.0, 1.0, 0.0, &times, 21).unwrap()
        );
        // Bridge variance at the midpoint is 1/4: sample many.
        let mut vals = Vec::new();
        for seed in 0..400 {
            vals.push(brownian_bridge(0.0, 0.0, 1.0, 0.0, &[0.5], seed).unwrap()[0]);
        }
        let mean = vals.iter().sum::<f64>() / 400.0;
        let var = vals.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / 399.0;
        assert!(approx(var, 0.25, 0.05), "{var}");
        assert!(brownian_bridge(0.0, 0.0, 1.0, 0.0, &[1.5], 1).is_none());
        assert!(brownian_bridge(0.0, 0.0, 1.0, 0.0, &[0.5, 0.4], 1).is_none());
        // Ito vs Stratonovich for f(w) = w: difference -> T/2.
        let ito = ito_integral_approx(|w| Some(w), 1.0, 20_000, 23, false).unwrap();
        let strat = ito_integral_approx(|w| Some(w), 1.0, 20_000, 23, true).unwrap();
        assert!(approx(strat - ito, 0.5, 0.01), "{ito} {strat}");
        let bm = brownian_motion_path(1.0, 100, 29).unwrap();
        assert_eq!(bm.len(), 101);
        assert_eq!(bm[0], 0.0);
    }

    #[test]
    fn strong_convergence_rate_is_one_half() {
        let study = sde_strong_convergence_gbm(0.1, 0.4, 1.0, 1.0, 16, 5, 2000, 31).unwrap();
        assert_eq!(study.len(), 5);
        // Error decreases with refinement, roughly by sqrt(2)
        // per level (allow generous statistical slack).
        for w in study.windows(2) {
            assert!(w[1].1 < w[0].1, "{study:?}");
        }
        let ratio = study[0].1 / study[4].1;
        assert!(ratio > 2.5 && ratio < 8.0, "{study:?}");
        assert!(sde_strong_convergence_gbm(0.1, 0.4, 1.0, 1.0, 0, 5, 10, 1).is_none());
    }
}
