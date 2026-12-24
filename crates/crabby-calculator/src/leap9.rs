//! Leap-9 depth: exact symbolic polynomials over the rationals
//! (arithmetic, division, gcd, composition, Taylor shift,
//! rational-root factorisation, resultant), multivariate
//! optimisation (Nelder–Mead, gradient and coordinate descent),
//! ODE systems (RK4 and adaptive Dormand–Prince RK45 with a
//! shooting boundary-value solver), signal processing (window
//! functions, Goertzel / magnitude spectrum, FIR and biquad
//! filtering, Savitzky–Golay smoothing, resampling),
//! information theory and conjugate Bayesian posteriors,
//! regression depth (ridge, logistic, Huber-robust, k-NN,
//! classification metrics and ROC AUC), SI dimensional
//! analysis with a dimension-checked `Quantity`, and state
//! estimation / dimensionality reduction (1-D Kalman and
//! alpha–beta trackers, PCA, singular values).
//!
//! Everything is pure and deterministic: no clock, no OS RNG,
//! no I/O. Hostile inputs — non-finite floats, overflow-sized
//! integers, oversized datasets, singular systems, dimension
//! mismatches — are refused (`None`) instead of panicking;
//! every list result is bounded by the `MAX_*` constants
//! below. Honest limits: rational polynomials are exact only
//! while coefficients stay inside the checked `i128` rational
//! range (overflow is `None`, never a wrap); the adaptive ODE
//! solver is explicit, so very stiff systems need tiny steps
//! and are refused once the step budget is exhausted rather
//! than silently returning a wrong trajectory; logistic
//! regression is plain gradient descent on the supplied
//! features (callers should scale wildly different features);
//! PCA/singular values go through the covariance / `AᵀA`
//! eigendecomposition, which squares the condition number and
//! is therefore a small-matrix tool, not a large-scale SVD.

use crate::numeric::{Matrix, Rational, ScaledFloat};

/// Largest degree of an exact rational polynomial.
pub const MAX_RATPOLY_DEGREE: usize = 64;
/// Largest |constant|/|leading coefficient| (after clearing
/// denominators) scanned for rational roots. Divisor
/// enumeration is trial division to the square root, so
/// this bounds it to 10^6 steps; candidate pairs are
/// capped separately in the scan. (Raised from 10^6 in
/// proof25: 1000001x^2 - 1000002x + 1 was refused over
/// coefficients barely past the old cap although its
/// divisor scan is ~1000 steps.)
pub const MAX_RATIONAL_ROOT_SCAN: i128 = 1_000_000_000_000;
/// Most coordinates in a multivariate optimisation problem.
pub const MAX_OPT_DIM: usize = 32;
/// Most function evaluations / iterations in an optimiser run.
pub const MAX_OPT_ITERATIONS: usize = 100_000;
/// Most state components in an ODE system.
pub const MAX_ODE_DIM: usize = 32;
/// Most steps (fixed or accepted adaptive) in an ODE solve.
pub const MAX_ODE_STEPS: usize = 200_000;
/// Most samples in a signal-processing input.
pub const MAX_SIGNAL_LEN: usize = 65_536;
/// Most taps in an FIR filter / Savitzky–Golay window.
pub const MAX_FIR_TAPS: usize = 1024;
/// Most entries in a probability / dataset input.
pub const MAX_LEAP9_VALUES: usize = 65_536;
/// Most rows in a regression / PCA dataset.
pub const MAX_REGRESSION_ROWS: usize = 8192;
/// Most features in a regression / PCA dataset.
pub const MAX_REGRESSION_FEATURES: usize = 32;
/// Most measurements fed to a tracker.
pub const MAX_TRACKER_STEPS: usize = 65_536;

fn finite(v: f64) -> bool {
    v.is_finite()
}

fn all_finite(vs: &[f64]) -> bool {
    vs.iter().all(|v| v.is_finite())
}

/// Finite-or-None guard for computed results: a result that
/// overflowed to infinity or NaN is refused, never returned.
fn ok(v: f64) -> Option<f64> {
    if v.is_finite() {
        Some(v)
    } else {
        None
    }
}

fn ok_vec(vs: Vec<f64>) -> Option<Vec<f64>> {
    if all_finite(&vs) {
        Some(vs)
    } else {
        None
    }
}

/// Split a positive finite value into `(mantissa, exponent)`
/// with `value = mantissa * 2^exponent` and the mantissa in
/// `[0.5, 1)`, exactly (bit manipulation, subnormals first
/// scaled into the normal range). Zero maps to `(0, 0)`.
fn frexp(v: f64) -> (f64, i32) {
    if v == 0.0 {
        return (0.0, 0);
    }
    let mut v = v;
    let mut adjust = 0i32;
    if v < f64::MIN_POSITIVE {
        v *= 2f64.powi(64);
        adjust = -64;
    }
    let bits = v.to_bits();
    let exponent = ((bits >> 52) & 0x7ff) as i32 - 1022 + adjust;
    let mantissa = f64::from_bits((bits & !(0x7ffu64 << 52)) | (1022u64 << 52));
    (mantissa, exponent)
}

// ---------------------------------------------------------------------
// Exact symbolic polynomials over the rationals
// ---------------------------------------------------------------------

/// A polynomial with exact rational coefficients, stored
/// ascending (`coeffs[i]` multiplies `x^i`), always trimmed so
/// the last coefficient is non-zero; the zero polynomial is
/// the empty coefficient list. All arithmetic is checked:
/// overflow of the underlying `i128` rationals yields `None`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RatPoly {
    coeffs: Vec<Rational>,
}

impl RatPoly {
    /// Build from ascending coefficients, trimming trailing
    /// zeros. Refuses degree above [`MAX_RATPOLY_DEGREE`].
    pub fn new(mut coeffs: Vec<Rational>) -> Option<RatPoly> {
        while coeffs.last().map(|c| c.is_zero()) == Some(true) {
            coeffs.pop();
        }
        if coeffs.len() > MAX_RATPOLY_DEGREE + 1 {
            return None;
        }
        Some(RatPoly { coeffs })
    }

    /// Build from ascending integer coefficients.
    pub fn from_ints(coeffs: &[i128]) -> Option<RatPoly> {
        RatPoly::new(coeffs.iter().map(|&c| Rational::from_int(c)).collect())
    }

    pub fn zero() -> RatPoly {
        RatPoly { coeffs: Vec::new() }
    }

    pub fn one() -> RatPoly {
        RatPoly {
            coeffs: vec![Rational::from_int(1)],
        }
    }

    /// The monomial `c * x^degree`.
    pub fn monomial(c: Rational, degree: usize) -> Option<RatPoly> {
        if degree > MAX_RATPOLY_DEGREE {
            return None;
        }
        let mut coeffs = vec![Rational::from_int(0); degree + 1];
        coeffs[degree] = c;
        RatPoly::new(coeffs)
    }

    /// `x - root`, the linear factor for a rational root.
    pub fn linear_factor(root: Rational) -> Option<RatPoly> {
        RatPoly::new(vec![root.neg()?, Rational::from_int(1)])
    }

    pub fn is_zero(&self) -> bool {
        self.coeffs.is_empty()
    }

    /// Degree, or `None` for the zero polynomial.
    pub fn degree(&self) -> Option<usize> {
        self.coeffs.len().checked_sub(1)
    }

    /// Ascending coefficients (empty for zero).
    pub fn coeffs(&self) -> &[Rational] {
        &self.coeffs
    }

    /// Coefficient of `x^i` (zero past the degree).
    pub fn coeff(&self, i: usize) -> Rational {
        self.coeffs
            .get(i)
            .copied()
            .unwrap_or_else(|| Rational::from_int(0))
    }

    pub fn leading(&self) -> Option<Rational> {
        self.coeffs.last().copied()
    }

    /// Exact evaluation by Horner's rule.
    pub fn eval(&self, x: Rational) -> Option<Rational> {
        let mut acc = Rational::from_int(0);
        for c in self.coeffs.iter().rev() {
            acc = acc.mul(x)?.add(*c)?;
        }
        Some(acc)
    }

    /// Floating-point evaluation (for plotting / cross-checks);
    /// `None` if the result is not finite.
    pub fn eval_f64(&self, x: f64) -> Option<f64> {
        if !finite(x) {
            return None;
        }
        let mut acc = 0.0f64;
        for c in self.coeffs.iter().rev() {
            acc = acc * x + c.to_f64();
        }
        ok(acc)
    }

    pub fn neg(&self) -> Option<RatPoly> {
        let mut out = Vec::with_capacity(self.coeffs.len());
        for c in &self.coeffs {
            out.push(c.neg()?);
        }
        RatPoly::new(out)
    }

    pub fn add(&self, other: &RatPoly) -> Option<RatPoly> {
        let n = self.coeffs.len().max(other.coeffs.len());
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            out.push(self.coeff(i).add(other.coeff(i))?);
        }
        RatPoly::new(out)
    }

    pub fn sub(&self, other: &RatPoly) -> Option<RatPoly> {
        self.add(&other.neg()?)
    }

    pub fn scale(&self, k: Rational) -> Option<RatPoly> {
        if k.is_zero() {
            return Some(RatPoly::zero());
        }
        let mut out = Vec::with_capacity(self.coeffs.len());
        for c in &self.coeffs {
            out.push(c.mul(k)?);
        }
        RatPoly::new(out)
    }

    pub fn mul(&self, other: &RatPoly) -> Option<RatPoly> {
        if self.is_zero() || other.is_zero() {
            return Some(RatPoly::zero());
        }
        let deg = self.degree()? + other.degree()?;
        if deg > MAX_RATPOLY_DEGREE {
            return None;
        }
        let mut out = vec![Rational::from_int(0); deg + 1];
        for (i, a) in self.coeffs.iter().enumerate() {
            if a.is_zero() {
                continue;
            }
            for (j, b) in other.coeffs.iter().enumerate() {
                if b.is_zero() {
                    continue;
                }
                out[i + j] = out[i + j].add(a.mul(*b)?)?;
            }
        }
        RatPoly::new(out)
    }

    /// `self^n` for bounded `n` (result degree is capped).
    pub fn pow(&self, n: u32) -> Option<RatPoly> {
        if n > 64 {
            return None;
        }
        let mut acc = RatPoly::one();
        let mut base = self.clone();
        let mut e = n;
        while e > 0 {
            if e & 1 == 1 {
                acc = acc.mul(&base)?;
            }
            e >>= 1;
            if e > 0 {
                base = base.mul(&base)?;
            }
        }
        Some(acc)
    }

    /// Formal derivative.
    pub fn derivative(&self) -> Option<RatPoly> {
        if self.coeffs.len() <= 1 {
            return Some(RatPoly::zero());
        }
        let mut out = Vec::with_capacity(self.coeffs.len() - 1);
        for (i, c) in self.coeffs.iter().enumerate().skip(1) {
            out.push(c.mul(Rational::from_int(i as i128))?);
        }
        RatPoly::new(out)
    }

    /// Formal integral with zero constant term.
    pub fn integral(&self) -> Option<RatPoly> {
        if self.is_zero() {
            return Some(RatPoly::zero());
        }
        let mut out = vec![Rational::from_int(0)];
        for (i, c) in self.coeffs.iter().enumerate() {
            out.push(c.div(Rational::from_int(i as i128 + 1))?);
        }
        RatPoly::new(out)
    }

    /// Polynomial long division: `(quotient, remainder)` with
    /// `self = quotient * divisor + remainder` and
    /// `deg(remainder) < deg(divisor)`. `None` for a zero
    /// divisor or rational overflow.
    pub fn divmod(&self, divisor: &RatPoly) -> Option<(RatPoly, RatPoly)> {
        let ddeg = divisor.degree()?;
        let dlead = divisor.leading()?;
        let mut rem = self.clone();
        let mut quo = vec![Rational::from_int(0); self.coeffs.len()];
        while let Some(rdeg) = rem.degree() {
            if rdeg < ddeg {
                break;
            }
            let shift = rdeg - ddeg;
            let factor = rem.leading()?.div(dlead)?;
            quo[shift] = quo[shift].add(factor)?;
            let subtrahend = divisor
                .scale(factor)?
                .mul(&RatPoly::monomial(Rational::from_int(1), shift)?)?;
            rem = rem.sub(&subtrahend)?;
        }
        Some((RatPoly::new(quo)?, rem))
    }

    /// Exact division, `None` when the remainder is non-zero.
    pub fn div_exact(&self, divisor: &RatPoly) -> Option<RatPoly> {
        let (q, r) = self.divmod(divisor)?;
        if r.is_zero() {
            Some(q)
        } else {
            None
        }
    }

    /// Monic form (leading coefficient scaled to 1); the zero
    /// polynomial maps to itself.
    pub fn monic(&self) -> Option<RatPoly> {
        match self.leading() {
            None => Some(RatPoly::zero()),
            Some(l) => self.scale(l.reciprocal()?),
        }
    }

    /// Greatest common divisor by the Euclidean algorithm,
    /// returned monic. `gcd(0, 0)` is the zero polynomial.
    pub fn gcd(&self, other: &RatPoly) -> Option<RatPoly> {
        let mut a = self.clone();
        let mut b = other.clone();
        // Degree strictly decreases each round, so this is
        // bounded by MAX_RATPOLY_DEGREE iterations.
        while !b.is_zero() {
            let (_, r) = a.divmod(&b)?;
            a = b;
            b = r;
        }
        a.monic()
    }

    /// Composition `self(inner(x))` by Horner over polynomials.
    pub fn compose(&self, inner: &RatPoly) -> Option<RatPoly> {
        let mut acc = RatPoly::zero();
        for c in self.coeffs.iter().rev() {
            acc = acc.mul(inner)?.add(&RatPoly::new(vec![*c])?)?;
        }
        Some(acc)
    }

    /// Taylor shift: the polynomial in `y` equal to
    /// `self(y + centre)`, so `coeffs()[i]` is
    /// `self^(i)(centre) / i!`.
    pub fn taylor_shift(&self, centre: Rational) -> Option<RatPoly> {
        let inner = RatPoly::new(vec![centre, Rational::from_int(1)])?;
        self.compose(&inner)
    }

    /// Reciprocal polynomial `x^deg * self(1/x)` (coefficients
    /// reversed); roots are reciprocals of the original roots.
    pub fn reciprocal_poly(&self) -> Option<RatPoly> {
        let mut coeffs = self.coeffs.clone();
        coeffs.reverse();
        RatPoly::new(coeffs)
    }

    /// One rational root by the rational-root theorem, if any
    /// exists with numerator/denominator divisors inside the
    /// scan cap. `None` also when the constant term is zero
    /// only after the trivial root 0 is reported first.
    pub fn rational_root(&self) -> Option<Rational> {
        self.rational_root_checked().flatten()
    }

    /// Outer `None` = scan incomplete (overflow / cap), so
    /// factorisation must not claim the rest is root-free;
    /// inner `None` = no rational root exists.
    fn rational_root_checked(&self) -> Option<Option<Rational>> {
        let deg = self.degree()?;
        if deg == 0 {
            return Some(None);
        }
        if self.coeff(0).is_zero() {
            return Some(Some(Rational::from_int(0)));
        }
        // Clear denominators: scale to integer coefficients.
        let mut lcm: i128 = 1;
        for c in &self.coeffs {
            let d = c.denominator();
            let g = gcd_i128(lcm, d);
            lcm = lcm.checked_div(g)?.checked_mul(d)?;
            if lcm.abs() > MAX_RATIONAL_ROOT_SCAN {
                return None;
            }
        }
        let mut ints = Vec::with_capacity(self.coeffs.len());
        for c in &self.coeffs {
            let v = c.mul(Rational::from_int(lcm))?;
            if !v.is_integer() {
                return None;
            }
            ints.push(v.numerator());
        }
        // Only the constant/leading coefficients feed the
        // divisor scan; capping every coefficient refused
        // 1000001x^2 - 1000002x + 1 = (x-1)(1000001x-1)
        // over its middle coefficient (proof25).
        // checked_abs: numerator can be i128::MIN.
        if ints[0]
            .checked_abs()
            .is_none_or(|a| a > MAX_RATIONAL_ROOT_SCAN)
            || ints[deg]
                .checked_abs()
                .is_none_or(|a| a > MAX_RATIONAL_ROOT_SCAN)
        {
            return None;
        }
        let p_divs = divisors(ints[0].abs())?;
        let q_divs = divisors(ints[deg].abs())?;
        // Bound candidate evaluations: highly composite
        // endpoints near the cap could otherwise pair up
        // into tens of millions of exact evaluations.
        if p_divs.len().saturating_mul(q_divs.len()) > 1_000_000 {
            return None;
        }
        for &p in &p_divs {
            for &q in &q_divs {
                for sign in [1i128, -1] {
                    let cand = Rational::new(sign.checked_mul(p)?, q)?;
                    match self.eval(cand) {
                        Some(v) if v.is_zero() => return Some(Some(cand)),
                        Some(_) => {}
                        // Exact evaluation overflowed: this
                        // candidate is undecided, not ruled out.
                        None => return None,
                    }
                }
            }
        }
        Some(None)
    }

    /// Factor out every rational root (with multiplicity):
    /// returns `(roots, remaining)` where `remaining` has no
    /// rational root inside the scan cap and
    /// `self = remaining * prod(x - root)`.
    pub fn factor_rational_roots(&self) -> Option<(Vec<Rational>, RatPoly)> {
        let mut roots = Vec::new();
        let mut rest = self.clone();
        while rest.degree().map(|d| d >= 1) == Some(true) {
            match rest.rational_root_checked()? {
                Some(r) => {
                    rest = rest.div_exact(&RatPoly::linear_factor(r)?)?;
                    roots.push(r);
                    if roots.len() > MAX_RATPOLY_DEGREE {
                        return None;
                    }
                }
                None => break,
            }
        }
        Some((roots, rest))
    }

    /// Resultant of two polynomials via the Sylvester matrix
    /// determinant (exact, small degrees only). Zero iff the
    /// polynomials share a common factor of positive degree
    /// (for non-zero inputs).
    pub fn resultant(&self, other: &RatPoly) -> Option<Rational> {
        let (m, n) = (self.degree()?, other.degree()?);
        if m == 0 && n == 0 {
            return Some(Rational::from_int(1));
        }
        if m == 0 {
            return self.coeff(0).pow_int(n as i32);
        }
        if n == 0 {
            return other.coeff(0).pow_int(m as i32);
        }
        if m + n > 24 {
            return None;
        }
        let size = m + n;
        let mut mat = vec![vec![Rational::from_int(0); size]; size];
        // n rows of self coefficients (descending), then m rows
        // of other.
        for row in 0..n {
            for i in 0..=m {
                mat[row][row + i] = self.coeff(m - i);
            }
        }
        for row in 0..m {
            for i in 0..=n {
                mat[n + row][row + i] = other.coeff(n - i);
            }
        }
        rational_determinant(&mut mat)
    }

    /// Human-readable form, descending powers:
    /// `3x^2 - 1/2x + 5`, `0` for the zero polynomial.
    pub fn format(&self) -> String {
        if self.is_zero() {
            return "0".to_string();
        }
        let mut parts: Vec<String> = Vec::new();
        for i in (0..self.coeffs.len()).rev() {
            let c = self.coeffs[i];
            if c.is_zero() {
                continue;
            }
            let neg = c.numerator() < 0;
            let mag = if neg { c.neg().unwrap_or(c) } else { c };
            let coeff = if mag.denominator() == 1 {
                format!("{}", mag.numerator())
            } else {
                format!("{}/{}", mag.numerator(), mag.denominator())
            };
            let term = match i {
                0 => coeff,
                1 if coeff == "1" => "x".to_string(),
                1 => format!("{coeff}x"),
                _ if coeff == "1" => format!("x^{i}"),
                _ => format!("{coeff}x^{i}"),
            };
            if parts.is_empty() {
                parts.push(if neg { format!("-{term}") } else { term });
            } else {
                parts.push(if neg {
                    format!("- {term}")
                } else {
                    format!("+ {term}")
                });
            }
        }
        parts.join(" ")
    }
}

fn gcd_i128(a: i128, b: i128) -> i128 {
    let (mut a, mut b) = (a.abs(), b.abs());
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

/// Positive divisors of `n` (n >= 1), bounded by the scan cap.
fn divisors(n: i128) -> Option<Vec<i128>> {
    if n <= 0 || n > MAX_RATIONAL_ROOT_SCAN {
        return None;
    }
    let mut out = Vec::new();
    let mut d: i128 = 1;
    while d.checked_mul(d).map(|s| s <= n) == Some(true) {
        if n % d == 0 {
            out.push(d);
            if d != n / d {
                out.push(n / d);
            }
        }
        d += 1;
    }
    out.sort_unstable();
    Some(out)
}

/// Exact determinant by fraction-free-ish Gaussian elimination
/// over the rationals (small matrices only).
fn rational_determinant(mat: &mut [Vec<Rational>]) -> Option<Rational> {
    let n = mat.len();
    let mut det = Rational::from_int(1);
    for col in 0..n {
        let Some(pivot) = (col..n).find(|&r| !mat[r][col].is_zero()) else {
            return Some(Rational::from_int(0));
        };
        if pivot != col {
            mat.swap(col, pivot);
            det = det.neg()?;
        }
        let piv = mat[col][col];
        det = det.mul(piv)?;
        for r in (col + 1)..n {
            if mat[r][col].is_zero() {
                continue;
            }
            let factor = mat[r][col].div(piv)?;
            for c in col..n {
                let sub = factor.mul(mat[col][c])?;
                mat[r][c] = mat[r][c].sub(sub)?;
            }
        }
    }
    Some(det)
}

// ---------------------------------------------------------------------
// Multivariate optimisation
// ---------------------------------------------------------------------

/// Result of a multivariate minimisation.
#[derive(Clone, Debug, PartialEq)]
pub struct MultiOptimum {
    pub x: Vec<f64>,
    pub value: f64,
    /// Function evaluations (Nelder–Mead / coordinate) or
    /// gradient steps (gradient descent) actually used.
    pub iterations: usize,
    /// True when the solver's own convergence test passed
    /// before the iteration budget ran out.
    pub converged: bool,
}

fn check_opt_start(x0: &[f64], max_iter: usize) -> Option<()> {
    if x0.is_empty() || x0.len() > MAX_OPT_DIM || !all_finite(x0) {
        return None;
    }
    if max_iter == 0 || max_iter > MAX_OPT_ITERATIONS {
        return None;
    }
    Some(())
}

/// Nelder–Mead simplex minimisation (derivative-free).
/// `step` is the initial simplex edge offset per coordinate
/// (a zero coordinate still gets `step`). The objective must
/// return finite values at the start; non-finite values
/// during the search are treated as +infinity so the simplex
/// walks away from them, and a non-finite best value at the
/// end is refused.
pub fn nelder_mead<F: FnMut(&[f64]) -> f64>(
    mut f: F,
    x0: &[f64],
    step: f64,
    max_iter: usize,
    tol: f64,
) -> Option<MultiOptimum> {
    check_opt_start(x0, max_iter)?;
    if !finite(step) || step == 0.0 || !finite(tol) || tol <= 0.0 {
        return None;
    }
    let n = x0.len();
    let eval = |f: &mut F, x: &[f64]| -> f64 {
        let v = f(x);
        if v.is_nan() {
            f64::INFINITY
        } else {
            v
        }
    };
    let mut simplex: Vec<Vec<f64>> = vec![x0.to_vec()];
    for i in 0..n {
        let mut p = x0.to_vec();
        // Enlarge a step below the representable spacing at
        // x0[i] to that spacing: x0 + step rounded straight
        // back to x0 (ulp at 1e16 is 2, step was 1), and the
        // zero-diameter simplex then reported convergence at
        // the start value.
        let spacing = if p[i] == 0.0 {
            0.0
        } else {
            2f64.powf(p[i].abs().log2().floor() - 52.0)
        };
        let direction = if p[i] == 0.0 {
            step.signum()
        } else {
            step.signum() * p[i].signum()
        };
        let offset = direction * step.abs().max(spacing);
        p[i] += offset;
        if !finite(p[i]) {
            // Stepping outward overflowed (x0 near f64::MAX):
            // step inward by the same offset instead of
            // seeding the simplex with an infinite point.
            p[i] = x0[i] - offset;
        }
        simplex.push(p);
    }
    let mut values: Vec<f64> = simplex.iter().map(|p| eval(&mut f, p)).collect();
    if !values[0].is_finite() {
        return None;
    }
    let mut iterations = 0usize;
    let mut converged = false;
    while iterations < max_iter {
        iterations += 1;
        // Order best..worst.
        let mut idx: Vec<usize> = (0..=n).collect();
        idx.sort_by(|&a, &b| {
            values[a]
                .partial_cmp(&values[b])
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        simplex = idx.iter().map(|&i| simplex[i].clone()).collect();
        values = idx.iter().map(|&i| values[i]).collect();
        // Convergence: simplex diameter and value spread.
        let mut diameter = 0.0f64;
        for p in &simplex[1..] {
            for i in 0..n {
                diameter = diameter.max((p[i] - simplex[0][i]).abs());
            }
        }
        let spread = (values[n] - values[0]).abs();
        if diameter < tol && spread < tol * (1.0 + values[0].abs()) {
            converged = true;
            break;
        }
        // Centroid of all but the worst.
        let mut centroid = vec![0.0; n];
        for p in &simplex[..n] {
            for i in 0..n {
                centroid[i] += p[i] / n as f64;
            }
        }
        let worst = simplex[n].clone();
        let reflected: Vec<f64> = (0..n)
            .map(|i| centroid[i] + (centroid[i] - worst[i]))
            .collect();
        let fr = eval(&mut f, &reflected);
        if fr < values[0] {
            // Expansion.
            let expanded: Vec<f64> = (0..n)
                .map(|i| centroid[i] + 2.0 * (reflected[i] - centroid[i]))
                .collect();
            let fe = eval(&mut f, &expanded);
            if fe < fr {
                simplex[n] = expanded;
                values[n] = fe;
            } else {
                simplex[n] = reflected;
                values[n] = fr;
            }
        } else if fr < values[n - 1] {
            simplex[n] = reflected;
            values[n] = fr;
        } else {
            // Contraction (outside if fr < worst, else inside).
            let contracted: Vec<f64> = if fr < values[n] {
                (0..n)
                    .map(|i| centroid[i] + 0.5 * (reflected[i] - centroid[i]))
                    .collect()
            } else {
                (0..n)
                    .map(|i| centroid[i] - 0.5 * (centroid[i] - worst[i]))
                    .collect()
            };
            let fc = eval(&mut f, &contracted);
            if fc < fr.min(values[n]) {
                simplex[n] = contracted;
                values[n] = fc;
            } else {
                // Shrink toward the best point.
                let best = simplex[0].clone();
                for k in 1..=n {
                    for i in 0..n {
                        simplex[k][i] = best[i] + 0.5 * (simplex[k][i] - best[i]);
                    }
                    values[k] = eval(&mut f, &simplex[k].clone());
                }
            }
        }
        if !all_finite(&simplex[n]) && values[n].is_infinite() {
            // Simplex escaped to non-finite coordinates; the
            // best point may still be usable, so only stop.
            break;
        }
    }
    let mut best = 0usize;
    for i in 1..=n {
        if values[i] < values[best] {
            best = i;
        }
    }
    if !values[best].is_finite() || !all_finite(&simplex[best]) {
        return None;
    }
    Some(MultiOptimum {
        x: simplex[best].clone(),
        value: values[best],
        iterations,
        converged,
    })
}

/// Numerical gradient (central differences) of `f` at `x`.
pub fn numeric_gradient<F: FnMut(&[f64]) -> f64>(mut f: F, x: &[f64]) -> Option<Vec<f64>> {
    if x.is_empty() || x.len() > MAX_OPT_DIM || !all_finite(x) {
        return None;
    }
    let mut grad = Vec::with_capacity(x.len());
    let mut point = x.to_vec();
    for i in 0..x.len() {
        let mut h = 1e-6 * (1.0 + x[i].abs());
        // A huge constant offset (f = 1e12 + x^2) quantises
        // f to ulps far larger than the central difference
        // at the default h, reading a false zero gradient
        // far from the optimum. Widen h while the difference
        // is exactly zero (bounded, so a genuinely flat
        // function still reads 0).
        let (plus, minus) = loop {
            point[i] = x[i] + h;
            let plus = f(&point);
            point[i] = x[i] - h;
            let minus = f(&point);
            if plus != minus || !plus.is_finite() || h >= 1e-2 * (1.0 + x[i].abs()) {
                break (plus, minus);
            }
            h *= 10.0;
        };
        point[i] = x[i];
        grad.push(ok((plus - minus) / (2.0 * h))?);
    }
    Some(grad)
}

/// Gradient descent with Armijo backtracking line search and
/// a numerical gradient. Honest limit: plain steepest descent
/// is slow on ill-conditioned valleys (use Nelder–Mead or
/// coordinate descent there); it reports `converged = false`
/// rather than pretending when the budget runs out.
pub fn gradient_descent<F: FnMut(&[f64]) -> f64>(
    mut f: F,
    x0: &[f64],
    max_iter: usize,
    tol: f64,
) -> Option<MultiOptimum> {
    check_opt_start(x0, max_iter)?;
    if !finite(tol) || tol <= 0.0 {
        return None;
    }
    let mut x = x0.to_vec();
    let mut value = ok(f(&x))?;
    let mut iterations = 0usize;
    let mut converged = false;
    while iterations < max_iter {
        iterations += 1;
        let grad = numeric_gradient(&mut f, &x)?;
        let grad_norm = grad.iter().map(|g| g * g).sum::<f64>().sqrt();
        if grad_norm < tol {
            converged = true;
            break;
        }
        // Backtracking: start from a scale-aware step.
        let mut step = 1.0 / grad_norm.max(1.0);
        let mut accepted = false;
        for _ in 0..60 {
            let candidate: Vec<f64> = x.iter().zip(&grad).map(|(xi, gi)| xi - step * gi).collect();
            if all_finite(&candidate) {
                let cand_value = f(&candidate);
                if cand_value.is_finite()
                    && cand_value <= value - 1e-4 * step * grad_norm * grad_norm
                {
                    // No improvement-based convergence: a huge
                    // constant offset (f = 1e12 + x^2) made
                    // tol * (1 + |value|) enormous and the
                    // first step "converged" far from the
                    // optimum. Convergence is the gradient
                    // test at the top of the loop (or a failed
                    // line search at a small gradient).
                    x = candidate;
                    value = cand_value;
                    accepted = true;
                    break;
                }
            }
            step *= 0.5;
        }
        if !accepted {
            // Line search failed: at a numerical minimum (or a
            // cliff). Converged only if the gradient is small.
            converged = grad_norm < tol * 100.0;
            break;
        }
        if converged {
            break;
        }
    }
    Some(MultiOptimum {
        x,
        value,
        iterations,
        converged,
    })
}

/// Coordinate descent with per-coordinate golden-section line
/// searches over a shrinking bracket. Works well on separable
/// or axis-aligned problems; slow on rotated valleys.
pub fn coordinate_descent<F: FnMut(&[f64]) -> f64>(
    mut f: F,
    x0: &[f64],
    initial_radius: f64,
    max_iter: usize,
    tol: f64,
) -> Option<MultiOptimum> {
    check_opt_start(x0, max_iter)?;
    if !finite(initial_radius) || initial_radius <= 0.0 || !finite(tol) || tol <= 0.0 {
        return None;
    }
    let mut x = x0.to_vec();
    let mut value = ok(f(&x))?;
    let mut radius = initial_radius;
    let mut iterations = 0usize;
    let mut converged = false;
    while iterations < max_iter {
        iterations += 1;
        let mut movement = 0.0f64;
        for i in 0..x.len() {
            // Ternary search on [x_i - radius, x_i + radius].
            let (mut lo, mut hi) = (x[i] - radius, x[i] + radius);
            for _ in 0..80 {
                if hi - lo < tol {
                    break;
                }
                let m1 = lo + (hi - lo) / 3.0;
                let m2 = hi - (hi - lo) / 3.0;
                let mut p = x.clone();
                p[i] = m1;
                let v1 = f(&p);
                p[i] = m2;
                let v2 = f(&p);
                if v1.is_nan() || v2.is_nan() {
                    return None;
                }
                if v1 < v2 {
                    hi = m2;
                } else {
                    lo = m1;
                }
            }
            let mid = 0.5 * (lo + hi);
            let mut p = x.clone();
            p[i] = mid;
            let v = f(&p);
            if v.is_finite() && v < value {
                movement = movement.max((p[i] - x[i]).abs());
                x = p;
                value = v;
            }
        }
        // Shrink only when the sweep stops travelling:
        // judging improvement against tol*(1+|value|) made
        // a large objective offset (1e12 + (x-100)^2) read
        // converged after ~2 units of travel (proof25).
        if movement < 0.5 * radius {
            radius *= 0.5;
            if radius < tol {
                converged = true;
                break;
            }
        }
    }
    Some(MultiOptimum {
        x,
        value,
        iterations,
        converged,
    })
}

// ---------------------------------------------------------------------
// ODE systems
// ---------------------------------------------------------------------

/// One trajectory point of an ODE solve.
#[derive(Clone, Debug, PartialEq)]
pub struct OdePoint {
    pub t: f64,
    pub y: Vec<f64>,
}

fn check_ode(y0: &[f64], t0: f64, t1: f64) -> Option<()> {
    if y0.is_empty() || y0.len() > MAX_ODE_DIM || !all_finite(y0) {
        return None;
    }
    if !finite(t0) || !finite(t1) || t0 == t1 {
        return None;
    }
    Some(())
}

fn deriv_ok<F: FnMut(f64, &[f64]) -> Vec<f64>>(f: &mut F, t: f64, y: &[f64]) -> Option<Vec<f64>> {
    let d = f(t, y);
    if d.len() == y.len() && all_finite(&d) {
        Some(d)
    } else {
        None
    }
}

/// Classic fixed-step RK4 for a system `y' = f(t, y)`, from
/// `t0` to `t1` (either direction) in `steps` steps. Returns
/// `steps + 1` points including both ends. A derivative that
/// returns the wrong length or non-finite values, or a state
/// that overflows, is refused.
pub fn rk4_system<F: FnMut(f64, &[f64]) -> Vec<f64>>(
    mut f: F,
    t0: f64,
    y0: &[f64],
    t1: f64,
    steps: usize,
) -> Option<Vec<OdePoint>> {
    check_ode(y0, t0, t1)?;
    if steps == 0 || steps > MAX_ODE_STEPS {
        return None;
    }
    let h = (t1 - t0) / steps as f64;
    let n = y0.len();
    let mut y = y0.to_vec();
    let mut out = Vec::with_capacity(steps + 1);
    out.push(OdePoint {
        t: t0,
        y: y.clone(),
    });
    for s in 0..steps {
        let t = t0 + h * s as f64;
        let k1 = deriv_ok(&mut f, t, &y)?;
        let y2: Vec<f64> = (0..n).map(|i| y[i] + 0.5 * h * k1[i]).collect();
        let k2 = deriv_ok(&mut f, t + 0.5 * h, &ok_vec(y2.clone())?)?;
        let y3: Vec<f64> = (0..n).map(|i| y[i] + 0.5 * h * k2[i]).collect();
        let k3 = deriv_ok(&mut f, t + 0.5 * h, &ok_vec(y3.clone())?)?;
        let y4: Vec<f64> = (0..n).map(|i| y[i] + h * k3[i]).collect();
        let k4 = deriv_ok(&mut f, t + h, &ok_vec(y4.clone())?)?;
        for i in 0..n {
            y[i] += h / 6.0 * (k1[i] + 2.0 * k2[i] + 2.0 * k3[i] + k4[i]);
        }
        if !all_finite(&y) {
            return None;
        }
        out.push(OdePoint {
            t: if s + 1 == steps { t1 } else { t + h },
            y: y.clone(),
        });
    }
    Some(out)
}

/// Result of the adaptive RK45 solve.
#[derive(Clone, Debug, PartialEq)]
pub struct OdeSolution {
    pub points: Vec<OdePoint>,
    pub accepted_steps: usize,
    pub rejected_steps: usize,
}

/// Adaptive Dormand–Prince RK45 for `y' = f(t, y)` with
/// per-component error control `atol + rtol*|y|`. Explicit
/// method: stiff problems exhaust the step budget and are
/// refused (`None`) rather than returning garbage.
pub fn rk45_adaptive<F: FnMut(f64, &[f64]) -> Vec<f64>>(
    mut f: F,
    t0: f64,
    y0: &[f64],
    t1: f64,
    atol: f64,
    rtol: f64,
) -> Option<OdeSolution> {
    check_ode(y0, t0, t1)?;
    if !finite(atol) || atol <= 0.0 || !finite(rtol) || rtol <= 0.0 {
        return None;
    }
    let n = y0.len();
    let direction = (t1 - t0).signum();
    let mut t = t0;
    let mut y = y0.to_vec();
    let mut h = (t1 - t0) / 100.0;
    let mut points = vec![OdePoint { t, y: y.clone() }];
    let (mut accepted, mut rejected) = (0usize, 0usize);
    // Dormand-Prince coefficients.
    const A: [[f64; 6]; 6] = [
        [0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        [1.0 / 5.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        [3.0 / 40.0, 9.0 / 40.0, 0.0, 0.0, 0.0, 0.0],
        [44.0 / 45.0, -56.0 / 15.0, 32.0 / 9.0, 0.0, 0.0, 0.0],
        [
            19372.0 / 6561.0,
            -25360.0 / 2187.0,
            64448.0 / 6561.0,
            -212.0 / 729.0,
            0.0,
            0.0,
        ],
        [
            9017.0 / 3168.0,
            -355.0 / 33.0,
            46732.0 / 5247.0,
            49.0 / 176.0,
            -5103.0 / 18656.0,
            0.0,
        ],
    ];
    const C: [f64; 6] = [0.0, 1.0 / 5.0, 3.0 / 10.0, 4.0 / 5.0, 8.0 / 9.0, 1.0];
    const B5: [f64; 6] = [
        35.0 / 384.0,
        0.0,
        500.0 / 1113.0,
        125.0 / 192.0,
        -2187.0 / 6784.0,
        11.0 / 84.0,
    ];
    const B4: [f64; 7] = [
        5179.0 / 57600.0,
        0.0,
        7571.0 / 16695.0,
        393.0 / 640.0,
        -92097.0 / 339200.0,
        187.0 / 2100.0,
        1.0 / 40.0,
    ];
    while (t1 - t) * direction > 0.0 {
        if accepted + rejected > MAX_ODE_STEPS {
            return None;
        }
        if (t + h - t1) * direction > 0.0 {
            h = t1 - t;
        }
        if h.abs() < 1e-14 * (1.0 + t.abs()) {
            return None; // step size underflow: too stiff / singular
        }
        let mut k: Vec<Vec<f64>> = Vec::with_capacity(7);
        for s in 0..6 {
            let mut ys = y.clone();
            for (j, kj) in k.iter().enumerate() {
                if A[s][j] != 0.0 {
                    for i in 0..n {
                        ys[i] += h * A[s][j] * kj[i];
                    }
                }
            }
            k.push(deriv_ok(&mut f, t + C[s] * h, &ok_vec(ys)?)?);
        }
        let mut y5 = y.clone();
        for i in 0..n {
            let mut inc = 0.0;
            for j in 0..6 {
                inc += B5[j] * k[j][i];
            }
            y5[i] += h * inc;
        }
        if !all_finite(&y5) {
            h *= 0.5;
            rejected += 1;
            continue;
        }
        // FSAL-style 7th stage for the 4th-order estimate.
        let k7 = deriv_ok(&mut f, t + h, &y5)?;
        k.push(k7);
        let mut err_norm = 0.0f64;
        for i in 0..n {
            let mut inc4 = 0.0;
            for j in 0..7 {
                inc4 += B4[j] * k[j][i];
            }
            let y4 = y[i] + h * inc4;
            let scale = atol + rtol * y[i].abs().max(y5[i].abs());
            err_norm = err_norm.max(((y5[i] - y4) / scale).abs());
        }
        if err_norm <= 1.0 {
            t += h;
            y = y5;
            accepted += 1;
            points.push(OdePoint { t, y: y.clone() });
        } else {
            rejected += 1;
        }
        let factor = if err_norm == 0.0 {
            5.0
        } else {
            (0.9 * err_norm.powf(-0.2)).clamp(0.2, 5.0)
        };
        h *= factor;
        if !finite(h) || h == 0.0 {
            return None;
        }
    }
    Some(OdeSolution {
        points,
        accepted_steps: accepted,
        rejected_steps: rejected,
    })
}

/// Two-point boundary value problem `y'' = g(t, y, y')` with
/// `y(t0) = y_start`, `y(t1) = y_end`, solved by shooting:
/// secant iteration on the initial slope, each shot an RK4
/// integration of the first-order system. Returns the
/// trajectory and the initial slope that hits the target.
pub fn shooting_bvp<F: FnMut(f64, f64, f64) -> f64>(
    mut g: F,
    t0: f64,
    y_start: f64,
    t1: f64,
    y_end: f64,
    steps: usize,
) -> Option<(Vec<OdePoint>, f64)> {
    if !all_finite(&[t0, y_start, t1, y_end]) || t0 == t1 {
        return None;
    }
    if steps == 0 || steps > MAX_ODE_STEPS / 4 {
        return None;
    }
    let shoot = |g: &mut F, slope: f64| -> Option<Vec<OdePoint>> {
        rk4_system(
            |t, state| vec![state[1], g(t, state[0], state[1])],
            t0,
            &[y_start, slope],
            t1,
            steps,
        )
    };
    let span = (t1 - t0).abs();
    let guess = (y_end - y_start) / (t1 - t0);
    let mut s0 = guess;
    let mut s1 = guess + 1.0 / span.max(1.0);
    let mut e0 = shoot(&mut g, s0)?.last()?.y[0] - y_end;
    for _ in 0..60 {
        let traj = shoot(&mut g, s1)?;
        let e1 = traj.last()?.y[0] - y_end;
        if e1.abs() < 1e-10 * (1.0 + y_end.abs()) {
            return Some((traj, s1));
        }
        let denom = e1 - e0;
        if denom == 0.0 || !finite(denom) {
            return None;
        }
        let s2 = s1 - e1 * (s1 - s0) / denom;
        if !finite(s2) {
            return None;
        }
        s0 = s1;
        e0 = e1;
        s1 = s2;
    }
    None
}

// ---------------------------------------------------------------------
// Signal processing
// ---------------------------------------------------------------------

/// Window functions for spectral analysis (periodic form,
/// as used before an FFT).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Window {
    Rectangular,
    Hann,
    Hamming,
    Blackman,
    Bartlett,
}

fn check_signal(x: &[f64]) -> Option<()> {
    if x.is_empty() || x.len() > MAX_SIGNAL_LEN || !all_finite(x) {
        None
    } else {
        Some(())
    }
}

/// `n` window coefficients (periodic: denominator `n`, so a
/// DFT of a windowed tone has no endpoint duplication).
pub fn window_coefficients(window: Window, n: usize) -> Option<Vec<f64>> {
    if n == 0 || n > MAX_SIGNAL_LEN {
        return None;
    }
    if n == 1 {
        return Some(vec![1.0]);
    }
    let tau = std::f64::consts::TAU;
    let out: Vec<f64> = (0..n)
        .map(|i| {
            let phase = tau * i as f64 / n as f64;
            match window {
                Window::Rectangular => 1.0,
                Window::Hann => 0.5 - 0.5 * phase.cos(),
                Window::Hamming => 0.54 - 0.46 * phase.cos(),
                Window::Blackman => 0.42 - 0.5 * phase.cos() + 0.08 * (2.0 * phase).cos(),
                Window::Bartlett => {
                    let frac = i as f64 / n as f64;
                    if frac < 0.5 {
                        2.0 * frac
                    } else {
                        2.0 - 2.0 * frac
                    }
                }
            }
        })
        .collect();
    ok_vec(out)
}

/// Multiply a signal by a window of the same length.
pub fn apply_window(x: &[f64], window: Window) -> Option<Vec<f64>> {
    check_signal(x)?;
    let w = window_coefficients(window, x.len())?;
    ok_vec(x.iter().zip(&w).map(|(a, b)| a * b).collect())
}

/// Coherent gain of a window (mean coefficient): divide a
/// windowed DFT magnitude by `n * coherent_gain` to recover a
/// tone's amplitude.
pub fn window_coherent_gain(window: Window, n: usize) -> Option<f64> {
    let w = window_coefficients(window, n)?;
    ok(w.iter().sum::<f64>() / n as f64)
}

/// Goertzel power at one frequency: `|sum x[i] e^{-i 2π f i/fs}|^2`
/// computed in O(n) with O(1) state. For a pure tone of
/// amplitude A exactly on frequency, power ≈ (A·n/2)².
pub fn goertzel_power(x: &[f64], sample_rate: f64, freq: f64) -> Option<f64> {
    check_signal(x)?;
    if !finite(sample_rate) || sample_rate <= 0.0 || !finite(freq) || freq < 0.0 {
        return None;
    }
    if freq > sample_rate / 2.0 {
        return None; // above Nyquist: refuse rather than alias
    }
    let omega = std::f64::consts::TAU * freq / sample_rate;
    let coeff = 2.0 * omega.cos();
    let (mut s1, mut s2) = (0.0f64, 0.0f64);
    for &v in x {
        let s = v + coeff * s1 - s2;
        s2 = s1;
        s1 = s;
        if !finite(s1) {
            return None;
        }
    }
    ok(s1 * s1 + s2 * s2 - coeff * s1 * s2)
}

/// One-sided magnitude spectrum by direct DFT (bounded:
/// O(n²) with n capped well below the signal cap). Entry `k`
/// is the amplitude of bin `k` (frequency `k*fs/n`), scaled so
/// a bin-centred tone of amplitude A reads A (DC and Nyquist
/// are not doubled).
pub fn magnitude_spectrum(x: &[f64]) -> Option<Vec<f64>> {
    check_signal(x)?;
    if x.len() > 4096 {
        return None;
    }
    let n = x.len();
    let bins = n / 2 + 1;
    let mut out = Vec::with_capacity(bins);
    for k in 0..bins {
        let mut re = 0.0;
        let mut im = 0.0;
        for (i, &v) in x.iter().enumerate() {
            let phase = -std::f64::consts::TAU * (k * i) as f64 / n as f64;
            re += v * phase.cos();
            im += v * phase.sin();
        }
        let mag = (re * re + im * im).sqrt() / n as f64;
        let scaled = if k == 0 || (n % 2 == 0 && k == n / 2) {
            mag
        } else {
            2.0 * mag
        };
        out.push(ok(scaled)?);
    }
    Some(out)
}

/// Strongest spectral peak `(frequency_hz, amplitude)` of a
/// Hann-windowed signal, ignoring DC. Amplitude is corrected
/// for the window coherent gain; frequency resolution is
/// `fs/n` (no interpolation, stated honestly).
pub fn spectral_peak(x: &[f64], sample_rate: f64) -> Option<(f64, f64)> {
    check_signal(x)?;
    if x.len() < 4 || x.len() > 4096 {
        return None;
    }
    if !finite(sample_rate) || sample_rate <= 0.0 {
        return None;
    }
    let windowed = apply_window(x, Window::Hann)?;
    let spectrum = magnitude_spectrum(&windowed)?;
    let gain = window_coherent_gain(Window::Hann, x.len())?;
    if gain <= 0.0 {
        return None;
    }
    let mut best = 1usize;
    for k in 2..spectrum.len() {
        if spectrum[k] > spectrum[best] {
            best = k;
        }
    }
    // Divide before multiplying: best * sample_rate
    // overflowed for a huge sample rate although the peak
    // frequency (at most Nyquist) is representable, and
    // inf was returned as success.
    Some((
        ok(best as f64 / x.len() as f64 * sample_rate)?,
        ok(spectrum[best] / gain)?,
    ))
}

/// FIR filtering, same-length output with zero initial
/// conditions: `y[i] = sum_j taps[j] * x[i-j]`.
pub fn fir_filter(x: &[f64], taps: &[f64]) -> Option<Vec<f64>> {
    check_signal(x)?;
    if taps.is_empty() || taps.len() > MAX_FIR_TAPS || !all_finite(taps) {
        return None;
    }
    let mut out = Vec::with_capacity(x.len());
    for i in 0..x.len() {
        let mut acc = 0.0;
        for (j, tap) in taps.iter().enumerate() {
            if j > i {
                break;
            }
            acc += tap * x[i - j];
        }
        out.push(ok(acc)?);
    }
    Some(out)
}

/// Moving-average FIR taps (length `width`, each `1/width`).
pub fn moving_average_taps(width: usize) -> Option<Vec<f64>> {
    if width == 0 || width > MAX_FIR_TAPS {
        return None;
    }
    Some(vec![1.0 / width as f64; width])
}

/// Windowed-sinc low-pass FIR design: `taps` (odd) taps,
/// cutoff `cutoff_hz` at `sample_rate`, Hann window, DC gain
/// normalised to 1.
pub fn fir_lowpass_taps(taps: usize, cutoff_hz: f64, sample_rate: f64) -> Option<Vec<f64>> {
    if taps < 3 || taps > MAX_FIR_TAPS || taps % 2 == 0 {
        return None;
    }
    if !finite(cutoff_hz) || !finite(sample_rate) || sample_rate <= 0.0 {
        return None;
    }
    if cutoff_hz <= 0.0 || cutoff_hz >= sample_rate / 2.0 {
        return None;
    }
    let fc = cutoff_hz / sample_rate; // cycles per sample
    let mid = (taps - 1) as f64 / 2.0;
    let window = window_coefficients(Window::Hann, taps)?;
    let mut out = Vec::with_capacity(taps);
    for i in 0..taps {
        let d = i as f64 - mid;
        let sinc = if d == 0.0 {
            2.0 * fc
        } else {
            (std::f64::consts::TAU * fc * d).sin() / (std::f64::consts::PI * d)
        };
        out.push(sinc * window[i]);
    }
    let sum: f64 = out.iter().sum();
    if sum == 0.0 || !finite(sum) {
        return None;
    }
    ok_vec(out.iter().map(|v| v / sum).collect())
}

/// Savitzky–Golay smoothing coefficients for an odd `window`
/// and polynomial `degree` (centre-point estimate). Derived
/// by exact small least squares on the Vandermonde system.
pub fn savitzky_golay_coefficients(window: usize, degree: usize) -> Option<Vec<f64>> {
    if window < 3 || window > 101 || window % 2 == 0 || degree >= window || degree > 10 {
        return None;
    }
    let half = (window / 2) as i64;
    // Normal equations for design A[i][j] = (i-half)^j; the
    // smoothing weights are row 0 of (A^T A)^{-1} A^T.
    let m = degree + 1;
    let mut ata = vec![vec![0.0; m]; m];
    for i in -half..=half {
        let mut powers = vec![1.0; m];
        for j in 1..m {
            powers[j] = powers[j - 1] * i as f64;
        }
        for r in 0..m {
            for c in 0..m {
                ata[r][c] += powers[r] * powers[c];
            }
        }
    }
    let ata_refs: Vec<&[f64]> = ata.iter().map(|r| r.as_slice()).collect();
    let ata_mat = Matrix::from_rows(&ata_refs)?;
    let mut e0 = vec![0.0; m];
    e0[0] = 1.0;
    let row = ata_mat.solve(&e0)?; // first row of inverse (symmetric)
    let mut out = Vec::with_capacity(window);
    for i in -half..=half {
        let mut acc = 0.0;
        let mut power = 1.0;
        for &coef in &row {
            acc += coef * power;
            power *= i as f64;
        }
        out.push(ok(acc)?);
    }
    Some(out)
}

/// Savitzky–Golay smoothing with edge replication (the
/// window is clamped at the ends rather than shrinking, so
/// output length equals input length).
pub fn savitzky_golay_smooth(x: &[f64], window: usize, degree: usize) -> Option<Vec<f64>> {
    check_signal(x)?;
    let coeffs = savitzky_golay_coefficients(window, degree)?;
    if window > x.len() && x.len() < 3 {
        return None;
    }
    let half = window / 2;
    let mut out = Vec::with_capacity(x.len());
    for i in 0..x.len() {
        let mut acc = 0.0;
        for (j, c) in coeffs.iter().enumerate() {
            let idx = (i + j).saturating_sub(half).min(x.len() - 1);
            acc += c * x[idx];
        }
        out.push(ok(acc)?);
    }
    Some(out)
}

/// Second-order IIR section (biquad), Direct Form I:
/// `y = b0 x + b1 x1 + b2 x2 - a1 y1 - a2 y2` (a0 = 1).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Biquad {
    pub b0: f64,
    pub b1: f64,
    pub b2: f64,
    pub a1: f64,
    pub a2: f64,
}

impl Biquad {
    pub fn new(b0: f64, b1: f64, b2: f64, a1: f64, a2: f64) -> Option<Biquad> {
        if all_finite(&[b0, b1, b2, a1, a2]) {
            Some(Biquad { b0, b1, b2, a1, a2 })
        } else {
            None
        }
    }

    /// RBJ audio-EQ-cookbook low-pass, `q = 1/sqrt(2)` gives
    /// the Butterworth response.
    pub fn lowpass(sample_rate: f64, cutoff_hz: f64, q: f64) -> Option<Biquad> {
        Self::rbj(sample_rate, cutoff_hz, q, true)
    }

    /// RBJ high-pass counterpart of [`Biquad::lowpass`].
    pub fn highpass(sample_rate: f64, cutoff_hz: f64, q: f64) -> Option<Biquad> {
        Self::rbj(sample_rate, cutoff_hz, q, false)
    }

    fn rbj(sample_rate: f64, cutoff_hz: f64, q: f64, low: bool) -> Option<Biquad> {
        if !finite(sample_rate) || sample_rate <= 0.0 || !finite(q) || q <= 0.0 {
            return None;
        }
        if !finite(cutoff_hz) || cutoff_hz <= 0.0 || cutoff_hz >= sample_rate / 2.0 {
            return None;
        }
        let omega = std::f64::consts::TAU * cutoff_hz / sample_rate;
        let alpha = omega.sin() / (2.0 * q);
        let cos = omega.cos();
        let a0 = 1.0 + alpha;
        // 1 - cos(omega) = 2 sin^2(omega/2) and
        // 1 + cos(omega) = 2 cos^2(omega/2): the direct
        // forms rounded to 0 for cutoff << sample rate
        // (lowpass DC gain read 0) and cutoff near Nyquist.
        let one_minus_cos = 2.0 * (omega / 2.0).sin().powi(2);
        let one_plus_cos = 2.0 * (omega / 2.0).cos().powi(2);
        let (b0, b1, b2) = if low {
            (one_minus_cos / 2.0, one_minus_cos, one_minus_cos / 2.0)
        } else {
            (one_plus_cos / 2.0, -one_plus_cos, one_plus_cos / 2.0)
        };
        let section = Biquad::new(
            b0 / a0,
            b1 / a0,
            b2 / a0,
            -2.0 * cos / a0,
            (1.0 - alpha) / a0,
        )?;
        // At extreme cutoff/sample-rate ratios the f64
        // coefficients themselves degenerate: 1 + a1 + a2
        // (the DC denominator, exactly the numerator sum in
        // exact arithmetic) rounds to 0, so the stored
        // section has a pole at DC and no finite DC gain.
        // Refuse the unrepresentable design instead of
        // returning a filter whose gain is silently wrong.
        let (num, den) = if low {
            (
                section.b0 + section.b1 + section.b2,
                1.0 + section.a1 + section.a2,
            )
        } else {
            (
                section.b0 - section.b1 + section.b2,
                1.0 - section.a1 + section.a2,
            )
        };
        if den <= 0.5 * num || den >= 2.0 * num {
            return None;
        }
        Some(section)
    }

    /// Filter a signal with zero initial state. An unstable
    /// section whose output overflows is refused.
    pub fn apply(&self, x: &[f64]) -> Option<Vec<f64>> {
        check_signal(x)?;
        let (mut x1, mut x2, mut y1, mut y2) = (0.0, 0.0, 0.0, 0.0);
        let mut out = Vec::with_capacity(x.len());
        for &v in x {
            let y = self.b0 * v + self.b1 * x1 + self.b2 * x2 - self.a1 * y1 - self.a2 * y2;
            out.push(ok(y)?);
            x2 = x1;
            x1 = v;
            y2 = y1;
            y1 = y;
        }
        Some(out)
    }

    /// Magnitude response `|H(e^{iω})|` at `freq` Hz.
    pub fn magnitude_response(&self, sample_rate: f64, freq: f64) -> Option<f64> {
        if !finite(sample_rate) || sample_rate <= 0.0 || !finite(freq) || freq < 0.0 {
            return None;
        }
        if freq > sample_rate / 2.0 {
            return None;
        }
        let w = std::f64::consts::TAU * freq / sample_rate;
        let num_re = self.b0 + self.b1 * w.cos() + self.b2 * (2.0 * w).cos();
        let num_im = -self.b1 * w.sin() - self.b2 * (2.0 * w).sin();
        let den_re = 1.0 + self.a1 * w.cos() + self.a2 * (2.0 * w).cos();
        let den_im = -self.a1 * w.sin() - self.a2 * (2.0 * w).sin();
        // hypot ratio: squared magnitudes overflowed (or
        // underflowed) for a pure gain of 1e308 (1e-308),
        // refusing (zeroing) a representable response.
        let den = den_re.hypot(den_im);
        if den == 0.0 {
            return None;
        }
        ok(num_re.hypot(num_im) / den)
    }
}

/// Linear-interpolation resampling from `from_rate` to
/// `to_rate` (no anti-alias filter: downsampling aliases,
/// which the caller must accept or pre-filter).
pub fn resample_linear(x: &[f64], from_rate: f64, to_rate: f64) -> Option<Vec<f64>> {
    check_signal(x)?;
    if !finite(from_rate) || from_rate <= 0.0 || !finite(to_rate) || to_rate <= 0.0 {
        return None;
    }
    if x.len() == 1 {
        return Some(x.to_vec());
    }
    let duration = (x.len() - 1) as f64 / from_rate;
    // Bound in f64 before casting: hostile finite rates can
    // overflow duration * to_rate to inf, whose saturating
    // cast + 1 would overflow-panic before the cap check.
    let samples = duration * to_rate;
    if !finite(samples) || samples < 0.0 || samples > MAX_SIGNAL_LEN as f64 {
        return None;
    }
    let out_len = samples.floor() as usize + 1;
    if out_len == 0 || out_len > MAX_SIGNAL_LEN {
        return None;
    }
    let mut out = Vec::with_capacity(out_len);
    for i in 0..out_len {
        let pos = i as f64 / to_rate * from_rate;
        let lo = pos.floor() as usize;
        if lo + 1 >= x.len() {
            out.push(*x.last()?);
        } else {
            let frac = pos - lo as f64;
            out.push(ok(x[lo] * (1.0 - frac) + x[lo + 1] * frac)?);
        }
    }
    Some(out)
}

/// Fraction of adjacent sample pairs with a sign change
/// (zeros count as the previous sign), in [0, 1].
pub fn zero_crossing_rate(x: &[f64]) -> Option<f64> {
    check_signal(x)?;
    if x.len() < 2 {
        return Some(0.0);
    }
    let mut crossings = 0usize;
    let mut prev_positive = x[0] >= 0.0;
    for &v in &x[1..] {
        if v != 0.0 {
            let positive = v > 0.0;
            if positive != prev_positive {
                crossings += 1;
            }
            prev_positive = positive;
        }
    }
    Some(crossings as f64 / (x.len() - 1) as f64)
}

/// Decimate by an integer factor after a moving-average
/// anti-alias prefilter of the same width.
pub fn decimate(x: &[f64], factor: usize) -> Option<Vec<f64>> {
    check_signal(x)?;
    if factor == 0 || factor > MAX_FIR_TAPS {
        return None;
    }
    if factor == 1 {
        return Some(x.to_vec());
    }
    let taps = moving_average_taps(factor)?;
    let filtered = fir_filter(x, &taps)?;
    // Skip the filter warm-up so kept samples are centred on
    // full windows where possible.
    let mut out = Vec::new();
    let mut i = factor - 1;
    while i < filtered.len() {
        out.push(filtered[i]);
        i += factor;
    }
    if out.is_empty() {
        return None;
    }
    Some(out)
}

// ---------------------------------------------------------------------
// Information theory and conjugate Bayesian posteriors
// ---------------------------------------------------------------------

fn check_distribution(p: &[f64]) -> Option<()> {
    if p.is_empty() || p.len() > MAX_LEAP9_VALUES || !all_finite(p) {
        return None;
    }
    if p.iter().any(|&v| v < 0.0) {
        return None;
    }
    let sum: f64 = p.iter().sum();
    if (sum - 1.0).abs() > 1e-6 {
        return None;
    }
    Some(())
}

/// Shannon entropy in bits. Zero-probability outcomes
/// contribute nothing (the `0 log 0 = 0` convention).
pub fn entropy_bits(p: &[f64]) -> Option<f64> {
    check_distribution(p)?;
    let mut h = 0.0;
    for &v in p {
        if v > 0.0 {
            h -= v * v.log2();
        }
    }
    ok(h.max(0.0))
}

/// Cross-entropy `H(p, q)` in bits; `None` when `q` assigns
/// zero probability to an outcome `p` allows (infinite).
pub fn cross_entropy_bits(p: &[f64], q: &[f64]) -> Option<f64> {
    check_distribution(p)?;
    check_distribution(q)?;
    if p.len() != q.len() {
        return None;
    }
    let mut h = 0.0;
    for (&pv, &qv) in p.iter().zip(q) {
        if pv > 0.0 {
            if qv == 0.0 {
                return None;
            }
            h -= pv * qv.log2();
        }
    }
    ok(h)
}

/// Kullback–Leibler divergence `D(p || q)` in bits (>= 0).
pub fn kl_divergence_bits(p: &[f64], q: &[f64]) -> Option<f64> {
    let cross = cross_entropy_bits(p, q)?;
    let h = entropy_bits(p)?;
    ok((cross - h).max(0.0))
}

/// Jensen–Shannon divergence in bits, in [0, 1].
pub fn js_divergence_bits(p: &[f64], q: &[f64]) -> Option<f64> {
    check_distribution(p)?;
    check_distribution(q)?;
    if p.len() != q.len() {
        return None;
    }
    let m: Vec<f64> = p.iter().zip(q).map(|(a, b)| 0.5 * (a + b)).collect();
    let d = 0.5 * kl_divergence_bits(p, &m)? + 0.5 * kl_divergence_bits(q, &m)?;
    ok(d.clamp(0.0, 1.0))
}

/// Perplexity `2^H(p)`: the effective number of outcomes.
pub fn perplexity(p: &[f64]) -> Option<f64> {
    ok(2f64.powf(entropy_bits(p)?))
}

/// Mutual information in bits from a joint distribution
/// given as rows `joint[x][y]`.
pub fn mutual_information_bits(joint: &[&[f64]]) -> Option<f64> {
    if joint.is_empty() || joint.len() > 1024 {
        return None;
    }
    let cols = joint[0].len();
    if cols == 0 || cols > 1024 || joint.iter().any(|r| r.len() != cols) {
        return None;
    }
    let mut px = vec![0.0; joint.len()];
    let mut py = vec![0.0; cols];
    let mut total = 0.0;
    for (i, row) in joint.iter().enumerate() {
        for (j, &v) in row.iter().enumerate() {
            if !finite(v) || v < 0.0 {
                return None;
            }
            px[i] += v;
            py[j] += v;
            total += v;
        }
    }
    if (total - 1.0).abs() > 1e-6 {
        return None;
    }
    let mut mi = 0.0;
    for (i, row) in joint.iter().enumerate() {
        for (j, &v) in row.iter().enumerate() {
            if v > 0.0 {
                // Log-difference form: px*py underflowed to
                // 0 for a 1e-200 cell, making the ratio
                // infinite and refusing a ~0-bit result.
                mi += v * (v.ln() - px[i].ln() - py[j].ln()) / std::f64::consts::LN_2;
            }
        }
    }
    ok(mi.max(0.0))
}

/// Conditional entropy `H(X|Y) = H(X,Y) - H(Y)` in bits from
/// a joint distribution given as rows `joint[x][y]`.
pub fn conditional_entropy_bits(joint: &[&[f64]]) -> Option<f64> {
    let mi = mutual_information_bits(joint)?;
    let mut px = vec![0.0; joint.len()];
    for (i, row) in joint.iter().enumerate() {
        px[i] = row.iter().sum();
    }
    // Rows/cols with zero mass are fine for entropy_bits only
    // if the marginal still sums to 1, which it does.
    let hx = entropy_bits(&px)?;
    ok((hx - mi).max(0.0))
}

/// Beta posterior for a Bernoulli rate.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BetaPosterior {
    pub alpha: f64,
    pub beta: f64,
    pub mean: f64,
    pub variance: f64,
    /// Equal-tailed credible interval at the requested mass.
    pub credible_low: f64,
    pub credible_high: f64,
}

/// Beta-Binomial conjugate update: prior `Beta(alpha, beta)`,
/// observed `successes` of `trials`; credible interval at
/// `mass` (e.g. 0.95) by bisection on the beta CDF.
pub fn beta_binomial_posterior(
    alpha: f64,
    beta: f64,
    successes: u64,
    trials: u64,
    mass: f64,
) -> Option<BetaPosterior> {
    if !finite(alpha) || alpha <= 0.0 || !finite(beta) || beta <= 0.0 {
        return None;
    }
    if successes > trials || trials > 10_000_000 {
        return None;
    }
    if !finite(mass) || mass <= 0.0 || mass >= 1.0 {
        return None;
    }
    let a = alpha + successes as f64;
    let b = beta + (trials - successes) as f64;
    // Scaled forms: a + b overflowed at alpha = beta =
    // 1e308 (mean read 0) and a * b / (a+b)^2 overflowed
    // at 1e200 (variance NaN, whole posterior refused);
    // b / a overflowed at subnormal a (mean read 0 instead
    // of the minimum subnormal). Form the mean in units
    // of max(a, b): mean = (a/m) / (a/m + b/m); variance
    // = mean(1-mean)/(a+b+1) likewise.
    let m = a.max(b);
    let mean = (a / m) / (a / m + b / m);
    let variance = mean * (1.0 - mean) / m / (a / m + b / m + 1.0 / m);
    let tail = (1.0 - mass) / 2.0;
    let quantile = |q: f64| -> Option<f64> {
        let (mut lo, mut hi) = (0.0f64, 1.0f64);
        for _ in 0..200 {
            let mid = 0.5 * (lo + hi);
            let cdf = crate::applied::beta_cdf(mid, a, b)?;
            if cdf < q {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        Some(0.5 * (lo + hi))
    };
    Some(BetaPosterior {
        alpha: a,
        beta: b,
        mean: ok(mean)?,
        variance: ok(variance)?,
        credible_low: quantile(tail)?,
        credible_high: quantile(1.0 - tail)?,
    })
}

/// Posterior from the sample mean, in variance-scaled
/// weights (see `normal_normal_posterior`).
fn normal_normal_posterior_scaled(
    prior_mean: f64,
    prior_var: f64,
    sample_mean: f64,
    n: f64,
    obs_var: f64,
) -> Option<(f64, f64)> {
    let scale = prior_var.max(obs_var);
    let (pv, ov) = (prior_var / scale, obs_var / scale);
    let denom = ov + n * pv;
    let w_prior = ov / denom;
    let w_obs = n * pv / denom;
    let mean = w_prior * prior_mean + w_obs * sample_mean;
    let var = scale * pv * ov / denom;
    Some((ok(mean)?, ok(var)?))
}

/// Normal-Normal conjugate update (known observation
/// variance): returns posterior `(mean, variance)`.
pub fn normal_normal_posterior(
    prior_mean: f64,
    prior_var: f64,
    observations: &[f64],
    obs_var: f64,
) -> Option<(f64, f64)> {
    if !all_finite(&[prior_mean, prior_var, obs_var]) || prior_var <= 0.0 || obs_var <= 0.0 {
        return None;
    }
    if observations.len() > MAX_LEAP9_VALUES || !all_finite(observations) {
        return None;
    }
    // Weight form: 1/prior_var overflowed at subnormal
    // prior_var (precision inf, mean NaN, refused although
    // the posterior is the prior). With n observations,
    // var = prior_var * obs_var / (obs_var + n prior_var)
    // and the mean weights prior vs sample mean by
    // obs_var : n prior_var, all formed scaled by the
    // larger variance so nothing over/underflows.
    let n = observations.len() as f64;
    if observations.is_empty() {
        return Some((prior_mean, prior_var));
    }
    let sample_mean = observations.iter().sum::<f64>() / n;
    if !finite(sample_mean) {
        // Sum overflowed: rescale by the largest magnitude.
        let scale = observations.iter().fold(0.0f64, |m, v| m.max(v.abs()));
        let scaled: f64 = observations.iter().map(|v| v / scale).sum::<f64>() / n;
        return normal_normal_posterior_scaled(prior_mean, prior_var, scaled * scale, n, obs_var);
    }
    normal_normal_posterior_scaled(prior_mean, prior_var, sample_mean, n, obs_var)
}

/// Gamma-Poisson conjugate update (shape/rate prior):
/// returns posterior `(shape, rate, mean)`.
pub fn gamma_poisson_posterior(shape: f64, rate: f64, counts: &[u64]) -> Option<(f64, f64, f64)> {
    if !finite(shape) || shape <= 0.0 || !finite(rate) || rate <= 0.0 {
        return None;
    }
    if counts.len() > MAX_LEAP9_VALUES {
        return None;
    }
    let total: u128 = counts.iter().map(|&c| c as u128).sum();
    if total > 1_000_000_000_000 {
        return None;
    }
    let post_shape = shape + total as f64;
    let post_rate = rate + counts.len() as f64;
    Some((ok(post_shape)?, ok(post_rate)?, ok(post_shape / post_rate)?))
}

/// Laplace-smoothed categorical probabilities from counts.
pub fn smoothed_probabilities(counts: &[u64], alpha: f64) -> Option<Vec<f64>> {
    if counts.is_empty() || counts.len() > MAX_LEAP9_VALUES {
        return None;
    }
    if !finite(alpha) || alpha < 0.0 {
        return None;
    }
    // Scale by max(alpha, largest count): total overflowed
    // to inf at alpha = 1e308 and every probability read
    // alpha/inf = 0, a "distribution" summing to 0.
    let scale = counts.iter().fold(alpha, |m, &c| m.max(c as f64));
    if scale <= 0.0 {
        return None;
    }
    let total: f64 = counts
        .iter()
        .map(|&c| c as f64 / scale + alpha / scale)
        .sum();
    if total <= 0.0 || !finite(total) {
        return None;
    }
    ok_vec(
        counts
            .iter()
            .map(|&c| (c as f64 / scale + alpha / scale) / total)
            .collect(),
    )
}

// ---------------------------------------------------------------------
// Regression depth
// ---------------------------------------------------------------------

fn check_design(x: &[&[f64]], y_len: usize) -> Option<usize> {
    if x.is_empty() || x.len() > MAX_REGRESSION_ROWS || x.len() != y_len {
        return None;
    }
    let features = x[0].len();
    if features == 0 || features > MAX_REGRESSION_FEATURES {
        return None;
    }
    if x.iter().any(|r| r.len() != features || !all_finite(r)) {
        return None;
    }
    Some(features)
}

/// Ridge regression with an unpenalised intercept: returns
/// `(intercept, coefficients)`. `lambda = 0` is ordinary
/// least squares (refused when the design is singular);
/// `lambda > 0` stabilises collinear designs.
pub fn ridge_regression(x: &[&[f64]], y: &[f64], lambda: f64) -> Option<(f64, Vec<f64>)> {
    let features = check_design(x, y.len())?;
    if !all_finite(y) || !finite(lambda) || lambda < 0.0 {
        return None;
    }
    let m = features + 1;
    let mut ata = vec![vec![0.0; m]; m];
    let mut aty = vec![0.0; m];
    for (row, &target) in x.iter().zip(y) {
        let mut full = vec![1.0];
        full.extend_from_slice(row);
        for r in 0..m {
            aty[r] += full[r] * target;
            for c in 0..m {
                ata[r][c] += full[r] * full[c];
            }
        }
    }
    for i in 1..m {
        ata[i][i] += lambda;
    }
    if !ata.iter().flatten().all(|v| v.is_finite()) || !all_finite(&aty) {
        return None;
    }
    let refs: Vec<&[f64]> = ata.iter().map(|r| r.as_slice()).collect();
    let solution = Matrix::from_rows(&refs)?.solve(&aty)?;
    Some((solution[0], solution[1..].to_vec()))
}

/// Predict with an `(intercept, coefficients)` linear model.
pub fn linear_predict(intercept: f64, coefficients: &[f64], x: &[f64]) -> Option<f64> {
    if !finite(intercept) || coefficients.len() != x.len() || coefficients.is_empty() {
        return None;
    }
    if !all_finite(coefficients) || !all_finite(x) {
        return None;
    }
    ok(intercept + coefficients.iter().zip(x).map(|(c, v)| c * v).sum::<f64>())
}

/// Coefficient of determination R² of predictions vs actuals.
pub fn r_squared(y: &[f64], predicted: &[f64]) -> Option<f64> {
    if y.is_empty() || y.len() != predicted.len() || y.len() > MAX_LEAP9_VALUES {
        return None;
    }
    if !all_finite(y) || !all_finite(predicted) {
        return None;
    }
    // R² is invariant under a common scaling of y and the
    // predictions; scale by the largest magnitude first so
    // the sums of squares neither underflow (both read 0 at
    // 1e-200 scale, a perfect score for any fit) nor overflow.
    let scale = y
        .iter()
        .chain(predicted)
        .fold(0.0f64, |m, v| m.max(v.abs()));
    if scale == 0.0 {
        return Some(1.0);
    }
    let mean = y.iter().map(|v| v / scale).sum::<f64>() / y.len() as f64;
    let ss_tot: f64 = y
        .iter()
        .map(|v| {
            let d = v / scale - mean;
            d * d
        })
        .sum();
    let ss_res: f64 = y
        .iter()
        .zip(predicted)
        .map(|(a, p)| {
            let d = a / scale - p / scale;
            d * d
        })
        .sum();
    if ss_tot == 0.0 {
        return if ss_res == 0.0 { Some(1.0) } else { Some(0.0) };
    }
    ok(1.0 - ss_res / ss_tot)
}

/// Logistic regression by full-batch gradient descent with
/// L2 penalty `lambda` (intercept unpenalised). Labels must
/// be 0/1. Returns `(intercept, coefficients, final log-loss)`.
/// Features should be roughly unit-scale; wildly scaled
/// features need a smaller `learning_rate` or pre-scaling.
pub fn logistic_regression(
    x: &[&[f64]],
    labels: &[f64],
    lambda: f64,
    learning_rate: f64,
    iterations: usize,
) -> Option<(f64, Vec<f64>, f64)> {
    let features = check_design(x, labels.len())?;
    if !all_finite(labels) || labels.iter().any(|&v| v != 0.0 && v != 1.0) {
        return None;
    }
    if !finite(lambda) || lambda < 0.0 || !finite(learning_rate) || learning_rate <= 0.0 {
        return None;
    }
    if iterations == 0 || iterations > MAX_OPT_ITERATIONS {
        return None;
    }
    // Work budget on the product, not just each factor: the
    // individual caps (100k iterations x 8192 rows x 32
    // features) multiply to ~26 billion multiply-adds.
    let work = iterations
        .checked_mul(x.len())
        .and_then(|w| w.checked_mul(features + 1));
    if work.is_none_or(|w| w > 64_000_000) {
        return None;
    }
    let n = x.len() as f64;
    let mut intercept = 0.0;
    let mut coef = vec![0.0; features];
    let sigmoid = |z: f64| -> f64 {
        if z >= 0.0 {
            1.0 / (1.0 + (-z).exp())
        } else {
            let e = z.exp();
            e / (1.0 + e)
        }
    };
    for _ in 0..iterations {
        let mut grad_intercept = 0.0;
        let mut grad = vec![0.0; features];
        for (row, &label) in x.iter().zip(labels) {
            let z = intercept + coef.iter().zip(row.iter()).map(|(c, v)| c * v).sum::<f64>();
            let err = sigmoid(z) - label;
            grad_intercept += err;
            for j in 0..features {
                grad[j] += err * row[j];
            }
        }
        intercept -= learning_rate * grad_intercept / n;
        for j in 0..features {
            coef[j] -= learning_rate * (grad[j] / n + lambda * coef[j] / n);
        }
        if !finite(intercept) || !all_finite(&coef) {
            return None;
        }
    }
    let mut loss = 0.0;
    for (row, &label) in x.iter().zip(labels) {
        let z = intercept + coef.iter().zip(row.iter()).map(|(c, v)| c * v).sum::<f64>();
        // Stable log-loss: softplus(z) - label*z.
        let softplus = if z > 0.0 {
            z + (-z).exp().ln_1p()
        } else {
            z.exp().ln_1p()
        };
        loss += softplus - label * z;
    }
    Some((intercept, coef, ok(loss / n)?))
}

/// Predicted probability from a logistic model.
pub fn logistic_predict(intercept: f64, coefficients: &[f64], x: &[f64]) -> Option<f64> {
    let z = linear_predict(intercept, coefficients, x)?;
    let p = if z >= 0.0 {
        1.0 / (1.0 + (-z).exp())
    } else {
        let e = z.exp();
        e / (1.0 + e)
    };
    ok(p.clamp(0.0, 1.0))
}

/// Huber-robust simple linear regression by iteratively
/// reweighted least squares: down-weights residuals beyond
/// `delta` robust sigmas, so a few gross outliers cannot drag
/// the line the way ordinary least squares lets them.
/// Returns `(intercept, slope)`.
pub fn huber_linear_regression(x: &[f64], y: &[f64], delta: f64) -> Option<(f64, f64)> {
    if x.len() != y.len() || x.len() < 3 || x.len() > MAX_REGRESSION_ROWS {
        return None;
    }
    if !all_finite(x) || !all_finite(y) || !finite(delta) || delta <= 0.0 {
        return None;
    }
    let rows: Vec<&[f64]> = x.iter().map(|v| std::slice::from_ref(v)).collect();
    let (mut intercept, mut coef) = ridge_regression(&rows, y, 0.0)?;
    let mut slope = coef[0];
    for _ in 0..100 {
        let residuals: Vec<f64> = x
            .iter()
            .zip(y)
            .map(|(xi, yi)| yi - (intercept + slope * xi))
            .collect();
        // Robust scale: 1.4826 * MAD.
        let mut sorted = residuals.clone();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let median = sorted[sorted.len() / 2];
        let mut deviations: Vec<f64> = residuals.iter().map(|r| (r - median).abs()).collect();
        deviations.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let scale = 1.4826 * deviations[deviations.len() / 2];
        if scale == 0.0 || !finite(scale) {
            break;
        }
        // Weighted least squares with Huber weights.
        let (mut sw, mut swx, mut swy, mut swxx, mut swxy) = (0.0, 0.0, 0.0, 0.0, 0.0);
        for (i, &r) in residuals.iter().enumerate() {
            let u = (r / scale).abs();
            let w = if u <= delta { 1.0 } else { delta / u };
            sw += w;
            swx += w * x[i];
            swy += w * y[i];
            swxx += w * x[i] * x[i];
            swxy += w * x[i] * y[i];
        }
        let denom = sw * swxx - swx * swx;
        if denom == 0.0 || !finite(denom) {
            return None;
        }
        let new_slope = (sw * swxy - swx * swy) / denom;
        let new_intercept = (swy - new_slope * swx) / sw;
        if !finite(new_slope) || !finite(new_intercept) {
            return None;
        }
        let change = (new_slope - slope).abs() + (new_intercept - intercept).abs();
        slope = new_slope;
        intercept = new_intercept;
        coef = vec![slope];
        if change < 1e-12 {
            break;
        }
    }
    let _ = coef;
    Some((ok(intercept)?, ok(slope)?))
}

fn knn_neighbours(train_x: &[&[f64]], query: &[f64], k: usize) -> Option<Vec<usize>> {
    if train_x.is_empty() || train_x.len() > MAX_REGRESSION_ROWS {
        return None;
    }
    let features = train_x[0].len();
    if features == 0 || features > MAX_REGRESSION_FEATURES || query.len() != features {
        return None;
    }
    if k == 0 || k > train_x.len() || !all_finite(query) {
        return None;
    }
    // Order by distance as an (exponent, mantissa) pair:
    // squared distances underflowed to a tie at 1e-200 scale
    // (broken by training order, not closeness) and
    // overflowed at 1e200, refusing a representable label.
    // The pair ordering is the distance ordering at any
    // scale, including distances beyond f64 range.
    let mut distances: Vec<((i32, f64), usize)> = Vec::with_capacity(train_x.len());
    for (i, row) in train_x.iter().enumerate() {
        if row.len() != features || !all_finite(row) {
            return None;
        }
        let mut diffs: Vec<f64> = row.iter().zip(query).map(|(a, b)| a - b).collect();
        let mut factor = 1.0f64;
        if diffs.iter().any(|d| !finite(*d)) {
            // A difference overflowed (opposite-extreme
            // coordinates): recompute it on coordinates scaled
            // by their largest magnitude, carried in `factor`.
            factor = row.iter().chain(query).fold(0.0f64, |m, v| m.max(v.abs()));
            diffs = row
                .iter()
                .zip(query)
                .map(|(a, b)| a / factor - b / factor)
                .collect();
        }
        let m = diffs.iter().fold(0.0f64, |m, d| m.max(d.abs()));
        if m == 0.0 {
            distances.push(((i32::MIN, 0.0), i));
            continue;
        }
        let s = diffs.iter().map(|d| (d / m) * (d / m)).sum::<f64>().sqrt();
        let (fm, em) = frexp(m);
        let (fs, es) = frexp(s);
        let (ff, ef) = frexp(factor);
        let mut mantissa = fm * fs * ff;
        let mut exponent = em + es + ef;
        while mantissa < 0.5 {
            mantissa *= 2.0;
            exponent -= 1;
        }
        distances.push(((exponent, mantissa), i));
    }
    distances.sort_by(|a, b| {
        a.0 .0
            .cmp(&b.0 .0)
            .then(
                a.0 .1
                    .partial_cmp(&b.0 .1)
                    .unwrap_or(std::cmp::Ordering::Equal),
            )
            .then(a.1.cmp(&b.1))
    });
    Some(distances[..k].iter().map(|&(_, i)| i).collect())
}

/// k-nearest-neighbour regression (mean of neighbours;
/// Euclidean distance, ties broken by training order).
pub fn knn_regress(train_x: &[&[f64]], train_y: &[f64], query: &[f64], k: usize) -> Option<f64> {
    if train_x.len() != train_y.len() || !all_finite(train_y) {
        return None;
    }
    let neighbours = knn_neighbours(train_x, query, k)?;
    ok(neighbours.iter().map(|&i| train_y[i]).sum::<f64>() / k as f64)
}

/// k-nearest-neighbour classification (majority vote; ties
/// broken toward the smallest label, deterministically).
pub fn knn_classify(
    train_x: &[&[f64]],
    train_labels: &[i64],
    query: &[f64],
    k: usize,
) -> Option<i64> {
    if train_x.len() != train_labels.len() {
        return None;
    }
    let neighbours = knn_neighbours(train_x, query, k)?;
    let mut counts: Vec<(i64, usize)> = Vec::new();
    for &i in &neighbours {
        let label = train_labels[i];
        match counts.iter_mut().find(|(l, _)| *l == label) {
            Some(entry) => entry.1 += 1,
            None => counts.push((label, 1)),
        }
    }
    counts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    counts.first().map(|&(label, _)| label)
}

/// Binary classification metrics.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ClassificationMetrics {
    pub accuracy: f64,
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
    pub true_positive: usize,
    pub false_positive: usize,
    pub true_negative: usize,
    pub false_negative: usize,
}

/// Accuracy / precision / recall / F1 for 0/1 labels and
/// predictions. Precision/recall with an empty denominator
/// report 0 (stated convention, not NaN).
pub fn classification_metrics(labels: &[f64], predicted: &[f64]) -> Option<ClassificationMetrics> {
    if labels.is_empty() || labels.len() != predicted.len() {
        return None;
    }
    if labels.len() > MAX_LEAP9_VALUES {
        return None;
    }
    let (mut tp, mut fp, mut tn, mut fn_) = (0usize, 0usize, 0usize, 0usize);
    for (&label, &pred) in labels.iter().zip(predicted) {
        if (label != 0.0 && label != 1.0) || (pred != 0.0 && pred != 1.0) {
            return None;
        }
        match (label == 1.0, pred == 1.0) {
            (true, true) => tp += 1,
            (false, true) => fp += 1,
            (false, false) => tn += 1,
            (true, false) => fn_ += 1,
        }
    }
    let precision = if tp + fp > 0 {
        tp as f64 / (tp + fp) as f64
    } else {
        0.0
    };
    let recall = if tp + fn_ > 0 {
        tp as f64 / (tp + fn_) as f64
    } else {
        0.0
    };
    let f1 = if precision + recall > 0.0 {
        2.0 * precision * recall / (precision + recall)
    } else {
        0.0
    };
    Some(ClassificationMetrics {
        accuracy: (tp + tn) as f64 / labels.len() as f64,
        precision,
        recall,
        f1,
        true_positive: tp,
        false_positive: fp,
        true_negative: tn,
        false_negative: fn_,
    })
}

/// ROC AUC by the rank (Mann–Whitney) method with tie
/// correction. `None` when only one class is present.
pub fn roc_auc(labels: &[f64], scores: &[f64]) -> Option<f64> {
    if labels.is_empty() || labels.len() != scores.len() || labels.len() > MAX_LEAP9_VALUES {
        return None;
    }
    if !all_finite(scores) || labels.iter().any(|&v| v != 0.0 && v != 1.0) {
        return None;
    }
    let positives = labels.iter().filter(|&&v| v == 1.0).count();
    let negatives = labels.len() - positives;
    if positives == 0 || negatives == 0 {
        return None;
    }
    let mut order: Vec<usize> = (0..labels.len()).collect();
    order.sort_by(|&a, &b| {
        scores[a]
            .partial_cmp(&scores[b])
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    // Average ranks (1-based) with ties.
    let mut ranks = vec![0.0; labels.len()];
    let mut i = 0;
    while i < order.len() {
        let mut j = i;
        while j + 1 < order.len() && scores[order[j + 1]] == scores[order[i]] {
            j += 1;
        }
        let avg_rank = (i + j) as f64 / 2.0 + 1.0;
        for &idx in &order[i..=j] {
            ranks[idx] = avg_rank;
        }
        i = j + 1;
    }
    let rank_sum_pos: f64 = labels
        .iter()
        .zip(&ranks)
        .filter(|(&l, _)| l == 1.0)
        .map(|(_, &r)| r)
        .sum();
    let auc = (rank_sum_pos - positives as f64 * (positives as f64 + 1.0) / 2.0)
        / (positives as f64 * negatives as f64);
    ok(auc.clamp(0.0, 1.0))
}

// ---------------------------------------------------------------------
// SI dimensional analysis
// ---------------------------------------------------------------------

/// SI dimension exponents in the order
/// `[length, mass, time, current, temperature, amount, luminous]`
/// (m, kg, s, A, K, mol, cd).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SiDimension(pub [i8; 7]);

impl SiDimension {
    pub const DIMENSIONLESS: SiDimension = SiDimension([0; 7]);
    pub const LENGTH: SiDimension = SiDimension([1, 0, 0, 0, 0, 0, 0]);
    pub const MASS: SiDimension = SiDimension([0, 1, 0, 0, 0, 0, 0]);
    pub const TIME: SiDimension = SiDimension([0, 0, 1, 0, 0, 0, 0]);
    pub const CURRENT: SiDimension = SiDimension([0, 0, 0, 1, 0, 0, 0]);
    pub const TEMPERATURE: SiDimension = SiDimension([0, 0, 0, 0, 1, 0, 0]);
    pub const AMOUNT: SiDimension = SiDimension([0, 0, 0, 0, 0, 1, 0]);
    pub const LUMINOUS: SiDimension = SiDimension([0, 0, 0, 0, 0, 0, 1]);

    pub fn is_dimensionless(self) -> bool {
        self.0 == [0; 7]
    }

    /// SiDimension of a product; `None` on exponent overflow.
    pub fn mul(self, other: SiDimension) -> Option<SiDimension> {
        let mut out = [0i8; 7];
        for i in 0..7 {
            out[i] = self.0[i].checked_add(other.0[i])?;
            if (out[i] as i32).abs() > 12 {
                return None;
            }
        }
        Some(SiDimension(out))
    }

    /// SiDimension of a quotient.
    pub fn div(self, other: SiDimension) -> Option<SiDimension> {
        let mut out = [0i8; 7];
        for i in 0..7 {
            out[i] = self.0[i].checked_sub(other.0[i])?;
            if (out[i] as i32).abs() > 12 {
                return None;
            }
        }
        Some(SiDimension(out))
    }

    /// SiDimension raised to an integer power.
    pub fn pow(self, n: i32) -> Option<SiDimension> {
        if !(-12..=12).contains(&n) {
            return None;
        }
        let mut out = [0i8; 7];
        for i in 0..7 {
            let v = self.0[i] as i32 * n;
            if v.abs() > 12 {
                return None;
            }
            out[i] = v as i8;
        }
        Some(SiDimension(out))
    }

    /// Square-root dimension; `None` when any exponent is odd.
    pub fn sqrt(self) -> Option<SiDimension> {
        let mut out = [0i8; 7];
        for i in 0..7 {
            if self.0[i] % 2 != 0 {
                return None;
            }
            out[i] = self.0[i] / 2;
        }
        Some(SiDimension(out))
    }

    /// Canonical rendering: `kg*m/s^2`, `1/s`, `1` when
    /// dimensionless.
    pub fn format(self) -> String {
        const SYMBOLS: [&str; 7] = ["m", "kg", "s", "A", "K", "mol", "cd"];
        // Mass first reads more naturally (kg*m/s^2).
        const ORDER: [usize; 7] = [1, 0, 2, 3, 4, 5, 6];
        let mut numerator: Vec<String> = Vec::new();
        let mut denominator: Vec<String> = Vec::new();
        for &i in &ORDER {
            let e = self.0[i];
            if e > 0 {
                numerator.push(if e == 1 {
                    SYMBOLS[i].to_string()
                } else {
                    format!("{}^{}", SYMBOLS[i], e)
                });
            } else if e < 0 {
                denominator.push(if e == -1 {
                    SYMBOLS[i].to_string()
                } else {
                    format!("{}^{}", SYMBOLS[i], -(e as i32))
                });
            }
        }
        let num = if numerator.is_empty() {
            "1".to_string()
        } else {
            numerator.join("*")
        };
        if denominator.is_empty() {
            num
        } else if denominator.len() == 1 {
            format!("{num}/{}", denominator[0])
        } else {
            format!("{num}/({})", denominator.join("*"))
        }
    }

    /// Parse a unit expression into its dimension: base units
    /// (`m kg s A K mol cd`), common derived units (`N J W Pa
    /// Hz C V ohm S Wb T H lm lx Bq Gy Sv kat`), `*`, `/`,
    /// integer powers (`s^2`, `s^-1`), and parentheses.
    /// Prefixes are *not* accepted here (a prefix changes the
    /// value, not the dimension — callers scale separately),
    /// except `g` for gram-mass dimension. Unknown names and
    /// malformed expressions are refused.
    pub fn parse(text: &str) -> Option<SiDimension> {
        if text.is_empty() || text.len() > 256 {
            return None;
        }
        let chars: Vec<char> = text.chars().collect();
        let mut pos = 0usize;
        let dim = parse_dim_expr(&chars, &mut pos, 0)?;
        skip_spaces(&chars, &mut pos);
        if pos != chars.len() {
            return None;
        }
        Some(dim)
    }
}

fn skip_spaces(chars: &[char], pos: &mut usize) {
    while *pos < chars.len() && chars[*pos].is_whitespace() {
        *pos += 1;
    }
}

fn named_dimension(name: &str) -> Option<SiDimension> {
    // [L, M, T, I, Theta, N, J]
    Some(SiDimension(match name {
        "m" => [1, 0, 0, 0, 0, 0, 0],
        "kg" | "g" => [0, 1, 0, 0, 0, 0, 0],
        "s" => [0, 0, 1, 0, 0, 0, 0],
        "A" => [0, 0, 0, 1, 0, 0, 0],
        "K" => [0, 0, 0, 0, 1, 0, 0],
        "mol" => [0, 0, 0, 0, 0, 1, 0],
        "cd" => [0, 0, 0, 0, 0, 0, 1],
        "Hz" | "Bq" => [0, 0, -1, 0, 0, 0, 0],
        "N" => [1, 1, -2, 0, 0, 0, 0],
        "Pa" => [-1, 1, -2, 0, 0, 0, 0],
        "J" => [2, 1, -2, 0, 0, 0, 0],
        "W" => [2, 1, -3, 0, 0, 0, 0],
        "C" => [0, 0, 1, 1, 0, 0, 0],
        "V" => [2, 1, -3, -1, 0, 0, 0],
        "F" => [-2, -1, 4, 2, 0, 0, 0],
        "ohm" => [2, 1, -3, -2, 0, 0, 0],
        "S" => [-2, -1, 3, 2, 0, 0, 0],
        "Wb" => [2, 1, -2, -1, 0, 0, 0],
        "T" => [0, 1, -2, -1, 0, 0, 0],
        "H" => [2, 1, -2, -2, 0, 0, 0],
        "lm" => [0, 0, 0, 0, 0, 0, 1],
        "lx" => [-2, 0, 0, 0, 0, 0, 1],
        "Gy" | "Sv" => [2, 0, -2, 0, 0, 0, 0],
        "kat" => [0, 0, -1, 0, 0, 1, 0],
        "rad" | "sr" | "1" => [0; 7],
        _ => return None,
    }))
}

fn parse_dim_expr(chars: &[char], pos: &mut usize, depth: usize) -> Option<SiDimension> {
    if depth > 16 {
        return None;
    }
    let mut dim = parse_dim_factor(chars, pos, depth)?;
    loop {
        skip_spaces(chars, pos);
        match chars.get(*pos) {
            Some('*') => {
                *pos += 1;
                dim = dim.mul(parse_dim_factor(chars, pos, depth)?)?;
            }
            Some('/') => {
                *pos += 1;
                dim = dim.div(parse_dim_factor(chars, pos, depth)?)?;
            }
            _ => break,
        }
    }
    Some(dim)
}

fn parse_dim_factor(chars: &[char], pos: &mut usize, depth: usize) -> Option<SiDimension> {
    skip_spaces(chars, pos);
    let base = match chars.get(*pos) {
        Some('(') => {
            *pos += 1;
            let inner = parse_dim_expr(chars, pos, depth + 1)?;
            skip_spaces(chars, pos);
            if chars.get(*pos) != Some(&')') {
                return None;
            }
            *pos += 1;
            inner
        }
        Some(c) if c.is_alphabetic() || *c == '1' => {
            let start = *pos;
            while *pos < chars.len() && chars[*pos].is_alphanumeric() {
                *pos += 1;
            }
            let name: String = chars[start..*pos].iter().collect();
            named_dimension(&name)?
        }
        _ => return None,
    };
    skip_spaces(chars, pos);
    if chars.get(*pos) == Some(&'^') {
        *pos += 1;
        skip_spaces(chars, pos);
        let mut sign = 1i32;
        if chars.get(*pos) == Some(&'-') {
            sign = -1;
            *pos += 1;
        } else if chars.get(*pos) == Some(&'+') {
            *pos += 1;
        }
        let start = *pos;
        let mut exp: i32 = 0;
        while *pos < chars.len() && chars[*pos].is_ascii_digit() {
            exp = exp
                .checked_mul(10)?
                .checked_add(chars[*pos] as i32 - '0' as i32)?;
            if exp > 12 {
                return None;
            }
            *pos += 1;
        }
        if *pos == start {
            return None;
        }
        base.pow(sign * exp)
    } else {
        Some(base)
    }
}

/// A value with an SI dimension; arithmetic checks dimensions
/// the way a units library should: adding metres to seconds
/// is refused, multiplying combines dimensions.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Quantity {
    pub value: f64,
    pub dimension: SiDimension,
}

impl Quantity {
    pub fn new(value: f64, dimension: SiDimension) -> Option<Quantity> {
        if finite(value) {
            Some(Quantity { value, dimension })
        } else {
            None
        }
    }

    pub fn dimensionless(value: f64) -> Option<Quantity> {
        Quantity::new(value, SiDimension::DIMENSIONLESS)
    }

    pub fn add(self, other: Quantity) -> Option<Quantity> {
        if self.dimension != other.dimension {
            return None;
        }
        Quantity::new(ok(self.value + other.value)?, self.dimension)
    }

    pub fn sub(self, other: Quantity) -> Option<Quantity> {
        if self.dimension != other.dimension {
            return None;
        }
        Quantity::new(ok(self.value - other.value)?, self.dimension)
    }

    pub fn mul(self, other: Quantity) -> Option<Quantity> {
        Quantity::new(
            ok(self.value * other.value)?,
            self.dimension.mul(other.dimension)?,
        )
    }

    pub fn div(self, other: Quantity) -> Option<Quantity> {
        if other.value == 0.0 {
            return None;
        }
        Quantity::new(
            ok(self.value / other.value)?,
            self.dimension.div(other.dimension)?,
        )
    }

    pub fn scale(self, k: f64) -> Option<Quantity> {
        Quantity::new(ok(self.value * k)?, self.dimension)
    }

    pub fn pow_int(self, n: i32) -> Option<Quantity> {
        Quantity::new(ok(self.value.powi(n))?, self.dimension.pow(n)?)
    }

    pub fn sqrt(self) -> Option<Quantity> {
        if self.value < 0.0 {
            return None;
        }
        Quantity::new(ok(self.value.sqrt())?, self.dimension.sqrt()?)
    }

    /// Reciprocal (`1 / self`).
    pub fn reciprocal(self) -> Option<Quantity> {
        Quantity::dimensionless(1.0)?.div(self)
    }

    /// `value unit` rendering, e.g. `9.8 kg*m/s^2`.
    pub fn format(self) -> String {
        if self.dimension.is_dimensionless() {
            format!("{}", self.value)
        } else {
            format!("{} {}", self.value, self.dimension.format())
        }
    }
}

/// Check that two unit expressions are dimensionally
/// compatible (convertible in principle).
pub fn units_compatible(a: &str, b: &str) -> Option<bool> {
    Some(SiDimension::parse(a)? == SiDimension::parse(b)?)
}

// ---------------------------------------------------------------------
// Trackers, PCA, singular values
// ---------------------------------------------------------------------

/// One-dimensional Kalman filter for a random-walk state
/// observed with Gaussian noise.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Kalman1d {
    pub estimate: f64,
    pub variance: f64,
    /// Process-noise variance added each prediction step.
    pub process_var: f64,
    /// Measurement-noise variance.
    pub measurement_var: f64,
}

impl Kalman1d {
    pub fn new(
        initial_estimate: f64,
        initial_var: f64,
        process_var: f64,
        measurement_var: f64,
    ) -> Option<Kalman1d> {
        if !all_finite(&[initial_estimate, initial_var, process_var, measurement_var]) {
            return None;
        }
        if initial_var < 0.0 || process_var < 0.0 || measurement_var <= 0.0 {
            return None;
        }
        Some(Kalman1d {
            estimate: initial_estimate,
            variance: initial_var,
            process_var,
            measurement_var,
        })
    }

    /// Predict + update with one measurement; returns the
    /// Kalman gain used. State is unchanged on refusal.
    pub fn update(&mut self, measurement: f64) -> Option<f64> {
        if !finite(measurement) {
            return None;
        }
        // Public fields: a forged negative measurement
        // variance made the gain -1 and the filter updated
        // away from the data, reporting success. Re-validate
        // the state exactly as `new` does; unchanged on
        // refusal.
        if !all_finite(&[
            self.estimate,
            self.variance,
            self.process_var,
            self.measurement_var,
        ]) || self.variance < 0.0
            || self.process_var < 0.0
            || self.measurement_var <= 0.0
        {
            return None;
        }
        // ScaledFloat variances: predicted_var overflowed at
        // 1e308 + 1e308 although gain, estimate and posterior
        // variance are representable, and max-normalization
        // underflowed the smaller variance to 0 at disparate
        // scales (variance 1e308, measurement 1e-308 read
        // posterior 0 instead of ~1e-308). Posterior formed
        // as p*m/(p+m) directly (no 1 - gain cancellation at
        // gain near 1).
        let p = ScaledFloat::from_f64(self.variance).add(ScaledFloat::from_f64(self.process_var));
        let m = ScaledFloat::from_f64(self.measurement_var);
        let total = p.add(m);
        let Some(gain) = p.div(total).to_f64() else {
            return None;
        };
        let estimate = self.estimate + gain * (measurement - self.estimate);
        let Some(variance) = p.mul(m).div(total).to_f64() else {
            return None;
        };
        if !finite(estimate) || !finite(variance) || variance < 0.0 {
            return None;
        }
        self.estimate = estimate;
        self.variance = variance;
        Some(gain)
    }
}

/// Run a 1-D Kalman filter over a measurement series,
/// returning the filtered estimate after each measurement.
pub fn kalman_filter_series(
    measurements: &[f64],
    initial_estimate: f64,
    initial_var: f64,
    process_var: f64,
    measurement_var: f64,
) -> Option<Vec<f64>> {
    if measurements.is_empty() || measurements.len() > MAX_TRACKER_STEPS {
        return None;
    }
    let mut filter = Kalman1d::new(initial_estimate, initial_var, process_var, measurement_var)?;
    let mut out = Vec::with_capacity(measurements.len());
    for &m in measurements {
        filter.update(m)?;
        out.push(filter.estimate);
    }
    Some(out)
}

/// Alpha–beta tracker state (position + velocity, constant-
/// velocity model) — the steady-state cousin of the Kalman
/// filter for a moving target.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AlphaBeta {
    pub position: f64,
    pub velocity: f64,
    pub alpha: f64,
    pub beta: f64,
}

impl AlphaBeta {
    pub fn new(position: f64, velocity: f64, alpha: f64, beta: f64) -> Option<AlphaBeta> {
        if !all_finite(&[position, velocity, alpha, beta]) {
            return None;
        }
        if !(0.0..=1.0).contains(&alpha) || !(0.0..=2.0).contains(&beta) {
            return None;
        }
        Some(AlphaBeta {
            position,
            velocity,
            alpha,
            beta,
        })
    }

    /// Predict `dt` ahead and correct with a position
    /// measurement; returns the residual (innovation).
    pub fn update(&mut self, measurement: f64, dt: f64) -> Option<f64> {
        if !finite(measurement) || !finite(dt) || dt <= 0.0 {
            return None;
        }
        // Public fields: forged alpha outside [0, 1] (or a
        // NaN position) must not dress up as a tracker
        // update. Re-validate as `new` does.
        if !all_finite(&[self.position, self.velocity, self.alpha, self.beta])
            || !(0.0..=1.0).contains(&self.alpha)
            || !(0.0..=2.0).contains(&self.beta)
        {
            return None;
        }
        let predicted = self.position + self.velocity * dt;
        let residual = measurement - predicted;
        let position = predicted + self.alpha * residual;
        let velocity = self.velocity + (self.beta / dt) * residual;
        if !finite(position) || !finite(velocity) {
            return None;
        }
        self.position = position;
        self.velocity = velocity;
        Some(residual)
    }
}

/// Principal component analysis result.
#[derive(Clone, Debug, PartialEq)]
pub struct Pca {
    pub mean: Vec<f64>,
    /// Eigenvalues of the covariance matrix, descending
    /// (clamped at 0 for numerical noise).
    pub eigenvalues: Vec<f64>,
    /// Principal axes as rows, aligned with `eigenvalues`.
    pub components: Vec<Vec<f64>>,
    /// Fraction of total variance per component (sums to 1
    /// when the data has any variance).
    pub explained_variance_ratio: Vec<f64>,
}

/// PCA of row-major data via the covariance eigendecomposition
/// (sample covariance, `n - 1` denominator).
pub fn pca(data: &[&[f64]]) -> Option<Pca> {
    if data.len() < 2 || data.len() > MAX_REGRESSION_ROWS {
        return None;
    }
    let features = data[0].len();
    if features == 0 || features > MAX_REGRESSION_FEATURES {
        return None;
    }
    if data.iter().any(|r| r.len() != features || !all_finite(r)) {
        return None;
    }
    let n = data.len() as f64;
    let mut mean = vec![0.0; features];
    for row in data {
        for j in 0..features {
            mean[j] += row[j] / n;
        }
    }
    let mut cov = vec![vec![0.0; features]; features];
    for row in data {
        for i in 0..features {
            for j in 0..features {
                cov[i][j] += (row[i] - mean[i]) * (row[j] - mean[j]) / (n - 1.0);
            }
        }
    }
    if !cov.iter().flatten().all(|v| v.is_finite()) {
        return None;
    }
    let refs: Vec<&[f64]> = cov.iter().map(|r| r.as_slice()).collect();
    let eigen = Matrix::from_rows(&refs)?.symmetric_eigen()?;
    let eigenvalues: Vec<f64> = eigen.values.iter().map(|v| v.max(0.0)).collect();
    let total: f64 = eigenvalues.iter().sum();
    let explained: Vec<f64> = if total > 0.0 {
        eigenvalues.iter().map(|v| v / total).collect()
    } else {
        vec![0.0; features]
    };
    // Eigenvectors are columns of eigen.vectors; transpose to
    // component rows.
    let mut components = Vec::with_capacity(features);
    for c in 0..features {
        let mut component = Vec::with_capacity(features);
        for r in 0..features {
            component.push(eigen.vectors.get(r, c)?);
        }
        components.push(component);
    }
    Some(Pca {
        mean: ok_vec(mean)?,
        eigenvalues,
        components,
        explained_variance_ratio: explained,
    })
}

/// Project one point onto the first `k` principal components.
pub fn pca_project(pca: &Pca, point: &[f64], k: usize) -> Option<Vec<f64>> {
    if point.len() != pca.mean.len() || k == 0 || k > pca.components.len() {
        return None;
    }
    // Forged Pca: zip silently truncated a short component
    // and dropped coordinates from the projection.
    if !all_finite(point)
        || !all_finite(&pca.mean)
        || pca.components[..k]
            .iter()
            .any(|c| c.len() != pca.mean.len() || !all_finite(c))
    {
        return None;
    }
    let centred: Vec<f64> = point.iter().zip(&pca.mean).map(|(v, m)| v - m).collect();
    let mut out = Vec::with_capacity(k);
    for component in &pca.components[..k] {
        out.push(ok(component
            .iter()
            .zip(&centred)
            .map(|(c, v)| c * v)
            .sum::<f64>())?);
    }
    Some(out)
}

/// Singular values of a small matrix (descending), via the
/// eigendecomposition of `AᵀA`. Squares the condition number:
/// a small-matrix tool, stated in the module docs.
pub fn singular_values(matrix: &[&[f64]]) -> Option<Vec<f64>> {
    if matrix.is_empty() || matrix.len() > MAX_REGRESSION_FEATURES {
        return None;
    }
    let cols = matrix[0].len();
    if cols == 0 || cols > MAX_REGRESSION_FEATURES {
        return None;
    }
    if matrix.iter().any(|r| r.len() != cols || !all_finite(r)) {
        return None;
    }
    // Scale by the largest entry first: A^T A underflowed
    // to 0 at 1e-200 scale (singular values read 0) and
    // overflowed at 1e200 scale. Singular values are
    // homogeneous, so rescale at the end.
    let scale = matrix
        .iter()
        .flat_map(|r| r.iter())
        .fold(0.0f64, |s, v| s.max(v.abs()));
    if scale == 0.0 {
        return Some(vec![0.0; cols]);
    }
    let mut ata = vec![vec![0.0; cols]; cols];
    for row in matrix {
        for i in 0..cols {
            for j in 0..cols {
                ata[i][j] += (row[i] / scale) * (row[j] / scale);
            }
        }
    }
    if !ata.iter().flatten().all(|v| v.is_finite()) {
        return None;
    }
    let refs: Vec<&[f64]> = ata.iter().map(|r| r.as_slice()).collect();
    let eigen = Matrix::from_rows(&refs)?.symmetric_eigen()?;
    ok_vec(
        eigen
            .values
            .iter()
            .map(|v| v.max(0.0).sqrt() * scale)
            .collect(),
    )
}

/// Frobenius-norm condition estimate `σmax / σmin` from
/// [`singular_values`]; `None` for a (numerically) singular
/// matrix.
pub fn condition_number(matrix: &[&[f64]]) -> Option<f64> {
    let values = singular_values(matrix)?;
    let max = values.first().copied()?;
    let min = values.last().copied()?;
    if min <= 0.0 || max / min > 1e15 {
        return None;
    }
    ok(max / min)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rp(coeffs: &[i128]) -> RatPoly {
        RatPoly::from_ints(coeffs).unwrap()
    }

    fn close(a: f64, b: f64, tol: f64) {
        assert!((a - b).abs() < tol, "{a} vs {b}");
    }

    #[test]
    fn ratpoly_arithmetic_and_format() {
        // (x-1)(x+2) = x^2 + x - 2
        let p = rp(&[-1, 1]).mul(&rp(&[2, 1])).unwrap();
        assert_eq!(p, rp(&[-2, 1, 1]));
        assert_eq!(p.format(), "x^2 + x - 2");
        assert_eq!(
            p.eval(Rational::from_int(3)).unwrap(),
            Rational::from_int(10)
        );
        assert_eq!(p.derivative().unwrap(), rp(&[1, 2]));
        assert_eq!(
            p.integral().unwrap().derivative().unwrap(),
            p,
            "integral then derivative round-trips"
        );
        assert_eq!(RatPoly::zero().format(), "0");
        assert_eq!(rp(&[5]).format(), "5");
        let half =
            RatPoly::new(vec![Rational::new(-1, 2).unwrap(), Rational::from_int(1)]).unwrap();
        assert_eq!(half.format(), "x - 1/2");
        assert_eq!(p.pow(2).unwrap(), p.mul(&p).unwrap());
        assert!(rp(&[1, 1]).pow(65).is_none());
    }

    #[test]
    fn ratpoly_divmod_gcd_compose() {
        // x^3-1 = (x-1)(x^2+x+1)
        let (q, r) = rp(&[-1, 0, 0, 1]).divmod(&rp(&[-1, 1])).unwrap();
        assert_eq!(q, rp(&[1, 1, 1]));
        assert!(r.is_zero());
        // gcd((x-1)(x-2), (x-1)(x-3)) = x-1 (monic)
        let a = rp(&[-1, 1]).mul(&rp(&[-2, 1])).unwrap();
        let b = rp(&[-1, 1]).mul(&rp(&[-3, 1])).unwrap();
        assert_eq!(a.gcd(&b).unwrap(), rp(&[-1, 1]));
        assert_eq!(RatPoly::zero().gcd(&b).unwrap(), b.monic().unwrap());
        // (x^2) ∘ (x+1) = x^2+2x+1; Taylor shift of x^2 at 1.
        assert_eq!(
            rp(&[0, 0, 1]).compose(&rp(&[1, 1])).unwrap(),
            rp(&[1, 2, 1])
        );
        assert_eq!(
            rp(&[0, 0, 1]).taylor_shift(Rational::from_int(1)).unwrap(),
            rp(&[1, 2, 1])
        );
        assert_eq!(rp(&[1, 2, 3]).reciprocal_poly().unwrap(), rp(&[3, 2, 1]));
        assert!(rp(&[1]).divmod(&RatPoly::zero()).is_none());
    }

    #[test]
    fn ratpoly_rational_roots_and_resultant() {
        // 2x^3 - 3x^2 - 3x + 2 = (2x-1)(x+1)(x-2)? expand check via roots
        let p = rp(&[-6, 11, -6, 1]); // (x-1)(x-2)(x-3)
        let (mut roots, rest) = p.factor_rational_roots().unwrap();
        roots.sort_by_key(|r| r.numerator());
        assert_eq!(
            roots,
            vec![
                Rational::from_int(1),
                Rational::from_int(2),
                Rational::from_int(3)
            ]
        );
        assert_eq!(rest, RatPoly::one());
        // x^2+1 has no rational root; x^2-1/4 has root 1/2.
        assert_eq!(rp(&[1, 0, 1]).rational_root(), None);
        let q = RatPoly::new(vec![
            Rational::new(-1, 4).unwrap(),
            Rational::from_int(0),
            Rational::from_int(1),
        ])
        .unwrap();
        let root = q.rational_root().unwrap();
        assert!(q.eval(root).unwrap().is_zero());
        // Resultant zero iff common factor.
        let a = rp(&[-1, 1]).mul(&rp(&[-2, 1])).unwrap();
        let b = rp(&[-1, 1]).mul(&rp(&[-3, 1])).unwrap();
        assert_eq!(a.resultant(&b).unwrap(), Rational::from_int(0));
        // Res(x-1, x-2) = (1-2) = -1 up to sign convention: |.|=1
        let res = rp(&[-1, 1]).resultant(&rp(&[-2, 1])).unwrap();
        assert_eq!(res.abs().unwrap(), Rational::from_int(1));
    }

    #[test]
    fn nelder_mead_and_friends_minimise() {
        let rosen = |x: &[f64]| (1.0 - x[0]).powi(2) + 100.0 * (x[1] - x[0] * x[0]).powi(2);
        let opt = nelder_mead(rosen, &[-1.0, 1.0], 0.5, 2000, 1e-10).unwrap();
        close(opt.x[0], 1.0, 1e-4);
        close(opt.x[1], 1.0, 1e-4);
        assert!(opt.value < 1e-8);
        let bowl = |x: &[f64]| (x[0] - 3.0).powi(2) + 4.0 * (x[1] + 1.0).powi(2);
        let g = gradient_descent(bowl, &[0.0, 0.0], 500, 1e-10).unwrap();
        close(g.x[0], 3.0, 1e-5);
        close(g.x[1], -1.0, 1e-5);
        let c = coordinate_descent(bowl, &[0.0, 0.0], 4.0, 200, 1e-12).unwrap();
        close(c.x[0], 3.0, 1e-6);
        close(c.x[1], -1.0, 1e-6);
        let grad = numeric_gradient(bowl, &[3.0, -1.0]).unwrap();
        close(grad[0], 0.0, 1e-6);
        close(grad[1], 0.0, 1e-6);
        assert!(nelder_mead(bowl, &[], 1.0, 10, 1e-6).is_none());
        assert!(nelder_mead(|_| f64::NAN, &[0.0], 1.0, 10, 1e-6).is_none());
        assert!(gradient_descent(bowl, &[f64::INFINITY], 10, 1e-6).is_none());
    }

    #[test]
    fn ode_systems_and_adaptive() {
        // Harmonic oscillator y'' = -y as a system.
        let traj = rk4_system(
            |_, y| vec![y[1], -y[0]],
            0.0,
            &[1.0, 0.0],
            std::f64::consts::PI,
            200,
        )
        .unwrap();
        close(traj.last().unwrap().y[0], -1.0, 1e-8);
        close(traj.last().unwrap().y[1], 0.0, 1e-8);
        // Exponential decay, adaptive, tight tolerance.
        let sol = rk45_adaptive(|_, y| vec![-y[0]], 0.0, &[1.0], 5.0, 1e-10, 1e-10).unwrap();
        close(sol.points.last().unwrap().y[0], (-5f64).exp(), 1e-8);
        assert!(sol.accepted_steps > 0 && sol.accepted_steps < 500);
        // Logistic growth saturates at carrying capacity.
        let sol = rk45_adaptive(
            |_, y| vec![y[0] * (1.0 - y[0])],
            0.0,
            &[0.1],
            20.0,
            1e-9,
            1e-9,
        )
        .unwrap();
        close(sol.points.last().unwrap().y[0], 1.0, 1e-6);
        // Backwards integration and refusals.
        let back = rk4_system(|_, y| vec![-y[0]], 1.0, &[(-1f64).exp()], 0.0, 100).unwrap();
        close(back.last().unwrap().y[0], 1.0, 1e-8);
        assert!(rk4_system(|_, _| vec![f64::NAN], 0.0, &[1.0], 1.0, 10).is_none());
        assert!(rk45_adaptive(|_, y| vec![-y[0]], 0.0, &[1.0], 1.0, 0.0, 1e-6).is_none());
    }

    #[test]
    fn shooting_bvp_hits_target() {
        // y'' = -y, y(0)=0, y(pi/2)=1  =>  y = sin t, slope 1.
        let (traj, slope) = shooting_bvp(
            |_, y, _| -y,
            0.0,
            0.0,
            std::f64::consts::FRAC_PI_2,
            1.0,
            200,
        )
        .unwrap();
        close(slope, 1.0, 1e-6);
        close(traj.last().unwrap().y[0], 1.0, 1e-8);
        // y'' = 0, y(0)=1, y(2)=5 => slope 2.
        let (_, slope) = shooting_bvp(|_, _, _| 0.0, 0.0, 1.0, 2.0, 5.0, 10).unwrap();
        close(slope, 2.0, 1e-9);
    }

    #[test]
    fn windows_and_spectrum() {
        let hann = window_coefficients(Window::Hann, 8).unwrap();
        close(hann[0], 0.0, 1e-15);
        close(window_coherent_gain(Window::Hann, 1024).unwrap(), 0.5, 1e-3);
        close(
            window_coherent_gain(Window::Rectangular, 16).unwrap(),
            1.0,
            1e-15,
        );
        // Bin-centred tone: 8 cycles in 256 samples at fs=256.
        let x: Vec<f64> = (0..256)
            .map(|i| 2.0 * (std::f64::consts::TAU * 8.0 * i as f64 / 256.0).sin())
            .collect();
        let spectrum = magnitude_spectrum(&x).unwrap();
        close(spectrum[8], 2.0, 1e-9);
        assert!(spectrum[9] < 1e-9);
        let (freq, amp) = spectral_peak(&x, 256.0).unwrap();
        close(freq, 8.0, 1e-12);
        close(amp, 2.0, 0.05);
        // Goertzel agrees on-frequency and is small off-frequency.
        let on = goertzel_power(&x, 256.0, 8.0).unwrap();
        close(on.sqrt(), 2.0 * 256.0 / 2.0, 1e-6);
        assert!(goertzel_power(&x, 256.0, 20.0).unwrap() < 1e-6);
        assert!(goertzel_power(&x, 256.0, 200.0).is_none(), "above Nyquist");
    }

    #[test]
    fn fir_biquad_savitzky_resample() {
        let avg = fir_filter(&[1.0, 2.0, 3.0, 4.0], &moving_average_taps(2).unwrap()).unwrap();
        assert_eq!(avg, vec![0.5, 1.5, 2.5, 3.5]);
        let taps = fir_lowpass_taps(31, 100.0, 1000.0).unwrap();
        close(taps.iter().sum(), 1.0, 1e-12);
        let dc = fir_filter(&vec![1.0; 64], &taps).unwrap();
        close(*dc.last().unwrap(), 1.0, 1e-9);
        // Savitzky-Golay (5,2) classic coefficients.
        let sg = savitzky_golay_coefficients(5, 2).unwrap();
        let expected = [
            -3.0 / 35.0,
            12.0 / 35.0,
            17.0 / 35.0,
            12.0 / 35.0,
            -3.0 / 35.0,
        ];
        for (a, b) in sg.iter().zip(expected) {
            close(*a, b, 1e-12);
        }
        // SG preserves a quadratic exactly (interior).
        let quad: Vec<f64> = (0..21).map(|i| (i as f64).powi(2)).collect();
        let smoothed = savitzky_golay_smooth(&quad, 5, 2).unwrap();
        close(smoothed[10], 100.0, 1e-9);
        // Biquad lowpass: DC gain 1, strong attenuation at Nyquist.
        let lp = Biquad::lowpass(1000.0, 100.0, std::f64::consts::FRAC_1_SQRT_2).unwrap();
        close(lp.magnitude_response(1000.0, 0.0).unwrap(), 1.0, 1e-9);
        assert!(lp.magnitude_response(1000.0, 500.0).unwrap() < 0.01);
        let step = lp.apply(&vec![1.0; 500]).unwrap();
        close(*step.last().unwrap(), 1.0, 1e-6);
        let hp = Biquad::highpass(1000.0, 100.0, std::f64::consts::FRAC_1_SQRT_2).unwrap();
        assert!(hp.magnitude_response(1000.0, 0.0).unwrap() < 1e-9);
        // Resample / decimate / zero crossings.
        let up = resample_linear(&[0.0, 1.0, 0.0], 2.0, 4.0).unwrap();
        assert_eq!(up, vec![0.0, 0.5, 1.0, 0.5, 0.0]);
        assert_eq!(decimate(&[1.0, 1.0, 1.0, 1.0], 2).unwrap(), vec![1.0, 1.0]);
        close(
            zero_crossing_rate(&[1.0, -1.0, 1.0, -1.0]).unwrap(),
            1.0,
            1e-15,
        );
        close(zero_crossing_rate(&[1.0, 2.0, 3.0]).unwrap(), 0.0, 1e-15);
    }

    #[test]
    fn information_theory_identities() {
        close(entropy_bits(&[0.5, 0.5]).unwrap(), 1.0, 1e-15);
        close(entropy_bits(&[1.0, 0.0]).unwrap(), 0.0, 1e-15);
        close(perplexity(&[0.25; 4]).unwrap(), 4.0, 1e-12);
        let p = [0.7, 0.3];
        close(kl_divergence_bits(&p, &p).unwrap(), 0.0, 1e-12);
        assert!(kl_divergence_bits(&p, &[0.5, 0.5]).unwrap() > 0.0);
        assert!(
            kl_divergence_bits(&p, &[1.0, 0.0]).is_none(),
            "infinite KL refused"
        );
        let js = js_divergence_bits(&[1.0, 0.0], &[0.0, 1.0]).unwrap();
        close(js, 1.0, 1e-12);
        // Independent joint => MI 0; perfectly correlated => MI 1.
        let independent: [&[f64]; 2] = [&[0.25, 0.25], &[0.25, 0.25]];
        close(mutual_information_bits(&independent).unwrap(), 0.0, 1e-12);
        let correlated: [&[f64]; 2] = [&[0.5, 0.0], &[0.0, 0.5]];
        close(mutual_information_bits(&correlated).unwrap(), 1.0, 1e-12);
        close(conditional_entropy_bits(&correlated).unwrap(), 0.0, 1e-12);
        assert!(entropy_bits(&[0.5, 0.6]).is_none(), "not a distribution");
        assert!(entropy_bits(&[f64::NAN, 1.0]).is_none());
    }

    #[test]
    fn conjugate_posteriors() {
        // Uniform prior, 8/10 successes: Beta(9,3), mean 0.75.
        let post = beta_binomial_posterior(1.0, 1.0, 8, 10, 0.95).unwrap();
        close(post.mean, 0.75, 1e-15);
        assert!(post.credible_low < 0.75 && post.credible_high > 0.75);
        assert!(post.credible_low > 0.4 && post.credible_high < 0.97);
        // More data at the same rate narrows the interval.
        let post2 = beta_binomial_posterior(1.0, 1.0, 800, 1000, 0.95).unwrap();
        assert!(post2.credible_high - post2.credible_low < post.credible_high - post.credible_low);
        let (mean, var) = normal_normal_posterior(0.0, 1.0, &[2.0, 2.0, 2.0, 2.0], 1.0).unwrap();
        close(mean, 1.6, 1e-12);
        close(var, 0.2, 1e-12);
        let (shape, rate, mean) = gamma_poisson_posterior(1.0, 1.0, &[3, 5]).unwrap();
        close(shape, 9.0, 1e-15);
        close(rate, 3.0, 1e-15);
        close(mean, 3.0, 1e-15);
        let probs = smoothed_probabilities(&[3, 1], 1.0).unwrap();
        close(probs[0], 4.0 / 6.0, 1e-15);
        assert!(beta_binomial_posterior(1.0, 1.0, 11, 10, 0.95).is_none());
    }

    #[test]
    fn regression_depth() {
        // y = 1 + 2a - b exactly.
        let x: Vec<&[f64]> = vec![
            &[0.0, 0.0],
            &[1.0, 0.0],
            &[0.0, 1.0],
            &[1.0, 1.0],
            &[2.0, 1.0],
        ];
        let y = [1.0, 3.0, 0.0, 2.0, 4.0];
        let (intercept, coef) = ridge_regression(&x, &y, 0.0).unwrap();
        close(intercept, 1.0, 1e-9);
        close(coef[0], 2.0, 1e-9);
        close(coef[1], -1.0, 1e-9);
        // Ridge shrinks coefficients toward zero.
        let (_, shrunk) = ridge_regression(&x, &y, 100.0).unwrap();
        assert!(shrunk[0].abs() < coef[0].abs());
        close(r_squared(&y, &y).unwrap(), 1.0, 1e-15);
        // Logistic on separable data.
        let lx: Vec<&[f64]> = vec![&[-2.0], &[-1.0], &[1.0], &[2.0]];
        let labels = [0.0, 0.0, 1.0, 1.0];
        let (li, lc, loss) = logistic_regression(&lx, &labels, 0.01, 0.5, 2000).unwrap();
        assert!(loss < 0.1, "loss {loss}");
        assert!(logistic_predict(li, &lc, &[2.0]).unwrap() > 0.9);
        assert!(logistic_predict(li, &lc, &[-2.0]).unwrap() < 0.1);
        // Huber resists a gross outlier better than OLS.
        let hx: Vec<f64> = (0..10).map(|i| i as f64).collect();
        let mut hy: Vec<f64> = hx.iter().map(|v| 1.0 + 2.0 * v).collect();
        hy[9] += 100.0;
        let (hi, hs) = huber_linear_regression(&hx, &hy, 1.345).unwrap();
        close(hs, 2.0, 0.05);
        close(hi, 1.0, 0.2);
        // k-NN.
        let train: Vec<&[f64]> = vec![&[0.0], &[1.0], &[10.0], &[11.0]];
        close(
            knn_regress(&train, &[0.0, 2.0, 20.0, 22.0], &[0.4], 2).unwrap(),
            1.0,
            1e-12,
        );
        assert_eq!(knn_classify(&train, &[0, 0, 1, 1], &[9.0], 3).unwrap(), 1);
    }

    #[test]
    fn classification_metrics_and_auc() {
        let m = classification_metrics(&[1.0, 1.0, 0.0, 0.0], &[1.0, 0.0, 0.0, 0.0]).unwrap();
        close(m.accuracy, 0.75, 1e-15);
        close(m.precision, 1.0, 1e-15);
        close(m.recall, 0.5, 1e-15);
        close(m.f1, 2.0 / 3.0, 1e-12);
        close(
            roc_auc(&[0.0, 0.0, 1.0, 1.0], &[0.1, 0.2, 0.8, 0.9]).unwrap(),
            1.0,
            1e-15,
        );
        close(roc_auc(&[0.0, 1.0], &[0.5, 0.5]).unwrap(), 0.5, 1e-15);
        close(roc_auc(&[0.0, 1.0], &[0.9, 0.1]).unwrap(), 0.0, 1e-15);
        assert!(roc_auc(&[1.0, 1.0], &[0.1, 0.2]).is_none());
    }

    #[test]
    fn dimensional_analysis() {
        assert_eq!(
            SiDimension::parse("kg*m/s^2").unwrap(),
            SiDimension::parse("N").unwrap()
        );
        assert_eq!(
            SiDimension::parse("J").unwrap(),
            SiDimension::parse("N*m").unwrap()
        );
        assert_eq!(
            SiDimension::parse("W").unwrap(),
            SiDimension::parse("J/s").unwrap()
        );
        assert_eq!(
            SiDimension::parse("V").unwrap(),
            SiDimension::parse("W/A").unwrap()
        );
        assert_eq!(SiDimension::parse("Hz").unwrap().format(), "1/s");
        assert_eq!(SiDimension::parse("N").unwrap().format(), "kg*m/s^2");
        assert_eq!(units_compatible("m/s", "Hz*m").unwrap(), true);
        assert_eq!(units_compatible("m", "s").unwrap(), false);
        assert!(SiDimension::parse("furlong").is_none());
        assert!(SiDimension::parse("m^^2").is_none());
        assert!(SiDimension::parse("").is_none());
        let force = Quantity::new(10.0, SiDimension::parse("N").unwrap()).unwrap();
        let mass = Quantity::new(2.0, SiDimension::MASS).unwrap();
        let accel = force.div(mass).unwrap();
        close(accel.value, 5.0, 1e-15);
        assert_eq!(accel.dimension, SiDimension::parse("m/s^2").unwrap());
        assert!(force.add(mass).is_none(), "N + kg refused");
        let area = Quantity::new(9.0, SiDimension::parse("m^2").unwrap()).unwrap();
        close(area.sqrt().unwrap().value, 3.0, 1e-15);
        assert_eq!(area.sqrt().unwrap().dimension, SiDimension::LENGTH);
        assert!(Quantity::new(9.0, SiDimension::LENGTH)
            .unwrap()
            .sqrt()
            .is_none());
    }

    #[test]
    fn trackers_pca_singular_values() {
        // Kalman converges toward a constant signal.
        let filtered = kalman_filter_series(&vec![5.0; 50], 0.0, 1.0, 0.01, 1.0).unwrap();
        close(*filtered.last().unwrap(), 5.0, 0.05);
        assert!(filtered[0] > 0.0 && filtered[0] < 5.0);
        // Alpha-beta tracks a ramp's velocity.
        let mut tracker = AlphaBeta::new(0.0, 0.0, 0.5, 0.2).unwrap();
        for i in 1..=50 {
            tracker.update(2.0 * i as f64, 1.0).unwrap();
        }
        close(tracker.velocity, 2.0, 0.05);
        close(tracker.position, 100.0, 0.5);
        // PCA: data stretched along x.
        let data: Vec<&[f64]> = vec![&[-2.0, 0.1], &[-1.0, -0.1], &[1.0, 0.1], &[2.0, -0.1]];
        let result = pca(&data).unwrap();
        assert!(result.explained_variance_ratio[0] > 0.98);
        close(result.explained_variance_ratio.iter().sum(), 1.0, 1e-12);
        assert!(result.components[0][0].abs() > 0.99);
        let projected = pca_project(&result, &[2.0, 0.0], 1).unwrap();
        close(projected[0].abs(), 2.0, 0.05);
        // Singular values of diag(3, 1) and a rotation-scaled matrix.
        let sv = singular_values(&[&[3.0, 0.0], &[0.0, 1.0]]).unwrap();
        close(sv[0], 3.0, 1e-12);
        close(sv[1], 1.0, 1e-12);
        close(
            condition_number(&[&[3.0, 0.0], &[0.0, 1.0]]).unwrap(),
            3.0,
            1e-12,
        );
        assert!(condition_number(&[&[1.0, 2.0], &[2.0, 4.0]]).is_none());
    }

    #[test]
    fn hostile_inputs_refused_not_panicking() {
        assert!(entropy_bits(&[]).is_none());
        assert!(magnitude_spectrum(&vec![0.0; 5000]).is_none());
        assert!(fir_filter(&[1.0], &[]).is_none());
        assert!(ridge_regression(&[&[f64::NAN]], &[1.0], 0.0).is_none());
        assert!(logistic_regression(&[&[1.0]], &[2.0], 0.0, 0.1, 10).is_none());
        assert!(knn_regress(&[&[0.0]], &[1.0], &[0.0], 2).is_none());
        assert!(kalman_filter_series(&[f64::INFINITY], 0.0, 1.0, 0.1, 1.0).is_none());
        assert!(pca(&[&[1.0, 2.0]]).is_none());
        assert!(RatPoly::from_ints(&vec![1; 100]).is_none());
        assert!(Quantity::new(f64::NAN, SiDimension::LENGTH).is_none());
        assert!(window_coefficients(Window::Hann, 0).is_none());
        assert!(resample_linear(&[1.0, 2.0], 1.0, 1e9).is_none());
        // Hostile finite rates: duration * to_rate overflows
        // to inf; must refuse, not overflow-panic on cast + 1.
        assert!(resample_linear(&[1.0, 2.0], 1e-300, 1e300).is_none());
        assert!(resample_linear(&[1.0, 2.0], 5e-324, 1e308).is_none());
    }
}
