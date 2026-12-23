//! Leap-15 depth: affine arithmetic (noise-symbol forms that
//! track first-order correlations, so `x - x` is exactly zero
//! and `x / x` stays tight where plain intervals blow up),
//! elliptic curves over a prime field `F_p` (point arithmetic,
//! scalar multiplication, point counting with the Hasse bound,
//! baby-step/giant-step discrete logs, ECDH), lattice
//! reduction (LLL with Gram–Schmidt data, Babai nearest plane,
//! exact closest/shortest-vector enumeration in small
//! dimension), discrete transforms beyond the FFT
//! (Walsh–Hadamard, the number-theoretic transform modulo
//! `998244353` with exact integer convolution, orthonormal
//! Haar wavelets with threshold denoising, DCT-II), Markov
//! chain Monte Carlo (random-walk Metropolis with burn-in
//! adaptation, Hamiltonian Monte Carlo, Gibbs for a bivariate
//! normal, importance weighting, ESS / split-R-hat / MCSE
//! diagnostics), and proximal convex optimisation (exact
//! projections onto simplex/box/balls, ISTA/FISTA lasso,
//! ADMM lasso, projected-gradient box least squares,
//! log-sum-exp).
//! None of these duplicate Leap-2..14 (checked: `numeric` has
//! plain [`Interval`] arithmetic, which forgets correlations
//! between subexpressions — affine forms are the standard
//! fix and appear nowhere; Leap-14's ECM uses elliptic curves
//! internally over composite moduli as a *factorisation*
//! device and exposes no curve/point API over `F_p`, no point
//! counting, discrete logs or ECDH; no lattice/LLL/Babai code
//! exists; `numeric` has FFT/DFT convolution but no
//! Walsh–Hadamard, NTT, Haar wavelet or DCT; Leap-9 has
//! conjugate posteriors and Leap-12 seeded global optimisers,
//! but no MCMC sampler or chain diagnostics; Leap-7 has an LP
//! simplex and Leap-9 gradient/Nelder–Mead, but no proximal
//! methods, ADMM, or exact simplex/ball projections).
//! Everything is pure and deterministic: samplers take an
//! explicit seed and use the Leap-8 SplitMix64 stream; no
//! clock, no OS RNG, no I/O. Hostile inputs — term counts,
//! primes, dimensions, transform lengths, sample counts and
//! iteration budgets past the `MAX_*` caps, non-finite
//! floats, singular/dependent bases, points off the curve,
//! overflowing exact arithmetic — are refused (`None`)
//! instead of panicking; signed bound checks use
//! `unsigned_abs` so `i64::MIN` cannot overflow an `abs()`.
//! Honest limits: affine unary operations use the standard
//! Chebyshev/secant linearisation, so enclosures are rigorous
//! up to floating-point rounding of the coefficients
//! themselves (they are not outward-rounded); LLL decisions
//! use `f64` Gram–Schmidt data while basis updates are exact
//! `i128`, so pathological bases whose Gram–Schmidt norms
//! underflow the tolerance are refused rather than reduced
//! wrongly; point counting is the naive `O(p log p)` Legendre
//! sum, capped accordingly; MCMC/HMC results are Monte Carlo
//! estimates whose quality the diagnostics quantify, not
//! exact posterior values; FISTA/ADMM stop at the caller's
//! iteration budget and report the objective actually
//! reached.
//!
//! [`Interval`]: crate::numeric::Interval

use crate::leap8::{is_prime_u64, SplitMix64};
use crate::numeric::Matrix;
use std::collections::HashMap;

/// Affine-form noise-term cap.
pub const MAX_AFFINE_TERMS: usize = 256;
/// Largest prime for naive elliptic-curve point counting.
pub const MAX_EC_COUNT_PRIME: u64 = 2_000_000;
/// Baby-step/giant-step and point-order search bound cap.
pub const MAX_EC_SEARCH: u64 = 4_000_000;
/// Lattice basis dimension cap (rows and columns).
pub const MAX_LATTICE_DIM: usize = 16;
/// Lattice basis entry magnitude cap.
pub const MAX_LATTICE_ENTRY: i64 = 1_000_000;
/// Exact CVP/SVP enumeration dimension cap.
pub const MAX_ENUM_DIM: usize = 8;
/// Enumeration node budget cap.
pub const MAX_ENUM_NODES: usize = 2_000_000;
/// Walsh–Hadamard / Haar / DCT length cap.
pub const MAX_TRANSFORM_LEN: usize = 65_536;
/// NTT length cap (the modulus supports up to `2^23`).
pub const MAX_NTT_LEN: usize = 1 << 21;
/// The NTT prime `119 * 2^23 + 1`, primitive root 3.
pub const NTT_MODULUS: u64 = 998_244_353;
/// MCMC state dimension cap.
pub const MAX_MCMC_DIM: usize = 32;
/// MCMC retained-sample cap per run.
pub const MAX_MCMC_SAMPLES: usize = 200_000;
/// Convex-problem dimension cap (rows and columns).
pub const MAX_CONVEX_DIM: usize = 256;
/// Convex solver iteration cap.
pub const MAX_CONVEX_ITERATIONS: usize = 100_000;

fn fin(v: f64) -> bool {
    v.is_finite()
}

fn all_finite(v: &[f64]) -> bool {
    v.iter().all(|x| x.is_finite())
}

fn dot(a: &[f64], b: &[f64]) -> f64 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

fn norm2(a: &[f64]) -> f64 {
    dot(a, a).sqrt()
}

/// Exact scaling by `2^exp`, chunked so the factor itself
/// never over/underflows for the exponents extreme inputs
/// produce.
fn scale_pow2_15(v: f64, mut exp: i32) -> f64 {
    let mut out = v;
    while exp > 0 {
        let step = exp.min(512);
        out *= 2f64.powi(step);
        exp -= step;
    }
    while exp < 0 {
        let step = (-exp).min(512);
        out *= 2f64.powi(-step);
        exp += step;
    }
    out
}

/// Deterministic seeded RNG: SplitMix64 uniforms plus
/// Box–Muller normals. Same seed, same stream, everywhere.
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

    /// Standard normal (Box–Muller, spare cached).
    fn normal(&mut self) -> f64 {
        if let Some(z) = self.spare.take() {
            return z;
        }
        // u1 in (0, 1] so ln is finite.
        let u1 = 1.0 - self.uniform();
        let u2 = self.uniform();
        let r = (-2.0 * u1.ln()).sqrt();
        let theta = std::f64::consts::TAU * u2;
        self.spare = Some(r * theta.sin());
        r * theta.cos()
    }
}

// =====================================================================
// Affine arithmetic
// =====================================================================

/// An affine form `center + sum coeff_i * eps_i` with
/// `eps_i in [-1, 1]`. Shared noise symbols track
/// correlations: if `x` is one form, `x - x` cancels exactly
/// and `x * x` keeps the linear part exact, unlike interval
/// arithmetic where every occurrence is treated as
/// independent. Nonlinear operations introduce one fresh
/// noise symbol for the linearisation remainder; the caller
/// supplies its id and it must not already occur in the
/// operands (checked — a collision is refused, since reusing
/// a symbol would silently break the enclosure).
#[derive(Clone, Debug, PartialEq)]
pub struct AffineForm {
    center: f64,
    /// `(symbol id, coefficient)`, sorted by id, no zeros,
    /// no duplicates.
    terms: Vec<(u32, f64)>,
}

impl AffineForm {
    fn build(center: f64, mut terms: Vec<(u32, f64)>) -> Option<AffineForm> {
        if !fin(center) || terms.len() > MAX_AFFINE_TERMS + 1 {
            return None;
        }
        terms.sort_by_key(|(id, _)| *id);
        let mut merged: Vec<(u32, f64)> = Vec::with_capacity(terms.len());
        for (id, c) in terms {
            if !fin(c) {
                return None;
            }
            if c == 0.0 {
                continue;
            }
            match merged.last_mut() {
                Some((last_id, last_c)) if *last_id == id => {
                    *last_c += c;
                    if !fin(*last_c) {
                        return None;
                    }
                    if *last_c == 0.0 {
                        merged.pop();
                    }
                }
                _ => merged.push((id, c)),
            }
        }
        if merged.len() > MAX_AFFINE_TERMS {
            return None;
        }
        // Radius must stay finite or the enclosure is useless.
        let radius: f64 = merged.iter().map(|(_, c)| c.abs()).sum();
        if !fin(radius) || !fin(center - radius) || !fin(center + radius) {
            return None;
        }
        Some(AffineForm {
            center,
            terms: merged,
        })
    }

    /// A constant form (no noise symbols).
    pub fn constant(value: f64) -> Option<AffineForm> {
        fin(value).then_some(AffineForm {
            center: value,
            terms: Vec::new(),
        })
    }

    /// An independent variable ranging over `[lo, hi]`,
    /// carried by noise symbol `id`. Reusing the same `id`
    /// for the same physical variable is what preserves
    /// correlations; distinct variables need distinct ids.
    pub fn variable(id: u32, lo: f64, hi: f64) -> Option<AffineForm> {
        if !fin(lo) || !fin(hi) || lo > hi {
            return None;
        }
        let center = lo / 2.0 + hi / 2.0;
        let mut radius = hi / 2.0 - lo / 2.0;
        // Rounding can shrink the interval below [lo, hi]
        // (at subnormal scale the radius underflowed to
        // zero and the form became the constant 0, excluding
        // its own endpoint). Widen by ulps until the
        // enclosure really covers the endpoints.
        for _ in 0..8 {
            if center - radius <= lo && center + radius >= hi {
                break;
            }
            radius = crate::numeric::next_up(radius);
        }
        if center - radius > lo || center + radius < hi {
            return None;
        }
        AffineForm::build(center, vec![(id, radius)])
    }

    pub fn center(&self) -> f64 {
        self.center
    }

    /// `(symbol id, coefficient)` pairs, sorted by id.
    pub fn terms(&self) -> &[(u32, f64)] {
        &self.terms
    }

    /// Coefficient of symbol `id` (0 if absent).
    pub fn coefficient(&self, id: u32) -> f64 {
        self.terms
            .binary_search_by_key(&id, |(i, _)| *i)
            .map(|idx| self.terms[idx].1)
            .unwrap_or(0.0)
    }

    /// Total radius `sum |coeff_i|`.
    pub fn radius(&self) -> f64 {
        self.terms.iter().map(|(_, c)| c.abs()).sum()
    }

    /// The enclosing interval `[center - radius, center +
    /// radius]`. This forgets correlations; keep the form
    /// as long as possible and convert at the end.
    pub fn interval(&self) -> (f64, f64) {
        let r = self.radius();
        (self.center - r, self.center + r)
    }

    pub fn is_constant(&self) -> bool {
        self.terms.is_empty()
    }

    fn uses(&self, id: u32) -> bool {
        self.coefficient(id) != 0.0
    }

    pub fn neg(&self) -> AffineForm {
        AffineForm {
            center: -self.center,
            terms: self.terms.iter().map(|(i, c)| (*i, -c)).collect(),
        }
    }

    pub fn add(&self, other: &AffineForm) -> Option<AffineForm> {
        let mut terms = self.terms.clone();
        terms.extend_from_slice(&other.terms);
        AffineForm::build(self.center + other.center, terms)
    }

    pub fn sub(&self, other: &AffineForm) -> Option<AffineForm> {
        self.add(&other.neg())
    }

    pub fn add_const(&self, value: f64) -> Option<AffineForm> {
        // Route through build: bypassing it returned forms
        // whose interval enclosure was infinite.
        if !fin(value) {
            return None;
        }
        AffineForm::build(self.center + value, self.terms.clone())
    }

    pub fn scale(&self, factor: f64) -> Option<AffineForm> {
        if !fin(factor) {
            return None;
        }
        if factor == 0.0 {
            return AffineForm::constant(0.0);
        }
        AffineForm::build(
            self.center * factor,
            self.terms.iter().map(|(i, c)| (*i, c * factor)).collect(),
        )
    }

    /// Product. The quadratic remainder
    /// `(sum a_i eps_i)(sum b_j eps_j)` is bounded by
    /// `radius_a * radius_b` and carried by fresh symbol
    /// `fresh` (refused if it already occurs and the
    /// remainder is nonzero).
    pub fn mul(&self, other: &AffineForm, fresh: u32) -> Option<AffineForm> {
        let remainder = self.radius() * other.radius();
        if !fin(remainder) {
            return None;
        }
        if remainder != 0.0 && (self.uses(fresh) || other.uses(fresh)) {
            return None;
        }
        let mut terms: Vec<(u32, f64)> =
            Vec::with_capacity(self.terms.len() + other.terms.len() + 1);
        for (id, c) in &self.terms {
            terms.push((*id, c * other.center));
        }
        for (id, c) in &other.terms {
            terms.push((*id, c * self.center));
        }
        if remainder != 0.0 {
            terms.push((fresh, remainder));
        }
        AffineForm::build(self.center * other.center, terms)
    }

    /// Square, via [`AffineForm::mul`] with itself.
    pub fn square(&self, fresh: u32) -> Option<AffineForm> {
        self.mul(self, fresh)
    }

    /// Integer power by repeated multiplication, drawing
    /// fresh symbols from `next_id` (incremented per use).
    /// Negative powers go through the reciprocal. Exponent
    /// magnitude is capped at 64.
    pub fn pow_int(&self, n: i32, next_id: &mut u32) -> Option<AffineForm> {
        if n.unsigned_abs() > 64 {
            return None;
        }
        if n == 0 {
            return AffineForm::constant(1.0);
        }
        let base = if n < 0 {
            let id = *next_id;
            *next_id = next_id.checked_add(1)?;
            self.reciprocal(id)?
        } else {
            self.clone()
        };
        let mut result = AffineForm::constant(1.0)?;
        let mut factor = base;
        let mut e = n.unsigned_abs();
        while e > 0 {
            if e & 1 == 1 {
                let id = *next_id;
                *next_id = next_id.checked_add(1)?;
                result = result.mul(&factor, id)?;
            }
            e >>= 1;
            if e > 0 {
                let id = *next_id;
                *next_id = next_id.checked_add(1)?;
                factor = factor.mul(&factor, id)?;
            }
        }
        Some(result)
    }

    /// Chebyshev-style linearisation of a unary function on
    /// the form's interval: `f(x) ~= alpha * x + beta` with
    /// `alpha` the secant slope and the deviation
    /// `f(x) - alpha * x` enclosed by evaluating it at the
    /// endpoints and at the supplied critical points (where
    /// `f'(x) = alpha`). For convex/concave `f` those are
    /// the only interior extrema, so the enclosure is exact
    /// up to rounding.
    fn unary<F: Fn(f64) -> f64>(
        &self,
        fresh: u32,
        f: F,
        critical: impl Fn(f64, f64, f64) -> Vec<f64>,
    ) -> Option<AffineForm> {
        self.unary_shifted(fresh, 0.0, f, critical)
    }

    /// Like `unary`, for `f(x - shift)`: the linearisation
    /// is formed in shifted coordinates `t = x - shift`
    /// around `center - shift`, so a large centre does not
    /// cancel in `f(x) - alpha * x` (sin over
    /// [1e15, 1e15+2] enclosed almost nothing). Critical
    /// points are supplied in `t` coordinates.
    fn unary_shifted<F: Fn(f64) -> f64>(
        &self,
        fresh: u32,
        shift: f64,
        f: F,
        critical: impl Fn(f64, f64, f64) -> Vec<f64>,
    ) -> Option<AffineForm> {
        let (lo, hi) = self.interval();
        if self.is_constant() {
            return AffineForm::constant(f(self.center - shift)).filter(|v| fin(v.center));
        }
        if self.uses(fresh) {
            return None;
        }
        let (tlo, thi) = (lo - shift, hi - shift);
        let tcenter = self.center - shift;
        let (flo, fhi) = (f(tlo), f(thi));
        if !fin(flo) || !fin(fhi) || hi == lo {
            return None;
        }
        let alpha = if (hi - lo).is_finite() {
            (fhi - flo) / (hi - lo)
        } else {
            (fhi / 2.0 - flo / 2.0) / (hi / 2.0 - lo / 2.0)
        };
        if !fin(alpha) {
            return None;
        }
        let mut dev_lo = flo - alpha * (tlo - tcenter);
        let mut dev_hi = dev_lo;
        for t in std::iter::once(thi).chain(critical(alpha, tlo, thi)) {
            if t < tlo || t > thi || !fin(t) {
                continue;
            }
            let d = f(t) - alpha * (t - tcenter);
            if !fin(d) {
                return None;
            }
            dev_lo = dev_lo.min(d);
            dev_hi = dev_hi.max(d);
        }
        // f in alpha*(x - center) + [dev_lo, dev_hi]; centre
        // the deviation interval and carry its radius afresh,
        // widened a few ulps for rounding in the deviation.
        let beta = dev_lo / 2.0 + dev_hi / 2.0;
        let delta = (dev_hi / 2.0 - dev_lo / 2.0)
            + 8.0 * f64::EPSILON * (1.0 + dev_lo.abs() + dev_hi.abs());
        let mut terms: Vec<(u32, f64)> = self.terms.iter().map(|(i, c)| (*i, c * alpha)).collect();
        if delta != 0.0 {
            terms.push((fresh, delta));
        }
        AffineForm::build(beta, terms)
    }

    /// Reciprocal; refused if the interval contains 0.
    pub fn reciprocal(&self, fresh: u32) -> Option<AffineForm> {
        let (lo, hi) = self.interval();
        if lo <= 0.0 && hi >= 0.0 {
            return None;
        }
        self.unary(
            fresh,
            |x| 1.0 / x,
            |alpha, lo, hi| {
                // -1/x^2 = alpha  =>  x = +-1/sqrt(-alpha)
                if alpha < 0.0 {
                    let r = 1.0 / (-alpha).sqrt();
                    vec![r, -r]
                        .into_iter()
                        .filter(|x| *x >= lo && *x <= hi)
                        .collect()
                } else {
                    Vec::new()
                }
            },
        )
    }

    pub fn div(&self, other: &AffineForm, fresh_recip: u32, fresh_mul: u32) -> Option<AffineForm> {
        self.mul(&other.reciprocal(fresh_recip)?, fresh_mul)
    }

    /// Square root; refused if the interval reaches below 0.
    pub fn sqrt(&self, fresh: u32) -> Option<AffineForm> {
        let (lo, _) = self.interval();
        if lo < 0.0 {
            return None;
        }
        self.unary(fresh, f64::sqrt, |alpha, _, _| {
            // 1/(2 sqrt x) = alpha  =>  x = 1/(4 alpha^2)
            if alpha > 0.0 {
                vec![1.0 / (4.0 * alpha * alpha)]
            } else {
                Vec::new()
            }
        })
    }

    pub fn exp(&self, fresh: u32) -> Option<AffineForm> {
        self.unary(fresh, f64::exp, |alpha, _, _| {
            if alpha > 0.0 {
                vec![alpha.ln()]
            } else {
                Vec::new()
            }
        })
    }

    /// Natural log; refused unless the interval is positive.
    pub fn ln(&self, fresh: u32) -> Option<AffineForm> {
        let (lo, _) = self.interval();
        if lo <= 0.0 {
            return None;
        }
        self.unary(fresh, f64::ln, |alpha, _, _| {
            if alpha > 0.0 {
                vec![1.0 / alpha]
            } else {
                Vec::new()
            }
        })
    }

    /// Phase of the centre modulo 2pi, by double-double
    /// argument reduction, plus the shift that maps the
    /// form's interval to `phase +/- radius`. `None` past
    /// the range where the quotient is an exact integer;
    /// callers then fall back to the full [-1, 1] range.
    fn phase_shift(&self) -> Option<f64> {
        if self.center.abs() > 1e16 {
            return None;
        }
        let q = (self.center / std::f64::consts::TAU).round();
        // 2pi in double-double: hi is f64 TAU, lo the rest.
        let phase =
            (-q).mul_add(std::f64::consts::TAU, self.center) - q * 2.449_293_598_294_706_4e-16;
        fin(phase).then_some(self.center - phase)
    }

    fn full_range(&self, fresh: u32) -> Option<AffineForm> {
        if self.uses(fresh) {
            return None;
        }
        AffineForm::build(0.0, vec![(fresh, 1.0)])
    }

    pub fn sin(&self, fresh: u32) -> Option<AffineForm> {
        let (lo, hi) = self.interval();
        if hi - lo > 64.0 * std::f64::consts::PI {
            // Wider than many periods (hi - lo may overflow
            // to inf): the full-range enclosure is honest.
            return self.full_range(fresh);
        }
        let Some(shift) = self.phase_shift() else {
            return self.full_range(fresh);
        };
        self.unary_shifted(fresh, shift, f64::sin, |alpha, lo, hi| {
            // cos t = alpha
            if alpha.abs() > 1.0 {
                return Vec::new();
            }
            let base = alpha.acos();
            let mut pts = Vec::new();
            let k_min = ((lo - base) / std::f64::consts::TAU).floor() as i64 - 1;
            let k_max = ((hi + base) / std::f64::consts::TAU).ceil() as i64 + 1;
            for k in k_min..=k_max {
                let t = k as f64 * std::f64::consts::TAU;
                pts.push(base + t);
                pts.push(-base + t);
            }
            pts
        })
    }

    pub fn cos(&self, fresh: u32) -> Option<AffineForm> {
        let (lo, hi) = self.interval();
        if hi - lo > 64.0 * std::f64::consts::PI {
            // Wider than many periods (hi - lo may overflow
            // to inf): the full-range enclosure is honest.
            return self.full_range(fresh);
        }
        let Some(shift) = self.phase_shift() else {
            return self.full_range(fresh);
        };
        self.unary_shifted(fresh, shift, f64::cos, |alpha, lo, hi| {
            // -sin t = alpha
            if alpha.abs() > 1.0 {
                return Vec::new();
            }
            let base = (-alpha).asin();
            let mut pts = Vec::new();
            let k_min = ((lo - base) / std::f64::consts::TAU).floor() as i64 - 1;
            let k_max = ((hi + base) / std::f64::consts::TAU).ceil() as i64 + 1;
            for k in k_min..=k_max {
                let t = k as f64 * std::f64::consts::TAU;
                pts.push(base + t);
                pts.push(std::f64::consts::PI - base + t);
            }
            pts
        })
    }

    /// Absolute value. Exact when the interval keeps one
    /// sign; otherwise linearised with the kink at 0 as the
    /// critical point.
    pub fn abs(&self, fresh: u32) -> Option<AffineForm> {
        let (lo, hi) = self.interval();
        if lo >= 0.0 {
            return Some(self.clone());
        }
        if hi <= 0.0 {
            return Some(self.neg());
        }
        self.unary(fresh, f64::abs, |_, _, _| vec![0.0])
    }

    /// Condense to at most `keep` terms: the largest
    /// `keep - 1` coefficients survive, the rest merge into
    /// one fresh symbol carrying their total radius. The
    /// enclosure is preserved; correlations of merged terms
    /// are forgotten. No-op if already small enough.
    pub fn condense(&self, keep: usize, fresh: u32) -> Option<AffineForm> {
        if keep == 0 || keep > MAX_AFFINE_TERMS {
            return None;
        }
        if self.terms.len() <= keep {
            return Some(self.clone());
        }
        if self.uses(fresh) {
            return None;
        }
        let mut ranked: Vec<(u32, f64)> = self.terms.clone();
        ranked.sort_by(|a, b| {
            b.1.abs()
                .partial_cmp(&a.1.abs())
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let (kept, merged) = ranked.split_at(keep - 1);
        let merged_radius: f64 = merged.iter().map(|(_, c)| c.abs()).sum();
        let mut terms: Vec<(u32, f64)> = kept.to_vec();
        if merged_radius != 0.0 {
            terms.push((fresh, merged_radius));
        }
        AffineForm::build(self.center, terms)
    }
}

/// Evaluate a polynomial (ascending coefficients) at an
/// affine form by Horner's rule, drawing fresh symbols from
/// `next_id`. Degree is capped at 64.
pub fn affine_eval_poly(coeffs: &[f64], x: &AffineForm, next_id: &mut u32) -> Option<AffineForm> {
    if coeffs.is_empty() || coeffs.len() > 65 || !all_finite(coeffs) {
        return None;
    }
    let mut result = AffineForm::constant(*coeffs.last()?)?;
    for c in coeffs.iter().rev().skip(1) {
        let id = *next_id;
        *next_id = next_id.checked_add(1)?;
        result = result.mul(x, id)?.add_const(*c)?;
    }
    Some(result)
}

// =====================================================================
// Elliptic curves over F_p
// =====================================================================

fn addmod(a: u64, b: u64, p: u64) -> u64 {
    // a, b < p <= u64::MAX; use u128 to avoid overflow.
    ((a as u128 + b as u128) % p as u128) as u64
}

fn submod(a: u64, b: u64, p: u64) -> u64 {
    ((a as u128 + p as u128 - b as u128) % p as u128) as u64
}

fn mulmod(a: u64, b: u64, p: u64) -> u64 {
    ((a as u128 * b as u128) % p as u128) as u64
}

fn powmod(mut base: u64, mut exp: u64, p: u64) -> u64 {
    let mut result = 1 % p;
    base %= p;
    while exp > 0 {
        if exp & 1 == 1 {
            result = mulmod(result, base, p);
        }
        base = mulmod(base, base, p);
        exp >>= 1;
    }
    result
}

/// Legendre symbol for a `p` already proven prime (the
/// public entry point and `EcCurve::is_valid` prove it
/// once, instead of per point in a counting loop).
fn legendre_prime(a: u64, p: u64) -> i64 {
    let a = a % p;
    if a == 0 {
        return 0;
    }
    if powmod(a, (p - 1) / 2, p) == 1 {
        1
    } else {
        -1
    }
}

/// Legendre symbol `(a/p)` in `{-1, 0, 1}` for prime `p`.
pub fn legendre_symbol_fp(a: u64, p: u64) -> Option<i64> {
    if p < 3 || !is_prime_u64(p) {
        return None;
    }
    Some(legendre_prime(a, p))
}

/// A short-Weierstrass curve `y^2 = x^3 + a x + b` over the
/// prime field `F_p`, `p > 3`, nonsingular
/// (`4a^3 + 27b^2 != 0 mod p`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcCurve {
    pub a: u64,
    pub b: u64,
    pub p: u64,
}

/// A point on an [`EcCurve`]: the identity, or affine
/// coordinates reduced mod `p`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EcPoint {
    Infinity,
    Affine { x: u64, y: u64 },
}

impl EcCurve {
    /// Build from signed coefficients (reduced mod `p`).
    /// `None` unless `p` is prime, `p > 3`, and the curve
    /// is nonsingular.
    pub fn new(a: i64, b: i64, p: u64) -> Option<EcCurve> {
        if p <= 3 || !is_prime_u64(p) {
            return None;
        }
        let red = |v: i64| -> u64 {
            let mag = v.unsigned_abs() % p;
            if v < 0 && mag != 0 {
                p - mag
            } else {
                mag
            }
        };
        let curve = EcCurve {
            a: red(a),
            b: red(b),
            p,
        };
        curve.is_valid().then_some(curve)
    }

    /// The fields are public, so every entry point
    /// revalidates: a forged literal (composite or tiny
    /// `p`, singular, unreduced coefficients) must not
    /// produce group arithmetic — the Fermat-inverse
    /// formula on a composite modulus returns points that
    /// are not on the curve at all. Internal helpers take
    /// a validated curve so point counting does not
    /// re-prove primality per point.
    fn is_valid(&self) -> bool {
        if self.p <= 3 || self.a >= self.p || self.b >= self.p || !is_prime_u64(self.p) {
            return false;
        }
        let disc = addmod(
            mulmod(4, powmod(self.a, 3, self.p), self.p),
            mulmod(27, mulmod(self.b, self.b, self.p), self.p),
            self.p,
        );
        disc != 0
    }

    fn rhs(&self, x: u64) -> u64 {
        addmod(
            addmod(
                mulmod(mulmod(x, x, self.p), x, self.p),
                mulmod(self.a, x, self.p),
                self.p,
            ),
            self.b,
            self.p,
        )
    }

    fn contains_unchecked(&self, point: EcPoint) -> bool {
        match point {
            EcPoint::Infinity => true,
            EcPoint::Affine { x, y } => {
                x < self.p && y < self.p && mulmod(y, y, self.p) == self.rhs(x)
            }
        }
    }

    /// Is `point` on the curve (coordinates must be reduced)?
    /// A forged curve literal contains nothing, not even
    /// the identity.
    pub fn contains(&self, point: EcPoint) -> bool {
        self.is_valid() && self.contains_unchecked(point)
    }

    fn point_from_x_unchecked(&self, x: u64) -> Option<EcPoint> {
        if x >= self.p {
            return None;
        }
        let rhs = self.rhs(x);
        if rhs == 0 {
            return Some(EcPoint::Affine { x, y: 0 });
        }
        if legendre_prime(rhs, self.p) != 1 {
            return None;
        }
        // Tonelli–Shanks.
        let p = self.p;
        let y = if p % 4 == 3 {
            powmod(rhs, (p + 1) / 4, p)
        } else {
            let mut q = p - 1;
            let mut s = 0u32;
            while q % 2 == 0 {
                q /= 2;
                s += 1;
            }
            let mut z = 2u64;
            while legendre_prime(z, p) != -1 {
                z += 1;
            }
            let mut m = s;
            let mut c = powmod(z, q, p);
            let mut t = powmod(rhs, q, p);
            let mut r = powmod(rhs, (q + 1) / 2, p);
            loop {
                if t == 1 {
                    break r;
                }
                let mut i = 1u32;
                let mut t2 = mulmod(t, t, p);
                while i < m {
                    if t2 == 1 {
                        break;
                    }
                    t2 = mulmod(t2, t2, p);
                    i += 1;
                }
                if i >= m {
                    return None;
                }
                let b = powmod(c, 1u64 << (m - i - 1), p);
                m = i;
                c = mulmod(b, b, p);
                t = mulmod(t, c, p);
                r = mulmod(r, b, p);
            }
        };
        if mulmod(y, y, p) != rhs {
            return None;
        }
        let y = y.min(p - y);
        Some(EcPoint::Affine { x, y })
    }

    /// The point with the given `x` and the smaller `y`
    /// (the other root is its negation), if one exists.
    pub fn point_from_x(&self, x: u64) -> Option<EcPoint> {
        if !self.is_valid() {
            return None;
        }
        self.point_from_x_unchecked(x)
    }

    fn neg_unchecked(&self, point: EcPoint) -> Option<EcPoint> {
        if !self.contains_unchecked(point) {
            return None;
        }
        Some(match point {
            EcPoint::Infinity => EcPoint::Infinity,
            EcPoint::Affine { x, y } => EcPoint::Affine {
                x,
                y: if y == 0 { 0 } else { self.p - y },
            },
        })
    }

    pub fn neg(&self, point: EcPoint) -> Option<EcPoint> {
        if !self.is_valid() {
            return None;
        }
        self.neg_unchecked(point)
    }

    fn add_unchecked(&self, p1: EcPoint, p2: EcPoint) -> Option<EcPoint> {
        if !self.contains_unchecked(p1) || !self.contains_unchecked(p2) {
            return None;
        }
        let (x1, y1) = match p1 {
            EcPoint::Infinity => return Some(p2),
            EcPoint::Affine { x, y } => (x, y),
        };
        let (x2, y2) = match p2 {
            EcPoint::Infinity => return Some(p1),
            EcPoint::Affine { x, y } => (x, y),
        };
        let p = self.p;
        if x1 == x2 && addmod(y1, y2, p) == 0 {
            return Some(EcPoint::Infinity);
        }
        let lambda = if p1 == p2 {
            if y1 == 0 {
                return Some(EcPoint::Infinity);
            }
            // (3x^2 + a) / (2y)
            let num = addmod(mulmod(3, mulmod(x1, x1, p), p), self.a, p);
            let den = mulmod(2, y1, p);
            mulmod(num, powmod(den, p - 2, p), p)
        } else {
            let num = submod(y2, y1, p);
            let den = submod(x2, x1, p);
            mulmod(num, powmod(den, p - 2, p), p)
        };
        let x3 = submod(submod(mulmod(lambda, lambda, p), x1, p), x2, p);
        let y3 = submod(mulmod(lambda, submod(x1, x3, p), p), y1, p);
        Some(EcPoint::Affine { x: x3, y: y3 })
    }

    /// Group addition. Both points must be on the curve.
    pub fn add(&self, p1: EcPoint, p2: EcPoint) -> Option<EcPoint> {
        if !self.is_valid() {
            return None;
        }
        self.add_unchecked(p1, p2)
    }

    pub fn double(&self, point: EcPoint) -> Option<EcPoint> {
        self.add(point, point)
    }

    pub fn sub(&self, p1: EcPoint, p2: EcPoint) -> Option<EcPoint> {
        if !self.is_valid() {
            return None;
        }
        self.add_unchecked(p1, self.neg_unchecked(p2)?)
    }

    fn mul_unchecked(&self, point: EcPoint, mut k: u64) -> Option<EcPoint> {
        if !self.contains_unchecked(point) {
            return None;
        }
        let mut result = EcPoint::Infinity;
        let mut addend = point;
        while k > 0 {
            if k & 1 == 1 {
                result = self.add_unchecked(result, addend)?;
            }
            k >>= 1;
            if k > 0 {
                addend = self.add_unchecked(addend, addend)?;
            }
        }
        Some(result)
    }

    /// Scalar multiplication `k * point` (double-and-add).
    pub fn mul(&self, point: EcPoint, k: u64) -> Option<EcPoint> {
        if !self.is_valid() {
            return None;
        }
        self.mul_unchecked(point, k)
    }

    /// Signed scalar multiplication; `i64::MIN` is handled
    /// through `unsigned_abs`.
    pub fn mul_signed(&self, point: EcPoint, k: i64) -> Option<EcPoint> {
        if !self.is_valid() {
            return None;
        }
        let mag = self.mul_unchecked(point, k.unsigned_abs())?;
        if k < 0 {
            self.neg_unchecked(mag)
        } else {
            Some(mag)
        }
    }

    /// Order of `point` by repeated addition, refusing to
    /// search past [`MAX_EC_SEARCH`] (so this is for small
    /// curves / small subgroups, not cryptographic orders).
    pub fn point_order(&self, point: EcPoint) -> Option<u64> {
        if !self.is_valid() || !self.contains_unchecked(point) {
            return None;
        }
        if point == EcPoint::Infinity {
            return Some(1);
        }
        let mut acc = point;
        let mut order = 1u64;
        while acc != EcPoint::Infinity {
            acc = self.add_unchecked(acc, point)?;
            order += 1;
            if order > MAX_EC_SEARCH {
                return None;
            }
        }
        Some(order)
    }

    /// Number of `F_p`-points including infinity, by the
    /// Legendre sum `p + 1 + sum_x (rhs(x)/p)`. Capped at
    /// [`MAX_EC_COUNT_PRIME`].
    pub fn count_points(&self) -> Option<u64> {
        if !self.is_valid() || self.p > MAX_EC_COUNT_PRIME {
            return None;
        }
        let mut total: i128 = self.p as i128 + 1;
        for x in 0..self.p {
            total += legendre_prime(self.rhs(x), self.p) as i128;
        }
        u64::try_from(total).ok()
    }

    /// Trace of Frobenius `t = p + 1 - #E(F_p)`.
    pub fn trace(&self) -> Option<i64> {
        let count = self.count_points()? as i128;
        i64::try_from(self.p as i128 + 1 - count).ok()
    }

    /// All affine points, for small `p` (capped like
    /// [`EcCurve::count_points`]).
    pub fn enumerate_points(&self) -> Option<Vec<EcPoint>> {
        if !self.is_valid() || self.p > MAX_EC_COUNT_PRIME {
            return None;
        }
        let mut points = Vec::new();
        for x in 0..self.p {
            if let Some(pt) = self.point_from_x_unchecked(x) {
                points.push(pt);
                let neg = self.neg_unchecked(pt)?;
                if neg != pt {
                    points.push(neg);
                }
            }
        }
        Some(points)
    }

    /// Discrete log: find `k < bound` with `k * base =
    /// target`, by baby-step/giant-step. `bound` is capped
    /// at [`MAX_EC_SEARCH`]. Returns the smallest such `k`
    /// found by the standard table construction.
    pub fn discrete_log(&self, base: EcPoint, target: EcPoint, bound: u64) -> Option<u64> {
        if bound == 0 || bound > MAX_EC_SEARCH {
            return None;
        }
        if !self.is_valid() || !self.contains_unchecked(base) || !self.contains_unchecked(target) {
            return None;
        }
        if target == EcPoint::Infinity {
            return Some(0);
        }
        let m = (bound as f64).sqrt().ceil() as u64;
        let m = m.max(1);
        // Baby steps: j*base for j in [0, m).
        let mut table: HashMap<EcPoint, u64> = HashMap::new();
        let mut acc = EcPoint::Infinity;
        for j in 0..m {
            table.entry(acc).or_insert(j);
            acc = self.add_unchecked(acc, base)?;
        }
        // Giant steps: target - i*m*base.
        let factor = self.neg_unchecked(self.mul_unchecked(base, m)?)?;
        let mut acc = target;
        let mut i = 0u64;
        while i <= m {
            if let Some(&j) = table.get(&acc) {
                let k = i.checked_mul(m)?.checked_add(j)?;
                if k < bound && self.mul_unchecked(base, k)? == target {
                    return Some(k);
                }
            }
            acc = self.add_unchecked(acc, factor)?;
            i += 1;
        }
        None
    }

    /// ECDH shared point: `private_key * peer_public`, with
    /// the peer point validated on-curve and the private key
    /// nonzero. (A calculator primitive, not a vetted
    /// cryptographic protocol: no cofactor/small-subgroup
    /// checks beyond on-curve validation.)
    pub fn ecdh(&self, private_key: u64, peer_public: EcPoint) -> Option<EcPoint> {
        if private_key == 0 || peer_public == EcPoint::Infinity || !self.is_valid() {
            return None;
        }
        let shared = self.mul_unchecked(peer_public, private_key)?;
        (shared != EcPoint::Infinity).then_some(shared)
    }
}

/// Hasse bound check: `|p + 1 - count| <= 2 sqrt(p)`.
pub fn hasse_bound_holds(p: u64, count: u64) -> bool {
    // Exact integer comparison: u64 as f64 casts erased an
    // excess of 1 over 2 sqrt(p) at p = 2^62, certifying
    // an out-of-bound count. |p + 1 - count| <= 2 sqrt(p)
    // iff (p + 1 - count)^2 <= 4p in u128.
    let diff = (p as i128 + 1 - count as i128).unsigned_abs();
    diff * diff <= 4 * p as u128
}

// =====================================================================
// Lattices: LLL reduction, Babai, exact enumeration
// =====================================================================

fn validate_lattice(basis: &[Vec<i64>]) -> Option<(usize, usize)> {
    if basis.is_empty() || basis.len() > MAX_LATTICE_DIM {
        return None;
    }
    let cols = basis[0].len();
    if cols == 0 || cols > MAX_LATTICE_DIM || basis.len() > cols {
        return None;
    }
    for row in basis {
        if row.len() != cols {
            return None;
        }
        if row
            .iter()
            .any(|v| v.unsigned_abs() > MAX_LATTICE_ENTRY as u64)
        {
            return None;
        }
        if row.iter().all(|v| *v == 0) {
            return None;
        }
    }
    Some((basis.len(), cols))
}

/// Gram–Schmidt data for basis rows: `mu[i][j]` coefficients
/// and squared norms `b_norms_sq[i] = ||b*_i||^2`. `None`
/// if the rows are (numerically) linearly dependent.
pub fn gram_schmidt(basis: &[Vec<f64>]) -> Option<(Vec<Vec<f64>>, Vec<f64>)> {
    if basis.is_empty() || basis.len() > MAX_LATTICE_DIM {
        return None;
    }
    let cols = basis[0].len();
    if cols == 0 || cols > MAX_LATTICE_DIM || basis.len() > cols {
        return None;
    }
    if basis.iter().any(|r| r.len() != cols || !all_finite(r)) {
        return None;
    }
    let n = basis.len();
    // Prescale each row by its largest entry: the raw dot
    // products under/overflowed at extreme row scales, and
    // the dependence test's absolute floor refused tiny
    // orthogonal rows outright. mu and the squared norms
    // are rescaled back below (mu_ij scales by s_i / s_j,
    // norms by s_i^2).
    let mut scales = Vec::with_capacity(n);
    let mut scaled: Vec<Vec<f64>> = Vec::with_capacity(n);
    for row in basis {
        let s = row.iter().fold(0.0f64, |m, x| m.max(x.abs()));
        if s == 0.0 {
            return None;
        }
        scales.push(s);
        scaled.push(row.iter().map(|x| x / s).collect());
    }
    let mut ortho: Vec<Vec<f64>> = Vec::with_capacity(n);
    let mut mu = vec![vec![0.0; n]; n];
    let mut norms_sq_scaled = Vec::with_capacity(n);
    for i in 0..n {
        let mut v = scaled[i].clone();
        for j in 0..i {
            let denom = norms_sq_scaled[j];
            if denom <= 0.0 || !fin(denom) {
                return None;
            }
            let m = dot(&scaled[i], &ortho[j]) / denom;
            if !fin(m) {
                return None;
            }
            mu[i][j] = m * (scales[i] / scales[j]);
            if !fin(mu[i][j]) {
                return None;
            }
            for k in 0..cols {
                v[k] -= m * ortho[j][k];
            }
        }
        let ns = dot(&v, &v);
        // Relative dependence test: the orthogonal component
        // must not be a rounding artefact of the row itself.
        let row_sq = dot(&scaled[i], &scaled[i]);
        if !fin(ns) || ns <= 1e-24 * row_sq {
            return None;
        }
        norms_sq_scaled.push(ns);
        ortho.push(v);
    }
    let mut norms_sq = Vec::with_capacity(n);
    for i in 0..n {
        let ns = (norms_sq_scaled[i] * scales[i]) * scales[i];
        if !fin(ns) || ns <= 0.0 {
            return None;
        }
        norms_sq.push(ns);
    }
    Some((mu, norms_sq))
}

fn basis_f64(basis: &[Vec<i128>]) -> Vec<Vec<f64>> {
    basis
        .iter()
        .map(|r| r.iter().map(|v| *v as f64).collect())
        .collect()
}

/// LLL-reduce an integer lattice basis (rows). `delta` in
/// `(0.25, 1)` is the Lovász parameter (0.99 gives a
/// strongly reduced basis; 0.75 is the classical choice).
/// Basis updates are exact `i128` row operations; the
/// Gram–Schmidt decisions use `f64`, and a basis that
/// becomes numerically dependent, or whose entries overflow
/// `i64` on output, is refused.
pub fn lll_reduce(basis: &[Vec<i64>], delta: f64) -> Option<Vec<Vec<i64>>> {
    let (n, _cols) = validate_lattice(basis)?;
    if !fin(delta) || delta <= 0.25 || delta >= 1.0 {
        return None;
    }
    let mut b: Vec<Vec<i128>> = basis
        .iter()
        .map(|r| r.iter().map(|v| *v as i128).collect())
        .collect();
    if n == 1 {
        return Some(basis.to_vec());
    }
    let mut k = 1usize;
    let mut iterations = 0usize;
    while k < n {
        iterations += 1;
        if iterations > 100_000 {
            return None;
        }
        let (mu, norms_sq) = gram_schmidt(&basis_f64(&b))?;
        // Size-reduce b_k against b_{k-1} .. b_0.
        let mut changed = false;
        for j in (0..k).rev() {
            let (mu, _) = if changed {
                gram_schmidt(&basis_f64(&b))?
            } else {
                (mu.clone(), norms_sq.clone())
            };
            let q = mu[k][j].round();
            if q != 0.0 {
                if !fin(q) || q.abs() > 9.0e18 {
                    return None;
                }
                let q = q as i128;
                for c in 0..b[k].len() {
                    b[k][c] = b[k][c].checked_sub(q.checked_mul(b[j][c])?)?;
                }
                changed = true;
            }
        }
        let (mu, norms_sq) = gram_schmidt(&basis_f64(&b))?;
        // Lovász condition.
        if norms_sq[k] >= (delta - mu[k][k - 1] * mu[k][k - 1]) * norms_sq[k - 1] {
            k += 1;
        } else {
            b.swap(k, k - 1);
            k = k.saturating_sub(1).max(1);
        }
    }
    let mut out: Vec<Vec<i64>> = Vec::with_capacity(n);
    for row in &b {
        let mut r = Vec::with_capacity(row.len());
        for v in row {
            r.push(i64::try_from(*v).ok()?);
        }
        out.push(r);
    }
    Some(out)
}

/// Is the basis LLL-reduced for `delta` (size-reduced
/// `|mu_ij| <= 1/2 + tol` and the Lovász condition)?
pub fn is_lll_reduced(basis: &[Vec<i64>], delta: f64, tol: f64) -> Option<bool> {
    validate_lattice(basis)?;
    if !fin(delta) || delta <= 0.25 || delta >= 1.0 || !fin(tol) || tol < 0.0 {
        return None;
    }
    let bf: Vec<Vec<f64>> = basis
        .iter()
        .map(|r| r.iter().map(|v| *v as f64).collect())
        .collect();
    let (mu, norms_sq) = gram_schmidt(&bf)?;
    for i in 0..basis.len() {
        for j in 0..i {
            if mu[i][j].abs() > 0.5 + tol {
                return Some(false);
            }
        }
        if i > 0 && norms_sq[i] < (delta - mu[i][i - 1] * mu[i][i - 1]) * norms_sq[i - 1] - tol {
            return Some(false);
        }
    }
    Some(true)
}

/// Lattice determinant (covolume): product of Gram–Schmidt
/// norms. For a full-rank square basis this is `|det B|`.
pub fn lattice_determinant(basis: &[Vec<i64>]) -> Option<f64> {
    validate_lattice(basis)?;
    let bf: Vec<Vec<f64>> = basis
        .iter()
        .map(|r| r.iter().map(|v| *v as f64).collect())
        .collect();
    let (_, norms_sq) = gram_schmidt(&bf)?;
    let det: f64 = norms_sq.iter().map(|v| v.sqrt()).product();
    fin(det).then_some(det)
}

/// Orthogonality defect: product of row norms over the
/// determinant; 1 iff the basis is orthogonal.
pub fn orthogonality_defect(basis: &[Vec<i64>]) -> Option<f64> {
    validate_lattice(basis)?;
    let det = lattice_determinant(basis)?;
    if det <= 0.0 {
        return None;
    }
    let prod: f64 = basis
        .iter()
        .map(|r| {
            r.iter()
                .map(|v| (*v as f64) * (*v as f64))
                .sum::<f64>()
                .sqrt()
        })
        .product();
    let defect = prod / det;
    fin(defect).then_some(defect)
}

/// Babai nearest-plane: approximate closest lattice vector
/// to `target`, returned as `(coefficients, vector)`. Works
/// best on an LLL-reduced basis; exact only in special
/// cases (see [`closest_vector_exact`]).
pub fn babai_nearest_plane(basis: &[Vec<i64>], target: &[f64]) -> Option<(Vec<i128>, Vec<f64>)> {
    let (n, cols) = validate_lattice(basis)?;
    if target.len() != cols || !all_finite(target) {
        return None;
    }
    let bf: Vec<Vec<f64>> = basis
        .iter()
        .map(|r| r.iter().map(|v| *v as f64).collect())
        .collect();
    // Orthogonalised rows.
    let (mu, norms_sq) = gram_schmidt(&bf)?;
    let mut ortho: Vec<Vec<f64>> = Vec::with_capacity(n);
    for i in 0..n {
        let mut v = bf[i].clone();
        for j in 0..i {
            for c in 0..cols {
                v[c] -= mu[i][j] * ortho[j][c];
            }
        }
        ortho.push(v);
    }
    let mut coeffs = vec![0i128; n];
    let mut residual = target.to_vec();
    for i in (0..n).rev() {
        let c = (dot(&residual, &ortho[i]) / norms_sq[i]).round();
        if !fin(c) || c.abs() > 9.0e18 {
            return None;
        }
        coeffs[i] = c as i128;
        for col in 0..cols {
            residual[col] -= c * bf[i][col];
        }
    }
    let vector: Vec<f64> = (0..cols).map(|col| target[col] - residual[col]).collect();
    all_finite(&vector).then_some((coeffs, vector))
}

/// Exact closest lattice vector by Fincke–Pohst enumeration
/// over the Gram–Schmidt tree, for dimension at most
/// [`MAX_ENUM_DIM`]. The basis is LLL-reduced internally
/// first (the returned coefficients are for the *reduced*
/// basis, which is also returned). `node_budget` bounds the
/// search; exceeding it is refused rather than returning an
/// approximate answer labelled exact.
pub fn closest_vector_exact(
    basis: &[Vec<i64>],
    target: &[f64],
    node_budget: usize,
) -> Option<(Vec<Vec<i64>>, Vec<i128>, Vec<f64>, f64)> {
    let (n, cols) = validate_lattice(basis)?;
    if n > MAX_ENUM_DIM || target.len() != cols || !all_finite(target) {
        return None;
    }
    if node_budget == 0 || node_budget > MAX_ENUM_NODES {
        return None;
    }
    let reduced = lll_reduce(basis, 0.99)?;
    let (_, babai_vec) = babai_nearest_plane(&reduced, target)?;
    let best0: f64 = target
        .iter()
        .zip(&babai_vec)
        .map(|(t, v)| (t - v) * (t - v))
        .sum();
    let bf: Vec<Vec<f64>> = reduced
        .iter()
        .map(|r| r.iter().map(|v| *v as f64).collect())
        .collect();
    let (mu, norms_sq) = gram_schmidt(&bf)?;
    // Target coordinates in the Gram–Schmidt basis:
    // target = sum_i tau_i b*_i + perp; only tau matters.
    let mut ortho: Vec<Vec<f64>> = Vec::with_capacity(n);
    for i in 0..n {
        let mut v = bf[i].clone();
        for j in 0..i {
            for c in 0..cols {
                v[c] -= mu[i][j] * ortho[j][c];
            }
        }
        ortho.push(v);
    }
    let tau: Vec<f64> = (0..n)
        .map(|i| dot(target, &ortho[i]) / norms_sq[i])
        .collect();
    if !all_finite(&tau) {
        return None;
    }
    // Enumerate coefficients from last to first. Partial
    // squared distance accumulates (x_i + sum_{j>i} mu[j][i]
    // x_j - tau_i)^2 * ||b*_i||^2.
    struct Search<'a> {
        mu: &'a [Vec<f64>],
        norms_sq: &'a [f64],
        tau: &'a [f64],
        n: usize,
        budget: usize,
        nodes: usize,
        best: f64,
        best_x: Vec<i128>,
        x: Vec<i128>,
    }
    impl Search<'_> {
        fn run(&mut self, i: isize, partial: f64) -> Option<()> {
            if partial >= self.best {
                return Some(());
            }
            if i < 0 {
                self.best = partial;
                self.best_x = self.x.clone();
                return Some(());
            }
            let i = i as usize;
            self.nodes += 1;
            if self.nodes > self.budget {
                return None;
            }
            // Centre: x_i should be near tau_i - sum_{j>i} mu[j][i] x_j.
            let mut centre = self.tau[i];
            for j in (i + 1)..self.n {
                centre -= self.mu[j][i] * self.x[j] as f64;
            }
            let remaining = self.best - partial;
            let radius = (remaining / self.norms_sq[i]).sqrt();
            if !fin(radius) || !fin(centre) {
                return None;
            }
            let lo = (centre - radius).ceil();
            let hi = (centre + radius).floor();
            if lo.abs() > 9.0e18 || hi.abs() > 9.0e18 || hi - lo > 4.0e6 {
                return None;
            }
            // Visit candidates nearest-centre first so the
            // bound tightens early.
            let mut candidates: Vec<i128> = (lo as i128..=hi as i128).collect();
            candidates.sort_by(|a, b| {
                (*a as f64 - centre)
                    .abs()
                    .partial_cmp(&(*b as f64 - centre).abs())
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            for cand in candidates {
                self.x[i] = cand;
                let d = cand as f64 - centre;
                self.run(i as isize - 1, partial + d * d * self.norms_sq[i])?;
            }
            self.x[i] = 0;
            Some(())
        }
    }
    // Perpendicular component of the target adds a constant.
    let perp_sq = {
        let mut resid = target.to_vec();
        for i in 0..n {
            for c in 0..cols {
                resid[c] -= tau[i] * ortho[i][c];
            }
        }
        dot(&resid, &resid)
    };
    let mut search = Search {
        mu: &mu,
        norms_sq: &norms_sq,
        tau: &tau,
        n,
        budget: node_budget,
        nodes: 0,
        best: best0 - perp_sq,
        best_x: vec![0; n],
        x: vec![0; n],
    };
    if search.best < 0.0 {
        search.best = 0.0;
    }
    // Seed best_x from Babai coefficients so a tie still
    // returns a valid vector.
    let (babai_coeffs, _) = babai_nearest_plane(&reduced, target)?;
    search.best_x = babai_coeffs;
    search.run(n as isize - 1, 0.0)?;
    let coeffs = search.best_x.clone();
    let vector: Vec<f64> = (0..cols)
        .map(|c| {
            (0..n)
                .map(|i| coeffs[i] as f64 * reduced[i][c] as f64)
                .sum()
        })
        .collect();
    let dist = target
        .iter()
        .zip(&vector)
        .map(|(t, v)| (t - v) * (t - v))
        .sum::<f64>()
        .sqrt();
    if !all_finite(&vector) || !fin(dist) {
        return None;
    }
    Some((reduced, coeffs, vector, dist))
}

/// Shortest nonzero lattice vector by Gram–Schmidt tree
/// enumeration (exact for dimension at most
/// [`MAX_ENUM_DIM`]): coefficients are enumerated from the
/// last coordinate down, pruning branches whose partial
/// squared length already reaches the incumbent (the
/// shortest LLL-reduced row). Exceeding `node_budget` is
/// refused rather than returning an approximate answer
/// labelled exact. Returns `(vector, norm)`.
pub fn shortest_vector_exact(basis: &[Vec<i64>], node_budget: usize) -> Option<(Vec<i64>, f64)> {
    let (n, cols) = validate_lattice(basis)?;
    if n > MAX_ENUM_DIM || node_budget == 0 || node_budget > MAX_ENUM_NODES {
        return None;
    }
    let reduced = lll_reduce(basis, 0.99)?;
    let bf: Vec<Vec<f64>> = reduced
        .iter()
        .map(|r| r.iter().map(|v| *v as f64).collect())
        .collect();
    let (mu, norms_sq) = gram_schmidt(&bf)?;
    let mut best_sq = f64::INFINITY;
    let mut best_x = vec![0i128; n];
    for (i, row) in bf.iter().enumerate() {
        let ns = dot(row, row);
        if ns < best_sq {
            best_sq = ns;
            best_x = vec![0; n];
            best_x[i] = 1;
        }
    }
    struct Search<'a> {
        mu: &'a [Vec<f64>],
        norms_sq: &'a [f64],
        n: usize,
        budget: usize,
        nodes: usize,
        best_sq: f64,
        best_x: Vec<i128>,
        x: Vec<i128>,
    }
    impl Search<'_> {
        fn run(&mut self, i: isize, partial: f64) -> Option<()> {
            if partial >= self.best_sq {
                return Some(());
            }
            if i < 0 {
                if partial > 0.0 {
                    self.best_sq = partial;
                    self.best_x = self.x.clone();
                }
                return Some(());
            }
            let i = i as usize;
            self.nodes += 1;
            if self.nodes > self.budget {
                return None;
            }
            // x_i near -sum_{j>i} mu[j][i] x_j.
            let mut centre = 0.0;
            for j in (i + 1)..self.n {
                centre -= self.mu[j][i] * self.x[j] as f64;
            }
            let radius = ((self.best_sq - partial) / self.norms_sq[i]).sqrt();
            if !fin(radius) || !fin(centre) {
                return None;
            }
            let lo = (centre - radius).ceil();
            let hi = (centre + radius).floor();
            if lo.abs() > 9.0e18 || hi.abs() > 9.0e18 || hi - lo > 4.0e6 {
                return None;
            }
            let mut candidates: Vec<i128> = (lo as i128..=hi as i128).collect();
            candidates.sort_by(|a, b| {
                (*a as f64 - centre)
                    .abs()
                    .partial_cmp(&(*b as f64 - centre).abs())
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            for cand in candidates {
                self.x[i] = cand;
                let d = cand as f64 - centre;
                self.run(i as isize - 1, partial + d * d * self.norms_sq[i])?;
            }
            self.x[i] = 0;
            Some(())
        }
    }
    let mut search = Search {
        mu: &mu,
        norms_sq: &norms_sq,
        n,
        budget: node_budget,
        nodes: 0,
        best_sq,
        best_x,
        x: vec![0; n],
    };
    search.run(n as isize - 1, 0.0)?;
    let mut vec = vec![0i128; cols];
    for (i, c) in search.best_x.iter().enumerate() {
        for col in 0..cols {
            vec[col] += c * reduced[i][col] as i128;
        }
    }
    let out: Vec<i64> = vec
        .iter()
        .map(|v| i64::try_from(*v))
        .collect::<Result<_, _>>()
        .ok()?;
    let norm = out
        .iter()
        .map(|v| (*v as f64) * (*v as f64))
        .sum::<f64>()
        .sqrt();
    (norm > 0.0 && fin(norm)).then_some((out, norm))
}

// =====================================================================
// Transforms: Walsh–Hadamard, NTT, Haar wavelet, DCT-II
// =====================================================================

fn is_pow2(n: usize) -> bool {
    n > 0 && n & (n - 1) == 0
}

/// Fast Walsh–Hadamard transform (natural/Hadamard order).
/// Length must be a power of two. With `normalize`, divides
/// by `sqrt(n)`, making the transform its own inverse
/// (orthonormal); without, the inverse is `fwht(..)/n`.
pub fn fwht(input: &[f64], normalize: bool) -> Option<Vec<f64>> {
    let n = input.len();
    if !is_pow2(n) || n > MAX_TRANSFORM_LEN || !all_finite(input) {
        return None;
    }
    // Prescale by an exact power of two: butterfly sums
    // overflowed before the normalisation could bring the
    // result back into range ([1e308, 1e308] normalised is
    // [sqrt(2)*1e308, 0], not an overflow).
    let max_abs = input.iter().fold(0.0f64, |m, x| m.max(x.abs()));
    let exp = if max_abs > 0.0 {
        max_abs.log2().ceil() as i32
    } else {
        0
    };
    let mut a: Vec<f64> = input.iter().map(|x| scale_pow2_15(*x, -exp)).collect();
    let mut len = 1usize;
    while len < n {
        for i in (0..n).step_by(2 * len) {
            for j in i..i + len {
                let (u, v) = (a[j], a[j + len]);
                a[j] = u + v;
                a[j + len] = u - v;
            }
        }
        len *= 2;
    }
    if normalize {
        let s = (n as f64).sqrt();
        for v in &mut a {
            *v /= s;
        }
    }
    for v in &mut a {
        *v = scale_pow2_15(*v, exp);
    }
    all_finite(&a).then_some(a)
}

/// The `n x n` Hadamard matrix (`+-1` entries, Sylvester
/// construction), `n` a power of two at most 1024.
pub fn hadamard_matrix(n: usize) -> Option<Vec<Vec<i64>>> {
    if !is_pow2(n) || n > 1024 {
        return None;
    }
    let mut h = vec![vec![1i64]];
    let mut size = 1usize;
    while size < n {
        let mut next = vec![vec![0i64; 2 * size]; 2 * size];
        for i in 0..size {
            for j in 0..size {
                next[i][j] = h[i][j];
                next[i][j + size] = h[i][j];
                next[i + size][j] = h[i][j];
                next[i + size][j + size] = -h[i][j];
            }
        }
        h = next;
        size *= 2;
    }
    Some(h)
}

/// Number-theoretic transform modulo [`NTT_MODULUS`]
/// (`119 * 2^23 + 1`, primitive root 3). Input values are
/// reduced mod the prime; length must be a power of two at
/// most [`MAX_NTT_LEN`]. `invert` applies the inverse
/// transform (including the `1/n` scaling), so
/// `ntt(ntt(a, false), true) == a` for reduced `a`.
pub fn ntt(input: &[u64], invert: bool) -> Option<Vec<u64>> {
    let n = input.len();
    if !is_pow2(n) || n > MAX_NTT_LEN {
        return None;
    }
    let p = NTT_MODULUS;
    let mut a: Vec<u64> = input.iter().map(|v| v % p).collect();
    // Bit-reversal permutation.
    let bits = n.trailing_zeros();
    for i in 0..n {
        // bits = 0 for n = 1: shifting a u32 by 32 panicked.
        let j = if bits == 0 {
            0
        } else {
            (i as u32).reverse_bits() >> (32 - bits)
        };
        let j = j as usize;
        if i < j {
            a.swap(i, j);
        }
    }
    let mut len = 2usize;
    while len <= n {
        let mut wlen = powmod(3, (p - 1) / len as u64, p);
        if invert {
            wlen = powmod(wlen, p - 2, p);
        }
        for i in (0..n).step_by(len) {
            let mut w = 1u64;
            for j in 0..len / 2 {
                let u = a[i + j];
                let v = mulmod(a[i + j + len / 2], w, p);
                a[i + j] = addmod(u, v, p);
                a[i + j + len / 2] = submod(u, v, p);
                w = mulmod(w, wlen, p);
            }
        }
        len *= 2;
    }
    if invert {
        let n_inv = powmod(n as u64, p - 2, p);
        for v in &mut a {
            *v = mulmod(*v, n_inv, p);
        }
    }
    Some(a)
}

/// Exact integer convolution via the NTT. Refused unless
/// the result provably fits the modulus without wraparound:
/// `min(len_a, len_b) * max|a| * max|b| < NTT_MODULUS / 2`,
/// so negative coefficients decode unambiguously.
pub fn ntt_convolution(a: &[i64], b: &[i64]) -> Option<Vec<i128>> {
    if a.is_empty() || b.is_empty() {
        return None;
    }
    let need = a.len().checked_add(b.len())?.checked_sub(1)?;
    let mut n = 1usize;
    while n < need {
        n = n.checked_mul(2)?;
        if n > MAX_NTT_LEN {
            return None;
        }
    }
    let max_a = a.iter().map(|v| v.unsigned_abs()).max()? as u128;
    let max_b = b.iter().map(|v| v.unsigned_abs()).max()? as u128;
    let bound = (a.len().min(b.len()) as u128)
        .checked_mul(max_a)?
        .checked_mul(max_b)?;
    if bound >= (NTT_MODULUS / 2) as u128 {
        return None;
    }
    let p = NTT_MODULUS;
    let red = |v: i64| -> u64 {
        let mag = v.unsigned_abs() % p;
        if v < 0 && mag != 0 {
            p - mag
        } else {
            mag
        }
    };
    let mut fa = vec![0u64; n];
    let mut fb = vec![0u64; n];
    for (i, v) in a.iter().enumerate() {
        fa[i] = red(*v);
    }
    for (i, v) in b.iter().enumerate() {
        fb[i] = red(*v);
    }
    let fa = ntt(&fa, false)?;
    let fb = ntt(&fb, false)?;
    let fc: Vec<u64> = fa.iter().zip(&fb).map(|(x, y)| mulmod(*x, *y, p)).collect();
    let fc = ntt(&fc, true)?;
    let mut out = Vec::with_capacity(need);
    for v in fc.into_iter().take(need) {
        if v > p / 2 {
            out.push(v as i128 - p as i128);
        } else {
            out.push(v as i128);
        }
    }
    Some(out)
}

/// Orthonormal Haar wavelet transform, `levels` of
/// decomposition. Output layout: `[approx | detail_L |
/// ... | detail_1]` in the standard pyramid arrangement
/// produced by successive pairwise averaging/differencing.
/// Length must be divisible by `2^levels`.
pub fn haar_dwt(input: &[f64], levels: usize) -> Option<Vec<f64>> {
    let n = input.len();
    if n == 0 || n > MAX_TRANSFORM_LEN || !all_finite(input) {
        return None;
    }
    if levels == 0 || levels > 30 {
        return None;
    }
    let block = 1usize.checked_shl(levels as u32)?;
    if n % block != 0 {
        return None;
    }
    let mut a = input.to_vec();
    let mut width = n;
    let inv_sqrt2 = std::f64::consts::FRAC_1_SQRT_2;
    for _ in 0..levels {
        let half = width / 2;
        let prev = a.clone();
        for i in 0..half {
            let (x, y) = (prev[2 * i], prev[2 * i + 1]);
            // Scale before adding: x + y overflowed for
            // coefficients whose true value is in range.
            a[i] = x * inv_sqrt2 + y * inv_sqrt2;
            a[half + i] = x * inv_sqrt2 - y * inv_sqrt2;
        }
        width = half;
    }
    all_finite(&a).then_some(a)
}

/// Inverse of [`haar_dwt`] for the same `levels`.
pub fn haar_idwt(coeffs: &[f64], levels: usize) -> Option<Vec<f64>> {
    let n = coeffs.len();
    if n == 0 || n > MAX_TRANSFORM_LEN || !all_finite(coeffs) {
        return None;
    }
    if levels == 0 || levels > 30 {
        return None;
    }
    let block = 1usize.checked_shl(levels as u32)?;
    if n % block != 0 {
        return None;
    }
    let mut a = coeffs.to_vec();
    let mut width = n / block;
    let inv_sqrt2 = std::f64::consts::FRAC_1_SQRT_2;
    for _ in 0..levels {
        let prev = a.clone();
        for i in 0..width {
            let (approx, detail) = (prev[i], prev[width + i]);
            a[2 * i] = approx * inv_sqrt2 + detail * inv_sqrt2;
            a[2 * i + 1] = approx * inv_sqrt2 - detail * inv_sqrt2;
        }
        width *= 2;
    }
    all_finite(&a).then_some(a)
}

/// Haar-wavelet denoising: decompose, threshold the detail
/// coefficients (hard: zero below `threshold`; soft: shrink
/// toward zero by `threshold`), reconstruct. The coarsest
/// approximation coefficients are never thresholded.
pub fn haar_denoise(input: &[f64], levels: usize, threshold: f64, soft: bool) -> Option<Vec<f64>> {
    if !fin(threshold) || threshold < 0.0 {
        return None;
    }
    let mut coeffs = haar_dwt(input, levels)?;
    let approx_len = input.len() >> levels;
    for c in coeffs.iter_mut().skip(approx_len) {
        *c = if soft {
            c.signum() * (c.abs() - threshold).max(0.0)
        } else if c.abs() < threshold {
            0.0
        } else {
            *c
        };
    }
    haar_idwt(&coeffs, levels)
}

/// Orthonormal DCT-II. `O(n^2)`, so length is capped at
/// 1024. The inverse is [`idct_ii`] (DCT-III).
pub fn dct_ii(input: &[f64]) -> Option<Vec<f64>> {
    let n = input.len();
    if n == 0 || n > 1024 || !all_finite(input) {
        return None;
    }
    let nf = n as f64;
    // Prescale by the largest entry: the raw cosine sum
    // overflowed for inputs whose transform is in range.
    let max_abs = input.iter().fold(0.0f64, |m, x| m.max(x.abs()));
    if max_abs == 0.0 {
        return Some(vec![0.0; n]);
    }
    let mut out = Vec::with_capacity(n);
    for k in 0..n {
        let scale = if k == 0 {
            (1.0 / nf).sqrt()
        } else {
            (2.0 / nf).sqrt()
        };
        // Neumaier compensation: sequential summation
        // absorbed a 1e-308 term against +-1 terms that
        // later cancelled.
        let (mut sum, mut comp) = (0.0f64, 0.0f64);
        for (i, x) in input.iter().enumerate() {
            let term =
                (x / max_abs) * (std::f64::consts::PI / nf * (i as f64 + 0.5) * k as f64).cos();
            let next = sum + term;
            if sum.abs() >= term.abs() {
                comp += (sum - next) + term;
            } else {
                comp += (term - next) + sum;
            }
            sum = next;
        }
        let sum = sum + comp;
        out.push((scale * sum) * max_abs);
    }
    all_finite(&out).then_some(out)
}

/// Inverse orthonormal DCT-II (DCT-III).
pub fn idct_ii(coeffs: &[f64]) -> Option<Vec<f64>> {
    let n = coeffs.len();
    if n == 0 || n > 1024 || !all_finite(coeffs) {
        return None;
    }
    let nf = n as f64;
    let max_abs = coeffs.iter().fold(0.0f64, |m, x| m.max(x.abs()));
    if max_abs == 0.0 {
        return Some(vec![0.0; n]);
    }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let mut sum = (coeffs[0] / max_abs) / nf.sqrt();
        for (k, c) in coeffs.iter().enumerate().skip(1) {
            sum += (c / max_abs)
                * (2.0 / nf).sqrt()
                * (std::f64::consts::PI / nf * (i as f64 + 0.5) * k as f64).cos();
        }
        out.push(sum * max_abs);
    }
    all_finite(&out).then_some(out)
}

// =====================================================================
// MCMC: Metropolis, HMC, Gibbs, diagnostics
// =====================================================================

/// A finished MCMC run: retained samples (after burn-in),
/// the post-burn-in acceptance rate, and the log-density at
/// each retained sample.
#[derive(Clone, Debug, PartialEq)]
pub struct McmcResult {
    pub samples: Vec<Vec<f64>>,
    pub acceptance_rate: f64,
    pub logp: Vec<f64>,
}

fn validate_mcmc(x0: &[f64], n_samples: usize, burn_in: usize) -> Option<()> {
    if x0.is_empty() || x0.len() > MAX_MCMC_DIM || !all_finite(x0) {
        return None;
    }
    if n_samples == 0 || n_samples > MAX_MCMC_SAMPLES {
        return None;
    }
    if burn_in > MAX_MCMC_SAMPLES {
        return None;
    }
    // Total work bound: dimension * iterations.
    let total = n_samples.checked_add(burn_in)?;
    if total.checked_mul(x0.len())? > 8_000_000 {
        return None;
    }
    Some(())
}

/// Random-walk Metropolis for a log-density `logp` (up to a
/// normalising constant), Gaussian proposals with per-
/// dimension scale `step_sd`, with proposal-scale adaptation
/// during burn-in only (targeting ~0.44 acceptance in 1-D,
/// ~0.234 in higher dimensions; the scale is frozen after
/// burn-in so retained samples come from a fixed kernel).
/// Deterministic given `seed`. A `logp` returning NaN at a
/// proposal rejects it; NaN/inf at `x0` is refused.
pub fn metropolis<F: FnMut(&[f64]) -> f64>(
    mut logp: F,
    x0: &[f64],
    step_sd: &[f64],
    n_samples: usize,
    burn_in: usize,
    seed: u64,
) -> Option<McmcResult> {
    validate_mcmc(x0, n_samples, burn_in)?;
    if step_sd.len() != x0.len() || step_sd.iter().any(|s| !fin(*s) || *s <= 0.0) {
        return None;
    }
    let dim = x0.len();
    let mut current = x0.to_vec();
    let mut current_logp = logp(&current);
    if !fin(current_logp) {
        return None;
    }
    let mut rng = Rng::new(seed);
    let mut scale = 1.0f64;
    let target = if dim == 1 { 0.44 } else { 0.234 };
    let mut samples = Vec::with_capacity(n_samples);
    let mut logps = Vec::with_capacity(n_samples);
    let mut accepted = 0usize;
    let total = burn_in + n_samples;
    for iter in 0..total {
        let proposal: Vec<f64> = current
            .iter()
            .zip(step_sd)
            .map(|(x, sd)| x + scale * sd * rng.normal())
            .collect();
        let proposal_logp = if all_finite(&proposal) {
            logp(&proposal)
        } else {
            f64::NAN
        };
        let log_alpha = proposal_logp - current_logp;
        let accept = fin(proposal_logp) && (log_alpha >= 0.0 || rng.uniform().ln() < log_alpha);
        if accept {
            current = proposal;
            current_logp = proposal_logp;
            if iter >= burn_in {
                accepted += 1;
            }
        }
        if iter < burn_in {
            // Robbins–Monro style adaptation, decaying gain.
            let gain = 1.0 / (iter as f64 + 10.0).sqrt();
            let indicator = if accept { 1.0 } else { 0.0 };
            scale *= (gain * (indicator - target)).exp();
            scale = scale.clamp(1e-12, 1e12);
        } else {
            samples.push(current.clone());
            logps.push(current_logp);
        }
    }
    Some(McmcResult {
        samples,
        acceptance_rate: accepted as f64 / n_samples as f64,
        logp: logps,
    })
}

/// Hamiltonian Monte Carlo with identity mass matrix.
/// `logp_grad(x)` returns `(log density, gradient)`.
/// `step_size` and `leapfrog_steps` are the integrator
/// parameters (no adaptation — tune them; the acceptance
/// rate in the result says whether they suit the target).
/// Deterministic given `seed`.
pub fn hmc<F: FnMut(&[f64]) -> (f64, Vec<f64>)>(
    mut logp_grad: F,
    x0: &[f64],
    step_size: f64,
    leapfrog_steps: usize,
    n_samples: usize,
    burn_in: usize,
    seed: u64,
) -> Option<McmcResult> {
    validate_mcmc(x0, n_samples, burn_in)?;
    if !fin(step_size) || step_size <= 0.0 || leapfrog_steps == 0 || leapfrog_steps > 1024 {
        return None;
    }
    let total = n_samples + burn_in;
    if total.checked_mul(leapfrog_steps)? > 4_000_000 {
        return None;
    }
    let dim = x0.len();
    let mut current = x0.to_vec();
    let (mut current_logp, mut current_grad) = logp_grad(&current);
    if !fin(current_logp) || current_grad.len() != dim || !all_finite(&current_grad) {
        return None;
    }
    let mut rng = Rng::new(seed);
    let mut samples = Vec::with_capacity(n_samples);
    let mut logps = Vec::with_capacity(n_samples);
    let mut accepted = 0usize;
    for iter in 0..total {
        let momentum: Vec<f64> = (0..dim).map(|_| rng.normal()).collect();
        let current_h = -current_logp + 0.5 * dot(&momentum, &momentum);
        let mut q = current.clone();
        let mut p = momentum;
        let mut grad = current_grad.clone();
        let mut ok = true;
        for step in 0..leapfrog_steps {
            for i in 0..dim {
                p[i] += 0.5 * step_size * grad[i];
            }
            for i in 0..dim {
                q[i] += step_size * p[i];
            }
            if !all_finite(&q) || !all_finite(&p) {
                ok = false;
                break;
            }
            let (lp, g) = logp_grad(&q);
            if !fin(lp) || g.len() != dim || !all_finite(&g) {
                ok = false;
                break;
            }
            grad = g;
            if step + 1 == leapfrog_steps {
                // Final half-step uses the new gradient; the
                // logp at q is needed for the Hamiltonian.
                for i in 0..dim {
                    p[i] += 0.5 * step_size * grad[i];
                }
                let proposal_h = -lp + 0.5 * dot(&p, &p);
                let log_alpha = current_h - proposal_h;
                if fin(log_alpha) && (log_alpha >= 0.0 || rng.uniform().ln() < log_alpha) {
                    current = q.clone();
                    current_logp = lp;
                    current_grad = grad.clone();
                    if iter >= burn_in {
                        accepted += 1;
                    }
                }
            }
        }
        let _ = ok;
        if iter >= burn_in {
            samples.push(current.clone());
            logps.push(current_logp);
        }
    }
    Some(McmcResult {
        samples,
        acceptance_rate: accepted as f64 / n_samples as f64,
        logp: logps,
    })
}

/// Gibbs sampler for a bivariate normal with means `mean`,
/// standard deviations `sd` and correlation `rho`, using
/// the exact full conditionals. Deterministic given `seed`.
pub fn gibbs_bivariate_normal(
    mean: [f64; 2],
    sd: [f64; 2],
    rho: f64,
    start: [f64; 2],
    n_samples: usize,
    burn_in: usize,
    seed: u64,
) -> Option<McmcResult> {
    validate_mcmc(&start, n_samples, burn_in)?;
    if !all_finite(&mean) || sd.iter().any(|s| !fin(*s) || *s <= 0.0) {
        return None;
    }
    if !fin(rho) || rho.abs() >= 1.0 {
        return None;
    }
    let cond_sd = [
        (1.0 - rho * rho).sqrt() * sd[0],
        (1.0 - rho * rho).sqrt() * sd[1],
    ];
    let mut rng = Rng::new(seed);
    let mut current = start;
    let mut samples = Vec::with_capacity(n_samples);
    let mut logps = Vec::with_capacity(n_samples);
    let logp_of = |x: [f64; 2]| -> f64 {
        let zx = (x[0] - mean[0]) / sd[0];
        let zy = (x[1] - mean[1]) / sd[1];
        // Scale before squaring: at |z| ~ 1e154 the raw
        // squares overflowed to inf - inf + inf = NaN,
        // although the quadratic form itself is finite.
        let m = zx.abs().max(zy.abs());
        if m == 0.0 {
            return 0.0;
        }
        let (a, b) = (zx / m, zy / m);
        let q = a * a - 2.0 * rho * a * b + b * b;
        -0.5 * q / (1.0 - rho * rho) * m * m
    };
    for iter in 0..(burn_in + n_samples) {
        // x | y, then y | x.
        // Group sd ratio with the deviation in scaled
        // arithmetic: rho * sd0 / sd1 overflowed to inf and
        // inf * 0 read NaN for a conditional mean of 0.
        let cond_mean = |mean_i: f64, sd_i: f64, sd_j: f64, cur_j: f64, mean_j: f64| {
            crate::numeric::ScaledFloat::from_f64(mean_i)
                .add(
                    crate::numeric::ScaledFloat::from_f64(rho)
                        .mul(crate::numeric::ScaledFloat::from_f64(sd_i))
                        .div(crate::numeric::ScaledFloat::from_f64(sd_j))
                        .mul(
                            crate::numeric::ScaledFloat::from_f64(cur_j)
                                .sub(crate::numeric::ScaledFloat::from_f64(mean_j)),
                        ),
                )
                .to_f64()
        };
        let Some(mx) = cond_mean(mean[0], sd[0], sd[1], current[1], mean[1]) else {
            return None;
        };
        current[0] = mx + cond_sd[0] * rng.normal();
        let Some(my) = cond_mean(mean[1], sd[1], sd[0], current[0], mean[0]) else {
            return None;
        };
        current[1] = my + cond_sd[1] * rng.normal();
        if !all_finite(&current) {
            return None;
        }
        if iter >= burn_in {
            let logp = logp_of(current);
            if !fin(logp) {
                return None;
            }
            samples.push(current.to_vec());
            logps.push(logp);
        }
    }
    Some(McmcResult {
        samples,
        acceptance_rate: 1.0,
        logp: logps,
    })
}

/// Per-dimension sample means of a chain.
pub fn chain_means(samples: &[Vec<f64>]) -> Option<Vec<f64>> {
    if samples.is_empty() || samples.len() > MAX_MCMC_SAMPLES {
        return None;
    }
    let dim = samples[0].len();
    if dim == 0 || dim > MAX_MCMC_DIM {
        return None;
    }
    if samples.iter().any(|s| s.len() != dim || !all_finite(s)) {
        return None;
    }
    let n = samples.len() as f64;
    // Neumaier-compensated accumulation: plain in-order
    // summation lost the 1.0 entirely in [1, 1e308, -1e308]
    // (mean read 0 instead of 1/3).
    let mut means = vec![0.0; dim];
    let mut comp = vec![0.0; dim];
    for s in samples {
        for i in 0..dim {
            let term = s[i] / n;
            let sum = means[i] + term;
            if means[i].abs() >= term.abs() {
                comp[i] += (means[i] - sum) + term;
            } else {
                comp[i] += (term - sum) + means[i];
            }
            means[i] = sum;
        }
    }
    for i in 0..dim {
        means[i] += comp[i];
    }
    all_finite(&means).then_some(means)
}

/// Per-dimension sample standard deviations (Bessel).
pub fn chain_sds(samples: &[Vec<f64>]) -> Option<Vec<f64>> {
    if samples.len() < 2 {
        return None;
    }
    let means = chain_means(samples)?;
    let dim = means.len();
    // Scale deviations per dimension: squared deviations
    // over/underflowed at extreme sample scales although
    // the SD itself is representable.
    let mut sds = Vec::with_capacity(dim);
    for i in 0..dim {
        let scale = samples
            .iter()
            .map(|s| (s[i] / 2.0 - means[i] / 2.0).abs())
            .fold(0.0f64, f64::max);
        if scale == 0.0 {
            sds.push(0.0);
            continue;
        }
        let var_scaled: f64 = samples
            .iter()
            .map(|s| {
                let d = (s[i] / 2.0 - means[i] / 2.0) / scale;
                d * d
            })
            .sum::<f64>()
            / (samples.len() - 1) as f64;
        // Deviations were halved before scaling; undo it.
        sds.push(2.0 * scale * var_scaled.sqrt());
    }
    all_finite(&sds).then_some(sds)
}

fn series_mean_sd(series: &[f64]) -> Option<(f64, f64)> {
    if series.len() < 2 || series.len() > MAX_MCMC_SAMPLES || !all_finite(series) {
        return None;
    }
    // Work in units of the largest entry: the raw sum and
    // squared deviations over/underflowed at extreme
    // scales although mean and SD are representable.
    let scale = series.iter().fold(0.0f64, |m, x| m.max(x.abs()));
    if scale == 0.0 {
        return Some((0.0, 0.0));
    }
    // Exact constant detection: the scaled mean of a
    // constant series is off by rounding, which otherwise
    // manufactures a tiny nonzero SD (and a garbage ESS)
    // for a stuck chain.
    if series.iter().all(|x| *x == series[0]) {
        return Some((series[0], 0.0));
    }
    let n = series.len() as f64;
    let mean_scaled = series.iter().map(|x| (x / scale) / n).sum::<f64>();
    let var_scaled = series
        .iter()
        .map(|x| {
            let d = x / scale - mean_scaled;
            d * d
        })
        .sum::<f64>()
        / (n - 1.0);
    let mean = mean_scaled * scale;
    let sd = var_scaled.sqrt() * scale;
    if !fin(mean) || !fin(sd) {
        return None;
    }
    Some((mean, sd))
}

/// Centred series in units of its largest deviation, for
/// scale-invariant autocorrelation work. `None` for a
/// constant series (autocorrelation is undefined there,
/// not perfect).
fn centred_scaled(series: &[f64]) -> Option<Vec<f64>> {
    let (mean, sd) = series_mean_sd(series)?;
    if sd == 0.0 {
        return None;
    }
    let scale = series
        .iter()
        .map(|x| (x / 2.0 - mean / 2.0).abs())
        .fold(0.0f64, f64::max);
    if scale == 0.0 || !fin(scale) {
        return None;
    }
    Some(
        series
            .iter()
            .map(|x| (x / 2.0 - mean / 2.0) / scale)
            .collect(),
    )
}

/// Lag-`lag` autocorrelation of a scalar series.
pub fn chain_autocorrelation(series: &[f64], lag: usize) -> Option<f64> {
    if series.len() < 2 || series.len() > MAX_MCMC_SAMPLES || !all_finite(series) {
        return None;
    }
    if lag == 0 {
        // Still refuse a constant series: lag-0
        // autocorrelation of a stuck chain is not 1, it is
        // undefined.
        centred_scaled(series)?;
        return Some(1.0);
    }
    if lag >= series.len() {
        return None;
    }
    let c = centred_scaled(series)?;
    Some(autocorr_from_centred(&c, lag))
}

/// Lag-`lag` autocorrelation from a centred series,
/// matching the historical normalisation
/// `cov_lag / var * (n - 1) / n`.
fn autocorr_from_centred(c: &[f64], lag: usize) -> f64 {
    let n = c.len();
    let acov0: f64 = c.iter().map(|x| x * x).sum();
    if acov0 <= 0.0 {
        return 0.0;
    }
    let acov: f64 = (0..n - lag).map(|i| c[i] * c[i + lag]).sum();
    let rho = (acov / acov0) * ((n - 1) as f64).powi(2) / (n as f64 * (n - lag) as f64);
    if fin(rho) {
        rho.clamp(-1.0, 1.0)
    } else {
        0.0
    }
}

/// All lag autocovariances `sum_i c[i] c[i+lag]` for
/// `lag <= max_lag` by FFT (zero-padded to twice the
/// length): ESS needs up to 2000 lags, and the direct
/// per-lag rescan of a 200k chain was ~1e9 visits.
fn autocovariances_fft(c: &[f64], max_lag: usize) -> Vec<f64> {
    let n = c.len();
    let mut size = 1usize;
    while size < 2 * n {
        size *= 2;
    }
    let mut re = vec![0.0f64; size];
    let mut im = vec![0.0f64; size];
    re[..n].copy_from_slice(c);
    fft_in_place(&mut re, &mut im, false);
    for i in 0..size {
        let power = re[i] * re[i] + im[i] * im[i];
        re[i] = power;
        im[i] = 0.0;
    }
    fft_in_place(&mut re, &mut im, true);
    re.into_iter().take(max_lag + 1).collect()
}

fn fft_in_place(re: &mut [f64], im: &mut [f64], inverse: bool) {
    let n = re.len();
    if n <= 1 {
        return;
    }
    let bits = n.trailing_zeros();
    for i in 0..n {
        let j = (i as u32).reverse_bits() >> (32 - bits);
        let j = j as usize;
        if i < j {
            re.swap(i, j);
            im.swap(i, j);
        }
    }
    let mut len = 2usize;
    while len <= n {
        let ang = std::f64::consts::TAU / len as f64 * if inverse { 1.0 } else { -1.0 };
        let (wr, wi) = (ang.cos(), ang.sin());
        for i in (0..n).step_by(len) {
            let (mut cwr, mut cwi) = (1.0f64, 0.0f64);
            for j in 0..len / 2 {
                let (ur, ui) = (re[i + j], im[i + j]);
                let (vr, vi) = (re[i + j + len / 2], im[i + j + len / 2]);
                let tr = vr * cwr - vi * cwi;
                let ti = vr * cwi + vi * cwr;
                re[i + j] = ur + tr;
                im[i + j] = ui + ti;
                re[i + j + len / 2] = ur - tr;
                im[i + j + len / 2] = ui - ti;
                let next_wr = cwr * wr - cwi * wi;
                cwi = cwr * wi + cwi * wr;
                cwr = next_wr;
            }
        }
        len *= 2;
    }
    if inverse {
        for i in 0..n {
            re[i] /= n as f64;
            im[i] /= n as f64;
        }
    }
}

/// Effective sample size of a scalar chain, by Geyer's
/// initial-positive-sequence estimator on the
/// autocorrelations. Capped at the chain length (an ESS
/// above `n` from antithetic chains is reported as `n`).
pub fn effective_sample_size(series: &[f64]) -> Option<f64> {
    if series.len() < 2 || series.len() > MAX_MCMC_SAMPLES || !all_finite(series) {
        return None;
    }
    // A constant (stuck) chain has no defined ESS; it was
    // reported as ESS = n with MCSE 0, maximal confidence
    // in a degenerate sample.
    let c = centred_scaled(series)?;
    let n = series.len();
    let max_lag = (n - 1).min(2_000);
    // Autocorrelations for every lag up front: direct for
    // short chains, FFT autocovariance for long ones (the
    // per-lag rescan was quadratic in the lag cap).
    let rho: Vec<f64> = if n <= 4_096 {
        (0..=max_lag)
            .map(|lag| autocorr_from_centred(&c, lag))
            .collect()
    } else {
        let acov = autocovariances_fft(&c, max_lag);
        let acov0 = acov[0];
        if !(acov0 > 0.0) || !fin(acov0) {
            return None;
        }
        (0..=max_lag)
            .map(|lag| {
                let r =
                    (acov[lag] / acov0) * ((n - 1) as f64).powi(2) / (n as f64 * (n - lag) as f64);
                if fin(r) {
                    r.clamp(-1.0, 1.0)
                } else {
                    0.0
                }
            })
            .collect()
    };
    let mut tau = 1.0f64; // 1 + 2 * sum rho_k, via paired sums
    let mut lag = 1usize;
    while lag + 1 <= max_lag {
        let pair = rho[lag] + rho[lag + 1];
        if pair <= 0.0 {
            break;
        }
        tau += 2.0 * pair;
        lag += 2;
    }
    if lag <= max_lag && lag % 2 == 1 {
        // Odd trailing lag not yet counted.
        if rho[lag] > 0.0 {
            tau += 2.0 * rho[lag];
        }
    }
    if !fin(tau) || tau <= 0.0 {
        return None;
    }
    Some((n as f64 / tau).min(n as f64))
}

/// Monte Carlo standard error of the chain mean:
/// `sd / sqrt(ESS)`.
pub fn mcse(series: &[f64]) -> Option<f64> {
    let (_, sd) = series_mean_sd(series)?;
    let ess = effective_sample_size(series)?;
    if ess <= 0.0 {
        return None;
    }
    let v = sd / ess.sqrt();
    fin(v).then_some(v)
}

/// Split-R-hat for two or more scalar chains: each chain is
/// split in half, then the classic potential scale
/// reduction `sqrt(var_plus / W)` is computed. Values near
/// 1 indicate the chains agree; above ~1.01 is a warning.
pub fn split_rhat(chains: &[&[f64]]) -> Option<f64> {
    if chains.len() < 2 || chains.len() > 64 {
        return None;
    }
    let mut halves: Vec<&[f64]> = Vec::new();
    for chain in chains {
        if chain.len() < 4 || chain.len() > MAX_MCMC_SAMPLES || !all_finite(chain) {
            return None;
        }
        let half = chain.len() / 2;
        halves.push(&chain[..half]);
        halves.push(&chain[chain.len() - half..]);
    }
    let m = halves.len() as f64;
    let n = halves[0].len() as f64;
    if halves.iter().any(|h| h.len() as f64 != n) {
        return None;
    }
    // R-hat is scale-invariant, but the squared SDs and
    // mean deviations below over/underflowed at extreme
    // chain scales. Work in units of the largest entry.
    let scale = halves
        .iter()
        .flat_map(|h| h.iter())
        .fold(0.0f64, |acc, x| acc.max(x.abs()));
    if scale == 0.0 {
        return None;
    }
    let halves: Vec<Vec<f64>> = halves
        .iter()
        .map(|h| h.iter().map(|x| x / scale).collect())
        .collect();
    let mut means = Vec::with_capacity(halves.len());
    let mut within = 0.0f64;
    for h in &halves {
        let (mean, sd) = series_mean_sd(h)?;
        means.push(mean);
        within += sd * sd;
    }
    within /= m;
    if within <= 0.0 {
        return None;
    }
    let grand = means.iter().sum::<f64>() / m;
    let between = n * means.iter().map(|x| (x - grand) * (x - grand)).sum::<f64>() / (m - 1.0);
    let var_plus = (n - 1.0) / n * within + between / n;
    let rhat = (var_plus / within).sqrt();
    fin(rhat).then_some(rhat)
}

/// Self-normalised importance-sampling estimate of
/// `E[f]` from values `f_i` and log-weights, returning
/// `(estimate, weight ESS)`. Computed with the log-sum-exp
/// shift so extreme weights do not overflow.
pub fn importance_estimate(values: &[f64], log_weights: &[f64]) -> Option<(f64, f64)> {
    if values.is_empty()
        || values.len() != log_weights.len()
        || values.len() > MAX_MCMC_SAMPLES
        || !all_finite(values)
    {
        return None;
    }
    if log_weights
        .iter()
        .any(|w| w.is_nan() || *w == f64::INFINITY)
    {
        return None;
    }
    let max_w = log_weights
        .iter()
        .cloned()
        .fold(f64::NEG_INFINITY, f64::max);
    if !fin(max_w) {
        return None;
    }
    // Scale values by their largest magnitude: the raw
    // weighted sum overflowed for values at 1e308 although
    // the estimate itself is representable.
    let value_scale = values.iter().fold(0.0f64, |m, x| m.max(x.abs()));
    if value_scale == 0.0 {
        let mut sum_w = 0.0;
        let mut sum_w2 = 0.0;
        for lw in log_weights {
            let w = (lw - max_w).exp();
            sum_w += w;
            sum_w2 += w * w;
        }
        if sum_w <= 0.0 || !fin(sum_w) {
            return None;
        }
        let ess = sum_w * sum_w / sum_w2;
        return fin(ess).then_some((0.0, ess));
    }
    let mut sum_w = 0.0;
    let mut sum_w2 = 0.0;
    let mut sum_wf = 0.0;
    for (f, lw) in values.iter().zip(log_weights) {
        let w = (lw - max_w).exp();
        sum_w += w;
        sum_w2 += w * w;
        sum_wf += w * (f / value_scale);
    }
    if sum_w <= 0.0 || !fin(sum_w) || !fin(sum_wf) {
        return None;
    }
    let estimate = (sum_wf / sum_w) * value_scale;
    let ess = sum_w * sum_w / sum_w2;
    (fin(estimate) && fin(ess)).then_some((estimate, ess))
}

// =====================================================================
// Proximal convex optimisation
// =====================================================================

/// Soft-thresholding operator `sign(x) max(|x| - t, 0)`,
/// the proximal operator of `t * ||.||_1`.
pub fn soft_threshold(x: &[f64], t: f64) -> Option<Vec<f64>> {
    if x.is_empty() || x.len() > MAX_CONVEX_DIM * 4 || !all_finite(x) {
        return None;
    }
    if !fin(t) || t < 0.0 {
        return None;
    }
    Some(
        x.iter()
            .map(|v| v.signum() * (v.abs() - t).max(0.0))
            .collect(),
    )
}

/// Exact Euclidean projection onto the probability simplex
/// `{x >= 0, sum x = radius}` (sorting algorithm,
/// `O(n log n)`).
pub fn project_simplex(v: &[f64], radius: f64) -> Option<Vec<f64>> {
    if v.is_empty() || v.len() > MAX_CONVEX_DIM * 4 || !all_finite(v) {
        return None;
    }
    if !fin(radius) || radius < 0.0 {
        return None;
    }
    if radius == 0.0 {
        return Some(vec![0.0; v.len()]);
    }
    // Shift by the max and scale to O(1) first (projection
    // is invariant under a common shift, and homogeneous in
    // (v, radius)): the raw cumsum overflowed for
    // v = [1e308, 1e308] and the input came back unchanged.
    // No MIN_POSITIVE floor: it made subnormal radii and
    // inputs scale to zero and the projection summed to 0
    // instead of the requested radius.
    let scale = v.iter().fold(radius, |m, x| m.max(x.abs()));
    let shift = v.iter().fold(f64::NEG_INFINITY, |m, x| m.max(*x)) / scale;
    let w: Vec<f64> = v.iter().map(|x| x / scale - shift).collect();
    let radius = radius / scale;
    let mut sorted = w.clone();
    sorted.sort_by(|a, b| b.partial_cmp(a).unwrap_or(std::cmp::Ordering::Equal));
    let mut cumsum = 0.0;
    let mut theta = 0.0;
    for (i, u) in sorted.iter().enumerate() {
        cumsum += u;
        let t = (cumsum - radius) / (i + 1) as f64;
        if u - t > 0.0 {
            theta = t;
        }
    }
    let out: Vec<f64> = w.iter().map(|x| (x - theta).max(0.0) * scale).collect();
    all_finite(&out).then_some(out)
}

/// Projection onto an axis-aligned box `[lo, hi]^n`.
pub fn project_box(v: &[f64], lo: f64, hi: f64) -> Option<Vec<f64>> {
    if v.is_empty() || v.len() > MAX_CONVEX_DIM * 4 || !all_finite(v) {
        return None;
    }
    if !fin(lo) || !fin(hi) || lo > hi {
        return None;
    }
    Some(v.iter().map(|x| x.clamp(lo, hi)).collect())
}

/// Projection onto the Euclidean ball of the given radius.
pub fn project_l2_ball(v: &[f64], radius: f64) -> Option<Vec<f64>> {
    if v.is_empty() || v.len() > MAX_CONVEX_DIM * 4 || !all_finite(v) {
        return None;
    }
    if !fin(radius) || radius < 0.0 {
        return None;
    }
    // Compare and scale in units of the largest entry:
    // the raw norm over/underflowed at extreme scales.
    let m = v.iter().fold(0.0f64, |acc, x| acc.max(x.abs()));
    if m == 0.0 {
        return Some(vec![0.0; v.len()]);
    }
    let scaled_norm = norm2(&v.iter().map(|x| x / m).collect::<Vec<f64>>());
    if radius / m >= scaled_norm {
        return Some(v.to_vec());
    }
    let s = radius / scaled_norm;
    let out: Vec<f64> = v.iter().map(|x| (x / m) * s).collect();
    all_finite(&out).then_some(out)
}

/// Projection onto the L1 ball `{x : ||x||_1 <= radius}`,
/// via the simplex projection of `|v|`.
pub fn project_l1_ball(v: &[f64], radius: f64) -> Option<Vec<f64>> {
    if v.is_empty() || v.len() > MAX_CONVEX_DIM * 4 || !all_finite(v) {
        return None;
    }
    if !fin(radius) || radius < 0.0 {
        return None;
    }
    let m = v.iter().fold(0.0f64, |acc, x| acc.max(x.abs()));
    if m == 0.0 {
        return Some(vec![0.0; v.len()]);
    }
    let l1_scaled: f64 = v.iter().map(|x| (x / m).abs()).sum();
    if radius / m >= l1_scaled {
        return Some(v.to_vec());
    }
    let abs: Vec<f64> = v.iter().map(|x| x.abs()).collect();
    let projected = project_simplex(&abs, radius)?;
    Some(
        v.iter()
            .zip(&projected)
            .map(|(x, p)| x.signum() * p)
            .collect(),
    )
}

/// Log-sum-exp `ln sum exp(x_i)`, computed stably. The
/// smooth maximum: `max <= lse <= max + ln n`.
pub fn log_sum_exp(v: &[f64]) -> Option<f64> {
    if v.is_empty() || v.len() > MAX_CONVEX_DIM * 4 || !all_finite(v) {
        return None;
    }
    let max = v.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
    let sum: f64 = v.iter().map(|x| (x - max).exp()).sum();
    let out = max + sum.ln();
    fin(out).then_some(out)
}

/// Gradient of log-sum-exp: the softmax weights.
pub fn softmax(v: &[f64]) -> Option<Vec<f64>> {
    if v.is_empty() || v.len() > MAX_CONVEX_DIM * 4 || !all_finite(v) {
        return None;
    }
    let max = v.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
    let exps: Vec<f64> = v.iter().map(|x| (x - max).exp()).collect();
    let sum: f64 = exps.iter().sum();
    if sum <= 0.0 || !fin(sum) {
        return None;
    }
    Some(exps.iter().map(|e| e / sum).collect())
}

/// Result of a proximal/ADMM solve.
#[derive(Clone, Debug, PartialEq)]
pub struct ConvexSolution {
    pub x: Vec<f64>,
    /// Objective value actually reached.
    pub objective: f64,
    pub iterations: usize,
}

fn validate_design(a: &[Vec<f64>], y: &[f64]) -> Option<(usize, usize)> {
    if a.is_empty() || a.len() > MAX_CONVEX_DIM || y.len() != a.len() {
        return None;
    }
    let cols = a[0].len();
    if cols == 0 || cols > MAX_CONVEX_DIM {
        return None;
    }
    if a.iter().any(|r| r.len() != cols || !all_finite(r)) || !all_finite(y) {
        return None;
    }
    Some((a.len(), cols))
}

fn mat_vec(a: &[Vec<f64>], x: &[f64]) -> Vec<f64> {
    a.iter().map(|row| dot(row, x)).collect()
}

fn mat_t_vec(a: &[Vec<f64>], v: &[f64], cols: usize) -> Vec<f64> {
    let mut out = vec![0.0; cols];
    for (row, vi) in a.iter().zip(v) {
        for j in 0..cols {
            out[j] += row[j] * vi;
        }
    }
    out
}

/// Lipschitz constant of the least-squares gradient
/// `A^T(Ax - y)`: the largest eigenvalue of `A^T A`.
/// Computed on a prescaled copy of `A` (the raw products
/// over/underflowed at extreme entry scales), exactly via
/// the symmetric eigensolver for modest column counts and
/// by multi-start power iteration beyond that. A single
/// all-ones start reported L = 0 for A = [1, -1] (the
/// start lies in the nullspace), and the proximal solvers
/// then certified their zero iterate as the optimum.
pub fn least_squares_lipschitz(a: &[Vec<f64>]) -> Option<f64> {
    if a.is_empty() || a.len() > MAX_CONVEX_DIM {
        return None;
    }
    let cols = a[0].len();
    if cols == 0 || cols > MAX_CONVEX_DIM {
        return None;
    }
    if a.iter().any(|r| r.len() != cols || !all_finite(r)) {
        return None;
    }
    let scale = a
        .iter()
        .flat_map(|r| r.iter())
        .fold(0.0f64, |m, x| m.max(x.abs()));
    if scale == 0.0 {
        return Some(0.0);
    }
    let scaled: Vec<Vec<f64>> = a
        .iter()
        .map(|r| r.iter().map(|x| x / scale).collect())
        .collect();
    let lambda_scaled = if cols <= 32 {
        // Gram matrix of the scaled design, exact eigen.
        let mut gram = vec![vec![0.0; cols]; cols];
        for row in &scaled {
            for i in 0..cols {
                for j in 0..cols {
                    gram[i][j] += row[i] * row[j];
                }
            }
        }
        let rows: Vec<&[f64]> = gram.iter().map(|r| r.as_slice()).collect();
        let eig = Matrix::from_rows(&rows)?.symmetric_eigen()?;
        eig.values.into_iter().fold(0.0f64, f64::max)
    } else {
        // Deterministic multi-start power iteration: ones,
        // alternating signs, and two seeded pseudo-random
        // starts, so no single nullspace can hide the top
        // eigenvalue.
        let mut starts: Vec<Vec<f64>> = vec![
            vec![1.0; cols],
            (0..cols)
                .map(|i| if i % 2 == 0 { 1.0 } else { -1.0 })
                .collect(),
        ];
        let mut rng = crate::leap8::SplitMix64::new(0xC0FF_EE15_600D);
        for _ in 0..2 {
            starts.push(
                (0..cols)
                    .map(|_| (rng.next_u64() >> 11) as f64 / 9_007_199_254_740_992.0 - 0.5)
                    .collect(),
            );
        }
        let mut best = 0.0f64;
        for start in starts {
            let start_norm = norm2(&start);
            if start_norm == 0.0 {
                continue;
            }
            let mut v: Vec<f64> = start.iter().map(|x| x / start_norm).collect();
            let mut lambda = 0.0f64;
            for _ in 0..1_000 {
                let av = mat_vec(&scaled, &v);
                let w = mat_t_vec(&scaled, &av, cols);
                let new_lambda = dot(&v, &w);
                let n = norm2(&w);
                if !fin(new_lambda) || !fin(n) {
                    return None;
                }
                if n == 0.0 {
                    lambda = 0.0;
                    break;
                }
                v = w.iter().map(|x| x / n).collect();
                if (new_lambda - lambda).abs() <= 1e-12 * new_lambda.abs().max(1.0) {
                    lambda = new_lambda;
                    break;
                }
                lambda = new_lambda;
            }
            best = best.max(lambda);
        }
        best
    };
    if !fin(lambda_scaled) || lambda_scaled < 0.0 {
        return None;
    }
    // L = lambda_scaled * scale^2, ordered so a subnormal
    // result survives (scale^2 alone underflows first).
    let l = (lambda_scaled * scale) * scale;
    fin(l).then_some(l)
}

/// Largest |entry| of a design matrix (0 iff A = 0).
fn design_scale(a: &[Vec<f64>]) -> f64 {
    a.iter()
        .flat_map(|r| r.iter())
        .fold(0.0f64, |m, x| m.max(x.abs()))
}

fn lasso_objective(a: &[Vec<f64>], y: &[f64], x: &[f64], lambda: f64) -> f64 {
    let resid: Vec<f64> = mat_vec(a, x).iter().zip(y).map(|(p, t)| p - t).collect();
    0.5 * dot(&resid, &resid) + lambda * x.iter().map(|v| v.abs()).sum::<f64>()
}

/// Lasso by ISTA (proximal gradient) or FISTA (accelerated,
/// `accelerated = true`): minimise
/// `0.5 ||Ax - y||^2 + lambda ||x||_1` with step `1/L`.
/// Runs the full iteration budget (capped work) and reports
/// the objective reached.
pub fn lasso_ista_fista(
    a: &[Vec<f64>],
    y: &[f64],
    lambda: f64,
    iterations: usize,
    accelerated: bool,
) -> Option<ConvexSolution> {
    let (rows, cols) = validate_design(a, y)?;
    if !fin(lambda) || lambda < 0.0 {
        return None;
    }
    if iterations == 0 || iterations > MAX_CONVEX_ITERATIONS {
        return None;
    }
    if iterations.checked_mul(rows)?.checked_mul(cols)? > 200_000_000 {
        return None;
    }
    let scale = design_scale(a);
    if scale == 0.0 {
        // A = 0: optimum is x = 0 for lambda > 0, anything
        // for lambda = 0; report 0. The objective must
        // still be finite to report a solution.
        let objective = lasso_objective(a, y, &vec![0.0; cols], lambda);
        return fin(objective).then_some(ConvexSolution {
            x: vec![0.0; cols],
            objective,
            iterations: 0,
        });
    }
    // L under/overflowed (A entries ~1e-200 / 1e200) is not
    // A = 0: the zero iterate was certified optimal for
    // min |1e-200 x - 1e-200|^2, whose optimum is x = 1.
    // Rescale the problem by the entry scale (objective
    // scales by scale^2, lambda by 1/scale^2) and solve
    // that; report the objective in original units.
    let lipschitz = least_squares_lipschitz(a);
    if !matches!(lipschitz, Some(l) if l > 0.0) {
        let a_scaled: Vec<Vec<f64>> = a
            .iter()
            .map(|r| r.iter().map(|v| v / scale).collect())
            .collect();
        let y_scaled: Vec<f64> = y.iter().map(|v| v / scale).collect();
        if !all_finite(&y_scaled) {
            return None;
        }
        let lambda_scaled = (lambda / scale) / scale;
        if !fin(lambda_scaled) {
            // Penalty dominates at any representable x.
            let objective = lasso_objective(a, y, &vec![0.0; cols], lambda);
            return fin(objective).then_some(ConvexSolution {
                x: vec![0.0; cols],
                objective,
                iterations: 0,
            });
        }
        let sol = lasso_ista_fista(&a_scaled, &y_scaled, lambda_scaled, iterations, accelerated)?;
        let objective = lasso_objective(a, y, &sol.x, lambda);
        return fin(objective).then_some(ConvexSolution {
            x: sol.x,
            objective,
            iterations: sol.iterations,
        });
    }
    let lipschitz = lipschitz.unwrap();
    let step = 1.0 / lipschitz;
    let mut x = vec![0.0; cols];
    let mut z = x.clone();
    let mut t = 1.0f64;
    for _ in 0..iterations {
        let resid: Vec<f64> = mat_vec(a, &z)
            .iter()
            .zip(y)
            .map(|(p, target)| p - target)
            .collect();
        let grad = mat_t_vec(a, &resid, cols);
        let stepped: Vec<f64> = z.iter().zip(&grad).map(|(zi, gi)| zi - step * gi).collect();
        if !all_finite(&stepped) {
            return None;
        }
        let x_new = soft_threshold(&stepped, step * lambda)?;
        if accelerated {
            let t_new = 0.5 * (1.0 + (1.0 + 4.0 * t * t).sqrt());
            let momentum = (t - 1.0) / t_new;
            z = x_new
                .iter()
                .zip(&x)
                .map(|(xn, xo)| xn + momentum * (xn - xo))
                .collect();
            t = t_new;
        } else {
            z = x_new.clone();
        }
        x = x_new;
        if !all_finite(&x) || !all_finite(&z) {
            return None;
        }
    }
    let objective = lasso_objective(a, y, &x, lambda);
    fin(objective).then_some(ConvexSolution {
        x,
        objective,
        iterations,
    })
}

/// Lower-triangular Cholesky factor of a symmetric
/// positive-definite matrix, `None` if a pivot is not
/// positive (relative tolerance, as in `numeric`).
fn cholesky_factor(a: &[Vec<f64>]) -> Option<Vec<Vec<f64>>> {
    let n = a.len();
    if n == 0 || a.iter().any(|r| r.len() != n || !all_finite(r)) {
        return None;
    }
    let scale = a
        .iter()
        .flat_map(|r| r.iter())
        .fold(0.0f64, |m, x| m.max(x.abs()));
    if scale == 0.0 {
        return None;
    }
    let tol = scale * f64::EPSILON * n as f64 * 4.0;
    let mut l = vec![vec![0.0; n]; n];
    for i in 0..n {
        for j in 0..=i {
            let mut sum = a[i][j];
            for k in 0..j {
                sum -= l[i][k] * l[j][k];
            }
            if i == j {
                if !sum.is_finite() || sum <= tol {
                    return None;
                }
                l[i][i] = sum.sqrt();
            } else {
                l[i][j] = sum / l[j][j];
                if !l[i][j].is_finite() {
                    return None;
                }
            }
        }
    }
    Some(l)
}

/// Solve `L L^T x = rhs` for a lower-triangular Cholesky
/// factor `L` by forward/back substitution.
fn solve_cholesky(l: &[Vec<f64>], rhs: &[f64]) -> Option<Vec<f64>> {
    let n = rhs.len();
    if l.len() != n || l.iter().any(|r| r.len() != n) {
        return None;
    }
    let mut y = vec![0.0; n];
    for i in 0..n {
        let mut sum = rhs[i];
        for j in 0..i {
            sum -= l[i][j] * y[j];
        }
        if l[i][i] == 0.0 {
            return None;
        }
        y[i] = sum / l[i][i];
    }
    let mut x = vec![0.0; n];
    for i in (0..n).rev() {
        let mut sum = y[i];
        for j in i + 1..n {
            sum -= l[j][i] * x[j];
        }
        x[i] = sum / l[i][i];
    }
    all_finite(&x).then_some(x)
}

/// Lasso by ADMM with penalty `rho > 0`: the x-update
/// solves `(A^T A + rho I) x = A^T y + rho (z - u)` by
/// Cholesky (reusing `numeric::Matrix`), the z-update is
/// soft-thresholding. Reports primal/dual residual norms
/// alongside the solution.
pub fn lasso_admm(
    a: &[Vec<f64>],
    y: &[f64],
    lambda: f64,
    rho: f64,
    iterations: usize,
) -> Option<(ConvexSolution, f64, f64)> {
    let (rows, cols) = validate_design(a, y)?;
    if !fin(lambda) || lambda < 0.0 || !fin(rho) || rho <= 0.0 {
        return None;
    }
    if iterations == 0 || iterations > MAX_CONVEX_ITERATIONS {
        return None;
    }
    // Work budget covers the Gram construction
    // (rows*cols^2), the one Cholesky factorisation
    // (cols^3) and the per-iteration triangular solves
    // (iterations*cols^2). It previously counted only the
    // last term while refactorising every iteration.
    let work = (rows as u128) * (cols as u128).pow(2)
        + (cols as u128).pow(3)
        + (iterations as u128) * (cols as u128).pow(2);
    if work > 200_000_000 {
        return None;
    }
    // Rescale the problem by a power of two (A, y by 2^-e,
    // rho by 2^-2e; lambda/rho threshold is invariant): the
    // raw Gram entry (1e200)^2 overflowed although the
    // optimum is representable, as ISTA/box-LS already
    // handled by rescaling.
    let max_abs = a
        .iter()
        .flatten()
        .chain(y.iter())
        .fold(0.0f64, |m, v| m.max(v.abs()));
    let e_design = if max_abs > 0.0 {
        crate::numeric::ScaledFloat::from_f64(max_abs).exponent()
    } else {
        0
    };
    // Also keep rho_scaled in range when rho dominates the
    // Gram scale (tiny design, huge rho).
    let e_rho = (crate::numeric::ScaledFloat::from_f64(rho).exponent() + 1).div_euclid(2);
    let e = e_design.max(e_rho);
    let scale_down = |v: f64| {
        crate::numeric::ScaledFloat::from_f64(v)
            .shifted(-e)
            .to_f64()
            .unwrap_or(0.0)
    };
    let a_scaled: Vec<Vec<f64>> = a
        .iter()
        .map(|row| row.iter().map(|v| scale_down(*v)).collect())
        .collect();
    let y_scaled: Vec<f64> = y.iter().map(|v| scale_down(*v)).collect();
    let rho_scaled = crate::numeric::ScaledFloat::from_f64(rho)
        .shifted(-2 * e)
        .to_f64()
        .unwrap_or(0.0);
    // Gram matrix + rho I, factored once.
    let mut gram = vec![vec![0.0; cols]; cols];
    for row in &a_scaled {
        for i in 0..cols {
            for j in 0..cols {
                gram[i][j] += row[i] * row[j];
            }
        }
    }
    for i in 0..cols {
        gram[i][i] += rho_scaled;
    }
    // Factor here, not via numeric::Matrix: its dimension
    // cap (32) silently refused every ADMM problem wider
    // than 32 columns although MAX_CONVEX_DIM admits 256.
    let chol_rows = cholesky_factor(&gram)?;
    let aty = mat_t_vec(&a_scaled, &y_scaled, cols);
    let mut x = vec![0.0; cols];
    let mut z = vec![0.0; cols];
    let mut u = vec![0.0; cols];
    let mut primal = f64::INFINITY;
    let mut dual = f64::INFINITY;
    for _ in 0..iterations {
        let rhs: Vec<f64> = (0..cols)
            .map(|i| aty[i] + rho_scaled * (z[i] - u[i]))
            .collect();
        x = solve_cholesky(&chol_rows, &rhs)?;
        let z_prev = z.clone();
        let shifted: Vec<f64> = x.iter().zip(&u).map(|(xi, ui)| xi + ui).collect();
        z = soft_threshold(&shifted, lambda / rho)?;
        for i in 0..cols {
            u[i] += x[i] - z[i];
        }
        if !all_finite(&x) || !all_finite(&z) || !all_finite(&u) {
            return None;
        }
        primal = norm2(
            &x.iter()
                .zip(&z)
                .map(|(xi, zi)| xi - zi)
                .collect::<Vec<f64>>(),
        );
        dual = rho
            * norm2(
                &z.iter()
                    .zip(&z_prev)
                    .map(|(zi, zp)| zi - zp)
                    .collect::<Vec<f64>>(),
            );
    }
    // Objective in scaled arithmetic: residual squares
    // overflowed at 1e200 design scale.
    let mut objective_scaled = crate::numeric::ScaledFloat::zero();
    for (row, &target) in a.iter().zip(y.iter()) {
        let mut resid = crate::numeric::ScaledFloat::from_f64(-target);
        for (ai, zi) in row.iter().zip(z.iter()) {
            resid = resid.add(
                crate::numeric::ScaledFloat::from_f64(*ai)
                    .mul(crate::numeric::ScaledFloat::from_f64(*zi)),
            );
        }
        objective_scaled = objective_scaled.add(resid.mul(resid).mul_f64(0.5));
    }
    let objective = objective_scaled
        .add(crate::numeric::ScaledFloat::from_f64(
            lambda * z.iter().map(|v| v.abs()).sum::<f64>(),
        ))
        .to_f64()
        .unwrap_or(f64::INFINITY);
    if !fin(objective) || !fin(primal) || !fin(dual) {
        return None;
    }
    Some((
        ConvexSolution {
            x: z,
            objective,
            iterations,
        },
        primal,
        dual,
    ))
}

/// Box-constrained least squares by projected gradient with
/// step `1/L`: minimise `0.5 ||Ax - y||^2` over
/// `[lo, hi]^n`.
pub fn box_least_squares(
    a: &[Vec<f64>],
    y: &[f64],
    lo: f64,
    hi: f64,
    iterations: usize,
) -> Option<ConvexSolution> {
    let (rows, cols) = validate_design(a, y)?;
    if !fin(lo) || !fin(hi) || lo > hi {
        return None;
    }
    if iterations == 0 || iterations > MAX_CONVEX_ITERATIONS {
        return None;
    }
    if iterations.checked_mul(rows)?.checked_mul(cols)? > 200_000_000 {
        return None;
    }
    let start = 0.0f64.clamp(lo, hi);
    let mut x = vec![start; cols];
    let scale = design_scale(a);
    if scale == 0.0 {
        let objective = lasso_objective(a, y, &x, 0.0);
        return fin(objective).then_some(ConvexSolution {
            x,
            objective,
            iterations: 0,
        });
    }
    // As in lasso: L under/overflow is not A = 0; rescale.
    let lipschitz = least_squares_lipschitz(a);
    if !matches!(lipschitz, Some(l) if l > 0.0) {
        let a_scaled: Vec<Vec<f64>> = a
            .iter()
            .map(|r| r.iter().map(|v| v / scale).collect())
            .collect();
        let y_scaled: Vec<f64> = y.iter().map(|v| v / scale).collect();
        if !all_finite(&y_scaled) {
            return None;
        }
        let sol = box_least_squares(&a_scaled, &y_scaled, lo, hi, iterations)?;
        let objective = lasso_objective(a, y, &sol.x, 0.0);
        return fin(objective).then_some(ConvexSolution {
            x: sol.x,
            objective,
            iterations: sol.iterations,
        });
    }
    let lipschitz = lipschitz.unwrap();
    let step = 1.0 / lipschitz;
    for _ in 0..iterations {
        let resid: Vec<f64> = mat_vec(a, &x)
            .iter()
            .zip(y)
            .map(|(p, target)| p - target)
            .collect();
        let grad = mat_t_vec(a, &resid, cols);
        let stepped: Vec<f64> = x.iter().zip(&grad).map(|(xi, gi)| xi - step * gi).collect();
        x = project_box(&stepped, lo, hi)?;
    }
    let objective = lasso_objective(a, y, &x, 0.0);
    fin(objective).then_some(ConvexSolution {
        x,
        objective,
        iterations,
    })
}

/// Dykstra's alternating-projection algorithm for the
/// intersection of the probability simplex and a box
/// `[lo, hi]^n` (assumed nonempty: `n*lo <= 1 <= n*hi` with
/// `lo <= hi` and the box meeting the simplex). Returns the
/// projection of `v` onto the intersection, approximately
/// (iteration budget capped; the result is projected onto
/// the simplex last so it is always a valid distribution).
pub fn project_simplex_box(v: &[f64], lo: f64, hi: f64, iterations: usize) -> Option<Vec<f64>> {
    if v.is_empty() || v.len() > MAX_CONVEX_DIM || !all_finite(v) {
        return None;
    }
    if !fin(lo) || !fin(hi) || lo > hi || hi < 0.0 {
        return None;
    }
    let n = v.len() as f64;
    if n * lo.max(0.0) > 1.0 || n * hi < 1.0 {
        return None;
    }
    if iterations == 0 || iterations > MAX_CONVEX_ITERATIONS {
        return None;
    }
    let mut x = v.to_vec();
    let mut p = vec![0.0; v.len()];
    let mut q = vec![0.0; v.len()];
    for _ in 0..iterations {
        let shifted: Vec<f64> = x.iter().zip(&p).map(|(xi, pi)| xi + pi).collect();
        let y = project_simplex(&shifted, 1.0)?;
        p = shifted.iter().zip(&y).map(|(s, yi)| s - yi).collect();
        let shifted2: Vec<f64> = y.iter().zip(&q).map(|(yi, qi)| yi + qi).collect();
        let x_new = project_box(&shifted2, lo, hi)?;
        q = shifted2.iter().zip(&x_new).map(|(s, xi)| s - xi).collect();
        let change = norm2(
            &x_new
                .iter()
                .zip(&x)
                .map(|(a, b)| a - b)
                .collect::<Vec<f64>>(),
        );
        x = x_new;
        if change < 1e-14 {
            break;
        }
    }
    // Final simplex projection: always a distribution; the
    // box may be violated by at most the Dykstra residual.
    project_simplex(&x, 1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(a: f64, b: f64, tol: f64) -> bool {
        (a - b).abs() <= tol
    }

    // ---------- affine arithmetic ----------

    #[test]
    fn affine_cancellation_is_exact() {
        let x = AffineForm::variable(0, 1.0, 2.0).unwrap();
        let diff = x.sub(&x).unwrap();
        assert!(diff.is_constant());
        assert_eq!(diff.center(), 0.0);
        assert_eq!(diff.interval(), (0.0, 0.0));
        // (x + y) - y recovers x exactly.
        let y = AffineForm::variable(1, -3.0, 5.0).unwrap();
        let back = x.add(&y).unwrap().sub(&y).unwrap();
        assert_eq!(back, x);
        // Scaling by zero is exact.
        assert_eq!(x.scale(0.0).unwrap().center(), 0.0);
    }

    #[test]
    fn affine_self_division_stays_tight() {
        let x = AffineForm::variable(0, 1.0, 2.0).unwrap();
        let q = x.div(&x, 1, 2).unwrap();
        let (lo, hi) = q.interval();
        assert!(lo <= 1.0 && hi >= 1.0, "[{lo}, {hi}]");
        // Plain interval division gives [0.5, 2] (width 1.5).
        assert!(hi - lo < 0.6, "width {}", hi - lo);
    }

    #[test]
    fn affine_product_encloses_and_tracks() {
        let x = AffineForm::variable(0, 1.0, 2.0).unwrap();
        let sq = x.square(1).unwrap();
        let (lo, hi) = sq.interval();
        assert!(lo <= 1.0 && hi >= 4.0);
        // x^2 - x over [1,2] is in [0,2]; affine form must
        // enclose it and beat the interval width (which is
        // [1,4]-[1,2] = [-1,3], width 4).
        let expr = sq.sub(&x).unwrap();
        let (lo, hi) = expr.interval();
        assert!(lo <= 0.0 && hi >= 2.0, "[{lo}, {hi}]");
        assert!(hi - lo < 4.0);
        for i in 0..=20 {
            let v = 1.0 + i as f64 / 20.0;
            let exact = v * v - v;
            assert!(exact >= lo - 1e-12 && exact <= hi + 1e-12);
        }
    }

    #[test]
    fn affine_unary_enclosures_sampled() {
        let x = AffineForm::variable(0, 0.5, 2.0).unwrap();
        let cases: Vec<(AffineForm, fn(f64) -> f64)> = vec![
            (x.sqrt(1).unwrap(), f64::sqrt),
            (x.exp(1).unwrap(), f64::exp),
            (x.ln(1).unwrap(), f64::ln),
            (x.reciprocal(1).unwrap(), |v| 1.0 / v),
            (x.sin(1).unwrap(), f64::sin),
            (x.cos(1).unwrap(), f64::cos),
        ];
        for (form, f) in cases {
            let (lo, hi) = form.interval();
            for i in 0..=40 {
                let v = 0.5 + 1.5 * i as f64 / 40.0;
                let exact = f(v);
                assert!(
                    exact >= lo - 1e-12 && exact <= hi + 1e-12,
                    "exact {exact} not in [{lo}, {hi}]"
                );
            }
        }
        // abs across the kink encloses [0, 2] for x in [-2, 1].
        let y = AffineForm::variable(0, -2.0, 1.0).unwrap();
        let (lo, hi) = y.abs(1).unwrap().interval();
        assert!(lo <= 0.0 && hi >= 2.0);
        // abs on one sign is exact.
        assert_eq!(x.abs(1).unwrap(), x);
    }

    #[test]
    fn affine_pow_poly_and_condense() {
        let x = AffineForm::variable(0, 1.0, 1.5).unwrap();
        let mut next = 10;
        let cube = x.pow_int(3, &mut next).unwrap();
        let (lo, hi) = cube.interval();
        assert!(lo <= 1.0 && hi >= 3.375);
        let mut next = 20;
        let inv = x.pow_int(-2, &mut next).unwrap();
        let (lo, hi) = inv.interval();
        assert!(lo <= 1.0 / 2.25 && hi >= 1.0 - 1e-12);
        // (x-1)(x-2) = x^2 -3x +2 on [1,2] ranges in [-0.25, 0].
        let x = AffineForm::variable(0, 1.0, 2.0).unwrap();
        let mut next = 30;
        let poly = affine_eval_poly(&[2.0, -3.0, 1.0], &x, &mut next).unwrap();
        let (lo, hi) = poly.interval();
        assert!(lo <= -0.25 && hi >= 0.0, "[{lo}, {hi}]");
        // Condense preserves the interval exactly.
        let mut form = AffineForm::constant(1.0).unwrap();
        for id in 0..10u32 {
            let v = AffineForm::variable(id, -1.0, 1.0).unwrap();
            form = form.add(&v.scale(1.0 / (id + 1) as f64).unwrap()).unwrap();
        }
        let before = form.interval();
        let condensed = form.condense(3, 999).unwrap();
        assert!(condensed.terms().len() <= 3);
        let after = condensed.interval();
        assert!(approx(before.0, after.0, 1e-12));
        assert!(approx(before.1, after.1, 1e-12));
    }

    #[test]
    fn affine_hostile_inputs_refused() {
        assert!(AffineForm::variable(0, f64::NAN, 1.0).is_none());
        assert!(AffineForm::variable(0, 2.0, 1.0).is_none());
        assert!(AffineForm::variable(0, 0.0, f64::INFINITY).is_none());
        assert!(AffineForm::constant(f64::NAN).is_none());
        let x = AffineForm::variable(0, -1.0, 1.0).unwrap();
        assert!(x.reciprocal(1).is_none());
        assert!(x.ln(1).is_none());
        assert!(x.sqrt(1).is_none());
        // Fresh-symbol collision is refused.
        let y = AffineForm::variable(0, 1.0, 2.0).unwrap();
        assert!(y.mul(&y, 0).is_none());
        assert!(y.sqrt(0).is_none());
        let mut next = 5;
        assert!(y.pow_int(i32::MIN, &mut next).is_none());
        assert!(y.condense(0, 9).is_none());
        assert!(affine_eval_poly(&[], &y, &mut next).is_none());
        assert!(affine_eval_poly(&[f64::NAN], &y, &mut next).is_none());
    }

    // ---------- elliptic curves ----------

    fn curve17() -> EcCurve {
        EcCurve::new(2, 2, 17).unwrap()
    }

    #[test]
    fn ec_group_law_and_order() {
        let curve = curve17();
        let g = EcPoint::Affine { x: 5, y: 1 };
        assert!(curve.contains(g));
        assert_eq!(curve.mul(g, 0).unwrap(), EcPoint::Infinity);
        assert_eq!(curve.mul(g, 1).unwrap(), g);
        assert_eq!(curve.add(g, EcPoint::Infinity).unwrap(), g);
        assert_eq!(
            curve.add(g, curve.neg(g).unwrap()).unwrap(),
            EcPoint::Infinity
        );
        // This curve has 19 points; g generates it.
        assert_eq!(curve.count_points().unwrap(), 19);
        assert_eq!(curve.point_order(g).unwrap(), 19);
        assert_eq!(curve.mul(g, 19).unwrap(), EcPoint::Infinity);
        assert_eq!(curve.mul(g, 20).unwrap(), g);
        // Double-and-add agrees with repeated addition.
        let mut acc = EcPoint::Infinity;
        for k in 0..19 {
            assert_eq!(curve.mul(g, k).unwrap(), acc, "k={k}");
            acc = curve.add(acc, g).unwrap();
        }
        // Signed scalars, including i64::MIN (no overflow).
        assert_eq!(curve.mul_signed(g, -1).unwrap(), curve.neg(g).unwrap());
        let big = curve.mul_signed(g, i64::MIN).unwrap();
        assert!(curve.contains(big));
        assert_eq!(curve.trace().unwrap(), -1);
        assert!(hasse_bound_holds(17, 19));
    }

    #[test]
    fn ec_counting_and_enumeration_agree() {
        for (a, b, p) in [
            (1i64, 1i64, 5u64),
            (2, 3, 13),
            (0, 7, 11),
            (-1, 0, 23),
            (3, 5, 101),
        ] {
            let curve = EcCurve::new(a, b, p).unwrap();
            let count = curve.count_points().unwrap();
            let points = curve.enumerate_points().unwrap();
            assert_eq!(count as usize, points.len() + 1, "a={a} b={b} p={p}");
            assert!(hasse_bound_holds(p, count));
            for pt in &points {
                assert!(curve.contains(*pt));
            }
            // Every point order divides the group order
            // (Lagrange), for these small curves.
            for pt in &points {
                let order = curve.point_order(*pt).unwrap();
                assert_eq!(count % order, 0);
            }
        }
    }

    #[test]
    fn ec_point_from_x_tonelli_shanks() {
        // p = 13 is 1 mod 4, exercising Tonelli–Shanks.
        let curve = EcCurve::new(2, 3, 13).unwrap();
        for x in 0..13 {
            if let Some(pt) = curve.point_from_x(x) {
                assert!(curve.contains(pt));
                if let EcPoint::Affine { y, .. } = pt {
                    assert!(y <= 13 / 2);
                }
            }
        }
        assert!(curve.point_from_x(13).is_none());
        assert_eq!(legendre_symbol_fp(2, 7).unwrap(), 1);
        assert_eq!(legendre_symbol_fp(3, 7).unwrap(), -1);
        assert_eq!(legendre_symbol_fp(7, 7).unwrap(), 0);
        assert!(legendre_symbol_fp(2, 9).is_none());
    }

    #[test]
    fn ec_discrete_log_and_ecdh() {
        let curve = curve17();
        let g = EcPoint::Affine { x: 5, y: 1 };
        for k in 0..19u64 {
            let target = curve.mul(g, k).unwrap();
            assert_eq!(curve.discrete_log(g, target, 19).unwrap(), k);
        }
        // ECDH agreement.
        let alice_priv = 7u64;
        let bob_priv = 11u64;
        let alice_pub = curve.mul(g, alice_priv).unwrap();
        let bob_pub = curve.mul(g, bob_priv).unwrap();
        assert_eq!(
            curve.ecdh(alice_priv, bob_pub).unwrap(),
            curve.ecdh(bob_priv, alice_pub).unwrap()
        );
        assert!(curve.ecdh(0, bob_pub).is_none());
        assert!(curve.ecdh(3, EcPoint::Infinity).is_none());
        // Off-curve peer point refused.
        assert!(curve.ecdh(3, EcPoint::Affine { x: 0, y: 0 }).is_none());
    }

    #[test]
    fn ec_hostile_inputs_refused() {
        assert!(EcCurve::new(0, 0, 17).is_none()); // singular
        assert!(EcCurve::new(1, 1, 15).is_none()); // composite
        assert!(EcCurve::new(1, 1, 3).is_none()); // p <= 3
        assert!(EcCurve::new(1, 1, 2).is_none());
        let curve = curve17();
        let off = EcPoint::Affine { x: 0, y: 0 };
        assert!(!curve.contains(off));
        assert!(curve.add(off, off).is_none());
        assert!(curve.mul(off, 5).is_none());
        assert!(curve.discrete_log(off, off, 10).is_none());
        assert!(curve.discrete_log(off, off, 0).is_none());
        assert!(curve.discrete_log(off, off, MAX_EC_SEARCH + 1).is_none());
        // Counting cap.
        let big = EcCurve::new(1, 1, 2_000_003).unwrap();
        assert!(big.count_points().is_none());
    }

    // ---------- lattices ----------

    #[test]
    fn lll_reduces_and_preserves_determinant() {
        let basis = vec![vec![1, 1, 1], vec![-1, 0, 2], vec![3, 5, 6]];
        let det_before = lattice_determinant(&basis).unwrap();
        let reduced = lll_reduce(&basis, 0.99).unwrap();
        assert!(is_lll_reduced(&reduced, 0.99, 1e-9).unwrap());
        let det_after = lattice_determinant(&reduced).unwrap();
        assert!(approx(det_before, det_after, 1e-9));
        // Reduced basis is no worse in orthogonality defect.
        assert!(
            orthogonality_defect(&reduced).unwrap()
                <= orthogonality_defect(&basis).unwrap() + 1e-12
        );
        // A skewed 2-D basis.
        let skewed = vec![vec![100, 0], vec![99, 1]];
        let reduced = lll_reduce(&skewed, 0.75).unwrap();
        assert!(is_lll_reduced(&reduced, 0.75, 1e-9).unwrap());
        assert!(approx(lattice_determinant(&reduced).unwrap(), 100.0, 1e-9));
        // First reduced row is short: the lattice contains
        // (1,-1)-type vectors? det 100 with rows (100,0),
        // (99,1): shortest is (1,-1)? 99-100=-1... vector
        // (99,1)-(100,0)=(-1,1), norm sqrt(2).
        let first_norm = (reduced[0][0] as f64).hypot(reduced[0][1] as f64);
        assert!(first_norm <= 2.0, "first row {:?}", reduced[0]);
    }

    #[test]
    fn babai_and_exact_cvp() {
        let basis = vec![vec![2, 0], vec![0, 3]];
        let (coeffs, vector) = babai_nearest_plane(&basis, &[3.1, 2.9]).unwrap();
        assert_eq!(coeffs, vec![2, 1]);
        assert_eq!(vector, vec![4.0, 3.0]);
        // Exact CVP recovers a lattice point exactly.
        let basis = vec![vec![3, 1], vec![1, 2]];
        let target = vec![7.0, 4.0]; // 2*(3,1) + 1*(1,2)
        let (_reduced, _coeffs, vector, dist) =
            closest_vector_exact(&basis, &target, 100_000).unwrap();
        assert!(approx(dist, 0.0, 1e-9));
        assert!(approx(vector[0], 7.0, 1e-9) && approx(vector[1], 4.0, 1e-9));
        // Exact CVP distance <= Babai distance on a skewed basis.
        let basis = vec![vec![10, 1], vec![9, 2]];
        let target = vec![4.4, 3.3];
        let reduced = lll_reduce(&basis, 0.99).unwrap();
        let (_, babai_vec) = babai_nearest_plane(&reduced, &target).unwrap();
        let babai_dist = (target[0] - babai_vec[0]).hypot(target[1] - babai_vec[1]);
        let (_, _, _, exact_dist) = closest_vector_exact(&basis, &target, 100_000).unwrap();
        assert!(exact_dist <= babai_dist + 1e-9);
    }

    #[test]
    fn shortest_vector_exact_cases() {
        let (v, norm) = shortest_vector_exact(&[vec![3, 0], vec![0, 4]], 100_000).unwrap();
        assert!(approx(norm, 3.0, 1e-12));
        assert_eq!(v.iter().map(|x| x.abs()).collect::<Vec<_>>(), vec![3, 0]);
        // (2,1)-(1,2) = (1,-1) is in the lattice.
        let (_v, norm) = shortest_vector_exact(&[vec![2, 1], vec![1, 2]], 100_000).unwrap();
        assert!(approx(norm, std::f64::consts::SQRT_2, 1e-12));
        // Identity lattice: norm 1.
        let (_v, norm) =
            shortest_vector_exact(&[vec![1, 0, 0], vec![0, 1, 0], vec![0, 0, 1]], 100_000).unwrap();
        assert!(approx(norm, 1.0, 1e-12));
    }

    #[test]
    fn lattice_hostile_inputs_refused() {
        assert!(lll_reduce(&[vec![1, 2], vec![2, 4]], 0.99).is_none());
        assert!(lll_reduce(&[vec![1, 0], vec![0, 1]], 0.25).is_none());
        assert!(lll_reduce(&[vec![1, 0], vec![0, 1]], 1.0).is_none());
        assert!(lll_reduce(&[vec![1, 0], vec![0, 1]], f64::NAN).is_none());
        assert!(lll_reduce(&[vec![i64::MIN, 0], vec![0, 1]], 0.99).is_none());
        assert!(lll_reduce(&[], 0.99).is_none());
        assert!(lll_reduce(&[vec![1, 0], vec![0]], 0.99).is_none());
        assert!(babai_nearest_plane(&[vec![1, 0]], &[f64::NAN, 0.0]).is_none());
        assert!(closest_vector_exact(&[vec![1, 0]], &[0.0, 0.0], 0).is_none());
        assert!(shortest_vector_exact(&[vec![0, 0]], 100).is_none());
    }

    // ---------- transforms ----------

    #[test]
    fn fwht_known_values_and_inverse() {
        assert_eq!(
            fwht(&[1.0, 2.0, 3.0, 4.0], false).unwrap(),
            vec![10.0, -2.0, -4.0, 0.0]
        );
        let x = vec![0.5, -1.5, 2.25, 3.0, -0.75, 1.0, 0.0, 4.5];
        let h = fwht(&x, true).unwrap();
        let back = fwht(&h, true).unwrap();
        for (a, b) in x.iter().zip(&back) {
            assert!(approx(*a, *b, 1e-12));
        }
        // Parseval for the orthonormal form.
        let e_x: f64 = x.iter().map(|v| v * v).sum();
        let e_h: f64 = h.iter().map(|v| v * v).sum();
        assert!(approx(e_x, e_h, 1e-9));
        assert!(fwht(&[1.0, 2.0, 3.0], false).is_none());
        assert!(fwht(&[f64::NAN], false).is_none());
        assert!(fwht(&[], false).is_none());
    }

    #[test]
    fn hadamard_matrix_orthogonal() {
        let h = hadamard_matrix(8).unwrap();
        for i in 0..8 {
            for j in 0..8 {
                let dot: i64 = (0..8).map(|k| h[i][k] * h[j][k]).sum();
                assert_eq!(dot, if i == j { 8 } else { 0 });
            }
        }
        assert!(hadamard_matrix(3).is_none());
        assert!(hadamard_matrix(2048).is_none());
    }

    #[test]
    fn ntt_roundtrip_and_convolution() {
        let a = vec![1u64, 2, 3, 4, 5, 6, 7, 8];
        let t = ntt(&a, false).unwrap();
        assert_eq!(ntt(&t, true).unwrap(), a);
        assert!(ntt(&[1, 2, 3], false).is_none());
        assert_eq!(
            ntt_convolution(&[1, 2, 3], &[4, 5]).unwrap(),
            vec![4, 13, 22, 15]
        );
        assert_eq!(ntt_convolution(&[1, -1], &[1, -1]).unwrap(), vec![1, -2, 1]);
        // Against naive convolution on deterministic data.
        let a: Vec<i64> = (0..37).map(|i| ((i * 7) % 11) as i64 - 5).collect();
        let b: Vec<i64> = (0..29).map(|i| ((i * 5) % 7) as i64 - 3).collect();
        let fast = ntt_convolution(&a, &b).unwrap();
        let mut naive = vec![0i128; a.len() + b.len() - 1];
        for (i, x) in a.iter().enumerate() {
            for (j, y) in b.iter().enumerate() {
                naive[i + j] += *x as i128 * *y as i128;
            }
        }
        assert_eq!(fast, naive);
        // Exactness bound and hostile inputs.
        assert!(ntt_convolution(&[i64::MAX], &[i64::MAX]).is_none());
        assert!(ntt_convolution(&[], &[1]).is_none());
        assert!(ntt_convolution(&[i64::MIN], &[1]).is_none());
    }

    #[test]
    fn haar_roundtrip_parseval_denoise() {
        let x = vec![1.0, 3.0, 2.0, 6.0, -1.0, 5.0, 4.0, 0.0];
        for levels in 1..=3 {
            let c = haar_dwt(&x, levels).unwrap();
            let back = haar_idwt(&c, levels).unwrap();
            for (a, b) in x.iter().zip(&back) {
                assert!(approx(*a, *b, 1e-12));
            }
            let e_x: f64 = x.iter().map(|v| v * v).sum();
            let e_c: f64 = c.iter().map(|v| v * v).sum();
            assert!(approx(e_x, e_c, 1e-9));
        }
        assert!(haar_dwt(&x, 4).is_none());
        assert!(haar_dwt(&[1.0, 2.0, 3.0], 1).is_none());
        // Denoising a step with small alternating noise.
        let mut signal = vec![0.0; 16];
        for (i, v) in signal.iter_mut().enumerate() {
            *v = if i < 8 { 1.0 } else { 3.0 } + if i % 2 == 0 { 0.01 } else { -0.01 };
        }
        let cleaned = haar_denoise(&signal, 4, 0.1, false).unwrap();
        for (i, v) in cleaned.iter().enumerate() {
            let expected = if i < 8 { 1.0 } else { 3.0 };
            assert!(approx(*v, expected, 0.05), "i={i} v={v}");
        }
        assert!(haar_denoise(&signal, 4, -1.0, false).is_none());
    }

    #[test]
    fn dct_roundtrip_and_dc() {
        let x = vec![1.0, 2.0, 3.0, 4.0, 5.0, 6.0];
        let c = dct_ii(&x).unwrap();
        let back = idct_ii(&c).unwrap();
        for (a, b) in x.iter().zip(&back) {
            assert!(approx(*a, *b, 1e-12));
        }
        // Constant signal: only DC nonzero, = sqrt(n) * value.
        let c = dct_ii(&[2.0; 8]).unwrap();
        assert!(approx(c[0], 2.0 * 8f64.sqrt(), 1e-12));
        for v in &c[1..] {
            assert!(approx(*v, 0.0, 1e-12));
        }
        assert!(dct_ii(&[]).is_none());
        assert!(dct_ii(&vec![1.0; 1025]).is_none());
    }

    // ---------- MCMC ----------

    #[test]
    fn metropolis_recovers_normal_and_is_deterministic() {
        let logp = |x: &[f64]| -0.5 * ((x[0] - 2.0) / 0.5).powi(2);
        let run = metropolis(logp, &[0.0], &[1.0], 20_000, 2_000, 42).unwrap();
        let means = chain_means(&run.samples).unwrap();
        let sds = chain_sds(&run.samples).unwrap();
        assert!(approx(means[0], 2.0, 0.05), "mean {}", means[0]);
        assert!(approx(sds[0], 0.5, 0.05), "sd {}", sds[0]);
        assert!(run.acceptance_rate > 0.1 && run.acceptance_rate < 0.95);
        // Same seed, same chain.
        let again = metropolis(logp, &[0.0], &[1.0], 20_000, 2_000, 42).unwrap();
        assert_eq!(run.samples, again.samples);
        // Different seed, different chain.
        let other = metropolis(logp, &[0.0], &[1.0], 100, 100, 43).unwrap();
        assert_ne!(run.samples[..100], other.samples[..]);
    }

    #[test]
    fn hmc_recovers_correlated_normal() {
        // Target: mean (1,-1), unit variances, rho = 0.8.
        let rho = 0.8f64;
        let logp_grad = move |x: &[f64]| {
            let zx = x[0] - 1.0;
            let zy = x[1] + 1.0;
            let denom = 1.0 - rho * rho;
            let lp = -0.5 * (zx * zx - 2.0 * rho * zx * zy + zy * zy) / denom;
            let gx = -(zx - rho * zy) / denom;
            let gy = -(zy - rho * zx) / denom;
            (lp, vec![gx, gy])
        };
        let run = hmc(logp_grad, &[0.0, 0.0], 0.15, 12, 8_000, 1_000, 7).unwrap();
        let means = chain_means(&run.samples).unwrap();
        assert!(approx(means[0], 1.0, 0.08), "mean0 {}", means[0]);
        assert!(approx(means[1], -1.0, 0.08), "mean1 {}", means[1]);
        assert!(run.acceptance_rate > 0.5, "acc {}", run.acceptance_rate);
        let sds = chain_sds(&run.samples).unwrap();
        assert!(approx(sds[0], 1.0, 0.1) && approx(sds[1], 1.0, 0.1));
    }

    #[test]
    fn gibbs_bivariate_normal_moments() {
        let run =
            gibbs_bivariate_normal([1.0, -2.0], [2.0, 0.5], 0.8, [0.0, 0.0], 40_000, 2_000, 99)
                .unwrap();
        let means = chain_means(&run.samples).unwrap();
        let sds = chain_sds(&run.samples).unwrap();
        assert!(approx(means[0], 1.0, 0.1), "{}", means[0]);
        assert!(approx(means[1], -2.0, 0.05), "{}", means[1]);
        assert!(approx(sds[0], 2.0, 0.15), "{}", sds[0]);
        assert!(approx(sds[1], 0.5, 0.05), "{}", sds[1]);
        let cov: f64 = run
            .samples
            .iter()
            .map(|s| (s[0] - means[0]) * (s[1] - means[1]))
            .sum::<f64>()
            / run.samples.len() as f64;
        let corr = cov / (sds[0] * sds[1]);
        assert!(approx(corr, 0.8, 0.05), "corr {corr}");
        assert!(
            gibbs_bivariate_normal([0.0, 0.0], [1.0, 1.0], 1.0, [0.0, 0.0], 10, 0, 1).is_none()
        );
    }

    #[test]
    fn mcmc_diagnostics_behave() {
        // AR(1) with rho = 0.9: ESS far below n.
        let mut series = Vec::with_capacity(5_000);
        let mut state = 12345u64;
        let mut value = 0.0;
        for _ in 0..5_000 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let u = (state >> 11) as f64 / 9_007_199_254_740_992.0 - 0.5;
            value = 0.9 * value + u;
            series.push(value);
        }
        let ess = effective_sample_size(&series).unwrap();
        assert!(ess < 1_000.0, "ess {ess}");
        assert!(ess > 10.0);
        let rho1 = chain_autocorrelation(&series, 1).unwrap();
        assert!(rho1 > 0.7 && rho1 < 1.0, "rho1 {rho1}");
        assert!(mcse(&series).unwrap() > 0.0);
        // R-hat: agreeing chains near 1, shifted chains large.
        let a: Vec<f64> = (0..1_000).map(|i| ((i * 37) % 100) as f64 / 50.0).collect();
        let b: Vec<f64> = (0..1_000).map(|i| ((i * 53) % 100) as f64 / 50.0).collect();
        let rhat = split_rhat(&[&a, &b]).unwrap();
        assert!(rhat < 1.05, "rhat {rhat}");
        let shifted: Vec<f64> = a.iter().map(|v| v + 10.0).collect();
        assert!(split_rhat(&[&a, &shifted]).unwrap() > 2.0);
        // Importance sampling with uniform weights.
        let (estimate, ess) = importance_estimate(&[1.0, 2.0, 3.0, 4.0], &[0.0; 4]).unwrap();
        assert!(approx(estimate, 2.5, 1e-12));
        assert!(approx(ess, 4.0, 1e-12));
        // One dominant weight: ESS near 1.
        let (_, ess) = importance_estimate(&[1.0, 2.0, 3.0], &[0.0, -50.0, -50.0]).unwrap();
        assert!(ess < 1.01);
    }

    #[test]
    fn mcmc_hostile_inputs_refused() {
        let logp = |x: &[f64]| -0.5 * x[0] * x[0];
        assert!(metropolis(logp, &[f64::NAN], &[1.0], 10, 0, 1).is_none());
        assert!(metropolis(logp, &[0.0], &[-1.0], 10, 0, 1).is_none());
        assert!(metropolis(logp, &[0.0], &[1.0], 0, 0, 1).is_none());
        assert!(metropolis(|_| f64::NAN, &[0.0], &[1.0], 10, 0, 1).is_none());
        assert!(metropolis(logp, &[0.0], &[1.0], MAX_MCMC_SAMPLES + 1, 0, 1).is_none());
        let grad = |x: &[f64]| (-0.5 * x[0] * x[0], vec![-x[0]]);
        assert!(hmc(grad, &[0.0], -0.1, 10, 10, 0, 1).is_none());
        assert!(hmc(grad, &[0.0], 0.1, 0, 10, 0, 1).is_none());
        assert!(importance_estimate(&[1.0], &[f64::NAN]).is_none());
        assert!(split_rhat(&[&[1.0, 2.0]]).is_none());
        assert!(chain_means(&[]).is_none());
    }

    // ---------- convex optimisation ----------

    #[test]
    fn projections_are_exact() {
        let p = project_simplex(&[0.2, 0.2, 0.2], 1.0).unwrap();
        for v in &p {
            assert!(approx(*v, 1.0 / 3.0, 1e-12));
        }
        assert_eq!(
            project_simplex(&[2.0, -1.0, 0.0], 1.0).unwrap(),
            vec![1.0, 0.0, 0.0]
        );
        let v = vec![0.7, -0.4, 1.3, 0.1, -0.2];
        let p = project_simplex(&v, 1.0).unwrap();
        assert!(approx(p.iter().sum::<f64>(), 1.0, 1e-12));
        assert!(p.iter().all(|x| *x >= 0.0));
        // Projection is idempotent and nearest: moving toward
        // any other simplex point increases distance.
        let p2 = project_simplex(&p, 1.0).unwrap();
        for (a, b) in p.iter().zip(&p2) {
            assert!(approx(*a, *b, 1e-12));
        }
        assert_eq!(
            project_box(&[-5.0, 0.5, 9.0], -1.0, 1.0).unwrap(),
            vec![-1.0, 0.5, 1.0]
        );
        let p = project_l2_ball(&[3.0, 4.0], 2.5).unwrap();
        assert!(approx(p[0], 1.5, 1e-12) && approx(p[1], 2.0, 1e-12));
        assert_eq!(project_l2_ball(&[0.1, 0.1], 1.0).unwrap(), vec![0.1, 0.1]);
        let p = project_l1_ball(&[2.0, -1.0], 1.0).unwrap();
        assert!(approx(p.iter().map(|x| x.abs()).sum::<f64>(), 1.0, 1e-12));
        assert!(p[0] > 0.0 && p[1] == 0.0);
        assert_eq!(
            soft_threshold(&[3.0, -0.5, -2.0], 1.0).unwrap(),
            vec![2.0, 0.0, -1.0]
        );
        assert!(project_simplex(&[f64::NAN], 1.0).is_none());
        assert!(project_simplex(&[1.0], -1.0).is_none());
    }

    #[test]
    fn log_sum_exp_and_softmax() {
        let v = vec![1000.0, 1001.0, 999.0];
        let lse = log_sum_exp(&v).unwrap();
        assert!(lse > 1001.0 && lse < 1001.0 + 3f64.ln());
        let sm = softmax(&v).unwrap();
        assert!(approx(sm.iter().sum::<f64>(), 1.0, 1e-12));
        assert!(sm[1] > sm[0] && sm[0] > sm[2]);
        assert!(log_sum_exp(&[]).is_none());
        assert!(softmax(&[f64::INFINITY]).is_none());
    }

    #[test]
    fn lasso_orthogonal_design_closed_form() {
        // A = I: solution is soft_threshold(y, lambda).
        let a = vec![
            vec![1.0, 0.0, 0.0],
            vec![0.0, 1.0, 0.0],
            vec![0.0, 0.0, 1.0],
        ];
        let y = vec![3.0, 0.1, -2.0];
        for accelerated in [false, true] {
            let sol = lasso_ista_fista(&a, &y, 0.5, 500, accelerated).unwrap();
            assert!(approx(sol.x[0], 2.5, 1e-6), "{:?}", sol.x);
            assert!(approx(sol.x[1], 0.0, 1e-9));
            assert!(approx(sol.x[2], -1.5, 1e-6));
        }
        let (sol, primal, dual) = lasso_admm(&a, &y, 0.5, 1.0, 500).unwrap();
        assert!(approx(sol.x[0], 2.5, 1e-4), "{:?}", sol.x);
        assert!(approx(sol.x[2], -1.5, 1e-4));
        assert!(primal < 1e-4 && dual < 1e-3, "{primal} {dual}");
    }

    #[test]
    fn lasso_recovers_sparse_signal() {
        // Deterministic design, sparse truth.
        let (rows, cols) = (40usize, 12usize);
        let mut state = 987_654_321u64;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 11) as f64 / 9_007_199_254_740_992.0 - 0.5
        };
        let a: Vec<Vec<f64>> = (0..rows)
            .map(|_| (0..cols).map(|_| next()).collect())
            .collect();
        let truth = [0.0, 2.0, 0.0, 0.0, -1.5, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0];
        let y: Vec<f64> = a.iter().map(|row| dot(row, &truth)).collect();
        let fista = lasso_ista_fista(&a, &y, 0.01, 3_000, true).unwrap();
        let ista = lasso_ista_fista(&a, &y, 0.01, 3_000, false).unwrap();
        // FISTA objective no worse than ISTA at equal budget
        // (allow a hair of numerical slack).
        assert!(fista.objective <= ista.objective + 1e-9);
        for (est, tru) in fista.x.iter().zip(&truth) {
            assert!(approx(*est, *tru, 0.15), "est {est} truth {tru}");
        }
        let (admm, primal, _dual) = lasso_admm(&a, &y, 0.01, 1.0, 2_000).unwrap();
        assert!(primal < 1e-3, "primal {primal}");
        assert!(approx(admm.objective, fista.objective, 0.05));
    }

    #[test]
    fn box_least_squares_and_simplex_box() {
        let a = vec![vec![1.0, 0.0], vec![0.0, 1.0]];
        let sol = box_least_squares(&a, &[5.0, -5.0], -1.0, 1.0, 100).unwrap();
        assert!(approx(sol.x[0], 1.0, 1e-9) && approx(sol.x[1], -1.0, 1e-9));
        // Projection onto simplex intersect [0, 0.4]^4.
        let p = project_simplex_box(&[1.0, 0.0, 0.0, 0.0], 0.0, 0.4, 1_000).unwrap();
        assert!(approx(p.iter().sum::<f64>(), 1.0, 1e-9));
        for v in &p {
            assert!(*v >= -1e-9 && *v <= 0.4 + 1e-6, "{v}");
        }
        assert!(approx(p[0], 0.4, 1e-6));
        // Infeasible box refused.
        assert!(project_simplex_box(&[0.25; 4], 0.0, 0.2, 100).is_none());
        // Lipschitz of a diagonal design.
        let a = vec![vec![3.0, 0.0], vec![0.0, 1.0]];
        assert!(approx(least_squares_lipschitz(&a).unwrap(), 9.0, 1e-9));
    }

    #[test]
    fn convex_hostile_inputs_refused() {
        let a = vec![vec![1.0, 0.0], vec![0.0, 1.0]];
        assert!(lasso_ista_fista(&a, &[1.0], 0.1, 10, true).is_none());
        assert!(lasso_ista_fista(&a, &[1.0, 2.0], -0.1, 10, true).is_none());
        assert!(lasso_ista_fista(&a, &[1.0, 2.0], 0.1, 0, true).is_none());
        assert!(lasso_ista_fista(&a, &[f64::NAN, 2.0], 0.1, 10, true).is_none());
        assert!(lasso_admm(&a, &[1.0, 2.0], 0.1, 0.0, 10).is_none());
        assert!(box_least_squares(&a, &[1.0, 2.0], 2.0, 1.0, 10).is_none());
        assert!(soft_threshold(&[1.0], -1.0).is_none());
    }
}
