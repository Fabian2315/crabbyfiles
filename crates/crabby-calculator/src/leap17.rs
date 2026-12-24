//! Leap-17 depth: multivariate linear Kalman filtering with
//! the Rauch–Tung–Striebel smoother and innovation
//! diagnostics, finite Markov decision processes (exact
//! policy evaluation, value/policy iteration, finite-horizon
//! dynamic programming, discounted occupancy, seeded
//! simulation), Gaussian-mixture EM (full / diagonal /
//! spherical covariances, BIC/AIC) with seeded k-means++
//! k-means, Boolean satisfiability (DPLL with unit and
//! pure-literal propagation, exact model counting and
//! enumeration, assumptions, implication-graph 2-SAT,
//! branch-and-bound MaxSAT, strict DIMACS parse/format), and
//! persistent homology (Vietoris–Rips filtrations of point
//! clouds and general simplicial filtrations, reduced over
//! GF(2) with bitset boundary columns; Betti numbers,
//! total persistence and persistence entropy).
//!
//! None of these duplicate Leap-2..16 (checked: Leap-9 has a
//! 1-D random-walk Kalman filter and Leap-16 nonlinear
//! particle filters, neither is a multivariate linear
//! filter/smoother; Leap-10 Markov chains are uncontrolled,
//! with no actions, rewards or Bellman optimality; Leap-12
//! Baum–Welch is EM for hidden Markov models and Leap-16
//! Gaussian processes are regression, neither clusters data
//! with a Gaussian mixture and no k-means exists; Leap-8
//! boolean code is truth tables only, no SAT solver; no
//! computational-topology code exists anywhere).
//!
//! Everything is pure and deterministic: seeded RNGs are
//! caller-seeded SplitMix64, never clock/OS. Hostile inputs
//! — forged public-field structs with truncated/ragged
//! vectors, non-stochastic transition rows, indefinite or
//! asymmetric covariances, literals at `i32::MIN`, missing
//! simplex faces, non-finite or overflow-magnitude floats,
//! work products past the caps — are refused (`None`)
//! instead of panicking or indexing out of bounds. Every
//! entry point revalidates its struct arguments in full
//! before touching an element. Honest limits: the Kalman
//! smoother refuses when a predicted covariance is singular
//! (no pseudoinverse fallback); GMM EM is a local optimum
//! whose quality depends on the seed; DPLL/MaxSAT are exact
//! but exponential, so a node budget can return `Unknown` /
//! a non-optimal incumbent instead of running forever;
//! Rips persistence is capped at triangles (H2 bars can
//! appear, H3 cannot) and zero-length bars are omitted.

/// Largest Kalman state dimension.
pub const MAX_KALMAN_STATE_DIM: usize = 16;
/// Largest Kalman observation dimension.
pub const MAX_KALMAN_OBS_DIM: usize = 16;
/// Most Kalman time steps.
pub const MAX_KALMAN_STEPS: usize = 10_000;
/// Kalman combined work budget (steps × dim³ units).
pub const MAX_KALMAN_WORK: u64 = 200_000_000;
/// Most MDP states.
pub const MAX_MDP_STATES: usize = 256;
/// Most MDP actions.
pub const MAX_MDP_ACTIONS: usize = 64;
/// Most MDP transition entries (states × actions × states).
pub const MAX_MDP_TRANSITIONS: usize = 1_000_000;
/// Most MDP solver iterations a caller may request.
pub const MAX_MDP_ITERATIONS: usize = 100_000;
/// MDP combined work budget (iterations × transitions).
pub const MAX_MDP_WORK: u64 = 400_000_000;
/// Longest MDP finite horizon / simulation.
pub const MAX_MDP_HORIZON: usize = 10_000;
/// Most GMM/k-means data points.
pub const MAX_GMM_POINTS: usize = 5_000;
/// Largest GMM/k-means data dimension.
pub const MAX_GMM_DIM: usize = 16;
/// Most mixture components / clusters.
pub const MAX_GMM_COMPONENTS: usize = 32;
/// Most EM / Lloyd iterations a caller may request.
pub const MAX_GMM_ITERATIONS: usize = 1_000;
/// GMM combined work budget (points × components × dim² ×
/// iterations).
pub const MAX_GMM_WORK: u64 = 400_000_000;
/// Most SAT variables.
pub const MAX_SAT_VARS: usize = 512;
/// Most SAT clauses.
pub const MAX_SAT_CLAUSES: usize = 10_000;
/// Most literals in one SAT clause.
pub const MAX_SAT_CLAUSE_LEN: usize = 512;
/// Most literals across a whole CNF.
pub const MAX_SAT_LITERALS: usize = 200_000;
/// Largest SAT node budget a caller may request.
pub const MAX_SAT_NODE_BUDGET: u64 = 5_000_000;
/// SAT combined work budget (effective nodes × literals).
pub const MAX_SAT_WORK: u64 = 400_000_000;
/// Most models enumeration will materialise.
pub const MAX_SAT_MODELS: usize = 10_000;
/// Most points in a Rips point cloud.
pub const MAX_RIPS_POINTS: usize = 64;
/// Largest point-cloud coordinate dimension.
pub const MAX_RIPS_DIM: usize = 16;
/// Most simplices in a persistence filtration.
pub const MAX_PERSISTENCE_SIMPLICES: usize = 30_000;
/// Most bars accepted by the bar-summary helpers.
pub const MAX_PERSISTENCE_BARS: usize = 30_000;

/// Magnitude cap for matrix/vector entries in the dense
/// helpers. Products of two capped entries stay finite, and
/// every operation still re-checks finiteness, so overflow
/// is a refusal, never an infinity leaking into a result.
const MAX_ENTRY: f64 = 1e100;

// ----------------------------------------------------------------
// Shared dense helpers. All take already-shaped slices but
// re-check rectangularity/finiteness so forged structs can
// never drive an out-of-bounds index.
// ----------------------------------------------------------------

fn finite_vec(v: &[f64]) -> bool {
    v.iter().all(|x| x.is_finite() && x.abs() <= MAX_ENTRY)
}

/// Finite entries without the magnitude cap, for GMM
/// prediction: a 1e200 covariance has an ordinary log
/// density, and the scaled quadratic form handles it.
fn finite_vec_unbounded(v: &[f64]) -> bool {
    v.iter().all(|x| x.is_finite())
}

fn matrix_shape_unbounded(m: &[Vec<f64>]) -> Option<(usize, usize)> {
    let cols = m.first()?.len();
    if cols == 0 {
        return None;
    }
    for row in m {
        if row.len() != cols || !finite_vec_unbounded(row) {
            return None;
        }
    }
    Some((m.len(), cols))
}

/// Shape `(rows, cols)` of a rectangular finite matrix with
/// at least one row and column, else `None`.
fn matrix_shape(m: &[Vec<f64>]) -> Option<(usize, usize)> {
    let cols = m.first()?.len();
    if cols == 0 {
        return None;
    }
    for row in m {
        if row.len() != cols || !finite_vec(row) {
            return None;
        }
    }
    Some((m.len(), cols))
}

fn identity(n: usize) -> Vec<Vec<f64>> {
    let mut out = vec![vec![0.0; n]; n];
    for (i, row) in out.iter_mut().enumerate() {
        row[i] = 1.0;
    }
    out
}

fn transpose(m: &[Vec<f64>]) -> Vec<Vec<f64>> {
    let rows = m.len();
    let cols = m.first().map_or(0, |r| r.len());
    let mut out = vec![vec![0.0; rows]; cols];
    for (i, row) in m.iter().enumerate() {
        for (j, &x) in row.iter().enumerate() {
            out[j][i] = x;
        }
    }
    out
}

/// Matrix product; `None` on shape mismatch or any
/// non-finite intermediate (checked per accumulation step,
/// so a huge-but-cancelling sum that overflows midway is
/// refused rather than silently becoming NaN).
fn mat_mul(a: &[Vec<f64>], b: &[Vec<f64>]) -> Option<Vec<Vec<f64>>> {
    let (ar, ac) = matrix_shape(a)?;
    let (br, bc) = matrix_shape(b)?;
    if ac != br {
        return None;
    }
    let mut out = vec![vec![0.0; bc]; ar];
    for i in 0..ar {
        for k in 0..ac {
            let aik = a[i][k];
            if aik == 0.0 {
                continue;
            }
            for j in 0..bc {
                out[i][j] += aik * b[k][j];
                if !out[i][j].is_finite() {
                    return None;
                }
            }
        }
    }
    Some(out)
}

fn mat_vec(a: &[Vec<f64>], x: &[f64]) -> Option<Vec<f64>> {
    let (ar, ac) = matrix_shape(a)?;
    if x.len() != ac || !finite_vec(x) {
        return None;
    }
    let mut out = vec![0.0; ar];
    for i in 0..ar {
        let mut s = 0.0;
        for j in 0..ac {
            s += a[i][j] * x[j];
            if !s.is_finite() {
                return None;
            }
        }
        out[i] = s;
    }
    Some(out)
}

fn mat_add(a: &[Vec<f64>], b: &[Vec<f64>], sign: f64) -> Option<Vec<Vec<f64>>> {
    let (ar, ac) = matrix_shape(a)?;
    if matrix_shape(b)? != (ar, ac) {
        return None;
    }
    let mut out = vec![vec![0.0; ac]; ar];
    for i in 0..ar {
        for j in 0..ac {
            out[i][j] = a[i][j] + sign * b[i][j];
            if !out[i][j].is_finite() {
                return None;
            }
        }
    }
    Some(out)
}

fn symmetrize(m: &mut [Vec<f64>]) {
    let n = m.len();
    for i in 0..n {
        for j in (i + 1)..n {
            let avg = 0.5 * (m[i][j] + m[j][i]);
            m[i][j] = avg;
            m[j][i] = avg;
        }
    }
}

/// Symmetric within a scale-aware tolerance. The tolerance
/// is relative to the largest entry (with an absolute floor
/// so subnormal-scale matrices are not held to an
/// impossible standard, nor waved through at huge scale).
fn is_symmetric(m: &[Vec<f64>]) -> bool {
    let n = m.len();
    let mut scale = 0.0f64;
    for row in m {
        for &x in row {
            scale = scale.max(x.abs());
        }
    }
    // Per-pair relative: an absolute floor of 1e-9 waved
    // through a covariance asymmetric by 9e10x its own
    // diagonal at 1e-20 scale, and a global-scale tolerance
    // (1e-9 * max entry) waved through asymmetry 5e8 beside
    // a 1e18 diagonal entry; Cholesky then read only the
    // lower triangle in both cases (proof24).
    let _ = scale;
    (0..n).all(|i| {
        (0..n).all(|j| {
            let pair_scale = m[i][j].abs().max(m[j][i].abs());
            (m[i][j] - m[j][i]).abs() <= 1e-9 * pair_scale
        })
    })
}

/// Cholesky factor `L` with `L Lᵀ = m` for a symmetric
/// positive-definite matrix, plus `log det m`. A pivot that
/// is zero, negative, subnormal-underflowed or non-finite
/// refuses: callers that accept semidefinite input use
/// [`is_psd`] instead and never divide by such a pivot.
fn cholesky(m: &[Vec<f64>]) -> Option<(Vec<Vec<f64>>, f64)> {
    use crate::numeric::ScaledFloat;
    let (n, cols) = matrix_shape_unbounded(m)?;
    if n != cols || !is_symmetric(m) {
        return None;
    }
    let mut l = vec![vec![0.0; n]; n];
    let mut log_det = 0.0;
    for i in 0..n {
        for j in 0..=i {
            // Scaled pivot sum: l_ik * l_jk overflowed for
            // 1e308-scale covariances.
            let mut s = ScaledFloat::from_f64(m[i][j]);
            for k in 0..j {
                s = s.sub(ScaledFloat::from_f64(l[i][k]).mul(ScaledFloat::from_f64(l[j][k])));
            }
            if i == j {
                if s.is_zero() || s.is_negative() {
                    return None;
                }
                l[i][j] = s.sqrt().to_f64()?;
                log_det += s.ln_abs();
            } else {
                l[i][j] = s.div_f64(l[j][j]).to_f64()?;
            }
        }
    }
    log_det.is_finite().then_some((l, log_det))
}

/// Positive-semidefinite check via a Cholesky sweep that
/// tolerates exact zero pivots only when the rest of that
/// column also vanishes (the standard semidefinite
/// criterion), with scale-aware tolerances. A materially
/// negative pivot refuses.
fn is_psd(m: &[Vec<f64>]) -> bool {
    let Some((n, cols)) = matrix_shape(m) else {
        return false;
    };
    if n != cols || !is_symmetric(m) {
        return false;
    }
    let mut scale = 0.0f64;
    for row in m {
        for &x in row {
            scale = scale.max(x.abs());
        }
    }
    // Relative to the matrix scale only: an absolute floor
    // waved through a -1e-11 variance as PSD.
    let tol = 1e-10 * scale;
    let mut a: Vec<Vec<f64>> = m.to_vec();
    for i in 0..n {
        let pivot = a[i][i];
        if pivot < -tol || !pivot.is_finite() {
            return false;
        }
        if pivot <= tol {
            // Zero pivot: whole remaining column must vanish
            // relative to the diagonal it pairs with
            // (|a[r][i]| <= sqrt(a[i][i] a[r][r]) for PSD).
            // An absolute 10*tol allowance waved through an
            // asymmetric indefinite covariance whose
            // symmetrisation has a negative eigenvalue.
            for r in i..n {
                let bound = pivot.max(0.0).sqrt() * a[r][r].max(0.0).sqrt();
                if a[r][i].abs() > bound * (1.0 + 1e-6) + tol * 1e-3 {
                    return false;
                }
            }
            continue;
        }
        for r in (i + 1)..n {
            let f = a[r][i] / pivot;
            if !f.is_finite() {
                return false;
            }
            for c in i..n {
                a[r][c] -= f * a[i][c];
                if !a[r][c].is_finite() {
                    return false;
                }
            }
        }
    }
    true
}

/// Solve `A X = B` (multiple right-hand sides) by Gaussian
/// elimination with scaled partial pivoting. Singular or
/// non-finite systems refuse.
fn mat_solve(a: &[Vec<f64>], b: &[Vec<f64>]) -> Option<Vec<Vec<f64>>> {
    let (n, ac) = matrix_shape(a)?;
    // Right-hand sides are not magnitude-capped (proof22):
    // MDP policy evaluation solves against 1e200 rewards
    // with a coefficient matrix bounded by 1 + gamma. The
    // elimination below refuses on any non-finite entry.
    let (br, bc) = matrix_shape_unbounded(b)?;
    if n != ac || br != n {
        return None;
    }
    let mut aug: Vec<Vec<f64>> = (0..n)
        .map(|i| {
            let mut row = a[i].clone();
            row.extend_from_slice(&b[i]);
            row
        })
        .collect();
    let mut row_scale: Vec<f64> = a
        .iter()
        .map(|r| r.iter().fold(0.0f64, |s, &x| s.max(x.abs())))
        .collect();
    if row_scale.iter().any(|&s| s == 0.0) {
        return None;
    }
    for col in 0..n {
        let mut pivot = col;
        let mut best = aug[col][col].abs() / row_scale[col];
        for r in (col + 1)..n {
            let cand = aug[r][col].abs() / row_scale[r];
            if cand > best {
                best = cand;
                pivot = r;
            }
        }
        if !(best > 1e-14) || !best.is_finite() {
            return None;
        }
        if pivot != col {
            aug.swap(pivot, col);
            row_scale.swap(pivot, col);
        }
        let piv = aug[col][col];
        for r in (col + 1)..n {
            let f = aug[r][col] / piv;
            if f == 0.0 {
                continue;
            }
            for c in col..(n + bc) {
                aug[r][c] -= f * aug[col][c];
                if !aug[r][c].is_finite() {
                    return None;
                }
            }
        }
    }
    let mut x = vec![vec![0.0; bc]; n];
    for i in (0..n).rev() {
        for j in 0..bc {
            let mut s = aug[i][n + j];
            for k in (i + 1)..n {
                s -= aug[i][k] * x[k][j];
                if !s.is_finite() {
                    return None;
                }
            }
            x[i][j] = s / aug[i][i];
            if !x[i][j].is_finite() {
                return None;
            }
        }
    }
    Some(x)
}

fn vec_solve(a: &[Vec<f64>], b: &[f64]) -> Option<Vec<f64>> {
    if !finite_vec_unbounded(b) {
        return None;
    }
    let rhs: Vec<Vec<f64>> = b.iter().map(|&x| vec![x]).collect();
    let x = mat_solve(a, &rhs)?;
    Some(x.iter().map(|r| r[0]).collect())
}

/// Deterministic SplitMix64 stream in `[0, 1)`.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn next_f64(&mut self) -> f64 {
        // Top 53 bits: exactly representable, in [0, 1).
        (self.next_u64() >> 11) as f64 * (1.0 / 9_007_199_254_740_992.0)
    }
    fn below(&mut self, n: usize) -> usize {
        debug_assert!(n > 0);
        (self.next_u64() % n as u64) as usize
    }
}

/// Ordering for scaled floats (sign, then magnitude).
fn scaled_cmp(
    a: crate::numeric::ScaledFloat,
    b: crate::numeric::ScaledFloat,
) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a.is_negative(), b.is_negative()) {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => a.cmp_abs(b),
        (true, true) => b.cmp_abs(a),
    }
}

/// exp of a scaled log-difference, 0 when it underflows.
fn scaled_exp_diff(d: crate::numeric::ScaledFloat) -> f64 {
    match d.to_f64() {
        Some(v) => v.exp(),
        None => {
            if d.is_negative() {
                0.0
            } else {
                f64::INFINITY
            }
        }
    }
}

fn log_sum_exp_scaled(xs: &[crate::numeric::ScaledFloat]) -> Option<crate::numeric::ScaledFloat> {
    use crate::numeric::ScaledFloat;
    let max = xs.iter().copied().max_by(|a, b| scaled_cmp(*a, *b))?;
    let s: f64 = xs.iter().map(|x| scaled_exp_diff(x.sub(max))).sum();
    if !(s > 0.0) || !s.is_finite() {
        return None;
    }
    Some(max.add(ScaledFloat::from_f64(s.ln())))
}

/// exp of a BigFloat log-difference, 0 when it underflows.
fn big_exp_diff(d: &crate::leap14::BigFloat) -> f64 {
    match d.to_f64() {
        Some(v) => v.exp(),
        None => {
            if d.signum() < 0 {
                0.0
            } else {
                f64::INFINITY
            }
        }
    }
}

/// Log-sum-exp over BigFloat log pdfs: differences between
/// components can be O(1) against log pdfs of magnitude
/// 1e24, which a 53-bit scaled mantissa cannot represent
/// (proof24 far-point posterior).
fn log_sum_exp_big(xs: &[crate::leap14::BigFloat]) -> Option<crate::leap14::BigFloat> {
    use crate::leap14::BigFloat;
    let max = xs.iter().max_by(|a, b| a.cmp_total(b))?;
    let mut s = 0.0f64;
    for x in xs {
        s += big_exp_diff(&x.sub(max)?);
    }
    if !(s > 0.0) || !s.is_finite() {
        return None;
    }
    max.add(&BigFloat::from_f64(s.ln(), max.precision())?)
}

// ----------------------------------------------------------------
// 1. Multivariate Kalman filter + RTS smoother
// ----------------------------------------------------------------

/// Linear-Gaussian state-space model
/// `xₜ = F xₜ₋₁ + w, w ~ N(0, Q)`; `zₜ = H xₜ + v, v ~ N(0, R)`,
/// with prior `x₀ ~ N(initial_mean, initial_cov)` before the
/// first observation. All fields are public, so every entry
/// point revalidates shape, finiteness, symmetry and
/// (semi)definiteness before use: a forged model with
/// truncated rows is refused, never indexed into.
#[derive(Clone, Debug, PartialEq)]
pub struct KalmanModel {
    pub transition: Vec<Vec<f64>>,
    pub observation: Vec<Vec<f64>>,
    pub process_cov: Vec<Vec<f64>>,
    pub obs_cov: Vec<Vec<f64>>,
    pub initial_mean: Vec<f64>,
    pub initial_cov: Vec<Vec<f64>>,
}

impl KalmanModel {
    /// `(state_dim, obs_dim)` if the model is well-formed:
    /// `F, Q, P₀` square `n×n`, `H` is `m×n`, `R` is `m×m`,
    /// `Q, P₀` symmetric PSD, `R` symmetric PD (a singular
    /// innovation covariance would make the gain undefined).
    pub fn validate(&self) -> Option<(usize, usize)> {
        let (n, fc) = matrix_shape(&self.transition)?;
        if n != fc || n > MAX_KALMAN_STATE_DIM {
            return None;
        }
        let (m, hc) = matrix_shape(&self.observation)?;
        if hc != n || m > MAX_KALMAN_OBS_DIM {
            return None;
        }
        if matrix_shape(&self.process_cov)? != (n, n)
            || matrix_shape(&self.initial_cov)? != (n, n)
            || matrix_shape(&self.obs_cov)? != (m, m)
            || self.initial_mean.len() != n
            || !finite_vec(&self.initial_mean)
            || !is_psd(&self.process_cov)
            || !is_psd(&self.initial_cov)
        {
            return None;
        }
        cholesky(&self.obs_cov)?;
        Some((n, m))
    }
}

/// Filter/smoother output, one entry per time step.
/// `predicted_*` is the prior at that step (before its
/// observation), `filtered_*` after it, `smoothed_*` after
/// seeing the whole series. Innovations are `None` at
/// missing-observation steps.
#[derive(Clone, Debug, PartialEq)]
pub struct KalmanResult {
    pub predicted_means: Vec<Vec<f64>>,
    pub predicted_covs: Vec<Vec<Vec<f64>>>,
    pub filtered_means: Vec<Vec<f64>>,
    pub filtered_covs: Vec<Vec<Vec<f64>>>,
    pub smoothed_means: Vec<Vec<f64>>,
    pub smoothed_covs: Vec<Vec<Vec<f64>>>,
    pub innovations: Vec<Option<Vec<f64>>>,
    /// Squared Mahalanobis distance of each innovation;
    /// under the model it is χ² with `obs_dim` dof, so a
    /// huge value flags an outlier or a wrong model.
    pub innovation_mahalanobis_sq: Vec<Option<f64>>,
    /// Total Gaussian log-likelihood of the observed steps.
    pub log_likelihood: f64,
    pub observed_steps: usize,
}

/// Run the Kalman filter and RTS smoother over
/// `observations` (`None` = missing measurement; the step
/// is predicted through). The covariance update is the
/// Joseph form `(I−KH)P(I−KH)ᵀ + KRKᵀ`, symmetrised, so it
/// stays PSD under roundoff where the short form drifts.
/// Refuses a forged model, a ragged/non-finite observation,
/// a singular innovation or predicted covariance (the
/// smoother needs its inverse), or work past the cap.
pub fn kalman_filter_smooth(
    model: &KalmanModel,
    observations: &[Option<Vec<f64>>],
) -> Option<KalmanResult> {
    let (n, m) = model.validate()?;
    let steps = observations.len();
    if steps == 0 || steps > MAX_KALMAN_STEPS {
        return None;
    }
    let dim = n.max(m) as u64;
    let work = (steps as u64).checked_mul(dim * dim * dim + 64)?;
    if work > MAX_KALMAN_WORK {
        return None;
    }
    for obs in observations.iter().flatten() {
        if obs.len() != m || !finite_vec(obs) {
            return None;
        }
    }
    let f = &model.transition;
    let h = &model.observation;
    let ht = transpose(h);
    let mut mean = model.initial_mean.clone();
    let mut cov = model.initial_cov.clone();
    let mut result = KalmanResult {
        predicted_means: Vec::with_capacity(steps),
        predicted_covs: Vec::with_capacity(steps),
        filtered_means: Vec::with_capacity(steps),
        filtered_covs: Vec::with_capacity(steps),
        smoothed_means: Vec::new(),
        smoothed_covs: Vec::new(),
        innovations: Vec::with_capacity(steps),
        innovation_mahalanobis_sq: Vec::with_capacity(steps),
        log_likelihood: 0.0,
        observed_steps: 0,
    };
    for (t, obs) in observations.iter().enumerate() {
        result.predicted_means.push(mean.clone());
        result.predicted_covs.push(cov.clone());
        if let Some(z) = obs {
            let predicted_z = mat_vec(h, &mean)?;
            let innovation: Vec<f64> = z.iter().zip(&predicted_z).map(|(a, b)| a - b).collect();
            if !finite_vec(&innovation) {
                return None;
            }
            // S = H P Hᵀ + R, K = P Hᵀ S⁻¹ via solving
            // Sᵀ Kᵀ = (P Hᵀ)ᵀ (S symmetric).
            let ph_t = mat_mul(&cov, &ht)?;
            let mut s = mat_add(&mat_mul(h, &ph_t)?, &model.obs_cov, 1.0)?;
            symmetrize(&mut s);
            let (_, log_det_s) = cholesky(&s)?;
            let k_t = mat_solve(&s, &transpose(&ph_t))?;
            let gain = transpose(&k_t);
            let solved = vec_solve(&s, &innovation)?;
            let maha: f64 = innovation.iter().zip(&solved).map(|(a, b)| a * b).sum();
            if !maha.is_finite() || maha < -1e-9 {
                return None;
            }
            let maha = maha.max(0.0);
            result.log_likelihood +=
                -0.5 * (m as f64 * std::f64::consts::TAU.ln() + log_det_s + maha);
            if !result.log_likelihood.is_finite() {
                return None;
            }
            let correction = mat_vec(&gain, &innovation)?;
            for i in 0..n {
                mean[i] += correction[i];
            }
            if !finite_vec(&mean) {
                return None;
            }
            let kh = mat_mul(&gain, h)?;
            let i_kh = mat_add(&identity(n), &kh, -1.0)?;
            let left = mat_mul(&mat_mul(&i_kh, &cov)?, &transpose(&i_kh))?;
            let right = mat_mul(&mat_mul(&gain, &model.obs_cov)?, &transpose(&gain))?;
            cov = mat_add(&left, &right, 1.0)?;
            symmetrize(&mut cov);
            if !is_psd(&cov) {
                return None;
            }
            result.innovations.push(Some(innovation));
            result.innovation_mahalanobis_sq.push(Some(maha));
            result.observed_steps += 1;
        } else {
            result.innovations.push(None);
            result.innovation_mahalanobis_sq.push(None);
        }
        result.filtered_means.push(mean.clone());
        result.filtered_covs.push(cov.clone());
        if t + 1 < steps {
            mean = mat_vec(f, &mean)?;
            cov = mat_add(
                &mat_mul(&mat_mul(f, &cov)?, &transpose(f))?,
                &model.process_cov,
                1.0,
            )?;
            symmetrize(&mut cov);
            if !is_psd(&cov) {
                return None;
            }
        }
    }
    // RTS smoother, backwards.
    let mut smoothed_means = result.filtered_means.clone();
    let mut smoothed_covs = result.filtered_covs.clone();
    for t in (0..steps.saturating_sub(1)).rev() {
        // G = P_f(t) Fᵀ P_p(t+1)⁻¹, via Gᵀ = P_p(t+1)⁻¹ F P_f(t)
        // (P_f symmetric), i.e. solve P_p X = F P_f for X = Gᵀ.
        let fp_f = mat_mul(f, &result.filtered_covs[t])?;
        let g_t = mat_solve(&result.predicted_covs[t + 1], &fp_f)?;
        let g = transpose(&g_t);
        let delta: Vec<f64> = smoothed_means[t + 1]
            .iter()
            .zip(&result.predicted_means[t + 1])
            .map(|(a, b)| a - b)
            .collect();
        let corr = mat_vec(&g, &delta)?;
        for i in 0..n {
            smoothed_means[t][i] += corr[i];
        }
        if !finite_vec(&smoothed_means[t]) {
            return None;
        }
        let cov_delta = mat_add(&smoothed_covs[t + 1], &result.predicted_covs[t + 1], -1.0)?;
        let extra = mat_mul(&mat_mul(&g, &cov_delta)?, &transpose(&g))?;
        let mut cov_t = mat_add(&result.filtered_covs[t], &extra, 1.0)?;
        symmetrize(&mut cov_t);
        if !is_psd(&cov_t) {
            return None;
        }
        smoothed_covs[t] = cov_t;
    }
    result.smoothed_means = smoothed_means;
    result.smoothed_covs = smoothed_covs;
    Some(result)
}

/// Forecast `steps` ahead from a filtered `(mean, cov)`
/// under the model dynamics, with no further observations:
/// entry `i` is the distribution `i + 1` steps ahead.
/// Validates the supplied mean/covariance against the model
/// (a truncated covariance is refused, not indexed).
pub fn kalman_forecast(
    model: &KalmanModel,
    mean: &[f64],
    cov: &[Vec<f64>],
    steps: usize,
) -> Option<Vec<(Vec<f64>, Vec<Vec<f64>>)>> {
    let (n, _) = model.validate()?;
    if steps == 0 || steps > MAX_KALMAN_STEPS {
        return None;
    }
    if mean.len() != n || !finite_vec(mean) || matrix_shape(cov)? != (n, n) || !is_psd(cov) {
        return None;
    }
    let mut mean = mean.to_vec();
    let mut cov = cov.to_vec();
    let mut out = Vec::with_capacity(steps);
    for _ in 0..steps {
        mean = mat_vec(&model.transition, &mean)?;
        cov = mat_add(
            &mat_mul(
                &mat_mul(&model.transition, &cov)?,
                &transpose(&model.transition),
            )?,
            &model.process_cov,
            1.0,
        )?;
        symmetrize(&mut cov);
        if !is_psd(&cov) {
            return None;
        }
        out.push((mean.clone(), cov.clone()));
    }
    Some(out)
}

// ----------------------------------------------------------------
// 2. Finite Markov decision processes
// ----------------------------------------------------------------

/// Finite MDP: `transitions[s][a][s']` is a probability
/// distribution over next states, `rewards[s][a]` the
/// expected immediate reward, `discount` in `[0, 1)` for
/// the infinite-horizon solvers (`= 1` is accepted only by
/// the finite-horizon solver). Public fields, so every
/// entry point revalidates exact shape (a forged truncated
/// transition tensor is refused), stochastic rows, and
/// finiteness before indexing.
#[derive(Clone, Debug, PartialEq)]
pub struct Mdp {
    pub num_states: usize,
    pub num_actions: usize,
    pub transitions: Vec<Vec<Vec<f64>>>,
    pub rewards: Vec<Vec<f64>>,
    pub discount: f64,
}

impl Mdp {
    fn validate(&self, allow_unit_discount: bool) -> Option<()> {
        let (s, a) = (self.num_states, self.num_actions);
        if s == 0 || s > MAX_MDP_STATES || a == 0 || a > MAX_MDP_ACTIONS {
            return None;
        }
        let entries = s.checked_mul(a)?.checked_mul(s)?;
        if entries > MAX_MDP_TRANSITIONS {
            return None;
        }
        let discount_ok = self.discount.is_finite()
            && self.discount >= 0.0
            && (self.discount < 1.0 || (allow_unit_discount && self.discount == 1.0));
        if !discount_ok || self.transitions.len() != s || self.rewards.len() != s {
            return None;
        }
        for state in 0..s {
            if self.transitions[state].len() != a
                || self.rewards[state].len() != a
                || !finite_vec_unbounded(&self.rewards[state])
            {
                return None;
            }
            for action in 0..a {
                let row = &self.transitions[state][action];
                if row.len() != s {
                    return None;
                }
                let mut sum = 0.0;
                for &p in row {
                    if !p.is_finite() || p < -1e-12 || p > 1.0 + 1e-12 {
                        return None;
                    }
                    sum += p.max(0.0);
                }
                if (sum - 1.0).abs() > 1e-9 {
                    return None;
                }
            }
        }
        Some(())
    }

    fn transition_entries(&self) -> u64 {
        (self.num_states as u64) * (self.num_actions as u64) * (self.num_states as u64)
    }
}

fn valid_policy(mdp: &Mdp, policy: &[usize]) -> bool {
    policy.len() == mdp.num_states && policy.iter().all(|&a| a < mdp.num_actions)
}

/// Row sum for renormalised transition probabilities.
/// Rows are accepted within 1e-9 of stochastic; using them
/// raw let the effective discount factor exceed 1
/// (discount 1 - 1e-12 with rows summing to 1 + 8e-10),
/// flipping the sign of every value. Renormalising makes
/// the operator a true contraction again.
///
/// The sum is hoisted out of the per-entry probability:
/// recomputing it per entry made every solver quadratic
/// in the state count at the admitted cap shape (S = 256,
/// A = 15: ~252M row-sum operations for one `mdp_q_values`
/// whose work cap charges ~1M entries). Callers compute it
/// once per (state, action) row they walk and pass it to
/// [`transition_prob`]; the summation order is unchanged,
/// so the renormalised probabilities are bit-identical.
fn transition_row_sum(row: &[f64]) -> f64 {
    row.iter().map(|p| p.max(0.0)).sum()
}

/// Renormalised probability of `row[next]`, given the row
/// sum from [`transition_row_sum`].
fn transition_prob(row: &[f64], row_sum: f64, next: usize) -> f64 {
    if row_sum > 0.0 {
        row[next].max(0.0) / row_sum
    } else {
        0.0
    }
}

/// Exact action values in BigFloat at the represented
/// inputs. Plain f64 Q cancelled catastrophically when
/// gamma * V rounded against the reward (exact Q = 50.28
/// read 0), tied distinct actions at V ~ 1e16 (finite
/// horizon picked a zero-reward action for 10000 stages;
/// value iteration certified the worse action converged),
/// proof24. Precision covers the exponent spread of
/// rewards/values plus guard bits.
fn q_values_exact(mdp: &Mdp, values: &[f64]) -> Option<Vec<Vec<crate::leap14::BigFloat>>> {
    use crate::leap14::BigFloat;
    // Double-double (~106-bit) fast path: BigFloat per
    // transition entry made one cap-shape (S = 256,
    // A = 15) `mdp_q_values` take ~182s in debug against
    // main's 2s row-sum-hoist bound, while plain f64 is
    // what proof24 showed cancelling/tying. DD resolves
    // cancellation and action gaps down to ~1e-30 of the
    // term scale; any entry whose |Q| or gap to the best
    // action is within 1e-24 of its term scale (deep
    // cancellation / near-tie), or whose scale is extreme
    // enough for DD overflow/underflow, is recomputed
    // below in full BigFloat, so the exact semantics
    // above are preserved where DD cannot certify them.
    type Dd = (f64, f64);
    fn dd_norm(hi: f64, lo: f64) -> Dd {
        let s = hi + lo;
        (s, lo - (s - hi))
    }
    fn dd_add_f64((hi, lo): Dd, x: f64) -> Dd {
        let s = hi + x;
        let bb = s - hi;
        let err = (hi - (s - bb)) + (x - bb);
        dd_norm(s, lo + err)
    }
    fn dd_add_dd(a: Dd, b: Dd) -> Dd {
        let (hi, lo) = dd_add_f64(a, b.0);
        dd_add_f64((hi, lo), b.1)
    }
    fn dd_mul_f64((hi, lo): Dd, x: f64) -> Dd {
        let p = hi * x;
        let err = hi.mul_add(x, -p) + lo * x;
        dd_norm(p, err)
    }
    fn dd_div_dd(num: Dd, den: Dd) -> Dd {
        let q1 = num.0 / den.0;
        let prod = dd_mul_f64(den, q1);
        let rem = dd_add_dd(num, (-prod.0, -prod.1));
        dd_norm(q1, rem.0 / den.0)
    }
    // Term-scale bound per entry: |r| + gamma * max|V|
    // (expectation of |V| under a renormalised row cannot
    // exceed max|V|); an overestimate only widens the
    // exact-fallback gate, never narrows it.
    let max_abs_value = values.iter().map(|v| v.abs()).fold(0.0f64, f64::max);
    let mut dd_out: Vec<Vec<Dd>> = Vec::with_capacity(mdp.num_states);
    let mut risky: Vec<Vec<bool>> = Vec::with_capacity(mdp.num_states);
    for s in 0..mdp.num_states {
        let mut dd_row = Vec::with_capacity(mdp.num_actions);
        let mut scale_row = Vec::with_capacity(mdp.num_actions);
        let mut risky_row = Vec::with_capacity(mdp.num_actions);
        for a in 0..mdp.num_actions {
            let row = &mdp.transitions[s][a];
            // Sloppy DD accumulation: hi parts via two-sum,
            // error terms collected in lo without per-entry
            // renormalisation (lo rounding is ~eps^2 of the
            // term scale); normalised once per row below.
            let (mut rs_hi, mut rs_lo) = (0.0f64, 0.0f64);
            let (mut dot_hi, mut dot_lo) = (0.0f64, 0.0f64);
            for next in 0..mdp.num_states {
                let p = row[next].max(0.0);
                let s = rs_hi + p;
                let bb = s - rs_hi;
                rs_lo += (rs_hi - (s - bb)) + (p - bb);
                rs_hi = s;
                if p > 0.0 && values[next] != 0.0 {
                    let prod = p * values[next];
                    let prod_err = p.mul_add(values[next], -prod);
                    let s = dot_hi + prod;
                    let bb = s - dot_hi;
                    dot_lo += (dot_hi - (s - bb)) + (prod - bb) + prod_err;
                    dot_hi = s;
                }
            }
            let row_sum = dd_norm(rs_hi, rs_lo);
            let dot = dd_norm(dot_hi, dot_lo);
            let reward = mdp.rewards[s][a];
            let scale = reward.abs() + mdp.discount * max_abs_value;
            let q = if row_sum.0 > 0.0 {
                dd_add_f64(dd_mul_f64(dd_div_dd(dot, row_sum), mdp.discount), reward)
            } else {
                (f64::NAN, 0.0)
            };
            let is_risky = !(row_sum.0 > 0.0)
                || !q.0.is_finite()
                || !scale.is_finite()
                || scale > 1e280
                || (scale > 0.0 && scale < 1e-280)
                || (scale > 0.0 && q.0.abs() <= scale * 1e-24);
            dd_row.push(q);
            scale_row.push(scale);
            risky_row.push(is_risky);
        }
        // Near-tie for the greedy choice: recompute every
        // action within DD-certification distance of the
        // best in BigFloat so policy ties stay exact.
        if mdp.num_actions > 1 {
            let mut sorted: Vec<f64> = dd_row.iter().map(|q| q.0).collect();
            sorted.sort_by(|x, y| y.partial_cmp(x).unwrap_or(std::cmp::Ordering::Equal));
            let max_scale = scale_row.iter().copied().fold(0.0f64, f64::max);
            if max_scale > 0.0 && sorted[0] - sorted[1] <= max_scale * 1e-24 {
                for a in 0..mdp.num_actions {
                    if sorted[0] - dd_row[a].0 <= max_scale * 1e-24 {
                        risky_row[a] = true;
                    }
                }
            }
        }
        dd_out.push(dd_row);
        risky.push(risky_row);
    }
    let mut out: Vec<Vec<BigFloat>> = Vec::with_capacity(mdp.num_states);
    let mut exact_ctx: Option<(Vec<BigFloat>, usize, BigFloat)> = None;
    for s in 0..mdp.num_states {
        let mut row_out = Vec::with_capacity(mdp.num_actions);
        for a in 0..mdp.num_actions {
            if risky[s][a] {
                if exact_ctx.is_none() {
                    use crate::numeric::ScaledFloat;
                    let values_bf: Vec<BigFloat> = values
                        .iter()
                        .map(|v| BigFloat::from_f64(*v, 2048))
                        .collect::<Option<Vec<_>>>()?;
                    let mut exps: Vec<i64> = Vec::new();
                    for rrow in &mdp.rewards {
                        for &r in rrow {
                            if r != 0.0 {
                                exps.push(ScaledFloat::from_f64(r).exponent());
                            }
                        }
                    }
                    for v in &values_bf {
                        if !v.is_zero() {
                            exps.push(v.frexp_pair().1 as i64);
                        }
                    }
                    let spread = if exps.is_empty() {
                        0
                    } else {
                        exps.iter().max().unwrap() - exps.iter().min().unwrap()
                    };
                    let prec = (spread + 320).clamp(320, 2048) as usize;
                    let gamma = BigFloat::from_f64(mdp.discount, prec)?;
                    exact_ctx = Some((values_bf, prec, gamma));
                }
                let (values_bf, prec, gamma) = exact_ctx.as_ref().unwrap();
                row_out.push(q_entry_exact_bf(mdp, s, a, values_bf, *prec, gamma)?);
            } else {
                let (hi, lo) = dd_out[s][a];
                row_out.push(BigFloat::from_f64(hi, 384)?.add(&BigFloat::from_f64(lo, 384)?)?);
            }
        }
        out.push(row_out);
    }
    Some(out)
}

/// One exact BigFloat Q entry; shared by the full
/// BigFloat path and the DD fast path's risky entries.
fn q_entry_exact_bf(
    mdp: &Mdp,
    s: usize,
    a: usize,
    values: &[crate::leap14::BigFloat],
    prec: usize,
    gamma: &crate::leap14::BigFloat,
) -> Option<crate::leap14::BigFloat> {
    use crate::leap14::BigFloat;
    let bf = |v: f64| BigFloat::from_f64(v, prec);
    let row = &mdp.transitions[s][a];
    let mut row_sum = BigFloat::zero(prec)?;
    let mut dot = BigFloat::zero(prec)?;
    for next in 0..mdp.num_states {
        row_sum = row_sum.add(&bf(row[next].max(0.0))?)?;
        if row[next] > 0.0 && !values[next].is_zero() {
            // Values may carry more precision than
            // this call's prec (finite-horizon stage
            // carry); operations take the larger.
            dot = dot.add(&bf(row[next])?.mul(&values[next])?)?;
        }
    }
    if row_sum.is_zero() {
        return None;
    }
    bf(mdp.rewards[s][a])?.add(&gamma.mul(&dot.div(&row_sum)?)?)
}

fn q_values_exact_bf(
    mdp: &Mdp,
    values: &[crate::leap14::BigFloat],
) -> Option<Vec<Vec<crate::leap14::BigFloat>>> {
    use crate::leap14::BigFloat;
    use crate::numeric::ScaledFloat;
    let mut exps: Vec<i64> = Vec::new();
    for row in &mdp.rewards {
        for &r in row {
            if r != 0.0 {
                exps.push(ScaledFloat::from_f64(r).exponent());
            }
        }
    }
    for v in values {
        if !v.is_zero() {
            exps.push(v.frexp_pair().1 as i64);
        }
    }
    let spread = if exps.is_empty() {
        0
    } else {
        exps.iter().max().unwrap() - exps.iter().min().unwrap()
    };
    let prec = (spread + 320).clamp(320, 2048) as usize;
    let gamma = BigFloat::from_f64(mdp.discount, prec)?;
    let mut out = Vec::with_capacity(mdp.num_states);
    for s in 0..mdp.num_states {
        let mut row_out = Vec::with_capacity(mdp.num_actions);
        for a in 0..mdp.num_actions {
            row_out.push(q_entry_exact_bf(mdp, s, a, values, prec, &gamma)?);
        }
        out.push(row_out);
    }
    Some(out)
}

fn q_values_unchecked(mdp: &Mdp, values: &[f64]) -> Option<Vec<Vec<f64>>> {
    q_values_exact(mdp, values)?
        .iter()
        .map(|row| {
            row.iter()
                .map(|q| q.to_f64().filter(|v| v.is_finite()))
                .collect::<Option<Vec<f64>>>()
        })
        .collect()
}

/// Greedy policy from exact Q values (smallest index on
/// exact ties).
fn greedy_from_q_exact(q: &[Vec<crate::leap14::BigFloat>]) -> Vec<usize> {
    q.iter()
        .map(|row| {
            let mut best = 0;
            for a in 1..row.len() {
                if row[a].cmp_total(&row[best]) == std::cmp::Ordering::Greater {
                    best = a;
                }
            }
            best
        })
        .collect()
}

/// Action values `Q(s, a) = r(s, a) + γ Σ P(s'|s, a) V(s')`
/// for a candidate value function. Ties in any derived
/// greedy policy break toward the smallest action index,
/// deterministically.
pub fn mdp_q_values(mdp: &Mdp, values: &[f64]) -> Option<Vec<Vec<f64>>> {
    mdp.validate(true)?;
    // No magnitude cap on values (proof22): a 1e200 reward
    // has an ordinary 2e200 value function; q arithmetic
    // refuses only when the true Q overflows.
    if values.len() != mdp.num_states || !finite_vec_unbounded(values) {
        return None;
    }
    q_values_unchecked(mdp, values)
}

/// Bellman optimality residual `max_s |V(s) − max_a Q(s, a)|`:
/// zero exactly at the optimal value function, and the
/// standard a-posteriori error certificate
/// (`‖V − V*‖ ≤ residual / (1 − γ)`) elsewhere.
pub fn mdp_bellman_residual(mdp: &Mdp, values: &[f64]) -> Option<f64> {
    mdp.validate(true)?;
    if values.len() != mdp.num_states || !finite_vec_unbounded(values) {
        return None;
    }
    // Form Q and the residual in BigFloat at the represented
    // inputs (proof22): in f64 the residual at the fixed
    // point V = 1e100 for reward 9e99, gamma = 0.1 read
    // exactly 0.0 although the exact residual is 1.39e83 --
    // the certificate itself was false-ready, and value
    // iteration claimed convergence on it.
    use crate::leap14::BigFloat;
    let prec = 320usize;
    let bf = |v: f64| BigFloat::from_f64(v, prec);
    let gamma = bf(mdp.discount)?;
    let mut residual = BigFloat::zero(prec)?;
    for s in 0..mdp.num_states {
        let mut best: Option<BigFloat> = None;
        for a in 0..mdp.num_actions {
            let row = &mdp.transitions[s][a];
            let mut row_sum = BigFloat::zero(prec)?;
            for &p in row {
                row_sum = row_sum.add(&bf(p.max(0.0))?)?;
            }
            if row_sum.is_zero() {
                return None;
            }
            let mut expect = BigFloat::zero(prec)?;
            for next in 0..mdp.num_states {
                let p = bf(row[next].max(0.0))?.div(&row_sum)?;
                if !p.is_zero() {
                    expect = expect.add(&p.mul(&bf(values[next])?)?)?;
                }
            }
            let q = bf(mdp.rewards[s][a])?.add(&gamma.mul(&expect)?)?;
            best = Some(match best {
                None => q,
                Some(b) => {
                    if q.cmp_total(&b) == std::cmp::Ordering::Greater {
                        q
                    } else {
                        b
                    }
                }
            });
        }
        let diff = bf(values[s])?.sub(&best?)?.abs();
        if diff.cmp_total(&residual) == std::cmp::Ordering::Greater {
            residual = diff;
        }
    }
    residual.to_f64()
}

/// LU factorisation with scaled partial pivoting and no
/// absolute pivot floor: for `A = I - gamma P` the last
/// pivot is legitimately ~`1 - gamma`, and the shared
/// solver's 1e-14 floor refused `gamma >= 1 - 1e-15`
/// outright (proof23). Singularity is judged by the
/// exact-residual refinement / BigFloat fallback in
/// [`mdp_solve`], not by pivot magnitude here.
struct LuFactor {
    lu: Vec<Vec<f64>>,
    perm: Vec<usize>,
}

fn lu_factor(a: &[Vec<f64>]) -> Option<LuFactor> {
    let n = a.len();
    let mut lu = a.to_vec();
    let mut perm: Vec<usize> = (0..n).collect();
    let mut row_scale: Vec<f64> = a
        .iter()
        .map(|r| r.iter().fold(0.0f64, |s, &x| s.max(x.abs())))
        .collect();
    if row_scale.iter().any(|&v| v == 0.0 || !v.is_finite()) {
        return None;
    }
    for col in 0..n {
        let mut pivot = col;
        let mut best = lu[col][col].abs() / row_scale[col];
        for r in (col + 1)..n {
            let cand = lu[r][col].abs() / row_scale[r];
            if cand > best {
                best = cand;
                pivot = r;
            }
        }
        if !(best > 0.0) || !best.is_finite() {
            return None;
        }
        if pivot != col {
            lu.swap(pivot, col);
            row_scale.swap(pivot, col);
            perm.swap(pivot, col);
        }
        let piv = lu[col][col];
        for r in (col + 1)..n {
            let f = lu[r][col] / piv;
            lu[r][col] = f;
            if f != 0.0 {
                for c in (col + 1)..n {
                    lu[r][c] -= f * lu[col][c];
                    if !lu[r][c].is_finite() {
                        return None;
                    }
                }
            }
        }
    }
    Some(LuFactor { lu, perm })
}

fn lu_solve(factor: &LuFactor, b: &[f64]) -> Option<Vec<f64>> {
    let n = b.len();
    let mut x: Vec<f64> = factor.perm.iter().map(|&i| b[i]).collect();
    for i in 0..n {
        for j in 0..i {
            x[i] -= factor.lu[i][j] * x[j];
        }
        if !x[i].is_finite() {
            return None;
        }
    }
    for i in (0..n).rev() {
        for j in (i + 1)..n {
            x[i] -= factor.lu[i][j] * x[j];
        }
        x[i] /= factor.lu[i][i];
        if !x[i].is_finite() {
            return None;
        }
    }
    Some(x)
}

/// Exact residual `rhs - A x` in BigFloat at the
/// represented inputs, where `A = I - gamma P_pi`
/// (`transpose = false`, policy evaluation) or its
/// transpose (discounted occupancy). Rows are clamped /
/// renormalised exactly as [`transition_prob`] does.
fn mdp_exact_residual(
    mdp: &Mdp,
    policy: &[usize],
    transpose: bool,
    rhs: &[crate::leap14::BigFloat],
    x: &[f64],
) -> Option<Vec<crate::leap14::BigFloat>> {
    use crate::leap14::BigFloat;
    let prec = 320usize;
    let bf = |v: f64| BigFloat::from_f64(v, prec);
    let gamma = bf(mdp.discount)?;
    let n = mdp.num_states;
    let row_sums: Vec<BigFloat> = (0..n)
        .map(|s| {
            let mut sum = BigFloat::zero(prec)?;
            for &p in &mdp.transitions[s][policy[s]] {
                sum = sum.add(&bf(p.max(0.0))?)?;
            }
            Some(sum)
        })
        .collect::<Option<Vec<_>>>()?;
    if row_sums.iter().any(|v| v.is_zero()) {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    if !transpose {
        for s in 0..n {
            let row = &mdp.transitions[s][policy[s]];
            let mut dot = BigFloat::zero(prec)?;
            for next in 0..n {
                if row[next] > 0.0 && x[next] != 0.0 {
                    dot = dot.add(&bf(row[next])?.mul(&bf(x[next])?)?)?;
                }
            }
            out.push(
                rhs[s]
                    .sub(&bf(x[s])?)?
                    .add(&gamma.mul(&dot.div(&row_sums[s])?)?)?,
            );
        }
    } else {
        // w_s = x_s / row_sum_s, then (P^T x)_i =
        // sum_s row_s[i] w_s.
        let w: Vec<BigFloat> = (0..n)
            .map(|s| bf(x[s])?.div(&row_sums[s]))
            .collect::<Option<Vec<_>>>()?;
        for i in 0..n {
            let mut dot = BigFloat::zero(prec)?;
            for s in 0..n {
                let p = mdp.transitions[s][policy[s]][i];
                if p > 0.0 && x[s] != 0.0 {
                    dot = dot.add(&bf(p)?.mul(&w[s])?)?;
                }
            }
            out.push(rhs[i].sub(&bf(x[i])?)?.add(&gamma.mul(&dot)?)?);
        }
    }
    Some(out)
}

/// BigFloat Gaussian elimination for the MDP system,
/// used when iterative refinement cannot converge
/// (`gamma` within a few ulps of 1, where the f64 LU
/// factors of the rounded `A` are too wrong to correct
/// from). Bounded to `n <= 80`; larger systems that
/// cannot refine refuse rather than report values with
/// uncontrolled `1 / (1 - gamma)`-amplified error.
fn mdp_solve_bigfloat(
    mdp: &Mdp,
    policy: &[usize],
    transpose: bool,
    rhs: &[crate::leap14::BigFloat],
) -> Option<Vec<f64>> {
    use crate::leap14::BigFloat;
    let n = mdp.num_states;
    if n > 80 {
        return None;
    }
    let prec = 256usize;
    let bf = |v: f64| BigFloat::from_f64(v, prec);
    let gamma = bf(mdp.discount)?;
    let mut a: Vec<Vec<BigFloat>> = Vec::with_capacity(n);
    for i in 0..n {
        let mut row = Vec::with_capacity(n);
        for j in 0..n {
            // Entry (i, j) of I - gamma P (or its transpose).
            let (s, next) = if transpose { (j, i) } else { (i, j) };
            let trans = &mdp.transitions[s][policy[s]];
            let mut row_sum = BigFloat::zero(prec)?;
            for &p in trans {
                row_sum = row_sum.add(&bf(p.max(0.0))?)?;
            }
            if row_sum.is_zero() {
                return None;
            }
            let p = bf(trans[next].max(0.0))?.div(&row_sum)?;
            let mut entry = gamma.mul(&p)?.neg();
            if i == j {
                entry = entry.add(&BigFloat::one(prec)?)?;
            }
            row.push(entry);
        }
        a.push(row);
    }
    let mut b: Vec<BigFloat> = rhs
        .iter()
        .map(|v| v.round_to(prec, crate::leap14::FloatRounding::NearestEven))
        .collect::<Option<Vec<_>>>()?;
    for col in 0..n {
        let mut pivot = col;
        for r in (col + 1)..n {
            if a[r][col].abs().cmp_total(&a[pivot][col].abs()) == std::cmp::Ordering::Greater {
                pivot = r;
            }
        }
        if a[pivot][col].is_zero() {
            return None;
        }
        if pivot != col {
            a.swap(pivot, col);
            b.swap(pivot, col);
        }
        for r in (col + 1)..n {
            if a[r][col].is_zero() {
                continue;
            }
            let f = a[r][col].div(&a[col][col])?;
            for c in col..n {
                let term = f.mul(&a[col][c])?;
                a[r][c] = a[r][c].sub(&term)?;
            }
            let term = f.mul(&b[col])?;
            b[r] = b[r].sub(&term)?;
        }
    }
    let mut x = vec![0.0; n];
    let mut x_bf: Vec<BigFloat> = (0..n)
        .map(|_| BigFloat::zero(prec))
        .collect::<Option<Vec<_>>>()?;
    for i in (0..n).rev() {
        let mut acc = b[i].clone();
        for j in (i + 1)..n {
            acc = acc.sub(&a[i][j].mul(&x_bf[j])?)?;
        }
        x_bf[i] = acc.div(&a[i][i])?;
        x[i] = x_bf[i].to_f64()?;
    }
    Some(x)
}

/// Solve an MDP linear system `(I - gamma P) x = rhs`
/// (or transposed) accurately as `gamma -> 1`: f64 LU
/// plus iterative refinement against the exact BigFloat
/// residual. Forming `A` in f64 alone amplified entry
/// rounding by `1 / (1 - gamma)` (5.5e-8 relative value
/// error at `gamma = 1 - 1e-12`, proof23).
fn mdp_solve(
    mdp: &Mdp,
    policy: &[usize],
    transpose: bool,
    rhs: &[f64],
    rhs_exact: &[crate::leap14::BigFloat],
) -> Option<Vec<f64>> {
    let n = mdp.num_states;
    let mut a = identity(n);
    for s in 0..n {
        let row = &mdp.transitions[s][policy[s]];
        let row_sum = transition_row_sum(row);
        for next in 0..n {
            let v = mdp.discount * transition_prob(row, row_sum, next);
            if transpose {
                a[next][s] -= v;
            } else {
                a[s][next] -= v;
            }
        }
    }
    let factor = match lu_factor(&a) {
        Some(f) => f,
        None => return mdp_solve_bigfloat(mdp, policy, transpose, rhs_exact),
    };
    let mut x = match lu_solve(&factor, rhs) {
        Some(v) => v,
        None => return mdp_solve_bigfloat(mdp, policy, transpose, rhs_exact),
    };
    let mut prev_dx = f64::INFINITY;
    for iter in 0..100 {
        let residual = mdp_exact_residual(mdp, policy, transpose, rhs_exact, &x)?;
        if residual.iter().all(|r| r.is_zero()) {
            return Some(x);
        }
        let residual_f64: Vec<f64> = match residual.iter().map(|r| r.to_f64()).collect() {
            Some(v) => v,
            None => break,
        };
        let dx = match lu_solve(&factor, &residual_f64) {
            Some(v) => v,
            None => break,
        };
        let dx_max = dx.iter().fold(0.0f64, |m, v| m.max(v.abs()));
        for i in 0..n {
            x[i] += dx[i];
            if !x[i].is_finite() {
                return mdp_solve_bigfloat(mdp, policy, transpose, rhs_exact);
            }
        }
        let x_max = x.iter().fold(0.0f64, |m, v| m.max(v.abs()));
        if dx_max == 0.0 || dx_max <= 4.0 * f64::EPSILON * x_max {
            return Some(x);
        }
        // Refinement stagnating: the f64 factors are too
        // wrong at this gamma; fall through to BigFloat.
        if iter >= 8 && dx_max > 0.9 * prev_dx {
            break;
        }
        prev_dx = dx_max;
    }
    mdp_solve_bigfloat(mdp, policy, transpose, rhs_exact)
}

/// Exact value of a deterministic policy, solving
/// `(I − γ P_π) V = r_π` directly. Requires `γ < 1` (at
/// `γ = 1` the system is singular for recurrent policies).
pub fn mdp_policy_evaluation(mdp: &Mdp, policy: &[usize]) -> Option<Vec<f64>> {
    mdp.validate(false)?;
    if !valid_policy(mdp, policy) {
        return None;
    }
    let rhs: Vec<f64> = (0..mdp.num_states)
        .map(|s| mdp.rewards[s][policy[s]])
        .collect();
    let rhs_exact: Vec<crate::leap14::BigFloat> = rhs
        .iter()
        .map(|v| crate::leap14::BigFloat::from_f64(*v, 320))
        .collect::<Option<Vec<_>>>()?;
    mdp_solve(mdp, policy, false, &rhs, &rhs_exact)
}

/// Outcome of an infinite-horizon MDP solver.
#[derive(Clone, Debug, PartialEq)]
pub struct MdpSolution {
    pub values: Vec<f64>,
    pub policy: Vec<usize>,
    pub iterations: usize,
    /// Bellman residual of the returned values.
    pub residual: f64,
    /// Whether the solver met its stopping criterion
    /// (value iteration: the requested tolerance; policy
    /// iteration: a stable policy) within the budget.
    pub converged: bool,
}

/// Value iteration from `V = 0`, stopping when the sup-norm
/// update falls below `tolerance · (1 − γ) / γ`-style
/// contraction bound — concretely when the Bellman residual
/// of the new iterate is at most `tolerance`. Exhausting
/// `max_iterations` returns the best iterate with
/// `converged = false`, never an unbounded loop; the
/// iterations × transitions product is work-capped.
pub fn mdp_value_iteration(
    mdp: &Mdp,
    tolerance: f64,
    max_iterations: usize,
) -> Option<MdpSolution> {
    mdp.validate(false)?;
    if !tolerance.is_finite()
        || tolerance <= 0.0
        || max_iterations == 0
        || max_iterations > MAX_MDP_ITERATIONS
        || (max_iterations as u64).checked_mul(mdp.transition_entries())? > MAX_MDP_WORK
    {
        return None;
    }
    let mut values = vec![0.0; mdp.num_states];
    let mut iterations = 0;
    let converged;
    for _ in 0..max_iterations {
        let q = q_values_exact(mdp, &values)?;
        let mut delta = 0.0f64;
        for s in 0..mdp.num_states {
            let best_q = q[s]
                .iter()
                .max_by(|a, b| a.cmp_total(b))
                .expect("at least one action");
            let best = best_q.to_f64().filter(|v| v.is_finite())?;
            delta = delta.max((best - values[s]).abs());
            values[s] = best;
        }
        iterations += 1;
        // Contraction: residual of the new iterate is at
        // most γ·delta, and ‖V − V*‖ ≤ γ·delta/(1−γ). Stop
        // there, or at an f64 fixed point (delta = 0) whose
        // exact residual may still exceed tolerance.
        if mdp.discount * delta <= tolerance || delta == 0.0 {
            break;
        }
    }
    let q = q_values_exact(mdp, &values)?;
    let residual = mdp_bellman_residual(mdp, &values)?;
    // Convergence is judged on the exact residual, not the
    // contraction bound alone (proof22).
    converged = residual <= tolerance;
    Some(MdpSolution {
        policy: greedy_from_q_exact(&q),
        values,
        iterations,
        residual,
        converged,
    })
}

/// Policy iteration: exact evaluation plus greedy
/// improvement (keeping the incumbent action on ties, which
/// guarantees finite termination) until the policy is
/// stable. Each round costs one dense solve, so the round
/// budget is work-capped against `states³ + transitions`.
pub fn mdp_policy_iteration(mdp: &Mdp, max_iterations: usize) -> Option<MdpSolution> {
    mdp.validate(false)?;
    if max_iterations == 0 || max_iterations > MAX_MDP_ITERATIONS {
        return None;
    }
    let n = mdp.num_states as u64;
    let per_round = n * n * n + mdp.transition_entries();
    if (max_iterations as u64).checked_mul(per_round)? > MAX_MDP_WORK {
        return None;
    }
    let mut policy = vec![0usize; mdp.num_states];
    let mut values = mdp_policy_evaluation(mdp, &policy)?;
    let mut iterations = 0;
    let mut converged = false;
    let mut visited: Vec<Vec<usize>> = vec![policy.clone()];
    for _ in 0..max_iterations {
        iterations += 1;
        // Exact Q values in BigFloat at the represented
        // inputs: f64 Q rounding at V ~ 1e12 hid a 0.0071
        // action gap entirely (proof23).
        use crate::leap14::BigFloat;
        let prec = 320usize;
        let bf = |v: f64| BigFloat::from_f64(v, prec);
        let gamma = bf(mdp.discount)?;
        let mut candidate = policy.clone();
        for s in 0..mdp.num_states {
            let mut best_action = policy[s];
            let mut best_q: Option<BigFloat> = None;
            let mut q_scale = values[s].abs();
            for a in 0..mdp.num_actions {
                let row = &mdp.transitions[s][a];
                let mut row_sum = BigFloat::zero(prec)?;
                let mut dot = BigFloat::zero(prec)?;
                for next in 0..mdp.num_states {
                    row_sum = row_sum.add(&bf(row[next].max(0.0))?)?;
                    if row[next] > 0.0 && values[next] != 0.0 {
                        dot = dot.add(&bf(row[next])?.mul(&bf(values[next])?)?)?;
                    }
                }
                if row_sum.is_zero() {
                    return None;
                }
                let q = bf(mdp.rewards[s][a])?.add(&gamma.mul(&dot.div(&row_sum)?)?)?;
                if let Some(qf) = q.to_f64() {
                    q_scale = q_scale.max(qf.abs());
                }
                if best_q
                    .as_ref()
                    .is_none_or(|b| q.cmp_total(b) == std::cmp::Ordering::Greater)
                {
                    best_q = Some(q);
                    best_action = a;
                }
            }
            // Switch only on a strict improvement over the
            // incumbent's value. The threshold is 64 ulps
            // of Q scale times (1 - gamma) (proof23): a
            // Q-gap left unswitched amplifies by
            // 1/(1-gamma) into value error, so at
            // gamma = 1 - 1e-12 the old unscaled threshold
            // kept a worse action with a 0.7% value error
            // and reported convergence. An absolute floor
            // is equally wrong when rewards are ~1e-13.
            let gap = best_q?.sub(&bf(values[s])?)?;
            let threshold =
                bf(64.0 * f64::EPSILON * q_scale)?.mul(&BigFloat::one(prec)?.sub(&gamma)?)?;
            if best_action != policy[s] && gap.cmp_total(&threshold) == std::cmp::Ordering::Greater
            {
                candidate[s] = best_action;
            }
        }
        if candidate == policy {
            converged = true;
            break;
        }
        if visited.contains(&candidate) {
            // Improvement cycled at rounding scale: report
            // honestly instead of looping or claiming a
            // stable policy.
            break;
        }
        visited.push(candidate.clone());
        policy = candidate;
        values = mdp_policy_evaluation(mdp, &policy)?;
    }
    let residual = mdp_bellman_residual(mdp, &values)?;
    Some(MdpSolution {
        values,
        policy,
        iterations,
        residual,
        converged,
    })
}

/// Finite-horizon solution: `stage_values[t]` is the optimal
/// value with `horizon − t` decisions remaining
/// (`stage_values[horizon]` is the terminal value), and
/// `stage_policies[t]` the optimal action at stage `t`.
#[derive(Clone, Debug, PartialEq)]
pub struct MdpFiniteHorizon {
    pub stage_values: Vec<Vec<f64>>,
    pub stage_policies: Vec<Vec<usize>>,
}

/// Backward induction for a finite horizon. This is the one
/// solver that accepts `discount = 1`.
pub fn mdp_finite_horizon(
    mdp: &Mdp,
    horizon: usize,
    terminal_values: &[f64],
) -> Option<MdpFiniteHorizon> {
    mdp.validate(true)?;
    if horizon == 0
        || horizon > MAX_MDP_HORIZON
        || terminal_values.len() != mdp.num_states
        || !finite_vec_unbounded(terminal_values)
        || (horizon as u64).checked_mul(mdp.transition_entries())? > MAX_MDP_WORK
    {
        return None;
    }
    let mut stage_values = vec![Vec::new(); horizon + 1];
    let mut stage_policies = vec![Vec::new(); horizon];
    stage_values[horizon] = terminal_values.to_vec();
    // Stage values are carried in BigFloat internally and
    // rounded only for output: f64 stage storage rounded
    // 1e16 + 1 back to 1e16 at every stage, losing the
    // accumulated reward entirely (proof24).
    let prec = 2048usize;
    let mut next_values: Vec<crate::leap14::BigFloat> = terminal_values
        .iter()
        .map(|v| crate::leap14::BigFloat::from_f64(*v, prec))
        .collect::<Option<Vec<_>>>()?;
    for t in (0..horizon).rev() {
        let q = q_values_exact_bf(mdp, &next_values)?;
        stage_policies[t] = greedy_from_q_exact(&q);
        next_values = q
            .iter()
            .map(|row| {
                row.iter()
                    .max_by(|a, b| a.cmp_total(b))
                    .expect("at least one action")
                    .clone()
            })
            .collect();
        stage_values[t] = next_values
            .iter()
            .map(|v| v.to_f64().filter(|x| x.is_finite()))
            .collect::<Option<Vec<f64>>>()?;
        if !finite_vec_unbounded(&stage_values[t]) {
            return None;
        }
    }
    Some(MdpFiniteHorizon {
        stage_values,
        stage_policies,
    })
}

/// Discounted state-occupancy measure of a policy from an
/// initial distribution: `d = μ + γ P_πᵀ d`, solved exactly.
/// Entries sum to `1 / (1 − γ)`.
pub fn mdp_discounted_occupancy(
    mdp: &Mdp,
    policy: &[usize],
    initial_distribution: &[f64],
) -> Option<Vec<f64>> {
    mdp.validate(false)?;
    if !valid_policy(mdp, policy)
        || initial_distribution.len() != mdp.num_states
        || !finite_vec(initial_distribution)
    {
        return None;
    }
    let mut sum = 0.0;
    for &p in initial_distribution {
        if p < -1e-12 || p > 1.0 + 1e-12 {
            return None;
        }
        sum += p.max(0.0);
    }
    if (sum - 1.0).abs() > 1e-9 {
        return None;
    }
    let rhs: Vec<f64> = initial_distribution
        .iter()
        .map(|p| p.max(0.0) / sum)
        .collect();
    // Exact rhs mu_i / sum(mu) in BigFloat for the
    // refinement residual (proof23, gamma -> 1).
    let rhs_exact: Vec<crate::leap14::BigFloat> = {
        use crate::leap14::BigFloat;
        let prec = 320usize;
        let mut sum_exact = BigFloat::zero(prec)?;
        for &p in initial_distribution {
            sum_exact = sum_exact.add(&BigFloat::from_f64(p.max(0.0), prec)?)?;
        }
        initial_distribution
            .iter()
            .map(|p| BigFloat::from_f64(p.max(0.0), prec)?.div(&sum_exact))
            .collect::<Option<Vec<_>>>()?
    };
    let d = mdp_solve(mdp, policy, true, &rhs, &rhs_exact)?;
    if d.iter().any(|&x| x < -1e-9) {
        return None;
    }
    Some(d.iter().map(|x| x.max(0.0)).collect())
}

/// One seeded simulation of a policy.
#[derive(Clone, Debug, PartialEq)]
pub struct MdpSimulation {
    /// `steps + 1` states, starting at the start state.
    pub states: Vec<usize>,
    /// `steps` immediate rewards collected.
    pub rewards: Vec<f64>,
    pub discounted_return: f64,
}

/// Simulate a policy for `steps` decisions from `start`,
/// sampling transitions with a caller-seeded SplitMix64 so
/// runs are reproducible. The discounted return uses the
/// MDP's discount (which may be 1 here).
pub fn mdp_simulate(
    mdp: &Mdp,
    policy: &[usize],
    start: usize,
    steps: usize,
    seed: u64,
) -> Option<MdpSimulation> {
    mdp.validate(true)?;
    if !valid_policy(mdp, policy)
        || start >= mdp.num_states
        || steps == 0
        || steps > MAX_MDP_HORIZON
    {
        return None;
    }
    let mut rng = SplitMix64(seed);
    let mut states = Vec::with_capacity(steps + 1);
    let mut rewards = Vec::with_capacity(steps);
    let mut state = start;
    // Discounted return accumulated in BigFloat: sequential
    // f64 summation lost 9999 beside a 1e16 first reward
    // (1e16 + 1 rounds to 1e16 every step, proof24), and
    // the discount power itself is exact-rounded per step.
    use crate::leap14::BigFloat;
    let prec = 640usize;
    let gamma = BigFloat::from_f64(mdp.discount, prec)?;
    let mut discount_pow = BigFloat::one(prec)?;
    let mut discounted_return = BigFloat::zero(prec)?;
    states.push(state);
    for _ in 0..steps {
        let action = policy[state];
        let reward = mdp.rewards[state][action];
        rewards.push(reward);
        discounted_return =
            discounted_return.add(&discount_pow.mul(&BigFloat::from_f64(reward, prec)?)?)?;
        discount_pow = discount_pow.mul(&gamma)?;
        let u = rng.next_f64();
        let row = &mdp.transitions[state][action];
        let row_sum = transition_row_sum(row);
        let mut cumulative = 0.0;
        let mut next = mdp.num_states - 1;
        for candidate in 0..mdp.num_states {
            cumulative += transition_prob(row, row_sum, candidate);
            if u < cumulative {
                next = candidate;
                break;
            }
        }
        state = next;
        states.push(state);
    }
    Some(MdpSimulation {
        states,
        rewards,
        discounted_return: discounted_return.to_f64().filter(|v| v.is_finite())?,
    })
}

// ----------------------------------------------------------------
// 3. Gaussian-mixture EM and k-means
// ----------------------------------------------------------------

/// Covariance structure fitted by [`gaussian_mixture_em`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GmmCovariance {
    Full,
    Diagonal,
    Spherical,
}

/// A fitted (or caller-forged) Gaussian mixture. Public
/// fields: prediction entry points revalidate weights,
/// shapes, symmetry and positive-definiteness in full, so a
/// truncated covariance is refused rather than indexed.
#[derive(Clone, Debug, PartialEq)]
pub struct GmmModel {
    pub weights: Vec<f64>,
    pub means: Vec<Vec<f64>>,
    pub covariances: Vec<Vec<Vec<f64>>>,
}

impl GmmModel {
    /// `(components, dim)` if well-formed: weights positive
    /// and summing to 1, means `k×d`, covariances `k` of
    /// `d×d` symmetric positive-definite.
    pub fn validate(&self) -> Option<(usize, usize)> {
        let k = self.weights.len();
        if k == 0
            || k > MAX_GMM_COMPONENTS
            || self.means.len() != k
            || self.covariances.len() != k
            || !finite_vec(&self.weights)
        {
            return None;
        }
        let dim = self.means.first()?.len();
        if dim == 0 || dim > MAX_GMM_DIM {
            return None;
        }
        let mut sum = 0.0;
        for &w in &self.weights {
            if w <= 0.0 || w > 1.0 {
                return None;
            }
            sum += w;
        }
        if (sum - 1.0).abs() > 1e-9 {
            return None;
        }
        for c in 0..k {
            if self.means[c].len() != dim
                || !finite_vec_unbounded(&self.means[c])
                || matrix_shape_unbounded(&self.covariances[c])? != (dim, dim)
            {
                return None;
            }
            cholesky(&self.covariances[c])?;
        }
        Some((k, dim))
    }
}

fn validate_dataset(data: &[Vec<f64>]) -> Option<(usize, usize)> {
    validate_dataset_capped(data, true)
}

/// Dataset shape/finiteness; `cap_entries` applies the
/// 1e100 magnitude cap. K-means and GMM fitting lift the
/// cap (they centre/scale first): the cap made k-means'
/// own magnitude scaling unreachable for large data and
/// refused representable fits at a huge common offset,
/// although GMM prediction was already uncapped.
fn validate_dataset_capped(data: &[Vec<f64>], cap_entries: bool) -> Option<(usize, usize)> {
    if data.is_empty() || data.len() > MAX_GMM_POINTS {
        return None;
    }
    let dim = data.first()?.len();
    if dim == 0 || dim > MAX_GMM_DIM {
        return None;
    }
    for row in data {
        if row.len() != dim
            || !(if cap_entries {
                finite_vec(row)
            } else {
                finite_vec_unbounded(row)
            })
        {
            return None;
        }
    }
    Some((data.len(), dim))
}

fn sq_distance(a: &[f64], b: &[f64]) -> Option<f64> {
    let mut s = 0.0;
    for i in 0..a.len() {
        let d = a[i] - b[i];
        s += d * d;
        if !s.is_finite() {
            return None;
        }
    }
    Some(s)
}

/// Seeded k-means++ centre choice: first centre uniform,
/// each next with probability proportional to squared
/// distance to the nearest chosen centre. Duplicate-heavy
/// data (all remaining distances zero) falls back to the
/// first unchosen point, deterministically.
fn kmeans_plus_plus(data: &[Vec<f64>], k: usize, seed: u64) -> Option<Vec<Vec<f64>>> {
    let n = data.len();
    let mut rng = SplitMix64(seed);
    let mut centres = vec![data[rng.below(n)].clone()];
    let mut nearest = vec![f64::INFINITY; n];
    while centres.len() < k {
        let last = centres.last()?.clone();
        let mut total = 0.0;
        for i in 0..n {
            nearest[i] = nearest[i].min(sq_distance(&data[i], &last)?);
            total += nearest[i];
            if !total.is_finite() {
                return None;
            }
        }
        let chosen = if total <= 0.0 {
            (0..n).find(|&i| !centres.contains(&data[i])).unwrap_or(0)
        } else {
            let mut u = rng.next_f64() * total;
            let mut pick = n - 1;
            for i in 0..n {
                u -= nearest[i];
                if u <= 0.0 {
                    pick = i;
                    break;
                }
            }
            pick
        };
        centres.push(data[chosen].clone());
    }
    Some(centres)
}

/// Outcome of [`kmeans`].
#[derive(Clone, Debug, PartialEq)]
pub struct KMeansResult {
    pub centroids: Vec<Vec<f64>>,
    pub labels: Vec<usize>,
    pub cluster_sizes: Vec<usize>,
    /// Sum of squared distances to the assigned centroid.
    pub inertia: f64,
    pub iterations: usize,
    pub converged: bool,
}

/// Lloyd's k-means with seeded k-means++ initialisation.
/// An emptied cluster is reseeded at the point farthest
/// from its centroid (the standard fix; without it a
/// duplicate-heavy dataset would strand a centroid).
/// Inertia is non-increasing across iterations.
pub fn kmeans(
    data: &[Vec<f64>],
    clusters: usize,
    max_iterations: usize,
    seed: u64,
) -> Option<KMeansResult> {
    let (n, dim) = validate_dataset_capped(data, false)?;
    if clusters == 0
        || clusters > MAX_GMM_COMPONENTS
        || clusters > n
        || max_iterations == 0
        || max_iterations > MAX_GMM_ITERATIONS
    {
        return None;
    }
    let work = (n as u64)
        .checked_mul(clusters as u64)?
        .checked_mul(dim as u64)?
        .checked_mul(max_iterations as u64)?;
    if work > MAX_GMM_WORK {
        return None;
    }
    // Centre and scale extreme-magnitude data into a
    // unit-ish range: squared distances underflowed to 0
    // at 1e-200 scale and overflowed at 1e200 scale.
    // Scaling by max_abs without centring also flushed a
    // spread of 10 beside a 1e200 common offset (every
    // point tied into one cluster, the other empty,
    // proof23), and a tiny spread beside a huge offset
    // never triggered scaling at all. Translation plus
    // uniform scaling leaves labels invariant;
    // centroids/inertia are recomputed in original units
    // at the end. (Per-dimension scaling would change
    // the Euclidean objective, so it is not used here.)
    use crate::numeric::ScaledFloat;
    let center = data[0].clone();
    let max_abs = data.iter().flatten().fold(0.0f64, |s, v| s.max(v.abs()));
    let mut max_dev = ScaledFloat::zero();
    for row in data {
        for j in 0..dim {
            let dev = ScaledFloat::from_f64(row[j])
                .sub(ScaledFloat::from_f64(center[j]))
                .abs();
            if dev.cmp_abs(max_dev) == std::cmp::Ordering::Greater {
                max_dev = dev;
            }
        }
    }
    // Also transform when a common offset dwarfs the
    // spread at moderate magnitude: data alternating
    // 1e15 / 1e15+1 took the plain path, whose sequential
    // centroid sum read 1e15 for 1e15 + 0.5 and inertia
    // 2500 for 1250 (proof24).
    let offset_dominated = !max_dev.is_zero()
        && ScaledFloat::from_f64(max_abs).cmp_abs(max_dev.mul_f64(1e6))
            == std::cmp::Ordering::Greater;
    let transformed = offset_dominated
        || max_abs > 1e100
        || (max_abs > 0.0 && max_abs < 1e-100)
        || (!max_dev.is_zero()
            && max_dev.cmp_abs(ScaledFloat::from_f64(1e-100)) == std::cmp::Ordering::Less)
        || max_dev.cmp_abs(ScaledFloat::from_f64(1e100)) == std::cmp::Ordering::Greater;
    let scale = if max_dev.is_zero() {
        ScaledFloat::from_f64(1.0)
    } else {
        max_dev
    };
    let data_original = data;
    let scaled_data: Vec<Vec<f64>>;
    let data: &[Vec<f64>] = if !transformed {
        data
    } else {
        scaled_data = data
            .iter()
            .map(|row| {
                row.iter()
                    .enumerate()
                    .map(|(j, v)| {
                        ScaledFloat::from_f64(*v)
                            .sub(ScaledFloat::from_f64(center[j]))
                            .div(scale)
                            .to_f64()
                    })
                    .collect::<Option<Vec<f64>>>()
            })
            .collect::<Option<Vec<Vec<f64>>>>()?;
        &scaled_data
    };
    let mut centroids = kmeans_plus_plus(data, clusters, seed)?;
    let mut labels = vec![usize::MAX; n];
    let mut iterations = 0;
    let mut converged = false;
    for _ in 0..max_iterations {
        iterations += 1;
        let mut changed = false;
        let mut dist_to_assigned = vec![0.0; n];
        for i in 0..n {
            let mut best = 0;
            let mut best_d = sq_distance(&data[i], &centroids[0])?;
            for c in 1..clusters {
                let d = sq_distance(&data[i], &centroids[c])?;
                if d < best_d {
                    best_d = d;
                    best = c;
                }
            }
            dist_to_assigned[i] = best_d;
            if labels[i] != best {
                labels[i] = best;
                changed = true;
            }
        }
        let mut sums = vec![vec![0.0; dim]; clusters];
        let mut sizes = vec![0usize; clusters];
        for i in 0..n {
            sizes[labels[i]] += 1;
            for j in 0..dim {
                sums[labels[i]][j] += data[i][j];
                if !sums[labels[i]][j].is_finite() {
                    return None;
                }
            }
        }
        for c in 0..clusters {
            if sizes[c] > 0 {
                for j in 0..dim {
                    centroids[c][j] = sums[c][j] / sizes[c] as f64;
                }
            } else {
                // Reseed at the worst-served point.
                let mut far = 0;
                for i in 1..n {
                    if dist_to_assigned[i] > dist_to_assigned[far] {
                        far = i;
                    }
                }
                centroids[c] = data[far].clone();
                changed = true;
            }
        }
        if !changed {
            converged = true;
            break;
        }
    }
    // Final assignment/inertia against final centroids.
    let mut inertia = 0.0;
    let mut cluster_sizes = vec![0usize; clusters];
    for i in 0..n {
        let mut best = 0;
        let mut best_d = sq_distance(&data[i], &centroids[0])?;
        for c in 1..clusters {
            let d = sq_distance(&data[i], &centroids[c])?;
            if d < best_d {
                best_d = d;
                best = c;
            }
        }
        labels[i] = best;
        cluster_sizes[best] += 1;
        inertia += best_d;
        if !inertia.is_finite() {
            return None;
        }
    }
    if transformed {
        // Recompute centroids and inertia in original units
        // from the labels: scaling by max_abs flushes small
        // coordinates (a y-spread of 1 beside x = +-1e200),
        // so the scaled-back centroid read y = 0 and the
        // inertia 0 instead of 0.5 and 1. Divide-first
        // means and scaled squared differences keep every
        // representable value; a truly overflowing inertia
        // still refuses.
        let original = data_original;
        for c in 0..clusters {
            if cluster_sizes[c] == 0 {
                for j in 0..dim {
                    centroids[c][j] = ScaledFloat::from_f64(center[j])
                        .add(scale.mul_f64(centroids[c][j]))
                        .to_f64()?;
                }
                continue;
            }
            for j in 0..dim {
                let mut sum = 0.0;
                let mut compensation = 0.0;
                for i in 0..n {
                    if labels[i] == c {
                        let term = original[i][j] / cluster_sizes[c] as f64;
                        let next = sum + term;
                        if sum.abs() >= term.abs() {
                            compensation += (sum - next) + term;
                        } else {
                            compensation += (term - next) + sum;
                        }
                        sum = next;
                    }
                }
                centroids[c][j] = sum + compensation;
                if !centroids[c][j].is_finite() {
                    return None;
                }
            }
        }
        let mut total = ScaledFloat::zero();
        for i in 0..n {
            for j in 0..dim {
                let d = ScaledFloat::from_f64(original[i][j])
                    .sub(ScaledFloat::from_f64(centroids[labels[i]][j]));
                total = total.add(d.mul(d));
            }
        }
        inertia = total.to_f64()?;
    }
    Some(KMeansResult {
        centroids,
        labels,
        cluster_sizes,
        inertia,
        iterations,
        converged,
    })
}

/// Log density of one component at a point, via Cholesky:
/// `−½(d·ln 2π + log det Σ + (x−μ)ᵀΣ⁻¹(x−μ))`. Working in
/// log space with a max-shifted log-sum-exp keeps
/// subnormal-scale covariances and far-away points finite
/// where a density-space computation would underflow to a
/// spurious zero responsibility for every component.
fn component_log_pdf(
    mean: &[f64],
    cov: &[Vec<f64>],
    point: &[f64],
) -> Option<crate::leap14::BigFloat> {
    use crate::numeric::ScaledFloat;
    let dim = mean.len();
    let (l, log_det) = cholesky(cov)?;
    // Cancellation risk: point/mean magnitudes dwarf their
    // difference (means 0 and 2e-12 at point 1e12: the
    // ScaledFloat difference rounded both to 1e12 and the
    // posterior read [0.5, 0.5] for [0.119, 0.881],
    // proof24). Form diff/forward-solve/quad in BigFloat
    // then; the ordinary path stays scaled-f64 for EM
    // speed.
    let cancellation = (0..dim).any(|i| {
        let big = ScaledFloat::from_f64(point[i].abs().max(mean[i].abs()));
        let diff = ScaledFloat::from_f64(point[i]).sub(ScaledFloat::from_f64(mean[i]));
        // Also when the quadratic form itself is huge:
        // log-pdf differences between components are O(1)
        // against quad ~1e24, far below ScaledFloat's
        // 53-bit mantissa there.
        big.exponent() > 32
            || (!big.is_zero() && (diff.is_zero() || big.exponent() - diff.exponent() > 32))
    });
    if cancellation {
        use crate::leap14::BigFloat;
        let mut exps: Vec<i64> = Vec::new();
        for i in 0..dim {
            for v in [point[i], mean[i], l[i][i]] {
                if v != 0.0 {
                    exps.push(ScaledFloat::from_f64(v).exponent());
                }
            }
        }
        let spread = if exps.is_empty() {
            0
        } else {
            exps.iter().max().unwrap() - exps.iter().min().unwrap()
        };
        let prec = (spread + 384).clamp(384, 2048) as usize;
        let bf = |v: f64| BigFloat::from_f64(v, prec);
        let mut y: Vec<BigFloat> = Vec::with_capacity(dim);
        for i in 0..dim {
            let mut s = bf(point[i])?.sub(&bf(mean[i])?)?;
            for k in 0..i {
                s = s.sub(&bf(l[i][k])?.mul(&y[k])?)?;
            }
            y.push(s.div(&bf(l[i][i])?)?);
        }
        let mut quad = BigFloat::zero(prec)?;
        for v in &y {
            quad = quad.add(&v.mul(v)?)?;
        }
        let total = bf(dim as f64 * std::f64::consts::TAU.ln() + log_det)?
            .add(&quad)?
            .mul(&bf(-0.5)?)?;
        return Some(total);
    }
    // Forward-solve L y = (x - mu) in scaled arithmetic;
    // quadratic form is ||y||^2. In f64 the quad overflowed
    // (y = 1e160 for a 1e-320 covariance) and poisoned the
    // whole mixture, although that component's contribution
    // is exactly 0 and the posterior is ordinary.
    let mut y: Vec<ScaledFloat> = Vec::with_capacity(dim);
    for i in 0..dim {
        let mut s = ScaledFloat::from_f64(point[i]).sub(ScaledFloat::from_f64(mean[i]));
        for k in 0..i {
            s = s.sub(ScaledFloat::from_f64(l[i][k]).mul(y[k]));
        }
        y.push(s.div_f64(l[i][i]));
    }
    let quad = y
        .iter()
        .fold(ScaledFloat::zero(), |acc, v| acc.add(v.mul(*v)));
    let scaled = ScaledFloat::from_f64(dim as f64 * std::f64::consts::TAU.ln() + log_det)
        .add(quad)
        .mul_f64(-0.5);
    // Convert to BigFloat exactly (mantissa * 2^exponent)
    // so posterior differences keep full precision.
    use crate::leap14::BigFloat;
    let prec = 384usize;
    if scaled.is_zero() {
        return BigFloat::zero(prec);
    }
    let (mantissa, exponent) = scaled.frexp_pair();
    BigFloat::from_f64(mantissa, prec)?.mul(&BigFloat::from_i64(2, prec)?.pow_int(exponent)?)
}

fn weighted_log_pdfs(model: &GmmModel, point: &[f64]) -> Option<Vec<crate::leap14::BigFloat>> {
    use crate::leap14::BigFloat;
    let mut out = Vec::with_capacity(model.weights.len());
    for c in 0..model.weights.len() {
        let component = component_log_pdf(&model.means[c], &model.covariances[c], point)?;
        out.push(component.add(&BigFloat::from_f64(
            model.weights[c].ln(),
            component.precision(),
        )?)?);
    }
    Some(out)
}

/// ScaledFloat log pdfs for the EM core: EM responsibilities
/// only need relative log pdfs at ordinary scales, and the
/// 53-bit rounding there is the behaviour the EM
/// convergence/best-iterate logic was tuned against
/// (BigFloat responsibilities made a reg = 1e-14 EM cycle
/// instead of converging, proof24). Prediction entry
/// points use the BigFloat form above.
fn weighted_log_pdfs_scaled(
    model: &GmmModel,
    point: &[f64],
) -> Option<Vec<crate::numeric::ScaledFloat>> {
    use crate::numeric::ScaledFloat;
    let logs = weighted_log_pdfs(model, point)?;
    Some(
        logs.iter()
            .map(|v| {
                let (mantissa, exponent) = v.frexp_pair();
                ScaledFloat::from_f64(mantissa).shifted(exponent as i64)
            })
            .collect(),
    )
}

/// Mixture log density at a point under a (revalidated)
/// model.
pub fn gmm_log_pdf(model: &GmmModel, point: &[f64]) -> Option<f64> {
    let (_, dim) = model.validate()?;
    if point.len() != dim || !finite_vec_unbounded(point) {
        return None;
    }
    // None when the log density itself is past f64 range
    // (e.g. every component ~-5e319); the posterior below
    // still answers from the scaled differences.
    log_sum_exp_big(&weighted_log_pdfs(model, point)?)?.to_f64()
}

/// Posterior component probabilities at a point; sums to 1.
pub fn gmm_predict_proba(model: &GmmModel, point: &[f64]) -> Option<Vec<f64>> {
    let (_, dim) = model.validate()?;
    if point.len() != dim || !finite_vec_unbounded(point) {
        return None;
    }
    let logs = weighted_log_pdfs(model, point)?;
    // Max-shifted normalisation on scaled differences:
    // identical far-away components have log pdfs ~-5e319
    // (unrepresentable) but posterior exactly [0.5, 0.5].
    let m = logs.iter().max_by(|a, b| a.cmp_total(b))?.clone();
    let mut exps: Vec<f64> = Vec::with_capacity(logs.len());
    for x in &logs {
        exps.push(big_exp_diff(&x.sub(&m)?));
    }
    let s: f64 = exps.iter().sum();
    if !(s > 0.0) || !s.is_finite() {
        return None;
    }
    let out: Vec<f64> = exps.iter().map(|e| e / s).collect();
    out.iter().all(|x| x.is_finite()).then_some(out)
}

/// Most probable component at a point (smallest index on
/// ties).
pub fn gmm_predict(model: &GmmModel, point: &[f64]) -> Option<usize> {
    let proba = gmm_predict_proba(model, point)?;
    let mut best = 0;
    for c in 1..proba.len() {
        if proba[c] > proba[best] {
            best = c;
        }
    }
    Some(best)
}

/// Outcome of [`gaussian_mixture_em`].
#[derive(Clone, Debug, PartialEq)]
pub struct GmmResult {
    pub model: GmmModel,
    /// `responsibilities[i][c]`: posterior of component `c`
    /// for point `i`; rows sum to 1.
    pub responsibilities: Vec<Vec<f64>>,
    pub labels: Vec<usize>,
    pub log_likelihood: f64,
    /// Log-likelihood after each E-step; non-decreasing up
    /// to the covariance-regularisation perturbation.
    pub log_likelihood_history: Vec<f64>,
    pub iterations: usize,
    pub converged: bool,
    pub bic: f64,
    pub aic: f64,
}

fn shape_covariance(full: &[Vec<f64>], kind: GmmCovariance, reg: &[f64]) -> Option<Vec<Vec<f64>>> {
    let dim = full.len();
    let mut out = vec![vec![0.0; dim]; dim];
    match kind {
        GmmCovariance::Full => {
            for i in 0..dim {
                for j in 0..dim {
                    out[i][j] = full[i][j];
                }
                out[i][i] += reg[i];
            }
        }
        GmmCovariance::Diagonal => {
            for i in 0..dim {
                out[i][i] = full[i][i] + reg[i];
            }
        }
        GmmCovariance::Spherical => {
            let trace: f64 = (0..dim).map(|i| full[i][i]).sum();
            let var = trace / dim as f64 + reg[0];
            for i in 0..dim {
                out[i][i] = var;
            }
        }
    }
    // Must end up positive-definite; a collapsed component
    // on duplicate points is rescued by `reg`, and if even
    // that underflows (reg subnormal, data huge) we refuse.
    cholesky(&out)?;
    Some(out)
}

/// Fit a Gaussian mixture by EM. Initialisation is seeded
/// k-means++ centres with the global covariance (shaped to
/// `kind`) and uniform weights, so a given seed reproduces
/// exactly. `reg_covar` is added to every covariance
/// diagonal each M-step, which keeps duplicate-point
/// components positive-definite instead of singular.
/// Convergence is a relative log-likelihood gain below
/// `tolerance`. EM finds a local optimum; try several
/// seeds and compare `log_likelihood` / `bic`.
pub fn gaussian_mixture_em(
    data: &[Vec<f64>],
    components: usize,
    kind: GmmCovariance,
    max_iterations: usize,
    tolerance: f64,
    reg_covar: f64,
    seed: u64,
) -> Option<GmmResult> {
    let (n, dim) = validate_dataset_capped(data, false)?;
    if !reg_covar.is_finite() || reg_covar <= 0.0 {
        return None;
    }
    let max_abs = data.iter().flatten().fold(0.0f64, |s, v| s.max(v.abs()));
    // Moderate common offset beside tiny spread also needs
    // centring: data alternating 1e15 / 1e15+1 ran the
    // uncentred core, whose mean read 1e15 for 1e15 + 0.5
    // with variance and log-likelihood 2x/1733 off
    // (proof24). Route those through the transform below.
    let offset_dominated = {
        use crate::numeric::ScaledFloat;
        (0..dim).any(|j| {
            let center = data[0][j];
            let mut spread = ScaledFloat::zero();
            for row in data {
                let dev = ScaledFloat::from_f64(row[j])
                    .sub(ScaledFloat::from_f64(center))
                    .abs();
                if dev.cmp_abs(spread) == std::cmp::Ordering::Greater {
                    spread = dev;
                }
            }
            !spread.is_zero()
                && ScaledFloat::from_f64(center.abs()).cmp_abs(spread.mul_f64(1e6))
                    == std::cmp::Ordering::Greater
        })
    };
    if max_abs <= MAX_ENTRY && reg_covar <= MAX_ENTRY && !offset_dominated {
        return gaussian_mixture_em_core(
            data,
            components,
            kind,
            max_iterations,
            tolerance,
            &vec![reg_covar; dim],
            seed,
        );
    }
    // Huge common offset / spread / regularisation: centre
    // on the first point and scale deviations into a
    // unit-ish range, fit there, and map the model back
    // (means centre + scale_j * mean, covariances
    // scale_i scale_j cov_ij, log-likelihood shifted by
    // -n * sum_j ln scale_j). Full/Diagonal mixtures are
    // affine-equivariant, so scaling is per-dimension
    // (proof23): one scalar scale cannot cover x-spread
    // 1e150 beside y-spread 1e-150 with reg 1e-320,
    // although cov diag(1e300, 1e-300) is representable.
    // Spherical mixtures are only uniform-scale
    // equivariant, so they keep one scalar scale.
    //
    // Each scale is at least sqrt(reg_covar) so the scaled
    // regularisation reg/scale_j^2 stays <= 1. Two attempts:
    // uncapped scales (reg_scaled may underflow to 0 in a
    // dimension whose within-component variance dwarfs
    // reg, which is then negligible), then scales capped
    // at sqrt(reg) * 1e140 so reg_scaled >= 1e-280 stays
    // representable for tight clusters whose covariance
    // is reg itself (scaling those by the full spread
    // underflowed reg_scaled and the collapsed component
    // was singular). The capped attempt is only usable
    // while transformed deviations stay within the core
    // entry cap; past that the fit still refuses rather
    // than reporting a floored covariance.
    use crate::numeric::ScaledFloat;
    let center = data[0].clone();
    let sqrt_reg = ScaledFloat::from_f64(reg_covar).sqrt();
    let mut spreads = vec![sqrt_reg; dim];
    for row in data {
        for j in 0..dim {
            let dev = ScaledFloat::from_f64(row[j])
                .sub(ScaledFloat::from_f64(center[j]))
                .abs();
            if dev.cmp_abs(spreads[j]) == std::cmp::Ordering::Greater {
                spreads[j] = dev;
            }
        }
    }
    if kind == GmmCovariance::Spherical {
        let scale = spreads
            .iter()
            .copied()
            .max_by(|a, b| a.cmp_abs(*b))
            .unwrap_or(sqrt_reg);
        spreads = vec![scale; dim];
    }
    let scale_cap = sqrt_reg.mul_f64(1e140);
    let capped: Vec<ScaledFloat> = spreads
        .iter()
        .map(|sc| {
            if sc.cmp_abs(scale_cap) == std::cmp::Ordering::Greater {
                scale_cap
            } else {
                *sc
            }
        })
        .collect();
    for scales in [spreads, capped] {
        let reg_scaled: Vec<f64> = scales
            .iter()
            .map(|sc| {
                ScaledFloat::from_f64(reg_covar)
                    .div(sc.mul(*sc))
                    .to_f64()
                    .unwrap_or(0.0)
            })
            .collect();
        let transformed: Option<Vec<Vec<f64>>> = data
            .iter()
            .map(|row| {
                row.iter()
                    .enumerate()
                    .map(|(j, v)| {
                        ScaledFloat::from_f64(*v)
                            .sub(ScaledFloat::from_f64(center[j]))
                            .div(scales[j])
                            .to_f64()
                    })
                    .collect::<Option<Vec<f64>>>()
            })
            .collect();
        let Some(transformed) = transformed else {
            continue;
        };
        let Some(mut result) = gaussian_mixture_em_core(
            &transformed,
            components,
            kind,
            max_iterations,
            tolerance,
            &reg_scaled,
            seed,
        ) else {
            continue;
        };
        // Map back; an overflowing covariance/mean here is
        // a truly unrepresentable model, so refuse rather
        // than trying the other attempt's different fit.
        for mean in result.model.means.iter_mut() {
            for j in 0..dim {
                mean[j] = ScaledFloat::from_f64(center[j])
                    .add(scales[j].mul_f64(mean[j]))
                    .to_f64()?;
            }
        }
        for cov in result.model.covariances.iter_mut() {
            for i in 0..dim {
                for j in 0..dim {
                    cov[i][j] = scales[i].mul(scales[j]).mul_f64(cov[i][j]).to_f64()?;
                }
            }
        }
        let shift = n as f64 * scales.iter().map(|sc| sc.ln_abs()).sum::<f64>();
        result.log_likelihood -= shift;
        for ll in result.log_likelihood_history.iter_mut() {
            *ll -= shift;
        }
        let cov_params = match kind {
            GmmCovariance::Full => components * dim * (dim + 1) / 2,
            GmmCovariance::Diagonal => components * dim,
            GmmCovariance::Spherical => components,
        };
        let params = (components - 1 + components * dim + cov_params) as f64;
        result.bic = params * (n as f64).ln() - 2.0 * result.log_likelihood;
        result.aic = 2.0 * params - 2.0 * result.log_likelihood;
        if !result.log_likelihood.is_finite()
            || !result.bic.is_finite()
            || !result.aic.is_finite()
            || result
                .log_likelihood_history
                .iter()
                .any(|ll| !ll.is_finite())
        {
            return None;
        }
        result.model.validate()?;
        return Some(result);
    }
    None
}

fn gaussian_mixture_em_core(
    data: &[Vec<f64>],
    components: usize,
    kind: GmmCovariance,
    max_iterations: usize,
    tolerance: f64,
    reg_covar: &[f64],
    seed: u64,
) -> Option<GmmResult> {
    let (n, dim) = validate_dataset(data)?;
    if components == 0
        || components > MAX_GMM_COMPONENTS
        || components > n
        || max_iterations == 0
        || max_iterations > MAX_GMM_ITERATIONS
        || !tolerance.is_finite()
        || tolerance <= 0.0
        || reg_covar.len() != dim
        || reg_covar
            .iter()
            .any(|r| !r.is_finite() || *r < 0.0 || *r > MAX_ENTRY)
    {
        return None;
    }
    let work = (n as u64)
        .checked_mul(components as u64)?
        .checked_mul((dim as u64) * (dim as u64))?
        .checked_mul(max_iterations as u64)?;
    if work > MAX_GMM_WORK {
        return None;
    }
    // Global mean/covariance for initialisation. Two-pass
    // (mean first) so a huge common offset does not cancel
    // catastrophically in E[x²] − E[x]².
    let mut global_mean = vec![0.0; dim];
    for row in data {
        for j in 0..dim {
            global_mean[j] += row[j] / n as f64;
        }
    }
    if !finite_vec(&global_mean) {
        return None;
    }
    let mut global_cov = vec![vec![0.0; dim]; dim];
    for row in data {
        for i in 0..dim {
            for j in 0..dim {
                global_cov[i][j] +=
                    (row[i] - global_mean[i]) * (row[j] - global_mean[j]) / n as f64;
                if !global_cov[i][j].is_finite() {
                    return None;
                }
            }
        }
    }
    let init_cov = shape_covariance(&global_cov, kind, reg_covar)?;
    let mut model = GmmModel {
        weights: vec![1.0 / components as f64; components],
        means: kmeans_plus_plus(data, components, seed)?,
        covariances: vec![init_cov; components],
    };
    let mut history: Vec<f64> = Vec::new();
    let mut responsibilities = vec![vec![0.0; components]; n];
    // Best model seen (proof22): regularised EM can peak
    // then decline, and the returned model must not be
    // worse than an earlier iterate.
    let mut best: Option<(f64, GmmModel, Vec<Vec<f64>>)> = None;
    let mut converged = false;
    let mut iterations = 0;
    for _ in 0..max_iterations {
        iterations += 1;
        // E-step.
        let mut log_likelihood = 0.0;
        for i in 0..n {
            let logs = weighted_log_pdfs_scaled(&model, &data[i])?;
            let total = log_sum_exp_scaled(&logs)?;
            log_likelihood += total.to_f64()?;
            if !log_likelihood.is_finite() {
                return None;
            }
            for c in 0..components {
                responsibilities[i][c] = scaled_exp_diff(logs[c].sub(total));
            }
        }
        let previous = history.last().copied();
        history.push(log_likelihood);
        if best.as_ref().is_none_or(|(b, _, _)| log_likelihood > *b) {
            best = Some((log_likelihood, model.clone(), responsibilities.clone()));
        }
        if let Some(prev) = previous {
            // Absolute gain (proof22): the signed test declared
            // convergence on a material log-likelihood
            // *decrease* (regularised near-singular covariances
            // make EM non-monotonic), returning a worse model
            // than the previous iterate.
            if (log_likelihood - prev).abs() <= tolerance * (1.0 + log_likelihood.abs()) {
                converged = true;
                break;
            }
        }
        // M-step.
        let mut counts = vec![0.0; components];
        for i in 0..n {
            for c in 0..components {
                counts[c] += responsibilities[i][c];
            }
        }
        for c in 0..components {
            // Floor the count so a starved component keeps a
            // positive weight and its previous mean/covariance
            // instead of dividing by zero.
            let count = counts[c].max(1e-12);
            model.weights[c] = count / n as f64;
            if counts[c] > 1e-12 {
                let mut mean = vec![0.0; dim];
                for i in 0..n {
                    let r = responsibilities[i][c];
                    if r == 0.0 {
                        continue;
                    }
                    for j in 0..dim {
                        mean[j] += r * data[i][j];
                    }
                }
                for j in 0..dim {
                    mean[j] /= count;
                }
                if !finite_vec(&mean) {
                    return None;
                }
                let mut cov = vec![vec![0.0; dim]; dim];
                for i in 0..n {
                    let r = responsibilities[i][c];
                    if r == 0.0 {
                        continue;
                    }
                    for a in 0..dim {
                        for b in 0..dim {
                            cov[a][b] +=
                                r * (data[i][a] - mean[a]) * (data[i][b] - mean[b]) / count;
                            if !cov[a][b].is_finite() {
                                return None;
                            }
                        }
                    }
                }
                model.means[c] = mean;
                model.covariances[c] = shape_covariance(&cov, kind, reg_covar)?;
            }
        }
        let weight_sum: f64 = model.weights.iter().sum();
        if !(weight_sum > 0.0) || !weight_sum.is_finite() {
            return None;
        }
        for w in &mut model.weights {
            *w /= weight_sum;
        }
    }
    let log_likelihood = *history.last()?;
    // Refresh responsibilities/labels against the final
    // model if the last step was an M-step.
    if !converged {
        let mut total_ll = 0.0;
        for i in 0..n {
            let logs = weighted_log_pdfs_scaled(&model, &data[i])?;
            let total = log_sum_exp_scaled(&logs)?;
            total_ll += total.to_f64()?;
            for c in 0..components {
                responsibilities[i][c] = scaled_exp_diff(logs[c].sub(total));
            }
        }
        if !total_ll.is_finite() {
            return None;
        }
        history.push(total_ll);
    }
    let log_likelihood = *history.last().unwrap_or(&log_likelihood);
    // Restore the best iterate if EM declined past it.
    let (model, responsibilities, log_likelihood) = match best {
        Some((best_ll, best_model, best_resp))
            if best_ll > log_likelihood + tolerance * (1.0 + best_ll.abs()) =>
        {
            history.push(best_ll);
            (best_model, best_resp, best_ll)
        }
        _ => (model, responsibilities, log_likelihood),
    };
    let labels: Vec<usize> = responsibilities
        .iter()
        .map(|row| {
            let mut best = 0;
            for c in 1..row.len() {
                if row[c] > row[best] {
                    best = c;
                }
            }
            best
        })
        .collect();
    let cov_params = match kind {
        GmmCovariance::Full => components * dim * (dim + 1) / 2,
        GmmCovariance::Diagonal => components * dim,
        GmmCovariance::Spherical => components,
    };
    let params = (components - 1 + components * dim + cov_params) as f64;
    let bic = params * (n as f64).ln() - 2.0 * log_likelihood;
    let aic = 2.0 * params - 2.0 * log_likelihood;
    if !bic.is_finite() || !aic.is_finite() {
        return None;
    }
    model.validate()?;
    Some(GmmResult {
        model,
        responsibilities,
        labels,
        log_likelihood,
        log_likelihood_history: history,
        iterations,
        converged,
        bic,
        aic,
    })
}

// ----------------------------------------------------------------
// 4. Boolean satisfiability
// ----------------------------------------------------------------

/// Conjunctive normal form over variables `1..=num_vars`;
/// a literal is a nonzero `i32` whose sign is its polarity.
/// Public fields: every entry point revalidates caps and
/// literal ranges (via `i64`, so a forged `i32::MIN`
/// literal is refused instead of overflowing on `abs`)
/// before indexing an assignment by it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cnf {
    pub num_vars: usize,
    pub clauses: Vec<Vec<i32>>,
}

impl Cnf {
    /// Total literal count if well-formed.
    pub fn validate(&self) -> Option<usize> {
        if self.num_vars > MAX_SAT_VARS || self.clauses.len() > MAX_SAT_CLAUSES {
            return None;
        }
        let mut total = 0usize;
        for clause in &self.clauses {
            if clause.len() > MAX_SAT_CLAUSE_LEN {
                return None;
            }
            total = total.checked_add(clause.len())?;
            if total > MAX_SAT_LITERALS {
                return None;
            }
            for &lit in clause {
                let var = (lit as i64).unsigned_abs();
                if lit == 0 || var > self.num_vars as u64 {
                    return None;
                }
            }
        }
        Some(total)
    }
}

/// SAT verdict. `Unknown` means the node budget ran out —
/// the formula may be either satisfiable or not, and the
/// caller should retry with a larger budget rather than
/// treat it as unsatisfiable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SatOutcome {
    /// Complete assignment; `model[v - 1]` is variable `v`.
    Satisfiable(Vec<bool>),
    Unsatisfiable,
    Unknown,
}

/// SAT result with search statistics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SatResult {
    pub outcome: SatOutcome,
    /// Branching decisions explored.
    pub nodes: u64,
}

fn effective_node_budget(requested: u64, total_literals: usize) -> Option<u64> {
    if requested == 0 || requested > MAX_SAT_NODE_BUDGET {
        return None;
    }
    // Each node scans the formula, so bound nodes ×
    // literals; a huge budget on a huge formula is trimmed
    // to the work cap instead of running for minutes.
    let per_node = (total_literals as u64).max(1);
    Some(requested.min(MAX_SAT_WORK / per_node).max(1))
}

/// Clause state under a partial assignment.
enum ClauseState {
    Satisfied,
    Conflict,
    Unit(i32),
    Open,
}

fn clause_state(clause: &[i32], assignment: &[Option<bool>]) -> ClauseState {
    let mut unassigned: Option<i32> = None;
    let mut unassigned_count = 0;
    for &lit in clause {
        let var = (lit as i64).unsigned_abs() as usize;
        match assignment[var - 1] {
            Some(value) if value == (lit > 0) => return ClauseState::Satisfied,
            Some(_) => {}
            None => {
                unassigned_count += 1;
                unassigned = Some(lit);
            }
        }
    }
    match unassigned_count {
        0 => ClauseState::Conflict,
        1 => ClauseState::Unit(unassigned.expect("one unassigned literal")),
        _ => ClauseState::Open,
    }
}

/// Unit propagation to fixpoint, plus (when `pure`) pure-
/// literal elimination. Returns `false` on conflict. Pure
/// literals are only used for satisfiability search, never
/// for counting, where they would undercount models.
fn propagate(cnf: &Cnf, assignment: &mut [Option<bool>], pure: bool) -> bool {
    loop {
        let mut progressed = false;
        for clause in &cnf.clauses {
            match clause_state(clause, assignment) {
                ClauseState::Conflict => return false,
                ClauseState::Unit(lit) => {
                    let var = (lit as i64).unsigned_abs() as usize;
                    assignment[var - 1] = Some(lit > 0);
                    progressed = true;
                }
                _ => {}
            }
        }
        if progressed {
            continue;
        }
        if !pure {
            return true;
        }
        // Polarity census over unsatisfied clauses.
        let mut seen_pos = vec![false; cnf.num_vars];
        let mut seen_neg = vec![false; cnf.num_vars];
        for clause in &cnf.clauses {
            if matches!(clause_state(clause, assignment), ClauseState::Satisfied) {
                continue;
            }
            for &lit in clause {
                let var = (lit as i64).unsigned_abs() as usize;
                if assignment[var - 1].is_none() {
                    if lit > 0 {
                        seen_pos[var - 1] = true;
                    } else {
                        seen_neg[var - 1] = true;
                    }
                }
            }
        }
        let mut assigned_pure = false;
        for var in 1..=cnf.num_vars {
            if assignment[var - 1].is_none() && seen_pos[var - 1] != seen_neg[var - 1] {
                assignment[var - 1] = Some(seen_pos[var - 1]);
                assigned_pure = true;
            }
        }
        if !assigned_pure {
            return true;
        }
    }
}

fn all_satisfied(cnf: &Cnf, assignment: &[Option<bool>]) -> bool {
    cnf.clauses
        .iter()
        .all(|c| matches!(clause_state(c, assignment), ClauseState::Satisfied))
}

/// Most-constrained unassigned variable: highest occurrence
/// count in unsatisfied clauses (smallest index on ties).
fn branching_variable(cnf: &Cnf, assignment: &[Option<bool>]) -> Option<usize> {
    let mut counts = vec![0usize; cnf.num_vars];
    for clause in &cnf.clauses {
        if matches!(clause_state(clause, assignment), ClauseState::Satisfied) {
            continue;
        }
        for &lit in clause {
            let var = (lit as i64).unsigned_abs() as usize;
            if assignment[var - 1].is_none() {
                counts[var - 1] += 1;
            }
        }
    }
    let mut best: Option<usize> = None;
    for var in 1..=cnf.num_vars {
        if assignment[var - 1].is_none()
            && counts[var - 1] > 0
            && best.is_none_or(|b| counts[var - 1] > counts[b - 1])
        {
            best = Some(var);
        }
    }
    best
}

struct Dpll<'a> {
    cnf: &'a Cnf,
    budget: u64,
    nodes: u64,
    exhausted: bool,
}

impl Dpll<'_> {
    fn solve(&mut self, assignment: &mut Vec<Option<bool>>) -> Option<Vec<bool>> {
        if !propagate(self.cnf, assignment, true) {
            return None;
        }
        if all_satisfied(self.cnf, assignment) {
            return Some(assignment.iter().map(|v| v.unwrap_or(false)).collect());
        }
        let var = branching_variable(self.cnf, assignment)?;
        if self.nodes >= self.budget {
            self.exhausted = true;
            return None;
        }
        self.nodes += 1;
        for value in [true, false] {
            let mut branch = assignment.clone();
            branch[var - 1] = Some(value);
            if let Some(model) = self.solve(&mut branch) {
                return Some(model);
            }
            if self.exhausted {
                return None;
            }
        }
        None
    }
}

/// Decide satisfiability by DPLL with unit propagation,
/// pure-literal elimination and most-constrained branching.
/// Exact, but exponential in the worst case: `node_budget`
/// bounds branching decisions (further trimmed by the
/// combined work cap) and exhaustion yields
/// [`SatOutcome::Unknown`], never a wrong verdict.
pub fn solve_sat(cnf: &Cnf, node_budget: u64) -> Option<SatResult> {
    let total = cnf.validate()?;
    let budget = effective_node_budget(node_budget, total)?;
    let mut solver = Dpll {
        cnf,
        budget,
        nodes: 0,
        exhausted: false,
    };
    let mut assignment = vec![None; cnf.num_vars];
    let model = solver.solve(&mut assignment);
    let outcome = match model {
        Some(model) => SatOutcome::Satisfiable(model),
        None if solver.exhausted => SatOutcome::Unknown,
        None => SatOutcome::Unsatisfiable,
    };
    Some(SatResult {
        outcome,
        nodes: solver.nodes,
    })
}

/// Decide satisfiability under assumption literals (each
/// must be a valid literal of the formula). The returned
/// model, if any, extends the assumptions.
pub fn solve_sat_with_assumptions(
    cnf: &Cnf,
    assumptions: &[i32],
    node_budget: u64,
) -> Option<SatResult> {
    cnf.validate()?;
    if assumptions.len() > MAX_SAT_VARS {
        return None;
    }
    let mut extended = cnf.clone();
    for &lit in assumptions {
        let var = (lit as i64).unsigned_abs();
        if lit == 0 || var > cnf.num_vars as u64 {
            return None;
        }
        extended.clauses.push(vec![lit]);
    }
    solve_sat(&extended, node_budget)
}

/// Check a complete assignment against every clause.
/// `None` for a malformed formula or wrong-length model.
pub fn verify_sat_model(cnf: &Cnf, model: &[bool]) -> Option<bool> {
    cnf.validate()?;
    if model.len() != cnf.num_vars {
        return None;
    }
    Some(cnf.clauses.iter().all(|clause| {
        clause.iter().any(|&lit| {
            let var = (lit as i64).unsigned_abs() as usize;
            model[var - 1] == (lit > 0)
        })
    }))
}

/// Exact model count, capped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SatModelCount {
    /// Number of models found, at most the caller's cap.
    pub count: u64,
    /// Whether `count` is the true total (false when the
    /// cap or the node budget stopped the count early).
    pub exact: bool,
    pub nodes: u64,
}

struct Counter<'a> {
    cnf: &'a Cnf,
    budget: u64,
    nodes: u64,
    cap: u64,
    count: u64,
    stopped: bool,
}

impl Counter<'_> {
    fn count(&mut self, assignment: &mut Vec<Option<bool>>) {
        if self.stopped {
            return;
        }
        if !propagate(self.cnf, assignment, false) {
            return;
        }
        if all_satisfied(self.cnf, assignment) {
            // Every completion of the free variables is a
            // model: add 2^free, saturating at the cap.
            let free = assignment.iter().filter(|v| v.is_none()).count();
            let room = self.cap.saturating_sub(self.count);
            if free >= 64 {
                // True addend 2^free exceeds u64::MAX >= room:
                // saturating it at u64::MAX made it equal the
                // room exactly and reported a false exact
                // count.
                self.count = self.cap;
                self.stopped = true;
            } else {
                let add = 1u64 << free;
                if add >= room {
                    self.count = self.cap;
                    if add > room {
                        self.stopped = true;
                    }
                } else {
                    self.count += add;
                }
            }
            return;
        }
        let Some(var) = branching_variable(self.cnf, assignment) else {
            return;
        };
        if self.nodes >= self.budget {
            self.stopped = true;
            return;
        }
        self.nodes += 1;
        for value in [true, false] {
            let mut branch = assignment.clone();
            branch[var - 1] = Some(value);
            self.count(&mut branch);
            if self.stopped {
                return;
            }
        }
    }
}

/// Count satisfying assignments exactly, stopping at
/// `cap` (reported with `exact = false` if the true count
/// exceeds it) or when the node budget runs out.
pub fn count_sat_models(cnf: &Cnf, cap: u64, node_budget: u64) -> Option<SatModelCount> {
    let total = cnf.validate()?;
    if cap == 0 {
        return None;
    }
    let budget = effective_node_budget(node_budget, total)?;
    let mut counter = Counter {
        cnf,
        budget,
        nodes: 0,
        cap,
        count: 0,
        stopped: false,
    };
    let mut assignment = vec![None; cnf.num_vars];
    counter.count(&mut assignment);
    Some(SatModelCount {
        count: counter.count,
        exact: !counter.stopped,
        nodes: counter.nodes,
    })
}

struct Enumerator<'a> {
    cnf: &'a Cnf,
    budget: u64,
    nodes: u64,
    limit: usize,
    models: Vec<Vec<bool>>,
    stopped: bool,
}

impl Enumerator<'_> {
    fn enumerate(&mut self, assignment: &mut Vec<Option<bool>>) {
        if self.stopped || self.models.len() >= self.limit {
            return;
        }
        if !propagate(self.cnf, assignment, false) {
            return;
        }
        if all_satisfied(self.cnf, assignment) {
            // Materialise completions of the free variables
            // in binary-counting order, up to the limit.
            let free: Vec<usize> = (0..self.cnf.num_vars)
                .filter(|&i| assignment[i].is_none())
                .collect();
            let mut mask: u64 = 0;
            loop {
                let mut model: Vec<bool> = assignment.iter().map(|v| v.unwrap_or(false)).collect();
                for (bit, &idx) in free.iter().enumerate() {
                    model[idx] = bit < 64 && (mask >> bit) & 1 == 1;
                }
                self.models.push(model);
                if self.models.len() >= self.limit {
                    return;
                }
                mask += 1;
                if free.len() < 64 && mask >= (1u64 << free.len()) {
                    return;
                }
                if free.len() >= 64 && mask == u64::MAX {
                    return;
                }
            }
        }
        let Some(var) = branching_variable(self.cnf, assignment) else {
            return;
        };
        if self.nodes >= self.budget {
            self.stopped = true;
            return;
        }
        self.nodes += 1;
        for value in [true, false] {
            let mut branch = assignment.clone();
            branch[var - 1] = Some(value);
            self.enumerate(&mut branch);
            if self.stopped || self.models.len() >= self.limit {
                return;
            }
        }
    }
}

/// Enumerate up to `limit` models. Fewer than `limit`
/// models returned means either the formula has no more or
/// the node budget ran out; compare against
/// [`count_sat_models`] if the distinction matters.
pub fn enumerate_sat_models(cnf: &Cnf, limit: usize, node_budget: u64) -> Option<Vec<Vec<bool>>> {
    let total = cnf.validate()?;
    if limit == 0 || limit > MAX_SAT_MODELS {
        return None;
    }
    let budget = effective_node_budget(node_budget, total)?;
    let mut enumerator = Enumerator {
        cnf,
        budget,
        nodes: 0,
        limit,
        models: Vec::new(),
        stopped: false,
    };
    let mut assignment = vec![None; cnf.num_vars];
    enumerator.enumerate(&mut assignment);
    Some(enumerator.models)
}

/// Decide a 2-CNF formula in linear time via implication-
/// graph strongly connected components (iterative Kosaraju,
/// so a 512-variable formula cannot overflow the stack).
/// Refuses clauses longer than two literals; an empty
/// clause is unsatisfiable, a unit clause is its own
/// implication. The model assigns each variable by the
/// topological order of its component.
pub fn solve_two_sat(cnf: &Cnf) -> Option<SatOutcome> {
    cnf.validate()?;
    if cnf.clauses.iter().any(|c| c.len() > 2) {
        return None;
    }
    let n = cnf.num_vars;
    // Node index: variable v (1-based) false = 2(v-1),
    // true = 2(v-1)+1; negation flips the low bit.
    let node = |lit: i32| -> usize {
        let var = (lit as i64).unsigned_abs() as usize;
        2 * (var - 1) + usize::from(lit > 0)
    };
    let nodes = 2 * n;
    let mut graph = vec![Vec::new(); nodes];
    let mut reverse = vec![Vec::new(); nodes];
    let add_edge =
        |from: usize, to: usize, graph: &mut Vec<Vec<usize>>, reverse: &mut Vec<Vec<usize>>| {
            graph[from].push(to);
            reverse[to].push(from);
        };
    for clause in &cnf.clauses {
        match clause.len() {
            0 => return Some(SatOutcome::Unsatisfiable),
            1 => {
                let lit = clause[0];
                add_edge(node(-lit), node(lit), &mut graph, &mut reverse);
            }
            _ => {
                let (a, b) = (clause[0], clause[1]);
                add_edge(node(-a), node(b), &mut graph, &mut reverse);
                add_edge(node(-b), node(a), &mut graph, &mut reverse);
            }
        }
    }
    // Kosaraju pass 1: finishing order, iterative DFS.
    let mut visited = vec![false; nodes];
    let mut order = Vec::with_capacity(nodes);
    for start in 0..nodes {
        if visited[start] {
            continue;
        }
        let mut stack = vec![(start, 0usize)];
        visited[start] = true;
        while let Some(&(v, idx)) = stack.last() {
            if idx < graph[v].len() {
                let next = graph[v][idx];
                stack.last_mut().expect("stack nonempty").1 += 1;
                if !visited[next] {
                    visited[next] = true;
                    stack.push((next, 0));
                }
            } else {
                order.push(v);
                stack.pop();
            }
        }
    }
    // Pass 2: components on the reversed graph, in reverse
    // finishing order; component ids increase against the
    // topological order of the implication graph.
    let mut component = vec![usize::MAX; nodes];
    let mut comp_id = 0;
    for &start in order.iter().rev() {
        if component[start] != usize::MAX {
            continue;
        }
        let mut stack = vec![start];
        component[start] = comp_id;
        while let Some(v) = stack.pop() {
            for &next in &reverse[v] {
                if component[next] == usize::MAX {
                    component[next] = comp_id;
                    stack.push(next);
                }
            }
        }
        comp_id += 1;
    }
    let mut model = vec![false; n];
    for var in 1..=n {
        let false_node = 2 * (var - 1);
        let true_node = false_node + 1;
        if component[false_node] == component[true_node] {
            return Some(SatOutcome::Unsatisfiable);
        }
        model[var - 1] = component[true_node] > component[false_node];
    }
    Some(SatOutcome::Satisfiable(model))
}

/// MaxSAT outcome: the best assignment found and whether
/// optimality was proven within the node budget.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaxSatResult {
    pub model: Vec<bool>,
    pub satisfied: usize,
    pub total_clauses: usize,
    pub optimal: bool,
    pub nodes: u64,
}

struct MaxSat<'a> {
    cnf: &'a Cnf,
    order: Vec<usize>,
    budget: u64,
    nodes: u64,
    best: usize,
    best_model: Vec<bool>,
    exhausted: bool,
}

impl MaxSat<'_> {
    fn search(&mut self, depth: usize, assignment: &mut Vec<Option<bool>>) {
        // Bound: satisfied + still-undecided clauses.
        let mut satisfied = 0;
        let mut undecided = 0;
        for clause in &self.cnf.clauses {
            match clause_state(clause, assignment) {
                ClauseState::Satisfied => satisfied += 1,
                ClauseState::Conflict => {}
                _ => undecided += 1,
            }
        }
        if satisfied + undecided <= self.best {
            return;
        }
        if depth == self.order.len() {
            if satisfied > self.best {
                self.best = satisfied;
                self.best_model = assignment.iter().map(|v| v.unwrap_or(false)).collect();
            }
            return;
        }
        if self.nodes >= self.budget {
            self.exhausted = true;
            return;
        }
        self.nodes += 1;
        let var = self.order[depth];
        for value in [true, false] {
            assignment[var - 1] = Some(value);
            self.search(depth + 1, assignment);
            assignment[var - 1] = None;
            if self.exhausted {
                return;
            }
        }
    }
}

/// Exact MaxSAT by branch-and-bound (variables ordered by
/// occurrence count; bound is satisfied + undecided
/// clauses). With an exhausted budget the incumbent is
/// returned with `optimal = false`.
pub fn max_sat(cnf: &Cnf, node_budget: u64) -> Option<MaxSatResult> {
    let total = cnf.validate()?;
    let budget = effective_node_budget(node_budget, total)?;
    let mut counts = vec![0usize; cnf.num_vars];
    for clause in &cnf.clauses {
        for &lit in clause {
            counts[(lit as i64).unsigned_abs() as usize - 1] += 1;
        }
    }
    let mut order: Vec<usize> = (1..=cnf.num_vars).collect();
    order.sort_by(|&a, &b| counts[b - 1].cmp(&counts[a - 1]).then(a.cmp(&b)));
    let mut solver = MaxSat {
        cnf,
        order,
        budget,
        nodes: 0,
        best: 0,
        best_model: vec![false; cnf.num_vars],
        exhausted: false,
    };
    // Seed the incumbent with the all-false assignment so a
    // zero-budget-exhausted run still reports honestly.
    let seed_assignment = vec![Some(false); cnf.num_vars];
    solver.best = cnf
        .clauses
        .iter()
        .filter(|c| matches!(clause_state(c, &seed_assignment), ClauseState::Satisfied))
        .count();
    let mut assignment = vec![None; cnf.num_vars];
    solver.search(0, &mut assignment);
    Some(MaxSatResult {
        model: solver.best_model,
        satisfied: solver.best,
        total_clauses: cnf.clauses.len(),
        optimal: !solver.exhausted,
        nodes: solver.nodes,
    })
}

/// Parse DIMACS CNF strictly: `c` comment lines, one
/// `p cnf <vars> <clauses>` header, integer literals with
/// `0` clause terminators, optional `%` end marker.
/// Refuses a missing/duplicate header, header counts that
/// disagree with the body, out-of-range literals (including
/// `-2147483648`), unterminated clauses, non-integer tokens,
/// and anything past the CNF caps.
pub fn cnf_from_dimacs(text: &str) -> Option<Cnf> {
    if text.len() > 4_000_000 {
        return None;
    }
    let mut header: Option<(usize, usize)> = None;
    let mut clauses: Vec<Vec<i32>> = Vec::new();
    let mut current: Vec<i32> = Vec::new();
    let mut ended = false;
    for line in text.lines() {
        // ASCII whitespace only: Unicode spaces (NBSP,
        // ideographic space, ...) are not DIMACS separators
        // and must not be trimmed/split away as if they were.
        let line = line.trim_ascii();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('c')
            && (line.len() == 1 || line[1..].starts_with(|c: char| c.is_ascii_whitespace()))
        {
            continue;
        }
        // Strict: anything but blanks/comments after the `%`
        // end marker is garbage, not silently skipped.
        if ended {
            return None;
        }
        if line == "%" {
            ended = true;
            continue;
        }
        if line.starts_with('p') {
            if header.is_some() || !clauses.is_empty() || !current.is_empty() {
                return None;
            }
            let parts: Vec<&str> = line.split_ascii_whitespace().collect();
            if parts.len() != 4 || parts[0] != "p" || parts[1] != "cnf" {
                return None;
            }
            // Digits only: usize parsing accepts a leading '+'.
            if !parts[2].bytes().all(|b| b.is_ascii_digit())
                || !parts[3].bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let vars: usize = parts[2].parse().ok()?;
            let count: usize = parts[3].parse().ok()?;
            if vars > MAX_SAT_VARS || count > MAX_SAT_CLAUSES {
                return None;
            }
            header = Some((vars, count));
            continue;
        }
        let (vars, _) = header?;
        let tokens: Vec<&str> = line.split_ascii_whitespace().collect();
        for (idx, token) in tokens.iter().enumerate() {
            let token = *token;
            if token == "%" {
                if idx + 1 != tokens.len() {
                    return None; // trailing garbage after %
                }
                ended = true;
                break;
            }
            if token.starts_with('+') || token == "-0" {
                // "-0" is not a clause terminator in canonical
                // DIMACS; it parsed as 0 and silently ended
                // the clause.
                return None;
            }
            // Parse as i64 so -2147483648 is a range refusal,
            // not a parse wrap.
            let value: i64 = token.parse().ok()?;
            if value == 0 {
                clauses.push(std::mem::take(&mut current));
                if clauses.len() > MAX_SAT_CLAUSES {
                    return None;
                }
            } else {
                if value.unsigned_abs() > vars as u64 || current.len() >= MAX_SAT_CLAUSE_LEN {
                    return None;
                }
                current.push(value as i32);
            }
        }
    }
    let (vars, count) = header?;
    if !current.is_empty() || clauses.len() != count {
        return None;
    }
    let cnf = Cnf {
        num_vars: vars,
        clauses,
    };
    cnf.validate()?;
    Some(cnf)
}

/// Format as DIMACS CNF (round-trips through
/// [`cnf_from_dimacs`]).
pub fn cnf_to_dimacs(cnf: &Cnf) -> Option<String> {
    cnf.validate()?;
    let mut out = format!("p cnf {} {}\n", cnf.num_vars, cnf.clauses.len());
    for clause in &cnf.clauses {
        for lit in clause {
            out.push_str(&format!("{lit} "));
        }
        out.push_str("0\n");
    }
    Some(out)
}

// ----------------------------------------------------------------
// 5. Persistent homology
// ----------------------------------------------------------------

/// One persistence bar: a homology class in dimension
/// `dimension` born at filtration value `birth` and dying
/// at `death` (`None` = still alive at the end of the
/// filtration — an essential class for a complete complex,
/// or a class the truncation scale cut off). Zero-length
/// bars are omitted by the constructors.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PersistenceBar {
    pub dimension: usize,
    pub birth: f64,
    pub death: Option<f64>,
}

impl PersistenceBar {
    /// `death − birth`, or `None` for an essential bar.
    /// Public fields, so a forged bar (death before birth,
    /// non-finite endpoints) is refused here too, matching
    /// every other entry point's bar validation.
    pub fn persistence(&self) -> Option<f64> {
        let death = self.death?;
        if !self.birth.is_finite() || self.birth < 0.0 || !death.is_finite() || death <= self.birth
        {
            return None;
        }
        let length = death - self.birth;
        length.is_finite().then_some(length)
    }
}

/// Persistence computation output.
#[derive(Clone, Debug, PartialEq)]
pub struct PersistenceResult {
    pub bars: Vec<PersistenceBar>,
    /// Number of simplices of each dimension in the
    /// filtration (index = dimension).
    pub simplex_counts: Vec<usize>,
}

/// Word-operation budget for boundary-matrix reduction;
/// exceeding it refuses rather than running unbounded.
const MAX_PERSISTENCE_WORK: u64 = 200_000_000;
/// Largest simplex dimension in a general filtration.
const MAX_SIMPLEX_DIM: usize = 3;
/// Largest filtration value accepted (Rips distances of
/// 1e150-scale coordinates reach ~1e151).
const MAX_PERSISTENCE_SCALE: f64 = 1e160;

fn validate_bars(bars: &[PersistenceBar]) -> Option<usize> {
    if bars.len() > MAX_PERSISTENCE_BARS {
        return None;
    }
    let mut max_dim = 0;
    for bar in bars {
        if bar.dimension > MAX_SIMPLEX_DIM
            || !bar.birth.is_finite()
            || bar.birth < 0.0
            || bar.birth > MAX_PERSISTENCE_SCALE
        {
            return None;
        }
        if let Some(death) = bar.death {
            if !death.is_finite() || death <= bar.birth || death > MAX_PERSISTENCE_SCALE {
                return None;
            }
        }
        max_dim = max_dim.max(bar.dimension);
    }
    Some(max_dim)
}

/// Persistent homology of a general simplicial filtration:
/// each entry is `(birth, vertices)` with vertices sorted
/// strictly increasing. The filtration must be valid —
/// every face of every simplex present with birth no later
/// than the simplex itself, no duplicate simplices — or the
/// input is refused (a forged complex missing a face would
/// otherwise produce meaningless bars). Reduction is the
/// standard GF(2) boundary-matrix algorithm with bitset
/// columns; ties in birth order break by dimension then
/// lexicographically, so faces always precede cofaces.
pub fn simplicial_persistence(simplices: &[(f64, Vec<usize>)]) -> Option<PersistenceResult> {
    if simplices.is_empty() || simplices.len() > MAX_PERSISTENCE_SIMPLICES {
        return None;
    }
    let mut seen: std::collections::HashMap<Vec<usize>, f64> =
        std::collections::HashMap::with_capacity(simplices.len());
    for (birth, vertices) in simplices {
        if !birth.is_finite()
            || *birth < 0.0
            || *birth > MAX_PERSISTENCE_SCALE
            || vertices.is_empty()
            || vertices.len() - 1 > MAX_SIMPLEX_DIM
            || vertices.windows(2).any(|w| w[0] >= w[1])
            || vertices.iter().any(|&v| v > MAX_PERSISTENCE_SIMPLICES)
        {
            return None;
        }
        if seen.insert(vertices.clone(), *birth).is_some() {
            return None;
        }
    }
    // Face closure with monotone births.
    for (birth, vertices) in simplices {
        if vertices.len() < 2 {
            continue;
        }
        for skip in 0..vertices.len() {
            let face: Vec<usize> = vertices
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != skip)
                .map(|(_, &v)| v)
                .collect();
            match seen.get(&face) {
                Some(&face_birth) if face_birth <= *birth => {}
                _ => return None,
            }
        }
    }
    let mut ordered: Vec<(f64, Vec<usize>)> = simplices.to_vec();
    ordered.sort_by(|a, b| {
        a.0.total_cmp(&b.0)
            .then(a.1.len().cmp(&b.1.len()))
            .then(a.1.cmp(&b.1))
    });
    let n = ordered.len();
    let max_dim = ordered.iter().map(|(_, v)| v.len() - 1).max().unwrap_or(0);
    let mut simplex_counts = vec![0usize; max_dim + 1];
    for (_, v) in &ordered {
        simplex_counts[v.len() - 1] += 1;
    }
    let index: std::collections::HashMap<&[usize], usize> = ordered
        .iter()
        .enumerate()
        .map(|(i, (_, v))| (v.as_slice(), i))
        .collect();
    let words = n.div_ceil(64);
    let mut pivot_for_low: std::collections::HashMap<usize, Vec<u64>> =
        std::collections::HashMap::new();
    let mut death_of: Vec<Option<f64>> = vec![None; n];
    let mut is_positive = vec![false; n];
    let mut work: u64 = 0;
    for j in 0..n {
        let vertices = &ordered[j].1;
        let mut column = vec![0u64; words];
        if vertices.len() >= 2 {
            for skip in 0..vertices.len() {
                let face: Vec<usize> = vertices
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != skip)
                    .map(|(_, &v)| v)
                    .collect();
                let face_idx = *index.get(face.as_slice())?;
                column[face_idx / 64] |= 1u64 << (face_idx % 64);
            }
        }
        // Reduce: while the column has a low already claimed
        // by an earlier pivot, xor that pivot in. A column
        // that survives pairs its low (born earlier) with
        // this simplex as killer; a column that vanishes
        // marks this simplex positive (it births a class).
        let mut killed = false;
        loop {
            let mut low: Option<usize> = None;
            for w in (0..words).rev() {
                if column[w] != 0 {
                    low = Some(w * 64 + (63 - column[w].leading_zeros() as usize));
                    break;
                }
            }
            let Some(low) = low else { break };
            match pivot_for_low.get(&low) {
                Some(pivot) => {
                    work = work.checked_add(words as u64)?;
                    if work > MAX_PERSISTENCE_WORK {
                        return None;
                    }
                    for w in 0..words {
                        column[w] ^= pivot[w];
                    }
                }
                None => {
                    pivot_for_low.insert(low, column);
                    death_of[low] = Some(ordered[j].0);
                    killed = true;
                    break;
                }
            }
        }
        is_positive[j] = !killed;
    }
    let mut bars = Vec::new();
    for j in 0..n {
        if !is_positive[j] {
            continue;
        }
        let birth = ordered[j].0;
        let death = death_of[j];
        if death == Some(birth) {
            continue; // zero-length bar, omitted by convention
        }
        bars.push(PersistenceBar {
            dimension: ordered[j].1.len() - 1,
            birth,
            death,
        });
    }
    bars.sort_by(|a, b| {
        a.dimension
            .cmp(&b.dimension)
            .then(a.birth.total_cmp(&b.birth))
            .then(match (a.death, b.death) {
                (Some(x), Some(y)) => x.total_cmp(&y),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            })
    });
    Some(PersistenceResult {
        bars,
        simplex_counts,
    })
}

/// Overflow-safe Euclidean distance: differences are scaled
/// by their largest magnitude before squaring, so points at
/// 1e150 scale give a finite distance where the naive sum
/// of squares overflows. Coordinates past 1e150 in
/// magnitude are refused by the caller.
fn scaled_distance(a: &[f64], b: &[f64]) -> Option<f64> {
    let mut scale = 0.0f64;
    for i in 0..a.len() {
        let d = (a[i] - b[i]).abs();
        if !d.is_finite() {
            return None;
        }
        scale = scale.max(d);
    }
    if scale == 0.0 {
        return Some(0.0);
    }
    let mut s = 0.0;
    for i in 0..a.len() {
        let t = (a[i] - b[i]) / scale;
        s += t * t;
    }
    let out = scale * s.sqrt();
    out.is_finite().then_some(out)
}

/// Vietoris–Rips persistent homology of a point cloud, up
/// to triangles (so H0/H1/H2 bars): a simplex is born at
/// the largest pairwise distance among its vertices.
/// `max_scale` truncates the filtration (simplices born
/// later are omitted; bars still alive then report
/// `death = None`). Duplicate points are allowed and merge
/// at scale 0.
pub fn vietoris_rips_persistence(
    points: &[Vec<f64>],
    max_scale: Option<f64>,
) -> Option<PersistenceResult> {
    if points.is_empty() || points.len() > MAX_RIPS_POINTS {
        return None;
    }
    let dim = points.first()?.len();
    if dim == 0 || dim > MAX_RIPS_DIM {
        return None;
    }
    for point in points {
        if point.len() != dim || point.iter().any(|x| !x.is_finite() || x.abs() > 1e150) {
            return None;
        }
    }
    if let Some(scale) = max_scale {
        if !scale.is_finite() || scale < 0.0 {
            return None;
        }
    }
    let limit = max_scale.unwrap_or(f64::INFINITY);
    let n = points.len();
    let mut dist = vec![vec![0.0; n]; n];
    for i in 0..n {
        for j in (i + 1)..n {
            let d = scaled_distance(&points[i], &points[j])?;
            dist[i][j] = d;
            dist[j][i] = d;
        }
    }
    let mut simplices: Vec<(f64, Vec<usize>)> = Vec::new();
    for i in 0..n {
        simplices.push((0.0, vec![i]));
    }
    for i in 0..n {
        for j in (i + 1)..n {
            if dist[i][j] <= limit {
                simplices.push((dist[i][j], vec![i, j]));
            }
        }
    }
    for i in 0..n {
        for j in (i + 1)..n {
            for k in (j + 1)..n {
                let birth = dist[i][j].max(dist[i][k]).max(dist[j][k]);
                if birth <= limit {
                    simplices.push((birth, vec![i, j, k]));
                }
            }
        }
    }
    if simplices.len() > MAX_PERSISTENCE_SIMPLICES {
        return None;
    }
    simplicial_persistence(&simplices)
}

/// Betti numbers at a filtration scale: `result[d]` is the
/// rank of H_d of the complex at `scale`, read off the bars
/// (alive means `birth ≤ scale < death`). Forged bars
/// (negative birth, death before birth, dimension past the
/// cap) are refused.
pub fn betti_numbers_at(bars: &[PersistenceBar], scale: f64) -> Option<Vec<usize>> {
    if !scale.is_finite() || scale < 0.0 {
        return None;
    }
    let max_dim = validate_bars(bars)?;
    let mut out = vec![0usize; max_dim + 1];
    for bar in bars {
        let alive = bar.birth <= scale && bar.death.is_none_or(|d| scale < d);
        if alive {
            out[bar.dimension] += 1;
        }
    }
    Some(out)
}

/// Total persistence in one dimension:
/// `Σ (death − birth)^power` over finite bars. Essential
/// bars are excluded (their persistence is infinite).
pub fn total_persistence(bars: &[PersistenceBar], dimension: usize, power: f64) -> Option<f64> {
    validate_bars(bars)?;
    if dimension > MAX_SIMPLEX_DIM || !power.is_finite() || power <= 0.0 {
        return None;
    }
    let mut total = 0.0;
    for bar in bars.iter().filter(|b| b.dimension == dimension) {
        if let Some(length) = bar.persistence() {
            total += length.powf(power);
            if !total.is_finite() {
                return None;
            }
        }
    }
    Some(total)
}

/// Persistence entropy in one dimension:
/// `−Σ pᵢ ln pᵢ` with `pᵢ` the share of total (power-1)
/// persistence of finite bar `i`. `None` when there is no
/// finite bar to distribute over.
pub fn persistence_entropy(bars: &[PersistenceBar], dimension: usize) -> Option<f64> {
    validate_bars(bars)?;
    if dimension > MAX_SIMPLEX_DIM {
        return None;
    }
    let lengths: Vec<f64> = bars
        .iter()
        .filter(|b| b.dimension == dimension)
        .filter_map(|b| b.persistence())
        .collect();
    if lengths.is_empty() {
        return None;
    }
    // Scale by the longest bar: the raw total overflowed to
    // inf for two 1e308 bars, refusing an entropy of ln 2.
    // Shares are scale-invariant.
    let max_length = lengths.iter().copied().fold(0.0f64, f64::max);
    if !(max_length > 0.0) || !max_length.is_finite() {
        return None;
    }
    let scaled: Vec<f64> = lengths.iter().map(|l| l / max_length).collect();
    let total: f64 = scaled.iter().sum();
    if !(total > 0.0) || !total.is_finite() {
        return None;
    }
    let mut entropy = 0.0;
    for length in scaled {
        let p = length / total;
        if p > 0.0 {
            entropy -= p * p.ln();
        }
    }
    entropy.is_finite().then_some(entropy)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(a: f64, b: f64, tol: f64) -> bool {
        (a - b).abs() <= tol
    }

    // ---- Kalman ----

    fn scalar_model() -> KalmanModel {
        KalmanModel {
            transition: vec![vec![1.0]],
            observation: vec![vec![1.0]],
            process_cov: vec![vec![0.0]],
            obs_cov: vec![vec![1.0]],
            initial_mean: vec![0.0],
            initial_cov: vec![vec![1.0]],
        }
    }

    #[test]
    fn kalman_scalar_update_exact() {
        let r = kalman_filter_smooth(&scalar_model(), &[Some(vec![2.0])]).unwrap();
        // K = P/(P+R) = 1/2, mean = 1, Joseph var = 1/2.
        assert!(approx(r.filtered_means[0][0], 1.0, 1e-12));
        assert!(approx(r.filtered_covs[0][0][0], 0.5, 1e-12));
        assert!(approx(r.smoothed_means[0][0], 1.0, 1e-12));
        // Innovation 2, S = 2, Mahalanobis^2 = 2.
        assert!(approx(r.innovation_mahalanobis_sq[0].unwrap(), 2.0, 1e-12));
        let expected_ll = -0.5 * (std::f64::consts::TAU.ln() + 2.0f64.ln() + 2.0);
        assert!(approx(r.log_likelihood, expected_ll, 1e-12));
        assert_eq!(r.observed_steps, 1);
    }

    #[test]
    fn kalman_constant_velocity_tracks_and_smooths() {
        let model = KalmanModel {
            transition: vec![vec![1.0, 1.0], vec![0.0, 1.0]],
            observation: vec![vec![1.0, 0.0]],
            process_cov: vec![vec![0.01, 0.0], vec![0.0, 0.01]],
            obs_cov: vec![vec![0.1]],
            initial_mean: vec![0.0, 0.0],
            initial_cov: vec![vec![1.0, 0.0], vec![0.0, 1.0]],
        };
        // True motion: position = t, velocity = 1.
        let obs: Vec<Option<Vec<f64>>> = (0..20)
            .map(|t| {
                if t == 10 {
                    None // missing measurement
                } else {
                    Some(vec![t as f64])
                }
            })
            .collect();
        let r = kalman_filter_smooth(&model, &obs).unwrap();
        assert_eq!(r.observed_steps, 19);
        assert!(r.innovations[10].is_none());
        let last = r.filtered_means.last().unwrap();
        assert!(approx(last[0], 19.0, 0.2), "pos {last:?}");
        assert!(approx(last[1], 1.0, 0.2), "vel {last:?}");
        // Smoother uses future data: at the missing step it
        // should be at least as close as the filter.
        let filt_err = (r.filtered_means[10][0] - 10.0).abs();
        let smooth_err = (r.smoothed_means[10][0] - 10.0).abs();
        assert!(smooth_err <= filt_err + 1e-9, "{smooth_err} vs {filt_err}");
        // Smoothed covariance never exceeds filtered (PSD
        // order implies it for the diagonal).
        for t in 0..20 {
            assert!(r.smoothed_covs[t][0][0] <= r.filtered_covs[t][0][0] + 1e-9);
            assert!(r.filtered_covs[t][0][0] >= 0.0);
        }
        assert!(r.log_likelihood.is_finite());
        // Forecast continues the motion and grows variance.
        let fc = kalman_forecast(&model, last, r.filtered_covs.last().unwrap(), 5).unwrap();
        assert!(approx(fc[4].0[0], 24.0, 0.5));
        assert!(fc[4].1[0][0] > fc[0].1[0][0]);
    }

    #[test]
    fn kalman_outlier_has_large_mahalanobis() {
        let obs = vec![Some(vec![0.0]), Some(vec![0.0]), Some(vec![50.0])];
        let mut model = scalar_model();
        model.process_cov = vec![vec![0.01]];
        let r = kalman_filter_smooth(&model, &obs).unwrap();
        assert!(r.innovation_mahalanobis_sq[2].unwrap() > 100.0);
        assert!(r.innovation_mahalanobis_sq[0].unwrap() < 1.0);
    }

    #[test]
    fn kalman_hostile_inputs_refused() {
        let obs = vec![Some(vec![1.0])];
        // Forged truncated transition row.
        let mut m = scalar_model();
        m.transition = vec![vec![]];
        assert!(kalman_filter_smooth(&m, &obs).is_none());
        // Ragged observation matrix.
        let mut m = scalar_model();
        m.observation = vec![vec![1.0, 2.0]];
        assert!(kalman_filter_smooth(&m, &obs).is_none());
        // Indefinite initial covariance.
        let mut m = scalar_model();
        m.initial_cov = vec![vec![-1.0]];
        assert!(kalman_filter_smooth(&m, &obs).is_none());
        // Asymmetric process covariance (2-D).
        let m = KalmanModel {
            transition: vec![vec![1.0, 0.0], vec![0.0, 1.0]],
            observation: vec![vec![1.0, 0.0]],
            process_cov: vec![vec![1.0, 5.0], vec![0.0, 1.0]],
            obs_cov: vec![vec![1.0]],
            initial_mean: vec![0.0, 0.0],
            initial_cov: vec![vec![1.0, 0.0], vec![0.0, 1.0]],
        };
        assert!(kalman_filter_smooth(&m, &obs).is_none());
        // Singular observation covariance.
        let mut m = scalar_model();
        m.obs_cov = vec![vec![0.0]];
        assert!(kalman_filter_smooth(&m, &obs).is_none());
        // Non-finite / overflow-magnitude observation.
        assert!(kalman_filter_smooth(&scalar_model(), &[Some(vec![f64::NAN])]).is_none());
        assert!(kalman_filter_smooth(&scalar_model(), &[Some(vec![1e308])]).is_none());
        assert!(kalman_filter_smooth(&scalar_model(), &[Some(vec![1.0, 2.0])]).is_none());
        assert!(kalman_filter_smooth(&scalar_model(), &[]).is_none());
        // Forecast with truncated covariance.
        assert!(kalman_forecast(&scalar_model(), &[0.0], &[vec![]], 3).is_none());
        assert!(kalman_forecast(&scalar_model(), &[0.0, 1.0], &[vec![1.0]], 3).is_none());
        assert!(kalman_forecast(&scalar_model(), &[0.0], &[vec![1.0]], 0).is_none());
    }

    #[test]
    fn kalman_subnormal_observation_variance() {
        // R at the subnormal floor: gain ~ 1, update lands on
        // the observation, nothing underflows to NaN.
        let mut m = scalar_model();
        m.obs_cov = vec![vec![f64::MIN_POSITIVE / 1e308]]; // ~5e-324 territory via division? may be 0
        if m.obs_cov[0][0] == 0.0 {
            m.obs_cov = vec![vec![5e-324]];
        }
        let r = kalman_filter_smooth(&m, &[Some(vec![3.0])]).unwrap();
        assert!(approx(r.filtered_means[0][0], 3.0, 1e-9));
        assert!(r.filtered_covs[0][0][0] >= 0.0);
    }

    // ---- MDP ----

    fn one_state_mdp() -> Mdp {
        Mdp {
            num_states: 1,
            num_actions: 2,
            transitions: vec![vec![vec![1.0], vec![1.0]]],
            rewards: vec![vec![1.0, 2.0]],
            discount: 0.9,
        }
    }

    fn two_state_mdp() -> Mdp {
        // State 0: stay (r=0) or move to state 1 (r=1).
        // State 1: absorbing, r=1 per step either action.
        Mdp {
            num_states: 2,
            num_actions: 2,
            transitions: vec![
                vec![vec![1.0, 0.0], vec![0.0, 1.0]],
                vec![vec![0.0, 1.0], vec![0.0, 1.0]],
            ],
            rewards: vec![vec![0.0, 1.0], vec![1.0, 1.0]],
            discount: 0.9,
        }
    }

    #[test]
    fn mdp_value_and_policy_iteration_agree() {
        let mdp = two_state_mdp();
        // V(1) = 1/(1-.9) = 10; V(0) = 1 + .9*10 = 10.
        let vi = mdp_value_iteration(&mdp, 1e-10, 10_000).unwrap();
        assert!(vi.converged);
        assert!(approx(vi.values[0], 10.0, 1e-6), "{:?}", vi.values);
        assert!(approx(vi.values[1], 10.0, 1e-6));
        assert_eq!(vi.policy[0], 1);
        assert!(vi.residual < 1e-8);
        let pi = mdp_policy_iteration(&mdp, 100).unwrap();
        assert!(pi.converged);
        assert!(approx(pi.values[0], 10.0, 1e-9));
        assert_eq!(pi.policy[0], 1);
        // Exact evaluation of the stay-forever policy: V=0.
        let v = mdp_policy_evaluation(&mdp, &[0, 0]).unwrap();
        assert!(approx(v[0], 0.0, 1e-12));
        assert!(approx(v[1], 10.0, 1e-9));
        // Residual at the optimum vanishes; elsewhere not.
        assert!(mdp_bellman_residual(&mdp, &pi.values).unwrap() < 1e-9);
        assert!(mdp_bellman_residual(&mdp, &[0.0, 0.0]).unwrap() > 0.5);
        let q = mdp_q_values(&mdp, &pi.values).unwrap();
        assert!(approx(q[0][1], 10.0, 1e-9));
        assert!(approx(q[0][0], 9.0, 1e-9));
    }

    #[test]
    fn mdp_one_state_and_finite_horizon() {
        let mdp = one_state_mdp();
        let sol = mdp_value_iteration(&mdp, 1e-12, 10_000).unwrap();
        assert!(approx(sol.values[0], 20.0, 1e-6));
        assert_eq!(sol.policy, vec![1]);
        // Occupancy sums to 1/(1-gamma) = 10.
        let occ = mdp_discounted_occupancy(&mdp, &[1], &[1.0]).unwrap();
        assert!(approx(occ[0], 10.0, 1e-9));
        // Undiscounted finite horizon: 3 steps of r=2.
        let mut undiscounted = one_state_mdp();
        undiscounted.discount = 1.0;
        let fh = mdp_finite_horizon(&undiscounted, 3, &[0.0]).unwrap();
        assert!(approx(fh.stage_values[0][0], 6.0, 1e-12));
        assert!(approx(fh.stage_values[3][0], 0.0, 1e-12));
        assert!(fh.stage_policies.iter().all(|p| p == &vec![1]));
        // But infinite-horizon solvers refuse gamma = 1.
        assert!(mdp_value_iteration(&undiscounted, 1e-9, 100).is_none());
        assert!(mdp_policy_evaluation(&undiscounted, &[1]).is_none());
    }

    #[test]
    fn mdp_simulation_reproducible() {
        let mdp = two_state_mdp();
        let a = mdp_simulate(&mdp, &[1, 0], 0, 10, 42).unwrap();
        let b = mdp_simulate(&mdp, &[1, 0], 0, 10, 42).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.states.len(), 11);
        assert_eq!(a.states[0], 0);
        assert!(a.states[1..].iter().all(|&s| s == 1));
        assert!(a.rewards.iter().all(|&r| r == 1.0));
        let expected: f64 = (0..10).map(|t| 0.9f64.powi(t)).sum();
        assert!(approx(a.discounted_return, expected, 1e-12));
    }

    #[test]
    fn mdp_hostile_inputs_refused() {
        // Forged truncated transition tensor.
        let mut m = two_state_mdp();
        m.transitions[0][0] = vec![1.0];
        assert!(mdp_value_iteration(&m, 1e-9, 100).is_none());
        let mut m = two_state_mdp();
        m.transitions.pop();
        assert!(mdp_value_iteration(&m, 1e-9, 100).is_none());
        // Non-stochastic row.
        let mut m = two_state_mdp();
        m.transitions[0][0] = vec![0.5, 0.0];
        assert!(mdp_value_iteration(&m, 1e-9, 100).is_none());
        // Negative probability.
        let mut m = two_state_mdp();
        m.transitions[0][0] = vec![1.5, -0.5];
        assert!(mdp_value_iteration(&m, 1e-9, 100).is_none());
        // Discount outside [0, 1].
        let mut m = two_state_mdp();
        m.discount = -0.1;
        assert!(mdp_finite_horizon(&m, 3, &[0.0, 0.0]).is_none());
        m.discount = f64::NAN;
        assert!(mdp_value_iteration(&m, 1e-9, 100).is_none());
        // Declared dims disagree with tensors.
        let mut m = two_state_mdp();
        m.num_states = 3;
        assert!(mdp_value_iteration(&m, 1e-9, 100).is_none());
        m = two_state_mdp();
        m.num_states = usize::MAX;
        assert!(mdp_value_iteration(&m, 1e-9, 100).is_none());
        // Bad policy / values / distribution.
        let mdp = two_state_mdp();
        assert!(mdp_policy_evaluation(&mdp, &[0]).is_none());
        assert!(mdp_policy_evaluation(&mdp, &[0, 2]).is_none());
        assert!(mdp_q_values(&mdp, &[0.0]).is_none());
        assert!(mdp_discounted_occupancy(&mdp, &[1, 0], &[0.5, 0.0]).is_none());
        assert!(mdp_simulate(&mdp, &[1, 0], 5, 10, 1).is_none());
        assert!(mdp_value_iteration(&mdp, 0.0, 100).is_none());
        assert!(mdp_value_iteration(&mdp, 1e-9, 0).is_none());
    }

    // ---- GMM / k-means ----

    fn two_clusters() -> Vec<Vec<f64>> {
        let mut data = Vec::new();
        for i in 0..40 {
            let dx = ((i % 8) as f64 - 3.5) * 0.1;
            let dy = ((i / 8) as f64 - 2.0) * 0.1;
            data.push(vec![dx, dy]);
            data.push(vec![10.0 + dx, 10.0 + dy]);
        }
        data
    }

    #[test]
    fn gmm_recovers_two_clusters() {
        let data = two_clusters();
        let r = gaussian_mixture_em(&data, 2, GmmCovariance::Full, 200, 1e-9, 1e-6, 7).unwrap();
        let mut means = r.model.means.clone();
        means.sort_by(|a, b| a[0].total_cmp(&b[0]));
        assert!(approx(means[0][0], 0.0, 0.1), "{means:?}");
        assert!(approx(means[1][0], 10.0, 0.1));
        assert!(approx(means[1][1], 10.0, 0.1));
        for w in &r.model.weights {
            assert!(approx(*w, 0.5, 0.05));
        }
        for row in &r.responsibilities {
            assert!(approx(row.iter().sum(), 1.0, 1e-9));
            assert!(row.iter().all(|x| (0.0..=1.0).contains(x)));
        }
        // Log-likelihood history (nearly) monotone.
        for pair in r.log_likelihood_history.windows(2) {
            assert!(pair[1] >= pair[0] - 1e-6, "{:?}", r.log_likelihood_history);
        }
        assert!(r.bic.is_finite() && r.aic.is_finite());
        // Prediction lands in the right component.
        let near_origin = gmm_predict(&r.model, &[0.0, 0.0]).unwrap();
        let near_far = gmm_predict(&r.model, &[10.0, 10.0]).unwrap();
        assert_ne!(near_origin, near_far);
        let proba = gmm_predict_proba(&r.model, &[0.0, 0.0]).unwrap();
        assert!(proba[near_origin] > 0.99);
        assert!(gmm_log_pdf(&r.model, &[0.0, 0.0]).unwrap().is_finite());
        // Same seed reproduces exactly.
        let r2 = gaussian_mixture_em(&data, 2, GmmCovariance::Full, 200, 1e-9, 1e-6, 7).unwrap();
        assert_eq!(r.model, r2.model);
    }

    #[test]
    fn gmm_diagonal_spherical_and_single() {
        let data: Vec<Vec<f64>> = (0..50)
            .map(|i| vec![(i as f64 - 25.0) * 0.1, ((i * 7) % 13) as f64 * 0.1])
            .collect();
        for kind in [GmmCovariance::Diagonal, GmmCovariance::Spherical] {
            let r = gaussian_mixture_em(&data, 3, kind, 200, 1e-9, 1e-6, 3).unwrap();
            assert_eq!(r.model.weights.len(), 3);
            assert!(approx(r.model.weights.iter().sum(), 1.0, 1e-9));
        }
        // One component = plain Gaussian MLE (plus reg).
        let data1: Vec<Vec<f64>> = vec![vec![1.0], vec![2.0], vec![3.0], vec![4.0]];
        let r = gaussian_mixture_em(&data1, 1, GmmCovariance::Full, 50, 1e-12, 1e-9, 0).unwrap();
        assert!(approx(r.model.means[0][0], 2.5, 1e-6));
        assert!(approx(r.model.covariances[0][0][0], 1.25, 1e-6));
    }

    #[test]
    fn gmm_duplicate_points_regularised() {
        // All points identical: covariance collapses onto the
        // regulariser instead of going singular.
        let data = vec![vec![1.0, 2.0]; 20];
        let r = gaussian_mixture_em(&data, 2, GmmCovariance::Full, 50, 1e-9, 1e-6, 1).unwrap();
        assert!(r.log_likelihood.is_finite());
        assert!(gmm_log_pdf(&r.model, &[1.0, 2.0]).unwrap().is_finite());
    }

    #[test]
    fn kmeans_clusters_and_inertia() {
        let data = two_clusters();
        let r = kmeans(&data, 2, 100, 11).unwrap();
        let mut centroids = r.centroids.clone();
        centroids.sort_by(|a, b| a[0].total_cmp(&b[0]));
        assert!(approx(centroids[0][0], 0.0, 0.1));
        assert!(approx(centroids[1][0], 10.0, 0.1));
        assert_eq!(r.cluster_sizes.iter().sum::<usize>(), data.len());
        assert!(r.cluster_sizes.iter().all(|&s| s == 40));
        assert!(r.inertia > 0.0 && r.inertia < 20.0);
        // k = n: every point its own centroid, inertia 0.
        let small = vec![vec![0.0], vec![1.0], vec![5.0]];
        let r = kmeans(&small, 3, 100, 0).unwrap();
        assert!(approx(r.inertia, 0.0, 1e-12));
    }

    #[test]
    fn gmm_hostile_inputs_refused() {
        let data = two_clusters();
        assert!(gaussian_mixture_em(&data, 0, GmmCovariance::Full, 10, 1e-9, 1e-6, 0).is_none());
        assert!(gaussian_mixture_em(&data, 81, GmmCovariance::Full, 10, 1e-9, 1e-6, 0).is_none());
        assert!(gaussian_mixture_em(&[], 1, GmmCovariance::Full, 10, 1e-9, 1e-6, 0).is_none());
        assert!(gaussian_mixture_em(&data, 2, GmmCovariance::Full, 10, 0.0, 1e-6, 0).is_none());
        assert!(gaussian_mixture_em(&data, 2, GmmCovariance::Full, 10, 1e-9, 0.0, 0).is_none());
        // Ragged / non-finite / overflow-magnitude data.
        assert!(kmeans(&[vec![0.0], vec![1.0, 2.0]], 1, 10, 0).is_none());
        assert!(kmeans(&[vec![f64::INFINITY]], 1, 10, 0).is_none());
        assert!(kmeans(&[vec![1e200], vec![0.0]], 1, 10, 0).is_none());
        assert!(kmeans(&data, 0, 10, 0).is_none());
        // Forged model: truncated covariance.
        let forged = GmmModel {
            weights: vec![1.0],
            means: vec![vec![0.0, 0.0]],
            covariances: vec![vec![vec![1.0]]],
        };
        assert!(gmm_log_pdf(&forged, &[0.0, 0.0]).is_none());
        // Forged model: weights do not sum to 1.
        let forged = GmmModel {
            weights: vec![0.3, 0.3],
            means: vec![vec![0.0], vec![1.0]],
            covariances: vec![vec![vec![1.0]], vec![vec![1.0]]],
        };
        assert!(gmm_predict(&forged, &[0.0]).is_none());
        // Forged model: indefinite covariance.
        let forged = GmmModel {
            weights: vec![1.0],
            means: vec![vec![0.0, 0.0]],
            covariances: vec![vec![vec![1.0, 2.0], vec![2.0, 1.0]]],
        };
        assert!(gmm_log_pdf(&forged, &[0.0, 0.0]).is_none());
        // Point of wrong dimension.
        let ok = GmmModel {
            weights: vec![1.0],
            means: vec![vec![0.0]],
            covariances: vec![vec![vec![1.0]]],
        };
        assert!(gmm_log_pdf(&ok, &[0.0, 0.0]).is_none());
        assert!(approx(
            gmm_log_pdf(&ok, &[0.0]).unwrap(),
            -0.5 * std::f64::consts::TAU.ln(),
            1e-12
        ));
    }

    // ---- SAT ----

    fn pigeonhole(pigeons: usize, holes: usize) -> Cnf {
        // Variable p*holes + h + 1: pigeon p in hole h.
        let var = |p: usize, h: usize| (p * holes + h + 1) as i32;
        let mut clauses = Vec::new();
        for p in 0..pigeons {
            clauses.push((0..holes).map(|h| var(p, h)).collect());
        }
        for h in 0..holes {
            for p in 0..pigeons {
                for q in (p + 1)..pigeons {
                    clauses.push(vec![-var(p, h), -var(q, h)]);
                }
            }
        }
        Cnf {
            num_vars: pigeons * holes,
            clauses,
        }
    }

    #[test]
    fn sat_solve_count_enumerate() {
        // (a or b) and (not a or b): b true, a free.
        let cnf = Cnf {
            num_vars: 2,
            clauses: vec![vec![1, 2], vec![-1, 2]],
        };
        let r = solve_sat(&cnf, 1000).unwrap();
        match &r.outcome {
            SatOutcome::Satisfiable(model) => {
                assert!(model[1]);
                assert_eq!(verify_sat_model(&cnf, model), Some(true));
            }
            other => panic!("expected sat, got {other:?}"),
        }
        let count = count_sat_models(&cnf, 100, 1000).unwrap();
        assert_eq!(count.count, 2);
        assert!(count.exact);
        let models = enumerate_sat_models(&cnf, 10, 1000).unwrap();
        assert_eq!(models.len(), 2);
        assert!(models
            .iter()
            .all(|m| verify_sat_model(&cnf, m) == Some(true)));
        // Empty formula: 2^3 models, enumeration capped.
        let empty = Cnf {
            num_vars: 3,
            clauses: vec![],
        };
        assert_eq!(count_sat_models(&empty, 100, 1000).unwrap().count, 8);
        assert_eq!(enumerate_sat_models(&empty, 5, 1000).unwrap().len(), 5);
        let capped = count_sat_models(&empty, 5, 1000).unwrap();
        assert_eq!(capped.count, 5);
        assert!(!capped.exact);
        // Empty clause is unsatisfiable; tautology is not.
        let unsat = Cnf {
            num_vars: 1,
            clauses: vec![vec![]],
        };
        assert_eq!(
            solve_sat(&unsat, 100).unwrap().outcome,
            SatOutcome::Unsatisfiable
        );
        let taut = Cnf {
            num_vars: 1,
            clauses: vec![vec![1, -1]],
        };
        assert!(matches!(
            solve_sat(&taut, 100).unwrap().outcome,
            SatOutcome::Satisfiable(_)
        ));
        assert_eq!(count_sat_models(&taut, 100, 100).unwrap().count, 2);
    }

    #[test]
    fn sat_pigeonhole_unsat_and_budget() {
        let cnf = pigeonhole(4, 3);
        assert_eq!(
            solve_sat(&cnf, 100_000).unwrap().outcome,
            SatOutcome::Unsatisfiable
        );
        assert_eq!(count_sat_models(&cnf, 100, 100_000).unwrap().count, 0);
        // A one-node budget cannot decide it: Unknown, never
        // a wrong verdict.
        assert_eq!(solve_sat(&cnf, 1).unwrap().outcome, SatOutcome::Unknown);
        // 3 pigeons, 3 holes is satisfiable (permutations).
        let cnf = pigeonhole(3, 3);
        let r = solve_sat(&cnf, 100_000).unwrap();
        match &r.outcome {
            SatOutcome::Satisfiable(model) => {
                assert_eq!(verify_sat_model(&cnf, model), Some(true))
            }
            other => panic!("expected sat, got {other:?}"),
        }
    }

    #[test]
    fn sat_assumptions_two_sat_max_sat() {
        let cnf = Cnf {
            num_vars: 2,
            clauses: vec![vec![1, 2]],
        };
        let r = solve_sat_with_assumptions(&cnf, &[-1], 100).unwrap();
        match &r.outcome {
            SatOutcome::Satisfiable(model) => assert_eq!(model, &vec![false, true]),
            other => panic!("{other:?}"),
        }
        let r = solve_sat_with_assumptions(&cnf, &[-1, -2], 100).unwrap();
        assert_eq!(r.outcome, SatOutcome::Unsatisfiable);
        assert!(solve_sat_with_assumptions(&cnf, &[3], 100).is_none());
        assert!(solve_sat_with_assumptions(&cnf, &[i32::MIN], 100).is_none());

        // 2-SAT: a -> b -> c, a true forces all true.
        let cnf = Cnf {
            num_vars: 3,
            clauses: vec![vec![1], vec![-1, 2], vec![-2, 3]],
        };
        assert_eq!(
            solve_two_sat(&cnf).unwrap(),
            SatOutcome::Satisfiable(vec![true, true, true])
        );
        let cnf = Cnf {
            num_vars: 1,
            clauses: vec![vec![1], vec![-1]],
        };
        assert_eq!(solve_two_sat(&cnf).unwrap(), SatOutcome::Unsatisfiable);
        // Longer clause refused by the 2-SAT path.
        let cnf = Cnf {
            num_vars: 3,
            clauses: vec![vec![1, 2, 3]],
        };
        assert!(solve_two_sat(&cnf).is_none());
        // Random-ish 2-SAT model verifies.
        let cnf = Cnf {
            num_vars: 4,
            clauses: vec![
                vec![1, 2],
                vec![-2, 3],
                vec![-3, -4],
                vec![4, -1],
                vec![-1, -3],
            ],
        };
        if let SatOutcome::Satisfiable(model) = solve_two_sat(&cnf).unwrap() {
            assert_eq!(verify_sat_model(&cnf, &model), Some(true));
        }

        // MaxSAT: (a), (not a), (a or b) -> optimum 2.
        let cnf = Cnf {
            num_vars: 2,
            clauses: vec![vec![1], vec![-1], vec![1, 2]],
        };
        let r = max_sat(&cnf, 1000).unwrap();
        assert_eq!(r.satisfied, 2);
        assert_eq!(r.total_clauses, 3);
        assert!(r.optimal);
        // Satisfiable formula: MaxSAT satisfies everything.
        let cnf = pigeonhole(3, 3);
        let r = max_sat(&cnf, 1_000_000).unwrap();
        assert_eq!(r.satisfied, r.total_clauses);
        assert!(r.optimal);
        assert_eq!(verify_sat_model(&cnf, &r.model), Some(true));
    }

    #[test]
    fn sat_dimacs_round_trip_and_hostile() {
        let cnf = pigeonhole(3, 2);
        let text = cnf_to_dimacs(&cnf).unwrap();
        assert_eq!(cnf_from_dimacs(&text).unwrap(), cnf);
        let parsed = cnf_from_dimacs("c comment\np cnf 2 2\n1 2 0\n-1 0\n%\n").unwrap();
        assert_eq!(parsed.clauses, vec![vec![1, 2], vec![-1]]);
        // Hostile DIMACS.
        assert!(cnf_from_dimacs("1 0\n").is_none()); // no header
        assert!(cnf_from_dimacs("p cnf 2 1\n1 2 0\n-1 0\n").is_none()); // count mismatch
        assert!(cnf_from_dimacs("p cnf 2 1\n3 0\n").is_none()); // var out of range
        assert!(cnf_from_dimacs("p cnf 2 1\n-2147483648 0\n").is_none()); // i32::MIN
        assert!(cnf_from_dimacs("p cnf 2 1\n1 2\n").is_none()); // unterminated
        assert!(cnf_from_dimacs("p cnf 2 1\n1 x 0\n").is_none()); // non-integer
        assert!(cnf_from_dimacs("p cnf 99999 1\n1 0\n").is_none()); // past cap
        assert!(cnf_from_dimacs("p cnf 2 1\np cnf 2 1\n1 0\n").is_none()); // dup header
                                                                           // Forged CNF structs.
        let forged = Cnf {
            num_vars: 2,
            clauses: vec![vec![i32::MIN]],
        };
        assert!(solve_sat(&forged, 100).is_none());
        assert!(count_sat_models(&forged, 10, 100).is_none());
        assert!(max_sat(&forged, 100).is_none());
        let forged = Cnf {
            num_vars: 1,
            clauses: vec![vec![2]],
        };
        assert!(solve_sat(&forged, 100).is_none());
        assert!(verify_sat_model(&forged, &[true]).is_none());
        assert!(solve_sat(&pigeonhole(2, 2), 0).is_none());
    }

    // ---- Persistent homology ----

    #[test]
    fn persistence_two_clusters() {
        let points = vec![
            vec![0.0, 0.0],
            vec![0.1, 0.0],
            vec![10.0, 0.0],
            vec![10.1, 0.0],
        ];
        let r = vietoris_rips_persistence(&points, None).unwrap();
        let h0: Vec<&PersistenceBar> = r.bars.iter().filter(|b| b.dimension == 0).collect();
        assert_eq!(h0.iter().filter(|b| b.death.is_none()).count(), 1);
        let mut deaths: Vec<f64> = h0.iter().filter_map(|b| b.death).collect();
        deaths.sort_by(|a, b| a.total_cmp(b));
        assert_eq!(deaths.len(), 3);
        assert!(approx(deaths[0], 0.1, 1e-12));
        assert!(approx(deaths[2], 9.9, 1e-9));
        // At scale 1 there are two components.
        assert_eq!(betti_numbers_at(&r.bars, 1.0).unwrap()[0], 2);
        assert_eq!(betti_numbers_at(&r.bars, 20.0).unwrap()[0], 1);
        assert_eq!(r.simplex_counts[0], 4);
    }

    #[test]
    fn persistence_circle_has_long_h1() {
        let points: Vec<Vec<f64>> = (0..12)
            .map(|i| {
                let t = std::f64::consts::TAU * i as f64 / 12.0;
                vec![t.cos(), t.sin()]
            })
            .collect();
        let r = vietoris_rips_persistence(&points, None).unwrap();
        let longest_h1 = r
            .bars
            .iter()
            .filter(|b| b.dimension == 1)
            .filter_map(|b| b.persistence())
            .fold(0.0, f64::max);
        assert!(longest_h1 > 0.3, "longest H1 persistence {longest_h1}");
        // Just after the cycle closes there is one loop.
        let h1 = r
            .bars
            .iter()
            .filter(|b| b.dimension == 1)
            .max_by(|a, b| {
                a.persistence()
                    .unwrap_or(0.0)
                    .total_cmp(&b.persistence().unwrap_or(0.0))
            })
            .unwrap();
        let mid = (h1.birth + h1.death.unwrap()) / 2.0;
        assert_eq!(betti_numbers_at(&r.bars, mid).unwrap()[1], 1);
        assert!(total_persistence(&r.bars, 1, 1.0).unwrap() >= longest_h1);
        assert!(persistence_entropy(&r.bars, 0).unwrap() > 0.0);
    }

    #[test]
    fn persistence_hollow_triangle_and_tetrahedron() {
        // Triangle cycle, no filled face: essential H1.
        let mut simplices: Vec<(f64, Vec<usize>)> = (0..3).map(|i| (0.0, vec![i])).collect();
        simplices.extend([(1.0, vec![0, 1]), (1.0, vec![0, 2]), (1.0, vec![1, 2])]);
        let r = simplicial_persistence(&simplices).unwrap();
        assert_eq!(betti_numbers_at(&r.bars, 5.0).unwrap(), vec![1, 1]);
        // Filling the triangle kills H1 at its birth.
        simplices.push((2.0, vec![0, 1, 2]));
        let r = simplicial_persistence(&simplices).unwrap();
        let h1: Vec<&PersistenceBar> = r.bars.iter().filter(|b| b.dimension == 1).collect();
        assert_eq!(h1.len(), 1);
        assert!(approx(h1[0].birth, 1.0, 1e-12));
        assert!(approx(h1[0].death.unwrap(), 2.0, 1e-12));
        // Tetrahedron surface: essential H2.
        let mut simplices: Vec<(f64, Vec<usize>)> = (0..4).map(|i| (0.0, vec![i])).collect();
        for i in 0..4 {
            for j in (i + 1)..4 {
                simplices.push((1.0, vec![i, j]));
            }
        }
        for skip in 0..4 {
            simplices.push((1.0, (0..4).filter(|&i| i != skip).collect::<Vec<usize>>()));
        }
        let r = simplicial_persistence(&simplices).unwrap();
        assert_eq!(betti_numbers_at(&r.bars, 5.0).unwrap(), vec![1, 0, 1]);
    }

    #[test]
    fn persistence_truncation_duplicates_and_scale() {
        // Truncated filtration: the far cluster never merges.
        let points = vec![vec![0.0], vec![0.1], vec![10.0]];
        let r = vietoris_rips_persistence(&points, Some(1.0)).unwrap();
        assert_eq!(betti_numbers_at(&r.bars, 1.0).unwrap()[0], 2);
        // Duplicate points merge at zero, no zero-length bar.
        let points = vec![vec![1.0, 1.0], vec![1.0, 1.0], vec![2.0, 1.0]];
        let r = vietoris_rips_persistence(&points, None).unwrap();
        assert!(r.bars.iter().all(|b| b.death.is_none_or(|d| d > b.birth)));
        assert_eq!(betti_numbers_at(&r.bars, 0.5).unwrap()[0], 2);
        // Huge coordinates: scaled distance stays finite.
        let points = vec![vec![0.0, 0.0], vec![1e150, 1e150]];
        let r = vietoris_rips_persistence(&points, None).unwrap();
        let death = r.bars.iter().filter_map(|b| b.death).next().unwrap();
        assert!(death.is_finite() && death > 1e150);
    }

    #[test]
    fn persistence_hostile_inputs_refused() {
        // Missing face.
        let simplices = vec![(0.0, vec![0]), (0.0, vec![1]), (1.0, vec![0, 1, 2])];
        assert!(simplicial_persistence(&simplices).is_none());
        // Face born after its coface.
        let simplices = vec![(0.0, vec![0]), (5.0, vec![1]), (1.0, vec![0, 1])];
        assert!(simplicial_persistence(&simplices).is_none());
        // Duplicate simplex, unsorted vertices, negative birth.
        let simplices = vec![(0.0, vec![0]), (0.0, vec![0])];
        assert!(simplicial_persistence(&simplices).is_none());
        let simplices = vec![(0.0, vec![1, 0])];
        assert!(simplicial_persistence(&simplices).is_none());
        let simplices = vec![(-1.0, vec![0])];
        assert!(simplicial_persistence(&simplices).is_none());
        assert!(simplicial_persistence(&[]).is_none());
        // Point cloud problems.
        assert!(vietoris_rips_persistence(&[], None).is_none());
        assert!(vietoris_rips_persistence(&[vec![0.0], vec![1.0, 2.0]], None).is_none());
        assert!(vietoris_rips_persistence(&[vec![f64::NAN]], None).is_none());
        assert!(vietoris_rips_persistence(&[vec![1e200]], None).is_none());
        assert!(vietoris_rips_persistence(&[vec![0.0]], Some(-1.0)).is_none());
        // Forged bars.
        let forged = vec![PersistenceBar {
            dimension: 0,
            birth: 2.0,
            death: Some(1.0),
        }];
        assert!(betti_numbers_at(&forged, 1.5).is_none());
        assert!(total_persistence(&forged, 0, 1.0).is_none());
        let forged = vec![PersistenceBar {
            dimension: 99,
            birth: 0.0,
            death: None,
        }];
        assert!(betti_numbers_at(&forged, 0.0).is_none());
        // Entropy/total on known bars.
        let bars = vec![
            PersistenceBar {
                dimension: 1,
                birth: 0.0,
                death: Some(1.0),
            },
            PersistenceBar {
                dimension: 1,
                birth: 0.0,
                death: Some(3.0),
            },
            PersistenceBar {
                dimension: 1,
                birth: 0.0,
                death: None,
            },
        ];
        assert!(approx(
            total_persistence(&bars, 1, 1.0).unwrap(),
            4.0,
            1e-12
        ));
        assert!(approx(
            total_persistence(&bars, 1, 2.0).unwrap(),
            10.0,
            1e-12
        ));
        let expected_entropy = -(0.25 * 0.25f64.ln() + 0.75 * 0.75f64.ln());
        assert!(approx(
            persistence_entropy(&bars, 1).unwrap(),
            expected_entropy,
            1e-12
        ));
        assert!(persistence_entropy(&bars, 0).is_none());
        assert!(total_persistence(&bars, 1, 0.0).is_none());
    }
}
