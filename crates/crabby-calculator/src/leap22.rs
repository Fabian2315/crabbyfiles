//! Leap-22 depth: tree ensembles (CART classification and
//! regression trees with Gini/entropy/MSE splits, seeded random
//! forests with out-of-bag scoring, gradient boosting for squared
//! loss, AdaBoost over weighted stumps), modern control (controllability/observability
//! matrices and ranks, Ackermann pole placement, discrete and
//! continuous LQR via the algebraic Riccati equations), exotic
//! and rates/credit finance (Black-76 swaptions,
//! par swap rate and swap PV, geometric Asian options,
//! single-barrier options by a Crank-Nicolson PDE with analytic
//! barrier hitting probabilities, Vasicek and CIR zero-coupon
//! bonds, CDS par spread from piecewise hazards, Merton
//! structural credit), epidemic and inventory models (SIR/SEIR
//! RK4 trajectories, final-size and SIS endemic equilibria, EOQ,
//! newsvendor with the normal loss
//! function, safety stock and exact Wagner-Whitin
//! lot sizing), grayscale image processing
//! (histograms, Otsu, equalisation, convolution with four border
//! modes, Gaussian/box blur, Sobel/Laplacian/sharpen, median and
//! morphology, connected components, integral image, bilinear
//! resize, MSE/PSNR/SSIM), and
//! digital filter / spectral depth (Butterworth and Chebyshev-I
//! IIR design as second-order sections by the bilinear transform,
//! frequency response and group delay, Welch PSD and coherence,
//! LPC by Levinson-Durbin, spectral centroid). None
//! duplicates Leap-2..21 (checked by grepping headers and
//! function names: the candidate areas named for this leap --
//! autodiff, RK45/stiff ODEs, simplex with Bland's rule,
//! Dijkstra/A*/max-flow/min-cost flow, Miller-Rabin/Pollard/CRT/
//! discrete logs, Black-Scholes Greeks, bond yield and
//! dimensional analysis -- already exist in Leap-7..19, so this
//! leap takes the next absent areas instead; Leap-9's RBJ biquad
//! is a single audio-cookbook section, not filter design, and
//! Leap-11's transfer-function margins are not state-space LQR).
//!
//! Pure and deterministic: no clock, OS RNG, I/O, or new
//! dependencies; randomness is seeded [`SplitMix64`]. Hostile
//! inputs -- ragged or non-finite data, sizes past the `MAX_*`
//! caps, non-PSD cost matrices, uncontrollable plants, barriers
//! already breached, forged images, unstable sections -- are
//! refused (`None`/`false`), never panics or unbounded loops;
//! every solver and search carries an explicit iteration or work
//! cap. Honest limits: tree ensembles are exact-greedy CART (no
//! histogram approximation, so row caps are modest); the
//! continuous Riccati solver integrates the differential Riccati
//! equation and refuses stiff cases it cannot settle within its
//! step cap; barrier prices are a capped PDE grid, accurate to
//! roughly grid spacing rather than analytic; CDS protection is
//! paid at period ends; image work is 8-bit grayscale only.

use crate::analysis::{normal_cdf, normal_inverse_cdf};
use crate::leap8::SplitMix64;
use crate::leap9::{window_coefficients, Window};
use crate::numeric::{fft, Complex};

// Caps: every public entry point refuses work past these bounds.
pub const MAX_TREE_ROWS: usize = 4_096;
pub const MAX_TREE_FEATURES: usize = 64;
pub const MAX_TREE_CLASSES: usize = 64;
pub const MAX_TREE_DEPTH: usize = 32;
pub const MAX_TREE_NODES: usize = 8_191;
pub const MAX_FOREST_TREES: usize = 256;
pub const MAX_BOOST_ROUNDS: usize = 512;
pub const MAX_ML_WORK: u64 = 64_000_000;
pub const MAX_CONTROL_DIM: usize = 16;
pub const MAX_CONTROL_INPUTS: usize = 8;
pub const MAX_RICCATI_ITERATIONS: usize = 100_000;
pub const MAX_FINANCE_PERIODS: usize = 512;
pub const MAX_ASIAN_FIXINGS: usize = 4_096;
pub const MAX_BARRIER_GRID: usize = 801;
pub const MAX_MODEL_STEPS: usize = 200_000;
pub const MAX_INVENTORY_PERIODS: usize = 512;
pub const MAX_IMAGE_PIXELS: usize = 1_048_576;
pub const MAX_IMAGE_DIM: usize = 4_096;
pub const MAX_KERNEL_DIM: usize = 31;
pub const MAX_FILTER_ORDER: usize = 12;
pub const MAX_SIGNAL22_LEN: usize = 65_536;
pub const MAX_LPC_ORDER: usize = 256;

fn fin(x: f64) -> bool {
    x.is_finite()
}

fn ok(x: f64) -> Option<f64> {
    fin(x).then_some(x)
}

/// `exp(log_value)` as a scaled float, so products like
/// discount * forward mean stay representable when each
/// factor separately over/underflows (rate = 1000: disc
/// underflows, forward mean overflows, price is ~spot).
fn exp_sf(log_value: f64) -> Option<crate::numeric::ScaledFloat> {
    if log_value.is_nan() {
        return None;
    }
    if log_value < -1e6 {
        // Underflows past every compensating factor the
        // callers multiply by (spot/strike/CDF terms).
        return Some(crate::numeric::ScaledFloat::zero());
    }
    if log_value > 1e6 {
        return Some(crate::numeric::ScaledFloat::from_f64(1.0).shifted(2_000_000));
    }
    let k = (log_value / std::f64::consts::LN_2).floor();
    let mantissa = (log_value - k * std::f64::consts::LN_2).exp();
    Some(crate::numeric::ScaledFloat::from_f64(mantissa).shifted(k as i64))
}

/// `exp(log_value)` for a scaled log: rate * years and
/// log-CDF terms can each pass f64 range while their sum
/// (the log of a representable price term) does not.
fn exp_sf_scaled(log_value: crate::numeric::ScaledFloat) -> Option<crate::numeric::ScaledFloat> {
    use crate::numeric::ScaledFloat;
    if !log_value.is_finite() {
        return None;
    }
    if log_value.cmp_abs(ScaledFloat::from_f64(1e6)) == std::cmp::Ordering::Less {
        return exp_sf(log_value.to_f64()?);
    }
    if log_value.is_negative() {
        Some(ScaledFloat::zero())
    } else {
        Some(ScaledFloat::from_f64(1.0).shifted(2_000_000))
    }
}

/// `ln Phi(z)` as a scaled float. For z <= -10 the Mills
/// asymptotic series (alternating, terms decreasing until
/// far past f64 resolution at |z| >= 10) in scaled
/// arithmetic: Phi(-40) ~ 3.7e-350 underflows f64, but a
/// compensating discounted face e^800 makes the product
/// an ordinary price term.
fn log_normal_cdf_scaled(z: crate::numeric::ScaledFloat) -> crate::numeric::ScaledFloat {
    use crate::numeric::ScaledFloat;
    let z_f64 = z.to_f64().unwrap_or(if z.is_negative() {
        f64::NEG_INFINITY
    } else {
        f64::INFINITY
    });
    if z_f64 > -10.0 {
        return ScaledFloat::from_f64(normal_cdf(z_f64.min(40.0)).ln());
    }
    // ln Phi(z) = -z^2/2 - ln|z| - (1/2) ln(2 pi)
    //             + ln(1 - 1/z^2 + 3/z^4 - 15/z^6 + ...)
    let inv2 = ScaledFloat::from_f64(1.0)
        .div(z.mul(z))
        .to_f64()
        .unwrap_or(0.0);
    let mut series = 1.0;
    let mut term = 1.0;
    for k in 1..100usize {
        term *= -((2 * k - 1) as f64) * inv2;
        series += term;
        if term.abs() < 1e-18 {
            break;
        }
    }
    z.mul(z).mul_f64(-0.5).sub(ScaledFloat::from_f64(
        z.ln_abs() + 0.5 * std::f64::consts::TAU.ln() - series.ln(),
    ))
}

/// Phi(d2 + sd) - Phi(d2) by composite Simpson on the pdf,
/// in scaled arithmetic so a pdf past f64 underflow can
/// still compensate a huge discounted term. Callers gate
/// on sd < 0.25 and sd * |d2| < 1, the regime where the
/// two price terms cancel (ATM tiny vol) and where the
/// pdf varies slowly enough across panels for Simpson.
fn scaled_cdf_diff(
    d2: crate::numeric::ScaledFloat,
    sd: crate::numeric::ScaledFloat,
) -> Option<crate::numeric::ScaledFloat> {
    use crate::numeric::ScaledFloat;
    let panels = 64usize;
    let pdf = |z: ScaledFloat| {
        exp_sf_scaled(
            z.mul(z)
                .mul_f64(-0.5)
                .sub(ScaledFloat::from_f64(0.5 * std::f64::consts::TAU.ln())),
        )
    };
    let mut sum = pdf(d2)?.add(pdf(d2.add(sd))?);
    for i in 1..panels {
        let weight = if i % 2 == 1 { 4.0 } else { 2.0 };
        let z = d2.add(sd.mul_f64(i as f64 / panels as f64));
        sum = sum.add(pdf(z)?.mul_f64(weight));
    }
    Some(sum.mul(sd).div_f64(3.0 * panels as f64))
}

/// exp(ln_ratio) - 1 as a scaled float, expm1-accurate
/// when the ratio is near 1 (the ATM case, where the
/// difference form's (r - 1) N(d2) term must not round
/// to 0).
fn scaled_expm1(ln_ratio: crate::numeric::ScaledFloat) -> Option<crate::numeric::ScaledFloat> {
    use crate::numeric::ScaledFloat;
    if ln_ratio.cmp_abs(ScaledFloat::from_f64(0.5)) == std::cmp::Ordering::Less {
        Some(ScaledFloat::from_f64(ln_ratio.to_f64()?.exp_m1()))
    } else {
        Some(exp_sf_scaled(ln_ratio)?.sub(ScaledFloat::from_f64(1.0)))
    }
}

fn all_finite(xs: &[f64]) -> bool {
    xs.iter().all(|v| v.is_finite())
}

/// Standard normal pdf.
fn norm_pdf(z: f64) -> f64 {
    (-0.5 * z * z).exp() / std::f64::consts::TAU.sqrt()
}

/// Inverse normal CDF (Acklam's rational approximation via
/// [`normal_inverse_cdf`]); `p` in `(0, 1)`. Bisection on the
/// CDF over a (-10, 10) bracket silently clamped tail
/// quantiles: z(5e-324) is about -38.3, not -8.4.
fn norm_quantile(p: f64) -> Option<f64> {
    normal_inverse_cdf(p).filter(|z| fin(*z))
}

/// Standard normal survival function `Q(z) = 1 - CDF(z)`,
/// with relative accuracy in the tail: for z >= 0 the Mills
/// ratio continued fraction `Q(z) = pdf(z) / (z + 1/(z +
/// 2/(z + 3/(...))))` (modified Lentz), never `1 - CDF`
/// cancellation.
fn norm_sf(z: f64) -> f64 {
    if z < 0.0 {
        return 1.0 - norm_sf(-z);
    }
    if z > 40.0 {
        return 0.0;
    }
    if z < 2.0 {
        // 0.5 * erfc(z/sqrt(2)) via the erf Taylor series.
        let x = z / std::f64::consts::SQRT_2;
        let mut term = x;
        let mut sum = x;
        for n in 1..=100u32 {
            term *= -x * x / n as f64;
            let add = term / (2 * n + 1) as f64;
            sum += add;
            if add.abs() <= sum.abs() * 1e-18 {
                break;
            }
        }
        return 0.5 * (1.0 - (2.0 / std::f64::consts::PI.sqrt()) * sum);
    }
    // Mills ratio R(z) = Q/pdf = 1/(z + 1/(z + 2/(z + ...)))
    // by backward recurrence; at z >= 2 a hundred levels are
    // far past f64 convergence.
    let mut r = 0.0f64;
    for k in (1..=100u32).rev() {
        let a = if k == 1 { 1.0 } else { (k - 1) as f64 };
        r = a / (z + r);
    }
    norm_pdf(z) * r
}

fn rng_below(rng: &mut SplitMix64, n: usize) -> usize {
    // n >= 1 at every call site.
    (rng.next_u64() % n as u64) as usize
}

// ---------------------------------------------------------------------
// Tree ensembles: CART, random forest, gradient boosting, AdaBoost
// ---------------------------------------------------------------------

/// Split criterion for classification trees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeCriterion {
    /// Gini impurity `1 - sum p_k^2`.
    Gini,
    /// Shannon entropy in bits.
    Entropy,
}

/// Hyperparameters shared by the tree builders.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TreeParams {
    /// Maximum depth (root is depth 0); `None` grows to
    /// [`MAX_TREE_DEPTH`], the same cap an explicit depth
    /// is held to (unbounded depth memorises alternating
    /// labels one sample per node).
    pub max_depth: Option<usize>,
    /// A node with fewer samples is not split.
    pub min_samples_split: usize,
    /// Each child of a split needs at least this many samples.
    pub min_samples_leaf: usize,
    /// Features considered per split (`None` = all). Subsampling
    /// is seeded, as in random forests.
    pub max_features: Option<usize>,
    /// Classification split criterion (ignored by regressors).
    pub criterion: TreeCriterion,
}

impl Default for TreeParams {
    fn default() -> Self {
        TreeParams {
            max_depth: None,
            min_samples_split: 2,
            min_samples_leaf: 1,
            max_features: None,
            criterion: TreeCriterion::Gini,
        }
    }
}

/// Split threshold between adjacent sorted values `v < next`.
/// The midpoint can round onto `next` when the values are a
/// few ulps apart (1+ulp and 1+2ulp), which put both rows on
/// the `<=` side and discarded a perfect split; fall back to
/// `v`, which partitions the training rows the same way.
fn split_threshold(v: f64, next: f64) -> f64 {
    let mid = v / 2.0 + next / 2.0;
    if mid >= v && mid < next {
        mid
    } else {
        v
    }
}

fn check_tree_params(p: &TreeParams, features: usize) -> Option<()> {
    if p.min_samples_split < 2
        || p.min_samples_leaf < 1
        || p.max_depth.is_some_and(|d| d > MAX_TREE_DEPTH)
        || p.max_features.is_some_and(|m| m == 0 || m > features)
    {
        return None;
    }
    Some(())
}

/// Validate a design matrix; returns `(rows, features)`.
fn check_design(x: &[Vec<f64>]) -> Option<(usize, usize)> {
    if x.is_empty() || x.len() > MAX_TREE_ROWS {
        return None;
    }
    let features = x[0].len();
    if features == 0 || features > MAX_TREE_FEATURES {
        return None;
    }
    if x.iter()
        .any(|row| row.len() != features || !all_finite(row))
    {
        return None;
    }
    Some((x.len(), features))
}

fn impurity(counts: &[f64], total: f64, criterion: TreeCriterion) -> f64 {
    if total <= 0.0 {
        return 0.0;
    }
    match criterion {
        TreeCriterion::Gini => {
            1.0 - counts
                .iter()
                .map(|c| (c / total) * (c / total))
                .sum::<f64>()
        }
        TreeCriterion::Entropy => counts
            .iter()
            .filter(|c| **c > 0.0)
            .map(|c| {
                let p = c / total;
                -p * p.log2()
            })
            .sum(),
    }
}

#[derive(Clone, Debug, PartialEq)]
enum ClsNode {
    Leaf {
        prediction: usize,
        counts: Vec<f64>,
        samples: usize,
    },
    Split {
        feature: usize,
        threshold: f64,
        left: usize,
        right: usize,
        samples: usize,
    },
}

/// A fitted CART classification tree. Construct only via
/// [`DecisionTreeClassifier::fit`]; prediction validates its
/// input and bounds the traversal, so it cannot loop.
#[derive(Clone, Debug, PartialEq)]
pub struct DecisionTreeClassifier {
    nodes: Vec<ClsNode>,
    n_features: usize,
    n_classes: usize,
    importances: Vec<f64>,
}

struct ClsBuilder<'a> {
    x: &'a [Vec<f64>],
    y: &'a [usize],
    w: &'a [f64],
    params: TreeParams,
    n_classes: usize,
    nodes: Vec<ClsNode>,
    importances: Vec<f64>,
    total_weight: f64,
    rng: SplitMix64,
}

impl ClsBuilder<'_> {
    fn counts(&self, idx: &[usize]) -> Vec<f64> {
        let mut counts = vec![0.0; self.n_classes];
        for &i in idx {
            counts[self.y[i]] += self.w[i];
        }
        counts
    }

    fn build(&mut self, idx: Vec<usize>, depth: usize) -> Option<usize> {
        if self.nodes.len() >= MAX_TREE_NODES {
            return None;
        }
        let counts = self.counts(&idx);
        let total: f64 = counts.iter().sum();
        let prediction = (0..self.n_classes)
            .max_by(|&a, &b| counts[a].total_cmp(&counts[b]))
            .unwrap_or(0);
        let pure = counts.iter().filter(|c| **c > 0.0).count() <= 1;
        let stop = pure
            || idx.len() < self.params.min_samples_split
            || depth >= self.params.max_depth.unwrap_or(MAX_TREE_DEPTH);
        // Reserve this node's slot before recursing.
        let slot = self.nodes.len();
        self.nodes.push(ClsNode::Leaf {
            prediction,
            counts: counts.clone(),
            samples: idx.len(),
        });
        if stop {
            return Some(slot);
        }
        let parent_impurity = impurity(&counts, total, self.params.criterion);
        // Candidate features, optionally subsampled without
        // replacement (partial Fisher-Yates on the seeded RNG).
        let n_features = self.x[0].len();
        let mut features: Vec<usize> = (0..n_features).collect();
        if let Some(m) = self.params.max_features {
            if m < n_features {
                for i in 0..m {
                    let j = i + rng_below(&mut self.rng, n_features - i);
                    features.swap(i, j);
                }
                features.truncate(m);
            }
        }
        // Best split by weighted impurity decrease.
        let mut best: Option<(f64, usize, f64)> = None; // (gain, feature, threshold)
        for &feature in &features {
            let mut order = idx.clone();
            order.sort_by(|&a, &b| self.x[a][feature].total_cmp(&self.x[b][feature]));
            let mut left_counts = vec![0.0; self.n_classes];
            let mut left_weight = 0.0;
            for pos in 0..order.len().saturating_sub(1) {
                let i = order[pos];
                left_counts[self.y[i]] += self.w[i];
                left_weight += self.w[i];
                let (v, next) = (self.x[i][feature], self.x[order[pos + 1]][feature]);
                if v == next {
                    continue;
                }
                let left_n = pos + 1;
                let right_n = order.len() - left_n;
                if left_n < self.params.min_samples_leaf || right_n < self.params.min_samples_leaf {
                    continue;
                }
                let right_weight = total - left_weight;
                if left_weight <= 0.0 || right_weight <= 0.0 {
                    continue;
                }
                let right_counts: Vec<f64> = counts
                    .iter()
                    .zip(&left_counts)
                    .map(|(c, l)| c - l)
                    .collect();
                let child = (left_weight
                    * impurity(&left_counts, left_weight, self.params.criterion)
                    + right_weight * impurity(&right_counts, right_weight, self.params.criterion))
                    / total;
                let gain = parent_impurity - child;
                if gain > 1e-12 && best.is_none_or(|(g, _, _)| gain > g) {
                    best = Some((gain, feature, split_threshold(v, next)));
                }
            }
        }
        let Some((gain, feature, threshold)) = best else {
            return Some(slot);
        };
        let (left_idx, right_idx): (Vec<usize>, Vec<usize>) =
            idx.iter().partition(|&&i| self.x[i][feature] <= threshold);
        if left_idx.is_empty() || right_idx.is_empty() {
            return Some(slot);
        }
        self.importances[feature] += gain * total / self.total_weight;
        let left = self.build(left_idx, depth + 1)?;
        let right = self.build(right_idx, depth + 1)?;
        self.nodes[slot] = ClsNode::Split {
            feature,
            threshold,
            left,
            right,
            samples: idx.len(),
        };
        Some(slot)
    }
}

impl DecisionTreeClassifier {
    /// Fit on rows `x` with class labels `y` (labels are
    /// `0..n_classes`, inferred as `max(y) + 1`).
    pub fn fit(
        x: &[Vec<f64>],
        y: &[usize],
        params: TreeParams,
        seed: u64,
    ) -> Option<DecisionTreeClassifier> {
        let w = vec![1.0; y.len()];
        Self::fit_weighted(x, y, &w, params, seed)
    }

    /// Weighted fit (AdaBoost and cost-sensitive learning).
    pub fn fit_weighted(
        x: &[Vec<f64>],
        y: &[usize],
        weights: &[f64],
        params: TreeParams,
        seed: u64,
    ) -> Option<DecisionTreeClassifier> {
        let (rows, features) = check_design(x)?;
        if y.len() != rows || weights.len() != rows {
            return None;
        }
        check_tree_params(&params, features)?;
        let n_classes = y.iter().max().and_then(|m| m.checked_add(1)).unwrap_or(0);
        if n_classes == 0 || n_classes > MAX_TREE_CLASSES {
            return None;
        }
        if weights.iter().any(|w| !fin(*w) || *w < 0.0) {
            return None;
        }
        let total_weight: f64 = weights.iter().sum();
        if !(total_weight > 0.0) || !fin(total_weight) {
            return None;
        }
        if (rows as u64) * (features as u64) > MAX_ML_WORK {
            return None;
        }
        let mut builder = ClsBuilder {
            x,
            y,
            w: weights,
            params,
            n_classes,
            nodes: Vec::new(),
            importances: vec![0.0; features],
            total_weight,
            rng: SplitMix64::new(seed),
        };
        builder.build((0..rows).collect(), 0)?;
        let imp_sum: f64 = builder.importances.iter().sum();
        if imp_sum > 0.0 {
            for v in &mut builder.importances {
                *v /= imp_sum;
            }
        }
        Some(DecisionTreeClassifier {
            nodes: builder.nodes,
            n_features: features,
            n_classes,
            importances: builder.importances,
        })
    }

    fn leaf(&self, row: &[f64]) -> Option<&ClsNode> {
        if row.len() != self.n_features || !all_finite(row) {
            return None;
        }
        let mut node = self.nodes.first()?;
        for _ in 0..=self.nodes.len() {
            match node {
                ClsNode::Leaf { .. } => return Some(node),
                ClsNode::Split {
                    feature,
                    threshold,
                    left,
                    right,
                    ..
                } => {
                    let next = if row[*feature] <= *threshold {
                        *left
                    } else {
                        *right
                    };
                    node = self.nodes.get(next)?;
                }
            }
        }
        None
    }

    /// Predicted class for one row.
    pub fn predict_one(&self, row: &[f64]) -> Option<usize> {
        match self.leaf(row)? {
            ClsNode::Leaf { prediction, .. } => Some(*prediction),
            ClsNode::Split { .. } => None,
        }
    }

    /// Class probabilities (leaf class frequencies).
    pub fn predict_proba_one(&self, row: &[f64]) -> Option<Vec<f64>> {
        match self.leaf(row)? {
            ClsNode::Leaf { counts, .. } => {
                let total: f64 = counts.iter().sum();
                if !(total > 0.0) {
                    return None;
                }
                Some(counts.iter().map(|c| c / total).collect())
            }
            ClsNode::Split { .. } => None,
        }
    }

    /// Predicted classes for many rows.
    pub fn predict(&self, x: &[Vec<f64>]) -> Option<Vec<usize>> {
        if x.len() > MAX_TREE_ROWS {
            return None;
        }
        x.iter().map(|row| self.predict_one(row)).collect()
    }

    /// Training-style accuracy against labels `y`.
    pub fn score(&self, x: &[Vec<f64>], y: &[usize]) -> Option<f64> {
        if x.is_empty() || x.len() != y.len() {
            return None;
        }
        let pred = self.predict(x)?;
        let correct = pred.iter().zip(y).filter(|(a, b)| a == b).count();
        Some(correct as f64 / y.len() as f64)
    }

    /// Number of classes seen in training.
    pub fn n_classes(&self) -> usize {
        self.n_classes
    }

    /// Leaf count.
    pub fn leaf_count(&self) -> usize {
        self.nodes
            .iter()
            .filter(|n| matches!(n, ClsNode::Leaf { .. }))
            .count()
    }

    /// Normalised impurity-decrease feature importances
    /// (sum to 1 when any split was made, else all zero).
    pub fn feature_importances(&self) -> &[f64] {
        &self.importances
    }
}

#[derive(Clone, Debug, PartialEq)]
enum RegNode {
    Leaf {
        value: f64,
        samples: usize,
    },
    Split {
        feature: usize,
        threshold: f64,
        left: usize,
        right: usize,
        samples: usize,
    },
}

/// A fitted CART regression tree (MSE splits).
#[derive(Clone, Debug, PartialEq)]
pub struct DecisionTreeRegressor {
    nodes: Vec<RegNode>,
    n_features: usize,
    importances: Vec<f64>,
}

struct RegBuilder<'a> {
    x: &'a [Vec<f64>],
    /// Targets in units of `y_scale`, so SSEs neither
    /// underflow at tiny y scale nor overflow at huge.
    y: &'a [f64],
    y_scale: f64,
    params: TreeParams,
    nodes: Vec<RegNode>,
    importances: Vec<f64>,
    total_variance_weight: f64,
    rng: SplitMix64,
}

impl RegBuilder<'_> {
    fn build(&mut self, idx: Vec<usize>, depth: usize) -> Option<usize> {
        if self.nodes.len() >= MAX_TREE_NODES {
            return None;
        }
        let n = idx.len() as f64;
        let mean = idx.iter().map(|&i| self.y[i]).sum::<f64>() / n;
        if !fin(mean) {
            return None;
        }
        // Sum of squared errors about the mean (scaled units).
        let sse: f64 = idx.iter().map(|&i| (self.y[i] - mean).powi(2)).sum();
        let slot = self.nodes.len();
        self.nodes.push(RegNode::Leaf {
            value: mean * self.y_scale,
            samples: idx.len(),
        });
        if sse <= 1e-300
            || idx.len() < self.params.min_samples_split
            || depth >= self.params.max_depth.unwrap_or(MAX_TREE_DEPTH)
        {
            return Some(slot);
        }
        let n_features = self.x[0].len();
        let mut features: Vec<usize> = (0..n_features).collect();
        if let Some(m) = self.params.max_features {
            if m < n_features {
                for i in 0..m {
                    let j = i + rng_below(&mut self.rng, n_features - i);
                    features.swap(i, j);
                }
                features.truncate(m);
            }
        }
        let mut best: Option<(f64, usize, f64)> = None; // (sse reduction, feature, threshold)
        for &feature in &features {
            let mut order = idx.clone();
            order.sort_by(|&a, &b| self.x[a][feature].total_cmp(&self.x[b][feature]));
            let (mut left_n, mut left_sum, mut left_sq) = (0usize, 0.0, 0.0);
            let total_sum: f64 = idx.iter().map(|&i| self.y[i]).sum();
            let total_sq: f64 = idx.iter().map(|&i| self.y[i] * self.y[i]).sum();
            for pos in 0..order.len().saturating_sub(1) {
                let i = order[pos];
                left_n += 1;
                left_sum += self.y[i];
                left_sq += self.y[i] * self.y[i];
                let (v, next) = (self.x[i][feature], self.x[order[pos + 1]][feature]);
                if v == next {
                    continue;
                }
                let right_n = order.len() - left_n;
                if left_n < self.params.min_samples_leaf || right_n < self.params.min_samples_leaf {
                    continue;
                }
                let left_sse = left_sq - left_sum * left_sum / left_n as f64;
                let right_sum = total_sum - left_sum;
                let right_sse = (total_sq - left_sq) - right_sum * right_sum / right_n as f64;
                let reduction = sse - left_sse - right_sse;
                // Relative to this node's SSE: an absolute
                // 1e-12 threshold refused a perfect split
                // whose whole SSE was 5e-15.
                if reduction > 1e-12 * sse && best.is_none_or(|(g, _, _)| reduction > g) {
                    best = Some((reduction, feature, split_threshold(v, next)));
                }
            }
        }
        let Some((reduction, feature, threshold)) = best else {
            return Some(slot);
        };
        let (left_idx, right_idx): (Vec<usize>, Vec<usize>) =
            idx.iter().partition(|&&i| self.x[i][feature] <= threshold);
        if left_idx.is_empty() || right_idx.is_empty() {
            return Some(slot);
        }
        if self.total_variance_weight > 0.0 {
            self.importances[feature] += reduction / self.total_variance_weight;
        }
        let left = self.build(left_idx, depth + 1)?;
        let right = self.build(right_idx, depth + 1)?;
        self.nodes[slot] = RegNode::Split {
            feature,
            threshold,
            left,
            right,
            samples: idx.len(),
        };
        Some(slot)
    }
}

impl DecisionTreeRegressor {
    /// Fit on rows `x` with targets `y`.
    pub fn fit(
        x: &[Vec<f64>],
        y: &[f64],
        params: TreeParams,
        seed: u64,
    ) -> Option<DecisionTreeRegressor> {
        let (rows, features) = check_design(x)?;
        if y.len() != rows || !all_finite(y) {
            return None;
        }
        check_tree_params(&params, features)?;
        // Fit in units of the largest target: raw SSEs
        // underflowed to zero at 1e-200 y scale (no split
        // ever looked worthwhile) and overflowed at
        // 1e200, refusing the fit outright.
        let y_scale = y.iter().fold(0.0f64, |acc, v| acc.max(v.abs()));
        let y_scale = if y_scale == 0.0 { 1.0 } else { y_scale };
        let scaled_y: Vec<f64> = y.iter().map(|v| v / y_scale).collect();
        let mean = scaled_y.iter().sum::<f64>() / rows as f64;
        let total_sse: f64 = scaled_y.iter().map(|v| (v - mean).powi(2)).sum();
        if !fin(total_sse) {
            return None;
        }
        let mut builder = RegBuilder {
            x,
            y: &scaled_y,
            y_scale,
            params,
            nodes: Vec::new(),
            importances: vec![0.0; features],
            total_variance_weight: total_sse,
            rng: SplitMix64::new(seed),
        };
        builder.build((0..rows).collect(), 0)?;
        let imp_sum: f64 = builder.importances.iter().sum();
        if imp_sum > 0.0 {
            for v in &mut builder.importances {
                *v /= imp_sum;
            }
        }
        Some(DecisionTreeRegressor {
            nodes: builder.nodes,
            n_features: features,
            importances: builder.importances,
        })
    }

    /// Predicted value for one row.
    pub fn predict_one(&self, row: &[f64]) -> Option<f64> {
        if row.len() != self.n_features || !all_finite(row) {
            return None;
        }
        let mut node = self.nodes.first()?;
        for _ in 0..=self.nodes.len() {
            match node {
                RegNode::Leaf { value, .. } => return ok(*value),
                RegNode::Split {
                    feature,
                    threshold,
                    left,
                    right,
                    ..
                } => {
                    let next = if row[*feature] <= *threshold {
                        *left
                    } else {
                        *right
                    };
                    node = self.nodes.get(next)?;
                }
            }
        }
        None
    }

    /// Predicted values for many rows.
    pub fn predict(&self, x: &[Vec<f64>]) -> Option<Vec<f64>> {
        if x.len() > MAX_TREE_ROWS {
            return None;
        }
        x.iter().map(|row| self.predict_one(row)).collect()
    }

    /// Coefficient of determination `R^2` against targets `y`
    /// (`None` for constant `y`, where `R^2` is undefined).
    pub fn score(&self, x: &[Vec<f64>], y: &[f64]) -> Option<f64> {
        if x.is_empty() || x.len() != y.len() || !all_finite(y) {
            return None;
        }
        let pred = self.predict(x)?;
        // R^2 is scale-invariant: scale y and predictions by
        // their max magnitude first (squares overflowed at
        // 1e200 targets and underflowed at 1e-200).
        let scale = y
            .iter()
            .chain(pred.iter())
            .fold(0.0f64, |m, v| m.max(v.abs()));
        if scale == 0.0 || !scale.is_finite() {
            return None;
        }
        let ys: Vec<f64> = y.iter().map(|v| v / scale).collect();
        let mean = ys.iter().sum::<f64>() / ys.len() as f64;
        let ss_tot: f64 = ys.iter().map(|v| (v - mean).powi(2)).sum();
        if !(ss_tot > 0.0) {
            return None;
        }
        let ss_res: f64 = ys
            .iter()
            .zip(&pred)
            .map(|(a, b)| (a - b / scale).powi(2))
            .sum();
        ok(1.0 - ss_res / ss_tot)
    }

    /// Leaf count.
    pub fn leaf_count(&self) -> usize {
        self.nodes
            .iter()
            .filter(|n| matches!(n, RegNode::Leaf { .. }))
            .count()
    }

    /// Normalised MSE-reduction feature importances.
    pub fn feature_importances(&self) -> &[f64] {
        &self.importances
    }
}

/// A seeded random forest of classification trees trained on
/// bootstrap resamples with per-split feature subsampling.
#[derive(Clone, Debug, PartialEq)]
pub struct RandomForestClassifier {
    trees: Vec<DecisionTreeClassifier>,
    n_classes: usize,
    importances: Vec<f64>,
    oob_accuracy: Option<f64>,
}

impl RandomForestClassifier {
    /// Fit `n_trees` trees. When `params.max_features` is `None`
    /// it defaults to `ceil(sqrt(features))`, the usual
    /// classification choice.
    pub fn fit(
        x: &[Vec<f64>],
        y: &[usize],
        n_trees: usize,
        mut params: TreeParams,
        seed: u64,
    ) -> Option<RandomForestClassifier> {
        let (rows, features) = check_design(x)?;
        if y.len() != rows || n_trees == 0 || n_trees > MAX_FOREST_TREES {
            return None;
        }
        if params.max_features.is_none() {
            params.max_features = Some((features as f64).sqrt().ceil() as usize);
        }
        check_tree_params(&params, features)?;
        let work = (n_trees as u64)
            .checked_mul(rows as u64)?
            .checked_mul(features as u64)?;
        if work > MAX_ML_WORK {
            return None;
        }
        let mut rng = SplitMix64::new(seed);
        let mut trees = Vec::with_capacity(n_trees);
        let mut oob_votes = vec![vec![0usize; MAX_TREE_CLASSES]; rows];
        let mut oob_seen = vec![false; rows];
        let mut importances = vec![0.0; features];
        // Class count comes from the full training labels,
        // not the bootstrap trees: a class missing from
        // every resample still exists in the model (it used
        // to vanish, shrinking probability vectors).
        let n_classes = y.iter().max().and_then(|m| m.checked_add(1)).unwrap_or(0);
        if n_classes == 0 || n_classes > MAX_TREE_CLASSES {
            return None;
        }
        for _ in 0..n_trees {
            let sample: Vec<usize> = (0..rows).map(|_| rng_below(&mut rng, rows)).collect();
            let mut in_bag = vec![false; rows];
            for &i in &sample {
                in_bag[i] = true;
            }
            let bx: Vec<Vec<f64>> = sample.iter().map(|&i| x[i].clone()).collect();
            let by: Vec<usize> = sample.iter().map(|&i| y[i]).collect();
            let tree = DecisionTreeClassifier::fit(&bx, &by, params, rng.next_u64())?;
            for (acc, v) in importances.iter_mut().zip(tree.feature_importances()) {
                *acc += v / n_trees as f64;
            }
            for i in 0..rows {
                if !in_bag[i] {
                    if let Some(p) = tree.predict_one(&x[i]) {
                        if p < MAX_TREE_CLASSES {
                            oob_votes[i][p] += 1;
                            oob_seen[i] = true;
                        }
                    }
                }
            }
            trees.push(tree);
        }
        let (mut correct, mut counted) = (0usize, 0usize);
        for i in 0..rows {
            if oob_seen[i] {
                counted += 1;
                let pred = (0..MAX_TREE_CLASSES)
                    .max_by_key(|&c| oob_votes[i][c])
                    .unwrap_or(0);
                if pred == y[i] {
                    correct += 1;
                }
            }
        }
        let oob_accuracy = (counted > 0).then(|| correct as f64 / counted as f64);
        Some(RandomForestClassifier {
            trees,
            n_classes,
            importances,
            oob_accuracy,
        })
    }

    /// Majority-vote class probabilities for one row.
    pub fn predict_proba_one(&self, row: &[f64]) -> Option<Vec<f64>> {
        if self.trees.is_empty() || self.n_classes == 0 {
            return None;
        }
        let mut votes = vec![0.0; self.n_classes];
        for tree in &self.trees {
            let p = tree.predict_one(row)?;
            if p >= self.n_classes {
                return None;
            }
            votes[p] += 1.0;
        }
        let n = self.trees.len() as f64;
        Some(votes.iter().map(|v| v / n).collect())
    }

    /// Majority-vote predicted class for one row.
    pub fn predict_one(&self, row: &[f64]) -> Option<usize> {
        let proba = self.predict_proba_one(row)?;
        (0..proba.len()).max_by(|&a, &b| proba[a].total_cmp(&proba[b]))
    }

    /// Out-of-bag accuracy estimate (`None` if no row was ever
    /// out of bag, which needs a tiny sample).
    pub fn oob_accuracy(&self) -> Option<f64> {
        self.oob_accuracy
    }

    /// Mean feature importances across trees.
    pub fn feature_importances(&self) -> &[f64] {
        &self.importances
    }

    /// Number of trees.
    pub fn tree_count(&self) -> usize {
        self.trees.len()
    }
}

/// Gradient-boosted regression trees (squared loss).
#[derive(Clone, Debug, PartialEq)]
pub struct GradientBoostingRegressor {
    init: f64,
    learning_rate: f64,
    trees: Vec<DecisionTreeRegressor>,
    train_mse: Vec<f64>,
}

impl GradientBoostingRegressor {
    /// Fit `rounds` shallow trees to successive residuals,
    /// shrinking each by `learning_rate` in `(0, 1]`.
    pub fn fit(
        x: &[Vec<f64>],
        y: &[f64],
        rounds: usize,
        learning_rate: f64,
        params: TreeParams,
        seed: u64,
    ) -> Option<GradientBoostingRegressor> {
        let (rows, features) = check_design(x)?;
        if y.len() != rows
            || !all_finite(y)
            || rounds == 0
            || rounds > MAX_BOOST_ROUNDS
            || !fin(learning_rate)
            || learning_rate <= 0.0
            || learning_rate > 1.0
        {
            return None;
        }
        check_tree_params(&params, features)?;
        let work = (rounds as u64)
            .checked_mul(rows as u64)?
            .checked_mul(features as u64)?;
        if work > MAX_ML_WORK {
            return None;
        }
        let init = y.iter().sum::<f64>() / rows as f64;
        let mut pred = vec![init; rows];
        let mut trees = Vec::with_capacity(rounds);
        let mut train_mse = Vec::with_capacity(rounds);
        let mut rng = SplitMix64::new(seed);
        for _ in 0..rounds {
            let residuals: Vec<f64> = y.iter().zip(&pred).map(|(a, b)| a - b).collect();
            let tree = DecisionTreeRegressor::fit(x, &residuals, params, rng.next_u64())?;
            for (p, row) in pred.iter_mut().zip(x) {
                *p += learning_rate * tree.predict_one(row)?;
                if !fin(*p) {
                    return None;
                }
            }
            let mse = y
                .iter()
                .zip(&pred)
                .map(|(a, b)| (a - b).powi(2))
                .sum::<f64>()
                / rows as f64;
            train_mse.push(ok(mse)?);
            trees.push(tree);
        }
        Some(GradientBoostingRegressor {
            init,
            learning_rate,
            trees,
            train_mse,
        })
    }

    /// Predicted value for one row.
    pub fn predict_one(&self, row: &[f64]) -> Option<f64> {
        let mut out = self.init;
        for tree in &self.trees {
            out += self.learning_rate * tree.predict_one(row)?;
        }
        ok(out)
    }

    /// Training MSE after each round (non-increasing in exact
    /// arithmetic for `learning_rate <= 1`).
    pub fn train_mse_history(&self) -> &[f64] {
        &self.train_mse
    }
}

/// AdaBoost over depth-1 stumps (binary labels 0/1).
#[derive(Clone, Debug, PartialEq)]
pub struct AdaBoostClassifier {
    stumps: Vec<DecisionTreeClassifier>,
    alphas: Vec<f64>,
    train_errors: Vec<f64>,
}

impl AdaBoostClassifier {
    /// Fit up to `rounds` stumps; stops early on a perfect or
    /// worse-than-chance stump. `None` when even the first stump
    /// cannot beat chance (the data carry no stump signal).
    pub fn fit(
        x: &[Vec<f64>],
        y: &[usize],
        rounds: usize,
        seed: u64,
    ) -> Option<AdaBoostClassifier> {
        let (rows, features) = check_design(x)?;
        if y.len() != rows || y.iter().any(|&v| v > 1) || rounds == 0 || rounds > MAX_BOOST_ROUNDS {
            return None;
        }
        let positives = y.iter().filter(|&&v| v == 1).count();
        if positives == 0 || positives == rows {
            return None;
        }
        let params = TreeParams {
            max_depth: Some(1),
            ..TreeParams::default()
        };
        let mut weights = vec![1.0 / rows as f64; rows];
        let mut stumps = Vec::new();
        let mut alphas = Vec::new();
        let mut train_errors = Vec::new();
        let mut rng = SplitMix64::new(seed);
        let _ = features;
        for _ in 0..rounds {
            let stump =
                DecisionTreeClassifier::fit_weighted(x, y, &weights, params, rng.next_u64())?;
            let mut err = 0.0;
            let mut preds = Vec::with_capacity(rows);
            for i in 0..rows {
                let p = stump.predict_one(&x[i])?;
                preds.push(p);
                if p != y[i] {
                    err += weights[i];
                }
            }
            if !(err < 0.5) {
                break;
            }
            let err_clamped = err.clamp(1e-12, 0.5 - 1e-12);
            let alpha = 0.5 * ((1.0 - err_clamped) / err_clamped).ln();
            for i in 0..rows {
                let sign = if preds[i] == y[i] { -1.0 } else { 1.0 };
                weights[i] *= (alpha * sign).exp();
            }
            let wsum: f64 = weights.iter().sum();
            if !(wsum > 0.0) || !fin(wsum) {
                return None;
            }
            for w in &mut weights {
                *w /= wsum;
            }
            stumps.push(stump);
            alphas.push(alpha);
            // Unweighted training error of the ensemble so far.
            let mut wrong = 0usize;
            for i in 0..rows {
                let mut vote = 0.0;
                for (s, a) in stumps.iter().zip(&alphas) {
                    vote += a * if s.predict_one(&x[i])? == 1 {
                        1.0
                    } else {
                        -1.0
                    };
                }
                if usize::from(vote > 0.0) != y[i] {
                    wrong += 1;
                }
            }
            train_errors.push(wrong as f64 / rows as f64);
            if err <= 1e-12 {
                break;
            }
        }
        if stumps.is_empty() {
            return None;
        }
        Some(AdaBoostClassifier {
            stumps,
            alphas,
            train_errors,
        })
    }

    /// Weighted-vote margin (positive votes class 1).
    pub fn decision_function(&self, row: &[f64]) -> Option<f64> {
        let mut vote = 0.0;
        for (stump, alpha) in self.stumps.iter().zip(&self.alphas) {
            vote += alpha
                * if stump.predict_one(row)? == 1 {
                    1.0
                } else {
                    -1.0
                };
        }
        ok(vote)
    }

    /// Predicted class for one row.
    pub fn predict_one(&self, row: &[f64]) -> Option<usize> {
        Some(usize::from(self.decision_function(row)? > 0.0))
    }

    /// Stump weights `alpha_t`.
    pub fn alphas(&self) -> &[f64] {
        &self.alphas
    }

    /// Ensemble training error after each round.
    pub fn train_error_history(&self) -> &[f64] {
        &self.train_errors
    }
}

// ---------------------------------------------------------------------
// Modern control: controllability, pole placement, LQR
// ---------------------------------------------------------------------

type Mat = Vec<Vec<f64>>;

fn check_mat(a: &[Vec<f64>], max_rows: usize, max_cols: usize) -> Option<(usize, usize)> {
    if a.is_empty() || a.len() > max_rows {
        return None;
    }
    let cols = a[0].len();
    if cols == 0 || cols > max_cols {
        return None;
    }
    if a.iter().any(|r| r.len() != cols || !all_finite(r)) {
        return None;
    }
    Some((a.len(), cols))
}

fn check_square(a: &[Vec<f64>]) -> Option<usize> {
    let (rows, cols) = check_mat(a, MAX_CONTROL_DIM, MAX_CONTROL_DIM)?;
    (rows == cols).then_some(rows)
}

fn mat_identity(n: usize) -> Mat {
    (0..n)
        .map(|i| (0..n).map(|j| if i == j { 1.0 } else { 0.0 }).collect())
        .collect()
}

fn mat_transpose(a: &[Vec<f64>]) -> Mat {
    let (rows, cols) = (a.len(), a[0].len());
    (0..cols)
        .map(|j| (0..rows).map(|i| a[i][j]).collect())
        .collect()
}

fn mat_mul(a: &[Vec<f64>], b: &[Vec<f64>]) -> Option<Mat> {
    let (rows, inner) = (a.len(), a[0].len());
    if b.len() != inner {
        return None;
    }
    let cols = b[0].len();
    let mut out = vec![vec![0.0; cols]; rows];
    for i in 0..rows {
        for k in 0..inner {
            if a[i][k] != 0.0 {
                for j in 0..cols {
                    out[i][j] += a[i][k] * b[k][j];
                }
            }
        }
    }
    out.iter().flatten().all(|v| v.is_finite()).then_some(out)
}

fn mat_add(a: &[Vec<f64>], b: &[Vec<f64>], sign: f64) -> Option<Mat> {
    if a.len() != b.len() || a[0].len() != b[0].len() {
        return None;
    }
    let out: Mat = a
        .iter()
        .zip(b)
        .map(|(ra, rb)| ra.iter().zip(rb).map(|(x, y)| x + sign * y).collect())
        .collect();
    out.iter().flatten().all(|v| v.is_finite()).then_some(out)
}

fn mat_scale(a: &[Vec<f64>], s: f64) -> Option<Mat> {
    if !fin(s) {
        return None;
    }
    let out: Mat = a
        .iter()
        .map(|r| r.iter().map(|v| v * s).collect())
        .collect();
    out.iter().flatten().all(|v| v.is_finite()).then_some(out)
}

fn mat_symmetrize(a: &[Vec<f64>]) -> Mat {
    let n = a.len();
    (0..n)
        .map(|i| (0..n).map(|j| 0.5 * (a[i][j] + a[j][i])).collect())
        .collect()
}

/// Solve `a x = b` (multiple right-hand sides) by Gaussian
/// elimination with partial pivoting; `None` when singular to
/// working precision.
fn mat_solve(a: &[Vec<f64>], b: &[Vec<f64>]) -> Option<Mat> {
    let n = a.len();
    if b.len() != n {
        return None;
    }
    let m = b[0].len();
    let scale = a.iter().flatten().fold(0.0f64, |s, v| s.max(v.abs()));
    if !(scale > 0.0) {
        return None;
    }
    let mut aug: Mat = a
        .iter()
        .zip(b)
        .map(|(ra, rb)| ra.iter().chain(rb).copied().collect())
        .collect();
    for col in 0..n {
        let pivot = (col..n).max_by(|&i, &j| aug[i][col].abs().total_cmp(&aug[j][col].abs()))?;
        if aug[pivot][col].abs() <= 1e-13 * scale {
            return None;
        }
        aug.swap(col, pivot);
        let d = aug[col][col];
        for row in 0..n {
            if row != col {
                let factor = aug[row][col] / d;
                if factor != 0.0 {
                    for k in col..n + m {
                        let v = aug[col][k];
                        aug[row][k] -= factor * v;
                    }
                }
            }
        }
    }
    let out: Mat = (0..n)
        .map(|i| (0..m).map(|j| aug[i][n + j] / aug[i][i]).collect())
        .collect();
    out.iter().flatten().all(|v| v.is_finite()).then_some(out)
}

fn mat_inverse(a: &[Vec<f64>]) -> Option<Mat> {
    mat_solve(a, &mat_identity(a.len()))
}

/// Numerical rank by Gaussian elimination with partial pivoting
/// (tolerance scaled to the largest entry).
fn mat_rank(a: &[Vec<f64>]) -> usize {
    let (rows, cols) = (a.len(), a[0].len());
    let scale = a.iter().flatten().fold(0.0f64, |s, v| s.max(v.abs()));
    if !(scale > 0.0) {
        return 0;
    }
    let mut m: Mat = a.to_vec();
    let mut rank = 0;
    for col in 0..cols {
        if rank >= rows {
            break;
        }
        let Some(pivot) = (rank..rows).max_by(|&i, &j| m[i][col].abs().total_cmp(&m[j][col].abs()))
        else {
            break;
        };
        if m[pivot][col].abs() <= 1e-10 * scale {
            continue;
        }
        m.swap(rank, pivot);
        let d = m[rank][col];
        for row in 0..rows {
            if row != rank {
                let factor = m[row][col] / d;
                if factor != 0.0 {
                    for k in col..cols {
                        let v = m[rank][k];
                        m[row][k] -= factor * v;
                    }
                }
            }
        }
        rank += 1;
    }
    rank
}

/// Cholesky-based definiteness check: `strict` requires
/// positive definite, otherwise positive semidefinite (with a
/// scaled tolerance for zero pivots whose row also vanishes).
fn is_definite(a: &[Vec<f64>], strict: bool) -> bool {
    let n = a.len();
    let scale = a.iter().flatten().fold(1.0f64, |s, v| s.max(v.abs()));
    // Symmetry first.
    for i in 0..n {
        for j in i + 1..n {
            if (a[i][j] - a[j][i]).abs() > 1e-9 * scale {
                return false;
            }
        }
    }
    let mut l = vec![vec![0.0; n]; n];
    for i in 0..n {
        for j in 0..=i {
            let mut sum = a[i][j];
            for k in 0..j {
                sum -= l[i][k] * l[j][k];
            }
            if i == j {
                if sum < -1e-10 * scale {
                    return false;
                }
                if strict && sum <= 1e-12 * scale {
                    return false;
                }
                l[i][j] = sum.max(0.0).sqrt();
            } else if l[j][j] > 1e-12 * scale.sqrt() {
                l[i][j] = sum / l[j][j];
            } else if sum.abs() > 1e-8 * scale {
                return false;
            }
        }
    }
    true
}

/// Controllability matrix `[B, AB, ..., A^(n-1) B]` for state
/// matrix `a` (`n x n`) and input matrix `b` (`n x m`).
pub fn controllability_matrix(a: &[Vec<f64>], b: &[Vec<f64>]) -> Option<Mat> {
    let n = check_square(a)?;
    let (b_rows, m) = check_mat(b, MAX_CONTROL_DIM, MAX_CONTROL_INPUTS)?;
    if b_rows != n {
        return None;
    }
    let mut blocks: Vec<Mat> = Vec::with_capacity(n);
    let mut current = b.to_vec();
    for k in 0..n {
        if k > 0 {
            current = mat_mul(a, &current)?;
        }
        blocks.push(current.clone());
    }
    let mut out = vec![Vec::with_capacity(n * m); n];
    for block in &blocks {
        for i in 0..n {
            out[i].extend_from_slice(&block[i]);
        }
    }
    Some(out)
}

/// Observability matrix `[C; CA; ...; CA^(n-1)]` for output
/// matrix `c` (`p x n`).
pub fn observability_matrix(a: &[Vec<f64>], c: &[Vec<f64>]) -> Option<Mat> {
    let n = check_square(a)?;
    let (p, c_cols) = check_mat(c, MAX_CONTROL_INPUTS, MAX_CONTROL_DIM)?;
    if c_cols != n {
        return None;
    }
    let mut out: Mat = Vec::with_capacity(n * p);
    let mut current = c.to_vec();
    for k in 0..n {
        if k > 0 {
            current = mat_mul(&current, a)?;
        }
        out.extend(current.iter().cloned());
    }
    Some(out)
}

/// Whether `(a, b)` is controllable (rank of the controllability
/// matrix equals the state dimension).
pub fn is_controllable(a: &[Vec<f64>], b: &[Vec<f64>]) -> Option<bool> {
    let n = check_square(a)?;
    Some(mat_rank(&controllability_matrix(a, b)?) == n)
}

/// Whether `(a, c)` is observable.
pub fn is_observable(a: &[Vec<f64>], c: &[Vec<f64>]) -> Option<bool> {
    let n = check_square(a)?;
    Some(mat_rank(&observability_matrix(a, c)?) == n)
}

/// Characteristic-polynomial coefficients `[1, c1, ..., cn]` of
/// the monic polynomial with the given roots. Roots must come in
/// conjugate pairs (imaginary residue refused).
fn poly_from_roots(roots: &[Complex]) -> Option<Vec<f64>> {
    if roots.is_empty() || roots.len() > MAX_CONTROL_DIM {
        return None;
    }
    // Coefficients in complex arithmetic, highest degree first.
    let mut coeffs: Vec<Complex> = vec![Complex::new(1.0, 0.0)?];
    for root in roots {
        if !fin(root.re) || !fin(root.im) {
            return None;
        }
        let mut next = vec![Complex::new(0.0, 0.0)?; coeffs.len() + 1];
        for (i, c) in coeffs.iter().enumerate() {
            next[i] = next[i].add(*c)?;
            next[i + 1] = next[i + 1].sub(c.mul(*root)?)?;
        }
        coeffs = next;
    }
    let scale = coeffs.iter().fold(1.0f64, |s, c| s.max(c.abs()));
    if coeffs.iter().any(|c| c.im.abs() > 1e-8 * scale) {
        return None;
    }
    Some(coeffs.iter().map(|c| c.re).collect())
}

/// Evaluate the matrix polynomial `A^n + c1 A^(n-1) + ... + cn I`
/// for coefficients `[1, c1, ..., cn]` (Horner).
fn mat_poly(a: &[Vec<f64>], coeffs: &[f64]) -> Option<Mat> {
    let n = a.len();
    let mut acc = mat_identity(n);
    for &c in &coeffs[1..] {
        acc = mat_mul(&acc, a)?;
        for i in 0..n {
            acc[i][i] += c;
        }
        if acc.iter().flatten().any(|v| !v.is_finite()) {
            return None;
        }
    }
    Some(acc)
}

/// Ackermann pole placement for a single-input plant: the gain
/// row `k` with `u = -k x` placing the eigenvalues of `a - b k`
/// at `poles` (conjugate-closed). `None` when uncontrollable.
pub fn ackermann_gain(a: &[Vec<f64>], b: &[f64], poles: &[Complex]) -> Option<Vec<f64>> {
    let n = check_square(a)?;
    if b.len() != n || !all_finite(b) || poles.len() != n {
        return None;
    }
    let b_mat: Mat = b.iter().map(|v| vec![*v]).collect();
    let ctrb = controllability_matrix(a, &b_mat)?;
    let ctrb_inv = mat_inverse(&ctrb)?;
    let coeffs = poly_from_roots(poles)?;
    let phi = mat_poly(a, &coeffs)?;
    // k = e_n^T C^{-1} phi(A): last row of C^{-1} times phi.
    let last_row = vec![ctrb_inv[n - 1].clone()];
    let k = mat_mul(&last_row, &phi)?;
    all_finite(&k[0]).then(|| k[0].clone())
}

/// Result of an LQR design.
#[derive(Clone, Debug, PartialEq)]
pub struct LqrSolution {
    /// Feedback gain `k` with `u = -k x` (`m x n`).
    pub gain: Mat,
    /// Riccati solution `p` (`n x n`, symmetric PSD).
    pub p: Mat,
    /// Iterations / accepted steps used.
    pub iterations: usize,
    /// Infinity-norm residual of the Riccati equation.
    pub residual: f64,
    /// Largest closed-loop eigenvalue modulus (discrete: stable
    /// below 1; continuous: this is the largest real part).
    pub closed_loop_spectral: f64,
}

fn check_lqr_inputs(
    a: &[Vec<f64>],
    b: &[Vec<f64>],
    q: &[Vec<f64>],
    r: &[Vec<f64>],
) -> Option<(usize, usize)> {
    let n = check_square(a)?;
    let (b_rows, m) = check_mat(b, MAX_CONTROL_DIM, MAX_CONTROL_INPUTS)?;
    if b_rows != n || check_square(q)? != n || check_square(r)? != m {
        return None;
    }
    if !is_definite(q, false) || !is_definite(r, true) {
        return None;
    }
    Some((n, m))
}

fn lqr_gain_from_p(
    a: &[Vec<f64>],
    b: &[Vec<f64>],
    r: &[Vec<f64>],
    p: &[Vec<f64>],
    discrete: bool,
) -> Option<Mat> {
    // Discrete: K = (R + B'PB)^{-1} B'PA.
    // Continuous: K = R^{-1} B'P.
    let bt = mat_transpose(b);
    let btp = mat_mul(&bt, p)?;
    if discrete {
        let lhs = mat_add(r, &mat_mul(&btp, b)?, 1.0)?;
        mat_solve(&lhs, &mat_mul(&btp, a)?)
    } else {
        mat_solve(r, &btp)
    }
}

fn closed_loop(a: &[Vec<f64>], b: &[Vec<f64>], k: &[Vec<f64>]) -> Option<Mat> {
    mat_add(a, &mat_mul(b, k)?, -1.0)
}

fn spectral_measure(a_cl: &[Vec<f64>], discrete: bool) -> Option<f64> {
    let eigs = crate::leap20::nonsymmetric_eigenvalues(a_cl)?;
    let value = if discrete {
        eigs.iter().fold(0.0f64, |s, e| s.max(e.abs()))
    } else {
        eigs.iter().fold(f64::NEG_INFINITY, |s, e| s.max(e.re))
    };
    ok(value)
}

/// Solve the discrete algebraic Riccati equation
/// `P = Q + A'PA - A'PB(R + B'PB)^{-1}B'PA` by value iteration
/// from `P = Q`. Converges linearly for stabilisable `(a, b)`
/// with detectable `(q, a)`; refuses (rather than returning a
/// wrong gain) when the iteration diverges or exceeds
/// `max_iterations` (capped at [`MAX_RICCATI_ITERATIONS`]).
pub fn dare_solve(
    a: &[Vec<f64>],
    b: &[Vec<f64>],
    q: &[Vec<f64>],
    r: &[Vec<f64>],
    tol: f64,
    max_iterations: usize,
) -> Option<LqrSolution> {
    let (n, _m) = check_lqr_inputs(a, b, q, r)?;
    if !fin(tol) || tol <= 0.0 || max_iterations == 0 || max_iterations > MAX_RICCATI_ITERATIONS {
        return None;
    }
    let at = mat_transpose(a);
    let mut p = mat_symmetrize(q);
    for iteration in 1..=max_iterations {
        let k = lqr_gain_from_p(a, b, r, &p, true)?;
        // P+ = Q + A'PA - A'PB K  (since K = (R+B'PB)^{-1} B'PA).
        let atp = mat_mul(&at, &p)?;
        let mut next = mat_add(q, &mat_mul(&atp, a)?, 1.0)?;
        let correction = mat_mul(&mat_mul(&atp, b)?, &k)?;
        next = mat_symmetrize(&mat_add(&next, &correction, -1.0)?);
        let delta = next
            .iter()
            .zip(&p)
            .flat_map(|(rn, rp)| rn.iter().zip(rp).map(|(x, y)| (x - y).abs()))
            .fold(0.0f64, f64::max);
        // No absolute floor: max(1, max|p|) made tol
        // absolute and certified a gain 2.2% off at
        // p ~ 1e-11 scale.
        let scale = next.iter().flatten().fold(0.0f64, |s, v| s.max(v.abs()));
        p = next;
        if delta <= tol * scale {
            let gain = lqr_gain_from_p(a, b, r, &p, true)?;
            let a_cl = closed_loop(a, b, &gain)?;
            let spectral = spectral_measure(&a_cl, true)?;
            if spectral >= 1.0 {
                return None;
            }
            let _ = n;
            return Some(LqrSolution {
                gain,
                p,
                iterations: iteration,
                residual: delta,
                closed_loop_spectral: spectral,
            });
        }
    }
    None
}

/// Solve the continuous algebraic Riccati equation
/// `A'P + PA - PBR^{-1}B'P + Q = 0` by integrating the
/// differential Riccati equation `dP/dtau = A'P + PA -
/// PBR^{-1}B'P + Q` from `P = 0` with adaptive RK4 (step
/// doubling) until the derivative vanishes. Refuses stiff or
/// non-stabilisable problems it cannot settle within the step
/// cap instead of returning a spurious gain.
pub fn care_solve(
    a: &[Vec<f64>],
    b: &[Vec<f64>],
    q: &[Vec<f64>],
    r: &[Vec<f64>],
    tol: f64,
) -> Option<LqrSolution> {
    let (n, _m) = check_lqr_inputs(a, b, q, r)?;
    if !fin(tol) || tol <= 0.0 {
        return None;
    }
    let at = mat_transpose(a);
    let r_inv = mat_inverse(r)?;
    // S = B R^{-1} B'.
    let s_mat = mat_mul(&mat_mul(b, &r_inv)?, &mat_transpose(b))?;
    let deriv = |p: &[Vec<f64>]| -> Option<Mat> {
        let mut out = mat_add(&mat_mul(&at, p)?, &mat_mul(p, a)?, 1.0)?;
        out = mat_add(&out, &mat_mul(&mat_mul(p, &s_mat)?, p)?, -1.0)?;
        out = mat_add(&out, q, 1.0)?;
        Some(mat_symmetrize(&out))
    };
    let rk4 = |p: &[Vec<f64>], h: f64| -> Option<Mat> {
        let k1 = deriv(p)?;
        let p2 = mat_add(p, &mat_scale(&k1, 0.5 * h)?, 1.0)?;
        let k2 = deriv(&p2)?;
        let p3 = mat_add(p, &mat_scale(&k2, 0.5 * h)?, 1.0)?;
        let k3 = deriv(&p3)?;
        let p4 = mat_add(p, &mat_scale(&k3, h)?, 1.0)?;
        let k4 = deriv(&p4)?;
        let mut out = p.to_vec();
        for i in 0..n {
            for j in 0..n {
                out[i][j] += h / 6.0 * (k1[i][j] + 2.0 * k2[i][j] + 2.0 * k3[i][j] + k4[i][j]);
            }
        }
        out.iter()
            .flatten()
            .all(|v| v.is_finite())
            .then(|| mat_symmetrize(&out))
    };
    let mut p = vec![vec![0.0; n]; n];
    let mut h = 0.01f64;
    let mut steps = 0usize;
    loop {
        let d = deriv(&p)?;
        let d_norm = d.iter().flatten().fold(0.0f64, |s, v| s.max(v.abs()));
        // No absolute floor (as in dare_solve): max(1, max|p|)
        // made tol absolute and certified a gain 1e102 too
        // small at q ~ 1e-200 scale after a single step. The
        // derivative is scaled by the magnitudes of its own
        // terms, not by max|p|: dP/dt / P is 1/timescale, so
        // at timescale 1e100 that criterion certified a gain
        // 8.7% high.
        let p_scale = p.iter().flatten().fold(0.0f64, |s, v| s.max(v.abs()));
        let term_scale = {
            let atp = mat_mul(&at, &p)?;
            let pa = mat_mul(&p, a)?;
            let psp = mat_mul(&mat_mul(&p, &s_mat)?, &p)?;
            [&atp, &pa, &psp, q]
                .iter()
                .flat_map(|m| m.iter().flatten())
                .fold(0.0f64, |s, v| s.max(v.abs()))
        };
        if d_norm <= tol * term_scale && steps > 0 {
            let gain = lqr_gain_from_p(a, b, r, &p, false)?;
            let a_cl = closed_loop(a, b, &gain)?;
            let spectral = spectral_measure(&a_cl, false)?;
            if spectral >= 0.0 {
                return None;
            }
            return Some(LqrSolution {
                gain,
                p,
                iterations: steps,
                residual: d_norm,
                closed_loop_spectral: spectral,
            });
        }
        if steps >= MAX_RICCATI_ITERATIONS {
            return None;
        }
        // One full step vs two half steps for the error estimate.
        let full = rk4(&p, h);
        let half = rk4(&p, 0.5 * h).and_then(|mid| rk4(&mid, 0.5 * h));
        match (full, half) {
            (Some(f), Some(hf)) => {
                let err = f
                    .iter()
                    .zip(&hf)
                    .flat_map(|(rf, rh)| rf.iter().zip(rh).map(|(x, y)| (x - y).abs()))
                    .fold(0.0f64, f64::max);
                if err <= 1e-9 * p_scale || h < 1e-12 {
                    p = hf;
                    steps += 1;
                    if err < 1e-11 * p_scale {
                        // No absolute h cap: a steady state at
                        // timescale 1e100 (q ~ 1e-200) is
                        // unreachable in the step cap with
                        // h <= 10; the step-doubling error
                        // test above guards accuracy/stability
                        // and halves h on rejection.
                        h = (h * 1.5).min(1e300);
                    }
                } else {
                    h *= 0.5;
                }
            }
            _ => {
                h *= 0.5;
                if h < 1e-13 {
                    return None;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------
// Exotic / rates / credit finance
// ---------------------------------------------------------------------

/// Call or put (redeclared locally to keep this module's finance
/// API self-contained; mirrors Leap-8's `OptionKind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExoticKind {
    Call,
    Put,
}

/// Price with first-order sensitivities.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ExoticQuote {
    pub price: f64,
    /// d(price)/d(underlying).
    pub delta: f64,
    /// d(price)/d(volatility) per unit (not per percent).
    pub vega: f64,
}

fn check_option_inputs(spot: f64, strike: f64, vol: f64, years: f64) -> Option<()> {
    if fin(spot)
        && fin(strike)
        && fin(vol)
        && fin(years)
        && spot > 0.0
        && strike > 0.0
        && vol >= 0.0
        && years >= 0.0
    {
        Some(())
    } else {
        None
    }
}

/// Black-76 option on a forward/futures price: discounted
/// lognormal payoff with forward `forward`, strike, volatility,
/// expiry `years` and discount factor to payment.
pub fn black76(
    kind: ExoticKind,
    forward: f64,
    strike: f64,
    vol: f64,
    years: f64,
    discount: f64,
) -> Option<ExoticQuote> {
    check_option_inputs(forward, strike, vol, years)?;
    if !fin(discount) || discount <= 0.0 {
        return None;
    }
    if vol == 0.0 || years == 0.0 {
        let intrinsic = match kind {
            ExoticKind::Call => (forward - strike).max(0.0),
            ExoticKind::Put => (strike - forward).max(0.0),
        };
        let in_money = match kind {
            ExoticKind::Call => forward > strike,
            ExoticKind::Put => forward < strike,
        };
        let delta = if in_money {
            discount
                * match kind {
                    ExoticKind::Call => 1.0,
                    ExoticKind::Put => -1.0,
                }
        } else {
            0.0
        };
        return Some(ExoticQuote {
            price: discount * intrinsic,
            delta,
            vega: 0.0,
        });
    }
    let sqrt_t = years.sqrt();
    // d1 = ln(F/K)/s + s/2 with s = vol*sqrt(T): forming the
    // ratio F/K over/underflows at representable extremes and
    // vol^2 overflows for huge vol, refusing quotes whose
    // prices are perfectly representable.
    let s = vol * sqrt_t;
    if !fin(s) {
        // Total volatility beyond f64: the vol -> inf limit,
        // call -> discount*forward, put -> discount*strike.
        let (price, delta) = match kind {
            ExoticKind::Call => (discount * forward, discount),
            ExoticKind::Put => (discount * strike, 0.0),
        };
        return if fin(price) && fin(delta) {
            Some(ExoticQuote {
                price,
                delta,
                vega: 0.0,
            })
        } else {
            None
        };
    }
    let d1 = (forward.ln() - strike.ln()) / s + 0.5 * s;
    let d2 = d1 - s;
    if d1.is_nan() || d2.is_nan() {
        return None;
    }
    // CDF/pdf saturate far inside +-40; clamping keeps a
    // subnormal total volatility (d1 = +-inf) answering the
    // intrinsic limit instead of refusing.
    let (d1, d2) = (d1.clamp(-40.0, 40.0), d2.clamp(-40.0, 40.0));
    // Price in difference form: F*N(d1) - K*N(d2) cancels
    // catastrophically at-the-money with tiny total vol
    // (both CDFs round to 0.5, or approximation dust times a
    // huge forward swamps the price). The CDF difference
    // over the narrow interval [d2, d1] is integrated from
    // the pdf directly when s is small.
    let cdf_diff = if s < 0.25 {
        // Composite Simpson, 64 panels over width s.
        let panels = 64usize;
        let h = (d1 - d2) / panels as f64;
        let mut sum = norm_pdf(d2) + norm_pdf(d1);
        for i in 1..panels {
            let weight = if i % 2 == 1 { 4.0 } else { 2.0 };
            sum += weight * norm_pdf(d2 + i as f64 * h);
        }
        sum * h / 3.0
    } else {
        normal_cdf(d1) - normal_cdf(d2)
    };
    let (price, delta) = match kind {
        ExoticKind::Call => (
            discount * ((forward - strike) * normal_cdf(d2) + forward * cdf_diff),
            discount * normal_cdf(d1),
        ),
        ExoticKind::Put => (
            discount * ((strike - forward) * normal_cdf(-d1) + strike * cdf_diff),
            -discount * normal_cdf(-d1),
        ),
    };
    let vega = discount * forward * norm_pdf(d1) * sqrt_t;
    if fin(price) && fin(delta) && fin(vega) {
        Some(ExoticQuote { price, delta, vega })
    } else {
        None
    }
}

/// Annuity `sum accrual_i * discount_i` of a swap schedule.
pub fn swap_annuity(accruals: &[f64], discounts: &[f64]) -> Option<f64> {
    swap_annuity_scaled(accruals, discounts)?.to_f64()
}

/// Annuity in scaled arithmetic (validation shared with
/// the par-rate / PV ratios, whose answers can be ordinary
/// when the annuity itself overflows f64).
fn swap_annuity_scaled(accruals: &[f64], discounts: &[f64]) -> Option<crate::numeric::ScaledFloat> {
    if accruals.is_empty()
        || accruals.len() > MAX_FINANCE_PERIODS
        || accruals.len() != discounts.len()
        || accruals.iter().any(|v| !fin(*v) || *v <= 0.0)
        || discounts.iter().any(|v| !fin(*v) || *v <= 0.0)
    {
        return None;
    }
    use crate::numeric::ScaledFloat;
    Some(
        accruals
            .iter()
            .zip(discounts)
            .fold(ScaledFloat::zero(), |acc, (a, d)| {
                acc.add(ScaledFloat::from_f64(*a).mul(ScaledFloat::from_f64(*d)))
            }),
    )
}

/// Par swap rate for a spot-starting single-curve swap:
/// `(1 - DF_last) / annuity`.
pub fn par_swap_rate(accruals: &[f64], discounts: &[f64]) -> Option<f64> {
    // Scaled annuity: accrual * discount overflowed
    // although the par rate ratio is ordinary.
    let annuity = swap_annuity_scaled(accruals, discounts)?;
    if annuity.is_zero() {
        return None;
    }
    crate::numeric::ScaledFloat::from_f64(1.0)
        .sub(crate::numeric::ScaledFloat::from_f64(
            discounts[discounts.len() - 1],
        ))
        .div(annuity)
        .to_f64()
}

/// Present value to the fixed-rate payer of a spot-starting
/// single-curve swap: `N * ((1 - DF_last) - K * annuity)`.
pub fn swap_pv_payer(
    notional: f64,
    fixed_rate: f64,
    accruals: &[f64],
    discounts: &[f64],
) -> Option<f64> {
    if !fin(notional) || notional <= 0.0 || !fin(fixed_rate) {
        return None;
    }
    // Scaled arithmetic: K * annuity overflowed although a
    // tiny notional brings the PV back into range.
    use crate::numeric::ScaledFloat;
    let annuity = swap_annuity_scaled(accruals, discounts)?;
    let bracket = ScaledFloat::from_f64(1.0)
        .sub(ScaledFloat::from_f64(discounts[discounts.len() - 1]))
        .sub(ScaledFloat::from_f64(fixed_rate).mul(annuity));
    ScaledFloat::from_f64(notional).mul(bracket).to_f64()
}

/// Black swaption price: payer (call on the swap rate) or
/// receiver (put), `notional * annuity * Black76(swap rate)`.
pub fn swaption_price(
    payer: bool,
    notional: f64,
    swap_rate: f64,
    strike: f64,
    vol: f64,
    expiry: f64,
    annuity: f64,
) -> Option<f64> {
    if !fin(notional) || notional <= 0.0 || !fin(annuity) || annuity <= 0.0 {
        return None;
    }
    let kind = if payer {
        ExoticKind::Call
    } else {
        ExoticKind::Put
    };
    let quote = black76(kind, swap_rate, strike, vol, expiry, 1.0)?;
    ok(notional * annuity * quote.price)
}

/// Geometric-average Asian option with `fixings` equally spaced
/// fixings over `[0, years]` (fixing at each period end), exact
/// lognormal formula. `rate`/`div_yield` are continuous.
/// Mean/var of the log average and `rate * years` are scaled
/// floats: each overflowed f64 (rate = 1e308, years = 2, or
/// rate * years past f64 in the huge-vol limit) although the
/// discounted forward mean and the price are ordinary.
pub fn geometric_asian_option(
    kind: ExoticKind,
    spot: f64,
    strike: f64,
    rate: f64,
    div_yield: f64,
    vol: f64,
    years: f64,
    fixings: usize,
) -> Option<ExoticQuote> {
    check_option_inputs(spot, strike, vol, years)?;
    if !fin(rate) || !fin(div_yield) || fixings == 0 || fixings > MAX_ASIAN_FIXINGS {
        return None;
    }
    use crate::numeric::ScaledFloat;
    let sf = ScaledFloat::from_f64;
    let n = fixings as f64;
    let rate_years = sf(rate).mul(sf(years));
    let total_vol = sf(vol).mul(sf(years.sqrt()));
    if total_vol.cmp_abs(sf(50.0)) == std::cmp::Ordering::Greater {
        // Huge total volatility: d1 -> +inf and d2 -> -inf,
        // so the call tends to the discounted forward mean
        // of the geometric average and the put to the
        // discounted strike. E[G] = spot * exp((rate-div)*T*a
        // + vol^2*T*c) with a = (n+1)/(2n) and
        // c = (n+1)(1-n)/(12n^2) <= 0 (c = 0 for a single
        // fixing, the vanilla limit).
        let a = (n + 1.0) / (2.0 * n);
        let c = (n + 1.0) * (1.0 - n) / (12.0 * n * n);
        let log_mean = sf(spot.ln())
            .add(sf(rate).sub(sf(div_yield)).mul(sf(years)).mul_f64(a))
            .add(sf(vol).mul(sf(vol)).mul(sf(years)).mul_f64(c));
        let disc_forward = exp_sf_scaled(log_mean.sub(rate_years))?;
        let (price, delta) = match kind {
            ExoticKind::Call => (disc_forward.to_f64()?, disc_forward.div_f64(spot).to_f64()?),
            ExoticKind::Put => (
                exp_sf_scaled(sf(strike.ln()).sub(rate_years))?.to_f64()?,
                0.0,
            ),
        };
        return if fin(price) && fin(delta) {
            Some(ExoticQuote {
                price,
                delta,
                vega: 0.0,
            })
        } else {
            None
        };
    }
    // Mean and variance of log geometric average, scaled.
    let a = (n + 1.0) / (2.0 * n);
    let b = (n + 1.0) * (2.0 * n + 1.0) / (6.0 * n * n);
    let mean_log = sf(spot.ln()).add(
        sf(rate)
            .sub(sf(div_yield))
            .sub(sf(vol).mul(sf(vol)).mul_f64(0.5))
            .mul(sf(years))
            .mul_f64(a),
    );
    let var_log = sf(vol).mul(sf(vol)).mul(sf(years)).mul_f64(b);
    lognormal_payoff(
        kind, mean_log, var_log, strike, rate_years, years, spot, a, b, vol,
    )
}

/// Discounted payoff of a lognormal underlying with
/// `log X ~ N(mean_log, var_log)`, where
/// `mean_log = ln(spot) + (drift - vol^2/2) * years * a` and
/// `var_log = vol^2 * years * b` (a = b = 1 vanilla; the
/// geometric-Asian coefficients otherwise). Delta/vega by
/// the chain rule through both, so vega is per unit vol.
/// Logs are scaled floats and price terms are formed as
/// exp(log term + ln Phi(d)) so a CDF tail past f64
/// underflow can still compensate a huge discounted
/// forward/strike.
#[allow(clippy::too_many_arguments)]
fn lognormal_payoff(
    kind: ExoticKind,
    mean_log: crate::numeric::ScaledFloat,
    var_log: crate::numeric::ScaledFloat,
    strike: f64,
    rate_years: crate::numeric::ScaledFloat,
    years: f64,
    spot: f64,
    a: f64,
    b: f64,
    vol: f64,
) -> Option<ExoticQuote> {
    use crate::numeric::ScaledFloat;
    let sf = ScaledFloat::from_f64;
    if !mean_log.is_finite() || !var_log.is_finite() || var_log.is_negative() {
        return None;
    }
    let ln_disc_forward = mean_log.add(var_log.mul_f64(0.5)).sub(rate_years);
    let ln_disc_strike = sf(strike.ln()).sub(rate_years);
    let disc_forward = exp_sf_scaled(ln_disc_forward)?;
    let disc_strike = exp_sf_scaled(ln_disc_strike)?;
    if var_log.is_zero() {
        let intrinsic = match kind {
            ExoticKind::Call => disc_forward.sub(disc_strike),
            ExoticKind::Put => disc_strike.sub(disc_forward),
        };
        let price = if intrinsic.is_negative() {
            0.0
        } else {
            intrinsic.to_f64()?
        };
        let delta = if price > 0.0 {
            disc_forward.div_f64(spot).to_f64()?
                * match kind {
                    ExoticKind::Call => 1.0,
                    ExoticKind::Put => -1.0,
                }
        } else {
            0.0
        };
        return Some(ExoticQuote {
            price,
            delta,
            vega: 0.0,
        });
    }
    let sd = var_log.sqrt();
    let d1_sf = mean_log.sub(sf(strike.ln())).add(var_log).div(sd);
    let d2_sf = d1_sf.sub(sd);
    let clamp40 = |z: ScaledFloat| {
        z.to_f64()
            .unwrap_or(if z.is_negative() { -40.0 } else { 40.0 })
            .clamp(-40.0, 40.0)
    };
    let d1 = clamp40(d1_sf);
    // Price/delta terms in log form (CDF tails past f64
    // underflow compensate huge discounted terms).
    let term =
        |ln_disc: ScaledFloat, z: ScaledFloat| exp_sf_scaled(ln_disc.add(log_normal_cdf_scaled(z)));
    // Difference form when total vol is small: the two
    // log-form terms are ~disc_strike/2 each at-the-money
    // and their difference is ~disc_strike * sd / sqrt(2 pi),
    // so mantissa rounding swamped the price (Asian spot
    // 1e16, vol 1e-12 read 0.6% high; black76 already had
    // this form). With r = disc_forward / disc_strike:
    // call = disc_strike [(r - 1) N(d2) + r (N(d1) - N(d2))],
    // put  = disc_strike [(1 - r) N(-d1) + (N(d1) - N(d2))].
    // Gated on sd * |d2| < 1: past that the terms no longer
    // cancel and Simpson would not resolve the pdf.
    let small_vol = sd.cmp_abs(sf(0.25)) == std::cmp::Ordering::Less
        && sd.mul(d2_sf.abs()).cmp_abs(sf(1.0)) == std::cmp::Ordering::Less;
    let price = if small_vol {
        let cdf_diff = scaled_cdf_diff(d2_sf, sd)?;
        let r_minus_1 = scaled_expm1(ln_disc_forward.sub(ln_disc_strike))?;
        let bracket = match kind {
            ExoticKind::Call => r_minus_1
                .mul(term(sf(0.0), d2_sf)?)
                .add(sf(1.0).add(r_minus_1).mul(cdf_diff)),
            ExoticKind::Put => r_minus_1
                .neg()
                .mul(term(sf(0.0), d1_sf.neg())?)
                .add(cdf_diff),
        };
        disc_strike.mul(bracket).to_f64()?
    } else {
        match kind {
            ExoticKind::Call => term(ln_disc_forward, d1_sf)?
                .sub(term(ln_disc_strike, d2_sf)?)
                .to_f64()?,
            ExoticKind::Put => term(ln_disc_strike, d2_sf.neg())?
                .sub(term(ln_disc_forward, d1_sf.neg())?)
                .to_f64()?,
        }
    };
    let delta = match kind {
        ExoticKind::Call => term(ln_disc_forward.sub(sf(spot.ln())), d1_sf)?.to_f64()?,
        ExoticKind::Put => -term(ln_disc_forward.sub(sf(spot.ln())), d1_sf.neg())?.to_f64()?,
    };
    // Chain rule through mean_log(vol) and var_log(vol):
    // dP/dvol = disc * F * [pdf(d1) * sqrt(years*b)
    //   +/- N(+/-d1) * vol * years * (b - a)] with the sign
    // and CDF argument by kind. (Per-unit-sd vega, the old
    // value, overstates a one-fixing Asian by 1/sqrt(years).)
    // The bracket is scaled: vol * years overflowed although
    // the discounted forward brings vega back into range.
    let bracket = sf(norm_pdf(d1))
        .mul(sf(years).mul_f64(b).sqrt())
        .add(match kind {
            ExoticKind::Call => sf(normal_cdf(d1))
                .mul(sf(vol))
                .mul(sf(years))
                .mul_f64(b - a),
            ExoticKind::Put => sf(normal_cdf(-d1))
                .mul(sf(vol))
                .mul(sf(years))
                .mul_f64(a - b),
        });
    let vega = disc_forward.mul(bracket).to_f64()?;
    if fin(price) && fin(delta) && fin(vega) {
        Some(ExoticQuote { price, delta, vega })
    } else {
        None
    }
}

/// Single-barrier option flavour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarrierKind {
    DownAndOut,
    DownAndIn,
    UpAndOut,
    UpAndIn,
}

/// Reflection-principle hitting probability
/// `Phi(z1) + exp(e) * Phi(z2)`, evaluated without the
/// overflow of the naive form: with a whisper of vol and
/// drift through the barrier, `exp(e)` overflowed to inf
/// while `Phi(z2)` underflowed to 0 and inf * 0 = NaN
/// refused a probability of 1. When `z2` is very negative,
/// use `e = (z2^2 - z1^2) / 2` (an identity for the barrier
/// arguments) plus the Mills-ratio asymptotic for
/// `log Phi(z2)`, giving `log term = -z1^2/2 - log|z2| -
/// log(sqrt(2pi)) + log(1 - 1/z2^2 + 3/z2^4)`.
fn barrier_reflection(z1: f64, z2: f64, e: f64) -> Option<f64> {
    let reflected = if z2 < -10.0 {
        let inv2 = 1.0 / (z2 * z2);
        let log_term = -0.5 * z1 * z1 - (-z2).ln() - 0.5 * std::f64::consts::TAU.ln()
            + (1.0 - inv2 + 3.0 * inv2 * inv2).ln();
        log_term.exp()
    } else {
        (e + normal_cdf(z2).ln()).exp()
    };
    let p = normal_cdf(z1) + reflected;
    if p.is_nan() {
        None
    } else {
        ok(p.clamp(0.0, 1.0))
    }
}

/// Shared barrier-hit computation. `b = ln(barrier/spot)`
/// (negative down, positive up), drift `rate - div_yield`.
/// Arguments are formed as `(b -/+ drift*T)/sd -/+ sd/2`
/// so neither `vol^2` nor the spot/barrier ratio is ever
/// materialised at overflowing scale.
fn barrier_hit(
    spot: f64,
    barrier: f64,
    rate: f64,
    div_yield: f64,
    vol: f64,
    years: f64,
    down: bool,
) -> Option<f64> {
    if years == 0.0 {
        return Some(0.0);
    }
    // (rate - div) * years without overflowing the difference
    // when years is small enough for the product to be finite.
    let drift_total = if years <= 1.0 {
        (rate / 2.0 - div_yield / 2.0) * (2.0 * years)
    } else {
        (rate - div_yield) * years
    };
    let sd = vol * years.sqrt();
    if vol == 0.0 || sd == 0.0 {
        // Deterministic (or indistinguishable from it) path:
        // monotone, so it hits iff it ends past the barrier.
        // Compare in logs so the end price need not overflow.
        let end_log = spot.ln() + drift_total;
        let hit = if down {
            end_log <= barrier.ln()
        } else {
            end_log >= barrier.ln()
        };
        return Some(if hit { 1.0 } else { 0.0 });
    }
    let b = barrier.ln() - spot.ln();
    // e = 2*nu*b/vol^2 = 2*drift_total*b/sd^2 - b, formed by
    // sequential division so sd^2 itself never over/underflows.
    let e = ((2.0 * drift_total * b) / sd) / sd - b;
    let (z1, z2) = if down {
        (
            (b - drift_total) / sd + 0.5 * sd,
            (b + drift_total) / sd - 0.5 * sd,
        )
    } else {
        (
            (-b + drift_total) / sd - 0.5 * sd,
            (-b - drift_total) / sd + 0.5 * sd,
        )
    };
    // (nu*T = drift_total - sd^2/2 in both branches.)
    barrier_reflection(z1, z2, e)
}

/// Probability (risk-neutral) that GBM from `spot` with drift
/// `rate - div_yield` and volatility `vol` ever trades at or
/// below `barrier` (`barrier < spot`) before `years`
/// (reflection principle).
pub fn barrier_hit_probability_down(
    spot: f64,
    barrier: f64,
    rate: f64,
    div_yield: f64,
    vol: f64,
    years: f64,
) -> Option<f64> {
    check_option_inputs(spot, barrier, vol, years)?;
    if barrier >= spot || !fin(rate) || !fin(div_yield) {
        return None;
    }
    barrier_hit(spot, barrier, rate, div_yield, vol, years, true)
}

/// Probability GBM ever trades at or above `barrier`
/// (`barrier > spot`) before `years`.
pub fn barrier_hit_probability_up(
    spot: f64,
    barrier: f64,
    rate: f64,
    div_yield: f64,
    vol: f64,
    years: f64,
) -> Option<f64> {
    check_option_inputs(spot, barrier, vol, years)?;
    if barrier <= spot || !fin(rate) || !fin(div_yield) {
        return None;
    }
    barrier_hit(spot, barrier, rate, div_yield, vol, years, false)
}

/// Single-barrier option price (zero rebate, continuous
/// monitoring) by Crank-Nicolson on a log-spot grid between the
/// barrier and a far boundary. Knock-in = vanilla - knock-out
/// (in-out parity). `grid` is the number of spatial nodes
/// (odd, 51..=[`MAX_BARRIER_GRID`]); accuracy is O(grid^-2)
/// away from the payoff kink. A barrier already breached
/// prices knock-out at 0 and knock-in at vanilla.
pub fn barrier_option_price(
    kind: ExoticKind,
    barrier_kind: BarrierKind,
    spot: f64,
    strike: f64,
    barrier: f64,
    rate: f64,
    div_yield: f64,
    vol: f64,
    years: f64,
    grid: usize,
) -> Option<f64> {
    check_option_inputs(spot, strike, vol, years)?;
    if !fin(barrier)
        || barrier <= 0.0
        || !fin(rate)
        || !fin(div_yield)
        || grid < 51
        || grid > MAX_BARRIER_GRID
        || grid % 2 == 0
    {
        return None;
    }
    let vanilla = {
        use crate::numeric::ScaledFloat;
        let sf = ScaledFloat::from_f64;
        lognormal_payoff(
            kind,
            sf(spot.ln()).add(
                sf(rate)
                    .sub(sf(div_yield))
                    .sub(sf(vol).mul(sf(vol)).mul_f64(0.5))
                    .mul(sf(years)),
            ),
            sf(vol).mul(sf(vol)).mul(sf(years)),
            strike,
            sf(rate).mul(sf(years)),
            years,
            spot,
            1.0,
            1.0,
            vol,
        )?
        .price
    };
    let down = matches!(
        barrier_kind,
        BarrierKind::DownAndOut | BarrierKind::DownAndIn
    );
    let knock_out = matches!(
        barrier_kind,
        BarrierKind::DownAndOut | BarrierKind::UpAndOut
    );
    let breached = if down {
        spot <= barrier
    } else {
        spot >= barrier
    };
    if breached {
        return Some(if knock_out { 0.0 } else { vanilla });
    }
    if years == 0.0 || vol == 0.0 {
        // Deterministic: knock-out pays vanilla iff the path
        // never touches the barrier.
        let end = spot * ((rate - div_yield) * years).exp();
        let touches = if down {
            spot.min(end) <= barrier
        } else {
            spot.max(end) >= barrier
        };
        let out_price = if touches { 0.0 } else { vanilla };
        return Some(if knock_out {
            out_price
        } else {
            vanilla - out_price
        });
    }
    // Log-spot grid [x_lo, x_hi] with the barrier as one end.
    let x_spot = spot.ln();
    let width = (6.0 * vol * years.sqrt()).max(0.5);
    let (x_lo, x_hi) = if down {
        (barrier.ln(), (x_spot + width).max(strike.ln() + width))
    } else {
        ((x_spot - width).min(strike.ln() - width), barrier.ln())
    };
    if !(x_hi > x_lo) || x_spot <= x_lo || x_spot >= x_hi {
        return None;
    }
    let n = grid;
    let dx = (x_hi - x_lo) / (n - 1) as f64;
    // Time steps: keep dt ~ dx^2 / vol^2 scale, capped.
    let steps = ((years * vol * vol / (dx * dx)).ceil() as usize).clamp(50, 4_000);
    let dt = years / steps as f64;
    // PDE in x = ln S, tau = time to expiry:
    // V_tau = 0.5 vol^2 V_xx + (r-q-0.5vol^2) V_x - r V.
    let a_coef = 0.5 * vol * vol;
    let b_coef = rate - div_yield - 0.5 * vol * vol;
    let alpha = a_coef * dt / (dx * dx);
    let beta = b_coef * dt / (2.0 * dx);
    let gamma = rate * dt;
    // Crank-Nicolson tridiagonal coefficients (constant).
    let (lo_c, mid_c, hi_c) = (
        -0.5 * alpha + 0.5 * beta,
        1.0 + alpha + 0.5 * gamma,
        -0.5 * alpha - 0.5 * beta,
    );
    let (lo_e, mid_e, hi_e) = (
        0.5 * alpha - 0.5 * beta,
        1.0 - alpha - 0.5 * gamma,
        0.5 * alpha + 0.5 * beta,
    );
    let payoff = |x: f64| -> f64 {
        let s = x.exp();
        match kind {
            ExoticKind::Call => (s - strike).max(0.0),
            ExoticKind::Put => (strike - s).max(0.0),
        }
    };
    let mut v: Vec<f64> = (0..n).map(|i| payoff(x_lo + i as f64 * dx)).collect();
    // Boundary values as functions of tau: barrier end is 0;
    // far end is the asymptotic vanilla behaviour.
    let far_value = |tau: f64| -> f64 {
        let s_far = if down { x_hi.exp() } else { x_lo.exp() };
        match (kind, down) {
            (ExoticKind::Call, true) => {
                s_far * (-div_yield * tau).exp() - strike * (-rate * tau).exp()
            }
            (ExoticKind::Put, true) => 0.0,
            (ExoticKind::Call, false) => 0.0,
            (ExoticKind::Put, false) => {
                strike * (-rate * tau).exp() - s_far * (-div_yield * tau).exp()
            }
        }
        .max(0.0)
    };
    // Thomas algorithm factorisation (constant matrix).
    let m = n - 2; // interior unknowns
    let mut c_star = vec![0.0; m];
    let mut denom = vec![0.0; m];
    denom[0] = mid_c;
    c_star[0] = hi_c / mid_c;
    for i in 1..m {
        denom[i] = mid_c - lo_c * c_star[i - 1];
        if denom[i] == 0.0 {
            return None;
        }
        c_star[i] = hi_c / denom[i];
    }
    for step in 1..=steps {
        let tau = step as f64 * dt;
        let (bound_lo, bound_hi) = if down {
            (0.0, far_value(tau))
        } else {
            (far_value(tau), 0.0)
        };
        let mut rhs = vec![0.0; m];
        for i in 0..m {
            rhs[i] = lo_e * v[i] + mid_e * v[i + 1] + hi_e * v[i + 2];
        }
        rhs[0] -= lo_c * bound_lo;
        rhs[m - 1] -= hi_c * bound_hi;
        // Forward substitution.
        let mut d_star = vec![0.0; m];
        d_star[0] = rhs[0] / denom[0];
        for i in 1..m {
            d_star[i] = (rhs[i] - lo_c * d_star[i - 1]) / denom[i];
        }
        let mut next = vec![0.0; n];
        next[0] = bound_lo;
        next[n - 1] = bound_hi;
        let mut sol = vec![0.0; m];
        sol[m - 1] = d_star[m - 1];
        for i in (0..m - 1).rev() {
            sol[i] = d_star[i] - c_star[i] * sol[i + 1];
        }
        next[1..n - 1].copy_from_slice(&sol);
        if next.iter().any(|value| !value.is_finite()) {
            return None;
        }
        v = next;
    }
    // Linear interpolation at x_spot.
    let pos = (x_spot - x_lo) / dx;
    let i = (pos.floor() as usize).min(n - 2);
    let frac = pos - i as f64;
    let out_price = (v[i] * (1.0 - frac) + v[i + 1] * frac).max(0.0);
    let price = if knock_out {
        out_price.min(vanilla)
    } else {
        (vanilla - out_price).max(0.0)
    };
    ok(price)
}

/// `B = (1 - e^{-kappa T}) / kappa`, stable at tiny kappa
/// (where it tends to `T`, not 0) and huge kappa T.
fn mean_reversion_b(kappa: f64, years: f64) -> f64 {
    let x = kappa * years;
    if x > 50.0 {
        1.0 / kappa
    } else if x == 0.0 {
        years
    } else {
        years * (-(-x).exp_m1()) / x
    }
}

/// Vasicek zero-coupon bond price: `dr = kappa(theta - r)dt +
/// sigma dW`, price `exp(A - B r)` at horizon `years`.
pub fn vasicek_bond_price(
    short_rate: f64,
    kappa: f64,
    theta: f64,
    sigma: f64,
    years: f64,
) -> Option<f64> {
    if ![short_rate, kappa, theta, sigma, years]
        .iter()
        .all(|v| fin(*v))
        || kappa <= 0.0
        || sigma < 0.0
        || years < 0.0
    {
        return None;
    }
    if years == 0.0 {
        return Some(1.0);
    }
    // A = theta (B - T) + sigma^2 T^3 C(kappa T) with
    // B = (1 - e^-x)/kappa, x = kappa T, and C the series
    // below. The textbook form is 0/0 at tiny kappa
    // (sigma^2/kappa^2 with both squares underflowed) and
    // B itself cancels to 0, pricing exp(-rT) as 1.
    let x = kappa * years;
    let b = mean_reversion_b(kappa, years);
    let (b_minus_t, sigma_part) = if x < 0.5 {
        // B - T = -T x (1/2 - x/6 + x^2/24 - ...),
        // C = 1/6 - x/8 + 7x^2/120 - x^3/48 + ...
        let bmt = -years
            * x
            * (0.5
                + x * (-1.0 / 6.0
                    + x * (1.0 / 24.0 + x * (-1.0 / 120.0 + x * (1.0 / 720.0 - x / 5040.0)))));
        let c = 1.0 / 6.0
            + x * (-1.0 / 8.0
                + x * (7.0 / 120.0
                    + x * (-1.0 / 48.0
                        + x * (31.0 / 5040.0 + x * (-1.0 / 640.0 + x * 127.0 / 362_880.0)))));
        let sigma_part = crate::numeric::ScaledFloat::from_f64(sigma)
            .mul(crate::numeric::ScaledFloat::from_f64(sigma))
            .mul(crate::numeric::ScaledFloat::from_f64(years))
            .mul(crate::numeric::ScaledFloat::from_f64(years))
            .mul(crate::numeric::ScaledFloat::from_f64(years))
            .mul_f64(c)
            .to_f64()?;
        (bmt, sigma_part)
    } else {
        // sigma^2 T^3 C with C = (1-beta)/(2x^2) - beta^2/(4x),
        // beta = B/T, x = kappa T, regrouped as
        // (sigma/kappa)^2 T [(1-beta)/2 - x beta^2/4]: at
        // kappa = sigma = 1e308 both terms of C underflowed
        // to 0 although A = 1/2 and the price is e^0.5.
        let beta = b / years;
        let bracket = (1.0 - beta) / 2.0 - x * beta * beta / 4.0;
        let ratio = crate::numeric::ScaledFloat::from_f64(sigma)
            .div(crate::numeric::ScaledFloat::from_f64(kappa));
        let sigma_part = ratio
            .mul(ratio)
            .mul(crate::numeric::ScaledFloat::from_f64(years))
            .mul_f64(bracket)
            .to_f64()?;
        (b - years, sigma_part)
    };
    ok((theta * b_minus_t + sigma_part - b * short_rate).exp())
}

/// CIR zero-coupon bond price: `dr = kappa(theta - r)dt +
/// sigma sqrt(r) dW` (affine closed form).
pub fn cir_bond_price(
    short_rate: f64,
    kappa: f64,
    theta: f64,
    sigma: f64,
    years: f64,
) -> Option<f64> {
    if ![short_rate, kappa, theta, sigma, years]
        .iter()
        .all(|v| fin(*v))
        || kappa <= 0.0
        || theta < 0.0
        || sigma < 0.0
        || years < 0.0
        || short_rate < 0.0
    {
        return None;
    }
    if years == 0.0 {
        return Some(1.0);
    }
    if sigma == 0.0 || sigma * sigma == 0.0 {
        // Deterministic mean reversion: r(t) path integral
        // (also the limit when sigma^2 underflows).
        let integral = theta * years + (short_rate - theta) * mean_reversion_b(kappa, years);
        return ok((-integral).exp());
    }
    let h = (kappa * kappa + 2.0 * sigma * sigma).sqrt();
    // exp(-hT) form: exp(hT) overflowed at long horizons,
    // reading B as inf/inf = NaN instead of its finite
    // limit 2/(kappa + h). With e = exp(-hT):
    //   B = 2(1-e) / ((kappa+h)(1-e) + 2h e)
    //   A = [2h exp((kappa+h)T/2) / denom']^pow, and
    //   denom' = exp(hT) * denom_e, so the bracket is
    //   2h exp(-(h-kappa)T/2) / denom_e.
    let e = (-h * years).exp();
    let one_minus_e = -(-h * years).exp_m1();
    let denom = (kappa + h) * one_minus_e + 2.0 * h * e;
    if !(denom > 0.0) || !fin(denom) {
        return None;
    }
    let b = 2.0 * one_minus_e / denom;
    let a_base = 2.0 * h * (-0.5 * (h - kappa) * years).exp() / denom;
    let a_factor = a_base.powf(2.0 * kappa * theta / (sigma * sigma));
    ok(a_factor * (-b * short_rate).exp())
}

/// CDS legs under piecewise-constant hazard: returns
/// `(premium_annuity, protection_pv)` per unit notional, where
/// premium is paid at period ends conditional on survival and
/// protection `(1 - recovery)` is paid at the end of the period
/// in which default occurs. `hazards[i]` applies over period
/// `i` with accrual `accruals[i]` and discount `discounts[i]`.
pub fn cds_legs(
    accruals: &[f64],
    discounts: &[f64],
    hazards: &[f64],
    recovery: f64,
) -> Option<(f64, f64)> {
    if accruals.is_empty()
        || accruals.len() > MAX_FINANCE_PERIODS
        || accruals.len() != discounts.len()
        || accruals.len() != hazards.len()
        || accruals.iter().any(|v| !fin(*v) || *v <= 0.0)
        || discounts.iter().any(|v| !fin(*v) || *v <= 0.0)
        || hazards.iter().any(|v| !fin(*v) || *v < 0.0)
        || !fin(recovery)
        || !(0.0..=1.0).contains(&recovery)
    {
        return None;
    }
    let (annuity, protection) = cds_legs_scaled(accruals, discounts, hazards, recovery)?;
    Some((annuity.to_f64()?, protection.to_f64()?))
}

/// CDS legs in scaled arithmetic: the premium annuity can
/// overflow f64 while the par spread ratio is ordinary.
fn cds_legs_scaled(
    accruals: &[f64],
    discounts: &[f64],
    hazards: &[f64],
    recovery: f64,
) -> Option<(crate::numeric::ScaledFloat, crate::numeric::ScaledFloat)> {
    use crate::numeric::ScaledFloat;
    if accruals.is_empty()
        || accruals.len() > MAX_FINANCE_PERIODS
        || accruals.len() != discounts.len()
        || accruals.len() != hazards.len()
        || accruals.iter().any(|v| !fin(*v) || *v <= 0.0)
        || discounts.iter().any(|v| !fin(*v) || *v <= 0.0)
        || hazards.iter().any(|v| !fin(*v) || *v < 0.0)
        || !fin(recovery)
        || !(0.0..=1.0).contains(&recovery)
    {
        return None;
    }
    let (mut annuity, mut protection, mut survival) =
        (ScaledFloat::zero(), ScaledFloat::zero(), 1.0);
    for i in 0..accruals.len() {
        // expm1: exp(-1e-20) rounded to 1, zeroing the
        // protection leg for tiny hazards.
        let default_prob = survival * -(-hazards[i] * accruals[i]).exp_m1();
        let next_survival = survival - default_prob;
        annuity = annuity.add(
            ScaledFloat::from_f64(accruals[i])
                .mul(ScaledFloat::from_f64(discounts[i]))
                .mul_f64(next_survival),
        );
        protection = protection
            .add(ScaledFloat::from_f64(discounts[i]).mul_f64((1.0 - recovery) * default_prob));
        survival = next_survival;
    }
    Some((annuity, protection))
}

/// CDS par spread (decimal) equating premium and protection.
pub fn cds_par_spread(
    accruals: &[f64],
    discounts: &[f64],
    hazards: &[f64],
    recovery: f64,
) -> Option<f64> {
    let (annuity, protection) = cds_legs_scaled(accruals, discounts, hazards, recovery)?;
    if annuity.is_zero() || annuity.is_negative() {
        return None;
    }
    protection.div(annuity).to_f64()
}

/// Merton structural credit result.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MertonCredit {
    /// Equity value (call on assets).
    pub equity: f64,
    /// Risky debt value.
    pub debt: f64,
    /// Credit spread over the risk-free rate (continuous).
    pub credit_spread: f64,
    /// Risk-neutral default probability `N(-d2)`.
    pub default_probability: f64,
    /// Distance to default `d2` (in asset-vol units).
    pub distance_to_default: f64,
}

/// Merton model: firm assets `asset_value` with volatility
/// `asset_vol`, single zero-coupon debt of face `debt_face`
/// maturing in `years`, risk-free `rate`.
pub fn merton_credit(
    asset_value: f64,
    asset_vol: f64,
    debt_face: f64,
    rate: f64,
    years: f64,
) -> Option<MertonCredit> {
    check_option_inputs(asset_value, debt_face, asset_vol, years)?;
    if !fin(rate) || asset_vol == 0.0 || years == 0.0 {
        // Zero asset vol makes distance-to-default infinite;
        // refuse rather than report it inside a result.
        return None;
    }
    // Equity/debt from d1/d2 in scaled arithmetic, never
    // through forward = asset * exp(rate*years) (overflowed
    // at rate*years ~ 710) and never debt = asset - equity
    // (cancelled to 0 when equity rounds to the asset value,
    // although the debt is exactly the discounted face).
    // debt = A*N(-d1) + disc_face*N(d2) is a sum of
    // positives; equity = A*N(d1) - disc_face*N(d2).
    use crate::numeric::ScaledFloat;
    let sqrt_years = years.sqrt();
    let s = ScaledFloat::from_f64(asset_vol).mul_f64(sqrt_years);
    let d2_sf = ScaledFloat::from_f64(asset_value.ln() - debt_face.ln())
        .div(s)
        .add(
            ScaledFloat::from_f64(rate)
                .div_f64(asset_vol)
                .mul_f64(sqrt_years),
        )
        .sub(s.mul_f64(0.5));
    let d2 = d2_sf.to_f64()?;
    let d1_sf = d2_sf.add(s);
    // Terms in log form: N(d2) underflows f64 at d2 = -40
    // (and the old +-40 clamp zeroed it), but disc_face =
    // e^800 compensates in scaled arithmetic, so
    // disc_face * N(d2) is an ordinary term whose loss
    // doubled the equity. ln disc_face is likewise scaled
    // (rate * years itself can pass f64 range).
    let sf = ScaledFloat::from_f64;
    let ln_asset = sf(asset_value.ln());
    let ln_disc_face = sf(debt_face.ln()).sub(sf(rate).mul(sf(years)));
    let asset = sf(asset_value);
    let term = |ln_coeff: ScaledFloat, z: ScaledFloat| {
        exp_sf_scaled(ln_coeff.add(log_normal_cdf_scaled(z)))
    };
    let debt_sf = term(ln_asset, d1_sf.neg())?.add(term(ln_disc_face, d2_sf)?);
    // Equity in difference form at small total vol, like
    // the Asian payoff: asset = face = 100, vol 1e-12 has
    // equity ~4e-11 from two ~50 terms.
    let equity_sf = if s.cmp_abs(sf(0.25)) == std::cmp::Ordering::Less
        && s.mul(d2_sf.abs()).cmp_abs(sf(1.0)) == std::cmp::Ordering::Less
    {
        let cdf_diff = scaled_cdf_diff(d2_sf, s)?;
        let r_minus_1 = scaled_expm1(ln_asset.sub(ln_disc_face))?;
        exp_sf_scaled(ln_disc_face)?.mul(
            r_minus_1
                .mul(term(sf(0.0), d2_sf)?)
                .add(sf(1.0).add(r_minus_1).mul(cdf_diff)),
        )
    } else {
        term(ln_asset, d1_sf)?.sub(term(ln_disc_face, d2_sf)?)
    };
    let debt = debt_sf.to_f64()?;
    if !(debt > 0.0) {
        return None;
    }
    let equity = if equity_sf.is_negative() {
        // Rounding dust when equity is negligible next to
        // both terms; a materially negative equity refuses.
        if equity_sf.abs().cmp_abs(asset.mul_f64(1e-12)) == std::cmp::Ordering::Greater {
            return None;
        }
        0.0
    } else {
        equity_sf.to_f64()?
    };
    // spread = -(ln debt - ln disc_face) / years, formed
    // from scaled logs so it does not cancel against rate
    // (and ln disc_face can itself pass f64 range).
    let credit_spread = sf(debt_sf.ln_abs())
        .sub(ln_disc_face)
        .neg()
        .div(sf(years))
        .to_f64()
        .unwrap_or(f64::INFINITY);
    let result = MertonCredit {
        equity,
        debt,
        credit_spread,
        default_probability: normal_cdf(-d2.clamp(-40.0, 40.0)),
        distance_to_default: d2,
    };
    if fin(result.credit_spread)
        && fin(result.default_probability)
        && fin(result.distance_to_default)
        && fin(result.equity)
        && fin(result.debt)
    {
        Some(result)
    } else {
        None
    }
}

// ---------------------------------------------------------------------
// Epidemic / population and inventory models
// ---------------------------------------------------------------------

/// One compartmental-model sample (counts, not fractions).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CompartmentPoint {
    pub t: f64,
    pub susceptible: f64,
    pub exposed: f64,
    pub infectious: f64,
    pub recovered: f64,
}

fn check_compartments(values: &[f64], dt: f64, steps: usize) -> Option<f64> {
    if values.iter().any(|v| !fin(*v) || *v < 0.0)
        || !fin(dt)
        || dt <= 0.0
        || steps > MAX_MODEL_STEPS
        // Trajectory times are step * dt: the final time
        // must be representable, not inf in the output.
        || !(dt * steps as f64).is_finite()
    {
        return None;
    }
    let total: f64 = values.iter().sum();
    (total > 0.0 && fin(total)).then_some(total)
}

/// Basic reproduction number `beta / gamma` for frequency-
/// dependent SIR transmission.
pub fn sir_r0(beta: f64, gamma: f64) -> Option<f64> {
    if fin(beta) && fin(gamma) && beta >= 0.0 && gamma > 0.0 {
        ok(beta / gamma)
    } else {
        None
    }
}

/// Final attack rate (fraction ever infected) of an SIR epidemic
/// with initial susceptible fraction `s0` and recovered fraction
/// `r0_frac`, solving `s_inf = s0 exp(-R0 (s0 + i0 - s_inf))`
/// where `i0 = 1 - s0 - r0_frac`, by bisection.
pub fn sir_final_attack_rate(r0: f64, s0: f64, r0_frac: f64) -> Option<f64> {
    if !fin(r0)
        || r0 < 0.0
        || !fin(s0)
        || !fin(r0_frac)
        || s0 < 0.0
        || r0_frac < 0.0
        || s0 + r0_frac > 1.0
    {
        return None;
    }
    // s0 + r0_frac can round to <= 1 while the exact sum of
    // the f64 inputs exceeds it by an ulp (0.9 + 0.1), making
    // i0 a tiny negative: clamp to a zero seed rather than
    // returning a negative attack rate. (A materially larger
    // sum was refused above.)
    let i0 = (1.0 - s0 - r0_frac).max(0.0);
    if s0 == 0.0 {
        return Some(i0);
    }
    // f(s) = s - s0 exp(-R0 (s0 + i0 - s)); f(0) < 0, f(s0) >= 0
    // when i0 > 0 or R0 s0 > 1; otherwise s_inf = s0. The
    // endpoint value f(s0) = s0 (1 - exp(-R0 i0)) is formed
    // with expm1: for a tiny seed (i0 ~ 1e-17) the direct
    // form rounds to exactly 0 and a seeded epidemic read as
    // no epidemic at all.
    let f = |s: f64| s - s0 * (-r0 * (s0 + i0 - s)).exp();
    if -s0 * (-r0 * i0).exp_m1() <= 0.0 {
        return Some(i0);
    }
    let (mut lo, mut hi) = (0.0, s0);
    for _ in 0..200 {
        let mid = 0.5 * (lo + hi);
        if f(mid) < 0.0 {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    ok(i0 + s0 - 0.5 * (lo + hi))
}

/// Simulate SIR (`dS = -beta S I/N`, `dI = beta S I/N - gamma I`,
/// `dR = gamma I`) by RK4. Returns `steps + 1` samples.
pub fn simulate_sir(
    beta: f64,
    gamma: f64,
    s0: f64,
    i0: f64,
    r_init: f64,
    dt: f64,
    steps: usize,
) -> Option<Vec<CompartmentPoint>> {
    let n = check_compartments(&[s0, i0, r_init], dt, steps)?;
    if !fin(beta) || beta < 0.0 || !fin(gamma) || gamma < 0.0 {
        return None;
    }
    let deriv = |s: f64, i: f64| {
        let infection = beta * s * i / n;
        (-infection, infection - gamma * i, gamma * i)
    };
    let (mut s, mut i, mut r) = (s0, i0, r_init);
    let mut out = Vec::with_capacity(steps + 1);
    for step in 0..=steps {
        out.push(CompartmentPoint {
            t: step as f64 * dt,
            susceptible: s,
            exposed: 0.0,
            infectious: i,
            recovered: r,
        });
        if step == steps {
            break;
        }
        let (k1s, k1i, k1r) = deriv(s, i);
        let (k2s, k2i, k2r) = deriv(s + 0.5 * dt * k1s, i + 0.5 * dt * k1i);
        let (k3s, k3i, k3r) = deriv(s + 0.5 * dt * k2s, i + 0.5 * dt * k2i);
        let (k4s, k4i, k4r) = deriv(s + dt * k3s, i + dt * k3i);
        s += dt / 6.0 * (k1s + 2.0 * k2s + 2.0 * k3s + k4s);
        i += dt / 6.0 * (k1i + 2.0 * k2i + 2.0 * k3i + k4i);
        r += dt / 6.0 * (k1r + 2.0 * k2r + 2.0 * k3r + k4r);
        // Clamp RK4 dust; refuse genuine blow-up (any
        // compartment materially negative or past the whole
        // population means the step was unstable).
        if ![s, i, r].iter().all(|v| fin(*v))
            || [s, i, r]
                .iter()
                .any(|v| *v < -1e-6 * n || *v > n * (1.0 + 1e-6))
        {
            return None;
        }
        s = s.max(0.0);
        i = i.max(0.0);
        r = r.max(0.0);
    }
    Some(out)
}

/// Simulate SEIR with incubation rate `sigma` (E -> I) by RK4.
pub fn simulate_seir(
    beta: f64,
    sigma: f64,
    gamma: f64,
    s0: f64,
    e0: f64,
    i0: f64,
    r_init: f64,
    dt: f64,
    steps: usize,
) -> Option<Vec<CompartmentPoint>> {
    let n = check_compartments(&[s0, e0, i0, r_init], dt, steps)?;
    if [beta, sigma, gamma].iter().any(|v| !fin(*v) || *v < 0.0) {
        return None;
    }
    let deriv = |s: f64, e: f64, i: f64| {
        let infection = beta * s * i / n;
        (
            -infection,
            infection - sigma * e,
            sigma * e - gamma * i,
            gamma * i,
        )
    };
    let (mut s, mut e, mut i, mut r) = (s0, e0, i0, r_init);
    let mut out = Vec::with_capacity(steps + 1);
    for step in 0..=steps {
        out.push(CompartmentPoint {
            t: step as f64 * dt,
            susceptible: s,
            exposed: e,
            infectious: i,
            recovered: r,
        });
        if step == steps {
            break;
        }
        let k1 = deriv(s, e, i);
        let k2 = deriv(
            s + 0.5 * dt * k1.0,
            e + 0.5 * dt * k1.1,
            i + 0.5 * dt * k1.2,
        );
        let k3 = deriv(
            s + 0.5 * dt * k2.0,
            e + 0.5 * dt * k2.1,
            i + 0.5 * dt * k2.2,
        );
        let k4 = deriv(s + dt * k3.0, e + dt * k3.1, i + dt * k3.2);
        s += dt / 6.0 * (k1.0 + 2.0 * k2.0 + 2.0 * k3.0 + k4.0);
        e += dt / 6.0 * (k1.1 + 2.0 * k2.1 + 2.0 * k3.1 + k4.1);
        i += dt / 6.0 * (k1.2 + 2.0 * k2.2 + 2.0 * k3.2 + k4.2);
        r += dt / 6.0 * (k1.3 + 2.0 * k2.3 + 2.0 * k3.3 + k4.3);
        // Same blow-up refusal as SIR: clamping a hugely
        // negative infectious count to 0 while exposed
        // explodes past the population dressed an unstable
        // RK4 step up as a trajectory.
        if ![s, e, i, r].iter().all(|v| fin(*v))
            || [s, e, i, r]
                .iter()
                .any(|v| *v < -1e-6 * n || *v > n * (1.0 + 1e-6))
        {
            return None;
        }
        s = s.max(0.0);
        e = e.max(0.0);
        i = i.max(0.0);
        r = r.max(0.0);
    }
    Some(out)
}

/// SIS endemic equilibrium infectious fraction `1 - gamma/beta`
/// (0 when `beta <= gamma`: disease-free).
pub fn sis_endemic_fraction(beta: f64, gamma: f64) -> Option<f64> {
    if !fin(beta) || beta < 0.0 || !fin(gamma) || gamma < 0.0 {
        return None;
    }
    Some(if beta <= gamma {
        0.0
    } else {
        1.0 - gamma / beta
    })
}

/// Peak infectious count and its time in a trajectory.
pub fn epidemic_peak(trajectory: &[CompartmentPoint]) -> Option<(f64, f64)> {
    if trajectory.is_empty() || trajectory.len() > MAX_MODEL_STEPS + 1 {
        return None;
    }
    // Forged points (negative times or compartment counts,
    // non-finite values) are not a trajectory.
    if trajectory.iter().any(|p| {
        [p.t, p.susceptible, p.exposed, p.infectious, p.recovered]
            .iter()
            .any(|v| !fin(*v) || *v < 0.0)
    }) {
        return None;
    }
    trajectory
        .iter()
        .max_by(|a, b| a.infectious.total_cmp(&b.infectious))
        .map(|p| (p.t, p.infectious))
}

/// Economic order quantity result.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EoqResult {
    pub order_quantity: f64,
    pub orders_per_year: f64,
    pub cycle_years: f64,
    /// Ordering + holding cost per year (excluding purchase).
    pub annual_relevant_cost: f64,
    /// Reorder point for the given lead time (demand during lead).
    pub reorder_point: f64,
}

/// EOQ for annual demand, fixed order cost, per-unit-per-year
/// holding cost and lead time in years.
pub fn eoq(
    annual_demand: f64,
    order_cost: f64,
    holding_cost: f64,
    lead_time_years: f64,
) -> Option<EoqResult> {
    if [annual_demand, order_cost, holding_cost, lead_time_years]
        .iter()
        .any(|v| !fin(*v))
        || annual_demand <= 0.0
        || order_cost < 0.0
        || holding_cost <= 0.0
        || lead_time_years < 0.0
    {
        return None;
    }
    // q = sqrt(2 * demand * order / holding), formed from
    // square roots so the product cannot over/underflow when
    // q itself is representable (2*1e-308*1e-308 underflowed
    // to 0 although q ~ 1.4e-308).
    if order_cost == 0.0 {
        return None;
    }
    let q = (0.5
        * (std::f64::consts::LN_2 + annual_demand.ln() + order_cost.ln() - holding_cost.ln()))
    .exp();
    if !(q > 0.0) || !fin(q) {
        return None;
    }
    let result = EoqResult {
        order_quantity: q,
        orders_per_year: annual_demand / q,
        cycle_years: q / annual_demand,
        annual_relevant_cost: (annual_demand / q) * order_cost + 0.5 * q * holding_cost,
        reorder_point: annual_demand * lead_time_years,
    };
    // Every field, not just the cost: an infinite reorder
    // point rode along whenever the cost stayed finite.
    let all_finite = [
        result.order_quantity,
        result.orders_per_year,
        result.cycle_years,
        result.annual_relevant_cost,
        result.reorder_point,
    ]
    .iter()
    .all(|v| fin(*v));
    all_finite.then_some(result)
}

/// Standard normal loss function `L(z) = E[(Z - z)+] =
/// pdf(z) - z (1 - CDF(z))`.
pub fn normal_loss(z: f64) -> Option<f64> {
    if !fin(z) {
        return None;
    }
    // Survival function directly: `1 - CDF(8)` cancellation
    // made L(8) negative.
    ok(norm_pdf(z) - z * norm_sf(z))
}

/// Newsvendor result for normal demand.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NewsvendorResult {
    pub critical_fractile: f64,
    pub order_quantity: f64,
    pub expected_sales: f64,
    pub expected_leftover: f64,
    pub expected_shortage: f64,
    pub expected_profit: f64,
}

/// Newsvendor with demand `N(mean, sd^2)`, selling `price`,
/// unit `cost` and `salvage` value for leftovers.
pub fn newsvendor_normal(
    mean: f64,
    sd: f64,
    price: f64,
    cost: f64,
    salvage: f64,
) -> Option<NewsvendorResult> {
    if [mean, sd, price, cost, salvage].iter().any(|v| !fin(*v))
        || mean < 0.0
        || sd < 0.0
        || price <= cost
        || cost < salvage
        || salvage < 0.0
    {
        return None;
    }
    let underage = price - cost;
    let overage = cost - salvage;
    // Scale by the larger: underage + overage overflowed
    // to inf at 1e308-scale prices, zeroing the fractile.
    let scale = underage.max(overage);
    let fractile = if scale > 0.0 {
        (underage / scale) / (underage / scale + overage / scale)
    } else {
        0.0
    };
    if sd == 0.0 {
        // Same finite invariant as the sd > 0 branch: this
        // returned expected_profit = inf inside Some.
        let result = NewsvendorResult {
            critical_fractile: fractile,
            order_quantity: mean.max(0.0),
            expected_sales: mean.max(0.0),
            expected_leftover: 0.0,
            expected_shortage: 0.0,
            expected_profit: (price - cost) * mean.max(0.0),
        };
        return [
            result.critical_fractile,
            result.order_quantity,
            result.expected_sales,
            result.expected_leftover,
            result.expected_shortage,
            result.expected_profit,
        ]
        .iter()
        .all(|v| fin(*v))
        .then_some(result);
    }
    // z from whichever tail is small: fractile = 1 - 1e-17
    // rounds to exactly 1 and norm_quantile refused,
    // although z ~ 8.49 from the overage tail ratio.
    let z = if fractile <= 0.5 {
        norm_quantile(fractile)?
    } else {
        let tail = (overage / scale) / (underage / scale + overage / scale);
        -norm_quantile(tail)?
    };
    let q = (mean + z * sd).max(0.0);
    let z_q = (q - mean) / sd;
    let shortage = sd * normal_loss(z_q)?;
    let leftover = shortage + q - mean;
    let sales = mean - shortage;
    let profit = price * sales + salvage * leftover - cost * q;
    let result = NewsvendorResult {
        critical_fractile: fractile,
        order_quantity: q,
        expected_sales: sales,
        expected_leftover: leftover,
        expected_shortage: shortage,
        expected_profit: profit,
    };
    // Every field finite, not just profit: an infinite
    // order quantity rode along when profit stayed finite.
    [
        result.critical_fractile,
        result.order_quantity,
        result.expected_sales,
        result.expected_leftover,
        result.expected_shortage,
        result.expected_profit,
    ]
    .iter()
    .all(|v| fin(*v))
    .then_some(result)
}

/// Safety stock for a cycle service level with normally
/// distributed lead-time demand (`sd_lead`): `z * sd_lead`.
pub fn safety_stock(service_level: f64, sd_lead_demand: f64) -> Option<f64> {
    if !fin(sd_lead_demand) || sd_lead_demand < 0.0 {
        return None;
    }
    ok(norm_quantile(service_level)? * sd_lead_demand)
}

/// Reorder point: mean lead-time demand plus safety stock, with
/// demand-rate and lead-time variability combined as
/// `sqrt(lead * sd_demand^2 + rate^2 * sd_lead^2)` (per-period
/// demand sd, lead time in periods).
pub fn reorder_point(
    demand_rate: f64,
    sd_demand: f64,
    lead_periods: f64,
    sd_lead_periods: f64,
    service_level: f64,
) -> Option<f64> {
    if [demand_rate, sd_demand, lead_periods, sd_lead_periods]
        .iter()
        .any(|v| !fin(*v) || *v < 0.0)
    {
        return None;
    }
    // hypot form: squaring sd_demand overflowed although the
    // combined sd and reorder point are representable.
    let sd_lead = (lead_periods.sqrt() * sd_demand).hypot(demand_rate * sd_lead_periods);
    ok(demand_rate * lead_periods + safety_stock(service_level, sd_lead)?)
}

/// Wagner-Whitin exact lot sizing: minimum setup + holding cost
/// to meet per-period `demand` with setup cost per order and
/// holding cost per unit per period, plus the order quantities
/// per period. Dynamic programming over regeneration points.
pub fn wagner_whitin(
    demand: &[f64],
    setup_cost: f64,
    holding_cost: f64,
) -> Option<(f64, Vec<f64>)> {
    let n = demand.len();
    if n == 0
        || n > MAX_INVENTORY_PERIODS
        || demand.iter().any(|v| !fin(*v) || *v < 0.0)
        || !fin(setup_cost)
        || setup_cost < 0.0
        || !fin(holding_cost)
        || holding_cost < 0.0
    {
        return None;
    }
    // cost[j] = min cost to satisfy periods 0..j (j periods).
    let mut cost = vec![f64::INFINITY; n + 1];
    let mut parent = vec![0usize; n + 1];
    cost[0] = 0.0;
    for j in 1..=n {
        // Last order placed at period i covering i..j.
        let mut holding = 0.0;
        let mut covered = 0.0;
        for i in (0..j).rev() {
            holding += holding_cost * covered;
            covered += demand[i];
            let setup = if covered > 0.0 { setup_cost } else { 0.0 };
            let candidate = cost[i] + setup + holding;
            if candidate < cost[j] {
                cost[j] = candidate;
                parent[j] = i;
            }
        }
    }
    if !fin(cost[n]) {
        return None;
    }
    let mut orders = vec![0.0; n];
    let mut j = n;
    while j > 0 {
        let i = parent[j];
        orders[i] = demand[i..j].iter().sum();
        j = i;
    }
    // Zero setup/holding costs keep the DP cost at 0 while a
    // reconstructed order sums to inf: refuse a plan carrying
    // a non-finite order quantity.
    if orders.iter().any(|o| !fin(*o)) {
        return None;
    }
    Some((cost[n], orders))
}

// ---------------------------------------------------------------------
// Grayscale image processing
// ---------------------------------------------------------------------

/// How convolution/morphology treat out-of-bounds samples.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BorderMode {
    /// Replicate the edge pixel.
    Clamp,
    /// Wrap around (toroidal).
    Wrap,
    /// Zero padding.
    Zero,
    /// Reflect about the edge (half-sample symmetric).
    Mirror,
}

/// An 8-bit grayscale image, row-major. Construction validates
/// shape and caps; every operation re-checks the pixel count so
/// a forged value cannot force unbounded work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrayImage {
    width: usize,
    height: usize,
    pixels: Vec<u8>,
}

impl GrayImage {
    /// Build from dimensions and row-major pixels.
    pub fn new(width: usize, height: usize, pixels: Vec<u8>) -> Option<GrayImage> {
        if width == 0 || height == 0 || width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
            return None;
        }
        let count = width.checked_mul(height)?;
        if count > MAX_IMAGE_PIXELS || pixels.len() != count {
            return None;
        }
        Some(GrayImage {
            width,
            height,
            pixels,
        })
    }

    /// Build from rows of pixels.
    pub fn from_rows(rows: &[Vec<u8>]) -> Option<GrayImage> {
        if rows.is_empty() {
            return None;
        }
        let width = rows[0].len();
        if rows.iter().any(|r| r.len() != width) {
            return None;
        }
        GrayImage::new(width, rows.len(), rows.iter().flatten().copied().collect())
    }

    pub fn width(&self) -> usize {
        self.width
    }

    pub fn height(&self) -> usize {
        self.height
    }

    /// Pixel at `(x, y)`, `None` out of bounds.
    pub fn get(&self, x: usize, y: usize) -> Option<u8> {
        if x < self.width && y < self.height {
            self.pixels.get(y * self.width + x).copied()
        } else {
            None
        }
    }

    /// Row-major pixels.
    pub fn pixels(&self) -> &[u8] {
        &self.pixels
    }

    fn sample(&self, x: i64, y: i64, border: BorderMode) -> f64 {
        let (w, h) = (self.width as i64, self.height as i64);
        let resolve = |v: i64, size: i64| -> Option<i64> {
            match border {
                BorderMode::Clamp => Some(v.clamp(0, size - 1)),
                BorderMode::Wrap => Some(v.rem_euclid(size)),
                BorderMode::Zero => {
                    if v < 0 || v >= size {
                        None
                    } else {
                        Some(v)
                    }
                }
                BorderMode::Mirror => {
                    if size == 1 {
                        return Some(0);
                    }
                    let period = 2 * size - 2;
                    let m = v.rem_euclid(period);
                    Some(if m < size { m } else { period - m })
                }
            }
        };
        match (resolve(x, w), resolve(y, h)) {
            (Some(xx), Some(yy)) => self.pixels[(yy * w + xx) as usize] as f64,
            _ => 0.0,
        }
    }

    fn map_pixels(&self, f: impl Fn(u8) -> u8) -> GrayImage {
        GrayImage {
            width: self.width,
            height: self.height,
            pixels: self.pixels.iter().map(|&p| f(p)).collect(),
        }
    }

    /// 256-bin histogram.
    pub fn histogram(&self) -> [u64; 256] {
        let mut hist = [0u64; 256];
        for &p in &self.pixels {
            hist[p as usize] += 1;
        }
        hist
    }

    /// Mean pixel value.
    pub fn mean(&self) -> f64 {
        self.pixels.iter().map(|&p| p as f64).sum::<f64>() / self.pixels.len() as f64
    }

    /// Otsu threshold maximising between-class variance (the
    /// smallest maximiser on ties; a constant image returns its
    /// own value).
    pub fn otsu_threshold(&self) -> u8 {
        let hist = self.histogram();
        let total = self.pixels.len() as f64;
        let sum_total: f64 = hist
            .iter()
            .enumerate()
            .map(|(v, &c)| v as f64 * c as f64)
            .sum();
        let (mut weight_bg, mut sum_bg) = (0.0, 0.0);
        let (mut best_var, mut best_t) = (-1.0, self.pixels[0]);
        for t in 0..256usize {
            weight_bg += hist[t] as f64;
            if weight_bg == 0.0 {
                continue;
            }
            let weight_fg = total - weight_bg;
            if weight_fg == 0.0 {
                break;
            }
            sum_bg += t as f64 * hist[t] as f64;
            let mean_bg = sum_bg / weight_bg;
            let mean_fg = (sum_total - sum_bg) / weight_fg;
            let between = weight_bg * weight_fg * (mean_bg - mean_fg).powi(2);
            if between > best_var {
                best_var = between;
                best_t = t as u8;
            }
        }
        best_t
    }

    /// Binary threshold: 255 where pixel > `threshold`, else 0.
    pub fn threshold(&self, threshold: u8) -> GrayImage {
        self.map_pixels(|p| if p > threshold { 255 } else { 0 })
    }

    /// Histogram equalisation (CDF mapping; constant images are
    /// returned unchanged).
    pub fn equalize_histogram(&self) -> GrayImage {
        let hist = self.histogram();
        let total = self.pixels.len() as f64;
        let mut cdf = [0f64; 256];
        let mut running = 0.0;
        for v in 0..256 {
            running += hist[v] as f64;
            cdf[v] = running;
        }
        let cdf_min = cdf.iter().copied().find(|&c| c > 0.0).unwrap_or(total);
        if total <= cdf_min {
            return self.clone();
        }
        let lut: Vec<u8> = (0..256)
            .map(|v| {
                (((cdf[v] - cdf_min) / (total - cdf_min)) * 255.0)
                    .round()
                    .clamp(0.0, 255.0) as u8
            })
            .collect();
        self.map_pixels(|p| lut[p as usize])
    }

    /// Photographic negative.
    pub fn invert(&self) -> GrayImage {
        self.map_pixels(|p| 255 - p)
    }

    /// Gamma correction `255 * (p/255)^gamma`.
    pub fn gamma(&self, gamma: f64) -> Option<GrayImage> {
        if !fin(gamma) || gamma <= 0.0 {
            return None;
        }
        Some(self.map_pixels(|p| {
            (255.0 * (p as f64 / 255.0).powf(gamma))
                .round()
                .clamp(0.0, 255.0) as u8
        }))
    }

    /// Convolve (correlate, as usual in image processing) with a
    /// rectangular kernel, rounding and clamping to `u8`.
    pub fn convolve(&self, kernel: &[Vec<f64>], border: BorderMode) -> Option<GrayImage> {
        let raw = self.convolve_f64(kernel, border)?;
        GrayImage::new(
            self.width,
            self.height,
            raw.iter()
                .map(|v| v.round().clamp(0.0, 255.0) as u8)
                .collect(),
        )
    }

    /// Convolution returning unclamped `f64` samples.
    pub fn convolve_f64(&self, kernel: &[Vec<f64>], border: BorderMode) -> Option<Vec<f64>> {
        if kernel.is_empty() || kernel.len() > MAX_KERNEL_DIM {
            return None;
        }
        let kw = kernel[0].len();
        if kw == 0 || kw > MAX_KERNEL_DIM || kernel.len() % 2 == 0 || kw % 2 == 0 {
            return None;
        }
        if kernel.iter().any(|r| r.len() != kw || !all_finite(r)) {
            return None;
        }
        let work = (self.pixels.len() as u64)
            .checked_mul(kernel.len() as u64)?
            .checked_mul(kw as u64)?;
        if work > 256_000_000 {
            return None;
        }
        let (ry, rx) = ((kernel.len() / 2) as i64, (kw / 2) as i64);
        let mut out = Vec::with_capacity(self.pixels.len());
        for y in 0..self.height as i64 {
            for x in 0..self.width as i64 {
                let mut acc = 0.0;
                for ky in 0..kernel.len() {
                    for kx in 0..kw {
                        acc += kernel[ky][kx]
                            * self.sample(x + kx as i64 - rx, y + ky as i64 - ry, border);
                    }
                }
                if !fin(acc) {
                    return None;
                }
                out.push(acc);
            }
        }
        Some(out)
    }

    /// Box blur with the given radius.
    pub fn box_blur(&self, radius: usize, border: BorderMode) -> Option<GrayImage> {
        if radius == 0 || radius > MAX_KERNEL_DIM / 2 {
            return None;
        }
        let size = 2 * radius + 1;
        let kernel = vec![vec![1.0 / (size * size) as f64; size]; size];
        self.convolve(&kernel, border)
    }

    /// Gaussian blur with standard deviation `sigma` (kernel
    /// radius `ceil(3 sigma)`, capped).
    pub fn gaussian_blur(&self, sigma: f64, border: BorderMode) -> Option<GrayImage> {
        let kernel = gaussian_kernel_2d(sigma)?;
        self.convolve(&kernel, border)
    }

    /// Sobel gradient magnitude (clamped to `u8`).
    pub fn sobel_magnitude(&self, border: BorderMode) -> Option<GrayImage> {
        let (gx, gy) = self.sobel_gradients(border)?;
        GrayImage::new(
            self.width,
            self.height,
            gx.iter()
                .zip(&gy)
                .map(|(a, b)| a.hypot(*b).round().clamp(0.0, 255.0) as u8)
                .collect(),
        )
    }

    /// Sobel `(gx, gy)` gradient fields.
    pub fn sobel_gradients(&self, border: BorderMode) -> Option<(Vec<f64>, Vec<f64>)> {
        let kx = vec![
            vec![-1.0, 0.0, 1.0],
            vec![-2.0, 0.0, 2.0],
            vec![-1.0, 0.0, 1.0],
        ];
        let ky = vec![
            vec![-1.0, -2.0, -1.0],
            vec![0.0, 0.0, 0.0],
            vec![1.0, 2.0, 1.0],
        ];
        Some((
            self.convolve_f64(&kx, border)?,
            self.convolve_f64(&ky, border)?,
        ))
    }

    /// Laplacian edge response (4-neighbour), clamped.
    pub fn laplacian(&self, border: BorderMode) -> Option<GrayImage> {
        self.convolve(
            &[
                vec![0.0, 1.0, 0.0],
                vec![1.0, -4.0, 1.0],
                vec![0.0, 1.0, 0.0],
            ],
            border,
        )
    }

    /// Unsharp-style sharpening kernel.
    pub fn sharpen(&self, border: BorderMode) -> Option<GrayImage> {
        self.convolve(
            &[
                vec![0.0, -1.0, 0.0],
                vec![-1.0, 5.0, -1.0],
                vec![0.0, -1.0, 0.0],
            ],
            border,
        )
    }

    /// Median filter with square window radius 1 or 2.
    pub fn median_filter(&self, radius: usize, border: BorderMode) -> Option<GrayImage> {
        if radius == 0 || radius > 2 {
            return None;
        }
        let r = radius as i64;
        let mut out = Vec::with_capacity(self.pixels.len());
        let mut window = Vec::with_capacity((2 * radius + 1).pow(2));
        for y in 0..self.height as i64 {
            for x in 0..self.width as i64 {
                window.clear();
                for dy in -r..=r {
                    for dx in -r..=r {
                        window.push(self.sample(x + dx, y + dy, border) as u8);
                    }
                }
                window.sort_unstable();
                out.push(window[window.len() / 2]);
            }
        }
        GrayImage::new(self.width, self.height, out)
    }

    fn morph(&self, radius: usize, erode: bool) -> Option<GrayImage> {
        if radius == 0 || radius > MAX_KERNEL_DIM / 2 {
            return None;
        }
        let r = radius as i64;
        let mut out = Vec::with_capacity(self.pixels.len());
        for y in 0..self.height as i64 {
            for x in 0..self.width as i64 {
                let mut best = if erode { u8::MAX } else { 0u8 };
                for dy in -r..=r {
                    for dx in -r..=r {
                        // Clamp borders for morphology.
                        let v = self.sample(x + dx, y + dy, BorderMode::Clamp) as u8;
                        best = if erode { best.min(v) } else { best.max(v) };
                    }
                }
                out.push(best);
            }
        }
        GrayImage::new(self.width, self.height, out)
    }

    /// Grayscale erosion (square structuring element, clamped
    /// borders).
    pub fn erode(&self, radius: usize) -> Option<GrayImage> {
        self.morph(radius, true)
    }

    /// Grayscale dilation.
    pub fn dilate(&self, radius: usize) -> Option<GrayImage> {
        self.morph(radius, false)
    }

    /// Morphological opening (erode then dilate): removes bright
    /// features smaller than the structuring element.
    pub fn opening(&self, radius: usize) -> Option<GrayImage> {
        self.erode(radius)?.dilate(radius)
    }

    /// Morphological closing (dilate then erode).
    pub fn closing(&self, radius: usize) -> Option<GrayImage> {
        self.dilate(radius)?.erode(radius)
    }

    /// Connected components of foreground pixels (`> threshold`)
    /// under 4- or 8-connectivity. Returns `(labels, sizes)`
    /// with background label 0 and components numbered from 1 in
    /// raster order.
    pub fn connected_components(
        &self,
        threshold: u8,
        eight_connected: bool,
    ) -> (Vec<u32>, Vec<usize>) {
        let mut labels = vec![0u32; self.pixels.len()];
        let mut sizes: Vec<usize> = Vec::new();
        let dirs: &[(i64, i64)] = if eight_connected {
            &[
                (-1, 0),
                (1, 0),
                (0, -1),
                (0, 1),
                (-1, -1),
                (-1, 1),
                (1, -1),
                (1, 1),
            ]
        } else {
            &[(-1, 0), (1, 0), (0, -1), (0, 1)]
        };
        for start in 0..self.pixels.len() {
            if self.pixels[start] <= threshold || labels[start] != 0 {
                continue;
            }
            let label = sizes.len() as u32 + 1;
            let mut stack = vec![start];
            labels[start] = label;
            let mut size = 0usize;
            while let Some(at) = stack.pop() {
                size += 1;
                let (x, y) = ((at % self.width) as i64, (at / self.width) as i64);
                for &(dx, dy) in dirs {
                    let (nx, ny) = (x + dx, y + dy);
                    if nx < 0 || ny < 0 || nx >= self.width as i64 || ny >= self.height as i64 {
                        continue;
                    }
                    let next = ny as usize * self.width + nx as usize;
                    if self.pixels[next] > threshold && labels[next] == 0 {
                        labels[next] = label;
                        stack.push(next);
                    }
                }
            }
            sizes.push(size);
        }
        (labels, sizes)
    }

    /// Integral image (summed-area table) with a zero border:
    /// `(width + 1) x (height + 1)` entries.
    pub fn integral_image(&self) -> Vec<Vec<u64>> {
        let mut out = vec![vec![0u64; self.width + 1]; self.height + 1];
        for y in 0..self.height {
            let mut row_sum = 0u64;
            for x in 0..self.width {
                row_sum += self.pixels[y * self.width + x] as u64;
                out[y + 1][x + 1] = out[y][x + 1] + row_sum;
            }
        }
        out
    }

    /// Sum over the rectangle `[x0, x1) x [y0, y1)` via the
    /// integral image; `None` for empty/out-of-bounds rectangles.
    pub fn rect_sum(&self, x0: usize, y0: usize, x1: usize, y1: usize) -> Option<u64> {
        if x0 >= x1 || y0 >= y1 || x1 > self.width || y1 > self.height {
            return None;
        }
        let integral = self.integral_image();
        Some(integral[y1][x1] + integral[y0][x0] - integral[y0][x1] - integral[y1][x0])
    }

    /// Bilinear resize to `new_width x new_height`
    /// (align-corners sampling).
    pub fn resize_bilinear(&self, new_width: usize, new_height: usize) -> Option<GrayImage> {
        if new_width == 0 || new_height == 0 {
            return None;
        }
        let count = new_width.checked_mul(new_height)?;
        if count > MAX_IMAGE_PIXELS || new_width > MAX_IMAGE_DIM || new_height > MAX_IMAGE_DIM {
            return None;
        }
        let mut out = Vec::with_capacity(count);
        for y in 0..new_height {
            let src_y = if new_height == 1 {
                0.0
            } else {
                y as f64 * (self.height - 1) as f64 / (new_height - 1) as f64
            };
            for x in 0..new_width {
                let src_x = if new_width == 1 {
                    0.0
                } else {
                    x as f64 * (self.width - 1) as f64 / (new_width - 1) as f64
                };
                let (x0, y0) = (src_x.floor() as usize, src_y.floor() as usize);
                let (x1, y1) = ((x0 + 1).min(self.width - 1), (y0 + 1).min(self.height - 1));
                let (fx, fy) = (src_x - x0 as f64, src_y - y0 as f64);
                let value =
                    self.sample(x0 as i64, y0 as i64, BorderMode::Clamp) * (1.0 - fx) * (1.0 - fy)
                        + self.sample(x1 as i64, y0 as i64, BorderMode::Clamp) * fx * (1.0 - fy)
                        + self.sample(x0 as i64, y1 as i64, BorderMode::Clamp) * (1.0 - fx) * fy
                        + self.sample(x1 as i64, y1 as i64, BorderMode::Clamp) * fx * fy;
                out.push(value.round().clamp(0.0, 255.0) as u8);
            }
        }
        GrayImage::new(new_width, new_height, out)
    }

    /// Mean squared error against a same-size image.
    pub fn mse(&self, other: &GrayImage) -> Option<f64> {
        if self.width != other.width || self.height != other.height {
            return None;
        }
        Some(
            self.pixels
                .iter()
                .zip(&other.pixels)
                .map(|(a, b)| (*a as f64 - *b as f64).powi(2))
                .sum::<f64>()
                / self.pixels.len() as f64,
        )
    }

    /// Peak signal-to-noise ratio in dB (`f64::INFINITY` for
    /// identical images).
    pub fn psnr(&self, other: &GrayImage) -> Option<f64> {
        let mse = self.mse(other)?;
        if mse == 0.0 {
            return Some(f64::INFINITY);
        }
        ok(10.0 * (255.0 * 255.0 / mse).log10())
    }

    /// Global SSIM (single-window structural similarity with the
    /// standard stabilisers `C1 = (0.01*255)^2`,
    /// `C2 = (0.03*255)^2`).
    pub fn ssim(&self, other: &GrayImage) -> Option<f64> {
        if self.width != other.width || self.height != other.height {
            return None;
        }
        let (mu_x, mu_y) = (self.mean(), other.mean());
        let n = self.pixels.len() as f64;
        let var_x = self
            .pixels
            .iter()
            .map(|&p| (p as f64 - mu_x).powi(2))
            .sum::<f64>()
            / n;
        let var_y = other
            .pixels
            .iter()
            .map(|&p| (p as f64 - mu_y).powi(2))
            .sum::<f64>()
            / n;
        let cov = self
            .pixels
            .iter()
            .zip(&other.pixels)
            .map(|(a, b)| (*a as f64 - mu_x) * (*b as f64 - mu_y))
            .sum::<f64>()
            / n;
        let (c1, c2) = ((0.01 * 255.0f64).powi(2), (0.03 * 255.0f64).powi(2));
        ok(((2.0 * mu_x * mu_y + c1) * (2.0 * cov + c2))
            / ((mu_x * mu_x + mu_y * mu_y + c1) * (var_x + var_y + c2)))
    }
}

/// Normalised 2-D Gaussian kernel with radius `ceil(3 sigma)`.
pub fn gaussian_kernel_2d(sigma: f64) -> Option<Vec<Vec<f64>>> {
    if !fin(sigma) || sigma <= 0.0 {
        return None;
    }
    // Bound sigma before the cast: 2 * radius + 1 overflowed
    // usize (panic in overflow-checked builds) at sigma ~ 4e18.
    if sigma > MAX_KERNEL_DIM as f64 / 3.0 {
        return None;
    }
    let radius = (3.0 * sigma).ceil() as usize;
    if radius == 0 || 2 * radius + 1 > MAX_KERNEL_DIM {
        return None;
    }
    let r = radius as i64;
    let mut kernel: Vec<Vec<f64>> = (-r..=r)
        .map(|y| {
            (-r..=r)
                .map(|x| (-((x * x + y * y) as f64) / (2.0 * sigma * sigma)).exp())
                .collect()
        })
        .collect();
    let sum: f64 = kernel.iter().flatten().sum();
    if !(sum > 0.0) {
        return None;
    }
    for row in &mut kernel {
        for v in row {
            *v /= sum;
        }
    }
    Some(kernel)
}

// ---------------------------------------------------------------------
// Digital filter design and spectral estimation
// ---------------------------------------------------------------------

/// One second-order section `H(z) = (b0 + b1 z^-1 + b2 z^-2) /
/// (1 + a1 z^-1 + a2 z^-2)` (first-order sections have
/// `b2 = a2 = 0`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Sos {
    pub b: [f64; 3],
    pub a: [f64; 3],
}

/// Low-pass or high-pass prototype transform.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterKind {
    Lowpass,
    Highpass,
}

fn sos_from_poles(
    poles: &[Complex],
    kind: FilterKind,
    cutoff_hz: f64,
    sample_rate: f64,
    target_gain: f64,
) -> Option<Vec<Sos>> {
    if !fin(cutoff_hz)
        || !fin(sample_rate)
        || sample_rate <= 0.0
        || cutoff_hz <= 0.0
        || cutoff_hz >= sample_rate / 2.0
    {
        return None;
    }
    let c = 2.0 * sample_rate;
    let omega_c = c * (std::f64::consts::PI * cutoff_hz / sample_rate).tan();
    let mut sections = Vec::new();
    for pole in poles {
        if pole.im < -1e-12 {
            continue; // conjugate partner already emitted
        }
        // Analog pole: LP scales the prototype, HP inverts it.
        let analog = match kind {
            FilterKind::Lowpass => Complex::new(pole.re * omega_c, pole.im * omega_c)?,
            FilterKind::Highpass => {
                let denom = pole.re * pole.re + pole.im * pole.im;
                if denom == 0.0 {
                    return None;
                }
                Complex::new(omega_c * pole.re / denom, -omega_c * pole.im / denom)?
            }
        };
        // Bilinear map z = (c + p) / (c - p).
        let z = Complex::new(c + analog.re, analog.im)?
            .div(Complex::new(c - analog.re, -analog.im)?)?;
        if z.abs() >= 1.0 {
            return None;
        }
        let section = if pole.im.abs() <= 1e-12 {
            Sos {
                b: match kind {
                    FilterKind::Lowpass => [1.0, 1.0, 0.0],
                    FilterKind::Highpass => [1.0, -1.0, 0.0],
                },
                a: [1.0, -z.re, 0.0],
            }
        } else {
            Sos {
                b: match kind {
                    FilterKind::Lowpass => [1.0, 2.0, 1.0],
                    FilterKind::Highpass => [1.0, -2.0, 1.0],
                },
                a: [1.0, -2.0 * z.re, z.re * z.re + z.im * z.im],
            }
        };
        sections.push(section);
    }
    if sections.is_empty() {
        return None;
    }
    // Normalise gain at DC (low-pass) or Nyquist (high-pass).
    let at = match kind {
        FilterKind::Lowpass => 0.0,
        FilterKind::Highpass => sample_rate / 2.0,
    };
    let gain = sos_magnitude_response(&sections, sample_rate, at)?;
    if !(gain > 0.0) {
        return None;
    }
    let scale = target_gain / gain;
    for v in &mut sections[0].b {
        *v *= scale;
    }
    Some(sections)
}

/// Butterworth IIR design (order 1..=[`MAX_FILTER_ORDER`]) as
/// SOS by the bilinear transform with frequency prewarping.
/// Magnitude at the cutoff is `1/sqrt(2)` (-3 dB).
pub fn butterworth_sos(
    order: usize,
    kind: FilterKind,
    cutoff_hz: f64,
    sample_rate: f64,
) -> Option<Vec<Sos>> {
    if order == 0 || order > MAX_FILTER_ORDER {
        return None;
    }
    let poles: Vec<Complex> = (1..=order)
        .map(|k| {
            let theta = std::f64::consts::PI * (2 * k + order - 1) as f64 / (2 * order) as f64;
            Complex::new(theta.cos(), theta.sin())
        })
        .collect::<Option<_>>()?;
    sos_from_poles(&poles, kind, cutoff_hz, sample_rate, 1.0)
}

/// Chebyshev type-I IIR design with `ripple_db` passband ripple
/// (0 < ripple <= 12 dB), as SOS. Passband magnitude ripples
/// between 1 and `1/sqrt(1+epsilon^2)`; the cutoff is the ripple
/// edge.
pub fn chebyshev1_sos(
    order: usize,
    kind: FilterKind,
    cutoff_hz: f64,
    sample_rate: f64,
    ripple_db: f64,
) -> Option<Vec<Sos>> {
    if order == 0
        || order > MAX_FILTER_ORDER
        || !fin(ripple_db)
        || ripple_db <= 0.0
        || ripple_db > 12.0
    {
        return None;
    }
    let epsilon = (10f64.powf(ripple_db / 10.0) - 1.0).sqrt();
    let mu = (1.0 / epsilon).asinh() / order as f64;
    let poles: Vec<Complex> = (1..=order)
        .map(|k| {
            let theta = std::f64::consts::PI * (2 * k - 1) as f64 / (2 * order) as f64;
            Complex::new(-mu.sinh() * theta.sin(), mu.cosh() * theta.cos())
        })
        .collect::<Option<_>>()?;
    let target = if order % 2 == 0 {
        1.0 / (1.0 + epsilon * epsilon).sqrt()
    } else {
        1.0
    };
    sos_from_poles(&poles, kind, cutoff_hz, sample_rate, target)
}

/// Whether every section is stable (Jury criteria for the
/// denominator quadratic).
pub fn sos_is_stable(sections: &[Sos]) -> bool {
    !sections.is_empty()
        && sections.len() <= MAX_FILTER_ORDER
        && sections.iter().all(|s| {
            s.b.iter().chain(&s.a).all(|v| v.is_finite())
                && s.a[0] == 1.0
                && s.a[2].abs() < 1.0
                && 1.0 + s.a[1] + s.a[2] > 0.0
                && 1.0 - s.a[1] + s.a[2] > 0.0
                && s.a[1].abs() < 1.0 + s.a[2]
        })
}

fn sos_response(sections: &[Sos], sample_rate: f64, freq_hz: f64) -> Option<Complex> {
    if sections.is_empty()
        || sections.len() > MAX_FILTER_ORDER
        || !fin(sample_rate)
        || sample_rate <= 0.0
        || !fin(freq_hz)
        || freq_hz < 0.0
        || freq_hz > sample_rate / 2.0
        || sections
            .iter()
            .any(|s| s.b.iter().chain(&s.a).any(|v| !v.is_finite()))
    {
        return None;
    }
    let w = std::f64::consts::TAU * freq_hz / sample_rate;
    let z1 = Complex::new(w.cos(), -w.sin())?;
    let z2 = z1.mul(z1)?;
    let mut out = Complex::new(1.0, 0.0)?;
    for s in sections {
        let num = Complex::new(s.b[0], 0.0)?
            .add(z1.mul(Complex::new(s.b[1], 0.0)?)?)?
            .add(z2.mul(Complex::new(s.b[2], 0.0)?)?)?;
        let den = Complex::new(s.a[0], 0.0)?
            .add(z1.mul(Complex::new(s.a[1], 0.0)?)?)?
            .add(z2.mul(Complex::new(s.a[2], 0.0)?)?)?;
        out = out.mul(num.div(den)?)?;
    }
    Some(out)
}

/// Magnitude response `|H(e^{jw})|` at `freq_hz`.
pub fn sos_magnitude_response(sections: &[Sos], sample_rate: f64, freq_hz: f64) -> Option<f64> {
    ok(sos_response(sections, sample_rate, freq_hz)?.abs())
}

/// Phase response in radians, principal value `(-pi, pi]`.
pub fn sos_phase_response(sections: &[Sos], sample_rate: f64, freq_hz: f64) -> Option<f64> {
    let h = sos_response(sections, sample_rate, freq_hz)?;
    ok(h.im.atan2(h.re))
}

/// Group delay in samples at `freq_hz` (numeric phase slope).
pub fn sos_group_delay(sections: &[Sos], sample_rate: f64, freq_hz: f64) -> Option<f64> {
    if !fin(sample_rate)
        || sample_rate <= 0.0
        || !fin(freq_hz)
        || freq_hz < 0.0
        || freq_hz > sample_rate / 2.0
    {
        return None;
    }
    let dw = 1e-5; // radians/sample
    let df = dw * sample_rate / std::f64::consts::TAU;
    let lo = (freq_hz - df).max(0.0);
    let hi = (freq_hz + df).min(sample_rate / 2.0);
    if !(hi > lo) {
        return None;
    }
    let phase_lo = sos_phase_response(sections, sample_rate, lo)?;
    let phase_hi = sos_phase_response(sections, sample_rate, hi)?;
    let mut diff = phase_hi - phase_lo;
    while diff > std::f64::consts::PI {
        diff -= std::f64::consts::TAU;
    }
    while diff <= -std::f64::consts::PI {
        diff += std::f64::consts::TAU;
    }
    let actual_dw = std::f64::consts::TAU * (hi - lo) / sample_rate;
    ok(-diff / actual_dw)
}

/// Filter a signal through the SOS cascade (direct-form II
/// transposed per section, zero initial state). Refuses
/// unstable sections and non-finite outputs.
pub fn sos_apply(sections: &[Sos], x: &[f64]) -> Option<Vec<f64>> {
    if !sos_is_stable(sections) || x.is_empty() || x.len() > MAX_SIGNAL22_LEN || !all_finite(x) {
        return None;
    }
    let mut states = vec![(0.0f64, 0.0f64); sections.len()];
    let mut out = Vec::with_capacity(x.len());
    for &input in x {
        let mut value = input;
        for (section, state) in sections.iter().zip(&mut states) {
            let y = section.b[0] * value + state.0;
            state.0 = section.b[1] * value - section.a[1] * y + state.1;
            state.1 = section.b[2] * value - section.a[2] * y;
            value = y;
            if !fin(value) || !fin(state.0) || !fin(state.1) {
                return None;
            }
        }
        out.push(value);
    }
    Some(out)
}

fn check_signal22(x: &[f64]) -> Option<()> {
    if x.is_empty() || x.len() > MAX_SIGNAL22_LEN || !all_finite(x) {
        None
    } else {
        Some(())
    }
}

/// Welch power spectral density (one-sided): averaged windowed
/// periodograms of `segment_len` (power of two) with the given
/// overlap fraction in `[0, 0.95)`. Returns `(freqs, psd)` with
/// `segment_len/2 + 1` bins; integrating the PSD over frequency
/// approximates the signal variance.
pub fn welch_psd(
    x: &[f64],
    sample_rate: f64,
    segment_len: usize,
    overlap: f64,
    window: Window,
) -> Option<(Vec<f64>, Vec<f64>)> {
    let (freqs, psd, _) = welch_cross(x, None, sample_rate, segment_len, overlap, window)?;
    Some((freqs, psd))
}

/// Magnitude-squared coherence between two signals (Welch
/// averaged), in `[0, 1]` per frequency bin.
pub fn coherence(
    x: &[f64],
    y: &[f64],
    sample_rate: f64,
    segment_len: usize,
    overlap: f64,
    window: Window,
) -> Option<(Vec<f64>, Vec<f64>)> {
    if x.len() != y.len() {
        return None;
    }
    // Coherence is scale-invariant: normalise each signal
    // so periodogram squares cannot overflow into inf/inf.
    let normalize = |signal: &[f64]| -> Vec<f64> {
        let scale = signal.iter().fold(0.0_f64, |m, v| m.max(v.abs()));
        if scale > 0.0 {
            signal.iter().map(|v| v / scale).collect()
        } else {
            signal.to_vec()
        }
    };
    let (x, y) = (normalize(x), normalize(y));
    let (freqs, _, coh) = welch_cross(&x, Some(&y), sample_rate, segment_len, overlap, window)?;
    Some((freqs, coh?))
}

fn welch_cross(
    x: &[f64],
    y: Option<&[f64]>,
    sample_rate: f64,
    segment_len: usize,
    overlap: f64,
    window: Window,
) -> Option<(Vec<f64>, Vec<f64>, Option<Vec<f64>>)> {
    check_signal22(x)?;
    if let Some(y) = y {
        check_signal22(y)?;
    }
    if !fin(sample_rate)
        || sample_rate <= 0.0
        || segment_len < 4
        || segment_len > 16_384
        || !segment_len.is_power_of_two()
        || segment_len > x.len()
        || !fin(overlap)
        || overlap < 0.0
        || overlap >= 0.95
    {
        return None;
    }
    let hop = ((segment_len as f64 * (1.0 - overlap)).round() as usize).max(1);
    let win = window_coefficients(window, segment_len)?;
    let win_power: f64 = win.iter().map(|v| v * v).sum();
    if !(win_power > 0.0) {
        return None;
    }
    let bins = segment_len / 2 + 1;
    let (mut pxx, mut pyy, mut pxy_re, mut pxy_im) = (
        vec![0.0; bins],
        vec![0.0; bins],
        vec![0.0; bins],
        vec![0.0; bins],
    );
    let mut segments = 0usize;
    let mut start = 0usize;
    while start + segment_len <= x.len() {
        let spectrum = |signal: &[f64]| -> Option<Vec<Complex>> {
            let mean = signal[start..start + segment_len].iter().sum::<f64>() / segment_len as f64;
            let framed: Vec<Complex> = (0..segment_len)
                .map(|i| Complex {
                    re: (signal[start + i] - mean) * win[i],
                    im: 0.0,
                })
                .collect();
            fft(&framed, false)
        };
        let fx = spectrum(x)?;
        let fy = match y {
            Some(y) => Some(spectrum(y)?),
            None => None,
        };
        for bin in 0..bins {
            pxx[bin] += fx[bin].re * fx[bin].re + fx[bin].im * fx[bin].im;
            if let Some(fy) = &fy {
                pyy[bin] += fy[bin].re * fy[bin].re + fy[bin].im * fy[bin].im;
                // conj(Fx) * Fy
                pxy_re[bin] += fx[bin].re * fy[bin].re + fx[bin].im * fy[bin].im;
                pxy_im[bin] += fx[bin].re * fy[bin].im - fx[bin].im * fy[bin].re;
            }
        }
        segments += 1;
        start += hop;
    }
    if segments == 0 {
        return None;
    }
    let scale = 1.0 / (sample_rate * win_power * segments as f64);
    let mut psd: Vec<f64> = pxx.iter().map(|v| v * scale).collect();
    for bin in 1..bins - 1 {
        psd[bin] *= 2.0; // one-sided
    }
    if psd.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let freqs: Vec<f64> = (0..bins)
        .map(|bin| bin as f64 * sample_rate / segment_len as f64)
        .collect();
    let coh = if y.is_some() {
        let mut out = Vec::with_capacity(bins);
        for bin in 0..bins {
            let value = if pxx[bin] > 0.0 && pyy[bin] > 0.0 {
                let ratio = pxy_re[bin].hypot(pxy_im[bin]) / pxx[bin].sqrt() / pyy[bin].sqrt();
                ratio * ratio
            } else {
                0.0
            };
            out.push(value.clamp(0.0, 1.0));
        }
        Some(out)
    } else {
        None
    };
    Some((freqs, psd, coh))
}

/// Linear predictive coding coefficients by Levinson-Durbin on
/// the biased autocorrelation: returns `(a, reflection,
/// residual_variance)` with predictor `x[n] ~= sum a_i x[n-1-i]`.
/// Reflection coefficients have magnitude < 1 for a valid
/// (positive-definite) autocorrelation.
pub fn lpc_coefficients(x: &[f64], order: usize) -> Option<(Vec<f64>, Vec<f64>, f64)> {
    check_signal22(x)?;
    if order == 0 || order > MAX_LPC_ORDER || order >= x.len() {
        return None;
    }
    let n = x.len() as f64;
    let mean = x.iter().sum::<f64>() / n;
    let autocorr: Vec<f64> = (0..=order)
        .map(|lag| {
            (0..x.len() - lag)
                .map(|i| (x[i] - mean) * (x[i + lag] - mean))
                .sum::<f64>()
                / n
        })
        .collect();
    if !(autocorr[0] > 0.0) || autocorr.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let mut a = vec![0.0; order];
    let mut reflection = Vec::with_capacity(order);
    let mut error = autocorr[0];
    for i in 0..order {
        let mut acc = autocorr[i + 1];
        for j in 0..i {
            acc -= a[j] * autocorr[i - j];
        }
        if !(error > 0.0) {
            return None;
        }
        let k = acc / error;
        if !fin(k) || k.abs() >= 1.0 {
            return None;
        }
        reflection.push(k);
        let prev = a.clone();
        a[i] = k;
        for j in 0..i {
            a[j] = prev[j] - k * prev[i - 1 - j];
        }
        error *= 1.0 - k * k;
    }
    if a.iter().any(|v| !v.is_finite()) || !fin(error) {
        return None;
    }
    Some((a, reflection, error))
}

fn check_spectrum(freqs: &[f64], psd: &[f64]) -> Option<()> {
    if freqs.is_empty()
        || freqs.len() > MAX_SIGNAL22_LEN
        || freqs.len() != psd.len()
        || freqs.iter().any(|v| !fin(*v) || *v < 0.0)
        || psd.iter().any(|v| !fin(*v) || *v < 0.0)
        || !(psd.iter().sum::<f64>() > 0.0)
    {
        None
    } else {
        Some(())
    }
}

/// Spectral centroid (power-weighted mean frequency).
pub fn spectral_centroid(freqs: &[f64], psd: &[f64]) -> Option<f64> {
    check_spectrum(freqs, psd)?;
    // Scale psd by its max and freqs by theirs: the raw sums
    // over/underflowed (inf/inf, 0/0) at representable
    // extremes although the centroid is a plain average.
    let p_max = psd.iter().copied().fold(0.0f64, f64::max);
    let f_max = freqs.iter().copied().fold(0.0f64, f64::max);
    if !(p_max > 0.0) {
        return None;
    }
    if f_max == 0.0 {
        return Some(0.0);
    }
    let mut weight = 0.0;
    let mut weighted = 0.0;
    for (f, p) in freqs.iter().zip(psd) {
        let w = p / p_max;
        weight += w;
        weighted += w * (f / f_max);
    }
    ok(f_max * (weighted / weight))
}
#[cfg(test)]
mod tests {
    use super::*;

    fn approx(a: f64, b: f64, tol: f64) -> bool {
        (a - b).abs() <= tol
    }

    fn separable() -> (Vec<Vec<f64>>, Vec<usize>) {
        let mut x = Vec::new();
        let mut y = Vec::new();
        for i in 0..40 {
            let x0 = (i as f64 - 20.0) / 10.0;
            x.push(vec![x0, ((i * 7) % 5) as f64]);
            y.push(usize::from(x0 > 0.0));
        }
        (x, y)
    }

    #[test]
    fn cart_classifier_learns_threshold_and_importances() {
        let (x, y) = separable();
        for criterion in [TreeCriterion::Gini, TreeCriterion::Entropy] {
            let tree = DecisionTreeClassifier::fit(
                &x,
                &y,
                TreeParams {
                    criterion,
                    ..TreeParams::default()
                },
                42,
            )
            .unwrap();
            assert_eq!(tree.score(&x, &y), Some(1.0));
            assert_eq!(tree.predict_one(&[1.0, 0.0]), Some(1));
            assert_eq!(tree.predict_one(&[-1.0, 0.0]), Some(0));
            let imp = tree.feature_importances();
            assert!(imp[0] > 0.99 && approx(imp.iter().sum(), 1.0, 1e-12));
            let proba = tree.predict_proba_one(&[1.0, 0.0]).unwrap();
            assert!(approx(proba.iter().sum(), 1.0, 1e-12) && proba[1] == 1.0);
        }
        let stump = DecisionTreeClassifier::fit(
            &x,
            &y,
            TreeParams {
                max_depth: Some(0),
                ..TreeParams::default()
            },
            1,
        )
        .unwrap();
        assert_eq!(stump.leaf_count(), 1);
    }

    #[test]
    fn cart_regressor_fits_step_function() {
        let x: Vec<Vec<f64>> = (0..20).map(|i| vec![i as f64]).collect();
        let y: Vec<f64> = (0..20).map(|i| if i < 10 { 0.0 } else { 5.0 }).collect();
        let tree = DecisionTreeRegressor::fit(&x, &y, TreeParams::default(), 7).unwrap();
        assert!(approx(tree.score(&x, &y).unwrap(), 1.0, 1e-12));
        assert_eq!(tree.predict_one(&[3.0]), Some(0.0));
        assert_eq!(tree.predict_one(&[15.0]), Some(5.0));
        assert!(tree.feature_importances()[0] > 0.99);
    }

    #[test]
    fn random_forest_oob_and_determinism() {
        let (x, y) = separable();
        let forest = RandomForestClassifier::fit(&x, &y, 31, TreeParams::default(), 123).unwrap();
        assert_eq!(forest.tree_count(), 31);
        assert!(forest.oob_accuracy().unwrap() > 0.9);
        assert_eq!(forest.predict_one(&[2.0, 1.0]), Some(1));
        assert_eq!(forest.predict_one(&[-2.0, 1.0]), Some(0));
        let again = RandomForestClassifier::fit(&x, &y, 31, TreeParams::default(), 123).unwrap();
        assert_eq!(forest, again);
        assert!(forest.feature_importances()[0] > 0.8);
    }

    #[test]
    fn gradient_boosting_reduces_mse() {
        let x: Vec<Vec<f64>> = (0..60).map(|i| vec![i as f64 / 10.0]).collect();
        let y: Vec<f64> = x.iter().map(|r| (r[0]).sin() + 0.1 * r[0]).collect();
        let params = TreeParams {
            max_depth: Some(3),
            ..TreeParams::default()
        };
        let model = GradientBoostingRegressor::fit(&x, &y, 60, 0.3, params, 5).unwrap();
        let history = model.train_mse_history();
        assert_eq!(history.len(), 60);
        assert!(history[59] < history[0] * 0.05, "{history:?}");
        assert!(approx(
            model.predict_one(&[3.0]).unwrap(),
            3.0f64.sin() + 0.3,
            0.2
        ));
    }

    #[test]
    fn adaboost_stumps() {
        let (x, y) = separable();
        let model = AdaBoostClassifier::fit(&x, &y, 20, 9).unwrap();
        assert_eq!(model.predict_one(&[1.0, 0.0]), Some(1));
        assert_eq!(model.predict_one(&[-1.0, 0.0]), Some(0));
        assert_eq!(*model.train_error_history().last().unwrap(), 0.0);
        assert!(model.alphas().iter().all(|a| *a > 0.0));
    }

    #[test]
    fn tree_hostile_inputs_refused() {
        let (x, y) = separable();
        assert!(DecisionTreeClassifier::fit(&[], &[], TreeParams::default(), 1).is_none());
        assert!(DecisionTreeClassifier::fit(&x, &y[..3], TreeParams::default(), 1).is_none());
        let mut bad = x.clone();
        bad[0][0] = f64::NAN;
        assert!(DecisionTreeClassifier::fit(&bad, &y, TreeParams::default(), 1).is_none());
        let ragged = vec![vec![1.0], vec![1.0, 2.0]];
        assert!(
            DecisionTreeRegressor::fit(&ragged, &[1.0, 2.0], TreeParams::default(), 1).is_none()
        );
        let tree = DecisionTreeClassifier::fit(&x, &y, TreeParams::default(), 1).unwrap();
        assert!(tree.predict_one(&[1.0]).is_none());
        assert!(tree.predict_one(&[f64::INFINITY, 0.0]).is_none());
        assert!(RandomForestClassifier::fit(&x, &y, 0, TreeParams::default(), 1).is_none());
        assert!(GradientBoostingRegressor::fit(
            &x,
            &vec![0.0; 40],
            5,
            0.0,
            TreeParams::default(),
            1
        )
        .is_none());
        assert!(AdaBoostClassifier::fit(&x, &vec![0; 40], 5, 1).is_none());
    }

    fn double_integrator() -> (Mat, Mat) {
        (
            vec![vec![0.0, 1.0], vec![0.0, 0.0]],
            vec![vec![0.0], vec![1.0]],
        )
    }

    #[test]
    fn controllability_observability_and_ackermann() {
        let (a, b) = double_integrator();
        assert_eq!(is_controllable(&a, &b), Some(true));
        let c = vec![vec![1.0, 0.0]];
        assert_eq!(is_observable(&a, &c), Some(true));
        let ctrb = controllability_matrix(&a, &b).unwrap();
        assert_eq!(ctrb, vec![vec![0.0, 1.0], vec![1.0, 0.0]]);
        let obsv = observability_matrix(&a, &c).unwrap();
        assert_eq!(obsv, vec![vec![1.0, 0.0], vec![0.0, 1.0]]);
        let poles = [
            Complex::new(-1.0, 0.0).unwrap(),
            Complex::new(-2.0, 0.0).unwrap(),
        ];
        let k = ackermann_gain(&a, &[0.0, 1.0], &poles).unwrap();
        assert!(approx(k[0], 2.0, 1e-9) && approx(k[1], 3.0, 1e-9), "{k:?}");
        let poles = [
            Complex::new(-1.0, 1.0).unwrap(),
            Complex::new(-1.0, -1.0).unwrap(),
        ];
        let k = ackermann_gain(&a, &[0.0, 1.0], &poles).unwrap();
        assert!(approx(k[0], 2.0, 1e-9) && approx(k[1], 2.0, 1e-9));
        assert!(ackermann_gain(&a, &[0.0, 0.0], &poles).is_none());
        let bad = [
            Complex::new(-1.0, 1.0).unwrap(),
            Complex::new(-2.0, 0.0).unwrap(),
        ];
        assert!(ackermann_gain(&a, &[0.0, 1.0], &bad).is_none());
        assert_eq!(
            is_controllable(&a, &vec![vec![0.0], vec![0.0]]),
            Some(false)
        );
    }

    #[test]
    fn dare_scalar_and_double_integrator() {
        let sol = dare_solve(
            &vec![vec![1.0]],
            &vec![vec![1.0]],
            &vec![vec![1.0]],
            &vec![vec![1.0]],
            1e-13,
            10_000,
        )
        .unwrap();
        let p_expected = (1.0 + 5.0f64.sqrt()) / 2.0;
        assert!(approx(sol.p[0][0], p_expected, 1e-9), "{sol:?}");
        assert!(approx(
            sol.gain[0][0],
            p_expected / (1.0 + p_expected),
            1e-9
        ));
        assert!(sol.closed_loop_spectral < 1.0);
        let a = vec![vec![1.0, 0.1], vec![0.0, 1.0]];
        let b = vec![vec![0.005], vec![0.1]];
        let q = vec![vec![1.0, 0.0], vec![0.0, 1.0]];
        let sol = dare_solve(&a, &b, &q, &vec![vec![0.1]], 1e-12, 100_000).unwrap();
        assert!(sol.closed_loop_spectral < 1.0 && sol.residual < 1e-9);
        assert!(dare_solve(
            &a,
            &b,
            &vec![vec![-1.0, 0.0], vec![0.0, 1.0]],
            &vec![vec![1.0]],
            1e-10,
            100
        )
        .is_none());
        assert!(dare_solve(&a, &b, &q, &vec![vec![0.0]], 1e-10, 100).is_none());
    }

    #[test]
    fn care_scalar() {
        let sol = care_solve(
            &vec![vec![0.0]],
            &vec![vec![1.0]],
            &vec![vec![1.0]],
            &vec![vec![1.0]],
            1e-11,
        )
        .unwrap();
        assert!(
            approx(sol.p[0][0], 1.0, 1e-6) && approx(sol.gain[0][0], 1.0, 1e-6),
            "{sol:?}"
        );
        assert!(sol.closed_loop_spectral < 0.0);
        let sol = care_solve(
            &vec![vec![-1.0]],
            &vec![vec![1.0]],
            &vec![vec![1.0]],
            &vec![vec![1.0]],
            1e-11,
        )
        .unwrap();
        assert!(approx(sol.p[0][0], 2.0f64.sqrt() - 1.0, 1e-6));
    }

    #[test]
    fn black76_and_swaption() {
        let q = black76(ExoticKind::Call, 100.0, 100.0, 0.2, 1.0, 0.95).unwrap();
        let expected = 0.95 * 100.0 * (2.0 * normal_cdf(0.1) - 1.0);
        assert!(approx(q.price, expected, 1e-9));
        let c = black76(ExoticKind::Call, 110.0, 100.0, 0.25, 2.0, 0.9).unwrap();
        let p = black76(ExoticKind::Put, 110.0, 100.0, 0.25, 2.0, 0.9).unwrap();
        assert!(approx(c.price - p.price, 0.9 * 10.0, 1e-9));
        assert!(c.delta > 0.0 && p.delta < 0.0 && c.vega > 0.0);
        let payer = swaption_price(true, 1e6, 0.04, 0.03, 0.2, 1.0, 4.5).unwrap();
        let receiver = swaption_price(false, 1e6, 0.04, 0.03, 0.2, 1.0, 4.5).unwrap();
        assert!(approx(payer - receiver, 1e6 * 4.5 * 0.01, 1e-6));
        assert!(black76(ExoticKind::Call, -100.0, 100.0, 0.2, 1.0, 0.95).is_none());
    }

    #[test]
    fn swap_par_rate_and_pv() {
        let accruals = vec![1.0; 5];
        let discounts: Vec<f64> = (1..=5).map(|i| (-0.05 * i as f64).exp()).collect();
        let par = par_swap_rate(&accruals, &discounts).unwrap();
        assert!(approx(
            swap_pv_payer(1e6, par, &accruals, &discounts).unwrap(),
            0.0,
            1e-6
        ));
        assert!(par > 0.05 && par < 0.052);
        assert!(swap_pv_payer(1e6, par - 0.01, &accruals, &discounts).unwrap() > 0.0);
        assert!(par_swap_rate(&[1.0], &[0.9, 0.8]).is_none());
    }

    #[test]
    fn asian_and_barrier_options() {
        let asian = geometric_asian_option(ExoticKind::Call, 100.0, 100.0, 0.05, 0.0, 0.2, 1.0, 12)
            .unwrap();
        let vanilla = black76(
            ExoticKind::Call,
            100.0 * (0.05f64).exp(),
            100.0,
            0.2,
            1.0,
            (-0.05f64).exp(),
        )
        .unwrap();
        assert!(
            asian.price > 0.0 && asian.price < vanilla.price,
            "{} vs {}",
            asian.price,
            vanilla.price
        );
        let one =
            geometric_asian_option(ExoticKind::Call, 100.0, 100.0, 0.05, 0.0, 0.2, 1.0, 1).unwrap();
        assert!(approx(one.price, vanilla.price, 1e-9));
        let out = barrier_option_price(
            ExoticKind::Call,
            BarrierKind::DownAndOut,
            100.0,
            100.0,
            90.0,
            0.05,
            0.0,
            0.2,
            1.0,
            401,
        )
        .unwrap();
        let inn = barrier_option_price(
            ExoticKind::Call,
            BarrierKind::DownAndIn,
            100.0,
            100.0,
            90.0,
            0.05,
            0.0,
            0.2,
            1.0,
            401,
        )
        .unwrap();
        assert!(out > 0.0 && out < vanilla.price, "out={out}");
        assert!(approx(out + inn, vanilla.price, 1e-9));
        let far = barrier_option_price(
            ExoticKind::Call,
            BarrierKind::DownAndOut,
            100.0,
            100.0,
            50.0,
            0.05,
            0.0,
            0.2,
            1.0,
            401,
        )
        .unwrap();
        assert!(
            approx(far, vanilla.price, 0.05),
            "far={far} vanilla={}",
            vanilla.price
        );
        assert_eq!(
            barrier_option_price(
                ExoticKind::Call,
                BarrierKind::DownAndOut,
                100.0,
                100.0,
                110.0,
                0.05,
                0.0,
                0.2,
                1.0,
                201
            ),
            Some(0.0)
        );
        let p90 = barrier_hit_probability_down(100.0, 90.0, 0.05, 0.0, 0.2, 1.0).unwrap();
        let p80 = barrier_hit_probability_down(100.0, 80.0, 0.05, 0.0, 0.2, 1.0).unwrap();
        assert!(p90 > p80 && p80 > 0.0 && p90 < 1.0);
        let p_up = barrier_hit_probability_up(100.0, 110.0, 0.05, 0.0, 0.2, 1.0).unwrap();
        assert!(p_up > 0.0 && p_up < 1.0);
        assert!(barrier_option_price(
            ExoticKind::Call,
            BarrierKind::DownAndOut,
            100.0,
            100.0,
            90.0,
            0.05,
            0.0,
            0.2,
            1.0,
            400
        )
        .is_none());
    }

    #[test]
    fn vasicek_cir_cds_merton() {
        let price = vasicek_bond_price(0.03, 0.5, 0.04, 0.0, 2.0).unwrap();
        let integral = 0.04 * 2.0 + (0.03 - 0.04) * (1.0 - (-1.0f64).exp()) / 0.5;
        assert!(approx(price, (-integral).exp(), 1e-12));
        let with_vol = vasicek_bond_price(0.03, 0.5, 0.04, 0.01, 2.0).unwrap();
        assert!(with_vol > 0.0 && with_vol < 1.0);
        let cir = cir_bond_price(0.03, 0.5, 0.04, 0.0, 2.0).unwrap();
        assert!(approx(cir, price, 1e-12));
        let cir_vol = cir_bond_price(0.03, 0.5, 0.04, 0.1, 5.0).unwrap();
        assert!(cir_vol > 0.0 && cir_vol < 1.0);
        let accruals = vec![0.25; 20];
        let discounts: Vec<f64> = (1..=20).map(|i| (-0.03 * 0.25 * i as f64).exp()).collect();
        assert_eq!(
            cds_par_spread(&accruals, &discounts, &vec![0.0; 20], 0.4),
            Some(0.0)
        );
        let spread = cds_par_spread(&accruals, &discounts, &vec![0.02; 20], 0.4).unwrap();
        assert!(approx(spread, 0.6 * 0.02, 0.001), "spread={spread}");
        let risky = merton_credit(100.0, 0.3, 90.0, 0.05, 1.0).unwrap();
        assert!(approx(risky.equity + risky.debt, 100.0, 1e-9));
        assert!(risky.default_probability > 0.0 && risky.default_probability < 0.5);
        let safe = merton_credit(200.0, 0.2, 90.0, 0.05, 1.0).unwrap();
        assert!(safe.credit_spread < risky.credit_spread);
        assert!(safe.distance_to_default > risky.distance_to_default);
        assert!(merton_credit(-100.0, 0.3, 90.0, 0.05, 1.0).is_none());
        assert!(cds_par_spread(&accruals, &discounts, &vec![-0.01; 20], 0.4).is_none());
    }

    #[test]
    fn sir_final_size_and_trajectories() {
        assert!(approx(sir_r0(0.3, 0.1).unwrap(), 3.0, 1e-12));
        let attack = sir_final_attack_rate(2.0, 0.999, 0.0).unwrap();
        assert!(approx(attack, 0.7968, 0.002), "attack={attack}");
        assert!(sir_final_attack_rate(0.5, 0.999, 0.0).unwrap() < 0.01);
        let traj = simulate_sir(0.3, 0.1, 990.0, 10.0, 0.0, 0.05, 4000).unwrap();
        assert_eq!(traj.len(), 4001);
        let last = traj[traj.len() - 1];
        assert!(approx(
            last.susceptible + last.infectious + last.recovered,
            1000.0,
            1e-6
        ));
        assert!(last.infectious < 1.0);
        let (peak_t, peak_i) = epidemic_peak(&traj).unwrap();
        assert!(peak_i > 100.0 && peak_t > 0.0);
        let expected = sir_final_attack_rate(3.0, 0.99, 0.0).unwrap();
        assert!(approx(last.recovered / 1000.0, expected, 0.01));
        let seir = simulate_seir(0.3, 0.2, 0.1, 990.0, 0.0, 10.0, 0.0, 0.05, 4000).unwrap();
        let (seir_peak_t, _) = epidemic_peak(&seir).unwrap();
        assert!(seir_peak_t > peak_t);
        assert_eq!(
            sis_endemic_fraction(0.3, 0.1).map(|v| (v * 1000.0).round()),
            Some(667.0)
        );
        assert!(simulate_sir(-0.3, 0.1, 990.0, 10.0, 0.0, 0.05, 10).is_none());
        assert!(simulate_sir(0.3, 0.1, 990.0, 10.0, 0.0, 0.05, MAX_MODEL_STEPS + 1).is_none());
    }

    #[test]
    fn inventory_models() {
        let r = eoq(1000.0, 50.0, 2.0, 0.1).unwrap();
        assert!(approx(r.order_quantity, 50000.0f64.sqrt(), 1e-9));
        assert!(approx(
            r.annual_relevant_cost,
            2.0 * (1000.0f64 * 50.0 * 2.0 / 2.0).sqrt(),
            1e-9
        ));
        assert!(approx(r.reorder_point, 100.0, 1e-12));
        let nv = newsvendor_normal(100.0, 20.0, 10.0, 6.0, 2.0).unwrap();
        assert!(approx(nv.critical_fractile, 0.5, 1e-15));
        assert!(approx(nv.order_quantity, 100.0, 1e-6));
        assert!(approx(
            nv.expected_shortage,
            20.0 * normal_loss(0.0).unwrap(),
            1e-9
        ));
        assert!(approx(
            normal_loss(0.0).unwrap(),
            1.0 / std::f64::consts::TAU.sqrt(),
            1e-12
        ));
        assert!(approx(safety_stock(0.95, 10.0).unwrap(), 16.45, 0.01));
        let rop = reorder_point(10.0, 2.0, 5.0, 0.0, 0.95).unwrap();
        assert!(approx(rop, 50.0 + 1.645 * (5.0f64).sqrt() * 2.0, 0.05));
        let (cost, orders) = wagner_whitin(&[10.0, 20.0, 30.0], 100.0, 1.0).unwrap();
        assert!(approx(cost, 180.0, 1e-12) && orders == vec![60.0, 0.0, 0.0]);
        let (cost, _) = wagner_whitin(&[10.0, 20.0, 30.0], 1.0, 10.0).unwrap();
        assert!(approx(cost, 3.0, 1e-12)); // order every period
        assert!(eoq(0.0, 50.0, 2.0, 0.1).is_none());
        assert!(newsvendor_normal(100.0, 20.0, 5.0, 6.0, 2.0).is_none());
        assert!(wagner_whitin(&[], 100.0, 1.0).is_none());
    }

    #[test]
    fn image_basics_otsu_equalize() {
        let mut pixels = vec![20u8; 50];
        pixels.extend(vec![200u8; 50]);
        let img = GrayImage::new(10, 10, pixels).unwrap();
        assert!(approx(img.mean(), 110.0, 1e-12));
        let hist = img.histogram();
        assert_eq!((hist[20], hist[200]), (50, 50));
        let t = img.otsu_threshold();
        assert!(t >= 20 && t < 200, "t={t}");
        let binary = img.threshold(t);
        assert_eq!(binary.histogram()[0], 50);
        assert_eq!(binary.histogram()[255], 50);
        let eq = img.equalize_histogram();
        assert_eq!((eq.histogram()[0], eq.histogram()[255]), (50, 50));
        assert_eq!(img.invert().get(0, 0), Some(235));
        assert_eq!(img.gamma(1.0).unwrap(), img);
        assert!(img.gamma(0.0).is_none());
        assert!(GrayImage::new(3, 3, vec![0; 8]).is_none());
        assert!(GrayImage::from_rows(&[vec![1, 2], vec![3]]).is_none());
    }

    #[test]
    fn image_convolution_morphology_components() {
        let mut pixels = vec![0u8; 25];
        pixels[12] = 255;
        let img = GrayImage::new(5, 5, pixels).unwrap();
        let blurred = img.box_blur(1, BorderMode::Clamp).unwrap();
        assert_eq!(blurred.get(2, 2), Some(28)); // 255/9 rounded
        let dilated = img.dilate(1).unwrap();
        assert_eq!(dilated.histogram()[255], 9);
        assert_eq!(dilated.erode(1).unwrap(), img); // opening of impulse block
        assert_eq!(img.opening(1).unwrap().histogram()[255], 0);
        assert_eq!(img.closing(1).unwrap().histogram()[255], 1);
        let median = img.median_filter(1, BorderMode::Clamp).unwrap();
        assert_eq!(median.histogram()[255], 0);
        let step = GrayImage::from_rows(&vec![vec![0, 0, 255, 255]; 4]).unwrap();
        let (gx, gy) = step.sobel_gradients(BorderMode::Clamp).unwrap();
        assert!(gx.iter().any(|v| *v > 500.0));
        assert!(gy.iter().all(|v| v.abs() < 1e-9));
        assert!(step.sobel_magnitude(BorderMode::Clamp).is_some());
        let blobs =
            GrayImage::from_rows(&[vec![255, 0, 0, 255], vec![0, 255, 0, 255], vec![0, 0, 0, 0]])
                .unwrap();
        let (_, sizes4) = blobs.connected_components(128, false);
        assert_eq!(sizes4.len(), 3);
        let (_, sizes8) = blobs.connected_components(128, true);
        assert_eq!(sizes8.len(), 2);
        assert_eq!(sizes8.iter().sum::<usize>(), 4);
        assert_eq!(img.rect_sum(0, 0, 5, 5), Some(255));
        assert_eq!(img.rect_sum(2, 2, 3, 3), Some(255));
        assert!(img.rect_sum(3, 3, 3, 4).is_none());
        let mut corner = vec![0u8; 9];
        corner[0] = 90;
        let corner = GrayImage::new(3, 3, corner).unwrap();
        let kernel = vec![vec![1.0 / 9.0; 3]; 3];
        let clamp = corner.convolve_f64(&kernel, BorderMode::Clamp).unwrap();
        let zero = corner.convolve_f64(&kernel, BorderMode::Zero).unwrap();
        assert!(clamp[0] > zero[0]);
        assert!(img.convolve(&[vec![1.0, 2.0]], BorderMode::Clamp).is_none());
    }

    #[test]
    fn image_resize_metrics() {
        let img = GrayImage::from_rows(&[vec![0, 100], vec![200, 255]]).unwrap();
        let big = img.resize_bilinear(3, 3).unwrap();
        assert_eq!(big.get(0, 0), Some(0));
        assert_eq!(big.get(2, 2), Some(255));
        assert_eq!(big.get(1, 1), Some(139)); // mean of corners
        assert_eq!(img.mse(&img), Some(0.0));
        assert_eq!(img.psnr(&img), Some(f64::INFINITY));
        assert!(approx(img.ssim(&img).unwrap(), 1.0, 1e-12));
        let other = GrayImage::from_rows(&[vec![10, 110], vec![210, 255]]).unwrap();
        assert!(img.psnr(&other).unwrap() > 20.0);
        assert!(img.ssim(&other).unwrap() < 1.0);
        let kernel = gaussian_kernel_2d(1.0).unwrap();
        assert!(approx(kernel.iter().flatten().sum(), 1.0, 1e-12));
        assert!(img.gaussian_blur(1.0, BorderMode::Mirror).is_some());
        assert!(img.sharpen(BorderMode::Wrap).is_some());
        assert!(img.laplacian(BorderMode::Zero).is_some());
    }

    #[test]
    fn butterworth_and_chebyshev_design() {
        for order in [1usize, 2, 4, 5, 8] {
            let lp = butterworth_sos(order, FilterKind::Lowpass, 1000.0, 8000.0).unwrap();
            assert!(sos_is_stable(&lp));
            assert!(approx(
                sos_magnitude_response(&lp, 8000.0, 0.0).unwrap(),
                1.0,
                1e-9
            ));
            assert!(
                approx(
                    sos_magnitude_response(&lp, 8000.0, 1000.0).unwrap(),
                    1.0 / 2.0f64.sqrt(),
                    0.01
                ),
                "order {order}"
            );
            if order >= 4 {
                assert!(sos_magnitude_response(&lp, 8000.0, 4000.0 - 1.0).unwrap() < 0.01);
            }
            let hp = butterworth_sos(order, FilterKind::Highpass, 1000.0, 8000.0).unwrap();
            assert!(approx(
                sos_magnitude_response(&hp, 8000.0, 4000.0).unwrap(),
                1.0,
                1e-9
            ));
            assert!(sos_magnitude_response(&hp, 8000.0, 0.0).unwrap() < 1e-9);
        }
        let cheb = chebyshev1_sos(4, FilterKind::Lowpass, 1000.0, 8000.0, 1.0).unwrap();
        assert!(sos_is_stable(&cheb));
        let eps = (10f64.powf(0.1) - 1.0).sqrt();
        let at_cutoff = sos_magnitude_response(&cheb, 8000.0, 1000.0).unwrap();
        assert!(
            approx(at_cutoff, 1.0 / (1.0 + eps * eps).sqrt(), 0.01),
            "{at_cutoff}"
        );
        for f in (0..=1000).step_by(50) {
            assert!(sos_magnitude_response(&cheb, 8000.0, f as f64).unwrap() <= 1.001);
        }
        let lp = butterworth_sos(4, FilterKind::Lowpass, 1000.0, 8000.0).unwrap();
        let out = sos_apply(&lp, &vec![1.0; 500]).unwrap();
        assert!(approx(*out.last().unwrap(), 1.0, 1e-6));
        let hp = butterworth_sos(4, FilterKind::Highpass, 1000.0, 8000.0).unwrap();
        let out = sos_apply(&hp, &vec![1.0; 500]).unwrap();
        assert!(out.last().unwrap().abs() < 1e-6);
        assert!(sos_group_delay(&lp, 8000.0, 100.0).unwrap() > 0.0);
        assert!(approx(
            sos_phase_response(&lp, 8000.0, 0.0).unwrap(),
            0.0,
            1e-12
        ));
        assert!(butterworth_sos(4, FilterKind::Lowpass, 4000.0, 8000.0).is_none());
        assert!(butterworth_sos(0, FilterKind::Lowpass, 1000.0, 8000.0).is_none());
        assert!(chebyshev1_sos(4, FilterKind::Lowpass, 1000.0, 8000.0, 0.0).is_none());
        let unstable = [Sos {
            b: [1.0, 0.0, 0.0],
            a: [1.0, -2.5, 1.0],
        }];
        assert!(!sos_is_stable(&unstable));
        assert!(sos_apply(&unstable, &[1.0; 10]).is_none());
    }

    #[test]
    fn welch_coherence_lpc_spectral() {
        let fs = 8000.0;
        let x: Vec<f64> = (0..8192)
            .map(|i| {
                (std::f64::consts::TAU * 440.0 * i as f64 / fs).sin()
                    + 0.01 * ((i * 2654435761usize) % 100) as f64 / 100.0
            })
            .collect();
        let (freqs, psd) = welch_psd(&x, fs, 1024, 0.5, Window::Hann).unwrap();
        assert_eq!(freqs.len(), 513);
        let peak = (0..psd.len())
            .max_by(|&a, &b| psd[a].total_cmp(&psd[b]))
            .unwrap();
        assert!(approx(freqs[peak], 440.0, 8.0), "peak at {}", freqs[peak]);
        let df = freqs[1] - freqs[0];
        let power: f64 = psd.iter().sum::<f64>() * df;
        assert!(approx(power, 0.5, 0.05), "power={power}");
        assert!(approx(
            spectral_centroid(&freqs, &psd).unwrap(),
            440.0,
            30.0
        ));
        let (_, coh) = coherence(&x, &x, fs, 1024, 0.5, Window::Hann).unwrap();
        assert!(coh.iter().all(|c| approx(*c, 1.0, 1e-9)));
        let mut rng = SplitMix64::new(3);
        let mut ar = Vec::with_capacity(4096);
        let mut state = 0.0;
        for _ in 0..4096 {
            let noise = (rng.next_u64() >> 11) as f64 / (1u64 << 53) as f64 - 0.5;
            state = 0.9 * state + noise;
            ar.push(state);
        }
        let (coeffs, reflection, residual) = lpc_coefficients(&ar, 4).unwrap();
        assert!(approx(coeffs[0], 0.9, 0.1), "a1={}", coeffs[0]);
        assert!(reflection.iter().all(|k| k.abs() < 1.0));
        assert!(residual > 0.0);
        assert!(welch_psd(&x, fs, 1000, 0.5, Window::Hann).is_none());
        assert!(welch_psd(&x, fs, 1024, 1.0, Window::Hann).is_none());
        assert!(lpc_coefficients(&vec![1.0; 100], 4).is_none());
        assert!(spectral_centroid(&[0.0], &[0.0]).is_none());
    }
}
