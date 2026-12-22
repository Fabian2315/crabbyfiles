//! Proof/depth round 15: hostile and false-ready inputs the
//! earlier rounds left behind. Every fix is reproduced by a
//! failing test here first.

#![cfg(test)]

fn close(got: f64, want: f64, tol: f64, what: &str) {
    assert!(
        (got - want).abs() <= tol,
        "{what}: got {got}, want {want} (tol {tol})"
    );
}

fn rel_close(got: f64, want: f64, rel: f64, what: &str) {
    assert!(
        (got - want).abs() <= rel * want.abs().max(1e-300),
        "{what}: got {got}, want {want} (rel tol {rel})"
    );
}

// ---------------------------------------------------------------------
// leap18 copulas: Frank/Gumbel/Gaussian extremes, tau calibration
// ---------------------------------------------------------------------

#[test]
fn proof15_frank_pdf_conditional_tiny_theta() {
    use crate::leap18::Copula;
    // 1 - exp(-theta) rounded to 0 at theta = 1e-17, so the
    // density read 0/0 (refused) and the conditional 0/0,
    // although both tend to the independence values 1 and v.
    let c = Copula::Frank { theta: 1e-17 };
    rel_close(c.pdf(0.3, 0.7).unwrap(), 1.0, 1e-9, "frank pdf tiny");
    rel_close(
        c.conditional_cdf(0.7, 0.3).unwrap(),
        0.7,
        1e-9,
        "frank conditional tiny",
    );
    // Negative theta is the mirror image.
    let c = Copula::Frank { theta: -1e-17 };
    rel_close(c.pdf(0.3, 0.7).unwrap(), 1.0, 1e-9, "frank pdf tiny neg");
}

#[test]
fn proof15_gumbel_pdf_conditional_large_theta() {
    use crate::leap18::Copula;
    // x^theta underflowed to 0 at theta = 10000, u = v = 1/2
    // (x = y = ln 2 < 1): a read 0 and the density NaN,
    // although it is an ordinary ~7213. The CDF already had
    // the max-scaling fix; pdf/conditional did not.
    let c = Copula::Gumbel { theta: 10_000.0 };
    rel_close(c.pdf(0.5, 0.5).unwrap(), 7213.4, 1e-3, "gumbel pdf");
    // Conditional at u = v tends to 1/2 (plus ~1e-5).
    close(
        c.conditional_cdf(0.5, 0.5).unwrap(),
        0.500_010_6,
        1e-6,
        "gumbel conditional",
    );
}

#[test]
fn proof15_gumbel_tau_and_tail_near_independence() {
    use crate::leap18::Copula;
    // 1 - 1/theta and 2 - 2^(1/theta) cancelled at
    // theta = 1 + 1e-13: tau ~ 1e-13 and the upper tail
    // coefficient ~ ln2 * 1e-13 carried ~1e-3 relative error.
    let c = Copula::Gumbel {
        theta: 1.0 + 1e-13,
    };
    rel_close(c.kendall_tau().unwrap(), 1e-13, 1e-6, "gumbel tau");
    let (_, upper) = c.tail_dependence().unwrap();
    rel_close(
        upper,
        std::f64::consts::LN_2 * 1e-13,
        1e-6,
        "gumbel tail",
    );
}

#[test]
fn proof15_frank_tau_tiny_theta() {
    use crate::leap18::Copula;
    // tau = 1 - 4/t + 4 D1(t)/t cancelled catastrophically
    // at t = 1e-8 (terms ~4e8, tau ~ t/9 ~ 1.1e-9).
    let c = Copula::Frank { theta: 1e-8 };
    rel_close(
        c.kendall_tau().unwrap(),
        1e-8 / 9.0,
        1e-6,
        "frank tau tiny",
    );
    let c = Copula::Frank { theta: -1e-8 };
    rel_close(
        c.kendall_tau().unwrap(),
        -1e-8 / 9.0,
        1e-6,
        "frank tau tiny neg",
    );
}

#[test]
fn proof15_gaussian_copula_pdf_rho_near_one() {
    use crate::leap18::Copula;
    // 1 - rho^2 and x^2 - 2 rho x y + y^2 both cancelled at
    // rho = 1 - 1e-13, x = y = 1 (u = v = Phi(1)): the
    // density exp(rho/(1+rho)) / sqrt(1-rho^2) carried
    // ~1e-4 relative error.
    let rho = 1.0 - 1e-13;
    let c = Copula::Gaussian { rho };
    let u = 0.841_344_746_068_542_9;
    let want = (rho / (1.0 + rho)).exp() / ((1.0 - rho) * (1.0 + rho)).sqrt();
    rel_close(c.pdf(u, u).unwrap(), want, 1e-6, "gaussian copula pdf");
}

// ---------------------------------------------------------------------
// analysis distributions: inverse-t caps, F ratio, subnormal CDFs
// ---------------------------------------------------------------------

#[test]
fn proof15_student_t_inverse_extreme_p() {
    use crate::analysis::student_t_inverse_cdf;
    // p < 1/2 recursed on 1 - p, which rounds to 1 for
    // p = 1e-17: refused, although the Cauchy quantile is
    // -1/(pi p) ~ -3.18e16.
    rel_close(
        student_t_inverse_cdf(1e-17, 1.0).unwrap(),
        -1.0 / (std::f64::consts::PI * 1e-17),
        1e-6,
        "t inverse tiny p",
    );
    // The bracket cap hi > 1e12 refused p = 1 - 1e-13
    // (quantile ~3.18e12) the same way.
    rel_close(
        student_t_inverse_cdf(1.0 - 1e-13, 1.0).unwrap(),
        1.0 / (std::f64::consts::PI * 1e-13),
        1e-6,
        "t inverse p near 1",
    );
}

#[test]
fn proof15_f_cdf_ratio_overflow() {
    use crate::analysis::f_cdf;
    // (d2/d1)/f overflowed: d2/d1 = inf at d1 subnormal,
    // so x read 0 although d1 f / (d1 f + d2) ~ 5e-16 and
    // the CDF (d1 = 5e-324, d2 = 1) is ~2 sqrt(x)/pi.
    let got = f_cdf(1e308, 5e-324, 1.0).unwrap();
    assert!(got > 0.0, "f cdf {got}");
    rel_close(got, 1.42e-8, 1e-2, "f cdf");
}

// ---------------------------------------------------------------------
// applied distributions: log forms
// ---------------------------------------------------------------------

#[test]
fn proof15_pareto_quantile_log_form() {
    use crate::applied::pareto_quantile;
    // (1-p)^(1/alpha) underflowed to 0, refusing a quantile
    // of exp(ln xm - ln(1-p)/alpha) ~ 2.4e286.
    let p: f64 = 1.0 - 8e-7;
    let want = ((5e-324f64).ln() - (1.0 - p).ln() / 0.01).exp();
    rel_close(
        pareto_quantile(p, 5e-324, 0.01).unwrap(),
        want,
        1e-9,
        "pareto quantile",
    );
}

#[test]
fn proof15_gumbel_pdf_tiny_beta() {
    use crate::applied::gumbel_pdf;
    // exp(-z) underflowed at z = 800 before the 1/beta
    // factor could rescue a density of exp(-800)/1e-308.
    // x chosen so z = (x - mu)/beta = 800 at beta = 1e-308.
    let got = gumbel_pdf(8e-306, 0.0, 1e-308).unwrap();
    rel_close(got, (-800.0f64 - (1e-308f64).ln()).exp(), 1e-9, "gumbel pdf");
}

// ---------------------------------------------------------------------
// leap23 Johnson column, leap11 second-order, leap10 APR
// ---------------------------------------------------------------------

#[test]
fn proof15_johnson_column_scaled() {
    use crate::leap23::johnson_parabolic_critical_stress;
    // yield^2 underflowed to 0 and slenderness^2 overflowed
    // to inf: 0 * inf refused a stress of
    // yield (1 - (lambda/lambda_c)^2 / 2), lambda_c =
    // sqrt(2) pi 1e156 here.
    let lambda_c = std::f64::consts::SQRT_2 * std::f64::consts::PI * 1e156;
    let want = 1e-300 * (1.0 - 0.5 * (1e156 / lambda_c).powi(2));
    rel_close(
        johnson_parabolic_critical_stress(1e-300, 1e12, 1e156).unwrap(),
        want,
        1e-12,
        "johnson stress",
    );
}

#[test]
fn proof15_second_order_zeta_near_one() {
    use crate::leap11::{damping_from_pole, second_order_metrics};
    // 1 - zeta^2 cancelled at zeta = 1 - 1e-13: damped
    // frequency sqrt((1-zeta)(1+zeta)) carried ~1e-4
    // relative error, peak time with it.
    let zeta = 1.0 - 1e-13;
    let m = second_order_metrics(1.0, zeta).unwrap();
    let wd = ((1.0 - zeta) * (1.0 + zeta)).sqrt();
    rel_close(m.damped_freq, wd, 1e-9, "damped freq");
    rel_close(
        m.peak_time.unwrap(),
        std::f64::consts::PI / wd,
        1e-9,
        "peak time",
    );
    // re^2 + im^2 overflowed for a pole at -1 + 1e200 i.
    let (wn, z) = damping_from_pole(-1.0, 1e200).unwrap();
    rel_close(wn, 1e200, 1e-12, "pole wn");
    rel_close(z, 1e-200, 1e-9, "pole zeta");
}

#[test]
fn proof15_apr_with_fees_tiny_fee() {
    use crate::leap10::apr_with_fees;
    // PV = payment (1 - (1+r)^-months)/r cancelled for the
    // tiny monthly rates a 1e-6 fee on 1e6 implies
    // (r ~ 1.5e-13): bisection walked to a wrong APR.
    // Zero nominal rate: APR% ~ 1200 * 2 fees /
    // (principal (months+1)) to first order.
    let got = apr_with_fees(1e6, 0.0, 12, 1e-6).unwrap();
    let want = 1200.0 * 2.0 * 1e-6 / (1e6 * 13.0);
    rel_close(got, want, 1e-3, "apr tiny fee");
}

// ---------------------------------------------------------------------
// leap9 forged trackers and conjugate/smoothing extremes
// ---------------------------------------------------------------------

#[test]
fn proof15_forged_trackers_refused() {
    use crate::leap9::{AlphaBeta, Kalman1d};
    // Public fields: negative measurement variance made the
    // gain -1 and the filter "update" away from the data,
    // reporting success.
    let mut k = Kalman1d {
        estimate: 0.0,
        variance: 0.5,
        process_var: 0.0,
        measurement_var: -1.0,
    };
    assert_eq!(k.update(10.0), None);
    assert_eq!(k.estimate, 0.0);
    let mut k = Kalman1d {
        estimate: 0.0,
        variance: -0.5,
        process_var: 1.0,
        measurement_var: 1.0,
    };
    assert_eq!(k.update(10.0), None);
    // alpha outside [0, 1] likewise.
    let mut ab = AlphaBeta {
        position: 0.0,
        velocity: 0.0,
        alpha: 2.0,
        beta: 0.0,
    };
    assert_eq!(ab.update(10.0, 1.0), None);
    assert_eq!(ab.position, 0.0);
    let mut ab = AlphaBeta {
        position: f64::NAN,
        velocity: 0.0,
        alpha: 0.5,
        beta: 0.0,
    };
    assert_eq!(ab.update(10.0, 1.0), None);
}

#[test]
fn proof15_beta_binomial_huge_prior() {
    use crate::leap9::beta_binomial_posterior;
    // a * b and (a+b)^2 overflowed at alpha = beta = 1e200,
    // refusing a posterior with mean 1/2 and variance
    // ~1/(4 * 2e200).
    let p = beta_binomial_posterior(1e200, 1e200, 0, 0, 0.95).unwrap();
    rel_close(p.mean, 0.5, 1e-12, "beta mean");
    rel_close(p.variance, 1.25e-201, 1e-9, "beta variance");
    // a + b itself overflowed at 1e308: mean read 0.
    let p = beta_binomial_posterior(1e308, 1.0, 0, 0, 0.95).unwrap();
    rel_close(p.mean, 1.0, 1e-12, "beta mean huge alpha");
}

#[test]
fn proof15_normal_normal_tiny_variances() {
    use crate::leap9::normal_normal_posterior;
    // 1/prior_var overflowed at prior_var subnormal:
    // precision inf, mean NaN, refused — although the
    // posterior is the prior to f64 precision.
    let (mean, var) = normal_normal_posterior(3.0, 5e-324, &[100.0], 1.0).unwrap();
    rel_close(mean, 3.0, 1e-12, "nn mean tiny prior var");
    assert!(var >= 0.0 && var <= 5e-324, "nn var {var}");
    // Mirror: subnormal observation variance pins the mean
    // to the observations.
    let (mean, _var) = normal_normal_posterior(0.0, 1.0, &[100.0, 100.0], 5e-324).unwrap();
    rel_close(mean, 100.0, 1e-12, "nn mean tiny obs var");
}

#[test]
fn proof15_smoothed_probabilities_huge_alpha() {
    use crate::leap9::smoothed_probabilities;
    // total overflowed to inf at alpha = 1e308, so every
    // probability read alpha/inf = 0 — a "distribution"
    // summing to 0, reported as success.
    let p = smoothed_probabilities(&[0, 0], 1e308).unwrap();
    rel_close(p[0], 0.5, 1e-12, "smoothed p0");
    rel_close(p[1], 0.5, 1e-12, "smoothed p1");
    let p = smoothed_probabilities(&[1, 2], 1e308).unwrap();
    rel_close(p[0] + p[1], 1.0, 1e-12, "smoothed sum");
}

#[test]
fn proof15_biquad_magnitude_extreme_coefficients() {
    use crate::leap9::Biquad;
    // Squared magnitudes overflowed/underflowed: a pure
    // gain of 1e308 (or 1e-308) was refused (or read 0).
    let b = Biquad::new(1e308, 0.0, 0.0, 0.0, 0.0).unwrap();
    rel_close(
        b.magnitude_response(48_000.0, 0.0).unwrap(),
        1e308,
        1e-12,
        "biquad gain huge",
    );
    let b = Biquad::new(1e-308, 0.0, 0.0, 0.0, 0.0).unwrap();
    rel_close(
        b.magnitude_response(48_000.0, 0.0).unwrap(),
        1e-308,
        1e-12,
        "biquad gain tiny",
    );
}
