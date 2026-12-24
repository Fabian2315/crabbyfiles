//! Proof/depth round 17: hostile and false-ready inputs the
//! earlier rounds left behind (including the proof16 commit's
//! candidate list). Every fix is reproduced by a failing test
//! here first.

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
// leap8/leap16/leap19/leap20/leap22: hull, complex roots, GP mutation,
// Carlson, Lambert, Merton
// ---------------------------------------------------------------------

#[test]
fn proof17_convex_hull_opposite_extremes() {
    use crate::leap8::{convex_hull, Point};
    // Differences overflow (1e308 - -1e308), so the fallback
    // scaled the points themselves and flushed the apex
    // height 1e-308 to 0: the triangle read as collinear and
    // the apex was dropped from its own hull.
    let pts = [
        Point { x: -1e308, y: 0.0 },
        Point { x: 1e308, y: 0.0 },
        Point { x: 0.0, y: 1e-308 },
    ];
    let hull = convex_hull(&pts).unwrap();
    assert_eq!(hull.len(), 3, "hull: {hull:?}");
    assert!(hull.contains(&pts[2]));
}

#[test]
fn proof17_complex_roots_coefficient_flushing() {
    use crate::leap16::{aberth_roots, durand_kerner_roots};
    use crate::numeric::Complex;
    // Normalising by the largest coefficient flushed the
    // constant 1e-308 to 0, turning 1e308 x^2 + 1e-308 into
    // x^2 with a double root at 0. True roots: +-i 1e-308.
    let coeffs = [
        Complex::new(1e-308, 0.0).unwrap(),
        Complex::new(0.0, 0.0).unwrap(),
        Complex::new(1e308, 0.0).unwrap(),
    ];
    for set in [
        aberth_roots(&coeffs, 100).unwrap(),
        durand_kerner_roots(&coeffs, 100).unwrap(),
    ] {
        assert!(set.converged, "not converged: {set:?}");
        assert_eq!(set.roots.len(), 2);
        close(set.roots[0].re, 0.0, 1e-320, "root0 re");
        rel_close(set.roots[0].im, -1e-308, 1e-9, "root0 im");
        close(set.roots[1].re, 0.0, 1e-320, "root1 re");
        rel_close(set.roots[1].im, 1e-308, 1e-9, "root1 im");
    }
    // Mirror: 1e-308 x^2 + 1e308, roots +-i 1e308.
    let coeffs = [
        Complex::new(1e308, 0.0).unwrap(),
        Complex::new(0.0, 0.0).unwrap(),
        Complex::new(1e-308, 0.0).unwrap(),
    ];
    let set = aberth_roots(&coeffs, 100).unwrap();
    assert!(set.converged, "not converged: {set:?}");
    rel_close(set.roots[0].im, -1e308, 1e-9, "mirror root0 im");
    rel_close(set.roots[1].im, 1e308, 1e-9, "mirror root1 im");
}

#[test]
fn proof17_gp_mutated_values_refused() {
    use crate::leap16::{GaussianProcess, GpHyper, GpKernel};
    let hyper = GpHyper {
        kernel: GpKernel::SquaredExponential,
        length_scales: vec![1.0],
        signal_sd: 1.0,
        noise_sd: 0.1,
        mean: 0.0,
    };
    // Shape mutation was refused (proof5), but value mutation
    // was not: predict/log-marginal silently combined the new
    // ys/xs/mean with the private factorisation of the old fit.
    let mut gp = GaussianProcess::fit_1d(&[0.0, 1.0], &[0.0, 1.0], &hyper).unwrap();
    gp.ys[0] = 100.0;
    assert_eq!(gp.predict(&[0.5]), None);
    assert_eq!(gp.log_marginal_likelihood(), None);
    let mut gp = GaussianProcess::fit_1d(&[0.0, 1.0], &[0.0, 1.0], &hyper).unwrap();
    gp.xs[0][0] = 5.0;
    assert_eq!(gp.predict(&[0.5]), None);
    assert_eq!(gp.leave_one_out(), None);
    let mut gp = GaussianProcess::fit_1d(&[0.0, 1.0], &[0.0, 1.0], &hyper).unwrap();
    gp.hyper.mean = 7.0;
    assert_eq!(gp.predict(&[0.5]), None);
    let mut gp = GaussianProcess::fit_1d(&[0.0, 1.0], &[0.0, 1.0], &hyper).unwrap();
    gp.jitter = 0.5;
    assert_eq!(gp.predict(&[0.5]), None);
    // Unmutated GP still predicts.
    let gp = GaussianProcess::fit_1d(&[0.0, 1.0], &[0.0, 1.0], &hyper).unwrap();
    assert!(gp.predict(&[0.5]).is_some());
}

#[test]
fn proof17_carlson_disparate_arguments() {
    use crate::leap19::{carlson_rd, carlson_rf};
    // Exponent spread past the f64 range: the mean-exponent
    // prescale pushed the large argument to inf (flushed to
    // 0 by unwrap_or) / the small one to 0.
    // RF(eps, eps, Z) = ln((sqrt(Z)+sqrt(Z-eps))/sqrt(eps))
    // / sqrt(Z-eps) with eps = 2^-1074, Z = 1e308.
    rel_close(
        carlson_rf(5e-324, 5e-324, 1e308).unwrap(),
        7.275_112_874_623_336e-152,
        1e-9,
        "carlson rf disparate",
    );
    // RD(X, X, eps) ~ 3/(X sqrt(eps)) for X = 1e308.
    rel_close(
        carlson_rd(1e308, 1e308, 5e-324).unwrap(),
        1.349_674_138_362_958_9e-146,
        1e-9,
        "carlson rd disparate",
    );
}

#[test]
fn proof17_lambert_scaled_lengths() {
    use crate::leap20::lambert_solve;
    // r1_mag * r2_mag overflowed although the transfer is a
    // plain quarter circle: r = 1e200, mu = 1, tof =
    // (pi/2) r^(3/2), speed sqrt(mu/r) = 1e-100.
    let tof = std::f64::consts::FRAC_PI_2 * 1e300;
    let (v1, v2) = lambert_solve(1.0, [1e200, 0.0, 0.0], [0.0, 1e200, 0.0], tof, false).unwrap();
    rel_close(v1[1], 1e-100, 1e-9, "lambert v1y");
    close(v1[0], 0.0, 1e-110, "lambert v1x");
    rel_close(v2[0], -1e-100, 1e-9, "lambert v2x");
    close(v2[1], 0.0, 1e-110, "lambert v2y");
    // Mirror at tiny scale.
    let tof = std::f64::consts::FRAC_PI_2 * 1e-300;
    let (v1, _v2) = lambert_solve(1.0, [1e-200, 0.0, 0.0], [0.0, 1e-200, 0.0], tof, false).unwrap();
    rel_close(v1[1], 1e100, 1e-9, "lambert tiny v1y");
}

#[test]
fn proof17_merton_debt_cancellation() {
    use crate::leap22::merton_credit;
    // debt = asset - equity cancelled: equity rounds to the
    // asset value and the debt (exactly the discounted face
    // 1, default prob ~0) read 0, refusing the whole result.
    let r = merton_credit(1e16, 0.2, 1.0, 0.0, 1.0).unwrap();
    rel_close(r.debt, 1.0, 1e-12, "merton debt");
    close(r.credit_spread, 0.0, 1e-12, "merton spread");
    // Negative rate: discounted face is e, equity ~ asset.
    let r = merton_credit(1e308, 0.2, 1.0, -1.0, 1.0).unwrap();
    rel_close(r.debt, std::f64::consts::E, 1e-12, "merton debt neg rate");
    close(r.credit_spread, 0.0, 1e-12, "merton spread neg rate");
}

#[test]
fn proof17_merton_forward_overflow() {
    use crate::leap22::merton_credit;
    // forward = asset * exp(rate*years) overflowed to inf
    // although equity/debt are ordinary fractions of asset.
    let r = merton_credit(1e308, 0.2, 1e308, 1.0, 1.0).unwrap();
    rel_close(r.equity, 6.321_205_652_834_93e307, 1e-9, "merton equity");
    rel_close(r.debt, 3.678_794_347_165_07e307, 1e-9, "merton debt fwd");
    rel_close(r.distance_to_default, 4.9, 1e-12, "merton d2");
}

// ---------------------------------------------------------------------
// leap13: BigDecimal guard caps, Expr deep clone
// ---------------------------------------------------------------------

#[test]
fn proof17_bigdecimal_exp_guard_cap() {
    use crate::leap13::BigDecimal;
    // Guard intermediates (work = scale + int_digits + 20
    // fractional digits) hit the public 2000-digit coefficient
    // cap: exp(2300) at scale 0 (999-digit result) and
    // exp(1200) at scale 1000 (1522-digit result) refused.
    let v = BigDecimal::parse("2300").unwrap().exp(0).unwrap();
    let s = v.to_plain_string();
    assert_eq!(s.len(), 999, "exp(2300) digits");
    assert!(s.starts_with("753890685406554342169"), "exp(2300): {s:.30}");
    let v = BigDecimal::parse("1200").unwrap().exp(1000).unwrap();
    let s = v.to_plain_string();
    assert!(s.starts_with("142356821912294536638"), "exp(1200): {s:.30}");
    assert_eq!(s.split('.').next().unwrap().len(), 522);
}

#[test]
fn proof17_bigdecimal_div_shift_cap() {
    use crate::leap13::{BigDecimal, RoundingMode};
    // shift counts divisor digits, so a representable
    // non-terminating quotient (1500-digit coefficient at
    // scale 1000) was refused for shift = 3499 > 2000.
    let a = BigDecimal::parse("1e1000").unwrap();
    let b = BigDecimal::parse(&format!("{}e-1499", "1".repeat(2000))).unwrap();
    let q = a.div(&b, 1000, RoundingMode::HalfEven).unwrap();
    // q ~ 9.000...001e499: 500 integer digits.
    let s = q.to_plain_string();
    assert!(s.starts_with("9000"), "quotient: {s:.20}");
    assert_eq!(s.split('.').next().unwrap().len(), 500);
}

#[test]
fn proof17_bigdecimal_pow_decimal_tiny_exponent() {
    use crate::leap13::BigDecimal;
    // 2^(1e-10000) = 1 + 6.9e-10001 rounds to 1 at scale
    // 1000; the guard multiply produced scale 11020 and
    // refused before quantize could bring it back.
    let v = BigDecimal::parse("2")
        .unwrap()
        .pow_decimal(&BigDecimal::parse("1e-10000").unwrap(), 1000)
        .unwrap();
    assert_eq!(v, BigDecimal::one());
}

#[test]
fn proof17_expr_simplify_deep_clone() {
    use crate::leap13::Expr;
    // simplify's depth guard returned self.clone(); derived
    // Clone (and Drop) recursed 100k deep and aborted the
    // process instead of declining to simplify.
    let mut e = Expr::Var;
    for _ in 0..100_000 {
        e = Expr::Neg(Box::new(e));
    }
    let s = e.simplify();
    assert_eq!(s.depth(), crate::leap13::MAX_EXPR_DEPTH + 1);
    assert_eq!(e.depth(), crate::leap13::MAX_EXPR_DEPTH + 1);
    // Both trees drop here: iterative Drop must not overflow.
}

// ---------------------------------------------------------------------
// leap17: GMM posterior overflow, asymmetric covariance
// ---------------------------------------------------------------------

#[test]
fn proof17_gmm_posterior_quad_overflow() {
    use crate::leap17::{gmm_log_pdf, gmm_predict, gmm_predict_proba, GmmModel};
    // Component 0's quadratic form overflowed (y = 1e160,
    // quad = inf) and poisoned the whole mixture although
    // its contribution is exactly 0 and component 1 is
    // ordinary: log pdf = log(0.5) - 0.5 ln(2 pi).
    let model = GmmModel {
        weights: vec![0.5, 0.5],
        means: vec![vec![0.0], vec![1.0]],
        covariances: vec![vec![vec![1e-320]], vec![vec![1.0]]],
    };
    assert_eq!(gmm_predict_proba(&model, &[1.0]).unwrap(), vec![0.0, 1.0]);
    assert_eq!(gmm_predict(&model, &[1.0]), Some(1));
    close(
        gmm_log_pdf(&model, &[1.0]).unwrap(),
        -1.612_085_713_764_618,
        1e-12,
        "gmm log pdf",
    );
    // Identical components far away: posterior is exactly
    // [0.5, 0.5] although both log pdfs are ~-5e319
    // (unrepresentable, so log_pdf itself stays None).
    let model = GmmModel {
        weights: vec![0.5, 0.5],
        means: vec![vec![0.0], vec![0.0]],
        covariances: vec![vec![vec![1e-320]], vec![vec![1e-320]]],
    };
    assert_eq!(gmm_predict_proba(&model, &[1.0]).unwrap(), vec![0.5, 0.5]);
    assert_eq!(gmm_predict(&model, &[1.0]), Some(0));
    assert_eq!(gmm_log_pdf(&model, &[1.0]), None);
}

#[test]
fn proof17_gmm_asymmetric_tiny_covariance() {
    use crate::leap17::{gmm_log_pdf, GmmModel};
    // is_symmetric's tolerance had an absolute floor of
    // 1e-9, so a covariance asymmetric by 9e10x its diagonal
    // (symmetrisation indefinite) validated and Cholesky
    // read only the lower triangle.
    let model = GmmModel {
        weights: vec![1.0],
        means: vec![vec![0.0, 0.0]],
        covariances: vec![vec![vec![1e-20, 9e-10], vec![0.0, 1e-20]]],
    };
    assert_eq!(model.validate(), None);
    assert_eq!(gmm_log_pdf(&model, &[0.0, 0.0]), None);
}

// ---------------------------------------------------------------------
// numeric: matrix factorisations at disparate diagonal scale
// ---------------------------------------------------------------------

#[test]
fn proof17_matrix_cholesky_disparate() {
    use crate::numeric::Matrix;
    // Global pivot tolerance (scale * eps) called the
    // second pivot 1 negligible next to 1e308.
    let a = Matrix::from_rows(&[&[1e308, 0.0], &[0.0, 1.0]]).unwrap();
    let l = a.cholesky().unwrap();
    rel_close(l.get(0, 0).unwrap(), 1e154, 1e-12, "chol l00");
    rel_close(l.get(1, 1).unwrap(), 1.0, 1e-12, "chol l11");
    let x = a.cholesky_solve(&[1e308, 1.0]).unwrap();
    rel_close(x[0], 1.0, 1e-12, "chol solve x0");
    rel_close(x[1], 1.0, 1e-12, "chol solve x1");
}

#[test]
fn proof17_matrix_qr_disparate() {
    use crate::numeric::Matrix;
    // Global prescale flushed 1e-200 to 0 and returned a
    // "decomposition" whose product was not A.
    let a = Matrix::from_rows(&[&[1e200, 0.0], &[0.0, 1e-200]]).unwrap();
    let (q, r) = a.qr().unwrap();
    let prod = q.mul(&r).unwrap();
    rel_close(prod.get(0, 0).unwrap(), 1e200, 1e-12, "qr prod 00");
    rel_close(prod.get(1, 1).unwrap(), 1e-200, 1e-12, "qr prod 11");
    close(prod.get(0, 1).unwrap(), 0.0, 1e188, "qr prod 01");
    close(prod.get(1, 0).unwrap(), 0.0, 1e188, "qr prod 10");
}

#[test]
fn proof17_matrix_least_squares_disparate() {
    use crate::numeric::Matrix;
    // Global rank tolerance called diag(1e200, 1) rank
    // deficient although x = [1, 1] is exact.
    let a = Matrix::from_rows(&[&[1e200, 0.0], &[0.0, 1.0]]).unwrap();
    let ls = a.least_squares(&[1e200, 1.0]).unwrap();
    rel_close(ls.x[0], 1.0, 1e-12, "ls x0");
    rel_close(ls.x[1], 1.0, 1e-12, "ls x1");
    assert_eq!(ls.rank, 2);
    close(ls.residual_norm, 0.0, 1e188, "ls residual");
}

#[test]
fn proof17_matrix_symmetric_eigen_disparate() {
    use crate::numeric::Matrix;
    // Global prescale flushed the small eigenvalue to 0.
    let a = Matrix::from_rows(&[&[1e308, 0.0], &[0.0, 1e-308]]).unwrap();
    let e = a.symmetric_eigen().unwrap();
    rel_close(e.values[0], 1e308, 1e-12, "eigen big");
    rel_close(e.values[1], 1e-308, 1e-9, "eigen small");
    // Coupled: eigenvalues ~1e200 and -1e-200.
    let a = Matrix::from_rows(&[&[1e200, 1.0], &[1.0, 0.0]]).unwrap();
    let e = a.symmetric_eigen().unwrap();
    rel_close(e.values[0], 1e200, 1e-12, "eigen coupled big");
    rel_close(e.values[1], -1e-200, 1e-6, "eigen coupled small");
}

// ---------------------------------------------------------------------
// applied: F pdf huge df, gamma pdf near-mean cancellation
// ---------------------------------------------------------------------

#[test]
fn proof17_f_pdf_huge_df() {
    use crate::applied::f_pdf;
    // Raw lgamma difference: d1 + d2 overflowed and the
    // cancelling terms (~1e17 at d = 1e16) destroyed the
    // log density long before that.
    rel_close(
        f_pdf(1.0, 1e308, 1e308).unwrap(),
        1.994_711_402_007_163_7e153,
        1e-9,
        "f pdf both huge",
    );
    rel_close(
        f_pdf(1.0, 1e16, 1e16).unwrap(),
        1.994_711_402_007_163_3e7,
        1e-9,
        "f pdf 1e16",
    );
    // One-sided limits are Exp(1) / reciprocal densities.
    rel_close(
        f_pdf(1.0, 1e308, 2.0).unwrap(),
        (-1.0f64).exp(),
        1e-9,
        "f pdf d1 huge",
    );
    rel_close(
        f_pdf(1.0, 2.0, 1e308).unwrap(),
        (-1.0f64).exp(),
        1e-9,
        "f pdf d2 huge",
    );
    // True density 1/(1+x)^2 ~ 1e-616 underflows to 0.
    assert_eq!(f_pdf(1e308, 2.0, 2.0), Some(0.0));
}

#[test]
fn proof17_gamma_pdf_near_mean() {
    use crate::applied::gamma_pdf;
    // ln z formed as a difference of logs (~55 each) lost
    // the 1e-12 offset from the mean: shape * bracket was
    // -0.5019 instead of -0.5, a 0.2% density error.
    // Expectation from the represented f64 shape/x (their
    // difference is 1000056291328, not 1e12), corrected
    // during the round.
    let shape = 1e24;
    let x = shape + 1e12;
    rel_close(
        gamma_pdf(x, shape, 1.0).unwrap(),
        2.419_571_036_655_761_3e-13,
        1e-9,
        "gamma pdf near mean",
    );
}

#[test]
fn proof17_asian_discount_overflow() {
    use crate::leap22::{geometric_asian_option, ExoticKind};
    // disc = exp(-1000) underflowed and the forward mean
    // exp(1000) overflowed, although the one-fixing call is
    // worth spot - strike*disc ~ 1 with delta ~1.
    let q = geometric_asian_option(ExoticKind::Call, 1.0, 1.0, 1000.0, 0.0, 0.2, 1.0, 1).unwrap();
    rel_close(q.price, 1.0, 1e-12, "asian call price");
    rel_close(q.delta, 1.0, 1e-12, "asian call delta");
    // Mirrors (seed expectation corrected during the round:
    // a put at rate -1000 is worth disc*strike ~ e^1000,
    // unrepresentable; the representable mirrors are the
    // worthless put at rate +1000 and call at rate -1000,
    // whose scaled terms must not refuse).
    let q = geometric_asian_option(ExoticKind::Put, 1.0, 1.0, 1000.0, 0.0, 0.2, 1.0, 1).unwrap();
    close(q.price, 0.0, 1e-300, "asian put price");
    close(q.delta, 0.0, 1e-300, "asian put delta");
    let q = geometric_asian_option(ExoticKind::Call, 1.0, 1.0, -1000.0, 0.0, 0.2, 1.0, 1).unwrap();
    close(q.price, 0.0, 1e-300, "asian call neg rate price");
    close(q.delta, 0.0, 1e-300, "asian call neg rate delta");
}

#[test]
fn proof17_swap_pv_scaled() {
    use crate::leap22::swap_pv_payer;
    // K * annuity overflowed although notional 1e-308
    // brings the PV back to -1e308.
    let v = swap_pv_payer(1e-308, 1e308, &[1.0], &[1e308]).unwrap();
    rel_close(v, -1e308, 1e-12, "swap pv");
}

// ---------------------------------------------------------------------
// Supplement (fresh audit during the round): GMM entry cap,
// swap/CDS scaled ratios, asymmetric matrices
// ---------------------------------------------------------------------

#[test]
fn proof17_gmm_large_covariance_entry() {
    use crate::leap17::{gmm_log_pdf, GmmModel};
    // The shared 1e100 entry cap refused a representable
    // model: log pdf = -0.5 (ln 2pi + ln 1e200).
    let model = GmmModel {
        weights: vec![1.0],
        means: vec![vec![0.0]],
        covariances: vec![vec![vec![1e200]]],
    };
    close(
        gmm_log_pdf(&model, &[0.0]).unwrap(),
        -231.177_447_832_609_26,
        1e-9,
        "gmm large cov log pdf",
    );
}

#[test]
fn proof17_par_swap_rate_scaled() {
    use crate::leap22::par_swap_rate;
    // Annuity 1e308 * 1e308 overflowed; par rate is
    // (1 - 1e308) / 1e616 ~ -1e-308.
    rel_close(
        par_swap_rate(&[1e308], &[1e308]).unwrap(),
        -1e-308,
        1e-9,
        "par swap rate",
    );
}

#[test]
fn proof17_cds_par_spread_scaled() {
    use crate::leap22::cds_par_spread;
    // Premium annuity overflowed although the par spread
    // (protection / annuity) is ~1.7e-308.
    let hazard_accrual = 1.0f64;
    let default_prob = -(-hazard_accrual).exp_m1();
    let want = default_prob / (1e308 * (1.0 - default_prob));
    rel_close(
        cds_par_spread(&[1e308], &[1e308], &[1e-308], 0.0).unwrap(),
        want,
        1e-9,
        "cds par spread",
    );
}

#[test]
fn proof17_matrix_asymmetric_tiny_entry() {
    use crate::numeric::Matrix;
    // Global symmetry tolerance (1e-10 * scale) waved
    // through [[1e308, 1], [0, 1]]; Cholesky/eigen then
    // read a symmetrised matrix the caller did not supply.
    let a = Matrix::from_rows(&[&[1e308, 1.0], &[0.0, 1.0]]).unwrap();
    assert!(!a.is_symmetric());
    assert_eq!(a.cholesky(), None);
    assert_eq!(a.symmetric_eigen(), None);
}
