//! Proof/depth round 6: hostile and false-ready inputs the
//! earlier rounds left behind — the leap12–leap15 audit owed
//! from round 5, plus the round-5 owed work budgets
//! (particle filter / GP grid / QMC / NFA) and scale
//! failures in the proximal, MCMC, VaR and quadrature
//! surfaces. Every fix is reproduced by a failing test here
//! first.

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
// leap15: forged EcCurve, proximal false optima, MCMC diagnostics
// ---------------------------------------------------------------------

#[test]
fn proof6_forged_ec_curve_is_refused() {
    use crate::leap15::{EcCurve, EcPoint};
    // Public fields let a caller forge a composite-modulus
    // "curve": the Fermat-inverse formula then returns a
    // point that is not even on the curve, dressed as Some.
    let forged = EcCurve { a: 0, b: 1, p: 15 };
    let p1 = EcPoint::Affine { x: 0, y: 1 };
    let p2 = EcPoint::Affine { x: 2, y: 3 };
    assert!(!forged.contains(p1));
    assert_eq!(forged.add(p1, p2), None);
    assert_eq!(forged.mul(p1, 3), None);
    assert_eq!(forged.point_order(p1), None);
    assert_eq!(forged.count_points(), None);
    // p = 0 counted one point and traced zero.
    let zero = EcCurve { a: 0, b: 0, p: 0 };
    assert_eq!(zero.count_points(), None);
    assert_eq!(zero.trace(), None);
    assert_eq!(zero.enumerate_points(), None);
    assert!(!zero.contains(EcPoint::Infinity));
    assert_eq!(zero.neg(EcPoint::Infinity), None);
    // Singular over a prime: the singular point (0,0) on
    // y^2 = x^3 is not a group element.
    let singular = EcCurve { a: 0, b: 0, p: 5 };
    let origin = EcPoint::Affine { x: 0, y: 0 };
    let other = EcPoint::Affine { x: 1, y: 1 };
    assert!(!singular.contains(origin));
    assert_eq!(singular.add(origin, other), None);
    assert_eq!(singular.count_points(), None);
    // Unreduced coefficients are not the canonical curve
    // EcCurve::new would have built.
    let unreduced = EcCurve { a: 7, b: 1, p: 5 };
    assert!(!unreduced.contains(other));
    // A genuine curve still works end to end.
    let curve = EcCurve::new(2, 3, 97).unwrap();
    let pt = curve.point_from_x(3).unwrap();
    assert!(curve.contains(pt));
    assert!(curve.count_points().unwrap() > 0);
    assert_eq!(curve.mul(pt, 1), Some(pt));
}

#[test]
fn proof6_lipschitz_nullspace_start_is_not_zero() {
    use crate::leap15::{box_least_squares, lasso_ista_fista, least_squares_lipschitz};
    // The all-ones power-iteration start lies in the
    // nullspace of A^T A for A = [1, -1], so L was reported
    // as 0 and the solvers took their "A = 0" branch,
    // certifying x = 0 with objective 0.5 as the optimum.
    let a = vec![vec![1.0, -1.0]];
    rel_close(
        least_squares_lipschitz(&a).unwrap(),
        2.0,
        1e-9,
        "lipschitz [1,-1]",
    );
    let sol = lasso_ista_fista(&a, &[1.0], 0.0, 200, true).unwrap();
    close(sol.x[0], 0.5, 1e-6, "lasso x0");
    close(sol.x[1], -0.5, 1e-6, "lasso x1");
    close(sol.objective, 0.0, 1e-9, "lasso objective");
    let boxed = box_least_squares(&a, &[1.0], -1.0, 1.0, 200).unwrap();
    close(boxed.objective, 0.0, 1e-9, "box objective");
    // Genuinely zero A still reports L = 0, but the
    // zero-branch must not dress an infinite objective as a
    // solution.
    assert_eq!(least_squares_lipschitz(&[vec![0.0]]), Some(0.0));
    assert!(lasso_ista_fista(&[vec![0.0]], &[1e200], 1.0, 1, false).is_none());
    // Tiny-scaled A: L underflows the naive A^T A product
    // but is not zero at the scale of the problem; the
    // solver must still move.
    let tiny = vec![vec![1e-160, -1e-160]];
    let l = least_squares_lipschitz(&tiny).unwrap();
    assert!(l > 0.0, "tiny lipschitz {l}");
}

#[test]
fn proof6_admm_factors_once_not_per_iteration() {
    use crate::leap15::lasso_admm;
    // cols = 256, iterations = 400 passes the stated work
    // budget, but cholesky_solve refactorised the Gram
    // matrix every iteration: ~400 * 256^3/3 ≈ 2.2e9 inner
    // operations for a problem whose factorisation is
    // 5.6e6. Identity design: optimum is soft-threshold(y).
    let n = 256;
    let a: Vec<Vec<f64>> = (0..n)
        .map(|i| {
            let mut row = vec![0.0; n];
            row[i] = 1.0;
            row
        })
        .collect();
    let y = vec![1.0; n];
    let (sol, primal, _dual) = lasso_admm(&a, &y, 0.1, 1.0, 400).unwrap();
    for &xi in &sol.x {
        close(xi, 0.9, 1e-4, "admm identity optimum");
    }
    assert!(primal < 1e-3, "admm primal residual {primal}");
}

#[test]
fn proof6_ess_constant_chain_is_not_perfect() {
    use crate::leap15::{chain_sds, effective_sample_size, importance_estimate, mcse};
    // A stuck chain reported ESS = n and MCSE = 0: maximal
    // confidence in a degenerate sample.
    let stuck = vec![1.0; 1_000];
    assert_eq!(effective_sample_size(&stuck), None);
    assert_eq!(mcse(&stuck), None);
    // Scale failures in the neighbouring summaries.
    let sds = chain_sds(&[vec![1e200], vec![-1e200]]).unwrap();
    rel_close(
        sds[0],
        std::f64::consts::SQRT_2 * 1e200,
        1e-12,
        "chain sd huge",
    );
    let sds = chain_sds(&[vec![1e-200], vec![-1e-200]]).unwrap();
    rel_close(
        sds[0],
        std::f64::consts::SQRT_2 * 1e-200,
        1e-12,
        "chain sd tiny",
    );
    let (est, ess) = importance_estimate(&[1e308, 1e308], &[0.0, 0.0]).unwrap();
    rel_close(est, 1e308, 1e-12, "importance estimate huge");
    close(ess, 2.0, 1e-12, "importance ess");
}

#[test]
fn proof6_ess_long_autocorrelated_chain_is_not_quadratic() {
    use crate::leap15::effective_sample_size;
    // A ramp at the sample cap: autocorrelations stay
    // positive for all 2000 lags, and each lag recomputed
    // mean/SD and rescanned the series (~1.2e9 visits).
    let series: Vec<f64> = (0..200_000).map(|i| i as f64).collect();
    let ess = effective_sample_size(&series).unwrap();
    assert!(ess > 0.0 && ess < 200_000.0, "ramp ess {ess}");
}

#[test]
fn proof6_affine_gram_projection_scales() {
    use crate::leap15::{gram_schmidt, project_l2_ball, project_simplex, AffineForm};
    // Subnormal interval collapsed to the constant zero
    // form, excluding its own upper endpoint.
    let form = AffineForm::variable(0, 0.0, 5e-324).unwrap();
    let (lo, hi) = form.interval();
    assert!(lo <= 0.0 && hi >= 5e-324, "affine interval ({lo}, {hi})");
    // Absolute dependence floor refused tiny orthogonal rows.
    let (mu, norms) = gram_schmidt(&[vec![1e-13, 0.0], vec![0.0, 1e-13]]).unwrap();
    close(mu[1][0], 0.0, 1e-12, "gram mu tiny");
    rel_close(norms[0], 1e-26, 1e-9, "gram norm tiny");
    // L2 ball: norm under/overflowed before the comparison.
    let p = project_l2_ball(&[1e-200, 0.0], 1e-201).unwrap();
    rel_close(p[0], 1e-201, 1e-9, "l2 ball tiny");
    let p = project_l2_ball(&[1e308, 1e308], 1.0).unwrap();
    rel_close(p[0], std::f64::consts::FRAC_1_SQRT_2, 1e-12, "l2 ball huge");
    rel_close(
        p[1],
        std::f64::consts::FRAC_1_SQRT_2,
        1e-12,
        "l2 ball huge y",
    );
    // Simplex at subnormal radius summed to zero, not radius.
    let p = project_simplex(&[5e-324, 0.0], 5e-324).unwrap();
    assert_eq!(p.iter().sum::<f64>(), 5e-324);
}

#[test]
fn proof6_transforms_prescale_before_overflow() {
    use crate::leap15::{fwht, haar_dwt, haar_idwt};
    // Butterfly sums overflowed before the 1/sqrt(2)
    // normalisation could bring them back.
    let out = fwht(&[1e308, 1e308], true).unwrap();
    rel_close(out[0], std::f64::consts::SQRT_2 * 1e308, 1e-12, "fwht huge");
    close(out[1], 0.0, 1e292, "fwht huge diff");
    let out = haar_dwt(&[1.2e308, 1.2e308], 1).unwrap();
    rel_close(
        out[0],
        std::f64::consts::SQRT_2 * 1.2e308,
        1e-12,
        "haar huge",
    );
    // Round trip at ordinary scale unchanged.
    let coeffs = haar_dwt(&[3.0, 1.0, 0.0, 2.0], 2).unwrap();
    let back = haar_idwt(&coeffs, 2).unwrap();
    for (got, want) in back.iter().zip([3.0, 1.0, 0.0, 2.0]) {
        close(*got, want, 1e-12, "haar round trip");
    }
}

// ---------------------------------------------------------------------
// leap14: BigFloat rounding, tape derivatives, quantile/VaR/quadrature
// ---------------------------------------------------------------------

#[test]
fn proof6_bigfloat_directed_rounding_dominated_addend() {
    use crate::leap14::{BigFloat, FloatRounding};
    // -1 + 2^-20 at 8 bits: the dominated addend only set
    // a sticky flag, and directed rounding toward +inf
    // returned exactly -1 instead of the next grid point
    // -255/256. Mirror cases included.
    let neg_one = BigFloat::parse("-1", 8, FloatRounding::NearestEven).unwrap();
    let tiny = BigFloat::parse("0.00000095367431640625", 8, FloatRounding::NearestEven).unwrap();
    let up = neg_one.add_r(&tiny, FloatRounding::TowardPosInf).unwrap();
    close(up.to_f64().unwrap(), -255.0 / 256.0, 0.0, "ceil(-1+tiny)");
    let trunc = neg_one.add_r(&tiny, FloatRounding::TowardZero).unwrap();
    close(
        trunc.to_f64().unwrap(),
        -255.0 / 256.0,
        0.0,
        "trunc(-1+tiny)",
    );
    let down = neg_one.add_r(&tiny, FloatRounding::TowardNegInf).unwrap();
    close(down.to_f64().unwrap(), -1.0, 0.0, "floor(-1+tiny)");
    let one = BigFloat::parse("1", 8, FloatRounding::NearestEven).unwrap();
    let floor = one.sub_r(&tiny, FloatRounding::TowardNegInf).unwrap();
    close(floor.to_f64().unwrap(), 255.0 / 256.0, 0.0, "floor(1-tiny)");
    let ceil = one.sub_r(&tiny, FloatRounding::TowardPosInf).unwrap();
    close(ceil.to_f64().unwrap(), 1.0, 0.0, "ceil(1-tiny)");
    // Nearest still picks the big operand.
    let near = neg_one.add(&tiny).unwrap();
    close(near.to_f64().unwrap(), -1.0, 0.0, "nearest(-1+tiny)");
}

#[test]
fn proof6_bigfloat_pow_int_and_parse_caps() {
    use crate::leap14::{BigFloat, FloatRounding};
    // The exponent estimate charged full precision against
    // every power, refusing 1^100000 and (1/2)^1000 at
    // 2048-bit precision.
    let one = BigFloat::one(2048).unwrap();
    assert_eq!(one.pow_int(100_000).unwrap(), one);
    let half = BigFloat::parse("0.5", 2048, FloatRounding::NearestEven).unwrap();
    let p = half.pow_int(1000).unwrap();
    rel_close(p.to_f64().unwrap(), 2f64.powi(-1000), 1e-12, "(1/2)^1000");
    // A genuinely out-of-range power still refuses.
    let two = BigFloat::parse("2", 64, FloatRounding::NearestEven).unwrap();
    assert!(two.pow_int(100_000).is_none() || two.pow_int(100_000).unwrap().exponent() > 90_000);
    // Zero coefficient bypassed the decimal-exponent cap,
    // and whitespace padding bypassed the length cap
    // (trim ran before the check).
    assert!(BigFloat::parse("0e9999999", 64, FloatRounding::NearestEven).is_none());
    assert!(BigFloat::parse("0e4000", 64, FloatRounding::NearestEven).is_some());
    let padded = format!("{}1", " ".repeat(100_000));
    assert!(BigFloat::parse(&padded, 64, FloatRounding::NearestEven).is_none());
}

#[test]
fn proof6_tape_div_derivative_scales() {
    use crate::leap14::Tape;
    // d(x/y)/dy formed y^2 first: overflow made it -0.0,
    // underflow made it -inf and refused the operation.
    let mut tape = Tape::new();
    let x = tape.var(1e308).unwrap();
    let y = tape.var(1e200).unwrap();
    let q = tape.div(x, y).unwrap();
    let grad = tape.gradient(q, &[x, y]).unwrap();
    rel_close(grad[1], -1e-92, 1e-9, "tape div grad huge");
    let mut tape = Tape::new();
    let x = tape.var(1e-200).unwrap();
    let y = tape.var(1e-200).unwrap();
    let q = tape.div(x, y).unwrap();
    let grad = tape.gradient(q, &[x, y]).unwrap();
    rel_close(grad[0], 1e200, 1e-9, "tape div grad x tiny");
    rel_close(grad[1], -1e200, 1e-9, "tape div grad y tiny");
}

#[test]
fn proof6_normal_quantile_extreme_tails() {
    use crate::leap14::normal_quantile_approx;
    // Bisection bracket [-10, 10] silently saturated: every
    // p below ~7.6e-24 returned -10 as if it were the
    // quantile.
    close(
        normal_quantile_approx(1e-30).unwrap(),
        -11.464,
        0.01,
        "quantile 1e-30",
    );
    close(
        normal_quantile_approx(1e-100).unwrap(),
        -21.273,
        0.01,
        "quantile 1e-100",
    );
    close(
        normal_quantile_approx(1e-300).unwrap(),
        -37.047,
        0.01,
        "quantile 1e-300",
    );
    close(
        normal_quantile_approx(1.0 - 1e-12).unwrap(),
        7.034,
        0.01,
        "quantile upper tail",
    );
    close(
        normal_quantile_approx(0.5).unwrap(),
        0.0,
        1e-9,
        "quantile median",
    );
    close(
        normal_quantile_approx(0.975).unwrap(),
        1.959964,
        1e-5,
        "quantile 0.975",
    );
}

#[test]
fn proof6_var_and_moments_scales() {
    use crate::leap14::{historical_var_es, kupiec_lr, portfolio_var_es, return_moments};
    // Loss interpolation formed hi - lo = inf at opposite
    // extremes; tail sums overflowed before dividing.
    let (var, _es) = historical_var_es(&[-1e308, 1e308], 0.5).unwrap();
    close(var, 0.0, 1e292, "historical var opposite extremes");
    let (var, es) = historical_var_es(&[-1e308, -1e308], 0.5).unwrap();
    rel_close(var, 1e308, 1e-12, "historical var huge");
    rel_close(es, 1e308, 1e-12, "historical es huge");
    // Moments: squared deviations under/overflowed.
    let (mean, vol, skew, kurt) = return_moments(&[1e-200, -1e-200]).unwrap();
    close(mean, 0.0, 1e-215, "moments mean tiny");
    rel_close(vol, 1e-200, 1e-9, "moments vol tiny");
    close(skew, 0.0, 1e-9, "moments skew tiny");
    close(kurt, -2.0, 1e-9, "moments kurt tiny");
    let (mean, vol, _, _) = return_moments(&[1e308, 1e308]).unwrap();
    rel_close(mean, 1e308, 1e-12, "moments mean huge");
    close(vol, 0.0, 0.0, "moments vol constant");
    // Portfolio variance formed Sigma*w = inf although the
    // portfolio volatility (1e300) is representable.
    let (var, es, _contrib) = portfolio_var_es(&[1e200], &[0.0], &[vec![1e200]], 0.99).unwrap();
    assert!(
        var.is_finite() && es.is_finite() && es >= var,
        "portfolio var {var} {es}"
    );
    rel_close(var, 2.3263478740408408e300, 1e-6, "portfolio var scale");
    // Kupiec at subnormal confidence: 1 - conf rounded to
    // 1 and ln(0) refused a finite statistic.
    let lr = kupiec_lr(0, 10, 5e-324).unwrap();
    assert!(lr.is_finite() && lr > 10_000.0, "kupiec subnormal {lr}");
}

#[test]
fn proof6_quadrature_intermediate_overflow() {
    use crate::leap14::{gauss_kronrod, tanh_sinh};
    // Pair sums overflowed before interval scaling.
    let r = gauss_kronrod(|_| 1e308, 0.0, 2e-308, 1e-12).unwrap();
    rel_close(r.value, 2.0, 1e-9, "kronrod huge integrand tiny interval");
    // Weight product overflowed before the sech^2 factor.
    let r = tanh_sinh(|_| 1e-308, 0.0, 1.7e308, 1e-9).unwrap();
    rel_close(r.value, 1.7, 1e-6, "tanh-sinh tiny integrand huge interval");
    // Ordinary integrals unchanged.
    let r = gauss_kronrod(|x| x * x, 0.0, 1.0, 1e-12).unwrap();
    close(r.value, 1.0 / 3.0, 1e-10, "kronrod x^2");
    let r = tanh_sinh(|x| x.exp(), 0.0, 1.0, 1e-10).unwrap();
    close(r.value, std::f64::consts::E - 1.0, 1e-8, "tanh-sinh exp");
}

#[test]
fn proof6_yield_curve_pv_cancellation_and_dv01() {
    use crate::leap14::YieldCurve;
    let curve = YieldCurve::from_discounts(&[(1.0, 0.95)]).unwrap();
    // Sequential accumulation hit inf before the cancelling
    // cash flow arrived.
    let pv = curve
        .present_value(&[(0.0, 1e308), (0.0, 1e308), (0.0, -1e308)])
        .unwrap();
    rel_close(pv, 1e308, 1e-12, "pv cancellation");
    // Bumped knot at tenor 1e308 underflowed to a zero
    // discount factor and refused DV01 for a time-zero
    // cash flow whose DV01 is exactly 0.
    let far = YieldCurve::from_discounts(&[(1e308, 1.0)]).unwrap();
    close(far.dv01(&[(0.0, 1.0)]).unwrap(), 0.0, 0.0, "dv01 time zero");
}

// ---------------------------------------------------------------------
// leap12: PDE false convergence / scale, time-series scale, BigInt work
// ---------------------------------------------------------------------

#[test]
fn proof6_poisson_sor_tiny_omega_false_convergence() {
    use crate::leap12::poisson_2d_sor;
    // Convergence was tested on update size, so shrinking
    // omega manufactured "convergence" after one iteration
    // with the interior still at 1e-12 instead of 1.
    let initial = vec![
        vec![1.0, 1.0, 1.0],
        vec![1.0, 0.0, 1.0],
        vec![1.0, 1.0, 1.0],
    ];
    let rhs = vec![vec![0.0; 3]; 3];
    let result = poisson_2d_sor(&initial, &rhs, 1.0, 1e-12, 1e-9, 10);
    assert!(result.is_none(), "tiny omega must not certify: {result:?}");
    // A constant huge grid is already the solution; the
    // neighbour sum overflowed and refused it.
    let big = vec![vec![1e308; 3]; 3];
    let (u, _iters, _upd) = poisson_2d_sor(&big, &rhs, 1.0, 1.0, 1e-9, 10).unwrap();
    assert_eq!(u[1][1], 1e308);
    // Ordinary solve still converges to the harmonic value.
    let (u, _, _) = poisson_2d_sor(&initial, &rhs, 1.0, 1.0, 1e-12, 100).unwrap();
    close(u[1][1], 1.0, 1e-9, "poisson centre");
}

#[test]
fn proof6_pde_scale_overflow_cluster() {
    use crate::leap12::{
        courant_number, discrete_l2_norm, heat_crank_nicolson, heat_explicit, heat_stability_limit,
        Boundary,
    };
    // r ~ 1e308: the CN right-hand side grouping cancelled
    // to 0 and returned [1, 0, 1] for a constant grid.
    let sol = heat_crank_nicolson(
        &[1.0, 1.0, 1.0],
        1.0,
        1e-154,
        1.0,
        1,
        Boundary::Dirichlet(1.0, 1.0),
    )
    .unwrap();
    close(sol.values[1], 1.0, 1e-12, "cn constant huge r");
    // Explicit Laplacian overflowed although the next
    // interior value is -6e307.
    let sol = heat_explicit(
        &[1e308, -1e308, 1e308],
        1.0,
        1.0,
        0.1,
        1,
        Boundary::Dirichlet(1e308, 1e308),
    )
    .unwrap();
    rel_close(sol.values[1], -6e307, 1e-12, "explicit opposite extremes");
    // alpha = dt = dx = 1e-200: true r = 1, but alpha*dt
    // and dx*dx both underflowed to 0/0 = NaN.
    let sol = heat_crank_nicolson(
        &[0.0, 1.0, 0.0],
        1e-200,
        1e-200,
        1e-200,
        1,
        Boundary::Dirichlet(0.0, 0.0),
    );
    assert!(sol.is_some(), "cn r=1 at tiny scale refused");
    // Norm: dx * scaled_sum overflowed before the sqrt.
    let norm = discrete_l2_norm(&[1.0, 1.0, 1.0], 1.7e308).unwrap();
    rel_close(norm, (3.0f64 * 1.7e308).sqrt(), 1e-12, "l2 norm huge dx");
    // Stability limit and Courant at extreme scales.
    rel_close(
        heat_stability_limit(1e-200, 1e-200).unwrap(),
        5e-201,
        1e-9,
        "stability limit tiny",
    );
    rel_close(
        courant_number(1e308, 1e308, 1e308).unwrap(),
        1e308,
        1e-12,
        "courant huge",
    );
}

#[test]
fn proof6_time_series_scale_invariance() {
    use crate::leap12::{
        acf, ar_ols_fit, ewma_volatility, garch11_log_likelihood, holt_winters_additive,
        seasonal_decompose_additive,
    };
    // Squared deviations under/overflowed: ACF is
    // scale-invariant and must answer at 1e-200 and 1e200.
    for scale in [1e-200, 1e200] {
        let series = [scale, -scale, scale, -scale];
        let r = acf(&series, 1).unwrap();
        close(r[1], -0.75, 1e-9, "acf alternating scaled");
    }
    // AR coefficients are scale-invariant.
    let tiny: Vec<f64> = (0..40)
        .map(|i| if i % 2 == 0 { 1e-200 } else { -1e-200 })
        .collect();
    let fit = ar_ols_fit(&tiny, 1, false).unwrap();
    close(fit.coefficients[0], -1.0, 1e-6, "ar coefficient tiny");
    // EWMA volatility at huge/tiny return scales.
    let v = ewma_volatility(&[1e200, 0.0], 0.94).unwrap();
    rel_close(v[0], 1e200, 1e-12, "ewma huge");
    let v = ewma_volatility(&[1e-200, 1e-200], 0.94).unwrap();
    rel_close(v[1], 1e-200, 1e-9, "ewma tiny");
    // GARCH log-likelihood: 2*pi*variance overflowed
    // before the logarithm.
    let ll = garch11_log_likelihood(&[0.0], 1e308, 0.0, 0.0).unwrap();
    close(ll, -355.517, 0.01, "garch ll huge omega");
    // Constant huge series: initial means overflowed.
    let constant = vec![1e308; 24];
    let hw = holt_winters_additive(&constant, 4, 0.5, 0.5, 0.5, 4).unwrap();
    rel_close(hw.forecast[0], 1e308, 1e-12, "holt-winters constant huge");
    let decomp = seasonal_decompose_additive(&constant, 4).unwrap();
    let trend = decomp.trend[10].unwrap();
    rel_close(trend, 1e308, 1e-12, "seasonal trend constant huge");
}

#[test]
fn proof6_bigint_pow_estimate_and_parse_caps() {
    use crate::leap12::BigInt;
    // The pow estimate charged bit_len * exp, refusing
    // 2^16383 although it fits the 512-limb cap exactly.
    let p = BigInt::from_i64(2).pow(16_383).unwrap();
    assert_eq!(p.bit_len(), 16_384);
    // Whitespace padding bypassed the parse length caps
    // (trim ran before the check).
    let padded = format!("{}1", " ".repeat(100_000));
    assert!(BigInt::parse_decimal(&padded).is_none());
    assert!(BigInt::parse_hex(&padded).is_none());
    // Ordinary parses unchanged.
    assert_eq!(
        BigInt::parse_decimal(" -123 ").unwrap(),
        BigInt::from_i64(-123)
    );
}

#[test]
fn proof6_work_bigint_gcd_fibonacci() {
    use crate::leap12::BigInt;
    // Consecutive Fibonacci numbers are Euclid's worst
    // case; with bit-by-bit division this was billions of
    // limb operations inside the limb cap.
    let (mut a, mut b) = (BigInt::zero(), BigInt::one());
    for _ in 0..23_500 {
        let next = a.add(&b).unwrap();
        a = b;
        b = next;
    }
    // gcd(F_23500, F_23501) = 1.
    assert_eq!(a.gcd(&b).unwrap(), BigInt::one());
    let (g, x, y) = a.extended_gcd(&b).unwrap();
    assert_eq!(g, BigInt::one());
    assert!(x.abs() < b && y.abs() < a && x.signum() * y.signum() < 0);
    // Bezout identity on a smaller pair (the products
    // x*a above would exceed the limb cap by design).
    let (mut a, mut b) = (BigInt::zero(), BigInt::one());
    for _ in 0..10_000 {
        let next = a.add(&b).unwrap();
        a = b;
        b = next;
    }
    let (g, x, y) = a.extended_gcd(&b).unwrap();
    assert_eq!(g, BigInt::one());
    assert_eq!(
        x.mul(&a).unwrap().add(&y.mul(&b).unwrap()).unwrap(),
        BigInt::one()
    );
}

// ---------------------------------------------------------------------
// leap13: SVD/LU forged + scale, symbolic integral/display, BigDecimal
// ---------------------------------------------------------------------

#[test]
fn proof6_svd_disparate_scales_and_forged_fields() {
    use crate::leap13::svd;
    // Uniform prescaling squared the small column to zero:
    // diag(1e308, 1) reported s = [1e308, 0].
    let decomp = svd(&[vec![1e308, 0.0], vec![0.0, 1.0]]).unwrap();
    rel_close(decomp.s[0], 1e308, 1e-12, "svd s0 disparate");
    rel_close(decomp.s[1], 1.0, 1e-9, "svd s1 disparate");
    let pinv = decomp.pseudoinverse(0.0).unwrap();
    rel_close(pinv[0][0], 1e-308, 1e-9, "svd pinv large coordinate");
    // Forged public fields: NaN tolerance and unsorted /
    // non-finite singular values were laundered into
    // answers (condition 0.01, empty null space).
    let mut forged = svd(&[vec![1.0, 0.0], vec![0.0, 1.0]]).unwrap();
    forged.s = vec![0.0, 0.0];
    assert!(forged.null_space(f64::NAN).is_none());
    assert!(forged.pseudoinverse(f64::NAN).is_none());
    forged.s = vec![1.0, 100.0];
    assert_eq!(forged.condition(), None);
    forged.s = vec![f64::INFINITY, 1.0];
    assert_eq!(forged.condition(), None);
    assert!(forged.pseudoinverse(0.0).is_none());
}

#[test]
fn proof6_lu_determinant_scale_and_mismatched_matrix() {
    use crate::leap13::lu_factor;
    // Pivot product under/overflowed although det = 1.
    let lu = lu_factor(&[
        vec![1e-200, 0.0, 0.0, 0.0],
        vec![0.0, 1e-200, 0.0, 0.0],
        vec![0.0, 0.0, 1e200, 0.0],
        vec![0.0, 0.0, 0.0, 1e200],
    ])
    .unwrap();
    rel_close(lu.determinant().unwrap(), 1.0, 1e-9, "lu det disparate");
    // condition_inf combined the norm of a *different*
    // matrix with this factorisation's inverse.
    let identity = lu_factor(&[vec![1.0, 0.0], vec![0.0, 1.0]]).unwrap();
    let other = vec![vec![1.0, 0.0], vec![0.0, 1e-10]];
    assert!(identity.condition_inf(&other).is_none());
    close(
        identity
            .condition_inf(&[vec![1.0, 0.0], vec![0.0, 1.0]])
            .unwrap(),
        1.0,
        1e-12,
        "lu condition identity",
    );
    // refine silently truncated a non-square `a` by zip.
    let one = lu_factor(&[vec![1.0]]).unwrap();
    assert!(one
        .refine(&[vec![2.0], vec![999.0]], &[2.0], &[0.0])
        .is_none());
}

#[test]
fn proof6_expr_integral_poles_display_and_depth() {
    use crate::leap13::Expr;
    // Adjacent huge floats spanning ~5215 tan poles: the
    // pole index saturated `as i64` and a finite
    // antiderivative difference was returned across them.
    let tan = Expr::parse("tan(x)").unwrap();
    assert!(tan
        .definite_integral(1.0000000000000015e20, 1.0000000000000016e20)
        .is_none());
    // Zero integrand over a huge interval: b - a overflowed
    // in the sampling check.
    let zero = Expr::parse("0").unwrap();
    close(
        zero.definite_integral(-1e308, 1e308).unwrap(),
        0.0,
        0.0,
        "zero integral huge interval",
    );
    // 1/x on a negative interval: antiderivative ln|x|.
    let recip = Expr::parse("1/x").unwrap();
    close(
        recip.definite_integral(-2.0, -1.0).unwrap(),
        -std::f64::consts::LN_2,
        1e-9,
        "integral 1/x negative",
    );
    // Display must round-trip: x^(1/2) printed as x^1/2,
    // which reparses to (1/2)*x.
    let sqrt = Expr::parse("x^(1/2)").unwrap();
    let printed = sqrt.to_string();
    let reparsed = Expr::parse(&printed).unwrap();
    close(
        reparsed.eval(4.0).unwrap(),
        2.0,
        1e-12,
        "display round trip sqrt",
    );
    // Parser depth was charged ~4 levels per parenthesis:
    // 32 nested parens (AST depth ~33) refused under a
    // 64 cap.
    let nested = format!("{}x{}", "(".repeat(32), ")".repeat(32));
    assert!(Expr::parse(&nested).is_some(), "32 nested parens refused");
}

#[test]
fn proof6_bigdecimal_representable_results() {
    use crate::leap13::{BigDecimal, RoundingMode};
    let parse = |t: &str| BigDecimal::parse(t).unwrap();
    // Digit estimates refused exact powers of ten / one.
    assert_eq!(
        parse("1")
            .pow_int(10_000, 0, RoundingMode::HalfEven)
            .unwrap(),
        BigDecimal::one()
    );
    assert_eq!(
        parse("10")
            .pow_int(10_000, 0, RoundingMode::HalfEven)
            .unwrap()
            .to_plain_string(),
        format!("1{}", "0".repeat(10_000))
    );
    // Quotient 1 / 1e-10000 = 1e10000 is representable in
    // normalised form (coeff 1, scale -10000).
    let q = parse("1")
        .div(&parse("1e-10000"), 0, RoundingMode::HalfEven)
        .unwrap();
    assert_eq!(q.to_plain_string(), format!("1{}", "0".repeat(10_000)));
    // Rounded-to-zero quotient at capped scale.
    let q = parse("1e-10000")
        .div(&parse("1"), 1000, RoundingMode::HalfEven)
        .unwrap();
    assert!(q.is_zero());
    // sqrt(1e10000) = 1e5000.
    let r = parse("1e10000").sqrt(0, RoundingMode::HalfEven).unwrap();
    assert_eq!(r.to_plain_string(), format!("1{}", "0".repeat(5_000)));
    // ln(1e-10000) at scale 10.
    let l = parse("1e-10000").ln(10).unwrap();
    close(
        l.to_f64_approx().unwrap(),
        -23_025.8509299405,
        1e-6,
        "ln tiny huge exponent",
    );
    // Whitespace padding bypassed the parse length cap.
    let padded = format!("{}1", " ".repeat(100_000));
    assert!(BigDecimal::parse(&padded).is_none());
}

// ---------------------------------------------------------------------
// leap16 LP scale, Rational exactness, persist, strings
// ---------------------------------------------------------------------

#[test]
fn proof6_general_lp_absolute_epsilon_scale() {
    use crate::leap16::{solve_general_lp, GeneralLp, GeneralLpStatus, LpConstraint, LpSense};
    let lp = |objective: Vec<f64>, maximize: bool, constraints: Vec<LpConstraint>| GeneralLp {
        objective,
        maximize,
        constraints,
        free_vars: vec![],
    };
    let con = |coeffs: Vec<f64>, sense: LpSense, rhs: f64| LpConstraint { coeffs, sense, rhs };
    // Tiny objective coefficient never entered: Optimal at
    // x = 0 instead of x = 1.
    let sol = solve_general_lp(&lp(
        vec![1e-12],
        true,
        vec![con(vec![1.0], LpSense::Le, 1.0)],
    ))
    .unwrap();
    assert_eq!(sol.status, GeneralLpStatus::Optimal);
    close(sol.x[0], 1.0, 1e-9, "lp tiny objective");
    // Tiny constraint coefficient read as Unbounded.
    let sol = solve_general_lp(&lp(
        vec![1.0],
        true,
        vec![con(vec![1e-12], LpSense::Le, 1.0)],
    ))
    .unwrap();
    assert_eq!(sol.status, GeneralLpStatus::Optimal);
    rel_close(sol.x[0], 1e12, 1e-9, "lp tiny constraint");
    // Tiny equality: phase I dropped the row and returned
    // an infeasible optimum / false unbounded.
    let sol = solve_general_lp(&lp(
        vec![-1.0],
        true,
        vec![con(vec![1e-13], LpSense::Eq, 1e-13)],
    ))
    .unwrap();
    assert_eq!(sol.status, GeneralLpStatus::Optimal);
    close(sol.x[0], 1.0, 1e-9, "lp tiny equality");
    // Infeasible at tiny scale certified feasible.
    let sol = solve_general_lp(&lp(
        vec![1.0],
        true,
        vec![
            con(vec![1.0], LpSense::Ge, 2e-8),
            con(vec![1.0], LpSense::Le, 1e-8),
        ],
    ))
    .unwrap();
    assert_eq!(sol.status, GeneralLpStatus::Infeasible);
}

#[test]
fn proof6_rational_add_sub_mediant_cmp_exact() {
    use crate::numeric::Rational;
    // Inner numerator sum overflowed before the denominator
    // factor could cancel: MAX/2 + 1/2 = 2^126.
    let sum = Rational::new(i128::MAX, 2)
        .unwrap()
        .add(Rational::new(1, 2).unwrap())
        .unwrap();
    assert_eq!(sum, Rational::from_int(1i128 << 126));
    // sub via neg() refused (-1) - (MIN/1) = MAX.
    let diff = Rational::from_int(-1)
        .sub(Rational::from_int(i128::MIN))
        .unwrap();
    assert_eq!(diff, Rational::from_int(i128::MAX));
    // mediant(MAX, MAX) = MAX.
    let med = Rational::from_int(i128::MAX)
        .mediant(Rational::from_int(i128::MAX))
        .unwrap();
    assert_eq!(med, Rational::from_int(i128::MAX));
    // cmp fell back to f64 and called distinct neighbours
    // equal, breaking sort/set invariants.
    let a = Rational::new(i128::MAX, i128::MAX - 1).unwrap();
    let b = Rational::new(i128::MAX - 1, i128::MAX - 2).unwrap();
    assert!(a < b, "rational cmp neighbours: {a:?} vs {b:?}");
    assert_ne!(a.cmp(&b), std::cmp::Ordering::Equal);
}

#[test]
fn proof6_persist_serialize_skips_overlong_history() {
    use crate::calc::{Calculator, HistoryEntry};
    use crate::persist::{deserialize_into, serialize};
    // Serialize sanitized (truncating at 500 chars) before
    // the length filter, so a 600-char expression was
    // written truncated, paired with its original result,
    // instead of being skipped as documented.
    let mut calc = Calculator::new();
    calc.history.push(HistoryEntry {
        expression: "1+".repeat(300),
        result: 3.0,
    });
    calc.history.push(HistoryEntry {
        expression: "2+2".to_string(),
        result: 4.0,
    });
    let text = serialize(&calc);
    let mut restored = Calculator::new();
    deserialize_into(&mut restored, &text).unwrap();
    assert_eq!(restored.history.len(), 1, "store: {text}");
    assert_eq!(restored.history[0].expression, "2+2");
}

#[test]
fn proof6_strings_strict_tag_rejects_garbage() {
    use crate::strings::Lang;
    // Locale::parse degrades unparseable tags to English,
    // so the strict resolver silently accepted garbage as
    // an explicit English choice.
    for tag in ["123", "e", "C", "!!!", ".UTF-8", "klingon", ""] {
        assert_eq!(Lang::try_from_tag(tag), None, "tag {tag:?}");
    }
    assert_eq!(Lang::try_from_tag("en"), Some(Lang::En));
    assert_eq!(Lang::try_from_tag("es-MX"), Some(Lang::Es));
    assert_eq!(Lang::try_from_tag("de_DE.UTF-8"), Some(Lang::De));
    assert_eq!(Lang::try_from_tag("FR"), Some(Lang::Fr));
}

// ---------------------------------------------------------------------
// Work-product budgets: leap16 PF/GP/QMC, leap20 automata, leap12 AR
// ---------------------------------------------------------------------

#[test]
fn proof6_work_particle_gp_qmc_budgets() {
    use crate::leap16::{
        gp_grid_search, particle_filter_random_walk, qmc_integrate_replicated, GpKernel,
    };
    // 200k particles x 100k observations = 2e10 steps.
    let obs = vec![0.0; 100_000];
    assert!(particle_filter_random_walk(&obs, 200_000, 1, 0.0, 1.0, 1.0, 1.0, 0.0).is_none());
    // 4096 grid combos x n=512 Cholesky fits.
    let xs: Vec<Vec<f64>> = (0..512).map(|i| vec![i as f64 / 512.0]).collect();
    let ys = vec![0.0; 512];
    let grid: Vec<f64> = (0..16).map(|i| 0.1 + i as f64).collect();
    assert!(gp_grid_search(
        &xs,
        &ys,
        GpKernel::SquaredExponential,
        0.0,
        &grid,
        &grid,
        &grid
    )
    .is_none());
    // 256 replicates x 1M points x dim 16.
    assert!(
        qmc_integrate_replicated(|_| 1.0, &[0.0; 16], &[1.0; 16], 1_000_000, 256, 1, true,)
            .is_none()
    );
    // Ordinary sizes still work.
    assert!(particle_filter_random_walk(&[0.0, 0.1], 100, 1, 0.0, 1.0, 1.0, 1.0, 0.5).is_some());
}

#[test]
fn proof6_work_nfa_edges_and_dfa_products() {
    use crate::leap20::{dfa_count_accepted, nfa_accepts, regex_to_nfa, Dfa, Nfa};
    // Unbounded duplicate edges: 1M copies of one edge,
    // 100k text chars.
    let nfa = Nfa {
        alphabet: vec!['a'],
        transitions: vec![vec![vec![0usize; 1_000_000]]],
        epsilon: vec![vec![]],
        start: 0,
        accept: vec![true],
    };
    assert_eq!(nfa_accepts(&nfa, &"a".repeat(100_000)), None);
    // Regex alphabet explosion: 1024 distinct literals
    // built a 2048 x 1024 transition table before refusal.
    let pattern: String = (0..1024u32)
        .filter_map(|i| char::from_u32(0x4E00 + i))
        .collect();
    assert!(regex_to_nfa(&pattern).is_none());
    // DFA counting: length x states x alphabet product.
    let n = 2048;
    let dfa = Dfa {
        alphabet: (0..256u32).filter_map(char::from_u32).collect(),
        transitions: (0..n)
            .map(|s| {
                (0..256)
                    .map(|sym| if sym == 0 { Some(s) } else { None })
                    .collect()
            })
            .collect(),
        start: 0,
        accept: (0..n).map(|s| s == 0).collect(),
    };
    assert_eq!(dfa_count_accepted(&dfa, 100_000), None);
}

#[test]
fn proof6_work_ar_ols_product_budget() {
    use crate::leap12::ar_ols_fit;
    // 100k series x order 64 normal equations ~422M inner
    // iterations with a row allocation per observation.
    let series: Vec<f64> = (0..100_000).map(|i| ((i * 37) % 101) as f64).collect();
    assert!(ar_ols_fit(&series, 64, true).is_none());
    assert!(ar_ols_fit(&series[..1000], 4, true).is_some());
}

#[test]
fn proof6_bigint_divmod_identity_corpus() {
    use crate::leap12::BigInt;
    // Deterministic corpus over limb-boundary sizes: the
    // quotient/remainder identity and remainder bound must
    // hold exactly (guards the Algorithm D rewrite).
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for case in 0..200 {
        let a_bits = 1 + (next() % 600) as usize;
        let b_bits = 1 + (next() % 300) as usize;
        let mut a = BigInt::one().shl(a_bits).unwrap();
        let mut b = BigInt::one().shl(b_bits).unwrap();
        for _ in 0..8 {
            a = a.add(&BigInt::from_u64(next())).unwrap();
            b = b.add(&BigInt::from_u64(next() % 1_000_000)).unwrap();
        }
        if case % 3 == 0 {
            a = a.neg();
        }
        if case % 5 == 0 {
            b = b.neg();
        }
        let (q, r) = a.divmod(&b).unwrap();
        assert_eq!(
            q.mul(&b).unwrap().add(&r).unwrap(),
            a,
            "divmod identity case {case}"
        );
        assert!(r.abs() < b.abs(), "remainder bound case {case}");
        let (qe, re) = a.divmod_euclid(&b).unwrap();
        assert_eq!(qe.mul(&b).unwrap().add(&re).unwrap(), a);
        assert!(re.signum() >= 0 && re < b.abs());
    }
}
