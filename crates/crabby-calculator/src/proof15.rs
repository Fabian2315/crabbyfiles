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
    // coefficient ~ 2 ln2 * 1e-13 carried ~1e-3 relative error.
    let c = Copula::Gumbel { theta: 1.0 + 1e-13 };
    // Expectations from the represented theta (1 + 1e-13
    // rounds to a grid 2.2e-16 wide, shifting eps by 8e-4
    // relative — the cancellation error was far larger).
    let eps = (1.0 + 1e-13) - 1.0;
    rel_close(c.kendall_tau().unwrap(), eps, 1e-6, "gumbel tau");
    let (_, upper) = c.tail_dependence().unwrap();
    rel_close(
        upper,
        2.0 * std::f64::consts::LN_2 * eps,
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
    rel_close(c.kendall_tau().unwrap(), 1e-8 / 9.0, 1e-6, "frank tau tiny");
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
    // Expectation from the represented tail 1 - p (the
    // grid below 1 is 5.6e-17 wide).
    let q = 1.0 - (1.0 - 1e-13);
    rel_close(
        student_t_inverse_cdf(1.0 - 1e-13, 1.0).unwrap(),
        1.0 / (std::f64::consts::PI * q),
        1e-6,
        "t inverse p near 1",
    );
}

#[test]
fn proof15_f_cdf_ratio_overflow() {
    use crate::analysis::f_cdf;
    // (d2/d1)/f overflowed to inf, so x read 0 and the CDF
    // 0, although x = d1 f/(d1 f + d2) = 2e-311 and
    // I_x(0.001, 0.5) ~ x^0.001/(0.001 B) ~ 0.488.
    let got = f_cdf(1e-308, 0.002, 1.0).unwrap();
    rel_close(got, 0.488, 2e-3, "f cdf");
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
    rel_close(
        got,
        (-800.0f64 - (1e-308f64).ln()).exp(),
        1e-9,
        "gumbel pdf",
    );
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
    let (z, wn) = damping_from_pole(-1.0, 1e200).unwrap();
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

// ---------------------------------------------------------------------
// Supplement: leap12-16 hunter tranche
// ---------------------------------------------------------------------

#[test]
fn proof15_lu_elimination_factor_underflow() {
    use crate::leap13::lu_factor;
    // Factor 1e-308/1e308 underflowed to 0, so row 1 was
    // never eliminated: solve read [1, 0], det -1, for
    // x + y = 1, x - y = 0 (x = y = 1/2, det -2).
    let lu = lu_factor(&[vec![1e308, 1e308], vec![1e-308, -1e-308]]).unwrap();
    let x = lu.solve(&[1e308, 0.0]).unwrap();
    rel_close(x[0], 0.5, 1e-12, "lu x0");
    rel_close(x[1], 0.5, 1e-12, "lu x1");
    rel_close(lu.determinant().unwrap(), -2.0, 1e-12, "lu det");
}

#[test]
fn proof15_lasso_lipschitz_underflow() {
    use crate::leap15::lasso_ista_fista;
    // L = (1e-200)^2 underflowed to 0 and was read as
    // "A = 0": x = [0] certified optimal for min |a x - y|^2
    // with a = y = 1e-200 (optimum x = 1).
    let sol = lasso_ista_fista(&[vec![1e-200]], &[1e-200], 0.0, 100, false).unwrap();
    rel_close(sol.x[0], 1.0, 1e-9, "lasso x");
}

#[test]
fn proof15_tape_gradient_cancellation() {
    use crate::leap14::Tape;
    // Adjoint accumulation 1 - 1e308 + 1e308 read 0 for
    // d/da (1e308 a - 1e308 a + a) = 1.
    let mut tape = Tape::new();
    let a = tape.var(1.0).unwrap();
    let b = tape.scale(a, 1e308).unwrap();
    let c = tape.scale(a, -1e308).unwrap();
    let d = tape.add(b, c).unwrap();
    let e = tape.add(d, a).unwrap();
    let g = tape.gradient(e, &[a]).unwrap();
    rel_close(g[0], 1.0, 1e-12, "tape gradient");
}

#[test]
fn proof15_weighted_mean_cancellation() {
    use crate::leap16::weighted_mean_variance;
    // Scaled sum 1e-154 + 1 - 1 read 0: mean of
    // [1, 1e154, -1e154] is 1/3.
    let (mean, _var) = weighted_mean_variance(&[1.0, 1e154, -1e154], &[1.0, 1.0, 1.0]).unwrap();
    rel_close(mean, 1.0 / 3.0, 1e-12, "weighted mean");
}

#[test]
fn proof15_yield_curve_par_rate_overflow() {
    use crate::leap14::YieldCurve;
    // Annuity 1e308 + 1e308 overflowed: par rate read -0
    // instead of (1 - 1e308)/(2e308) ~ -1/2.
    let curve = YieldCurve::from_discounts(&[(1.0, 1e308), (2.0, 1e308)]).unwrap();
    rel_close(curve.par_rate(2).unwrap(), -0.5, 1e-12, "par rate");
}

#[test]
fn proof15_hmm_posterior_subnormal_scale() {
    use crate::leap12::Hmm;
    // Forward scale 1e-320: posterior refused because the
    // internal backward pass formed 1/scale = inf, although
    // gamma for the single state is trivially [[1]].
    let hmm = Hmm::new(vec![1.0], vec![vec![1.0]], vec![vec![1e-320, 1.0]]).unwrap();
    let gamma = hmm.posterior(&[0]).unwrap();
    rel_close(gamma[0][0], 1.0, 1e-12, "hmm gamma");
}

#[test]
fn proof15_stiff_bdf2_constant_huge() {
    use crate::leap13::stiff_bdf2;
    // rhs (4/3) y - (1/3) y and guess 2y - y overflowed at
    // y = 1.7e308, refusing a constant trajectory.
    let sol = stiff_bdf2(&|_, _| Some(vec![0.0]), 0.0, &[1.7e308], 1.0, 2, 1e-9, 1e-9).unwrap();
    assert!(sol.ys.iter().all(|y| y[0] == 1.7e308), "ys {:?}", sol.ys);
}

#[test]
fn proof15_bspline_derivative_difference_overflow() {
    use crate::leap16::BSpline;
    // Control difference 1e308 - (-1e308) overflowed before
    // dividing by the 1e308 knot span: derivative (2, 0)
    // was refused.
    let spline = BSpline::new(
        1,
        vec![0.0, 0.0, 1e308, 1e308],
        vec![(-1e308, 0.0), (1e308, 0.0)],
    )
    .unwrap();
    let (dx, dy) = spline.eval_derivative(0.0).unwrap();
    rel_close(dx, 2.0, 1e-12, "bspline deriv x");
    close(dy, 0.0, 0.0, "bspline deriv y");
}

// ---------------------------------------------------------------------
// Supplement 2: leap19-22 / core hunter tranches
// ---------------------------------------------------------------------

#[test]
fn proof15_lerp_cancellation_overflow() {
    // 1*(1-1e308) + 2*1e308 = -1e308 + inf: Overflow for a
    // true value of 1e308 + 1, which rounds to 1e308.
    let v = crate::engine::evaluate("lerp(1,2,1e308)", crate::engine::AngleMode::Deg).unwrap();
    rel_close(v, 1e308, 1e-12, "lerp");
}

#[test]
fn proof15_fuel_convert_reciprocal_overflow() {
    use crate::convert::convert_named;
    // Routing mpg -> km/l through l/100km formed
    // 235.214.../1e-320 = inf, refusing a representable
    // subnormal ~4.25e-321 km/l.
    let v = convert_named("Fuel economy", 1e-320, "mpg", "km/l").unwrap();
    rel_close(v, 4.251_437e-321, 1e-6, "fuel mpg to km/l");
}

#[test]
fn proof15_convert_forged_category_casing() {
    use crate::convert::{convert, Category, Unit};
    // Special handling keyed on exact "Temperature": a
    // forged lowercase category fell through to the linear
    // route and converted -500 (below absolute zero).
    static UNITS: &[Unit] = &[
        Unit {
            name: "Celsius",
            symbol: "°C",
            to_base: 1.0,
        },
        Unit {
            name: "Fahrenheit",
            symbol: "°F",
            to_base: 1.0,
        },
    ];
    let cat = Category {
        name: "temperature",
        units: UNITS,
    };
    assert_eq!(convert(&cat, -500.0, 0, 1), None);
    // A legitimate conversion still works through the
    // affine route (0 °C = 32 °F), not the linear one.
    rel_close(
        convert(&cat, 0.0, 0, 1).unwrap(),
        32.0,
        1e-12,
        "forged temp",
    );
}

#[test]
fn proof15_poly_real_roots_discriminant_tolerance() {
    use crate::numeric::poly_real_roots;
    // (x-1)^2 + 1e-12: discriminant genuinely negative
    // (~4500x rounding dust), but the dust tolerance
    // fabricated a double root at 1.
    let roots = poly_real_roots(&[1.000_000_000_001, -2.0, 1.0]).unwrap();
    assert!(roots.is_empty(), "roots {roots:?}");
}

#[test]
fn proof15_legendre_series_cancellation_overflow() {
    use crate::leap20::legendre_series_eval;
    // Clenshaw intermediate 1.5*1.7e308 - 1.7e308 = inf
    // refused a series summing to 1.7e308 at x = 1.
    rel_close(
        legendre_series_eval(&[1.7e308, -1.7e308, 1.7e308], 1.0).unwrap(),
        1.7e308,
        1e-12,
        "legendre series",
    );
}

#[test]
fn proof15_nonsymmetric_eigenvalues_tiny_spectrum() {
    use crate::leap20::nonsymmetric_eigenvalues;
    // Absolute deflation floor 1e-13 zeroed a spectrum of
    // +/-1e-300.
    let mut vals: Vec<f64> = nonsymmetric_eigenvalues(&[vec![0.0, 1e-300], vec![1e-300, 0.0]])
        .unwrap()
        .iter()
        .map(|c| c.re)
        .collect();
    vals.sort_by(|a, b| a.partial_cmp(b).unwrap());
    rel_close(vals[0], -1e-300, 1e-9, "eigen tiny lo");
    rel_close(vals[1], 1e-300, 1e-9, "eigen tiny hi");
}

#[test]
fn proof15_dare_false_convergence_scale_floor() {
    use crate::leap22::dare_solve;
    // scale = max(1, max|p|) made tol absolute: converged
    // at iteration 1 with gain 2.2% off (0.526 vs 0.538).
    let sol = dare_solve(
        &[vec![0.9]],
        &[vec![1.0]],
        &[vec![1e-11]],
        &[vec![1e-11]],
        1e-9,
        10_000,
    )
    .unwrap();
    rel_close(sol.gain[0][0], 0.537_67, 1e-4, "dare gain");
    rel_close(sol.p[0][0], 1.483_90e-11, 1e-4, "dare p");
}

#[test]
fn proof15_cds_tiny_hazard_protection() {
    use crate::leap22::cds_par_spread;
    // exp(-1e-20) rounded to 1, so protection and spread
    // read exactly 0 instead of ~1e-20.
    rel_close(
        cds_par_spread(&[1.0], &[1.0], &[1e-20], 0.0).unwrap(),
        1e-20,
        1e-9,
        "cds spread",
    );
}

#[test]
fn proof15_cir_bond_long_horizon() {
    use crate::leap22::cir_bond_price;
    // exp(h*years) overflowed: B read inf/inf = NaN and
    // the price was refused instead of its finite limit
    // exp(-0.7320508 * 0.05) ~ 0.9640592.
    rel_close(
        cir_bond_price(0.05, 1.0, 0.0, 1.0, 1000.0).unwrap(),
        0.964_059_233_8,
        1e-9,
        "cir bond",
    );
}

// --------------------------------------------------------------------
// Review round (Glint on #938): MDP renormalisation cost + cheap
// extreme-scale leftovers. Each test fails on the pre-fix code.
// --------------------------------------------------------------------

#[test]
fn proof15_mdp_cap_shape_row_sum_not_quadratic() {
    use crate::leap17::{mdp_q_values, mdp_simulate, Mdp};
    // Admitted cap shape S=256, A=15 (~983k entries).
    // transition_prob recomputed the 256-entry row sum on
    // every call, so one mdp_q_values did ~252M row-sum ops
    // (~3.2s debug) and a 10k-step simulate ~4.2s, while the
    // work caps charged only the ~1M-entry cost. Hoisting
    // the row sum makes both linear in the charged work;
    // the bound is generous (expected well under 0.1s) and
    // follows the proof11 elapsed-bound pattern.
    let (states, actions) = (256usize, 15usize);
    let row = vec![1.0 / states as f64; states];
    let mdp = Mdp {
        num_states: states,
        num_actions: actions,
        transitions: vec![vec![row; actions]; states],
        rewards: (0..states)
            .map(|_| (0..actions).map(|a| a as f64).collect())
            .collect(),
        discount: 0.5,
    };
    let start = std::time::Instant::now();
    let q = mdp_q_values(&mdp, &vec![2.0; states]).unwrap();
    // Uniform rows: E[V] = 2 exactly, so Q(s, a) = a + 1.
    for s in 0..states {
        for a in 0..actions {
            close(q[s][a], a as f64 + 1.0, 1e-12, "cap-shape Q");
        }
    }
    let sim = mdp_simulate(&mdp, &vec![0; states], 0, 10_000, 42).unwrap();
    assert_eq!(sim.states.len(), 10_001);
    assert!(sim.states.iter().all(|&s| s < states));
    close(sim.discounted_return, 0.0, 0.0, "cap-shape return");
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "cap-shape MDP took {:?} (row sum not hoisted?)",
        start.elapsed()
    );
}

#[test]
fn proof15_beta_binomial_subnormal_alpha_mean() {
    use crate::leap9::beta_binomial_posterior;
    // b / a overflowed to inf at subnormal a, so the mean
    // read 0 although a / (a + b) is the minimum subnormal.
    let p = beta_binomial_posterior(5e-324, 1.0, 0, 0, 0.95).unwrap();
    assert_eq!(p.mean, f64::from_bits(1), "beta mean subnormal alpha");
}

#[test]
fn proof15_cauchy_pdf_huge_gamma() {
    use crate::applied::cauchy_pdf;
    // PI * gamma overflowed to inf before the ScaledFloat
    // route, zeroing the representable density
    // 1 / (pi * 1e308) ~ 3.183e-309.
    rel_close(
        cauchy_pdf(0.0, 0.0, 1e308).unwrap(),
        3.183_098_861_837_907e-309,
        1e-9,
        "cauchy pdf huge gamma",
    );
}

#[test]
fn proof15_fin_efficiency_sub_subnormal_ml() {
    use crate::leap23::heat_fin_efficiency;
    // m = 1e-212 and L = 1e-200 give mL = 1e-412, below the
    // smallest subnormal: ml.to_f64() underflowed to 0, the
    // code fell through to 1 / (mL), and refused instead of
    // returning the tanh(mL) / (mL) -> 1 limit.
    rel_close(
        heat_fin_efficiency(1e-200, 1e12, 1e-200, 1e12, 1e-200).unwrap(),
        1.0,
        1e-12,
        "fin sub-subnormal mL",
    );
}

#[test]
fn proof15_box_least_squares_rescaling() {
    use crate::leap15::box_least_squares;
    // Lipschitz constant under/overflowed at entry scale
    // 1e-200 / 1e200, taking the rescale branch; it had no
    // seeded test. Both problems are min 0.5 (s x - s)^2
    // over [-10, 10], optimum x = 1 with objective 0.
    for scale in [1e-200, 1e200] {
        let sol = box_least_squares(&[vec![scale]], &[scale], -10.0, 10.0, 100).unwrap();
        close(sol.x[0], 1.0, 1e-9, "box LS rescaled x");
        close(sol.objective, 0.0, 1e-12, "box LS rescaled objective");
    }
}
