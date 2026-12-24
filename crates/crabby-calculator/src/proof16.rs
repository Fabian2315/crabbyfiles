//! Proof/depth round 16: hostile and false-ready inputs the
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
// leap7/leap8: quaternion power, dual tanh, Black-Scholes, binomial, MST
// ---------------------------------------------------------------------

#[test]
fn proof16_quaternion_powf_small_angle() {
    use crate::leap7::Quaternion;
    // to_axis_angle snapped s < 1e-15 to angle 0; powf(1e15)
    // amplifies the 1.8e-15 rad angle to 1.8 rad.
    let q = Quaternion {
        w: 1.0,
        x: 9e-16,
        y: 0.0,
        z: 0.0,
    };
    let p = q.powf(1e15).unwrap();
    close(p.w, 0.9f64.cos(), 1e-9, "quat pow w");
    close(p.x, 0.9f64.sin(), 1e-9, "quat pow x");
}

#[test]
fn proof16_dual_tanh_tail_derivative() {
    use crate::leap7::Dual;
    // tanh(20) rounds to 1, so 1 - t*t read derivative 0;
    // sech^2(20) ~ 1.699e-17 is representable.
    let r = Dual { v: 20.0, d: 1.0 }.tanh().unwrap();
    rel_close(r.d, 1.699_341_7e-17, 1e-6, "dual tanh deriv");
    let r = Dual { v: -20.0, d: 1.0 }.tanh().unwrap();
    rel_close(r.d, 1.699_341_7e-17, 1e-6, "dual tanh deriv neg");
}

#[test]
fn proof16_black_scholes_put_tail() {
    use crate::leap8::{black_scholes, OptionKind};
    // d1 = 10, d2 = 9: 1 - N(d) rounded to 0, pricing the
    // put at exactly 0 with delta 0.
    let spot = 9.5f64.exp();
    let q = black_scholes(OptionKind::Put, spot, 1.0, 0.0, 1.0, 1.0).unwrap();
    rel_close(q.price, 1.105_968_6e-20, 1e-6, "bs put tail price");
    rel_close(q.delta, -7.619_853e-24, 1e-6, "bs put tail delta");
}

#[test]
fn proof16_black_scholes_discount_underflow() {
    use crate::leap8::{black_scholes, OptionKind};
    // disc = exp(-1000) underflowed to 0 before strike*disc;
    // the discounted strike 1e308 * e^-1000 ~ 5.076e-127 is
    // an ordinary f64.
    let q = black_scholes(OptionKind::Put, 1e-200, 1e308, 1.0, 0.0, 1000.0).unwrap();
    rel_close(q.price, 5.075_958_9e-127, 1e-9, "bs disc price");
    close(q.delta, -1.0, 0.0, "bs disc delta");
    rel_close(q.theta, 5.075_958_9e-127, 1e-9, "bs disc theta");
    rel_close(q.rho, -5.075_958_9e-124, 1e-9, "bs disc rho");
}

#[test]
fn proof16_binomial_tiny_vol() {
    use crate::leap8::{binomial_option, OptionKind};
    // up = exp(1e-17) rounded to 1: p_up was 0/0 and the
    // up payoff 0. CRR value ~ 5e-16.
    let p = binomial_option(OptionKind::Call, 100.0, 100.0, 0.0, 1e-17, 1.0, 1, false).unwrap();
    rel_close(p, 5.0e-16, 1e-6, "binomial tiny vol");
}

#[test]
fn proof16_mst_mirror_sign_total() {
    use crate::leap8::{kruskal_mst, prim_mst_weight, Edge};
    // Ascending accumulation -1e308 + -1e308 overflowed
    // although the MST total is -1e308 (mirror of the
    // already-fixed positive case).
    let edges = [
        Edge {
            from: 0,
            to: 1,
            weight: -1e308,
        },
        Edge {
            from: 1,
            to: 2,
            weight: -1e308,
        },
        Edge {
            from: 2,
            to: 3,
            weight: 1e308,
        },
    ];
    let (total, chosen) = kruskal_mst(4, &edges).unwrap();
    assert_eq!(total, -1e308);
    assert_eq!(chosen.len(), 3);
    assert_eq!(prim_mst_weight(4, &edges).unwrap(), -1e308);
}

// ---------------------------------------------------------------------
// leap9-leap11: Kalman, M/D/1, log-rank, zero-sum, Bode
// ---------------------------------------------------------------------

#[test]
fn proof16_kalman_gain_overflow() {
    use crate::leap9::Kalman1d;
    // predicted_var = 2e308 overflowed to inf; gain is 2/3,
    // estimate 2, posterior variance 2e308/3.
    let mut k = Kalman1d::new(0.0, 1e308, 1e308, 1e308).unwrap();
    let gain = k.update(3.0).unwrap();
    rel_close(gain, 2.0 / 3.0, 1e-15, "kalman gain");
    rel_close(k.estimate, 2.0, 1e-15, "kalman estimate");
    rel_close(k.variance, 2.0 / 3.0 * 1e308, 1e-12, "kalman variance");
}

#[test]
fn proof16_md1_huge_service_rate() {
    use crate::leap10::md1_queue;
    // E[S]^2 underflowed to 0 at mu = 1e200 and mg1 refused
    // the impossible-looking second moment. rho = 0.1.
    let m = md1_queue(1e199, 1e200).unwrap();
    rel_close(m.utilization, 0.1, 1e-12, "md1 rho");
    rel_close(m.mean_in_queue, 0.01 / 1.8, 1e-9, "md1 queue");
    rel_close(m.mean_wait, 0.01 / 1.8 / 1e199, 1e-9, "md1 wait");
    rel_close(
        m.mean_sojourn,
        0.01 / 1.8 / 1e199 + 1e-200,
        1e-9,
        "md1 sojourn",
    );
}

#[test]
fn proof16_log_rank_p_tail() {
    use crate::leap11::log_rank_test;
    // z ~ 9.95: 1 - N(z) rounded to 0, p read exactly 0.
    let times_a = vec![1.0; 50];
    let events_a = vec![true; 50];
    let times_b = vec![2.0; 50];
    let events_b = vec![false; 50];
    let r = log_rank_test(&times_a, &events_a, &times_b, &events_b).unwrap();
    rel_close(r.p_value, 2.525_017_7e-23, 1e-6, "log-rank p");
}

#[test]
fn proof16_zero_sum_value_overflow() {
    use crate::leap11::zero_sum_2x2;
    // a*d overflowed although the value is 5e199.
    let pay = vec![vec![1e200, 0.0], vec![0.0, 1e200]];
    let r = zero_sum_2x2(&pay).unwrap();
    close(r.row_mix, 0.5, 1e-15, "zero-sum row mix");
    close(r.col_mix, 0.5, 1e-15, "zero-sum col mix");
    rel_close(r.value, 5e199, 1e-12, "zero-sum value");
}

#[test]
fn proof16_bode_magnitude_overflow() {
    use crate::leap11::{bode_point, TransferFunction};
    // sqrt(re^2 + im^2) overflowed at re = 1e200; the dB
    // answer is 4000.
    let tf = TransferFunction {
        num: vec![1e200],
        den: vec![1.0],
    };
    let (db, phase) = bode_point(&tf, 1.0).unwrap();
    rel_close(db, 4000.0, 1e-12, "bode db");
    close(phase, 0.0, 1e-12, "bode phase");
}

// ---------------------------------------------------------------------
// leap12-leap16: Holt-Winters, tape, affine, DCT, Gibbs, ADMM,
// particle filter, QMC
// ---------------------------------------------------------------------

#[test]
fn proof16_holt_winters_trend_overflow() {
    use crate::leap12::holt_winters_additive;
    // (8e307 - (-8e307)) / 2 overflowed before the
    // division; the trend is 8e307.
    let r = holt_winters_additive(&[-8e307, -8e307, 8e307, 8e307], 2, 0.5, 0.5, 0.5, 1).unwrap();
    assert!(r.forecast.iter().all(|v| v.is_finite()));
    assert!(r.fitted.iter().all(|v| v.is_finite()));
}

#[test]
fn proof16_tape_tail_derivatives() {
    use crate::leap14::Tape;
    // tanh/sigmoid derivatives collapsed to 0 in the tail;
    // softplus' |x| > 30 shortcut dropped representable
    // digits.
    let mut tape = Tape::new();
    let x = tape.var(20.0).unwrap();
    let y = tape.tanh(x).unwrap();
    rel_close(
        tape.gradient(y, &[x]).unwrap()[0],
        1.699_341_7e-17,
        1e-6,
        "tape tanh deriv",
    );
    let mut tape = Tape::new();
    let x = tape.var(40.0).unwrap();
    let y = tape.sigmoid(x).unwrap();
    rel_close(
        tape.gradient(y, &[x]).unwrap()[0],
        4.248_354_3e-18,
        1e-6,
        "tape sigmoid deriv",
    );
    let mut tape = Tape::new();
    let x = tape.var(31.0).unwrap();
    let y = tape.softplus(x).unwrap();
    close(
        tape.value(y).unwrap() - 31.0,
        3.440_954_6e-14,
        // f64 spacing at 31 is 3.6e-15.
        2e-15,
        "tape softplus tail",
    );
}

#[test]
fn proof16_affine_sin_cos_huge_interval() {
    use crate::leap15::AffineForm;
    // hi - lo overflowed to inf and sin/cos refused instead
    // of returning the full-range [-1, 1] enclosure.
    let x = AffineForm::variable(0, -1e308, 1e308).unwrap();
    let (lo, hi) = x.sin(1).unwrap().interval();
    close(lo, -1.0, 1e-12, "affine sin lo");
    close(hi, 1.0, 1e-12, "affine sin hi");
    let (lo, hi) = x.cos(1).unwrap().interval();
    close(lo, -1.0, 1e-12, "affine cos lo");
    close(hi, 1.0, 1e-12, "affine cos hi");
}

#[test]
fn proof16_dct_absorbed_term() {
    use crate::leap15::dct_ii;
    // Scaled terms [1e-308, 1, -1] summed left-to-right
    // absorbed the small term; coefficient 0 is 1/sqrt(3).
    let out = dct_ii(&[1.0, 1e308, -1e308]).unwrap();
    rel_close(out[0], 1.0 / 3.0f64.sqrt(), 1e-12, "dct absorbed");
}

#[test]
fn proof16_gibbs_sd_ratio_overflow() {
    use crate::leap15::gibbs_bivariate_normal;
    // rho * sd0 / sd1 overflowed to inf, then inf * 0 = NaN
    // for a conditional mean of exactly 0.
    let r = gibbs_bivariate_normal([0.0, 0.0], [1e200, 1e-200], 0.5, [0.0, 0.0], 1, 0, 42).unwrap();
    assert_eq!(r.samples.len(), 1);
    assert!(r.samples[0].iter().all(|v| v.is_finite()));
}

#[test]
fn proof16_lasso_admm_huge_design() {
    use crate::leap15::lasso_admm;
    // Gram entry (1e200)^2 overflowed; optimum x = [1].
    let (sol, primal, dual) = lasso_admm(&[vec![1e200]], &[1e200], 0.0, 1.0, 100).unwrap();
    rel_close(sol.x[0], 1.0, 1e-9, "admm x");
    close(sol.objective, 0.0, 1e-12, "admm objective");
    assert!(primal.is_finite() && dual.is_finite());
}

#[test]
fn proof16_particle_filter_log_likelihood_overflow() {
    use crate::leap16::particle_filter_random_walk;
    // (1e308 - (-1e308)) / 1e308 overflowed to inf; z = 2,
    // all weights equal, ESS = particles.
    let out = particle_filter_random_walk(&[1e308], 10, 7, -1e308, 1.0, 0.0, 1e308, 0.0).unwrap();
    assert_eq!(out.len(), 1);
    rel_close(out[0].ess, 10.0, 1e-12, "pf ess");
    assert_eq!(out[0].mean, -1e308);
    close(out[0].variance, 0.0, 0.0, "pf variance");
}

#[test]
fn proof16_qmc_box_volume_overflow() {
    use crate::leap16::{qmc_integrate_box, QmcMethod};
    // Width product 1e308 * 1e308 overflowed although the
    // volume (and integral of 1) is exactly 1.
    let v = qmc_integrate_box(
        |_| 1.0,
        &[0.0, 0.0, 0.0, 0.0],
        &[1e308, 1e308, 1e-308, 1e-308],
        16,
        QmcMethod::Halton,
    )
    .unwrap();
    rel_close(v, 1.0, 1e-12, "qmc volume");
}

// ---------------------------------------------------------------------
// leap18-leap23: Frank, GEV/GPD, OU, eta, section, tree score, MILP
// ---------------------------------------------------------------------

#[test]
fn proof16_frank_large_theta() {
    use crate::leap18::Copula;
    // expm1(500)^2 / expm1(1000) was inf/inf at theta =
    // -1000 (and the mirror at +1000); all three values are
    // ordinary.
    let c = Copula::Frank { theta: -1000.0 };
    rel_close(
        c.cdf(0.5, 0.5).unwrap(),
        2.0f64.ln() / 1000.0,
        1e-9,
        "frank cdf neg",
    );
    rel_close(c.pdf(0.5, 0.5).unwrap(), 250.0, 1e-9, "frank pdf neg");
    close(
        c.conditional_cdf(0.5, 0.5).unwrap(),
        0.5,
        1e-12,
        "frank cond neg",
    );
    let c = Copula::Frank { theta: 1000.0 };
    // Comonotonic limit min(u, v) = 0.5 from below.
    rel_close(
        c.cdf(0.5, 0.5).unwrap(),
        0.5 - 2.0f64.ln() / 1000.0,
        1e-12,
        "frank cdf pos",
    );
    rel_close(c.pdf(0.5, 0.5).unwrap(), 250.0, 1e-9, "frank pdf pos");
    close(
        c.conditional_cdf(0.5, 0.5).unwrap(),
        0.5,
        1e-12,
        "frank cond pos",
    );
}

#[test]
fn proof16_gev_cdf_extreme_shape() {
    use crate::leap18::GevParams;
    // xi*z overflowed, log_t refused, and the CDF read the
    // refusal as outside-support (0 instead of e^-1).
    let g = GevParams {
        mu: 0.0,
        sigma: 1.0,
        xi: 1e200,
    };
    rel_close(
        g.cdf(1e200).unwrap(),
        (-1.0f64).exp(),
        1e-9,
        "gev cdf huge xi",
    );
    // x - mu overflowed the other way: CDF read 1 for a
    // point astronomically below the location.
    let g = GevParams {
        mu: 1e308,
        sigma: 5e-324,
        xi: 0.0,
    };
    close(g.cdf(-1e308).unwrap(), 0.0, 0.0, "gev cdf far below");
}

#[test]
fn proof16_gpd_cdf_overflow() {
    use crate::leap18::GpdParams;
    // xi*y overflowed before dividing by sigma; CDF is
    // ~4.605e-198, not 1.
    let g = GpdParams {
        sigma: 1e200,
        xi: 1e200,
    };
    rel_close(g.cdf(1e200).unwrap(), 4.605_170_2e-198, 1e-6, "gpd cdf");
}

#[test]
fn proof16_ou_mean_tiny_dt() {
    use crate::leap18::ou_transition_moments;
    // 1 - exp(-1e-17) rounded to 0, erasing a mean of ~1.
    let (mean, var) = ou_transition_moments(1.0, 1e17, 0.0, 0.0, 1e-17).unwrap();
    rel_close(mean, 1.0, 1e-9, "ou mean");
    close(var, 0.0, 0.0, "ou var");
}

#[test]
fn proof16_dirichlet_eta_near_one() {
    use crate::leap19::dirichlet_eta;
    // 1 - 2^(1-s) cancelled at s = 1 + 1e-12 (~2e-5
    // relative error); eta ~ ln 2.
    let v = dirichlet_eta(1.0 + 1e-12).unwrap();
    rel_close(v, 2.0f64.ln(), 1e-9, "eta near 1");
}

#[test]
fn proof16_section_circle_tiny_radius_of_gyration() {
    use crate::leap23::section_circle;
    // d^4 underflowed, so radius of gyration read 0 instead
    // of d/4.
    let s = section_circle(1e-160).unwrap();
    rel_close(s.radius_gyration_x, 2.5e-161, 1e-12, "circle r_gyr x");
    rel_close(s.radius_gyration_y, 2.5e-161, 1e-12, "circle r_gyr y");
}

#[test]
fn proof16_tree_score_scale_invariance() {
    use crate::leap22::{DecisionTreeRegressor, TreeParams};
    // ss_tot/ss_res overflowed (and underflowed at the
    // mirror scale) although R^2 = 0.
    let tree = DecisionTreeRegressor::fit(
        &[vec![0.0], vec![1.0]],
        &[0.0, 1.0],
        TreeParams::default(),
        1,
    )
    .unwrap();
    let s = tree
        .score(&[vec![0.0], vec![0.0]], &[1e200, -1e200])
        .unwrap();
    close(s, 0.0, 1e-12, "tree r2 huge");
    let s = tree
        .score(&[vec![0.0], vec![0.0]], &[1e-200, -1e-200])
        .unwrap();
    close(s, 0.0, 1e-12, "tree r2 tiny");
}

#[test]
fn proof16_milp_dot_overflow_cancellation() {
    use crate::leap16::{LpConstraint, LpSense};
    use crate::leap21::{milp_is_feasible, milp_objective_value, MilpProblem};
    // Products 1e400 and -1e400 summed to NaN; objective is
    // 0 and the equality constraint holds.
    let p = MilpProblem {
        objective: vec![1e200, 1e200],
        maximize: false,
        constraints: vec![LpConstraint {
            coeffs: vec![1e200, 1e200],
            sense: LpSense::Eq,
            rhs: 0.0,
        }],
        lower: vec![-1e200, -1e200],
        upper: vec![1e200, 1e200],
        integer: vec![false, false],
    };
    close(
        milp_objective_value(&p, &[1e200, -1e200]).unwrap(),
        0.0,
        0.0,
        "milp objective",
    );
    assert_eq!(milp_is_feasible(&p, &[1e200, -1e200], 0.0), Some(true));
}

// ---------------------------------------------------------------------
// core: ln_beta, p-values, compound growth, finance, geometry,
// bond, distributions, forged Date, interpolation, poly roots
// ---------------------------------------------------------------------

#[test]
fn proof16_beta_function_large_shape() {
    use crate::applied::{beta_function, beta_pdf};
    // lgamma(1e18 + 1) == lgamma(1e18) in f64, so B read 1
    // instead of 1e-18.
    rel_close(beta_function(1e18, 1.0).unwrap(), 1e-18, 1e-9, "beta fn");
    let x = 1.0 - 2.0f64.powi(-53);
    rel_close(
        beta_pdf(x, 1e18, 1.0).unwrap(),
        1e18 * x.powf(1e18 - 1.0),
        1e-6,
        "beta pdf",
    );
}

#[test]
fn proof16_p_values_strong_effects() {
    use crate::analysis::chi_square_goodness_of_fit;
    use crate::applied::mann_whitney_u;
    // 1 - CDF rounded to 0 for both strong effects.
    let a: Vec<f64> = (101..=200).map(|v| v as f64).collect();
    let b: Vec<f64> = (1..=100).map(|v| v as f64).collect();
    let r = mann_whitney_u(&a, &b).unwrap();
    rel_close(r.p_two_sided, 2.523_939_4e-34, 1e-6, "mw p");
    let (_, _, p) = chi_square_goodness_of_fit(&[1000.0, 0.0], &[500.0, 500.0]).unwrap();
    rel_close(p, 1.795_832_8e-219, 1e-6, "chi2 p");
}

#[test]
fn proof16_compound_growth_nan_balance() {
    use crate::analysis::compound_growth;
    // coeff * inf in the fallback returned the original
    // NaN balance; the true balance is 2^972 - 1.
    let v = compound_growth(-0.999_999_999_999_999_9, 1.0, 1200.0, 1025);
    rel_close(v, 2.0f64.powi(972), 1e-12, "compound growth");
}

#[test]
fn proof16_tiny_rate_annuity_and_cagr() {
    use crate::applied::{cagr, savings_goal_monthly};
    // (1 + 1e-16)^12 - 1 rounded to 0: deposit refused.
    let d = savings_goal_monthly(1200.0, 0.0, 1.2e-15, 12).unwrap();
    rel_close(d, 100.0, 1e-9, "savings deposit");
    // (1 + 1e-12)^(1e-12) - 1 rounded to 0.
    // Expectation from the represented end (1 + 1e-12 is
    // ~4500 ulps above 1, shifting the rate by ~9e-5
    // relative).
    rel_close(
        cagr(1.0, 1.0 + 1e-12, 1e12).unwrap(),
        (1.0 + 1e-12f64).ln() / 1e12,
        1e-6,
        "cagr tiny",
    );
}

#[test]
fn proof16_triangle_needle_angles() {
    use crate::applied::{triangle_angles_sss, triangle_solve_sas};
    // cos(1e-8) rounded to 1: SAS third side read 0 and
    // the call refused; SSS small angle read 0.
    let (c, ang_a, ang_b) = triangle_solve_sas(1.0, 1.0, 1e-8).unwrap();
    rel_close(c, 1e-8, 1e-9, "sas third side");
    rel_close(
        ang_a,
        std::f64::consts::FRAC_PI_2 - 5e-9,
        1e-12,
        "sas angle a",
    );
    rel_close(
        ang_b,
        std::f64::consts::FRAC_PI_2 - 5e-9,
        1e-12,
        "sas angle b",
    );
    let (_, _, ang_c) = triangle_angles_sss(1.0, 1.0, 1e-8).unwrap();
    rel_close(ang_c, 1e-8, 1e-6, "sss needle angle");
}

#[test]
fn proof16_geometry_extreme_ordering() {
    use crate::applied::{circle_sector, circle_segment_area, vec3_normalize};
    // Norm overflowed to inf although the unit vector is
    // ordinary; sector/segment multiplied radius^2 first
    // (sector area 0.5 * 1e616 * 1e-308 = 5e307).
    let n = vec3_normalize((1.7e308, 1e308, 0.0)).unwrap();
    rel_close(n.0, 0.861_934_215_2, 1e-9, "normalize x");
    rel_close(n.1, 0.507_020_126_6, 1e-9, "normalize y");
    let (area, arc) = circle_sector(1e308, 1e-308).unwrap();
    rel_close(area, 5e307, 1e-12, "sector area");
    rel_close(arc, 1.0, 1e-12, "sector arc");
    rel_close(
        circle_segment_area(1e308, 1e-200).unwrap(),
        8.333_333_3e14,
        1e-6,
        "segment area",
    );
}

#[test]
fn proof16_bond_extremes() {
    use crate::applied::{bond_analytics, bond_yield};
    // coupon = 100 * 1e308 overflowed although price ~ 100.
    let b = bond_analytics(1e308, 1e308, 1, 1).unwrap();
    rel_close(b.price, 100.0, 1e-9, "bond price");
    rel_close(b.macaulay_duration, 1.0, 1e-12, "bond duration");
    rel_close(b.modified_duration, 1e-308, 1e-9, "bond modified");
    // Yield bracket caps refused representable yields on
    // both sides.
    rel_close(
        bond_yield(1e-12, 0.0, 1, 1).unwrap(),
        1e14,
        1e-9,
        "bond yield huge",
    );
    close(
        bond_yield(20000.0, 0.0, 1, 1).unwrap(),
        -0.995,
        1e-12,
        "bond yield near -1",
    );
}

#[test]
fn proof16_distribution_pdf_huge_shape() {
    use crate::applied::{gamma_pdf, student_t_pdf};
    // lgamma(1e308) overflowed before the cancelling terms
    // combined. Input corrected in proof17: the represented
    // 1e308 * 1e-308 is 1 - 8e-17, not 1, so x = 1 is
    // ~1e138 sd from the represented mean and the exact
    // density there is 0; powers of two give an exact mean.
    rel_close(
        gamma_pdf(1.0, 2.0f64.powi(1000), 2.0f64.powi(-1000)).unwrap(),
        1.305_893_913_758_718_8e150,
        1e-6,
        "gamma pdf huge shape",
    );
    rel_close(
        student_t_pdf(0.0, 1e308).unwrap(),
        0.398_942_280_4,
        1e-9,
        "t pdf huge df",
    );
}

#[test]
fn proof16_forged_date_business_days() {
    use crate::analysis::Date;
    use crate::applied::{add_business_days_with_holidays, roll_business_day, RollConvention};
    // Forged literal was returned as-is (n = 0) and rolled
    // into a fabricated real date.
    let forged = Date {
        year: 2024,
        month: 13,
        day: 40,
    };
    assert_eq!(add_business_days_with_holidays(forged, 0, &[]), None);
    assert_eq!(
        roll_business_day(forged, RollConvention::Following, &[]),
        None
    );
    let ok = Date::new(2024, 1, 2).unwrap();
    assert_eq!(add_business_days_with_holidays(ok, 0, &[forged]), None);
}

#[test]
fn proof16_interpolation_extreme_nodes() {
    use crate::numeric::{interpolate_barycentric, interpolate_newton};
    // xs[1] - xs[0] overflowed to inf: midpoint read 0.
    rel_close(
        interpolate_newton(&[-1e308, 1e308], &[0.0, 1.0], 0.0).unwrap(),
        0.5,
        1e-12,
        "newton midpoint",
    );
    // Weight products 999! overflowed at the node cap.
    let xs: Vec<f64> = (0..=999).map(|v| v as f64).collect();
    rel_close(
        interpolate_barycentric(&xs, &xs, 500.5).unwrap(),
        500.5,
        1e-9,
        "barycentric cap",
    );
}

#[test]
fn proof16_poly_real_roots_cauchy_overflow() {
    use crate::numeric::poly_real_roots;
    // Cauchy bound overflowed to inf and the empty root set
    // was reported as fact; roots are +-1e80.
    let roots = poly_real_roots(&[-1.0, 0.0, 0.0, 0.0, 1e-320]).unwrap();
    assert_eq!(roots.len(), 2, "roots: {roots:?}");
    // 1e-320 is subnormal (~11 bits), so the represented
    // root differs from 1e80 by ~3e-6 relative.
    rel_close(roots[0], -1e80, 1e-5, "poly root neg");
    rel_close(roots[1], 1e80, 1e-5, "poly root pos");
}

// ---------------------------------------------------------------------
// Cross-review fixes (Glint, PR #954): gamma_pdf / Kalman / CAGR
// extreme-scale regressions introduced by the proof16 forms.
// ---------------------------------------------------------------------

#[test]
fn proof16_gamma_pdf_large_shape_at_mean() {
    use crate::applied::gamma_pdf;
    // ln z formed as a difference of logs (~116 each) left a
    // spurious z-1 ~1e-14; shape * bracket then read ~-1e22
    // and the density at the mean returned 0. True density
    // ~1/(sqrt(2 pi shape) scale) = 1.33e-26.
    rel_close(
        gamma_pdf(3e50, 1e50, 3.0).unwrap(),
        1.329_807_6e-26,
        1e-6,
        "gamma pdf large shape at mean",
    );
    // Guard: one sd-ish off the mean at shape 1e12
    // (z-1 = 1e-6, shape*d^2/2 = 0.5).
    rel_close(
        gamma_pdf(1e12 * (1.0 + 1e-6), 1e12, 1.0).unwrap(),
        2.419_707_4e-7,
        1e-6,
        "gamma pdf large shape off mean",
    );
}

#[test]
fn proof16_kalman_disparate_variances() {
    use crate::leap9::Kalman1d;
    // Max-normalization underflowed the smaller variance to
    // 0: posterior variance read 0 although it is ~1e-308.
    let mut k = Kalman1d::new(0.0, 1e308, 0.0, 1e-308).unwrap();
    let gain = k.update(1.0).unwrap();
    rel_close(gain, 1.0, 1e-15, "kalman disparate gain");
    rel_close(k.variance, 1e-308, 1e-12, "kalman disparate variance");
    // Swapped: prior variance tiny, measurement huge.
    let mut k = Kalman1d::new(0.0, 1e-308, 0.0, 1e308).unwrap();
    let gain = k.update(1.0).unwrap();
    close(gain, 0.0, 1e-300, "kalman disparate gain swapped");
    rel_close(
        k.variance,
        1e-308,
        1e-12,
        "kalman disparate variance swapped",
    );
}

#[test]
fn proof16_cagr_extreme_scale_near_unity() {
    use crate::applied::cagr;
    // ln(end)-ln(begin) at ln ~347: ulp 5.7e-14 swamped the
    // 2^-40 log-ratio (percent-level error). Near-unity
    // ratios need ln_1p((end-begin)/begin). Powers of two
    // keep the represented ratio exact.
    let begin = 2f64.powi(500);
    let end = begin + 2f64.powi(460);
    rel_close(
        cagr(begin, end, 1.0).unwrap(),
        2f64.powi(-40),
        1e-12,
        "cagr extreme near unity",
    );
    rel_close(
        cagr(end, begin, 1.0).unwrap(),
        -2f64.powi(-40),
        1e-9,
        "cagr extreme near unity down",
    );
}
