//! Proof/depth round 13: hostile and false-ready inputs the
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
// leap10 queueing / birth-death
// ---------------------------------------------------------------------

#[test]
fn proof13_birth_death_underflow_then_recovery() {
    use crate::leap10::birth_death_stationary;
    // Weights 1, 1e-200, 1e-400, 1e-200, 1: the middle weight
    // underflowed to 0 and never recovered, so the last state
    // (true probability ~1/2) reported 0.
    let birth = [1e-200, 1e-200, 1e200, 1e200];
    let death = [1.0, 1.0, 1.0, 1.0];
    let p = birth_death_stationary(&birth, &death).unwrap();
    close(p[0], 0.5, 1e-12, "p0");
    close(p[4], 0.5, 1e-12, "p4");
    close(p.iter().sum(), 1.0, 1e-12, "sum");
}

#[test]
fn proof13_mmc_prob_empty_large_load() {
    use crate::leap10::mmc_queue;
    // a = 730, c = 731: the unnormalised a^k/k! terms peak
    // past e^730 and overflowed, reporting prob_empty = 0
    // although the true value (~1e-318, subnormal) is
    // representable.
    let m = mmc_queue(730.0, 1.0, 731).unwrap();
    assert!(m.prob_empty > 0.0, "prob_empty {}", m.prob_empty);
    let l = m.prob_empty.log10();
    assert!((-319.0..-317.0).contains(&l), "log10 prob_empty {l}");
}

#[test]
fn proof13_mm1_tiny_rho_mean_queue() {
    use crate::leap10::mm1_queue;
    // mean_in_queue = mean_system - rho cancelled to 0 for
    // rho = 1e-17; true value rho^2/(1-rho) ~ 1e-34.
    let m = mm1_queue(1e-17, 1.0).unwrap();
    rel_close(m.mean_in_queue, 1e-34, 1e-9, "mm1 mean queue");
    rel_close(m.mean_in_system, 1e-17, 1e-9, "mm1 mean system");
}

#[test]
fn proof13_mm1_cdf_tiny_argument() {
    use crate::leap10::{mm1_sojourn_cdf, mm1_wait_cdf};
    // 1 - exp(-1e-17) cancelled to 0.
    rel_close(
        mm1_sojourn_cdf(0.0 + 1e-300, 1.0, 1e-17).unwrap(),
        1e-17,
        1e-9,
        "sojourn cdf",
    );
    // P(W<=t) = 1 - rho*exp(-(mu-lambda)t); with rho near
    // 1 the increment over the atom 1-rho is rho*(mu-lambda)t
    // and was lost in the rounding of rho*exp(-tiny) near 1.
    let v = mm1_wait_cdf(999_999.0, 1_000_000.0, 1e-11).unwrap();
    let base = 1.0 - 999_999.0 / 1_000_000.0;
    rel_close(v - base, 0.999_999e-11, 1e-9, "wait cdf increment");
}

#[test]
fn proof13_mg1_second_moment_underflow_accepted() {
    use crate::leap10::{mg1_queue, priority_queue_waits, PriorityClass};
    // mean_service^2 underflowed to 0, so an impossible
    // E[S^2] = 0 (below E[S]^2 = 1e-400) was accepted and
    // reported zero queueing.
    assert_eq!(mg1_queue(1.0, 1e-200, 0.0), None);
    let classes = [PriorityClass {
        lambda: 1.0,
        mean_service: 1e-200,
        second_moment_service: 0.0,
    }];
    assert_eq!(priority_queue_waits(&classes), None);
}

#[test]
fn proof13_mg1_lambda_squared_overflow() {
    use crate::leap10::mg1_queue;
    // lambda^2 overflowed before the tiny second moment
    // could shrink it: mean_queue = 1e400*1e-308/(2*0.9).
    let m = mg1_queue(1e200, 1e-201, 1e-308).unwrap();
    rel_close(m.mean_in_queue, 1e92 / 1.8, 1e-12, "mg1 mean queue");
}

// ---------------------------------------------------------------------
// analysis: tiny-p log(1-p), weighted mean cancellation
// ---------------------------------------------------------------------

#[test]
fn proof13_binomial_tiny_p() {
    use crate::analysis::{binomial_cdf, binomial_pmf};
    // (1-p).ln() = 0 for p = 1e-17, so P(X=0) reported 1
    // instead of exp(-n p) = exp(-1e-12).
    let pmf = binomial_pmf(100_000, 0, 1e-17).unwrap();
    rel_close(1.0 - pmf, 1e-12, 1e-3, "binomial pmf0 deficit");
    let cdf = binomial_cdf(100_000, 0, 1e-17).unwrap();
    rel_close(1.0 - cdf, 1e-12, 1e-3, "binomial cdf0 deficit");
}

#[test]
fn proof13_geometric_negbin_tiny_p() {
    use crate::analysis::{geometric_pmf, negative_binomial_pmf};
    // p*(1-p)^(k-1) with k-1 = 99999, p = 1e-17: the decay
    // factor exp(-1e-12) was lost through (1-p).ln() = 0.
    let g = geometric_pmf(100_000, 1e-17).unwrap();
    // Log-space pmf carries ~1e-15 relative error, so the
    // 1e-12 decay is only measurable to ~1e-3 relative;
    // pre-fix it was exactly 0.
    let decay = (1e-17 - g) / 1e-17;
    assert!(
        (0.5e-12..1.5e-12).contains(&decay),
        "geometric decay {decay}"
    );
    // r=1 negbin is geometric shifted: P(k failures) =
    // p (1-p)^k.
    let nb = negative_binomial_pmf(99_999, 1, 1e-17).unwrap();
    let decay = (1e-17 - nb) / 1e-17;
    assert!((0.5e-12..1.5e-12).contains(&decay), "negbin decay {decay}");
}

#[test]
fn proof13_weighted_mean_cancellation_order() {
    use crate::analysis::weighted_mean;
    // Scaled terms 1e-308, 1, -1 summed in input order: the
    // 1 (true mean 1/3) was absorbed then cancelled away.
    let m = weighted_mean(&[1.0, 1e308, -1e308], &[1.0, 1.0, 1.0]).unwrap();
    close(m, 1.0 / 3.0, 1e-15, "weighted mean");
}

// ---------------------------------------------------------------------
// leap11 control step responses, leap12 mean cancellation
// ---------------------------------------------------------------------

#[test]
fn proof13_first_order_step_tiny_time() {
    use crate::leap11::{first_order_step, zoh_first_order};
    // 1 - exp(-1e-17) cancelled to 0.
    rel_close(
        first_order_step(1e-17, 1.0, 3.0).unwrap(),
        3e-17,
        1e-9,
        "step",
    );
    let (_, b) = zoh_first_order(3.0, 1.0, 1e-17).unwrap();
    rel_close(b, 3e-17, 1e-9, "zoh b");
}

#[test]
fn proof13_second_order_step_tiny_time() {
    use crate::leap11::second_order_step;
    // y ~ (wn t)^2/2 for tiny t in every damping regime;
    // 1 - (near 1) cancelled to 0 or rounding noise.
    for zeta in [0.5, 1.0, 2.0] {
        let y = second_order_step(1e-8, 1.0, zeta).unwrap();
        rel_close(y, 5e-17, 1e-6, "second order tiny t");
    }
}

#[test]
fn proof13_holt_winters_mean_cancellation() {
    use crate::leap12::holt_winters_additive;
    // First-season mean of [1, 1e308, -1e308] is 1/3; the
    // scaled sum absorbed the 1 and reported level 0.
    let values = [1.0, 1e308, -1e308, 1.0, 1e308, -1e308];
    let hw = holt_winters_additive(&values, 3, 0.0, 0.0, 0.0, 1).unwrap();
    close(hw.level, 1.0 / 3.0, 1e-15, "hw level");
}

#[test]
fn proof13_chebyshev_interval_huge_range() {
    use crate::leap11::{chebyshev_eval_interval, chebyshev_fit_interval};
    // mid/half overflowed: half = (b-a)/2 = inf on
    // [-1e308, 1e308], so the fit sampled f(inf/nan).
    let coeffs = chebyshev_fit_interval(|x| x / 1e308, -1e308, 1e308, 1).unwrap();
    close(
        chebyshev_eval_interval(&coeffs, -1e308, 1e308, 1e308).unwrap(),
        1.0,
        1e-12,
        "cheb interval at b",
    );
    close(
        chebyshev_eval_interval(&coeffs, -1e308, 1e308, 0.0).unwrap(),
        0.0,
        1e-12,
        "cheb interval at mid",
    );
}

#[test]
fn proof13_pade_eval_tiny_scale() {
    use crate::leap11::pade_eval;
    // Absolute pole threshold refused a denominator that is
    // merely tiny-scaled: 1e-320 / 1e-320 = 1.
    close(
        pade_eval(&[1e-320], &[1e-320], 0.0).unwrap(),
        1.0,
        0.0,
        "pade tiny",
    );
    // A genuine pole still refuses.
    assert_eq!(pade_eval(&[1.0], &[0.0, 1.0], 0.0), None);
}

#[test]
fn proof13_pareto_pdf_overflow_and_cdf_cancellation() {
    use crate::applied::{pareto_cdf, pareto_pdf};
    // xm^alpha and x^(alpha+1) both overflowed to inf/inf.
    rel_close(
        pareto_pdf(1e200, 1e200, 2.0).unwrap(),
        2e-200,
        1e-12,
        "pareto pdf",
    );
    // 1 - (xm/x)^alpha cancelled near x = xm.
    let x = 1.0 + 1e-12;
    rel_close(
        pareto_cdf(x, 1.0, 1.0).unwrap(),
        (x - 1.0) / x,
        1e-9,
        "pareto cdf",
    );
}

#[test]
fn proof13_rayleigh_tiny() {
    use crate::applied::{rayleigh_cdf, rayleigh_quantile};
    // 1 - exp(-r^2/2) cancelled to 0 at r = 1e-9.
    rel_close(
        rayleigh_cdf(1e-9, 1.0).unwrap(),
        5e-19,
        1e-9,
        "rayleigh cdf",
    );
    // (1-p).ln() = 0 for p = 1e-17 zeroed the quantile.
    rel_close(
        rayleigh_quantile(1e-17, 1.0).unwrap(),
        (2e-17f64).sqrt(),
        1e-9,
        "rayleigh quantile",
    );
}

#[test]
fn proof13_cauchy_quantile_near_one() {
    use crate::applied::cauchy_quantile;
    // tan(pi*(p-1/2)) loses the distance to the pole:
    // true value ~ 1/(pi*(1-p)) for p = 1 - 1e-12.
    let p = 1.0 - 1e-12;
    let q = cauchy_quantile(p, 0.0, 1.0).unwrap();
    rel_close(
        q,
        1.0 / (std::f64::consts::PI * (1.0 - p)),
        1e-9,
        "cauchy quantile",
    );
    let q = cauchy_quantile(1e-12, 0.0, 1.0).unwrap();
    rel_close(
        q,
        -1.0 / (std::f64::consts::PI * 1e-12),
        1e-9,
        "cauchy quantile lo",
    );
}

#[test]
fn proof13_svd_forged_truncation() {
    use crate::leap13::svd;
    // Truncating s/u/v to the first component was certified
    // as the whole factorisation: condition 1 instead of 2,
    // pseudoinverse diag(1/2, 0) instead of diag(1/2, 1).
    let mut forged = svd(&[vec![2.0, 0.0], vec![0.0, 1.0]]).unwrap();
    forged.s.truncate(1);
    for row in forged.u.iter_mut().chain(forged.v.iter_mut()) {
        row.truncate(1);
    }
    assert_eq!(forged.condition(), None);
    assert_eq!(forged.pseudoinverse(0.0), None);
    assert_eq!(forged.rank(0.0), 0);
}

#[test]
fn proof13_svd_forged_zero_v_column() {
    use crate::leap13::svd;
    // A zero v column at a zero singular value was returned
    // as a null-space basis vector; right singular vectors
    // are always unit in a genuine factorisation.
    let mut forged = svd(&[vec![1.0, 0.0], vec![0.0, 0.0]]).unwrap();
    forged.v[0][1] = 0.0;
    forged.v[1][1] = 0.0;
    assert_eq!(forged.null_space(0.0), None);
    assert_eq!(forged.pseudoinverse(0.0), None);
}

// ---------------------------------------------------------------------
// leap18-21 (hunter-traced candidates)
// ---------------------------------------------------------------------

#[test]
fn proof13_powell_false_convergence() {
    use crate::leap18::powell_minimize;
    // Bracket expansion overwrote the bracket endpoint, the
    // line search returned a worse point, and zero
    // displacement was reported as convergence at x = 0.
    let r = powell_minimize(|x| Some((x[0] + 2.0).powi(2)), &[0.0], 10, 1e-10).unwrap();
    assert!(r.converged, "powell: {r:?}");
    close(r.x[0], -2.0, 1e-6, "powell x");
    assert!(r.fx < 1e-12, "powell fx {}", r.fx);
}

#[test]
fn proof13_hkdf_max_length() {
    use crate::leap21::hkdf_sha256;
    // 255*32 = 8160 is the RFC 5869 maximum; the counter
    // increment after the last block overflowed u8 and
    // refused every length in 8129..=8160.
    assert_eq!(
        hkdf_sha256(b"salt", b"ikm", b"info", 8160).unwrap().len(),
        8160
    );
    assert_eq!(
        hkdf_sha256(b"salt", b"ikm", b"info", 8129).unwrap().len(),
        8129
    );
}

#[test]
fn proof13_delaunay_empty_triangulation_invalid() {
    use crate::leap18::delaunay_is_valid;
    use crate::leap8::Point;
    // No triangles (or a subset) vacuously passed the
    // per-triangle empty-circle check.
    let pts = [
        Point { x: 0.0, y: 0.0 },
        Point { x: 1.0, y: 0.0 },
        Point { x: 1.0, y: 1.0 },
        Point { x: 0.0, y: 1.0 },
    ];
    assert_eq!(delaunay_is_valid(&pts, &[]), Some(false));
    assert_eq!(delaunay_is_valid(&pts, &[[0, 1, 2]]), Some(false));
    assert_eq!(delaunay_is_valid(&pts, &[[0, 1, 2], [0, 2, 3]]), Some(true));
}

#[test]
fn proof13_min_cost_flow_disconnected_negative_cycle() {
    use crate::leap19::min_cost_flow;
    // A negative cycle in a component disconnected from
    // source/sink refused a trivial flow.
    let r = min_cost_flow(4, &[(0, 1, 1, 0), (2, 3, 1, -1), (3, 2, 1, -1)], 0, 1, 1).unwrap();
    assert_eq!((r.flow, r.cost), (1, 0));
}

#[test]
fn proof13_regex_class_escaped_range_endpoint() {
    use crate::leap20::regex_full_match;
    // The upper range endpoint was taken raw ('\\' = 92),
    // widening [\n-\r] to include 'A'.
    assert_eq!(regex_full_match(r"[\n-\r]", "A"), Some(false));
    assert_eq!(regex_full_match(r"[\n-\r]", "\r"), Some(true));
    assert_eq!(regex_full_match(r"[a-\n]", "a"), None);
}

#[test]
fn proof13_dawson_switch_accuracy() {
    use crate::leap19::dawson_integral;
    // Asymptotic series at its switch point x = 3 had a
    // 2.4e-5 error jump.
    close(
        dawson_integral(3.0001).unwrap(),
        0.178_264_068_3,
        1e-9,
        "dawson",
    );
    close(
        dawson_integral(3.5).unwrap(),
        0.149_621_593_1,
        1e-9,
        "dawson 3.5",
    );
}

#[test]
fn proof13_clayton_large_theta() {
    use crate::leap18::Copula;
    // Raw powers overflowed to inf*0 = NaN at theta = 10000,
    // u = v = 1/2, although pdf ~ 5000.
    let c = Copula::Clayton { theta: 10000.0 };
    close(c.pdf(0.5, 0.5).unwrap(), 5000.15, 1.0, "clayton pdf");
    close(
        c.conditional_cdf(0.5, 0.5).unwrap(),
        0.499_965,
        1e-5,
        "clayton conditional",
    );
}

#[test]
fn proof13_arnoldi_final_step_breakdown() {
    use crate::leap20::arnoldi;
    // Invariant subspace found on the final step reported
    // breakdown=false with h taller than the basis.
    let r = arnoldi(&[vec![1.0, 0.0], vec![0.0, 2.0]], &[1.0, 0.0], 1).unwrap();
    assert!(r.breakdown, "arnoldi: {r:?}");
    assert_eq!(r.h.len(), r.v.len());
}

#[test]
fn proof13_clip_polygon_pentagram_not_convex() {
    use crate::leap18::clip_polygon_convex;
    use crate::leap8::Point;
    // A pentagram's turns all share a sign, so the
    // same-sign convexity check accepted it as convex.
    let square = [
        Point { x: -2.0, y: -2.0 },
        Point { x: 2.0, y: -2.0 },
        Point { x: 2.0, y: 2.0 },
        Point { x: -2.0, y: 2.0 },
    ];
    let star = [
        Point { x: 0.0, y: 1.0 },
        Point {
            x: 0.588,
            y: -0.809,
        },
        Point {
            x: -0.951,
            y: 0.309,
        },
        Point { x: 0.951, y: 0.309 },
        Point {
            x: -0.588,
            y: -0.809,
        },
    ];
    assert_eq!(clip_polygon_convex(&square, &star), None);
}

#[test]
fn proof13_bin_packing_exact_over_capacity() {
    use crate::leap19::{bin_packing_bfd, bin_packing_exact, bin_packing_ffd};
    // Tolerance slack packed two items totalling more than
    // capacity into one bin, reported as exact.
    let items = [0.500_000_000_000_25, 0.500_000_000_000_25];
    assert_eq!(bin_packing_exact(&items, 1.0), Some(2));
    assert_eq!(bin_packing_ffd(&items, 1.0).unwrap().len(), 2);
    assert_eq!(bin_packing_bfd(&items, 1.0).unwrap().len(), 2);
}

#[test]
fn proof13_shamir_consistency_weights_hoisted() {
    use crate::leap21::{shamir_reconstruct, ShamirShare};
    // Lagrange weights for extra shares were recomputed
    // inside the per-byte loop: at documented caps this
    // was ~1e11 GF operations. Zero shares are consistent
    // with the zero secret at any threshold.
    let shares: Vec<ShamirShare> = (1..=84u8)
        .map(|x| ShamirShare {
            x,
            y: vec![0u8; 4096],
        })
        .collect();
    assert_eq!(shamir_reconstruct(&shares, 64).unwrap(), vec![0u8; 4096]);
}

#[test]
fn proof13_moving_average_mean_cancellation() {
    use crate::applied::moving_average;
    // Terms 1/3, 1e308/3, -1e308/3 summed in order: the
    // 1/3 was absorbed then cancelled, reporting 0.
    let out = moving_average(&[1.0, 1e308, -1e308], 3).unwrap();
    close(out[0], 1.0 / 3.0, 1e-15, "moving average");
}

#[test]
fn proof13_ks_statistic_scale_invariance() {
    use crate::applied::ks_statistic_normal;
    // Variance overflowed at 1e200 scale although the KS
    // statistic is scale-invariant.
    let small = ks_statistic_normal(&[-1.0, 0.0, 1.0, 2.0]).unwrap();
    let huge = ks_statistic_normal(&[-1e200, 0.0, 1e200, 2e200]).unwrap();
    close(huge, small, 1e-12, "ks huge");
    let tiny = ks_statistic_normal(&[-1e-200, 0.0, 1e-200, 2e-200]).unwrap();
    close(tiny, small, 1e-12, "ks tiny");
}

// ---------------------------------------------------------------------
// leap7/8 autodiff and geometry
// ---------------------------------------------------------------------

#[test]
fn proof13_dual_powi_at_zero() {
    use crate::leap7::Dual;
    // Derivative was n * (v^n / v): 0/0 = NaN at v = 0, so
    // even x^1 at 0 was refused.
    let y = Dual::variable(0.0).unwrap().powi(1).unwrap();
    assert_eq!((y.v, y.d), (0.0, 1.0));
    let y = Dual::variable(0.0).unwrap().powi(2).unwrap();
    assert_eq!((y.v, y.d), (0.0, 0.0));
}

#[test]
fn proof13_segment_intersection_collinear_touch() {
    use crate::leap8::{segment_intersection, Point};
    // Collinear segments meeting at exactly one endpoint
    // returned None, although the doc promises endpoint
    // touches and reserves None for overlap/no meeting.
    let p = |x: f64, y: f64| Point::new(x, y).unwrap();
    assert_eq!(
        segment_intersection(p(0.0, 0.0), p(1.0, 0.0), p(1.0, 0.0), p(2.0, 0.0)),
        Some(p(1.0, 0.0))
    );
    // A degenerate segment (a point) on the other segment.
    assert_eq!(
        segment_intersection(p(0.5, 0.0), p(0.5, 0.0), p(0.0, 0.0), p(1.0, 0.0)),
        Some(p(0.5, 0.0))
    );
    // Genuine overlap still has no single point.
    assert_eq!(
        segment_intersection(p(0.0, 0.0), p(2.0, 0.0), p(1.0, 0.0), p(3.0, 0.0)),
        None
    );
}

// ---------------------------------------------------------------------
// leap14/15/16 numerics, MCMC, GP, resampling
// ---------------------------------------------------------------------

#[test]
fn proof13_bigfloat_mixed_precision_addend() {
    use crate::leap14::BigFloat;
    // The dominated-addend shortcut compared the exponent
    // gap against the result precision without accounting
    // for the big operand's own low precision: 2^-8 is many
    // ulps of the 2048-bit result near 128, not a sticky bit.
    let a = BigFloat::from_i64(128, 8).unwrap();
    let b = BigFloat::from_f64(0.00390625, 2048).unwrap();
    let sum = a.add(&b).unwrap();
    assert_eq!(sum.to_decimal_string(8).unwrap(), "128.00390625");
}

#[test]
fn proof13_pratt_forged_root_for_two() {
    use crate::leap14::PrattCertificate;
    // The p = 2 special case never checked the primitive
    // root, so a forged certificate verified.
    let cert = PrattCertificate {
        prime: 2,
        primitive_root: 999,
        factors: Vec::new(),
    };
    assert!(!cert.verify());
    let cert = PrattCertificate {
        prime: 2,
        primitive_root: 1,
        factors: Vec::new(),
    };
    assert!(cert.verify());
}

#[test]
fn proof13_gibbs_logp_finite_at_large_scale() {
    use crate::leap15::gibbs_bivariate_normal;
    // zx*zx etc. overflowed to inf - inf + inf = NaN in the
    // stored log-density, although the scaled quadratic
    // form is finite (~-5e307).
    let r = gibbs_bivariate_normal([0.0, 0.0], [1.0, 1.0], 0.999, [0.0, 1e154], 1, 0, 42).unwrap();
    assert!(r.logp[0].is_finite(), "logp {}", r.logp[0]);
    assert!(r.logp[0] < -1e307, "logp {}", r.logp[0]);
}

#[test]
fn proof13_gp_jitter_escalation_terminates() {
    use crate::leap16::{GaussianProcess, GpHyper, GpKernel};
    // signal_var = 1e-322 is nonzero, but signal_var * 1e-10
    // underflowed to 0: jitter stayed 0 and the Cholesky
    // retry loop never terminated on duplicate inputs.
    // Since proof23 the fit is normalised by signal_sd, so
    // jitter escalation progresses in normalised units and
    // the fit succeeds (public jitter underflows to 0);
    // termination is the preserved contract.
    let hyper = GpHyper {
        kernel: GpKernel::SquaredExponential,
        length_scales: vec![1.0],
        signal_sd: 1e-161,
        noise_sd: 0.0,
        mean: 0.0,
    };
    let gp = GaussianProcess::fit(&[vec![0.0], vec![0.0]], &[0.0, 0.0], &hyper).unwrap();
    assert_eq!(gp.jitter, 0.0);
    assert_eq!(gp.predict(&[0.0]).unwrap(), (0.0, 0.0));
}

#[test]
fn proof13_systematic_resample_zero_weight() {
    use crate::leap16::systematic_resample;
    // Position 0 sat in the empty interval [0, 0) of the
    // zero-weight particle because the advance test was
    // strict: a probability-zero particle was selected.
    assert_eq!(systematic_resample(&[0.0, 1.0], 0.0).unwrap(), vec![1, 1]);
    assert_eq!(systematic_resample(&[0.5, 0.5], 0.0).unwrap(), vec![0, 1]);
}

#[test]
fn proof13_matern52_far_points_underflow_to_zero() {
    use crate::leap16::{gp_kernel_value, GpKernel};
    // poly overflowed to inf while exp(-t) underflowed to 0:
    // inf * 0 = NaN and the kernel refused instead of
    // returning the representable 0.
    let v = gp_kernel_value(GpKernel::Matern52, &[1.0], 1.0, &[1.1e154], &[0.0]).unwrap();
    assert_eq!(v, 0.0);
}

// ---------------------------------------------------------------------
// leap22 trees / forest / image kernel
// ---------------------------------------------------------------------

#[test]
fn proof13_cart_threshold_adjacent_values() {
    use crate::leap22::{DecisionTreeClassifier, DecisionTreeRegressor, TreeParams};
    // Midpoint of 1+ulp and 1+2ulp rounds (to even) onto
    // the upper sample, so the <= partition put both rows
    // left and the perfect split was discarded.
    let x = vec![vec![1.0 + f64::EPSILON], vec![1.0 + 2.0 * f64::EPSILON]];
    let t = DecisionTreeClassifier::fit(&x, &[0, 1], TreeParams::default(), 0).unwrap();
    assert_eq!(t.predict_one(&x[0]), Some(0));
    assert_eq!(t.predict_one(&x[1]), Some(1));
    let r = DecisionTreeRegressor::fit(&x, &[0.0, 10.0], TreeParams::default(), 0).unwrap();
    assert_eq!(r.predict_one(&x[0]), Some(0.0));
    assert_eq!(r.predict_one(&x[1]), Some(10.0));
}

#[test]
fn proof13_forest_keeps_all_training_classes() {
    use crate::leap22::{RandomForestClassifier, TreeParams};
    // n_classes was inferred from bootstrap trees: seed 6's
    // sample misses the sole class-1 row, so the forest
    // reported one class and length-1 probabilities.
    let x = vec![vec![0.0], vec![1.0], vec![2.0], vec![3.0]];
    let f = RandomForestClassifier::fit(&x, &[0, 0, 0, 1], 1, TreeParams::default(), 6).unwrap();
    assert_eq!(f.predict_proba_one(&[3.0]).unwrap().len(), 2);
}

#[test]
fn proof13_gaussian_kernel_huge_sigma_refused() {
    use crate::leap22::gaussian_kernel_2d;
    // 2 * radius + 1 overflowed usize for huge sigma:
    // panic in overflow-checked builds.
    assert!(gaussian_kernel_2d(4e18).is_none());
    assert!(gaussian_kernel_2d(1e308).is_none());
}
