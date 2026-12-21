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
    rel_close(mm1_sojourn_cdf(0.0 + 1e-300, 1.0, 1e-17).unwrap(), 1e-17, 1e-9, "sojourn cdf");
    // P(W<=t) = 1 - rho*exp(-(mu-lambda)t); rho=1/2, t tiny:
    // = 1/2 + (1/2)(mu-lambda)t + ...
    let v = mm1_wait_cdf(1.0, 2.0, 1e-17).unwrap();
    rel_close(v - 0.5, 0.5e-17, 1e-9, "wait cdf increment");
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
    rel_close(1.0 - pmf, 1e-12, 1e-9, "binomial pmf0 deficit");
    let cdf = binomial_cdf(100_000, 0, 1e-17).unwrap();
    rel_close(1.0 - cdf, 1e-12, 1e-9, "binomial cdf0 deficit");
}

#[test]
fn proof13_geometric_negbin_tiny_p() {
    use crate::analysis::{geometric_pmf, negative_binomial_pmf};
    // p*(1-p)^(k-1) with k-1 = 99999, p = 1e-17: the decay
    // factor exp(-1e-12) was lost through (1-p).ln() = 0.
    let g = geometric_pmf(100_000, 1e-17).unwrap();
    rel_close((1e-17 - g) / 1e-17, 1e-12, 1e-6, "geometric decay");
    // r=1 negbin is geometric shifted: P(k failures) =
    // p (1-p)^k.
    let nb = negative_binomial_pmf(99_999, 1, 1e-17).unwrap();
    rel_close((1e-17 - nb) / 1e-17, 1e-12, 1e-6, "negbin decay");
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
    rel_close(first_order_step(1e-17, 1.0, 3.0).unwrap(), 3e-17, 1e-9, "step");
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
    close(pade_eval(&[1e-320], &[1e-320], 0.0).unwrap(), 1.0, 0.0, "pade tiny");
    // A genuine pole still refuses.
    assert_eq!(pade_eval(&[1.0], &[0.0, 1.0], 0.0), None);
}

#[test]
fn proof13_pareto_pdf_overflow_and_cdf_cancellation() {
    use crate::applied::{pareto_cdf, pareto_pdf};
    // xm^alpha and x^(alpha+1) both overflowed to inf/inf.
    rel_close(pareto_pdf(1e200, 1e200, 2.0).unwrap(), 2e-200, 1e-12, "pareto pdf");
    // 1 - (xm/x)^alpha cancelled near x = xm.
    rel_close(pareto_cdf(1.0 + 1e-12, 1.0, 1.0).unwrap(), 1e-12, 1e-6, "pareto cdf");
}

#[test]
fn proof13_rayleigh_tiny() {
    use crate::applied::{rayleigh_cdf, rayleigh_quantile};
    // 1 - exp(-r^2/2) cancelled to 0 at r = 1e-9.
    rel_close(rayleigh_cdf(1e-9, 1.0).unwrap(), 5e-19, 1e-9, "rayleigh cdf");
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
    let q = cauchy_quantile(1.0 - 1e-12, 0.0, 1.0).unwrap();
    rel_close(q, 1.0 / (std::f64::consts::PI * 1e-12), 1e-9, "cauchy quantile");
    let q = cauchy_quantile(1e-12, 0.0, 1.0).unwrap();
    rel_close(q, -1.0 / (std::f64::consts::PI * 1e-12), 1e-9, "cauchy quantile lo");
}
