//! Proof/depth round 19: hostile and false-ready inputs the
//! earlier rounds left behind (including the proof18 commit's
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
// leap22: geometric Asian ATM tiny-vol cancellation (proof18
// candidate). The two log-form price terms are ~spot/2 each and
// their difference is ~spot*vol/sqrt(2 pi): at spot 1e16,
// vol 1e-12 the f64 mantissa rounding of the terms is ~1
// against a price of ~3989 (read 4014, 0.6% off). Black76 got
// the difference form in proof10; the Asian/barrier lognormal
// payoff did not.
// ---------------------------------------------------------------------

#[test]
fn proof19_asian_atm_tiny_vol_huge_spot() {
    use crate::leap22::{geometric_asian_option, ExoticKind};
    let q = geometric_asian_option(ExoticKind::Call, 1e16, 1e16, 0.0, 0.0, 1e-12, 1.0, 1).unwrap();
    rel_close(q.price, 3989.422_804_014_326_7, 1e-9, "asian call tiny vol");
    let q = geometric_asian_option(ExoticKind::Put, 1e16, 1e16, 0.0, 0.0, 1e-12, 1.0, 12).unwrap();
    rel_close(
        q.price,
        2446.779_736_092_749_7,
        1e-9,
        "asian put12 tiny vol",
    );
    let q = geometric_asian_option(ExoticKind::Call, 1e16, 1e16, 0.0, 0.0, 1e-12, 1.0, 12).unwrap();
    rel_close(
        q.price,
        2446.779_736_091_922_2,
        1e-9,
        "asian call12 tiny vol",
    );
    // Ordinary spot, tinier vol: price ~ vol/sqrt(2 pi).
    let q = geometric_asian_option(ExoticKind::Call, 1.0, 1.0, 0.0, 0.0, 1e-14, 1.0, 1).unwrap();
    rel_close(
        q.price,
        3.989_422_804_014_327e-15,
        1e-9,
        "asian call vol 1e-14",
    );
}

// ---------------------------------------------------------------------
// leap16: GP posterior mean at a training point (proof18
// candidate). Near-duplicate inputs with opposite outputs and
// tiny noise make alpha ~ +/-2e12; k* . alpha cancels two
// ~2e12 terms to a mean of 0.9998 and read exactly 1.0. The
// identity mean = y_i - sigma_eff^2 alpha_i is exact.
// ---------------------------------------------------------------------

#[test]
fn proof19_gp_mean_at_training_point() {
    use crate::leap16::{GaussianProcess, GpHyper, GpKernel};
    let hyper = GpHyper {
        kernel: GpKernel::SquaredExponential,
        length_scales: vec![1.0],
        signal_sd: 1.0,
        noise_sd: 1e-8,
        mean: 0.0,
    };
    let gp = GaussianProcess::fit_1d(&[0.0, 1e-6], &[1.0, -1.0], &hyper).unwrap();
    // Tolerance corrected during the round: the f64 kernel
    // matrix itself rounds 1 - k ~ 5e-13 at spacing 1.1e-16,
    // limiting alpha (hence the mean) to ~2e-8 absolute;
    // the identity removes the 2e-4 cancellation error, the
    // remaining dust is kernel-matrix conditioning.
    let (mean, _) = gp.predict(&[0.0]).unwrap();
    close(mean, 0.999_800_039_992_001_5, 5e-8, "gp mean dup point 0");
    let (mean, _) = gp.predict(&[1e-6]).unwrap();
    close(mean, -0.999_800_039_992_001_5, 5e-8, "gp mean dup point 1");
}

// ---------------------------------------------------------------------
// applied: incomplete-beta Edgeworth tail clamp (proof18
// candidate). |z| > 10 returned exactly 0/1 although the
// Edgeworth value at z = -12 is 1.78e-33 (representable, and
// the expansion is accurate there); other CDFs in the crate
// preserve such tails.
// ---------------------------------------------------------------------

#[test]
fn proof19_beta_cdf_edgeworth_tail() {
    use crate::applied::beta_cdf;
    // a = b = 1e8, sd = 3.5355339059327378e-5, z = -12.
    rel_close(
        beta_cdf(0.5 - 12.0 * 3.535_533_905_932_737_8e-5, 1e8, 1e8).unwrap(),
        1.776_436_059_492_119e-33,
        1e-6,
        "beta cdf z=-12",
    );
    // Disparate shapes a = 1e8, b = 1e16 at z = -15
    // (x = mean - 15 sd with mean/sd as represented).
    let (a, b) = (1e8f64, 1e16f64);
    let mean = a / (a + b);
    let sd = (mean * (1.0 - mean) / (a + b + 1.0)).sqrt();
    rel_close(
        beta_cdf(mean - 15.0 * sd, a, b).unwrap(),
        3.279_971_481_137_365_5e-51,
        1e-3,
        "beta cdf disparate z=-15",
    );
}

// ---------------------------------------------------------------------
// analysis/applied: composite beta CDFs lose 1 - x. f_cdf
// formed x = d1 f/(d1 f + d2) which rounds to exactly 1 when
// d2 << d1 f although the CDF is ~1e-7 (b = d2/2 tiny makes
// the beta mass pile up within 1e-16 of 1 without reaching
// it). student_t_cdf at tiny t formed x = 1/(1 + t^2/df) = 1
// and read exactly 0.5, losing the 3.2e-10 offset.
// ---------------------------------------------------------------------

#[test]
fn proof19_f_cdf_disparate_df() {
    use crate::analysis::f_cdf;
    rel_close(
        f_cdf(1.0, 1e8, 1e-8).unwrap(),
        9.268_305_709_854_077e-8,
        1e-9,
        "f cdf d1>>d2",
    );
    rel_close(
        f_cdf(1.0, 1e-8, 1e8).unwrap(),
        0.999_999_907_316_942_9,
        1e-12,
        "f cdf d1<<d2",
    );
    rel_close(
        f_cdf(2.0, 1e12, 1e-4).unwrap(),
        0.000_500_848_792_813_186_3,
        1e-9,
        "f cdf d1=1e12 d2=1e-4",
    );
}

#[test]
fn proof19_student_t_cdf_tiny_t() {
    use crate::analysis::student_t_cdf;
    close(
        student_t_cdf(1e-9, 1.0).unwrap(),
        0.500_000_000_318_309_9,
        1e-15,
        "t cdf tiny t df=1",
    );
    close(
        student_t_cdf(-1e-9, 3.0).unwrap(),
        0.499_999_999_632_447_4,
        1e-15,
        "t cdf tiny t df=3",
    );
}

// ---------------------------------------------------------------------
// applied: cubic_roots refused representable roots whenever
// coefficients were disparate: b/a overflow, discriminant
// (q/2)^2 + (p/3)^3 overflow to inf, and the verification
// Horner overflowed, although the roots are ordinary.
// ---------------------------------------------------------------------

#[test]
fn proof19_cubic_roots_disparate_coefficients() {
    use crate::applied::cubic_roots;
    // x^3 - 1e16 x^2 + x = x (x^2 - 1e16 x + 1):
    // roots 0, ~1e-16, ~1e16.
    let mut roots = cubic_roots(1.0, -1e16, 1.0, 0.0).unwrap();
    roots.sort_by(|a, b| a.re.total_cmp(&b.re));
    assert_eq!(roots.len(), 3);
    close(roots[0].re, 0.0, 1e-12, "cubic a root0");
    close(roots[1].re, 1e-16, 1e-12, "cubic a root1");
    rel_close(roots[2].re, 1e16, 1e-12, "cubic a root2");
    // 1e-300 x^3 = 1e300: roots 1e200 and complex pair.
    let roots = cubic_roots(1e-300, 0.0, 0.0, -1e300).unwrap();
    let real = roots.iter().max_by(|a, b| a.re.total_cmp(&b.re)).unwrap();
    rel_close(real.re, 1e200, 1e-12, "cubic b real root");
    close(real.im, 0.0, 1e188, "cubic b real im");
    let pair = roots.iter().find(|r| r.im > 0.0).unwrap();
    rel_close(pair.re, -5e199, 1e-12, "cubic b pair re");
    rel_close(pair.im, 8.660_254_037_844_387e199, 1e-12, "cubic b pair im");
    // x^3 - 1e300 x: roots 0, +/-1e150.
    let mut roots = cubic_roots(1.0, 0.0, -1e300, 0.0).unwrap();
    roots.sort_by(|a, b| a.re.total_cmp(&b.re));
    rel_close(roots[0].re, -1e150, 1e-12, "cubic c root0");
    close(roots[1].re, 0.0, 1e138, "cubic c root1");
    rel_close(roots[2].re, 1e150, 1e-12, "cubic c root2");
    for r in &roots {
        close(r.im, 0.0, 1e138, "cubic c im");
    }
}

// ---------------------------------------------------------------------
// applied: triangle half-angle sums cancelled. For
// (1e16, 1e16, 1) the factor (opp + y - x) formed 1e16 + 1
// first (rounds to 1e16) then subtracted x, giving 0; every
// angle read exactly 0. SAS base angles inherited the error.
// ---------------------------------------------------------------------

#[test]
fn proof19_triangle_angles_needle_extreme() {
    use crate::applied::{triangle_angles_sss, triangle_solve_sas};
    let (a, b, c) = triangle_angles_sss(1e16, 1e16, 1.0).unwrap();
    close(a, std::f64::consts::FRAC_PI_2, 1e-15, "needle angle a");
    close(b, std::f64::consts::FRAC_PI_2, 1e-15, "needle angle b");
    rel_close(c, 1e-16, 1e-9, "needle apex");
    let (c, _, _) = triangle_angles_sss(1.0, 1e16, 1e16).unwrap();
    rel_close(c, 1e-16, 1e-9, "needle apex first");
    // SAS: sides 1e16, included angle 1e-12, third side 1e4,
    // base angles pi/2 - 5e-13.
    let (third, ang_a, ang_b) = triangle_solve_sas(1e16, 1e16, 1e-12).unwrap();
    rel_close(third, 1e4, 1e-12, "sas third side");
    close(
        ang_a,
        std::f64::consts::FRAC_PI_2 - 5e-13,
        1e-15,
        "sas base angle a",
    );
    close(
        ang_b,
        std::f64::consts::FRAC_PI_2 - 5e-13,
        1e-15,
        "sas base angle b",
    );
}

// ---------------------------------------------------------------------
// leap17: GMM EM reg-underflow refusal (proof18 candidate).
// Tight clusters 1e200 apart with reg 1e-6: the scalar scale
// is the spread (1e200), so reg/scale^2 underflows and the
// fit refused, although the model (means 0/1e200, covariance
// reg in the separated coordinate) is representable. Capping
// the scale keeps reg_scaled representable.
// ---------------------------------------------------------------------

#[test]
fn proof19_gmm_em_tight_clusters_extreme_spread() {
    use crate::leap17::{gaussian_mixture_em, GmmCovariance};
    let data = vec![vec![0.0], vec![0.0], vec![1e200], vec![1e200]];
    let r = gaussian_mixture_em(&data, 2, GmmCovariance::Full, 200, 1e-12, 1e-6, 7).unwrap();
    let mut means: Vec<f64> = r.model.means.iter().map(|m| m[0]).collect();
    means.sort_by(|a, b| a.total_cmp(b));
    close(means[0], 0.0, 1e-12, "gmm tight mean lo");
    rel_close(means[1], 1e200, 1e-12, "gmm tight mean hi");
    for cov in &r.model.covariances {
        rel_close(cov[0][0], 1e-6, 1e-9, "gmm tight cov");
    }
    close(
        r.log_likelihood,
        21.182_678_260_870_077,
        1e-9,
        "gmm tight ll",
    );
    // Diagonal 2-D: separated in x, ordinary spread in y.
    let data = vec![
        vec![0.0, 0.0],
        vec![0.0, 1.0],
        vec![1e200, 0.0],
        vec![1e200, 1.0],
    ];
    let r = gaussian_mixture_em(&data, 2, GmmCovariance::Diagonal, 200, 1e-12, 1e-6, 7).unwrap();
    let mut means = r.model.means.clone();
    means.sort_by(|a, b| a[0].total_cmp(&b[0]));
    close(means[0][1], 0.5, 1e-9, "gmm tight2 mean lo y");
    close(means[1][1], 0.5, 1e-9, "gmm tight2 mean hi y");
    rel_close(means[1][0], 1e200, 1e-12, "gmm tight2 mean hi x");
    close(
        r.log_likelihood,
        18.279_512_850_275_164,
        1e-6,
        "gmm tight2 ll",
    );
}

// ---------------------------------------------------------------------
// analysis: discrete-distribution caps refused ordinary
// probabilities. Binomial/Poisson/geometric/negative-binomial
// /hypergeometric all capped n/lambda/k at 1e5 although the
// PMFs are O(1) log/KL forms and the CDFs have incomplete
// beta/gamma identities (or bounded recurrences); e.g.
// Bin(1e6, 1/2) pmf at the mode and Poisson(1e6) cdf refused.
// ---------------------------------------------------------------------

#[test]
fn proof19_binomial_past_cap() {
    use crate::analysis::{binomial_cdf, binomial_pmf};
    rel_close(
        binomial_pmf(1_000_000, 500_000, 0.5).unwrap(),
        0.000_797_884_361_331_749_9,
        1e-9,
        "binom pmf mode 1e6",
    );
    close(
        binomial_cdf(1_000_000, 500_000, 0.5).unwrap(),
        0.500_398_942_180_667_2,
        1e-9,
        "binom cdf mode 1e6",
    );
    rel_close(
        binomial_pmf(1_000_000, 0, 1e-12).unwrap(),
        0.999_999_000_000_501_5,
        1e-12,
        "binom pmf k=0 tiny p",
    );
    close(
        binomial_cdf(1_000_000, 0, 1e-12).unwrap(),
        0.999_999_000_000_5,
        1e-12,
        "binom cdf k=0 tiny p",
    );
}

#[test]
fn proof19_poisson_past_cap() {
    use crate::analysis::{poisson_cdf, poisson_pmf};
    rel_close(
        poisson_pmf(1e6, 1_000_000).unwrap(),
        0.000_398_942_246_883_331_6,
        1e-9,
        "poisson pmf mode 1e6",
    );
    close(
        poisson_cdf(1e6, 1_000_000).unwrap(),
        0.500_265_961_486_283_7,
        1e-9,
        "poisson cdf mode 1e6",
    );
}

#[test]
fn proof19_geometric_negbin_past_cap() {
    use crate::analysis::{
        geometric_cdf, geometric_pmf, negative_binomial_cdf, negative_binomial_pmf,
    };
    rel_close(
        geometric_pmf(1_000_000, 1e-6).unwrap(),
        3.678_796_251_112_702e-7,
        1e-12,
        "geometric pmf 1e6",
    );
    close(
        geometric_cdf(1_000_000, 1e-6).unwrap(),
        0.632_120_742_768_354_8,
        1e-12,
        "geometric cdf 1e6",
    );
    rel_close(
        negative_binomial_pmf(1_000_000, 1_000_000, 0.5).unwrap(),
        0.000_282_094_756_512_031_34,
        1e-9,
        "negbin pmf 1e6",
    );
    close(
        negative_binomial_cdf(1_000_000, 1_000_000, 0.5).unwrap(),
        0.500_282_094_756_511_5,
        1e-9,
        "negbin cdf 1e6",
    );
}

#[test]
fn proof19_hypergeometric_past_cap() {
    use crate::analysis::{hypergeometric_cdf, hypergeometric_pmf};
    rel_close(
        hypergeometric_pmf(250_000, 1_000_000, 500_000, 500_000).unwrap(),
        0.001_595_767_924_794_015_8,
        1e-9,
        "hyper pmf 1e6",
    );
    close(
        hypergeometric_cdf(250_000, 1_000_000, 500_000, 500_000).unwrap(),
        0.500_797_883_955_191_9,
        1e-9,
        "hyper cdf 1e6",
    );
}

// ---------------------------------------------------------------------
// leap8: Black-Scholes tiny-vol cancellation (same shape as
// the Asian case; black76 already had the difference form)
// and implied-vol absolute bisection tolerance.
// ---------------------------------------------------------------------

#[test]
fn proof19_black_scholes_tiny_vol() {
    use crate::leap8::{black_scholes, OptionKind};
    let q = black_scholes(OptionKind::Call, 100.0, 100.0, 0.0, 1e-12, 1.0).unwrap();
    rel_close(q.price, 3.989_422_804_014_327e-11, 1e-9, "bs call tiny vol");
    let q = black_scholes(OptionKind::Put, 100.0, 100.0, 0.0, 1e-12, 1.0).unwrap();
    rel_close(q.price, 3.989_422_804_014_327e-11, 1e-9, "bs put tiny vol");
}

#[test]
fn proof19_implied_vol_tiny() {
    use crate::leap8::{implied_volatility, OptionKind};
    // Exact ATM price for vol = 1e-15 (100 * 1e-15 / sqrt(2 pi)).
    // Bisection stopped at bracket width 1e-12 absolute and
    // returned ~2.8e-13.
    let v = implied_volatility(
        OptionKind::Call,
        3.989_422_804_014_326_7e-14,
        100.0,
        100.0,
        0.0,
        1.0,
    )
    .unwrap();
    rel_close(v, 1e-15, 1e-6, "implied vol tiny");
}

// ---------------------------------------------------------------------
// leap23: Mohr principal-stress cancellation, pump/radiation
// overflow compensation, diesel shortcut, gamma -> 1 flow,
// fin efficiency tiny mL, IDW/variogram underflow, average
// linkage sum overflow.
// ---------------------------------------------------------------------

#[test]
fn proof19_mohr_circle_cancellation() {
    use crate::leap23::mohr_circle;
    // sigma1 * sigma2 = sigma_x sigma_y - tau^2 = -1, so
    // sigma1 = 1e-15, not center + radius = 0 in f64.
    let m = mohr_circle(-1e15, 0.0, 1.0).unwrap();
    rel_close(m.sigma1, 1e-15, 1e-9, "mohr sigma1");
    rel_close(m.sigma2, -1e15, 1e-12, "mohr sigma2");
    let m = mohr_circle(1e15, 0.0, 1.0).unwrap();
    rel_close(m.sigma1, 1e15, 1e-12, "mohr sigma1 mirror");
    rel_close(m.sigma2, -1e-15, 1e-9, "mohr sigma2 mirror");
}

#[test]
fn proof19_pump_and_radiation_compensation() {
    use crate::leap23::{heat_radiation_exchange_gray_plates, pump_operating_point};
    // (shutoff - static)/system_k overflowed although
    // q = sqrt(2e12 / 1e-297) and head = shutoff are ordinary.
    let p = pump_operating_point(1e12, 0.0, -1e12, 1e-297).unwrap();
    rel_close(p.flow, 4.472_135_954_999_58e154, 1e-12, "pump flow");
    rel_close(p.head, 1e12, 1e-12, "pump head");
    // 1/e overflowed for subnormal emissivities although
    // sigma A T^4 e/2 is representable.
    let q = heat_radiation_exchange_gray_plates(1e12, 1e-320, 1e-320, 1e7, 0.0).unwrap();
    // Expectation corrected during the round: represented
    // subnormal 1e-320, not the exact decimal.
    rel_close(
        q,
        2.835_155_645_878_737_5e-288,
        1e-9,
        "radiation subnormal e",
    );
}

#[test]
fn proof19_diesel_efficiency_near_one() {
    use crate::leap23::cycle_diesel_efficiency;
    // Absolute rc-1 < 1e-12 shortcut returned the Otto value,
    // twice the true efficiency when r-1 is equally small.
    let eta = cycle_diesel_efficiency(1.0 + 9e-13, 1.0 + 9e-13, 1.4).unwrap();
    rel_close(eta, 1.799_893_567_521_01e-13, 1e-9, "diesel r,rc near 1");
}

#[test]
fn proof19_gamma_near_one_flow() {
    use crate::leap23::{gas_normal_shock, nozzle_critical_pressure_ratio};
    // gamma = 1 + 2^-52: base 2/(gamma+1) rounds to 1 and
    // the ratio read 1 instead of ~e^-1/2.
    let gamma = 1.0 + f64::EPSILON; // 1 + 2^-52
    rel_close(
        nozzle_critical_pressure_ratio(gamma).unwrap(),
        0.606_530_659_712_633_4,
        1e-9,
        "nozzle ratio gamma->1",
    );
    // gamma = 1.001: Rayleigh factors inf * 0 refused the
    // whole shock although every ratio is ordinary.
    let s = gas_normal_shock(2.0, 1.001).unwrap();
    rel_close(
        s.stagnation_pressure_ratio,
        0.613_807_599_052_813,
        1e-9,
        "shock p0 ratio gamma=1.001",
    );
}

#[test]
fn proof19_fin_efficiency_tiny_ml() {
    use crate::leap23::heat_fin_efficiency;
    // mL = 1e-640 underflows to_f64() = 0 and the huge-mL
    // fallback 1/(mL) overflowed: refused instead of ~1.
    let eta = heat_fin_efficiency(1e-320, 1.0, 1e-320, 1.0, 1e-320).unwrap();
    close(eta, 1.0, 1e-12, "fin efficiency tiny mL");
}

#[test]
fn proof19_idw_variogram_underflow() {
    use crate::leap23::{idw_interpolate, variogram_value, VariogramModel23};
    // d_min/d underflowed to 0 although power is so small
    // the far point's weight is ~1: result ~5, not 0.
    let v = idw_interpolate(&[vec![1e-200], vec![1e308]], &[0.0, 10.0], &[0.0], 1e-300).unwrap();
    close(v, 5.0, 1e-9, "idw tiny power");
    // t = h/range underflowed to 0 although
    // sill * 3h/range is representable.
    let g = variogram_value(VariogramModel23::Exponential, 1e-300, 0.0, f64::MAX, 1e308).unwrap();
    rel_close(g, 5.39e-300, 1e-2, "variogram exp underflow");
    let g = variogram_value(VariogramModel23::Spherical, 1e-300, 0.0, f64::MAX, 1e308).unwrap();
    rel_close(g, 2.696e-300, 1e-2, "variogram spherical underflow");
}

#[test]
fn proof19_hierarchical_average_overflow() {
    use crate::leap23::{hierarchical_clustering, Linkage23};
    // Average linkage summed 16384 pairwise distances of
    // 1e308 before dividing: inf, whole clustering refused.
    let mut points = vec![vec![0.0]; 128];
    points.extend(vec![vec![1e308]; 128]);
    let d = hierarchical_clustering(&points, Linkage23::Average).unwrap();
    let last = d.merges().last().unwrap();
    rel_close(last.height, 1e308, 1e-12, "average linkage height");
    assert_eq!(last.size, 256);
}

// ---------------------------------------------------------------------
// leap22: CARE absolute scale floor (false-ready gain),
// newsvendor inf profit / fractile rounding to 1, Vasicek
// huge kappa = sigma.
// ---------------------------------------------------------------------

#[test]
fn proof19_care_tiny_scale_not_false_ready() {
    use crate::leap22::care_solve;
    // True P = gain = 1e-100. The 1.0 scale floor certified
    // P ~ 1e-202 after one step. Either solve it or refuse;
    // never report the false gain.
    let sol = care_solve(
        &[vec![0.0]],
        &[vec![1.0]],
        &[vec![1e-200]],
        &[vec![1.0]],
        1e-12,
    );
    if let Some(sol) = sol {
        rel_close(sol.gain[0][0], 1e-100, 1e-6, "care gain tiny q");
        rel_close(sol.p[0][0], 1e-100, 1e-6, "care p tiny q");
    }
}

#[test]
fn proof19_newsvendor_extremes() {
    use crate::leap22::newsvendor_normal;
    // sd = 0 branch returned expected_profit = inf in Some.
    assert!(newsvendor_normal(10.0, 0.0, 1.7e308, 0.0, 0.0).is_none());
    // Fractile 1 - 1e-17 rounded to 1 and refused although
    // z = Phi^-1(1 - 1e-17) ~ 8.494 is ordinary.
    let r = newsvendor_normal(100.0, 10.0, 1e17, 1.0, 0.0).unwrap();
    close(
        r.order_quantity,
        184.937_932_24,
        1e-6,
        "newsvendor order qty",
    );
}

#[test]
fn proof19_vasicek_huge_kappa_sigma() {
    use crate::leap22::vasicek_bond_price;
    // kappa = sigma = 1e308: c underflowed to 0 and the
    // price read 1 instead of exp(sigma^2/(2 kappa^2)) = e^0.5
    // (theta = r = 0, B ~ 0).
    let p = vasicek_bond_price(0.0, 1e308, 0.0, 1e308, 1.0).unwrap();
    rel_close(p, std::f64::consts::E.sqrt(), 1e-12, "vasicek huge k=s");
}

// ---------------------------------------------------------------------
// Supplement (hunter rounds): leap10/11/18/19/20 + applied.
// ---------------------------------------------------------------------

#[test]
fn proof19_mmck_queue_cancellation() {
    use crate::leap10::mmck_queue;
    // mean_system and mean_busy both round to lambda/mu = 1e-8;
    // their difference (the queue) read 0. True queue ~ a^3/4.
    let m = mmck_queue(1e-8, 1.0, 2, 10).unwrap();
    rel_close(m.mean_in_queue, 2.5e-25, 1e-9, "mmck mean queue");
    rel_close(m.mean_wait, 2.5e-17, 1e-9, "mmck mean wait");
}

#[test]
fn proof19_weibull_reliability_ratio_extremes() {
    use crate::leap11::weibull_reliability;
    // t/scale overflows to inf (refused) / underflows to 0
    // (read 1) although (t/scale)^shape is ordinary.
    rel_close(
        weibull_reliability(0.001, 1e-308, 1e308).unwrap(),
        0.016_075_240_949_287,
        1e-9,
        "weibull reliability huge ratio",
    );
    rel_close(
        weibull_reliability(0.001, 1e308, 1e-308).unwrap(),
        0.784_975_395_758_590_2,
        1e-9,
        "weibull reliability tiny ratio",
    );
}

#[test]
fn proof19_mixed_nash_scale_invariance() {
    use crate::leap11::mixed_nash_2x2;
    // Payoff differences overflow to inf at 1e308 scale; the
    // mixes are scale-invariant and equal (1/2, 1/2).
    let pay = vec![vec![1e308, -1e308], vec![-1e308, 1e308]];
    let (p, q) = mixed_nash_2x2(&pay, &pay).unwrap();
    close(p, 0.5, 1e-15, "nash row mix");
    close(q, 0.5, 1e-15, "nash col mix");
}

#[test]
fn proof19_second_order_huge_zeta_omega() {
    use crate::leap11::second_order_metrics;
    // zeta + sqrt(zeta^2-1) overflowed: dominant pole read 0
    // and the metrics refused. True dom ~ omega/(2 zeta) = 0.5.
    let m = second_order_metrics(1e308, 1e308).unwrap();
    rel_close(m.settling_time_2pct, 8.0, 1e-12, "settling huge zeta");
    rel_close(m.rise_time, 4.394_449_154_672_439, 1e-12, "rise huge zeta");
    close(m.overshoot_percent, 0.0, 0.0, "overshoot huge zeta");
}

#[test]
fn proof19_fourier_constant_huge_signal() {
    use crate::leap18::{
        fourier_advection_evolve, fourier_exponential_filter, fourier_heat_evolve,
        fourier_spectral_derivative,
    };
    // Unscaled FFT DC bin 2e308 = inf refused constant signals
    // whose derivative is 0 and evolution is identity.
    let u = [1e308, 1e308];
    let d = fourier_spectral_derivative(&u, std::f64::consts::TAU, 1).unwrap();
    assert_eq!(d, vec![0.0, 0.0]);
    assert_eq!(
        fourier_heat_evolve(&u, std::f64::consts::TAU, 1.0, 1.0).unwrap(),
        u
    );
    assert_eq!(fourier_exponential_filter(&u, 36.0, 2.0).unwrap(), u);
    assert_eq!(
        fourier_advection_evolve(&u, std::f64::consts::TAU, 1.0, 1.0).unwrap(),
        u
    );
}

#[test]
fn proof19_cir_tiny_dt() {
    use crate::leap18::cir_path;
    // exp(-kappa dt) rounds to 1 at dt = 1e-17, so c = 0 and
    // the exact transition refused.
    let path = cir_path(1.0, 1.0, 1.0, 1.0, 1e-17, 1, 42).unwrap();
    assert_eq!(path.len(), 2);
    close(path[1], 1.0, 1e-6, "cir tiny dt step");
}

#[test]
fn proof19_spherical_bessel_j_at_j0_zeros() {
    use crate::leap19::spherical_bessel_j;
    use crate::leap20::spherical_harmonic;
    // Miller normalisation against j0 = sin(x)/x: near sin x = 0
    // the downward recurrence's j0 cancels and j_n inherits its
    // relative error (j2(pi) read 0.210, true 0.304).
    rel_close(
        spherical_bessel_j(2, std::f64::consts::PI).unwrap(),
        0.303_963_550_927_013_3,
        1e-12,
        "j2(pi)",
    );
    rel_close(
        spherical_bessel_j(5, std::f64::consts::TAU).unwrap(),
        0.167_645_301_259_927_66,
        1e-12,
        "j5(2pi)",
    );
    rel_close(
        spherical_bessel_j(2, 100.0 * std::f64::consts::PI).unwrap(),
        -3.039_635_509_270_758_3e-5,
        1e-9,
        "j2(100pi)",
    );
    // sin(theta) recovered from cos(theta) lost theta^2:
    // Y_1^1(1e-8, 0) read -0.0.
    let y = spherical_harmonic(1, 1, 1e-8, 0.0).unwrap();
    rel_close(y.re, -3.454_941_494_713_355e-9, 1e-9, "Y11 tiny theta");
    close(y.im, 0.0, 0.0, "Y11 imag");
}

#[test]
fn proof19_kepler_extremes() {
    use crate::leap20::{kepler_solve_elliptic, kepler_solve_hyperbolic};
    // Plain Newton from +pi diverges for m < 0, e -> 1.
    close(
        kepler_solve_elliptic(-3.0, 0.99).unwrap(),
        -3.070_410_669_117_501_7,
        1e-12,
        "kepler elliptic negative m",
    );
    // 2m/e overflow / e*sinh(h) overflow refused representable H.
    rel_close(
        kepler_solve_hyperbolic(1e308, 2.0).unwrap(),
        709.196_208_642_166_1,
        1e-12,
        "kepler hyperbolic huge m",
    );
    close(
        kepler_solve_hyperbolic(1e308, 1e308).unwrap(),
        0.881_373_587_019_543,
        1e-12,
        "kepler hyperbolic huge e",
    );
    rel_close(
        kepler_solve_hyperbolic(1.0, 1e308).unwrap(),
        1e-308,
        1e-9,
        "kepler hyperbolic tiny H",
    );
}

#[test]
fn proof19_digamma_trigamma_reflection_reduction() {
    use crate::applied::{digamma, trigamma};
    // pi*x formed before reducing x mod 1: at x = -2^51 - 1/2
    // the product's rounding is ~1 rad (cot should be 0).
    rel_close(
        digamma(-2_251_799_813_685_248.5).unwrap(),
        35.350_506_208_557_21,
        1e-12,
        "digamma huge negative half",
    );
    rel_close(
        trigamma(-2_251_799_813_685_248.5).unwrap(),
        9.869_604_401_089_358,
        1e-12,
        "trigamma huge negative half",
    );
    rel_close(
        digamma(-99.999_999_998_999_996).unwrap(),
        -999_996_359.949_004_8,
        1e-12,
        "digamma near pole",
    );
}

#[test]
fn proof19_lambert_w_minus_one_small() {
    use crate::applied::lambert_w_branch;
    // exp(w) underflows and the absolute residual check passes
    // immediately: the asymptotic start was never corrected.
    rel_close(
        lambert_w_branch(-1e-30, -1).unwrap(),
        -73.373_110_313_822_98,
        1e-12,
        "W-1(-1e-30)",
    );
    rel_close(
        lambert_w_branch(-5e-324, -1).unwrap(),
        -751.061_559_539_879_1,
        1e-12,
        "W-1(-5e-324)",
    );
}

#[test]
fn proof19_regularized_gamma_large_a() {
    use crate::applied::{regularized_gamma_p, regularized_gamma_q};
    // Series cap 10_000 silently truncated at a = 9.9e6 (needs
    // ~38k terms, just below the Wilson-Hilferty switch):
    // read 0.49930, true 0.50004.
    close(
        regularized_gamma_p(9.9e6, 9.9e6).unwrap(),
        0.500_042_264_059_982_8,
        1e-9,
        "gamma P large a",
    );
    // Front factor -x + a ln x - lgamma(a) cancels ~1.4e8 terms.
    close(
        regularized_gamma_q(9e6, 9_000_001.0).unwrap(),
        0.499_822_692_330_876,
        1e-10,
        "gamma Q large a",
    );
}
