//! Proof/depth round 20: hostile and false-ready inputs the
//! earlier rounds left behind (including the proof19 commit's
//! candidate list). Every fix is reproduced by a failing test
//! here first. Expectations are mpmath (50-digit) values at
//! the represented f64 inputs unless noted.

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
// leap16: Aberth/Durand-Kerner false-ready `converged` (proof19
// candidate). The stopping rule was correction < 1e-12*(1+|z|):
// an absolute 1e-12 floor, so a root at 1e-16 next to one at
// 1e16 "converged" while still ~1e-12 away, with max_residual
// 0.55 on x(x^2 - 1e16 x + 1). Converged must mean the roots
// actually solve the polynomial, at their own magnitudes.
// ---------------------------------------------------------------------

#[test]
fn proof20_aberth_disparate_roots_not_false_ready() {
    use crate::leap16::real_poly_complex_roots;
    // Roots 0, ~1e-16, ~1e16.
    let set = real_poly_complex_roots(&[0.0, 1.0, -1e16, 1.0], 500).unwrap();
    assert!(set.converged, "{set:?}");
    assert_eq!(set.roots.len(), 3);
    close(set.roots[0].re, 0.0, 1e-25, "zero root");
    rel_close(set.roots[1].re, 1e-16, 1e-9, "small root");
    rel_close(set.roots[2].re, 1e16, 1e-12, "large root");
    for r in &set.roots {
        close(r.im, 0.0, 1e-12 * (1.0 + r.re.abs()), "root imag");
    }
}

#[test]
fn proof20_durand_kerner_disparate_roots_not_false_ready() {
    use crate::leap16::durand_kerner_roots;
    use crate::numeric::Complex;
    let coeffs: Vec<Complex> = [0.0, 1.0, -1e16, 1.0]
        .iter()
        .map(|c| Complex::new(*c, 0.0).unwrap())
        .collect();
    let set = durand_kerner_roots(&coeffs, 2000).unwrap();
    assert!(set.converged, "{set:?}");
    rel_close(set.roots[1].re, 1e-16, 1e-9, "dk small root");
    rel_close(set.roots[2].re, 1e16, 1e-12, "dk large root");
}

#[test]
fn proof20_dk_small_root_without_zero_factor() {
    use crate::leap16::durand_kerner_roots;
    use crate::numeric::Complex;
    // x^2 - 1e18 x + 1: roots ~1e-18 and ~1e18; the tiny
    // root was resolved only to the absolute 1e-12 floor.
    let coeffs: Vec<Complex> = [1.0, -1e18, 1.0]
        .iter()
        .map(|c| Complex::new(*c, 0.0).unwrap())
        .collect();
    let set = durand_kerner_roots(&coeffs, 2000).unwrap();
    assert!(set.converged, "{set:?}");
    rel_close(set.roots[0].re, 1e-18, 1e-9, "tiny root");
    rel_close(set.roots[1].re, 1e18, 1e-12, "huge root");
}

#[test]
fn proof20_aberth_double_zero_root() {
    use crate::leap16::real_poly_complex_roots;
    // x^2 (x^2 - 1e12 x + 1): roots 0, 0, ~1e-12, ~1e12.
    let set = real_poly_complex_roots(&[0.0, 0.0, 1.0, -1e12, 1.0], 2000).unwrap();
    assert!(set.converged, "{set:?}");
    assert_eq!(set.roots.len(), 4);
    close(set.roots[0].re, 0.0, 1e-20, "zero root a");
    close(set.roots[1].re, 0.0, 1e-20, "zero root b");
    rel_close(set.roots[2].re, 1e-12, 1e-9, "small root");
    rel_close(set.roots[3].re, 1e12, 1e-12, "large root");
}

// ---------------------------------------------------------------------
// leap19: sine/cosine integral asymptotic switch at x = 8
// (proof19 candidate). The optimally truncated asymptotic
// series at x = 8 still has a ~3e-4 smallest term, so Si/Ci
// jumped by ~1e-4 relative just past the switch while the
// series side is accurate to ~1e-14 there.
// ---------------------------------------------------------------------

#[test]
fn proof20_sine_integral_past_switch() {
    use crate::leap19::sine_integral;
    rel_close(
        sine_integral(8.5).unwrap(),
        1.629_597_099_590_385_6,
        1e-12,
        "Si(8.5)",
    );
    rel_close(
        sine_integral(10.0).unwrap(),
        1.658_347_594_218_874,
        1e-12,
        "Si(10)",
    );
    rel_close(
        sine_integral(12.0).unwrap(),
        1.504_971_241_526_373_4,
        1e-12,
        "Si(12)",
    );
    rel_close(
        sine_integral(15.0).unwrap(),
        1.618_194_443_708_368_7,
        1e-12,
        "Si(15)",
    );
    rel_close(
        sine_integral(20.0).unwrap(),
        1.548_241_701_043_439_8,
        1e-12,
        "Si(20)",
    );
    rel_close(
        sine_integral(25.0).unwrap(),
        1.531_482_550_999_961_3,
        1e-12,
        "Si(25)",
    );
    rel_close(
        sine_integral(-10.0).unwrap(),
        -1.658_347_594_218_874,
        1e-12,
        "Si(-10)",
    );
}

#[test]
fn proof20_cosine_integral_past_switch() {
    use crate::leap19::cosine_integral;
    rel_close(
        cosine_integral(8.5).unwrap(),
        0.099_431_358_573_421_92,
        1e-12,
        "Ci(8.5)",
    );
    rel_close(
        cosine_integral(10.0).unwrap(),
        -0.045_456_433_004_455_37,
        1e-12,
        "Ci(10)",
    );
    rel_close(
        cosine_integral(12.0).unwrap(),
        -0.049_780_006_884_113_68,
        1e-12,
        "Ci(12)",
    );
    rel_close(
        cosine_integral(15.0).unwrap(),
        0.046_278_677_674_360_44,
        1e-12,
        "Ci(15)",
    );
    rel_close(
        cosine_integral(20.0).unwrap(),
        0.044_419_820_845_353_32,
        1e-12,
        "Ci(20)",
    );
    rel_close(
        cosine_integral(25.0).unwrap(),
        -0.006_848_597_179_702_591,
        1e-12,
        "Ci(25)",
    );
}

// ---------------------------------------------------------------------
// applied: distribution tails (proof19 candidates).
// - student_t_pdf formed t*t for df < 32: overflow zeroed
//   representable densities at huge t.
// - chi_square_quantile bisected on the CDF, which saturates
//   to exactly 1 in the far upper tail, so p -> 1 quantiles
//   stopped at the saturation point instead of the quantile.
// - triangular helpers scaled coordinates by max(|a|,|b|),
//   collapsing a narrow support at a huge offset, and formed
//   (b-a)(c-a) products that over/underflow at extreme widths.
// - pareto/cauchy/laplace pdfs zeroed representable subnormal
//   densities (ratio underflow, pi*gamma / 2b overflow).
// - bessel_j0/j1 formed pi*x in the asymptotic prefactor:
//   overflow at x ~ 1e308 zeroed a ~1e-154 result.
// ---------------------------------------------------------------------

#[test]
fn proof20_student_t_pdf_huge_t_small_df() {
    use crate::applied::student_t_pdf;
    rel_close(
        student_t_pdf(1e100, 0.5).unwrap(),
        1.603_504_877_071_114_5e-151,
        1e-12,
        "t pdf df.5",
    );
    rel_close(
        student_t_pdf(1e200, 0.5).unwrap(),
        1.603_504_877_071_114_6e-301,
        1e-12,
        "t pdf df.5 huge",
    );
    rel_close(
        student_t_pdf(1e100, 2.0).unwrap(),
        1e-300,
        1e-9,
        "t pdf df2",
    );
    rel_close(
        student_t_pdf(1e50, 5.0).unwrap(),
        4.745_083_622_781_178e-299,
        1e-12,
        "t pdf df5",
    );
    rel_close(
        student_t_pdf(2e154, 1.0).unwrap(),
        7.957_747_154_594_766e-310,
        1e-9,
        "t pdf df1 subnormal",
    );
    rel_close(
        student_t_pdf(-1e120, 1.5).unwrap(),
        5.656_278_648_024_37e-301,
        1e-12,
        "t pdf df1.5",
    );
}

#[test]
fn proof20_chi_square_quantile_upper_tail() {
    use crate::applied::chi_square_quantile;
    // p is the largest f64 below 1; df = 2 quantile is
    // -2 ln(1-p) = 73.4736..., CDF bisection saturated ~72.
    rel_close(
        chi_square_quantile(1.0 - 1.110_223_024_625_156_5e-16, 2.0).unwrap(),
        73.473_601_139_354_2,
        1e-12,
        "chi2 q df2 p->1",
    );
    rel_close(
        chi_square_quantile(1.0 - 1e-15, 2.0).unwrap(),
        69.079_151_984_681_76,
        1e-12,
        "chi2 q df2",
    );
    rel_close(
        chi_square_quantile(1.0 - 1e-14, 10.0).unwrap(),
        88.633_278_956_241_96,
        1e-12,
        "chi2 q df10",
    );
    rel_close(
        chi_square_quantile(1.0 - 1e-15, 100.0).unwrap(),
        256.637_541_548_863_14,
        1e-12,
        "chi2 q df100",
    );
    rel_close(
        chi_square_quantile(1.0 - 1e-13, 1.0).unwrap(),
        55.366_413_692_625_03,
        1e-12,
        "chi2 q df1",
    );
}

#[test]
fn proof20_triangular_narrow_support_huge_offset() {
    use crate::applied::{triangular_cdf, triangular_pdf, triangular_quantile};
    // Support [1e16, 1e16+6], mode at the right end: scaling
    // by 1e16 rounded the width 6 to 2 ulps of 1 and read
    // CDF 0.04 at x = 1e16+2 instead of (2/6)^2 = 1/9.
    let (a, b) = (1e16, 1e16 + 6.0);
    rel_close(
        triangular_cdf(a + 2.0, a, b, b).unwrap(),
        1.0 / 9.0,
        1e-12,
        "tri cdf narrow",
    );
    rel_close(
        triangular_cdf(a + 4.0, a, b, b).unwrap(),
        4.0 / 9.0,
        1e-12,
        "tri cdf narrow 4",
    );
    // Mode inside: CDF at mode = (c-a)/(b-a) = 4/10.
    rel_close(
        triangular_cdf(a + 4.0, a, a + 10.0, a + 4.0).unwrap(),
        0.4,
        1e-12,
        "tri cdf at mode",
    );
    rel_close(
        triangular_pdf(b, a, b, b).unwrap(),
        1.0 / 3.0,
        1e-12,
        "tri pdf narrow peak",
    );
    // Quantile p = 1/9 is a+2 exactly.
    close(
        triangular_quantile(1.0 / 9.0, a, b, b).unwrap(),
        a + 2.0,
        1.0,
        "tri quantile narrow",
    );
}

#[test]
fn proof20_triangular_extreme_width() {
    use crate::applied::{triangular_cdf, triangular_pdf, triangular_quantile};
    // Narrow support at another huge offset (spacing 4 at
    // 3e16): CDF at a+4 on [a, a+12] mode-right is (4/12)^2.
    let (a, b) = (3e16, 3e16 + 12.0);
    rel_close(
        triangular_cdf(a + 4.0, a, b, b).unwrap(),
        1.0 / 9.0,
        1e-12,
        "tri cdf narrow 3e16",
    );
    rel_close(
        triangular_pdf(b, a, b, b).unwrap(),
        1.0 / 6.0,
        1e-12,
        "tri pdf narrow 3e16",
    );
    close(
        triangular_quantile(1.0 / 9.0, a, b, b).unwrap(),
        a + 4.0,
        2.0,
        "tri q narrow 3e16",
    );
    // Extreme widths (guards: scaling already handled these,
    // the difference/ratio rewrite must not regress them).
    rel_close(
        triangular_pdf(1e-200, 0.0, 2e-200, 1e-200).unwrap(),
        1e200,
        1e-12,
        "tri pdf tiny width",
    );
    rel_close(
        triangular_pdf(1e200, 0.0, 2e200, 1e200).unwrap(),
        1e-200,
        1e-12,
        "tri pdf huge width",
    );
    rel_close(
        triangular_cdf(0.0, -1e308, 1e308, 0.0).unwrap(),
        0.5,
        1e-12,
        "tri cdf wide",
    );
    rel_close(
        triangular_pdf(0.0, -1e308, 1e308, 0.0).unwrap(),
        1e-308,
        1e-12,
        "tri pdf wide",
    );
    rel_close(
        triangular_quantile(0.5, 0.0, 2e200, 1e200).unwrap(),
        1e200,
        1e-12,
        "tri q huge width",
    );
}

#[test]
fn proof20_pareto_pdf_ratio_underflow() {
    use crate::applied::pareto_pdf;
    // xm/x underflows to 0, but (xm/x)^alpha with tiny alpha
    // is 0.24 and the density is a representable subnormal.
    rel_close(
        pareto_pdf(1e308, 1e-308, 0.001).unwrap(),
        2.421_029_046_736_178e-312,
        1e-9,
        "pareto subnormal",
    );
    rel_close(
        pareto_pdf(1e200, 1e-200, 0.002).unwrap(),
        3.169_786_384_922_227e-204,
        1e-12,
        "pareto tiny ratio",
    );
    // Huge alpha with x near xm: (xm/x) rounds before powf,
    // shifting alpha*ln(xm/x) by ~alpha*eps.
    rel_close(
        pareto_pdf(1.0 + 1e-14, 1.0, 1e14).unwrap(),
        3.681_735_965_958_846e13,
        1e-9,
        "pareto huge alpha",
    );
}

#[test]
fn proof20_cauchy_laplace_pdf_huge_scale() {
    use crate::applied::{cauchy_pdf, laplace_pdf};
    // pi*gamma and 2b overflowed: densities at the centre are
    // representable subnormals, not 0.
    rel_close(
        cauchy_pdf(0.0, 0.0, 1e308).unwrap(),
        3.183_098_861_837_907e-309,
        1e-9,
        "cauchy huge gamma",
    );
    rel_close(
        cauchy_pdf(1.7e308, 0.0, 1.7e308).unwrap(),
        9.362_055_475_993_844e-310,
        1e-9,
        "cauchy huge gamma dx",
    );
    rel_close(
        laplace_pdf(0.0, 0.0, 1e308).unwrap(),
        5e-309,
        1e-9,
        "laplace huge b",
    );
    rel_close(
        laplace_pdf(1.5e308, 0.0, 1.5e308).unwrap(),
        1.226_264_803_904_808e-309,
        1e-9,
        "laplace huge b dx",
    );
}

#[test]
fn proof20_bessel_j_huge_argument() {
    use crate::applied::{bessel_j0, bessel_j1};
    rel_close(
        bessel_j0(1.7e308).unwrap(),
        9.012_558_816_461_17e-156,
        1e-12,
        "J0(1.7e308)",
    );
    rel_close(
        bessel_j1(1.7e308).unwrap(),
        -6.052_764_636_079_422e-155,
        1e-12,
        "J1(1.7e308)",
    );
    rel_close(
        bessel_j0(1e308).unwrap(),
        -2.470_656_412_079_008e-155,
        1e-12,
        "J0(1e308)",
    );
    rel_close(
        bessel_j1(1e308).unwrap(),
        7.586_687_955_241_801e-155,
        1e-12,
        "J1(1e308)",
    );
    rel_close(
        bessel_j0(-5e307).unwrap(),
        -9.619_048_512_940_36e-155,
        1e-12,
        "J0(-5e307)",
    );
    // J1 is odd: J1(-5e307) = -J1(5e307) = +5.898...e-155.
    rel_close(
        bessel_j1(-5e307).unwrap(),
        5.898_971_111_915_715e-155,
        1e-12,
        "J1(-5e307)",
    );
}

// ---------------------------------------------------------------------
// leap20: orthogonal-polynomial / orbital cancellation
// (proof19 candidates).
// - legendre_p_and_deriv divided n(P_{n-1} - x P_n) by
//   1 - x^2: both factors cancel near x = +-1.
// - jacobi_p formed alpha+beta, k+alpha-1 etc. directly:
//   near alpha,beta = -1 the small quantities alpha+1,
//   beta+1, alpha+beta+2 lost most of their digits.
// - barker_solve Cardano cube roots cancel for small |m|.
// - vis_viva formed 2/r - 1/a: cancellation as r -> 2a.
// ---------------------------------------------------------------------

#[test]
fn proof20_legendre_deriv_near_endpoint() {
    use crate::leap20::legendre_p_and_deriv;
    let (_, d) = legendre_p_and_deriv(10, 1.0 - 1e-12).unwrap();
    rel_close(d, 54.999_999_998_515_03, 1e-12, "P10' near 1");
    let (_, d) = legendre_p_and_deriv(20, 1.0 - 1e-10).unwrap();
    rel_close(d, 209.999_997_805_499_83, 1e-12, "P20' near 1");
    let (_, d) = legendre_p_and_deriv(10, 1.0 - 1e-13).unwrap();
    rel_close(d, 54.999_999_999_851_45, 1e-12, "P10' nearer 1");
    let (_, d) = legendre_p_and_deriv(30, 1.0 - 1e-13).unwrap();
    rel_close(d, 464.999_999_989_208_65, 1e-12, "P30' near 1");
    let (_, d) = legendre_p_and_deriv(15, -1.0 + 1e-13).unwrap();
    rel_close(d, 119.999_999_999_285_78, 1e-12, "P15' near -1");
}

#[test]
fn proof20_jacobi_near_minus_one() {
    use crate::leap20::jacobi_p;
    rel_close(
        jacobi_p(2, -1.0 + 1e-12, -1.0 + 2e-12, 0.3).unwrap(),
        -0.227_500_000_000_348_74,
        1e-12,
        "jacobi n2 near -1",
    );
    rel_close(
        jacobi_p(3, -1.0 + 1e-11, -1.0 + 3e-11, -0.4).unwrap(),
        0.168_000_000_007_58,
        1e-12,
        "jacobi n3 near -1",
    );
    rel_close(
        jacobi_p(2, -1.0 + 1e-13, -1.0 + 5e-13, 0.0).unwrap(),
        -0.250_000_000_000_075,
        1e-12,
        "jacobi n2 nearer -1",
    );
    rel_close(
        jacobi_p(5, -1.0 + 2e-12, -1.0 + 7e-12, 0.2).unwrap(),
        0.130_560_000_000_062_2,
        1e-12,
        "jacobi n5 near -1",
    );
}

#[test]
fn proof20_barker_small_m() {
    use crate::leap20::barker_solve;
    rel_close(barker_solve(1e-12).unwrap(), 1e-12, 1e-12, "barker 1e-12");
    rel_close(barker_solve(1e-9).unwrap(), 1e-9, 1e-12, "barker 1e-9");
    rel_close(
        barker_solve(-3e-11).unwrap(),
        -3e-11,
        1e-12,
        "barker -3e-11",
    );
    rel_close(
        barker_solve(1e-7).unwrap(),
        9.999_999_999_999_662e-8,
        1e-12,
        "barker 1e-7",
    );
    rel_close(
        barker_solve(0.001).unwrap(),
        0.000_999_999_666_667,
        1e-12,
        "barker 1e-3",
    );
}

#[test]
fn proof20_vis_viva_near_apoapsis() {
    use crate::leap20::vis_viva;
    rel_close(
        vis_viva(1.0, 2.0 - 1e-12, 1.0).unwrap(),
        7.071_382_115_905_07e-7,
        1e-12,
        "vis near 2a",
    );
    rel_close(
        vis_viva(1.0, 2.0 - 1e-14, 1.0).unwrap(),
        7.068_241_373_080_881e-8,
        1e-12,
        "vis nearer 2a",
    );
    rel_close(
        vis_viva(2.0, 4.0 - 4e-13, 2.0).unwrap(),
        3.162_769_269_465_236e-7,
        1e-12,
        "vis mu2 near 2a",
    );
    rel_close(
        vis_viva(3.0, 2e16 - 4.0, 1e16).unwrap(),
        2.449_489_742_783_178e-16,
        1e-12,
        "vis huge near 2a",
    );
}

// ---------------------------------------------------------------------
// leap10/11/12: finance / iterative / time-series scaling
// (proof19 candidates).
// - apr_with_fees bracketed the monthly rate at 100%: fees
//   close to principal imply far higher APRs and it refused.
// - bicgstab_solve used raw dot products: rho under/overflowed
//   at extreme b scales (CG already used scaled dots).
// - ewma_volatility scaled by the global max return: an early
//   tiny return before a huge one flushed the seeded variance
//   to 0, zeroing the early volatility path.
// ---------------------------------------------------------------------

#[test]
fn proof20_apr_with_fees_near_principal() {
    use crate::leap10::apr_with_fees;
    rel_close(
        apr_with_fees(1000.0, 0.0, 12, 999.0).unwrap(),
        100_000.0,
        1e-9,
        "apr fees 999/1000",
    );
    rel_close(
        apr_with_fees(1000.0, 5.0, 12, 990.0).unwrap(),
        10_272.897_814_598_443,
        1e-12,
        "apr fees 990",
    );
    rel_close(
        apr_with_fees(100.0, 0.0, 1, 99.9).unwrap(),
        1_198_800.0,
        1e-9,
        "apr 1mo fees",
    );
    rel_close(
        apr_with_fees(10_000.0, 10.0, 360, 9999.0).unwrap(),
        105_308.588_410_655_85,
        1e-12,
        "apr fees 9999",
    );
}

#[test]
fn proof20_bicgstab_tiny_rhs() {
    use crate::leap11::bicgstab_solve;
    // Nonsymmetric A, b at 1e-200: rho = b.b underflowed to 0
    // and the solver refused a trivially representable x.
    let a = vec![vec![2.0, 1.0], vec![0.0, 3.0]];
    let sol = bicgstab_solve(&a, &[3e-200, 3e-200], 1e-210, 100).unwrap();
    rel_close(sol.x[0], 1e-200, 1e-12, "bicgstab tiny x0");
    rel_close(sol.x[1], 1e-200, 1e-12, "bicgstab tiny x1");
}

#[test]
fn proof20_bicgstab_huge_rhs() {
    use crate::leap11::bicgstab_solve;
    let a = vec![vec![2.0, 1.0], vec![0.0, 3.0]];
    let sol = bicgstab_solve(&a, &[3e200, 3e200], 1e190, 100).unwrap();
    rel_close(sol.x[0], 1e200, 1e-12, "bicgstab huge x0");
    rel_close(sol.x[1], 1e200, 1e-12, "bicgstab huge x1");
    // Huge matrix entries with O(1) solution.
    let a = vec![vec![2e200, 1e200], vec![0.0, 3e200]];
    let sol = bicgstab_solve(&a, &[3e200, 3e200], 1e190, 100).unwrap();
    rel_close(sol.x[0], 1.0, 1e-12, "bicgstab huge A x0");
    rel_close(sol.x[1], 1.0, 1e-12, "bicgstab huge A x1");
}

#[test]
fn proof20_ewma_tiny_before_huge() {
    use crate::leap12::ewma_volatility;
    let out = ewma_volatility(&[1e-200, 1e200, 1e-200], 0.94).unwrap();
    rel_close(out[0], 1e-200, 1e-12, "ewma seed tiny");
    rel_close(out[1], 1e-200, 1e-12, "ewma before huge");
    rel_close(out[2], 2.449_489_742_783_179e199, 1e-12, "ewma after huge");
    let out = ewma_volatility(&[5e-324, 1e308, 5e-324], 0.94).unwrap();
    rel_close(out[0], 5e-324, 0.01, "ewma subnormal seed");
    rel_close(out[1], 5e-324, 0.01, "ewma subnormal before huge");
    rel_close(out[2], 2.449_489_742_783_179e307, 1e-12, "ewma after 1e308");
}

// ---------------------------------------------------------------------
// analysis/numeric/leap11: more proof19 candidates.
// - lognormal_cdf formed ln(x) - mu in f64: at mu = 100 the
//   spacing of ln(x) is 1.4e-14, so a tiny sigma amplified
//   that rounding into a wrong z.
// - interpolate_barycentric used the common-scaled f64
//   weights: a weight >~1074 binades below the largest
//   flushed to 0 and dropped its node from the interpolant.
// - solve_dense (behind pade_approximant) refused pivots
//   below an absolute 1e-300: a uniformly tiny-scaled system
//   is not singular.
// ---------------------------------------------------------------------

#[test]
fn proof20_lognormal_cdf_tiny_sigma_large_mu() {
    use crate::analysis::lognormal_cdf;
    // x = e^100 (1 + 1e-12) as represented; z = 1.00013...
    let x = (100.0f64).exp() * (1.0 + 1e-12);
    rel_close(
        lognormal_cdf(x, 100.0, 1e-12).unwrap(),
        0.841_376_650_682_168_2,
        1e-9,
        "lognormal mu100",
    );
    let x = (-100.0f64).exp() * (1.0 - 2e-12);
    rel_close(
        lognormal_cdf(x, -100.0, 1e-12).unwrap(),
        0.022_758_402_623_058_29,
        1e-9,
        "lognormal mu-100",
    );
    let x = (500.0f64).exp() * (1.0 + 5e-13);
    rel_close(
        lognormal_cdf(x, 500.0, 5e-13).unwrap(),
        0.841_369_496_312_470_2,
        1e-9,
        "lognormal mu500",
    );
}

#[test]
fn proof20_barycentric_clustered_nodes() {
    use crate::numeric::interpolate_barycentric;
    // y = x^2 through (0,0), (5e-324, ~0), (1,1): value at
    // 1/2 is 1/4, but the third weight flushed to 0 against
    // the ~1/5e-324 cluster weights and the value read 0.
    let v = interpolate_barycentric(&[0.0, 5e-324, 1.0], &[0.0, 0.0, 1.0], 0.5).unwrap();
    rel_close(v, 0.25, 1e-12, "barycentric cluster");
    // y = [1, 1, 2] through the same nodes: the interpolant
    // is 1 - eps*x + x^2/(1-eps) ~ 1 + x^2, so 1.25 at 1/2.
    let v = interpolate_barycentric(&[0.0, 5e-324, 1.0], &[1.0, 1.0, 2.0], 0.5).unwrap();
    rel_close(v, 1.25, 1e-12, "barycentric cluster linear");
}

#[test]
fn proof20_pade_tiny_taylor_scale() {
    use crate::leap11::pade_approximant;
    // [1/1] Pade of 1e-320 e^x: den = [1, -1/2] regardless
    // of the overall scale; the absolute pivot floor refused.
    let (num, den) = pade_approximant(&[1e-320, 1e-320, 5e-321], 1, 1).unwrap();
    rel_close(den[0], 1.0, 1e-12, "pade tiny den0");
    rel_close(den[1], -0.5, 1e-9, "pade tiny den1");
    rel_close(num[0], 1e-320, 1e-9, "pade tiny num0");
    rel_close(num[1], 5e-321, 1e-9, "pade tiny num1");
    // Huge scale likewise.
    let (num, den) = pade_approximant(&[1e308, 1e308, 5e307], 1, 1).unwrap();
    rel_close(den[1], -0.5, 1e-12, "pade huge den1");
    rel_close(num[1], 5e307, 1e-12, "pade huge num1");
}
