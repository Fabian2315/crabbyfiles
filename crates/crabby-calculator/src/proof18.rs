//! Proof/depth round 18: hostile and false-ready inputs the
//! earlier rounds left behind (including the proof17 commit's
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
// applied/analysis: beta dx, chi-square / Student-t past the df cap,
// chi-square quantile resolution
// ---------------------------------------------------------------------

#[test]
fn proof18_beta_pdf_disparate_shapes_near_mean() {
    use crate::applied::beta_pdf;
    // p = a/(a+b) rounded to the f64 grid near 1 (spacing
    // 1.1e-16) while the sd is ~1e-16: dx = x - p carried an
    // error of half an sd, so the KL term and the density
    // were off by a large factor. Expectations from the
    // represented f64 a/b/x at 50-digit precision.
    rel_close(
        beta_pdf(0.999_999_999_999_999, 1e17, 100.0).unwrap(),
        3.989_160_737_826_98e15,
        1e-9,
        "beta pdf a>>b near mean",
    );
    // Mirror near 0.
    rel_close(
        beta_pdf(1e-15, 100.0, 1e17).unwrap(),
        3.986_099_680_914_715e15,
        1e-9,
        "beta pdf b>>a near mean",
    );
    rel_close(
        beta_pdf(0.999_999_999_999_996_8, 1e16, 32.0).unwrap(),
        6.986_908_007_039_651e14,
        1e-9,
        "beta pdf a=1e16 b=32 near mean",
    );
}

#[test]
fn proof18_chi_square_quantile_past_df_cap() {
    use crate::applied::chi_square_quantile;
    // The CDF cap df <= 1e6 was inherited through
    // unwrap_or(0.0): every larger df doubled the bracket
    // past 1e15 and refused, although the quantile is ~df.
    rel_close(
        chi_square_quantile(0.5, 1e12).unwrap(),
        999_999_999_999.333_3,
        1e-9,
        "chi2 median df=1e12",
    );
    rel_close(
        chi_square_quantile(0.95, 1e12).unwrap(),
        1_000_002_326_175.444_4,
        1e-9,
        "chi2 q95 df=1e12",
    );
    rel_close(
        chi_square_quantile(0.05, 1e12).unwrap(),
        999_997_673_826.829_7,
        1e-9,
        "chi2 q05 df=1e12",
    );
    // Quantile at the f64 ceiling: median of df = 1e308 is
    // df to representable precision, not a refusal.
    rel_close(
        chi_square_quantile(0.5, 1e308).unwrap(),
        1e308,
        1e-12,
        "chi2 median df=1e308",
    );
}

#[test]
fn proof18_chi_square_quantile_tiny_p() {
    use crate::applied::chi_square_quantile;
    // 200 bisection steps from a bracket of width 2 resolve
    // only ~6e-61 absolute: the df=2 quantile at p=1e-300
    // (-2 ln(1-p) = 2e-300) read ~1e-61.
    rel_close(
        chi_square_quantile(1e-300, 2.0).unwrap(),
        2e-300,
        1e-9,
        "chi2 tiny p df=2",
    );
    rel_close(
        chi_square_quantile(1e-100, 2.0).unwrap(),
        2e-100,
        1e-9,
        "chi2 tiny p df=2 (1e-100)",
    );
}

#[test]
fn proof18_chi_square_cdf_past_df_cap() {
    use crate::analysis::chi_square_cdf;
    // CDF at the mean, df = 1e12: 1/2 + 1/(3 sqrt(pi df))
    // to leading order (Wilson-Hilferty kernel already
    // handles the shape; only the analysis cap refused).
    close(
        chi_square_cdf(1e12, 1e12).unwrap(),
        0.500_000_188_063_3,
        1e-9,
        "chi2 cdf at mean df=1e12",
    );
}

#[test]
fn proof18_student_t_past_df_cap() {
    use crate::analysis::{student_t_cdf, student_t_inverse_cdf};
    // df capped at 1e6 although the t distribution tends to
    // the normal: cdf(1.96, 1e12) differs from Phi(1.96) by
    // ~1.4e-13, and the 0.975 quantile is 1.959964... .
    close(
        student_t_cdf(1.96, 1e12).unwrap(),
        0.975_002_104_851_640_9,
        1e-10,
        "t cdf df=1e12",
    );
    close(
        student_t_cdf(-1.96, 1e12).unwrap(),
        1.0 - 0.975_002_104_851_640_9,
        1e-10,
        "t cdf df=1e12 negative",
    );
    close(
        student_t_inverse_cdf(0.975, 1e12).unwrap(),
        1.959_963_984_540_054,
        1e-9,
        "t inverse df=1e12",
    );
    // Huge df and huge t: tail ~ df/(2 pi) ... Cauchy-like
    // only for df=1; at df=1e12, t=1e6 is 1e6 sigma.
    close(
        student_t_cdf(1e6, 1e12).unwrap(),
        1.0,
        1e-12,
        "t cdf df=1e12 huge t",
    );
}

// ---------------------------------------------------------------------
// leap16: GP posterior variance at a training point, complex roots
// with disparate magnitudes
// ---------------------------------------------------------------------

#[test]
fn proof18_gp_variance_at_training_point() {
    use crate::leap16::{GaussianProcess, GpHyper, GpKernel};
    // var = k_self - ||L^-1 k*||^2 cancelled: with noise_sd
    // 1e-8 the latent variance at the training point is
    // signal^2 noise^2/(signal^2+noise^2) ~ 1e-16, but the
    // subtraction of two ~1 quantities returned 0 or dust
    // several times too large.
    let hyper = GpHyper {
        kernel: GpKernel::SquaredExponential,
        length_scales: vec![1.0],
        signal_sd: 1.0,
        noise_sd: 1e-8,
        mean: 0.0,
    };
    let gp = GaussianProcess::fit_1d(&[0.0], &[1.0], &hyper).unwrap();
    let (_, var) = gp.predict(&[0.0]).unwrap();
    rel_close(var, 1e-16, 1e-6, "gp var at training point");
    // Two well-separated points: same variance at each.
    let gp = GaussianProcess::fit_1d(&[0.0, 10.0], &[1.0, -1.0], &hyper).unwrap();
    let (_, var) = gp.predict(&[10.0]).unwrap();
    rel_close(var, 1e-16, 1e-6, "gp var at second training point");
    // Scaled mirror: signal 1e150, noise 1e142.
    let hyper = GpHyper {
        signal_sd: 1e150,
        noise_sd: 1e142,
        ..hyper
    };
    let gp = GaussianProcess::fit_1d(&[0.0], &[1.0], &hyper).unwrap();
    let (_, var) = gp.predict(&[0.0]).unwrap();
    rel_close(var, 1e284, 1e-6, "gp var scaled");
}

#[test]
fn proof18_complex_roots_disparate_magnitudes() {
    use crate::leap16::{aberth_roots, durand_kerner_roots};
    use crate::numeric::Complex;
    // x^2 - 1e300 x + 1: roots 1e300 and 1e-300. Endpoint
    // balancing cannot help (both endpoints are 1); the
    // coefficient normalisation flushed const and lead to 0
    // and the finder refused representable roots.
    let coeffs = [
        Complex::new(1.0, 0.0).unwrap(),
        Complex::new(-1e300, 0.0).unwrap(),
        Complex::new(1.0, 0.0).unwrap(),
    ];
    for set in [
        aberth_roots(&coeffs, 200).unwrap(),
        durand_kerner_roots(&coeffs, 200).unwrap(),
    ] {
        assert!(set.converged, "not converged: {set:?}");
        assert_eq!(set.roots.len(), 2);
        rel_close(set.roots[0].re, 1e-300, 1e-9, "small root");
        rel_close(set.roots[1].re, 1e300, 1e-12, "large root");
        close(set.roots[0].im, 0.0, 1e-312, "small root im");
        close(set.roots[1].im, 0.0, 1e288, "large root im");
    }
    // Cubic with roots 1e300, 1, 1e-300 (coefficients as
    // represented: const -1, x and x^2 coefficients +-1e300
    // to f64 precision, lead 1).
    let coeffs = [
        Complex::new(-1.0, 0.0).unwrap(),
        Complex::new(1e300, 0.0).unwrap(),
        Complex::new(-1e300, 0.0).unwrap(),
        Complex::new(1.0, 0.0).unwrap(),
    ];
    let set = aberth_roots(&coeffs, 200).unwrap();
    assert!(set.converged, "cubic not converged: {set:?}");
    assert_eq!(set.roots.len(), 3);
    rel_close(set.roots[0].re, 1e-300, 1e-6, "cubic small root");
    rel_close(set.roots[1].re, 1.0, 1e-9, "cubic middle root");
    rel_close(set.roots[2].re, 1e300, 1e-12, "cubic large root");
}

// ---------------------------------------------------------------------
// leap13: Expr Debug / PartialEq recursion
// ---------------------------------------------------------------------

#[test]
fn proof18_expr_debug_partial_eq_deep() {
    use crate::leap13::Expr;
    // Clone/Drop went iterative in proof17, but derived
    // Debug/PartialEq still recursed: a hand-built tree far
    // past MAX_EXPR_DEPTH aborted the process when formatted
    // or compared (e.g. in an assert_eq failure message).
    let mut a = Expr::Var;
    let mut b = Expr::Var;
    let mut c = Expr::int(1);
    for _ in 0..100_000 {
        a = Expr::Neg(Box::new(a));
        b = Expr::Neg(Box::new(b));
        c = Expr::Neg(Box::new(c));
    }
    assert!(a == b);
    assert!(a != c);
    let text = format!("{a:?}");
    assert!(text.starts_with("Neg(Neg(Neg("), "debug head: {:.40}", text);
    // Seeded expectation corrected during the round: the
    // suffix is Var followed by 100k closing parens, so it
    // cannot end with "Var)))".
    assert!(text.contains("Var)"), "debug tail");
    assert!(text.ends_with(")))"), "debug tail parens");
    assert_eq!(text.len(), 100_000 * 5 + 3);
    // Shallow formatting matches the derived form.
    assert_eq!(
        format!(
            "{:?}",
            Expr::Add(Box::new(Expr::Var), Box::new(Expr::int(2)))
        ),
        "Add(Var, Const(Rational { num: 2, den: 1 }))"
    );
}

// ---------------------------------------------------------------------
// leap17: k-means / GMM EM entry cap
// ---------------------------------------------------------------------

#[test]
fn proof18_kmeans_large_entries() {
    use crate::leap17::kmeans;
    // validate_dataset capped entries at 1e100, so the
    // magnitude scaling inside kmeans was unreachable for
    // large data and representable clusterings refused.
    // The y-spread (1) is invisible at 1e200 x-scale, but
    // centroids/inertia must still report it: inertia is
    // 4 * 0.5^2 = 1, not 0.
    let data = vec![
        vec![1e200, 0.0],
        vec![1e200, 1.0],
        vec![-1e200, 0.0],
        vec![-1e200, 1.0],
    ];
    let r = kmeans(&data, 2, 100, 7).unwrap();
    assert_eq!(r.cluster_sizes.iter().sum::<usize>(), 4);
    assert!(r.cluster_sizes.contains(&2));
    let mut centroids = r.centroids.clone();
    centroids.sort_by(|a, b| a[0].partial_cmp(&b[0]).unwrap());
    rel_close(centroids[0][0], -1e200, 1e-12, "kmeans centroid lo x");
    rel_close(centroids[1][0], 1e200, 1e-12, "kmeans centroid hi x");
    close(centroids[0][1], 0.5, 1e-12, "kmeans centroid lo y");
    close(centroids[1][1], 0.5, 1e-12, "kmeans centroid hi y");
    close(r.inertia, 1.0, 1e-9, "kmeans inertia");
}

#[test]
fn proof18_gmm_em_large_entries() {
    use crate::leap17::{gaussian_mixture_em, GmmCovariance};
    // Same 1e100 entry cap in EM validation (prediction was
    // uncapped in proof17, fitting was not). A huge common
    // offset with ordinary spread in the other coordinate
    // is a representable fit.
    let data = vec![
        vec![1e200, 0.0],
        vec![1e200, 1.0],
        vec![1e200, 10.0],
        vec![1e200, 11.0],
    ];
    let r = gaussian_mixture_em(&data, 2, GmmCovariance::Diagonal, 200, 1e-12, 1e-6, 7).unwrap();
    let mut means = r.model.means.clone();
    means.sort_by(|a, b| a[1].partial_cmp(&b[1]).unwrap());
    rel_close(means[0][0], 1e200, 1e-12, "gmm mean lo x");
    rel_close(means[1][0], 1e200, 1e-12, "gmm mean hi x");
    close(means[0][1], 0.5, 1e-6, "gmm mean lo y");
    close(means[1][1], 10.5, 1e-6, "gmm mean hi y");
    assert!(r.log_likelihood.is_finite());
    // Identical huge points, one component: mean is the
    // point, covariance is reg_covar, log-likelihood is
    // -2 * 0.5 * ln(2 pi * 1e-6) for the pair.
    let data = vec![vec![1e200], vec![1e200]];
    let r = gaussian_mixture_em(&data, 1, GmmCovariance::Full, 50, 1e-12, 1e-6, 0).unwrap();
    rel_close(r.model.means[0][0], 1e200, 1e-12, "gmm identical mean");
    rel_close(
        r.model.covariances[0][0][0],
        1e-6,
        1e-9,
        "gmm identical cov",
    );
    close(
        r.log_likelihood,
        -2.0 * 0.5 * (2.0 * std::f64::consts::PI * 1e-6).ln(),
        1e-9,
        "gmm identical ll",
    );
}

// ---------------------------------------------------------------------
// applied/analysis: incomplete beta at huge shapes
// ---------------------------------------------------------------------

#[test]
fn proof18_beta_cdf_huge_shapes() {
    use crate::analysis::f_cdf;
    use crate::applied::beta_cdf;
    // Near the mean with a = b = 1e12 the continued fraction
    // needs O(sqrt(a)) ~ 1e6 terms, past its 20k cap, so a
    // representable CDF refused (the gamma kernel switches
    // to Wilson-Hilferty at 1e7; beta had no such path).
    // sd = sqrt(1/4 / (2e12+1)) ~ 3.5355339059327378e-7, so
    // x = mean + sd has CDF Phi(1) to ~1e-12.
    close(
        beta_cdf(0.5 + 3.535_533_905_932_737_8e-7, 1e12, 1e12).unwrap(),
        0.841_344_746_068_542_9,
        1e-7,
        "beta cdf a=b=1e12 mean+sd",
    );
    close(
        beta_cdf(0.5 - 3.535_533_905_932_737_8e-7, 1e12, 1e12).unwrap(),
        1.0 - 0.841_344_746_068_542_9,
        1e-7,
        "beta cdf a=b=1e12 mean-sd",
    );
    // Same kernel through the F CDF: log F sd is
    // sqrt(2/d1 + 2/d2) = 2e-6, so F = 1 + 4e-6 is ~2 sd.
    close(
        f_cdf(1.0 + 4e-6, 1e12, 1e12).unwrap(),
        0.977_249_868_051_820_8,
        1e-6,
        "f cdf huge df",
    );
}

// ---------------------------------------------------------------------
// leap22: Merton / Asian compensation past CDF underflow and
// rate*years overflow
// ---------------------------------------------------------------------

#[test]
fn proof18_merton_disc_face_compensation() {
    use crate::leap22::merton_credit;
    // d2 = -40: N(d2) ~ 3.7e-350 underflows f64 (and the
    // +-40 clamp zeroes it), but disc_face = e^800 in scaled
    // arithmetic compensates: disc_face * N(d2) ~ 0.00997,
    // half the equity. Equity read double its true value.
    let asset = 200.0f64.exp();
    let m = merton_credit(asset, 20.0, 1.0, -800.0, 1.0).unwrap();
    rel_close(m.equity, 0.009_930_280_460_025_72, 1e-9, "merton equity");
    rel_close(m.debt, asset, 1e-12, "merton debt");
    close(m.distance_to_default, -40.0, 1e-9, "merton d2");
    close(m.default_probability, 1.0, 1e-12, "merton default prob");
}

#[test]
fn proof18_asian_rate_years_overflow() {
    use crate::leap22::{geometric_asian_option, ExoticKind};
    // rate * years overflowed inside mean_log / discount
    // although the discounted forward mean is spot (div 0)
    // and the call is worth ~spot.
    let q = geometric_asian_option(ExoticKind::Call, 1.0, 1.0, 1e308, 0.0, 0.2, 2.0, 1).unwrap();
    rel_close(q.price, 1.0, 1e-12, "asian call rate overflow");
    rel_close(q.delta, 1.0, 1e-12, "asian call delta rate overflow");
    let q = geometric_asian_option(ExoticKind::Put, 1.0, 1.0, 1e308, 0.0, 0.2, 2.0, 1).unwrap();
    close(q.price, 0.0, 1e-300, "asian put rate overflow");
    // Huge total volatility with rate * years past f64:
    // call tends to the discounted forward mean = spot.
    let q = geometric_asian_option(ExoticKind::Call, 1.0, 1.0, 1e200, 0.0, 0.2, 1e200, 1).unwrap();
    rel_close(q.price, 1.0, 1e-12, "asian call huge vol rate overflow");
    let q = geometric_asian_option(ExoticKind::Put, 1.0, 1.0, 1e200, 0.0, 0.2, 1e200, 1).unwrap();
    close(q.price, 0.0, 1e-300, "asian put huge vol rate overflow");
}
