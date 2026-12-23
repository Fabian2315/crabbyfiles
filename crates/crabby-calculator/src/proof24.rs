//! Proof/depth round 24: hostile and false-ready inputs
//! from the proof23 candidate list (LU pivot-growth
//! false-ready on Wilkinson-type matrices; BiCGSTAB
//! flushed-entry systems and shadow-residual breakdown;
//! spherical Bessel order past 4096) plus adjacent
//! linear-algebra false-ready/false-refusal cases found in
//! the same hunt (singular-matrix condition number, CG
//! recursive-residual acceptance, tiny-row tolerance
//! acceptance, `is_spd` absolute symmetry floor, inverse
//! iteration returning a non-nearest eigenvalue, Rayleigh
//! quotient overflow, exact-sum rounding in norms).
//! Every fix is reproduced by a failing test here first.
//! Expectations are exact (Fraction/mpmath at the
//! represented f64 inputs) unless noted.

#![cfg(test)]

use crate::leap11::*;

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
fn vec_close(got: &[f64], want: &[f64], tol: f64, what: &str) {
    assert_eq!(got.len(), want.len(), "{what}: length");
    for (i, (g, w)) in got.iter().zip(want).enumerate() {
        close(*g, *w, tol, &format!("{what}[{i}]"));
    }
}

// Wilkinson growth matrix W60 with ulp-size diagonal
// perturbations: kappa_1 = 60 exactly (mpmath), but GEPP
// growth 2^59 amplifies the perturbations into O(1)
// inverse errors and the computed condition number read
// 180. The unperturbed integer matrix is exact in f64, so
// the bug needs the perturbations.
#[test]
fn proof24_condition_wilkinson_ulp_perturbed() {
    let n = 60usize;
    let mut a = vec![vec![0.0; n]; n];
    for i in 0..n {
        for j in 0..i {
            a[i][j] = -1.0;
        }
        a[i][i] = 1.0 + (i + 1) as f64 * 2f64.powi(-52);
        a[i][n - 1] = 1.0;
    }
    rel_close(
        condition_number_one(&a).unwrap(),
        60.0,
        1e-9,
        "kappa W60 ulp",
    );
}

// Same growth mechanism with a macroscopic last-column
// perturbation: kappa_1 = 99.62524752475247 (mpmath at the
// represented inputs); GEPP read 94.83.
#[test]
fn proof24_condition_wilkinson_perturbed() {
    let n = 60usize;
    let mut a = vec![vec![0.0; n]; n];
    for i in 0..n {
        for j in 0..i {
            a[i][j] = -1.0;
        }
        a[i][i] = 1.0;
        a[i][n - 1] = 1.0 + 0.01 * i as f64;
    }
    rel_close(
        condition_number_one(&a).unwrap(),
        99.625_247_524_752_47,
        1e-9,
        "kappa W60 pert",
    );
}

// Exactly singular (row3 = row1 + row2): elimination
// rounding leaves a ~1e-16 pivot above the 1e-300 floor,
// so the condition number read 4.23e16 instead of None
// (its documented singular behaviour).
#[test]
fn proof24_condition_exactly_singular() {
    let a = vec![
        vec![-6.0, 1.0, 7.0],
        vec![4.0, 7.0, -3.0],
        vec![-2.0, 8.0, 4.0],
    ];
    assert_eq!(condition_number_one(&a), None);
}

// is_spd symmetry test had an absolute floor (scale
// max(|x|,|y|,1)): a grossly asymmetric tiny matrix
// (upper 10x the diagonal, lower 0) certified SPD because
// Cholesky only reads the lower triangle.
#[test]
fn proof24_is_spd_asymmetric_tiny() {
    assert_eq!(
        is_spd(&vec![vec![1e-12, 1e-11], vec![0.0, 1e-12]]),
        Some(false)
    );
    assert_eq!(
        is_spd(&vec![vec![1e-300, 0.0], vec![1e-299, 1e-300]]),
        Some(false)
    );
}

// Guard: genuinely symmetric tiny/huge SPD matrices still
// certify (passed pre-fix; pins the relative symmetry
// test against over-refusal).
#[test]
fn proof24_is_spd_symmetric_extreme_guard() {
    assert_eq!(
        is_spd(&vec![vec![1e-300, 1e-301], vec![1e-301, 1e-300]]),
        Some(true)
    );
    assert_eq!(
        is_spd(&vec![vec![1e300, 1e299], vec![1e299, 1e300]]),
        Some(true)
    );
}

// CG accepted on the recursive residual alone: after one
// iteration the recursive residual collapsed (53-bit
// scaled dots drop the disparate components) and it
// returned x with true residual 0.5 against tol 1e-12.
// Exact solution [1, -0.5, 7.5e99].
#[test]
fn proof24_cg_disparate_scales() {
    let a = vec![
        vec![2e200, 1e100, 0.0],
        vec![1e100, 2.0, 1e-100],
        vec![0.0, 1e-100, 2e-200],
    ];
    let b = vec![2e200, 1e100, 1e-100];
    let sol = conjugate_gradient_solve(&a, &b, 1e-12, 100).unwrap();
    close(sol.x[0], 1.0, 1e-9, "cg x0");
    close(sol.x[1], -0.5, 1e-9, "cg x1");
    rel_close(sol.x[2], 7.5e99, 1e-9, "cg x2");
}

// CSR CG twin of the above (its doc claims the residual
// is verified before returning; it was not).
#[test]
fn proof24_csr_cg_disparate_scales() {
    let a = vec![
        vec![2e200, 1e100, 0.0],
        vec![1e100, 2.0, 1e-100],
        vec![0.0, 1e-100, 2e-200],
    ];
    let b = vec![2e200, 1e100, 1e-100];
    let csr = CsrMatrix::from_dense(&a).unwrap();
    let sol = csr_conjugate_gradient(&csr, &b, 1e-12, 100).unwrap();
    close(sol.x[0], 1.0, 1e-9, "csr cg x0");
    close(sol.x[1], -0.5, 1e-9, "csr cg x1");
    rel_close(sol.x[2], 7.5e99, 1e-9, "csr cg x2");
}

// CG ||b|| <= tol shortcut returned x = 0 for a 100%
// unsolved tiny system (the false convergence proof22
// removed from BiCGSTAB, left in both CG variants).
#[test]
fn proof24_cg_tiny_rhs_shortcut() {
    let a = vec![vec![1e-320, 0.0], vec![0.0, 1.0]];
    let sol = conjugate_gradient_solve(&a, &[1e-320, 0.0], 1e-12, 100).unwrap();
    vec_close(&sol.x, &[1.0, 0.0], 1e-12, "cg tiny");
    let csr = CsrMatrix::from_dense(&a).unwrap();
    let sol = csr_conjugate_gradient(&csr, &[1e-320, 0.0], 1e-12, 100).unwrap();
    vec_close(&sol.x, &[1.0, 0.0], 1e-12, "csr cg tiny");
}

// CG on a disparate diagonal: recursive residual after
// one iteration hid the unsolved 1e-300 component and it
// returned [0, 1] for the exact solution [1, 1].
#[test]
fn proof24_cg_disparate_diagonal() {
    let a = vec![vec![1e-300, 0.0], vec![0.0, 1e300]];
    let sol = conjugate_gradient_solve(&a, &[1e-300, 1e300], 1e-12, 100).unwrap();
    vec_close(&sol.x, &[1.0, 1.0], 1e-9, "cg diag");
}

// Stationary/BiCGSTAB tolerance met on the original OR
// equilibrated residual: a row scaled below tol is
// effectively unchecked, so x = [1, 0] (equilibrated
// residual 1.0) was accepted for the exact [1, -1].
#[test]
fn proof24_jacobi_tiny_row() {
    let a = vec![vec![1.0, 0.0], vec![1e-320, 1e-320]];
    let sol = jacobi_solve(&a, &[1.0, 0.0], 1e-12, 100).unwrap();
    vec_close(&sol.x, &[1.0, -1.0], 1e-9, "jacobi tiny row");
}

#[test]
fn proof24_bicgstab_tiny_row() {
    let a = vec![vec![1.0, 0.0], vec![1e-320, 1e-320]];
    let sol = bicgstab_solve(&a, &[1.0, 0.0], 1e-12, 100).unwrap();
    vec_close(&sol.x, &[1.0, -1.0], 1e-9, "bicg tiny row");
}

#[test]
fn proof24_gauss_seidel_tiny_row() {
    let a = vec![vec![1e-320, 1e-320], vec![0.0, 1.0]];
    let sol = gauss_seidel_solve(&a, &[0.0, 1.0], 1e-12, 100).unwrap();
    vec_close(&sol.x, &[-1.0, 1.0], 1e-9, "gs tiny row");
    // sor_solve(a, b, omega, tol, max_iter)
    let sol = sor_solve(&a, &[0.0, 1.0], 1.0, 1e-12, 100).unwrap();
    vec_close(&sol.x, &[-1.0, 1.0], 1e-9, "sor tiny row");
}

// BiCGSTAB flushed-entry guard: row equilibration flushes
// the 1e-20 entries, so the (exactly computed)
// equilibrated residual was distrusted; the 1-ulp-accurate
// candidate was rejected and the iteration then broke
// down to None. Exact solution 1 - 1e-328 per component.
#[test]
fn proof24_bicgstab_flushed_entries() {
    let a = vec![vec![1e308, 1e-20], vec![1e-20, 1e308]];
    let sol = bicgstab_solve(&a, &[1e308, 1e308], 1e-12, 100).unwrap();
    vec_close(&sol.x, &[1.0, 1.0], 1e-12, "bicg flushed");
}

// BiCGSTAB shadow-residual breakdown: b^T A b = 0 for
// permutation/rotation matrices, so r_hat . v = 0 on the
// first sweep and the solver refused trivial systems
// instead of restarting with a different shadow residual.
#[test]
fn proof24_bicgstab_shadow_breakdown() {
    let perm = vec![vec![0.0, 1.0], vec![1.0, 0.0]];
    let sol = bicgstab_solve(&perm, &[1.0, 0.0], 1e-12, 100).unwrap();
    vec_close(&sol.x, &[0.0, 1.0], 1e-12, "bicg perm");
    let rot = vec![vec![0.0, 1.0], vec![-1.0, 0.0]];
    let sol = bicgstab_solve(&rot, &[1.0, 0.0], 1e-12, 100).unwrap();
    vec_close(&sol.x, &[0.0, 1.0], 1e-12, "bicg rot");
}

// Inverse iteration's deterministic start [1, 1.1] is (to
// rounding) the eigenvector for lambda = 10 and orthogonal
// to the lambda = 1 eigenvector, so it returned 10 as the
// "eigenvalue nearest shift 0". Eigenvalues of the
// represented matrix are 1 and 10 (trace 11, det 10).
#[test]
fn proof24_inverse_iteration_nearest() {
    let a = vec![
        vec![5.072398190045249, 4.479638009049774],
        vec![4.479638009049774, 5.927601809954751],
    ];
    let (lambda, _x) = inverse_iteration(&a, 0.0, 1e-12, 1000).unwrap();
    close(lambda, 1.0, 1e-9, "inv iter nearest");
    // Guard direction: shift near 10 must still return 10.
    let (lambda, _x) = inverse_iteration(&a, 9.0, 1e-12, 1000).unwrap();
    close(lambda, 10.0, 1e-9, "inv iter near 10");
}

// Rayleigh quotient formed Ax first: Ax overflowed
// although the quotient 1e308 is representable.
#[test]
fn proof24_rayleigh_quotient_overflow() {
    let a = vec![vec![1e308, 0.0], vec![0.0, 1.0]];
    rel_close(
        rayleigh_quotient(&a, &[1e10, 0.0]).unwrap(),
        1e308,
        1e-12,
        "rayleigh overflow",
    );
    rel_close(
        rayleigh_quotient(&a, &[1e200, 1e200]).unwrap(),
        5e307,
        1e-12,
        "rayleigh huge x",
    );
}

// residual_norm precision clamp (2048 bits) rounded a
// representable subnormal residual to 0: exact residual
// is 2^-1060 (the 2^1000 terms cancel).
#[test]
fn proof24_residual_norm_subnormal() {
    let a = vec![vec![2f64.powi(-530), 1.0]];
    let got = residual_norm(&a, &[2f64.powi(-530), 2f64.powi(1000)], &[2f64.powi(1000)]).unwrap();
    // NB: 2f64.powi(-1060) is 1/inf = 0; build 2^-1060 by product.
    assert_eq!(got, 2f64.powi(-530) * 2f64.powi(-530), "residual subnormal");
}

// Exact-sum rounding: sequential f64 sums read 2^53 for
// 2^53 + 1 + 1, so strict dominance certified an equality
// row and the 1/inf norms and Gershgorin radius were
// 2 ulps low.
#[test]
fn proof24_exact_sum_norms() {
    let big = 2f64.powi(53);
    let a = vec![
        vec![big + 2.0, big, 1.0, 1.0],
        vec![0.0, 1.0, 0.0, 0.0],
        vec![0.0, 0.0, 1.0, 0.0],
        vec![0.0, 0.0, 0.0, 1.0],
    ];
    assert_eq!(is_strictly_diagonally_dominant(&a), Some(false));
    assert_eq!(matrix_norm_inf(&vec![vec![big, 1.0, 1.0]]), Some(big + 2.0));
    assert_eq!(
        matrix_norm_one(&vec![vec![big], vec![1.0], vec![1.0]]),
        Some(big + 2.0)
    );
    let discs = gershgorin_discs(&vec![
        vec![0.0, big, 1.0, 1.0],
        vec![0.0, 1.0, 0.0, 0.0],
        vec![0.0, 0.0, 1.0, 0.0],
        vec![0.0, 0.0, 0.0, 1.0],
    ])
    .unwrap();
    assert_eq!(discs[0].1, big + 2.0);
}

// Spherical Bessel order cap 4096: j_4097(4097) and
// y_4097(4097) are ordinary O(1/x) values (scipy/mpmath)
// and every regime is O(n); the cap refused them.
#[test]
fn proof24_spherical_bessel_past_cap() {
    use crate::leap19::{spherical_bessel_j, spherical_bessel_y};
    rel_close(
        spherical_bessel_j(4097, 4097.0).unwrap(),
        0.000_531_652_795_720_352_2,
        1e-9,
        "j4097",
    );
    rel_close(
        spherical_bessel_y(4097, 4097.0).unwrap(),
        -0.000_975_269_441_577_350_6,
        1e-9,
        "y4097",
    );
    rel_close(
        spherical_bessel_j(8192, 8192.0).unwrap(),
        0.000_300_260_344_263_947_97,
        1e-9,
        "j8192",
    );
    rel_close(
        spherical_bessel_y(16384, 16384.0).unwrap(),
        -0.000_304_082_863_278_187_66,
        1e-9,
        "y16384",
    );
}

// Supplement (added with the fixes): Bessel at the new
// cap, and huge-tol acceptance must not false-converge at
// x = 0 (equilibrated residual 1.5 there against tol
// 1e190; the halving guard in tol_met rejects it).
#[test]
fn proof24_supplement_bessel_cap_and_huge_tol() {
    use crate::leap19::{spherical_bessel_j, spherical_bessel_y};
    rel_close(
        spherical_bessel_j(65_536, 65_536.0).unwrap(),
        5.369_788_121_806_589e-5,
        1e-9,
        "j65536",
    );
    rel_close(
        spherical_bessel_y(65_536, 65_536.0).unwrap(),
        -9.515_073_033_708_644e-5,
        1e-9,
        "y65536",
    );
    let a = vec![vec![2e200, 1e200], vec![0.0, 3e200]];
    let sol = bicgstab_solve(&a, &[3e200, 3e200], 1e190, 100).unwrap();
    vec_close(&sol.x, &[1.0, 1.0], 1e-12, "bicg huge tol");
}
