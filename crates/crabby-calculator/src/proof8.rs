//! Proof/depth round 8: hostile and false-ready inputs the
//! earlier rounds left behind — neutral-locale spellings
//! shadowing LANG, spectral/Poisson/heat scale overflow,
//! barycentric and Clenshaw-Curtis magnitude honesty,
//! collocation row equilibration, geometry translation/
//! scaling, GEV/GPD log-space tails and tiny-shape
//! cancellation, EVT fit scale invariance, zero-weight
//! knapsack pruning, Merkle proofs not binding the leaf
//! index, forged suffix arrays, quadratic SHA-256 updates,
//! cylindrical-shell/IDW scale, infinite LM cost dressed
//! as convergence, Frank tau calibration bracket, -0.0
//! duplicates, SDE ensemble overflow, tiny-principal
//! amortisation snap, M/M/c/K throughput cancellation,
//! Routh epsilon scale, quaternion/dual/fuzzy extremes,
//! Banzhaf coalition overflow, non-improving shortest-path
//! overflow, exact-combinatorics intermediate overflow,
//! forged survival curves, and Black-Scholes extremes
//! (the leap8 analogue of proof7's black76 fix). Every fix
//! is reproduced by a failing test here first (the SHA-256
//! test passed functionally pre-fix but took quadratic
//! time; it pins the linear implementation).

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
// strings: neutral C/POSIX locale spellings must not shadow LANG
// ---------------------------------------------------------------------

#[test]
fn proof8_neutral_locale_spellings_fall_through() {
    use crate::strings::Lang;
    // LC_ALL=C.UTF-8 is the neutral locale, exactly like C;
    // it must not stop the search before LANG=es_ES is seen.
    for neutral in ["C.UTF-8", "C.utf8", "POSIX.UTF-8", "c.UTF-8"] {
        let get = |name: &str| match name {
            "LC_ALL" => Some(neutral.to_string()),
            "LANG" => Some("es_ES.UTF-8".to_string()),
            _ => None,
        };
        assert_eq!(Lang::from_env(get), Lang::Es, "neutral {neutral}");
    }
}

// ---------------------------------------------------------------------
// leap18 spectral: non-finite wavenumbers, Poisson mean honesty,
// heat evolution at t=0, barycentric/CC scale overflow
// ---------------------------------------------------------------------

#[test]
fn proof8_fourier_wavenumbers_never_non_finite() {
    use crate::leap18::fourier_wavenumbers;
    // TAU / period overflows: base = inf, mode 0 gives NaN,
    // the rest inf. That was returned as a successful grid.
    assert_eq!(fourier_wavenumbers(4, 5e-324), None);
    assert_eq!(fourier_wavenumbers(4, 1e-308), None);
    let k = fourier_wavenumbers(4, 2.0).unwrap();
    assert!(k.iter().all(|v| v.is_finite()));
}

#[test]
fn proof8_fourier_poisson_tiny_mean_not_dropped() {
    use crate::leap18::fourier_poisson_solve;
    // Mean is 100% of the data scale, but the absolute 1.0
    // floor in the tolerance made 1e-300 look like ~0, so the
    // incompatible RHS was silently mean-dropped.
    assert_eq!(fourier_poisson_solve(&[1e-300, 1e-300], 1.0), None);
    // Opposite extremes: the naive mean sum is inf - inf.
    let u = fourier_poisson_solve(&[1e308, -1e308], std::f64::consts::TAU).unwrap();
    assert!(u.iter().all(|v| v.is_finite()));
    // Zero RHS still solves.
    assert_eq!(
        fourier_poisson_solve(&[0.0, 0.0], 1.0).unwrap(),
        vec![0.0, 0.0]
    );
}

#[test]
fn proof8_fourier_heat_zero_time_is_identity() {
    use crate::leap18::fourier_heat_evolve;
    // alpha * k^2 overflows to inf, inf * t(=0) is NaN, so
    // exp(NaN) poisoned every nonzero mode at t = 0.
    let u = [1.0, 2.0, 3.0, 4.0];
    let out = fourier_heat_evolve(&u, 1.0, 1e308, 0.0).unwrap();
    for (got, want) in out.iter().zip(u) {
        close(*got, want, 1e-12, "heat t=0 identity");
    }
    // Huge alpha with real time damps everything but the mean.
    let out = fourier_heat_evolve(&u, 1.0, 1e308, 1.0).unwrap();
    for got in out {
        close(got, 2.5, 1e-12, "heat fully damped to mean");
    }
}

#[test]
fn proof8_cheb_barycentric_constant_huge_near_node() {
    use crate::leap18::cheb_barycentric_eval;
    // Interpolant of a constant is that constant, but near a
    // node the barycentric weights are ~1e12 and w*u overflowed.
    let u = [1e308; 5];
    let grid = crate::leap18::cheb_lobatto_grid(4).unwrap();
    let got = cheb_barycentric_eval(&u, grid[1] + 1e-12).unwrap();
    rel_close(got, 1e308, 1e-12, "constant interpolant");
    let u = [5e-324; 5];
    let got = cheb_barycentric_eval(&u, grid[1] + 1e-12).unwrap();
    assert_eq!(got, 5e-324);
}

#[test]
fn proof8_clenshaw_curtis_huge_interval_tiny_values() {
    use crate::leap18::clenshaw_curtis_integrate;
    // (b - a) overflows to inf before the tiny values apply,
    // though the integral is ~1e-15.
    let got = clenshaw_curtis_integrate(&[5e-324; 3], -1e308, 1e308).unwrap();
    assert!(got.is_finite() && got > 0.0, "got {got}");
    // Constant 1e-308 over [-1e308, 1e308] integrates to ~2.
    let got = clenshaw_curtis_integrate(&[1e-308; 3], -1e308, 1e308).unwrap();
    rel_close(got, 2.0, 1e-12, "huge interval tiny constant");
}

#[test]
fn proof8_spectral_matvec_cancellation_overflow() {
    use crate::leap18::spectral_matvec;
    // 1e308 - 1e308 = 0, but the products were summed as
    // inf + -inf = NaN and refused.
    let a = vec![vec![1e308, 1e308], vec![1.0, 1.0]];
    let out = spectral_matvec(&a, &[2.0, -2.0]).unwrap();
    assert_eq!(out, vec![0.0, 0.0]);
}

#[test]
fn proof8_collocation_huge_interval_linear_solution() {
    use crate::leap18::cheb_collocation_bvp;
    // u'' = 0 on [-1e150, 1e150], u(-..)=0, u(+..)=2: the
    // interior rows scale as 1/half^2 = 1e-300, below the
    // solver's absolute 1e-14 pivot floor, so a perfectly
    // conditioned (after scaling) system was refused.
    let n = 4;
    let zeros = vec![0.0; n + 1];
    let sol = cheb_collocation_bvp(n, -1e150, 1e150, &zeros, &zeros, &zeros, 0.0, 2.0).unwrap();
    close(sol.u[0], 2.0, 1e-12, "right boundary");
    close(sol.u[n], 0.0, 1e-12, "left boundary");
    close(sol.u[n / 2], 1.0, 1e-9, "midpoint of linear solution");
}

// ---------------------------------------------------------------------
// leap18 geometry scale invariance
// ---------------------------------------------------------------------

#[test]
fn proof8_circumcircle_and_barycentric_scale_invariance() {
    use crate::leap18::{barycentric_coordinates, circumcircle};
    use crate::leap8::Point;
    let p = |x: f64, y: f64| Point { x, y };
    // Tiny triangle: raw squared coordinates / cross products
    // underflow to 0 and the circle was refused.
    let (centre, radius) = circumcircle(p(1e-200, 0.0), p(0.0, 1e-200), p(-1e-200, 0.0)).unwrap();
    close(centre.x, 0.0, 1e-215, "circumcentre x tiny");
    close(centre.y, 0.0, 1e-215, "circumcentre y tiny");
    rel_close(radius, 1e-200, 1e-9, "circumradius tiny");
    // Small triangle far from the origin (inside the 1e9
    // coordinate cap): untranslated a^2 terms cancel away
    // the centre offset.
    let (centre, radius) = circumcircle(p(5e8, 5e8), p(5e8 + 1.0, 5e8), p(5e8, 5e8 + 1.0)).unwrap();
    close(centre.x, 5e8 + 0.5, 1e-6, "circumcentre x far");
    close(centre.y, 5e8 + 0.5, 1e-6, "circumcentre y far");
    rel_close(
        radius,
        std::f64::consts::FRAC_1_SQRT_2,
        1e-9,
        "circumradius far",
    );
    // Barycentric coordinates are scale-invariant; the raw
    // cross products underflowed at 1e-200.
    let s = 1e-200;
    let (a, b, c) =
        barycentric_coordinates(p(0.25 * s, 0.25 * s), p(0.0, 0.0), p(s, 0.0), p(0.0, s)).unwrap();
    close(a, 0.5, 1e-12, "barycentric alpha");
    close(b, 0.25, 1e-12, "barycentric beta");
    close(c, 0.25, 1e-12, "barycentric gamma");
}

// ---------------------------------------------------------------------
// leap18 EVT: CDF direction on overflow, tiny-shape cancellation,
// log-likelihood in log space, fit scale invariance, Hill ratio
// ---------------------------------------------------------------------

#[test]
fn proof8_gev_cdf_overflow_direction() {
    use crate::leap18::GevParams;
    // xi < 0, x far below mu: t overflows to inf, CDF -> 0.
    // The overflow was conflated with "outside support above
    // the endpoint" and returned CDF = 1.
    let g = GevParams {
        mu: 0.0,
        sigma: 1.0,
        xi: -0.5,
    };
    assert_eq!(g.cdf(-1e200), Some(0.0));
    let g = GevParams {
        mu: 0.0,
        sigma: 1.0,
        xi: -1.0,
    };
    // Above the upper endpoint (mu - sigma/xi = 1): CDF = 1.
    assert_eq!(g.cdf(2.0), Some(1.0));
    // xi > 0 below the lower endpoint: CDF = 0; far above: ~1.
    let g = GevParams {
        mu: 0.0,
        sigma: 1.0,
        xi: 1.0,
    };
    assert_eq!(g.cdf(-2.0), Some(0.0));
    close(g.cdf(1e308).unwrap(), 1.0, 1e-12, "gev cdf far above");
}

#[test]
fn proof8_gev_gpd_tiny_shape_quantiles() {
    use crate::leap18::{GevParams, GpdParams};
    // (y^-xi - 1)/xi cancels to 0 for xi ~ 1e-16, erasing the
    // whole Gumbel/exponential limit term.
    for xi in [1e-16, -1e-16, 1e-12] {
        let g = GevParams {
            mu: 10.0,
            sigma: 2.0,
            xi,
        };
        let want = 10.0 - 2.0 * (-0.9f64.ln()).ln();
        close(g.quantile(0.9).unwrap(), want, 1e-9, "gev tiny-xi quantile");
        let d = GpdParams { sigma: 2.0, xi };
        let want = -2.0 * 0.1f64.ln();
        close(d.quantile(0.9).unwrap(), want, 1e-9, "gpd tiny-xi quantile");
        // Return level with tiny shape -> exponential limit.
        let want = 5.0 + 2.0 * 100f64.ln();
        close(
            d.return_level(5.0, 0.1, 1000.0).unwrap(),
            want,
            1e-9,
            "gpd tiny-xi return level",
        );
    }
}

#[test]
fn proof8_gev_log_likelihood_log_space() {
    use crate::leap18::GevParams;
    // Density underflows to 0 (log density is finite ~ -1000),
    // so the likelihood was refused instead of reported.
    let g = GevParams {
        mu: 0.0,
        sigma: 1.0,
        xi: 0.0,
    };
    let ll = g.log_likelihood(&[100.0]).unwrap();
    close(ll, -100.0, 1e-9, "gev loglik far tail");
    // Density overflows for subnormal sigma; log density finite.
    let g = GevParams {
        mu: 0.0,
        sigma: 5e-324,
        xi: 0.0,
    };
    let ll = g.log_likelihood(&[0.0]).unwrap();
    close(ll, -1.0 - (5e-324f64).ln(), 1e-6, "gev loglik tiny sigma");
}

#[test]
fn proof8_evt_fits_and_hill_scale_invariance() {
    use crate::leap18::{gev_fit_pwm, gpd_fit_pwm, hill_tail_index};
    // PWM sums overflow at 1e308 scale though the fit is
    // scale-equivariant.
    let data: Vec<f64> = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 8.0, 10.0]
        .iter()
        .map(|v| v * 1e307)
        .collect();
    let fit = gev_fit_pwm(&data).unwrap();
    let base = gev_fit_pwm(&[1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 8.0, 10.0]).unwrap();
    rel_close(fit.mu, base.mu * 1e307, 1e-9, "gev fit mu scale");
    rel_close(fit.sigma, base.sigma * 1e307, 1e-9, "gev fit sigma scale");
    close(fit.xi, base.xi, 1e-9, "gev fit xi scale-free");
    let exc: Vec<f64> = [0.5, 1.0, 1.5, 2.0, 3.0, 5.0]
        .iter()
        .map(|v| v * 1e307)
        .collect();
    let fit = gpd_fit_pwm(&exc).unwrap();
    let base = gpd_fit_pwm(&[0.5, 1.0, 1.5, 2.0, 3.0, 5.0]).unwrap();
    rel_close(fit.sigma, base.sigma * 1e307, 1e-9, "gpd fit sigma scale");
    close(fit.xi, base.xi, 1e-9, "gpd fit xi scale-free");
    // Hill: x/threshold overflows though ln x - ln threshold
    // is modest.
    let alpha = hill_tail_index(&[1e308, 1e200, 1e100, 5e-324], 2).unwrap();
    // k=2: threshold is sorted[2] = 1e100.
    let want = 2.0 / ((1e308f64).ln() - (1e100f64).ln() + (1e200f64).ln() - (1e100f64).ln());
    rel_close(alpha, want, 1e-12, "hill extreme ratio");
}

// ---------------------------------------------------------------------
// leap21: zero-weight knapsack, Merkle index binding, forged SA,
// SHA-256 large-update work
// ---------------------------------------------------------------------

#[test]
fn proof8_knapsack_zero_weight_items_always_taken() {
    use crate::leap21::binary_knapsack_bb;
    // Fractional bound broke at the first non-fitting item and
    // never counted the zero-weight item behind it, pruning
    // the optimum at the root.
    let (value, chosen, _) = binary_knapsack_bb(&[1, 0], &[10, 1], 0, 100).unwrap();
    assert_eq!(value, 1);
    assert_eq!(chosen, vec![1]);
    let (value, chosen, _) = binary_knapsack_bb(&[5, 0, 5], &[10, 7, 9], 5, 1000).unwrap();
    assert_eq!(value, 17);
    assert!(chosen.contains(&1) && chosen.contains(&0));
}

#[test]
fn proof8_merkle_proof_binds_leaf_index() {
    use crate::leap21::{merkle_inclusion_proof, merkle_root, merkle_verify_inclusion};
    let leaves = vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()];
    let root = merkle_root(&leaves).unwrap();
    let mut proof = merkle_inclusion_proof(&leaves, 0).unwrap();
    assert!(merkle_verify_inclusion(b"a", &proof, &root));
    // Relabelling the same proof to another index must fail:
    // the sibling side flags are determined by the index.
    proof.leaf_index = 1;
    assert!(!merkle_verify_inclusion(b"a", &proof, &root));
    proof.leaf_index = 2;
    assert!(!merkle_verify_inclusion(b"a", &proof, &root));
}

#[test]
fn proof8_lcp_array_forged_suffix_array_refused() {
    use crate::leap21::lcp_array;
    // A permutation that is not the suffix array: Kasai's
    // h-1 step assumes true SA order and returned wrong LCPs.
    assert_eq!(lcp_array(b"aaaa", &[0, 1, 3, 2]), None);
    assert_eq!(lcp_array(b"aaaa", &[3, 2, 1, 0]).unwrap(), vec![0, 1, 2, 3]);
}

#[test]
fn proof8_sha256_large_single_update_matches_chunked() {
    use crate::leap21::{sha256, Sha256};
    // One large update drained 64 bytes at a time from the
    // front of a Vec: quadratic memmove (work bomb at the
    // allowed 16 MiB cap). Correctness pinned against the
    // chunked stream; the fix makes it linear.
    let data = vec![0xabu8; 2 * 1024 * 1024];
    let mut h = Sha256::new();
    for chunk in data.chunks(65_536) {
        h.update(chunk).unwrap();
    }
    assert_eq!(sha256(&data).unwrap(), h.finalize());
}

// ---------------------------------------------------------------------
// leap23 cylindrical shell / IDW scale
// ---------------------------------------------------------------------

#[test]
fn proof8_cylindrical_shell_ratio_overflow() {
    use crate::leap23::{heat_cylindrical_shell, heat_thermal_resistance_cylindrical};
    // r_outer/r_inner = 1e312 overflows before ln, though
    // ln(r_outer)-ln(r_inner) is ~718.
    let r = heat_thermal_resistance_cylindrical(1.0, 1.0, 1e-300, 1e12).unwrap();
    rel_close(
        r,
        (1e12f64.ln() - 1e-300f64.ln()) / std::f64::consts::TAU,
        1e-12,
        "cyl resistance",
    );
    let q = heat_cylindrical_shell(1.0, 1.0, 1e-300, 1e12, r).unwrap();
    rel_close(q, 1.0, 1e-12, "cyl shell heat rate");
}

#[test]
fn proof8_idw_extreme_distances() {
    use crate::leap23::idw_interpolate;
    // Weight (1e-200)^-2 overflows; scaled weights give ~3.
    let got = idw_interpolate(&[vec![1e-200], vec![1.0]], &[3.0, 5.0], &[0.0], 2.0).unwrap();
    close(got, 3.0, 1e-12, "idw near point dominates");
    // All weights underflow at distance 1e200.
    let got = idw_interpolate(&[vec![1e200], vec![2e200]], &[3.0, 5.0], &[0.0], 2.0).unwrap();
    // weights ratio 1 : 1/4 -> (3 + 5/4) / 1.25 = 3.4
    close(got, 3.4, 1e-12, "idw far points");
}

// ---------------------------------------------------------------------
// leap18 reserves: LM inf cost, Frank calibration, -0 duplicates,
// SDE ensemble mean overflow
// ---------------------------------------------------------------------

#[test]
fn proof8_levenberg_infinite_cost_not_converged() {
    use crate::leap18::levenberg_marquardt;
    let r = levenberg_marquardt(
        |_| Some(vec![1e308]),
        |_| Some(vec![vec![0.0]]),
        &[0.0],
        10,
        1e-9,
    );
    assert!(r.is_none(), "inf cost dressed as converged: {r:?}");
}

#[test]
fn proof8_frank_from_tau_actually_calibrates() {
    use crate::leap18::Copula;
    // Bracket capped at theta=200 (tau ~0.98), so tau=0.999
    // silently returned a copula with the wrong tau.
    let c = Copula::frank_from_tau(0.999).unwrap();
    close(
        c.kendall_tau().unwrap(),
        0.999,
        1e-6,
        "frank tau round trip",
    );
    let c = Copula::frank_from_tau(-0.999).unwrap();
    close(c.kendall_tau().unwrap(), -0.999, 1e-6, "frank negative tau");
}

#[test]
fn proof8_negative_zero_duplicates_refused() {
    use crate::leap18::{delaunay_triangulation, voronoi_cells};
    use crate::leap8::Point;
    let p = |x: f64, y: f64| Point { x, y };
    // (0,0) and (-0,0) are the same point; bit-keyed duplicate
    // detection treated them as distinct.
    assert!(voronoi_cells(
        &[p(0.0, 0.0), p(-0.0, 0.0), p(1.0, 1.0)],
        p(-1.0, -1.0),
        p(2.0, 2.0)
    )
    .is_none());
    assert!(
        delaunay_triangulation(&[p(0.0, 0.0), p(-0.0, 0.0), p(1.0, 1.0), p(0.0, 1.0)]).is_none()
    );
}

#[test]
fn proof8_sde_ensemble_mean_overflow() {
    use crate::leap18::sde_terminal_ensemble;
    let e = sde_terminal_ensemble(
        |_, _| Some(0.0),
        |_, _| Some(0.0),
        1e308,
        0.0,
        1.0,
        1,
        2,
        42,
        false,
    )
    .unwrap();
    assert_eq!(e.mean, 1e308);
    assert_eq!(e.variance, 0.0);
}

// ---------------------------------------------------------------------
// leap7-11 batch
// ---------------------------------------------------------------------

#[test]
fn proof8_amortization_tiny_principal_not_snapped() {
    use crate::leap10::amortization_with_extra;
    // Absolute 1e-9 balance snap repaid a 1e-12 loan in
    // month 1 after paying 1/12 of it.
    let s = amortization_with_extra(1e-12, 0.0, 12, 0.0, &[]).unwrap();
    assert_eq!(s.payoff_period, 12);
    rel_close(s.total_paid, 1e-12, 1e-9, "tiny loan total paid");
}

#[test]
fn proof8_mmck_high_load_sojourn_not_zero() {
    use crate::leap10::mmck_queue;
    // prob_blocked rounds to 1, lambda_eff = lambda*(1-p)
    // cancelled to 0 and sojourn/wait were reported as 0.
    let m = mmck_queue(1e100, 1.0, 1, 3).unwrap();
    close(m.mean_in_system, 3.0, 1e-9, "mmck mean in system");
    close(m.mean_sojourn, 3.0, 1e-9, "mmck sojourn");
    close(m.mean_wait, 2.0, 1e-9, "mmck wait");
}

#[test]
fn proof8_routh_scale_invariance() {
    use crate::leap11::routh_rhp_poles;
    assert_eq!(routh_rhp_poles(&[1e-200, 0.0, 1.0, 1.0]), Some(2));
    assert_eq!(routh_rhp_poles(&[1.0, 0.0, 1e200, 1e200]), Some(2));
    assert_eq!(routh_rhp_poles(&[1.0, 6.0, 11.0, 6.0]), Some(0));
}

#[test]
fn proof8_quaternion_extreme_scale() {
    use crate::leap7::Quaternion;
    for s in [1e200, 1e-200] {
        let q = Quaternion::new(s, 0.0, 0.0, 0.0)
            .unwrap()
            .normalized()
            .unwrap();
        close(q.w, 1.0, 1e-12, "quaternion normalized");
        let inv = Quaternion::new(s, 0.0, 0.0, 0.0)
            .unwrap()
            .inverse()
            .unwrap();
        rel_close(inv.w, 1.0 / s, 1e-12, "quaternion inverse");
        let q = Quaternion::from_axis_angle([s, 0.0, 0.0], std::f64::consts::FRAC_PI_2).unwrap();
        close(q.w, std::f64::consts::FRAC_1_SQRT_2, 1e-12, "axis angle w");
        close(q.x, std::f64::consts::FRAC_1_SQRT_2, 1e-12, "axis angle x");
    }
}

#[test]
fn proof8_banzhaf_coalition_overflow() {
    use crate::leap11::banzhaf_indices;
    let idx = banzhaf_indices(&[1e308, 1e308, 1e308], 1.5e308).unwrap();
    for v in idx {
        close(v, 1.0 / 3.0, 1e-12, "banzhaf symmetric");
    }
}

#[test]
fn proof8_shortest_paths_non_improving_overflow() {
    use crate::leap8::{bellman_ford, dijkstra, floyd_warshall, Edge};
    // Relaxing through node 1 overflows, but node 2 already
    // has a finite direct distance; the whole query refused.
    let edges = [
        Edge {
            from: 0,
            to: 1,
            weight: 1e308,
        },
        Edge {
            from: 1,
            to: 2,
            weight: 1e308,
        },
        Edge {
            from: 0,
            to: 2,
            weight: 1.0,
        },
    ];
    assert_eq!(
        dijkstra(3, &edges, 0).unwrap(),
        vec![Some(0.0), Some(1e308), Some(1.0)]
    );
    assert_eq!(
        bellman_ford(3, &edges, 0).unwrap(),
        vec![Some(0.0), Some(1e308), Some(1.0)]
    );
    let fw = floyd_warshall(3, &edges).unwrap();
    assert_eq!(fw[0][2], Some(1.0));
    assert_eq!(fw[0][1], Some(1e308));
}

#[test]
fn proof8_exact_combinatorics_intermediate_overflow() {
    use crate::leap7::{catalan_number, eulerian_number};
    assert_eq!(
        catalan_number(69),
        Some(337_485_502_510_215_975_556_783_793_455_058_624_700u128)
    );
    assert_eq!(eulerian_number(1000, 0), Some(1));
    assert_eq!(eulerian_number(1000, 999), Some(1));
    assert_eq!(eulerian_number(5, 2), Some(66));
}

#[test]
fn proof8_forged_survival_curve_refused() {
    use crate::leap11::{restricted_mean_survival, survival_quantile, SurvivalPoint};
    let forged = [SurvivalPoint {
        time: 1.0,
        at_risk: 1,
        events: 0,
        censored: 0,
        survival: 2.0,
        variance: 0.0,
        cum_hazard: 0.0,
    }];
    // RMST of 3.0 over tau=2 from survival=2.
    assert_eq!(restricted_mean_survival(&forged, 2.0), None);
    let forged = [SurvivalPoint {
        time: -5.0,
        at_risk: 1,
        events: 1,
        censored: 0,
        survival: 0.0,
        variance: 0.0,
        cum_hazard: 0.0,
    }];
    assert_eq!(survival_quantile(&forged, 0.5), None);
}

#[test]
fn proof8_black_scholes_extremes() {
    use crate::leap8::{black_scholes, OptionKind};
    // spot/strike overflows; deep ITM call is worth ~spot.
    let q = black_scholes(OptionKind::Call, 1e308, 5e-324, 0.0, 0.2, 1.0).unwrap();
    rel_close(q.price, 1e308, 1e-12, "bs deep ITM call");
    close(q.delta, 1.0, 1e-12, "bs deep ITM delta");
    let q = black_scholes(OptionKind::Put, 5e-324, 1e308, 0.0, 0.2, 1.0).unwrap();
    rel_close(q.price, 1e308, 1e-12, "bs deep ITM put");
    close(q.delta, -1.0, 1e-12, "bs deep ITM put delta");
    // Huge vol: vol^2 overflowed; limits are spot / strike.
    let q = black_scholes(OptionKind::Call, 100.0, 90.0, 0.0, 1e200, 1.0).unwrap();
    rel_close(q.price, 100.0, 1e-9, "bs huge vol call");
    let q = black_scholes(OptionKind::Put, 100.0, 90.0, 0.0, 1e200, 1.0).unwrap();
    rel_close(q.price, 90.0, 1e-9, "bs huge vol put");
}

#[test]
fn proof8_dual_division_scale() {
    use crate::leap7::Dual;
    // Denominator v^2 overflows: derivative silently 0.
    let q = Dual { v: 1e200, d: 1.0 }
        .div(Dual { v: 1e200, d: 0.0 })
        .unwrap();
    close(q.v, 1.0, 1e-12, "dual div value");
    rel_close(q.d, 1e-200, 1e-12, "dual div derivative");
    // Denominator underflows: representable derivative refused.
    let q = Dual { v: 1.0, d: 1.0 }
        .div(Dual { v: 1e-200, d: 0.0 })
        .unwrap();
    rel_close(q.d, 1e200, 1e-12, "dual div tiny denominator");
}

#[test]
fn proof8_fuzzy_extremes_not_nan() {
    use crate::leap7::{TrapezoidalFuzzy, TriangularFuzzy};
    let c = TrapezoidalFuzzy::new(-1e308, 0.0, 0.0, 1e308)
        .unwrap()
        .centroid();
    close(c, 0.0, 1e292, "trapezoid centroid symmetric");
    let p = TriangularFuzzy::new(0.0, 0.0, 1e308)
        .unwrap()
        .possibility_ge(TriangularFuzzy::new(-1e308, 1e308, 1e308).unwrap());
    close(p, 2.0 / 3.0, 1e-12, "fuzzy possibility");
}
