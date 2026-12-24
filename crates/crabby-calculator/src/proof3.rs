//! Proof/depth round 3: hostile and false-ready inputs in the
//! leap modules (7-23) and matrix/agent surfaces that rounds
//! 1-2 did not cover: Huffman bit-packing truncation, integer
//! `abs`/`-1` panics at type minima, allocation before cap
//! checks, overflowed denominators/tolerances certifying wrong
//! answers, and unscaled Jacobi/Householder at extreme
//! magnitudes.

#![cfg(test)]

fn close(got: f64, want: f64, tol: f64, what: &str) {
    assert!(
        (got - want).abs() <= tol,
        "{what}: got {got}, want {want} (tol {tol})"
    );
}

// ---------- leap8: Huffman packing ----------

#[test]
fn proof3_huffman_deep_codes_round_trip() {
    use crate::leap8::{huffman_decode, huffman_encode};
    // Fibonacci frequencies over 28 symbols force a 27-bit
    // deepest code. The packing accumulator held only u32
    // while cur_bits could reach 7 + 27 = 34, truncating the
    // top bits: decode returned Some with wrong bytes.
    let mut counts = vec![1usize, 1];
    while counts.len() < 28 {
        let n = counts.len();
        counts.push(counts[n - 1] + counts[n - 2]);
    }
    // Prefix three copies of a short-code symbol so the deep
    // code starts mid-byte, then the rarest symbol.
    let mut data: Vec<u8> = vec![26, 26, 26, 0];
    counts[26] -= 3;
    counts[0] -= 1;
    for (sym, &count) in counts.iter().enumerate() {
        data.extend(std::iter::repeat_n(sym as u8, count));
    }
    let encoded = huffman_encode(&data).expect("encode");
    let max_len = encoded.codes.iter().map(|c| c.2).max().unwrap();
    assert!(max_len >= 25, "expected deep code, got {max_len}");
    let back = huffman_decode(&encoded).expect("decode");
    assert_eq!(back.len(), data.len());
    assert_eq!(back, data);
}

// ---------- integer minima panics ----------

#[test]
fn proof3_integer_minima_do_not_panic() {
    use crate::leap10::periodic_cf_value;
    use crate::leap7::Dual;
    use crate::leap9::{RatPoly, SiDimension};
    // n - 1 overflowed for n = i32::MIN. At x = 1 the exact
    // derivative is i32::MIN itself.
    let d = Dual::variable(1.0).unwrap().powi(i32::MIN).unwrap();
    assert_eq!((d.v, d.d), (1.0, i32::MIN as f64));
    assert!(Dual::variable(2.0).unwrap().powi(i32::MIN).is_some());
    // n.abs() overflowed; -e overflowed for e = i8::MIN.
    assert!(SiDimension::LENGTH.pow(i32::MIN).is_none());
    let weird = SiDimension([-128, 0, 0, 0, 0, 0, 0]);
    assert_eq!(weird.format(), "1/m^128");
    assert!(weird.mul(SiDimension::LENGTH).is_none());
    // numerator().abs() overflowed for i128::MIN.
    let poly = RatPoly::from_ints(&[i128::MIN, 1]).unwrap();
    assert!(poly.rational_root().is_none());
    // gcd_i128 abs() overflowed when p normalised to
    // i128::MIN. The value is a0 + sqrt(2); any normalised
    // (p + sqrt(d)) / q form with q > 0 is acceptable.
    let v = periodic_cf_value(-(1i128 << 126) + 1, &[2]).expect("periodic cf huge a0");
    assert!(v.q > 0 && v.d > 0, "{v:?}");
}

// ---------- allocation before cap ----------

#[test]
fn proof3_pagerank_caps_before_allocating() {
    use crate::leap10::pagerank;
    // The teleport vector was allocated before the node cap
    // was checked: usize::MAX panicked on capacity overflow,
    // 10M nodes allocated 80 MB just to be refused.
    assert!(pagerank(usize::MAX, &[], 0.85).is_none());
    assert!(pagerank(10_000_000, &[], 0.85).is_none());
    assert!(pagerank(3, &[(0, 1), (1, 2), (2, 0)], 0.85).is_some());
}

// ---------- overflowed tolerance/denominator lies ----------

#[test]
fn proof3_availability_extremes() {
    use crate::leap11::availability;
    // mtbf + mttr overflowed to inf, so equal huge values
    // reported availability 0 instead of 1/2.
    assert_eq!(availability(1e308, 1e308), Some(0.5));
    assert_eq!(availability(1.7e308, 1.7e308), Some(0.5));
    close(availability(99.0, 1.0).unwrap(), 0.99, 1e-15, "avail");
    assert_eq!(availability(1e308, 0.0), Some(1.0));
    assert_eq!(availability(5e-324, 5e-324), Some(0.5));
}

#[test]
fn proof3_in_core_overflowed_total_is_not_efficient() {
    use crate::leap11::in_core;
    // Allocation total overflowed to inf and the tolerance
    // 1e-9 * (1 + |total|) overflowed with it, so the
    // efficiency check `inf > inf` passed vacuously.
    assert_eq!(
        in_core(&[0.0, 0.0, 0.0, 0.0], 2, &[1e308, 1e308]),
        Some(false)
    );
    // A genuinely efficient huge allocation still passes:
    // v({1}) = v({2}) = 0, v(N) = 1.7e308 split evenly.
    assert_eq!(
        in_core(&[0.0, 0.0, 0.0, 1.7e308], 2, &[8.5e307, 8.5e307]),
        Some(true)
    );
    assert_eq!(in_core(&[0.0, 0.0, 0.0, 10.0], 2, &[5.0, 5.0]), Some(true));
    assert_eq!(in_core(&[0.0, 0.0, 0.0, 10.0], 2, &[4.0, 5.0]), Some(false));
}

#[test]
fn proof3_is_spd_asymmetry_at_extremes() {
    use crate::leap11::is_spd;
    // Symmetry diff and its tolerance both overflowed to
    // inf, so a grossly asymmetric matrix certified SPD
    // (Cholesky only reads the lower triangle).
    assert_eq!(
        is_spd(&[vec![1.7e308, -1e308], vec![1e308, 1.7e308]]),
        Some(false)
    );
    assert_eq!(
        is_spd(&[vec![1.7e308, 1e308], vec![1e308, 1.7e308]]),
        Some(true)
    );
    assert_eq!(is_spd(&[vec![2.0, 1.0], vec![1.0, 2.0]]), Some(true));
    assert_eq!(is_spd(&[vec![1.0, 2.0], vec![2.0, 1.0]]), Some(false));
}

// ---------- derivative_of finite invariant ----------

#[test]
fn proof3_derivative_of_refuses_non_finite_closure() {
    use crate::leap7::{derivative_of, Dual};
    // gradient_of/directional_derivative finiteness-check the
    // closure result; derivative_of handed back (NaN, inf).
    assert!(derivative_of(
        |_| Some(Dual {
            v: f64::NAN,
            d: f64::INFINITY
        }),
        1.0
    )
    .is_none());
    let (v, d) = derivative_of(|x| x.mul(x), 3.0).unwrap();
    assert_eq!((v, d), (9.0, 6.0));
}

// ---------- numeric: unscaled Jacobi / Householder ----------

#[test]
fn proof3_symmetric_eigen_extreme_scale() {
    use crate::numeric::Matrix;
    // Symmetrisation (a + b) / 2 overflowed to inf, making
    // scale and tolerance inf, so Jacobi "converged"
    // instantly and returned the diagonal as eigenvalues.
    let m = Matrix::from_rows(&[&[1e308, 1e308], &[1e308, -1e308]]).unwrap();
    let e = m.symmetric_eigen().expect("eigen huge");
    let want = std::f64::consts::SQRT_2 * 1e308;
    close(e.values[0] / want, 1.0, 1e-12, "eigen max");
    close(e.values[1] / want, -1.0, 1e-12, "eigen min");
    // Tiny scale: eigenvalues are +-sqrt(2)e-308, not zero.
    let m = Matrix::from_rows(&[&[1e-308, 1e-308], &[1e-308, -1e-308]]).unwrap();
    let e = m.symmetric_eigen().expect("eigen tiny");
    let want = std::f64::consts::SQRT_2 * 1e-308;
    close(e.values[0] / want, 1.0, 1e-12, "eigen tiny max");
    close(e.values[1] / want, -1.0, 1e-12, "eigen tiny min");
    // Ordinary case unchanged.
    let m = Matrix::from_rows(&[&[2.0, 1.0], &[1.0, 2.0]]).unwrap();
    let e = m.symmetric_eigen().unwrap();
    close(e.values[0], 3.0, 1e-12, "eigen 3");
    close(e.values[1], 1.0, 1e-12, "eigen 1");
}

#[test]
fn proof3_qr_extreme_scale_is_triangular() {
    use crate::numeric::Matrix;
    // Column norm overflowed to inf, the reflector was
    // skipped, and qr returned Q = I, R = A (not triangular)
    // as a successful decomposition.
    let m = Matrix::from_rows(&[&[1.7e308, 0.0], &[1.7e308, 0.0]]).unwrap();
    // R[0][0] = -||col|| would overflow f64 (2.4e308): the
    // honest answer is refusal, not a fake decomposition.
    // (If qr returns Some, R must be triangular and finite.)
    if let Some((q, r)) = m.qr() {
        assert_eq!(r.get(1, 0), Some(0.0));
        for i in 0..2 {
            for j in 0..2 {
                assert!(q.get(i, j).unwrap().is_finite());
                assert!(r.get(i, j).unwrap().is_finite());
            }
        }
    }
    // Representable huge case: R diag ~1.41e308.
    let m = Matrix::from_rows(&[&[1e308, 0.0], &[1e308, 1.0]]).unwrap();
    let (q, r) = m.qr().expect("qr representable");
    assert_eq!(r.get(1, 0), Some(0.0));
    close(
        r.get(0, 0).unwrap().abs() / (std::f64::consts::SQRT_2 * 1e308),
        1.0,
        1e-12,
        "qr r00",
    );
    // Q orthogonal: columns unit norm.
    let n0 = q.get(0, 0).unwrap().hypot(q.get(1, 0).unwrap());
    close(n0, 1.0, 1e-12, "qr q col norm");
    // Tiny scale still decomposes.
    let m = Matrix::from_rows(&[&[1e-308, 0.0], &[1e-308, 0.0]]).unwrap();
    let (_q, r) = m.qr().expect("qr tiny");
    assert_eq!(r.get(1, 0), Some(0.0));
    close(
        r.get(0, 0).unwrap().abs() / (std::f64::consts::SQRT_2 * 1e-308),
        1.0,
        1e-12,
        "qr tiny r00",
    );
}

// ---------- leap18: bivariate normal saturation ----------

#[test]
fn proof3_bivariate_normal_saturated_argument() {
    use crate::leap18::bivariate_normal_cdf;
    // (k - rho*x) / s overflowed to inf for rho near 1, the
    // inner CDF refused inf, and unwrap_or(0.0) turned a
    // saturated 1 into 0: P(X<=0, Y<=1e308) came back 0.
    close(
        bivariate_normal_cdf(0.0, 1e308, 0.999999999).unwrap(),
        0.5,
        1e-9,
        "biv saturated k",
    );
    close(
        bivariate_normal_cdf(1e308, 1e308, 0.999999999).unwrap(),
        1.0,
        1e-9,
        "biv both huge",
    );
    close(
        bivariate_normal_cdf(0.0, 0.0, 0.5).unwrap(),
        1.0 / 3.0,
        1e-8, // inner CDF is the documented ~1e-7 approximation
        "biv origin",
    );
    close(
        bivariate_normal_cdf(0.0, -1e308, -0.999999999).unwrap(),
        0.0,
        1e-12,
        "biv saturated negative",
    );
}

// ---------- batch 2: struct-literal panics, scale eps ----------

#[test]
fn proof3_struct_literal_invariants_do_not_panic() {
    use crate::leap11::{CsrMatrix, PidController, TransferFunction};
    // den = [0] is type 1 with no s coefficient: len - 2
    // underflowed.
    let tf = TransferFunction {
        num: vec![1.0],
        den: vec![0.0],
    };
    assert_eq!(tf.velocity_constant(), None);
    // Corrupt CSR (row_ptr too short) panicked in get/to_dense.
    let csr = CsrMatrix {
        rows: 1,
        cols: 1,
        row_ptr: vec![],
        col_idx: vec![],
        values: vec![],
    };
    assert_eq!(csr.get(0, 0), None);
    assert!(csr.to_dense().is_empty());
    assert_eq!(csr.matvec(&[1.0]), None);
    assert_eq!(csr.diagonal(), None);
    assert!(csr.transpose().is_none());
    assert_eq!(csr.density(), 0.0);
    // Mutated PID limits (out_min > out_max) panicked in clamp.
    let mut pid = PidController::new(1.0, 0.0, 0.0, 1.0, -1.0, 1.0).unwrap();
    pid.out_min = 10.0;
    pid.out_max = 0.0;
    assert_eq!(pid.step(1.0, 0.0), None);
    let mut pid = PidController::new(1.0, 0.0, 0.0, 1.0, -1.0, 1.0).unwrap();
    assert_eq!(pid.step(0.5, 0.0), Some(0.5));
}

#[test]
fn proof3_simplex_scale_invariance() {
    use crate::leap7::{simplex_max, LpStatus};
    // Absolute eps = 1e-9: a tiny constraint coefficient read
    // as no constraint (Unbounded), a tiny objective read as
    // zero (Optimal at x = 0).
    let s = simplex_max(&[1.0], &[vec![1e-12]], &[1.0]).unwrap();
    assert_eq!(s.status, LpStatus::Optimal);
    close(s.x[0] / 1e12, 1.0, 1e-9, "simplex tiny coeff x");
    let s = simplex_max(&[1e-12], &[vec![1.0]], &[1.0]).unwrap();
    assert_eq!(s.status, LpStatus::Optimal);
    close(s.x[0], 1.0, 1e-12, "simplex tiny objective x");
    close(s.objective, 1e-12, 1e-24, "simplex tiny objective");
    // Shadow price past f64 range must refuse, not return inf
    // inside an Optimal solution.
    assert!(simplex_max(&[1e308], &[vec![2e-9]], &[2e-9]).is_none());
    // Ordinary problem unchanged: max 3x+2y, x+y<=4, x<=2.
    let s = simplex_max(&[3.0, 2.0], &[vec![1.0, 1.0], vec![1.0, 0.0]], &[4.0, 2.0]).unwrap();
    assert_eq!(s.status, LpStatus::Optimal);
    close(s.objective, 10.0, 1e-9, "simplex ordinary");
}

#[test]
fn proof3_max_flow_tiny_capacity() {
    use crate::leap10::{max_flow, FlowEdge};
    // Absolute eps = 1e-12 erased a 1e-13 capacity arc and
    // the reachable set falsely certified a min cut.
    let f = max_flow(
        2,
        &[FlowEdge {
            from: 0,
            to: 1,
            capacity: 1e-13,
        }],
        0,
        1,
    )
    .unwrap();
    close(f.value, 1e-13, 1e-25, "tiny flow value");
    assert_eq!(f.reachable, vec![true, false]);
    close(f.flows[0], 1e-13, 1e-25, "tiny flow carried");
}

#[test]
fn proof3_geometry_extremes() {
    use crate::leap8::{closest_pair, polygon_area_abs, Point};
    let p = |x: f64, y: f64| Point::new(x, y).unwrap();
    // Shoelace cancellation far from origin: 2x2 square at
    // (1e16, 1e16) reported area 0.
    let sq = [
        p(1e16, 1e16),
        p(1e16 + 2.0, 1e16),
        p(1e16 + 2.0, 1e16 + 2.0),
        p(1e16, 1e16 + 2.0),
    ];
    close(polygon_area_abs(&sq).unwrap(), 4.0, 1e-9, "far square area");
    // A far pair's squared distance overflowed and refused
    // the whole closest-pair query.
    let (d, i, j) = closest_pair(&[p(0.0, 0.0), p(1.0, 0.0), p(1e308, 1e308)]).unwrap();
    assert_eq!((d, i, j), (1.0, 0, 1));
    // Point distance itself: hypot, not sqrt of squares.
    close(
        p(0.0, 0.0).distance(p(1e308, 1e308)) / (std::f64::consts::SQRT_2 * 1e308),
        1.0,
        1e-12,
        "huge distance",
    );
}

#[test]
fn proof3_stirling_near_diagonal() {
    use crate::leap7::{stirling_first_unsigned, stirling_second};
    // Intermediate DP entries overflowed although the answer
    // is small: S(100,100) = 1, S(100,99) = C(100,2) = 4950.
    assert_eq!(stirling_second(100, 100), Some(1));
    assert_eq!(stirling_second(100, 99), Some(4950));
    assert_eq!(stirling_first_unsigned(100, 100), Some(1));
    assert_eq!(stirling_first_unsigned(100, 99), Some(4950));
    assert_eq!(stirling_second(10, 3), Some(9330));
    assert_eq!(stirling_first_unsigned(6, 2), Some(274));
}

#[test]
fn proof3_fuzzy_extremes() {
    use crate::leap7::TriangularFuzzy;
    let f = TriangularFuzzy::new(-1e308, 1e308, 1e308).unwrap();
    close(f.membership(0.0), 0.5, 1e-12, "fuzzy membership mid");
    let (lo, hi) = f.alpha_cut(0.5).unwrap();
    assert!(lo.is_finite() && hi.is_finite(), "alpha cut {lo} {hi}");
    close(lo, 0.0, 1e292, "fuzzy alpha lo");
    assert_eq!(TriangularFuzzy::crisp(1e308).unwrap().centroid(), 1e308);
    close(
        TriangularFuzzy::new(0.0, 1.0, 2.0).unwrap().centroid(),
        1.0,
        1e-15,
        "fuzzy centroid",
    );
}

#[test]
fn proof3_level_payment_tiny_rate() {
    use crate::leap10::level_payment;
    // (1 + r)^months rounded to exactly 1.0 for tiny r and
    // the payment was refused; it is ~principal/months.
    let p = level_payment(1200.0, 1e-13, 12).expect("tiny rate payment");
    close(p, 100.0, 1e-9, "tiny rate payment value");
    close(
        level_payment(100_000.0, 6.0, 360).unwrap(),
        599.5505251527524,
        1e-6,
        "ordinary payment",
    );
    assert_eq!(level_payment(1200.0, 0.0, 12), Some(100.0));
}

// ---------- batch 3: leap12-23 panics and false-ready ----------

#[test]
fn proof3_leap_panics() {
    use crate::leap15::{ntt, ntt_convolution};
    use crate::leap19::min_cost_flow;
    use crate::leap21::gf2_poly_is_irreducible;
    use crate::leap22::{DecisionTreeClassifier, TreeParams};
    // cost.abs() overflowed on i64::MIN.
    assert!(min_cost_flow(2, &[(0, 1, 1, i64::MIN)], 0, 1, 1).is_none());
    // 1u64 << m overflowed for degree m >= 64 (input within cap).
    let mut p = vec![0u8; 512];
    p[0] = 1;
    p[511] = 1;
    assert_eq!(gf2_poly_is_irreducible(&p), Some(false));
    // Label usize::MAX overflowed m + 1 class counting.
    assert!(
        DecisionTreeClassifier::fit(&[vec![0.0]], &[usize::MAX], TreeParams::default(), 1)
            .is_none()
    );
    // Length-1 NTT shifted a u32 by 32.
    assert_eq!(ntt(&[5], false), Some(vec![5]));
    assert_eq!(ntt_convolution(&[5], &[7]), Some(vec![35]));
}

#[test]
fn proof3_gp_underflowed_variance_refuses() {
    use crate::leap16::{GaussianProcess, GpHyper, GpKernel};
    // signal_var underflowed to 0 and the jitter loop could
    // never progress: fit hung forever. Since proof23 the
    // fit is normalised by signal_sd and succeeds; the
    // preserved contract is termination with an honest
    // interpolating prediction.
    let hyper = GpHyper {
        kernel: GpKernel::SquaredExponential,
        length_scales: vec![1.0],
        signal_sd: 1e-200,
        noise_sd: 0.0,
        mean: 0.0,
    };
    let gp = GaussianProcess::fit_1d(&[0.0], &[1.0], &hyper).unwrap();
    assert_eq!(gp.predict(&[0.0]).unwrap(), (1.0, 0.0));
}

#[test]
fn proof3_bspline_forged_struct() {
    use crate::leap16::BSpline;
    let bad = BSpline {
        degree: 0,
        knots: vec![],
        control: vec![],
    };
    assert_eq!(bad.domain(), (0.0, 0.0));
    assert!(!bad.is_clamped());
    assert!(bad.eval(0.0).is_none());
    assert!(bad.find_span(0.0).is_none());
    let bad2 = BSpline {
        degree: 5,
        knots: vec![0.0, 1.0],
        control: vec![(0.0, 0.0)],
    };
    assert!(bad2.eval(0.5).is_none());
    assert!(bad2.derivative_curve().is_none());
    assert!(bad2.insert_knot(0.5).is_none());
}

#[test]
fn proof3_a_star_inconsistent_heuristic() {
    use crate::leap19::a_star_search;
    // Admissible but inconsistent heuristic: node 2 was
    // closed via the expensive edge, then its predecessor
    // updated without reopening, so reported cost (15) did
    // not match the returned path's cost (14).
    let (cost, path) = a_star_search(
        4,
        &[(0, 2, 5.0), (0, 1, 4.0), (1, 2, 0.0), (2, 3, 10.0)],
        0,
        3,
        &[14.0, 10.0, 0.0, 0.0],
    )
    .unwrap();
    assert_eq!(cost, 14.0);
    assert_eq!(path, vec![0, 1, 2, 3]);
}

#[test]
fn proof3_section_polygon_far_from_origin() {
    use crate::leap23::section_polygon;
    // Raw line-integral moments cancelled catastrophically
    // for a unit square at (1e6, 1e6): i_x read 21.08.
    let s = section_polygon(&[
        (1e6, 1e6),
        (1e6 + 1.0, 1e6),
        (1e6 + 1.0, 1e6 + 1.0),
        (1e6, 1e6 + 1.0),
    ])
    .unwrap();
    close(s.area, 1.0, 1e-12, "section area");
    close(s.centroid_x, 1e6 + 0.5, 1e-9, "section cx");
    close(s.i_x, 1.0 / 12.0, 1e-12, "section ix");
    close(s.i_y, 1.0 / 12.0, 1e-12, "section iy");
    close(s.i_xy, 0.0, 1e-12, "section ixy");
}

#[test]
fn proof3_project_simplex_extremes() {
    use crate::leap15::project_simplex;
    // Cumsum overflowed: projection returned the input
    // unchanged, sum 2e308 instead of radius 1.
    let out = project_simplex(&[1e308, 1e308], 1.0).unwrap();
    close(out[0], 0.5, 1e-12, "simplex proj 0");
    close(out[1], 0.5, 1e-12, "simplex proj 1");
    let out = project_simplex(&[1e308, -1e308], 1.0).unwrap();
    close(out[0], 1.0, 1e-12, "simplex proj mixed 0");
    close(out[1], 0.0, 1e-12, "simplex proj mixed 1");
    let out = project_simplex(&[0.2, 0.9, -0.1], 1.0).unwrap();
    close(out.iter().sum(), 1.0, 1e-12, "simplex proj sum");
}

#[test]
fn proof3_gauss_kronrod_huge_interval() {
    use crate::leap14::gauss_kronrod;
    // mid = 0.5*(a+b) overflowed to inf; every node was inf
    // and 1/x read 0 with error estimate 0.
    let q = gauss_kronrod(|x| 1.0 / x, 1e308, 1.7e308, 1e-12).unwrap();
    close(q.value, 1.7f64.ln(), 1e-9, "kronrod ln ratio");
}

#[test]
fn proof3_hmm_backward_and_optimizer_bounds() {
    use crate::leap12::{differential_evolution, Hmm};
    // Last beta row 1/scales was never finiteness-checked.
    let hmm = Hmm::new(vec![1.0], vec![vec![1.0]], vec![vec![1.0]]).unwrap();
    assert!(hmm.backward(&[0], &[1e-320]).is_none());
    // random_point lo + u*(hi-lo) overflowed the box width:
    // returned optimum x = inf, outside the bounds.
    let opt = differential_evolution(&mut |_| 0.0, &[(-1e308, 1e308)], 7, 100).unwrap();
    assert!(
        opt.x[0].is_finite() && opt.x[0].abs() <= 1e308,
        "{:?}",
        opt.x
    );
}

#[test]
fn proof3_tape_vjp_and_affine_enclosure() {
    use crate::leap14::Tape;
    use crate::leap15::AffineForm;
    // Seed accumulation into a leaf adjoint was unchecked:
    // vjp returned [inf] as success.
    let mut tape = Tape::new();
    let a = tape.var(1.0).unwrap();
    assert!(tape.vjp(&[a, a], &[1e308, 1e308], &[a]).is_none());
    // add_const bypassed the finite-enclosure check.
    let f = AffineForm::variable(0, 0.0, 1e308).unwrap();
    assert!(f.add_const(1e308).is_none());
}

// ---------- batch 4: strict parsing, cancellation ----------

#[test]
fn proof3_dimacs_trailing_garbage_refused() {
    use crate::leap17::cnf_from_dimacs;
    // "Strict" parser skipped everything after `%`, including
    // a second header and garbage tokens.
    assert!(cnf_from_dimacs("p cnf 1 1\n1 0\n%\ngarbage tokens here\n").is_none());
    assert!(cnf_from_dimacs("p cnf 1 1\n1 0\n%\np cnf 9 9\n").is_none());
    assert!(cnf_from_dimacs("p cnf 1 1\n1 0 % trailing\n").is_none());
    // A clean end marker (and blank lines / comments) loads.
    assert!(cnf_from_dimacs("c hi\np cnf 1 1\n1 0\n%\n\n").is_some());
    assert!(cnf_from_dimacs("p cnf 1 1\n1 0\n").is_some());
}

#[test]
fn proof3_expr_negated_min_constant() {
    use crate::leap13::Expr;
    use crate::numeric::Rational;
    // -(i128::MIN) has no i128 negation; simplify kept the
    // un-negated coefficient and changed the value.
    let min = Expr::Const(Rational::from_int(i128::MIN));
    let e = Expr::Add(Box::new(Expr::Neg(Box::new(min.clone()))), Box::new(min));
    assert_eq!(e.eval(0.0), Some(0.0));
    assert_eq!(e.simplify().eval(0.0), Some(0.0));
    let e2 = Expr::Sub(
        Box::new(Expr::int(0)),
        Box::new(Expr::Const(Rational::from_int(i128::MIN))),
    );
    let want = -(i128::MIN as f64);
    assert_eq!(e2.simplify().eval(0.0), Some(want));
}

#[test]
fn proof3_gev_tiny_shape() {
    use crate::leap18::GevParams;
    // Gamma-difference cancellation: variance at xi = 1e-8
    // read -6.66 instead of the Gumbel pi^2/6; mean at
    // xi = 1e-16 lost the Euler-Mascheroni term entirely.
    let g = GevParams {
        mu: 0.0,
        sigma: 1.0,
        xi: 1e-8,
    };
    close(
        g.variance().unwrap(),
        std::f64::consts::PI.powi(2) / 6.0,
        1e-6,
        "gev var tiny xi",
    );
    let g = GevParams {
        mu: 0.0,
        sigma: 1.0,
        xi: 1e-16,
    };
    close(
        g.mean().unwrap(),
        0.5772156649015329,
        1e-9,
        "gev mean tiny xi",
    );
    close(
        g.variance().unwrap(),
        std::f64::consts::PI.powi(2) / 6.0,
        1e-9,
        "gev var tinier xi",
    );
    let g = GevParams {
        mu: 0.0,
        sigma: 1.0,
        xi: 0.1,
    };
    assert!(g.variance().unwrap() > 0.0);
}

#[test]
fn proof3_copula_extreme_parameters() {
    use crate::leap18::Copula;
    // Large theta approaches comonotonicity: C(.5,.5) -> .5,
    // not 0 (Clayton overflow) or 1 (Gumbel overflow).
    close(
        Copula::Clayton { theta: 1e6 }.cdf(0.5, 0.5).unwrap(),
        0.5,
        1e-6, // true value is 0.5 * 2^(-1/theta)
        "clayton large theta",
    );
    close(
        Copula::Gumbel { theta: 1e6 }.cdf(0.5, 0.5).unwrap(),
        0.5,
        1e-6, // true value is exp(-ln2 * 2^(1/theta))
        "gumbel large theta",
    );
    // Tiny theta approaches independence: C(.5,.5) -> .25.
    close(
        Copula::Frank { theta: 1e-16 }.cdf(0.5, 0.5).unwrap(),
        0.25,
        1e-9,
        "frank tiny theta",
    );
    close(
        Copula::Clayton { theta: 1e-16 }.cdf(0.5, 0.5).unwrap(),
        0.25,
        1e-9,
        "clayton tiny theta",
    );
    // Ordinary values unchanged.
    close(
        Copula::Clayton { theta: 2.0 }.cdf(0.5, 0.5).unwrap(),
        7.0f64.powf(-0.5),
        1e-12,
        "clayton ordinary",
    );
}

#[test]
fn proof3_spherical_bessel_large_x() {
    use crate::leap19::spherical_bessel_j;
    // Miller recurrence started at n + 230 regardless of x:
    // j_5(500) had the wrong sign.
    let v = spherical_bessel_j(5, 500.0).unwrap();
    close(v, 0.0017388929752797679, 1e-10, "j5(500)");
    let v = spherical_bessel_j(1, 1000.0).unwrap();
    // j_1(x) = sin(x)/x^2 - cos(x)/x exactly.
    let want = 1000.0f64.sin() / 1e6 - 1000.0f64.cos() / 1000.0;
    close(v, want, 1e-15, "j1(1000)");
    close(
        spherical_bessel_j(0, 2.0).unwrap(),
        2.0f64.sin() / 2.0,
        1e-15,
        "j0(2)",
    );
}
