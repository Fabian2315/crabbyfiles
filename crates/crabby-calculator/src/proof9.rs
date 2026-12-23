//! Proof/depth round 9: hostile and false-ready inputs the
//! earlier rounds left behind — typed exponent/mod minus
//! dropped by the keypad, sanitize edge glyphs, temperature
//! overflow before division, unbounded `parse_int` echo,
//! absolute-epsilon floors fabricating tiny-scale graph
//! roots/intersections, distribution helpers overflowing at
//! representable extremes, persist graph truncation and
//! forged ui records, spherical-harmonic normalisation
//! underflow, apportionment f64 priorities, Krylov absolute
//! breakdown thresholds, orbital closed forms overflowing,
//! coherence NaN, tiny-kappa bond cancellation, geometric
//! Asian vega scale, Merton infinite distance, IDW value
//! overflow, tree threshold overflow and unbounded depth,
//! Airy series cancellation, spherical Bessel non-finite
//! results, Carlson prescaling, NNLS absolute gradient,
//! incomplete-beta unconverged continued fraction,
//! BigDecimal exp guard digits, advection opposite
//! extremes, Durand-Kerner coefficient scale, B-spline huge
//! knots and forged bounds, forged Interval literals,
//! affine unary enclosure at a large centre, engine input
//! length, and compound-unit factors outside the f64 range.
//! Every fix is reproduced by a failing test here first.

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
// calc: typed exponent / mod minus must not be dropped
// ---------------------------------------------------------------------

#[test]
fn proof9_typed_exponent_and_mod_minus() {
    use crate::calc::Calculator;
    let mut c = Calculator::new();
    for ch in "1e-5=".chars() {
        c.type_char(ch);
    }
    close(c.current_value().unwrap(), 0.00001, 1e-15, "typed 1e-5");
    let mut c = Calculator::new();
    for ch in "5mod-3=".chars() {
        c.type_char(ch);
    }
    close(c.current_value().unwrap(), -1.0, 1e-12, "typed 5mod-3");
    let mut c = Calculator::new();
    for ch in "1e+5=".chars() {
        c.type_char(ch);
    }
    close(c.current_value().unwrap(), 100_000.0, 1e-9, "typed 1e+5");
}

#[test]
fn proof9_sanitize_edge_glyphs_and_padding() {
    use crate::calc::{sanitize, Calculator};
    // √ before a digit is a bare function call, not `sqrt9`.
    let mut c = Calculator::new();
    c.set_expression("√9");
    close(c.current_value().unwrap(), 3.0, 1e-12, "sanitize √9");
    // Superscript two is a square, not a droppable edge glyph.
    let mut c = Calculator::new();
    c.set_expression("5²");
    close(c.current_value().unwrap(), 25.0, 1e-12, "sanitize 5²");
    // Leading padding must not eat the whole expression at
    // the sanitize cap.
    assert_eq!(sanitize(&format!("{}1+1", " ".repeat(600))), "1+1");
}

// ---------------------------------------------------------------------
// convert: temperature, parse_int, compound factors
// ---------------------------------------------------------------------

#[test]
fn proof9_temperature_overflow_before_division() {
    use crate::convert::convert_named;
    let k = convert_named("Temperature", 1e308, "°F", "K").unwrap();
    rel_close(k, 5.555_555_555_555_556e307, 1e-12, "1e308 F to K");
    // Identity at the f64 ceiling is representable.
    assert_eq!(
        convert_named("Temperature", f64::MAX, "°F", "°F").unwrap(),
        f64::MAX
    );
    let c = convert_named("Temperature", 1e308, "°R", "°C").unwrap();
    rel_close(c, 5.555_555_555_555_556e307, 1e-12, "1e308 R to C");
}

#[test]
fn proof9_parse_int_cap_echo_and_negative_overflow() {
    use crate::convert::{parse_int, Base, WordSize};
    // A hostile digit string must not be copied whole into
    // the error.
    let hostile = "9".repeat(100_000);
    let err = parse_int(&hostile, Base::Dec, WordSize::Bits64).unwrap_err();
    assert!(err.len() < 200, "error echo unbounded: {} bytes", err.len());
    // Negative magnitude past i64::MIN wrapped through i64.
    assert!(parse_int("-18446744073709551615", Base::Dec, WordSize::Bits64).is_err());
    assert!(parse_int("-9223372036854775809", Base::Dec, WordSize::Bits64).is_err());
    assert_eq!(
        parse_int("-9223372036854775808", Base::Dec, WordSize::Bits64).unwrap(),
        1u64 << 63
    );
}

#[test]
fn proof9_compound_factor_outside_f64_range() {
    use crate::convert::convert_compound;
    // Each side's factor is outside/near the f64 range, but
    // the converted value is comfortably finite.
    let v = convert_compound(1e308, "(day^-24)/(GHz^24)", "m/m").unwrap();
    rel_close(v, 3.3e-27, 0.05, "compound tiny factor");
    let v = convert_compound(1e-308, "(GHz^24)/(day^-24)", "m/m").unwrap();
    rel_close(v, 3.0e26, 0.05, "compound huge factor");
}

// ---------------------------------------------------------------------
// engine: input length bound
// ---------------------------------------------------------------------

#[test]
fn proof9_engine_input_length_bound() {
    use crate::engine::{evaluate, AngleMode};
    let hostile = format!("{}1", "1+".repeat(20_000));
    assert!(evaluate(&hostile, AngleMode::Rad).is_err());
    // Ordinary long-but-sane expressions still work.
    let sane = format!("{}1", "1+".repeat(100));
    close(
        evaluate(&sane, AngleMode::Rad).unwrap(),
        101.0,
        1e-9,
        "sane long sum",
    );
}

// ---------------------------------------------------------------------
// graph: absolute-epsilon floors at tiny scales
// ---------------------------------------------------------------------

#[test]
fn proof9_graph_tiny_scale_jump_not_root() {
    use crate::graph::find_roots;
    // The unscaled floor(x)-0.5 jump is rejected; scaling it
    // by 1e-13 must not fabricate a root through the 1e-12
    // absolute acceptance floor.
    assert!(find_roots("1e-13*(floor(x)-0.5)", 0.0, 2.0).is_empty());
    // A genuine tiny crossing is still found.
    let roots = find_roots("1e-13*(x-1)", 0.0, 2.0);
    assert_eq!(roots.len(), 1, "{roots:?}");
    close(roots[0], 1.0, 1e-6, "tiny genuine root");
}

#[test]
fn proof9_graph_tiny_intersections() {
    use crate::graph::{find_intersections, GraphFunction};
    // Jump over the line at tiny scale: no intersection.
    let fns = vec![
        GraphFunction::new("1e-13*floor(x)"),
        GraphFunction::new("5e-14"),
    ];
    assert!(find_intersections(&fns, 0.0, 2.0).is_empty());
    // Genuine tiny crossing must not be skipped as coincident.
    let fns = vec![
        GraphFunction::new("1e-13*x"),
        GraphFunction::new("-1e-13*x"),
    ];
    let hits = find_intersections(&fns, -1.0, 1.0);
    assert_eq!(hits.len(), 1, "{hits:?}");
    close(hits[0].x, 0.0, 1e-6, "tiny crossing x");
}

#[test]
fn proof9_arc_length_tiny_scale() {
    use crate::graph::arc_length;
    // Length is ~7.64e-12; the absolute tolerance floor
    // accepted the ~6.28e-12 chord sum immediately.
    let len = arc_length(
        "sin(x/1e-12)*1e-12",
        0.0,
        2.0 * std::f64::consts::PI * 1e-12,
    )
    .unwrap();
    assert!(len > 7.5e-12, "arc length {len} too short");
    assert!(len < 7.8e-12, "arc length {len} too long");
}

// ---------------------------------------------------------------------
// analysis: distribution extremes
// ---------------------------------------------------------------------

#[test]
fn proof9_distribution_extremes() {
    use crate::analysis::{chi_square_goodness_of_fit, f_cdf};
    let (stat, df, p) = chi_square_goodness_of_fit(&[2e200, 1.0], &[1e200, 1.0]).unwrap();
    rel_close(stat, 1e200, 1e-12, "chi-square statistic");
    close(df, 1.0, 0.0, "chi-square df");
    close(p, 0.0, 1e-12, "chi-square p");
    close(
        f_cdf(1.0, 1e308, 1e308).unwrap(),
        0.5,
        1e-9,
        "F cdf equal df",
    );
    let v = f_cdf(1e308, 1e308, 1.0).unwrap();
    assert!(v > 0.99, "F cdf huge f: {v}");
}

// ---------------------------------------------------------------------
// persist: graph truncation, forged ui records
// ---------------------------------------------------------------------

#[test]
fn proof9_persist_graph_not_truncated() {
    use crate::calc::Calculator;
    use crate::graph::{GraphFunction, GraphState};
    use crate::persist::{deserialize_with_graph_into, serialize_with_graph};
    let calc = Calculator::new();
    let graph = GraphState {
        functions: vec![
            GraphFunction::new(format!("x+{}", "1".repeat(200))),
            GraphFunction::new("x+2"),
        ],
        selected: 1,
        range: 10.0,
    };
    let text = serialize_with_graph(&calc, Some(&graph));
    let mut back_calc = Calculator::new();
    let mut back = GraphState::new();
    deserialize_with_graph_into(&mut back_calc, &mut back, &text).unwrap();
    // The overlong function is skipped whole, not truncated
    // into a different function.
    assert_eq!(back.functions.len(), 1, "{text}");
    assert_eq!(back.functions[0].expr, "x+2");
    assert_eq!(back.selected, 0);
}

#[test]
fn proof9_persist_forged_ui_records_refused() {
    use crate::calc::Calculator;
    use crate::graph::GraphState;
    use crate::persist::{deserialize_full_into, UiState};
    for record in [
        "ui-unit 63 63 63 1",
        "ui-unit 0 63 0 1",
        "ui-prog hex 8 18446744073709551615",
        "ui-prog hex 8 256",
    ] {
        let text = format!("crabby-calculator 1\nangle deg\n{record}\n");
        let mut calc = Calculator::new();
        let mut graph = GraphState::new();
        let mut ui = UiState::default();
        assert!(
            deserialize_full_into(&mut calc, &mut graph, &mut ui, &text).is_err(),
            "forged record accepted: {record}"
        );
    }
}

// ---------------------------------------------------------------------
// leap20: spherical harmonic, apportionment, Krylov, orbital
// ---------------------------------------------------------------------

#[test]
fn proof9_spherical_harmonic_high_degree() {
    use crate::leap20::spherical_harmonic;
    let y = spherical_harmonic(90, 90, std::f64::consts::FRAC_PI_2, 0.0).unwrap();
    rel_close(y.re, 0.924_878_466_407_883_5, 1e-9, "Y90^90 re");
    close(y.im, 0.0, 1e-12, "Y90^90 im");
}

#[test]
fn proof9_apportion_exact_priorities() {
    use crate::leap20::{apportion, ApportionmentMethod};
    // 2^53 and 2^53+1 are the same f64; exact comparison
    // gives the seat to the larger vote count.
    let alloc = apportion(
        &[1u64 << 53, (1u64 << 53) + 1],
        1,
        ApportionmentMethod::Jefferson,
    )
    .unwrap();
    assert_eq!(alloc, vec![0, 1]);
    // Adams/Huntington-Hill first-seat priority is infinite
    // for everyone; the tie must break by votes, not index.
    for method in [
        ApportionmentMethod::Adams,
        ApportionmentMethod::HuntingtonHill,
    ] {
        let alloc = apportion(&[1, 1_000_000], 1, method).unwrap();
        assert_eq!(alloc, vec![0, 1], "{method:?}");
    }
}

#[test]
fn proof9_krylov_breakdown_scale() {
    use crate::leap20::{arnoldi, lanczos};
    // Tiny but perfectly conditioned: no breakdown at step 1.
    let a = vec![vec![1e-14, 0.0], vec![0.0, 2e-14]];
    let r = lanczos(&a, &[1.0, 1.0], 2).unwrap();
    assert_eq!(r.alpha.len(), 2, "{r:?}");
    assert_eq!(r.beta.len(), 1, "{r:?}");
    rel_close(r.beta[0], 5e-15, 1e-9, "lanczos beta");
    let a = vec![vec![0.0, 1e-14], vec![1e-14, 0.0]];
    let r = arnoldi(&a, &[1.0, 0.0], 2).unwrap();
    assert!(!r.breakdown, "{r:?}");
    assert_eq!(r.h.len(), 3, "{r:?}");
    // A tiny asymmetric matrix is not symmetric.
    let a = vec![vec![0.0, 1e-14], vec![0.0, 0.0]];
    assert!(lanczos(&a, &[1.0, 1.0], 2).is_none());
}

#[test]
fn proof9_orbital_closed_form_overflow() {
    use crate::leap20::{barker_solve, hohmann_transfer, orbital_period, rocket_delta_v};
    let s = barker_solve(1e308).unwrap();
    rel_close(s, 6.694_329_500_821_695e102, 1e-9, "barker huge");
    let t = orbital_period(1e154, 1e154).unwrap();
    rel_close(
        t,
        2.0 * std::f64::consts::PI * 1e154,
        1e-9,
        "orbital period",
    );
    let h = hohmann_transfer(1e154, 1e154, 1e154).unwrap();
    rel_close(
        h.transfer_time,
        std::f64::consts::PI * 1e154,
        1e-9,
        "hohmann time",
    );
    close(h.total_dv, 0.0, 1e-12, "hohmann dv");
    let dv = rocket_delta_v(1.0, 1e308, 5e-324).unwrap();
    assert!(dv > 14_000.0 && dv < 15_000.0, "rocket dv {dv}");
}

// ---------------------------------------------------------------------
// leap22: coherence, bond prices, asian vega, merton, trees
// ---------------------------------------------------------------------

#[test]
fn proof9_coherence_never_nan() {
    use crate::leap22::coherence;
    use crate::leap9::Window;
    let x = [1e100, -1e100, 1e100, -1e100];
    let (_, coh) = coherence(&x, &x, 1.0, 4, 0.0, Window::Rectangular).unwrap();
    assert!(
        coh.iter().all(|v| v.is_finite() && (0.0..=1.0).contains(v)),
        "{coh:?}"
    );
    close(coh[2], 1.0, 1e-12, "coherence nyquist");
}

#[test]
fn proof9_tiny_kappa_bond_prices() {
    use crate::leap22::{cir_bond_price, vasicek_bond_price};
    // kappa -> 0 limit is exp(-r T) when theta = sigma = 0.
    let p = vasicek_bond_price(1.0, 5e-324, 0.0, 0.0, 1.0).unwrap();
    rel_close(p, std::f64::consts::E.recip(), 1e-12, "vasicek tiny kappa");
    let p = vasicek_bond_price(1.0, 1e-16, 0.0, 0.0, 1.0).unwrap();
    rel_close(p, std::f64::consts::E.recip(), 1e-9, "vasicek kappa 1e-16");
    let p = cir_bond_price(1.0, 5e-324, 0.0, 0.0, 1.0).unwrap();
    rel_close(p, std::f64::consts::E.recip(), 1e-12, "cir tiny kappa");
}

#[test]
fn proof9_geometric_asian_vega_scale() {
    use crate::leap22::{geometric_asian_option, ExoticKind};
    // One fixing is the vanilla option: vega is d(price)/d(vol).
    let q = geometric_asian_option(ExoticKind::Call, 100.0, 100.0, 0.0, 0.0, 0.2, 0.01, 1).unwrap();
    rel_close(q.vega, 3.989_223_337_860_821_7, 1e-9, "asian vega");
}

#[test]
fn proof9_merton_zero_vol_finite_fields() {
    use crate::leap22::merton_credit;
    // Zero asset vol made distance_to_default infinite inside
    // a successful result; every field must be finite.
    if let Some(r) = merton_credit(100.0, 0.0, 50.0, 0.05, 1.0) {
        assert!(r.distance_to_default.is_finite(), "{r:?}");
        assert!(r.equity.is_finite() && r.debt.is_finite(), "{r:?}");
        assert!(r.credit_spread.is_finite(), "{r:?}");
        assert!(r.default_probability.is_finite(), "{r:?}");
    }
}

#[test]
fn proof9_tree_threshold_and_depth() {
    use crate::leap22::{DecisionTreeClassifier, TreeParams};
    // Midpoint of 1e308 and 1.7e308 overflowed to inf, so
    // the perfect split was discarded as all-left.
    let x = vec![vec![1e308], vec![1.7e308]];
    let tree = DecisionTreeClassifier::fit(&x, &[0, 1], TreeParams::default(), 1).unwrap();
    assert_eq!(tree.predict(&x).unwrap(), vec![0, 1]);
    // Alternating labels peel one sample per node; unbounded
    // depth (None) must still respect the depth cap, so the
    // tree cannot memorise 512 alternating samples.
    let n = 512;
    let x: Vec<Vec<f64>> = (0..n).map(|i| vec![i as f64]).collect();
    let y: Vec<usize> = (0..n).map(|i| i % 2).collect();
    let tree = DecisionTreeClassifier::fit(&x, &y, TreeParams::default(), 1).unwrap();
    let pred = tree.predict(&x).unwrap();
    let correct = pred.iter().zip(&y).filter(|(p, t)| p == t).count();
    assert!(
        correct < n * 9 / 10,
        "tree memorised alternating data: {correct}/{n}"
    );
}

// ---------------------------------------------------------------------
// leap23: IDW value overflow
// ---------------------------------------------------------------------

#[test]
fn proof9_idw_value_overflow() {
    use crate::leap23::idw_interpolate;
    let points = vec![vec![0.0], vec![2.0]];
    let v = idw_interpolate(&points, &[1e308, 1e308], &[1.0], 2.0).unwrap();
    rel_close(v, 1e308, 1e-12, "idw huge equal values");
    let v = idw_interpolate(&points, &[1e308, -1e308], &[1.0], 2.0).unwrap();
    close(v, 0.0, 1e292, "idw cancelling values");
}

// ---------------------------------------------------------------------
// leap19: Airy, spherical Bessel, Carlson, NNLS
// ---------------------------------------------------------------------

#[test]
fn proof9_airy_cancellation() {
    use crate::leap19::{airy_ai, airy_ai_prime, airy_bi};
    rel_close(
        airy_ai(12.0).unwrap(),
        1.393_184_688_875_360_8e-13,
        1e-6,
        "Ai(12)",
    );
    rel_close(
        airy_ai_prime(12.0).unwrap(),
        -4.854_736_554_985_308_5e-13,
        1e-6,
        "Ai'(12)",
    );
    rel_close(
        airy_ai(-12.0).unwrap(),
        -0.066_555_175_054_373_13,
        1e-9,
        "Ai(-12)",
    );
    rel_close(
        airy_bi(-12.0).unwrap(),
        -0.295_719_912_078_073_06,
        1e-9,
        "Bi(-12)",
    );
    rel_close(
        airy_ai(8.0).unwrap(),
        4.692_207_616_099_231_6e-8,
        1e-6,
        "Ai(8)",
    );
}

#[test]
fn proof9_spherical_bessel_tiny_x() {
    use crate::leap19::{spherical_bessel_j, spherical_bessel_y};
    // y0(5e-324) overflows: None, not Some(-inf).
    assert_eq!(spherical_bessel_y(0, 5e-324), None);
    // j1(x) ~ x/3: 0 at subnormal scale, not NaN.
    let j1 = spherical_bessel_j(1, 5e-324).unwrap();
    assert!(j1.is_finite() && j1.abs() < 1e-320, "j1 {j1}");
    let j0 = spherical_bessel_j(0, 5e-324).unwrap();
    close(j0, 1.0, 1e-12, "j0 tiny");
}

#[test]
fn proof9_carlson_prescale() {
    use crate::leap19::{carlson_rd, carlson_rf};
    rel_close(
        carlson_rf(1e308, 1e308, 1e308).unwrap(),
        1e-154,
        1e-9,
        "RF huge",
    );
    rel_close(
        carlson_rf(5e-324, 5e-324, 5e-324).unwrap(),
        4.498_913_794_543_196e161,
        1e-9,
        "RF tiny",
    );
    // RD(x,x,x) = x^-3/2.
    rel_close(
        carlson_rd(1e200, 1e200, 1e200).unwrap(),
        1e-300,
        1e-9,
        "RD huge",
    );
}

#[test]
fn proof9_nnls_scale() {
    use crate::leap19::nnls;
    let (x, norm) = nnls(&[vec![1e-13]], &[1e-13]).unwrap();
    close(x[0], 1.0, 1e-9, "nnls tiny x");
    close(norm, 0.0, 1e-25, "nnls tiny norm");
    let (x, norm) = nnls(&[vec![1e200]], &[1e200]).unwrap();
    close(x[0], 1.0, 1e-9, "nnls huge x");
    close(norm, 0.0, 1e185, "nnls huge norm");
}

// ---------------------------------------------------------------------
// applied / leap13: beta CF, BigDecimal exp
// ---------------------------------------------------------------------

#[test]
fn proof9_incomplete_beta_large_shapes() {
    use crate::applied::regularized_incomplete_beta;
    close(
        regularized_incomplete_beta(0.5, 1e8, 1e8).unwrap(),
        0.5,
        1e-9,
        "ibeta symmetric huge",
    );
    close(
        regularized_incomplete_beta(0.5, 1e6, 1e6).unwrap(),
        0.5,
        1e-9,
        "ibeta symmetric large",
    );
}

#[test]
fn proof9_bigdecimal_exp_guard_digits() {
    use crate::leap13::BigDecimal;
    // Scale 0 promises the correctly rounded integer; the
    // guard was fractional digits only, so e^100 was wrong
    // after ~24 digits.
    let v = BigDecimal::parse("100").unwrap().exp(0).unwrap();
    assert_eq!(
        v.to_plain_string(),
        "26881171418161354484126255515800135873611119"
    );
}

// ---------------------------------------------------------------------
// leap12 / leap16 / leap15 / numeric
// ---------------------------------------------------------------------

#[test]
fn proof9_advection_opposite_extremes() {
    use crate::leap12::{advection_upwind, Boundary};
    let sol = advection_upwind(
        &[-1e308, 1e308, -1e308],
        1.0,
        1.0,
        1.0,
        1,
        Boundary::Periodic,
    )
    .unwrap();
    assert_eq!(sol.values, vec![-1e308, -1e308, 1e308]);
}

#[test]
fn proof9_root_finding_coefficient_scale() {
    use crate::leap16::{aberth_roots, durand_kerner_roots};
    use crate::numeric::Complex;
    let coeffs = vec![
        Complex {
            re: -1e308,
            im: 0.0,
        },
        Complex { re: 0.0, im: 0.0 },
        Complex { re: 1e308, im: 0.0 },
    ];
    for set in [
        durand_kerner_roots(&coeffs, 100).unwrap(),
        aberth_roots(&coeffs, 100).unwrap(),
    ] {
        assert!(set.converged, "{set:?}");
        let mut res: Vec<f64> = set.roots.iter().map(|r| r.re).collect();
        res.sort_by(|a, b| a.partial_cmp(b).unwrap());
        close(res[0], -1.0, 1e-9, "root -1");
        close(res[1], 1.0, 1e-9, "root +1");
        assert!(set.roots.iter().all(|r| r.im.abs() < 1e-9), "{set:?}");
    }
}

#[test]
fn proof9_bspline_huge_knots_and_forged_bounds() {
    use crate::leap16::BSpline;
    let spline = BSpline::new(
        1,
        vec![-1e308, -1e308, 1e308, 1e308],
        vec![(0.0, 0.0), (2.0, 0.0)],
    )
    .unwrap();
    let (x, y) = spline.eval(0.0).unwrap();
    close(x, 1.0, 1e-12, "bspline midpoint x");
    close(y, 0.0, 1e-12, "bspline midpoint y");
    let samples = spline.sample(3).unwrap();
    close(samples[1].0, 1.0, 1e-12, "bspline sample midpoint");
    // Forged literal: bounds must not launder NaN/empty
    // control polygons into a finite-looking box.
    let forged = BSpline {
        degree: 1,
        knots: vec![0.0, 0.0, 1.0, 1.0],
        control: vec![(f64::NAN, 0.0), (1.0, 1.0)],
    };
    let bounds = forged.control_bounds();
    assert!(
        bounds.0.is_nan() && bounds.1.is_nan() && bounds.2.is_nan() && bounds.3.is_nan(),
        "{bounds:?}"
    );
}

#[test]
fn proof9_forged_interval_refused() {
    use crate::numeric::Interval;
    let reversed = Interval { lo: 2.0, hi: 1.0 };
    assert!(reversed.pow_int(2).is_none());
    assert!(reversed.add(Interval::point(1.0).unwrap()).is_none());
    assert!(reversed.abs().lo.is_nan());
    assert!(!reversed.contains(1.5));
    let nan = Interval {
        lo: f64::NAN,
        hi: f64::NAN,
    };
    assert!(nan.sqrt().is_none());
    assert!(nan.hull(Interval::point(1.0).unwrap()).lo.is_nan());
    assert!(nan.width().is_nan());
}

#[test]
fn proof9_affine_sin_large_centre() {
    use crate::leap15::AffineForm;
    // True sin range on [1e15, 1e15+2] is about
    // [-0.824, 0.858]; the enclosure must cover it.
    let form = AffineForm::variable(0, 1e15, 1e15 + 2.0).unwrap();
    let (lo, hi) = form.sin(1).unwrap().interval();
    assert!(lo <= -0.82, "affine sin lo {lo} misses true range");
    assert!(hi >= 0.85, "affine sin hi {hi} misses true range");
    assert!(lo > -1.01 && hi < 1.01, "affine sin [{lo}, {hi}] vacuous");
}
