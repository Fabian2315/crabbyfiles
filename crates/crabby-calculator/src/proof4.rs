//! Proof/depth round 4: hostile and false-ready inputs the
//! earlier rounds left behind — the agent facade handing back
//! a summary whose `sum` is infinite, integer `abs()` panics
//! at type minima in the core (non-leap) modules, a max-flow
//! verb overflowing `usize` on a hostile node index, sign
//! loss on `-0 ft 10 in`, unbounded typed-quantity input,
//! keypad keys merging into an incomplete exponent, and
//! scale-invariant geometry/statistics that overflowed or
//! cancelled at extreme magnitudes instead of answering.

#![cfg(test)]

use crate::agent::{AgentApi, AgentPermissions};
use crate::calc::{Calculator, Key};

fn close(got: f64, want: f64, tol: f64, what: &str) {
    assert!(
        (got - want).abs() <= tol,
        "{what}: got {got}, want {want} (tol {tol})"
    );
}

fn api() -> AgentApi {
    AgentApi::new(Calculator::new(), AgentPermissions::default())
}

// ---------- agent facade: finite-result invariant ----------

#[test]
fn proof4_agent_stats_refuses_non_finite_summary() {
    let mut api = api();
    // The open item from proof round 3: the library summary
    // documents `sum` as honestly infinite when the true sum
    // leaves f64 range, but the agent facade's invariant is
    // that a successful verb never hands back inf/NaN. The
    // mean of [1e308, 1e308] is finite; the sum is not, so
    // the verb must refuse rather than report sum = inf.
    assert!(api.stats("1e308, 1e308", 1).is_err());
    assert!(!api.audit().last().unwrap().ok);
    // Range/iqr/variance overflow the same way for
    // opposite-signed extremes even though the sum is 0.
    assert!(api.stats("1e308, -1e308", 2).is_err());
    assert!(api.stats("-1.7e308, 1.7e308", 3).is_err());
    // Ordinary and large-but-representable datasets still work.
    let s = api.stats("2, 4, 4, 4, 5, 5, 7, 9", 4).unwrap();
    assert_eq!((s.count, s.sum, s.mean), (8, 40.0, 5.0));
    let s = api.stats("1e308, -1e308, 5", 5);
    // Sum is 5 but range/variance still overflow: refused.
    assert!(s.is_err());
    let s = api.stats("8e307, 8e307", 6).unwrap();
    assert_eq!(s.sum, 1.6e308);
    assert!(s.variance_population.is_finite());
}

#[test]
fn proof4_agent_max_flow_huge_node_index_refused() {
    let mut api = api();
    // `source.max(sink) + 1` and `from + 1` overflowed usize
    // (panic in debug, wrap to a tiny node count in release)
    // on a hostile node index.
    assert!(api.max_flow("0>1:1", usize::MAX, 1, 1).is_err());
    assert!(api.max_flow("0>1:1", 0, usize::MAX, 2).is_err());
    assert!(api.max_flow("0>18446744073709551615:1", 0, 1, 3).is_err());
    assert!(api.max_flow("18446744073709551615>1:1", 0, 1, 4).is_err());
    // Ordinary network unchanged: value equals min cut.
    assert_eq!(
        api.max_flow("0>1:3;0>2:2;1>3:2;2>3:4", 0, 3, 5).unwrap(),
        (4.0, 4.0)
    );
}

// ---------- integer minima: abs() panics in core modules ----------

#[test]
fn proof4_integer_minima_do_not_panic() {
    use crate::analysis::Date;
    use crate::applied::{add_business_days_with_holidays, number_to_words, parse_iso_datetime};
    use crate::numeric::Rational;
    // Date::new: year.abs() overflowed for i64::MIN.
    assert!(Date::new(i64::MIN, 1, 1).is_none());
    assert!(Date::new(2026, 12, 19).is_some());
    // number_to_words / business-day addition / UTC offset:
    // n.abs() overflowed for i64::MIN.
    assert_eq!(number_to_words(i64::MIN), None);
    assert_eq!(number_to_words(-42).as_deref(), Some("negative forty-two"));
    let date = Date::new(2026, 12, 19).unwrap();
    assert_eq!(add_business_days_with_holidays(date, i64::MIN, &[]), None);
    assert!(add_business_days_with_holidays(date, 1, &[]).is_some());
    let dt = parse_iso_datetime("2026-12-19T12:00:00").unwrap();
    assert_eq!(dt.shifted_by_offset_minutes(i64::MIN), None);
    assert!(dt.shifted_by_offset_minutes(330).is_some());
    // Rational::parse: exp.abs() overflowed for i32::MIN.
    assert_eq!(Rational::parse("1e-2147483648"), None);
    assert_eq!(Rational::parse("1e2147483647"), None);
    assert_eq!(Rational::parse("1.25e2").unwrap().to_f64(), 125.0);
    // Agent date_add: days.abs() overflowed for i64::MIN.
    let mut api = api();
    assert!(api.date_add("2026-12-19", i64::MIN, false, "", 1).is_err());
    assert_eq!(
        api.date_add("2026-12-19", 1, false, "", 2).unwrap(),
        "2026-12-20"
    );
}

#[test]
fn proof4_persist_serialize_min_add_days_does_not_panic() {
    use crate::persist::{serialize_full, UiState};
    // ui.date add-days guard used add.abs(): i64::MIN
    // panicked instead of simply skipping the record.
    let calc = Calculator::new();
    let ui = UiState {
        date: Some(((2026, 12, 19), (2026, 12, 20), i64::MIN)),
        ..UiState::default()
    };
    let text = serialize_full(&calc, None, Some(&ui));
    assert!(!text.contains("ui-date"), "{text}");
    let ui = UiState {
        date: Some(((2026, 12, 19), (2026, 12, 20), 5)),
        ..UiState::default()
    };
    assert!(serialize_full(&calc, None, Some(&ui)).contains("ui-date"));
    // The loader twin: a stored i64::MIN add-days must be
    // refused as corrupt, not panic on d.abs().
    use crate::graph::GraphState;
    use crate::persist::{deserialize_full_into, HEADER};
    let store =
        format!("{HEADER}\nangle deg\nui-date 2026-01-01 2026-01-02 -9223372036854775808\n");
    let mut back = Calculator::new();
    let mut graph = GraphState::new();
    let mut ui = UiState::default();
    assert!(deserialize_full_into(&mut back, &mut graph, &mut ui, &store).is_err());
}

// ---------- convert: sign loss and unbounded input ----------

#[test]
fn proof4_feet_inches_negative_zero_keeps_sign() {
    use crate::convert::parse_quantity;
    // The sign was taken from `feet < 0.0`, so `-0 ft 10 in`
    // (feet = -0.0) parsed as a positive quantity: the sign
    // the user typed was silently dropped.
    let (v, cat, _) = parse_quantity("-0 ft 10 in").unwrap();
    assert_eq!(cat.name, "Length");
    close(v, -0.254, 1e-15, "-0 ft 10 in in metres");
    let (v, _, _) = parse_quantity("-5 ft 10 in").unwrap();
    close(v, -(5.0 * 12.0 + 10.0) * 0.0254, 1e-12, "-5 ft 10 in");
    let (v, _, _) = parse_quantity("5 ft 10 in").unwrap();
    close(v, (5.0 * 12.0 + 10.0) * 0.0254, 1e-12, "5 ft 10 in");
    let (v, _, _) = parse_quantity("-0'10\"").unwrap();
    close(v, -0.254, 1e-15, "-0'10\" in metres");
}

#[test]
fn proof4_parse_quantity_input_is_bounded() {
    use crate::convert::parse_quantity;
    // No length cap: a hostile unit string was echoed whole
    // into the error message (and scanned against every
    // category). The agent verb caps its input, but the
    // library entry point is also the GUI's.
    let hostile = format!("1 {}", "x".repeat(100_000));
    let err = parse_quantity(&hostile).unwrap_err();
    assert!(err.len() < 200, "error echoes {} bytes", err.len());
    let hostile = "9".repeat(100_000);
    let err = parse_quantity(&hostile).unwrap_err();
    assert!(err.len() < 200, "error echoes {} bytes", err.len());
    assert!(parse_quantity("1.5 km").is_ok());
}

// ---------- calc keypad: incomplete exponent token ----------

#[test]
fn proof4_keypad_keys_do_not_merge_into_incomplete_exponent() {
    // A pasted `1e` / `1e-` is one incomplete number token.
    // Digit and Dot already respect it; LParen, Constant,
    // Func and MultiFunc appended straight onto it,
    // manufacturing `1e(`, `1epi`, `1esin(`, `1emin(`.
    for key in [
        Key::LParen,
        Key::Constant("pi"),
        Key::Func("sin"),
        Key::MultiFunc("min"),
    ] {
        for start in ["1e", "1e-", "2.5e+"] {
            let mut c = Calculator::new();
            c.set_expression(start);
            c.press(key);
            assert_eq!(
                c.expression(),
                start,
                "{key:?} merged into {start:?} -> {:?}",
                c.expression()
            );
            // The exponent can still be completed afterwards.
            c.press(Key::Digit(3));
            assert!(c.current_value().is_some(), "{:?}", c.expression());
        }
    }
}

#[test]
fn proof4_keypad_constant_and_paren_after_trailing_dot() {
    // `2.` then pi / `(` manufactured `2.pi` / `2.(`; the
    // implicit multiplication must be made explicit, like
    // the digit-after-operand rule.
    let mut c = Calculator::new();
    c.set_expression("2.");
    c.press(Key::Constant("pi"));
    close(
        c.current_value().expect("2.*pi evaluates"),
        2.0 * std::f64::consts::PI,
        1e-12,
        "2. then pi",
    );
    let mut c = Calculator::new();
    c.set_expression("2.");
    c.press(Key::LParen);
    c.press(Key::Digit(3));
    c.press(Key::RParen);
    assert_eq!(c.current_value(), Some(6.0), "{:?}", c.expression());
    // Ordinary implicit multiplication is unchanged.
    let mut c = Calculator::new();
    c.set_expression("2");
    c.press(Key::Constant("pi"));
    close(
        c.current_value().unwrap(),
        2.0 * std::f64::consts::PI,
        1e-12,
        "2 then pi",
    );
}

// ---------- applied geometry: scale invariance ----------

#[test]
fn proof4_polygon_area_centroid_far_from_origin() {
    use crate::applied::{polygon_area, polygon_centroid};
    // Raw shoelace products cancelled catastrophically for a
    // small polygon far from the origin (the leap23 section
    // solver was fixed in round 3; this applied twin was not).
    let sq = [
        (1e16, 1e16),
        (1e16 + 2.0, 1e16),
        (1e16 + 2.0, 1e16 + 2.0),
        (1e16, 1e16 + 2.0),
    ];
    close(polygon_area(&sq).unwrap(), 4.0, 1e-9, "far square area");
    let (cx, cy) = polygon_centroid(&sq).unwrap();
    close(cx, 1e16 + 1.0, 1e-9, "far square centroid x");
    close(cy, 1e16 + 1.0, 1e-9, "far square centroid y");
    // Signed area keeps its orientation convention.
    let mut rev = sq;
    rev.reverse();
    close(polygon_area(&rev).unwrap(), -4.0, 1e-9, "reversed area");
    // Ordinary polygon unchanged.
    let tri = [(0.0, 0.0), (4.0, 0.0), (0.0, 3.0)];
    close(polygon_area(&tri).unwrap(), 6.0, 1e-12, "triangle area");
    let (cx, cy) = polygon_centroid(&tri).unwrap();
    close(cx, 4.0 / 3.0, 1e-12, "triangle centroid x");
    close(cy, 1.0, 1e-12, "triangle centroid y");
    // A genuinely overflowing area still refuses.
    let huge = [(0.0, 0.0), (1e308, 0.0), (0.0, 1e308)];
    assert_eq!(polygon_area(&huge), None);
}

#[test]
fn proof4_triangle_angles_and_sas_scale_invariance() {
    use crate::applied::{triangle_angles_sss, triangle_solve_sas};
    // Angles are scale-invariant, but the SSS path gated on
    // the (overflowing/underflowing) Heron area and squared
    // the sides raw: equilateral 1e200 refused, 1e-200
    // returned NaN angles as success.
    for side in [1e200, 1e-200, 3.0] {
        let (a, b, c) = triangle_angles_sss(side, side, side)
            .unwrap_or_else(|| panic!("equilateral {side} refused"));
        for ang in [a, b, c] {
            close(ang, std::f64::consts::PI / 3.0, 1e-12, "equilateral angle");
        }
    }
    // SAS: a*a overflowed although the third side is
    // representable.
    let (c, ang_a, ang_b) =
        triangle_solve_sas(1e200, 1e200, std::f64::consts::FRAC_PI_2).expect("huge SAS");
    close(c / 1e200, std::f64::consts::SQRT_2, 1e-12, "huge SAS side");
    close(
        ang_a,
        std::f64::consts::FRAC_PI_4,
        1e-12,
        "huge SAS angle a",
    );
    close(
        ang_b,
        std::f64::consts::FRAC_PI_4,
        1e-12,
        "huge SAS angle b",
    );
    let (c, _, _) =
        triangle_solve_sas(1e-200, 1e-200, std::f64::consts::FRAC_PI_2).expect("tiny SAS");
    close(c / 1e-200, std::f64::consts::SQRT_2, 1e-12, "tiny SAS side");
    // Impossible triangles still refuse at any scale.
    assert_eq!(triangle_angles_sss(1e200, 1.0, 1.0), None);
    assert_eq!(triangle_angles_sss(1.0, 2.0, 10.0), None);
}

#[test]
fn proof4_vec3_angle_projection_scale_invariance() {
    use crate::applied::{vec3_angle, vec3_projection};
    // Cross/dot products overflowed (or underflowed to a
    // zero vector) although the angle/projection are
    // representable.
    let want = 0.5f64.atan();
    close(
        vec3_angle((1e200, 0.0, 0.0), (2e200, 1e200, 0.0)).unwrap(),
        want,
        1e-12,
        "huge vec3 angle",
    );
    close(
        vec3_angle((1e-200, 0.0, 0.0), (2e-200, 1e-200, 0.0)).unwrap(),
        want,
        1e-12,
        "tiny vec3 angle",
    );
    let (proj, scalar) = vec3_projection((1e200, 1e200, 0.0), (1e200, 0.0, 0.0)).unwrap();
    close(proj.0 / 1e200, 1.0, 1e-12, "huge projection x");
    assert_eq!((proj.1, proj.2), (0.0, 0.0));
    close(scalar / 1e200, 1.0, 1e-12, "huge projection scalar");
    let (proj, scalar) = vec3_projection((1e-200, 1e-200, 0.0), (1e-200, 0.0, 0.0)).unwrap();
    close(proj.0 / 1e-200, 1.0, 1e-12, "tiny projection x");
    close(scalar / 1e-200, 1.0, 1e-12, "tiny projection scalar");
    // Zero vectors still refuse; ordinary case unchanged.
    assert_eq!(vec3_angle((0.0, 0.0, 0.0), (1.0, 0.0, 0.0)), None);
    assert_eq!(vec3_projection((1.0, 0.0, 0.0), (0.0, 0.0, 0.0)), None);
    close(
        vec3_angle((1.0, 0.0, 0.0), (0.0, 1.0, 0.0)).unwrap(),
        std::f64::consts::FRAC_PI_2,
        1e-12,
        "right angle",
    );
}

// ---------- analysis: scale invariance and honest clamps ----------

#[test]
fn proof4_anova_opposite_extremes() {
    use crate::analysis::one_way_anova;
    // The deviation scale was max |v - grand|, which
    // overflows for opposite-signed extremes, so a perfectly
    // computable F was refused. F is scale-invariant: it
    // must match the same groups scaled down by 1e308.
    let g1 = [-1.7e308, -1.6e308];
    let g2 = [1.6e308, 1.7e308, 1.7e308, 1.7e308];
    let big = one_way_anova(&[&g1, &g2]).expect("anova extremes");
    let s1 = [-1.7, -1.6];
    let s2 = [1.6, 1.7, 1.7, 1.7];
    let small = one_way_anova(&[&s1, &s2]).unwrap();
    assert!(big.f_statistic.is_finite());
    close(
        big.f_statistic / small.f_statistic,
        1.0,
        1e-9,
        "anova F scale invariance",
    );
    close(big.eta_squared, small.eta_squared, 1e-12, "anova eta");
    close(big.p_value, small.p_value, 1e-9, "anova p");
    // Zero within-group variance still refuses (F infinite).
    assert_eq!(one_way_anova(&[&[1.0, 1.0], &[2.0, 2.0]]), None);
}

#[test]
fn proof4_best_rational_huge_target_clamps_to_i64() {
    use crate::analysis::best_rational;
    // Documented None only for non-finite x / zero cap, but
    // a target past the i64 numerator range returned None
    // although the best representable p/q is the i64 extreme
    // over 1.
    assert_eq!(best_rational(1e19, 10), Some((i64::MAX, 1)));
    assert_eq!(best_rational(-1e19, 10), Some((i64::MIN, 1)));
    assert_eq!(best_rational(1e308, 100), Some((i64::MAX, 1)));
    assert_eq!(best_rational(-1e308, 100), Some((i64::MIN, 1)));
    // Ordinary approximations unchanged.
    assert_eq!(best_rational(std::f64::consts::PI, 100), Some((311, 99)));
    assert_eq!(best_rational(1.5, 10), Some((3, 2)));
    assert_eq!(best_rational(f64::NAN, 10), None);
    assert_eq!(best_rational(1.5, 0), None);
}

// ---------- graph: expression size cap ----------

#[test]
fn proof4_graph_expression_size_capped() {
    use crate::graph::{find_roots, integrate, sample_series};
    // Every graph entry point re-evaluates the expression
    // hundreds to thousands of times, but unlike the numeric
    // solvers (4096-byte cap) the graph module accepted an
    // unbounded expression: a megabyte of `x+x+...` was
    // re-tokenised per sample.
    let long = "x+".repeat(3000) + "x";
    assert!(long.len() > 4096);
    let samples = sample_series(&long, 0.0, 1.0, 4, 1.0);
    assert!(
        samples.iter().all(|s| s.y.is_none()),
        "overlong expression sampled as if valid"
    );
    assert!(find_roots(&long, 0.0, 1.0).is_empty());
    assert_eq!(integrate(&long, 0.0, 1.0), None);
    // Ordinary expressions still sample/root/integrate.
    let samples = sample_series("x^2", 0.0, 1.0, 4, 1.0);
    assert!(samples.iter().any(|s| s.y == Some(1.0)));
    assert_eq!(find_roots("x-0.5", 0.0, 1.0).len(), 1);
    close(integrate("x", 0.0, 1.0).unwrap(), 0.5, 1e-9, "integral x");
}

// ---------- batch 2: agent verbs, interpolation span ----------

#[test]
fn proof4_option_price_zero_vol_overflow_refused() {
    use crate::leap8::{black_scholes, OptionKind};
    // The vol == 0 branch skipped the finite check the
    // vol > 0 branch applies: strike * disc overflowed and
    // the quote came back price = inf, rho = -inf as success.
    assert_eq!(
        black_scholes(OptionKind::Put, 1.0, 1e308, -0.5, 0.0, 10.0),
        None
    );
    assert_eq!(
        black_scholes(OptionKind::Call, 2e200, 1e200, 0.0, 0.0, 1e200),
        None
    );
    let mut api = api();
    assert!(api
        .option_price("put", 1.0, 1e308, -0.5, 0.0, 10.0, 1)
        .is_err());
    // Ordinary zero-vol and vol quotes unchanged.
    let q = api
        .option_price("call", 110.0, 100.0, 0.0, 0.0, 1.0, 2)
        .unwrap();
    close(q.price, 10.0, 1e-12, "zero-vol call price");
    let q = api
        .option_price("call", 100.0, 100.0, 0.05, 0.2, 1.0, 3)
        .unwrap();
    assert!(q.price > 0.0 && q.price.is_finite());
}

#[test]
fn proof4_spectral_peak_huge_sample_rate() {
    use crate::leap9::spectral_peak;
    // Frequency was best * sample_rate / len: the product
    // overflowed although the Nyquist frequency itself is
    // representable, and inf was returned as success.
    let x = [1.0, -1.0, 1.0, -1.0, 1.0, -1.0, 1.0, -1.0];
    let (freq, amp) = spectral_peak(&x, 1e308).expect("spectral peak");
    assert!(freq.is_finite() && amp.is_finite(), "{freq} {amp}");
    close(freq / 5e307, 1.0, 1e-12, "nyquist frequency");
    let mut api = api();
    let (freq, _) = api.spectral_peak("1,-1,1,-1,1,-1,1,-1", 1e308, 1).unwrap();
    assert!(freq.is_finite());
    // Ordinary peak unchanged.
    let (freq, _) = spectral_peak(&x, 8000.0).unwrap();
    close(freq, 4000.0, 1e-9, "ordinary nyquist");
}

#[test]
fn proof4_interpolation_huge_node_span() {
    use crate::leap23::Pchip;
    use crate::numeric::CubicSpline;
    // Node span h = 2e308 overflowed to inf: the spline
    // refused its own midpoint/endpoints (0 * inf = NaN in
    // the curvature term) and PCHIP returned the left value
    // 0 at the midpoint instead of 5 — finite but wrong.
    let spline = CubicSpline::new(&[-1e308, 1e308], &[0.0, 10.0]).unwrap();
    close(spline.eval(0.0).unwrap(), 5.0, 1e-12, "spline midpoint");
    close(spline.eval(1e308).unwrap(), 10.0, 1e-12, "spline endpoint");
    close(spline.eval(-1e308).unwrap(), 0.0, 1e-12, "spline start");
    let pchip = Pchip::new(&[-1e308, 1e308], &[0.0, 10.0]).unwrap();
    close(pchip.eval(0.0).unwrap(), 5.0, 1e-12, "pchip midpoint");
    close(pchip.eval(1e308).unwrap(), 10.0, 1e-12, "pchip endpoint");
    // Derivative is 10 / 2e308 = 5e-308, representable.
    let d = pchip.derivative(0.0).unwrap();
    close(d / 5e-308, 1.0, 1e-9, "pchip derivative");
    // Agent verbs reach the same answers.
    let mut api = api();
    close(
        api.interpolate("-1e308,1e308", "0,10", 0.0, 1).unwrap(),
        5.0,
        1e-12,
        "agent interpolate midpoint",
    );
    let (value, _) = api.pchip_eval("-1e308,1e308", "0,10", 0.0, 2).unwrap();
    close(value, 5.0, 1e-12, "agent pchip midpoint");
    // Ordinary interpolation unchanged.
    let spline = CubicSpline::new(&[0.0, 1.0, 2.0], &[0.0, 1.0, 4.0]).unwrap();
    close(spline.eval(1.0).unwrap(), 1.0, 1e-12, "spline node");
    let pchip = Pchip::new(&[0.0, 1.0, 2.0], &[0.0, 1.0, 4.0]).unwrap();
    close(pchip.eval(1.0).unwrap(), 1.0, 1e-12, "pchip node");
}

#[test]
fn proof4_agent_unbounded_text_verbs_capped() {
    let mut api = api();
    // string_metric had no length cap: the callee collected
    // the whole input into Vec<char> before checking its
    // 512-char cap, and over-cap input read as Ok(None).
    let long = "a".repeat(100_000);
    assert!(api.string_metric("levenshtein", &long, "b", 1).is_err());
    assert_eq!(
        api.string_metric("levenshtein", "kitten", "sitting", 2)
            .unwrap(),
        Some(3.0)
    );
    // programmer upper-cased and echoed an unbounded op.
    let err = api.programmer(&long, 1, 2, 8, 3).unwrap_err();
    assert!(err.len() < 200, "error echoes {} bytes", err.len());
    assert_eq!(api.programmer("AND", 0b1100, 0b1010, 8, 4).unwrap(), 0b1000);
}

#[test]
fn proof4_agent_date_diff_rejects_invalid_date() {
    use crate::analysis::Date;
    let mut api = api();
    // Date fields are pub, so a struct literal can carry
    // month 13 / day 40; date_diff fabricated a day count
    // for it instead of refusing.
    let bad = Date {
        year: 2026,
        month: 13,
        day: 40,
    };
    let good = Date::new(2027, 1, 1).unwrap();
    assert!(api.date_diff(bad, good, 1).is_err());
    assert!(api.date_diff(good, bad, 2).is_err());
    let from = Date::new(2026, 12, 19).unwrap();
    let (days, _, _) = api.date_diff(from, good, 3).unwrap();
    assert_eq!(days, 13);
}

#[test]
fn proof4_actions_modular_description_matches_kinds() {
    // actions() advertised a "power" kind the verb does not
    // implement; the real kinds are inverse/sqrt/order.
    let api = api();
    let action = api
        .actions()
        .into_iter()
        .find(|a| a.name == "modular")
        .unwrap();
    assert!(
        action.description.contains("order"),
        "{}",
        action.description
    );
    assert!(
        !action.description.contains("power"),
        "{}",
        action.description
    );
}
