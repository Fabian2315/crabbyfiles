//! Proof/depth round 10: hostile and false-ready inputs the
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
// engine: implicit multiplication by e is a documented grammar
// feature (`2e`), kept as a regression guard while other
// parsers tighten
// ---------------------------------------------------------------------

#[test]
fn proof10_implicit_e_multiplication_still_works() {
    use crate::engine::{evaluate, AngleMode};
    close(
        evaluate("2e", AngleMode::Rad).unwrap(),
        2.0 * std::f64::consts::E,
        1e-12,
        "2e",
    );
    close(
        evaluate("2exp(1)", AngleMode::Rad).unwrap(),
        2.0 * std::f64::consts::E,
        1e-12,
        "2exp(1)",
    );
    close(
        evaluate("1e5", AngleMode::Rad).unwrap(),
        100_000.0,
        1e-9,
        "1e5",
    );
}

// ---------------------------------------------------------------------
// calc sanitize: superscript runs with an internal minus
// ---------------------------------------------------------------------

#[test]
fn proof10_sanitize_superscript_internal_minus() {
    use crate::calc::{sanitize, Calculator};
    // `5²⁻¹` became `5^2^-1` (sqrt(5)): the second superscript
    // run manufactured a second power operator. A superscript
    // exponent with a minus anywhere but the front is not a
    // number and must not evaluate.
    let mut c = Calculator::new();
    c.set_expression("5²⁻¹");
    assert!(
        c.current_value().is_none(),
        "5²⁻¹ sanitized to {:?} and evaluated",
        c.expression()
    );
    c.set_expression("5⁻¹");
    close(c.current_value().unwrap(), 0.2, 1e-12, "5^-1");
    c.set_expression("5²³");
    close(c.current_value().unwrap(), 5f64.powi(23), 1e7, "5^23");
    // A leading superscript has no base: it must not become a
    // bare `^2` waiting for a later keypress to give it one.
    assert_eq!(sanitize("²"), "^");
    let mut c = Calculator::new();
    c.set_expression("2+²");
    assert!(c.current_value().is_none());
}

// ---------------------------------------------------------------------
// graph: absolute-epsilon floors at tiny integrand scale
// ---------------------------------------------------------------------

#[test]
fn proof10_integrate_tiny_scale_relative() {
    use crate::graph::integrate;
    // The Simpson tolerance had an absolute 1.0 floor in its
    // scale, so a 1e-150 integrand was accepted at the first
    // subdivision however wrong it was relatively.
    let plain = integrate("1/(1+100*(x-0.5)^2)", 0.0, 1.0).unwrap();
    let tiny = integrate("1e-150/(1+100*(x-0.5)^2)", 0.0, 1.0).unwrap();
    rel_close(tiny, plain * 1e-150, 1e-9, "tiny Simpson integral");
    let huge = integrate("1e150/(1+100*(x-0.5)^2)", 0.0, 1.0).unwrap();
    rel_close(huge, plain * 1e150, 1e-9, "huge Simpson integral");
}

#[test]
fn proof10_integrate_tanh_sinh_tiny_scale() {
    use crate::graph::integrate;
    // Same absolute floor in the tanh-sinh endpoint-singularity
    // path: the first level's estimate was accepted outright.
    let plain = integrate("1/sqrt(x)", 0.0, 1.0).unwrap();
    rel_close(plain, 2.0, 1e-8, "int 1/sqrt(x)");
    let tiny = integrate("1e-150/sqrt(x)", 0.0, 1.0).unwrap();
    rel_close(tiny, plain * 1e-150, 1e-9, "tiny tanh-sinh integral");
}

#[test]
fn proof10_analysis_summary_average_huge_width() {
    use crate::graph::analysis_summary;
    // Width overflows f64, so the average was silently omitted
    // even though integral and average are both representable.
    let s = analysis_summary("1e-308", -1e308, 1e308);
    assert!(s.contains("average"), "summary lacks average: {s}");
}

// ---------------------------------------------------------------------
// persist: percent-encoding must be canonical
// ---------------------------------------------------------------------

#[test]
fn proof10_persist_noncanonical_percent_encoding_refused() {
    use crate::calc::Calculator;
    use crate::persist::deserialize_into;
    // The serializer writes raw `[A-Za-z0-9._+-]` and `%XX`
    // uppercase for everything else. The loader accepted
    // spellings the serializer never produces (`%41` for `A`,
    // lowercase hex, raw non-ASCII), repairing forged records.
    for store in [
        "crabby-calculator 1\nui-stats %41\n",
        "crabby-calculator 1\nui-stats 1%2f2\n",
        "crabby-calculator 1\nui-stats café\n",
        "crabby-calculator 1\nui-unit 0 0 1 %31\n",
    ] {
        let mut calc = Calculator::new();
        assert!(
            deserialize_into(&mut calc, store).is_err(),
            "non-canonical store accepted: {store:?}"
        );
    }
    // Canonical encodings still load, including an encoded
    // newline in a stats dataset.
    let mut calc = Calculator::new();
    deserialize_into(&mut calc, "crabby-calculator 1\nui-stats 1%0A2\n").unwrap();
}

// ---------------------------------------------------------------------
// convert: parse_int bounds and sign spellings, forged categories,
// log-scale overflow ordering
// ---------------------------------------------------------------------

#[test]
fn proof10_parse_int_sign_spellings_and_cap() {
    use crate::convert::{parse_int, Base, WordSize};
    // Documented grammar is an optional leading `-` (decimal).
    // `+5` and `-+5` were repaired by from_str_radix.
    assert!(parse_int("+5", Base::Dec, WordSize::Bits64).is_err());
    assert!(parse_int("-+5", Base::Dec, WordSize::Bits64).is_err());
    assert!(parse_int("+FF", Base::Hex, WordSize::Bits64).is_err());
    assert_eq!(parse_int("-5", Base::Dec, WordSize::Bits8).unwrap(), 251);
    // Unbounded input was copied whole into a cleaned string
    // before any bound ran.
    let hostile = "9".repeat(100_000);
    let err = parse_int(&hostile, Base::Dec, WordSize::Bits64).unwrap_err();
    assert!(err.len() < 200, "error echo unbounded: {} bytes", err.len());
    assert!(
        err.contains("too long"),
        "overlong input must be refused by the cap, got: {err}"
    );
}

#[test]
fn proof10_convert_forged_category_refused() {
    use crate::convert::{convert, Category, Unit};
    // Struct-literal categories bypass the catalogue: negative
    // or zero factors and unknown temperature symbols produced
    // plausible finite conversions.
    static BAD_FACTOR: &[Unit] = &[
        Unit {
            name: "A",
            symbol: "a",
            to_base: -2.0,
        },
        Unit {
            name: "B",
            symbol: "b",
            to_base: 1.0,
        },
    ];
    let cat = Category {
        name: "Forged",
        units: BAD_FACTOR,
    };
    assert_eq!(convert(&cat, 10.0, 0, 1), None);
    static ZERO_FACTOR: &[Unit] = &[
        Unit {
            name: "A",
            symbol: "a",
            to_base: 0.0,
        },
        Unit {
            name: "B",
            symbol: "b",
            to_base: 1.0,
        },
    ];
    let cat = Category {
        name: "Forged",
        units: ZERO_FACTOR,
    };
    assert_eq!(convert(&cat, 10.0, 0, 1), None);
    static BAD_TEMP: &[Unit] = &[
        Unit {
            name: "X",
            symbol: "°X",
            to_base: 1.0,
        },
        Unit {
            name: "Y",
            symbol: "°Y",
            to_base: 1.0,
        },
    ];
    let cat = Category {
        name: "Temperature",
        units: BAD_TEMP,
    };
    assert_eq!(convert(&cat, 100.0, 0, 1), None);
}

#[test]
fn proof10_temperature_difference_identity_exact() {
    use crate::convert::convert_temperature_difference;
    // Equal scales are the identity, exactly, at any magnitude.
    assert_eq!(
        convert_temperature_difference(f64::MAX, "°F", "°R"),
        Some(f64::MAX)
    );
    assert_eq!(
        convert_temperature_difference(f64::MAX, "°C", "K"),
        Some(f64::MAX)
    );
    close(
        convert_temperature_difference(10.0, "°C", "°F").unwrap(),
        18.0,
        1e-12,
        "10C diff in F",
    );
}

#[test]
fn proof10_dbm_overflow_ordering() {
    use crate::convert::{dbm_to_watts, watts_to_dbm};
    // 3100 dBm is 1e307 W: forming 10^310 first overflowed.
    rel_close(dbm_to_watts(3100.0).unwrap(), 1e307, 1e-12, "3100 dBm");
    // 1e308 W is 3110 dBm: dividing by 1e-3 first overflowed
    // into a Some(inf).
    let dbm = watts_to_dbm(1e308).unwrap();
    assert!(dbm.is_finite(), "watts_to_dbm(1e308) = {dbm}");
    close(dbm, 3110.0, 1e-9, "1e308 W in dBm");
    close(watts_to_dbm(0.001).unwrap(), 0.0, 1e-12, "1 mW");
    rel_close(dbm_to_watts(30.0).unwrap(), 1.0, 1e-12, "30 dBm");
}

// ---------------------------------------------------------------------
// numeric: Rational::parse representable zero-padded literals
// ---------------------------------------------------------------------

#[test]
fn proof10_rational_parse_zero_padding() {
    use crate::numeric::Rational;
    // Leading/trailing zeros pushed representable literals past
    // the digit cap: the value is small, only the spelling is
    // long (still inside the byte cap).
    let one = Rational::parse(&format!("{}1", "0".repeat(60))).unwrap();
    assert_eq!((one.numerator(), one.denominator()), (1, 1));
    let one = Rational::parse(&format!("1.{}", "0".repeat(60))).unwrap();
    assert_eq!((one.numerator(), one.denominator()), (1, 1));
    let half = Rational::parse(&format!("{}1/{}2", "0".repeat(50), "0".repeat(50))).unwrap();
    assert_eq!((half.numerator(), half.denominator()), (1, 2));
    // 10^39 * 10^-36 = 1000, representable.
    let thousand = Rational::parse(&format!("1{}e-36", "0".repeat(39))).unwrap();
    assert_eq!((thousand.numerator(), thousand.denominator()), (1000, 1));
    // Genuinely unrepresentable stays refused.
    assert!(Rational::parse(&format!("0.{}1", "0".repeat(60))).is_none());
}

// ---------------------------------------------------------------------
// analysis: Date::add_months saturation must not wrap backwards,
// parse_dataset input bound
// ---------------------------------------------------------------------

#[test]
fn proof10_add_months_saturation_monotonic() {
    use crate::analysis::{Date, MAX_DATE_YEAR};
    // Year clamped but month kept wrapping: Dec of the last
    // year + 1 month landed in Jan of the same year, eleven
    // months backwards.
    let last = Date::new(MAX_DATE_YEAR, 12, 15).unwrap();
    assert_eq!(last.add_months(1), last);
    assert_eq!(last.add_months(13), last);
    let first = Date::new(-MAX_DATE_YEAR, 1, 15).unwrap();
    assert_eq!(first.add_months(-1), first);
    assert_eq!(first.add_months(-13), first);
    // Ordinary month arithmetic unchanged.
    assert_eq!(
        Date::new(2024, 1, 31).unwrap().add_months(1),
        Date::new(2024, 2, 29).unwrap()
    );
}

#[test]
fn proof10_parse_dataset_input_cap() {
    use crate::analysis::parse_dataset;
    // Unbounded whitespace/token scanning before the value cap.
    let hostile = " ".repeat(2_000_000);
    let err = parse_dataset(&hostile).unwrap_err();
    assert!(err.contains("too large"), "got: {err}");
    assert_eq!(parse_dataset("1, 2, 3").unwrap(), vec![1.0, 2.0, 3.0]);
}

// ---------------------------------------------------------------------
// applied: forged DateTime, strict ISO widths, vec3 cancellation,
// needle-triangle area at extreme scale
// ---------------------------------------------------------------------

#[test]
fn proof10_datetime_forged_date_and_iso_widths() {
    use crate::analysis::Date;
    use crate::applied::{parse_iso_date, parse_iso_datetime, DateTime};
    // DateTime::new checked the clock but not the calendar:
    // a struct-literal Feb 31 constructed fine and printed as
    // an ISO string.
    let forged = Date {
        year: 2023,
        month: 2,
        day: 31,
    };
    assert!(DateTime::new(forged, 0, 0, 0).is_none());
    assert!(DateTime::new(Date::new(2024, 2, 29).unwrap(), 23, 59, 59).is_some());
    // ISO widths are part of the format: single-digit fields
    // and signed month/day were repaired by integer parsing.
    for text in [
        "2024-2-03",
        "2024-02-3",
        "24-02-03",
        "2024-+2-03",
        "2024-02-+3",
    ] {
        assert!(parse_iso_date(text).is_none(), "{text} accepted");
    }
    for text in [
        "2024-02-03T4:05:06",
        "2024-02-03T04:5:06",
        "2024-02-03T04:05:6",
    ] {
        assert!(parse_iso_datetime(text).is_none(), "{text} accepted");
    }
    assert!(parse_iso_date("2024-02-03").is_some());
    assert!(parse_iso_date("-000001-01-01").is_some());
    assert!(parse_iso_datetime("2024-02-03T04:05").is_some());
}

#[test]
fn proof10_vec3_dot_cross_cancellation() {
    use crate::applied::{vec3_cross, vec3_dot};
    // Products overflow to inf and cancel to NaN although the
    // true dot/cross are exactly zero.
    assert_eq!(
        vec3_dot((1e308, 1e308, 0.0), (1e308, -1e308, 0.0)),
        Some(0.0)
    );
    assert_eq!(
        vec3_cross((1e308, 1e308, 0.0), (1e308, 1e308, 0.0)),
        Some((0.0, 0.0, 0.0))
    );
    // Tiny components: products underflow to zero although the
    // scaled result is representable... at 1e-200 the true dot
    // 1e-400 is not representable, so zero is correct there;
    // use a mix whose true value is representable.
    rel_close(
        vec3_dot((1e308, 1e-308, 0.0), (1e-308, 1e308, 0.0)).unwrap(),
        2.0,
        1e-12,
        "mixed-scale dot",
    );
}

#[test]
fn proof10_triangle_area_needle_extreme() {
    use crate::applied::triangle_area_sss;
    // Isosceles needle: sides 1e308, 1e308, 1e-308 has area
    // ~0.5 (base * height / 2 with height ~1e308). The f64
    // degenerate check `b + c <= a` rounded c away and refused
    // a valid triangle; the Heron product overflowed too.
    let area = triangle_area_sss(1e308, 1e308, 1e-308).unwrap();
    rel_close(area, 0.5, 1e-9, "needle area");
    rel_close(
        triangle_area_sss(3.0, 4.0, 5.0).unwrap(),
        6.0,
        1e-12,
        "3-4-5",
    );
    assert!(triangle_area_sss(1.0, 1.0, 3.0).is_none());
    assert!(triangle_area_sss(1.0, 1.0, 2.0).is_none());
}

// ---------------------------------------------------------------------
// leap22: SIR tiny seed, normal loss/quantile tails, Black-76
// cancellation, simulate_sir time overflow, newsvendor mean
// ---------------------------------------------------------------------

#[test]
fn proof10_sir_tiny_seed_still_epidemic() {
    use crate::leap22::sir_final_attack_rate;
    // i0 = 1.39e-17: f(s0) = s0(1-exp(-R0 i0)) rounded to
    // exactly 0, so a seeded epidemic read as no epidemic.
    let attack = sir_final_attack_rate(2.0, 0.9, 0.09999999999999996).unwrap();
    assert!(attack > 0.6, "tiny-seed attack rate {attack}");
    // Fractions summing past 1 (in exact arithmetic on the
    // f64 inputs) must not yield a negative attack rate.
    if let Some(v) = sir_final_attack_rate(2.0, 0.9, 0.1 - 1e-17) {
        assert!(v >= 0.0, "negative attack rate {v}");
    }
    // No seed, no epidemic; subcritical seed dies out.
    assert_eq!(sir_final_attack_rate(2.0, 0.9, 0.1), Some(0.0));
    let small = sir_final_attack_rate(0.5, 0.9, 0.09).unwrap();
    assert!(small > 0.01 && small < 0.05, "subcritical {small}");
}

#[test]
fn proof10_normal_loss_and_safety_stock_tails() {
    use crate::leap22::{normal_loss, safety_stock};
    // L(8) = 7.55e-17 > 0; the Abramowitz-Stegun CDF made it
    // negative.
    let loss = normal_loss(8.0).unwrap();
    assert!(loss >= 0.0, "normal_loss(8) = {loss}");
    rel_close(loss, 7.55e-17, 0.05, "normal_loss(8)");
    rel_close(normal_loss(0.0).unwrap(), 0.3989422804014327, 1e-12, "L(0)");
    // Quantile bracketed to (-10, 10) on a saturating CDF
    // silently clamped: z(5e-324) is about -38.3.
    let ss = safety_stock(5e-324, 1.0).unwrap();
    assert!(ss < -30.0, "safety_stock(5e-324) = {ss}");
    close(
        safety_stock(0.95, 2.0).unwrap(),
        3.289707253902944,
        1e-8,
        "ss 95%",
    );
}

#[test]
fn proof10_black76_atm_tiny_vol_huge_forward() {
    use crate::leap22::{black76, ExoticKind};
    // CDF approximation dust (~1e-9 absolute) times a 1e308
    // forward swamped the true price F*phi(0)*sigma.
    let q = black76(ExoticKind::Call, 1e308, 1e308, 1e-16, 1.0, 1.0).unwrap();
    rel_close(
        q.price,
        1e308 * 0.3989422804014327 * 1e-16,
        0.01,
        "black76 ATM tiny vol",
    );
    let p = black76(ExoticKind::Put, 1e308, 1e308, 1e-16, 1.0, 1.0).unwrap();
    rel_close(p.price, q.price, 0.01, "put-call parity ATM");
}

#[test]
fn proof10_simulate_sir_time_finite() {
    use crate::leap22::simulate_sir;
    // t = step * dt overflowed to inf in the returned
    // trajectory.
    let traj = simulate_sir(0.0, 0.0, 1.0, 0.0, 0.0, 1e308, 2);
    if let Some(points) = traj {
        assert!(
            points.iter().all(|p| p.t.is_finite()),
            "non-finite trajectory time"
        );
    }
}

#[test]
fn proof10_newsvendor_negative_mean_refused() {
    use crate::leap22::newsvendor_normal;
    // Negative mean demand produced negative expected sales;
    // the sd == 0 branch clamped, the sd > 0 branch did not.
    assert!(newsvendor_normal(-100.0, 1.0, 10.0, 5.0, 0.0).is_none());
    assert!(newsvendor_normal(100.0, 10.0, 10.0, 5.0, 0.0).is_some());
}

// ---------------------------------------------------------------------
// leap17/18: Kalman PSD floor, Delaunay scale, Voronoi bisector
// ---------------------------------------------------------------------

#[test]
fn proof10_kalman_negative_variance_refused() {
    use crate::leap17::{kalman_forecast, KalmanModel};
    // is_psd tolerance had an absolute floor (1e-10 * max(1,
    // scale)), so a -1e-11 variance validated and forecast.
    let model = KalmanModel {
        transition: vec![vec![1.0]],
        observation: vec![vec![1.0]],
        process_cov: vec![vec![0.0]],
        obs_cov: vec![vec![1.0]],
        initial_mean: vec![0.0],
        initial_cov: vec![vec![-1e-11]],
    };
    assert!(model.validate().is_none());
    assert!(kalman_forecast(&model, &[0.0], &[vec![-1e-11]], 1).is_none());
    let mut good = model.clone();
    good.initial_cov = vec![vec![1e-11]];
    assert!(good.validate().is_some());
}

#[test]
fn proof10_delaunay_tiny_scale() {
    use crate::leap18::{delaunay_is_valid, delaunay_triangulation};
    use crate::leap8::Point;
    let pt = |x: f64, y: f64| Point { x, y };
    // Square side 1e-10 plus centre: centre is strictly
    // inside the circumcircle of [0,1,2], but the validity
    // tolerance had an absolute floor.
    let s = 1e-10;
    let pts = vec![
        pt(0.0, 0.0),
        pt(s, 0.0),
        pt(s, s),
        pt(0.0, s),
        pt(s / 2.0, s / 2.0),
    ];
    assert_eq!(delaunay_is_valid(&pts, &[[0, 1, 2]]), Some(false));
    // A 1e-200 square is not collinear: cross products
    // underflowed to zero and it returned an empty
    // triangulation.
    let t = 1e-200;
    let tiny = vec![pt(0.0, 0.0), pt(t, 0.0), pt(t, t), pt(0.0, t)];
    assert_eq!(delaunay_triangulation(&tiny).unwrap().len(), 2);
    let unit = vec![pt(0.0, 0.0), pt(1.0, 0.0), pt(1.0, 1.0), pt(0.0, 1.0)];
    assert_eq!(delaunay_triangulation(&unit).unwrap().len(), 2);
}

#[test]
fn proof10_voronoi_bisector_far_from_origin() {
    use crate::leap18::voronoi_cells;
    use crate::leap8::Point;
    let pt = |x: f64, y: f64| Point { x, y };
    // Bisector rhs formed as |pj|^2-|pi|^2 cancelled at 1e9:
    // cells left a strip belonging to neither.
    let cells = voronoi_cells(&[pt(1e9, 0.0), pt(1e9, 2.0)], pt(-1.0, -1.0), pt(1.0, 3.0)).unwrap();
    let top0 = cells[0].iter().map(|p| p.y).fold(f64::MIN, f64::max);
    let bottom1 = cells[1].iter().map(|p| p.y).fold(f64::MAX, f64::min);
    close(top0, 1.0, 1e-9, "cell0 top");
    close(bottom1, 1.0, 1e-9, "cell1 bottom");
}

// ---------------------------------------------------------------------
// leap7/8: quaternion speed scale, implied-vol tolerance,
// Bezier split finiteness, segment distance scale
// ---------------------------------------------------------------------

#[test]
fn proof10_quaternion_integrate_speed_scale() {
    use crate::leap7::Quaternion;
    // Squared speed underflowed to 0, so a 1-radian rotation
    // read as no rotation; the mirror overflowed to inf and
    // refused.
    for (omega, dt) in [([1e-200, 0.0, 0.0], 1e200), ([1e200, 0.0, 0.0], 1e-200)] {
        let q = Quaternion::identity()
            .integrate_angular_velocity(omega, dt)
            .unwrap();
        close(
            q.angular_distance(Quaternion::identity()).unwrap(),
            1.0,
            1e-12,
            "integrated angle",
        );
    }
}

#[test]
fn proof10_implied_vol_tiny_scale_arbitrage_refused() {
    use crate::leap8::{implied_volatility, OptionKind};
    // Absolute 1e-12 price tolerance swamped a 1e-300 spot:
    // a quote 1e287x the vol=5 ceiling clamped to vol ~5.
    assert!(implied_volatility(OptionKind::Call, 5e-13, 1e-300, 1e-300, 0.0, 1.0).is_none());
    assert!(implied_volatility(OptionKind::Call, 7.97, 100.0, 100.0, 0.0, 1.0).is_some());
}

#[test]
fn proof10_bezier_split_finite_control_points() {
    use crate::leap8::{CubicBezier, Point};
    let pt = |x: f64| Point { x, y: 0.0 };
    // Difference-form lerp overflowed: split returned Some
    // with inf/NaN control points.
    let curve = CubicBezier::new(pt(-1e308), pt(1e308), pt(-1e308), pt(1e308)).unwrap();
    let (left, right) = curve.split(0.5).unwrap();
    for p in [left.p1, left.p2, left.p3, right.p0, right.p1, right.p2] {
        assert!(
            p.x.is_finite() && p.y.is_finite(),
            "non-finite split point {p:?}"
        );
    }
    close(left.p3.x, 0.0, 1e292, "split junction");
}

#[test]
fn proof10_point_segment_distance_scale() {
    use crate::leap8::{point_segment_distance, Point};
    let pt = |x: f64, y: f64| Point { x, y };
    // Squared segment length under/overflowed, so tiny and
    // huge segments read as degenerate / NaN.
    rel_close(
        point_segment_distance(pt(1e-200, 1e-200), pt(0.0, 0.0), pt(1e-200, 0.0)).unwrap(),
        1e-200,
        1e-12,
        "tiny segment distance",
    );
    rel_close(
        point_segment_distance(pt(1e200, 1e200), pt(0.0, 0.0), pt(1e200, 0.0)).unwrap(),
        1e200,
        1e-12,
        "huge segment distance",
    );
}

// ---------------------------------------------------------------------
// leap9/10/11/14: forged PCA, CTMC generator scale, M/M/c
// overflow, second-order dominant pole, parallel reliability,
// yield-curve extrapolation
// ---------------------------------------------------------------------

#[test]
fn proof10_pca_project_forged_component_refused() {
    use crate::leap9::{pca_project, Pca};
    // zip silently truncated a short component, dropping a
    // coordinate from the projection.
    let forged = Pca {
        mean: vec![0.0, 0.0],
        eigenvalues: vec![1.0],
        components: vec![vec![1.0]],
        explained_variance_ratio: vec![1.0],
    };
    assert!(pca_project(&forged, &[3.0, 4.0], 1).is_none());
    let mut nan_mean = forged.clone();
    nan_mean.components = vec![vec![1.0, 0.0]];
    nan_mean.mean = vec![f64::NAN, 0.0];
    assert!(pca_project(&nan_mean, &[3.0, 4.0], 1).is_none());
    let good = Pca {
        mean: vec![1.0, 1.0],
        eigenvalues: vec![1.0],
        components: vec![vec![0.6, 0.8]],
        explained_variance_ratio: vec![1.0],
    };
    close(
        pca_project(&good, &[3.0, 4.0], 1).unwrap()[0],
        3.6,
        1e-12,
        "pca",
    );
}

#[test]
fn proof10_ctmc_tiny_generator_mass_leak_refused() {
    use crate::leap10::ctmc_distribution;
    // Absolute 1e-9 row-sum tolerance accepted a generator
    // whose only exit rate leaked mass: the returned
    // "distribution" summed to e^-1.
    assert!(ctmc_distribution(&[vec![-1e-12, 0.0], vec![0.0, 0.0]], &[1.0, 0.0], 1e12).is_none());
    let dist =
        ctmc_distribution(&[vec![-1e-12, 1e-12], vec![0.0, 0.0]], &[1.0, 0.0], 1e12).unwrap();
    close(dist.iter().sum(), 1.0, 1e-9, "ctmc mass");
    close(dist[0], (-1.0f64).exp(), 1e-9, "ctmc survival");
}

#[test]
fn proof10_mmc_queue_huge_rates() {
    use crate::leap10::mmc_queue;
    // c*mu overflowed to inf, zeroing mean wait/queue for a
    // stable queue.
    let m = mmc_queue(1.5e308, 1e308, 2).unwrap();
    close(m.mean_in_queue, 1.9285714285714286, 1e-9, "mmc mean queue");
    rel_close(m.mean_wait, 1.2857142857142858e-308, 1e-9, "mmc mean wait");
    close(
        m.mean_in_system,
        3.4285714285714284,
        1e-9,
        "mmc mean system",
    );
}

#[test]
fn proof10_second_order_huge_zeta() {
    use crate::leap11::second_order_metrics;
    // zeta^2 overflowed: dominant pole was -inf and the
    // settling/rise times were -0.0.
    let m = second_order_metrics(1.0, 1e200).unwrap();
    rel_close(m.settling_time_2pct, 8e200, 1e-9, "settling");
    rel_close(m.rise_time, 9.0f64.ln() * 2e200, 1e-9, "rise");
}

#[test]
fn proof10_parallel_reliability_tiny_components() {
    use crate::leap11::parallel_reliability;
    // 1 - 1e-17 == 1 in f64, so 10,000 tiny components
    // vanished entirely.
    let r = parallel_reliability(&vec![1e-17; 10_000]).unwrap();
    rel_close(r, 1e-13, 0.01, "parallel reliability");
    close(
        parallel_reliability(&[0.5, 0.5]).unwrap(),
        0.75,
        1e-15,
        "parallel",
    );
}

#[test]
fn proof10_yield_curve_tiny_tenor_extrapolation() {
    use crate::leap14::YieldCurve;
    // Flat-forward rate overflowed to inf at a subnormal
    // tenor, returning a zero discount factor.
    let curve = YieldCurve::from_discounts(&[(5e-324, 0.5)]).unwrap();
    close(curve.discount(1e-323).unwrap(), 0.25, 1e-12, "discount");
}

// ---------------------------------------------------------------------
// leap21: MILP infeasible snap, forged PermGroup methods
// ---------------------------------------------------------------------

#[test]
fn proof10_milp_fractional_snap_not_infeasible_optimal() {
    use crate::leap16::{LpConstraint, LpSense};
    use crate::leap21::{solve_milp, MilpProblem, MilpStatus};
    // LP optimum 0.99999995 snapped to 1 and passed a 1e-6
    // feasibility tolerance: "Optimal" above its own LP
    // bound, at an infeasible point.
    let problem = MilpProblem {
        objective: vec![1.0],
        maximize: true,
        constraints: vec![LpConstraint {
            coeffs: vec![1.0],
            sense: LpSense::Le,
            rhs: 0.99999995,
        }],
        lower: vec![0.0],
        upper: vec![1.0],
        integer: vec![true],
    };
    let sol = solve_milp(&problem, 100).unwrap();
    assert_eq!(sol.status, MilpStatus::Optimal);
    assert_eq!(sol.x, vec![0.0]);
    close(sol.objective, 0.0, 1e-12, "milp objective");
}

#[test]
fn proof10_perm_group_forged_elements_refused_everywhere() {
    use crate::leap21::PermGroup;
    // Only some methods validated closure; the rest happily
    // described a non-group.
    let forged = PermGroup {
        degree: 3,
        generators: vec![],
        elements: vec![vec![0, 1, 2], vec![1, 2, 0]],
    };
    assert!(forged.order().is_none());
    assert!(forged.orbit(0).is_none());
    assert!(forged.exponent().is_none());
    assert!(forged.stabilizer(0).is_none());
    assert!(forged.centralizer_size(&[0, 1, 2]).is_none());
    let good = PermGroup::generated(3, &[vec![1, 2, 0]]).unwrap();
    assert_eq!(good.order(), Some(3));
}

// ---------------------------------------------------------------------
// leap23: engineering formulas at tiny scale
// ---------------------------------------------------------------------

#[test]
fn proof10_leap23_tiny_scale_formulas() {
    use crate::leap23::{
        mohr_circle, open_channel_rectangular_flow, open_channel_rectangular_normal_depth,
        slenderness_ratio, von_mises_plane,
    };
    // Products/squares underflowed before division/sqrt.
    rel_close(
        slenderness_ratio(1e-200, 1e-200, 1e-200).unwrap(),
        1e-200,
        1e-12,
        "slenderness",
    );
    rel_close(
        von_mises_plane(1e-200, 0.0, 0.0).unwrap(),
        1e-200,
        1e-12,
        "von mises",
    );
    let mohr = mohr_circle(1e-200, -1e-200, 0.0).unwrap();
    rel_close(mohr.radius, 1e-200, 1e-12, "mohr radius");
    rel_close(mohr.sigma1, 1e-200, 1e-12, "mohr sigma1");
    rel_close(mohr.sigma2, -1e-200, 1e-12, "mohr sigma2");
    // Normal-depth bisection bracket/break were absolute:
    // returned depth carried 1e10x the target flow.
    let depth = open_channel_rectangular_normal_depth(1.0, 1e-30, 0.03, 0.001).unwrap();
    let flow = open_channel_rectangular_flow(1.0, depth, 0.03, 0.001)
        .unwrap()
        .flow_rate;
    rel_close(flow, 1e-30, 0.01, "normal depth flow");
}
