//! Proof/depth round 5: hostile and false-ready inputs the
//! earlier rounds left behind — display formatting eating
//! significant zeros, compound-conversion ratios under/over-
//! flowing before the value is applied, a harmonic mean whose
//! reciprocals cancel at subnormal scale, unbounded caller
//! text echoed into errors/audit, graph bisection midpoints
//! overflowing at huge same-sign bounds, tiny-scaled kinks
//! passing absolute derivative floors, persistence length
//! caps checked before sanitize expansion, Poisson CDF
//! wrong at its own cap, integer overflow in CRT / forged
//! date arithmetic, scale-invariant statistics and
//! distributions refusing at extreme magnitudes, bracketed
//! root finders reporting a non-root after exhausting their
//! iteration cap, and work bombs whose caps were checked
//! only after the expensive loop.

#![cfg(test)]

use crate::agent::{AgentApi, AgentPermissions};
use crate::calc::Calculator;

fn close(got: f64, want: f64, tol: f64, what: &str) {
    assert!(
        (got - want).abs() <= tol,
        "{what}: got {got}, want {want} (tol {tol})"
    );
}

fn api() -> AgentApi {
    AgentApi::new(Calculator::new(), AgentPermissions::default())
}

#[test]
fn proof5_format_number_keeps_significant_zeros() {
    use crate::engine::format_number;
    // Non-integers >= 1e11 format with zero decimals, so the
    // fractional-zero trim must not eat integer zeros:
    // 1e15 + 0.5 displayed as "1".
    assert_eq!(
        format_number(1_000_000_000_000_000.5),
        "1,000,000,000,000,000"
    );
    assert_eq!(format_number(100_000_000_000.5), "100,000,000,000");
    assert_eq!(format_number(-100_000_000_000.5), "-100,000,000,000");
    assert_eq!(
        format_number(1_200_000_000_000_000.5),
        "1,200,000,000,000,000"
    );
    // Ordinary trimming still works.
    assert_eq!(format_number(1.5), "1.5");
    assert_eq!(format_number(1200.0), "1,200");
    assert_eq!(format_number(0.30000000000000004), "0.3");
}

#[test]
fn proof5_convert_compound_ratio_extremes() {
    use crate::convert::convert_compound;
    // The factor ratio (~10^-334) underflowed to 0 before the
    // value was applied, reporting Ok(0.0) for ~3.3e-27; the
    // reverse direction falsely refused a finite ~3e26.
    let v = convert_compound(1e308, "day^-24", "GHz^24").unwrap();
    close(v.log10(), -26.476, 0.01, "compound underflow direction");
    let v = convert_compound(1e-308, "GHz^24", "day^-24").unwrap();
    close(v.log10(), 26.476, 0.01, "compound overflow direction");
    // Ordinary compound conversion unchanged.
    close(
        convert_compound(36.0, "km/h", "m/s").unwrap(),
        10.0,
        1e-12,
        "km/h to m/s",
    );
    // A genuinely overflowing result still refuses.
    assert!(convert_compound(1e308, "GHz^24", "day^-24").is_err());
}

#[test]
fn proof5_harmmean_reciprocal_cancellation() {
    use crate::engine::{evaluate, AngleMode};
    // Reciprocals of the subnormal pair cancel, leaving
    // harmmean = 3/1 = 3; dividing before rescaling formed
    // 3 / -5e-324 = -inf and reported Overflow.
    let v = evaluate("harmmean(5e-324,-5e-324,1)", AngleMode::Deg).unwrap();
    close(v, 3.0, 1e-12, "harmmean cancellation");
    let v = evaluate("harmmean(1,2,4)", AngleMode::Deg).unwrap();
    close(v, 12.0 / 7.0, 1e-12, "harmmean ordinary");
    let v = evaluate("harmmean(5e-324,5e-324)", AngleMode::Deg).unwrap();
    assert_eq!(v, 5e-324);
}

#[test]
fn proof5_caller_text_echoes_are_bounded() {
    use crate::convert::{convert_compound, convert_named};
    let huge = "x".repeat(100_000);
    // Unknown category/unit names were echoed whole.
    let err = convert_named(&huge, 1.0, "m", "cm").unwrap_err();
    assert!(err.len() < 500, "category echo {} bytes", err.len());
    let err = convert_named("Length", 1.0, &huge, "cm").unwrap_err();
    assert!(err.len() < 500, "unit echo {} bytes", err.len());
    // Whitespace padding bypassed the compound-unit length
    // cap (trim first), then the incompatible-dimensions
    // error echoed the padded text whole.
    let padded = format!("{}m", " ".repeat(100_000));
    let err = convert_compound(1.0, &padded, "s").unwrap_err();
    assert!(err.len() < 500, "compound echo {} bytes", err.len());
    // Agent rational: padding bypassed the literal cap the
    // same way and the audit detail copied the whole text.
    let mut api = api();
    let padded = format!("{}1", " ".repeat(100_000));
    assert!(api.rational(&padded, 1).is_err());
    assert_eq!(api.rational("22/7", 2).unwrap().to_string(), "22/7");
    // Unknown kind strings are refused and the audit detail
    // stays bounded (pin: the copy must not be made at all).
    assert!(api.modular(&huge, 3, 7, 3).is_err());
    assert!(api.audit().last().unwrap().detail.len() < 600);
    assert!(api
        .option_price(&huge, 100.0, 100.0, 0.05, 0.2, 1.0, 4)
        .is_err());
    assert!(api.audit().last().unwrap().detail.len() < 600);
}

#[test]
fn proof5_graph_intersection_huge_bounds_and_label() {
    use crate::graph::{find_intersections, GraphFunction};
    // Bracket midpoint 0.5*(lo+hi) overflowed to inf at huge
    // same-sign bounds, so the crossing at 1.7e308 vanished.
    let functions = vec![GraphFunction::new("x/1e308"), GraphFunction::new("1.7")];
    let hits = find_intersections(&functions, 1.6e308, 1.79e308);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!((hits[0].x / 1.7e308 - 1.0).abs() < 1e-9, "{hits:?}");
    close(hits[0].y, 1.7, 1e-9, "intersection y");
    // label(usize::MAX) overflowed index + 1.
    assert!(!GraphFunction::label(usize::MAX).is_empty());
    assert_eq!(GraphFunction::label(0), "y1");
}

#[test]
fn proof5_tiny_kink_derivatives_refused() {
    use crate::graph::{derivative, second_derivative};
    // A scaled kink is still a kink: absolute floors in the
    // agreement checks accepted 1e-12*abs(x) at 0 as smooth.
    assert_eq!(derivative("0.000000000001*abs(x)", 0.0), None);
    assert_eq!(second_derivative("0.000000000001*abs(x)", 0.0), None);
    assert_eq!(derivative("abs(x)", 0.0), None);
    // Smooth functions at the same points still answer.
    close(derivative("x^2", 0.0).unwrap(), 0.0, 1e-6, "d x^2 at 0");
    close(
        second_derivative("x^4", 0.0).unwrap(),
        0.0,
        1e-6,
        "d2 x^4 at 0",
    );
    close(derivative("x^2", 3.0).unwrap(), 6.0, 1e-5, "d x^2 at 3");
    close(
        second_derivative("x^2", 3.0).unwrap(),
        2.0,
        1e-3,
        "d2 x^2 at 3",
    );
}

#[test]
fn proof5_persist_sanitize_expansion_and_header_echo() {
    use crate::graph::GraphState;
    use crate::persist::{deserialize_into, deserialize_with_graph_into, HEADER};
    // Length caps were checked before sanitize, which expands
    // tau -> "tau": 60 tau (120 bytes, at cap) loaded as a
    // 180-char graph expression the serializer then silently
    // truncated on re-save.
    let store = format!("{HEADER}\ngraph 1 {}\n", "τ".repeat(60));
    let mut calc = Calculator::new();
    let mut graph = GraphState::default();
    assert!(deserialize_with_graph_into(&mut calc, &mut graph, &store).is_err());
    // History twin: 250 tau = 500 bytes loaded past the cap.
    let store = format!("{HEADER}\nhistory 1 {}\n", "τ".repeat(250));
    assert!(deserialize_into(&mut calc, &store).is_err());
    // A legitimate store still loads.
    let store = format!("{HEADER}\ngraph 1 x^2\nhistory 3 1+2\n");
    deserialize_with_graph_into(&mut calc, &mut graph, &store).unwrap();
    // The unsupported-version error echoed the whole first
    // line (up to the 256 KiB store cap).
    let store = format!("crabby-calculator {}\n", "9".repeat(100_000));
    let err = deserialize_into(&mut calc, &store).unwrap_err();
    assert!(err.len() < 500, "header echo {} bytes", err.len());
}

#[test]
fn proof5_fuel_economy_identity_subnormal() {
    use crate::convert::convert_named;
    // Identity conversion routed through the reciprocal
    // litres/100km form: 235.21 / 5e-324 = inf, so a valid
    // positive subnormal mpg value "overflowed" converting
    // to itself.
    assert_eq!(
        convert_named("Fuel economy", 5e-324, "mpg", "mpg").unwrap(),
        5e-324
    );
    assert_eq!(
        convert_named("Fuel economy", 5e-324, "km/l", "km/l").unwrap(),
        5e-324
    );
    // Ordinary reciprocal conversion unchanged.
    let v = convert_named("Fuel economy", 30.0, "mpg", "l/100km").unwrap();
    close(v, 235.21458333333334 / 30.0, 1e-9, "mpg to l/100km");
}

#[test]
fn proof5_type_char_reports_acceptance_honestly() {
    // Inert keys on a fresh calculator inserted nothing but
    // reported acceptance.
    for c in [')', '+', '%', ','] {
        let mut calc = Calculator::new();
        assert!(!calc.type_char(c), "type_char({c:?}) on fresh calc");
        assert_eq!(calc.expression(), "");
    }
    let mut calc = Calculator::new();
    assert!(calc.type_char('5'));
    assert_eq!(calc.expression(), "5");
    // At the expression cap a further digit is refused, not
    // silently dropped while reporting success.
    let mut calc = Calculator::new();
    while calc.type_char('7') {}
    let len = calc.expression().len();
    assert!(!calc.type_char('7'));
    assert_eq!(calc.expression().len(), len);
}

#[test]
fn proof5_poisson_cdf_at_cap_boundary() {
    use crate::analysis::{poisson_cdf, poisson_pmf};
    // The upper-tail walk stopped at i == MAX_BINOMIAL_N,
    // dropping half the mass when lambda ~ k ~ cap.
    let v = poisson_cdf(99_999.0, 99_999).unwrap();
    assert!((0.49..0.51).contains(&v), "cdf(99999,99999) = {v}");
    let v = poisson_cdf(100_000.0, 100_000).unwrap();
    assert!((0.49..0.51).contains(&v), "cdf(100000,100000) = {v}");
    // k at the cap with small lambda needs pmf(k+1)
    // internally; that must not refuse the whole CDF.
    let v = poisson_cdf(3.0, 100_000).unwrap();
    assert!(v > 0.999999, "cdf(3,100000) = {v}");
    // Ordinary values unchanged.
    close(
        poisson_pmf(3.0, 2).unwrap(),
        0.22404180765538775,
        1e-12,
        "pmf",
    );
    close(
        poisson_cdf(3.0, 2).unwrap(),
        0.4231900811268435,
        1e-9,
        "cdf",
    );
    // Past the former cap the KL form answers (underflow 0).
    assert_eq!(poisson_pmf(1.0, 100_001), Some(0.0));
}

#[test]
fn proof5_chinese_remainder_overflow_refused() {
    use crate::applied::chinese_remainder;
    // lcm = modulus / g * m overflowed i128 before the
    // 2^120 cap comparison could refuse the system.
    assert_eq!(
        chinese_remainder(&[(0, 1i64 << 62), (0, 3i64.pow(36)), (0, 5i64.pow(27))]),
        None
    );
    // Ordinary CRT unchanged: x = 2 (mod 3), x = 3 (mod 5).
    assert_eq!(chinese_remainder(&[(2, 3), (3, 5)]), Some((8, 15)));
}

#[test]
fn proof5_forged_datetime_arithmetic_saturates() {
    use crate::analysis::Date;
    use crate::applied::{xnpv, DateTime};
    // Pub fields allow forged literals; to_days() clamps to
    // an i64 extreme and * 86_400 then overflowed.
    let dt = DateTime {
        date: Date {
            year: i64::MAX,
            month: 1,
            day: 1,
        },
        hour: 0,
        minute: 0,
        second: 0,
    };
    assert_eq!(dt.to_unix_seconds(), i64::MAX);
    let dt = DateTime {
        date: Date {
            year: i64::MIN,
            month: 1,
            day: 1,
        },
        hour: 0,
        minute: 0,
        second: 0,
    };
    assert_eq!(dt.to_unix_seconds(), i64::MIN);
    // xnpv: date.to_days() - base overflowed for forged
    // opposite-extreme flow dates.
    let flows = [
        (
            Date {
                year: i64::MIN,
                month: 1,
                day: 1,
            },
            -100.0,
        ),
        (
            Date {
                year: i64::MAX,
                month: 1,
                day: 1,
            },
            100.0,
        ),
    ];
    assert_eq!(xnpv(0.05, &flows), None);
    // Ordinary unix time unchanged.
    let dt = DateTime::new(Date::new(1970, 1, 2).unwrap(), 0, 0, 0).unwrap();
    assert_eq!(dt.to_unix_seconds(), 86_400);
}

#[test]
fn proof5_welch_t_test_scale_invariant() {
    use crate::analysis::{one_sample_t_test, welch_t_test};
    // Sample variance overflowed (1e200 scale) or underflowed
    // to zero (1e-200) although the statistic is
    // scale-invariant: identical samples, t = 0, df = 4.
    for scale in [1e200, 1e-200, 1.0] {
        let a = [0.0, scale, 2.0 * scale];
        let r = welch_t_test(&a, &a).unwrap();
        close(r.statistic, 0.0, 1e-12, "welch statistic");
        close(r.degrees_of_freedom, 4.0, 1e-9, "welch df");
        close(r.p_value, 1.0, 1e-12, "welch p");
        assert_eq!(r.mean_difference, 0.0);
        // One-sample twin: sd overflowed/underflowed the
        // same way.
        let r = one_sample_t_test(&a, scale).unwrap();
        close(r.statistic, 0.0, 1e-12, "one-sample statistic");
        close(r.p_value, 1.0, 1e-12, "one-sample p");
    }
}

#[test]
fn proof5_distributions_at_extreme_scale() {
    use crate::applied::{
        cartesian_to_polar, rayleigh_cdf, rayleigh_pdf, triangular_cdf, triangular_pdf,
        triangular_quantile, zeta,
    };
    // sigma^2 overflowed/underflowed although x/sigma = 1.
    let v = rayleigh_pdf(1e200, 1e200).unwrap();
    assert!((v / 6.065306597126334e-201 - 1.0).abs() < 1e-9, "pdf {v}");
    close(
        rayleigh_cdf(1e200, 1e200).unwrap(),
        0.3934693402873666,
        1e-12,
        "cdf",
    );
    let v = rayleigh_pdf(1e-200, 1e-200).unwrap();
    assert!((v / 6.065306597126334e199 - 1.0).abs() < 1e-9, "pdf {v}");
    close(
        rayleigh_cdf(1e-200, 1e-200).unwrap(),
        0.3934693402873666,
        1e-12,
        "cdf",
    );
    // b - a overflowed for a wide finite support.
    close(
        triangular_cdf(0.0, -1e308, 1e308, 0.0).unwrap(),
        0.5,
        1e-12,
        "tri cdf",
    );
    close(
        triangular_quantile(0.5, -1e308, 1e308, 0.0).unwrap(),
        0.0,
        1e292,
        "tri median",
    );
    let v = triangular_pdf(0.0, -1e308, 1e308, 0.0).unwrap();
    assert!((v / 1e-308 - 1.0).abs() < 1e-9, "tri pdf {v}");
    // Bernoulli terms formed inf * 0 for huge s, where
    // zeta(s) is exactly 1 at f64 resolution.
    assert_eq!(zeta(1e30), Some(1.0));
    close(
        zeta(2.0).unwrap(),
        std::f64::consts::PI.powi(2) / 6.0,
        1e-12,
        "zeta2",
    );
    // hypot overflowed into Some((inf, theta)).
    assert_eq!(cartesian_to_polar(1.7e308, 1.7e308), None);
    let (r, theta) = cartesian_to_polar(3.0, 4.0).unwrap();
    close(r, 5.0, 1e-12, "polar r");
    close(theta, (4.0f64).atan2(3.0), 1e-12, "polar theta");
}

#[test]
fn proof5_root_finders_huge_bracket_honest() {
    use crate::numeric::{bisect_root, illinois_root, newton_root_bracketed};
    // 200 iterations cannot shrink [-1e308, 1e308] to
    // tolerance; the solvers reported the leftover midpoint
    // (~1e248) as a root with an enormous residual. Refuse
    // or actually locate the root — never dress up the
    // unconverged iterate.
    for solver in [bisect_root, illinois_root, newton_root_bracketed] {
        if let Some(r) = solver("x - 1", -1e308, 1e308, 1e-12) {
            assert!(
                (r.root - 1.0).abs() < 1e-6,
                "root {} residual {}",
                r.root,
                r.residual
            );
        }
    }
    // Ordinary brackets still converge.
    let r = bisect_root("x^2 - 2", 0.0, 2.0, 1e-12).unwrap();
    close(r.root, std::f64::consts::SQRT_2, 1e-9, "bisect sqrt2");
}

#[test]
fn proof5_rational_add_representable_result() {
    use crate::numeric::Rational;
    // MAX/2 + MAX/2 = MAX exactly, but the numerator sum
    // MAX + MAX overflowed before reduction.
    let a = Rational::new(i128::MAX, 2).unwrap();
    assert_eq!(a.add(a), Some(Rational::from_int(i128::MAX)));
    let b = Rational::new(i128::MIN + 1, 2).unwrap();
    assert_eq!(b.add(b), Some(Rational::from_int(i128::MIN + 1)));
    // Ordinary addition unchanged; true overflow still None.
    let half = Rational::new(1, 2).unwrap();
    assert_eq!(half.add(half), Some(Rational::from_int(1)));
    assert_eq!(
        Rational::from_int(i128::MAX).add(Rational::from_int(1)),
        None
    );
}

#[test]
fn proof5_durbin_watson_scale_invariant() {
    use crate::applied::durbin_watson;
    // Numerator and denominator both overflowed (or
    // underflowed) although the statistic is exactly 2.
    close(
        durbin_watson(&[1e200, -1e200]).unwrap(),
        2.0,
        1e-12,
        "dw big",
    );
    close(
        durbin_watson(&[1e-200, -1e-200]).unwrap(),
        2.0,
        1e-12,
        "dw small",
    );
    close(
        durbin_watson(&[1.0, -1.0]).unwrap(),
        2.0,
        1e-12,
        "dw ordinary",
    );
}

#[test]
fn proof5_bomb_poisson_pmf_cap_checked_first() {
    use crate::analysis::poisson_pmf;
    // The ln-factorial sum ran over 2..=u32::MAX before the
    // cap check: billions of ln evaluations. The KL form
    // answers in O(1) (underflow to 0) instead of refusing.
    assert_eq!(poisson_pmf(1.0, u32::MAX), Some(0.0));
}

#[test]
fn proof5_bomb_day_count_actual_actual_wide_range() {
    use crate::analysis::Date;
    use crate::applied::{day_count_fraction, DayCount};
    // Actual/actual looped once per year over a valid
    // billion-year range.
    let v = day_count_fraction(
        Date::new(0, 1, 1).unwrap(),
        Date::new(999_999_999, 1, 1).unwrap(),
        DayCount::ActualActual,
    )
    .unwrap();
    close(v, 999_999_999.0, 1e-6, "actual/actual wide");
    // Ordinary split-year fraction unchanged: 2023-07-01 to
    // 2024-07-01 = 184/365 + 182/366.
    let v = day_count_fraction(
        Date::new(2023, 7, 1).unwrap(),
        Date::new(2024, 7, 1).unwrap(),
        DayCount::ActualActual,
    )
    .unwrap();
    close(
        v,
        184.0 / 365.0 + 182.0 / 366.0,
        1e-12,
        "actual/actual split",
    );
}

#[test]
fn proof5_bomb_logistic_regression_work_budget() {
    use crate::leap9::logistic_regression;
    // Each cap is respected individually (100k iterations,
    // 8192 rows, 32 features) but the product is ~26 billion
    // multiply-adds: the work product must be budgeted.
    let row = [0.5f64; 32];
    let x: Vec<&[f64]> = vec![&row; 1024];
    let labels = vec![1.0f64; 1024];
    assert_eq!(logistic_regression(&x, &labels, 0.0, 0.1, 100_000), None);
    // Ordinary training still works.
    let x: Vec<&[f64]> = vec![&[0.0], &[1.0], &[2.0], &[3.0]];
    let labels = [0.0, 0.0, 1.0, 1.0];
    let (_, coef, loss) = logistic_regression(&x, &labels, 0.0, 0.5, 200).unwrap();
    assert!(coef[0] > 0.0 && loss < 0.7, "coef {coef:?} loss {loss}");
}

#[test]
fn proof5_bomb_business_days_holiday_scan() {
    use crate::analysis::Date;
    use crate::applied::add_business_days_with_holidays;
    // Every calendar step linearly scanned 10,000 holidays:
    // ~1.4 billion comparisons for n = 100,000.
    let holidays: Vec<Date> = (0..10_000)
        .map(|i| Date::new(3000 + i / 12, (i % 12) as u32 + 1, 15).unwrap())
        .collect();
    let start = Date::new(2026, 12, 19).unwrap();
    let got = add_business_days_with_holidays(start, 100_000, &holidays).unwrap();
    let plain = start.add_business_days(100_000);
    assert_eq!(got, plain);
}

#[test]
fn proof5_leap_integer_overflow_panics() {
    use crate::leap7::frobenius_number;
    use crate::leap8::{zigzag_decode, zigzag_encode};
    // a*b overflowed i128 for coprime u64 extremes.
    assert_eq!(frobenius_number(u64::MAX, u64::MAX - 2), None);
    assert_eq!(frobenius_number(3, 5), Some(7));
    // value << 1 overflowed i64 at both extremes (panic in
    // debug, correct only by wrapping luck in release).
    assert_eq!(zigzag_encode(i64::MAX), u64::MAX - 1);
    assert_eq!(zigzag_encode(i64::MIN), u64::MAX);
    assert_eq!(zigzag_decode(zigzag_encode(i64::MIN)), i64::MIN);
    assert_eq!(zigzag_decode(zigzag_encode(-1)), -1);
}

#[test]
fn proof5_leap_game_tolerance_overflow() {
    use crate::leap11::{is_convex_game, is_superadditive_game};
    // lhs and the tolerance both overflowed to inf, and
    // inf > inf is false: a blatantly non-convex /
    // non-superadditive game was certified Some(true).
    let values = [0.0, 1e308, 1e308, 0.0];
    assert_eq!(is_convex_game(&values, 2), Some(false));
    assert_eq!(is_superadditive_game(&values, 2), Some(false));
    // Ordinary games unchanged.
    assert_eq!(is_convex_game(&[0.0, 1.0, 1.0, 3.0], 2), Some(true));
    assert_eq!(is_superadditive_game(&[0.0, 1.0, 1.0, 3.0], 2), Some(true));
}

#[test]
fn proof5_leap_sat_count_saturation_not_exact() {
    use crate::leap17::{count_sat_models, Cnf};
    // free >= 64 saturated add at u64::MAX, which equalled
    // the remaining room exactly, so 2^512 models were
    // reported as {count: u64::MAX, exact: true}.
    let cnf = Cnf {
        num_vars: 512,
        clauses: vec![],
    };
    let r = count_sat_models(&cnf, u64::MAX, 1_000_000).unwrap();
    assert_eq!(r.count, u64::MAX);
    assert!(!r.exact);
    // Exact small counts still exact.
    let cnf = Cnf {
        num_vars: 2,
        clauses: vec![],
    };
    let r = count_sat_models(&cnf, u64::MAX, 1_000_000).unwrap();
    assert_eq!((r.count, r.exact), (4, true));
}

#[test]
fn proof5_leap_particle_statistics_scale_invariant() {
    use crate::leap16::{particle_effective_sample_size, weighted_mean_variance};
    // ESS is scale-invariant; total/squares overflowed or
    // underflowed at extreme weight scales.
    close(
        particle_effective_sample_size(&[1e308, 1e308]).unwrap(),
        2.0,
        1e-12,
        "ess big",
    );
    close(
        particle_effective_sample_size(&[1e-200, 1e-200]).unwrap(),
        2.0,
        1e-12,
        "ess small",
    );
    let (mean, var) = weighted_mean_variance(&[1e308, 1e308], &[1e-308, 1e-308]).unwrap();
    assert_eq!((mean, var), (1e308, 0.0));
}

#[test]
fn proof5_leap_gp_mutated_fields_refused() {
    use crate::leap16::{GaussianProcess, GpHyper, GpKernel};
    let hyper = GpHyper {
        kernel: GpKernel::SquaredExponential,
        length_scales: vec![1.0],
        signal_sd: 1.0,
        noise_sd: 0.1,
        mean: 0.0,
    };
    // Pub xs/ys allow post-fit mutation into inconsistency
    // with the private Cholesky factor: predict indexed
    // past k_star and panicked.
    let mut gp = GaussianProcess::fit_1d(&[0.0, 1.0], &[0.0, 1.0], &hyper).unwrap();
    gp.xs.truncate(1);
    assert_eq!(gp.predict(&[0.0]), None);
    let mut gp = GaussianProcess::fit_1d(&[0.0, 1.0], &[0.0, 1.0], &hyper).unwrap();
    gp.ys.push(0.0);
    assert_eq!(gp.leave_one_out(), None);
    assert_eq!(gp.log_marginal_likelihood(), None);
    // Unmutated GP still predicts.
    let gp = GaussianProcess::fit_1d(&[0.0, 1.0], &[0.0, 1.0], &hyper).unwrap();
    assert!(gp.predict(&[0.5]).is_some());
}

#[test]
fn proof5_leap_geometry_and_queue_extremes() {
    use crate::leap10::{erlang_b, level_payment};
    use crate::leap8::{segment_intersection, Point};
    // Cross products overflowed at 1e200 scale although the
    // crossing is exactly the origin.
    let p = |x: f64, y: f64| Point::new(x, y).unwrap();
    let hit = segment_intersection(
        p(-1e200, -1e200),
        p(1e200, 1e200),
        p(-1e200, 1e200),
        p(1e200, -1e200),
    )
    .unwrap();
    close(hit.x, 0.0, 1e185, "segment x");
    close(hit.y, 0.0, 1e185, "segment y");
    // a*b overflowed to inf/inf in the Erlang B recurrence.
    close(erlang_b(1e308, 1).unwrap(), 1.0, 1e-12, "erlang b huge");
    close(erlang_b(1.0, 1).unwrap(), 0.5, 1e-12, "erlang b ordinary");
    // Growth overflowed although the payment tends to P*r.
    let v = level_payment(1e308, 1000.0, 1200).unwrap();
    assert!(
        (v / (1e308 * (1000.0 / 1200.0)) - 1.0).abs() < 1e-9,
        "payment {v}"
    );
}

#[test]
fn proof5_bomb_coin_canonical_quadratic() {
    use crate::leap7::coin_system_is_canonical;
    // optimal_change was recomputed from scratch per amount
    // up to the Kozen-Zaks bound: ~6e10 DP cells. The first
    // counterexample is 199998 (greedy 99999 coins vs two
    // 99999 coins).
    assert_eq!(coin_system_is_canonical(&[1, 99_999, 100_000]), Some(false));
    assert_eq!(coin_system_is_canonical(&[1, 5, 10, 25]), Some(true));
}

#[test]
fn proof5_bomb_markov_duplicate_state_lists() {
    use crate::leap10::markov_hit_probability_before;
    // Overlap check was good x bad contains: 1e10 comparisons
    // for a 2-state chain with duplicate-padded lists.
    let p = vec![vec![0.0, 1.0], vec![1.0, 0.0]];
    let good = vec![0usize; 100_000];
    let bad = vec![1usize; 100_000];
    assert_eq!(markov_hit_probability_before(&p, 0, &good, &bad), Some(1.0));
    assert_eq!(markov_hit_probability_before(&p, 1, &good, &bad), Some(0.0));
}

#[test]
fn proof5_bomb_perm_derived_and_forged_group() {
    use crate::leap21::{symmetric_group, PermGroup};
    // S7 derived subgroup: 5040^2 commutators, each
    // verification contains() re-hashing all 5040 elements.
    // A7 has order 2520.
    let s7 = symmetric_group(7).unwrap();
    let derived = s7.derived_subgroup().unwrap();
    assert_eq!(derived.order(), Some(2520));
    // Forged non-group (identity + one 3-cycle, not closed)
    // was accepted by checked() and conjugacy classes
    // summed past the order.
    let forged = PermGroup {
        degree: 3,
        generators: vec![],
        elements: vec![vec![0, 1, 2], vec![1, 2, 0]],
    };
    assert_eq!(forged.conjugacy_classes(), None);
    assert_eq!(forged.derived_subgroup(), None);
    // Genuine S3 still answers.
    let s3 = symmetric_group(3).unwrap();
    assert_eq!(s3.derived_subgroup().unwrap().order(), Some(3));
    let sizes: Vec<usize> = s3
        .conjugacy_classes()
        .unwrap()
        .iter()
        .map(|c| c.len())
        .collect();
    assert_eq!(sizes, vec![1, 2, 3]);
}
