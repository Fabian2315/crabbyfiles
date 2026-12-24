//! Proof/depth round 2: hostile and false-ready inputs beyond
//! round 1 (which covered the agent finite-result invariant,
//! exact aggregates, trig poles, and the gamma family).
//!
//! Round 2 targets: paste-shaped whitespace and grouping
//! erasure in the tokenizer, degree-mode argument reduction,
//! display precision lies, erf accuracy, exact factorial /
//! combinatorics rounding, keypad state-machine token merging,
//! compound-unit superscript parsing, feet/inches overflow,
//! graph integral width overflow, persist serialize/load
//! symmetry, complex/matrix/poly overflow-by-cancellation,
//! summary statistics at opposite-signed extremes, date
//! saturation loops, and seeded corpora over expressions,
//! key presses, datasets, and matrices.
//!
//! Every test here either pins a reproduced bug (fixed in the
//! same change) or locks in an invariant a hostile input
//! could plausibly break: no panics, no hangs, no NaN/inf
//! handed back as a value, no silent digit merging.

#![cfg(test)]

use crate::agent::{AgentApi, AgentPermissions};
use crate::calc::{sanitize, Calculator, Key};
use crate::engine::{evaluate, evaluate_with_x, format_number, plain_number, AngleMode, CalcError};

fn ev(expr: &str) -> f64 {
    evaluate(expr, AngleMode::Deg).unwrap_or_else(|e| panic!("{expr:?} -> {e}"))
}

fn ev_rad(expr: &str) -> f64 {
    evaluate(expr, AngleMode::Rad).unwrap_or_else(|e| panic!("{expr:?} -> {e}"))
}

fn close(got: f64, want: f64, tol: f64, what: &str) {
    assert!(
        (got - want).abs() <= tol,
        "{what}: got {got}, want {want} (tol {tol})"
    );
}

/// Deterministic LCG for seeded corpora (same family as
/// round 1, different seed/stream so the corpora differ).
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 11
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    /// Wild finite f64: random sign, exponent across the whole
    /// range, random mantissa. Never NaN/inf by construction.
    fn wild_f64(&mut self) -> f64 {
        let sign = if self.below(2) == 0 { 0 } else { 1u64 << 63 };
        // Exponent field 0..=2046 (2047 would be inf/NaN).
        let exp = self.below(2047) << 52;
        let frac = self.next() & ((1u64 << 52) - 1);
        f64::from_bits(sign | exp | frac)
    }
}

// ---------- engine: paste-shaped input ----------

#[test]
fn proof2_paste_whitespace_is_not_an_error() {
    // CRLF line endings, non-breaking space, thin space, tab,
    // form feed and vertical tab all arrive via paste from
    // documents/web pages. They are whitespace, not syntax
    // errors; only genuinely unknown characters refuse.
    for expr in [
        "1+2\r\n",
        "1\u{a0}+\u{a0}2",
        "1\u{2009}+\u{2009}2",
        "1\t+\t2",
        "1\u{c}+\u{b}2",
        "\u{feff}1+2",
    ] {
        assert_eq!(ev(expr), 3.0, "{expr:?}");
    }
    // Zero-width space and bidi controls are not whitespace:
    // they stay typed errors rather than invisible syntax.
    for expr in ["1\u{200b}+2", "1\u{202e}+2", "1\u{2066}+2"] {
        assert!(evaluate(expr, AngleMode::Deg).is_err(), "{expr:?}");
    }
}

#[test]
fn proof2_grouping_commas_must_group() {
    // Thousands grouping is groups of three. A decimal comma
    // (`1,5` in much of the world) or a mistyped group must
    // refuse, not silently concatenate digits into a different
    // number (`1,5` was 15, `12,34` was 1234). The typed
    // quantity parser already enforces this; the engine now
    // agrees with it.
    assert_eq!(ev("1,234+1"), 1235.0);
    assert_eq!(ev("12,345,678"), 12345678.0);
    assert_eq!(ev("sqrt(1,234)"), 1234f64.sqrt());
    for expr in [
        "1,5", "12,34", "1,23", "1234,567", "1,2345", "1,,234", ",234",
    ] {
        assert!(
            evaluate(expr, AngleMode::Deg).is_err(),
            "{expr} must refuse, got {:?}",
            evaluate(expr, AngleMode::Deg)
        );
    }
    // Inside multi-argument calls commas still separate.
    assert_eq!(ev("min(1,5)"), 1.0);
    assert_eq!(ev("min(1,234)"), 1.0);
    // Grouping inside a nested single-arg call inside a
    // multi-arg call still groups.
    assert_eq!(ev("min(sqrt(1,234),40)"), 1234f64.sqrt());
}

#[test]
fn proof2_degree_trig_reduces_before_converting() {
    // Converting huge degrees to radians first destroys the
    // angle: at 1e15 degrees the f64 spacing of the radian
    // value is ~0.002 rad, so sin came back with ~1e-3 error
    // although the degree value itself is an exact integer
    // whose residue mod 360 is exact. Reduce mod 360 first.
    // 10^15 mod 360 = 280; sin(280 deg) = -sin(80 deg).
    close(
        ev("sin(1000000000000000)"),
        -0.984807753012208,
        1e-12,
        "sin huge deg",
    );
    close(
        ev("cos(1000000000000000)"),
        0.17364817766693033,
        1e-12,
        "cos huge deg",
    );
    // Exact multiples stay exact at any magnitude.
    assert_eq!(ev("sin(3600000000000000)"), 0.0);
    assert_eq!(ev("cos(3600000000000000)"), 1.0);
    assert_eq!(ev("tan(3600000000000000)"), 0.0);
    // Poles at huge exact multiples still refuse.
    assert!(evaluate("tan(9000000000000090)", AngleMode::Deg).is_err());
    assert!(evaluate("csc(3600000000000000)", AngleMode::Deg).is_err());
    // Negative huge angles reduce too: -(10^15) mod 360 = 80.
    close(
        ev("sin(-1000000000000000)"),
        0.984807753012208,
        1e-12,
        "sin neg huge",
    );
    // Ordinary angles unchanged.
    close(ev("sin(30)"), 0.5, 1e-15, "sin30");
    close(ev("tan(45)"), 1.0, 1e-15, "tan45");
}

#[test]
fn proof2_pctchange_survives_opposite_extremes() {
    // (new - old) overflows for opposite-signed extremes even
    // though the percentage change is a small finite number.
    assert_eq!(ev("pctchange(1e308,-1e308)"), -200.0);
    assert_eq!(ev("pctchange(-1e308,1e308)"), 200.0);
    assert_eq!(ev("pctchange(100,150)"), 50.0);
    assert_eq!(ev("pctchange(50,25)"), -50.0);
    // Precision near equality is preserved (no divide-first
    // cancellation): a 1-ulp change at 1e16 is still seen.
    let v = ev("pctchange(10000000000000000,10000000000000002)");
    assert!(v > 0.0 && v < 1e-13, "pctchange tiny: {v}");
    assert!(evaluate("pctchange(0,5)", AngleMode::Deg).is_err());
}

#[test]
fn proof2_format_number_keeps_significant_digits() {
    // The 12-significant-digit display policy must hold below
    // 1 too: 1.2345e-9 displayed as 0.00000000123 (3 sig
    // figs) while 1.2345 displayed with 5. Smaller values in
    // [1e-9, 1e-4) lost digits the policy promises.
    assert_eq!(format_number(1.2345e-9), "0.0000000012345");
    assert_eq!(format_number(1.23456789012e-7), "0.000000123456789012");
    assert_eq!(format_number(0.0012345), "0.0012345");
    assert_eq!(format_number(1234.5), "1,234.5");
    assert_eq!(format_number(0.1 + 0.2), "0.3");
    assert_eq!(format_number(-1.2345e-9), "-0.0000000012345");
    assert_eq!(format_number(9.99999999999e-5), "0.0000999999999999");
    // Scientific range unchanged.
    assert_eq!(format_number(1.5e16), "1.5e16");
    assert_eq!(format_number(5e-324), "4.9406564584e-324");
}

#[test]
fn proof2_plain_number_round_trips_random_bits() {
    // Chaining a result back into the expression line must
    // preserve the exact f64 for every finite value.
    let mut rng = Lcg(0xC0FFEE);
    for _ in 0..20_000 {
        let v = rng.wild_f64();
        if v == 0.0 {
            continue; // sign of zero is not preserved (documented)
        }
        let text = plain_number(v);
        let back = evaluate(&text, AngleMode::Deg)
            .unwrap_or_else(|e| panic!("plain_number({v:e}) = {text:?} -> {e}"));
        assert_eq!(back.to_bits(), v.to_bits(), "round trip {v:e} via {text}");
    }
}

#[test]
fn proof2_erf_accuracy_matches_neighbours() {
    // Abramowitz-Stegun 7.1.26 has 1.5e-7 absolute error —
    // three orders worse than every neighbouring function
    // and visible in the 12-digit display. erf/erfc now run
    // at full f64 accuracy.
    close(ev_rad("erf(0)"), 0.0, 0.0, "erf0");
    close(ev_rad("erf(0.5)"), 0.5204998778130465, 1e-15, "erf.5");
    close(ev_rad("erf(1)"), 0.8427007929497149, 1e-15, "erf1");
    close(ev_rad("erf(2)"), 0.9953222650189527, 1e-15, "erf2");
    close(ev_rad("erf(-1.5)"), -0.9661051464753108, 1e-15, "erf-1.5");
    close(ev_rad("erfc(0.5)"), 0.4795001221869535, 1e-15, "erfc.5");
    close(ev_rad("erfc(2)"), 0.004677734981047265, 1e-16, "erfc2");
    close(ev_rad("erfc(6)"), 2.1519736712498913e-17, 1e-30, "erfc6");
    // erf + erfc = 1 across the crossover, tails saturate.
    for x in [0.1, 1.0, 2.5, 4.0, 8.0] {
        let s = ev_rad(&format!("erf({x})+erfc({x})"));
        close(s, 1.0, 1e-15, "erf+erfc");
    }
    assert_eq!(ev_rad("erf(10)"), 1.0);
    assert_eq!(ev_rad("erfc(30)"), 0.0);
    assert_eq!(ev_rad("erfc(-10)"), 2.0);
}

#[test]
fn proof2_exact_factorial_and_choose_rounding() {
    // Sequential f64 multiplication rounds at every step;
    // 25! and C(60,30) came back ulps away from the correctly
    // rounded integer they claim to display. Exact integer
    // arithmetic (big-int factorial, u128 combinatorics with
    // gcd reduction) rounds once.
    // 25! = 15511210043330985984000000 exactly.
    let f25 = ev("25!");
    assert_eq!(f25, 15511210043330985984000000f64);
    // 34! is the largest factorial fitting u128; 170! the
    // largest finite. Both must be the correctly rounded f64.
    assert_eq!(ev("34!"), 295232799039604140847618609643520000000f64);
    let f170 = ev("170!");
    assert!(
        f170.is_finite() && f170 > 7.25e306 && f170 < 7.26e306,
        "{f170:e}"
    );
    // C(60,30) = 118264581564861424 exactly.
    assert_eq!(ev("ncr(60,30)"), 118264581564861424f64);
    // C(100,50) = 100891344545564193334812497256 exactly.
    assert_eq!(ev("ncr(100,50)"), 100891344545564193334812497256f64);
    // P(30,10) = 109027350432000 exactly (< 2^63, exact).
    assert_eq!(ev("npr(30,10)"), 109027350432000f64);
    // Symmetry and Pascal identity at large n.
    assert_eq!(ev("ncr(100,30)"), ev("ncr(100,70)"));
    let pascal = ev("ncr(99,49)") + ev("ncr(99,50)");
    close(
        pascal,
        ev("ncr(100,50)"),
        ev("ncr(100,50)") * 1e-15,
        "pascal",
    );
    // Beyond u128 the f64 route still answers finitely until
    // the true value overflows.
    assert!(ev("ncr(1000,500)").is_finite());
    assert!(evaluate("ncr(10000,5000)", AngleMode::Deg).is_err());
}

#[test]
fn proof2_special_case_exactness() {
    // logb/nthroot/pow routed through ln/powf lose exactness
    // on the cases users type most.
    assert_eq!(ev("logb(8,2)"), 3.0);
    assert_eq!(ev("logb(1000,10)"), 3.0);
    assert_eq!(ev("nthroot(27,3)"), 3.0);
    assert_eq!(ev("nthroot(16,2)"), 4.0);
    assert_eq!(ev("nthroot(-27,3)"), -3.0);
    assert_eq!(ev("pow(1.1,2)"), 1.1f64 * 1.1);
    assert_eq!(ev("1.1^2"), 1.1f64 * 1.1);
    assert_eq!(ev("pow(2,0.5)"), 2f64.sqrt());
    assert_eq!(ev("pow(5,-1)"), 0.2);
    assert_eq!(ev("pow(0,0)"), 1.0);
    // nthroot(0, negative) is a domain error, not Overflow:
    // the value is undefined, not merely out of range.
    assert!(matches!(
        evaluate("nthroot(0,-2)", AngleMode::Deg),
        Err(CalcError::Domain(_))
    ));
}

#[test]
fn proof2_mod_sign_conventions_agree() {
    // The `mod` keyword, `%`, and `mod(a,b)` must not give
    // three different sign conventions for the same operation.
    // Euclidean (sign of divisor) everywhere, matching mod().
    assert_eq!(ev("-3 mod 2"), 1.0);
    assert_eq!(ev("-3 % 2"), 1.0);
    assert_eq!(ev("mod(-3,2)"), 1.0);
    assert_eq!(ev("3 mod -2"), -1.0);
    assert_eq!(ev("rem(-3,2)"), -1.0);
    assert_eq!(ev("10 mod 3"), 1.0);
    assert_eq!(ev("-10 mod 3"), 2.0);
    // Percent postfix is untouched.
    assert_eq!(ev("50%"), 0.5);
    assert_eq!(ev("200+10%"), 200.1);
}

#[test]
fn proof2_gamma_near_poles_keeps_sign_and_magnitude() {
    // Reflection through sin(pi*x) computed as sin of the
    // rounded product pi*x loses the distance to the pole:
    // gamma(-1 + 1e-13) ~ -1e13 with a definite sign.
    let v = ev_rad("gamma(-0.9999999999999)");
    assert!(v < -9e12 && v > -1.1e13, "gamma near -1 pole: {v:e}");
    let v = ev_rad("gamma(-1.0000000000001)");
    assert!(v > 9e12 && v < 1.1e13, "gamma below -1 pole: {v:e}");
    close(
        ev_rad("gamma(0.5)"),
        std::f64::consts::PI.sqrt(),
        1e-15,
        "gamma.5",
    );
    close(
        ev_rad("gamma(-0.5)"),
        -2.0 * std::f64::consts::PI.sqrt(),
        1e-14,
        "gamma-.5",
    );
    assert!(evaluate("gamma(-3)", AngleMode::Rad).is_err());
}

#[test]
fn proof2_long_literals_and_flat_expressions_stay_linear() {
    // A megabyte of digits must refuse/answer promptly, not
    // hang in the f64 parser; a long flat sum stays linear.
    let huge = "9".repeat(200_000);
    assert!(evaluate(&huge, AngleMode::Deg).is_err());
    // Past the engine's input-length bound these refuse
    // promptly instead of evaluating (proof9 bound).
    let tiny = format!("0.{}1", "0".repeat(200_000));
    assert!(evaluate(&tiny, AngleMode::Deg).is_err());
    let flat = vec!["1"; 50_000].join("+");
    assert!(evaluate(&flat, AngleMode::Deg).is_err());
    // Deep nesting shapes the depth guard must catch.
    for expr in [
        "(".repeat(500),
        "-".repeat(500) + "1",
        "2^".repeat(500) + "2",
        "sqrt ".repeat(500) + "16",
        "min(1,".repeat(200) + "1" + &")".repeat(200),
    ] {
        assert!(
            evaluate(&expr, AngleMode::Deg).is_err(),
            "deep: {:.20}",
            expr
        );
    }
}

#[test]
fn proof2_precedence_and_percent_table() {
    // Pin the documented grammar against hostile regrouping.
    let cases: &[(&str, f64)] = &[
        ("2+3*4", 14.0),
        ("2^3^2", 512.0), // right-associative
        ("-2^2", -4.0),   // unary looser than power
        ("(-2)^2", 4.0),
        ("2^-2", 0.25),
        ("3!^2", 36.0),
        ("2^3!", 64.0),
        ("-3!", -6.0),
        ("50%*200", 100.0), // percent then multiply
        ("10%3", 1.0),      // modulo before operand
        ("10%(3)", 1.0),
        ("100%%", 0.01),
        ("2(3+1)", 8.0),
        ("(2)(3)", 6.0),
        ("3pi", 3.0 * std::f64::consts::PI),
        ("1/2pi", std::f64::consts::PI / 2.0), // left-to-right term
        ("sqrt 16+9", 13.0),                   // bare primary argument
        ("sqrt(16)^2", 16.0),
        ("2x3", 6.0), // x as multiply (no variable)
        ("0^0", 1.0),
        ("5 mod 3 mod 2", 0.0),
    ];
    for (expr, want) in cases {
        close(ev(expr), *want, 1e-12, expr);
    }
    for expr in [
        "2 3", "(2)3", "2pi3", "3!2", "1..2", "2**3", "2//3", "()", "sin()", "min()", "min(1,)",
        "0b101", "0o17", "1_000", "2&3", "e2", "pi2",
    ] {
        assert!(
            evaluate(expr, AngleMode::Deg).is_err(),
            "{expr} must refuse"
        );
    }
}

#[test]
fn proof2_domain_table_never_leaks_non_finite() {
    // Every entry must be a typed error; none may return
    // NaN/inf as a value, and none may panic.
    for expr in [
        "sqrt(-1)",
        "ln(0)",
        "ln(-5)",
        "log(0)",
        "asin(2)",
        "acos(-2)",
        "acosh(0.5)",
        "atanh(1)",
        "atanh(-1)",
        "1/0",
        "0/0",
        "5 mod 0",
        "gamma(0)",
        "gamma(-2)",
        "(-8)^(1/3)",
        "0^-1",
        "10^400",
        "exp(1000)",
        "sinh(1000)",
        "171!",
        "171.7!",
        "lgamma(0)",
        "lgamma(-1)",
        "digamma(0)",
        "trigamma(-2)",
        "zeta(1)",
        "lambertw(-1)",
        "besseli0(1000)",
        "harmonic(-1)",
        "harmonic(2.5)",
        "fib(-1)",
        "fib(1000)",
        "primepi(-5)",
        "totient(0)",
        "gcd(1.5,2)",
        "lcm(1e10,1e10)",
        "clamp(1,5,2)",
        "logb(10,1)",
        "logb(-10,2)",
        "nthroot(-16,2)",
        "powmod(2,-1,5)",
        "modinv(2,4)",
        "beta(-1,2)",
        "ibeta(2,1,1)",
        "gammainc(0,1)",
        "roundto(1.5,100)",
        "pctchange(0,1)",
        "geomean(-1,2)",
        "harmmean(0,1)",
        "isprime(2.5)",
        "nextprime(9007199254740992)",
        "prevprime(2)",
        "kepler(1,1)",
        "bvncdf(0,0,1)",
        "legendrep(2.5,0)",
        "hurwitzzeta(1,1)",
        "ellipk(1)",
        // Airy past the old cap is valid (proof22); Bi overflow refuses.
        "airybi(200)",
    ] {
        match evaluate(expr, AngleMode::Deg) {
            Err(_) => {}
            Ok(v) => panic!("{expr} returned {v}, expected typed error"),
        }
    }
    // And these in-domain extremes must answer finitely.
    for expr in [
        "sqrt(5e-324)",
        "ln(5e-324)",
        "exp(-1000)",
        "tanh(1e308)",
        "asinh(1e308)",
        "acosh(1e308)",
        "lgamma(5e-324)",
        "gamma(171.5)",
        "sinc(1e308)",
        "erfc(6)",
        "zeta(2)",
        "dilog(1)",
        "lambertw(1e308)",
        "harmonic(10000000)",
        "fib(78)",
        "primepi(1000000)",
        "mean(1e308,1e308)",
        "stdev(1.7e308,-1.7e308,1.7e308)",
        "product(1e308,10,1e-308)",
        "sum(1e308,-1e308,1)",
        "median(5e-324,5e-324)",
        "geomean(5e-324,5e-324)",
        "harmmean(5e-324,5e-324)",
        "clamp(5e-324,0,1)",
        "beta(1e308,1e308)",
        "gammainc(1e308,1e308)",
        "ibeta(0.5,5e-324,5e-324)",
        "roundto(1e308,15)",
        "lerp(5,5,1e308)",
    ] {
        let v = ev(expr);
        assert!(v.is_finite(), "{expr} -> {v}");
    }
}

#[test]
fn proof2_seeded_token_soup_never_panics_or_leaks() {
    // Random token soup: whatever it parses as, the result is
    // finite or a typed error — never a panic, never NaN/inf.
    const TOKENS: &[&str] = &[
        "1", "2.5", "1e308", "5e-324", "pi", "e", "x", "+", "-", "*", "/", "^", "%", "!", "(", ")",
        ",", "sin", "sqrt", "min", "max", "mod", "gamma", "0", "171", " ", "−", "π", "√", "logb",
        "clamp",
    ];
    let mut rng = Lcg(0xBADC0DE);
    for _ in 0..30_000 {
        let len = 1 + rng.below(14) as usize;
        let mut expr = String::new();
        for _ in 0..len {
            expr.push_str(TOKENS[rng.below(TOKENS.len() as u64) as usize]);
        }
        if let Ok(v) = evaluate(&expr, AngleMode::Deg) {
            assert!(v.is_finite(), "{expr:?} -> {v}");
        }
        if let Ok(v) = evaluate_with_x(&expr, AngleMode::Rad, rng.wild_f64()) {
            assert!(v.is_finite(), "{expr:?} with x -> {v}");
        }
    }
}

// ---------- calc state machine ----------

#[test]
fn proof2_sanitize_never_merges_digits() {
    // Dropping an unknown character between digits merges
    // them into a different number (`2&3` was `23`). Unknown
    // characters become a space, which the engine refuses —
    // an honest error instead of a silent value change. This
    // is the same rationale that translates `×` instead of
    // dropping it.
    assert_eq!(sanitize("2&3"), "2 3");
    assert_eq!(sanitize("1;2"), "1 2");
    assert_eq!(sanitize("2=3"), "2 3");
    assert_eq!(sanitize("2×3÷4−1"), "2*3/4-1");
    assert_eq!(sanitize("π+√(9)"), "pi+sqrt(9)");
    let mut c = Calculator::new();
    c.set_expression("2&3");
    c.press(Key::Equals);
    assert!(c.error().is_some(), "merged paste must not evaluate");
    assert!(c.history.is_empty());
}

#[test]
fn proof2_digit_key_out_of_range_is_inert() {
    // Digit(10+) used to clamp to 9 — a fabricated digit from
    // a hostile/buggy caller. Other bogus keys (Func/Constant
    // with unknown names) are already inert; Digit agrees.
    let mut c = Calculator::new();
    c.press(Key::Digit(10));
    c.press(Key::Digit(255));
    assert_eq!(c.expression(), "");
    c.press(Key::Digit(7));
    assert_eq!(c.expression(), "7");
}

#[test]
fn proof2_memory_recall_never_merges_tokens() {
    // MR after an incomplete exponent merged into it:
    // `2e` + MR(50) was `2e50`. MR after a bare function name
    // manufactured an unknown identifier (`exp50`).
    let mut c = Calculator::new();
    c.set_memory(Some(50.0));
    c.set_expression("2e");
    c.press(Key::MemoryRecall);
    assert_ne!(c.expression(), "2e50");
    c.press(Key::Equals);
    // Whatever it became, it must not silently be 2e50.
    if let Some(h) = c.history.last() {
        assert_ne!(h.result, 2e50);
    }
    let mut c = Calculator::new();
    c.set_memory(Some(50.0));
    c.set_expression("sin");
    c.press(Key::MemoryRecall);
    c.press(Key::Equals);
    let h = c.history.last().expect("sin(MR) evaluates");
    close(h.result, 50f64.to_radians().sin(), 1e-12, "sin MR");
}

#[test]
fn proof2_digit_after_function_name_opens_call() {
    // Typing s-i-n-5 manufactured the unknown identifier
    // `sin5`. A digit after a known function name opens the
    // call, matching the Func key.
    let mut c = Calculator::new();
    for ch in "sin5".chars() {
        c.type_char(ch);
    }
    assert_eq!(c.expression(), "sin(5");
    c.press(Key::Equals);
    close(
        c.history.last().unwrap().result,
        5f64.to_radians().sin(),
        1e-12,
        "typed sin5",
    );
    // Constants typed then a letter must not merge either.
    let mut c = Calculator::new();
    c.set_expression("egamma");
    c.type_char('s');
    assert!(c.expression().starts_with("egamma*"), "{}", c.expression());
}

#[test]
fn proof2_seeded_key_presses_keep_invariants() {
    const KEYS: &[Key] = &[
        Key::Digit(0),
        Key::Digit(1),
        Key::Digit(9),
        Key::Dot,
        Key::Add,
        Key::Sub,
        Key::Mul,
        Key::Div,
        Key::Mod,
        Key::Pow,
        Key::LParen,
        Key::RParen,
        Key::Percent,
        Key::Factorial,
        Key::Negate,
        Key::Reciprocal,
        Key::Square,
        Key::Func("sin"),
        Key::Func("sqrt"),
        Key::Func("bogus"),
        Key::MultiFunc("min"),
        Key::Comma,
        Key::Constant("pi"),
        Key::Constant("e"),
        Key::Equals,
        Key::Clear,
        Key::ClearEntry,
        Key::Backspace,
        Key::MemoryClear,
        Key::MemoryRecall,
        Key::MemoryAdd,
        Key::MemorySub,
        Key::MemoryStore,
        Key::ToggleAngle,
    ];
    let mut rng = Lcg(0xFEED);
    for _round in 0..200 {
        let mut c = Calculator::new();
        for _ in 0..300 {
            c.press(KEYS[rng.below(KEYS.len() as u64) as usize]);
            assert!(c.expression().len() <= crate::calc::MAX_EXPRESSION_CHARS);
            assert!(c.history.len() <= crate::calc::HISTORY_CAP);
            assert!(c.history.iter().all(|h| h.result.is_finite()));
            if let Some(m) = c.memory() {
                assert!(m.is_finite());
            }
            // Display/preview must never panic or show NaN/inf.
            let d = c.display();
            assert!(!d.contains("NaN") && !d.contains("inf"), "display {d}");
            let _ = c.pretty_expression();
            let _ = c.comma_available();
        }
    }
}

// ---------- agent facade ----------

#[test]
fn proof2_agent_hostile_verbs_stay_finite_or_error() {
    let mut api = AgentApi::new(Calculator::new(), AgentPermissions::default());
    // Expression verbs with hostile magnitudes.
    for expr in [
        "primepi(1000000000)",
        "totient(9007199254740881)",
        "170!",
        "10^10^10",
    ] {
        if let Ok(v) = api.evaluate(expr, AngleMode::Deg, 1) {
            assert!(v.is_finite(), "{expr} -> {v}");
        }
    }
    // Typed conversion of an overflowing feet/inches quantity
    // must error, not return infinity as a value.
    assert!(api.convert_typed("1e308'10\"", "m", 2).is_err());
    assert!(api.convert_typed("5'10\"", "cm", 3).is_ok());
    // Audit trail is bounded and sanitized under spam.
    for i in 0..3000 {
        let _ = api.evaluate("1\u{202e}+2", AngleMode::Deg, i);
    }
    assert!(api.audit().len() <= crate::agent::MAX_AUDIT_ENTRIES);
    assert!(api.audit_dropped() > 0);
    for entry in api.audit() {
        assert!(!entry.detail.contains('\u{202e}'));
        assert!(entry.detail.chars().count() <= 512);
    }
}

// ---------- convert ----------

#[test]
fn proof2_compound_unit_superscripts_and_glyphs() {
    use crate::convert::{convert_compound, parse_compound_unit, Dimension};
    // Documented superscript exponents: `m⁻²` and `s⁻¹` were
    // normalised to `m^-^2` and refused.
    let (f, d) = parse_compound_unit("m⁻²").expect("m⁻² parses");
    assert_eq!(f, 1.0);
    assert_eq!(d, Dimension([-2, 0, 0, 0, 0, 0, 0]));
    let (_, d) = parse_compound_unit("kg·m·s⁻²").expect("newton glyphs");
    assert_eq!(d, Dimension([1, 1, -2, 0, 0, 0, 0]));
    let (_, d) = parse_compound_unit("m²³").expect("two-digit superscript");
    assert_eq!(d, Dimension([23, 0, 0, 0, 0, 0, 0]));
    // Multiplication/division glyphs and unicode minus.
    assert!(parse_compound_unit("kg×m/s^2").is_ok());
    assert!(parse_compound_unit("m÷s").is_ok());
    assert!(parse_compound_unit("m^−2").is_ok());
    // A space is multiplication, not deletion: `m s` is
    // metre-seconds, never milliseconds.
    let (_, d) = parse_compound_unit("m s").expect("m s parses");
    assert_eq!(d, Dimension([1, 0, 1, 0, 0, 0, 0]));
    let (_, d) = parse_compound_unit("kg m/s^2").expect("spaced newton");
    assert_eq!(d, Dimension([1, 1, -2, 0, 0, 0, 0]));
    close(
        convert_compound(36.0, "km/h", "m/s").unwrap(),
        10.0,
        1e-12,
        "kmh",
    );
    assert!(convert_compound(1.0, "m", "s").is_err());
    assert!(parse_compound_unit("m//s").is_err());
    assert!(parse_compound_unit("m**s").is_err());
    assert!(parse_compound_unit("").is_err());
    assert!(parse_compound_unit(&"m*".repeat(100)).is_err());
}

#[test]
fn proof2_feet_inches_overflow_and_invariant() {
    use crate::convert::{metres_to_feet_inches, parse_quantity};
    // Overflowing compound quantity must refuse, not return
    // infinity as a parsed value.
    assert!(parse_quantity("1e308'10\"").is_err());
    assert!(parse_quantity("1e308 ft 10 in").is_err());
    let (v, cat, _) = parse_quantity("5'10\"").unwrap();
    assert_eq!(cat.name, "Length");
    close(v, 1.778, 1e-12, "5ft10in");
    // metres_to_feet_inches invariant: inches in [0, 12) and
    // both parts finite for every finite input, however huge.
    let mut rng = Lcg(0xBEEF);
    for _ in 0..20_000 {
        let m = rng.wild_f64();
        let (feet, inches) = metres_to_feet_inches(m);
        assert!(
            inches.is_finite() && (0.0..12.0).contains(&inches),
            "{m:e} -> {feet} {inches}"
        );
        if m.abs() < 1e15 {
            // Round trip at sane magnitudes.
            let back = crate::convert::feet_inches_to_metres(feet as f64, inches)
                * if m < 0.0 { -1.0 } else { 1.0 };
            close(back, m, 1e-9 * (1.0 + m.abs()), "ft/in round trip");
        }
    }
    let (feet, inches) = metres_to_feet_inches(f64::NAN);
    assert_eq!((feet, inches), (0, 0.0));
}

#[test]
fn proof2_parse_int_separator_honesty() {
    use crate::convert::{parse_int, Base, WordSize};
    assert_eq!(parse_int("FF", Base::Hex, WordSize::Bits8).unwrap(), 255);
    assert_eq!(
        parse_int("1111 1111", Base::Bin, WordSize::Bits8).unwrap(),
        255
    );
    assert_eq!(parse_int("-5", Base::Dec, WordSize::Bits8).unwrap(), 251);
    // Separators are grouping only: a separator after the
    // sign, doubled, leading or trailing all refuse.
    for bad in ["- 5", "-_5", "1  2", " 1 2 ", "1,", "0xFF", "", "12a"] {
        // Note: outer trim makes " 1 2 " legal grouping; skip it.
        if bad == " 1 2 " {
            continue;
        }
        assert!(
            parse_int(bad, Base::Dec, WordSize::Bits32).is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn proof2_convert_round_trips_and_boundaries() {
    use crate::convert::{category, convert, convert_named, find_unit};
    // Absolute zero boundary from every scale.
    assert_eq!(
        convert_named("Temperature", -273.15, "°C", "K").unwrap(),
        0.0
    );
    assert_eq!(
        convert_named("Temperature", -459.67, "°F", "K").unwrap(),
        0.0
    );
    assert!(convert_named("Temperature", -273.16, "°C", "K").is_err());
    assert!(convert_named("Temperature", -1.0, "K", "°C").is_err());
    assert!(convert_named("Temperature", -500.0, "°F", "°C").is_err());
    // Fuel economy reciprocal round trip and refusal.
    let mpg = convert_named("Fuel economy", 8.0, "l/100km", "mpg").unwrap();
    close(
        convert_named("Fuel economy", mpg, "mpg", "l/100km").unwrap(),
        8.0,
        1e-12,
        "fuel rt",
    );
    assert!(convert_named("Fuel economy", 0.0, "mpg", "l/100km").is_err());
    // Every category: convert there and back at a sane value.
    for name in [
        "Length", "Mass", "Time", "Area", "Volume", "Speed", "Energy", "Pressure",
    ] {
        let cat = category(name).unwrap();
        for (i, unit) in cat.units.iter().enumerate() {
            let there =
                convert(cat, 3.25, 0, i).unwrap_or_else(|| panic!("{name} -> {}", unit.symbol));
            let back = convert(cat, there, i, 0).unwrap();
            close(back, 3.25, 1e-9, name);
            assert_eq!(
                find_unit(cat, unit.symbol),
                Some(i),
                "{name} {}",
                unit.symbol
            );
        }
    }
    // Overflow is None, never infinity.
    let len = category("Length").unwrap();
    let mm = find_unit(len, "mm").unwrap();
    let km = find_unit(len, "km").unwrap();
    assert!(convert(len, 1e308, km, mm).is_none());
    assert!(convert(len, 1e308, mm, km).is_some());
    assert!(convert(len, f64::NAN, mm, km).is_none());
    assert!(convert(len, 1.0, 999, km).is_none());
}

// ---------- graph ----------

#[test]
fn proof2_graph_integral_width_overflow() {
    use crate::graph::{average_value, integrate, tangent_line};
    // Constant tiny integrand over a huge range: the width
    // (hi-lo) overflows although the integral is 2.
    let v = integrate("1e-308", -1e308, 1e308).expect("tiny constant integral");
    close(v, 2.0, 1e-9, "huge-range integral");
    // Constant huge integrand over a narrow range: the
    // Simpson sum 6e308 overflows although the integral is
    // 5e307.
    let v = integrate("1e308", 0.0, 0.5).expect("huge constant integral");
    close(v, 5e307, 1e292, "narrow huge integral");
    // Average over a huge range with a finite integral.
    let avg = average_value("1e-308", -1e308, 1e308).expect("average huge range");
    close(avg, 1e-308, 1e-320, "average huge range");
    // Tangent intercept where slope*x overflows but the
    // intercept itself is finite.
    let (slope, intercept) = tangent_line("2*x-3e307", 1e308).expect("tangent");
    close(slope, 2.0, 1e-12, "tangent slope");
    close(intercept, -3e307, 1e292, "tangent intercept");
    // Ordinary integrals unchanged.
    close(
        integrate("x^2", 0.0, 1.0).unwrap(),
        1.0 / 3.0,
        1e-10,
        "int x^2",
    );
    close(
        integrate("sin(x)", 0.0, std::f64::consts::PI).unwrap(),
        2.0,
        1e-10,
        "int sin",
    );
    assert!(integrate("1/x", -1.0, 1.0).is_none());
    close(
        integrate("1/sqrt(x)", 0.0, 1.0).unwrap(),
        2.0,
        1e-6,
        "int 1/sqrt",
    );
}

#[test]
fn proof2_graph_roots_extrema_derivatives() {
    use crate::graph::{
        arc_length, derivative, find_extrema, find_inflections, find_roots, second_derivative,
    };
    let roots = find_roots("x^2-2", 0.0, 2.0);
    assert_eq!(roots.len(), 1);
    close(roots[0], 2f64.sqrt(), 1e-9, "root sqrt2");
    // Tangential root and asymptote rejection.
    let roots = find_roots("(x-1.373)^2", 0.0, 3.0);
    assert_eq!(roots.len(), 1, "{roots:?}");
    close(roots[0], 1.373, 1e-6, "tangent root");
    assert!(find_roots("1/x", -1.0, 1.0).is_empty());
    assert!(find_roots("floor(x)-0.5", -2.0, 2.0).is_empty());
    let extrema = find_extrema("x^2", -1.0, 1.0);
    assert_eq!(extrema.len(), 1);
    close(extrema[0].x, 0.0, 1e-6, "extremum x");
    // Pole is not an extremum.
    assert!(find_extrema("1/abs(x-0.373)", -1.0, 1.0).is_empty());
    close(derivative("x^3", 2.0).unwrap(), 12.0, 1e-6, "deriv");
    assert!(derivative("abs(x)", 0.0).is_none());
    assert!(derivative("0.0001*abs(x)", 0.0).is_none());
    assert!(derivative("sqrt(x)", 0.0).is_none());
    close(
        second_derivative("x^3", 2.0).unwrap(),
        12.0,
        1e-4,
        "second deriv",
    );
    assert!(second_derivative("abs(x)", 0.0).is_none());
    let infl = find_inflections("x^3", -1.0, 1.0);
    assert_eq!(infl.len(), 1, "{infl:?}");
    assert!(find_inflections("x^4", -1.0, 1.0).is_empty());
    close(
        arc_length("x", 0.0, 1.0).unwrap(),
        2f64.sqrt(),
        1e-9,
        "arc line",
    );
    close(
        arc_length("abs(x)", -1.0, 1.0).unwrap(),
        2.0 * 2f64.sqrt(),
        1e-9,
        "arc abs",
    );
}

#[test]
fn proof2_graph_sampling_caps() {
    use crate::graph::{sample_series, value_table, MAX_GRAPH_SAMPLES, MAX_TABLE_ROWS};
    let s = sample_series("sin(x)", -10.0, 10.0, usize::MAX, 2.0);
    assert!(s.len() <= 32768 + 2, "samples {}", s.len());
    assert!(s.windows(2).all(|w| w[1].x >= w[0].x));
    assert!(sample_series("x", 1.0, 1.0, 10, 1.0).is_empty());
    assert!(sample_series("x", f64::NAN, 1.0, 10, 1.0).is_empty());
    assert!(sample_series("x", 0.0, 1.0, 0, 1.0).is_empty());
    let t = value_table("1/x", -1.0, 1.0, usize::MAX);
    assert_eq!(t.len(), MAX_TABLE_ROWS + 1);
    let _ = MAX_GRAPH_SAMPLES;
}

// ---------- persist ----------

#[test]
fn proof2_persist_never_writes_unloadable_store() {
    use crate::graph::GraphState;
    use crate::persist::{deserialize_full_into, serialize_full, UiState};
    // Hostile UiState values the loader refuses must be
    // skipped/clamped by the serializer, never written into
    // a store that then fails to load wholesale.
    let calc = Calculator::demo();
    let graph = GraphState::demo();
    let ui = UiState {
        tab: Some(99),
        theme: Some("neon".into()),
        lang: Some("xx".into()),
        unit: Some((999, 0, 0, "1.5".into())),
        prog: Some(("hex".into(), 7, 42)),
        stats: Some(String::new()),
        date: Some(((10000, 13, 40), (2026, 2, 31), 99_999_999)),
        loan: Some((-5.0, 5000.0, 9999)),
    };
    let text = serialize_full(&calc, Some(&graph), Some(&ui));
    let mut calc2 = Calculator::new();
    let mut graph2 = GraphState::new();
    let mut ui2 = UiState::default();
    deserialize_full_into(&mut calc2, &mut graph2, &mut ui2, &text)
        .unwrap_or_else(|e| panic!("own store refused: {e}\n{text}"));
    // Valid ui state round-trips.
    let ui = UiState {
        tab: Some(2),
        theme: Some("dark".into()),
        lang: Some("es".into()),
        unit: Some((0, 1, 2, "1.5".into())),
        prog: Some(("hex".into(), 16, 255)),
        stats: Some("1, 2, 3".into()),
        date: Some(((2026, 1, 31), (2026, 12, 19), 30)),
        loan: Some((10000.0, 6.5, 30)),
    };
    let text = serialize_full(&calc, Some(&graph), Some(&ui));
    let mut ui2 = UiState::default();
    deserialize_full_into(&mut calc2, &mut graph2, &mut ui2, &text).unwrap();
    assert_eq!(ui2, ui);
}

#[test]
fn proof2_persist_corrupt_store_table() {
    use crate::graph::GraphState;
    use crate::persist::{deserialize_full_into, UiState, HEADER};
    let try_load = |text: &str| {
        let mut calc = Calculator::new();
        let mut graph = GraphState::new();
        let mut ui = UiState::default();
        deserialize_full_into(&mut calc, &mut graph, &mut ui, text)
    };
    // Corruption refuses wholesale.
    for bad in [
        "",
        "crabby-calculator 2\n",
        "crabby-calculator 1\nangle deg\nangle rad\n",
        "crabby-calculator 1\nangle deg extra\n",
        "crabby-calculator 1\nmemory inf\n",
        "crabby-calculator 1\nmemory NaN\n",
        "crabby-calculator 1\nhistory inf 1+1\n",
        "crabby-calculator 1\nhistory 2 \n",
        "crabby-calculator 1\ngraph-selected 0\n",
        "crabby-calculator 1\ngraph 1 sin(x)\ngraph-selected 5\n",
        "crabby-calculator 1\nui-date 2026-02-31 2026-03-01 0\n",
        "crabby-calculator 1\nui-date 2023-02-29 2026-03-01 0\n",
        "crabby-calculator 1\nui-stats %zz\n",
        "crabby-calculator 1\nunknown-record 1\n",
        "crabby-calculator 1\nui-loan -5 6.5 30\n",
    ] {
        assert!(try_load(bad).is_err(), "must refuse: {bad:?}");
    }
    // Compatibility that is unambiguous still loads: BOM,
    // CRLF, blank lines, any order, leap day.
    let ok = format!(
        "\u{feff}{HEADER}\r\n\r\nmemory 42\r\nangle rad\r\nui-date 2024-02-29 2026-03-01 0\r\n"
    );
    assert!(try_load(&ok).is_ok());
    // Oversize refuses before parsing.
    let big = format!("{HEADER}\n{}", "history 1 1\n".repeat(30_000));
    assert!(try_load(&big).is_err());
    // Failed load leaves state untouched.
    let mut calc = Calculator::demo();
    let before = calc.history.len();
    let mut graph = GraphState::new();
    let mut ui = UiState::default();
    assert!(deserialize_full_into(&mut calc, &mut graph, &mut ui, "junk").is_err());
    assert_eq!(calc.history.len(), before);
}

// ---------- numeric ----------

#[test]
fn proof2_complex_extremes() {
    use crate::numeric::Complex;
    let z = Complex::new(1e308, 1e308).unwrap();
    // Quotient of equals is 1, not NaN from inf/inf.
    let q = z.div(z).expect("z/z");
    close(q.re, 1.0, 1e-15, "z/z re");
    close(q.im, 0.0, 1e-15, "z/z im");
    // ln|z| is finite even when |z| itself overflows.
    let l = Complex::new(1.3e308, 1.3e308)
        .unwrap()
        .ln()
        .expect("ln huge");
    assert!(
        l.re.is_finite() && l.re > 709.0 && l.re < 711.0,
        "ln re {}",
        l.re
    );
    // sqrt magnitude is finite even when |z| overflows.
    let s = Complex::new(1.3e308, 1.3e308)
        .unwrap()
        .sqrt()
        .expect("sqrt huge");
    assert!(s.re.is_finite() && s.im.is_finite());
    let back = s.mul(s).expect("sqrt squared");
    close(back.re / 1.3e308, 1.0, 1e-12, "sqrt^2 re");
    close(back.im / 1.3e308, 1.0, 1e-12, "sqrt^2 im");
    // exp with re past ln(MAX) but components finite.
    let e = Complex::new(710.0, std::f64::consts::FRAC_PI_4)
        .unwrap()
        .exp()
        .expect("exp 710");
    assert!(e.re.is_finite() && e.im.is_finite() && e.re > 1e308);
    // nth roots of a huge value.
    let roots = Complex::new(1e308, 1e308)
        .unwrap()
        .nth_roots(2)
        .expect("roots huge");
    assert!(roots.iter().all(|r| r.re.is_finite() && r.im.is_finite()));
    // Ordinary identities.
    let i = Complex::new(0.0, 1.0).unwrap();
    let ii = i.mul(i).unwrap();
    assert_eq!((ii.re, ii.im), (-1.0, 0.0));
    assert!(Complex::new(1.0, 0.0)
        .unwrap()
        .div(Complex::new(0.0, 0.0).unwrap())
        .is_none());
}

#[test]
fn proof2_matrix_huge_scaling() {
    use crate::numeric::Matrix;
    // Elimination must not overflow through row combinations
    // when the solution is small.
    let a = Matrix::from_rows(&[&[1e308, 1e308], &[1e308, -1e308]]).unwrap();
    let x = a.solve(&[1e308, 0.0]).expect("solve huge");
    close(x[0], 0.5, 1e-12, "solve huge x");
    close(x[1], 0.5, 1e-12, "solve huge y");
    assert_eq!(a.rank(), 2);
    // Determinant with cancelling pivot magnitudes.
    let d =
        Matrix::from_rows(&[&[1e308, 0.0, 0.0], &[0.0, 1e308, 0.0], &[0.0, 0.0, 1e-308]]).unwrap();
    let det = d.determinant().expect("det cancelling");
    close(det / 1e308, 1.0, 1e-12, "det cancelling");
    // Trace with cancellation past overflow.
    let t =
        Matrix::from_rows(&[&[1e308, 0.0, 0.0], &[0.0, 1e308, 0.0], &[0.0, 0.0, -1e308]]).unwrap();
    assert_eq!(t.trace(), Some(1e308));
    // mul_vec with cancelling overflow products.
    let m = Matrix::from_rows(&[&[1e308, 1e308]]).unwrap();
    assert_eq!(m.mul_vec(&[2.0, -2.0]), Some(vec![0.0]));
    // Singular still refuses; ordinary solve unchanged.
    let s = Matrix::from_rows(&[&[1.0, 2.0], &[2.0, 4.0]]).unwrap();
    assert!(s.solve(&[1.0, 2.0]).is_none());
    assert_eq!(s.determinant(), Some(0.0));
    let a = Matrix::from_rows(&[&[2.0, 1.0], &[1.0, 3.0]]).unwrap();
    let x = a.solve(&[5.0, 10.0]).unwrap();
    close(x[0], 1.0, 1e-12, "solve x");
    close(x[1], 3.0, 1e-12, "solve y");
}

#[test]
fn proof2_poly_and_regression_extremes() {
    use crate::numeric::{poly_eval, polynomial_regression};
    // Horner intermediate overflow with a finite result:
    // (x-1)*1e308 at x=2 is 1e308.
    assert_eq!(poly_eval(&[-1e308, 1e308], 2.0), Some(1e308));
    // 1e308 - x^2 at x=1e154 is ~0.
    let v = poly_eval(&[1e308, 0.0, -1.0], 1e154).expect("poly cancelling");
    assert!(v.abs() < 1e293, "poly cancelling {v:e}");
    assert_eq!(poly_eval(&[1.0, 2.0, 3.0], 2.0), Some(17.0));
    assert!(poly_eval(&[1.0], f64::NAN).is_none());
    // Regression with huge same-sign x (mean overflow) and
    // cancelling huge y.
    let fit = polynomial_regression(&[1e308, 1e308], &[1.0, 3.0], 0).expect("fit huge x");
    close(fit.coeffs[0], 2.0, 1e-12, "fit huge x mean");
    let fit = polynomial_regression(&[0.0, 1.0], &[1e308, -1e308], 0).expect("fit cancelling y");
    close(fit.coeffs[0], 0.0, 1e292, "fit cancelling y mean");
    assert!(fit.rmse.is_finite() && fit.max_abs_residual.is_finite());
    // Exact line fit.
    let fit = polynomial_regression(&[0.0, 1.0, 2.0, 3.0], &[1.0, 3.0, 5.0, 7.0], 1).unwrap();
    close(fit.coeffs[0], 1.0, 1e-12, "fit intercept");
    close(fit.coeffs[1], 2.0, 1e-12, "fit slope");
    close(fit.r_squared, 1.0, 1e-12, "fit r2");
}

#[test]
fn proof2_quadrature_extremes() {
    use crate::numeric::{simpson_integral, trapezoid_integral};
    // Huge range, tiny constant integrand.
    let q = simpson_integral("1e-308", -1e308, 1e308, 2).expect("simpson huge range");
    close(q.value, 2.0, 1e-9, "simpson huge range");
    assert!(q.error_estimate.is_finite());
    // Narrow range, huge constant integrand.
    let q = trapezoid_integral("1e308", 0.0, 0.5, 2).expect("trap huge value");
    close(q.value, 5e307, 1e292, "trap huge value");
    // Ordinary accuracy.
    let q = simpson_integral("x^2", 0.0, 1.0, 10).unwrap();
    close(q.value, 1.0 / 3.0, 1e-9, "simpson x^2");
    assert!(simpson_integral("x", 0.0, 1.0, 3).is_none());
    assert!(simpson_integral("x", 0.0, 1.0, 1_000_000).is_none());
    assert!(trapezoid_integral("1/x", -1.0, 1.0, 10).is_none());
}

#[test]
fn proof2_rational_extremes() {
    use crate::numeric::Rational;
    assert_eq!(Rational::parse("22/7").unwrap().to_string(), "22/7");
    assert_eq!(Rational::parse("-1.25").unwrap().to_string(), "-5/4");
    assert_eq!(Rational::parse("0.1").unwrap().to_string(), "1/10");
    for bad in [
        "", "1/0", "1/2/3", "1e100", ".", "1.2.3", "abc", "1e", "--5",
    ] {
        assert!(Rational::parse(bad).is_none(), "{bad:?}");
    }
    // Decimal expansion with a near-i128::MAX denominator:
    // long division must not overflow through rem*10.
    let r = Rational::new(1, i128::MAX).unwrap();
    let s = r.to_decimal_string(10).expect("decimal huge den");
    assert_eq!(s, "0.0000000000");
    let r = Rational::new(i128::MAX - 1, i128::MAX).unwrap();
    let s = r.to_decimal_string(5).expect("decimal near one");
    assert_eq!(s, "0.99999");
    assert_eq!(
        Rational::parse("1/3")
            .unwrap()
            .to_decimal_string(6)
            .unwrap(),
        "0.333333"
    );
}

#[test]
fn proof2_interval_containment_seeded() {
    use crate::numeric::Interval;
    let mut rng = Lcg(0x1A2B3C);
    for _ in 0..5_000 {
        let a = rng.wild_f64();
        let b = rng.wild_f64();
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        let x = Interval::new(lo, hi).unwrap();
        let y = Interval::point(rng.wild_f64()).unwrap();
        if let Some(s) = x.add(y) {
            assert!(s.lo <= s.hi && s.lo.is_finite() && s.hi.is_finite());
        }
        if let Some(p) = x.mul(y) {
            assert!(p.lo <= p.hi && p.lo.is_finite() && p.hi.is_finite());
        }
        let s = x.sin().unwrap();
        assert!(s.lo >= -1.0 && s.hi <= 1.0 && s.lo <= s.hi);
        assert!(x.mid().is_finite());
    }
}

// ---------- analysis ----------

#[test]
fn proof2_summary_opposite_extremes() {
    use crate::analysis::summarize;
    // Exact sum: subnormal survives cancellation of huge
    // terms (halving recompute used to erase it).
    let s = summarize(&[1e308, 1e308, -1e308, -1e308, 5e-324]).unwrap();
    assert_eq!(s.sum, 5e-324);
    assert_eq!(s.mean, 0.0); // 5e-324/5 rounds to 0
                             // Stdev finite when deviations overflow f64.
    let s = summarize(&[-1.7e308, 1.7e308, 1.7e308]).unwrap();
    assert!(
        s.stdev_population.is_finite(),
        "stdev {}",
        s.stdev_population
    );
    assert!(s.mean.is_finite() && s.median.is_finite());
    let s = summarize(&[1e308, 1e308]).unwrap();
    assert_eq!(s.mean, 1e308);
    assert_eq!(s.stdev_population, 0.0);
    assert!(s.sum.is_infinite()); // true sum out of range: honest inf
    let s = summarize(&[1.0, 2.0, 3.0, 4.0]).unwrap();
    close(s.mean, 2.5, 1e-15, "mean");
    close(s.median, 2.5, 1e-15, "median");
    assert!(summarize(&[]).is_none());
    assert!(summarize(&[f64::NAN]).is_none());
}

#[test]
fn proof2_regression_intercept_overflow() {
    use crate::analysis::linear_regression;
    // slope 2, mean_x 1e308, mean_y 1.7e308: intercept
    // -3e307 is finite although slope*mean_x overflows.
    // (Points one/two ulps apart: `1e308 - 2.0 == 1e308` in
    // f64, so subtracting small constants would make the
    // two points identical and the slope undefined.)
    let x0 = 1e308f64;
    let x1 = f64::from_bits(x0.to_bits() + 1);
    let y0 = 1.7e308f64;
    let y1 = f64::from_bits(y0.to_bits() + 2);
    let r = linear_regression(&[x0, x1], &[y0, y1]).expect("regression huge");
    close(r.slope, 2.0, 1e-9, "slope huge");
    assert!(r.intercept.is_finite(), "intercept {}", r.intercept);
    let r = linear_regression(&[0.0, 1.0, 2.0], &[1.0, 3.0, 5.0]).unwrap();
    close(r.slope, 2.0, 1e-12, "slope");
    close(r.intercept, 1.0, 1e-12, "intercept");
    assert!(linear_regression(&[1.0, 1.0], &[1.0, 2.0]).is_none());
}

#[test]
fn proof2_date_saturation_terminates() {
    use crate::analysis::{breakdown_between, Date};
    // Huge business-day steps saturate at the supported
    // range instead of looping forever at the clamp.
    let d = Date::new(999_999_999, 12, 31).unwrap();
    let _ = d.add_business_days(i64::MAX);
    let _ = d.add_business_days(-i64::MAX);
    let d = Date::new(-999_999_999, 1, 1).unwrap();
    let _ = d.add_business_days(-i64::MAX);
    let _ = d.add_business_days(i64::MAX);
    // Ordinary business days: Fri 2026-12-18 + 1 = Mon 21st.
    let fri = Date::new(2026, 12, 18).unwrap();
    assert_eq!(fri.add_business_days(1), Date::new(2026, 12, 21).unwrap());
    assert_eq!(fri.add_business_days(-1), Date::new(2026, 12, 17).unwrap());
    // Invalid struct-literal dates refuse in breakdown
    // instead of borrowing months for billions of iterations.
    let bad = Date {
        year: 2026,
        month: 2,
        day: u32::MAX,
    };
    assert!(breakdown_between(bad, Date::new(2027, 1, 1).unwrap()).is_none());
    let a = Date::new(2026, 1, 31).unwrap();
    let b = Date::new(2026, 3, 1).unwrap();
    assert_eq!(breakdown_between(a, b), Some((0, 0, 29)));
    // Weekday of extreme struct-literal dates must not panic.
    let extreme = Date {
        year: i64::MAX,
        month: 12,
        day: 31,
    };
    assert!(extreme.weekday() <= 6);
    let _ = extreme.day_of_year();
    let _ = extreme.iso_week();
    let _ = extreme.label();
}

#[test]
fn proof2_finance_extremes_no_nan() {
    use crate::analysis::{compound_growth, loan};
    // Exact cancellation in compound growth is finite, not
    // inf - inf = NaN (module contract: never NaN).
    // balance = P*f + c*(f-1)/r with P chosen so the
    // coefficient of f vanishes: P = -c/r, leaving -c/r.
    let r = 0.01f64; // monthly rate via 12% annual
    let c = 100.0;
    let p = -c / r;
    let v = compound_growth(p, c, 12.0, 100_000);
    assert!(v.is_finite(), "compound cancellation {v}");
    close(v, -c / r, 1e-6, "compound cancellation value");
    assert_eq!(compound_growth(1000.0, 0.0, 0.0, 12), 1000.0);
    let l = loan(10000.0, 6.5, 360).unwrap();
    assert!(l.monthly_payment > 63.0 && l.monthly_payment < 64.0);
    assert!(loan(-1.0, 6.5, 360).is_none());
    assert!(loan(1000.0, 6.5, 0).is_none());
    let l = loan(1200.0, 0.0, 12).unwrap();
    assert_eq!(l.monthly_payment, 100.0);
    assert_eq!(l.total_interest, 0.0);
}

// ---------- applied special functions ----------

#[test]
fn proof2_applied_special_values() {
    use crate::applied::*;
    close(digamma(1.0).unwrap(), -0.5772156649015329, 1e-12, "psi1");
    close(digamma(0.5).unwrap(), -1.9635100260214235, 1e-12, "psi.5");
    close(
        trigamma(1.0).unwrap(),
        std::f64::consts::PI.powi(2) / 6.0,
        1e-12,
        "tri1",
    );
    assert!(digamma(0.0).is_none() && digamma(-2.0).is_none());
    close(
        zeta(2.0).unwrap(),
        std::f64::consts::PI.powi(2) / 6.0,
        1e-12,
        "zeta2",
    );
    close(
        zeta(4.0).unwrap(),
        std::f64::consts::PI.powi(4) / 90.0,
        1e-12,
        "zeta4",
    );
    assert!(zeta(1.0).is_none());
    close(
        dilog(1.0).unwrap(),
        std::f64::consts::PI.powi(2) / 6.0,
        1e-14,
        "dilog1",
    );
    close(dilog(0.5).unwrap(), 0.5822405264650125, 1e-12, "dilog.5");
    close(
        dilog(-1.0).unwrap(),
        -std::f64::consts::PI.powi(2) / 12.0,
        1e-14,
        "dilog-1",
    );
    // Bessel continuity across the series/asymptotic seam.
    let a = bessel_j0(19.999).unwrap();
    let b = bessel_j0(20.001).unwrap();
    assert!((a - b).abs() < 0.01, "bessel seam {a} {b}");
    close(bessel_j0(0.0).unwrap(), 1.0, 0.0, "j0(0)");
    close(bessel_j1(0.0).unwrap(), 0.0, 0.0, "j1(0)");
    close(bessel_i0(0.0).unwrap(), 1.0, 0.0, "i0(0)");
    assert!(bessel_i0(1000.0).is_none());
    // Lambert W branch point and verification.
    close(
        lambert_w(-1.0 / std::f64::consts::E).unwrap(),
        -1.0,
        1e-9,
        "w branch pt",
    );
    close(lambert_w(std::f64::consts::E).unwrap(), 1.0, 1e-12, "w(e)");
    assert!(lambert_w(-1.0).is_none());
    let w = lambert_w_branch(-0.1, -1).unwrap();
    assert!(w <= -1.0);
    close(w * w.exp(), -0.1, 1e-12, "w-1 check");
    // Harmonic number cap is a refusal, not a hang.
    assert!(harmonic_number(100_000_000, 1.0).is_none());
    close(
        harmonic_number(10, 1.0).unwrap(),
        2.9289682539682538,
        1e-12,
        "h10",
    );
}
