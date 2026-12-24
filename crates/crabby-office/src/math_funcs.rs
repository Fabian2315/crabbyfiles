//! Excel Math & Trig remainder (chief lane 4, 2026-12-23,
//! AI-assisted, Roshan-directed): the reciprocal/inverse
//! trig names (`ACOT`/`ACOTH`/`COT`/`COTH`/`CSC`/`CSCH`/
//! `SEC`/`SECH`), `BASE`/`DECIMAL`, the precise rounding
//! names (`FLOOR.PRECISE`/`CEILING.PRECISE`/`ISO.CEILING`),
//! `ARABIC`, `COMBINA`/`PERMUTATIONA`, plus the shared
//! aggregation core behind `SUBTOTAL`/`AGGREGATE` (the
//! sheet collects the values: filter-hidden rows and
//! nested subtotal/aggregate cells are excluded there,
//! where the row/formula facts live). `MUNIT` is wired as
//! a spill function in `sheet.rs`. With these, every Excel
//! Math & Trig function name evaluates.
//!
//! Semantics follow Microsoft's documentation: count-like
//! arguments truncate toward zero, domain violations are
//! `#NUM!`, a zero divisor/pole is `#DIV/0!`, wrong arity
//! and unparseable text are `#VALUE!`. `BASE` refuses a
//! number at or beyond 2^53 (Excel's documented limit);
//! `DECIMAL` text is capped at 255 characters. Hyperbolic
//! reciprocals use the stable `2e^-|x| / (1 -/+ e^-2|x|)`
//! forms so large arguments underflow to 0/`+-1` instead
//! of overflowing `sinh`/`cosh` first.
//!
//! Honest limits: Excel/LibreOffice recalculation of the
//! `_xlfn.` / `COM.MICROSOFT.` spellings and edge
//! semantics (ARABIC sign/non-canonical forms, BASE
//! min-length cap, COT/CSC/SEC at exact poles) is
//! unverified (see `docs/TESTING_BACKLOG.md`); no GUI
//! function-picker entry was added.

use crate::sheet::CellValue;

/// Scalar names evaluated by [`eval_math`]; every one
/// broadcasts elementwise over array arguments.
pub const MATH_SCALAR_FUNCTIONS: &[&str] = &[
    "ACOT",
    "ACOTH",
    "COT",
    "COTH",
    "CSC",
    "CSCH",
    "SEC",
    "SECH",
    "BASE",
    "DECIMAL",
    "FLOOR.PRECISE",
    "CEILING.PRECISE",
    "ISO.CEILING",
    "ARABIC",
    "COMBINA",
    "PERMUTATIONA",
];

fn num(v: &CellValue) -> Result<f64, String> {
    match v {
        CellValue::Bool(_) => Err("#VALUE!".into()),
        other => other.as_number(),
    }
}

fn finite(v: f64) -> Result<CellValue, String> {
    if v.is_finite() {
        Ok(CellValue::Number(v))
    } else {
        Err("#NUM!".into())
    }
}

/// Evaluate one scalar Math & Trig call. `values` are the
/// already-evaluated arguments (missing `(,,)` arguments
/// are refused by the caller, never coerced to zero).
pub fn eval_math(name: &str, values: &[CellValue]) -> Result<CellValue, String> {
    for v in values {
        if let CellValue::Error(e) = v {
            return Err(e.clone());
        }
    }
    let arity = |min: usize, max: usize| -> Result<(), String> {
        if values.len() < min || values.len() > max {
            Err("#VALUE!".into())
        } else {
            Ok(())
        }
    };
    match name {
        "ACOT" | "ACOTH" | "COT" | "COTH" | "CSC" | "CSCH" | "SEC" | "SECH" => {
            arity(1, 1)?;
            let x = num(&values[0])?;
            match name {
                // ACOT range is (0, pi): atan(1/x) with the
                // negative side shifted by pi; ACOT(0)=pi/2.
                "ACOT" => finite(if x == 0.0 {
                    std::f64::consts::FRAC_PI_2
                } else if x > 0.0 {
                    (1.0 / x).atan()
                } else {
                    (1.0 / x).atan() + std::f64::consts::PI
                }),
                "ACOTH" => {
                    if x.abs() <= 1.0 {
                        Err("#NUM!".into())
                    } else {
                        finite((1.0 / x).atanh())
                    }
                }
                "COT" => {
                    let t = x.tan();
                    if x == 0.0 || t == 0.0 {
                        Err("#DIV/0!".into())
                    } else {
                        finite(1.0 / t)
                    }
                }
                "COTH" => {
                    if x == 0.0 {
                        Err("#DIV/0!".into())
                    } else {
                        finite(1.0 / x.tanh())
                    }
                }
                "CSC" => {
                    let s = x.sin();
                    if s == 0.0 {
                        Err("#DIV/0!".into())
                    } else {
                        finite(1.0 / s)
                    }
                }
                "CSCH" => {
                    if x == 0.0 {
                        Err("#DIV/0!".into())
                    } else {
                        let e = (-x.abs()).exp();
                        finite(x.signum() * 2.0 * e / (1.0 - e * e))
                    }
                }
                "SEC" => {
                    let c = x.cos();
                    if c == 0.0 {
                        Err("#DIV/0!".into())
                    } else {
                        finite(1.0 / c)
                    }
                }
                _ => {
                    let e = (-x.abs()).exp();
                    finite(2.0 * e / (1.0 + e * e))
                }
            }
        }
        "BASE" => {
            arity(2, 3)?;
            let number = num(&values[0])?.trunc();
            let radix = num(&values[1])?.trunc();
            let min_length = match values.get(2) {
                Some(v) => num(v)?.trunc(),
                None => 0.0,
            };
            if !(0.0..9_007_199_254_740_992.0).contains(&number)
                || !(2.0..=36.0).contains(&radix)
                || min_length < 0.0
            {
                return Err("#NUM!".into());
            }
            if min_length > 32_767.0 {
                return Err("#VALUE!".into());
            }
            const DIGITS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
            let (mut rest, radix) = (number as u64, radix as u64);
            let mut out = Vec::new();
            loop {
                out.push(DIGITS[(rest % radix) as usize] as char);
                rest /= radix;
                if rest == 0 {
                    break;
                }
            }
            let body: String = out.iter().rev().collect();
            let pad = (min_length as usize).saturating_sub(body.len());
            Ok(CellValue::Text(format!("{}{body}", "0".repeat(pad))))
        }
        "DECIMAL" => {
            arity(2, 2)?;
            let text = match &values[0] {
                CellValue::Text(s) => s.trim().to_string(),
                CellValue::Empty => String::new(),
                other => other.display(),
            };
            let radix = num(&values[1])?.trunc();
            if !(2.0..=36.0).contains(&radix) || text.is_empty() || text.chars().count() > 255 {
                return Err("#NUM!".into());
            }
            let mut total = 0.0f64;
            for c in text.chars() {
                let digit = c.to_digit(36).ok_or_else(|| "#NUM!".to_string())? as f64;
                if digit >= radix {
                    return Err("#NUM!".into());
                }
                total = total * radix + digit;
                if !total.is_finite() {
                    return Err("#NUM!".into());
                }
            }
            finite(total)
        }
        "FLOOR.PRECISE" | "CEILING.PRECISE" | "ISO.CEILING" => {
            arity(1, 2)?;
            let n = num(&values[0])?;
            // Significance defaults to 1 and its sign is
            // ignored; zero significance is #DIV/0!.
            let sig = match values.get(1) {
                Some(v) => num(v)?.abs(),
                None => 1.0,
            };
            if sig == 0.0 {
                return Err("#DIV/0!".into());
            }
            let q = n / sig;
            // Snap a quotient that is an integer up to float
            // noise (0.3/0.1) so it does not round a whole
            // step away from the exact multiple.
            let snapped = if (q - q.round()).abs() <= 1e-12 * q.abs().max(1.0) {
                q.round()
            } else {
                q
            };
            let r = if name == "FLOOR.PRECISE" {
                snapped.floor()
            } else {
                snapped.ceil()
            };
            finite(r * sig)
        }
        "ARABIC" => {
            arity(1, 1)?;
            let text = match &values[0] {
                CellValue::Text(s) => s.trim().to_string(),
                CellValue::Empty => String::new(),
                other => other.display(),
            };
            if text.chars().count() > 255 {
                return Err("#VALUE!".into());
            }
            let (sign, body) = match text.strip_prefix('-') {
                Some(rest) => (-1.0, rest.trim()),
                None => (1.0, text.as_str()),
            };
            // Standard subtractive scan; non-canonical
            // forms (IIII, IC) evaluate as written, any
            // non-Roman character refuses.
            let value_of = |c: char| -> Option<f64> {
                Some(match c.to_ascii_uppercase() {
                    'I' => 1.0,
                    'V' => 5.0,
                    'X' => 10.0,
                    'L' => 50.0,
                    'C' => 100.0,
                    'D' => 500.0,
                    'M' => 1000.0,
                    _ => return None,
                })
            };
            let chars: Vec<char> = body.chars().collect();
            let mut total = 0.0f64;
            for (i, c) in chars.iter().enumerate() {
                let v = value_of(*c).ok_or_else(|| "#VALUE!".to_string())?;
                let next = chars.get(i + 1).and_then(|n| value_of(*n)).unwrap_or(0.0);
                total += if v < next { -v } else { v };
            }
            finite(sign * total)
        }
        "COMBINA" | "PERMUTATIONA" => {
            arity(2, 2)?;
            let n = num(&values[0])?.trunc();
            let k = num(&values[1])?.trunc();
            if n < 0.0 || k < 0.0 {
                return Err("#NUM!".into());
            }
            if name == "PERMUTATIONA" {
                return finite(n.powf(k));
            }
            // COMBINA(n,k) = COMBIN(n+k-1,k); choosing
            // nothing is 1, choosing from an empty set
            // (k>0) is 0.
            if k == 0.0 {
                return Ok(CellValue::Number(1.0));
            }
            if n == 0.0 {
                return Ok(CellValue::Number(0.0));
            }
            let (top, k) = (n + k - 1.0, k.min(n - 1.0));
            let mut total = 1.0f64;
            let mut i = 1.0;
            while i <= k {
                total = total * (top - k + i) / i;
                if !total.is_finite() {
                    return Err("#NUM!".into());
                }
                i += 1.0;
            }
            finite(total)
        }
        _ => Err("#NAME?".into()),
    }
}

/// Shared `SUBTOTAL` (function 1..=11) / `AGGREGATE`
/// (1..=19) core over values the sheet has already
/// collected and filtered (hidden rows, nested
/// subtotal/aggregate cells). `ignore_errors` is the
/// AGGREGATE options bit; `k` is required for functions
/// 14..=19 (LARGE/SMALL/PERCENTILE/QUARTILE forms) and
/// ignored otherwise. Numeric entries only: text, empty
/// and logical values in references are ignored, matching
/// the house aggregate semantics. `COUNT` ignores errors
/// and `COUNTA` counts them (unless `ignore_errors`), as
/// in Excel; every other function propagates the first
/// error unless `ignore_errors`.
pub fn aggregate(
    function: u32,
    values: &[CellValue],
    ignore_errors: bool,
    k: Option<f64>,
) -> Result<CellValue, String> {
    if function == 3 {
        let count = values
            .iter()
            .filter(|v| **v != CellValue::Empty)
            .filter(|v| !(ignore_errors && matches!(v, CellValue::Error(_))))
            .count();
        return Ok(CellValue::Number(count as f64));
    }
    let mut ns: Vec<f64> = Vec::new();
    for v in values {
        match v {
            CellValue::Number(n) if n.is_finite() => ns.push(*n),
            CellValue::Error(e) => {
                if function != 2 && !ignore_errors {
                    return Err(e.clone());
                }
            }
            _ => {}
        }
    }
    let sorted = |ns: &[f64]| {
        let mut out = ns.to_vec();
        out.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        out
    };
    let mean_var = |population: bool| -> Result<f64, String> {
        if ns.is_empty() || (!population && ns.len() < 2) {
            return Err("#DIV/0!".into());
        }
        let mean = ns.iter().sum::<f64>() / ns.len() as f64;
        let denom = if population {
            ns.len() as f64
        } else {
            (ns.len() - 1) as f64
        };
        Ok(ns.iter().map(|n| (n - mean) * (n - mean)).sum::<f64>() / denom)
    };
    let percentile = |k: f64, exclusive: bool| -> Result<f64, String> {
        if ns.is_empty() {
            return Err("#NUM!".into());
        }
        let ns = sorted(&ns);
        let n = ns.len() as f64;
        let rank = if exclusive {
            if !(0.0 < k && k < 1.0) {
                return Err("#NUM!".into());
            }
            k * (n + 1.0) - 1.0
        } else {
            if !(0.0..=1.0).contains(&k) {
                return Err("#NUM!".into());
            }
            k * (n - 1.0)
        };
        if rank < 0.0 || rank > n - 1.0 {
            return Err("#NUM!".into());
        }
        let lo = rank.floor() as usize;
        let hi = rank.ceil() as usize;
        Ok(ns[lo] + (ns[hi] - ns[lo]) * (rank - lo as f64))
    };
    let need_k = || k.ok_or_else(|| "#VALUE!".to_string());
    let value = match function {
        1 => {
            if ns.is_empty() {
                return Err("#DIV/0!".into());
            }
            ns.iter().sum::<f64>() / ns.len() as f64
        }
        2 => ns.len() as f64,
        4 => ns.iter().copied().reduce(f64::max).unwrap_or(0.0),
        5 => ns.iter().copied().reduce(f64::min).unwrap_or(0.0),
        6 => {
            if ns.is_empty() {
                0.0
            } else {
                ns.iter().product()
            }
        }
        7 => mean_var(false)?.sqrt(),
        8 => mean_var(true)?.sqrt(),
        9 => ns.iter().sum(),
        10 => mean_var(false)?,
        11 => mean_var(true)?,
        12 => {
            if ns.is_empty() {
                return Err("#NUM!".into());
            }
            let ns = sorted(&ns);
            let mid = ns.len() / 2;
            if ns.len() % 2 == 1 {
                ns[mid]
            } else {
                (ns[mid - 1] + ns[mid]) / 2.0
            }
        }
        13 => {
            let mut best: Option<(f64, usize)> = None;
            for (i, n) in ns.iter().enumerate() {
                if ns[..i].contains(n) {
                    continue;
                }
                let count = ns.iter().filter(|m| *m == n).count();
                if best.is_none_or(|(_, c)| count > c) {
                    best = Some((*n, count));
                }
            }
            match best {
                Some((v, c)) if c > 1 => v,
                _ => return Err("#N/A".into()),
            }
        }
        14 | 15 => {
            let k = need_k()?.trunc();
            if k < 1.0 || k > ns.len() as f64 {
                return Err("#NUM!".into());
            }
            let mut ns = sorted(&ns);
            if function == 14 {
                ns.reverse();
            }
            ns[k as usize - 1]
        }
        16 => percentile(need_k()?, false)?,
        18 => percentile(need_k()?, true)?,
        17 | 19 => {
            let exclusive = function == 19;
            let q = need_k()?.trunc();
            let (lo, hi) = if exclusive { (1.0, 3.0) } else { (0.0, 4.0) };
            if !(lo..=hi).contains(&q) {
                return Err("#NUM!".into());
            }
            percentile(q / 4.0, exclusive)?
        }
        _ => return Err("#VALUE!".into()),
    };
    finite(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(v: f64) -> CellValue {
        CellValue::Number(v)
    }
    fn t(s: &str) -> CellValue {
        CellValue::Text(s.into())
    }
    fn got(name: &str, values: &[CellValue]) -> f64 {
        match eval_math(name, values) {
            Ok(CellValue::Number(v)) => v,
            other => panic!("{name} {values:?} = {other:?}"),
        }
    }
    fn err(name: &str, values: &[CellValue]) -> String {
        match eval_math(name, values) {
            Err(e) => e,
            other => panic!("{name} {values:?} = {other:?}"),
        }
    }

    #[test]
    fn documented_examples() {
        // Microsoft documented examples.
        assert!((got("ACOT", &[n(2.0)]) - 0.463647609).abs() < 1e-9);
        assert!((got("ACOTH", &[n(2.0)]) - 0.549306144).abs() < 1e-9);
        assert!((got("COT", &[n(30.0)]) - -0.1561198).abs() < 1e-6);
        assert!((got("COTH", &[n(2.0)]) - 1.037314721).abs() < 1e-9);
        assert!((got("CSC", &[n(15.0)]) - 1.53778056).abs() < 1e-7);
        assert!((got("CSCH", &[n(1.5)]) - 0.46964244).abs() < 1e-7);
        assert!((got("SEC", &[n(45.0)]) - 1.903594407).abs() < 1e-9);
        assert!((got("SECH", &[n(45.0)]) - 5.725_037e-20).abs() < 1e-25);
        assert_eq!(
            eval_math("BASE", &[n(15.0), n(2.0), n(10.0)]),
            Ok(t("0000001111"))
        );
        assert_eq!(eval_math("BASE", &[n(255.0), n(16.0)]), Ok(t("FF")));
        assert_eq!(got("DECIMAL", &[t("FF"), n(16.0)]), 255.0);
        assert_eq!(got("DECIMAL", &[t("111"), n(2.0)]), 7.0);
        assert_eq!(got("FLOOR.PRECISE", &[n(3.7), n(2.0)]), 2.0);
        assert_eq!(got("FLOOR.PRECISE", &[n(-3.7), n(2.0)]), -4.0);
        assert_eq!(got("CEILING.PRECISE", &[n(4.3)]), 5.0);
        assert_eq!(got("CEILING.PRECISE", &[n(-4.3), n(2.0)]), -4.0);
        assert_eq!(got("ISO.CEILING", &[n(4.3)]), 5.0);
        assert_eq!(got("ISO.CEILING", &[n(-4.3), n(-2.0)]), -4.0);
        assert_eq!(got("ARABIC", &[t("LVII")]), 57.0);
        assert_eq!(got("ARABIC", &[t("")]), 0.0);
        assert_eq!(got("COMBINA", &[n(4.0), n(3.0)]), 20.0);
        assert_eq!(got("PERMUTATIONA", &[n(3.0), n(2.0)]), 9.0);
    }

    #[test]
    fn domains_and_identities() {
        assert!((got("ACOT", &[n(0.0)]) - std::f64::consts::FRAC_PI_2).abs() < 1e-15);
        assert!((got("ACOT", &[n(-2.0)]) - (std::f64::consts::PI - 0.463647609)).abs() < 1e-9);
        assert_eq!(err("ACOTH", &[n(1.0)]), "#NUM!");
        assert_eq!(err("ACOTH", &[n(0.5)]), "#NUM!");
        assert_eq!(err("COT", &[n(0.0)]), "#DIV/0!");
        assert_eq!(err("COTH", &[n(0.0)]), "#DIV/0!");
        assert_eq!(err("CSC", &[n(0.0)]), "#DIV/0!");
        assert_eq!(err("CSCH", &[n(0.0)]), "#DIV/0!");
        // Reciprocal identities and stable large arguments.
        for x in [0.3, 1.7, -2.9] {
            assert!((got("SEC", &[n(x)]) * x.cos() - 1.0).abs() < 1e-12);
            assert!((got("CSC", &[n(x)]) * x.sin() - 1.0).abs() < 1e-12);
            assert!((got("COT", &[n(x)]) * x.tan() - 1.0).abs() < 1e-12);
        }
        assert_eq!(got("CSCH", &[n(1000.0)]), 0.0);
        assert_eq!(got("SECH", &[n(-1000.0)]), 0.0);
        assert_eq!(got("COTH", &[n(-1000.0)]), -1.0);
        // BASE/DECIMAL round trip across radices.
        for radix in 2..=36 {
            let s = match eval_math("BASE", &[n(123_456.0), n(radix as f64)]) {
                Ok(CellValue::Text(s)) => s,
                other => panic!("{other:?}"),
            };
            assert_eq!(got("DECIMAL", &[t(&s), n(radix as f64)]), 123_456.0);
        }
        assert_eq!(err("BASE", &[n(-1.0), n(2.0)]), "#NUM!");
        assert_eq!(err("BASE", &[n(7.0), n(1.0)]), "#NUM!");
        assert_eq!(err("BASE", &[n(7.0), n(37.0)]), "#NUM!");
        assert_eq!(err("DECIMAL", &[t("2"), n(2.0)]), "#NUM!");
        assert_eq!(err("DECIMAL", &[t(""), n(10.0)]), "#NUM!");
        assert_eq!(err("DECIMAL", &[t("-1"), n(10.0)]), "#NUM!");
        // Precise rounding: sign ignored, zero refuses,
        // float-noise multiples stay put.
        assert_eq!(got("FLOOR.PRECISE", &[n(3.7), n(-2.0)]), 2.0);
        assert!((got("FLOOR.PRECISE", &[n(0.3), n(0.1)]) - 0.3).abs() < 1e-12);
        assert_eq!(err("FLOOR.PRECISE", &[n(3.7), n(0.0)]), "#DIV/0!");
        assert_eq!(err("ISO.CEILING", &[n(3.7), n(0.0)]), "#DIV/0!");
        // ARABIC inverse of the classic ROMAN spellings.
        assert_eq!(got("ARABIC", &[t("MCMXCIX")]), 1999.0);
        assert_eq!(got("ARABIC", &[t("iv")]), 4.0);
        assert_eq!(err("ARABIC", &[t("ABC")]), "#VALUE!");
        assert_eq!(got("COMBINA", &[n(0.0), n(0.0)]), 1.0);
        assert_eq!(got("COMBINA", &[n(0.0), n(3.0)]), 0.0);
        assert_eq!(got("COMBINA", &[n(5.9), n(2.9)]), 15.0);
        assert_eq!(err("COMBINA", &[n(-1.0), n(2.0)]), "#NUM!");
        assert_eq!(got("PERMUTATIONA", &[n(0.0), n(0.0)]), 1.0);
        assert_eq!(err("PERMUTATIONA", &[n(10.0), n(400.0)]), "#NUM!");
        assert_eq!(err("ACOT", &[]), "#VALUE!");
        assert_eq!(err("BASE", &[n(7.0)]), "#VALUE!");
    }

    #[test]
    fn aggregate_core() {
        let vals = [n(10.0), n(20.0), t("x"), CellValue::Empty, n(30.0)];
        let agg = |f: u32, v: &[CellValue], ig: bool, k: Option<f64>| aggregate(f, v, ig, k);
        assert_eq!(agg(9, &vals, false, None), Ok(n(60.0)));
        assert_eq!(agg(1, &vals, false, None), Ok(n(20.0)));
        assert_eq!(agg(2, &vals, false, None), Ok(n(3.0)));
        assert_eq!(agg(3, &vals, false, None), Ok(n(4.0)));
        assert_eq!(agg(4, &vals, false, None), Ok(n(30.0)));
        assert_eq!(agg(5, &vals, false, None), Ok(n(10.0)));
        assert_eq!(agg(6, &vals, false, None), Ok(n(6000.0)));
        assert_eq!(agg(12, &vals, false, None), Ok(n(20.0)));
        assert_eq!(agg(14, &vals, false, Some(2.0)), Ok(n(20.0)));
        assert_eq!(agg(15, &vals, false, Some(1.0)), Ok(n(10.0)));
        assert_eq!(agg(16, &vals, false, Some(0.5)), Ok(n(20.0)));
        assert_eq!(agg(17, &vals, false, Some(2.0)), Ok(n(20.0)));
        assert_eq!(agg(19, &vals, false, Some(2.0)), Ok(n(20.0)));
        assert_eq!(agg(13, &[n(1.0), n(2.0), n(2.0)], false, None), Ok(n(2.0)));
        assert_eq!(agg(13, &vals, false, None), Err("#N/A".to_string()));
        // Sample vs population variance of 10/20/30.
        assert_eq!(agg(10, &vals, false, None), Ok(n(100.0)));
        assert!(
            (match agg(11, &vals, false, None) {
                Ok(CellValue::Number(v)) => v,
                other => panic!("{other:?}"),
            } - 200.0 / 3.0)
                .abs()
                < 1e-12
        );
        // Errors: propagate, ignore, COUNT ignores,
        // COUNTA counts.
        let with_err = [n(1.0), CellValue::Error("#DIV/0!".into()), n(2.0)];
        assert_eq!(agg(9, &with_err, false, None), Err("#DIV/0!".into()));
        assert_eq!(agg(9, &with_err, true, None), Ok(n(3.0)));
        assert_eq!(agg(2, &with_err, false, None), Ok(n(2.0)));
        assert_eq!(agg(3, &with_err, false, None), Ok(n(3.0)));
        assert_eq!(agg(3, &with_err, true, None), Ok(n(2.0)));
        // Empty-set semantics.
        assert_eq!(agg(9, &[], false, None), Ok(n(0.0)));
        assert_eq!(agg(4, &[], false, None), Ok(n(0.0)));
        assert_eq!(agg(6, &[], false, None), Ok(n(0.0)));
        assert_eq!(agg(1, &[], false, None), Err("#DIV/0!".into()));
        assert_eq!(agg(7, &[n(1.0)], false, None), Err("#DIV/0!".into()));
        assert_eq!(agg(14, &vals, false, Some(9.0)), Err("#NUM!".into()));
        assert_eq!(agg(18, &vals, false, Some(0.0)), Err("#NUM!".into()));
        assert_eq!(agg(20, &vals, false, None), Err("#VALUE!".into()));
    }
}
