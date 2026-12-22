//! Excel complex-number functions: `COMPLEX` plus the `IM*`
//! family (chief lane 4, 2026-12-22).
//!
//! Excel represents a complex number as text: `a+bi` (or
//! `a+bj` with the `j` suffix), a bare real (`5`), or a bare
//! imaginary (`4i`, `-i`). These functions parse that text,
//! compute in `f64`, and format back to the same text shape,
//! preserving the input suffix (`i` vs `j`); mixing suffixes
//! in one call is `#VALUE!`, as in Excel. Pure-real results
//! drop the imaginary part entirely (`IMSUM("1+i","2-i")` is
//! `3`, not `3+0i`), and a zero result is `0`.
//!
//! Error semantics follow Excel: unparseable text, a bad
//! `COMPLEX` suffix, mixed suffixes, logical arguments and
//! wrong arity are `#VALUE!`; division by `0+0i`, `IMLN` /
//! `IMLOG10` / `IMLOG2` of zero, `IMPOWER` of zero to a
//! non-positive power, poles (`IMCOT(0)`, `IMCSC(0)`, ...) and
//! any non-finite (overflowed) result are `#NUM!`;
//! `IMARGUMENT(0)` is `#DIV/0!`. Nothing silently returns a
//! wrong number: every result component is checked finite.
//!
//! Honest limits: suffixes are lowercase `i`/`j` only (Excel
//! also refuses `I`/`J`), interior spaces are refused, and
//! coefficients print with at most 15 significant digits like
//! Excel's General format, so a parse/format round trip can
//! lose the last `f64` bits. `IMABS` uses `hypot`, so a
//! magnitude Excel might overflow to `#NUM!` at the extreme
//! edge (components near `1e308`) can still return a finite
//! answer here. Excel/LibreOffice recalculation is unverified
//! (see `docs/TESTING_BACKLOG.md`).

use crate::sheet::CellValue;

/// Every function name this module evaluates.
pub const COMPLEX_FUNCTIONS: &[&str] = &[
    "COMPLEX",
    "IMABS",
    "IMAGINARY",
    "IMARGUMENT",
    "IMCONJUGATE",
    "IMCOS",
    "IMCOSH",
    "IMCOT",
    "IMCSC",
    "IMCSCH",
    "IMDIV",
    "IMEXP",
    "IMLN",
    "IMLOG10",
    "IMLOG2",
    "IMPOWER",
    "IMPRODUCT",
    "IMREAL",
    "IMSEC",
    "IMSECH",
    "IMSIN",
    "IMSINH",
    "IMSQRT",
    "IMSUB",
    "IMSUM",
    "IMTAN",
];

#[derive(Clone, Copy, Debug, PartialEq)]
struct Complex {
    re: f64,
    im: f64,
    /// `Some('i')` / `Some('j')` when the source text carried
    /// a suffix, `None` for a bare real.
    suffix: Option<char>,
}

impl Complex {
    fn new(re: f64, im: f64, suffix: Option<char>) -> Result<Self, String> {
        if re.is_finite() && im.is_finite() {
            // Normalise -0 so formatting never shows "-0".
            Ok(Self {
                re: if re == 0.0 { 0.0 } else { re },
                im: if im == 0.0 { 0.0 } else { im },
                suffix,
            })
        } else {
            Err("#NUM!".into())
        }
    }

    fn is_zero(self) -> bool {
        self.re == 0.0 && self.im == 0.0
    }

    fn mul(self, other: Self) -> Result<Self, String> {
        Self::new(
            self.re * other.re - self.im * other.im,
            self.re * other.im + self.im * other.re,
            self.suffix,
        )
    }

    fn div(self, other: Self) -> Result<Self, String> {
        if other.is_zero() {
            return Err("#NUM!".into());
        }
        // Smith's algorithm: scale by the larger denominator
        // component so squares do not overflow prematurely.
        let (re, im) = if other.re.abs() >= other.im.abs() {
            let r = other.im / other.re;
            let d = other.re + other.im * r;
            ((self.re + self.im * r) / d, (self.im - self.re * r) / d)
        } else {
            let r = other.re / other.im;
            let d = other.re * r + other.im;
            ((self.re * r + self.im) / d, (self.im * r - self.re) / d)
        };
        Self::new(re, im, self.suffix)
    }

    fn recip(self) -> Result<Self, String> {
        Self::new(1.0, 0.0, self.suffix)?.div(self)
    }
}

/// Parse one coefficient: decimal or scientific notation only.
/// Rejects `inf`/`NaN`/hex/underscores that `f64::from_str`
/// would otherwise accept, and non-finite magnitudes.
fn parse_coeff(text: &str) -> Result<f64, String> {
    if text.is_empty()
        || !text
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '.' | '+' | '-' | 'e' | 'E'))
    {
        return Err("#VALUE!".into());
    }
    match text.parse::<f64>() {
        Ok(n) if n.is_finite() => Ok(if n == 0.0 { 0.0 } else { n }),
        Ok(_) => Err("#NUM!".into()),
        Err(_) => Err("#VALUE!".into()),
    }
}

/// Parse Excel complex text: `a+bi`, `a-bi`, `bi`, `-i`, `a`.
fn parse_complex(text: &str) -> Result<Complex, String> {
    let text = text.trim();
    if text.is_empty() || text.chars().any(char::is_whitespace) {
        return Err("#VALUE!".into());
    }
    let Some(suffix) = text.chars().last().filter(|c| matches!(c, 'i' | 'j')) else {
        // Bare real. A trailing I/J or any other letter fails
        // the coefficient charset, as in Excel.
        return Complex::new(parse_coeff(text)?, 0.0, None);
    };
    let body = &text[..text.len() - 1];
    if body.is_empty() {
        return Complex::new(0.0, 1.0, Some(suffix));
    }
    // Split real/imaginary at a '+'/'-' that is not leading
    // and not part of an exponent (`1e-2+3e+4i`).
    let bytes = body.as_bytes();
    let mut split = None;
    for i in 1..bytes.len() {
        if matches!(bytes[i], b'+' | b'-') && !matches!(bytes[i - 1], b'e' | b'E') {
            if split.is_some() {
                return Err("#VALUE!".into());
            }
            split = Some(i);
        }
    }
    let imag_coeff = |part: &str| -> Result<f64, String> {
        match part {
            "" | "+" => Ok(1.0),
            "-" => Ok(-1.0),
            _ => parse_coeff(part),
        }
    };
    match split {
        None => Complex::new(0.0, imag_coeff(body)?, Some(suffix)),
        Some(i) => Complex::new(
            parse_coeff(&body[..i])?,
            imag_coeff(&body[i..])?,
            Some(suffix),
        ),
    }
}

/// One argument as a complex number. Numbers and empty cells
/// are bare reals; logicals are `#VALUE!` (Excel's engineering
/// functions refuse them); errors propagate.
fn complex_arg(value: &CellValue) -> Result<Complex, String> {
    match value {
        CellValue::Empty => Complex::new(0.0, 0.0, None),
        CellValue::Number(n) => Complex::new(*n, 0.0, None),
        CellValue::Text(s) => parse_complex(s),
        CellValue::Bool(_) => Err("#VALUE!".into()),
        CellValue::Error(e) => Err(e.clone()),
    }
}

/// One argument as a plain real (COMPLEX parts, IMPOWER
/// exponent): same coercion rules as `complex_arg`, but a
/// complex text is not a real.
fn real_arg(value: &CellValue) -> Result<f64, String> {
    match value {
        CellValue::Empty => Ok(0.0),
        CellValue::Number(n) if n.is_finite() => Ok(*n),
        CellValue::Number(_) => Err("#NUM!".into()),
        CellValue::Text(s) => parse_coeff(s.trim()),
        CellValue::Bool(_) => Err("#VALUE!".into()),
        CellValue::Error(e) => Err(e.clone()),
    }
}

/// The shared suffix for a multi-argument call: the first
/// suffixed argument wins, a different suffix anywhere is
/// `#VALUE!` (Excel refuses `IMSUM("1+i","1+j")`).
fn shared_suffix(values: &[Complex]) -> Result<Option<char>, String> {
    let mut suffix = None;
    for value in values {
        if let Some(s) = value.suffix {
            match suffix {
                None => suffix = Some(s),
                Some(prev) if prev != s => return Err("#VALUE!".into()),
                _ => {}
            }
        }
    }
    Ok(suffix)
}

/// Coefficient formatting: integers bare, otherwise at most
/// 15 significant digits (Excel General), scientific outside
/// `[1e-4, 1e15)` with Excel's `E+NN` spelling.
fn format_coeff(n: f64) -> String {
    if n == 0.0 {
        return "0".into();
    }
    if n == n.trunc() && n.abs() < 1e15 {
        return format!("{}", n as i64);
    }
    // Round to 15 significant digits, then print shortest.
    let rounded: f64 = format!("{n:.14e}").parse().unwrap_or(n);
    if !(1e-4..1e15).contains(&rounded.abs()) {
        let sci = format!("{rounded:.14e}");
        let (mantissa, exponent) = sci.split_once('e').unwrap_or((&sci, "0"));
        let mantissa = mantissa.trim_end_matches('0').trim_end_matches('.');
        let exponent: i32 = exponent.parse().unwrap_or(0);
        return format!("{mantissa}E{exponent:+03}");
    }
    let text = format!("{rounded}");
    if text.contains('.') {
        text.trim_end_matches('0').trim_end_matches('.').to_string()
    } else {
        text
    }
}

fn format_complex(z: Complex) -> String {
    let suffix = z.suffix.unwrap_or('i');
    let imag_part = |im: f64| -> String {
        if im == 1.0 {
            suffix.to_string()
        } else if im == -1.0 {
            format!("-{suffix}")
        } else {
            format!("{}{suffix}", format_coeff(im))
        }
    };
    if z.im == 0.0 {
        format_coeff(z.re)
    } else if z.re == 0.0 {
        imag_part(z.im)
    } else if z.im > 0.0 {
        format!("{}+{}", format_coeff(z.re), imag_part(z.im))
    } else {
        format!("{}{}", format_coeff(z.re), imag_part(z.im))
    }
}

fn text_result(z: Complex) -> CellValue {
    CellValue::Text(format_complex(z))
}

/// Evaluate one complex-family call over already-evaluated
/// scalar arguments. Array broadcast is the caller's job
/// (the sheet's elementwise path), exactly like `REGEXTEST`.
pub fn eval_complex(name: &str, args: &[CellValue]) -> Result<CellValue, String> {
    let arity = |min: usize, max: usize| -> Result<(), String> {
        if args.len() < min || args.len() > max {
            Err("#VALUE!".into())
        } else {
            Ok(())
        }
    };
    match name {
        "COMPLEX" => {
            arity(2, 3)?;
            let re = real_arg(&args[0])?;
            let im = real_arg(&args[1])?;
            let suffix = match args.get(2) {
                None => 'i',
                Some(CellValue::Text(s)) if s == "i" => 'i',
                Some(CellValue::Text(s)) if s == "j" => 'j',
                Some(CellValue::Error(e)) => return Err(e.clone()),
                Some(_) => return Err("#VALUE!".into()),
            };
            Ok(text_result(Complex::new(re, im, Some(suffix))?))
        }
        "IMSUM" | "IMPRODUCT" => {
            arity(1, 255)?;
            let values: Vec<Complex> = args.iter().map(complex_arg).collect::<Result<_, _>>()?;
            let suffix = shared_suffix(&values)?;
            let mut acc = if name == "IMSUM" {
                Complex::new(0.0, 0.0, suffix)?
            } else {
                Complex::new(1.0, 0.0, suffix)?
            };
            for value in values {
                acc = if name == "IMSUM" {
                    Complex::new(acc.re + value.re, acc.im + value.im, suffix)?
                } else {
                    acc.mul(Complex { suffix, ..value })?
                };
            }
            Ok(text_result(acc))
        }
        "IMSUB" | "IMDIV" => {
            arity(2, 2)?;
            let a = complex_arg(&args[0])?;
            let b = complex_arg(&args[1])?;
            let suffix = shared_suffix(&[a, b])?;
            let a = Complex { suffix, ..a };
            let b = Complex { suffix, ..b };
            Ok(text_result(if name == "IMSUB" {
                Complex::new(a.re - b.re, a.im - b.im, suffix)?
            } else {
                a.div(b)?
            }))
        }
        "IMPOWER" => {
            arity(2, 2)?;
            let z = complex_arg(&args[0])?;
            let n = real_arg(&args[1])?;
            if z.is_zero() {
                return if n > 0.0 {
                    Ok(text_result(Complex::new(0.0, 0.0, z.suffix)?))
                } else {
                    Err("#NUM!".into())
                };
            }
            let r = z.re.hypot(z.im).powf(n);
            let theta = z.im.atan2(z.re) * n;
            let (mut re, mut im) = (r * theta.cos(), r * theta.sin());
            if n == n.trunc() {
                // Exact integer powers should not carry trig
                // dust: IMPOWER("-2",3) is -8, not -8+1e-15i.
                let scale = re.abs().max(im.abs()).max(1.0);
                if re.abs() <= 4.0 * f64::EPSILON * scale {
                    re = 0.0;
                }
                if im.abs() <= 4.0 * f64::EPSILON * scale {
                    im = 0.0;
                }
            }
            Ok(text_result(Complex::new(re, im, z.suffix)?))
        }
        _ => {
            arity(1, 1)?;
            let z = complex_arg(&args[0])?;
            let (a, b) = (z.re, z.im);
            let out = match name {
                "IMABS" => return Ok(CellValue::Number(a.hypot(b))),
                "IMREAL" => return Ok(CellValue::Number(a)),
                "IMAGINARY" => return Ok(CellValue::Number(b)),
                "IMARGUMENT" => {
                    if z.is_zero() {
                        return Err("#DIV/0!".into());
                    }
                    return Ok(CellValue::Number(b.atan2(a)));
                }
                "IMCONJUGATE" => Complex::new(a, -b, z.suffix)?,
                "IMEXP" => {
                    let r = a.exp();
                    Complex::new(r * b.cos(), r * b.sin(), z.suffix)?
                }
                "IMLN" | "IMLOG10" | "IMLOG2" => {
                    if z.is_zero() {
                        return Err("#NUM!".into());
                    }
                    let divisor = match name {
                        "IMLOG10" => std::f64::consts::LN_10,
                        "IMLOG2" => std::f64::consts::LN_2,
                        _ => 1.0,
                    };
                    Complex::new(a.hypot(b).ln() / divisor, b.atan2(a) / divisor, z.suffix)?
                }
                "IMSQRT" => {
                    let r = a.hypot(b);
                    let re = ((r + a) / 2.0).sqrt();
                    let mut im = ((r - a) / 2.0).sqrt();
                    if b < 0.0 {
                        im = -im;
                    }
                    Complex::new(re, im, z.suffix)?
                }
                "IMSIN" => Complex::new(a.sin() * b.cosh(), a.cos() * b.sinh(), z.suffix)?,
                "IMCOS" => Complex::new(a.cos() * b.cosh(), -a.sin() * b.sinh(), z.suffix)?,
                "IMTAN" => {
                    let d = (2.0 * a).cos() + (2.0 * b).cosh();
                    Complex::new((2.0 * a).sin() / d, (2.0 * b).sinh() / d, z.suffix)?
                }
                "IMCOT" => {
                    let d = (2.0 * b).cosh() - (2.0 * a).cos();
                    Complex::new((2.0 * a).sin() / d, -(2.0 * b).sinh() / d, z.suffix)?
                }
                "IMSINH" => Complex::new(a.sinh() * b.cos(), a.cosh() * b.sin(), z.suffix)?,
                "IMCOSH" => Complex::new(a.cosh() * b.cos(), a.sinh() * b.sin(), z.suffix)?,
                "IMSEC" => {
                    Complex::new(a.cos() * b.cosh(), -a.sin() * b.sinh(), z.suffix)?.recip()?
                }
                "IMCSC" => {
                    Complex::new(a.sin() * b.cosh(), a.cos() * b.sinh(), z.suffix)?.recip()?
                }
                "IMSECH" => {
                    Complex::new(a.cosh() * b.cos(), a.sinh() * b.sin(), z.suffix)?.recip()?
                }
                "IMCSCH" => {
                    Complex::new(a.sinh() * b.cos(), a.cosh() * b.sin(), z.suffix)?.recip()?
                }
                _ => return Err("#VALUE!".into()),
            };
            Ok(text_result(out))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str) -> CellValue {
        CellValue::Text(s.into())
    }

    fn eval(name: &str, args: &[CellValue]) -> String {
        match eval_complex(name, args) {
            Ok(v) => v.display(),
            Err(e) => e,
        }
    }

    fn one(name: &str, arg: &str) -> String {
        eval(name, &[text(arg)])
    }

    #[test]
    fn complex_constructor_and_suffix() {
        let n = |x: f64| CellValue::Number(x);
        assert_eq!(eval("COMPLEX", &[n(3.0), n(4.0)]), "3+4i");
        assert_eq!(eval("COMPLEX", &[n(3.0), n(-4.0)]), "3-4i");
        assert_eq!(eval("COMPLEX", &[n(0.0), n(1.0)]), "i");
        assert_eq!(eval("COMPLEX", &[n(0.0), n(-1.0)]), "-i");
        assert_eq!(eval("COMPLEX", &[n(0.0), n(0.0)]), "0");
        assert_eq!(eval("COMPLEX", &[n(5.0), n(0.0)]), "5");
        assert_eq!(eval("COMPLEX", &[n(1.0), n(1.0)]), "1+i");
        assert_eq!(eval("COMPLEX", &[n(1.0), n(-1.0)]), "1-i");
        assert_eq!(eval("COMPLEX", &[n(3.0), n(4.0), text("j")]), "3+4j");
        assert_eq!(eval("COMPLEX", &[n(3.0), n(4.0), text("k")]), "#VALUE!");
        assert_eq!(eval("COMPLEX", &[n(3.0), n(4.0), text("I")]), "#VALUE!");
        assert_eq!(eval("COMPLEX", &[n(3.0)]), "#VALUE!");
        assert_eq!(eval("COMPLEX", &[CellValue::Bool(true), n(1.0)]), "#VALUE!");
        assert_eq!(eval("COMPLEX", &[text("2.5"), text("-0.5")]), "2.5-0.5i");
    }

    #[test]
    fn parsing_shapes_and_refusals() {
        assert_eq!(one("IMREAL", "3+4i"), "3");
        assert_eq!(one("IMAGINARY", "3-4i"), "-4");
        assert_eq!(one("IMAGINARY", "i"), "1");
        assert_eq!(one("IMAGINARY", "-i"), "-1");
        assert_eq!(one("IMREAL", "-2.5e2+3e-1i"), "-250");
        assert_eq!(one("IMAGINARY", "-2.5e2+3e-1i"), "0.3");
        assert_eq!(one("IMREAL", " 3+4j "), "3");
        assert_eq!(one("IMCONJUGATE", "3+4j"), "3-4j");
        for bad in [
            "", "3+4", "3 + 4i", "i3", "3i+2", "3+4I", "abc", "3++4i", "1e999i", "TRUE", "3+4i+5i",
            "--3i",
        ] {
            let got = one("IMABS", bad);
            assert!(got == "#VALUE!" || got == "#NUM!", "IMABS({bad:?}) = {got}");
        }
        assert_eq!(one("IMABS", "1e999i"), "#NUM!");
        assert_eq!(eval("IMABS", &[CellValue::Number(-5.0)]), "5");
        assert_eq!(eval("IMABS", &[CellValue::Empty]), "0");
        assert_eq!(eval("IMABS", &[CellValue::Bool(true)]), "#VALUE!");
        assert_eq!(eval("IMABS", &[CellValue::Error("#N/A".into())]), "#N/A");
    }

    #[test]
    fn arithmetic_family() {
        assert_eq!(one("IMABS", "3+4i"), "5");
        assert_eq!(one("IMARGUMENT", "1+i"), "0.7853981634");
        assert_eq!(one("IMARGUMENT", "0"), "#DIV/0!");
        assert_eq!(one("IMCONJUGATE", "3-4i"), "3+4i");
        assert_eq!(eval("IMSUM", &[text("1+i"), text("2-i"), text("3")]), "6");
        assert_eq!(eval("IMSUM", &[text("1+j"), text("2+2j")]), "3+3j");
        assert_eq!(eval("IMSUM", &[text("1+i"), text("1+j")]), "#VALUE!");
        assert_eq!(eval("IMSUM", &[]), "#VALUE!");
        assert_eq!(eval("IMPRODUCT", &[text("1+i"), text("1-i")]), "2");
        assert_eq!(eval("IMPRODUCT", &[text("2+3i"), text("1-i")]), "5+i");
        assert_eq!(eval("IMSUB", &[text("5+3i"), text("2+4i")]), "3-i");
        assert_eq!(eval("IMDIV", &[text("1+i"), text("1-i")]), "i");
        assert_eq!(eval("IMDIV", &[text("3+4i"), text("0")]), "#NUM!");
        assert_eq!(eval("IMDIV", &[text("3+4i")]), "#VALUE!");
        // Overflow is #NUM!, never an infinite coefficient.
        assert_eq!(
            eval("IMPRODUCT", &[text("1e308+1e308i"), text("1e308")]),
            "#NUM!"
        );
        assert_eq!(eval("IMSUM", &[text("1e308"), text("1e308")]), "#NUM!");
    }

    #[test]
    fn power_roots_and_logs() {
        let n = |x: f64| CellValue::Number(x);
        assert_eq!(eval("IMPOWER", &[text("1+i"), n(2.0)]), "2i");
        assert_eq!(eval("IMPOWER", &[text("-2"), n(3.0)]), "-8");
        assert_eq!(eval("IMPOWER", &[text("i"), n(2.0)]), "-1");
        assert_eq!(eval("IMPOWER", &[text("0"), n(2.0)]), "0");
        assert_eq!(eval("IMPOWER", &[text("0"), n(0.0)]), "#NUM!");
        assert_eq!(eval("IMPOWER", &[text("0"), n(-1.0)]), "#NUM!");
        assert_eq!(one("IMSQRT", "-1"), "i");
        assert_eq!(one("IMSQRT", "3+4i"), "2+i");
        assert_eq!(one("IMSQRT", "3-4i"), "2-i");
        assert_eq!(one("IMLN", "1"), "0");
        assert_eq!(one("IMLN", "0"), "#NUM!");
        assert_eq!(one("IMLOG10", "100"), "2");
        assert_eq!(one("IMLOG2", "8"), "3");
        assert_eq!(one("IMLOG10", "0"), "#NUM!");
        // IMEXP(i*pi) = -1 within display precision.
        let got = eval("IMEXP", &[text("3.141592653589793i")]);
        assert!(got.starts_with("-1"), "IMEXP(i*pi) = {got}");
        assert_eq!(one("IMEXP", "0"), "1");
        assert_eq!(one("IMEXP", "1000"), "#NUM!");
    }

    #[test]
    fn trig_and_hyperbolic_family() {
        assert_eq!(one("IMSIN", "0"), "0");
        assert_eq!(one("IMCOS", "0"), "1");
        assert_eq!(one("IMTAN", "0"), "0");
        assert_eq!(one("IMCOT", "0"), "#NUM!");
        assert_eq!(one("IMCSC", "0"), "#NUM!");
        assert_eq!(one("IMCSCH", "0"), "#NUM!");
        assert_eq!(one("IMSEC", "0"), "1");
        assert_eq!(one("IMSECH", "0"), "1");
        assert_eq!(one("IMSINH", "0"), "0");
        assert_eq!(one("IMCOSH", "0"), "1");
        // sin(i) = i*sinh(1); cos(i) = cosh(1).
        let sin_i = one("IMSIN", "i");
        assert!(sin_i.ends_with('i'), "IMSIN(i) = {sin_i}");
        let coeff: f64 = sin_i.trim_end_matches('i').parse().unwrap();
        assert!((coeff - 1.0f64.sinh()).abs() < 1e-12, "{coeff}");
        let cos_i: f64 = one("IMCOS", "i").parse().unwrap();
        assert!((cos_i - 1.0f64.cosh()).abs() < 1e-12, "{cos_i}");
        // Identity: sin^2 + cos^2 = 1 for a mixed argument,
        // checked through the public evaluator.
        let s = eval("IMSIN", &[text("0.7-1.2i")]);
        let c = eval("IMCOS", &[text("0.7-1.2i")]);
        let total = eval(
            "IMSUM",
            &[
                text(&eval("IMPRODUCT", &[text(&s), text(&s)])),
                text(&eval("IMPRODUCT", &[text(&c), text(&c)])),
            ],
        );
        let re: f64 = one("IMREAL", &total).parse().unwrap();
        let im: f64 = one("IMAGINARY", &total).parse().unwrap();
        assert!((re - 1.0).abs() < 1e-12 && im.abs() < 1e-12, "{total}");
        // Overflow in cosh direction is #NUM!.
        assert_eq!(one("IMCOS", "1000i"), "#NUM!");
    }

    #[test]
    fn formatting_round_trips() {
        for s in ["3+4i", "3-4i", "-2.5+0.25j", "i", "-i", "5", "0", "1E+20+i"] {
            assert_eq!(one("IMCONJUGATE", &one("IMCONJUGATE", s)), s);
        }
        assert_eq!(
            eval(
                "COMPLEX",
                &[CellValue::Number(1e20), CellValue::Number(1.0)]
            ),
            "1E+20+i"
        );
        assert_eq!(
            eval(
                "COMPLEX",
                &[CellValue::Number(0.00001), CellValue::Number(0.0)]
            ),
            "1E-05"
        );
    }
}
