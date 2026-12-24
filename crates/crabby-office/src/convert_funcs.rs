//! Sheets engineering base-conversion and `CONVERT` family
//! (chief lane 4 NEXT, 2026-12-22; AI-assisted,
//! Roshan-directed).
//!
//! Previously entirely absent: `BIN2DEC`/`BIN2HEX`/`BIN2OCT`,
//! `DEC2BIN`/`DEC2HEX`/`DEC2OCT`, `HEX2BIN`/`HEX2DEC`/
//! `HEX2OCT`, `OCT2BIN`/`OCT2HEX`/`OCT2DEC` and `CONVERT`
//! imported as dead names.
//!
//! Base conversions follow Excel's fixed-width model: the
//! input spelling is at most 10 characters and its most
//! significant bit is the sign bit (10-bit binary, 30-bit
//! octal, 40-bit hex), negative values are two's complement,
//! and the *result* must fit the destination width's signed
//! range (so `HEX2BIN` accepts only -512..=511 even though
//! `HEX2DEC` spans the full 40-bit range). `places` pads a
//! non-negative result with leading zeros (1..=10, truncated
//! toward zero, too small or negative is `#NUM!`, nonnumeric
//! is `#VALUE!`) and is ignored for negative results, which
//! always print the full 10-character two's-complement
//! spelling. Invalid digits / over-long spellings are
//! `#NUM!`, never a silent wrong value.
//!
//! `CONVERT(number, from_unit, to_unit)` covers the Excel
//! unit table (weight/mass, distance, time, pressure, force,
//! energy, power, magnetism, temperature, volume, area,
//! information, speed) with case-sensitive codes, SI
//! prefixes on metric units (squared/cubed for `m2`/`m3`),
//! and binary prefixes on `bit`/`byte`. Unknown or
//! cross-category units are `#N/A`; a temperature below
//! absolute zero is `#NUM!`.

use crate::sheet::CellValue;

fn err(code: &str) -> Result<CellValue, String> {
    Err(code.to_string())
}

/// Signed range of a destination width: binary is 10 bits,
/// octal 30 bits (10 digits), hex 40 bits (10 digits).
fn range_for(base: u32) -> (i64, i64) {
    let bits = match base {
        2 => 10,
        8 => 30,
        _ => 40,
    };
    (-(1i64 << (bits - 1)), (1i64 << (bits - 1)) - 1)
}

/// Parse a base-`base` spelling (text, or a number whose
/// decimal digits are the spelling, as in `BIN2DEC(1110)`)
/// into its signed fixed-width value.
fn parse_based(value: &CellValue, base: u32) -> Result<i64, String> {
    let text = match value {
        CellValue::Empty => "0".to_string(),
        CellValue::Text(s) => s.clone(),
        CellValue::Number(n) => {
            // Excel reads the number's digits as the spelling;
            // a fractional or exponential rendering is not a
            // valid spelling in any base.
            if !n.is_finite() || *n != n.trunc() || n.abs() >= 1e15 {
                return Err("#NUM!".into());
            }
            format!("{}", *n as i64)
        }
        CellValue::Bool(_) => return Err("#VALUE!".into()),
        CellValue::Error(e) => return Err(e.clone()),
    };
    if text.is_empty() || text.len() > 10 {
        return Err("#NUM!".into());
    }
    let mut unsigned: u64 = 0;
    for ch in text.chars() {
        let digit = ch.to_digit(base).ok_or_else(|| "#NUM!".to_string())? as u64;
        unsigned = unsigned * base as u64 + digit;
    }
    // Sign bit is the top bit of the full width, reached
    // only by a 10-character spelling whose leading digit
    // sets it (shorter spellings are always non-negative).
    let bits = match base {
        2 => 10,
        8 => 30,
        _ => 40,
    };
    if text.len() == 10 && unsigned >= (1u64 << (bits - 1)) {
        Ok(unsigned as i64 - (1i64 << bits))
    } else {
        Ok(unsigned as i64)
    }
}

/// Format `value` in `base`, honouring the destination
/// signed range and Excel `places` padding.
fn format_based(value: i64, base: u32, places: Option<i64>) -> Result<CellValue, String> {
    let (lo, hi) = range_for(base);
    if value < lo || value > hi {
        return err("#NUM!");
    }
    if let Some(p) = places {
        if p < 0 {
            return err("#NUM!");
        }
    }
    if value < 0 {
        // Negative: places ignored, full 10-character
        // two's-complement spelling in the destination base.
        let bits = match base {
            2 => 10,
            8 => 30,
            _ => 40,
        };
        let unsigned = (value + (1i64 << bits)) as u64;
        let digits = to_digits(unsigned, base);
        return Ok(CellValue::Text(format!("{digits:0>10}")));
    }
    let digits = to_digits(value as u64, base);
    match places {
        None => Ok(CellValue::Text(digits)),
        Some(p) => {
            if p > 10 || (p as usize) < digits.len() {
                return err("#NUM!");
            }
            Ok(CellValue::Text(format!(
                "{digits:0>width$}",
                width = p as usize
            )))
        }
    }
}

fn to_digits(mut n: u64, base: u32) -> String {
    if n == 0 {
        return "0".into();
    }
    let mut out = Vec::new();
    while n > 0 {
        let d = (n % base as u64) as u32;
        out.push(char::from_digit(d, base).unwrap().to_ascii_uppercase());
        n /= base as u64;
    }
    out.iter().rev().collect()
}

fn places_arg(value: Option<&CellValue>) -> Result<Option<i64>, String> {
    match value {
        None => Ok(None),
        Some(v) => {
            let n = v.as_number()?;
            if !n.is_finite() {
                return Err("#NUM!".into());
            }
            Ok(Some(n.trunc() as i64))
        }
    }
}

/// One unit-table row: (code, category, factor to the
/// category base unit, metric-prefixable, prefix power).
/// Temperature rows carry factor 0 and are handled affinely.
struct Unit {
    code: &'static str,
    category: &'static str,
    factor: f64,
    prefixable: bool,
    power: u32,
}

const fn u(code: &'static str, category: &'static str, factor: f64) -> Unit {
    Unit {
        code,
        category,
        factor,
        prefixable: false,
        power: 1,
    }
}
const fn p(code: &'static str, category: &'static str, factor: f64) -> Unit {
    Unit {
        code,
        category,
        factor,
        prefixable: true,
        power: 1,
    }
}
const fn pp(code: &'static str, category: &'static str, factor: f64, power: u32) -> Unit {
    Unit {
        code,
        category,
        factor,
        prefixable: true,
        power,
    }
}

const LB: f64 = 453.59237; // gram
const IN: f64 = 0.0254; // meter
const FT: f64 = 0.3048;
const LY: f64 = 9.460_730_472_580_8e15; // meter (c * 365.25 d)
const GAL: f64 = 3.785_411_784; // liter
const HP: f64 = 745.699_871_582_270_2; // watt

#[rustfmt::skip]
const UNITS: &[Unit] = &[
    // Weight and mass (base: gram)
    p("g", "mass", 1.0), u("sg", "mass", 14_593.902_937_206_4),
    u("lbm", "mass", LB), u("u", "mass", 1.660_539_066_60e-24),
    u("ozm", "mass", LB / 16.0), u("grain", "mass", 0.064_798_91),
    u("cwt", "mass", 100.0 * LB), u("shweight", "mass", 100.0 * LB),
    u("uk_cwt", "mass", 112.0 * LB), u("lcwt", "mass", 112.0 * LB),
    u("hweight", "mass", 112.0 * LB), u("stone", "mass", 14.0 * LB),
    u("ton", "mass", 2000.0 * LB), u("uk_ton", "mass", 2240.0 * LB),
    u("LTON", "mass", 2240.0 * LB), u("brton", "mass", 2240.0 * LB),
    // Distance (base: meter)
    p("m", "distance", 1.0), u("mi", "distance", 1609.344),
    u("Nmi", "distance", 1852.0), u("in", "distance", IN),
    u("ft", "distance", FT), u("yd", "distance", 0.9144),
    u("ang", "distance", 1e-10), u("ell", "distance", 45.0 * IN),
    u("ly", "distance", LY),
    u("parsec", "distance", 3.085_677_581_491_37e16),
    u("pc", "distance", 3.085_677_581_491_37e16),
    u("Picapt", "distance", IN / 72.0), u("Pica", "distance", IN / 72.0),
    u("pica", "distance", IN / 6.0),
    u("survey_mi", "distance", 5280.0 * 1200.0 / 3937.0),
    // Time (base: second; a year is 365.25 days)
    u("yr", "time", 365.25 * 86_400.0), u("day", "time", 86_400.0),
    u("d", "time", 86_400.0), u("hr", "time", 3600.0),
    u("mn", "time", 60.0), u("min", "time", 60.0),
    p("sec", "time", 1.0), p("s", "time", 1.0),
    // Pressure (base: pascal)
    p("Pa", "pressure", 1.0), p("p", "pressure", 1.0),
    u("atm", "pressure", 101_325.0), u("at", "pressure", 101_325.0),
    u("mmHg", "pressure", 133.322_387_415),
    u("psi", "pressure", 6894.757_293_168_361),
    u("Torr", "pressure", 101_325.0 / 760.0),
    // Force (base: newton)
    p("N", "force", 1.0), u("dyn", "force", 1e-5),
    u("dy", "force", 1e-5), u("lbf", "force", 4.448_221_615_260_5),
    u("pond", "force", 0.009_806_65),
    // Energy (base: joule)
    p("J", "energy", 1.0), u("e", "energy", 1e-7),
    u("c", "energy", 4.184), u("cal", "energy", 4.1868),
    u("eV", "energy", 1.602_176_634e-19),
    u("ev", "energy", 1.602_176_634e-19),
    u("HPh", "energy", HP * 3600.0), u("hh", "energy", HP * 3600.0),
    p("Wh", "energy", 3600.0), p("wh", "energy", 3600.0),
    u("flb", "energy", 1.355_817_948_331_400_4),
    u("BTU", "energy", 1055.055_852_62), u("btu", "energy", 1055.055_852_62),
    // Power (base: watt)
    u("HP", "power", HP), u("h", "power", HP),
    u("PS", "power", 735.498_75), p("W", "power", 1.0),
    p("w", "power", 1.0),
    // Magnetism (base: tesla)
    p("T", "magnetism", 1.0), u("ga", "magnetism", 1e-4),
    // Temperature (affine, factor unused)
    u("C", "temperature", 0.0), u("cel", "temperature", 0.0),
    u("F", "temperature", 0.0), u("fah", "temperature", 0.0),
    u("K", "temperature", 0.0), u("kel", "temperature", 0.0),
    u("Rank", "temperature", 0.0), u("Reau", "temperature", 0.0),
    // Volume (base: liter)
    u("tsp", "volume", GAL / 768.0), u("tspm", "volume", 0.005),
    u("tbs", "volume", GAL / 256.0), u("oz", "volume", GAL / 128.0),
    u("cup", "volume", GAL / 16.0), u("pt", "volume", GAL / 8.0),
    u("us_pt", "volume", GAL / 8.0), u("uk_pt", "volume", 0.568_261_25),
    u("qt", "volume", GAL / 4.0), u("uk_qt", "volume", 1.136_522_5),
    u("gal", "volume", GAL), u("uk_gal", "volume", 4.546_09),
    p("l", "volume", 1.0), p("L", "volume", 1.0), p("lt", "volume", 1.0),
    u("ang3", "volume", 1e-27), u("ang^3", "volume", 1e-27),
    u("barrel", "volume", 42.0 * GAL),
    u("bushel", "volume", 2150.42 * IN * IN * IN * 1000.0),
    u("ft3", "volume", FT * FT * FT * 1000.0),
    u("ft^3", "volume", FT * FT * FT * 1000.0),
    u("in3", "volume", IN * IN * IN * 1000.0),
    u("in^3", "volume", IN * IN * IN * 1000.0),
    u("ly3", "volume", LY * LY * LY * 1000.0),
    u("ly^3", "volume", LY * LY * LY * 1000.0),
    pp("m3", "volume", 1000.0, 3), pp("m^3", "volume", 1000.0, 3),
    u("mi3", "volume", 1609.344 * 1609.344 * 1609.344 * 1000.0),
    u("mi^3", "volume", 1609.344 * 1609.344 * 1609.344 * 1000.0),
    u("yd3", "volume", 0.9144 * 0.9144 * 0.9144 * 1000.0),
    u("yd^3", "volume", 0.9144 * 0.9144 * 0.9144 * 1000.0),
    u("Nmi3", "volume", 1852.0 * 1852.0 * 1852.0 * 1000.0),
    u("Nmi^3", "volume", 1852.0 * 1852.0 * 1852.0 * 1000.0),
    u("Picapt3", "volume", (IN / 72.0) * (IN / 72.0) * (IN / 72.0) * 1000.0),
    u("Picapt^3", "volume", (IN / 72.0) * (IN / 72.0) * (IN / 72.0) * 1000.0),
    u("Pica3", "volume", (IN / 72.0) * (IN / 72.0) * (IN / 72.0) * 1000.0),
    u("Pica^3", "volume", (IN / 72.0) * (IN / 72.0) * (IN / 72.0) * 1000.0),
    u("GRT", "volume", 100.0 * FT * FT * FT * 1000.0),
    u("regton", "volume", 100.0 * FT * FT * FT * 1000.0),
    u("MTON", "volume", 40.0 * FT * FT * FT * 1000.0),
    // Area (base: square meter)
    u("uk_acre", "area", 4046.856_422_4),
    u("us_acre", "area", 4046.872_609_874_252),
    u("ang2", "area", 1e-20), u("ang^2", "area", 1e-20),
    u("ar", "area", 100.0), u("ft2", "area", FT * FT),
    u("ft^2", "area", FT * FT), u("ha", "area", 10_000.0),
    u("in2", "area", IN * IN), u("in^2", "area", IN * IN),
    u("ly2", "area", LY * LY), u("ly^2", "area", LY * LY),
    pp("m2", "area", 1.0, 2), pp("m^2", "area", 1.0, 2),
    u("Morgen", "area", 2500.0),
    u("mi2", "area", 1609.344 * 1609.344),
    u("mi^2", "area", 1609.344 * 1609.344),
    u("Nmi2", "area", 1852.0 * 1852.0),
    u("Nmi^2", "area", 1852.0 * 1852.0),
    u("Picapt2", "area", (IN / 72.0) * (IN / 72.0)),
    u("Pica2", "area", (IN / 72.0) * (IN / 72.0)),
    u("Pica^2", "area", (IN / 72.0) * (IN / 72.0)),
    u("Picapt^2", "area", (IN / 72.0) * (IN / 72.0)),
    u("yd2", "area", 0.9144 * 0.9144), u("yd^2", "area", 0.9144 * 0.9144),
    // Information (base: bit)
    p("bit", "information", 1.0), p("byte", "information", 8.0),
    // Speed (base: meter per second)
    u("admkn", "speed", 1853.184 / 3600.0),
    u("kn", "speed", 1852.0 / 3600.0),
    u("m/h", "speed", 1.0 / 3600.0), u("m/hr", "speed", 1.0 / 3600.0),
    u("m/s", "speed", 1.0), u("m/sec", "speed", 1.0),
    u("mph", "speed", 0.447_04),
];

const SI_PREFIXES: &[(&str, f64)] = &[
    ("Y", 1e24),
    ("Z", 1e21),
    ("E", 1e18),
    ("P", 1e15),
    ("T", 1e12),
    ("G", 1e9),
    ("M", 1e6),
    ("k", 1e3),
    ("h", 1e2),
    ("da", 1e1),
    ("e", 1e1),
    ("d", 1e-1),
    ("c", 1e-2),
    ("m", 1e-3),
    ("u", 1e-6),
    ("n", 1e-9),
    ("p", 1e-12),
    ("f", 1e-15),
    ("a", 1e-18),
    ("z", 1e-21),
    ("y", 1e-24),
];

const BINARY_PREFIXES: &[(&str, f64)] = &[
    ("Yi", 1_208_925_819_614_629_174_706_176.0),
    ("Zi", 1_180_591_620_717_411_303_424.0),
    ("Ei", 1_152_921_504_606_846_976.0),
    ("Pi", 1_125_899_906_842_624.0),
    ("Ti", 1_099_511_627_776.0),
    ("Gi", 1_073_741_824.0),
    ("Mi", 1_048_576.0),
    ("ki", 1024.0),
];

struct Resolved {
    category: &'static str,
    factor: f64,
    code: &'static str,
}

/// Resolve a case-sensitive unit code, exact match first
/// (so `min` is a minute, `e` an erg, `T` a tesla), then a
/// binary prefix on `bit`/`byte`, then an SI prefix on a
/// metric unit. Unknown codes are `#N/A`.
fn resolve(code: &str) -> Result<Resolved, String> {
    if let Some(unit) = UNITS.iter().find(|unit| unit.code == code) {
        return Ok(Resolved {
            category: unit.category,
            factor: unit.factor,
            code: unit.code,
        });
    }
    for (prefix, multiplier) in BINARY_PREFIXES {
        if let Some(rest) = code.strip_prefix(prefix) {
            if let Some(unit) = UNITS
                .iter()
                .find(|unit| unit.code == rest && unit.category == "information")
            {
                return Ok(Resolved {
                    category: unit.category,
                    factor: unit.factor * multiplier,
                    code: unit.code,
                });
            }
        }
    }
    // Longest SI prefix first so `da` wins over `d`.
    let mut prefixes: Vec<_> = SI_PREFIXES.iter().collect();
    prefixes.sort_by_key(|(prefix, _)| std::cmp::Reverse(prefix.len()));
    for (prefix, multiplier) in prefixes {
        if let Some(rest) = code.strip_prefix(prefix) {
            if let Some(unit) = UNITS
                .iter()
                .find(|unit| unit.code == rest && unit.prefixable)
            {
                return Ok(Resolved {
                    category: unit.category,
                    factor: unit.factor * multiplier.powi(unit.power as i32),
                    code: unit.code,
                });
            }
        }
    }
    Err("#N/A".into())
}

fn to_celsius(value: f64, code: &str) -> f64 {
    match code {
        "C" | "cel" => value,
        "F" | "fah" => (value - 32.0) * 5.0 / 9.0,
        "K" | "kel" => value - 273.15,
        "Rank" => (value - 491.67) * 5.0 / 9.0,
        _ => value * 1.25, // Reau
    }
}

fn from_celsius(value: f64, code: &str) -> f64 {
    match code {
        "C" | "cel" => value,
        "F" | "fah" => value * 9.0 / 5.0 + 32.0,
        "K" | "kel" => value + 273.15,
        "Rank" => value * 9.0 / 5.0 + 491.67,
        _ => value * 0.8, // Reau
    }
}

fn unit_arg(value: &CellValue) -> Result<String, String> {
    match value {
        CellValue::Text(s) => Ok(s.clone()),
        CellValue::Empty => Err("#N/A".into()),
        CellValue::Error(e) => Err(e.clone()),
        CellValue::Number(_) | CellValue::Bool(_) => Err("#VALUE!".into()),
    }
}

fn convert(args: &[CellValue]) -> Result<CellValue, String> {
    if args.len() != 3 {
        return err("#VALUE!");
    }
    let number = args[0].as_number()?;
    let from = resolve(&unit_arg(&args[1])?)?;
    let to = resolve(&unit_arg(&args[2])?)?;
    if from.category != to.category {
        return err("#N/A");
    }
    let result = if from.category == "temperature" {
        let celsius = to_celsius(number, from.code);
        if celsius < -273.15 - 1e-9 {
            return err("#NUM!");
        }
        from_celsius(celsius.max(-273.15), to.code)
    } else {
        number * from.factor / to.factor
    };
    if !result.is_finite() {
        return err("#NUM!");
    }
    Ok(CellValue::Number(result))
}

/// Evaluate one family member. `args` are already evaluated;
/// missing `(,,)` arguments are refused by the caller.
pub fn eval_convert_family(name: &str, args: &[CellValue]) -> Result<CellValue, String> {
    if name == "CONVERT" {
        return convert(args);
    }
    let (from_base, to_base): (Option<u32>, Option<u32>) = match name {
        "BIN2DEC" => (Some(2), None),
        "BIN2HEX" => (Some(2), Some(16)),
        "BIN2OCT" => (Some(2), Some(8)),
        "DEC2BIN" => (None, Some(2)),
        "DEC2HEX" => (None, Some(16)),
        "DEC2OCT" => (None, Some(8)),
        "HEX2BIN" => (Some(16), Some(2)),
        "HEX2DEC" => (Some(16), None),
        "HEX2OCT" => (Some(16), Some(8)),
        "OCT2BIN" => (Some(8), Some(2)),
        "OCT2DEC" => (Some(8), None),
        "OCT2HEX" => (Some(8), Some(16)),
        _ => return err("#NAME?"),
    };
    let max_args = if to_base.is_some() { 2 } else { 1 };
    if args.is_empty() || args.len() > max_args {
        return err("#VALUE!");
    }
    let value = match from_base {
        Some(base) => parse_based(&args[0], base)?,
        None => {
            let n = args[0].as_number()?;
            if !n.is_finite() {
                return err("#NUM!");
            }
            // Excel truncates the decimal input toward zero.
            let truncated = n.trunc();
            if truncated < i64::MIN as f64 || truncated > i64::MAX as f64 {
                return err("#NUM!");
            }
            truncated as i64
        }
    };
    match to_base {
        None => Ok(CellValue::Number(value as f64)),
        Some(base) => format_based(value, base, places_arg(args.get(1))?),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str) -> CellValue {
        CellValue::Text(s.into())
    }
    fn num(n: f64) -> CellValue {
        CellValue::Number(n)
    }
    fn run(name: &str, args: &[CellValue]) -> Result<CellValue, String> {
        eval_convert_family(name, args)
    }
    fn shown(name: &str, args: &[CellValue]) -> String {
        match run(name, args) {
            Ok(v) => v.display(),
            Err(e) => e,
        }
    }

    #[test]
    fn binary_conversions_and_sign_bit() {
        assert_eq!(shown("BIN2DEC", &[num(1110.0)]), "14");
        assert_eq!(shown("BIN2DEC", &[text("1111111111")]), "-1");
        assert_eq!(shown("BIN2DEC", &[text("1000000000")]), "-512");
        assert_eq!(shown("BIN2DEC", &[text("0111111111")]), "511");
        assert_eq!(shown("BIN2DEC", &[text("111111111")]), "511");
        assert_eq!(shown("BIN2HEX", &[text("11111011"), num(4.0)]), "00FB");
        assert_eq!(shown("BIN2HEX", &[text("1111111111")]), "FFFFFFFFFF");
        assert_eq!(shown("BIN2HEX", &[text("1000000000")]), "FFFFFFFE00");
        assert_eq!(shown("BIN2OCT", &[text("1001"), num(3.0)]), "011");
        assert_eq!(shown("BIN2OCT", &[text("1111111111")]), "7777777777");
        // Invalid digits / over-long spellings refuse.
        assert_eq!(shown("BIN2DEC", &[text("102")]), "#NUM!");
        assert_eq!(shown("BIN2DEC", &[text("11111111111")]), "#NUM!");
        assert_eq!(shown("BIN2DEC", &[text("")]), "#NUM!");
        assert_eq!(shown("BIN2DEC", &[text("-101")]), "#NUM!");
        assert_eq!(shown("BIN2DEC", &[CellValue::Bool(true)]), "#VALUE!");
    }

    #[test]
    fn decimal_conversions_places_and_ranges() {
        assert_eq!(shown("DEC2BIN", &[num(9.0), num(4.0)]), "1001");
        assert_eq!(shown("DEC2BIN", &[num(-100.0)]), "1110011100");
        assert_eq!(shown("DEC2BIN", &[num(511.0)]), "111111111");
        assert_eq!(shown("DEC2BIN", &[num(512.0)]), "#NUM!");
        assert_eq!(shown("DEC2BIN", &[num(-513.0)]), "#NUM!");
        // Decimal input truncates toward zero.
        assert_eq!(shown("DEC2BIN", &[num(9.9)]), "1001");
        assert_eq!(shown("DEC2BIN", &[num(-9.9)]), "1111110111");
        // Places: too small / negative / over 10 refuse,
        // nonnumeric is #VALUE!, fractional truncates.
        assert_eq!(shown("DEC2BIN", &[num(9.0), num(3.0)]), "#NUM!");
        assert_eq!(shown("DEC2BIN", &[num(9.0), num(-1.0)]), "#NUM!");
        assert_eq!(shown("DEC2BIN", &[num(9.0), num(11.0)]), "#NUM!");
        assert_eq!(shown("DEC2BIN", &[num(9.0), text("x")]), "#VALUE!");
        assert_eq!(shown("DEC2BIN", &[num(9.0), num(8.9)]), "00001001");
        // Places ignored for negatives.
        assert_eq!(shown("DEC2BIN", &[num(-100.0), num(4.0)]), "1110011100");
        assert_eq!(shown("DEC2HEX", &[num(64.0), num(1.0)]), "#NUM!");
        assert_eq!(shown("DEC2HEX", &[num(-1.0)]), "FFFFFFFFFF");
        assert_eq!(shown("DEC2HEX", &[num(549_755_813_887.0)]), "7FFFFFFFFF");
        assert_eq!(shown("DEC2HEX", &[num(549_755_813_888.0)]), "#NUM!");
        assert_eq!(shown("DEC2OCT", &[num(-1.0)]), "7777777777");
        assert_eq!(shown("DEC2OCT", &[num(536_870_911.0)]), "3777777777");
        assert_eq!(shown("DEC2OCT", &[num(536_870_912.0)]), "#NUM!");
    }

    #[test]
    fn hex_and_octal_conversions() {
        assert_eq!(shown("HEX2DEC", &[text("FFFFFFFFFF")]), "-1");
        assert_eq!(shown("HEX2DEC", &[text("8000000000")]), "-549755813888");
        assert_eq!(shown("HEX2DEC", &[text("7FFFFFFFFF")]), "549755813887");
        assert_eq!(shown("HEX2DEC", &[text("ff")]), "255");
        assert_eq!(shown("HEX2DEC", &[text("0xFF")]), "#NUM!");
        assert_eq!(shown("HEX2BIN", &[text("B7"), num(8.0)]), "10110111");
        assert_eq!(shown("HEX2BIN", &[text("1FF")]), "111111111");
        // Result must fit the destination signed range.
        assert_eq!(shown("HEX2BIN", &[text("200")]), "#NUM!");
        assert_eq!(shown("HEX2BIN", &[text("FFFFFFFE00")]), "1000000000");
        assert_eq!(shown("HEX2BIN", &[text("FFFFFFFDFF")]), "#NUM!");
        assert_eq!(shown("HEX2OCT", &[text("FF")]), "377");
        assert_eq!(shown("HEX2OCT", &[text("FFFFFFFFF")]), "#NUM!");
        assert_eq!(shown("OCT2DEC", &[text("7777777777")]), "-1");
        assert_eq!(shown("OCT2DEC", &[text("4000000000")]), "-536870912");
        assert_eq!(shown("OCT2DEC", &[text("3777777777")]), "536870911");
        assert_eq!(shown("OCT2BIN", &[text("777")]), "111111111");
        assert_eq!(shown("OCT2BIN", &[text("1000")]), "#NUM!");
        assert_eq!(shown("OCT2HEX", &[text("7777777777")]), "FFFFFFFFFF");
        assert_eq!(shown("OCT2DEC", &[text("8")]), "#NUM!");
    }

    #[test]
    fn round_trips_across_bases() {
        for value in [-512i64, -100, -1, 0, 1, 255, 511] {
            let bin = shown("DEC2BIN", &[num(value as f64)]);
            assert_eq!(shown("BIN2DEC", &[text(&bin)]), value.to_string());
            let hex = shown("DEC2HEX", &[num(value as f64)]);
            assert_eq!(shown("HEX2DEC", &[text(&hex)]), value.to_string());
            let oct = shown("DEC2OCT", &[num(value as f64)]);
            assert_eq!(shown("OCT2DEC", &[text(&oct)]), value.to_string());
        }
        // Arity refuses honestly.
        assert_eq!(shown("BIN2DEC", &[num(1.0), num(2.0)]), "#VALUE!");
        assert_eq!(shown("DEC2BIN", &[]), "#VALUE!");
        assert_eq!(shown("CONVERT", &[num(1.0), text("m")]), "#VALUE!");
    }

    fn conv(n: f64, from: &str, to: &str) -> Result<f64, String> {
        match run("CONVERT", &[num(n), text(from), text(to)])? {
            CellValue::Number(v) => Ok(v),
            other => Err(other.display()),
        }
    }

    #[test]
    fn convert_linear_categories() {
        let close = |a: f64, b: f64| (a - b).abs() <= b.abs().max(1.0) * 1e-12;
        assert!(close(conv(1.0, "mi", "km").unwrap(), 1.609344));
        assert!(close(conv(1.0, "lbm", "kg").unwrap(), 0.45359237));
        assert!(close(conv(16.0, "ozm", "lbm").unwrap(), 1.0));
        assert!(close(conv(1.0, "yr", "day").unwrap(), 365.25));
        assert!(close(conv(1.0, "atm", "Pa").unwrap(), 101_325.0));
        assert!(close(conv(1.0, "HP", "W").unwrap(), HP));
        assert!(close(conv(1.0, "ga", "T").unwrap(), 1e-4));
        assert!(close(conv(1.0, "gal", "l").unwrap(), GAL));
        assert!(close(conv(1.0, "uk_gal", "l").unwrap(), 4.54609));
        assert!(close(conv(1.0, "ha", "m2").unwrap(), 10_000.0));
        assert!(close(conv(1.0, "byte", "bit").unwrap(), 8.0));
        assert!(close(conv(60.0, "mph", "m/s").unwrap(), 26.8224));
        assert!(close(conv(1.0, "kn", "admkn").unwrap(), 1852.0 / 1853.184));
        // Aliases resolve to the same unit.
        assert!(close(conv(1.0, "us_pt", "pt").unwrap(), 1.0));
        assert!(close(conv(1.0, "ev", "eV").unwrap(), 1.0));
        assert!(close(conv(1.0, "L", "lt").unwrap(), 1.0));
    }

    #[test]
    fn convert_prefixes() {
        let close = |a: f64, b: f64| (a - b).abs() <= b.abs().max(1.0) * 1e-12;
        assert!(close(conv(2500.0, "m", "km").unwrap(), 2.5));
        assert!(close(conv(1.0, "Mg", "kg").unwrap(), 1000.0));
        assert!(close(conv(1.0, "um", "mm").unwrap(), 0.001));
        assert!(close(conv(1.0, "dam", "m").unwrap(), 10.0));
        assert!(close(conv(1.0, "kWh", "J").unwrap(), 3.6e6));
        // Area/volume prefixes square/cube.
        assert!(close(conv(1.0, "km2", "m2").unwrap(), 1e6));
        assert!(close(conv(1.0, "cm3", "ml").unwrap(), 1.0));
        // Binary prefixes on information units.
        assert_eq!(conv(1.0, "Kibyte", "byte"), Err("#N/A".into()));
        assert!(close(conv(1.0, "kibyte", "byte").unwrap(), 1024.0));
        assert!(close(conv(1.0, "Mibyte", "kibyte").unwrap(), 1024.0));
        assert!(close(conv(1.0, "kbyte", "byte").unwrap(), 1000.0));
        // Exact codes win over prefix readings.
        assert!(close(conv(1.0, "min", "sec").unwrap(), 60.0));
        assert!(close(conv(1.0, "e", "J").unwrap(), 1e-7));
        // Non-metric / temperature units refuse prefixes.
        assert_eq!(conv(1.0, "kmi", "m"), Err("#N/A".into()));
        assert_eq!(conv(1.0, "kC", "F"), Err("#N/A".into()));
        assert_eq!(conv(1.0, "kbit", "bit").unwrap(), 1000.0);
    }

    #[test]
    fn convert_temperature_and_errors() {
        let close = |a: f64, b: f64| (a - b).abs() < 1e-9;
        assert!(close(conv(32.0, "F", "C").unwrap(), 0.0));
        assert!(close(conv(100.0, "C", "F").unwrap(), 212.0));
        assert!(close(conv(0.0, "K", "C").unwrap(), -273.15));
        assert!(close(conv(0.0, "C", "Rank").unwrap(), 491.67));
        assert!(close(conv(80.0, "Reau", "C").unwrap(), 100.0));
        assert!(close(conv(-40.0, "C", "F").unwrap(), -40.0));
        // Below absolute zero refuses.
        assert_eq!(conv(-500.0, "C", "F"), Err("#NUM!".into()));
        assert_eq!(conv(-1.0, "K", "C"), Err("#NUM!".into()));
        // Unknown / cross-category / wrong case are #N/A.
        assert_eq!(conv(1.0, "m", "kg"), Err("#N/A".into()));
        assert_eq!(conv(1.0, "KM", "m"), Err("#N/A".into()));
        assert_eq!(conv(1.0, "lb", "kg"), Err("#N/A".into()));
        assert_eq!(conv(1.0, "furlong", "m"), Err("#N/A".into()));
        // Non-text unit / nonnumeric number are #VALUE!.
        assert_eq!(
            shown("CONVERT", &[num(1.0), num(2.0), text("m")]),
            "#VALUE!"
        );
        assert_eq!(
            shown("CONVERT", &[text("x"), text("m"), text("km")]),
            "#VALUE!"
        );
        // Overflow refuses instead of printing infinity.
        assert_eq!(conv(1e308, "Yg", "g"), Err("#NUM!".into()));
    }
}
