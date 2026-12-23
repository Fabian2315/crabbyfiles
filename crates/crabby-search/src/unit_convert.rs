//! Unit-conversion quick answers for the search overlay:
//! `5 km in miles`, `100 f to c`, `2.5 hours in minutes`,
//! `1 GiB in MB`, `72 mph to kmh`.
//!
//! What existed before: the arithmetic evaluator
//! ([`crate::calc`]), which explicitly owns no units. This is
//! the sibling quick-answer path. The full Crabby Calculator
//! owns richer conversion UI; the overlay needs one-line
//! answers with zero ambiguity.
//!
//! Honesty rules:
//! - No currency: exchange rates need a network source and a
//!   timestamp, so currency queries return `None` here instead
//!   of a stale fabricated rate.
//! - Decimal (KB/MB/GB, 1000-based) and binary (KiB/MiB/GiB,
//!   1024-based) data units are distinct and labelled as such;
//!   bare `kb` is treated as kilobytes and the answer says so.
//! - Temperature is affine, not a ratio; it is handled
//!   explicitly, never through the factor table.
//! - A query only converts when it parses completely as
//!   `<number> <unit> (in|to|as) <unit>` (or a compound sum of
//!   two/three descending same-dimension terms, `5 ft 6 in in
//!   cm`, `1 h 30 min in minutes`) with both sides in the same
//!   dimension. Anything else is ordinary search text and
//!   returns `None`, so file/app search is never hijacked.
//! - Ambiguous names get no answer rather than a guessed one:
//!   bare `ton` (short 2000 lb / long 2240 lb / metric tonne
//!   differ by >10%) is refused; `short ton`, `long ton`, and
//!   `metric ton`/`tonne` each name exactly one.
//! - Hostile-input bounds mirror [`crate::calc`]: bounded
//!   length, finite numbers only, no control characters.

/// Longest query considered; longer is search text.
pub const MAX_QUERY_CHARS: usize = 128;

/// Physical dimension a unit belongs to. Conversion is only
/// defined inside one dimension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dimension {
    Length,
    Mass,
    Volume,
    Time,
    Temperature,
    Data,
    Speed,
    Area,
    Energy,
    Pressure,
}

impl Dimension {
    pub fn label(self) -> &'static str {
        match self {
            Dimension::Length => "length",
            Dimension::Mass => "mass",
            Dimension::Volume => "volume",
            Dimension::Time => "time",
            Dimension::Temperature => "temperature",
            Dimension::Data => "data",
            Dimension::Speed => "speed",
            Dimension::Area => "area",
            Dimension::Energy => "energy",
            Dimension::Pressure => "pressure",
        }
    }
}

/// One unit: canonical symbol, display name, dimension, and the
/// factor to the dimension's base unit (metre, kilogram, litre,
/// second, byte, metre/second, square metre, joule, pascal).
/// Temperature units carry factor 1.0 and are converted through
/// Celsius explicitly.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Unit {
    pub symbol: &'static str,
    pub name: &'static str,
    pub dimension: Dimension,
    pub to_base: f64,
}

const fn u(symbol: &'static str, name: &'static str, dimension: Dimension, to_base: f64) -> Unit {
    Unit {
        symbol,
        name,
        dimension,
        to_base,
    }
}

use Dimension as D;

/// The unit table. Aliases resolve through [`ALIASES`] to a
/// symbol here; keep symbols unique.
pub const UNITS: &[Unit] = &[
    // Length, base metre.
    u("mm", "millimetres", D::Length, 0.001),
    u("cm", "centimetres", D::Length, 0.01),
    u("m", "metres", D::Length, 1.0),
    u("km", "kilometres", D::Length, 1_000.0),
    u("in", "inches", D::Length, 0.0254),
    u("ft", "feet", D::Length, 0.3048),
    u("yd", "yards", D::Length, 0.9144),
    u("mi", "miles", D::Length, 1_609.344),
    u("nmi", "nautical miles", D::Length, 1_852.0),
    // Mass, base kilogram.
    u("mg", "milligrams", D::Mass, 0.000_001),
    u("g", "grams", D::Mass, 0.001),
    u("kg", "kilograms", D::Mass, 1.0),
    u("t", "tonnes", D::Mass, 1_000.0),
    u("oz", "ounces", D::Mass, 0.028_349_523_125),
    u("lb", "pounds", D::Mass, 0.453_592_37),
    u("st", "stone", D::Mass, 6.350_293_18),
    // 2000 lb and 2240 lb exactly (NIST SP 811); bare "ton"
    // is ambiguous between these and the tonne, so it has no
    // alias and yields no answer card.
    u("uston", "short tons (US, 2000 lb)", D::Mass, 907.184_74),
    u("ukton", "long tons (UK, 2240 lb)", D::Mass, 1_016.046_908_8),
    // Volume, base litre.
    u("ml", "millilitres", D::Volume, 0.001),
    u("l", "litres", D::Volume, 1.0),
    u("tsp", "US teaspoons", D::Volume, 0.004_928_921_593_75),
    u("tbsp", "US tablespoons", D::Volume, 0.014_786_764_781_25),
    u("cup", "US cups", D::Volume, 0.236_588_236_5),
    u("floz", "US fluid ounces", D::Volume, 0.029_573_529_562_5),
    u("gal", "US gallons", D::Volume, 3.785_411_784),
    u("galuk", "imperial gallons", D::Volume, 4.546_09),
    // Time, base second.
    u("ms", "milliseconds", D::Time, 0.001),
    u("s", "seconds", D::Time, 1.0),
    u("min", "minutes", D::Time, 60.0),
    u("h", "hours", D::Time, 3_600.0),
    u("day", "days", D::Time, 86_400.0),
    u("week", "weeks", D::Time, 604_800.0),
    u("year", "years (365.25 days)", D::Time, 31_557_600.0),
    // Temperature, affine through Celsius.
    u("c", "degrees Celsius", D::Temperature, 1.0),
    u("f", "degrees Fahrenheit", D::Temperature, 1.0),
    u("k", "kelvin", D::Temperature, 1.0),
    // Data, base byte. Decimal and binary are distinct units.
    u("b", "bytes", D::Data, 1.0),
    u("bit", "bits", D::Data, 0.125),
    u("kb", "kilobytes (decimal)", D::Data, 1_000.0),
    u("mb", "megabytes (decimal)", D::Data, 1_000_000.0),
    u("gb", "gigabytes (decimal)", D::Data, 1_000_000_000.0),
    u("tb", "terabytes (decimal)", D::Data, 1_000_000_000_000.0),
    u("kib", "kibibytes (binary)", D::Data, 1_024.0),
    u("mib", "mebibytes (binary)", D::Data, 1_048_576.0),
    u("gib", "gibibytes (binary)", D::Data, 1_073_741_824.0),
    u("tib", "tebibytes (binary)", D::Data, 1_099_511_627_776.0),
    // Speed, base metre/second.
    u("mps", "metres per second", D::Speed, 1.0),
    u("kmh", "kilometres per hour", D::Speed, 1.0 / 3.6),
    u("mph", "miles per hour", D::Speed, 0.447_04),
    u("kn", "knots", D::Speed, 1_852.0 / 3_600.0),
    u("fps", "feet per second", D::Speed, 0.3048),
    // Area, base square metre.
    u("m2", "square metres", D::Area, 1.0),
    u("km2", "square kilometres", D::Area, 1_000_000.0),
    u("ha", "hectares", D::Area, 10_000.0),
    u("acre", "acres", D::Area, 4_046.856_422_4),
    u("ft2", "square feet", D::Area, 0.092_903_04),
    u("mi2", "square miles", D::Area, 2_589_988.110_336),
    // Energy, base joule.
    u("j", "joules", D::Energy, 1.0),
    u("kj", "kilojoules", D::Energy, 1_000.0),
    u("cal", "calories (thermochemical)", D::Energy, 4.184),
    u("kcal", "kilocalories (thermochemical)", D::Energy, 4_184.0),
    u("wh", "watt-hours", D::Energy, 3_600.0),
    u("kwh", "kilowatt-hours", D::Energy, 3_600_000.0),
    // Pressure, base pascal.
    u("pa", "pascals", D::Pressure, 1.0),
    u("kpa", "kilopascals", D::Pressure, 1_000.0),
    u("bar", "bar", D::Pressure, 100_000.0),
    u("atm", "atmospheres", D::Pressure, 101_325.0),
    u(
        "psi",
        "pounds per square inch",
        D::Pressure,
        6_894.757_293_168,
    ),
    u(
        "mmhg",
        "millimetres of mercury",
        D::Pressure,
        133.322_387_415,
    ),
];

/// Spelling aliases -> canonical symbol. Lowercase, no spaces;
/// multi-word input is normalised by removing spaces and the
/// degree sign before lookup (`"km / h"`, `"°F"`, `"sq ft"`).
const ALIASES: &[(&str, &str)] = &[
    ("millimetre", "mm"),
    ("millimetres", "mm"),
    ("millimeter", "mm"),
    ("millimeters", "mm"),
    ("centimetre", "cm"),
    ("centimetres", "cm"),
    ("centimeter", "cm"),
    ("centimeters", "cm"),
    ("metre", "m"),
    ("metres", "m"),
    ("meter", "m"),
    ("meters", "m"),
    ("kilometre", "km"),
    ("kilometres", "km"),
    ("kilometer", "km"),
    ("kilometers", "km"),
    ("inch", "in"),
    ("inches", "in"),
    ("foot", "ft"),
    ("feet", "ft"),
    ("yard", "yd"),
    ("yards", "yd"),
    ("mile", "mi"),
    ("miles", "mi"),
    ("milligram", "mg"),
    ("milligrams", "mg"),
    ("gram", "g"),
    ("grams", "g"),
    ("kilogram", "kg"),
    ("kilograms", "kg"),
    ("tonne", "t"),
    ("tonnes", "t"),
    ("metricton", "t"),
    ("metrictons", "t"),
    ("shortton", "uston"),
    ("shorttons", "uston"),
    ("ustons", "uston"),
    ("longton", "ukton"),
    ("longtons", "ukton"),
    ("uktons", "ukton"),
    ("ounce", "oz"),
    ("ounces", "oz"),
    ("pound", "lb"),
    ("pounds", "lb"),
    ("lbs", "lb"),
    ("millilitre", "ml"),
    ("millilitres", "ml"),
    ("milliliter", "ml"),
    ("milliliters", "ml"),
    ("litre", "l"),
    ("litres", "l"),
    ("liter", "l"),
    ("liters", "l"),
    ("teaspoon", "tsp"),
    ("teaspoons", "tsp"),
    ("tablespoon", "tbsp"),
    ("tablespoons", "tbsp"),
    ("cups", "cup"),
    ("gallon", "gal"),
    ("gallons", "gal"),
    ("millisecond", "ms"),
    ("milliseconds", "ms"),
    ("second", "s"),
    ("seconds", "s"),
    ("sec", "s"),
    ("secs", "s"),
    ("minute", "min"),
    ("minutes", "min"),
    ("mins", "min"),
    ("hour", "h"),
    ("hours", "h"),
    ("hr", "h"),
    ("hrs", "h"),
    ("days", "day"),
    ("weeks", "week"),
    ("years", "year"),
    ("yr", "year"),
    ("yrs", "year"),
    ("celsius", "c"),
    ("centigrade", "c"),
    ("fahrenheit", "f"),
    ("kelvin", "k"),
    ("byte", "b"),
    ("bytes", "b"),
    ("bits", "bit"),
    ("kilobyte", "kb"),
    ("kilobytes", "kb"),
    ("megabyte", "mb"),
    ("megabytes", "mb"),
    ("gigabyte", "gb"),
    ("gigabytes", "gb"),
    ("terabyte", "tb"),
    ("terabytes", "tb"),
    ("kibibyte", "kib"),
    ("kibibytes", "kib"),
    ("mebibyte", "mib"),
    ("mebibytes", "mib"),
    ("gibibyte", "gib"),
    ("gibibytes", "gib"),
    ("tebibyte", "tib"),
    ("tebibytes", "tib"),
    ("km/h", "kmh"),
    ("kph", "kmh"),
    ("m/s", "mps"),
    ("knot", "kn"),
    ("knots", "kn"),
    ("ft/s", "fps"),
    ("hectare", "ha"),
    ("hectares", "ha"),
    ("acres", "acre"),
    ("sqm", "m2"),
    ("sqft", "ft2"),
    ("sqmi", "mi2"),
    ("sqkm", "km2"),
    ("joule", "j"),
    ("joules", "j"),
    ("kilojoule", "kj"),
    ("kilojoules", "kj"),
    ("calorie", "cal"),
    ("calories", "cal"),
    ("kilocalorie", "kcal"),
    ("kilocalories", "kcal"),
    ("pascal", "pa"),
    ("pascals", "pa"),
    ("kilopascal", "kpa"),
    ("kilopascals", "kpa"),
    ("atmosphere", "atm"),
    ("atmospheres", "atm"),
    // Full display names / common spellings (spaces removed
    // before lookup, so these are the spaceless forms).
    ("nauticalmile", "nmi"),
    ("nauticalmiles", "nmi"),
    ("stones", "st"),
    ("fluidounce", "floz"),
    ("fluidounces", "floz"),
    ("imperialgallon", "galuk"),
    ("imperialgallons", "galuk"),
    ("usgallon", "gal"),
    ("usgallons", "gal"),
    ("squaremetre", "m2"),
    ("squaremetres", "m2"),
    ("squaremeter", "m2"),
    ("squaremeters", "m2"),
    ("squarekilometre", "km2"),
    ("squarekilometres", "km2"),
    ("squarekilometer", "km2"),
    ("squarekilometers", "km2"),
    ("squarefoot", "ft2"),
    ("squarefeet", "ft2"),
    ("squaremile", "mi2"),
    ("squaremiles", "mi2"),
    ("metrepersecond", "mps"),
    ("metrespersecond", "mps"),
    ("meterpersecond", "mps"),
    ("meterspersecond", "mps"),
    ("kilometreperhour", "kmh"),
    ("kilometresperhour", "kmh"),
    ("kilometerperhour", "kmh"),
    ("kilometersperhour", "kmh"),
    ("mileperhour", "mph"),
    ("milesperhour", "mph"),
    ("footpersecond", "fps"),
    ("feetpersecond", "fps"),
    ("watthour", "wh"),
    ("watthours", "wh"),
    ("watt-hour", "wh"),
    ("watt-hours", "wh"),
    ("kilowatthour", "kwh"),
    ("kilowatthours", "kwh"),
    ("kilowatt-hour", "kwh"),
    ("kilowatt-hours", "kwh"),
    ("poundpersquareinch", "psi"),
    ("poundspersquareinch", "psi"),
    ("millimetreofmercury", "mmhg"),
    ("millimetresofmercury", "mmhg"),
    ("millimeterofmercury", "mmhg"),
    ("millimetersofmercury", "mmhg"),
    ("degreescelsius", "c"),
    ("degreecelsius", "c"),
    ("degreescentigrade", "c"),
    ("degreesfahrenheit", "f"),
    ("degreefahrenheit", "f"),
    ("degc", "c"),
    ("degf", "f"),
    ("km/hr", "kmh"),
    ("mi/h", "mph"),
    ("m/sec", "mps"),
    ("ft/sec", "fps"),
];

fn normalize_unit(raw: &str) -> String {
    // Only ASCII space/tab is spacing (calc parity): any other
    // Unicode whitespace is spoofed spacing and never resolves.
    if raw
        .chars()
        .any(|c| c.is_whitespace() && !matches!(c, ' ' | '\t'))
    {
        return "\u{0}".to_string();
    }
    let trimmed = raw.trim_matches([' ', '\t']);
    trimmed
        .strip_prefix('°')
        .unwrap_or(trimmed)
        .replace("\u{00b2}", "2")
        .replace("^2", "2")
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t'))
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Resolve a unit spelling (symbol or alias, any case, optional
/// degree sign / spaces) to its table entry.
pub fn lookup_unit(raw: &str) -> Option<&'static Unit> {
    let key = normalize_unit(raw);
    // The degree sign belongs to Celsius/Fahrenheit only:
    // "°K" and "°km" are not spellings of kelvin/kilometres.
    if raw.trim_matches([' ', '\t']).starts_with('°') && !matches!(key.as_str(), "c" | "f") {
        return None;
    }
    if key.is_empty() {
        return None;
    }
    if let Some(unit) = UNITS.iter().find(|unit| unit.symbol == key) {
        return Some(unit);
    }
    let symbol = ALIASES.iter().find(|(a, _)| *a == key).map(|(_, s)| *s)?;
    UNITS.iter().find(|unit| unit.symbol == symbol)
}

fn to_celsius(value: f64, from: &Unit) -> f64 {
    match from.symbol {
        "f" => (value - 32.0) * 5.0 / 9.0,
        "k" => value - 273.15,
        _ => value,
    }
}

fn from_celsius(celsius: f64, to: &Unit) -> f64 {
    match to.symbol {
        "f" => celsius * 9.0 / 5.0 + 32.0,
        "k" => celsius + 273.15,
        _ => celsius,
    }
}

/// Convert a value between two units of one dimension.
/// `None` for cross-dimension or non-finite input/result.
pub fn convert(value: f64, from: &Unit, to: &Unit) -> Option<f64> {
    if !value.is_finite() || from.dimension != to.dimension {
        return None;
    }
    let out = if from.dimension == Dimension::Temperature {
        let celsius = to_celsius(value, from);
        // Below absolute zero is not a temperature, however
        // cleanly the affine arithmetic comes out.
        if celsius < -273.15 - 1e-9 {
            return None;
        }
        // Within rounding tolerance of absolute zero is exactly
        // absolute zero, never a negative-kelvin answer.
        from_celsius(celsius.max(-273.15), to)
    } else {
        value * from.to_base / to.to_base
    };
    if out.is_finite() {
        Some(out)
    } else {
        None
    }
}

/// A parsed, answered conversion query.
#[derive(Clone, Debug, PartialEq)]
pub struct Conversion {
    pub value: f64,
    pub from: &'static Unit,
    pub result: f64,
    pub to: &'static Unit,
}

impl Conversion {
    /// One-line answer: `5 km = 3.10686 mi`. Temperature gets
    /// the degree sign; data units keep their decimal/binary
    /// label in the long form below.
    pub fn answer_line(&self) -> String {
        format!(
            "{} {} = {} {}",
            format_number(self.value),
            display_symbol(self.from),
            format_number(self.result),
            display_symbol(self.to)
        )
    }

    /// Long form naming both units fully, so decimal-vs-binary
    /// and US-vs-imperial choices are never hidden:
    /// `5 kilometres = 3.10686 miles`.
    pub fn answer_long(&self) -> String {
        format!(
            "{} {} = {} {}",
            format_number(self.value),
            self.from.name,
            format_number(self.result),
            self.to.name
        )
    }
}

/// Parse a leading number: plain, grouped (`1,000`), fraction
/// (`1/2`, `3/4`), or scientific (`1.5e3`, `2E-2`). Finite only;
/// a zero denominator or malformed exponent is `None`, never a
/// guessed value.
fn valid_grouped(text: &str) -> bool {
    // Thousands separators must group by thousands in the
    // integer part only: '1,2' is not silently 12 (calc parity).
    // Grouping composes with an exponent (`1,000e3`), as in
    // calc: validate the mantissa grouping and that the
    // exponent is a plain signed integer.
    let unsigned = text.strip_prefix(['-', '+']).unwrap_or(text);
    let unsigned = match unsigned.split_once(['e', 'E']) {
        Some((mantissa, exponent)) => {
            let exp_digits = exponent.strip_prefix(['-', '+']).unwrap_or(exponent);
            if exp_digits.is_empty() || !exp_digits.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            mantissa
        }
        None => unsigned,
    };
    let (int_part, frac) = match unsigned.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (unsigned, None),
    };
    if frac.is_some_and(|f| f.contains([',', '_'])) {
        return false;
    }
    if !int_part.contains([',', '_']) {
        return !text.ends_with([',', '_']);
    }
    let sep = if int_part.contains(',') { ',' } else { '_' };
    if int_part.contains(if sep == ',' { '_' } else { ',' }) {
        return false; // mixed separators
    }
    let mut groups = int_part.split(sep);
    let first = groups.next().unwrap_or("");
    !first.is_empty()
        && first.len() <= 3
        && !first.starts_with('0')
        && first.bytes().all(|b| b.is_ascii_digit())
        && groups.all(|g| g.len() == 3 && g.bytes().all(|b| b.is_ascii_digit()))
}

pub fn parse_number(raw: &str) -> Option<f64> {
    let raw = raw.trim_matches([' ', '\t']);
    // Each side of a fraction is grouped independently.
    if raw.split('/').any(|side| !valid_grouped(side.trim())) {
        return None;
    }
    let text = raw.replace([',', '_'], "");
    if text.is_empty() || text.chars().count() > 40 {
        return None;
    }
    let value = if let Some((num, den)) = text.split_once('/') {
        if den.contains('/') {
            return None;
        }
        // Sides may be spaced (`1 / 2`); grouping validation
        // already trimmed them, the value parse must agree.
        let n: f64 = num.trim_matches([' ', '\t']).parse().ok()?;
        let d: f64 = den.trim_matches([' ', '\t']).parse().ok()?;
        if d == 0.0 {
            return None;
        }
        n / d
    } else {
        text.parse::<f64>().ok()?
    };
    value.is_finite().then_some(value)
}

impl Conversion {
    /// Text Enter copies: result with its unit, so a pasted
    /// answer is never a bare ambiguous number.
    pub fn copy_text(&self) -> String {
        format!("{} {}", format_number(self.result), display_symbol(self.to))
    }

    /// The reverse conversion (`3.10686 mi = 5 km`), for the
    /// preview pane. Temperature round-trips through Celsius.
    pub fn inverse(&self) -> Option<Conversion> {
        Some(Conversion {
            value: self.result,
            from: self.to,
            result: convert(self.result, self.to, self.from)?,
            to: self.from,
        })
    }

    /// How the answer was derived, honestly: a ratio for
    /// linear dimensions, the affine rule for temperature.
    pub fn factor_line(&self) -> String {
        if self.from.dimension == Dimension::Temperature {
            return "Temperature converts through Celsius (affine, not a ratio).".into();
        }
        let per = self.from.to_base / self.to.to_base;
        format!(
            "1 {} = {} {}",
            display_symbol(self.from),
            format_number(per),
            display_symbol(self.to)
        )
    }

    /// Same value in other units of the dimension (preview
    /// context), excluding the two already shown, capped.
    /// Order follows the unit table (small to large).
    pub fn related(&self, cap: usize) -> Vec<Conversion> {
        UNITS
            .iter()
            .filter(|u| {
                u.dimension == self.from.dimension
                    && u.symbol != self.from.symbol
                    && u.symbol != self.to.symbol
            })
            .filter_map(|u| {
                convert(self.value, self.from, u).map(|result| Conversion {
                    value: self.value,
                    from: self.from,
                    result,
                    to: u,
                })
            })
            .take(cap.min(8))
            .collect()
    }
}

pub fn display_symbol(unit: &Unit) -> String {
    if unit.dimension == Dimension::Temperature && unit.symbol != "k" {
        format!("°{}", unit.symbol.to_uppercase())
    } else if unit.dimension == Dimension::Data {
        // Conventional casing: KB/MB vs KiB/MiB stays readable.
        match unit.symbol {
            "kb" => "KB".into(),
            "mb" => "MB".into(),
            "gb" => "GB".into(),
            "tb" => "TB".into(),
            "kib" => "KiB".into(),
            "mib" => "MiB".into(),
            "gib" => "GiB".into(),
            "tib" => "TiB".into(),
            other => other.to_string(),
        }
    } else {
        unit.symbol.to_string()
    }
}

/// Format with up to 6 significant decimals, trailing zeros
/// trimmed, thousands grouped in the integer part. Very small
/// or large magnitudes fall back to scientific notation rather
/// than a wall of zeros.
pub fn format_number(value: f64) -> String {
    if !value.is_finite() {
        return "unknown".to_string();
    }
    if value == 0.0 {
        return "0".to_string();
    }
    let abs = value.abs();
    if !(0.000_001..1e15).contains(&abs) {
        let s = format!("{value:.6e}");
        // Trim trailing zeros in the mantissa.
        if let Some((mantissa, exp)) = s.split_once('e') {
            let mantissa = mantissa.trim_end_matches('0').trim_end_matches('.');
            return format!("{mantissa}e{exp}");
        }
        return s;
    }
    // Choose decimals so ~6 significant figures survive.
    let decimals = if abs >= 1000.0 {
        2
    } else if abs >= 100.0 {
        3
    } else if abs >= 1.0 {
        5
    } else {
        6
    };
    let raw = format!("{value:.decimals$}");
    let raw = raw.trim_end_matches('0').trim_end_matches('.').to_string();
    group_thousands(&raw)
}

fn group_thousands(raw: &str) -> String {
    let (sign, rest) = match raw.strip_prefix('-') {
        Some(r) => ("-", r),
        None => ("", raw),
    };
    let (int_part, frac_part) = match rest.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (rest, None),
    };
    let mut grouped = String::new();
    for (i, ch) in int_part.chars().enumerate() {
        if i > 0 && (int_part.len() - i) % 3 == 0 {
            grouped.push(',');
        }
        grouped.push(ch);
    }
    match frac_part {
        Some(f) => format!("{sign}{grouped}.{f}"),
        None => format!("{sign}{grouped}"),
    }
}

/// Parse and answer a conversion query, or `None` when the
/// text is not exactly a conversion (ordinary search text,
/// currency, cross-dimension, malformed number).
///
/// Accepted shapes (case-insensitive):
/// - `5 km in miles`, `5km to mi`, `5 km as miles`
/// - `100 °F in °C`, `-40 c to f`
/// - `1,000 m in km` (grouped thousands), `2.5 hours in minutes`
/// - optional leading `convert` / `=` like the calc path
pub fn parse_conversion(raw: &str) -> Option<Conversion> {
    if raw.chars().count() > MAX_QUERY_CHARS {
        return None;
    }
    if raw.chars().any(|c| c.is_control() && c != '\t') {
        return None;
    }
    let mut text = raw.trim_matches([' ', '\t']);
    text = text
        .strip_prefix('=')
        .unwrap_or(text)
        .trim_matches([' ', '\t']);
    if text.starts_with('=') {
        return None;
    }
    if let Some(rest) = strip_word_prefix(text, "convert") {
        text = rest.trim_matches([' ', '\t']);
    }
    // Split on the connector word. The left side must end with
    // a unit, the right side must be exactly a unit.
    // ASCII-only lowering keeps byte indices aligned with
    // `text` (Unicode lowering can change byte length).
    let lower = text.to_ascii_lowercase();
    // Try every connector occurrence in position order: "in"
    // is both the inch symbol and a connector, so the first
    // textual match is not always the split ("5 in to cm").
    let mut candidates: Vec<(usize, usize)> = Vec::new();
    for conn in [" in ", " to ", " as ", "->", "=>", "\u{2192}", "="] {
        let mut from = 0;
        while let Some(off) = lower[from..].find(conn) {
            candidates.push((from + off, conn.len()));
            // Advance by one byte so overlapping connectors
            // are both candidates ("5 in in cm").
            from += off + conn.chars().next().map_or(1, |c| c.len_utf8());
        }
    }
    candidates.sort_by_key(|&(idx, len)| (idx, std::cmp::Reverse(len)));
    candidates
        .iter()
        .find_map(|&(idx, len)| parse_split(&text[..idx], &text[idx + len..]))
}

fn parse_split(left: &str, right: &str) -> Option<Conversion> {
    let to = lookup_unit(right.trim_matches([' ', '\t']))?;
    parse_single(left, to).or_else(|| parse_compound(left, to))
}

fn parse_single(left: &str, to: &'static Unit) -> Option<Conversion> {
    // Left: leading number, then the from-unit (which may be
    // attached: "5km", or spaced: "5 km", or degree: "100 °F").
    let left = left.trim_matches([' ', '\t']);
    // A spaced fraction (`1 / 2 inch`) is one number: spaces
    // touching the slash belong to it, other spaces end it.
    let indexed: Vec<(usize, char)> = left.char_indices().collect();
    let mut num_end = None;
    for (n, &(i, c)) in indexed.iter().enumerate() {
        let prev = indexed[..n]
            .iter()
            .rev()
            .find(|(_, c)| !matches!(c, ' ' | '\t'))
            .map(|(_, c)| *c);
        let next = indexed[n + 1..]
            .iter()
            .find(|(_, c)| !matches!(c, ' ' | '\t'))
            .map(|(_, c)| *c);
        let in_number = c.is_ascii_digit()
            || matches!(c, '.' | ',' | '_' | '/' | 'e' | 'E' | '-' | '+')
            || (matches!(c, ' ' | '\t') && (prev == Some('/') || next == Some('/')));
        if !in_number {
            break;
        }
        num_end = Some(i + c.len_utf8());
    }
    let num_end = num_end?;
    let (num_text, unit_text) = left.split_at(num_end);
    // The scan may have absorbed a unit's leading 'e' (no unit
    // starts with e today, but stay safe): if the number does
    // not parse, retry without a trailing e/E/sign.
    let (value, unit_text) = match parse_number(num_text) {
        Some(v) => (v, unit_text),
        None => {
            let trimmed = num_text.trim_end_matches(['e', 'E', '+', '-']);
            let extra = &num_text[trimmed.len()..];
            (parse_number(trimmed)?, {
                // leak-free: rebuild via a thread-local is overkill;
                // unit_text is re-sliced below from `left`.
                let _ = extra;
                &left[trimmed.len()..]
            })
        }
    };
    let from = lookup_unit(unit_text.trim_matches([' ', '\t']))?;
    let result = convert(value, from, to)?;
    Some(Conversion {
        value,
        from,
        result,
        to,
    })
}

/// Compound sum of 2-3 descending same-dimension terms:
/// `5 ft 6 in`, `5ft6in`, `1 h 30 min`, `2 lb 4 oz`. Units
/// are single tokens here (no multi-word names); temperature
/// is affine and never compounds. A leading sign applies to
/// the whole sum (`-5 ft 6 in` is -(5 ft 6 in)); later terms
/// are unsigned. The answer is expressed from the first
/// (largest) unit, so `answer_line` stays exact.
fn parse_compound(left: &str, to: &'static Unit) -> Option<Conversion> {
    if to.dimension == Dimension::Temperature {
        return None;
    }
    let mut rest = left.trim_matches([' ', '\t']);
    let mut terms: Vec<(f64, &'static Unit)> = Vec::new();
    while !rest.is_empty() {
        if terms.len() >= 3 {
            return None;
        }
        let num_len = rest
            .char_indices()
            .take_while(|(i, c)| {
                c.is_ascii_digit()
                    || matches!(c, '.' | ',' | '_' | '/')
                    || (*i == 0 && terms.is_empty() && matches!(c, '-' | '+'))
            })
            .map(|(i, c)| i + c.len_utf8())
            .last()?;
        let (num_text, after_num) = rest.split_at(num_len);
        let value = parse_number(num_text)?;
        let after_num = after_num.trim_start_matches([' ', '\t']);
        let unit_len = after_num
            .char_indices()
            .take_while(|(_, c)| c.is_ascii_alphabetic() || *c == '\u{00b0}' || *c == '\u{00b2}')
            .map(|(i, c)| i + c.len_utf8())
            .last()?;
        let (unit_text, tail) = after_num.split_at(unit_len);
        let unit = lookup_unit(unit_text)?;
        if unit.dimension != to.dimension {
            return None;
        }
        if let Some((_, prev)) = terms.last() {
            // Strictly descending, distinct units: `6 in 5 ft`
            // and `5 ft 6 ft` are not compound measures.
            if unit.to_base >= prev.to_base {
                return None;
            }
        }
        terms.push((value, unit));
        rest = tail.trim_matches([' ', '\t']);
    }
    if terms.len() < 2 {
        return None;
    }
    let sign = if terms[0].0 < 0.0 { -1.0 } else { 1.0 };
    if terms[1..].iter().any(|(v, _)| *v < 0.0) {
        return None;
    }
    let total_base: f64 = terms.iter().map(|(v, u)| v.abs() * u.to_base).sum::<f64>() * sign;
    if !total_base.is_finite() {
        return None;
    }
    let first_unit = terms[0].1;
    let first_value = total_base / first_unit.to_base;
    let result = convert(first_value, first_unit, to)?;
    Some(Conversion {
        value: first_value,
        from: first_unit,
        result,
        to,
    })
}

fn strip_word_prefix<'a>(text: &'a str, word: &str) -> Option<&'a str> {
    let head = text.get(..word.len())?;
    if head.eq_ignore_ascii_case(word)
        && text[word.len()..].starts_with(|c: char| matches!(c, ' ' | '\t'))
    {
        Some(&text[word.len()..])
    } else {
        None
    }
}

/// True when the overlay should offer this as a quick answer.
/// Same test as parsing; kept as a named predicate mirroring
/// [`crate::calc::looks_like_math`].
pub fn looks_like_conversion(query: &str) -> bool {
    parse_conversion(query).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conv(q: &str) -> Conversion {
        parse_conversion(q).unwrap_or_else(|| panic!("no conversion for {q:?}"))
    }

    fn approx(a: f64, b: f64) {
        assert!((a - b).abs() < 1e-6 * b.abs().max(1.0), "{a} != {b}");
    }

    #[test]
    fn reference_conversions() {
        // NIST SP 811, Appendix B.8 (international lengths, avoirdupois
        // masses, temperature and time), SI decimal prefixes, and NIST
        // "Prefixes for binary multiples" (IEC). Keep these reference values
        // independent of UNITS so a wrong factor cannot cancel itself out.
        let cases: &[(&str, f64)] = &[
            ("1 in in mm", 25.4),            // inch = 25.4 mm
            ("50.8 mm to inches", 2.0),      // 25.4 mm/in
            ("2.5 ft to m", 0.762),          // 0.3048 m/ft
            ("36 in to yd", 1.0),            // 36 in/yd
            ("1 yd to cm", 91.44),           // 0.9144 m/yd
            ("0.5 mi to m", 804.672),        // 1609.344 m/mi
            ("1 mile in feet", 5280.0),      // 5280 ft/mi
            ("1760 yd as mi", 1.0),          // 1760 yd/mi
            ("2 nmi to km", 3.704),          // 1852 m/nmi
            ("926 m to nmi", 0.5),           // 1852 m/nmi
            ("0.25 km to cm", 25_000.0),     // 10^5 cm/km
            ("7.5 cm to mm", 75.0),          // 10 mm/cm
            ("1 lb to g", 453.59237),        // 453.59237 g/lb
            ("2.5 lb to oz", 40.0),          // 16 oz/lb
            ("8 oz to lb", 0.5),             // 16 oz/lb
            ("1 oz to g", 28.349523125),     // 453.59237 g / 16
            ("907.18474 g to lb", 2.0),      // 453.59237 g/lb
            ("0.5 t to kg", 500.0),          // 1000 kg/t
            ("1500 kg to t", 1.5),           // 1000 kg/t
            ("1 t to g", 1_000_000.0),       // 10^6 g/t
            ("250 mg to g", 0.25),           // 1000 mg/g
            ("0.125 g to mg", 125.0),        // 1000 mg/g
            ("3 kg to mg", 3_000_000.0),     // 10^6 mg/kg
            ("750000 mg to kg", 0.75),       // 10^6 mg/kg
            ("32 °F to °C", 0.0),            // (F - 32) / 1.8
            ("212 °F to °C", 100.0),         // (F - 32) / 1.8
            ("-40 °F to °C", -40.0),         // (F - 32) / 1.8
            ("37 °C to °F", 98.6),           // 1.8 C + 32
            ("-17.5 °C to °F", 0.5),         // 1.8 C + 32
            ("0 °C to K", 273.15),           // C + 273.15
            ("-273.15 °C to K", 0.0),        // C + 273.15
            ("310.15 K to °C", 37.0),        // K - 273.15
            ("0 K to °F", -459.67),          // 1.8 K - 459.67
            ("273.15 K to °F", 32.0),        // 1.8 K - 459.67
            ("-459.67 °F to K", 0.0),        // (F + 459.67) / 1.8
            ("68 °F to K", 293.15),          // (F + 459.67) / 1.8
            ("1 KB to B", 1000.0),           // 10^3 B/KB
            ("1 KiB to B", 1024.0),          // 2^10 B/KiB
            ("1 KB to KiB", 0.9765625),      // 1000 / 1024
            ("1 KiB to KB", 1.024),          // 1024 / 1000
            ("1 MB to KiB", 976.5625),       // 10^6 / 2^10
            ("1 MiB to KB", 1048.576),       // 2^20 / 10^3
            ("1 GiB to MiB", 1024.0),        // 2^30 / 2^20
            ("1 GB to MB", 1000.0),          // 10^9 / 10^6
            ("1 TiB to GB", 1099.511627776), // 2^40 / 10^9
            ("0.5 TB to GB", 500.0),         // 10^12 / 10^9
            ("2 KiB to bits", 16384.0),      // 1024 B/KiB, 8 bits/B
            ("4000 bits to KB", 0.5),        // 8 bits/B, 1000 B/KB
            ("125 ms to s", 0.125),          // 1000 ms/s
            ("1.25 s to ms", 1250.0),        // 1000 ms/s
            ("90 s to min", 1.5),            // 60 s/min
            ("2 min to ms", 120_000.0),      // 60,000 ms/min
            ("45 min to h", 0.75),           // 60 min/h
            ("1.5 h to s", 5400.0),          // 3600 s/h
            ("7200 s to hours", 2.0),        // 3600 s/h
            ("36 h to days", 1.5),           // 24 h/day
            ("1 day to min", 1440.0),        // 24 * 60 min/day
            ("0.5 day to s", 43_200.0),      // 86,400 s/day
            ("2 weeks to days", 14.0),       // 7 days/week
            ("168 h to week", 1.0),          // 7 * 24 h/week
        ];
        for &(query, expected) in cases {
            let actual = conv(query).result;
            let tolerance = 1e-12 * expected.abs().max(1.0);
            assert!(
                (actual - expected).abs() <= tolerance,
                "{query}: got {actual}, expected {expected} ± {tolerance}"
            );
        }
    }

    #[test]
    fn unknown_unit_produces_no_quick_answer() {
        let query = "5 blorks to kg";
        assert!(crate::providers::conversion_item(query).is_none());
        assert!(crate::providers::calculator_item(query).is_none());
    }

    #[test]
    fn length_mass_volume_time() {
        approx(conv("5 km in miles").result, 3.106_855_961_186_669_7);
        approx(conv("100 cm to m").result, 1.0);
        approx(conv("1 lb in kg").result, 0.453_592_37);
        approx(conv("2.5 hours in minutes").result, 150.0);
        approx(conv("1 gal in litres").result, 3.785_411_784);
        approx(conv("3 tsp to tbsp").result, 1.0);
        assert_eq!(conv("5 km in miles").answer_line(), "5 km = 3.10686 mi");
    }

    #[test]
    fn attached_units_grouping_and_prefixes() {
        approx(conv("5km to mi").result, 3.106_855_961_186_669_7);
        approx(conv("1,000 m in km").result, 1.0);
        approx(conv("convert 60 mph to kmh").result, 96.560_64);
        approx(conv("= 72 mph -> kmh").result, 115.872_768);
        approx(conv("10 km/h in m/s").result, 2.777_777_777_8);
    }

    #[test]
    fn temperature_is_affine() {
        approx(conv("100 f to c").result, 37.777_777_777_8);
        approx(conv("0 c in f").result, 32.0);
        approx(conv("-40 c to f").result, -40.0);
        approx(conv("273.15 k in c").result, 0.0);
        assert_eq!(conv("100 °F in °C").answer_line(), "100 °F = 37.77778 °C");
    }

    #[test]
    fn data_decimal_vs_binary_is_explicit() {
        approx(conv("1 gib in mb").result, 1073.741_824);
        approx(conv("1 gb in gib").result, 0.931_322_574_615_478_5);
        approx(conv("8 bit in b").result, 1.0);
        let c = conv("1 GiB in MB");
        assert_eq!(c.answer_line(), "1 GiB = 1,073.74 MB");
        assert!(c.answer_long().contains("gibibytes (binary)"));
        assert!(c.answer_long().contains("megabytes (decimal)"));
    }

    #[test]
    fn speed_area_energy_pressure() {
        approx(conv("60 mph in kmh").result, 96.560_64);
        approx(conv("1 acre in m2").result, 4_046.856_422_4);
        approx(conv("1 kwh in j").result, 3_600_000.0);
        approx(conv("1 atm in kpa").result, 101.325);
        approx(conv("1000 kcal to kj").result, 4_184.0);
    }

    #[test]
    fn non_conversions_stay_search_text() {
        for q in [
            "5 km",               // no target
            "km in miles",        // no number
            "5 km in kg",         // cross-dimension
            "5 dollars in euros", // currency: never fabricated
            "5 usd in eur",
            "hello in world",
            "files in downloads",
            "5 blargs in km", // unknown unit
            "5 km in blargs",
            "in miles",
            "",
            "5.5.5 km in mi",
        ] {
            assert!(parse_conversion(q).is_none(), "{q:?} must not convert");
            assert!(!looks_like_conversion(q));
        }
    }

    #[test]
    fn bounds_and_hostile_input() {
        let long = format!("5 {} in km", "x".repeat(200));
        assert!(parse_conversion(&long).is_none());
        assert!(parse_conversion("5 km\u{7} in mi").is_none());
        assert!(convert(
            f64::NAN,
            lookup_unit("km").unwrap(),
            lookup_unit("mi").unwrap()
        )
        .is_none());
        assert!(convert(
            1e308,
            lookup_unit("km").unwrap(),
            lookup_unit("mm").unwrap()
        )
        .is_none());
    }

    #[test]
    fn lookup_aliases_and_case() {
        assert_eq!(lookup_unit("Kilometres").unwrap().symbol, "km");
        assert_eq!(lookup_unit("°F").unwrap().symbol, "f");
        assert_eq!(lookup_unit(" km / h ").unwrap().symbol, "kmh");
        assert_eq!(lookup_unit("LBS").unwrap().symbol, "lb");
        assert!(lookup_unit("").is_none());
        assert!(lookup_unit("parsecs").is_none());
        // Table integrity: symbols unique, factors positive.
        let mut symbols: Vec<&str> = UNITS.iter().map(|u| u.symbol).collect();
        symbols.sort_unstable();
        symbols.dedup();
        assert_eq!(symbols.len(), UNITS.len());
        assert!(UNITS.iter().all(|u| u.to_base > 0.0));
        // Every alias resolves.
        for (alias, _) in ALIASES {
            assert!(lookup_unit(alias).is_some(), "alias {alias}");
        }
    }

    #[test]
    fn number_formatting() {
        assert_eq!(format_number(0.0), "0");
        assert_eq!(format_number(150.0), "150");
        assert_eq!(format_number(3.106_855_96), "3.10686");
        assert_eq!(format_number(1073.741_824), "1,073.74");
        assert_eq!(format_number(-1234567.5), "-1,234,567.5");
        assert_eq!(format_number(0.000_001_5), "0.000002");
        assert_eq!(format_number(1.5e-9), "1.5e-9");
        assert_eq!(format_number(f64::INFINITY), "unknown");
    }

    #[test]
    fn round_trip_identity() {
        for unit in UNITS {
            let back = convert(42.0, unit, unit).unwrap();
            approx(back, 42.0);
        }
        // There and back again.
        let km = lookup_unit("km").unwrap();
        let mi = lookup_unit("mi").unwrap();
        approx(convert(convert(7.0, km, mi).unwrap(), mi, km).unwrap(), 7.0);
    }
    #[test]
    fn fractions_and_scientific_notation() {
        approx(conv("1/2 inch in mm").result, 12.7);
        approx(conv("3/4 cup in ml").result, 177.441_177_375);
        approx(conv("1.5e3 m in km").result, 1.5);
        approx(conv("2E-2 kg in g").result, 20.0);
        assert!(parse_conversion("1/0 inch in mm").is_none());
        assert!(parse_conversion("1/2/3 inch in mm").is_none());
        assert_eq!(parse_number("1,000.5"), Some(1000.5));
        assert_eq!(parse_number(""), None);
        assert_eq!(parse_number("inf"), None);
    }

    #[test]
    fn inverse_factor_related_and_copy() {
        let c = conv("5 km in miles");
        assert_eq!(c.copy_text(), "3.10686 mi");
        let inv = c.inverse().unwrap();
        approx(inv.result, 5.0);
        assert!(c.factor_line().starts_with("1 km = 0.621371 mi"));
        let rel = c.related(3);
        assert_eq!(rel.len(), 3);
        assert!(rel.iter().all(|r| r.to.dimension == Dimension::Length));
        assert!(rel
            .iter()
            .all(|r| r.to.symbol != "km" && r.to.symbol != "mi"));
        let t = conv("100 f to c");
        assert!(t.factor_line().contains("Celsius"));
        approx(t.inverse().unwrap().result, 100.0);
        assert_eq!(conv("1 GiB in MB").copy_text(), "1,073.74 MB");
    }
}

#[cfg(test)]
mod proof65_tests {
    use super::*;
    #[test]
    fn proof65_unit_grouping_absolute_zero_and_unicode_connector() {
        for q in [
            "1,2 km in m",
            ",5 km in m",
            "5, km in m",
            "1,,000 km in m",
            "1,000.5,0 km in m",
        ] {
            assert!(parse_conversion(q).is_none(), "{q}");
        }
        assert_eq!(parse_number("1,2"), None);
        assert_eq!(parse_number("1,000.5"), Some(1000.5));
        for q in ["-500 c in f", "-1 k in c", "-459.68 f in c", "==5 km in m"] {
            assert!(parse_conversion(q).is_none(), "{q}");
        }
        assert!(parse_conversion("-273.15 c in k").is_some());
        // Lowercasing İ changes byte length; connector indices
        // must stay aligned with the original text (no panic).
        assert!(parse_conversion("İ 5 km in mi").is_none());
        assert!(lookup_unit("°°F").is_none());
    }
}

#[cfg(test)]
mod proof128_tests {
    use super::*;
    fn conv(q: &str) -> Conversion {
        parse_conversion(q).unwrap_or_else(|| panic!("no conversion for {q:?}"))
    }
    #[test]
    fn proof128_inch_connector_ambiguity_and_name_aliases() {
        // "in" is both the inch symbol and a connector word:
        // every connector spelling must still parse.
        for q in [
            "5 in to cm",
            "5 in in cm",
            "5 in as cm",
            "5 in -> cm",
            "5 in \u{2192} cm",
        ] {
            assert!((conv(q).result - 12.7).abs() < 1e-9, "{q}");
        }
        assert!((conv("5 ft in in").result - 60.0).abs() < 1e-9);
        assert!((conv("5 km = mi").result - 3.106_855_961_186_669_7).abs() < 1e-9);
        // Full unit names (the table's own display names) resolve.
        for (q, want) in [
            ("5 fluid ounces in ml", 147.867_647_812_5),
            ("1 imperial gallon in litres", 4.546_09),
            ("1 US gallons in l", 3.785_411_784),
            ("5 square metres in ft2", 53.819_552_312_5),
            ("5 square feet in m2", 0.464_515_2),
            ("10 metres per second in kmh", 36.0),
            ("10 kilometres per hour in mps", 2.777_777_777_8),
            ("5 miles per hour in kmh", 8.046_72),
            ("5 feet per second in mps", 1.524),
            ("5 square kilometres in ha", 500.0),
            ("5 square miles in km2", 12.949_940_551_68),
            ("1 kilowatt-hours in j", 3_600_000.0),
            ("1 kilowatt hours in j", 3_600_000.0),
            ("5 pounds per square inch in kpa", 34.473_786_465_84),
            ("760 millimetres of mercury in atm", 1.0),
            (
                "100 degrees fahrenheit in degrees celsius",
                37.777_777_777_8,
            ),
            ("5 m\u{00b2} in ft\u{00b2}", 53.819_552_312_5),
            ("5 m^2 in ft2", 53.819_552_312_5),
            ("60 km/hr in mph", 37.282_271_534_2),
            ("60 mi/h in kmh", 96.560_64),
        ] {
            assert!(
                (conv(q).result - want).abs() < 1e-6 * want.abs().max(1.0),
                "{q}"
            );
        }
    }
    #[test]
    fn proof128_unicode_space_grouping_and_absolute_zero_clamp() {
        for q in [
            "\u{00a0}5 km in mi",
            "5 km in mi\u{00a0}",
            "5\u{00a0}km in mi",
            "5 k\u{00a0}m in mi",
            "\n5 km in mi",
        ] {
            assert!(parse_conversion(q).is_none(), "{q:?}");
        }
        assert!(lookup_unit("k\u{00a0}m").is_none());
        assert!(lookup_unit("\u{00b0}K").is_none());
        assert!(lookup_unit("k\u{200b}m").is_none());
        // Underscore grouping parity with calc.
        assert!((conv("1_000 m in km").result - 1.0).abs() < 1e-9);
        assert_eq!(parse_number("1_000.5"), Some(1000.5));
        assert_eq!(parse_number("1_00"), None);
        assert_eq!(parse_number("1,000_000"), None);
        assert_eq!(parse_number("0,001"), None);
        // Within tolerance of absolute zero clamps to exactly
        // 0 K, never a negative kelvin answer.
        assert_eq!(conv("-273.1500000001 c in k").result, 0.0);
        assert!(parse_conversion("-273.16 c in k").is_none());
    }
}

#[cfg(test)]
mod chief1541_lane5_tests {
    use super::*;
    #[test]
    fn chief1541_grouped_scientific_and_spaced_fraction() {
        // Grouping + exponent composes, as in calc.
        assert_eq!(parse_number("1,000e3"), Some(1_000_000.0));
        assert_eq!(parse_number("1_000e-3"), Some(1.0));
        let c = parse_conversion("1,000e3 m in km").unwrap();
        assert!((c.result - 1_000.0).abs() < 1e-9);
        // Spaced fraction sides parse (each side is trimmed
        // for grouping, so the value parse must agree).
        assert_eq!(parse_number("1 / 2"), Some(0.5));
        assert_eq!(parse_number("1,000 / 4"), Some(250.0));
        // Still rejected: bad grouping with exponent, zero den.
        assert_eq!(parse_number("1,00e3"), None);
        assert_eq!(parse_number("1 / 0"), None);
        assert_eq!(parse_number("1e"), None);
    }
}

#[cfg(test)]
mod chief1641_lane5_tests {
    use super::*;
    fn conv(q: &str) -> Conversion {
        parse_conversion(q).unwrap_or_else(|| panic!("no conversion for {q:?}"))
    }
    /// Issue #822 reference suite. Factors are the exact
    /// definitions in NIST SP 811 (inch 25.4 mm, pound
    /// 0.45359237 kg, US gallon 231 in^3, nautical mile
    /// 1852 m, atmosphere 101325 Pa) and IEC 80000-13 for
    /// KiB/MiB/GiB vs decimal KB/MB/GB. Tolerance is relative
    /// 1e-9: every factor here is exact in decimal, so only
    /// f64 rounding may differ.
    #[test]
    fn chief1641_reference_values_60_plus() {
        let cases: &[(&str, f64)] = &[
            // Length (NIST: 1 in = 25.4 mm exactly).
            ("1 in in mm", 25.4),
            ("1 ft in in", 12.0),
            ("1 yd in m", 0.9144),
            ("1 mi in km", 1.609344),
            ("1 nmi in km", 1.852),
            ("100 cm in in", 39.37007874015748),
            ("1 km in ft", 3280.839895013123),
            ("2.54 cm in in", 1.0),
            ("1 m in mm", 1000.0),
            ("5 km in mi", 3.1068559611866697),
            // Mass (NIST: 1 lb = 0.45359237 kg exactly).
            ("1 lb in oz", 16.0),
            ("1 st in lb", 14.0),
            ("1 oz in g", 28.349523125),
            ("1 kg in lb", 2.2046226218487757),
            ("1 t in kg", 1000.0),
            ("500 mg in g", 0.5),
            ("1 short ton in kg", 907.18474),   // 2000 lb
            ("1 long ton in kg", 1016.0469088), // 2240 lb
            ("1 metric ton in lb", 2204.6226218487757),
            ("16 oz in lb", 1.0),
            // Temperature offsets, pinned explicitly.
            ("32 f in c", 0.0),
            ("212 f in c", 100.0),
            ("-40 f in c", -40.0),
            ("0 c in k", 273.15),
            ("100 c in f", 212.0),
            ("0 k in c", -273.15),
            ("0 k in f", -459.67),
            ("273.15 k in f", 32.0),
            ("310.15 k in c", 37.0),
            ("98.6 f in c", 37.0),
            // Data: decimal vs binary, pinned explicitly.
            ("1 kb in b", 1000.0),
            ("1 kib in b", 1024.0),
            ("1 mb in mib", 0.95367431640625),
            ("1 gib in gb", 1.073741824),
            ("1 tb in tib", 0.9094947017729282),
            ("8 bit in b", 1.0),
            ("1 b in bit", 8.0),
            ("1024 kib in mib", 1.0),
            ("1000 kb in mb", 1.0),
            ("1 gb in mb", 1000.0),
            // Time (year = Julian year, 365.25 d, as labelled).
            ("1 h in s", 3600.0),
            ("1 min in s", 60.0),
            ("1 day in min", 1440.0),
            ("1 week in h", 168.0),
            ("1 year in day", 365.25),
            ("1500 ms in s", 1.5),
            ("2.5 h in min", 150.0),
            ("90 min in h", 1.5),
            // Volume (US gallon = 231 in^3 = 3.785411784 l).
            ("1 gal in floz", 128.0),
            ("1 cup in tbsp", 16.0),
            ("1 tbsp in tsp", 3.0),
            ("1 galuk in l", 4.54609),
            ("1 floz in ml", 29.5735295625),
            ("1 l in ml", 1000.0),
            // Speed / area / energy / pressure.
            ("60 mph in kmh", 96.56064),
            ("1 kn in kmh", 1.852),
            ("10 mps in kmh", 36.0),
            ("1 ha in acre", 2.471053814671653),
            ("1 mi2 in km2", 2.589988110336),
            ("1 kwh in kj", 3600.0),
            ("1 kcal in kj", 4.184), // thermochemical
            ("1 atm in pa", 101325.0),
            ("1 bar in kpa", 100.0),
            ("1 psi in kpa", 6.894757293168),
            // Conventional mmHg (133.322387415 Pa) is not the
            // torr (101325/760 Pa): 760 mmHg is 1.00000014 atm.
            ("760 mmhg in atm", 1.0000001424663214),
        ];
        assert!(cases.len() >= 60, "only {} cases", cases.len());
        for (q, want) in cases {
            let got = conv(q).result;
            assert!(
                (got - want).abs() <= 1e-9 * want.abs().max(1.0),
                "{q}: got {got}, want {want}"
            );
        }
    }
    #[test]
    fn chief1641_ambiguous_and_nonsense_yield_no_answer() {
        for q in [
            "5 blorks to kg", // issue #822's nonsense case
            "5 blorks in blorks",
            "1 ton in kg", // short/long/metric differ: refuse
            "2 tons in lb",
            "5 km in seconds",
            "100 c in km",
            "1 kb in kibibits",
            "-500 f in k", // below absolute zero
        ] {
            assert!(parse_conversion(q).is_none(), "{q}");
        }
        // The disambiguated spellings do answer.
        assert!((conv("1 us ton in lb").result - 2000.0).abs() < 1e-9);
        assert!((conv("1 uk ton in lb").result - 2240.0).abs() < 1e-9);
    }
    #[test]
    fn chief1641_compound_and_spaced_fraction() {
        // 5 ft 6 in = 66 in = 167.64 cm exactly.
        assert!((conv("5 ft 6 in in cm").result - 167.64).abs() < 1e-9);
        assert!((conv("5ft6in to cm").result - 167.64).abs() < 1e-9);
        assert!((conv("-5 ft 6 in in cm").result + 167.64).abs() < 1e-9);
        assert!((conv("1 h 30 min in minutes").result - 90.0).abs() < 1e-9);
        assert!((conv("1 h 30 min 30 s in s").result - 5430.0).abs() < 1e-9);
        assert!((conv("2 lb 4 oz in oz").result - 36.0).abs() < 1e-9);
        assert!((conv("1 m 50 cm in cm").result - 150.0).abs() < 1e-9);
        // Not compound measures: ascending, repeated, mixed
        // dimension, temperature, four terms, dangling number.
        for q in [
            "6 in 5 ft in cm",
            "5 ft 6 ft in cm",
            "5 ft 6 kg in cm",
            "1 h 30 min 30 s 5 ms in s",
            "5 ft 6 in cm",
            "5 6 in cm",
        ] {
            assert!(parse_conversion(q).is_none(), "{q}");
        }
        // Spaced fractions parse in queries, as parse_number
        // already allowed standalone.
        assert!((conv("1 / 2 inch in mm").result - 12.7).abs() < 1e-9);
        assert!((conv("3 / 4 cup in ml").result - 177.441177375).abs() < 1e-9);
        assert!(parse_conversion("1 / 0 inch in mm").is_none());
        assert!(parse_conversion("1 / 2 / 3 inch in mm").is_none());
    }
}
