//! Unit conversion and programmer-mode integer math.
//!
//! Linear categories convert through a base unit factor.
//! Temperature is affine (offset + scale) and handled specially.
//! There is deliberately no currency category: live exchange
//! rates need a network service, and inventing rates would be
//! dishonest. The UI labels that limit.

#[derive(Clone, Copy, Debug)]
pub struct Unit {
    pub name: &'static str,
    pub symbol: &'static str,
    /// Multiplier to the category base unit (unused for temperature).
    pub to_base: f64,
}

#[derive(Clone, Copy, Debug)]
pub struct Category {
    pub name: &'static str,
    pub units: &'static [Unit],
}

const fn u(name: &'static str, symbol: &'static str, to_base: f64) -> Unit {
    Unit {
        name,
        symbol,
        to_base,
    }
}

pub const CATEGORIES: &[Category] = &[
    Category {
        name: "Length",
        units: &[
            u("Millimetre", "mm", 0.001),
            u("Centimetre", "cm", 0.01),
            u("Metre", "m", 1.0),
            u("Kilometre", "km", 1000.0),
            u("Inch", "in", 0.0254),
            u("Foot", "ft", 0.3048),
            u("Yard", "yd", 0.9144),
            u("Mile", "mi", 1609.344),
            u("Nautical mile", "nmi", 1852.0),
            // Appended after the original units so existing unit
            // indices (UI defaults) keep their meaning.
            u("Micrometre", "µm", 0.000_001),
            u("Astronomical unit", "au", 149_597_870_700.0),
            u("Light-year", "ly", 9_460_730_472_580_800.0),
            u("Nanometre", "nm", 0.000_000_001),
            u("Parsec", "pc", 3.085_677_581_491_367_3e16),
        ],
    },
    Category {
        name: "Mass",
        units: &[
            u("Milligram", "mg", 0.000_001),
            u("Gram", "g", 0.001),
            u("Kilogram", "kg", 1.0),
            u("Tonne", "t", 1000.0),
            u("Ounce", "oz", 0.028_349_523_125),
            u("Pound", "lb", 0.453_592_37),
            u("Stone", "st", 6.350_293_18),
            u("Microgram", "µg", 0.000_000_001),
            u("Carat", "ct", 0.000_2),
            u("Troy ounce", "ozt", 0.031_103_476_8),
            u("Short ton (US)", "ton", 907.184_74),
            u("Long ton (UK)", "long ton", 1016.046_908_8),
            u("Grain", "gr", 0.000_064_798_91),
        ],
    },
    Category {
        name: "Temperature",
        units: &[
            u("Celsius", "°C", 1.0),
            u("Fahrenheit", "°F", 1.0),
            u("Kelvin", "K", 1.0),
            u("Rankine", "°R", 1.0),
        ],
    },
    Category {
        name: "Area",
        units: &[
            u("Square metre", "m²", 1.0),
            u("Square kilometre", "km²", 1_000_000.0),
            u("Hectare", "ha", 10_000.0),
            u("Acre", "ac", 4046.856_422_4),
            u("Square foot", "ft²", 0.092_903_04),
            u("Square mile", "mi²", 2_589_988.110_336),
            u("Square centimetre", "cm²", 0.000_1),
            u("Square inch", "in²", 0.000_645_16),
            u("Square yard", "yd²", 0.836_127_36),
        ],
    },
    Category {
        name: "Volume",
        units: &[
            u("Millilitre", "ml", 0.001),
            u("Litre", "l", 1.0),
            u("Cubic metre", "m³", 1000.0),
            u("US gallon", "gal", 3.785_411_784),
            u("US fluid ounce", "fl oz", 0.029_573_529_562_5),
            u("Imperial gallon", "imp gal", 4.546_09),
            u("Cubic centimetre", "cm³", 0.001),
            u("Cubic foot", "ft³", 28.316_846_592),
            u("US cup", "cup", 0.236_588_236_5),
            u("US pint", "pt", 0.473_176_473),
            u("Tablespoon (US)", "tbsp", 0.014_786_764_781_25),
            u("Teaspoon (US)", "tsp", 0.004_928_921_593_75),
            u("US quart", "qt", 0.946_352_946),
            u("Imperial pint", "imp pt", 0.568_261_25),
            u("Imperial fluid ounce", "imp fl oz", 0.028_413_062_5),
        ],
    },
    Category {
        name: "Speed",
        units: &[
            u("Metre / second", "m/s", 1.0),
            u("Kilometre / hour", "km/h", 1.0 / 3.6),
            u("Mile / hour", "mph", 0.447_04),
            u("Knot", "kn", 1852.0 / 3600.0),
            u("Foot / second", "ft/s", 0.3048),
            u("Mach (sea level)", "Mach", 340.29),
        ],
    },
    Category {
        name: "Data",
        units: &[
            u("Bit", "bit", 0.125),
            u("Byte", "B", 1.0),
            u("Kilobyte", "KB", 1_000.0),
            u("Megabyte", "MB", 1_000_000.0),
            u("Gigabyte", "GB", 1_000_000_000.0),
            u("Terabyte", "TB", 1_000_000_000_000.0),
            u("Kibibyte", "KiB", 1024.0),
            u("Mebibyte", "MiB", 1_048_576.0),
            u("Gibibyte", "GiB", 1_073_741_824.0),
            u("Petabyte", "PB", 1_000_000_000_000_000.0),
            u("Tebibyte", "TiB", 1_099_511_627_776.0),
            u("Megabit", "Mbit", 125_000.0),
            u("Gigabit", "Gbit", 125_000_000.0),
            u("Kilobit", "kbit", 125.0),
            u("Terabit", "Tbit", 125_000_000_000.0),
            u("Exabyte", "EB", 1_000_000_000_000_000_000.0),
            u("Pebibyte", "PiB", 1_125_899_906_842_624.0),
        ],
    },
    Category {
        name: "Time",
        units: &[
            u("Millisecond", "ms", 0.001),
            u("Second", "s", 1.0),
            u("Minute", "min", 60.0),
            u("Hour", "h", 3600.0),
            u("Day", "d", 86_400.0),
            u("Week", "wk", 604_800.0),
            u("Year (365.25 d)", "yr", 31_557_600.0),
            u("Microsecond", "µs", 0.000_001),
            u("Nanosecond", "ns", 0.000_000_001),
        ],
    },
    Category {
        name: "Energy",
        units: &[
            u("Joule", "J", 1.0),
            u("Kilojoule", "kJ", 1000.0),
            u("Calorie", "cal", 4.184),
            u("Kilocalorie", "kcal", 4184.0),
            u("Watt-hour", "Wh", 3600.0),
            u("Kilowatt-hour", "kWh", 3_600_000.0),
            u("BTU", "BTU", 1055.055_852_62),
            u("Electronvolt", "eV", 1.602_176_634e-19),
            u("Foot-pound", "ft·lbf", 1.355_817_948_331_400_4),
        ],
    },
    Category {
        name: "Pressure",
        units: &[
            u("Pascal", "Pa", 1.0),
            u("Kilopascal", "kPa", 1000.0),
            u("Bar", "bar", 100_000.0),
            u("Atmosphere", "atm", 101_325.0),
            u("Pounds / sq inch", "psi", 6894.757_293_168_362),
            u("Millimetre of mercury", "mmHg", 133.322_387_415),
            u("Torr", "Torr", 133.322_368_421_052_63),
            // Conventional mercury column: 25.4 mmHg exactly.
            u("Inch of mercury", "inHg", 3386.388_640_341),
            u("Megapascal", "MPa", 1_000_000.0),
            u("Hectopascal", "hPa", 100.0),
            u("Millibar", "mbar", 100.0),
        ],
    },
    Category {
        name: "Power",
        units: &[
            u("Watt", "W", 1.0),
            u("Kilowatt", "kW", 1000.0),
            u("Horsepower", "hp", 745.699_871_582_270_2),
            u("BTU / hour", "BTU/h", 0.293_071_070_172_222_2),
            u("Megawatt", "MW", 1_000_000.0),
            u("Metric horsepower", "PS", 735.498_75),
        ],
    },
    Category {
        name: "Force",
        units: &[
            u("Newton", "N", 1.0),
            u("Kilonewton", "kN", 1000.0),
            u("Pound-force", "lbf", 4.448_221_615_260_5),
            u("Kilogram-force", "kgf", 9.806_65),
            u("Dyne", "dyn", 0.000_01),
            u("Kip", "kip", 4448.221_615_260_5),
        ],
    },
    Category {
        name: "Angle",
        units: &[
            u("Degree", "deg", 1.0),
            u("Radian", "rad", 57.295_779_513_082_32),
            u("Gradian", "grad", 0.9),
            u("Turn", "turn", 360.0),
            u("Arcminute", "arcmin", 1.0 / 60.0),
            u("Arcsecond", "arcsec", 1.0 / 3600.0),
            u("Milliradian", "mrad", 0.057_295_779_513_082_32),
        ],
    },
    Category {
        name: "Frequency",
        // Base unit hertz; rpm is revolutions per minute, so
        // 1 rpm = 1/60 Hz exactly.
        units: &[
            u("Hertz", "Hz", 1.0),
            u("Kilohertz", "kHz", 1_000.0),
            u("Megahertz", "MHz", 1_000_000.0),
            u("Gigahertz", "GHz", 1_000_000_000.0),
            u("Terahertz", "THz", 1_000_000_000_000.0),
            u("Revolutions / minute", "rpm", 1.0 / 60.0),
        ],
    },
    Category {
        name: "Fuel economy",
        // Stored as litres per 100 km is reciprocal, so this
        // category is handled specially in convert() like
        // temperature; to_base is unused here.
        units: &[
            u("Litres / 100 km", "l/100km", 1.0),
            u("Miles / US gallon", "mpg", 1.0),
            u("Miles / imperial gallon", "mpg imp", 1.0),
            u("Kilometres / litre", "km/l", 1.0),
        ],
    },
    // Categories appended after the original fifteen so
    // existing category indices (persisted UI state) keep
    // their meaning.
    Category {
        name: "Torque",
        units: &[
            u("Newton metre", "N·m", 1.0),
            u("Pound-foot", "lbf·ft", 1.355_817_948_331_400_4),
            u("Kilogram-force metre", "kgf·m", 9.806_65),
            u("Dyne centimetre", "dyn·cm", 0.000_000_1),
            u("Ounce-force inch", "ozf·in", 0.007_061_551_814_226_043_5),
        ],
    },
    Category {
        name: "Acceleration",
        units: &[
            u("Metre / second²", "m/s²", 1.0),
            u("Standard gravity", "g0", 9.806_65),
            u("Foot / second²", "ft/s²", 0.3048),
            u("Kilometre / hour / second", "km/h/s", 1.0 / 3.6),
            u("Gal (cm/s²)", "cm/s²", 0.01),
        ],
    },
    Category {
        name: "Density",
        units: &[
            u("Kilogram / cubic metre", "kg/m³", 1.0),
            u("Gram / cubic centimetre", "g/cm³", 1000.0),
            u("Gram / millilitre", "g/ml", 1000.0),
            u("Pound / cubic foot", "lb/ft³", 16.018_463_373_960_138),
            u("Pound / US gallon", "lb/gal", 119.826_427_316_896_63),
        ],
    },
    Category {
        name: "Data rate",
        units: &[
            u("Bit / second", "bit/s", 1.0),
            u("Kilobit / second", "kbit/s", 1_000.0),
            u("Megabit / second", "Mbit/s", 1_000_000.0),
            u("Gigabit / second", "Gbit/s", 1_000_000_000.0),
            u("Byte / second", "B/s", 8.0),
            u("Kilobyte / second", "KB/s", 8_000.0),
            u("Megabyte / second", "MB/s", 8_000_000.0),
            u("Gibibyte / second", "GiB/s", 8_589_934_592.0),
        ],
    },
    Category {
        name: "Voltage",
        units: &[
            u("Volt", "V", 1.0),
            u("Millivolt", "mV", 0.001),
            u("Kilovolt", "kV", 1000.0),
            u("Microvolt", "µV", 0.000_001),
        ],
    },
    Category {
        name: "Current",
        units: &[
            u("Ampere", "A", 1.0),
            u("Milliampere", "mA", 0.001),
            u("Microampere", "µA", 0.000_001),
            u("Kiloampere", "kA", 1000.0),
        ],
    },
    Category {
        name: "Resistance",
        units: &[
            u("Ohm", "Ω", 1.0),
            u("Milliohm", "mΩ", 0.001),
            u("Kiloohm", "kΩ", 1000.0),
            u("Megaohm", "MΩ", 1_000_000.0),
        ],
    },
    Category {
        name: "Capacitance",
        units: &[
            u("Farad", "F", 1.0),
            u("Millifarad", "mF", 0.001),
            u("Microfarad", "µF", 0.000_001),
            u("Nanofarad", "nF", 0.000_000_001),
            u("Picofarad", "pF", 0.000_000_000_001),
        ],
    },
    // Appended after the original categories so existing
    // category indices (UI defaults) keep their meaning.
    Category {
        name: "Flow rate",
        units: &[
            u("Cubic metre / second", "m³/s", 1.0),
            u("Litre / second", "l/s", 0.001),
            u("Litre / minute", "l/min", 0.001 / 60.0),
            u("Cubic metre / hour", "m³/h", 1.0 / 3600.0),
            u("US gallon / minute", "gal/min", 0.003_785_411_784 / 60.0),
            u("Cubic foot / second", "ft³/s", 0.028_316_846_592),
            u("Cubic foot / minute", "ft³/min", 0.028_316_846_592 / 60.0),
        ],
    },
    Category {
        name: "Illuminance",
        units: &[
            u("Lux", "lx", 1.0),
            u("Kilolux", "klx", 1000.0),
            u("Millilux", "mlx", 0.001),
            // 1 foot-candle = 1 lm/ft² = 10.7639... lx exactly
            // through the exact foot.
            u("Foot-candle", "fc", 1.0 / (0.3048 * 0.3048)),
            u("Phot", "ph", 10_000.0),
        ],
    },
    Category {
        name: "Luminous flux",
        units: &[
            u("Lumen", "lm", 1.0),
            u("Kilolumen", "klm", 1000.0),
            u("Millilumen", "mlm", 0.001),
        ],
    },
    Category {
        name: "Dynamic viscosity",
        units: &[
            u("Pascal-second", "Pa·s", 1.0),
            u("Millipascal-second", "mPa·s", 0.001),
            u("Poise", "P", 0.1),
            u("Centipoise", "cP", 0.001),
        ],
    },
    Category {
        name: "Kinematic viscosity",
        units: &[
            u("Square metre / second", "m²/s", 1.0),
            u("Square millimetre / second", "mm²/s", 0.000_001),
            // No plain Stokes: its symbol St would collide
            // with the stone (st) in typed quantities.
            u("Centistokes", "cSt", 0.000_001),
        ],
    },
    // Leap-6 categories, appended so existing category indices
    // (persisted UI state) keep their meaning. Bare single-letter
    // symbols that already meant something else in typed
    // quantities (C = Celsius, S = second, G = gram, H = hour,
    // T = tonne) keep their old reading in `parse_quantity`;
    // those units are reached by name or prefixed symbol.
    Category {
        name: "Electric charge",
        units: &[
            u("Coulomb", "C", 1.0),
            u("Ampere-hour", "Ah", 3600.0),
            u("Milliampere-hour", "mAh", 3.6),
            u("Millicoulomb", "mC", 0.001),
            u("Microcoulomb", "µC", 0.000_001),
            // Historical fixed-permeability convention: 1/(10c) coulombs.
            u("Statcoulomb", "statC", 3.335_640_951_981_520_7e-10),
        ],
    },
    Category {
        name: "Magnetic flux",
        units: &[
            u("Weber", "Wb", 1.0),
            u("Milliweber", "mWb", 0.001),
            u("Maxwell", "Mx", 0.000_000_01),
        ],
    },
    Category {
        name: "Magnetic field",
        units: &[
            u("Tesla", "T", 1.0),
            u("Millitesla", "mT", 0.001),
            u("Microtesla", "µT", 0.000_001),
            u("Nanotesla", "nT", 0.000_000_001),
            u("Gauss", "G", 0.000_1),
        ],
    },
    Category {
        name: "Inductance",
        units: &[
            u("Henry", "H", 1.0),
            u("Millihenry", "mH", 0.001),
            u("Microhenry", "µH", 0.000_001),
            u("Nanohenry", "nH", 0.000_000_001),
        ],
    },
    Category {
        name: "Conductance",
        units: &[
            u("Siemens", "S", 1.0),
            u("Millisiemens", "mS", 0.001),
            u("Microsiemens", "µS", 0.000_001),
            u("Nanosiemens", "nS", 0.000_000_001),
        ],
    },
    Category {
        name: "Luminous intensity",
        units: &[
            u("Candela", "cd", 1.0),
            u("Millicandela", "mcd", 0.001),
            u("Kilocandela", "kcd", 1000.0),
        ],
    },
    Category {
        name: "Radiation activity",
        units: &[
            u("Becquerel", "Bq", 1.0),
            u("Kilobecquerel", "kBq", 1000.0),
            u("Megabecquerel", "MBq", 1_000_000.0),
            u("Gigabecquerel", "GBq", 1_000_000_000.0),
            u("Curie", "Ci", 37_000_000_000.0),
            u("Millicurie", "mCi", 37_000_000.0),
            u("Microcurie", "µCi", 37_000.0),
            u("Disintegrations / minute", "dpm", 1.0 / 60.0),
        ],
    },
    Category {
        name: "Absorbed dose",
        units: &[
            u("Gray", "Gy", 1.0),
            u("Milligray", "mGy", 0.001),
            u("Centigray", "cGy", 0.01),
            u("Kilogray", "kGy", 1000.0),
        ],
    },
    Category {
        name: "Equivalent dose",
        units: &[
            u("Sievert", "Sv", 1.0),
            u("Millisievert", "mSv", 0.001),
            u("Microsievert", "µSv", 0.000_001),
            u("Rem", "rem", 0.01),
        ],
    },
];

pub fn category(name: &str) -> Option<&'static Category> {
    CATEGORIES
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(name))
}

/// Absolute-zero coordinates in each scale. Compare in the input
/// scale so rounding through an offset cannot admit subzero inputs.
fn absolute_zero(symbol: &str) -> Option<f64> {
    match symbol {
        "°C" => Some(-273.15),
        "°F" => Some(-459.67),
        "K" | "°R" => Some(0.0),
        _ => None,
    }
}

fn temperature_convert(value: f64, from: &str, to: &str) -> Option<f64> {
    let source_zero = absolute_zero(from)?;
    let target_zero = absolute_zero(to)?;
    if value < source_zero {
        return None;
    }
    if from == to {
        return Some(value);
    }
    if value == source_zero {
        return Some(target_zero);
    }

    // Work directly between scales. Routing K through °C and back
    // would discard small absolute temperatures, and routing °F
    // through °C would rescale a value that only needs an offset in °R.
    let result = match (from, to) {
        ("°C", "°F") => value.mul_add(1.8, 32.0),
        ("°C", "K") => value + 273.15,
        ("°C", "°R") => (value + 273.15) * 1.8,
        ("°F", "°C") => (value - 32.0) / 1.8,
        ("°F", "K") => (value + 459.67) / 1.8,
        ("°F", "°R") => value + 459.67,
        ("K", "°C") => value - 273.15,
        ("K", "°F") => value.mul_add(1.8, -459.67),
        ("K", "°R") => value * 1.8,
        ("°R", "°C") => value / 1.8 - 273.15,
        ("°R", "°F") => value - 459.67,
        ("°R", "K") => value / 1.8,
        _ => return None,
    };

    // The source passed the domain check. Prevent offset rounding
    // from putting the result below the destination minimum.
    result.is_finite().then(|| result.max(target_zero))
}

/// Convert a temperature *difference* (a 10 °C rise is an
/// 18 °F rise, not 50 °F): scale only, no offset, no
/// absolute-zero refusal (a difference may be negative).
/// Symbols are the Temperature category's.
pub fn convert_temperature_difference(value: f64, from: &str, to: &str) -> Option<f64> {
    if !value.is_finite() {
        return None;
    }
    let scale = |symbol: &str| match symbol {
        "°C" | "K" => Some(1.0),
        "°F" | "°R" => Some(5.0 / 9.0),
        _ => None,
    };
    let (from_scale, to_scale) = (scale(from)?, scale(to)?);
    // Equal scales are the identity, exactly: routing
    // f64::MAX through *5/9 / (5/9) landed an ulp short.
    if from_scale == to_scale {
        return Some(value);
    }
    let result = value * from_scale / to_scale;
    result.is_finite().then_some(result)
}

/// Convert within a category by unit indices. Returns `None`
/// for out-of-range indices, a non-finite value, a temperature
/// below absolute zero, non-positive fuel economy, or a result
/// that overflows the finite `f64` range. A fuel economy that
/// underflows to zero is also undefined.
pub fn convert(cat: &Category, value: f64, from: usize, to: usize) -> Option<f64> {
    let f = cat.units.get(from)?;
    let t = cat.units.get(to)?;
    if !value.is_finite() {
        return None;
    }
    // Struct-literal categories bypass the catalogue: a
    // non-positive/non-finite factor or an unknown temperature
    // symbol is forged, not a unit. (Fuel symbols are checked
    // by `fuel_convert` itself.)
    if cat.name.eq_ignore_ascii_case("Temperature") {
        if !matches!(f.symbol, "°C" | "°F" | "K" | "°R")
            || !matches!(t.symbol, "°C" | "°F" | "K" | "°R")
        {
            return None;
        }
    } else if cat.name.eq_ignore_ascii_case("Fuel economy") {
        // Identity included: a forged fuel unit must not
        // convert to itself just because from == to.
        if !matches!(f.symbol, "l/100km" | "mpg" | "mpg imp" | "km/l")
            || !matches!(t.symbol, "l/100km" | "mpg" | "mpg imp" | "km/l")
        {
            return None;
        }
    } else if !(f.to_base.is_finite()
        && f.to_base > 0.0
        && t.to_base.is_finite()
        && t.to_base > 0.0)
    {
        return None;
    }
    if from == to {
        // Identity is exact and must not overflow through
        // the affine/reciprocal route (f64::MAX °F to °F),
        // but the domain refusals still apply.
        if cat.name.eq_ignore_ascii_case("Temperature")
            && !temperature_ok(to_celsius(value, f.symbol))
        {
            return None;
        }
        if cat.name.eq_ignore_ascii_case("Fuel economy") && value <= 0.0 {
            return None;
        }
        return Some(value);
    }
    let result = if cat.name.eq_ignore_ascii_case("Temperature") {
        let celsius = to_celsius(value, f.symbol);
        if !temperature_ok(celsius) {
            return None;
        }
        // Clamp the tolerance hair so 0 K never prints as -0 K
        // or a tiny negative Rankine.
        from_celsius(celsius.max(ABSOLUTE_ZERO_C), t.symbol)
    } else if cat.name.eq_ignore_ascii_case("Fuel economy") {
        fuel_convert(value, f.symbol, t.symbol)?
    match cat.name {
        "Temperature" => return temperature_convert(value, f.symbol, t.symbol),
        "Fuel economy" => return fuel_convert(value, f.symbol, t.symbol),
        _ => {}
    // Struct-literal categories bypass the catalog. Check the
    // factors before granting an identity conversion.
    if !(f.to_base.is_finite() && f.to_base > 0.0 && t.to_base.is_finite() && t.to_base > 0.0) {
    // Divide before multiplying when the target unit is the
    // larger one, so e.g. 1e308 mm -> km stays finite
    // instead of overflowing through the base unit.
    let result = if t.to_base > f.to_base {
        value / (t.to_base / f.to_base)
    } else {
        value * (f.to_base / t.to_base)
    };
    result.is_finite().then_some(result)
}

/// Caller text echoed into an error, bounded: a hostile
/// 100 MB unit/category name must not become a 100 MB error
/// string. Real names are far shorter than the cap.
fn echo_bounded(text: &str) -> String {
    const MAX_ECHO_CHARS: usize = 64;
    let mut out: String = text.chars().take(MAX_ECHO_CHARS).collect();
    if text.chars().count() > MAX_ECHO_CHARS {
        out.push_str("...");
    }
    out
}

/// Normalise a typed unit for matching: case, spacing,
/// hyphens, abbreviation periods, the Greek mu vs micro sign,
/// and degree prefixes (`degrees Fahrenheit`, `°F`, `deg F`)
/// all fold to one form. A bare `°` means angle degrees.
fn normalize_unit(want: &str) -> String {
    let lowered = want.trim().to_lowercase().replace('μ', "µ");
    let mut s: String = lowered
        .chars()
        .map(|c| match c {
            '-' | '·' | '(' | ')' => ' ',
            '.' => '\0',
            _ => c,
        })
        .filter(|c| *c != '\0')
        .collect();
    s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s == "°" {
        return "deg".into();
    }
    for prefix in ["degrees ", "degree ", "deg ", "° ", "°"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            if !rest.is_empty() {
                s = rest.to_string();
                break;
            }
        }
    }
    s
}

/// Singular candidates for a normalised unit: `feet` is handled
/// by the alias table, but regular plurals (`metres`, `inches`,
/// `lbs`, `hrs`) fold here.
fn singular_forms(want: &str) -> Vec<String> {
    let mut forms = vec![want.to_string()];
    if let Some(stem) = want.strip_suffix("ies") {
        forms.push(format!("{stem}y"));
    }
    if let Some(stem) = want.strip_suffix("es") {
        forms.push(stem.to_string());
    }
    if let Some(stem) = want.strip_suffix('s') {
        forms.push(stem.to_string());
    }
    forms
}

fn unit_matches(unit: &Unit, want_norm: &str) -> bool {
    let symbol = normalize_unit(unit.symbol);
    let name = normalize_unit(unit.name);
    singular_forms(want_norm)
        .iter()
        .any(|form| form == &symbol || form == &name)
}

/// Typed aliases that are not a unit's name or symbol: US
/// spellings, irregular plurals, ASCII fallbacks for symbols
/// with superscripts/micro signs, and common abbreviations.
/// (alias, category, canonical symbol). Matching is
/// case-insensitive, so `MB` and `mb` both mean megabyte;
/// megabit is spelled `Mbit` to stay distinct.
const UNIT_ALIASES: &[(&str, &str, &str)] = &[
    ("meter", "Length", "m"),
    ("meters", "Length", "m"),
    ("millimeter", "Length", "mm"),
    ("millimeters", "Length", "mm"),
    ("centimeter", "Length", "cm"),
    ("centimeters", "Length", "cm"),
    ("kilometer", "Length", "km"),
    ("kilometers", "Length", "km"),
    ("micrometer", "Length", "µm"),
    ("micrometers", "Length", "µm"),
    ("micron", "Length", "µm"),
    ("microns", "Length", "µm"),
    ("um", "Length", "µm"),
    ("feet", "Length", "ft"),
    ("foot", "Length", "ft"),
    ("'", "Length", "ft"),
    ("inches", "Length", "in"),
    ("\"", "Length", "in"),
    ("light year", "Length", "ly"),
    ("light years", "Length", "ly"),
    ("lightyear", "Length", "ly"),
    ("astronomical units", "Length", "au"),
    ("ug", "Mass", "µg"),
    ("mcg", "Mass", "µg"),
    ("metric ton", "Mass", "t"),
    ("metric tons", "Mass", "t"),
    ("lbs", "Mass", "lb"),
    ("short ton", "Mass", "ton"),
    ("us ton", "Mass", "ton"),
    ("c", "Temperature", "°C"),
    ("centigrade", "Temperature", "°C"),
    ("f", "Temperature", "°F"),
    ("k", "Temperature", "K"),
    ("r", "Temperature", "°R"),
    ("m2", "Area", "m²"),
    ("sq m", "Area", "m²"),
    ("square meter", "Area", "m²"),
    ("square meters", "Area", "m²"),
    ("km2", "Area", "km²"),
    ("sq km", "Area", "km²"),
    ("square kilometer", "Area", "km²"),
    ("square kilometers", "Area", "km²"),
    ("cm2", "Area", "cm²"),
    ("sq cm", "Area", "cm²"),
    ("square centimeter", "Area", "cm²"),
    ("square centimeters", "Area", "cm²"),
    ("in2", "Area", "in²"),
    ("sq in", "Area", "in²"),
    ("square inches", "Area", "in²"),
    ("ft2", "Area", "ft²"),
    ("sq ft", "Area", "ft²"),
    ("square feet", "Area", "ft²"),
    ("yd2", "Area", "yd²"),
    ("sq yd", "Area", "yd²"),
    ("square yards", "Area", "yd²"),
    ("mi2", "Area", "mi²"),
    ("sq mi", "Area", "mi²"),
    ("square miles", "Area", "mi²"),
    ("liter", "Volume", "l"),
    ("liters", "Volume", "l"),
    ("ltr", "Volume", "l"),
    ("milliliter", "Volume", "ml"),
    ("milliliters", "Volume", "ml"),
    ("cc", "Volume", "cm³"),
    ("cm3", "Volume", "cm³"),
    ("cubic centimeter", "Volume", "cm³"),
    ("cubic centimeters", "Volume", "cm³"),
    ("m3", "Volume", "m³"),
    ("cubic meter", "Volume", "m³"),
    ("cubic meters", "Volume", "m³"),
    ("ft3", "Volume", "ft³"),
    ("cubic feet", "Volume", "ft³"),
    ("gallon", "Volume", "gal"),
    ("gallons", "Volume", "gal"),
    ("fluid ounce", "Volume", "fl oz"),
    ("fluid ounces", "Volume", "fl oz"),
    ("floz", "Volume", "fl oz"),
    ("tablespoon", "Volume", "tbsp"),
    ("tablespoons", "Volume", "tbsp"),
    ("teaspoon", "Volume", "tsp"),
    ("teaspoons", "Volume", "tsp"),
    ("kph", "Speed", "km/h"),
    ("km/hr", "Speed", "km/h"),
    ("kmph", "Speed", "km/h"),
    ("kilometers per hour", "Speed", "km/h"),
    ("kilometres per hour", "Speed", "km/h"),
    ("miles per hour", "Speed", "mph"),
    ("meters per second", "Speed", "m/s"),
    ("metres per second", "Speed", "m/s"),
    ("feet per second", "Speed", "ft/s"),
    ("fps", "Speed", "ft/s"),
    ("knots", "Speed", "kn"),
    ("us", "Time", "µs"),
    ("sec", "Time", "s"),
    ("secs", "Time", "s"),
    ("mins", "Time", "min"),
    ("hr", "Time", "h"),
    ("hrs", "Time", "h"),
    ("electron volt", "Energy", "eV"),
    ("electron volts", "Energy", "eV"),
    ("foot pound", "Energy", "ft·lbf"),
    ("foot pounds", "Energy", "ft·lbf"),
    ("ft lb", "Energy", "ft·lbf"),
    ("inches of mercury", "Pressure", "inHg"),
    ("btu/hr", "Power", "BTU/h"),
    ("pound force", "Force", "lbf"),
    ("pounds force", "Force", "lbf"),
    ("degree", "Angle", "deg"),
    ("degrees", "Angle", "deg"),
    ("gon", "Angle", "grad"),
    ("revolution", "Angle", "turn"),
    ("revolutions", "Angle", "turn"),
    ("rev", "Angle", "turn"),
    ("′", "Angle", "arcmin"),
    ("″", "Angle", "arcsec"),
    ("imperial mpg", "Fuel economy", "mpg imp"),
    ("gpm", "Flow rate", "gal/min"),
    ("lpm", "Flow rate", "l/min"),
    ("liters per minute", "Flow rate", "l/min"),
    ("litres per minute", "Flow rate", "l/min"),
    ("gallons per minute", "Flow rate", "gal/min"),
    ("foot candles", "Illuminance", "fc"),
    ("footcandle", "Illuminance", "fc"),
    ("footcandles", "Illuminance", "fc"),
    ("lumens", "Luminous flux", "lm"),
    ("pascal seconds", "Dynamic viscosity", "Pa·s"),
];

/// Find a unit inside one category by symbol, name, plural, or
/// alias, case-insensitively.
pub fn find_unit(cat: &Category, want: &str) -> Option<usize> {
    // Bound before normalising: normalisation and the
    // per-unit singular-form copies would otherwise churn
    // copies of an unbounded caller string for every unit.
    if want.len() > 256 {
        return None;
    }
    // Case-sensitive symbol first: `kN` is kilonewton, `kn`
    // is knot, and only case tells them apart.
    if let Some(idx) = cat.units.iter().position(|u| u.symbol == want.trim()) {
        return Some(idx);
    }
    let want_norm = normalize_unit(want);
    if want_norm.is_empty() {
        return None;
    }
    if let Some(idx) = cat.units.iter().position(|u| unit_matches(u, &want_norm)) {
        return Some(idx);
    }
    UNIT_ALIASES
        .iter()
        .filter(|(alias, category_name, _)| {
            *category_name == cat.name
                && singular_forms(&want_norm).contains(&normalize_unit(alias))
        })
        .find_map(|(_, _, symbol)| cat.units.iter().position(|u| u.symbol == *symbol))
}

/// Convert by names/symbols/aliases, e.g.
/// `convert_named("Length", 1.0, "mi", "km")` or
/// `convert_named("Length", 5.0, "feet", "meters")`.
pub fn convert_named(category_name: &str, value: f64, from: &str, to: &str) -> Result<f64, String> {
    let cat = category(category_name)
        .ok_or_else(|| format!("unknown category {:?}", echo_bounded(category_name)))?;
    let find = |want: &str| {
        find_unit(cat, want)
            .ok_or_else(|| format!("unknown unit {:?} in {}", echo_bounded(want), cat.name))
    };
    let (from_idx, to_idx) = (find(from)?, find(to)?);
    if !value.is_finite() {
        return Err("value is not finite".into());
    }
    if cat.name.eq_ignore_ascii_case("Temperature")
        && !temperature_ok(to_celsius(value, cat.units[from_idx].symbol))
    if cat.name == "Temperature"
        && absolute_zero(cat.units[from_idx].symbol).is_some_and(|minimum| value < minimum)
    {
        return Err("temperature is below absolute zero".into());
    }
    if cat.name.eq_ignore_ascii_case("Fuel economy") && value <= 0.0 {
        return Err("fuel economy value must be positive".into());
    }
    convert(cat, value, from_idx, to_idx).ok_or_else(|| {
        if cat.name == "Fuel economy" {
            "conversion is outside the representable fuel economy range".into()
        } else {
            "conversion overflows the finite range".into()
        }
    })
}

/// Convert between consumption (L/100 km) and economy (distance per
/// volume) with one division. Economy-to-economy is linear and
/// does not need an intermediate reciprocal that could overflow.
fn fuel_convert(value: f64, from: &str, to: &str) -> Option<f64> {
    if value <= 0.0 {
        return None;
    }
    if from == to {
        // Identity must not route through the reciprocal
        // form: 235.21 / 5e-324 = inf, so a valid subnormal
        // mpg value "overflowed" converting to itself.
        return Some(value);
    }
    // Exact from 1 mi = 1.609344 km and the gallon definitions:
    // 1 US mpg = 235.21458333… l/100km, imperial = 282.48093633…
    const US_MPG_L100: f64 = 235.214_583_333_333_34;
    const IMP_MPG_L100: f64 = 282.480_936_331_822_2;
    // ScaledFloat route: the l/100km intermediate
    // overflowed for subnormal mpg although the km/l
    // result is a representable subnormal (and mirror).
    use crate::numeric::ScaledFloat;
    let sf = ScaledFloat::from_f64;
    let l_per_100 = match from {
        "l/100km" => sf(value),
        "mpg" => sf(US_MPG_L100).div(sf(value)),
        "mpg imp" => sf(IMP_MPG_L100).div(sf(value)),
        "km/l" => sf(100.0).div(sf(value)),
        _ => return None,
    };
    match to {
        "l/100km" => l_per_100.to_f64(),
        "mpg" => sf(US_MPG_L100).div(l_per_100).to_f64(),
        "mpg imp" => sf(IMP_MPG_L100).div(l_per_100).to_f64(),
        "km/l" => sf(100.0).div(l_per_100).to_f64(),
        _ => None,
    }
    let coefficient = |symbol| match symbol {
        // 100 × litres per gallon / km per mile, from the exact
        // gallon and international mile definitions.
        "mpg" => Some(235.214_583_333_333_34),
        "mpg imp" => Some(282.480_936_331_822_14),
        "km/l" => Some(100.0),
        // Consumption is already in L/100 km.
        "l/100km" => Some(1.0),
    let (source, target) = (coefficient(from)?, coefficient(to)?);
    let result = match (from, to) {
        _ if from == to => value,
        ("l/100km", _) => target / value,
        (_, "l/100km") => source / value,
        _ => value * (target / source),
    (result.is_finite() && result > 0.0).then_some(result)
}

/// Every unit in a category converted from one value, in
/// category order: (unit, converted value). Units whose
/// conversion is undefined (fuel economy at zero, overflow,
/// fuel economy underflow to zero, below absolute zero) are omitted.
pub fn convert_all(cat: &Category, value: f64, from: usize) -> Vec<(&'static Unit, f64)> {
    cat.units
        .iter()
        .enumerate()
        .filter_map(|(i, unit)| convert(cat, value, from, i).map(|v| (unit, v)))
        .collect()
}

/// Pick the most readable unit for a value: the largest unit
/// whose converted magnitude is at least 1 (so 1500 m reads as
/// 1.5 km). A value too small for every unit reads in the
/// smallest unit, and zero keeps the source unit. Temperature
/// and fuel economy keep the source unit; their scales are not
/// magnitude ladders. Undefined conversions (non-finite,
/// below absolute zero, non-positive fuel economy) give `None`.
pub fn best_unit(cat: &Category, value: f64, from: usize) -> Option<(&'static Unit, f64)> {
    let source = cat.units.get(from)?;
    // Validates finiteness / absolute zero / fuel positivity.
    convert(cat, value, from, from)?;
    if cat.name.eq_ignore_ascii_case("Temperature")
        || cat.name.eq_ignore_ascii_case("Fuel economy")
        || value == 0.0
    {
        return Some((source, value));
    }
    let all = convert_all(cat, value, from);
    // Smallest magnitude that is still at least 1.
    let readable = all
        .iter()
        .filter(|(_, v)| v.abs() >= 1.0)
        .min_by(|a, b| a.1.abs().total_cmp(&b.1.abs()));
    // Otherwise the largest magnitude (the smallest unit).
    let fallback = all.iter().max_by(|a, b| a.1.abs().total_cmp(&b.1.abs()));
    readable.or(fallback).copied()
}

/// Split a leading number off a typed quantity. Accepts a
/// sign, a leading-dot fraction (`.5 km`), thousands commas in
/// the integer part (`1,500 m`), and an exponent (`1e-3 km`).
/// A trailing `e` with no exponent digits belongs to the unit
/// (`5eV`). Returns (value, rest).
fn split_number(t: &str) -> Result<(f64, &str), String> {
    let bytes = t.as_bytes();
    let mut i = 0;
    if i < bytes.len() && matches!(bytes[i], b'-' | b'+') {
        i += 1;
    }
    let int_start = i;
    while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b',') {
        i += 1;
    }
    let int_part = &t[int_start..i];
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
    }
    // Exponent only when digits (after an optional sign) follow.
    if i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
        let mut j = i + 1;
        if j < bytes.len() && matches!(bytes[j], b'-' | b'+') {
            j += 1;
        }
        if j < bytes.len() && bytes[j].is_ascii_digit() {
            i = j;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
        }
    }
    let (num, rest) = t.split_at(i);
    // Thousands commas must group by three, like the engine.
    if int_part.contains(',') {
        let groups: Vec<&str> = int_part.split(',').collect();
        let grouped = groups[0].len() >= 1
            && groups[0].len() <= 3
            && groups[1..].iter().all(|g| g.len() == 3);
        if !grouped {
            return Err(format!("{num:?} is not a number"));
        }
    }
    let cleaned: String = num.chars().filter(|c| *c != ',').collect();
    let value: f64 = cleaned
        .parse()
        .map_err(|_| format!("{num:?} is not a number"))?;
    if !value.is_finite() {
        return Err(format!("{num:?} is not a finite number"));
    }
    Ok((value, rest))
}

/// Parse a compound feet/inches quantity: `5 ft 10 in`,
/// `5 feet 10 inches`, `5'10"`, `5' 10`. Returns metres, or
/// `Ok(None)` when the text is not this shape (the generic
/// path then handles it). A matched quantity whose metre
/// value overflows the finite range is an error, never
/// infinity handed back as a parsed value. The sign applies
/// to the whole quantity.
fn parse_feet_inches(t: &str) -> Result<Option<f64>, String> {
    let Ok((feet, rest)) = split_number(t) else {
        return Ok(None);
    };
    let rest = rest.trim_start();
    let Some(after_feet) = ["feet", "foot", "ft", "'"].iter().find_map(|mark| {
        let lower = rest.to_lowercase();
        lower.strip_prefix(mark).map(|_| &rest[mark.len()..])
    }) else {
        return Ok(None);
    };
    // The feet marker must not run into another word (`5 ftx`).
    if after_feet.chars().next().is_some_and(|c| c.is_alphabetic()) {
        return Ok(None);
    }
    let after_feet = after_feet.trim_start();
    if after_feet.is_empty() {
        return Ok(None); // plain feet; the generic path handles it
    }
    let Ok((inches, tail)) = split_number(after_feet) else {
        return Ok(None);
    };
    if inches < 0.0 {
        return Ok(None);
    }
    let tail = tail.trim();
    if !(tail.is_empty()
        || ["inches", "inch", "in", "\""]
            .iter()
            .any(|mark| tail.eq_ignore_ascii_case(mark)))
    {
        return Ok(None);
    }
    // A bare trailing number only means inches after `5'`.
    if tail.is_empty() && !rest.starts_with('\'') {
        return Ok(None);
    }
    // is_sign_negative, not `< 0.0`: `-0 ft 10 in` has
    // feet = -0.0 and the typed sign must still apply.
    let sign = if feet.is_sign_negative() { -1.0 } else { 1.0 };
    let metres = sign * feet_inches_to_metres(feet.abs(), inches);
    if metres.is_finite() {
        Ok(Some(metres))
    } else {
        Err("feet/inches quantity overflows the finite range".into())
    }
}

/// Parse a typed quantity like `1.5 km`, `72°F`, `5ft`,
/// `100 mph`, `.5 km`, `1,500 m`, `5 feet` or `5'10"` into
/// (value, category, unit index). The unit is matched by
/// symbol, name, plural, or alias, case-insensitively, across
/// all categories; exact symbols/names win over aliases, and
/// within each pass the first category that has the unit wins
/// (documented, deterministic). Compound feet/inches parse to
/// metres in Length.
pub fn parse_quantity(text: &str) -> Result<(f64, &'static Category, usize), String> {
    // Bound the input before scanning/echoing it: a typed
    // quantity is a number plus a unit name, far shorter
    // than this; the agent verb caps at the same order.
    if text.len() > 1024 {
        return Err("quantity is too long".into());
    }
    let owned = text.replace('\u{2212}', "-");
    let t = owned.trim();
    if t.is_empty() {
        return Err("enter a quantity like 1.5 km".into());
    }
    if let Some(metres) = parse_feet_inches(t)? {
        let cat = category("Length").expect("Length category exists");
        let idx = find_unit(cat, "m").expect("metre exists");
        return Ok((metres, cat, idx));
    }
    let (value, rest) = split_number(t)?;
    let want = rest.trim();
    if want.is_empty() {
        return Err("add a unit, e.g. 1.5 km".into());
    }
    // Case-sensitive symbol pass first (`kN` vs `kn`), then
    // case-insensitive symbol/name/plural, then aliases.
    for cat in CATEGORIES {
        // Bare `F` is Fahrenheit in typed quantities (the
        // long-standing reading); farad is reached by name
        // (`farad`, `µF`, ...), not by shadowing temperature.
        if want == "F" && cat.name == "Capacitance" {
            continue;
        }
        // Leap-6 categories: bare C/S/G/H/T keep their older
        // typed readings (Celsius/second/gram/hour/tonne); the
        // new units answer to their names and prefixed symbols.
        if matches!(
            (want, cat.name),
            ("C", "Electric charge")
                | ("S", "Conductance")
                | ("G", "Magnetic field")
                | ("H", "Inductance")
                | ("T", "Magnetic field")
        ) {
            continue;
        }
        if let Some(idx) = cat.units.iter().position(|u| u.symbol == want) {
            return Ok((value, cat, idx));
        }
    }
    for cat in CATEGORIES {
        if let Some(idx) = find_unit_exact(cat, want) {
            return Ok((value, cat, idx));
        }
    }
    for cat in CATEGORIES {
        if let Some(idx) = find_unit(cat, want) {
            return Ok((value, cat, idx));
        }
    }
    // Truncate the echo so a hostile unit string cannot
    // flood the error message.
    let shown: String = want.chars().take(32).collect();
    let suffix = if want.chars().count() > 32 { "..." } else { "" };
    Err(format!("unknown unit {shown:?}{suffix}"))
}

/// Exact symbol/name/plural match only (no aliases), so an
/// alias in an early category cannot shadow a real symbol in
/// a later one.
fn find_unit_exact(cat: &Category, want: &str) -> Option<usize> {
    let want_norm = normalize_unit(want);
    if want_norm.is_empty() {
        return None;
    }
    cat.units.iter().position(|u| unit_matches(u, &want_norm))
}

/// Compound imperial length: `5 ft 10 in` style result for a
/// metre value, and the inverse parse for feet/inches input.
/// Returns the magnitude as (feet, inches) with feet >= 0
/// and inches in [0, 12) — the caller keeps the sign, so
/// `feet_inches_to_metres(feet, inches)` times the input's
/// sign round-trips. Both parts are finite for every input:
/// NaN gives (0, 0.0), and a magnitude past the `i64` feet
/// range saturates the feet (with 0 inches, which is below
/// the input's own f64 resolution at that scale) instead of
/// producing infinite or out-of-range inches.
pub fn metres_to_feet_inches(metres: f64) -> (i64, f64) {
    if metres.is_nan() {
        return (0, 0.0);
    }
    // Feet beyond i64 cannot be represented; saturate before
    // the division by the inch can overflow to infinity.
    if metres.abs() >= i64::MAX as f64 * 0.3048 {
        return (i64::MAX, 0.0);
    }
    let total_inches = metres.abs() / 0.0254;
    let feet = (total_inches / 12.0).floor() as i64;
    // The remainder is in [0, 12) by construction, unlike
    // `total - feet * 12`, whose cancellation at large
    // magnitudes lands outside that range.
    let inches = total_inches % 12.0;
    if !(0.0..12.0).contains(&inches) {
        // Defensive: a remainder a hair under a whole foot
        // must never surface as 12 inches.
        return (feet.saturating_add(1), 0.0);
    }
    (feet, inches)
}

pub fn feet_inches_to_metres(feet: f64, inches: f64) -> f64 {
    (feet * 12.0 + inches) * 0.0254
}

// ---------- programmer mode ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Base {
    Bin,
    Oct,
    Dec,
    Hex,
}

impl Base {
    pub fn radix(self) -> u32 {
        match self {
            Base::Bin => 2,
            Base::Oct => 8,
            Base::Dec => 10,
            Base::Hex => 16,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Base::Bin => "BIN",
            Base::Oct => "OCT",
            Base::Dec => "DEC",
            Base::Hex => "HEX",
        }
    }
    pub fn digit_ok(self, d: u32) -> bool {
        d < self.radix()
    }
}

/// Word sizes for programmer mode masking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WordSize {
    Bits8,
    Bits16,
    Bits32,
    Bits64,
}

impl WordSize {
    pub fn bits(self) -> u32 {
        match self {
            WordSize::Bits8 => 8,
            WordSize::Bits16 => 16,
            WordSize::Bits32 => 32,
            WordSize::Bits64 => 64,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            WordSize::Bits8 => "8-bit",
            WordSize::Bits16 => "16-bit",
            WordSize::Bits32 => "32-bit",
            WordSize::Bits64 => "64-bit",
        }
    }
    pub fn mask(self) -> u64 {
        if self.bits() == 64 {
            u64::MAX
        } else {
            (1u64 << self.bits()) - 1
        }
    }
    /// Mask a value into the word size.
    pub fn apply(self, v: u64) -> u64 {
        v & self.mask()
    }
    /// Interpret the masked bits as a signed two's-complement value.
    pub fn signed(self, v: u64) -> i64 {
        let v = self.apply(v);
        if self.bits() == 64 {
            v as i64
        } else if v >> (self.bits() - 1) & 1 == 1 {
            (v as i64) - (1i64 << self.bits())
        } else {
            v as i64
        }
    }
}

/// Format an integer in a base with digit grouping (4 for
/// binary/hex, 3 for octal/decimal). Negative decimal values keep
/// their sign; other bases show the two's-complement bit pattern
/// of the word size, like Windows Calculator programmer mode.
pub fn format_int(value: u64, base: Base, word: WordSize) -> String {
    let masked = word.apply(value);
    let raw = match base {
        Base::Bin => format!("{masked:b}"),
        Base::Oct => format!("{masked:o}"),
        Base::Dec => {
            let s = word.signed(value);
            return group_digits(&s.unsigned_abs().to_string(), 3, s < 0);
        }
        Base::Hex => format!("{masked:X}"),
    };
    let group = match base {
        Base::Bin | Base::Hex => 4,
        _ => 3,
    };
    group_digits(&raw, group, false)
}

fn group_digits(digits: &str, group: usize, negative: bool) -> String {
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % group == 0 {
            out.push(' ');
        }
        out.push(ch);
    }
    out
}

/// Parse an integer literal in a base (spaces/underscores ignored,
/// optional leading `-` for decimal).
pub fn parse_int(text: &str, base: Base, word: WordSize) -> Result<u64, String> {
    // Bound before copying into the cleaned string: the
    // longest legitimate literal is 64 binary digits plus
    // grouping separators and a sign.
    if text.len() > 256 {
        return Err("value is too long".into());
    }
    // Separators are grouping only: single spaces/underscores
    // between digits (as format_int emits), never leading,
    // trailing, doubled, after the sign (`- 5` is not -5), or
    // commas (`F,F` is not FF, `1,2,3` is not 123).
    let trimmed = text.trim();
    let mut cleaned = String::with_capacity(trimmed.len());
    // A separator is invalid at the start, after another
    // separator, and immediately after a sign.
    let mut prev_sep = true;
    for c in trimmed.chars() {
        if matches!(c, ' ' | '_') {
            if prev_sep {
                return Err(format!(
                    "invalid {} value {:?}",
                    base.label(),
                    echo_bounded(text)
                ));
            }
            prev_sep = true;
        } else {
            prev_sep = matches!(c, '-' | '+');
            cleaned.push(c);
        }
    }
    if prev_sep && !cleaned.is_empty() {
        return Err(format!(
            "invalid {} value {:?}",
            base.label(),
            echo_bounded(text)
        ));
    }
    if cleaned.is_empty() {
        return Err("empty value".into());
    }
    // `from_str_radix` accepts a leading `+`; the documented
    // grammar does not (`+5`, `-+5` are not spellings here).
    if cleaned.starts_with('+') || cleaned.starts_with("-+") {
        return Err(format!(
            "invalid {} value {:?}",
            base.label(),
            echo_bounded(text)
        ));
    }
    if let Some(rest) = cleaned.strip_prefix('-') {
        if base != Base::Dec {
            return Err("negative values are entered in DEC".into());
        }
        let magnitude = u64::from_str_radix(rest, 10)
            .map_err(|_| format!("invalid decimal value {:?}", echo_bounded(text)))?;
        // The signed value must fit i64: casting a larger
        // magnitude through i64 wrapped its sign, so
        // -18446744073709551615 silently became +1.
        if magnitude > (1u64 << 63) {
            return Err(format!("invalid decimal value {:?}", echo_bounded(text)));
        }
        return Ok(word.apply(0u64.wrapping_sub(magnitude)));
    }
    let v = u64::from_str_radix(&cleaned, base.radix())
        .map_err(|_| format!("invalid {} value {:?}", base.label(), echo_bounded(text)))?;
    Ok(word.apply(v))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BitOp {
    And,
    Or,
    Xor,
    Not,
    Shl,
    Shr,
    /// Arithmetic (sign-extending) shift right.
    Sar,
    Rol,
    Ror,
    Nand,
    Nor,
    Xnor,
    /// Reverse byte order within the word.
    ByteSwap,
}

impl BitOp {
    pub fn label(self) -> &'static str {
        match self {
            BitOp::And => "AND",
            BitOp::Or => "OR",
            BitOp::Xor => "XOR",
            BitOp::Not => "NOT",
            BitOp::Shl => "<<",
            BitOp::Shr => ">>",
            BitOp::Sar => ">>>",
            BitOp::Rol => "ROL",
            BitOp::Ror => "ROR",
            BitOp::Nand => "NAND",
            BitOp::Nor => "NOR",
            BitOp::Xnor => "XNOR",
            BitOp::ByteSwap => "SWAP",
        }
    }
    pub fn is_unary(self) -> bool {
        matches!(self, BitOp::Not | BitOp::ByteSwap)
    }
    /// Apply within the word size. The shift/rotate count `b`
    /// is NOT masked to the word: shifting by at least the word
    /// width shifts everything out (logical) or sign-fills
    /// (arithmetic), it never wraps the count (`1 << 256` in
    /// 8-bit mode is 0, not `1 << 0`). Rotates take the count
    /// modulo the width, as rotation is periodic.
    pub fn apply(self, a: u64, b: u64, word: WordSize) -> u64 {
        let a = word.apply(a);
        let bits = word.bits() as u64;
        let v = match self {
            BitOp::And => a & word.apply(b),
            BitOp::Or => a | word.apply(b),
            BitOp::Xor => a ^ word.apply(b),
            BitOp::Not => !a,
            BitOp::Nand => !(a & word.apply(b)),
            BitOp::Nor => !(a | word.apply(b)),
            BitOp::Xnor => !(a ^ word.apply(b)),
            BitOp::Shl => {
                if b >= bits {
                    0
                } else {
                    a << b
                }
            }
            BitOp::Shr => {
                if b >= bits {
                    0
                } else {
                    a >> b
                }
            }
            BitOp::Sar => {
                let signed = word.signed(a);
                if b >= bits {
                    if signed < 0 {
                        u64::MAX
                    } else {
                        0
                    }
                } else {
                    (signed >> b) as u64
                }
            }
            BitOp::Rol => {
                let n = (b % bits) as u32;
                if n == 0 {
                    a
                } else {
                    (a << n) | (a >> (bits as u32 - n))
                }
            }
            BitOp::Ror => {
                let n = (b % bits) as u32;
                if n == 0 {
                    a
                } else {
                    (a >> n) | (a << (bits as u32 - n))
                }
            }
            BitOp::ByteSwap => match word {
                WordSize::Bits8 => a,
                WordSize::Bits16 => (a as u16).swap_bytes() as u64,
                WordSize::Bits32 => (a as u32).swap_bytes() as u64,
                WordSize::Bits64 => a.swap_bytes(),
            },
        };
        word.apply(v)
    }
}

// ---------- compound (dimensional) units & log scales ----------

/// SI dimension exponents in order: length, mass, time, current,
/// temperature, amount, luminous intensity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Dimension(pub [i32; 7]);

impl Dimension {
    pub const DIMENSIONLESS: Dimension = Dimension([0; 7]);

    fn scaled(self, factor: i32) -> Option<Dimension> {
        let mut out = [0i32; 7];
        for (i, v) in self.0.iter().enumerate() {
            out[i] = v.checked_mul(factor)?;
            if out[i].abs() > 24 {
                return None;
            }
        }
        Some(Dimension(out))
    }

    fn combine(self, other: Dimension, sign: i32) -> Option<Dimension> {
        let mut out = [0i32; 7];
        for i in 0..7 {
            out[i] = self.0[i].checked_add(sign.checked_mul(other.0[i])?)?;
            if out[i].abs() > 24 {
                return None;
            }
        }
        Some(Dimension(out))
    }

    /// Human label like `L M T^-2`, or `dimensionless`.
    pub fn label(self) -> String {
        const NAMES: [&str; 7] = ["L", "M", "T", "I", "Theta", "N", "J"];
        let parts: Vec<String> = self
            .0
            .iter()
            .enumerate()
            .filter(|(_, v)| **v != 0)
            .map(|(i, v)| {
                if *v == 1 {
                    NAMES[i].to_string()
                } else {
                    format!("{}^{}", NAMES[i], v)
                }
            })
            .collect();
        if parts.is_empty() {
            "dimensionless".into()
        } else {
            parts.join(" ")
        }
    }
}

/// One compound-unit atom: symbol, factor to SI base/derived, and
/// its dimension. Symbols are case-sensitive here (`min` is a
/// minute, `m` a metre; there is no case folding to guess with).
const COMPOUND_ATOMS: &[(&str, f64, [i32; 7])] = &[
    // length
    ("m", 1.0, [1, 0, 0, 0, 0, 0, 0]),
    ("km", 1000.0, [1, 0, 0, 0, 0, 0, 0]),
    ("cm", 0.01, [1, 0, 0, 0, 0, 0, 0]),
    ("mm", 0.001, [1, 0, 0, 0, 0, 0, 0]),
    ("µm", 1e-6, [1, 0, 0, 0, 0, 0, 0]),
    ("um", 1e-6, [1, 0, 0, 0, 0, 0, 0]),
    ("nm", 1e-9, [1, 0, 0, 0, 0, 0, 0]),
    ("in", 0.0254, [1, 0, 0, 0, 0, 0, 0]),
    ("ft", 0.3048, [1, 0, 0, 0, 0, 0, 0]),
    ("yd", 0.9144, [1, 0, 0, 0, 0, 0, 0]),
    ("mi", 1609.344, [1, 0, 0, 0, 0, 0, 0]),
    // mass
    ("kg", 1.0, [0, 1, 0, 0, 0, 0, 0]),
    ("g", 0.001, [0, 1, 0, 0, 0, 0, 0]),
    ("mg", 1e-6, [0, 1, 0, 0, 0, 0, 0]),
    ("t", 1000.0, [0, 1, 0, 0, 0, 0, 0]),
    ("lb", 0.45359237, [0, 1, 0, 0, 0, 0, 0]),
    ("oz", 0.028349523125, [0, 1, 0, 0, 0, 0, 0]),
    // time
    ("s", 1.0, [0, 0, 1, 0, 0, 0, 0]),
    ("ms", 0.001, [0, 0, 1, 0, 0, 0, 0]),
    ("min", 60.0, [0, 0, 1, 0, 0, 0, 0]),
    ("h", 3600.0, [0, 0, 1, 0, 0, 0, 0]),
    ("day", 86400.0, [0, 0, 1, 0, 0, 0, 0]),
    // current, temperature, amount, luminous intensity
    ("A", 1.0, [0, 0, 0, 1, 0, 0, 0]),
    ("mA", 0.001, [0, 0, 0, 1, 0, 0, 0]),
    ("K", 1.0, [0, 0, 0, 0, 1, 0, 0]),
    ("mol", 1.0, [0, 0, 0, 0, 0, 1, 0]),
    ("cd", 1.0, [0, 0, 0, 0, 0, 0, 1]),
    // volume (length^3)
    ("l", 0.001, [3, 0, 0, 0, 0, 0, 0]),
    ("L", 0.001, [3, 0, 0, 0, 0, 0, 0]),
    ("ml", 1e-6, [3, 0, 0, 0, 0, 0, 0]),
    ("gal", 0.003785411784, [3, 0, 0, 0, 0, 0, 0]),
    // derived
    ("Hz", 1.0, [0, 0, -1, 0, 0, 0, 0]),
    ("kHz", 1000.0, [0, 0, -1, 0, 0, 0, 0]),
    ("MHz", 1e6, [0, 0, -1, 0, 0, 0, 0]),
    ("GHz", 1e9, [0, 0, -1, 0, 0, 0, 0]),
    ("N", 1.0, [1, 1, -2, 0, 0, 0, 0]),
    ("kN", 1000.0, [1, 1, -2, 0, 0, 0, 0]),
    ("Pa", 1.0, [-1, 1, -2, 0, 0, 0, 0]),
    ("kPa", 1000.0, [-1, 1, -2, 0, 0, 0, 0]),
    ("bar", 100000.0, [-1, 1, -2, 0, 0, 0, 0]),
    ("atm", 101325.0, [-1, 1, -2, 0, 0, 0, 0]),
    ("J", 1.0, [2, 1, -2, 0, 0, 0, 0]),
    ("kJ", 1000.0, [2, 1, -2, 0, 0, 0, 0]),
    ("cal", 4.184, [2, 1, -2, 0, 0, 0, 0]),
    ("kcal", 4184.0, [2, 1, -2, 0, 0, 0, 0]),
    ("Wh", 3600.0, [2, 1, -2, 0, 0, 0, 0]),
    ("kWh", 3600000.0, [2, 1, -2, 0, 0, 0, 0]),
    ("W", 1.0, [2, 1, -3, 0, 0, 0, 0]),
    ("kW", 1000.0, [2, 1, -3, 0, 0, 0, 0]),
    ("hp", 745.6998715822702, [2, 1, -3, 0, 0, 0, 0]),
    ("C", 1.0, [0, 0, 1, 1, 0, 0, 0]),
    ("V", 1.0, [2, 1, -3, -1, 0, 0, 0]),
    ("mV", 0.001, [2, 1, -3, -1, 0, 0, 0]),
    ("kV", 1000.0, [2, 1, -3, -1, 0, 0, 0]),
    ("ohm", 1.0, [2, 1, -3, -2, 0, 0, 0]),
    ("Ω", 1.0, [2, 1, -3, -2, 0, 0, 0]),
    ("kohm", 1000.0, [2, 1, -3, -2, 0, 0, 0]),
    ("S", 1.0, [-2, -1, 3, 2, 0, 0, 0]),
    ("F", 1.0, [-2, -1, 4, 2, 0, 0, 0]),
    ("H", 1.0, [2, 1, -2, -2, 0, 0, 0]),
    ("Wb", 1.0, [2, 1, -2, -1, 0, 0, 0]),
    ("T", 1.0, [0, 1, -2, -1, 0, 0, 0]),
    ("lm", 1.0, [0, 0, 0, 0, 0, 0, 1]),
    ("lx", 1.0, [-2, 0, 0, 0, 0, 0, 1]),
    ("Gy", 1.0, [2, 0, -2, 0, 0, 0, 0]),
    ("Sv", 1.0, [2, 0, -2, 0, 0, 0, 0]),
    ("Bq", 1.0, [0, 0, -1, 0, 0, 0, 0]),
];

/// Parse a compound unit expression like `kg*m/s^2`, `km/h`,
/// `g/cm^3`, `N·m`, `kWh` (atom), `(m/s)^2` into (factor to SI,
/// dimension). Operators `*`, `·`, `/` and integer exponents
/// (`^2`, `^-2`, `²`, `⁻¹`) are supported; length, term count,
/// exponent and dimension magnitudes are capped.
pub fn parse_compound_unit(text: &str) -> Result<(f64, Dimension), String> {
    let (factor, dim) = parse_compound_unit_scaled(text)?;
    // The public factor is an f64: a factor outside that
    // range is refused here, never reported as 0 or inf.
    // (`convert_compound` uses the scaled form directly, so
    // a conversion whose result is finite still works.)
    match factor.to_f64() {
        Some(f) if f != 0.0 => Ok((f, dim)),
        _ => Err("unit factor out of range".into()),
    }
}

fn parse_compound_unit_scaled(
    text: &str,
) -> Result<(crate::numeric::ScaledFloat, Dimension), String> {
    // Cap before trimming: whitespace padding must not
    // bypass the bound (the padded text was later echoed
    // whole into dimension-mismatch errors).
    if text.len() > 128 {
        return Err("unit expression is empty or too long".into());
    }
    let t = text.trim();
    if t.is_empty() {
        return Err("unit expression is empty or too long".into());
    }
    // Normalize glyphs and superscript exponents to ASCII. A
    // run of superscript characters is a single exponent
    // (`m⁻²` is `m^-2`, `m²³` is `m^23`), not one exponent per
    // character. Whitespace between two factors is
    // multiplication (`m s` is metre-seconds, never
    // milliseconds; `kg m/s^2` is a newton), while whitespace
    // around an explicit operator is just spacing.
    let superscript = |c: char| match c {
        '⁰' => Some('0'),
        '¹' => Some('1'),
        '²' => Some('2'),
        '³' => Some('3'),
        '⁴' => Some('4'),
        '⁵' => Some('5'),
        '⁶' => Some('6'),
        '⁷' => Some('7'),
        '⁸' => Some('8'),
        '⁹' => Some('9'),
        '⁻' => Some('-'),
        '⁺' => Some('+'),
        _ => None,
    };
    let chars: Vec<char> = t.chars().collect();
    let mut normalized = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if superscript(c).is_some() {
            normalized.push('^');
            while i < chars.len() {
                match superscript(chars[i]) {
                    Some(mapped) => {
                        normalized.push(mapped);
                        i += 1;
                    }
                    None => break,
                }
            }
            continue;
        }
        if c.is_whitespace() {
            let prev = chars[..i].iter().rev().find(|ch| !ch.is_whitespace());
            let next = chars[i..].iter().find(|ch| !ch.is_whitespace());
            // A factor ends with a symbol, `)`, an exponent
            // digit, or a superscript; it starts with a symbol
            // or `(`. Only then is the gap a multiplication.
            let ends_factor = matches!(prev, Some(p)
                if p.is_alphanumeric() || *p == ')' || superscript(*p).is_some());
            let starts_factor = matches!(next, Some(n) if n.is_alphabetic() || *n == '(');
            if ends_factor && starts_factor {
                normalized.push('*');
            }
            while i < chars.len() && chars[i].is_whitespace() {
                i += 1;
            }
            continue;
        }
        match c {
            '·' | '⋅' | '×' => normalized.push('*'),
            '÷' => normalized.push('/'),
            '−' => normalized.push('-'),
            _ => normalized.push(c),
        }
        i += 1;
    }
    let bytes: Vec<char> = normalized.chars().collect();
    let mut pos = 0usize;
    let mut terms = 0usize;
    let result = parse_compound_expr(&bytes, &mut pos, &mut terms, 0)?;
    if pos != bytes.len() {
        return Err(format!("unexpected character in unit {text:?}"));
    }
    Ok(result)
}

fn parse_compound_expr(
    chars: &[char],
    pos: &mut usize,
    terms: &mut usize,
    depth: u32,
) -> Result<(crate::numeric::ScaledFloat, Dimension), String> {
    if depth > 8 {
        return Err("unit expression nested too deeply".into());
    }
    let (mut factor, mut dim) = parse_compound_factor(chars, pos, terms, depth)?;
    while *pos < chars.len() && matches!(chars[*pos], '*' | '/') {
        let divide = chars[*pos] == '/';
        *pos += 1;
        let (f, d) = parse_compound_factor(chars, pos, terms, depth)?;
        // Scaled factor: (day^-24)/(GHz^24) is ~10^-335,
        // outside f64, but conversions through it can land
        // comfortably inside the range.
        if divide {
            factor = factor.div(f);
            dim = dim
                .combine(d, -1)
                .ok_or_else(|| "dimension exponent out of range".to_string())?;
        } else {
            factor = factor.mul(f);
            dim = dim
                .combine(d, 1)
                .ok_or_else(|| "dimension exponent out of range".to_string())?;
        }
        if factor.is_zero() {
            return Err("unit factor out of range".into());
        }
    }
    Ok((factor, dim))
}

fn parse_compound_factor(
    chars: &[char],
    pos: &mut usize,
    terms: &mut usize,
    depth: u32,
) -> Result<(crate::numeric::ScaledFloat, Dimension), String> {
    *terms += 1;
    if *terms > 32 {
        return Err("too many unit terms".into());
    }
    let (mut factor, mut dim) = if *pos < chars.len() && chars[*pos] == '(' {
        *pos += 1;
        let inner = parse_compound_expr(chars, pos, terms, depth + 1)?;
        if *pos >= chars.len() || chars[*pos] != ')' {
            return Err("unbalanced parenthesis in unit".into());
        }
        *pos += 1;
        inner
    } else {
        let start = *pos;
        while *pos < chars.len() && !matches!(chars[*pos], '*' | '/' | '^' | '(' | ')') {
            *pos += 1;
        }
        if start == *pos {
            return Err("expected a unit symbol".into());
        }
        let symbol: String = chars[start..*pos].iter().collect();
        let (_, f, d) = COMPOUND_ATOMS
            .iter()
            .find(|(name, _, _)| *name == symbol)
            .ok_or_else(|| format!("unknown unit symbol {symbol:?}"))?;
        (crate::numeric::ScaledFloat::from_f64(*f), Dimension(*d))
    };
    if *pos < chars.len() && chars[*pos] == '^' {
        *pos += 1;
        let mut sign = 1i32;
        if *pos < chars.len() && matches!(chars[*pos], '-' | '+') {
            if chars[*pos] == '-' {
                sign = -1;
            }
            *pos += 1;
        }
        let start = *pos;
        while *pos < chars.len() && chars[*pos].is_ascii_digit() {
            *pos += 1;
        }
        if start == *pos {
            return Err("expected an exponent after ^".into());
        }
        let exponent: i32 = chars[start..*pos]
            .iter()
            .collect::<String>()
            .parse()
            .map_err(|_| "bad unit exponent".to_string())?;
        let exponent = sign * exponent;
        // Matches the dimension-magnitude cap in
        // `Dimension::scaled`/`combine`, so `m²³` is legal
        // while absurd exponents still refuse.
        if exponent.abs() > 24 {
            return Err("unit exponent out of range".into());
        }
        let base = factor;
        factor = crate::numeric::ScaledFloat::from_f64(1.0);
        for _ in 0..exponent.unsigned_abs() {
            factor = if exponent >= 0 {
                factor.mul(base)
            } else {
                factor.div(base)
            };
        }
        dim = dim
            .scaled(exponent)
            .ok_or_else(|| "dimension exponent out of range".to_string())?;
        if factor.is_zero() {
            return Err("unit factor out of range".into());
        }
    }
    Ok((factor, dim))
}

/// Convert a value between compound unit expressions, refusing
/// dimensionally incompatible units (`m` to `s` is an error, not
/// a number).
pub fn convert_compound(value: f64, from: &str, to: &str) -> Result<f64, String> {
    if !value.is_finite() {
        return Err("value is not finite".into());
    }
    let (from_factor, from_dim) = parse_compound_unit_scaled(from)?;
    let (to_factor, to_dim) = parse_compound_unit_scaled(to)?;
    if from_dim != to_dim {
        return Err(format!(
            "incompatible dimensions: {} is {}, {} is {}",
            echo_bounded(from.trim()),
            from_dim.label(),
            echo_bounded(to.trim()),
            to_dim.label()
        ));
    }
    // Scaled arithmetic: the bare factor ratio can underflow
    // to 0 (day^-24 -> GHz^24, ratio ~10^-334) or overflow
    // although value * ratio is comfortably finite.
    let result = crate::numeric::ScaledFloat::from_f64(value)
        .mul(from_factor)
        .div(to_factor)
        .to_f64();
    match result {
        Some(result) => Ok(result),
        None => Err("conversion overflows the finite range".into()),
    }
}

/// Decibel conversions. Power ratios use 10 log10, amplitude
/// ratios 20 log10; mixing them up is the classic error, so they
/// are separate named functions.
pub fn power_ratio_to_db(ratio: f64) -> Option<f64> {
    (ratio > 0.0 && ratio.is_finite()).then(|| 10.0 * ratio.log10())
}

pub fn db_to_power_ratio(db: f64) -> Option<f64> {
    let v = 10f64.powf(db / 10.0);
    // Underflow to 0 is not a ratio: 10^-1000 is positive
    // but unrepresentable, like ph_to_hydrogen's guard.
    (db.is_finite() && v.is_finite() && v > 0.0).then_some(v)
}

pub fn amplitude_ratio_to_db(ratio: f64) -> Option<f64> {
    (ratio > 0.0 && ratio.is_finite()).then(|| 20.0 * ratio.log10())
}

pub fn db_to_amplitude_ratio(db: f64) -> Option<f64> {
    let v = 10f64.powf(db / 20.0);
    // Underflow to 0 is not a ratio: 10^-1000 is positive
    // but unrepresentable, like ph_to_hydrogen's guard.
    (db.is_finite() && v.is_finite() && v > 0.0).then_some(v)
}

/// dBm (decibels relative to 1 mW) <-> watts.
pub fn dbm_to_watts(dbm: f64) -> Option<f64> {
    // Fold the 1e-3 into the exponent: 3100 dBm is 1e307 W,
    // but forming 10^310 first overflowed to inf.
    let v = 10f64.powf((dbm - 30.0) / 10.0);
    (dbm.is_finite() && v.is_finite() && v > 0.0).then_some(v)
}

pub fn watts_to_dbm(watts: f64) -> Option<f64> {
    // Log before scaling: watts / 1e-3 overflows for
    // watts > ~1.8e305, yielding Some(inf) for a finite dBm.
    (watts > 0.0 && watts.is_finite()).then(|| 10.0 * (watts.log10() + 3.0))
}

/// pH <-> hydrogen-ion concentration in mol/L. pH outside
/// roughly [-1, 15] is arithmetic, not chemistry, but the
/// conversion itself is exact and not refused.
pub fn ph_to_hydrogen(ph: f64) -> Option<f64> {
    let v = 10f64.powf(-ph);
    (ph.is_finite() && v.is_finite() && v > 0.0).then_some(v)
}

pub fn hydrogen_to_ph(concentration: f64) -> Option<f64> {
    (concentration > 0.0 && concentration.is_finite()).then(|| -concentration.log10())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f64, b: f64) {
        assert!((a - b).abs() < 1e-9, "{a} != {b}");
    }

    #[test]
    fn linear_conversions() {
        close(convert_named("Length", 1.0, "mi", "km").unwrap(), 1.609344);
        close(convert_named("Length", 100.0, "cm", "m").unwrap(), 1.0);
        close(convert_named("Mass", 1.0, "lb", "kg").unwrap(), 0.45359237);
        close(
            convert_named("Speed", 100.0, "km/h", "mph").unwrap(),
            62.1371192237334,
        );
        close(
            convert_named("Data", 1.0, "GiB", "MB").unwrap(),
            1073.741824,
        );
        close(convert_named("Time", 2.0, "h", "min").unwrap(), 120.0);
        assert!(convert_named("Currency", 1.0, "USD", "EUR").is_err());
        close(
            convert_named("Length", 1.0, "pc", "ly").unwrap(),
            3.261563777,
        );
    }

    #[test]
    fn temperature_is_affine() {
        close(
            convert_named("Temperature", 100.0, "°C", "°F").unwrap(),
            212.0,
        );
        close(convert_named("Temperature", 32.0, "°F", "°C").unwrap(), 0.0);
        close(
            convert_named("Temperature", 0.0, "K", "°C").unwrap(),
            -273.15,
        );
        close(
            convert_named("Temperature", -40.0, "°C", "°F").unwrap(),
            -40.0,
        );
    }

    #[test]
    fn programmer_bases_and_words() {
        assert_eq!(format_int(255, Base::Hex, WordSize::Bits8), "FF");
        assert_eq!(format_int(255, Base::Bin, WordSize::Bits8), "1111 1111");
        assert_eq!(
            format_int(0xDEAD_BEEF, Base::Hex, WordSize::Bits32),
            "DEAD BEEF"
        );
        assert_eq!(
            format_int(1234567, Base::Dec, WordSize::Bits32),
            "1 234 567"
        );
        // 8-bit two's complement: 0xFF is -1 in DEC, FF in HEX.
        assert_eq!(format_int(0xFF, Base::Dec, WordSize::Bits8), "-1");
        assert_eq!(WordSize::Bits8.signed(0x80), -128);
        assert_eq!(parse_int("FF", Base::Hex, WordSize::Bits8).unwrap(), 255);
        assert_eq!(parse_int("-1", Base::Dec, WordSize::Bits8).unwrap(), 255);
        assert_eq!(parse_int("1010", Base::Bin, WordSize::Bits8).unwrap(), 10);
        assert!(parse_int("2", Base::Bin, WordSize::Bits8).is_err());
        // Masking on parse: 0x1FF in 8-bit wraps to 0xFF.
        assert_eq!(parse_int("1FF", Base::Hex, WordSize::Bits8).unwrap(), 255);
    }

    #[test]
    fn bit_ops() {
        let w = WordSize::Bits8;
        assert_eq!(BitOp::And.apply(0b1100, 0b1010, w), 0b1000);
        assert_eq!(BitOp::Or.apply(0b1100, 0b1010, w), 0b1110);
        assert_eq!(BitOp::Xor.apply(0b1100, 0b1010, w), 0b0110);
        assert_eq!(BitOp::Not.apply(0, 0, w), 255);
        assert_eq!(BitOp::Shl.apply(1, 7, w), 128);
        assert_eq!(BitOp::Shl.apply(1, 8, w), 0); // masked out of the word
        assert_eq!(BitOp::Shr.apply(128, 7, w), 1);
    }

    #[test]
    fn new_categories_and_fuel() {
        close(
            convert_named("Pressure", 1.0, "atm", "kPa").unwrap(),
            101.325,
        );
        close(
            convert_named("Power", 1.0, "hp", "W").unwrap(),
            745.6998715822702,
        );
        close(
            convert_named("Angle", 180.0, "deg", "rad").unwrap(),
            std::f64::consts::PI,
        );
        close(convert_named("Angle", 1.0, "turn", "deg").unwrap(), 360.0);
        // 30 mpg (US) is about 7.84 l/100km, and back.
        let l = convert_named("Fuel economy", 30.0, "mpg", "l/100km").unwrap();
        assert!((l - 7.8405).abs() < 0.001, "{l}");
        close(
            convert_named("Fuel economy", l, "l/100km", "mpg").unwrap(),
            30.0,
        );
        assert!(convert_named("Fuel economy", 0.0, "mpg", "l/100km").is_err());
    }

    #[test]
    fn frequency_conversions() {
        // Known values: SI prefixes are exact powers of 1000,
        // and 60 rpm is exactly 1 Hz.
        close(
            convert_named("Frequency", 1.0, "kHz", "Hz").unwrap(),
            1000.0,
        );
        close(
            convert_named("Frequency", 2.4, "GHz", "MHz").unwrap(),
            2400.0,
        );
        close(
            convert_named("Frequency", 1.0, "THz", "GHz").unwrap(),
            1000.0,
        );
        close(convert_named("Frequency", 60.0, "rpm", "Hz").unwrap(), 1.0);
        close(
            convert_named("Frequency", 3000.0, "rpm", "Hz").unwrap(),
            50.0,
        );
        close(
            convert_named("Frequency", 50.0, "Hz", "rpm").unwrap(),
            3000.0,
        );
        // Round-trip every ordered pair.
        let cat = category("Frequency").unwrap();
        for (i, from) in cat.units.iter().enumerate() {
            for (j, to) in cat.units.iter().enumerate() {
                let there = convert(cat, 123.456, i, j).unwrap();
                let back = convert(cat, there, j, i).unwrap();
                assert!(
                    (back - 123.456).abs() < 1e-9,
                    "{} -> {} -> {}: {back}",
                    from.symbol,
                    to.symbol,
                    from.symbol
                );
            }
        }
        // Typed quantities and readable-unit picking see it too.
        let (value, cat, idx) = parse_quantity("2.4 GHz").unwrap();
        close(value, 2.4);
        assert_eq!(cat.name, "Frequency");
        assert_eq!(cat.units[idx].symbol, "GHz");
        let hz = cat.units.iter().position(|u| u.symbol == "Hz").unwrap();
        let (unit, v) = best_unit(cat, 2_400_000_000.0, hz).unwrap();
        assert_eq!(unit.symbol, "GHz");
        close(v, 2.4);
    }

    #[test]
    fn best_unit_and_quantity_parsing() {
        let len = category("Length").unwrap();
        let m = len.units.iter().position(|u| u.symbol == "m").unwrap();
        let (unit, v) = best_unit(len, 1500.0, m).unwrap();
        assert_eq!(unit.symbol, "km");
        close(v, 1.5);
        // Largest unit still >= 1: 0.5 m reads as feet.
        let (unit, v) = best_unit(len, 0.5, m).unwrap();
        assert_eq!(unit.symbol, "ft");
        assert!((v - 1.640_419_947_5).abs() < 1e-9, "{v}");
        let (unit, v) = best_unit(len, 0.02, m).unwrap();
        assert_eq!(unit.symbol, "cm");
        close(v, 2.0);
        let (value, cat, idx) = parse_quantity("1.5 km").unwrap();
        close(value, 1.5);
        assert_eq!(cat.name, "Length");
        assert_eq!(cat.units[idx].symbol, "km");
        let (value, cat, _) = parse_quantity("72°F").unwrap();
        close(value, 72.0);
        assert_eq!(cat.name, "Temperature");
        assert_eq!(parse_quantity("5 parsecs").unwrap().1.name, "Length");
        assert!(parse_quantity("km").is_err());
        assert_eq!(convert_all(len, 1.0, m).len(), len.units.len());
        let (ft, inch) = metres_to_feet_inches(1.778); // 5'10"
        assert_eq!(ft, 5);
        assert!((inch - 10.0).abs() < 0.01, "{inch}");
        close(feet_inches_to_metres(5.0, 10.0), 1.778);
    }
    #[test]
    fn appended_units_convert() {
        // Length/mass small and astronomical ends.
        close(
            convert_named("Length", 1.0, "au", "km").unwrap(),
            149_597_870.7,
        );
        let ly_km = convert_named("Length", 1.0, "ly", "km").unwrap();
        assert!((ly_km - 9.460_730_472_580_8e12).abs() / ly_km < 1e-12);
        close(convert_named("Length", 2500.0, "µm", "mm").unwrap(), 2.5);
        close(convert_named("Mass", 1.0, "ct", "g").unwrap(), 0.2);
        close(convert_named("Mass", 1.0, "ozt", "g").unwrap(), 31.1034768);
        close(convert_named("Mass", 1.0, "ton", "lb").unwrap(), 2000.0);
        close(convert_named("Mass", 500_000.0, "µg", "g").unwrap(), 0.5);
        // Area/volume cooking and cubic units.
        close(convert_named("Area", 1.0, "ft²", "in²").unwrap(), 144.0);
        close(convert_named("Area", 1.0, "yd²", "ft²").unwrap(), 9.0);
        close(convert_named("Volume", 1.0, "cup", "tbsp").unwrap(), 16.0);
        close(convert_named("Volume", 1.0, "tbsp", "tsp").unwrap(), 3.0);
        close(convert_named("Volume", 1.0, "pt", "cup").unwrap(), 2.0);
        close(convert_named("Volume", 1000.0, "cm³", "l").unwrap(), 1.0);
        close(
            convert_named("Volume", 1.0, "ft³", "l").unwrap(),
            28.316846592,
        );
        // Data decimal/binary tops and bit rates.
        close(convert_named("Data", 1.0, "PB", "TB").unwrap(), 1000.0);
        close(convert_named("Data", 1.0, "TiB", "GiB").unwrap(), 1024.0);
        close(convert_named("Data", 8.0, "Mbit", "MB").unwrap(), 1.0);
        close(convert_named("Data", 1.0, "Gbit", "Mbit").unwrap(), 1000.0);
        // Time/energy/pressure/power/force/angle depth.
        close(convert_named("Time", 1.0, "µs", "ns").unwrap(), 1000.0);
        close(
            convert_named("Energy", 1.0, "BTU", "J").unwrap(),
            1055.05585262,
        );
        let ev = convert_named("Energy", 1.0, "J", "eV").unwrap();
        assert!((ev - 6.241_509_074_460_763e18).abs() / ev < 1e-12, "{ev}");
        close(
            convert_named("Energy", 1.0, "ft·lbf", "J").unwrap(),
            1.3558179483314004,
        );
        close(
            convert_named("Pressure", 760.0, "Torr", "atm").unwrap(),
            1.0,
        );
        close(
            convert_named("Pressure", 1.0, "MPa", "kPa").unwrap(),
            1000.0,
        );
        close(convert_named("Power", 1.0, "MW", "kW").unwrap(), 1000.0);
        close(convert_named("Power", 1.0, "PS", "W").unwrap(), 735.49875);
        close(convert_named("Force", 1.0, "kip", "lbf").unwrap(), 1000.0);
        close(convert_named("Force", 100_000.0, "dyn", "N").unwrap(), 1.0);
        close(convert_named("Angle", 1000.0, "mrad", "rad").unwrap(), 1.0);
    }

    #[test]
    fn rankine_and_absolute_zero() {
        close(
            convert_named("Temperature", 491.67, "°R", "°F").unwrap(),
            32.0,
        );
        close(convert_named("Temperature", 0.0, "K", "°R").unwrap(), 0.0);
        close(
            convert_named("Temperature", -459.67, "°F", "K").unwrap(),
            0.0,
        );
        close(
            convert_named("Temperature", -273.15, "°C", "K").unwrap(),
            0.0,
        );
        // Below absolute zero is refused in every scale.
        assert!(convert_named("Temperature", -273.16, "°C", "K").is_err());
        assert!(convert_named("Temperature", -1.0, "K", "°C").is_err());
        assert!(convert_named("Temperature", -500.0, "°F", "°C").is_err());
        assert!(convert_named("Temperature", -1.0, "°R", "K").is_err());
        let temp = category("Temperature").unwrap();
        assert!(convert(temp, -300.0, 0, 2).is_none());
        assert_eq!(convert_all(temp, -300.0, 0).len(), 0);
        assert!(best_unit(temp, -300.0, 0).is_none());
    }

    #[test]
    fn non_finite_and_overflow_are_refused() {
        assert!(convert_named("Length", f64::NAN, "m", "km").is_err());
        assert!(convert_named("Length", f64::INFINITY, "m", "km").is_err());
        // Result past the finite range: refused, not infinity.
        assert!(convert_named("Length", 1e308, "km", "mm").is_err());
        assert!(convert_named("Data", 1e308, "PB", "bit").is_err());
        assert!(convert_named("Fuel economy", 1e-320, "mpg", "l/100km").is_err());
        // …but a huge value into a larger unit stays finite
        // (no overflow through the base unit on the way).
        let v = convert_named("Length", 1e308, "mm", "km").unwrap();
        assert!((v - 1e302).abs() / v < 1e-12, "{v}");
        let len = category("Length").unwrap();
        let km = find_unit(len, "km").unwrap();
        // convert_all omits the units that would overflow.
        let all = convert_all(len, 1e308, km);
        assert!(all.iter().all(|(_, v)| v.is_finite()));
        assert!(all.len() < len.units.len());
        assert!(best_unit(len, f64::NAN, km).is_none());
    }

    #[test]
    fn aliases_plurals_and_us_spellings() {
        close(
            convert_named("Length", 5.0, "feet", "meters").unwrap(),
            1.524,
        );
        close(convert_named("Mass", 10.0, "lbs", "kg").unwrap(), 4.5359237);
        close(
            convert_named("Mass", 2.0, "metric tons", "kg").unwrap(),
            2000.0,
        );
        close(convert_named("Length", 3.0, "microns", "um").unwrap(), 3.0);
        close(
            convert_named("Volume", 2.0, "liters", "cc").unwrap(),
            2000.0,
        );
        close(
            convert_named("Volume", 1.0, "gallons", "l").unwrap(),
            3.785411784,
        );
        close(
            convert_named("Area", 100.0, "sq ft", "m2").unwrap(),
            9.290304,
        );
        close(
            convert_named("Speed", 100.0, "kph", "mph").unwrap(),
            62.1371192237334,
        );
        close(convert_named("Time", 2.0, "hrs", "mins").unwrap(), 120.0);
        close(
            convert_named("Temperature", 72.0, "degrees Fahrenheit", "C").unwrap(),
            22.22222222222222,
        );
        close(
            convert_named("Angle", 1.0, "revolutions", "degrees").unwrap(),
            360.0,
        );
        // Case-insensitive symbols: mb is megabyte, Mbit is megabit.
        close(convert_named("Data", 1.0, "mb", "KB").unwrap(), 1000.0);
        close(convert_named("Data", 1.0, "Mbit", "KB").unwrap(), 125.0);
    }

    #[test]
    fn quantity_parsing_depth() {
        let (v, cat, idx) = parse_quantity(".5 km").unwrap();
        close(v, 0.5);
        assert_eq!(cat.units[idx].symbol, "km");
        let (v, _, _) = parse_quantity("1,500 m").unwrap();
        close(v, 1500.0);
        assert!(parse_quantity("15,00 m").is_err());
        let (v, cat, _) = parse_quantity("1e-3 km").unwrap();
        close(v, 0.001);
        assert_eq!(cat.name, "Length");
        let (v, cat, idx) = parse_quantity("5eV").unwrap();
        close(v, 5.0);
        assert_eq!(cat.name, "Energy");
        assert_eq!(cat.units[idx].symbol, "eV");
        let (v, cat, _) = parse_quantity("72 F").unwrap();
        close(v, 72.0);
        assert_eq!(cat.name, "Temperature");
        let (_, cat, idx) = parse_quantity("90°").unwrap();
        assert_eq!(cat.name, "Angle");
        assert_eq!(cat.units[idx].symbol, "deg");
        let (v, _, _) = parse_quantity("-2.5 lbs").unwrap();
        close(v, -2.5);
        assert!(parse_quantity("1e999 km").is_err());
        assert_eq!(parse_quantity("5 parsecs").unwrap().1.name, "Length");
        // Compound feet/inches in its common spellings.
        for text in ["5 ft 10 in", "5 feet 10 inches", "5'10\"", "5' 10", "5'10"] {
            let (v, cat, idx) = parse_quantity(text).unwrap();
            assert_eq!(cat.name, "Length", "{text}");
            assert_eq!(cat.units[idx].symbol, "m", "{text}");
            close(v, 1.778);
        }
        let (v, _, _) = parse_quantity("-5'10\"").unwrap();
        close(v, -1.778);
        let (v, _, _) = parse_quantity("6 ft 0 in").unwrap();
        close(v, 1.8288);
        // Bare trailing number after ft is not inches.
        assert!(parse_quantity("5 ft 10").is_err());
        assert!(parse_quantity("5 ft -2 in").is_err());
        // Case is the only difference between knot and kilonewton.
        let (_, cat, _) = parse_quantity("5 kn").unwrap();
        assert_eq!(cat.name, "Speed");
        let (_, cat, _) = parse_quantity("5 kN").unwrap();
        assert_eq!(cat.name, "Force");
    }

    #[test]
    fn best_unit_zero_and_tiny() {
        let len = category("Length").unwrap();
        let m = find_unit(len, "m").unwrap();
        // Zero keeps the source unit, not the last in the list.
        let (unit, v) = best_unit(len, 0.0, m).unwrap();
        assert_eq!(unit.symbol, "m");
        close(v, 0.0);
        // Too small for every unit: smallest unit wins, not the
        // arbitrary last one (nautical mile before this fix).
        let (unit, v) = best_unit(len, 1e-9, m).unwrap();
        assert_eq!(unit.symbol, "nm");
        close(v, 1.0);
        let mass = category("Mass").unwrap();
        let kg = find_unit(mass, "kg").unwrap();
        let (unit, _) = best_unit(mass, 0.0, kg).unwrap();
        assert_eq!(unit.symbol, "kg");
        // Fuel economy at zero is undefined, not the source unit.
        let fuel = category("Fuel economy").unwrap();
        assert!(best_unit(fuel, 0.0, 1).is_none());
        let (unit, v) = best_unit(fuel, 30.0, 1).unwrap();
        assert_eq!(unit.symbol, "mpg");
        close(v, 30.0);
    }

    #[test]
    fn symbols_are_unambiguous_across_categories() {
        // parse_quantity resolves across categories, so a
        // normalised symbol/name must belong to one unit only.
        // (key, category, unit name); a unit whose name equals
        // its symbol (Turn, Bar, BTU) is not an ambiguity.
        let mut seen: Vec<(String, &str, &str)> = Vec::new();
        for cat in CATEGORIES {
            for unit in cat.units {
                for key in [normalize_unit(unit.symbol), normalize_unit(unit.name)] {
                    if let Some((_, other_cat, other_unit)) =
                        seen.iter().find(|(k, _, _)| *k == key)
                    {
                        // The one documented case-only ambiguity:
                        // kn (knot) vs kN (kilonewton), resolved
                        // by the case-sensitive symbol pass.
                        let pair = [(*other_cat, *other_unit), (cat.name, unit.name)];
                        let documented = (key == "kn"
                            && pair.contains(&("Speed", "Knot"))
                            && pair.contains(&("Force", "Kilonewton")))
                            || (key == "f"
                                && pair.contains(&("Temperature", "Fahrenheit"))
                                && pair.contains(&("Capacitance", "Farad")))
                            || (key == "mω"
                                && pair.contains(&("Resistance", "Milliohm"))
                                && pair.contains(&("Resistance", "Megaohm")))
                            // Leap-6 case-only ambiguities, each
                            // resolved by the case-sensitive pass
                            // plus the bare-symbol preservation in
                            // parse_quantity (C/S/G/H/T keep their
                            // older typed readings).
                            || (key == "c"
                                && pair.contains(&("Temperature", "Celsius"))
                                && pair.contains(&("Electric charge", "Coulomb")))
                            || (key == "s"
                                && pair.contains(&("Time", "Second"))
                                && pair.contains(&("Conductance", "Siemens")))
                            || (key == "g"
                                && pair.contains(&("Mass", "Gram"))
                                && pair.contains(&("Magnetic field", "Gauss")))
                            || (key == "h"
                                && pair.contains(&("Time", "Hour"))
                                && pair.contains(&("Inductance", "Henry")))
                            || (key == "t"
                                && pair.contains(&("Mass", "Tonne"))
                                && pair.contains(&("Magnetic field", "Tesla")))
                            || (key == "ms"
                                && pair.contains(&("Time", "Millisecond"))
                                && pair.contains(&("Conductance", "Millisiemens")))
                            || (key == "µs"
                                && pair.contains(&("Time", "Microsecond"))
                                && pair.contains(&("Conductance", "Microsiemens")))
                            || (key == "ns"
                                && pair.contains(&("Time", "Nanosecond"))
                                && pair.contains(&("Conductance", "Nanosiemens")));
                        assert!(
                            documented || (*other_cat, *other_unit) == (cat.name, unit.name),
                            "unit key {key:?} is ambiguous"
                        );
                    } else {
                        seen.push((key, cat.name, unit.name));
                    }
                }
            }
        }
        // Every alias points at a real unit in its category.
        for (alias, cat_name, symbol) in UNIT_ALIASES {
            let cat = category(cat_name).unwrap_or_else(|| panic!("alias {alias}: no {cat_name}"));
            assert!(
                cat.units.iter().any(|u| u.symbol == *symbol),
                "alias {alias} -> {symbol} missing in {cat_name}"
            );
            assert_eq!(
                find_unit(cat, alias).map(|i| cat.units[i].symbol),
                Some(*symbol),
                "alias {alias}"
            );
        }
    }
    #[test]
    fn new_categories_and_units() {
        close(
            convert_named("Torque", 1.0, "lbf·ft", "N·m").unwrap(),
            1.3558179483314004,
        );
        close(
            convert_named("Acceleration", 1.0, "g0", "m/s²").unwrap(),
            9.80665,
        );
        close(
            convert_named("Density", 1.0, "g/cm³", "kg/m³").unwrap(),
            1000.0,
        );
        close(
            convert_named("Data rate", 1.0, "Gbit/s", "MB/s").unwrap(),
            125.0,
        );
        close(
            convert_named("Voltage", 1.0, "kV", "mV").unwrap(),
            1_000_000.0,
        );
        close(convert_named("Resistance", 1.0, "kΩ", "Ω").unwrap(), 1000.0);
        close(
            convert_named("Capacitance", 1.0, "µF", "nF").unwrap(),
            1000.0,
        );
        close(
            convert_named("Pressure", 1013.25, "hPa", "atm").unwrap(),
            1.0,
        );
        close(convert_named("Data", 1.0, "EB", "PB").unwrap(), 1000.0);
        // Category/unit indices of the original table are stable.
        assert_eq!(CATEGORIES[0].name, "Length");
        assert_eq!(CATEGORIES[14].name, "Fuel economy");
        assert_eq!(CATEGORIES[0].units[7].symbol, "mi");
    }

    #[test]
    fn temperature_difference_is_scale_only() {
        close(
            convert_temperature_difference(10.0, "°C", "°F").unwrap(),
            18.0,
        );
        close(
            convert_temperature_difference(-18.0, "°F", "°C").unwrap(),
            -10.0,
        );
        close(convert_temperature_difference(5.0, "K", "°R").unwrap(), 9.0);
        assert!(convert_temperature_difference(1.0, "°C", "m").is_none());
        assert!(convert_temperature_difference(f64::NAN, "°C", "°F").is_none());
    }

    #[test]
    fn programmer_shift_count_never_wraps() {
        // Regression: count was masked to the word first.
        assert_eq!(BitOp::Shl.apply(1, 256, WordSize::Bits8), 0);
        assert_eq!(BitOp::Shl.apply(1, 8, WordSize::Bits8), 0);
        assert_eq!(BitOp::Shl.apply(1, 7, WordSize::Bits8), 128);
        assert_eq!(BitOp::Shr.apply(0x80, 8, WordSize::Bits8), 0);
        assert_eq!(BitOp::Sar.apply(0x80, 100, WordSize::Bits8), 0xFF);
        assert_eq!(BitOp::Sar.apply(0x80, 1, WordSize::Bits8), 0xC0);
        assert_eq!(BitOp::Sar.apply(0x40, 100, WordSize::Bits8), 0);
        assert_eq!(BitOp::Rol.apply(0x81, 1, WordSize::Bits8), 0x03);
        assert_eq!(BitOp::Rol.apply(0x81, 9, WordSize::Bits8), 0x03);
        assert_eq!(BitOp::Ror.apply(0x81, 1, WordSize::Bits8), 0xC0);
        assert_eq!(BitOp::Nand.apply(0xF0, 0xFF, WordSize::Bits8), 0x0F);
        assert_eq!(BitOp::Nor.apply(0xF0, 0x0F, WordSize::Bits8), 0x00);
        assert_eq!(BitOp::Xnor.apply(0xF0, 0xFF, WordSize::Bits8), 0xF0);
        assert_eq!(BitOp::ByteSwap.apply(0x1234, 0, WordSize::Bits16), 0x3412);
        assert_eq!(BitOp::ByteSwap.apply(0x12, 0, WordSize::Bits8), 0x12);
        assert!(BitOp::ByteSwap.is_unary());
    }

    #[test]
    fn parse_int_separator_strictness() {
        assert_eq!(parse_int("FF", Base::Hex, WordSize::Bits8).unwrap(), 0xFF);
        assert_eq!(
            parse_int("1111 1111", Base::Bin, WordSize::Bits8).unwrap(),
            0xFF
        );
        assert_eq!(
            parse_int("1_000", Base::Dec, WordSize::Bits32).unwrap(),
            1000
        );
        for bad in ["F,F", "1,2,3", "F  F", "_FF", "FF_", ""] {
            assert!(
                parse_int(bad, Base::Hex, WordSize::Bits32).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn leap2_categories_flow_light_viscosity() {
        // Flow rate: 60 l/min is 1 l/s is 0.001 m3/s.
        close(
            convert_named("Flow rate", 60.0, "l/min", "l/s").unwrap(),
            1.0,
        );
        close(
            convert_named("Flow rate", 1.0, "m³/s", "l/s").unwrap(),
            1000.0,
        );
        close(
            convert_named("Flow rate", 1.0, "gal/min", "l/min").unwrap(),
            3.785411784,
        );
        close(
            convert_named("Flow rate", 1.0, "ft³/s", "ft³/min").unwrap(),
            60.0,
        );
        // Illuminance / luminous flux.
        close(
            convert_named("Illuminance", 1.0, "fc", "lx").unwrap(),
            10.763910416709722,
        );
        close(
            convert_named("Illuminance", 1.0, "ph", "klx").unwrap(),
            10.0,
        );
        close(
            convert_named("Luminous flux", 2.5, "klm", "lm").unwrap(),
            2500.0,
        );
        // Viscosity: water is ~1 cP = 1 mPa.s and ~1 cSt.
        close(
            convert_named("Dynamic viscosity", 1.0, "cP", "mPa·s").unwrap(),
            1.0,
        );
        close(
            convert_named("Dynamic viscosity", 1.0, "P", "Pa·s").unwrap(),
            0.1,
        );
        close(
            convert_named("Kinematic viscosity", 1.0, "m²/s", "cSt").unwrap(),
            1_000_000.0,
        );
        close(
            convert_named("Kinematic viscosity", 1.0, "cSt", "mm²/s").unwrap(),
            1.0,
        );
        // Typed quantities reach the new categories, and the
        // pre-existing readings they might shadow still win:
        // bare C/F stay temperature, t stays tonne.
        let (v, cat, _) = parse_quantity("10 gpm").unwrap();
        assert_eq!((v, cat.name), (10.0, "Flow rate"));
        let (_, cat, _) = parse_quantity("500 lx").unwrap();
        assert_eq!(cat.name, "Illuminance");
        let (_, cat, _) = parse_quantity("72 C").unwrap();
        assert_eq!(cat.name, "Temperature");
        let (_, cat, _) = parse_quantity("5 t").unwrap();
        assert_eq!(cat.name, "Mass");
        // Every category still converts within itself sanely.
        for cat in CATEGORIES {
            for (i, unit) in cat.units.iter().enumerate() {
                assert!(
                    unit.to_base > 0.0 && unit.to_base.is_finite(),
                    "{}",
                    unit.name
                );
                assert!(convert(cat, 1.0, i, i).is_some(), "{}", unit.name);
            }
        }
    }

    #[test]
    fn leap6_categories_compound_and_log_scales() {
        // New categories convert within themselves.
        close(
            convert_named("Electric charge", 1.0, "Ah", "C").unwrap(),
            3600.0,
        );
        close(
            convert_named("Electric charge", 2500.0, "mAh", "Ah").unwrap(),
            2.5,
        );
        close(
            convert_named("Magnetic field", 1.0, "T", "G").unwrap(),
            10_000.0,
        );
        close(
            convert_named("Radiation activity", 1.0, "Ci", "Bq").unwrap(),
            37_000_000_000.0,
        );
        close(
            convert_named("Equivalent dose", 1.0, "Sv", "rem").unwrap(),
            100.0,
        );
        close(convert_named("Inductance", 1.0, "H", "mH").unwrap(), 1000.0);
        close(
            convert_named("Conductance", 1.0, "S", "mS").unwrap(),
            1000.0,
        );
        // Bare typed symbols keep their older readings.
        assert_eq!(parse_quantity("72 C").unwrap().1.name, "Temperature");
        assert_eq!(parse_quantity("5 S").unwrap().1.name, "Time");
        assert_eq!(parse_quantity("5 T").unwrap().1.name, "Mass");
        assert_eq!(parse_quantity("5 ms").unwrap().1.name, "Time");
        // ...while case-exact new symbols resolve to the new units.
        assert_eq!(parse_quantity("5 mS").unwrap().1.name, "Conductance");
        assert_eq!(parse_quantity("2 Ah").unwrap().1.name, "Electric charge");
        // Compound units with dimensional checking.
        close(convert_compound(36.0, "km/h", "m/s").unwrap(), 10.0);
        close(convert_compound(1.0, "kg*m/s^2", "N").unwrap(), 1.0);
        close(convert_compound(1.0, "g/cm^3", "kg/m^3").unwrap(), 1000.0);
        close(convert_compound(1.0, "kWh", "J").unwrap(), 3_600_000.0);
        close(convert_compound(2.0, "(m/s)^2", "m^2/s^2").unwrap(), 2.0);
        close(convert_compound(1.0, "N·m", "J").unwrap(), 1.0);
        close(convert_compound(60.0, "l/min", "l/s").unwrap(), 1.0);
        let (_, dim) = parse_compound_unit("kg*m/s^2").unwrap();
        assert_eq!(dim.label(), "L M T^-2");
        assert!(convert_compound(1.0, "m", "s").is_err());
        assert!(convert_compound(1.0, "furlong", "m").is_err());
        assert!(convert_compound(1.0, "m^99", "m").is_err());
        assert!(convert_compound(1.0, "m/", "m").is_err());
        assert!(convert_compound(f64::NAN, "m", "km").is_err());
        // Log scales: power vs amplitude factors differ.
        close(power_ratio_to_db(100.0).unwrap(), 20.0);
        close(amplitude_ratio_to_db(100.0).unwrap(), 40.0);
        close(db_to_power_ratio(20.0).unwrap(), 100.0);
        close(db_to_amplitude_ratio(20.0).unwrap(), 10.0);
        close(dbm_to_watts(30.0).unwrap(), 1.0);
        close(watts_to_dbm(1.0).unwrap(), 30.0);
        close(ph_to_hydrogen(7.0).unwrap(), 1e-7);
        close(hydrogen_to_ph(1e-7).unwrap(), 7.0);
        assert!(power_ratio_to_db(0.0).is_none());
        assert!(hydrogen_to_ph(-1.0).is_none());
    }

    // ---- #768 numeric correctness corpus for conversions.
    // References are exact rational arithmetic in Python
    // `decimal` (prec 50) from the unit definitions (1 rpm =
    // 1/60 Hz, T_F = T_C*9/5 + 32, 1 mi = 1609.344 m, 1 nmi =
    // 1852 m, 1 troy oz = 31.1034768 g, 1 oz = 28.349523125 g,
    // 1 lb = 0.45359237 kg, 1 pc = 648000/pi au, 1 ly =
    // 9460730472580800 m), rounded to the nearest f64. A
    // conversion is a couple of f64 operations, so 4e-16
    // relative (two ulps) is the tolerance, with no absolute
    // floor (no reference here is 0).

    fn ref_close(case: &str, got: f64, want: f64, source: &str) {
        let err = (got - want).abs();
        assert!(
            got.is_finite() && err <= 4e-16 * want.abs(),
            "{case}: got {got:e}, reference {want:e} [{source}], error {err:e}"
        );
    }

    #[test]
    fn reference_corpus_linear_and_frequency() {
        let cases: &[(&str, f64, &str, &str, f64, &str)] = &[
            (
                "Frequency",
                1.0,
                "rpm",
                "Hz",
                0.016666666666666666,
                "Decimal(1)/60",
            ),
            (
                "Frequency",
                7200.0,
                "rpm",
                "kHz",
                0.12,
                "Decimal(7200)/60/1000",
            ),
            (
                "Frequency",
                2.45,
                "GHz",
                "rpm",
                147000000000.0,
                "Decimal('2.45')*10**9*60",
            ),
            (
                "Frequency",
                33.333,
                "rpm",
                "Hz",
                0.55555,
                "Decimal('33.333')/60",
            ),
            ("Frequency", 1.0, "Hz", "rpm", 60.0, "Decimal(60)"),
            (
                "Length",
                1.0,
                "nmi",
                "mi",
                1.1507794480235425,
                "Decimal(1852)/Decimal('1609.344')",
            ),
            (
                "Length",
                1.0,
                "pc",
                "ly",
                3.2615637771674337,
                "648000/pi*Decimal('149597870700')/Decimal('9460730472580800')",
            ),
            (
                "Mass",
                1.0,
                "ozt",
                "oz",
                1.0971428571428572,
                "Decimal('31.1034768')/Decimal('28.349523125')",
            ),
            (
                "Mass",
                1.0,
                "long ton",
                "lb",
                2240.0,
                "Decimal('1016.0469088')/Decimal('0.45359237')",
            ),
        ];
        for &(cat, value, from, to, want, source) in cases {
            let got = convert_named(cat, value, from, to).unwrap();
            ref_close(&format!("{value} {from} -> {to}"), got, want, source);
        }
    }

    #[test]
    fn reference_corpus_temperature_absolute_and_difference() {
        let absolute: &[(f64, &str, &str, f64, &str)] = &[
            (98.6, "°F", "°C", 37.0, "(Decimal('98.6')-32)*5/9"),
            (-40.0, "°C", "°F", -40.0, "Decimal(-40)*9/5+32"),
            (0.0, "K", "°F", -459.67, "(0-Decimal('273.15'))*9/5+32"),
            (300.0, "K", "°R", 540.0, "Decimal(300)*9/5"),
            (
                451.0,
                "°F",
                "K",
                505.9277777777778,
                "(Decimal(451)-32)*5/9+Decimal('273.15')",
            ),
            (
                1000.0,
                "°R",
                "°C",
                282.40555555555557,
                "Decimal(1000)*5/9-Decimal('273.15')",
            ),
        ];
        for &(value, from, to, want, source) in absolute {
            let got = convert_named("Temperature", value, from, to).unwrap();
            ref_close(&format!("{value} {from} -> {to}"), got, want, source);
        }
        let difference: &[(f64, &str, &str, f64, &str)] = &[
            (1.0, "°F", "K", 0.5555555555555556, "Decimal(5)/9"),
            (100.0, "K", "°F", 180.0, "Decimal(100)*9/5"),
            (-3.6, "°R", "°C", -2.0, "Decimal('-3.6')*5/9"),
            (37.0, "°C", "°R", 66.6, "Decimal(37)*9/5"),
        ];
        for &(value, from, to, want, source) in difference {
            let got = convert_temperature_difference(value, from, to).unwrap();
            ref_close(
                &format!("difference {value} {from} -> {to}"),
                got,
                want,
                source,
            );
        }
        // Below absolute zero is refused, not converted.
        assert!(convert_named("Temperature", -459.68, "°F", "K").is_err());
        assert!(convert_named("Temperature", -0.001, "K", "°C").is_err());
    }
}

#[cfg(test)]
mod definition_checks {
    use super::{category, convert, convert_named, Category, CATEGORIES};

    // With binary64, rounding to nearest has unit roundoff EPSILON / 2.
    // Two rounded factors and two arithmetic operations contribute at most
    // about 2 EPSILON in one direction. Four EPSILON also covers rounding
    // the reference arithmetic and a round trip, with no absolute floor.
    const RELATIVE_TOLERANCE: f64 = 4.0 * f64::EPSILON;
    // Offsets and cancellation dominate near zero. 1024 covers the largest
    // offset (491.67) and its propagation through a 9/5 scale (885.006).
    // The resulting absolute allowance covers the rounded offsets and up
    // to two affine conversions. Above 1024 the usual relative bound applies.
    const AFFINE_SCALE: f64 = 1024.0;

    #[derive(Clone, Copy)]
    enum Tolerance {
        Exact,
        Relative,
        Affine,
    }

    struct Checks<'a> {
        cat: &'a Category,
        calls: usize,
        anchors: usize,
        trips: usize,
        max_relative: f64,
        max_near_zero: f64,
    }

    impl<'a> Checks<'a> {
        fn new(cat: &'a Category) -> Self {
            Self {
                cat,
                calls: 0,
                anchors: 0,
                trips: 0,
                max_relative: 0.0,
                max_near_zero: 0.0,
            }
        }

        fn description(&self, from: usize, to: usize, input: f64) -> String {
            let unit = |index| {
                self.cat
                    .units
                    .get(index)
                    .map_or("invalid index", |u: &super::Unit| u.symbol)
            };
            format!(
                "{} {} ({from}) -> {} ({to}), input {input:e}",
                self.cat.name,
                unit(from),
                unit(to)
            )
        }

        fn finite(&mut self, from: usize, to: usize, input: f64) -> f64 {
            self.calls += 1;
            match convert(self.cat, input, from, to) {
                Some(got) if got.is_finite() => got,
                got => panic!(
                    "{} expected a finite intermediate, got {got:?}",
                    self.description(from, to, input)
                ),
            }
        }

        fn expect(
            &mut self,
            from: usize,
            to: usize,
            input: f64,
            expected: f64,
            tolerance: Tolerance,
        ) -> f64 {
            self.calls += 1;
            let got = convert(self.cat, input, from, to).unwrap_or_else(|| {
                panic!(
                    "{} expected {expected:e}, got None",
                    self.description(from, to, input)
                )
            });
            let error = (got - expected).abs();
            let limit = match tolerance {
                Tolerance::Exact => 0.0,
                Tolerance::Relative => RELATIVE_TOLERANCE * expected.abs(),
                Tolerance::Affine => RELATIVE_TOLERANCE * expected.abs().max(AFFINE_SCALE),
            };
            let within = match tolerance {
                Tolerance::Exact => got.to_bits() == expected.to_bits(),
                Tolerance::Relative => error <= limit && (expected == 0.0 || got != 0.0),
                Tolerance::Affine => error <= limit,
            };
            assert!(
                got.is_finite() && within,
                "{} expected {expected:e}, got {got:e}, absolute error {error:e}, tolerance {limit:e}",
                self.description(from, to, input)
            );
            if matches!(tolerance, Tolerance::Affine) && expected.abs() < AFFINE_SCALE {
                self.max_near_zero = self.max_near_zero.max(error);
            } else if expected != 0.0 {
                self.max_relative = self.max_relative.max(error / expected.abs());
            }
            got
        }

        fn refuse(&mut self, from: usize, to: usize, input: f64) {
            self.calls += 1;
            let got = convert(self.cat, input, from, to);
            assert!(
                got.is_none(),
                "{} expected None, got {got:?}",
                self.description(from, to, input)
            );
        }

        fn recover(
            &mut self,
            from: usize,
            to: usize,
            original: f64,
            intermediate: f64,
            tolerance: Tolerance,
        ) {
            self.trips += 1;
            self.expect(to, from, intermediate, original, tolerance);
        }

        fn inputs_and_indices(&mut self) {
            let n = self.cat.units.len();
            for index in 0..n {
                for input in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
                    self.refuse(index, index, input);
                    self.refuse(index, (index + 1) % n, input);
                }
                self.expect(index, index, 0.125, 0.125, Tolerance::Exact);
                self.expect(index, index, f64::MAX, f64::MAX, Tolerance::Exact);
                self.refuse(n, index, 1.0);
                self.refuse(index, usize::MAX, 1.0);
            }
        }

        fn report(&self, group: &str) {
            eprintln!(
                "conversion coverage\t{group}\t{}\t{}\t{}\t{}\t{}\t{:.17e}\t{:.17e}",
                self.cat.name,
                self.cat.units.len(),
                self.anchors,
                self.calls,
                self.trips,
                self.max_relative,
                self.max_near_zero
            );
        }
    }

    // SI Brochure: https://www.bipm.org/en/publications/si-brochure
    // NIST HB 44, Appendix C: https://doi.org/10.6028/NIST.HB.44-2026
    // NIST SP 811, Appendix B: https://www.nist.gov/pml/special-publication-811/nist-guide-si-appendix-b-conversion-factors
    // UK gallon: https://www.legislation.gov.uk/ukpga/1985/72/schedule/1
    // IAU distance resolutions:
    // https://www.iau.org/static/resolutions/IAU2012_English.pdf
    // https://www.iau.org/static/resolutions/IAU2015_English.pdf
    // Julian century: https://aa.usno.navy.mil/downloads/Circular_163.pdf
    // IEC binary prefixes: https://www.iec.ch/prefixes-binary-multiples
    // CGPM standard gravity/atmosphere: https://www.bipm.org/en/committees/cg/cgpm/3-1901/resolution-2
    // https://www.bipm.org/en/committees/cg/cgpm/10-1954/resolution-4
    // Standard Atmosphere (mercury column convention and sea-level sound speed):
    // https://ntrs.nasa.gov/citations/19770009539
    // CGS in the revised SI: https://www.nist.gov/publications/electromagnetic-units-giorgi-system-and-revised-international-system-units
    //
    // Each row gives the value of one named unit in a specified reference unit.
    // Derived values were evaluated independently with Python Decimal (70 digits)
    // from the definitions in the comments, then rounded to binary64.
    type LinearDefinition = (&'static str, &'static str, &'static [(&'static str, f64)]);
    const LINEAR: &[LinearDefinition] = &[
        // BIPM SI prefixes. NIST HB 44 (international inch and nautical mile). IAU au, parsec and
        // Julian light-year.
        (
            "Length",
            "m",
            &[
                ("mm", 0.001),
                ("cm", 0.01),
                ("m", 1.0),
                ("km", 1000.0),
                ("in", 0.0254),
                ("ft", 0.3048),
                ("yd", 0.9144),
                ("mi", 1609.344),
                ("nmi", 1852.0),
                ("µm", 1e-06),
                ("au", 149597870700.0),
                ("ly", 9460730472580800.0),
                ("nm", 1e-09),
                ("pc", 3.085677581491367e+16),
            ],
        ),
        // BIPM SI prefixes. NIST HB 44 and UK Weights and Measures Act (avoirdupois, troy, carat).
        (
            "Mass",
            "kg",
            &[
                ("mg", 1e-06),
                ("g", 0.001),
                ("kg", 1.0),
                ("t", 1000.0),
                ("oz", 0.028349523125),
                ("lb", 0.45359237),
                ("st", 6.35029318),
                ("µg", 1e-09),
                ("ct", 0.0002),
                ("ozt", 0.0311034768),
                ("ton", 907.18474),
                ("long ton", 1016.0469088),
                ("gr", 6.479891e-05),
            ],
        ),
        // BIPM SI. NIST HB 44 (square the international lengths. acre = 43560 ft²).
        (
            "Area",
            "m²",
            &[
                ("m²", 1.0),
                ("km²", 1000000.0),
                ("ha", 10000.0),
                ("ac", 4046.8564224),
                ("ft²", 0.09290304),
                ("mi²", 2589988.110336),
                ("cm²", 0.0001),
                ("in²", 0.00064516),
                ("yd²", 0.83612736),
            ],
        ),
        // BIPM SI. NIST HB 44 (US liquid/household measures). UK Weights and Measures Act
        // (imperial).
        (
            "Volume",
            "l",
            &[
                ("ml", 0.001),
                ("l", 1.0),
                ("m³", 1000.0),
                ("gal", 3.785411784),
                ("fl oz", 0.0295735295625),
                ("imp gal", 4.54609),
                ("cm³", 0.001),
                ("ft³", 28.316846592),
                ("cup", 0.2365882365),
                ("pt", 0.473176473),
                ("tbsp", 0.01478676478125),
                ("tsp", 0.00492892159375),
                ("qt", 0.946352946),
                ("imp pt", 0.56826125),
                ("imp fl oz", 0.0284130625),
            ],
        ),
        // NIST SP 811 (international distances per second or hour).
        // U.S. Standard Atmosphere gives about 340.294 m/s at sea level
        // and 288.15 K. The Mach model uses this rounded to 0.01 m/s.
        (
            "Speed",
            "m/s",
            &[
                ("m/s", 1.0),
                ("km/h", 0.2777777777777778),
                ("mph", 0.44704),
                ("kn", 0.5144444444444445),
                ("ft/s", 0.3048),
                ("Mach", 340.29),
            ],
        ),
        // IEC binary multiples (2^10 per step, 8 bits per byte). BIPM SI decimal prefixes.
        (
            "Data",
            "B",
            &[
                ("bit", 0.125),
                ("B", 1.0),
                ("KB", 1000.0),
                ("MB", 1000000.0),
                ("GB", 1000000000.0),
                ("TB", 1000000000000.0),
                ("KiB", 1024.0),
                ("MiB", 1048576.0),
                ("GiB", 1073741824.0),
                ("PB", 1000000000000000.0),
                ("TiB", 1099511627776.0),
                ("Mbit", 125000.0),
                ("Gbit", 125000000.0),
                ("kbit", 125.0),
                ("Tbit", 125000000000.0),
                ("EB", 1e+18),
                ("PiB", 1125899906842624.0),
            ],
        ),
        // BIPM SI (60 s/min, 60 min/h, 24 h/d). IAU/USNO (365.25 d per Julian year).
        (
            "Time",
            "s",
            &[
                ("ms", 0.001),
                ("s", 1.0),
                ("min", 60.0),
                ("h", 3600.0),
                ("d", 86400.0),
                ("wk", 604800.0),
                ("yr", 31557600.0),
                ("µs", 1e-06),
                ("ns", 1e-09),
            ],
        ),
        // BIPM SI (J, W, eV). NIST SP 811 (thermochemical cal, IT BTU, foot-pound-force).
        (
            "Energy",
            "J",
            &[
                ("J", 1.0),
                ("kJ", 1000.0),
                ("cal", 4.184),
                ("kcal", 4184.0),
                ("Wh", 3600.0),
                ("kWh", 3600000.0),
                ("BTU", 1055.05585262),
                ("eV", 1.602176634e-19),
                ("ft·lbf", 1.3558179483314003),
            ],
        ),
        // BIPM CGPM (standard atmosphere and gravity). NIST SP 811
        // (bar, psi, conventional mercury columns, Torr = atm/760).
        // Standard Atmosphere uses 13595.1 kg/m³ for the conventional
        // column. Multiply by standard gravity and column height.
        (
            "Pressure",
            "Pa",
            &[
                ("Pa", 1.0),
                ("kPa", 1000.0),
                ("bar", 100000.0),
                ("atm", 101325.0),
                ("psi", 6894.757293168362),
                ("mmHg", 133.322387415),
                ("Torr", 133.32236842105263),
                ("inHg", 3386.388640341),
                ("MPa", 1000000.0),
                ("hPa", 100.0),
                ("mbar", 100.0),
            ],
        ),
        // NIST SP 811 (mechanical hp = 550 ft·lbf/s. metric hp = 75 kgf·m/s. IT BTU per hour).
        (
            "Power",
            "W",
            &[
                ("W", 1.0),
                ("kW", 1000.0),
                ("hp", 745.6998715822702),
                ("BTU/h", 0.2930710701722222),
                ("MW", 1000000.0),
                ("PS", 735.49875),
            ],
        ),
        // BIPM CGPM standard gravity. NIST SP 811 (lbf = lb·g₀. dyn = g·cm/s². kip = 1000 lbf).
        (
            "Force",
            "N",
            &[
                ("N", 1.0),
                ("kN", 1000.0),
                ("lbf", 4.4482216152605),
                ("kgf", 9.80665),
                ("dyn", 1e-05),
                ("kip", 4448.2216152605),
            ],
        ),
        // BIPM SI and NIST SP 811 (360° = 2π rad = 400 gon, sexagesimal arcminutes/seconds).
        (
            "Angle",
            "deg",
            &[
                ("deg", 1.0),
                ("rad", 57.29577951308232),
                ("grad", 0.9),
                ("turn", 360.0),
                ("arcmin", 0.016666666666666666),
                ("arcsec", 0.0002777777777777778),
                ("mrad", 0.05729577951308232),
            ],
        ),
        // BIPM SI and NIST SP 811 (Hz = 1/s. rpm = revolutions per 60 seconds).
        (
            "Frequency",
            "Hz",
            &[
                ("Hz", 1.0),
                ("kHz", 1000.0),
                ("MHz", 1000000.0),
                ("GHz", 1000000000.0),
                ("THz", 1000000000000.0),
                ("rpm", 0.016666666666666666),
            ],
        ),
        // NIST SP 811 (force times exact international length. ounce-force = lbf/16).
        (
            "Torque",
            "N·m",
            &[
                ("N·m", 1.0),
                ("lbf·ft", 1.3558179483314003),
                ("kgf·m", 9.80665),
                ("dyn·cm", 1e-07),
                ("ozf·in", 0.0070615518142260435),
            ],
        ),
        // BIPM CGPM standard gravity. NIST SP 811 (Gal = cm/s², international foot).
        (
            "Acceleration",
            "m/s²",
            &[
                ("m/s²", 1.0),
                ("g0", 9.80665),
                ("ft/s²", 0.3048),
                ("km/h/s", 0.2777777777777778),
                ("cm/s²", 0.01),
            ],
        ),
        // NIST HB 44 (international pound divided by cubic foot or US liquid gallon). BIPM SI
        // prefixes.
        (
            "Density",
            "kg/m³",
            &[
                ("kg/m³", 1.0),
                ("g/cm³", 1000.0),
                ("g/ml", 1000.0),
                ("lb/ft³", 16.018463373960138),
                ("lb/gal", 119.82642731689663),
            ],
        ),
        // IEC binary multiples and 8 bits per byte. BIPM SI decimal prefixes and second.
        (
            "Data rate",
            "bit/s",
            &[
                ("bit/s", 1.0),
                ("kbit/s", 1000.0),
                ("Mbit/s", 1000000.0),
                ("Gbit/s", 1000000000.0),
                ("B/s", 8.0),
                ("KB/s", 8000.0),
                ("MB/s", 8000000.0),
                ("GiB/s", 8589934592.0),
            ],
        ),
        // BIPM SI Brochure (powers of ten for SI prefixes).
        (
            "Voltage",
            "V",
            &[("V", 1.0), ("mV", 0.001), ("kV", 1000.0), ("µV", 1e-06)],
        ),
        // BIPM SI Brochure (powers of ten for SI prefixes).
        (
            "Current",
            "A",
            &[("A", 1.0), ("mA", 0.001), ("µA", 1e-06), ("kA", 1000.0)],
        ),
        // BIPM SI Brochure (powers of ten for SI prefixes).
        (
            "Resistance",
            "Ω",
            &[("Ω", 1.0), ("mΩ", 0.001), ("kΩ", 1000.0), ("MΩ", 1000000.0)],
        ),
        // BIPM SI Brochure (powers of ten for SI prefixes).
        (
            "Capacitance",
            "F",
            &[
                ("F", 1.0),
                ("mF", 0.001),
                ("µF", 1e-06),
                ("nF", 1e-09),
                ("pF", 1e-12),
            ],
        ),
        // BIPM SI (L = dm³ and time units). NIST HB 44 (US liquid gallon and cubic foot).
        (
            "Flow rate",
            "m³/s",
            &[
                ("m³/s", 1.0),
                ("l/s", 0.001),
                ("l/min", 1.6666666666666667e-05),
                ("m³/h", 0.0002777777777777778),
                ("gal/min", 6.30901964e-05),
                ("ft³/s", 0.028316846592),
                ("ft³/min", 0.0004719474432),
            ],
        ),
        // BIPM SI (lx = lm/m²). NIST SP 811 (foot-candle = lm/ft². phot = lm/cm²).
        (
            "Illuminance",
            "lx",
            &[
                ("lx", 1.0),
                ("klx", 1000.0),
                ("mlx", 0.001),
                ("fc", 10.763910416709722),
                ("ph", 10000.0),
            ],
        ),
        // BIPM SI Brochure (powers of ten for SI prefixes).
        (
            "Luminous flux",
            "lm",
            &[("lm", 1.0), ("klm", 1000.0), ("mlm", 0.001)],
        ),
        // NIST SP 811 (poise = 0.1 Pa·s). BIPM SI prefixes.
        (
            "Dynamic viscosity",
            "Pa·s",
            &[("Pa·s", 1.0), ("mPa·s", 0.001), ("P", 0.1), ("cP", 0.001)],
        ),
        // NIST SP 811 (stokes = cm²/s). BIPM SI prefixes.
        (
            "Kinematic viscosity",
            "m²/s",
            &[("m²/s", 1.0), ("mm²/s", 1e-06), ("cSt", 1e-06)],
        ),
        // BIPM SI (C = A·s). NIST on CGS and Revised SI (statC uses historical fixed-μ₀ convention,
        // 1/(10c)).
        (
            "Electric charge",
            "C",
            &[
                ("C", 1.0),
                ("Ah", 3600.0),
                ("mAh", 3.6),
                ("mC", 0.001),
                ("µC", 1e-06),
                ("statC", 3.3356409519815207e-10),
            ],
        ),
        // NIST SP 811 (maxwell = 10⁻⁸ Wb). BIPM SI prefixes.
        (
            "Magnetic flux",
            "Wb",
            &[("Wb", 1.0), ("mWb", 0.001), ("Mx", 1e-08)],
        ),
        // NIST SP 811 (gauss = 10⁻⁴ T). BIPM SI prefixes.
        (
            "Magnetic field",
            "T",
            &[
                ("T", 1.0),
                ("mT", 0.001),
                ("µT", 1e-06),
                ("nT", 1e-09),
                ("G", 0.0001),
            ],
        ),
        // BIPM SI Brochure (powers of ten for SI prefixes).
        (
            "Inductance",
            "H",
            &[("H", 1.0), ("mH", 0.001), ("µH", 1e-06), ("nH", 1e-09)],
        ),
        // BIPM SI Brochure (powers of ten for SI prefixes).
        (
            "Conductance",
            "S",
            &[("S", 1.0), ("mS", 0.001), ("µS", 1e-06), ("nS", 1e-09)],
        ),
        // BIPM SI Brochure (powers of ten for SI prefixes).
        (
            "Luminous intensity",
            "cd",
            &[("cd", 1.0), ("mcd", 0.001), ("kcd", 1000.0)],
        ),
        // NIST SP 811 (curie = 3.7×10¹⁰ Bq). BIPM SI (Bq = 1/s) and prefixes.
        (
            "Radiation activity",
            "Bq",
            &[
                ("Bq", 1.0),
                ("kBq", 1000.0),
                ("MBq", 1000000.0),
                ("GBq", 1000000000.0),
                ("Ci", 37000000000.0),
                ("mCi", 37000000.0),
                ("µCi", 37000.0),
                ("dpm", 0.016666666666666666),
            ],
        ),
        // BIPM SI Brochure (powers of ten for SI prefixes).
        (
            "Absorbed dose",
            "Gy",
            &[("Gy", 1.0), ("mGy", 0.001), ("cGy", 0.01), ("kGy", 1000.0)],
        ),
        // NIST SP 811 (rem = 0.01 Sv). BIPM SI prefixes.
        (
            "Equivalent dose",
            "Sv",
            &[("Sv", 1.0), ("mSv", 0.001), ("µSv", 1e-06), ("rem", 0.01)],
        ),
    ];

    #[test]
    fn catalog_matches_reference_units() {
        let special = [
            ("Temperature", ["°C", "°F", "K", "°R"]),
            ("Fuel economy", ["l/100km", "mpg", "mpg imp", "km/l"]),
        ];
        assert_eq!(CATEGORIES.len(), LINEAR.len() + special.len());
        // Require unique categories and units on both sides. A catalog
        // addition, removal, or change of meaning must update the reference.
        for cat in CATEGORIES {
            let linear = LINEAR.iter().filter(|(name, ..)| *name == cat.name).count();
            let nonlinear = special.iter().filter(|(name, _)| *name == cat.name).count();
            assert_eq!(linear + nonlinear, 1, "{}", cat.name);
        }
        for &(name, _, reference) in LINEAR {
            let cat = category(name).unwrap();
            assert_eq!(cat.units.len(), reference.len(), "{name}");
            for unit in cat.units {
                assert_eq!(
                    reference
                        .iter()
                        .filter(|&&(symbol, _)| symbol == unit.symbol)
                        .count(),
                    1,
                    "{name} {}",
                    unit.symbol
                );
            }
            for &(symbol, _) in reference {
                assert_eq!(
                    cat.units
                        .iter()
                        .filter(|unit| unit.symbol == symbol)
                        .count(),
                    1,
                    "{name} {symbol}"
                );
            }
        }
        for (name, symbols) in special {
            let cat = category(name).unwrap();
            assert_eq!(
                cat.units.iter().map(|u| u.symbol).collect::<Vec<_>>(),
                symbols,
                "{name}"
            );
        }
    }

    #[test]
    fn linear_catalog_factors_are_correctly_rounded() {
        let mut errors = Vec::new();
        for &(name, _, reference) in LINEAR {
            let cat = category(name).unwrap();
            for unit in cat.units {
                let (_, expected) = reference
                    .iter()
                    .find(|&&(symbol, _)| symbol == unit.symbol)
                    .unwrap();
                // Includes the rounded model values where the unit itself
                // is approximate, e.g. Mach at sea level.
                if unit.to_base != *expected {
                    let error = (unit.to_base - expected).abs();
                    let ulps = unit.to_base.to_bits().abs_diff(expected.to_bits());
                    errors.push(format!(
                        "{name} {} -> reference unit, input 1, expected {expected:e}, got {:e}, absolute error {error:e}, {ulps} ULP, tolerance 0 ULP",
                        unit.symbol, unit.to_base
                    ));
                }
            }
        }
        assert!(errors.is_empty(), "{}", errors.join("\n"));
    }

    #[test]
    fn linear_definitions_and_round_trips() {
        use Tolerance::{Exact, Relative};
        // Every intermediate in these samples is normal whenever the
        // input is nonzero, even for the largest/smallest catalog ratio.
        let samples = [
            1.0, -1.0, 0.125, -123.456, 1e-12, 1e12, 1e-280, 1e280, 0.0, -0.0,
        ];
        for &(name, base, reference) in LINEAR {
            let cat = category(name).unwrap();
            let mut checks = Checks::new(cat);
            let factor = |symbol| reference.iter().find(|&&(key, _)| key == symbol).unwrap().1;
            let base_index = cat.units.iter().position(|u| u.symbol == base).unwrap();
            for (from, source) in cat.units.iter().enumerate() {
                let source_factor = factor(source.symbol);
                if from != base_index {
                    checks.expect(from, base_index, 1.0, source_factor, Relative);
                    checks.anchors += 1;
                }
                for (to, target) in cat.units.iter().enumerate() {
                    let target_factor = factor(target.symbol);
                    if from == to {
                        checks.expect(from, to, -0.0, -0.0, Exact);
                        continue;
                    }
                    for value in samples {
                        let expected = (value * source_factor) / target_factor;
                        let tolerance = if value == 0.0 { Exact } else { Relative };
                        let got = checks.expect(from, to, value, expected, tolerance);
                        checks.recover(from, to, value, got, tolerance);
                    }
                    if source_factor > target_factor {
                        checks.refuse(from, to, f64::MAX);
                    } else {
                        checks.expect(
                            from,
                            to,
                            f64::MAX,
                            f64::MAX * (source_factor / target_factor),
                            Relative,
                        );
                    }
                }
            }
            checks.inputs_and_indices();
            checks.report("linear");
        }
    }

    #[test]
    fn linear_subnormal_results_and_underflow() {
        use Tolerance::Exact;
        let mut checks = Checks::new(category("Data").unwrap());
        // A byte has eight bits (IEC). Subnormal multiples of 2^-1074
        // are exact here. One eighth of the minimum rounds to signed zero.
        let min = f64::from_bits(1);
        let bit = checks
            .cat
            .units
            .iter()
            .position(|u| u.symbol == "bit")
            .unwrap();
        let byte = checks
            .cat
            .units
            .iter()
            .position(|u| u.symbol == "B")
            .unwrap();
        let got = checks.expect(byte, bit, min, f64::from_bits(8), Exact);
        checks.recover(byte, bit, min, got, Exact);
        checks.expect(bit, byte, min, 0.0, Exact);
        checks.expect(bit, byte, -min, -0.0, Exact);
        checks.report("subnormal");
    }

    #[test]
    fn temperature_scale_anchors_and_round_trips() {
        use Tolerance::{Affine, Exact};
        let mut checks = Checks::new(category("Temperature").unwrap());
        // BIPM SI Brochure and NIST SP 811 B.9. Conventional scale
        // points in °C, °F, K, °R, with zero represented in every scale.
        let anchors = [
            [0.0, 32.0, 273.15, 491.67],
            [100.0, 212.0, 373.15, 671.67],
            [-273.15, -459.67, 0.0, 0.0],
            [-40.0, -40.0, 233.15, 419.67],
            [-17.777_777_777_777_78, 0.0, 255.372_222_222_222_23, 459.67],
        ];
        for from in 0..checks.cat.units.len() {
            checks.expect(from, from, -0.0, -0.0, Exact);
            for to in 0..checks.cat.units.len() {
                if from == to {
                    continue;
                }
                for point in anchors {
                    checks.expect(from, to, point[from], point[to], Affine);
                    checks.anchors += 1;
                }
                // Crossing an offset with a tiny input can erase it.
                // The affine allowance reflects the scale of that offset.
                for input in [0.0, -0.0, 1.0, 0.125, 1e-280, 1e-12, 1e12, 1e307] {
                    let got = checks.finite(from, to, input);
                    checks.recover(from, to, input, got, Affine);
                }
                if from < 2 {
                    for input in [-1.0, -123.456] {
                        let got = checks.finite(from, to, input);
                        checks.recover(from, to, input, got, Affine);
                    }
                }
            }
        }
        checks.inputs_and_indices();
        checks.report("affine");
    }

    #[test]
    fn temperature_absolute_zero_checks_the_input_scale() {
        use Tolerance::Exact;
        let mut checks = Checks::new(category("Temperature").unwrap());
        // NIST SP 811 B.9. The next smaller binary64 number in
        // each scale is outside the domain, even for identity.
        let zero = [-273.15_f64, -459.67, 0.0, 0.0];
        for (from, &minimum) in zero.iter().enumerate() {
            for (to, &expected) in zero.iter().enumerate() {
                checks.expect(from, to, minimum, expected, Exact);
                checks.finite(from, to, minimum.next_up());
                checks.refuse(from, to, minimum.next_down());
                checks.refuse(from, to, minimum - 1.0);
            }
            let symbol = checks.cat.units[from].symbol;
            checks.calls += 1;
            assert_eq!(
                convert_named("Temperature", minimum.next_down(), symbol, "K").unwrap_err(),
                "temperature is below absolute zero",
                "{symbol}, input {:e}",
                minimum.next_down()
            );
        }
        checks.report("absolute zero");
    }

    #[test]
    fn temperature_absolute_scales_preserve_small_values() {
        use Tolerance::{Exact, Relative};
        let mut checks = Checks::new(category("Temperature").unwrap());
        // NIST SP 811 B.9 gives 1 °R = 5/9 K for absolute scales.
        // Neither scale has an offset, including for subnormals.
        for (from, to, input, expected) in [(2, 3, 1e-280, 1.8e-280), (3, 2, 9e-280, 5e-280)] {
            let got = checks.expect(from, to, input, expected, Relative);
            checks.recover(from, to, input, got, Relative);
        }
        checks.expect(2, 3, f64::from_bits(1), f64::from_bits(2), Exact);
        // Same degree size, with only a finite additive offset.
        checks.expect(1, 3, f64::MAX, f64::MAX, Exact);
        checks.expect(3, 1, f64::MAX, f64::MAX, Exact);
        checks.expect(2, 0, f64::MAX, f64::MAX, Exact);
        checks.refuse(2, 3, f64::MAX);
        checks.report("absolute scales");
    }

    #[test]
    fn fuel_economy_definitions_and_round_trips() {
        use Tolerance::{Exact, Relative};
        let mut checks = Checks::new(category("Fuel economy").unwrap());
        // NIST SP 811 Appendix B, NIST HB 44 and UK Weights and
        // Measures Act. One mile is 1.609344 km. US liquid gallon =
        // 231 in³ = 3.785411784 L; imperial gallon = 4.54609 L.
        // At input 1, the reciprocal coefficients are 100 times
        // litres per gallon divided by km per mile (100 for km/L).
        // Ratios of the coefficients convert between economy units.
        // All of these anchors were evaluated in Decimal.
        let anchors = [
            [1.0, 235.214_583_333_333_34, 282.480_936_331_822_14, 100.0],
            [
                235.214_583_333_333_34,
                1.0,
                1.200_949_925_504_855,
                0.425_143_707_430_272,
            ],
            [
                282.480_936_331_822_14,
                0.832_674_184_628_988_9,
                1.0,
                0.354_006_189_934_647_1,
            ],
            [100.0, 2.352_145_833_333_333, 2.824_809_363_318_221_4, 1.0],
        ];
        for (from, row) in anchors.iter().enumerate() {
            for (to, &anchor) in row.iter().enumerate() {
                for invalid in [0.0, -0.0, -1.0, -f64::from_bits(1)] {
                    checks.refuse(from, to, invalid);
                }
                if from == to {
                    let min = f64::from_bits(1);
                    checks.expect(from, to, min, min, Exact);
                    continue;
                }
                // A reciprocal at input 1 returns the coefficient
                // itself, so its binary64 representation must match.
                let tolerance = if from == 0 || to == 0 {
                    Exact
                } else {
                    Relative
                };
                checks.expect(from, to, 1.0, anchor, tolerance);
                checks.anchors += 1;
                for input in [0.125, 1.0, 123.456, 1e-12, 1e12, 1e-305, 1e307] {
                    let expected = if from == 0 || to == 0 {
                        anchor / input
                    } else {
                        anchor * input
                    };
                    let got = checks.expect(from, to, input, expected, Relative);
                    checks.recover(from, to, input, got, Relative);
                }
            }
        }
        checks.inputs_and_indices();
        checks.report("fuel");
    }

    #[test]
    fn fuel_economy_handles_extreme_economy_without_a_reciprocal() {
        use Tolerance::{Exact, Relative};
        let mut checks = Checks::new(category("Fuel economy").unwrap());
        // The intermediate L/100 km would overflow for these inputs.
        // Decimal references use the exact binary64 input and exact
        // gallon/mile definitions, rounded only at the end.
        let got = checks.expect(3, 1, 1e-308, 2.352_145_833_333_333e-308, Relative);
        checks.recover(3, 1, 1e-308, got, Exact);
        let subnormal = 1.200_949_925_504_86e-310;
        let got = checks.expect(1, 2, 1e-310, subnormal, Exact);
        checks.recover(1, 2, 1e-310, got, Exact);
        checks.expect(3, 2, f64::from_bits(1), f64::from_bits(3), Exact);
        checks.expect(1, 2, 1e308, 1.200_949_925_504_855e308, Relative);
        checks.expect(0, 3, f64::MAX, 5.562_684_646_268_004e-307, Relative);
        checks.refuse(1, 2, f64::MAX);
        checks.refuse(3, 0, f64::from_bits(1));
        checks.refuse(0, 1, f64::from_bits(1));
        // The exact economy is positive but rounds to zero.
        checks.refuse(1, 3, f64::from_bits(1));
        checks.report("fuel extremes");
    }
}
