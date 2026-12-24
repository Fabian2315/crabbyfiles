//! Value conversion depth (Clipboard Leap-9): colours,
//! dates/times/durations, URLs and unit quantities.
//!
//! History already *classifies* these shapes
//! (`analytics::classify_deep`, `model::EntryKind::Color`)
//! but could not answer the follow-up questions a clipboard
//! user actually asks: what is this hex colour in HSL, does
//! text on it pass WCAG contrast, what date is this unix
//! timestamp, how long is `PT2H30M`, which parts of this URL
//! are tracking noise, and how many kilometres is 5 miles?
//! This module is those conversions, pure and bounded.
//!
//! Privacy: entry wrappers refuse sensitive entries
//! (effective sensitivity). URL reports never echo userinfo
//! (a password in userinfo makes the entry sensitive and it
//! is refused before parsing; a bare username is reported
//! only as present/absent and stripped from cleaned URLs).
//! All parsers are strict and total: hostile input is an
//! error, never a panic, and non-finite numbers are refused.

use crate::model::{looks_sensitive, Entry};
use crate::paste::strip_tracking_params;

/// Largest value text examined.
pub const MAX_VALUE_BYTES: usize = 64 * 1024;

fn refuse_sensitive(entry: &Entry) -> Result<(), String> {
    if entry.is_sensitive() {
        return Err("refused: sensitive entries are never converted".into());
    }
    Ok(())
}

fn check_text(text: &str) -> Result<&str, String> {
    if text.len() > MAX_VALUE_BYTES {
        return Err(format!(
            "value is {} bytes; the limit is {MAX_VALUE_BYTES}",
            text.len()
        ));
    }
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("value is empty".into());
    }
    Ok(trimmed)
}

// ---------------------------------------------------------------------
// Colours
// ---------------------------------------------------------------------

/// An sRGB colour with alpha.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgba {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

const NAMED_COLORS: &[(&str, (u8, u8, u8))] = &[
    ("black", (0, 0, 0)),
    ("white", (255, 255, 255)),
    ("red", (255, 0, 0)),
    ("green", (0, 128, 0)),
    ("lime", (0, 255, 0)),
    ("blue", (0, 0, 255)),
    ("navy", (0, 0, 128)),
    ("teal", (0, 128, 128)),
    ("aqua", (0, 255, 255)),
    ("cyan", (0, 255, 255)),
    ("magenta", (255, 0, 255)),
    ("fuchsia", (255, 0, 255)),
    ("yellow", (255, 255, 0)),
    ("orange", (255, 165, 0)),
    ("purple", (128, 0, 128)),
    ("pink", (255, 192, 203)),
    ("brown", (165, 42, 42)),
    ("gray", (128, 128, 128)),
    ("grey", (128, 128, 128)),
    ("silver", (192, 192, 192)),
    ("maroon", (128, 0, 0)),
    ("olive", (128, 128, 0)),
    ("gold", (255, 215, 0)),
    ("indigo", (75, 0, 130)),
    ("violet", (238, 130, 238)),
    ("coral", (255, 127, 80)),
    ("salmon", (250, 128, 114)),
    ("khaki", (240, 230, 140)),
    ("beige", (245, 245, 220)),
    ("ivory", (255, 255, 240)),
    ("turquoise", (64, 224, 208)),
    ("crimson", (220, 20, 60)),
];

/// Parse a colour: `#rgb`, `#rgba`, `#rrggbb`, `#rrggbbaa`,
/// `rgb()`/`rgba()` (comma or space/slash syntax, percentages
/// allowed), `hsl()`/`hsla()`, or a common named colour.
pub fn parse_color(text: &str) -> Result<Rgba, String> {
    let t = check_text(text)?;
    if let Some(hex) = t.strip_prefix('#') {
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("{t:?} is not a hex colour"));
        }
        let nibble = |i: usize| -> Result<u8, String> {
            u8::from_str_radix(&hex[i..i + 1], 16)
                .map(|v| v * 17)
                .map_err(|_| "bad hex colour".to_string())
        };
        let byte = |i: usize| -> Result<u8, String> {
            u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| "bad hex colour".to_string())
        };
        return match hex.len() {
            3 => Ok(Rgba {
                r: nibble(0)?,
                g: nibble(1)?,
                b: nibble(2)?,
                a: 255,
            }),
            4 => Ok(Rgba {
                r: nibble(0)?,
                g: nibble(1)?,
                b: nibble(2)?,
                a: nibble(3)?,
            }),
            6 => Ok(Rgba {
                r: byte(0)?,
                g: byte(2)?,
                b: byte(4)?,
                a: 255,
            }),
            8 => Ok(Rgba {
                r: byte(0)?,
                g: byte(2)?,
                b: byte(4)?,
                a: byte(6)?,
            }),
            _ => Err(format!(
                "hex colour must have 3, 4, 6 or 8 digits, got {}",
                hex.len()
            )),
        };
    }
    let lower = t.to_ascii_lowercase();
    if let Some((_, (r, g, b))) = NAMED_COLORS.iter().find(|(name, _)| *name == lower) {
        return Ok(Rgba {
            r: *r,
            g: *g,
            b: *b,
            a: 255,
        });
    }
    for (prefix, is_hsl) in [("rgb", false), ("hsl", true)] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            let rest = rest.strip_prefix('a').unwrap_or(rest);
            let Some(inner) = rest.strip_prefix('(').and_then(|r| r.strip_suffix(')')) else {
                return Err(format!("{t:?} is not a colour"));
            };
            let (main, alpha) = match inner.split_once('/') {
                Some((main, alpha)) => (main, Some(alpha.trim())),
                None => (inner, None),
            };
            // One separator grammar only: comma form
            // (`rgb(1, 2, 3[, a])`) or space form with
            // slash alpha (`rgb(1 2 3 / a)`). Empty
            // components and mixed forms are malformed,
            // not silently dropped/reinterpreted.
            let parts: Vec<&str> = if main.contains(',') {
                if alpha.is_some() {
                    return Err(format!("{t:?} mixes comma and slash-alpha colour syntax"));
                }
                let raw: Vec<&str> = main.split(',').map(|p| p.trim()).collect();
                if raw
                    .iter()
                    .any(|p| p.is_empty() || p.contains(char::is_whitespace))
                {
                    return Err(format!("{t:?} has an empty colour component"));
                }
                raw
            } else {
                main.split_whitespace().collect()
            };
            // Comma syntax carries alpha as a 4th component.
            let (parts, alpha) = if parts.len() == 4 && alpha.is_none() {
                (parts[..3].to_vec(), Some(parts[3]))
            } else {
                (parts, alpha)
            };
            if parts.len() != 3 {
                return Err(format!("{prefix}() needs 3 components"));
            }
            let a = match alpha {
                Some(raw) => parse_alpha(raw)?,
                None => 255,
            };
            if is_hsl {
                let h = parse_hue(parts[0])?;
                let s = parse_percent(parts[1])?;
                let l = parse_percent(parts[2])?;
                let (r, g, b) = hsl_to_rgb(h, s, l);
                return Ok(Rgba { r, g, b, a });
            }
            return Ok(Rgba {
                r: parse_channel(parts[0])?,
                g: parse_channel(parts[1])?,
                b: parse_channel(parts[2])?,
                a,
            });
        }
    }
    Err(format!("{t:?} is not a recognised colour"))
}

fn parse_channel(raw: &str) -> Result<u8, String> {
    if let Some(pct) = raw.strip_suffix('%') {
        let value: f64 = pct.parse().map_err(|_| format!("bad channel {raw:?}"))?;
        if !value.is_finite() || !(0.0..=100.0).contains(&value) {
            return Err(format!("channel {raw:?} out of range"));
        }
        return Ok((value * 255.0 / 100.0).round() as u8);
    }
    let value: i64 = raw.parse().map_err(|_| format!("bad channel {raw:?}"))?;
    u8::try_from(value).map_err(|_| format!("channel {raw:?} out of range 0-255"))
}

fn parse_alpha(raw: &str) -> Result<u8, String> {
    if let Some(pct) = raw.strip_suffix('%') {
        let value: f64 = pct.parse().map_err(|_| format!("bad alpha {raw:?}"))?;
        if !value.is_finite() || !(0.0..=100.0).contains(&value) {
            return Err(format!("alpha {raw:?} out of range"));
        }
        return Ok((value * 255.0 / 100.0).round() as u8);
    }
    let value: f64 = raw.parse().map_err(|_| format!("bad alpha {raw:?}"))?;
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return Err(format!("alpha {raw:?} out of range 0-1"));
    }
    Ok((value * 255.0).round() as u8)
}

fn parse_percent(raw: &str) -> Result<f64, String> {
    let pct = raw
        .strip_suffix('%')
        .ok_or_else(|| format!("expected a percentage, got {raw:?}"))?;
    let value: f64 = pct.parse().map_err(|_| format!("bad percentage {raw:?}"))?;
    if !value.is_finite() || !(0.0..=100.0).contains(&value) {
        return Err(format!("percentage {raw:?} out of range"));
    }
    Ok(value / 100.0)
}

fn parse_hue(raw: &str) -> Result<f64, String> {
    let raw = raw.strip_suffix("deg").unwrap_or(raw);
    let value: f64 = raw.parse().map_err(|_| format!("bad hue {raw:?}"))?;
    if !value.is_finite() {
        return Err("hue must be finite".into());
    }
    Ok(value.rem_euclid(360.0))
}

fn hsl_to_rgb(h: f64, s: f64, l: f64) -> (u8, u8, u8) {
    let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
    let x = c * (1.0 - ((h / 60.0) % 2.0 - 1.0).abs());
    let m = l - c / 2.0;
    let (r, g, b) = match h {
        h if h < 60.0 => (c, x, 0.0),
        h if h < 120.0 => (x, c, 0.0),
        h if h < 180.0 => (0.0, c, x),
        h if h < 240.0 => (0.0, x, c),
        h if h < 300.0 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    (
        ((r + m) * 255.0).round() as u8,
        ((g + m) * 255.0).round() as u8,
        ((b + m) * 255.0).round() as u8,
    )
}

impl Rgba {
    pub fn to_hex(self) -> String {
        if self.a == 255 {
            format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b)
        } else {
            format!("#{:02x}{:02x}{:02x}{:02x}", self.r, self.g, self.b, self.a)
        }
    }

    pub fn to_rgb_string(self) -> String {
        if self.a == 255 {
            format!("rgb({}, {}, {})", self.r, self.g, self.b)
        } else {
            format!(
                "rgba({}, {}, {}, {:.2})",
                self.r,
                self.g,
                self.b,
                f64::from(self.a) / 255.0
            )
        }
    }

    /// (hue degrees 0-360, saturation 0-1, lightness 0-1)
    pub fn to_hsl(self) -> (f64, f64, f64) {
        let (r, g, b) = (
            f64::from(self.r) / 255.0,
            f64::from(self.g) / 255.0,
            f64::from(self.b) / 255.0,
        );
        let max = r.max(g).max(b);
        let min = r.min(g).min(b);
        let l = (max + min) / 2.0;
        if (max - min).abs() < f64::EPSILON {
            return (0.0, 0.0, l);
        }
        let d = max - min;
        let s = if l > 0.5 {
            d / (2.0 - max - min)
        } else {
            d / (max + min)
        };
        let h = if (max - r).abs() < f64::EPSILON {
            60.0 * (((g - b) / d) % 6.0)
        } else if (max - g).abs() < f64::EPSILON {
            60.0 * ((b - r) / d + 2.0)
        } else {
            60.0 * ((r - g) / d + 4.0)
        };
        (h.rem_euclid(360.0), s, l)
    }

    pub fn to_hsl_string(self) -> String {
        let (h, s, l) = self.to_hsl();
        format!("hsl({:.0}, {:.0}%, {:.0}%)", h, s * 100.0, l * 100.0)
    }

    /// WCAG relative luminance, 0 (black) to 1 (white).
    pub fn relative_luminance(self) -> f64 {
        fn linear(channel: u8) -> f64 {
            let c = f64::from(channel) / 255.0;
            if c <= 0.03928 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * linear(self.r) + 0.7152 * linear(self.g) + 0.0722 * linear(self.b)
    }

    /// Mix toward another colour by `t` in 0..=1.
    pub fn mix(self, other: Rgba, t: f64) -> Rgba {
        let t = if t.is_finite() {
            t.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let blend = |a: u8, b: u8| (f64::from(a) + (f64::from(b) - f64::from(a)) * t).round() as u8;
        Rgba {
            r: blend(self.r, other.r),
            g: blend(self.g, other.g),
            b: blend(self.b, other.b),
            a: blend(self.a, other.a),
        }
    }

    /// Rotate hue by degrees, keeping saturation/lightness.
    pub fn rotate_hue(self, degrees: f64) -> Rgba {
        if !degrees.is_finite() {
            // A NaN/infinite rotation is not a colour;
            // keep the original instead of silently
            // rendering black.
            return self;
        }
        let (h, s, l) = self.to_hsl();
        let (r, g, b) = hsl_to_rgb((h + degrees).rem_euclid(360.0), s, l);
        Rgba { r, g, b, a: self.a }
    }
}

/// WCAG contrast ratio between two colours, 1.0 to 21.0.
/// Alpha is composited over the other colour first: a
/// transparent colour has the contrast of its backdrop,
/// never the AAA of its (invisible) RGB channels.
pub fn contrast_ratio(a: Rgba, b: Rgba) -> f64 {
    fn over(fg: Rgba, backdrop: Rgba) -> Rgba {
        let alpha = f64::from(fg.a) / 255.0;
        let blend =
            |f: u8, b: u8| (f64::from(f) * alpha + f64::from(b) * (1.0 - alpha)).round() as u8;
        Rgba {
            r: blend(fg.r, backdrop.r),
            g: blend(fg.g, backdrop.g),
            b: blend(fg.b, backdrop.b),
            a: 255,
        }
    }
    let (la, lb) = (
        over(a, b).relative_luminance(),
        over(b, a).relative_luminance(),
    );
    let (lighter, darker) = if la >= lb { (la, lb) } else { (lb, la) };
    (lighter + 0.05) / (darker + 0.05)
}

/// WCAG grade for a contrast ratio at normal text size.
pub fn wcag_grade(ratio: f64) -> &'static str {
    // Contrast ratios live in 1.0..=21.0; anything else
    // (NaN, infinite, forged) earns no grade.
    if !ratio.is_finite() || !(1.0..=21.0).contains(&ratio) {
        return "fails WCAG";
    }
    if ratio >= 7.0 {
        "AAA"
    } else if ratio >= 4.5 {
        "AA"
    } else if ratio >= 3.0 {
        "AA large text only"
    } else {
        "fails WCAG"
    }
}

/// Everything a colour detail pane needs.
#[derive(Clone, Debug, PartialEq)]
pub struct ColorReport {
    pub color: Rgba,
    pub hex: String,
    pub rgb: String,
    pub hsl: String,
    pub luminance: f64,
    pub contrast_on_white: f64,
    pub contrast_on_black: f64,
    /// "#000000" or "#ffffff", whichever contrasts more.
    pub best_text_hex: &'static str,
    pub best_text_grade: &'static str,
    /// Tints/shades/harmonies as hex, labelled.
    pub palette: Vec<(&'static str, String)>,
}

impl ColorReport {
    pub fn summary(&self) -> String {
        format!(
            "{} = {} = {}; best text {} ({})",
            self.hex, self.rgb, self.hsl, self.best_text_hex, self.best_text_grade
        )
    }

    pub fn render_text(&self) -> String {
        let mut out = self.summary();
        out.push('\n');
        out.push_str(&format!(
            "contrast on white {:.2} ({}), on black {:.2} ({})\n",
            self.contrast_on_white,
            wcag_grade(self.contrast_on_white),
            self.contrast_on_black,
            wcag_grade(self.contrast_on_black)
        ));
        for (label, hex) in &self.palette {
            out.push_str(&format!("{label}: {hex}\n"));
        }
        out
    }
}

pub fn color_report(color: Rgba) -> ColorReport {
    let white = Rgba {
        r: 255,
        g: 255,
        b: 255,
        a: 255,
    };
    let black = Rgba {
        r: 0,
        g: 0,
        b: 0,
        a: 255,
    };
    let on_white = contrast_ratio(color, white);
    let on_black = contrast_ratio(color, black);
    let (best_text_hex, best_ratio) = if on_black >= on_white {
        ("#000000", on_black)
    } else {
        ("#ffffff", on_white)
    };
    ColorReport {
        color,
        hex: color.to_hex(),
        rgb: color.to_rgb_string(),
        hsl: color.to_hsl_string(),
        luminance: color.relative_luminance(),
        contrast_on_white: on_white,
        contrast_on_black: on_black,
        best_text_hex,
        best_text_grade: wcag_grade(best_ratio),
        palette: vec![
            ("tint 25%", color.mix(white, 0.25).to_hex()),
            ("tint 50%", color.mix(white, 0.5).to_hex()),
            ("shade 25%", color.mix(black, 0.25).to_hex()),
            ("shade 50%", color.mix(black, 0.5).to_hex()),
            ("complementary", color.rotate_hue(180.0).to_hex()),
            ("analogous +30°", color.rotate_hue(30.0).to_hex()),
            ("analogous -30°", color.rotate_hue(-30.0).to_hex()),
            ("triadic +120°", color.rotate_hue(120.0).to_hex()),
            ("triadic +240°", color.rotate_hue(240.0).to_hex()),
        ],
    }
}

pub fn color_report_for_entry(entry: &Entry) -> Result<ColorReport, String> {
    refuse_sensitive(entry)?;
    Ok(color_report(parse_color(&entry.text)?))
}

// ---------------------------------------------------------------------
// Dates, times and durations
// ---------------------------------------------------------------------

const WEEKDAYS: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// Days from civil date (Howard Hinnant's algorithm), with
/// 1970-01-01 = 0. Validates month/day including leap years.
fn days_from_civil(year: i64, month: u32, day: u32) -> Result<i64, String> {
    if !(1..=12).contains(&month) {
        return Err(format!("month {month} out of range"));
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let month_days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if day == 0 || day > month_days[(month - 1) as usize] {
        return Err(format!("day {day} out of range for {year}-{month:02}"));
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from((month + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Ok(era * 146_097 + doe - 719_468)
}

/// Civil date from days since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { y + 1 } else { y }, month, day)
}

/// Parse a date/time into unix seconds: unix seconds or
/// milliseconds, `YYYY-MM-DD`, ISO-8601 with `T`/space,
/// optional seconds/fraction and `Z` or `±HH:MM` offset.
/// Naive times are read as UTC (documented, never guessed
/// from the host zone).
pub fn parse_datetime(text: &str) -> Result<i64, String> {
    let t = check_text(text)?;
    // Bare integer: seconds, or milliseconds when too large
    // to be a plausible seconds value (past year 33658).
    if let Ok(value) = t.parse::<i64>() {
        if value.unsigned_abs() >= 100_000_000_000 {
            return Ok(value / 1000);
        }
        return Ok(value);
    }
    let (date_part, time_part) = match t.split_once(['T', ' ']) {
        Some((date, time)) => (date, Some(time.trim())),
        None => (t, None),
    };
    let date_bits: Vec<&str> = date_part.split('-').collect();
    if date_bits.len() != 3 {
        return Err(format!("{t:?} is not a recognised date/time"));
    }
    let year: i64 = date_bits[0]
        .parse()
        .map_err(|_| format!("bad year in {t:?}"))?;
    let month: u32 = date_bits[1]
        .parse()
        .map_err(|_| format!("bad month in {t:?}"))?;
    let day: u32 = date_bits[2]
        .parse()
        .map_err(|_| format!("bad day in {t:?}"))?;
    if !(0..=9999).contains(&year) {
        return Err(format!("year {year} out of supported range"));
    }
    let mut seconds = days_from_civil(year, month, day)? * 86_400;
    if let Some(time) = time_part {
        let (time, offset_secs) = parse_offset(time)?;
        let bits: Vec<&str> = time.split(':').collect();
        if bits.len() < 2 || bits.len() > 3 {
            return Err(format!("bad time in {t:?}"));
        }
        let hour: i64 = bits[0].parse().map_err(|_| format!("bad hour in {t:?}"))?;
        let minute: i64 = bits[1]
            .parse()
            .map_err(|_| format!("bad minute in {t:?}"))?;
        let second: i64 = if bits.len() == 3 {
            // Optional fractional seconds: `.` must be
            // followed by digits only. `.garbage` is not a
            // fraction to silently drop.
            let (secs, fraction) = match bits[2].split_once('.') {
                Some((secs, fraction)) => (secs, Some(fraction)),
                None => (bits[2], None),
            };
            if let Some(fraction) = fraction {
                if fraction.is_empty() || !fraction.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("bad fractional seconds in {t:?}"));
                }
            }
            secs.parse().map_err(|_| format!("bad second in {t:?}"))?
        } else {
            0
        };
        // Leap second `:60` is refused, not clamped to
        // `:59`: silently moving the instant by a second
        // is a reinterpretation, and no civil date here
        // can prove the leap actually occurred.
        if !(0..24).contains(&hour) || !(0..60).contains(&minute) || !(0..60).contains(&second) {
            return Err(format!("time out of range in {t:?}"));
        }
        seconds += hour * 3600 + minute * 60 + second - offset_secs;
    }
    Ok(seconds)
}

fn parse_offset(time: &str) -> Result<(&str, i64), String> {
    if let Some(stripped) = time.strip_suffix(['Z', 'z']) {
        return Ok((stripped, 0));
    }
    // Find a trailing +HH:MM / -HH:MM / +HHMM offset. The
    // time itself contains ':' but no sign, so the last sign
    // starts the offset.
    if let Some(pos) = time.rfind(['+', '-']) {
        if pos > 0 {
            let offset = &time[pos..];
            // Exactly `±HH:MM` or `±HHMM`. Stripping every
            // ':' first would reinterpret `+1:234` as
            // `+12:34`; that is a different offset, not a
            // spelling of one.
            let body = &offset[1..];
            let digits: Option<String> = if body.len() == 5 && body.as_bytes()[2] == b':' {
                Some(format!("{}{}", &body[..2], &body[3..]))
            } else if body.len() == 4 {
                Some(body.to_string())
            } else {
                None
            };
            if let Some(digits) = digits.filter(|d| d.bytes().all(|b| b.is_ascii_digit())) {
                let hours: i64 = digits[..2].parse().map_err(|_| "bad offset")?;
                let minutes: i64 = digits[2..].parse().map_err(|_| "bad offset")?;
                let sign = if offset.starts_with('-') { -1 } else { 1 };
                // Civil offsets run -12:00..=+14:00.
                let limit = if sign < 0 { 12 } else { 14 };
                if hours > limit || minutes > 59 || (hours == limit && minutes > 0) {
                    return Err(format!("offset {offset} out of range"));
                }
                return Ok((&time[..pos], sign * (hours * 3600 + minutes * 60)));
            }
            return Err(format!("bad offset in {time:?}"));
        }
    }
    Ok((time, 0))
}

/// Format unix seconds as ISO-8601 in a fixed UTC offset.
pub fn format_iso8601(unix: i64, utc_offset_secs: i64) -> String {
    // The requested offset is rendered as requested:
    // clamping it to the civil range (or truncating a
    // seconds remainder) would label the instant with a
    // different offset than the one applied.
    let offset = utc_offset_secs;
    let local = unix.saturating_add(offset);
    let days = local.div_euclid(86_400);
    let secs = local.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let suffix = if offset == 0 {
        "Z".to_string()
    } else {
        let sign = if offset < 0 { '-' } else { '+' };
        let abs = offset.unsigned_abs();
        if abs % 60 == 0 {
            format!("{sign}{:02}:{:02}", abs / 3600, (abs % 3600) / 60)
        } else {
            format!(
                "{sign}{:02}:{:02}:{:02}",
                abs / 3600,
                (abs % 3600) / 60,
                abs % 60
            )
        }
    };
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}{suffix}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// `Monday, 5 January 2026` in a fixed UTC offset.
pub fn format_long_date(unix: i64, utc_offset_secs: i64) -> String {
    let offset = utc_offset_secs;
    let days = unix.saturating_add(offset).div_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let weekday = WEEKDAYS[(days + 3).rem_euclid(7) as usize];
    format!("{weekday}, {day} {} {year}", MONTHS[(month - 1) as usize])
}

/// Parse a duration: ISO-8601 (`PT2H30M`, `P1DT2H`), unit
/// lists (`2h 30m`, `1.5 hours`, `90s`), or `HH:MM:SS`.
/// Returns whole seconds (fractions round to nearest).
pub fn parse_duration(text: &str) -> Result<i64, String> {
    let t = check_text(text)?;
    // HH:MM:SS / MM:SS clock form.
    if t.contains(':') && t.chars().all(|c| c.is_ascii_digit() || c == ':') {
        let parts: Vec<&str> = t.split(':').collect();
        if parts.len() == 2 || parts.len() == 3 {
            let mut total: i64 = 0;
            for (idx, part) in parts.iter().enumerate() {
                let value: i64 = part.parse().map_err(|_| format!("bad duration {t:?}"))?;
                // Only the leading component may exceed 59
                // (`90:00` is 90 minutes); `90:90` is not a
                // clock duration to reinterpret as 91:30.
                if value < 0 || (idx > 0 && value >= 60) {
                    return Err(format!("bad duration {t:?}"));
                }
                total = total
                    .checked_mul(60)
                    .and_then(|v| v.checked_add(value))
                    .ok_or("duration overflow")?;
            }
            return Ok(total);
        }
        return Err(format!("bad duration {t:?}"));
    }
    let upper = t.to_ascii_uppercase();
    let iso = upper.starts_with('P');
    let body = upper.strip_prefix('P').unwrap_or(&upper);
    let mut total: f64 = 0.0;
    let mut matched = false;
    let mut chars = body.chars().peekable();
    let mut in_time = !iso;
    let mut seen_t = false;
    let mut matched_in_time = false;
    let mut seen_week = false;
    let mut seen_units: Vec<&'static str> = Vec::new();
    let mut seen_fraction = false;
    // ISO components must appear once, in order, on the
    // correct side of `T`: `P1M` is a month (no fixed
    // length in seconds, refused rather than read as a
    // minute) and `P1D2H` is missing its `T`.
    let mut last_rank: Option<u8> = None;
    while let Some(c) = chars.next() {
        if c == 'T' && iso {
            if seen_t {
                return Err(format!("bad duration {t:?}"));
            }
            seen_t = true;
            in_time = true;
            last_rank = None;
            continue;
        }
        if c == ',' {
            // A comma is ambiguous here (`1,5h` is a
            // decimal comma in much of the world, not
            // `1` then `5h`); refuse rather than
            // reinterpret.
            return Err(format!("bad duration {t:?}"));
        }
        if c.is_whitespace() {
            if iso {
                return Err(format!("bad duration {t:?}"));
            }
            continue;
        }
        if !c.is_ascii_digit() && c != '.' {
            return Err(format!("bad duration {t:?}"));
        }
        let mut number = String::new();
        number.push(c);
        while let Some(next) = chars.peek() {
            if next.is_ascii_digit() || *next == '.' {
                number.push(chars.next().unwrap_or_default());
            } else {
                break;
            }
        }
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        let mut unit = String::new();
        while let Some(next) = chars.peek() {
            if next.is_ascii_alphabetic() {
                unit.push(chars.next().unwrap_or_default());
                // ISO-8601 units are single letters: in
                // P1DT2H the T after D starts the time part,
                // it is not part of a "DT" unit.
                if upper.starts_with('P') {
                    break;
                }
            } else {
                break;
            }
        }
        if unit.is_empty() {
            return Err(format!("duration {t:?} has a number with no unit"));
        }
        if number.starts_with('.') || number.ends_with('.') {
            return Err(format!("bad duration {t:?}"));
        }
        let value: f64 = number.parse().map_err(|_| format!("bad duration {t:?}"))?;
        if !value.is_finite() || value < 0.0 {
            return Err(format!("bad duration {t:?}"));
        }
        if iso {
            // A fractional component must be the last one,
            // and a week component stands alone.
            if seen_fraction || (seen_week && matched) {
                return Err(format!("bad duration {t:?}"));
            }
            let rank = match (in_time, unit.as_str()) {
                (false, "Y") => 0,
                (false, "M") => 1,
                (false, "W") => 2,
                (false, "D") => 3,
                (true, "H") => 0,
                (true, "M") => 1,
                (true, "S") => 2,
                // Time units before `T`, date units after
                // it, and anything else: not this grammar.
                _ => return Err(format!("bad duration {t:?}")),
            };
            if last_rank.is_some_and(|last| rank <= last) {
                return Err(format!("bad duration {t:?}"));
            }
            last_rank = Some(rank);
            if unit == "W" {
                seen_week = true;
            }
            if number.contains('.') {
                seen_fraction = true;
            }
        }
        // The same unit twice (`1h 2h`) is a malformed
        // list, not a sum to invent. Canonicalise aliases
        // so `1h 30min 2 hours` is caught too. ISO order
        // rules already refuse repeats there.
        let canonical_unit = match unit.as_str() {
            "W" | "WEEK" | "WEEKS" => Some("week"),
            "D" | "DAY" | "DAYS" => Some("day"),
            "H" | "HOUR" | "HOURS" | "HR" | "HRS" => Some("hour"),
            "M" | "MIN" | "MINS" | "MINUTE" | "MINUTES" => Some("minute"),
            "S" | "SEC" | "SECS" | "SECOND" | "SECONDS" => Some("second"),
            "MS" => Some("millisecond"),
            _ => None,
        };
        if let Some(canon) = canonical_unit {
            if seen_units.contains(&canon) {
                return Err(format!("bad duration {t:?}"));
            }
            seen_units.push(canon);
        }
        let multiplier = match unit.as_str() {
            // Years/months have no fixed length in seconds.
            "Y" | "M" if iso && !in_time => {
                return Err(format!(
                    "duration {t:?} uses years/months, which have no fixed length"
                ));
            }
            "W" | "WEEK" | "WEEKS" => 604_800.0,
            "D" | "DAY" | "DAYS" => 86_400.0,
            "H" | "HOUR" | "HOURS" | "HR" | "HRS" => 3600.0,
            "M" | "MIN" | "MINS" | "MINUTE" | "MINUTES" => 60.0,
            "S" | "SEC" | "SECS" | "SECOND" | "SECONDS" => 1.0,
            "MS" => 0.001,
            _ => return Err(format!("unknown duration unit {unit:?}")),
        };
        total += value * multiplier;
        matched = true;
        if in_time {
            matched_in_time = true;
        }
    }
    if iso && seen_t && !matched_in_time {
        return Err(format!("bad duration {t:?}"));
    }
    if !matched || !total.is_finite() || total > 9.0e15 {
        return Err(format!("bad duration {t:?}"));
    }
    Ok(total.round() as i64)
}

/// Human duration: `2 hours 30 minutes`, `45 seconds`.
pub fn format_duration(seconds: i64) -> String {
    if seconds == 0 {
        return "0 seconds".to_string();
    }
    let sign = if seconds < 0 { "-" } else { "" };
    let mut rest = seconds.unsigned_abs();
    let mut parts = Vec::new();
    for (size, name) in [
        (604_800u64, "week"),
        (86_400, "day"),
        (3600, "hour"),
        (60, "minute"),
        (1, "second"),
    ] {
        let count = rest / size;
        if count > 0 {
            parts.push(format!(
                "{count} {name}{}",
                if count == 1 { "" } else { "s" }
            ));
            rest %= size;
        }
    }
    format!("{sign}{}", parts.join(" "))
}

/// ISO-8601 duration: `PT2H30M`.
pub fn format_duration_iso8601(seconds: i64) -> String {
    if seconds == 0 {
        return "PT0S".to_string();
    }
    let sign = if seconds < 0 { "-" } else { "" };
    let rest = seconds.unsigned_abs();
    let days = rest / 86_400;
    let hours = (rest % 86_400) / 3600;
    let minutes = (rest % 3600) / 60;
    let secs = rest % 60;
    let mut out = format!("{sign}P");
    if days > 0 {
        out.push_str(&format!("{days}D"));
    }
    if hours > 0 || minutes > 0 || secs > 0 {
        out.push('T');
        if hours > 0 {
            out.push_str(&format!("{hours}H"));
        }
        if minutes > 0 {
            out.push_str(&format!("{minutes}M"));
        }
        if secs > 0 {
            out.push_str(&format!("{secs}S"));
        }
    }
    out
}

/// Date/time facts for a detail pane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DatetimeReport {
    pub unix: i64,
    pub iso_utc: String,
    pub long_date_utc: String,
    /// Seconds from `now` (negative = past).
    pub delta_from_now_secs: i64,
    pub relative: String,
    pub is_future: bool,
}

impl DatetimeReport {
    pub fn summary(&self) -> String {
        format!(
            "{} ({}, unix {}) — {}",
            self.long_date_utc, self.iso_utc, self.unix, self.relative
        )
    }
}

pub fn datetime_report(unix: i64, now_unix: i64) -> DatetimeReport {
    let delta = unix.saturating_sub(now_unix);
    let relative = if delta == 0 {
        "now".to_string()
    } else if delta > 0 {
        format!("in {}", format_duration(delta))
    } else {
        format!("{} ago", format_duration(delta.saturating_neg()))
    };
    DatetimeReport {
        unix,
        iso_utc: format_iso8601(unix, 0),
        long_date_utc: format_long_date(unix, 0),
        delta_from_now_secs: delta,
        relative,
        is_future: delta > 0,
    }
}

pub fn datetime_report_for_entry(entry: &Entry, now_unix: i64) -> Result<DatetimeReport, String> {
    refuse_sensitive(entry)?;
    Ok(datetime_report(parse_datetime(&entry.text)?, now_unix))
}

// ---------------------------------------------------------------------
// URLs
// ---------------------------------------------------------------------

/// Dissected URL. Userinfo is reported as present/absent
/// only; its value is never carried into a report.
/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for UrlParts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UrlParts")
            .field("scheme", &self.scheme)
            .field("host_bytes", &self.host.len())
            .field("port", &self.port)
            .field("path_bytes", &self.path.len())
            .field("query_pairs", &self.query.len())
            .field("fragment_bytes", &self.fragment.as_ref().map(|f| f.len()))
            .field("has_userinfo", &self.has_userinfo)
            .field("is_ip_host", &self.is_ip_host)
            .field("is_punycode_host", &self.is_punycode_host)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct UrlParts {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub fragment: Option<String>,
    pub has_userinfo: bool,
    pub is_ip_host: bool,
    pub is_punycode_host: bool,
}

/// A URL port: decimal digits only, in `u16` range.
/// Empty, signed, or non-numeric ports are errors, never
/// folded back into the host.
fn parse_port(raw: &str, whole: &str) -> Result<u16, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("bad port in {whole:?}"));
    }
    let port: u16 = raw.parse().map_err(|_| format!("bad port in {whole:?}"))?;
    if port == 0 {
        return Err(format!("bad port in {whole:?}"));
    }
    Ok(port)
}

/// Parse an absolute URL (`scheme://authority/path?query#frag`).
/// Deliberately small: no relative resolution, no IDNA
/// decoding (punycode hosts are flagged, not decoded).
pub fn parse_url(text: &str) -> Result<UrlParts, String> {
    let t = check_text(text)?;
    if t.contains(char::is_whitespace) {
        return Err("URL contains whitespace".into());
    }
    // Control characters and backslashes are never part of
    // a canonical URL; browsers reinterpret both (a
    // backslash becomes a slash, controls are stripped),
    // which can move the authority. Refuse, never repair.
    if t.chars().any(|c| c.is_control()) || t.contains('\\') {
        return Err(format!(
            "URL contains control or backslash characters: {t:?}"
        ));
    }
    // Every percent escape must be well-formed.
    {
        let bytes = t.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                let ok = i + 2 < bytes.len()
                    && bytes[i + 1].is_ascii_hexdigit()
                    && bytes[i + 2].is_ascii_hexdigit();
                if !ok {
                    return Err(format!("bad percent escape in {t:?}"));
                }
                i += 3;
            } else {
                i += 1;
            }
        }
    }
    let (scheme, rest) = t
        .split_once("://")
        .ok_or_else(|| format!("{t:?} is not an absolute URL"))?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        || !scheme
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
    {
        return Err(format!("bad URL scheme in {t:?}"));
    }
    let (rest, fragment) = match rest.split_once('#') {
        Some((before, frag)) => (before, Some(frag.to_string())),
        None => (rest, None),
    };
    let (authority_and_path, query_raw) = match rest.split_once('?') {
        Some((before, query)) => (before, Some(query)),
        None => (rest, None),
    };
    let (authority, path) = match authority_and_path.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (authority_and_path, "/".to_string()),
    };
    let (has_userinfo, host_port) = match authority.rsplit_once('@') {
        Some((_, host_port)) => (true, host_port),
        None => (false, authority),
    };
    let (host, port) = if let Some(stripped) = host_port.strip_prefix('[') {
        // IP literal: the bracketed form must actually be
        // an IP address (`[not-an-ip]` is not a host), and
        // a port after it must be a valid port number.
        let (host, after) = stripped
            .split_once(']')
            .ok_or_else(|| format!("bad IP-literal host in {t:?}"))?;
        if host.parse::<std::net::IpAddr>().is_err() {
            return Err(format!("bad IP-literal host in {t:?}"));
        }
        let port = match after.strip_prefix(':') {
            Some(raw) => Some(parse_port(raw, t)?),
            None if after.is_empty() => None,
            None => return Err(format!("bad authority in {t:?}")),
        };
        (host.to_ascii_lowercase(), port)
    } else {
        match host_port.rsplit_once(':') {
            // A ':' in the authority starts a port: it
            // must be present and numeric. `example.com:abc`
            // and `example.com:/` are bad URLs, not hosts
            // named `example.com:abc`.
            Some((host, raw)) => {
                if host.contains(':') {
                    return Err(format!("bad authority in {t:?}"));
                }
                (host.to_ascii_lowercase(), Some(parse_port(raw, t)?))
            }
            None => (host_port.to_ascii_lowercase(), None),
        }
    };
    if host.is_empty() {
        return Err(format!("URL has no host: {t:?}"));
    }
    if !host.starts_with('[') && host.parse::<std::net::IpAddr>().is_err() {
        // Numeric host spellings browsers reinterpret as
        // IPv4 (`0x7f.1`, `0177.0.0.1`, `2130706433`) and
        // malformed DNS labels (`example..com`,
        // `-example.com`) are refused: the host a reader
        // sees must be the host that is contacted. A
        // trailing root dot stays valid.
        let numericish = host.split('.').all(|label| {
            !label.is_empty()
                && (label.bytes().all(|b| b.is_ascii_digit())
                    || label.to_ascii_lowercase().starts_with("0x"))
        });
        if numericish {
            return Err(format!("non-canonical numeric host in {t:?}"));
        }
        let labels: Vec<&str> = host.split('.').collect();
        for (idx, label) in labels.iter().enumerate() {
            if label.is_empty() {
                if idx + 1 == labels.len() && labels.len() > 1 {
                    continue; // trailing root dot
                }
                return Err(format!("bad host label in {t:?}"));
            }
            if label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
            {
                return Err(format!("bad host label in {t:?}"));
            }
        }
    }
    let query = query_raw
        .map(|raw| {
            raw.split('&')
                .filter(|pair| !pair.is_empty())
                .map(|pair| match pair.split_once('=') {
                    Some((name, value)) => (name.to_string(), value.to_string()),
                    None => (pair.to_string(), String::new()),
                })
                .collect()
        })
        .unwrap_or_default();
    let is_ip_host = host.parse::<std::net::IpAddr>().is_ok();
    let is_punycode_host = host.split('.').any(|label| label.starts_with("xn--"));
    Ok(UrlParts {
        scheme: scheme.to_ascii_lowercase(),
        host,
        port,
        path,
        query,
        fragment,
        has_userinfo,
        is_ip_host,
        is_punycode_host,
    })
}

impl UrlParts {
    /// Rebuild the URL, optionally dropping tracking
    /// parameters and sorting the query. Userinfo is never
    /// re-emitted.
    pub fn rebuild(&self, strip_tracking: bool, sort_query: bool) -> String {
        let mut query: Vec<(String, String)> = self.query.clone();
        if strip_tracking {
            // Bracket an IPv6 host in the probe too:
            // unbracketed, the re-parse fails and the
            // whole query was silently dropped.
            let probe_host = if self.host.contains(':') {
                format!("[{}]", self.host)
            } else {
                self.host.clone()
            };
            let raw = format!(
                "{}://{}{}",
                self.scheme,
                probe_host,
                if query.is_empty() {
                    String::new()
                } else {
                    format!(
                        "?{}",
                        query
                            .iter()
                            .map(|(n, v)| if v.is_empty() {
                                n.clone()
                            } else {
                                format!("{n}={v}")
                            })
                            .collect::<Vec<_>>()
                            .join("&")
                    )
                }
            );
            let (cleaned, _) = strip_tracking_params(&raw);
            query = parse_url(&cleaned).map(|p| p.query).unwrap_or_default();
        }
        if sort_query {
            query.sort();
        }
        let mut out = format!("{}://{}", self.scheme, self.host);
        if self.host.contains(':') {
            out = format!("{}://[{}]", self.scheme, self.host);
        }
        if let Some(port) = self.port {
            out.push_str(&format!(":{port}"));
        }
        out.push_str(&self.path);
        if !query.is_empty() {
            out.push('?');
            out.push_str(
                &query
                    .iter()
                    .map(|(n, v)| {
                        if v.is_empty() {
                            n.clone()
                        } else {
                            format!("{n}={v}")
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("&"),
            );
        }
        if let Some(fragment) = &self.fragment {
            out.push('#');
            out.push_str(fragment);
        }
        out
    }

    /// Tracking parameter names present in the query.
    pub fn tracking_params(&self) -> Vec<String> {
        let raw = format!(
            "{}://{}?{}",
            self.scheme,
            self.host,
            self.query
                .iter()
                .map(|(n, v)| format!("{n}={v}"))
                .collect::<Vec<_>>()
                .join("&")
        );
        strip_tracking_params(&raw).1
    }
}

/// URL facts and warnings for a detail pane.
/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for UrlReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UrlReport")
            .field("parts", &self.parts)
            .field("tracking_params", &self.tracking_params.len())
            .field("cleaned_url_bytes", &self.cleaned_url.len())
            .field("warnings", &self.warnings.len())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct UrlReport {
    pub parts: UrlParts,
    pub tracking_params: Vec<String>,
    /// Tracking stripped, userinfo removed, query sorted.
    pub cleaned_url: String,
    pub warnings: Vec<String>,
}

impl UrlReport {
    pub fn summary(&self) -> String {
        format!(
            "{}://{}{} ({} query parameter(s), {} warning(s))",
            self.parts.scheme,
            self.parts.host,
            self.parts.path,
            self.parts.query.len(),
            self.warnings.len()
        )
    }

    pub fn render_text(&self) -> String {
        let mut out = self.summary();
        out.push('\n');
        out.push_str(&format!("cleaned: {}\n", self.cleaned_url));
        for warning in &self.warnings {
            out.push_str(&format!("warning: {warning}\n"));
        }
        out
    }
}

pub fn url_report(text: &str) -> Result<UrlReport, String> {
    if looks_sensitive(text) {
        return Err("refused: URL looks sensitive".into());
    }
    let parts = parse_url(text)?;
    let tracking_params = parts.tracking_params();
    let mut warnings = Vec::new();
    if parts.scheme == "http" {
        warnings.push("cleartext http; prefer https".into());
    }
    if parts.has_userinfo {
        warnings.push("URL carries userinfo; stripped from the cleaned form".into());
    }
    if parts.is_ip_host {
        warnings.push("host is a raw IP address, not a name".into());
    }
    if parts.is_punycode_host {
        warnings.push("host uses punycode (xn--); check it is the site you expect".into());
    }
    if !tracking_params.is_empty() {
        warnings.push(format!(
            "tracking parameter(s): {}",
            tracking_params.join(", ")
        ));
    }
    if parts.query.len() > 10 {
        warnings.push(format!(
            "{} query parameters; the cleaned form sorts them",
            parts.query.len()
        ));
    }
    let cleaned_url = parts.rebuild(true, true);
    Ok(UrlReport {
        parts,
        tracking_params,
        cleaned_url,
        warnings,
    })
}

pub fn url_report_for_entry(entry: &Entry) -> Result<UrlReport, String> {
    refuse_sensitive(entry)?;
    url_report(entry.text.trim())
}

// ---------------------------------------------------------------------
// Unit quantities
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dimension {
    Length,
    Mass,
    Data,
    Temperature,
    Time,
    Volume,
}

impl Dimension {
    pub fn label(self) -> &'static str {
        match self {
            Dimension::Length => "length",
            Dimension::Mass => "mass",
            Dimension::Data => "data",
            Dimension::Temperature => "temperature",
            Dimension::Time => "time",
            Dimension::Volume => "volume",
        }
    }
}

/// (token, dimension, factor to base unit). Temperature is
/// affine and handled separately; its factor is unused.
const UNITS: &[(&str, Dimension, f64)] = &[
    ("mm", Dimension::Length, 0.001),
    ("cm", Dimension::Length, 0.01),
    ("m", Dimension::Length, 1.0),
    ("km", Dimension::Length, 1000.0),
    ("in", Dimension::Length, 0.0254),
    ("ft", Dimension::Length, 0.3048),
    ("yd", Dimension::Length, 0.9144),
    ("mi", Dimension::Length, 1609.344),
    ("g", Dimension::Mass, 0.001),
    ("kg", Dimension::Mass, 1.0),
    ("t", Dimension::Mass, 1000.0),
    ("oz", Dimension::Mass, 0.028_349_523_125),
    ("lb", Dimension::Mass, 0.453_592_37),
    ("b", Dimension::Data, 1.0),
    ("kb", Dimension::Data, 1_000.0),
    ("mb", Dimension::Data, 1_000_000.0),
    ("gb", Dimension::Data, 1_000_000_000.0),
    ("tb", Dimension::Data, 1_000_000_000_000.0),
    ("kib", Dimension::Data, 1024.0),
    ("mib", Dimension::Data, 1_048_576.0),
    ("gib", Dimension::Data, 1_073_741_824.0),
    ("tib", Dimension::Data, 1_099_511_627_776.0),
    ("c", Dimension::Temperature, 1.0),
    ("f", Dimension::Temperature, 1.0),
    ("k", Dimension::Temperature, 1.0),
    ("ms", Dimension::Time, 0.001),
    ("s", Dimension::Time, 1.0),
    ("min", Dimension::Time, 60.0),
    ("h", Dimension::Time, 3600.0),
    ("d", Dimension::Time, 86_400.0),
    ("ml", Dimension::Volume, 0.001),
    ("l", Dimension::Volume, 1.0),
    ("gal", Dimension::Volume, 3.785_411_784),
    ("cup", Dimension::Volume, 0.236_588_236_5),
];

fn lookup_unit(token: &str) -> Option<(&'static str, Dimension, f64)> {
    let normalised = token.trim().trim_start_matches('°').to_ascii_lowercase();
    let alias = match normalised.as_str() {
        "metre" | "metres" | "meter" | "meters" => "m",
        "kilometre" | "kilometres" | "kilometer" | "kilometers" => "km",
        "mile" | "miles" => "mi",
        "inch" | "inches" => "in",
        "foot" | "feet" => "ft",
        "yard" | "yards" => "yd",
        "gram" | "grams" => "g",
        "kilogram" | "kilograms" => "kg",
        "tonne" | "tonnes" => "t",
        "ounce" | "ounces" => "oz",
        "pound" | "pounds" | "lbs" => "lb",
        "byte" | "bytes" => "b",
        "celsius" | "centigrade" => "c",
        "fahrenheit" => "f",
        "kelvin" => "k",
        "second" | "seconds" | "sec" | "secs" => "s",
        "minute" | "minutes" | "mins" => "min",
        "hour" | "hours" | "hr" | "hrs" => "h",
        "day" | "days" => "d",
        "litre" | "litres" | "liter" | "liters" => "l",
        "millilitre" | "millilitres" | "milliliter" | "milliliters" => "ml",
        "gallon" | "gallons" => "gal",
        "cups" => "cup",
        other => other,
    };
    UNITS
        .iter()
        .find(|(name, _, _)| *name == alias)
        .map(|(name, dimension, factor)| (*name, *dimension, *factor))
}

/// A parsed quantity like `5 km` or `72°F`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Quantity {
    pub value: f64,
    pub unit: &'static str,
    pub dimension: Dimension,
}

pub fn parse_quantity(text: &str) -> Result<Quantity, String> {
    let t = check_text(text)?;
    let split = t
        .find(|c: char| c.is_ascii_alphabetic() || c == '°')
        .ok_or_else(|| format!("{t:?} has no unit"))?;
    let (number, unit_raw) = t.split_at(split);
    // Commas are thousands separators only, in strict
    // grouping (as in grid numbers): `1,5 kg` must not
    // silently become 15 kg.
    let number = number.trim();
    if number.contains(',') {
        let unsigned = number.strip_prefix(['-', '+']).unwrap_or(number);
        let int_part = unsigned.split(['.', 'e', 'E']).next().unwrap_or(unsigned);
        let groups: Vec<&str> = int_part.split(',').collect();
        let grouping_ok = groups.len() >= 2
            && (1..=3).contains(&groups[0].len())
            && groups[0].bytes().all(|b| b.is_ascii_digit())
            && groups[1..]
                .iter()
                .all(|g| g.len() == 3 && g.bytes().all(|b| b.is_ascii_digit()))
            && !unsigned[int_part.len()..].contains(',');
        if !grouping_ok {
            return Err(format!("bad number in {t:?}"));
        }
    }
    let value: f64 = number
        .replace(',', "")
        .parse()
        .map_err(|_| format!("bad number in {t:?}"))?;
    if !value.is_finite() {
        return Err(format!("bad number in {t:?}"));
    }
    let (unit, dimension, _) =
        lookup_unit(unit_raw).ok_or_else(|| format!("unknown unit {unit_raw:?}"))?;
    let quantity = Quantity {
        value,
        unit,
        dimension,
    };
    // A temperature below absolute zero is not a quantity
    // that exists; refuse instead of reporting it ready.
    if dimension == Dimension::Temperature && to_base(quantity) < -273.15 - 1e-9 {
        return Err(format!("{t:?} is below absolute zero"));
    }
    // Negative length/mass/data/volume/time do not
    // exist either (temperature alone is signed).
    if dimension != Dimension::Temperature && value < 0.0 {
        return Err(format!("{t:?} is negative"));
    }
    if dimension == Dimension::Data && to_base(quantity).fract().abs() > 1e-9 {
        return Err(format!("{t:?} is a fractional byte count"));
    }
    Ok(quantity)
}

fn to_base(quantity: Quantity) -> f64 {
    if quantity.dimension == Dimension::Temperature {
        return match quantity.unit {
            "f" => (quantity.value - 32.0) * 5.0 / 9.0,
            "k" => quantity.value - 273.15,
            _ => quantity.value,
        };
    }
    let factor = lookup_unit(quantity.unit).map(|(_, _, f)| f).unwrap_or(1.0);
    quantity.value * factor
}

fn from_base(base: f64, unit: &str, dimension: Dimension) -> f64 {
    if dimension == Dimension::Temperature {
        return match unit {
            "f" => base * 9.0 / 5.0 + 32.0,
            "k" => base + 273.15,
            _ => base,
        };
    }
    let factor = lookup_unit(unit).map(|(_, _, f)| f).unwrap_or(1.0);
    base / factor
}

/// Convert a quantity to another unit of the same dimension.
/// A hand-built quantity is re-validated: non-finite
/// values, unknown source units, and unit/dimension
/// mismatches refuse instead of silently converting with
/// a factor of 1.
pub fn convert_quantity(quantity: Quantity, to_unit: &str) -> Result<Quantity, String> {
    if !quantity.value.is_finite() {
        return Err("quantity value is not finite".into());
    }
    let (_, source_dimension, _) =
        lookup_unit(quantity.unit).ok_or_else(|| format!("unknown unit {:?}", quantity.unit))?;
    if source_dimension != quantity.dimension {
        return Err(format!(
            "unit {:?} is not a {} unit",
            quantity.unit,
            quantity.dimension.label()
        ));
    }
    let (unit, dimension, _) =
        lookup_unit(to_unit).ok_or_else(|| format!("unknown unit {to_unit:?}"))?;
    if dimension != quantity.dimension {
        return Err(format!(
            "cannot convert {} to {} (different dimensions)",
            quantity.dimension.label(),
            dimension.label()
        ));
    }
    if quantity.dimension == Dimension::Temperature && to_base(quantity) < -273.15 - 1e-9 {
        return Err("quantity is below absolute zero".into());
    }
    if quantity.dimension != Dimension::Temperature && quantity.value < 0.0 {
        return Err("quantity is negative".into());
    }
    if quantity.dimension == Dimension::Data && to_base(quantity).fract().abs() > 1e-9 {
        return Err("quantity is a fractional byte count".into());
    }
    let value = from_base(to_base(quantity), unit, dimension);
    if !value.is_finite() {
        return Err("converted quantity is not finite".into());
    }
    Ok(Quantity {
        value,
        unit,
        dimension,
    })
}

fn format_value(value: f64) -> String {
    if value != 0.0 && (value.abs() < 0.001 || value.abs() >= 1_000_000_000.0) {
        return format!("{value:.3e}");
    }
    let mut out = format!("{value:.4}");
    while out.contains('.') && out.ends_with('0') {
        out.pop();
    }
    if out.ends_with('.') {
        out.pop();
    }
    out
}

impl Quantity {
    pub fn display(self) -> String {
        format!("{} {}", format_value(self.value), self.unit)
    }
}

/// A quantity expressed in every sibling unit.
#[derive(Clone, Debug, PartialEq)]
pub struct QuantityReport {
    pub quantity: Quantity,
    pub conversions: Vec<Quantity>,
}

impl QuantityReport {
    pub fn summary(&self) -> String {
        let others: Vec<String> = self
            .conversions
            .iter()
            .filter(|q| q.unit != self.quantity.unit)
            .take(4)
            .map(|q| q.display())
            .collect();
        format!("{} = {}", self.quantity.display(), others.join(" = "))
    }

    pub fn render_text(&self) -> String {
        let mut out = format!(
            "{} ({})\n",
            self.quantity.display(),
            self.quantity.dimension.label()
        );
        for conversion in &self.conversions {
            out.push_str(&format!("  {}\n", conversion.display()));
        }
        out
    }
}

pub fn quantity_report(quantity: Quantity) -> QuantityReport {
    let conversions = UNITS
        .iter()
        .filter(|(_, dimension, _)| *dimension == quantity.dimension)
        .filter_map(|(unit, _, _)| convert_quantity(quantity, unit).ok())
        .collect();
    QuantityReport {
        quantity,
        conversions,
    }
}

pub fn quantity_report_for_entry(entry: &Entry) -> Result<QuantityReport, String> {
    refuse_sensitive(entry)?;
    Ok(quantity_report(parse_quantity(&entry.text)?))
}

/// What kind of value an entry holds, for dispatching the
/// conversion surfaces. Order matters: a date is not a
/// quantity, a colour is not a word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueKind {
    Color,
    Datetime,
    Duration,
    Url,
    Quantity,
    Unknown,
}

impl ValueKind {
    pub fn label(self) -> &'static str {
        match self {
            ValueKind::Color => "colour",
            ValueKind::Datetime => "date/time",
            ValueKind::Duration => "duration",
            ValueKind::Url => "URL",
            ValueKind::Quantity => "quantity",
            ValueKind::Unknown => "unknown",
        }
    }
}

pub fn detect_value_kind(text: &str) -> ValueKind {
    let t = text.trim();
    if t.is_empty() || t.len() > MAX_VALUE_BYTES || looks_sensitive(t) {
        return ValueKind::Unknown;
    }
    if parse_url(t).is_ok() {
        return ValueKind::Url;
    }
    if parse_color(t).is_ok() {
        return ValueKind::Color;
    }
    // Dates before quantities: 2026-01-05 has no unit, but a
    // bare unix timestamp would parse as neither.
    if (t.contains('-') || t.contains('T')) && parse_datetime(t).is_ok() {
        return ValueKind::Datetime;
    }
    if parse_quantity(t).is_ok() {
        return ValueKind::Quantity;
    }
    if parse_duration(t).is_ok() {
        return ValueKind::Duration;
    }
    if t.parse::<i64>().is_ok() && parse_datetime(t).is_ok() {
        return ValueKind::Datetime;
    }
    ValueKind::Unknown
}

/// One-shot value conversion for an entry: detects the kind
/// and renders the matching report as text. Sensitive
/// entries are refused.
pub fn convert_entry_value(entry: &Entry, now_unix: i64) -> Result<(ValueKind, String), String> {
    refuse_sensitive(entry)?;
    let kind = detect_value_kind(&entry.text);
    let rendered = match kind {
        ValueKind::Color => color_report_for_entry(entry)?.render_text(),
        ValueKind::Datetime => format!(
            "{}\n",
            datetime_report_for_entry(entry, now_unix)?.summary()
        ),
        ValueKind::Duration => {
            let seconds = parse_duration(&entry.text)?;
            format!(
                "{} = {} seconds ({})\n",
                entry.text.trim(),
                seconds,
                format_duration_iso8601(seconds)
            )
        }
        ValueKind::Url => url_report_for_entry(entry)?.render_text(),
        ValueKind::Quantity => quantity_report_for_entry(entry)?.render_text(),
        ValueKind::Unknown => {
            return Err(
                "entry is not a recognised colour, date/time, duration, URL or quantity".into(),
            )
        }
    };
    Ok((kind, rendered))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EntryKind, Source};

    fn entry(text: &str) -> Entry {
        Entry {
            id: 3,
            text: text.to_string(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 1_700_000_000,
            source: Source::Manual,
            sensitive: false,
            copy_count: 0,
        }
    }

    #[test]
    fn colors_parse_and_convert() {
        assert_eq!(
            parse_color("#f00").unwrap(),
            Rgba {
                r: 255,
                g: 0,
                b: 0,
                a: 255
            }
        );
        assert_eq!(parse_color("#ff000080").unwrap().a, 128);
        assert_eq!(parse_color("rgb(255, 0, 0)").unwrap().to_hex(), "#ff0000");
        assert_eq!(parse_color("rgb(100% 0% 0% / 50%)").unwrap().a, 128);
        assert_eq!(
            parse_color("hsl(120, 100%, 50%)").unwrap().to_hex(),
            "#00ff00"
        );
        assert_eq!(parse_color("teal").unwrap().to_hex(), "#008080");
        assert!(parse_color("#ff").is_err());
        assert!(parse_color("rgb(300, 0, 0)").is_err());
        assert!(parse_color("not-a-color").is_err());
        let red = parse_color("#ff0000").unwrap();
        assert_eq!(red.to_hsl_string(), "hsl(0, 100%, 50%)");
        assert_eq!(red.rotate_hue(180.0).to_hex(), "#00ffff");
    }

    #[test]
    fn contrast_and_palette() {
        let black = parse_color("#000").unwrap();
        let white = parse_color("#fff").unwrap();
        assert!((contrast_ratio(black, white) - 21.0).abs() < 0.01);
        assert_eq!(wcag_grade(21.0), "AAA");
        assert_eq!(wcag_grade(4.6), "AA");
        assert_eq!(wcag_grade(2.0), "fails WCAG");
        let report = color_report_for_entry(&entry("#336699")).unwrap();
        assert_eq!(report.hex, "#336699");
        assert_eq!(report.palette.len(), 9);
        assert!(report.render_text().contains("contrast on white"));
        let mut secret = entry("#336699");
        secret.sensitive = true;
        assert!(color_report_for_entry(&secret).is_err());
    }

    #[test]
    fn datetimes_parse_and_format() {
        // 2026-01-05T09:00:00Z
        assert_eq!(
            parse_datetime("2026-01-05T09:00:00Z").unwrap(),
            1_767_603_600
        );
        assert_eq!(parse_datetime("2026-01-05 09:00").unwrap(), 1_767_603_600);
        assert_eq!(
            parse_datetime("2026-01-05T10:00:00+01:00").unwrap(),
            1_767_603_600
        );
        assert_eq!(parse_datetime("1767603600").unwrap(), 1_767_603_600);
        assert_eq!(parse_datetime("1767603600000").unwrap(), 1_767_603_600);
        assert_eq!(
            parse_datetime("2024-02-29").unwrap(),
            parse_datetime("2024-02-29T00:00:00Z").unwrap()
        );
        assert!(parse_datetime("2026-02-29").is_err());
        assert!(parse_datetime("2026-13-01").is_err());
        assert!(parse_datetime("next tuesday").is_err());
        assert_eq!(format_iso8601(1_767_603_600, 0), "2026-01-05T09:00:00Z");
        assert_eq!(
            format_iso8601(1_767_603_600, 3600),
            "2026-01-05T10:00:00+01:00"
        );
        assert_eq!(format_long_date(1_767_603_600, 0), "Monday, 5 January 2026");
        // Round-trip across a spread of timestamps.
        for unix in [0, -1, 951_782_400, 1_767_603_600, 4_102_444_800] {
            assert_eq!(parse_datetime(&format_iso8601(unix, 0)).unwrap(), unix);
        }
        let report =
            datetime_report_for_entry(&entry("2026-01-05 09:00:00"), 1_767_603_600).unwrap();
        assert_eq!(report.relative, "now");
        assert!(report.summary().contains("Monday"));
    }

    #[test]
    fn durations_parse_and_format() {
        assert_eq!(parse_duration("PT2H30M").unwrap(), 9000);
        assert_eq!(parse_duration("P1DT2H").unwrap(), 93_600);
        assert_eq!(parse_duration("2h 30m").unwrap(), 9000);
        assert_eq!(parse_duration("1.5 hours").unwrap(), 5400);
        assert_eq!(parse_duration("90s").unwrap(), 90);
        assert_eq!(parse_duration("01:30:00").unwrap(), 5400);
        assert!(parse_duration("a while").is_err());
        assert!(parse_duration("5 parsecs").is_err());
        assert_eq!(format_duration(9000), "2 hours 30 minutes");
        assert_eq!(format_duration(45), "45 seconds");
        assert_eq!(format_duration(0), "0 seconds");
        assert_eq!(format_duration_iso8601(93_600), "P1DT2H");
        assert_eq!(format_duration_iso8601(0), "PT0S");
    }

    #[test]
    fn urls_dissect_and_clean() {
        // Digit-free URL: a long mixed-class token trips the
        // model's sensitive heuristic and is refused, which
        // is the safe direction (see credential case below).
        let report =
            url_report("https://user@example.com/docs/page?utm_source=x&b=two&a=one#frag").unwrap();
        assert_eq!(report.parts.host, "example.com");
        assert!(report.parts.has_userinfo);
        assert_eq!(report.tracking_params, vec!["utm_source"]);
        assert_eq!(
            report.cleaned_url,
            "https://example.com/docs/page?a=one&b=two#frag"
        );
        assert_eq!(
            parse_url("https://example.com:8443/x").unwrap().port,
            Some(8443)
        );
        assert!(!report.cleaned_url.contains("user@"));
        assert!(report.warnings.iter().any(|w| w.contains("userinfo")));
        let ip = url_report("http://192.168.1.1/admin").unwrap_err();
        let ip = parse_url("http://192.168.1.1/admin").unwrap();
        assert!(ip.is_ip_host);
        assert!(url_report("http://example.com/admin")
            .unwrap()
            .warnings
            .iter()
            .any(|w| w.contains("cleartext")));
        let puny = url_report("https://xn--nxasmqab.example/").unwrap();
        assert!(puny.parts.is_punycode_host);
        assert!(parse_url("example.com/no-scheme").is_err());
        assert!(parse_url("https://").is_err());
        // Credential-bearing URLs are refused, never reported.
        assert!(url_report("https://user:hunter2secret@example.com/").is_err());
    }

    #[test]
    fn quantities_convert() {
        let miles = parse_quantity("5 mi").unwrap();
        let km = convert_quantity(miles, "km").unwrap();
        assert!((km.value - 8.04672).abs() < 0.0001);
        let temp = parse_quantity("72°F").unwrap();
        let celsius = convert_quantity(temp, "c").unwrap();
        assert!((celsius.value - 22.2222).abs() < 0.001);
        assert_eq!(
            convert_quantity(parse_quantity("0 c").unwrap(), "k")
                .unwrap()
                .value,
            273.15
        );
        let data = parse_quantity("1.5 GiB").unwrap();
        assert_eq!(data.unit, "gib");
        assert!(convert_quantity(miles, "kg").is_err());
        assert!(parse_quantity("5 parsecs").is_err());
        assert!(parse_quantity("just words").is_err());
        let report = quantity_report_for_entry(&entry("100 kg")).unwrap();
        assert!(report.summary().contains("100 kg"));
        assert!(report.render_text().contains("lb"));
    }

    #[test]
    fn value_dispatch() {
        assert_eq!(detect_value_kind("#336699"), ValueKind::Color);
        assert_eq!(detect_value_kind("2026-01-05"), ValueKind::Datetime);
        assert_eq!(detect_value_kind("https://example.com"), ValueKind::Url);
        assert_eq!(detect_value_kind("5 km"), ValueKind::Quantity);
        assert_eq!(detect_value_kind("PT2H"), ValueKind::Duration);
        assert_eq!(detect_value_kind("hello world"), ValueKind::Unknown);
        assert_eq!(
            detect_value_kind("password: hunter2secret"),
            ValueKind::Unknown
        );
        let (kind, rendered) = convert_entry_value(&entry("#336699"), 0).unwrap();
        assert_eq!(kind, ValueKind::Color);
        assert!(rendered.contains("#336699"));
        assert!(convert_entry_value(&entry("hello world"), 0).is_err());
        let mut secret = entry("5 km");
        secret.sensitive = true;
        assert!(convert_entry_value(&secret, 0).is_err());
    }
}
