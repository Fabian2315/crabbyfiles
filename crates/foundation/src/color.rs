//! RGBA color with alpha compositing.
//!
//! Channels are 8-bit, non-premultiplied, in sRGB space. Compositing is
//! standard source-over performed in a linear-ish approximation: we blend
//! in sRGB space directly, which matches how most UI toolkits composite
//! and keeps the math cheap and predictable.

/// An RGBA color, 8 bits per channel, non-premultiplied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Color {
    pub const TRANSPARENT: Color = Color::rgba(0, 0, 0, 0);
    pub const BLACK: Color = Color::rgb(0, 0, 0);
    pub const WHITE: Color = Color::rgb(255, 255, 255);

    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    /// From a packed `0xAARRGGBB` word (the framebuffer pixel format).
    pub const fn from_argb_u32(value: u32) -> Self {
        Self {
            a: (value >> 24) as u8,
            r: (value >> 16) as u8,
            g: (value >> 8) as u8,
            b: value as u8,
        }
    }

    /// Packed `0xAARRGGBB` word.
    pub const fn to_argb_u32(self) -> u32 {
        ((self.a as u32) << 24) | ((self.r as u32) << 16) | ((self.g as u32) << 8) | (self.b as u32)
    }

    /// Parse a hex color: `#RGB`, `#RGBA`, `#RRGGBB`, or `#RRGGBBAA`.
    /// The leading `#` is optional; surrounding whitespace is ignored.
    /// Returns `None` on malformed input.
    pub fn from_hex(s: &str) -> Option<Color> {
        // ASCII whitespace only: a NBSP-wrapped spelling is not
        // the same token a reviewer sees.
        let s = s.trim_matches(|c: char| c.is_ascii_whitespace());
        let hex = s.strip_prefix('#').unwrap_or(s);
        let digit = |c: u8| -> Option<u8> {
            match c {
                b'0'..=b'9' => Some(c - b'0'),
                b'a'..=b'f' => Some(c - b'a' + 10),
                b'A'..=b'F' => Some(c - b'A' + 10),
                _ => None,
            }
        };
        let bytes = hex.as_bytes();
        let pair = |i: usize| -> Option<u8> { Some(digit(bytes[i])? * 16 + digit(bytes[i + 1])?) };
        match bytes.len() {
            3 | 4 => {
                let r = digit(bytes[0])?;
                let g = digit(bytes[1])?;
                let b = digit(bytes[2])?;
                let a = if bytes.len() == 4 {
                    digit(bytes[3])? * 17
                } else {
                    255
                };
                Some(Color::rgba(r * 17, g * 17, b * 17, a))
            }
            6 => Some(Color::rgb(pair(0)?, pair(2)?, pair(4)?)),
            8 => Some(Color::rgba(pair(0)?, pair(2)?, pair(4)?, pair(6)?)),
            _ => None,
        }
    }

    /// `#RRGGBB` if opaque, otherwise `#RRGGBBAA`.
    pub fn to_hex(self) -> String {
        if self.a == 255 {
            format!("#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
        } else {
            format!("#{:02X}{:02X}{:02X}{:02X}", self.r, self.g, self.b, self.a)
        }
    }

    pub fn with_alpha(self, a: u8) -> Color {
        Color { a, ..self }
    }

    /// Scale alpha by `factor` in `0.0..=1.0` (used for anti-alias coverage).
    pub fn scale_alpha(self, factor: f32) -> Color {
        let factor = if factor.is_finite() {
            factor.clamp(0.0, 1.0)
        } else if factor > 0.0 {
            1.0
        } else {
            0.0
        };
        let a = (self.a as f32 * factor).round();
        Color { a: a as u8, ..self }
    }

    pub fn is_opaque(self) -> bool {
        self.a == 255
    }

    pub fn is_transparent(self) -> bool {
        self.a == 0
    }

    /// Source-over composite: `self` painted over `dst`.
    pub fn blend_over(self, dst: Color) -> Color {
        if self.a == 255 {
            return self;
        }
        if self.a == 0 {
            return dst;
        }
        let sa = self.a as f32 / 255.0;
        let da = dst.a as f32 / 255.0;
        let out_a = sa + da * (1.0 - sa);
        if out_a <= 0.0 {
            return Color::TRANSPARENT;
        }
        let channel = |s: u8, d: u8| -> u8 {
            let v = (s as f32 * sa + d as f32 * da * (1.0 - sa)) / out_a;
            v.round().clamp(0.0, 255.0) as u8
        };
        Color {
            r: channel(self.r, dst.r),
            g: channel(self.g, dst.g),
            b: channel(self.b, dst.b),
            a: (out_a * 255.0).round() as u8,
        }
    }

    /// Linear interpolation toward `other`; `t` in `0.0..=1.0`.
    pub fn lerp(self, other: Color, t: f32) -> Color {
        let t = if t.is_finite() {
            t.clamp(0.0, 1.0)
        } else if t > 0.0 {
            1.0
        } else {
            0.0
        };
        let channel = |a: u8, b: u8| -> u8 { (a as f32 + (b as f32 - a as f32) * t).round() as u8 };
        Color {
            r: channel(self.r, other.r),
            g: channel(self.g, other.g),
            b: channel(self.b, other.b),
            a: channel(self.a, other.a),
        }
    }

    /// Perceived luminance in `0.0..=1.0` (Rec. 709 coefficients).
    pub fn luminance(self) -> f32 {
        (0.2126 * self.r as f32 + 0.7152 * self.g as f32 + 0.0722 * self.b as f32) / 255.0
    }

    /// WCAG 2.x relative luminance (linearized sRGB), `0.0..=1.0`.
    /// Alpha is ignored: composite translucent colors over their
    /// backdrop with `blend_over` before measuring.
    pub fn relative_luminance(self) -> f32 {
        fn linear(c: u8) -> f32 {
            let c = c as f32 / 255.0;
            if c <= 0.03928 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * linear(self.r) + 0.7152 * linear(self.g) + 0.0722 * linear(self.b)
    }

    /// WCAG 2.x contrast ratio against `other`, `1.0..=21.0`.
    /// AA for normal text requires >= 4.5.
    pub fn contrast_ratio(self, other: Color) -> f32 {
        let (a, b) = (self.relative_luminance(), other.relative_luminance());
        let (hi, lo) = if a >= b { (a, b) } else { (b, a) };
        (hi + 0.05) / (lo + 0.05)
    }
    /// From a packed `0xRRGGBB` word (opaque).
    pub const fn from_rgb_u32(value: u32) -> Self {
        Self::rgb((value >> 16) as u8, (value >> 8) as u8, value as u8)
    }
    /// Packed `0xRRGGBB` word (alpha dropped).
    pub const fn to_rgb_u32(self) -> u32 {
        ((self.r as u32) << 16) | ((self.g as u32) << 8) | self.b as u32
    }
    /// Packed `0xRRGGBBAA` word (CSS / PNG order).
    pub const fn to_rgba_u32(self) -> u32 {
        ((self.r as u32) << 24) | ((self.g as u32) << 16) | ((self.b as u32) << 8) | self.a as u32
    }
    pub const fn from_rgba_u32(value: u32) -> Self {
        Self::rgba(
            (value >> 24) as u8,
            (value >> 16) as u8,
            (value >> 8) as u8,
            value as u8,
        )
    }

    /// Parse CSS functional notation: `rgb(r, g, b)`, `rgba(r,g,b,a)`
    /// (alpha 0..=1 or a percentage), `hsl(h, s%, l%)`, `hsla(...)`,
    /// plus any hex form accepted by [`Color::from_hex`]. Channels may
    /// be percentages in `rgb()`. Returns `None` on malformed input;
    /// out-of-range numbers clamp, as CSS requires.
    pub fn from_css(s: &str) -> Option<Color> {
        let s = s.trim_matches(|c: char| c.is_ascii_whitespace());
        if let Some(c) = Color::from_hex(s) {
            return Some(c);
        }
        let lower = s.to_ascii_lowercase();
        let (name, inner) = lower.split_once('(')?;
        // CSS functional notation has no space before '('.
        if name.trim() != name {
            return None;
        }
        // CSS whitespace is space/tab/LF/CR/FF only: NBSP and
        // friends neither pad nor separate components.
        fn css_ws(c: char) -> bool {
            matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0c')
        }
        fn css_trim(t: &str) -> &str {
            t.trim_matches(css_ws)
        }
        let inner = css_trim(inner.strip_suffix(')')?);
        if inner.contains('(') || inner.contains(')') {
            return None;
        }
        // Modern space/slash syntax: rgb(255 0 0 / 50%). Legacy comma
        // syntax must not mix with slash/space separators.
        let (main, slash_alpha) = match inner.split_once('/') {
            Some((main, alpha)) => {
                if main.contains(',') || alpha.contains('/') {
                    return None;
                }
                (css_trim(main), Some(css_trim(alpha)))
            }
            None => (inner, None),
        };
        let comma_syntax = main.contains(',');
        let mut parts: Vec<&str> = if comma_syntax {
            main.split(',').map(|part| css_trim(part)).collect()
        } else {
            main.split(css_ws).filter(|part| !part.is_empty()).collect()
        };
        if let Some(alpha) = slash_alpha {
            if alpha.is_empty() || alpha.split(css_ws).filter(|p| !p.is_empty()).count() != 1 {
                return None;
            }
            parts.push(alpha);
        } else if !comma_syntax && parts.len() > 3 {
            // Modern space syntax carries alpha only after '/';
            // a bare fourth component fabricates an alpha.
            return None;
        }
        // A single trailing '%' only; "50%%" is malformed.
        let num = |p: &str| -> Option<f32> {
            let p = css_trim(p);
            let raw = p.strip_suffix('%').unwrap_or(p);
            // CSS <number> grammar: optional sign, digits with
            // an optional fraction (digits required after '.'),
            // or a bare fraction, then an optional exponent.
            // Rust's parser also accepts "255.", which CSS does
            // not -- refuse it rather than repairing the token.
            let body = raw.strip_prefix(['+', '-']).unwrap_or(raw);
            let (mantissa, exponent) = match body.split_once(['e', 'E']) {
                Some((m, e)) => (m, Some(e)),
                None => (body, None),
            };
            let mantissa_ok = match mantissa.split_once('.') {
                Some((int, frac)) => {
                    (int.is_empty() || int.bytes().all(|b| b.is_ascii_digit()))
                        && !frac.is_empty()
                        && frac.bytes().all(|b| b.is_ascii_digit())
                }
                None => !mantissa.is_empty() && mantissa.bytes().all(|b| b.is_ascii_digit()),
            };
            let exponent_ok = exponent.is_none_or(|e| {
                let digits = e.strip_prefix(['+', '-']).unwrap_or(e);
                !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
            });
            if !mantissa_ok || !exponent_ok {
                return None;
            }
            let v: f32 = raw.parse().ok()?;
            v.is_finite().then_some(v)
        };
        let channel = |p: &str| -> Option<u8> {
            let p = css_trim(p);
            let v = num(p)?;
            let v = if p.ends_with('%') {
                v * 255.0 / 100.0
            } else {
                v
            };
            Some(v.round().clamp(0.0, 255.0) as u8)
        };
        let alpha = |p: Option<&&str>| -> Option<u8> {
            match p {
                None => Some(255),
                Some(p) => {
                    let v = num(p)?;
                    let v = if css_trim(p).ends_with('%') {
                        v / 100.0
                    } else {
                        v
                    };
                    Some((v.clamp(0.0, 1.0) * 255.0).round() as u8)
                }
            }
        };
        match name {
            "rgb" | "rgba" => {
                if !(3..=4).contains(&parts.len()) {
                    return None;
                }
                Some(Color::rgba(
                    channel(parts[0])?,
                    channel(parts[1])?,
                    channel(parts[2])?,
                    alpha(parts.get(3))?,
                ))
            }
            "hsl" | "hsla" => {
                if !(3..=4).contains(&parts.len()) {
                    return None;
                }
                // Hue angle units: deg (default), grad, rad, turn.
                // Hue is an angle, never a percentage: `num`
                // strips a trailing '%', so refuse it here rather
                // than reading `120%` as 120 degrees.
                let hue_raw = css_trim(parts[0]);
                // A CSS dimension has no space before its unit
                // ("120 deg" is two tokens, not an angle).
                if hue_raw.contains('%') || hue_raw.chars().any(|c| c.is_whitespace()) {
                    return None;
                }
                let h = if let Some(v) = hue_raw.strip_suffix("turn") {
                    num(v)? * 360.0
                } else if let Some(v) = hue_raw.strip_suffix("grad") {
                    num(v)? * 0.9
                } else if let Some(v) = hue_raw.strip_suffix("rad") {
                    num(v)?.to_degrees()
                } else {
                    num(hue_raw.strip_suffix("deg").unwrap_or(hue_raw))?
                };
                // A finite angle whose unit conversion overflows
                // must refuse, not fall through from_hsl's
                // non-finite fallback to hue 0 (red).
                if !h.is_finite() {
                    return None;
                }
                // Saturation/lightness are percentages in CSS.
                if !css_trim(parts[1]).ends_with('%') || !css_trim(parts[2]).ends_with('%') {
                    return None;
                }
                let sat = num(parts[1])? / 100.0;
                let light = num(parts[2])? / 100.0;
                Some(Color::from_hsl(h, sat, light).with_alpha(alpha(parts.get(3))?))
            }
            _ => None,
        }
    }

    /// HSL: hue degrees (any finite value, wrapped), saturation and
    /// lightness in 0..=1 (clamped; non-finite treated as 0).
    pub fn from_hsl(h: f32, s: f32, l: f32) -> Color {
        let h = if h.is_finite() {
            h.rem_euclid(360.0)
        } else {
            0.0
        };
        let s = if s.is_finite() {
            s.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let l = if l.is_finite() {
            l.clamp(0.0, 1.0)
        } else {
            0.0
        };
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
        let q = |v: f32| ((v + m).clamp(0.0, 1.0) * 255.0).round() as u8;
        Color::rgb(q(r), q(g), q(b))
    }

    /// `(hue_degrees 0..360, saturation 0..=1, lightness 0..=1)`.
    pub fn to_hsl(self) -> (f32, f32, f32) {
        let (r, g, b) = (
            self.r as f32 / 255.0,
            self.g as f32 / 255.0,
            self.b as f32 / 255.0,
        );
        let max = r.max(g).max(b);
        let min = r.min(g).min(b);
        let l = (max + min) / 2.0;
        let d = max - min;
        if d == 0.0 {
            return (0.0, 0.0, l);
        }
        let s = if l > 0.5 {
            d / (2.0 - max - min)
        } else {
            d / (max + min)
        };
        let h = if max == r {
            60.0 * (((g - b) / d) % 6.0)
        } else if max == g {
            60.0 * ((b - r) / d + 2.0)
        } else {
            60.0 * ((r - g) / d + 4.0)
        };
        (h.rem_euclid(360.0), s.clamp(0.0, 1.0), l)
    }

    /// HSV/HSB constructor (hue degrees, saturation/value 0..=1).
    pub fn from_hsv(h: f32, s: f32, v: f32) -> Color {
        let h = if h.is_finite() {
            h.rem_euclid(360.0)
        } else {
            0.0
        };
        let s = if s.is_finite() {
            s.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let v = if v.is_finite() {
            v.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let c = v * s;
        let x = c * (1.0 - ((h / 60.0) % 2.0 - 1.0).abs());
        let m = v - c;
        let (r, g, b) = match h {
            h if h < 60.0 => (c, x, 0.0),
            h if h < 120.0 => (x, c, 0.0),
            h if h < 180.0 => (0.0, c, x),
            h if h < 240.0 => (0.0, x, c),
            h if h < 300.0 => (x, 0.0, c),
            _ => (c, 0.0, x),
        };
        let q = |u: f32| ((u + m).clamp(0.0, 1.0) * 255.0).round() as u8;
        Color::rgb(q(r), q(g), q(b))
    }

    pub fn to_hsv(self) -> (f32, f32, f32) {
        let (h, _, _) = self.to_hsl();
        let max = self.r.max(self.g).max(self.b) as f32 / 255.0;
        let min = self.r.min(self.g).min(self.b) as f32 / 255.0;
        let s = if max == 0.0 { 0.0 } else { (max - min) / max };
        (h, s, max)
    }

    /// Lighten/darken by HSL lightness delta (-1..=1), alpha kept.
    pub fn adjust_lightness(self, delta: f32) -> Color {
        let (h, s, l) = self.to_hsl();
        let d = if delta.is_nan() {
            0.0
        } else {
            delta.clamp(-1.0, 1.0)
        };
        Color::from_hsl(h, s, l + d).with_alpha(self.a)
    }
    pub fn lighten(self, amount: f32) -> Color {
        self.adjust_lightness(amount.abs())
    }
    pub fn darken(self, amount: f32) -> Color {
        self.adjust_lightness(-amount.abs())
    }

    /// Multiply saturation by `factor` (0 = grayscale), alpha kept.
    pub fn adjust_saturation(self, factor: f32) -> Color {
        let (h, s, l) = self.to_hsl();
        let f = if factor.is_nan() {
            1.0
        } else {
            factor.max(0.0)
        };
        Color::from_hsl(h, s * f, l).with_alpha(self.a)
    }

    /// Rec.709 grayscale, alpha kept.
    pub fn grayscale(self) -> Color {
        let v = (self.luminance() * 255.0).round().clamp(0.0, 255.0) as u8;
        Color::rgba(v, v, v, self.a)
    }

    pub fn inverted(self) -> Color {
        Color::rgba(255 - self.r, 255 - self.g, 255 - self.b, self.a)
    }

    /// Premultiplied channels `(r*a/255, ..., a)`.
    pub fn premultiplied(self) -> (u8, u8, u8, u8) {
        let m = |c: u8| ((c as u32 * self.a as u32 + 127) / 255) as u8;
        (m(self.r), m(self.g), m(self.b), self.a)
    }

    /// Inverse of [`Color::premultiplied`] (lossy at low alpha).
    pub fn from_premultiplied(r: u8, g: u8, b: u8, a: u8) -> Color {
        if a == 0 {
            return Color::TRANSPARENT;
        }
        let u = |c: u8| ((c as u32 * 255 + a as u32 / 2) / a as u32).min(255) as u8;
        Color::rgba(u(r), u(g), u(b), a)
    }

    /// Whichever of black/white reads better on this background.
    pub fn best_text_color(self) -> Color {
        if self.contrast_ratio(Color::BLACK) >= self.contrast_ratio(Color::WHITE) {
            Color::BLACK
        } else {
            Color::WHITE
        }
    }

    /// True when contrast against `other` meets WCAG AA for normal
    /// text (4.5:1), or large text (3:1) when `large` is set.
    pub fn meets_wcag_aa(self, other: Color, large: bool) -> bool {
        self.contrast_ratio(other) >= if large { 3.0 } else { 4.5 }
    }

    /// Perceptual-ish distance (redmean approximation), 0 for equal.
    pub fn distance(self, other: Color) -> f32 {
        let rm = (self.r as f32 + other.r as f32) / 2.0;
        let dr = self.r as f32 - other.r as f32;
        let dg = self.g as f32 - other.g as f32;
        let db = self.b as f32 - other.b as f32;
        ((2.0 + rm / 256.0) * dr * dr + 4.0 * dg * dg + (2.0 + (255.0 - rm) / 256.0) * db * db)
            .sqrt()
    }
}

impl Default for Color {
    fn default() -> Self {
        Color::TRANSPARENT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_parsing() {
        assert_eq!(Color::from_hex("#FF8000"), Some(Color::rgb(255, 128, 0)));
        assert_eq!(Color::from_hex("ff8000"), Some(Color::rgb(255, 128, 0)));
        assert_eq!(Color::from_hex("#F80"), Some(Color::rgb(255, 136, 0)));
        assert_eq!(
            Color::from_hex("#FF800040"),
            Some(Color::rgba(255, 128, 0, 64))
        );
        assert_eq!(Color::from_hex("#GGGGGG"), None);
        assert_eq!(Color::from_hex("#12345"), None);
        assert_eq!(Color::from_hex(""), None);
        assert_eq!(Color::from_hex("#"), None);
    }

    #[test]
    fn hex_round_trip() {
        for c in [
            Color::rgb(0, 0, 0),
            Color::rgb(255, 255, 255),
            Color::rgb(18, 52, 86),
            Color::rgba(18, 52, 86, 128),
        ] {
            assert_eq!(Color::from_hex(&c.to_hex()), Some(c));
        }
        assert_eq!(Color::rgb(255, 128, 0).to_hex(), "#FF8000");
    }

    #[test]
    fn argb_packing_round_trip() {
        let c = Color::rgba(0x12, 0x34, 0x56, 0x78);
        assert_eq!(c.to_argb_u32(), 0x7812_3456);
        assert_eq!(Color::from_argb_u32(0x7812_3456), c);
    }

    #[test]
    fn blend_opaque_and_transparent() {
        let red = Color::rgb(255, 0, 0);
        let blue = Color::rgb(0, 0, 255);
        assert_eq!(red.blend_over(blue), red);
        assert_eq!(Color::TRANSPARENT.blend_over(blue), blue);
        assert_eq!(red.blend_over(Color::TRANSPARENT), red);
    }

    #[test]
    fn blend_half_alpha() {
        // 50% white over opaque black -> mid gray, fully opaque.
        let half_white = Color::rgba(255, 255, 255, 128);
        let out = half_white.blend_over(Color::BLACK);
        assert_eq!(out.a, 255);
        assert!((out.r as i32 - 128).abs() <= 1);
        assert_eq!(out.r, out.g);
        assert_eq!(out.g, out.b);
    }

    #[test]
    fn blend_translucent_over_translucent() {
        let a = Color::rgba(255, 0, 0, 128);
        let b = Color::rgba(0, 0, 255, 128);
        let out = a.blend_over(b);
        // out alpha = 0.5 + 0.5*0.5 = 0.75 -> 191
        assert!((out.a as i32 - 191).abs() <= 1);
        assert!(out.r > out.b); // source dominates
    }

    #[test]
    fn lerp_and_alpha_scaling() {
        assert_eq!(Color::BLACK.lerp(Color::WHITE, 0.0), Color::BLACK);
        assert_eq!(Color::BLACK.lerp(Color::WHITE, 1.0), Color::WHITE);
        let mid = Color::BLACK.lerp(Color::WHITE, 0.5);
        assert!((mid.r as i32 - 128).abs() <= 1);
        assert_eq!(Color::WHITE.scale_alpha(0.5).a, 128);
        assert_eq!(Color::WHITE.scale_alpha(2.0).a, 255);
        assert_eq!(Color::WHITE.with_alpha(10).a, 10);
    }

    #[test]
    fn wcag_contrast_ratio() {
        assert!((Color::BLACK.contrast_ratio(Color::WHITE) - 21.0).abs() < 0.01);
        assert!((Color::WHITE.contrast_ratio(Color::WHITE) - 1.0).abs() < 0.001);
        // #767676 on white is the canonical lightest AA-passing gray (4.54:1).
        let gray = Color::rgb(0x76, 0x76, 0x76);
        assert!((gray.contrast_ratio(Color::WHITE) - 4.54).abs() < 0.02);
        assert_eq!(
            gray.contrast_ratio(Color::WHITE),
            Color::WHITE.contrast_ratio(gray)
        );
    }

    #[test]
    fn luminance() {
        assert_eq!(Color::BLACK.luminance(), 0.0);
        assert!((Color::WHITE.luminance() - 1.0).abs() < 0.001);
        assert!(Color::rgb(0, 255, 0).luminance() > Color::rgb(0, 0, 255).luminance());
    }
    #[test]
    fn css_and_short_hex_and_hostile() {
        assert_eq!(
            Color::from_hex(" #F80C "),
            Some(Color::rgba(255, 136, 0, 204))
        );
        assert_eq!(
            Color::from_css("rgb(255, 128, 0)"),
            Some(Color::rgb(255, 128, 0))
        );
        assert_eq!(
            Color::from_css("rgba(255,0,0,50%)"),
            Some(Color::rgba(255, 0, 0, 128))
        );
        assert_eq!(
            Color::from_css("rgb(100% 0% 0% / 0.5)"),
            Some(Color::rgba(255, 0, 0, 128))
        );
        assert_eq!(
            Color::from_css("hsl(0, 100%, 50%)"),
            Some(Color::rgb(255, 0, 0))
        );
        assert_eq!(
            Color::from_css("hsl(120deg,100%,25%)"),
            Some(Color::rgb(0, 128, 0))
        );
        assert_eq!(
            Color::from_css("rgb(999,-5,0)"),
            Some(Color::rgb(255, 0, 0))
        );
        assert_eq!(
            Color::from_css("hsl(0.5turn,100%,50%)"),
            Some(Color::rgb(0, 255, 255))
        );
        assert_eq!(Color::from_css("rgb(255 0 0)"), Some(Color::rgb(255, 0, 0)));
        for bad in [
            "rgb (255,0,0)",
            "rgb(255, 0, 0 / 0.5)",
            "rgb(255%%,0,0)",
            "hsl(0,1,0.5)",
            "rgb(1 2 3, 0.5)",
        ] {
            assert_eq!(Color::from_css(bad), None, "{bad}");
        }
        assert_eq!(
            Color::rgb(100, 100, 100).lighten(f32::INFINITY),
            Color::WHITE
        );
        assert_eq!(
            Color::rgb(100, 100, 100).darken(f32::INFINITY),
            Color::BLACK
        );
        for bad in [
            "",
            "rgb()",
            "rgb(1,2)",
            "rgb(a,b,c)",
            "hsl(0,0,0",
            "url(x)",
            "rgb(NaN,0,0)",
            "rgb(inf,0,0)",
        ] {
            assert_eq!(Color::from_css(bad), None, "{bad}");
        }
        assert_eq!(Color::WHITE.scale_alpha(f32::NAN).a, 0);
        assert_eq!(Color::WHITE.scale_alpha(f32::INFINITY).a, 255);
        assert_eq!(Color::BLACK.lerp(Color::WHITE, f32::NAN), Color::BLACK);
    }

    #[test]
    fn hsl_hsv_round_trips_sampled() {
        for r in (0..=255u16).step_by(51) {
            for g in (0..=255u16).step_by(85) {
                for b in (0..=255u16).step_by(51) {
                    let c = Color::rgb(r as u8, g as u8, b as u8);
                    let (h, s, l) = c.to_hsl();
                    let back = Color::from_hsl(h, s, l);
                    assert!(c.distance(back) < 3.0, "{c:?} -> {back:?}");
                    let (h, s, v) = c.to_hsv();
                    assert!(c.distance(Color::from_hsv(h, s, v)) < 3.0);
                }
            }
        }
        assert_eq!(Color::from_hsl(-120.0, 1.0, 0.5), Color::rgb(0, 0, 255));
        assert_eq!(Color::from_hsl(720.0, 1.0, 0.5), Color::rgb(255, 0, 0));
        assert_eq!(Color::from_hsl(f32::NAN, f32::NAN, f32::NAN), Color::BLACK);
    }

    #[test]
    fn premultiply_and_helpers() {
        let c = Color::rgba(200, 100, 50, 128);
        let (r, g, b, a) = c.premultiplied();
        let back = Color::from_premultiplied(r, g, b, a);
        assert!((back.r as i32 - 200).abs() <= 2);
        assert_eq!(Color::from_premultiplied(9, 9, 9, 0), Color::TRANSPARENT);
        assert_eq!(Color::WHITE.best_text_color(), Color::BLACK);
        assert_eq!(Color::BLACK.best_text_color(), Color::WHITE);
        assert!(Color::BLACK.meets_wcag_aa(Color::WHITE, false));
        assert_eq!(Color::rgb(0x12, 0x34, 0x56).to_rgba_u32(), 0x123456FF);
        assert_eq!(
            Color::from_rgba_u32(0x12345678),
            Color::rgba(0x12, 0x34, 0x56, 0x78)
        );
        assert_eq!(
            Color::rgb(255, 0, 0).grayscale().r,
            Color::rgb(255, 0, 0).grayscale().g
        );
        assert!(Color::rgb(100, 100, 100).lighten(0.2).r > 100);
        assert!(Color::rgb(100, 100, 100).darken(0.2).r < 100);
    }
    #[test]
    fn proof136_css_space_syntax_needs_slash_and_css_whitespace_only() {
        // Modern space syntax carries alpha only after '/': a
        // bare fourth component is not rgba. CSS whitespace is
        // space/tab/LF/CR/FF only -- NBSP neither separates nor
        // pads components -- and a CSS number needs digits after
        // a decimal point.
        for bad in [
            "rgb(255 0 0 0.5)",
            "hsl(120 100% 50% 0.5)",
            "rgb(255\u{a0}0\u{a0}0)",
            "rgb(\u{a0}255,0,0)",
            "rgb(255,0,0,0.5\u{a0})",
            "rgb(255.,0,0)",
            "rgba(255,0,0,.5e)",
            "rgb(255 0 0 / 0.5\u{a0})",
        ] {
            assert_eq!(Color::from_css(bad), None, "{bad:?}");
        }
        assert_eq!(
            Color::from_css("rgb(255 0 0 / 0.5)"),
            Some(Color::rgba(255, 0, 0, 128))
        );
        assert_eq!(
            Color::from_css("hsl(120 100% 50% / 50%)"),
            Some(Color::rgba(0, 255, 0, 128))
        );
        // CSS number grammar pins: sign, bare fraction, exponent.
        assert_eq!(
            Color::from_css("rgb(+255,0,0)"),
            Some(Color::rgb(255, 0, 0))
        );
        assert_eq!(
            Color::from_css("rgba(255,0,0,.5)"),
            Some(Color::rgba(255, 0, 0, 128))
        );
        assert_eq!(
            Color::from_css("rgb(2.55e2,0,0)"),
            Some(Color::rgb(255, 0, 0))
        );
    }
}
