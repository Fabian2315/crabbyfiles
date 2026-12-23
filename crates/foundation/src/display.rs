//! Display scale factor (HiDPI) math.
//!
//! The whole UI lays out in *logical* pixels (points on macOS, DIPs on
//! Windows, surface coordinates on Wayland, 96-dpi units on X11) and
//! renders into a framebuffer of *device* pixels. [`ScaleFactor`] is
//! the single conversion point: backends report it, the painter
//! multiplies every coordinate by it, text is rasterized at
//! `size * scale`, and pointer coordinates are divided by it on the
//! way in. Fractional factors (1.25, 1.5, 1.75 …) are first-class:
//! geometry stays `f32` logical and only the final framebuffer size
//! and glyph positions are rounded to device pixels.

use crate::geometry::{Point, Rect};

/// Smallest/largest scale we will render at. Below 0.5 text is
/// unreadable; above 4.0 the framebuffer cost explodes for no gain.
/// Every constructor clamps into this range and rejects non-finite
/// input by falling back to 1.0.
pub const MIN_SCALE: f32 = 0.5;
pub const MAX_SCALE: f32 = 4.0;

/// Device pixels per logical pixel.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ScaleFactor(f32);

impl Default for ScaleFactor {
    fn default() -> Self {
        Self(1.0)
    }
}

impl ScaleFactor {
    pub const ONE: Self = Self(1.0);

    /// From a raw factor (Wayland fractional scale / 120, macOS
    /// `backingScaleFactor`, `CRABBY_SCALE=1.5`, …).
    pub fn new(factor: f32) -> Self {
        if factor.is_finite() && factor > 0.0 {
            Self(factor.clamp(MIN_SCALE, MAX_SCALE))
        } else {
            Self(1.0)
        }
    }

    /// From a DPI value where 96 dpi == 100% (Windows
    /// `GetDpiForWindow`, X11 `Xft.dpi`). 144 dpi → 1.5.
    pub fn from_dpi(dpi: f32) -> Self {
        Self::new(dpi / 96.0)
    }

    /// From a percentage where 100 == 100% (Windows display settings).
    pub fn from_percent(percent: f32) -> Self {
        Self::new(percent / 100.0)
    }

    /// From the Wayland `wp_fractional_scale_v1` numerator: the scale
    /// in 120ths (120 = 1.0, 180 = 1.5, 150 = 1.25).
    pub fn from_fractional_120(numerator: u32) -> Self {
        Self::new(numerator as f32 / 120.0)
    }

    /// From an integer buffer scale (Wayland `wl_output.scale`,
    /// `wl_surface.set_buffer_scale`).
    pub fn from_integer(scale: i32) -> Self {
        Self::new(scale as f32)
    }

    pub fn get(self) -> f32 {
        self.0
    }

    pub fn is_one(self) -> bool {
        (self.0 - 1.0).abs() < f32::EPSILON
    }

    /// The integer buffer scale a Wayland compositor would need for
    /// this factor without fractional-scale/viewporter support:
    /// round to nearest, at least 1.
    pub fn integer_buffer_scale(self) -> i32 {
        (self.0.round() as i32).max(1)
    }

    /// Logical length → device pixels (float, unrounded).
    pub fn to_device(self, logical: f32) -> f32 {
        logical * self.0
    }

    /// Device pixels → logical length.
    pub fn to_logical(self, device: f32) -> f32 {
        device / self.0
    }

    /// Logical point (layout) → device point (framebuffer).
    pub fn point_to_device(self, p: Point) -> Point {
        Point::new(p.x * self.0, p.y * self.0)
    }

    /// Device point (pointer event) → logical point (hit testing).
    /// Pointer coordinates are reported to the app as logical `i32`s,
    /// so this rounds to the nearest logical pixel.
    pub fn point_to_logical_i32(self, x: i32, y: i32) -> (i32, i32) {
        (
            (x as f32 / self.0).round() as i32,
            (y as f32 / self.0).round() as i32,
        )
    }

    /// Logical rect → device rect. Edges are *snapped* (left/top
    /// rounded, right/bottom rounded independently) so two adjacent
    /// logical rects share an exact device edge — no hairline gaps or
    /// double-painted seams at fractional scales.
    pub fn rect_to_device(self, r: Rect) -> Rect {
        let x0 = (r.left() * self.0).round();
        let y0 = (r.top() * self.0).round();
        let x1 = (r.right() * self.0).round();
        let y1 = (r.bottom() * self.0).round();
        Rect::new(x0, y0, (x1 - x0).max(0.0), (y1 - y0).max(0.0))
    }

    /// Logical window size → framebuffer size in device pixels.
    /// Always at least 1×1.
    pub fn physical_size(self, logical_w: u32, logical_h: u32) -> (u32, u32) {
        // f64 math: f32 cannot represent large u32 sizes exactly.
        let conv = |v: u32| ((v as f64 * self.0 as f64).round() as u32).max(1);
        (conv(logical_w), conv(logical_h))
    }

    /// Device window size (what the OS reports under per-monitor DPI
    /// awareness / X11) → logical size the app lays out in.
    pub fn logical_size(self, device_w: u32, device_h: u32) -> (u32, u32) {
        let conv = |v: u32| ((v as f64 / self.0 as f64).round() as u32).max(1);
        (conv(device_w), conv(device_h))
    }

    /// Inverse of [`ScaleFactor::rect_to_device`] (edges snapped).
    pub fn rect_to_logical(self, r: Rect) -> Rect {
        let x0 = (r.left() / self.0).round();
        let y0 = (r.top() / self.0).round();
        let x1 = (r.right() / self.0).round();
        let y1 = (r.bottom() / self.0).round();
        Rect::new(x0, y0, (x1 - x0).max(0.0), (y1 - y0).max(0.0))
    }
    pub fn point_to_logical(self, p: Point) -> Point {
        Point::new(p.x / self.0, p.y / self.0)
    }
    /// Snap a logical length to the nearest whole device pixel,
    /// expressed back in logical units (hairline borders).
    pub fn snap_length(self, logical: f32) -> f32 {
        if !logical.is_finite() || logical == 0.0 {
            return 0.0;
        }
        // Keep the sign; a nonzero length snaps to at least one
        // device pixel in magnitude.
        let snapped = (logical * self.0).round();
        let snapped = if snapped == 0.0 {
            logical.signum()
        } else {
            snapped
        };
        snapped / self.0
    }
    pub fn to_percent(self) -> f32 {
        self.0 * 100.0
    }
    pub fn to_dpi(self) -> f32 {
        self.0 * 96.0
    }
    /// Wayland fractional-scale numerator (120ths), rounded.
    pub fn to_fractional_120(self) -> u32 {
        (self.0 * 120.0).round() as u32
    }
    /// Ratio for rescaling between two displays (drag across monitors).
    pub fn ratio_to(self, other: ScaleFactor) -> f32 {
        other.0 / self.0
    }

    /// Font size in logical points → rasterization size in device
    /// pixels. This is what makes text crisp instead of upscaled.
    pub fn font_px(self, logical_size: f32) -> f32 {
        if logical_size.is_finite() && logical_size > 0.0 {
            logical_size * self.0
        } else {
            0.0
        }
    }
}

/// Parse a user/env scale override: `"1.5"`, `"150%"`, `"150"`,
/// `"3/2"`. Returns `None` for garbage so callers fall through to
/// the OS-reported scale.
/// Canonical decimal spelling only: `0`, `150`, `1.5`, `0.75`.
/// No sign, bare fraction (`.5`), trailing dot (`1.`), leading
/// zero (`01.5`), or exponent (`1e0`) -- one spelling per value,
/// as with the Xft.dpi readback.
fn parse_canonical_decimal(s: &str) -> Option<f32> {
    let (int, frac) = match s.split_once('.') {
        Some((int, frac)) => (int, Some(frac)),
        None => (s, None),
    };
    if int.is_empty()
        || !int.bytes().all(|b| b.is_ascii_digit())
        || (int.len() > 1 && int.starts_with('0'))
        || frac.is_some_and(|f| f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    s.parse::<f32>().ok().filter(|v| v.is_finite())
}

pub fn parse_scale_override(s: &str) -> Option<ScaleFactor> {
    // ASCII padding only: a NBSP/em-space wrapped override is
    // not the token a reviewer sees in the environment.
    if s.chars()
        .any(|c| c.is_whitespace() && !c.is_ascii_whitespace())
    {
        return None;
    }
    fn ascii_trim(t: &str) -> &str {
        t.trim_matches(|c: char| c.is_ascii_whitespace())
    }
    let s = ascii_trim(s);
    if s.is_empty() {
        return None;
    }
    if let Some(dpi) = s.to_ascii_lowercase().strip_suffix("dpi") {
        return parse_canonical_decimal(ascii_trim(dpi))
            .filter(|v| *v > 0.0)
            .map(ScaleFactor::from_dpi);
    }
    // One suffix only: peeling "x" off "150%x" would fabricate
    // a percent override from stacked suffixes.
    let s = match s.strip_suffix(['x', 'X']) {
        Some(stripped) => {
            let stripped = ascii_trim(stripped);
            if stripped.ends_with('%') {
                return None;
            }
            stripped
        }
        None => s,
    };
    if let Some(pct) = s.strip_suffix('%') {
        return parse_canonical_decimal(ascii_trim(pct))
            .filter(|v| *v > 0.0)
            .map(ScaleFactor::from_percent);
    }
    if let Some((num, den)) = s.split_once('/') {
        let num = parse_canonical_decimal(ascii_trim(num))?;
        let den = parse_canonical_decimal(ascii_trim(den))?;
        if den <= 0.0 || num <= 0.0 {
            return None;
        }
        // Finite operands can still overflow to infinity or
        // underflow to zero; ScaleFactor::new would silently
        // report 1.0 for both, fabricating an override.
        let ratio = num / den;
        if !ratio.is_finite() || ratio <= 0.0 {
            return None;
        }
        return Some(ScaleFactor::new(ratio));
    }
    let v = parse_canonical_decimal(s)?;
    if v <= 0.0 {
        return None;
    }
    // Bare numbers above the max factor are read as percentages:
    // CRABBY_SCALE=150 means 150%, =1.5 means 1.5×.
    if v > MAX_SCALE {
        Some(ScaleFactor::from_percent(v))
    } else {
        Some(ScaleFactor::new(v))
    }
}

/// The `CRABBY_SCALE` environment override, when set and parseable.
/// Every backend checks this first: it is the manual escape hatch
/// when the OS reports a wrong scale, and how the 150% screenshot is
/// produced on a 100% VM.
pub fn env_scale_override() -> Option<ScaleFactor> {
    std::env::var("CRABBY_SCALE")
        .ok()
        .and_then(|v| parse_scale_override(&v))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constructors_agree() {
        assert_eq!(ScaleFactor::from_dpi(96.0).get(), 1.0);
        assert_eq!(ScaleFactor::from_dpi(144.0).get(), 1.5);
        assert_eq!(ScaleFactor::from_dpi(120.0).get(), 1.25);
        assert_eq!(ScaleFactor::from_percent(175.0).get(), 1.75);
        assert_eq!(ScaleFactor::from_fractional_120(120).get(), 1.0);
        assert_eq!(ScaleFactor::from_fractional_120(180).get(), 1.5);
        assert_eq!(ScaleFactor::from_fractional_120(150).get(), 1.25);
        assert_eq!(ScaleFactor::from_integer(2).get(), 2.0);
    }

    #[test]
    fn clamping_and_garbage() {
        assert_eq!(ScaleFactor::new(0.1).get(), MIN_SCALE);
        assert_eq!(ScaleFactor::new(99.0).get(), MAX_SCALE);
        assert_eq!(ScaleFactor::new(f32::NAN).get(), 1.0);
        assert_eq!(ScaleFactor::new(f32::INFINITY).get(), 1.0);
        assert_eq!(ScaleFactor::new(0.0).get(), 1.0);
        assert_eq!(ScaleFactor::new(-2.0).get(), 1.0);
        assert_eq!(ScaleFactor::from_dpi(0.0).get(), 1.0);
    }

    #[test]
    fn physical_and_logical_sizes_round_trip() {
        let s = ScaleFactor::new(1.5);
        assert_eq!(s.physical_size(1180, 760), (1770, 1140));
        assert_eq!(s.logical_size(1770, 1140), (1180, 760));
        // Odd logical sizes round to nearest device pixel and back.
        let (pw, ph) = s.physical_size(801, 601);
        assert_eq!((pw, ph), (1202, 902)); // 1201.5→1202, 901.5→902
        assert_eq!(s.logical_size(pw, ph), (801, 601));
        assert_eq!(ScaleFactor::ONE.physical_size(0, 0), (1, 1));
        assert_eq!(ScaleFactor::new(2.0).physical_size(800, 600), (1600, 1200));
    }

    #[test]
    fn rect_edges_snap_without_gaps() {
        let s = ScaleFactor::new(1.5);
        // Two adjacent 10px logical columns share a device edge.
        let a = s.rect_to_device(Rect::new(0.0, 0.0, 10.0, 20.0));
        let b = s.rect_to_device(Rect::new(10.0, 0.0, 10.0, 20.0));
        assert_eq!(a.right(), b.left());
        assert_eq!(a, Rect::new(0.0, 0.0, 15.0, 30.0));
        // Fractional origin: 7 logical → 10.5 device → snapped 11;
        // width from snapped edges, not rounded width.
        let c = s.rect_to_device(Rect::new(7.0, 3.0, 10.0, 10.0));
        assert_eq!(c.left(), 11.0); // round(10.5) = 11 (half away from zero)
        assert_eq!(c.right(), 26.0); // round(17*1.5)=round(25.5)=26
        assert_eq!(c.width(), 15.0);
    }

    #[test]
    fn pointer_conversion() {
        let s = ScaleFactor::new(1.5);
        assert_eq!(s.point_to_logical_i32(150, 75), (100, 50));
        assert_eq!(s.point_to_logical_i32(151, 74), (101, 49));
        assert_eq!(s.point_to_logical_i32(0, 0), (0, 0));
        assert_eq!(ScaleFactor::ONE.point_to_logical_i32(-5, 9), (-5, 9));
        let p = s.point_to_device(Point::new(10.0, 20.0));
        assert_eq!(p, Point::new(15.0, 30.0));
        assert_eq!(s.to_logical(s.to_device(33.0)), 33.0);
    }

    #[test]
    fn font_and_buffer_scale() {
        assert_eq!(ScaleFactor::new(1.5).font_px(14.0), 21.0);
        assert_eq!(ScaleFactor::new(1.25).integer_buffer_scale(), 1);
        assert_eq!(ScaleFactor::new(1.5).integer_buffer_scale(), 2);
        assert_eq!(ScaleFactor::new(2.0).integer_buffer_scale(), 2);
        assert!(ScaleFactor::ONE.is_one());
        assert!(!ScaleFactor::new(1.5).is_one());
    }

    #[test]
    fn parse_overrides() {
        assert_eq!(parse_scale_override("1.5").unwrap().get(), 1.5);
        assert_eq!(parse_scale_override("150%").unwrap().get(), 1.5);
        assert_eq!(parse_scale_override("150").unwrap().get(), 1.5);
        assert_eq!(parse_scale_override("3/2").unwrap().get(), 1.5);
        assert_eq!(parse_scale_override(" 2 ").unwrap().get(), 2.0);
        assert_eq!(parse_scale_override("").is_none(), true);
        assert!(parse_scale_override("banana").is_none());
        assert!(parse_scale_override("-1").is_none());
        assert!(parse_scale_override("1/0").is_none());
    }
    #[test]
    fn hostile_overrides_rejected() {
        for bad in [
            "inf%", "NaN%", "1e999%", "inf/inf", "3/-2", "-3/2", "0%", "0/1", "nan", "inf", "1.5y",
            "%", "/2", "2/",
        ] {
            assert!(parse_scale_override(bad).is_none(), "{bad}");
        }
        assert_eq!(parse_scale_override("1.5x").unwrap().get(), 1.5);
        assert_eq!(parse_scale_override("144dpi").unwrap().get(), 1.5);
        assert_eq!(parse_scale_override("144 DPI").unwrap().get(), 1.5);
    }

    #[test]
    fn inverse_and_snap() {
        let s = ScaleFactor::new(1.5);
        assert_eq!(
            s.rect_to_logical(s.rect_to_device(Rect::new(0.0, 0.0, 10.0, 20.0))),
            Rect::new(0.0, 0.0, 10.0, 20.0)
        );
        assert_eq!(s.to_fractional_120(), 180);
        assert_eq!(ScaleFactor::from_fractional_120(s.to_fractional_120()), s);
        assert_eq!(s.to_percent(), 150.0);
        assert_eq!(s.to_dpi(), 144.0);
        assert_eq!(s.ratio_to(ScaleFactor::new(3.0)), 2.0);
        assert!((s.snap_length(1.0) - 2.0 / 1.5).abs() < 0.001);
        assert_eq!(s.font_px(f32::NAN), 0.0);
        assert_eq!(s.physical_size(u32::MAX, 1).0, u32::MAX);
    }

    #[test]
    fn proof56_scale_suffixes_do_not_stack() {
        // One suffix only: "150%x" must not parse as 150% by
        // peeling suffixes until a number remains.
        for bad in ["150%x", "150%X", "1.5xx", "144dpix", "150%%"] {
            assert!(parse_scale_override(bad).is_none(), "{bad}");
        }
        assert_eq!(parse_scale_override("150%").unwrap().get(), 1.5);
        assert_eq!(parse_scale_override("1.5x").unwrap().get(), 1.5);
    }
    #[test]
    fn proof136_scale_override_canonical_numerics_and_ascii_space_only() {
        // Unicode whitespace is not env-token padding, and the
        // numeric spelling is canonical: no sign, bare fraction,
        // trailing dot, leading zero, or exponent fabricates a
        // scale a reviewer did not see.
        for bad in [
            "\u{a0}1.5",
            "1.5\u{2003}",
            "150\u{a0}%",
            "3\u{a0}/2",
            "+1.5",
            ".5",
            "1.",
            "01.5",
            "1e0",
            "15e1%",
            "+3/2",
            "3/02",
            "0144dpi",
            "1.50e0x",
        ] {
            assert!(parse_scale_override(bad).is_none(), "{bad:?}");
        }
        assert_eq!(parse_scale_override("1.5").unwrap().get(), 1.5);
        assert_eq!(parse_scale_override("150%").unwrap().get(), 1.5);
        assert_eq!(parse_scale_override("3/2").unwrap().get(), 1.5);
        assert_eq!(parse_scale_override("144 DPI").unwrap().get(), 1.5);
        assert_eq!(parse_scale_override(" 2 ").unwrap().get(), 2.0);
        assert_eq!(parse_scale_override("0.75x").unwrap().get(), 0.75);
    }
}
