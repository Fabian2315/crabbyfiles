//! Proof round 24 seeded hostile/false-ready regressions.
use foundation::color::Color;
use foundation::display::parse_scale_override;
use foundation::geometry::{Point, Size};
use foundation::i18n::{format_compact, Locale};

#[test]
fn scale_fraction_overflow_or_underflow_is_garbage_not_one() {
    // Both operands are finite/positive, but the ratio overflows
    // to infinity / underflows to zero: silently reporting 1.0
    // would override the OS scale with a fabricated value.
    assert!(parse_scale_override("1e30/1e-30").is_none());
    assert!(parse_scale_override("1e-30/1e30").is_none());
    assert_eq!(parse_scale_override("3/2").unwrap().get(), 1.5);
}

#[test]
fn css_hue_percent_and_overflowing_angle_are_refused() {
    // Hue is an angle, not a percentage; a percent hue must not
    // be read as degrees. An angle whose conversion overflows
    // must not silently become hue 0 (red).
    assert!(Color::from_css("hsl(120%, 50%, 50%)").is_none());
    assert!(Color::from_css("hsl(1e38turn, 100%, 50%)").is_none());
    assert!(Color::from_css("hsl(1e38rad, 100%, 50%)").is_none());
    assert!(Color::from_css("hsl(120, 50%, 50%)").is_some());
    assert!(Color::from_css("hsl(0.5turn, 100%, 50%)").is_some());
}

#[test]
fn compact_format_promotes_when_rounding_reaches_next_unit() {
    let en = Locale::parse("en");
    assert_eq!(format_compact(&en, 999.9), "1.0K");
    assert_eq!(format_compact(&en, -999.9), "-1.0K");
    assert_eq!(format_compact(&en, 999.4), "999");
}

#[test]
fn hostile_geometry_stays_finite_and_clamped() {
    // NaN dimension is empty, not a usable size.
    assert!(Size::new(f32::NAN, 10.0).is_empty());
    assert!(Size::new(10.0, f32::INFINITY).is_empty());
    // A NaN bound must not disable clamping to the finite bound.
    assert_eq!(
        Point::new(-100.0, 100.0).clamp(Point::new(0.0, f32::NAN), Point::new(f32::NAN, 10.0)),
        Point::new(0.0, 10.0)
    );
    // Midpoint/lerp endpoints at f32 extremes.
    assert_eq!(
        Point::new(3e38, -3e38).midpoint(Point::new(-3e38, 3e38)),
        Point::ZERO
    );
    assert_eq!(
        Point::new(1.0, 2.0).lerp(Point::new(f32::INFINITY, f32::NAN), 0.0),
        Point::new(1.0, 2.0)
    );
    // Extreme aspect fit/fill must land on the bounds, not inf/0.
    let fitted = Size::new(1e-20, 1e-20).fit_within(Size::new(1e20, 1e20));
    assert!(
        fitted.is_finite() && (fitted.width / 1e20 - 1.0).abs() < 0.01,
        "{fitted:?}"
    );
    let filled = Size::new(1e20, 1e20).fill_bounds(Size::new(1e-20, 1e-20));
    assert!(filled.is_finite() && filled.width > 0.0, "{filled:?}");
    // A non-finite expansion delta is ignored, not a collapse to 0.
    assert_eq!(
        Size::new(10.0, 20.0).expanded(f32::NAN, f32::INFINITY),
        Size::new(10.0, 20.0)
    );
}
