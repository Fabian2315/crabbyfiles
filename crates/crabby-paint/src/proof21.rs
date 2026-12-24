//! Proof round 21: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-20):
//! - the proof20 candidates: guided feather/upsample output
//!   clamping, `ToneCurve` construction/preset/eval and the
//!   tone passes clamping instead of refusing, canvas core
//!   adjustment/filter/brush parameters clamping, the
//!   `BrushPreset`/`Adjustment`/`SymmetryMode` sanitised
//!   constructors being applied silently by their consumers,
//!   the agent facade repairing a hostile canvas and
//!   truncating report requests, and `folded_cells` reporting
//!   an invalid request as "no folds";
//! - fresh audit of canvas colour helpers/history, studio
//!   clone/smudge/trim/snap/export, register parameters and
//!   template-match runner-up, and document opacity: a
//!   parameter outside its documented range is refused
//!   (unmutated / `None` / empty / NaN sentinel), never
//!   clamped, defaulted, truncated or repaired into a
//!   different request that reports success.

#[cfg(test)]
mod tests {
    use crate::agent::{AgentApi, AgentPermissions};
    use crate::brush_engine::{
        apply_stamps, plan_stroke, BrushPreset, Stamp, MAX_PATH_POINTS, MAX_PLANNED_STAMPS,
    };
    use crate::canvas::{
        blend_over, encode_bmp, harmonies, hsv_to_argb, lerp_color, rgb_to_hsv, Canvas, History,
        MAX_CANVAS_DIM,
    };
    use crate::document::{blend_layer_pixel, Adjustment, BlendMode, Document, Layer};
    use crate::imaging::{blend_extra_pixel, extra_blend_rgb, ExtraBlendMode};
    use crate::leap15::{guided_feather, guided_upsample};
    use crate::register::{
        align_translation, harris_corners, overlay_shifted, shift_canvas, subpixel_offset,
        template_match, MatchMetric, ShiftFill, MAX_SHIFT,
    };
    use crate::studio::{
        add_border, arrow_head_points, arrow_shape, clone_stamp, cubic_bezier_points,
        draw_quadratic_bezier, export_size, quadratic_bezier_points, smudge_stroke, snap_point,
        stamp_symmetric, stroke_symmetric, symmetry_points, trim, ArrowHeads, ExportPreset,
        SymmetryMode, TrimMode, MAX_GUIDES, MAX_STUDIO_POINTS, MAX_TRIM_PADDING,
    };
    use crate::tone_curve::{
        apply_gains, estimate_white_balance, tone_map_canvas, tone_map_rgb, transfer_color,
        ChannelCurves, ToneCurve, ToneMapOperator, WhiteBalanceMethod, MAX_CURVE_POINTS,
    };
    use crate::warp_mesh::MeshWarp;

    const RED: u32 = 0xffff_0000;
    const BLUE: u32 = 0xff00_00ff;
    const WHITE: u32 = 0xffff_ffff;
    const BLACK: u32 = 0xff00_0000;
    const CLEAR_RED: u32 = 0x00ff_0000;

    fn flat(w: u32, h: u32, px: u32) -> Canvas {
        Canvas::from_pixels(w, h, vec![px; (w * h) as usize]).unwrap()
    }

    // --- ToneCurve construction / presets / eval ---

    #[test]
    fn proof21_tone_curve_new_refuses_hostile_points() {
        let hostile: Vec<Vec<(f32, f32)>> = vec![
            vec![],
            vec![(0.0, 0.0)],
            vec![(0.0, 0.0), (0.0, 1.0)],
            vec![(1.0, 1.0), (0.0, 0.0)],
            vec![(0.0, 0.0), (0.5, 2.0), (1.0, 1.0)],
            vec![(0.0, 0.0), (f32::NAN, 0.5), (1.0, 1.0)],
            vec![(0.0, 0.0), (1.0, f32::INFINITY)],
            vec![(0.0, 0.0), (0.00005, 0.5), (1.0, 1.0)],
            (0..=MAX_CURVE_POINTS)
                .map(|i| (i as f32 / MAX_CURVE_POINTS as f32, 0.5))
                .collect(),
        ];
        for raw in &hostile {
            let curve = ToneCurve::new(raw);
            assert!(curve.points().is_empty(), "{raw:?} was repaired");
            assert!(curve.eval(0.5).is_nan());
            assert_eq!(curve.bake_lut(), [0u8; 256]);
            assert!(!curve.is_monotone());
            assert!(curve.inverse().points().is_empty());
        }
        let ok = ToneCurve::new(&[(0.0, 0.0), (1.0, 1.0)]);
        assert!((ok.eval(0.25) - 0.25).abs() < 1e-6);
        // A refused curve in the stack refuses the whole pass.
        let mut curves = ChannelCurves::default();
        curves.master = ToneCurve::new(&[(0.0, 0.0), (2.0, 1.0)]);
        let mut canvas = flat(2, 1, 0xff40_4040);
        let before = canvas.clone();
        assert_eq!(curves.apply_canvas(&mut canvas), None);
        assert_eq!(canvas, before);
    }

    #[test]
    fn proof21_tone_curve_presets_and_eval_domain() {
        for strength in [-1.01, 1.01, f32::NAN, f32::INFINITY] {
            assert!(
                ToneCurve::s_curve(strength).points().is_empty(),
                "s_curve({strength}) clamped"
            );
        }
        assert!(!ToneCurve::s_curve(1.0).points().is_empty());
        assert!(!ToneCurve::s_curve(-1.0).points().is_empty());
        for (lift, gamma, gain) in [
            (-0.1, 1.0, 1.0),
            (1.1, 1.0, 1.0),
            (0.0, 0.19, 1.0),
            (0.0, 5.01, 1.0),
            (0.0, 1.0, 0.49),
            (0.0, 1.0, 2.01),
            (0.0, f32::NAN, 1.0),
            (f32::INFINITY, 1.0, 1.0),
        ] {
            assert!(
                ToneCurve::lift_gamma_gain(lift, gamma, gain)
                    .points()
                    .is_empty(),
                "lift_gamma_gain({lift}, {gamma}, {gain}) clamped"
            );
        }
        assert!(!ToneCurve::lift_gamma_gain(0.0, 2.2, 1.0)
            .points()
            .is_empty());
        let identity = ToneCurve::identity();
        for x in [-0.01, 1.01, f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            assert!(identity.eval(x).is_nan(), "eval({x}) clamped");
        }
        assert_eq!(identity.eval(0.0), 0.0);
        assert_eq!(identity.eval(1.0), 1.0);
        // Inverse of a curve whose y-range is a sub-interval
        // still inverts on that interval.
        let curve = ToneCurve::new(&[(0.0, 0.2), (1.0, 0.8)]);
        let inverse = curve.inverse();
        assert!((inverse.eval(0.2) - 0.0).abs() < 1e-6);
        assert!((inverse.eval(0.8) - 1.0).abs() < 1e-6);
    }

    #[test]
    fn proof21_tone_gains_and_transfer_refuse() {
        let base = Canvas::from_pixels(2, 1, vec![0xff40_4040, CLEAR_RED]).unwrap();
        for gains in [
            [0.24, 1.0, 1.0],
            [4.01, 1.0, 1.0],
            [f32::NAN, 1.0, 1.0],
            [f32::INFINITY, 1.0, 1.0],
            [-1.0, 1.0, 1.0],
        ] {
            let mut canvas = base.clone();
            assert_eq!(apply_gains(&mut canvas, gains), None, "{gains:?}");
            assert_eq!(canvas, base, "refused gains mutated the canvas");
        }
        let mut canvas = base.clone();
        assert!(apply_gains(&mut canvas, [4.0, 1.0, 0.25]).is_some());

        let reference = flat(2, 1, WHITE);
        for strength in [-0.01, 1.01, f32::NAN, f32::INFINITY] {
            let mut canvas = base.clone();
            assert_eq!(
                transfer_color(&mut canvas, &reference, strength),
                None,
                "strength {strength} clamped"
            );
            assert_eq!(canvas, base);
        }
        // The std-ratio scale is exact, not clamped to 10:
        // 127/129 (mean 128, std 1) onto 0/255 (mean 127.5,
        // std 127.5) lands exactly on black/white.
        let mut src = Canvas::from_pixels(2, 1, vec![0xff7f_7f7f, 0xff81_8181]).unwrap();
        let dst = Canvas::from_pixels(2, 1, vec![BLACK, WHITE]).unwrap();
        assert!(transfer_color(&mut src, &dst, 1.0).is_some());
        assert_eq!(src.pixels, vec![BLACK, WHITE]);
    }

    #[test]
    fn proof21_tone_map_and_white_balance_refuse() {
        assert!((tone_map_rgb([1.0; 3], ToneMapOperator::Reinhard(0.0))[0] - 0.5).abs() < 1e-6);
        // Huge finite HDR values saturate honestly, in f64.
        let huge = tone_map_rgb([3.0e38; 3], ToneMapOperator::Reinhard(0.0));
        assert!(huge[0].is_finite() && huge[0] > 0.999);
        for (linear, op) in [
            ([0.5; 3], ToneMapOperator::Exposure(8.01)),
            ([0.5; 3], ToneMapOperator::Reinhard(-8.01)),
            ([0.5; 3], ToneMapOperator::Aces(f32::NAN)),
            ([-0.1, 0.0, 0.0], ToneMapOperator::Exposure(0.0)),
            ([f32::NAN, 0.0, 0.0], ToneMapOperator::Exposure(0.0)),
            ([f32::INFINITY, 0.0, 0.0], ToneMapOperator::Reinhard(0.0)),
        ] {
            let out = tone_map_rgb(linear, op);
            assert!(
                out.iter().all(|v| v.is_nan()),
                "{linear:?} {op:?} -> {out:?}"
            );
        }
        let base = flat(2, 2, 0xff80_8080);
        let mut canvas = base.clone();
        assert_eq!(
            tone_map_canvas(&mut canvas, ToneMapOperator::Exposure(9.0)),
            None
        );
        assert_eq!(canvas, base);
        assert!(tone_map_canvas(&mut canvas, ToneMapOperator::Exposure(1.0)).is_some());

        let cast = flat(8, 8, 0xffc0_8040);
        for p in [0.99, 12.01, f32::NAN, f32::INFINITY] {
            assert_eq!(
                estimate_white_balance(&cast, WhiteBalanceMethod::ShadesOfGrey(p)),
                None,
                "p {p} clamped/defaulted"
            );
        }
        assert!(estimate_white_balance(&cast, WhiteBalanceMethod::ShadesOfGrey(6.0)).is_some());
        // A cast needing a gain past MAX_WB_GAIN is refused,
        // not reported with a clamped gain that does not
        // neutralise it.
        let extreme = flat(8, 8, 0xff0a_ffff);
        assert_eq!(
            estimate_white_balance(&extreme, WhiteBalanceMethod::GreyWorld),
            None
        );
        assert_eq!(
            estimate_white_balance(&extreme, WhiteBalanceMethod::WhitePatch),
            None
        );
        let extreme_green = flat(8, 8, 0xffff_0aff);
        assert_eq!(
            estimate_white_balance(&extreme_green, WhiteBalanceMethod::GreyWorld),
            None
        );
    }

    // --- Canvas core ---

    #[test]
    fn proof21_canvas_new_resize_scaled_transforms_refuse() {
        for (w, h) in [(0, 4), (4, 0), (MAX_CANVAS_DIM + 1, 1), (1, u32::MAX)] {
            let canvas = Canvas::new(w, h, RED);
            assert_eq!(
                (canvas.width, canvas.height),
                (0, 0),
                "new({w}, {h}) clamped"
            );
            assert!(canvas.pixels.is_empty());
        }
        assert_eq!(Canvas::new(2, 2, RED).pixels.len(), 4);

        let base = flat(4, 4, RED);
        for (w, h) in [(0, 2), (2, 0), (MAX_CANVAS_DIM + 1, 2)] {
            let mut canvas = base.clone();
            canvas.resize(w, h, BLUE);
            assert_eq!(canvas, base, "resize({w}, {h}) clamped");
            let mut canvas = base.clone();
            canvas.resize_anchored(w, h, BLUE, 0, 0);
            assert_eq!(canvas, base, "resize_anchored({w}, {h}) clamped");
            let scaled = base.scaled(w, h);
            assert_eq!((scaled.width, scaled.height), (0, 0), "scaled({w}, {h})");
        }
        let mut canvas = base.clone();
        canvas.resize(2, 2, BLUE);
        assert_eq!((canvas.width, canvas.height), (2, 2));
        // Forged source / hostile transform parameters read
        // as the empty refusal canvas, not a 1x1 fake.
        let forged = Canvas {
            width: 4,
            height: 4,
            pixels: vec![RED],
        };
        assert_eq!(forged.scaled(2, 2).width, 0);
        assert_eq!(base.rotated(f32::NAN).width, 0);
        assert_eq!(base.rotated(f32::INFINITY).width, 0);
        assert_eq!(base.skewed(true, 80.0).width, 0);
        assert_eq!(base.skewed(false, f32::NAN).width, 0);
        let rotated = flat(4, 2, RED).rotated(90.0);
        assert_eq!((rotated.width, rotated.height), (2, 4));
        // A shear whose result would pass the dimension cap
        // refuses instead of cropping to the cap.
        let wide = flat(MAX_CANVAS_DIM, 100, WHITE);
        assert_eq!(wide.skewed(true, 79.0).width, 0);
    }

    #[test]
    fn proof21_canvas_adjust_params_refuse() {
        let base = Canvas::from_pixels(2, 1, vec![0xff40_80c0, CLEAR_RED]).unwrap();
        let refused = |label: &str, f: &dyn Fn(&mut Canvas)| {
            let mut canvas = base.clone();
            f(&mut canvas);
            assert_eq!(canvas, base, "{label} clamped instead of refusing");
        };
        refused("brightness -1.01", &|c| {
            c.adjust_brightness_contrast(-1.01, 1.0)
        });
        refused("brightness 1.01", &|c| {
            c.adjust_brightness_contrast(1.01, 1.0)
        });
        refused("contrast -0.01", &|c| {
            c.adjust_brightness_contrast(0.0, -0.01)
        });
        refused("contrast 3.01", &|c| {
            c.adjust_brightness_contrast(0.0, 3.01)
        });
        refused("saturation -0.01", &|c| c.adjust_saturation(-0.01));
        refused("saturation 4.01", &|c| c.adjust_saturation(4.01));
        refused("levels black -0.1", &|c| c.adjust_levels(-0.1, 0.9));
        refused("levels white 1.1", &|c| c.adjust_levels(0.1, 1.1));
        refused("levels inverted", &|c| c.adjust_levels(0.9, 0.1));
        refused("levels equal", &|c| c.adjust_levels(0.5, 0.5));
        refused("levels too narrow", &|c| c.adjust_levels(0.5, 0.501));
        refused("gamma 0.09", &|c| c.adjust_gamma(0.09));
        refused("gamma 10.01", &|c| c.adjust_gamma(10.01));
        // In-range parameters still apply.
        let mut canvas = base.clone();
        canvas.adjust_levels(0.1, 0.9);
        assert_ne!(canvas.pixels[0], base.pixels[0]);
        let mut canvas = base.clone();
        canvas.adjust_gamma(2.2);
        assert_ne!(canvas.pixels[0], base.pixels[0]);
    }

    #[test]
    fn proof21_canvas_filter_params_refuse() {
        let mut base = flat(4, 4, WHITE);
        for (i, px) in base.pixels.iter_mut().enumerate() {
            let v = (i as u32 * 16) as u8;
            *px = 0xff00_0000 | ((v as u32) << 16) | ((v as u32) << 8) | v as u32;
        }
        base.pixels[0] = CLEAR_RED;
        let refused = |label: &str, f: &dyn Fn(&mut Canvas)| {
            let mut canvas = base.clone();
            f(&mut canvas);
            assert_eq!(canvas, base, "{label} clamped instead of refusing");
        };
        refused("posterize 0", &|c| c.posterize(0));
        refused("posterize 1", &|c| c.posterize(1));
        refused("posterize 256", &|c| c.posterize(256));
        refused("threshold 256", &|c| c.threshold(256));
        refused("gaussian 0.09", &|c| c.gaussian_blur(0.09));
        refused("gaussian 32.01", &|c| c.gaussian_blur(32.01));
        refused("median 0", &|c| c.median_filter(0));
        refused("median 4", &|c| c.median_filter(4));
        refused("vignette strength", &|c| c.vignette(1.1, 0.5));
        refused("vignette feather", &|c| c.vignette(0.5, -0.1));
        refused("pixelate 0", &|c| c.pixelate(0));
        refused("pixelate 1", &|c| c.pixelate(1));
        refused("pixelate 257", &|c| c.pixelate(257));
        for clip in [-0.01, 0.26, f32::NAN, f32::INFINITY] {
            let mut canvas = base.clone();
            assert_eq!(canvas.auto_levels(clip), None, "clip {clip} clamped");
            assert_eq!(canvas, base);
        }
        let mut canvas = base.clone();
        assert!(canvas.auto_levels(0.0).is_some());
    }

    #[test]
    fn proof21_canvas_stamp_and_shape_params_refuse() {
        let base = flat(16, 16, WHITE);
        let refused = |label: &str, f: &dyn Fn(&mut Canvas)| {
            let mut canvas = base.clone();
            f(&mut canvas);
            assert_eq!(canvas, base, "{label} clamped/defaulted");
        };
        refused("stamp radius 0", &|c| c.stamp(8.0, 8.0, 0.0, RED, 1.0));
        refused("stamp radius -1", &|c| c.stamp(8.0, 8.0, -1.0, RED, 1.0));
        refused("stamp hardness -0.1", &|c| {
            c.stamp(8.0, 8.0, 4.0, RED, -0.1)
        });
        refused("stamp hardness 1.1", &|c| c.stamp(8.0, 8.0, 4.0, RED, 1.1));
        refused("stamp hardness NaN", &|c| {
            c.stamp(8.0, 8.0, 4.0, RED, f32::NAN)
        });
        refused("stroke radius 0", &|c| {
            c.stroke(1.0, 1.0, 14.0, 14.0, 0.0, RED, 1.0)
        });
        refused("stroke hardness 2", &|c| {
            c.stroke(1.0, 1.0, 14.0, 14.0, 2.0, RED, 2.0)
        });
        refused("line width 0", &|c| {
            c.line_shape(1.0, 1.0, 14.0, 14.0, 0.0, RED)
        });
        refused("line width NaN", &|c| {
            c.line_shape(1.0, 1.0, 14.0, 14.0, f32::NAN, RED)
        });
        refused("rect outline width 0", &|c| {
            c.rect_shape(1, 1, 14, 14, 0.0, RED, false)
        });
        refused("ellipse outline width NaN", &|c| {
            c.ellipse_shape(1, 1, 14, 14, f32::NAN, RED, false)
        });
        refused("triangle outline width 0", &|c| {
            c.triangle_shape(1, 1, 14, 14, 0.0, RED, false)
        });
        refused("star outline width -1", &|c| {
            c.star_shape(1, 1, 14, 14, -1.0, RED, false)
        });
        refused("rounded outline width 0", &|c| {
            c.rounded_rect_shape(1, 1, 14, 14, 0.0, RED, false)
        });
        // A sub-pixel stamp at a pixel centre still paints it.
        let mut canvas = base.clone();
        canvas.stamp(8.5, 8.5, 0.25, RED, 1.0);
        assert_eq!(canvas.pixels[8 * 16 + 8], RED);
    }

    #[test]
    fn proof21_canvas_erase_spray_polygon_refuse() {
        let base = flat(16, 16, RED);
        let refused = |label: &str, f: &dyn Fn(&mut Canvas)| {
            let mut canvas = base.clone();
            f(&mut canvas);
            assert_eq!(canvas, base, "{label} clamped/defaulted");
        };
        refused("erase radius 0", &|c| c.erase_stamp(8.0, 8.0, 0.0, 1.0));
        refused("erase strength -0.1", &|c| {
            c.erase_stamp(8.0, 8.0, 4.0, -0.1)
        });
        refused("erase strength 1.1", &|c| c.erase_stamp(8.0, 8.0, 4.0, 1.1));
        refused("erase strength NaN", &|c| {
            c.erase_stamp(8.0, 8.0, 4.0, f32::NAN)
        });
        refused("erase stroke radius -2", &|c| {
            c.erase_stroke(1.0, 1.0, 14.0, 14.0, -2.0)
        });
        // Spray: negative radius was abs()'d, density past
        // the cap was truncated, and the seed was consumed
        // either way.
        let mut canvas = base.clone();
        let mut seed = 0u64;
        canvas.spray(8.0, 8.0, -4.0, BLUE, 100, &mut seed);
        assert_eq!(canvas, base);
        assert_eq!(seed, 0, "refused spray consumed the seed");
        let mut canvas = base.clone();
        let mut seed = 7u64;
        canvas.spray(8.0, 8.0, 4.0, BLUE, (1 << 20) + 1, &mut seed);
        assert_eq!(canvas, base, "over-cap density truncated");
        assert_eq!(seed, 7);
        // Polygon point lists are capped before the scan.
        let points: Vec<(f32, f32)> = (0..100_001)
            .map(|i| [(1.0, 1.0), (14.0, 1.0), (14.0, 14.0)][i % 3])
            .collect();
        let mut canvas = base.clone();
        canvas.polygon_shape(&points, BLUE);
        assert_eq!(canvas, base, "over-cap polygon painted");
        let mut canvas = base.clone();
        canvas.polygon_shape(&[(1.0, 1.0), (14.0, 1.0), (14.0, 14.0)], BLUE);
        assert_ne!(canvas, base);
    }

    #[test]
    fn proof21_canvas_colour_helpers_refuse() {
        assert_eq!(blend_over(CLEAR_RED, 0x00ff_00ff), 0);
        assert_eq!(blend_over(WHITE, CLEAR_RED), WHITE);
        assert_eq!(blend_over(CLEAR_RED, BLUE), BLUE);
        for t in [-0.1, 1.1, f32::NAN, f32::INFINITY] {
            assert_eq!(lerp_color(RED, BLUE, t), 0, "lerp t {t} clamped");
        }
        // Premultiplied: invisible red cannot tint the mix.
        assert_eq!(lerp_color(CLEAR_RED, BLUE, 0.5), 0x8000_00ff);
        assert_eq!(lerp_color(RED, BLUE, 0.5), 0xff80_0080);
        let (h, s, v) = rgb_to_hsv(256, 0, 0);
        assert!(h.is_nan() && s.is_nan() && v.is_nan());
        assert_eq!(rgb_to_hsv(255, 0, 0), (0.0, 1.0, 1.0));
        for (hue, sat, val) in [
            (f32::NAN, 1.0, 1.0),
            (f32::INFINITY, 1.0, 1.0),
            (0.0, -0.1, 1.0),
            (0.0, 1.1, 1.0),
            (0.0, 1.0, -0.1),
            (0.0, 1.0, 1.1),
        ] {
            assert_eq!(hsv_to_argb(hue, sat, val), 0, "hsv({hue}, {sat}, {val})");
        }
        assert_eq!(hsv_to_argb(720.0, 1.0, 1.0), RED);
        assert_eq!(harmonies(CLEAR_RED), [0; 5]);
        assert_eq!(harmonies(RED)[0], 0xff00_ffff);
    }

    #[test]
    fn proof21_history_cap_and_bmp_alpha() {
        let canvas = flat(2, 2, RED);
        let mut history = History::new(0);
        history.push(&canvas);
        assert!(!history.can_undo(), "cap 0 retained a snapshot");
        let mut history = History::new(15);
        history.push(&canvas);
        assert!(!history.can_undo(), "snapshot past the byte cap retained");
        let mut history = History::new(16);
        history.push(&canvas);
        assert!(history.can_undo());
        // A forged canvas is not snapshotted, and undo onto
        // a forged current canvas refuses unmutated.
        let forged = Canvas {
            width: 2,
            height: 2,
            pixels: vec![RED],
        };
        let mut history = History::new(1 << 20);
        history.push(&forged);
        assert!(!history.can_undo());
        history.push(&canvas);
        let mut current = forged.clone();
        assert!(!history.undo(&mut current));
        assert_eq!(current, forged);
        assert!(history.can_undo());
        // BMP export canonicalises alpha-0 stored RGB.
        let bmp = encode_bmp(&flat(1, 1, CLEAR_RED));
        assert_eq!(&bmp[bmp.len() - 4..], &[0, 0, 0, 0]);
        let bmp = encode_bmp(&flat(1, 1, RED));
        assert_eq!(&bmp[bmp.len() - 4..], &[0, 0, 255, 255]);
    }

    // --- Brush preset / adjustment / symmetry consumers ---

    #[test]
    fn proof21_brush_preset_consumers_refuse_invalid() {
        let path = [(1.0, 1.0), (20.0, 20.0)];
        let base = flat(32, 32, WHITE);
        let mut invalid = vec![
            BrushPreset {
                radius: f32::NAN,
                ..BrushPreset::default()
            },
            BrushPreset {
                radius: 0.49,
                ..BrushPreset::default()
            },
            BrushPreset {
                radius: 513.0,
                ..BrushPreset::default()
            },
            BrushPreset {
                opacity: 1.01,
                ..BrushPreset::default()
            },
            BrushPreset {
                spacing_frac: 0.01,
                ..BrushPreset::default()
            },
            BrushPreset {
                texture_scale: 0.0,
                ..BrushPreset::default()
            },
            BrushPreset {
                scatter_px: 513.0,
                ..BrushPreset::default()
            },
        ];
        let mut named = BrushPreset::default();
        named.name = " bad#name ".into();
        invalid.push(named);
        for preset in &invalid {
            assert!(
                plan_stroke(preset, &path, RED).is_empty(),
                "{preset:?} planned"
            );
            let mut canvas = base.clone();
            assert_eq!(apply_stamps(&mut canvas, preset, &[]), 0);
            assert_eq!(canvas, base);
            assert_eq!(preset.to_text(), "", "{preset:?} serialised sanitised");
        }
        let preset = BrushPreset::default();
        assert!(!plan_stroke(&preset, &path, RED).is_empty());
        assert!(BrushPreset::from_text(&preset.to_text()).is_ok());
    }

    #[test]
    fn proof21_brush_plan_apply_caps_and_invalid_stamps() {
        let preset = BrushPreset::default();
        let long_path = vec![(1.0, 1.0); MAX_PATH_POINTS + 1];
        assert!(
            plan_stroke(&preset, &long_path, RED).is_empty(),
            "path truncated"
        );
        assert!(
            plan_stroke(&preset, &[(1.0, 1.0), (f32::NAN, 2.0), (3.0, 3.0)], RED).is_empty(),
            "non-finite path point skipped"
        );
        // A stroke needing more stamps than the cap refuses
        // whole instead of returning a capped prefix.
        let dense = BrushPreset {
            radius: 0.5,
            spacing_frac: 0.02,
            ..BrushPreset::default()
        };
        assert!(
            plan_stroke(&dense, &[(0.0, 0.0), (40_000.0, 0.0)], RED).is_empty(),
            "stamp plan truncated at the cap"
        );
        let base = flat(32, 32, WHITE);
        let good = Stamp {
            x: 16.0,
            y: 16.0,
            radius: 4.0,
            color: RED,
            angle_deg: 0.0,
        };
        let many = vec![good; MAX_PLANNED_STAMPS + 1];
        let mut canvas = base.clone();
        assert_eq!(apply_stamps(&mut canvas, &preset, &many), 0);
        assert_eq!(canvas, base, "over-cap stamp batch truncated");
        for bad in [
            Stamp {
                radius: 0.0,
                ..good
            },
            Stamp {
                radius: -1.0,
                ..good
            },
            Stamp {
                radius: 1025.0,
                ..good
            },
            Stamp {
                x: f32::NAN,
                ..good
            },
            Stamp {
                angle_deg: f32::INFINITY,
                ..good
            },
        ] {
            let mut canvas = base.clone();
            assert_eq!(
                apply_stamps(&mut canvas, &preset, &[good, bad]),
                0,
                "{bad:?}"
            );
            assert_eq!(canvas, base, "invalid stamp skipped, rest painted");
        }
        let mut canvas = base.clone();
        assert!(apply_stamps(&mut canvas, &preset, &[good]) > 0);
    }

    #[test]
    fn proof21_adjustment_consumers_refuse_invalid() {
        let invalid = [
            Adjustment::BrightnessContrast {
                brightness: 2.0,
                contrast: 1.0,
            },
            Adjustment::BrightnessContrast {
                brightness: 0.0,
                contrast: 3.01,
            },
            Adjustment::Saturation { scale: 4.01 },
            Adjustment::Saturation { scale: -0.1 },
            Adjustment::HueShift { degrees: f32::NAN },
            Adjustment::Levels {
                black: 0.9,
                white: 0.1,
            },
            Adjustment::Gamma { gamma: 0.09 },
            Adjustment::Gamma { gamma: 10.01 },
            Adjustment::Posterize { levels: 1 },
            Adjustment::Posterize { levels: 256 },
            Adjustment::Threshold { level: 256 },
            Adjustment::Pixelate { block: 1 },
            Adjustment::Pixelate { block: 257 },
            Adjustment::AutoLevels {
                clip_fraction: 0.26,
            },
            Adjustment::GaussianBlur { sigma: 32.01 },
            Adjustment::Median { radius: 0 },
            Adjustment::Median { radius: 4 },
            Adjustment::Vignette {
                strength: 1.1,
                feather: 0.5,
            },
        ];
        let base = flat(4, 4, 0xff40_80c0);
        for adjustment in invalid {
            assert_eq!(adjustment.apply_pixel(RED), 0, "{adjustment:?} sanitised");
            let mut canvas = base.clone();
            adjustment.apply_to_canvas(&mut canvas);
            assert_eq!(canvas, base, "{adjustment:?} applied sanitised");
        }
        assert_eq!(Adjustment::Invert.apply_pixel(RED), 0xff00_ffff);
        assert_eq!(Adjustment::Blur.apply_pixel(RED), RED);
        assert_eq!(
            Adjustment::HueShift { degrees: 720.0 }.apply_pixel(RED),
            RED
        );
        // Document entry points refuse invalid adjustments.
        let mut doc = Document::from_canvas(base.clone(), "Background");
        assert!(!doc.add_adjustment_layer(Adjustment::Gamma { gamma: 99.0 }));
        assert_eq!(doc.layers.len(), 1);
        assert!(doc.add_adjustment_layer(Adjustment::Invert));
        assert!(!doc.set_active_adjustment(Adjustment::Posterize { levels: 0 }));
        assert_eq!(doc.active_layer().adjustment, Some(Adjustment::Invert));
    }

    #[test]
    fn proof21_document_opacity_and_blend_refuse() {
        for opacity in [-0.1, 1.1, 2.0, f32::NAN, f32::INFINITY] {
            assert_eq!(
                blend_layer_pixel(WHITE, RED, opacity, BlendMode::Normal),
                0,
                "opacity {opacity} clamped"
            );
            assert_eq!(
                blend_extra_pixel(WHITE, RED, opacity, ExtraBlendMode::Hue),
                0
            );
        }
        assert_eq!(blend_layer_pixel(WHITE, RED, 0.0, BlendMode::Normal), WHITE);
        assert_eq!(blend_layer_pixel(CLEAR_RED, RED, 0.0, BlendMode::Normal), 0);
        let out = extra_blend_rgb(ExtraBlendMode::Hue, [f32::NAN, 0.0, 0.0], [1.0, 0.0, 0.0]);
        assert!(out.iter().all(|v| v.is_nan()));
        let out = extra_blend_rgb(ExtraBlendMode::Hue, [2.0, 0.0, 0.0], [1.0, 0.0, 0.0]);
        assert!(out.iter().all(|v| v.is_nan()));

        // Flatten refuses (empty canvas) when a visible
        // layer's opacity or adjustment is invalid; a hidden
        // invalid layer does not block the export.
        for opacity in [2.0, f32::NAN] {
            let mut doc = Document::from_canvas(flat(4, 4, WHITE), "Background");
            let mut layer = Layer::new("Top", flat(4, 4, RED));
            layer.opacity = opacity;
            doc.layers.push(layer);
            assert_eq!(
                doc.flatten().width,
                0,
                "opacity {opacity} flattened clamped"
            );
            doc.layers[1].visible = false;
            assert_eq!(doc.flatten().pixels[0], WHITE);
        }
        let mut doc = Document::from_canvas(flat(4, 4, WHITE), "Background");
        doc.layers.push(Layer::adjustment_layer(
            4,
            4,
            Adjustment::Gamma { gamma: 99.0 },
        ));
        assert_eq!(
            doc.flatten().width,
            0,
            "invalid adjustment flattened sanitised"
        );
        let mut doc = Document::from_canvas(flat(4, 4, WHITE), "Background");
        doc.width = 0;
        assert_eq!(doc.flatten().width, 0);

        // Merge-down refuses invalid opacity/adjustment
        // instead of treating sanitised 1.0 as mergeable.
        let mut doc = Document::from_canvas(flat(4, 4, WHITE), "Background");
        doc.layers[0].opacity = 2.0;
        doc.layers.push(Layer::new("Top", flat(4, 4, RED)));
        doc.active = 1;
        assert!(doc.merge_down_refusal().is_some());
        assert!(!doc.merge_down());
        assert_eq!(doc.layers.len(), 2);
        let mut doc = Document::from_canvas(flat(4, 4, WHITE), "Background");
        let mut top = Layer::new("Top", flat(4, 4, RED));
        top.opacity = f32::NAN;
        doc.layers.push(top);
        doc.active = 1;
        assert!(doc.merge_down_refusal().is_some());
        assert!(!doc.merge_down());
    }

    #[test]
    fn proof21_symmetry_consumers_refuse_invalid() {
        for n in [0u8, 1, 17, 255] {
            assert!(
                symmetry_points(SymmetryMode::Radial(n), 8.0, 8.0, 10.0, 8.0).is_empty(),
                "Radial({n}) clamped"
            );
            assert_eq!(SymmetryMode::Radial(n).copies(), 0);
        }
        assert_eq!(SymmetryMode::Radial(2).copies(), 2);
        assert_eq!(SymmetryMode::Radial(16).copies(), 16);
        let base = flat(32, 32, WHITE);
        for (mode, radius, hardness) in [
            (SymmetryMode::Radial(0), 3.0, 1.0),
            (SymmetryMode::Quad, 0.49, 1.0),
            (SymmetryMode::Quad, 257.0, 1.0),
            (SymmetryMode::Quad, 3.0, 1.1),
            (SymmetryMode::Quad, 3.0, f32::NAN),
        ] {
            let mut canvas = base.clone();
            assert_eq!(
                stamp_symmetric(
                    &mut canvas,
                    mode,
                    16.0,
                    16.0,
                    20.0,
                    16.0,
                    radius,
                    RED,
                    hardness
                ),
                0,
                "{mode:?} r{radius} h{hardness}"
            );
            assert_eq!(canvas, base);
        }
        let mut canvas = base.clone();
        assert_eq!(
            stamp_symmetric(
                &mut canvas,
                SymmetryMode::Quad,
                16.0,
                16.0,
                20.0,
                20.0,
                3.0,
                RED,
                1.0
            ),
            4
        );
        assert_ne!(canvas, base);
        // Stroke: invalid mode/params, over-cap points and
        // non-finite points refuse whole and unmutated.
        let many = vec![(1.0, 1.0); MAX_STUDIO_POINTS + 1];
        for (mode, points, radius, hardness) in [
            (
                SymmetryMode::Radial(17),
                vec![(1.0, 1.0), (9.0, 9.0)],
                3.0,
                1.0,
            ),
            (SymmetryMode::Quad, vec![(1.0, 1.0), (9.0, 9.0)], 0.49, 1.0),
            (SymmetryMode::Quad, vec![(1.0, 1.0), (9.0, 9.0)], 3.0, 2.0),
            (SymmetryMode::Quad, many, 3.0, 1.0),
            (
                SymmetryMode::Quad,
                vec![(1.0, 1.0), (f32::NAN, 9.0), (20.0, 20.0)],
                3.0,
                1.0,
            ),
        ] {
            let mut canvas = base.clone();
            assert_eq!(
                stroke_symmetric(
                    &mut canvas,
                    mode,
                    16.0,
                    16.0,
                    &points,
                    radius,
                    RED,
                    hardness
                ),
                0
            );
            assert_eq!(canvas, base);
        }
    }

    // --- Studio ---

    #[test]
    fn proof21_studio_arrow_and_bezier_refuse() {
        for (head_len, half) in [
            (0.99, 7.0),
            (1025.0, 7.0),
            (30.0, 7.0), // longer than the 20px shaft
            (14.0, 0.49),
            (14.0, 513.0),
            (f32::NAN, 7.0),
            (14.0, f32::INFINITY),
        ] {
            assert_eq!(
                arrow_head_points(0.0, 0.0, 20.0, 0.0, head_len, half),
                None,
                "head {head_len}/{half} clamped"
            );
        }
        assert!(arrow_head_points(0.0, 0.0, 20.0, 0.0, 14.0, 7.0).is_some());
        let base = flat(32, 32, WHITE);
        for (width, head_len, half) in [
            (0.49, 14.0, 7.0),
            (257.0, 14.0, 7.0),
            (f32::NAN, 14.0, 7.0),
            (3.0, 0.0, 7.0),
            (3.0, -1.0, 7.0),
            (3.0, f32::NAN, 7.0),
            (3.0, 14.0, 0.0),
            (3.0, 40.0, 7.0),
        ] {
            let mut canvas = base.clone();
            assert!(
                !arrow_shape(
                    &mut canvas,
                    2.0,
                    16.0,
                    30.0,
                    16.0,
                    width,
                    head_len,
                    half,
                    ArrowHeads::End,
                    RED,
                ),
                "arrow w{width} head{head_len}/{half} defaulted"
            );
            assert_eq!(canvas, base);
        }
        let mut canvas = base.clone();
        assert!(arrow_shape(
            &mut canvas,
            2.0,
            16.0,
            30.0,
            16.0,
            3.0,
            14.0,
            7.0,
            ArrowHeads::End,
            RED,
        ));
        assert_ne!(canvas, base);
        // Bezier segment requests past the cap refuse;
        // 0 = auto stays.
        assert!(quadratic_bezier_points((0.0, 0.0), (5.0, 10.0), (10.0, 0.0), 513).is_empty());
        assert!(
            cubic_bezier_points((0.0, 0.0), (3.0, 10.0), (7.0, 10.0), (10.0, 0.0), 513).is_empty()
        );
        assert!(!quadratic_bezier_points((0.0, 0.0), (5.0, 10.0), (10.0, 0.0), 0).is_empty());
        for (width, segments) in [(0.49, 16), (257.0, 16), (f32::NAN, 16), (3.0, 513)] {
            let mut canvas = base.clone();
            assert_eq!(
                draw_quadratic_bezier(
                    &mut canvas,
                    (1.0, 30.0),
                    (16.0, 1.0),
                    (30.0, 30.0),
                    width,
                    RED,
                    segments,
                ),
                0
            );
            assert_eq!(canvas, base);
        }
    }

    #[test]
    fn proof21_studio_clone_smudge_refuse() {
        let mut base = flat(32, 32, WHITE);
        for y in 0..32usize {
            for x in 16..32usize {
                base.pixels[y * 32 + x] = RED;
            }
        }
        for (radius, opacity, hardness) in [
            (0.49, 1.0, 1.0),
            (257.0, 1.0, 1.0),
            (4.0, -0.1, 1.0),
            (4.0, 1.1, 1.0),
            (4.0, f32::NAN, 1.0),
            (4.0, 1.0, 1.1),
            (4.0, 1.0, f32::NAN),
        ] {
            let mut canvas = base.clone();
            assert_eq!(
                clone_stamp(
                    &mut canvas,
                    24.0,
                    16.0,
                    8.0,
                    16.0,
                    radius,
                    opacity,
                    hardness
                ),
                0,
                "clone r{radius} o{opacity} h{hardness} clamped"
            );
            assert_eq!(canvas, base);
        }
        let mut canvas = base.clone();
        assert!(clone_stamp(&mut canvas, 24.0, 16.0, 8.0, 16.0, 4.0, 1.0, 1.0) > 0);
        for (points, radius, strength, hardness) in [
            (vec![(20.0, 16.0), (8.0, 16.0)], 0.49, 0.5, 1.0),
            (vec![(20.0, 16.0), (8.0, 16.0)], 257.0, 0.5, 1.0),
            (vec![(20.0, 16.0), (8.0, 16.0)], 4.0, -0.1, 1.0),
            (vec![(20.0, 16.0), (8.0, 16.0)], 4.0, 1.1, 1.0),
            (vec![(20.0, 16.0), (8.0, 16.0)], 4.0, f32::NAN, 1.0),
            (vec![(20.0, 16.0), (8.0, 16.0)], 4.0, 0.5, 2.0),
            (
                vec![(20.0, 16.0), (f32::NAN, 16.0), (8.0, 16.0)],
                4.0,
                0.5,
                1.0,
            ),
            // A segment needing more interpolation steps
            // than the per-segment cap refuses instead of
            // laying sparse stamps and reporting success.
            (vec![(-5000.0, 16.0), (5000.0, 16.0)], 0.5, 0.5, 1.0),
        ] {
            let mut canvas = base.clone();
            assert_eq!(
                smudge_stroke(&mut canvas, &points, radius, strength, hardness),
                0,
                "smudge r{radius} s{strength} h{hardness}"
            );
            assert_eq!(canvas, base);
        }
    }

    #[test]
    fn proof21_studio_trim_border_snap_export_refuse() {
        let mut base = flat(16, 16, 0);
        base.pixels[8 * 16 + 8] = RED;
        let mut canvas = base.clone();
        assert!(!trim(
            &mut canvas,
            TrimMode::Transparent,
            MAX_TRIM_PADDING + 1
        ));
        assert_eq!(canvas, base, "over-cap trim padding clamped");
        let mut canvas = base.clone();
        assert!(trim(&mut canvas, TrimMode::Transparent, 1));
        assert_eq!((canvas.width, canvas.height), (3, 3));
        // Border colour canonicalises alpha-0 stored RGB.
        let mut canvas = flat(2, 2, WHITE);
        assert!(add_border(&mut canvas, 1, 1, 1, 1, CLEAR_RED));
        assert_eq!(canvas.pixels[0], 0);
        // Snap refuses invalid threshold/grid/guides with a
        // NaN sentinel instead of clamping or truncating.
        let many_guides = vec![1.0; MAX_GUIDES + 1];
        for (grid, guides_x, threshold) in [
            (None, vec![], -1.0),
            (None, vec![], 257.0),
            (None, vec![], f32::NAN),
            (Some(0.5), vec![], 4.0),
            (Some(f32::NAN), vec![], 4.0),
            (Some(f32::INFINITY), vec![], 4.0),
            (None, many_guides, 4.0),
            (None, vec![f32::NAN], 4.0),
        ] {
            let result = snap_point(10.0, 10.0, grid, &guides_x, &[], threshold);
            assert!(
                result.x.is_nan() && result.y.is_nan() && !result.snapped_x && !result.snapped_y,
                "snap grid{grid:?} threshold{threshold} clamped"
            );
        }
        let result = snap_point(10.0, 10.0, None, &[11.0], &[], 4.0);
        assert_eq!((result.x, result.snapped_x), (11.0, true));
        // Aspect-preserved export sizes refuse when a side
        // would round to zero instead of clamping it to 1
        // and distorting the aspect 10x.
        assert_eq!(
            export_size(MAX_CANVAS_DIM, 10, ExportPreset::ScalePercent(1)),
            None
        );
        assert_eq!(
            export_size(
                MAX_CANVAS_DIM,
                10,
                ExportPreset::FitWithin {
                    width: 82,
                    height: 82
                }
            ),
            None
        );
        assert_eq!(
            export_size(100, 50, ExportPreset::ScalePercent(50)),
            Some((50, 25))
        );
    }

    // --- Register ---

    #[test]
    fn proof21_register_params_refuse() {
        let canvas = flat(16, 16, WHITE);
        for max_shift in [-1, 513, i32::MAX] {
            assert_eq!(
                align_translation(&canvas, &canvas, max_shift),
                None,
                "max_shift {max_shift} clamped"
            );
        }
        assert!(align_translation(&canvas, &canvas, 4).is_some());
        for (dx, dy) in [(MAX_SHIFT + 1, 0), (0, -MAX_SHIFT - 1), (i32::MAX, 0)] {
            assert_eq!(shift_canvas(&canvas, dx, dy, ShiftFill::Transparent), None);
            assert_eq!(overlay_shifted(&canvas, &canvas, dx, dy, 0.5), None);
        }
        for alpha in [-0.1, 1.1, f32::NAN, f32::INFINITY] {
            assert_eq!(
                overlay_shifted(&canvas, &canvas, 0, 0, alpha),
                None,
                "alpha {alpha} clamped/defaulted"
            );
        }
        // Harris corners on a corner-rich canvas.
        let mut corners_canvas = flat(16, 16, BLACK);
        for y in 8..16usize {
            for x in 8..16usize {
                corners_canvas.pixels[y * 16 + x] = WHITE;
            }
        }
        assert!(!harris_corners(&corners_canvas, 0.01, 16).is_empty());
        for (threshold, max_corners) in [
            (-0.1, 16),
            (1.1, 16),
            (f32::NAN, 16),
            (f32::INFINITY, 16),
            (0.01, 0),
            (0.01, 4097),
        ] {
            assert!(
                harris_corners(&corners_canvas, threshold, max_corners).is_empty(),
                "harris t{threshold} max{max_corners} clamped"
            );
        }
        // Sub-pixel offset: non-finite samples and a vertex
        // outside the neighbourhood read NaN, not clamped.
        let (x, y) = subpixel_offset(&[0.0, 0.0, 0.0, f32::NAN, 1.0, 0.0, 0.0, 0.0, 0.0], true);
        assert!(x.is_nan() && y.is_nan());
        let (x, y) = subpixel_offset(&[0.0, 0.0, 0.0, 10.0, 0.0, -9.0, 0.0, 0.0, 0.0], true);
        assert!(x.is_nan() && y.is_nan(), "vertex clamped to ({x}, {y})");
        let (x, y) = subpixel_offset(&[0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0], true);
        assert_eq!((x, y), (0.0, 0.0));
    }

    #[test]
    fn proof21_register_template_runner_up_and_alpha() {
        // One search position: there is no runner-up, and
        // reporting the best score again fabricates a tie.
        let canvas = flat(4, 4, RED);
        let found = template_match(&canvas, &canvas, MatchMetric::Ssd).unwrap();
        assert_eq!(found.positions, 1);
        assert!(found.runner_up.is_nan(), "runner_up {}", found.runner_up);
        let small = flat(2, 2, RED);
        let found = template_match(&canvas, &small, MatchMetric::Ssd).unwrap();
        assert!(found.positions > 1 && found.runner_up.is_finite());
        // Shift/overlay outputs canonicalise alpha-0 RGB.
        let shifted = shift_canvas(&canvas, 2, 0, ShiftFill::Color(CLEAR_RED)).unwrap();
        assert_eq!(shifted.pixels[0], 0);
        let clear = flat(4, 4, CLEAR_RED);
        let shifted = shift_canvas(&clear, 1, 0, ShiftFill::Edge).unwrap();
        assert!(shifted.pixels.iter().all(|&px| px == 0));
        let overlay = overlay_shifted(&clear, &flat(4, 4, 0), 0, 0, 1.0).unwrap();
        assert!(overlay.pixels.iter().all(|&px| px == 0));
    }

    // --- Agent facade ---

    fn agent(canvas: Canvas) -> AgentApi {
        AgentApi::new(
            canvas,
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: false,
            },
        )
    }

    #[test]
    fn proof21_agent_new_does_not_repair_canvas() {
        let forged = Canvas {
            width: 4,
            height: 4,
            pixels: vec![RED, RED, RED],
        };
        let api = agent(forged.clone());
        assert_eq!(
            api.canvas, forged,
            "hostile canvas repaired into a different one"
        );
        let health = api.health().unwrap();
        assert!(!health.consistent);
        assert!(api.info().is_err());
        let api = agent(flat(4, 4, RED));
        assert!(api.health().unwrap().consistent);
    }

    #[test]
    fn proof21_agent_reports_do_not_truncate() {
        // Pattern stats are at canvas size or refused, not
        // silently previewed at 256px.
        let api = agent(flat(300, 10, WHITE));
        assert!(api.pattern_stats("clouds", 1, 4.0).is_err());
        let api = agent(flat(64, 64, WHITE));
        assert!(api.pattern_stats("clouds", 1, 4.0).is_ok());
        assert!(api.triangulation_report(513).is_err());
        assert!(api.stipple_report(0).is_err());
        assert!(api.stipple_report(513).is_err());
        for (threshold, max_corners) in [(-0.1, 16), (f32::NAN, 16), (0.01, 0), (0.01, 4097)] {
            assert!(
                api.corners(threshold, max_corners).is_err(),
                "corners t{threshold} max{max_corners} clamped"
            );
        }
        assert!(api.corners(0.01, 16).is_ok());
    }

    #[test]
    fn proof21_agent_draw_verbs_refuse() {
        let mut api = agent(flat(32, 32, WHITE));
        let before = api.canvas.clone();
        assert!(api
            .draw_arrow(2, 16, 30, 16, 0.1, "end", RED, true, 1)
            .is_err());
        assert_eq!(api.canvas, before);
        // Default head longer than the shaft: refused, not
        // clamped into a different arrow reported as drawn.
        assert!(api
            .draw_arrow(2, 16, 4, 16, 3.0, "end", RED, true, 2)
            .is_err());
        assert_eq!(api.canvas, before);
        assert!(api
            .draw_arrow(2, 16, 30, 16, 3.0, "end", RED, true, 3)
            .is_ok());
        assert_ne!(api.canvas, before);

        let mut api = agent(flat(32, 32, WHITE));
        let before = api.canvas.clone();
        assert!(api
            .draw_bezier(1, 30, 16, 1, 30, 30, 0.1, RED, true, 1)
            .is_err());
        assert_eq!(api.canvas, before);
        assert!(api
            .draw_bezier(1, 30, 16, 1, 30, 30, 3.0, RED, true, 2)
            .is_ok());

        let mut api = agent(flat(32, 32, WHITE));
        let before = api.canvas.clone();
        for sectors in [0u8, 1, 17] {
            assert!(
                api.stamp_symmetric("radial", sectors, 16, 16, 20, 16, 3.0, RED, true, 1)
                    .is_err(),
                "sectors {sectors} sanitised"
            );
        }
        assert!(api
            .stamp_symmetric("quad", 0, 16, 16, 20, 16, 0.1, RED, true, 2)
            .is_err());
        assert_eq!(api.canvas, before);
        assert_eq!(
            api.stamp_symmetric("quad", 0, 16, 16, 20, 20, 3.0, RED, true, 3)
                .unwrap(),
            4
        );
    }

    // --- Guided feather/upsample, folded cells ---

    #[test]
    fn proof21_guided_feather_upsample_overshoot_refuses() {
        // Guide greys + mask whose guided refinement
        // overshoots 1.0 by ~0.10 at radius 1, eps 1e-4:
        // clamping reported a mask the filter never made.
        let greys: [u32; 36] = [
            100, 15, 191, 133, 176, 5, 160, 111, 77, 112, 204, 119, 130, 93, 152, 159, 238, 77,
            128, 29, 251, 32, 16, 74, 18, 10, 234, 165, 56, 241, 31, 223, 49, 220, 15, 90,
        ];
        let canvas = Canvas::from_pixels(
            6,
            6,
            greys
                .iter()
                .map(|&v| 0xff00_0000 | (v << 16) | (v << 8) | v)
                .collect(),
        )
        .unwrap();
        let mask: [f32; 36] = [
            0.0673, 0.9552, 0.6230, 0.4077, 0.2863, 0.9977, 0.1300, 0.4848, 0.7508, 0.5871, 0.2298,
            0.8586, 0.8026, 0.5987, 0.9232, 0.6182, 0.1313, 0.9744, 0.2518, 0.0950, 0.7059, 0.7787,
            0.6082, 0.3431, 0.2242, 0.3705, 0.2132, 0.2113, 0.7726, 0.7543, 0.8393, 0.9042, 0.4212,
            0.9550, 0.0765, 0.5802,
        ];
        assert_eq!(guided_feather(&canvas, &mask, 1, 0.0001), None);
        assert_eq!(guided_upsample(&canvas, &mask, 6, 6, 1, 0.0001), None);
        // A flat mask refines to itself and stays.
        let refined = guided_feather(&canvas, &[0.5; 36], 1, 0.0001).unwrap();
        assert!(refined.iter().all(|v| (v - 0.5).abs() < 1e-6));
    }

    #[test]
    fn proof21_folded_cells_invalid_is_not_no_folds() {
        let identity = MeshWarp::new(2, 2);
        assert!(identity.folded_cells(100, 100).is_empty());
        let sentinel = vec![(usize::MAX, usize::MAX)];
        assert_eq!(identity.folded_cells(8193, 100), sentinel);
        assert_eq!(identity.folded_cells(100, u32::MAX), sentinel);
        assert_eq!(identity.folded_cells(1, 100), sentinel);
        let forged = MeshWarp {
            cols: 2,
            rows: 2,
            displacements: vec![(f32::NAN, 0.0); 4],
        };
        assert_eq!(forged.folded_cells(100, 100), sentinel);
        let mut folded = MeshWarp::new(2, 2);
        folded.set_point(1, 0, -100.0, 0.0);
        let cells = folded.folded_cells(100, 100);
        assert!(!cells.is_empty() && cells != sentinel);
    }
}
