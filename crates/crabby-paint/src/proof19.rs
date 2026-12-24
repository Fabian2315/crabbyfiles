//! Proof round 19: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-18):
//! - the proof18 candidates: capsule SDF huge-query
//!   overflow, ray-scene coordinate bounds, the remaining
//!   `sane()` sanitising in leap14/15/16/17, frequency and
//!   effects, `measure_text` truncation/advance handling,
//!   `hit_test` forged offsets, MeshWarp invalid writes,
//!   LightSpec azimuth wrap, height-field invert of
//!   transparent pixels;
//! - parameters are refused, not silently clamped,
//!   sanitised, truncated or defaulted into a different
//!   request, and forged pub-field structs are validated
//!   against producer invariants before they can report
//!   a complete-looking result.

#[cfg(test)]
mod tests {
    use crate::canvas::Canvas;
    use crate::effects::{
        apply_blend_if, apply_effects, drop_shadow, inner_shadow, outer_glow, stroke_outline,
        BlendIf, LayerEffect, StrokePosition,
    };
    use crate::frequency::{frequency_filter, BandKind, BandSpec};
    use crate::leap14::{
        dct_round_trip, navier_stokes_inpaint, ransac_homography, telea_inpaint,
        wavelet_compress_plan, wavelet_denoise, Shrinkage, WaveletKind, MAX_RANSAC_ITERATIONS,
    };
    use crate::leap15::{
        apply_gain_field, correct_chromatic_aberration, flat_field_correct,
        flat_field_correct_dark, flatten_illumination, guided_feather, guided_upsample,
        illumination_field, joint_bilateral, render_stipple, retinex_msr, retinex_report,
        retinex_ssr, sample_report, vignette_gain_field, SamplePoint,
    };
    use crate::leap16::{
        canvas_distance, distance_outline, glcm, glcm_feature_distance, glcm_report,
        mean_shift_segment, threshold_mask, DistanceField, DistanceSide, GlcmFeatures,
        MeanShiftRegion, MeanShiftResult, MeanShiftSpec,
    };
    use crate::leap17::{
        canvas_moments, detect_keypoints, hog_cell_histograms, hog_descriptor,
        local_contrast_normalize, local_stats, match_descriptors, ransac_affine, render_hog,
        saliency_crop, saliency_peaks, HogSpec, KeypointSpec,
    };
    use crate::leap20::SdfShape;
    use crate::leap21::{
        ray_cast_bruteforce, render_raytraced, Bvh, RayCamera, RayLight, RayMaterial, RayPrimitive,
        RayScene, MAX_RAY_DEPTH,
    };
    use crate::surface_maps::{height_field, relight, HeightSource, LightSpec};
    use crate::text_layout::{
        hit_test, justify_line, layout_block, measure_text, truncate_to_width, wrap_greedy,
        wrap_optimal, BlockLayout, BlockSpec, LineBox, PlacedLine, WrapOptions, MAX_LAYOUT_CHARS,
    };
    use crate::warp_mesh::MeshWarp;

    fn canvas(w: u32, h: u32, pixels: Vec<u32>) -> Canvas {
        Canvas::from_pixels(w, h, pixels).unwrap()
    }

    fn flat(w: u32, h: u32, px: u32) -> Canvas {
        canvas(w, h, vec![px; (w * h) as usize])
    }

    // --- leap20 capsule SDF ---

    #[test]
    fn proof19_capsule_huge_query() {
        // Mixed-sign huge query: pa.ba was inf - inf = NaN,
        // so a representable ~1.4e308 distance refused.
        let capsule = SdfShape::Capsule {
            a: [-1.0, -1.0, 0.0],
            b: [1.0, 1.0, 0.0],
            radius: 1.0,
        };
        for p in [[1.0e308, -1.0e308, 0.0], [-1.0e308, 1.0e308, 0.0]] {
            let d = capsule.distance(p).expect("representable distance");
            assert!(d > 1.0e308 && d.is_finite(), "{p:?} -> {d}");
        }
        // Endpoint-clamped huge queries stay exact in sign.
        let d = capsule.distance([1.0e308, 1.0e308, 0.0]).unwrap();
        assert!(d > 1.0e308);
    }

    // --- leap21 ray scene ---

    fn sphere_scene(center: [f64; 3]) -> RayScene {
        RayScene {
            primitives: vec![RayPrimitive::Sphere {
                center,
                radius: 1.0,
                material: RayMaterial::default(),
            }],
            lights: vec![],
            background: [0.0, 0.0, 0.0],
        }
    }

    #[test]
    fn proof19_ray_coordinate_bounds() {
        // Positions past 1e6 (the SDF bound) overflowed the
        // intersection quadratics into false misses; refuse.
        for center in [[2.0e6, 0.0, 0.0], [0.0, -2.0e6, 0.0], [1.0e308, 0.0, 0.0]] {
            let scene = sphere_scene(center);
            assert!(Bvh::build(&scene).is_none(), "{center:?}");
            assert!(ray_cast_bruteforce(&scene, [0.0, 0.0, 0.0], [1.0, 0.0, 0.0]).is_none());
        }
        let plane = RayScene {
            primitives: vec![RayPrimitive::Plane {
                point: [0.0, 2.0e6, 0.0],
                normal: [0.0, 1.0, 0.0],
                material: RayMaterial::default(),
            }],
            lights: vec![],
            background: [0.0; 3],
        };
        assert!(Bvh::build(&plane).is_none());
        let tri = RayScene {
            primitives: vec![RayPrimitive::Triangle {
                a: [0.0, 0.0, 0.0],
                b: [2.0e6, 0.0, 0.0],
                c: [0.0, 1.0, 0.0],
                material: RayMaterial::default(),
            }],
            lights: vec![],
            background: [0.0; 3],
        };
        assert!(Bvh::build(&tri).is_none());
        // Light and camera positions are coordinates too.
        let mut lit = sphere_scene([0.0, 0.0, 0.0]);
        lit.lights.push(RayLight {
            position: [2.0e6, 0.0, 0.0],
            color: [1.0, 1.0, 1.0],
        });
        assert!(Bvh::build(&lit).is_none());
        let scene = sphere_scene([0.0, 0.0, 0.0]);
        let camera = RayCamera {
            eye: [2.0e6, 0.0, 6.0],
            ..RayCamera::default()
        };
        assert!(render_raytraced(&scene, &camera, 4, 4, 1, 1).is_none());
        // A huge ray origin is refused, not a false miss.
        assert!(ray_cast_bruteforce(&scene, [2.0e6, 0.0, 0.0], [-1.0, 0.0, 0.0]).is_none());
        // Checker scale outside a sane band saturated the
        // i64 cell index and flipped parity silently.
        for scale in [1.0e-300, 0.0, -1.0, 2.0e6, f64::NAN] {
            let mut scene = sphere_scene([0.0, 0.0, 0.0]);
            if let RayPrimitive::Sphere { material, .. } = &mut scene.primitives[0] {
                material.checker = Some([1.0, 1.0, 1.0]);
                material.checker_scale = scale;
            }
            assert!(Bvh::build(&scene).is_none(), "checker_scale {scale}");
        }
    }

    #[test]
    fn proof19_ray_direction_scale_and_depth() {
        // Direction/normal magnitude is not a coordinate: a
        // huge-but-finite direction normalises exactly.
        let plane = RayScene {
            primitives: vec![RayPrimitive::Plane {
                point: [0.0, 0.0, 0.0],
                normal: [1.0e308, 0.0, 0.0],
                material: RayMaterial::default(),
            }],
            lights: vec![],
            background: [0.0; 3],
        };
        let hit = ray_cast_bruteforce(&plane, [-5.0, 0.0, 0.0], [1.0, 0.0, 0.0]).unwrap();
        assert!((hit.t - 5.0).abs() < 1e-9);
        let scene = sphere_scene([0.0, 0.0, 0.0]);
        let hit = ray_cast_bruteforce(&scene, [-5.0, 0.0, 0.0], [1.0e308, 0.0, 0.0]).unwrap();
        assert!((hit.t - 4.0).abs() < 1e-9);
        // Depth past the cap refuses instead of clamping.
        assert!(
            render_raytraced(&scene, &RayCamera::default(), 4, 4, 1, MAX_RAY_DEPTH + 1).is_none()
        );
    }

    // --- effects ---

    #[test]
    fn proof19_effect_params_refused() {
        let layer = flat(8, 8, 0xffff_0000);
        let bg = flat(8, 8, 0xffff_ffff);
        for opacity in [f32::NAN, f32::INFINITY, -0.1, 1.1] {
            assert!(drop_shadow(&layer, &bg, 0, 0, 0, 0xff00_0000, opacity).is_none());
            assert!(outer_glow(&layer, &bg, 0, 0, 0xff00_0000, opacity).is_none());
            assert!(stroke_outline(
                &layer,
                &bg,
                1,
                StrokePosition::Outside,
                0xff00_0000,
                opacity
            )
            .is_none());
            assert!(inner_shadow(&layer, 0, 0, 0, 0xff00_0000, opacity).is_none());
        }
        assert!(drop_shadow(&layer, &bg, 4097, 0, 0, 0xff00_0000, 1.0).is_none());
        assert!(drop_shadow(&layer, &bg, 0, -4097, 0, 0xff00_0000, 1.0).is_none());
        assert!(drop_shadow(&layer, &bg, 0, 0, 129, 0xff00_0000, 1.0).is_none());
        assert!(outer_glow(&layer, &bg, 129, 0, 0xff00_0000, 1.0).is_none());
        assert!(outer_glow(&layer, &bg, 0, 129, 0xff00_0000, 1.0).is_none());
        // Width 0 reported a stroked canvas with no stroke.
        assert!(
            stroke_outline(&layer, &bg, 0, StrokePosition::Outside, 0xff00_0000, 1.0).is_none()
        );
        assert!(
            stroke_outline(&layer, &bg, 129, StrokePosition::Outside, 0xff00_0000, 1.0).is_none()
        );
        assert!(inner_shadow(&layer, 4097, 0, 0, 0xff00_0000, 1.0).is_none());
        assert!(inner_shadow(&layer, 0, 0, 129, 0xff00_0000, 1.0).is_none());
    }

    #[test]
    fn proof19_effect_stack_not_truncated() {
        let layer = flat(8, 8, 0xffff_0000);
        let bg = flat(8, 8, 0xffff_ffff);
        let shadow = LayerEffect::DropShadow {
            offset_x: 1,
            offset_y: 1,
            blur_radius: 0,
            color: 0xff00_0000,
            opacity: 1.0,
            enabled: true,
        };
        // The 17th effect was dropped while reporting success.
        assert!(apply_effects(&layer, &bg, &vec![shadow; 17]).is_none());
        assert!(apply_effects(&layer, &bg, &vec![shadow; 16]).is_some());
        // An enabled effect with invalid parameters refuses
        // the stack; a disabled one is explicitly off.
        let bad = LayerEffect::OuterGlow {
            blur_radius: 0,
            spread: 0,
            color: 0xff00_0000,
            opacity: f32::NAN,
            enabled: true,
        };
        assert!(apply_effects(&layer, &bg, &[bad]).is_none());
        let off = LayerEffect::OuterGlow {
            blur_radius: 999,
            spread: 999,
            color: 0xff00_0000,
            opacity: f32::NAN,
            enabled: false,
        };
        assert!(apply_effects(&layer, &bg, &[off]).is_some());
    }

    #[test]
    fn proof19_blend_if_ranges_refused() {
        let layer = flat(4, 4, 0xffff_0000);
        let under = flat(4, 4, 0xff00_0000);
        for blend in [
            BlendIf {
                current: (200, 100, 50, 10),
                underlying: (0, 0, 255, 255),
            },
            BlendIf {
                current: (0, 0, 255, 255),
                underlying: (0, 50, 40, 255),
            },
            BlendIf {
                current: (0, 100, 50, 255),
                underlying: (0, 0, 255, 255),
            },
        ] {
            assert!(apply_blend_if(&layer, &under, blend).is_none(), "{blend:?}");
        }
        assert!(apply_blend_if(&layer, &under, BlendIf::default()).is_some());
    }

    // --- frequency ---

    #[test]
    fn proof19_band_spec_refused() {
        let c = flat(8, 8, 0xff80_8080);
        for spec in [
            BandSpec::low_pass(f32::NAN),
            BandSpec::low_pass(0.0),
            BandSpec::low_pass(2.1),
            BandSpec::high_pass(-1.0),
            BandSpec::high_pass(f32::INFINITY),
            BandSpec {
                kind: BandKind::BandPass,
                low_cutoff: 0.5,
                high_cutoff: 0.25,
                order: 2,
                keep_dc: false,
            },
            BandSpec {
                kind: BandKind::BandStop,
                low_cutoff: 0.5,
                high_cutoff: 0.5,
                order: 2,
                keep_dc: false,
            },
        ] {
            assert!(frequency_filter(&c, &spec).is_none(), "{spec:?}");
            assert_eq!(spec.transfer(0.1), 0.0, "{spec:?}");
        }
        for order in [0, 9, u32::MAX] {
            let mut spec = BandSpec::low_pass(0.5);
            spec.order = order;
            assert!(frequency_filter(&c, &spec).is_none(), "order {order}");
        }
        // Invalid radius is no transfer, not the DC value 1.
        let spec = BandSpec::low_pass(0.5);
        for r in [f32::NAN, f32::INFINITY, -1.0] {
            assert_eq!(spec.transfer(r), 0.0, "r {r}");
        }
        assert!(spec.transfer(0.0) > 0.99);
        assert!(spec.transfer(10.0) > 0.0 && spec.transfer(10.0) < 0.001);
    }

    // --- leap14 ---

    #[test]
    fn proof19_wavelet_params_refused() {
        let c = canvas(
            8,
            8,
            (0..64).map(|i| 0xff00_0000 | ((i * 4) << 16)).collect(),
        );
        for scale in [f32::NAN, f32::INFINITY, -0.1, 16.1] {
            assert!(
                wavelet_denoise(&c, WaveletKind::Haar, 1, Shrinkage::Soft, scale).is_none(),
                "scale {scale}"
            );
        }
        for keep in [f32::NAN, f32::INFINITY, 0.0, -0.1, 1.1] {
            assert!(
                wavelet_compress_plan(&c, WaveletKind::Haar, 1, keep).is_none(),
                "keep {keep}"
            );
        }
        // Approximation coefficients are always kept: a tiny
        // keep fraction still keeps the whole 4x4 approx block.
        let plan = wavelet_compress_plan(&c, WaveletKind::Haar, 1, 0.01).unwrap();
        assert!(plan.kept_coefficients >= 16, "{plan:?}");
    }

    #[test]
    fn proof19_leap14_integer_params_refused() {
        let c = flat(16, 16, 0xff80_8080);
        for quality in [0, 101, u32::MAX] {
            assert!(dct_round_trip(&c, quality).is_none(), "quality {quality}");
        }
        let mut hole = vec![false; 256];
        hole[8 * 16 + 8] = true;
        for radius in [0, 33, u32::MAX] {
            assert!(
                telea_inpaint(&c, &hole, radius).is_none(),
                "radius {radius}"
            );
            // Even with no hole, an invalid radius is not a
            // successful inpaint.
            assert!(telea_inpaint(&c, &vec![false; 256], radius).is_none());
        }
        for iterations in [0, 20_001, u32::MAX] {
            assert!(
                navier_stokes_inpaint(&c, &hole, iterations).is_none(),
                "iterations {iterations}"
            );
        }
        let pairs = [
            ((0.0, 0.0), (0.0, 0.0)),
            ((10.0, 0.0), (10.0, 0.0)),
            ((0.0, 10.0), (0.0, 10.0)),
            ((10.0, 10.0), (10.0, 10.0)),
        ];
        assert!(ransac_homography(&pairs, 1.0, MAX_RANSAC_ITERATIONS + 1, 7).is_none());
        assert!(ransac_homography(&pairs, f64::NAN, 10, 7).is_none());
    }

    // --- leap15 ---

    #[test]
    fn proof19_joint_bilateral_and_guided_mask_refused() {
        let c = flat(8, 8, 0xff80_8080);
        for (ss, sr) in [
            (f32::NAN, 0.1),
            (0.05, 0.1),
            (64.1, 0.1),
            (2.0, f32::NAN),
            (2.0, 0.0),
            (2.0, 2.1),
        ] {
            assert!(joint_bilateral(&c, &c, ss, sr).is_none(), "{ss} {sr}");
        }
        // Mask samples outside 0..=1 were clamped into a
        // different matte.
        for mask in [vec![2.0; 64], vec![-1.0; 64]] {
            assert!(guided_feather(&c, &mask, 2, 0.1).is_none());
        }
        assert!(guided_upsample(&c, &[2.0; 4], 2, 2, 2, 0.1).is_none());
        assert!(guided_upsample(&c, &[f32::NAN; 4], 2, 2, 2, 0.1).is_none());
        assert!(guided_feather(&c, &vec![0.5; 64], 2, 0.1).is_some());
    }

    #[test]
    fn proof19_stipple_and_sample_report_refused() {
        let c = flat(8, 8, 0xffff_ffff);
        let points = [SamplePoint { x: 4.0, y: 4.0 }];
        for radius in [f32::NAN, f32::INFINITY, 0.0, 257.0] {
            assert!(
                render_stipple(&c, &points, radius, 0xff00_0000, 0xffff_ffff).is_none(),
                "radius {radius}"
            );
        }
        // Non-finite points were silently skipped.
        for p in [
            SamplePoint {
                x: f32::NAN,
                y: 4.0,
            },
            SamplePoint {
                x: 4.0,
                y: f32::INFINITY,
            },
        ] {
            assert!(render_stipple(&c, &[p], 1.0, 0xff00_0000, 0xffff_ffff).is_none());
        }
        // Alpha-0 ink/background canonicalise, no stored RGB.
        let out = render_stipple(&c, &points, 1.0, 0x00ff_0000, 0x0000_ff00).unwrap();
        assert!(out.pixels.iter().all(|&px| px == 0));
        let two = [
            SamplePoint { x: 1.0, y: 1.0 },
            SamplePoint { x: 5.0, y: 5.0 },
        ];
        for probe in [f32::NAN, f32::INFINITY, -1.0, 4097.0] {
            assert!(
                sample_report(&two, 8.0, 8.0, probe).is_none(),
                "probe {probe}"
            );
        }
        // Huge finite separation overflowed dx*dx to an
        // infinite neighbour distance reported as 0.
        let far = [
            SamplePoint { x: -3.0e38, y: 0.0 },
            SamplePoint { x: 3.0e38, y: 0.0 },
        ];
        let report = sample_report(&far, 8.0, 8.0, 1.0).unwrap();
        assert!(report.min_neighbour > 1.0e38, "{report:?}");
        assert!(report.mean_neighbour > 1.0e38, "{report:?}");
    }

    #[test]
    fn proof19_retinex_and_flatten_refused() {
        let c = flat(8, 8, 0xff80_8080);
        for sigma in [f32::NAN, f32::INFINITY, 0.0, 513.0] {
            assert!(illumination_field(&c, sigma).is_none(), "sigma {sigma}");
            assert!(retinex_report(&c, sigma).is_none(), "sigma {sigma}");
            assert!(
                flatten_illumination(&c, sigma, 0.5).is_none(),
                "sigma {sigma}"
            );
        }
        // Retinex sigmas below its own 0.5 floor were raised.
        assert!(retinex_ssr(&c, 0.1, 1.0, 0.5).is_none());
        for (gain, offset) in [
            (f32::NAN, 0.5),
            (17.0, 0.5),
            (-17.0, 0.5),
            (1.0, f32::NAN),
            (1.0, 5.0),
            (1.0, -5.0),
        ] {
            assert!(
                retinex_ssr(&c, 1.0, gain, offset).is_none(),
                "{gain} {offset}"
            );
        }
        assert!(retinex_msr(&c, &[1.0, f32::NAN], 1.0, 0.5, false).is_none());
        for strength in [f32::NAN, f32::INFINITY, -0.1, 1.1] {
            assert!(flatten_illumination(&c, 1.0, strength).is_none());
        }
    }

    #[test]
    fn proof19_flat_field_samples_refused() {
        // detect_sensor_defects already refuses samples
        // outside 0..=1; flat-field cleaned them to 0.
        let raw = vec![0.5f32; 16];
        let flatf = vec![0.5f32; 16];
        for bad in [f32::NAN, f32::INFINITY, -0.1, 1.1] {
            let mut r = raw.clone();
            r[0] = bad;
            assert!(flat_field_correct(&r, &flatf, 4, 4).is_none(), "raw {bad}");
            let mut f = flatf.clone();
            f[0] = bad;
            assert!(flat_field_correct(&raw, &f, 4, 4).is_none(), "flat {bad}");
            let mut d = vec![0.0f32; 16];
            d[0] = bad;
            assert!(flat_field_correct_dark(&raw, &flatf, Some(&d), 4, 4).is_none());
        }
        // A dead flat pixel (flat <= dark) has no signal to
        // correct with; the gain clamp invented one.
        let mut f = flatf.clone();
        f[0] = 0.0;
        assert!(flat_field_correct(&raw, &f, 4, 4).is_none());
        assert!(flat_field_correct_dark(&raw, &flatf, Some(&vec![0.6; 16]), 4, 4).is_none());
        assert!(flat_field_correct(&raw, &flatf, 4, 4).is_some());
    }

    #[test]
    fn proof19_vignette_gain_chromatic_refused() {
        let c = flat(8, 8, 0xff80_8080);
        for coeffs in [[f32::NAN, 0.0, 0.0], [17.0, 0.0, 0.0], [0.0, -5.0, 0.0]] {
            assert!(vignette_gain_field(8, 8, coeffs).is_none(), "{coeffs:?}");
        }
        for gain in [f32::NAN, f32::INFINITY, -1.0, 17.0] {
            let mut gains = vec![1.0f32; 64];
            gains[0] = gain;
            assert!(apply_gain_field(&c, &gains).is_none(), "gain {gain}");
        }
        for (red, blue) in [
            (f32::NAN, 1.0),
            (0.89, 1.0),
            (1.0, 1.11),
            (1.0, f32::INFINITY),
        ] {
            assert!(
                correct_chromatic_aberration(&c, red, blue).is_none(),
                "{red} {blue}"
            );
        }
    }

    // --- leap16 ---

    #[test]
    fn proof19_threshold_and_distance_field_refused() {
        let c = flat(8, 8, 0xff80_8080);
        for level in [f32::NAN, f32::INFINITY, -0.1, 1.1] {
            assert!(threshold_mask(&c, level).is_none(), "level {level}");
            assert!(canvas_distance(&c, level, DistanceSide::BackgroundToForeground).is_none());
            assert!(distance_outline(&c, level, 2.0, 0xffff_0000).is_none());
        }
        for width in [f32::NAN, f32::INFINITY, 0.4, 513.0] {
            assert!(
                distance_outline(&c, 0.5, width, 0xffff_0000).is_none(),
                "width {width}"
            );
        }
        let field = DistanceField {
            width: 2,
            height: 1,
            distances: vec![1.0, 2.0],
        };
        for scale in [f32::NAN, f32::INFINITY, 0.0, 1.0e7] {
            assert!(field.to_canvas(scale).is_none(), "scale {scale}");
        }
        // Forged NaN / truncated fields do not read as a
        // complete field with max/mean of the survivors.
        let forged = DistanceField {
            width: 2,
            height: 1,
            distances: vec![f32::NAN, 1.0],
        };
        assert_eq!(forged.at(0, 0), f32::INFINITY);
        assert_eq!(forged.max_finite(), 0.0);
        assert_eq!(forged.mean_finite(), 0.0);
        let truncated = DistanceField {
            width: 4,
            height: 4,
            distances: vec![1.0; 3],
        };
        assert_eq!(truncated.max_finite(), 0.0);
        assert_eq!(truncated.mean_finite(), 0.0);
        // Signed fields: the maximum of all-negative
        // distances is negative, not a fabricated 0.
        let signed = DistanceField {
            width: 2,
            height: 1,
            distances: vec![-2.0, -1.0],
        };
        assert_eq!(signed.max_finite(), -1.0);
    }

    #[test]
    fn proof19_mean_shift_spec_and_result_refused() {
        let c = flat(8, 8, 0xff80_8080);
        for spec in [
            MeanShiftSpec {
                spatial: f32::NAN,
                ..MeanShiftSpec::default()
            },
            MeanShiftSpec {
                spatial: 0.5,
                ..MeanShiftSpec::default()
            },
            MeanShiftSpec {
                spatial: 65.0,
                ..MeanShiftSpec::default()
            },
            MeanShiftSpec {
                range: 0.0,
                ..MeanShiftSpec::default()
            },
            MeanShiftSpec {
                range: 2.1,
                ..MeanShiftSpec::default()
            },
            MeanShiftSpec {
                max_iterations: 0,
                ..MeanShiftSpec::default()
            },
            MeanShiftSpec {
                max_iterations: 101,
                ..MeanShiftSpec::default()
            },
            MeanShiftSpec {
                merge_spatial: -1.0,
                ..MeanShiftSpec::default()
            },
            MeanShiftSpec {
                merge_range: f32::NAN,
                ..MeanShiftSpec::default()
            },
        ] {
            assert!(mean_shift_segment(&c, spec).is_none(), "{spec:?}");
        }
        let region = MeanShiftRegion {
            centre: (0.0, 0.0),
            mean_color: [1.0, 0.0, 0.0],
            pixels: 2,
        };
        let good = MeanShiftResult {
            width: 2,
            height: 1,
            labels: vec![0, 0],
            regions: vec![region],
            mean_iterations: 1.0,
        };
        assert!(good.to_canvas().is_some());
        // Forged label / colour / counts rendered as black
        // or clamped pixels instead of refusing.
        let mut bad = good.clone();
        bad.labels = vec![0, 5];
        assert!(bad.to_canvas().is_none());
        let mut bad = good.clone();
        bad.regions[0].mean_color = [f32::NAN, 0.0, 0.0];
        assert!(bad.to_canvas().is_none());
        let mut bad = good.clone();
        bad.regions[0].mean_color = [2.0, 0.0, 0.0];
        assert!(bad.to_canvas().is_none());
        let mut bad = good.clone();
        bad.regions[0].pixels = 99;
        assert!(bad.to_canvas().is_none());
        let mut bad = good.clone();
        bad.mean_iterations = f32::NAN;
        assert!(bad.to_canvas().is_none());
    }

    #[test]
    fn proof19_glcm_params_and_features_refused() {
        let c = flat(8, 8, 0xff80_8080);
        for levels in [0, 1, 65, u32::MAX] {
            assert!(glcm(&c, levels, 1, 0).is_none(), "levels {levels}");
            assert!(glcm_report(&c, levels, 1).is_none(), "levels {levels}");
        }
        assert!(glcm(&c, 8, 65, 0).is_none());
        assert!(glcm(&c, 8, 0, -65).is_none());
        for distance in [0, 65, u32::MAX] {
            assert!(
                glcm_report(&c, 8, distance).is_none(),
                "distance {distance}"
            );
        }
        let valid = GlcmFeatures {
            contrast: 1.0,
            dissimilarity: 1.0,
            homogeneity: 0.5,
            energy: 0.5,
            entropy: 1.0,
            correlation: 0.0,
            asm: 0.25,
            max_probability: 0.5,
            cluster_shade: 0.0,
            cluster_prominence: 0.0,
            inverse_difference_moment: 0.5,
            sum_average: 2.0,
        };
        assert_eq!(glcm_feature_distance(&valid, &valid), 0.0);
        // Identical forged features are not a distance-0 match.
        for forged in [
            GlcmFeatures {
                contrast: f64::NAN,
                ..valid
            },
            GlcmFeatures {
                contrast: -1.0,
                ..valid
            },
            GlcmFeatures {
                correlation: 2.0,
                ..valid
            },
            GlcmFeatures {
                energy: 2.0,
                ..valid
            },
            GlcmFeatures {
                entropy: f64::INFINITY,
                ..valid
            },
        ] {
            assert_eq!(glcm_feature_distance(&forged, &forged), f64::INFINITY);
        }
    }

    // --- leap17 ---

    #[test]
    fn proof19_keypoint_and_hog_specs_refused() {
        let c = flat(64, 64, 0xff80_8080);
        for spec in [
            KeypointSpec {
                octaves: 0,
                ..KeypointSpec::default()
            },
            KeypointSpec {
                octaves: 7,
                ..KeypointSpec::default()
            },
            KeypointSpec {
                scales_per_octave: 0,
                ..KeypointSpec::default()
            },
            KeypointSpec {
                scales_per_octave: 6,
                ..KeypointSpec::default()
            },
            KeypointSpec {
                base_sigma: f32::NAN,
                ..KeypointSpec::default()
            },
            KeypointSpec {
                base_sigma: 4.1,
                ..KeypointSpec::default()
            },
            KeypointSpec {
                contrast_threshold: -0.1,
                ..KeypointSpec::default()
            },
            KeypointSpec {
                contrast_threshold: 0.6,
                ..KeypointSpec::default()
            },
            KeypointSpec {
                edge_ratio: 0.5,
                ..KeypointSpec::default()
            },
            KeypointSpec {
                edge_ratio: 51.0,
                ..KeypointSpec::default()
            },
            KeypointSpec {
                max_keypoints: 0,
                ..KeypointSpec::default()
            },
            KeypointSpec {
                max_keypoints: 4097,
                ..KeypointSpec::default()
            },
        ] {
            assert!(detect_keypoints(&c, spec).is_none(), "{spec:?}");
        }
        for spec in [
            HogSpec {
                cell_size: 1,
                ..HogSpec::default()
            },
            HogSpec {
                cell_size: 65,
                ..HogSpec::default()
            },
            HogSpec {
                block_cells: 0,
                ..HogSpec::default()
            },
            HogSpec {
                block_cells: 5,
                ..HogSpec::default()
            },
            HogSpec {
                bins: 3,
                ..HogSpec::default()
            },
            HogSpec {
                bins: 19,
                ..HogSpec::default()
            },
        ] {
            assert!(hog_descriptor(&c, spec).is_none(), "{spec:?}");
            assert!(hog_cell_histograms(&c, spec).is_none(), "{spec:?}");
            assert!(render_hog(&c, spec).is_none(), "{spec:?}");
        }
    }

    #[test]
    fn proof19_match_and_ransac17_refused() {
        for ratio in [f32::NAN, f32::INFINITY, 0.49, 1.0] {
            assert!(
                match_descriptors(&[], &[], ratio).is_none(),
                "ratio {ratio}"
            );
        }
        let pairs = [
            ((0.0, 0.0), (0.0, 0.0)),
            ((10.0, 0.0), (10.0, 0.0)),
            ((0.0, 10.0), (0.0, 10.0)),
            ((10.0, 10.0), (10.0, 10.0)),
        ];
        for iterations in [0, 100_001, u32::MAX] {
            assert!(ransac_affine(&pairs, iterations, 1.0, 7).is_none());
        }
        for threshold in [f32::NAN, f32::INFINITY, 0.0, 10_001.0] {
            assert!(ransac_affine(&pairs, 10, threshold, 7).is_none());
        }
    }

    #[test]
    fn proof19_local_stats_and_moments_refused() {
        let c = flat(16, 16, 0xff80_8080);
        assert!(local_stats(&c, 513).is_none());
        assert!(local_stats(&c, u32::MAX).is_none());
        assert!(local_contrast_normalize(&c, 513, 0.05).is_none());
        for eps in [f32::NAN, f32::INFINITY, 0.0, 1.1] {
            assert!(local_contrast_normalize(&c, 2, eps).is_none(), "eps {eps}");
        }
        for level in [f32::NAN, f32::INFINITY, -0.1, 1.1] {
            assert!(canvas_moments(&c, level).is_none(), "level {level}");
        }
    }

    #[test]
    fn proof19_saliency_params_refused() {
        let field = vec![0.5f32; 16];
        for max_peaks in [0, 257, usize::MAX] {
            assert!(saliency_peaks(&field, 4, 4, max_peaks, 1.0, 0.5).is_none());
        }
        for min_distance in [f32::NAN, f32::INFINITY, -1.0, 4097.0] {
            assert!(saliency_peaks(&field, 4, 4, 4, min_distance, 0.5).is_none());
        }
        for threshold in [f32::NAN, -0.1, 1.1] {
            assert!(saliency_peaks(&field, 4, 4, 4, 1.0, threshold).is_none());
        }
        for fraction in [f32::NAN, f32::INFINITY, 0.0, 1.1] {
            assert!(
                saliency_crop(&field, 4, 4, fraction).is_none(),
                "fraction {fraction}"
            );
        }
    }

    // --- text_layout ---

    #[test]
    fn proof19_measure_text_invalid_is_infinite() {
        let adv = |_: char| 6.0f32;
        assert_eq!(measure_text("abc", &adv, 0.0), 18.0);
        // Invalid spacing/advance measured as a narrower
        // (or zero) width, so text "fit" any measure.
        for spacing in [f32::NAN, f32::INFINITY, -101.0, 1001.0] {
            assert_eq!(measure_text("abc", &adv, spacing), f32::INFINITY);
        }
        for bad in [f32::NAN, f32::INFINITY, -1.0, 100_001.0] {
            assert_eq!(
                measure_text("abc", &|_| bad, 0.0),
                f32::INFINITY,
                "advance {bad}"
            );
        }
        // Over-cap text measured only its prefix.
        let long = "a".repeat(MAX_LAYOUT_CHARS + 1);
        assert_eq!(measure_text(&long, &adv, 0.0), f32::INFINITY);
    }

    #[test]
    fn proof19_wrap_constructors_and_advance_refused() {
        let adv = |_: char| 6.0f32;
        // Constructors stored sanitised defaults, so the
        // entry-point validation never saw the bad request.
        assert!(WrapOptions::new(f32::NAN).max_width.is_nan());
        assert!(wrap_greedy("hello world", WrapOptions::new(f32::NAN), &adv).is_empty());
        let layout = layout_block("hello", BlockSpec::new(f32::NAN, 16.0), &adv);
        assert!(layout.lines.is_empty() && layout.truncated);
        let layout = layout_block("hello", BlockSpec::new(100.0, f32::NAN), &adv);
        assert!(layout.lines.is_empty() && layout.truncated);
        // A hostile metric made every line zero-width.
        let opts = WrapOptions::new(60.0);
        assert!(wrap_greedy("hello world", opts, &|_| f32::NAN).is_empty());
        assert!(wrap_optimal("hello world", opts, &|_| -1.0).is_empty());
        let layout = layout_block("hello", BlockSpec::new(100.0, 16.0), &|_| f32::INFINITY);
        assert!(layout.lines.is_empty() && layout.truncated);
        assert_eq!(truncate_to_width("hello", 100.0, "...", &|_| f32::NAN), "");
    }

    #[test]
    fn proof19_hit_test_forged_layout_refused() {
        let adv = |_: char| 6.0f32;
        let good = BlockLayout {
            lines: vec![PlacedLine {
                line: LineBox {
                    text: "hello".to_string(),
                    width: 30.0,
                    start_char: 0,
                    paragraph_end: true,
                    split_fragment: false,
                },
                x_offset: 0.0,
                baseline_y: 8.0,
                gap_stretch: 0.0,
            }],
            width: 30.0,
            height: 10.0,
            line_height: 10.0,
            truncated: false,
        };
        assert_eq!(hit_test(&good, 29.0, 1.0, &adv), 5);
        for mutate in [
            |l: &mut BlockLayout| l.line_height = f32::NAN,
            |l: &mut BlockLayout| l.line_height = 0.0,
            |l: &mut BlockLayout| l.line_height = -1.0,
            |l: &mut BlockLayout| l.lines[0].x_offset = f32::NAN,
            |l: &mut BlockLayout| l.lines[0].gap_stretch = f32::INFINITY,
            |l: &mut BlockLayout| l.lines[0].line.width = f32::NAN,
            |l: &mut BlockLayout| l.lines[0].line.start_char = usize::MAX,
            |l: &mut BlockLayout| l.lines[0].line.text = "a".repeat(MAX_LAYOUT_CHARS + 1),
        ] {
            let mut forged = good.clone();
            mutate(&mut forged);
            assert_eq!(hit_test(&forged, 29.0, 1.0, &adv), 0);
        }
        assert_eq!(hit_test(&good, 29.0, 1.0, &|_| f32::NAN), 0);
        // Justify scanned unbounded forged text.
        let line = LineBox {
            text: "a ".repeat(MAX_LAYOUT_CHARS),
            width: 10.0,
            start_char: 0,
            paragraph_end: false,
            split_fragment: false,
        };
        assert_eq!(justify_line(&line, 100.0), (0, 0.0));
    }

    // --- warp_mesh ---

    #[test]
    fn proof19_mesh_new_and_set_point_refused() {
        // Constructors clamped the grid into a different mesh.
        let mesh = MeshWarp::new(0, 0);
        assert_eq!((mesh.cols, mesh.rows), (0, 0));
        assert!(mesh.displacements.is_empty());
        assert!(!mesh.is_identity());
        let mesh = MeshWarp::new(66, 2);
        assert_eq!(mesh.cols, 66);
        assert!(mesh.displacements.is_empty());
        // No giant allocation for a hostile grid.
        let mesh = MeshWarp::new(usize::MAX, 2);
        assert!(mesh.displacements.is_empty());
        assert!(MeshWarp::new(3, 3).is_identity());
        // Invalid writes were sanitised into the mesh.
        let mut mesh = MeshWarp::new(3, 3);
        mesh.set_point(1, 1, 5.0, 5.0);
        for (dx, dy) in [
            (f32::NAN, 0.0),
            (0.0, f32::INFINITY),
            (8193.0, 0.0),
            (0.0, -8193.0),
        ] {
            mesh.set_point(1, 1, dx, dy);
            assert_eq!(mesh.point(1, 1), (5.0, 5.0), "{dx} {dy}");
        }
    }

    #[test]
    fn proof19_mesh_scaled_text_displacement_refused() {
        let c = flat(8, 8, 0xff80_8080);
        let mut mesh = MeshWarp::new(3, 3);
        mesh.set_point(1, 1, 5000.0, 0.0);
        // Scaling past the displacement cap clamped silently.
        let scaled = mesh.scaled(2.0);
        assert!(scaled.displacements.is_empty());
        assert!(scaled.render(&c).is_none());
        assert!(mesh.scaled(f32::NAN).displacements.is_empty());
        assert!(mesh.scaled(5.0).displacements.is_empty());
        // Forged dims were normalised/padded into a mesh.
        let forged = MeshWarp {
            cols: 100,
            rows: 2,
            displacements: vec![(0.0, 0.0); 4],
        };
        assert!(forged.scaled(1.0).displacements.is_empty());
        assert_eq!(forged.to_text(), "");
        let forged = MeshWarp {
            cols: 2,
            rows: 2,
            displacements: vec![(f32::NAN, 0.0); 4],
        };
        assert_eq!(forged.to_text(), "");
        assert!(MeshWarp::new(2, 2)
            .to_text()
            .starts_with("crabby-mesh-warp 1\n"));
        // Out-of-range sample positions clamped to the border
        // displacement instead of signalling invalid input.
        let mesh = MeshWarp::new(3, 3);
        for (u, v) in [
            (f32::NAN, 0.5),
            (1.1, 0.5),
            (0.5, -0.1),
            (f32::INFINITY, 0.5),
        ] {
            let (dx, dy) = mesh.displacement_at(u, v);
            assert!(dx.is_nan() && dy.is_nan(), "{u} {v}");
        }
        assert_eq!(mesh.displacement_at(0.5, 0.5), (0.0, 0.0));
    }

    // --- surface_maps ---

    #[test]
    fn proof19_light_direction_azimuth_wraps() {
        // Azimuth is periodic: direction() clamped it to
        // +-12.57 while relight refused it outright.
        let light = LightSpec {
            azimuth: 100.0,
            elevation: std::f32::consts::FRAC_PI_4,
            ..LightSpec::default()
        };
        let (x, y, z) = light.direction();
        let wrapped = (100.0f64).rem_euclid(std::f64::consts::TAU);
        let cos_e = (std::f32::consts::FRAC_PI_4).cos() as f64;
        assert!((x as f64 - cos_e * wrapped.cos()).abs() < 1e-5, "{x}");
        assert!((y as f64 - cos_e * wrapped.sin()).abs() < 1e-5, "{y}");
        assert!(z > 0.7);
        let c = flat(8, 8, 0xff80_8080);
        assert!(relight(&c, HeightSource::Luma, 1.0, &light).is_some());
        // Invalid elevation/azimuth is the zero vector, not
        // a default light.
        for light in [
            LightSpec {
                azimuth: f32::NAN,
                ..LightSpec::default()
            },
            LightSpec {
                azimuth: f32::INFINITY,
                ..LightSpec::default()
            },
            LightSpec {
                elevation: -0.1,
                ..LightSpec::default()
            },
            LightSpec {
                elevation: 2.0,
                ..LightSpec::default()
            },
            LightSpec {
                elevation: f32::NAN,
                ..LightSpec::default()
            },
        ] {
            assert_eq!(light.direction(), (0.0, 0.0, 0.0), "{light:?}");
        }
    }

    #[test]
    fn proof19_height_invert_transparent_stays_zero() {
        // Inverting made invisible pixels the tallest surface.
        let c = canvas(3, 1, vec![0x00ff_ffff, 0xff00_0000, 0xffff_ffff]);
        assert_eq!(
            height_field(&c, HeightSource::Luma, true, 1.0).unwrap(),
            vec![0.0, 1.0, 0.0]
        );
        assert_eq!(
            height_field(&c, HeightSource::Alpha, true, 1.0).unwrap(),
            vec![0.0, 0.0, 0.0]
        );
        assert_eq!(
            height_field(&c, HeightSource::Value, true, 1.0).unwrap(),
            vec![0.0, 1.0, 0.0]
        );
    }
}
