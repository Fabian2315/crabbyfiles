//! Proof round 18: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-17):
//! - parameters are refused, not silently clamped/sanitised
//!   into a different request (gradient/snake/warp/surface/
//!   procedural/raster/text/access parameters);
//! - truncated scans, capped inputs and over-cap palettes
//!   are not reported as complete results;
//! - forged pub-field structs (gradient/canny/flow/mesh/
//!   line boxes) are validated against producer invariants;
//! - alpha-0 stays canonical transparent black and stored
//!   RGB never drives a verdict or a decoded normal;
//! - work products (gradient taps, snake sweeps, poisson
//!   scan cells) are charged before the work they bound.

#[cfg(test)]
mod tests {
    use crate::access::{
        audit_palette_contrast, confusable_pairs, daltonize_canvas, gamut_map_lab, in_gamut,
        simulate_canvas, ColorGamut, VisionDeficiency,
    };
    use crate::canvas::Canvas;
    use crate::imaging::Lab;
    use crate::leap15::poisson_disk_variable;
    use crate::leap16::{
        canny_detect, gradient_field, hysteresis, jitter_points, polyline_curvature,
        polyline_length, rdp_simplify, signed_polygon_area, snake_circle, snake_fit,
        structure_tensor, visvalingam_simplify, CannyResult, GradientField, SnakeSpec,
    };
    use crate::optical_flow::{smooth_flow, FlowField};
    use crate::procedural::{
        domain_warped_fbm, fbm, field_stats, normalize_field, pattern_field, threshold_field,
        value_noise, FbmSpec, PatternKind, PatternSpec,
    };
    use crate::raster::{
        arc_points, bresenham_line, dashed_polyline, draw_coverage, fill_spans, midpoint_circle,
        polygon_spans, rounded_rect_spans, thick_line, LineCap, RasterFillRule, Span,
        MAX_RASTER_POINTS,
    };
    use crate::surface_maps::{
        ambient_occlusion, canvas_normal_map, curvature_field, decode_normal, encode_normal,
        height_field, height_to_canvas, normal_at, normal_map, relight, surface_report,
        HeightSource, LightSpec,
    };
    use crate::text_layout::{
        expand_tabs, justify_line, layout_block, monospace_advance, raggedness, truncate_to_width,
        wrap_greedy, wrap_optimal, BlockSpec, LineBox, TextAlign, WrapOptions,
    };
    use crate::warp_mesh::{
        displacement_map, liquify, pinch_bulge, spherize, swirl, wave, LiquifyBrush, MeshWarp,
    };

    fn canvas(w: u32, h: u32, pixels: Vec<u32>) -> Canvas {
        Canvas::from_pixels(w, h, pixels).unwrap()
    }

    fn flat(w: u32, h: u32, px: u32) -> Canvas {
        canvas(w, h, vec![px; (w * h) as usize])
    }

    // --- leap16 gradient / canny / snake ---

    #[test]
    fn proof18_gradient_sigma_refused() {
        let c = flat(8, 8, 0xff80_8080);
        for sigma in [f32::NAN, f32::INFINITY, 0.0, 0.29, -1.0, 16.1] {
            assert!(gradient_field(&c, sigma).is_none(), "sigma {sigma}");
            assert!(structure_tensor(&c, sigma, 1.0).is_none(), "sigma {sigma}");
            assert!(structure_tensor(&c, 1.0, sigma).is_none(), "rho {sigma}");
        }
    }

    #[test]
    fn proof18_gradient_work_charged() {
        // Every factor in cap, product ~4.1e8 tap operations.
        let c = flat(1024, 1024, 0xff80_8080);
        assert!(gradient_field(&c, 16.0).is_none());
    }

    #[test]
    fn proof18_canny_thresholds_refused() {
        let c = flat(8, 8, 0xff80_8080);
        for (low, high) in [
            (0.2, 0.1),
            (f32::NAN, 0.2),
            (0.1, f32::NAN),
            (-0.1, 0.2),
            (0.1, 4.1),
            (0.1, f32::INFINITY),
        ] {
            assert!(canny_detect(&c, 1.0, low, high).is_none(), "{low} {high}");
            assert!(
                hysteresis(&[0.5; 64], 8, 8, low, high).is_empty(),
                "{low} {high}"
            );
        }
        // Mismatched / forged magnitude evidence is refused
        // whole, not reported as an all-clear edge map.
        assert!(hysteresis(&[0.5; 63], 8, 8, 0.1, 0.2).is_empty());
        assert!(hysteresis(&[f32::NAN; 64], 8, 8, 0.1, 0.2).is_empty());
        assert!(hysteresis(&[f32::INFINITY; 64], 8, 8, 0.1, 0.2).is_empty());
        assert!(hysteresis(&[-1.0; 64], 8, 8, 0.1, 0.2).is_empty());
    }

    #[test]
    fn proof18_forged_gradient_field() {
        let forged = GradientField {
            width: 2,
            height: 1,
            gx: vec![1.0e30, f32::NAN],
            gy: vec![0.0, 0.0],
        };
        assert_eq!(forged.magnitude_at(0, 0), 0.0);
        assert_eq!(forged.magnitude_at(1, 0), 0.0);
        assert_eq!(forged.direction_at(1, 0), 0.0);
        assert!(forged.magnitudes().is_empty());
        let truncated = GradientField {
            width: 2,
            height: 2,
            gx: vec![0.1],
            gy: vec![0.1, 0.2],
        };
        assert!(truncated.magnitudes().is_empty());
        let result = CannyResult {
            width: 2,
            height: 2,
            edges: vec![true, false, false, false],
            suppressed: vec![0.0; 4],
            edge_count: 100,
            longest_chain: 100,
        };
        assert_eq!(result.edge_fraction(), 0.25);
    }

    #[test]
    fn proof18_snake_spec_and_circle_refused() {
        for radius in [f32::NAN, f32::INFINITY, 0.0, -1.0, 1.0e6 + 1.0] {
            assert!(snake_circle((10.0, 10.0), radius, 8).is_none(), "{radius}");
        }
        assert!(snake_circle((1.0e30, 0.0), 5.0, 8).is_none());
        let c = flat(16, 16, 0xff80_8080);
        let initial = snake_circle((8.0, 8.0), 4.0, 8).unwrap();
        for spec in [
            SnakeSpec {
                alpha: f32::NAN,
                ..SnakeSpec::default()
            },
            SnakeSpec {
                beta: -1.0,
                ..SnakeSpec::default()
            },
            SnakeSpec {
                gamma: 101.0,
                ..SnakeSpec::default()
            },
            SnakeSpec {
                iterations: 0,
                ..SnakeSpec::default()
            },
            SnakeSpec {
                iterations: 2001,
                ..SnakeSpec::default()
            },
            SnakeSpec {
                search_radius: 0,
                ..SnakeSpec::default()
            },
            SnakeSpec {
                search_radius: 9,
                ..SnakeSpec::default()
            },
        ] {
            assert!(snake_fit(&c, &initial, spec).is_none(), "{spec:?}");
        }
        // Out-of-canvas initial points are not clamped into
        // a different contour.
        let outside = vec![(100.0, 8.0), (8.0, 100.0), (0.0, 0.0)];
        assert!(snake_fit(&c, &outside, SnakeSpec::default()).is_none());
    }

    #[test]
    fn proof18_snake_work_charged() {
        // points x iterations x window = 4096 x 2000 x 289.
        let c = flat(64, 64, 0xff80_8080);
        let initial = snake_circle((32.0, 32.0), 20.0, 4096).unwrap();
        let spec = SnakeSpec {
            iterations: 2000,
            search_radius: 8,
            ..SnakeSpec::default()
        };
        assert!(snake_fit(&c, &initial, spec).is_none());
    }

    #[test]
    fn proof18_polyline_helpers_forged() {
        let with_nan = [(0.0, 0.0), (10.0, 0.0), (f32::NAN, 10.0), (0.0, 10.0)];
        assert_eq!(signed_polygon_area(&with_nan), 0.0);
        assert_eq!(polyline_length(&with_nan, true), 0.0);
        let huge = [(0.0, 0.0), (1.0e30, 0.0), (0.0, 1.0e30)];
        assert_eq!(signed_polygon_area(&huge), 0.0);
        assert_eq!(polyline_length(&huge, false), 0.0);
    }

    #[test]
    fn proof18_simplify_params_refused() {
        let pts = [(0.0, 0.0), (1.0, 1.0), (2.0, 0.0), (3.0, 1.0)];
        for eps in [f32::NAN, -1.0, f32::INFINITY, 1.0e6 + 1.0] {
            assert!(rdp_simplify(&pts, eps).is_none(), "eps {eps}");
        }
        assert!(visvalingam_simplify(&pts, 0).is_none());
        assert!(visvalingam_simplify(&pts, 1).is_none());
        for amount in [f32::NAN, -1.0, 10_001.0, f32::INFINITY] {
            assert!(jitter_points(&pts, amount, 1).is_none(), "amount {amount}");
        }
        // Coordinates past the curve cap are refused, not
        // clamped into a different curve.
        let far = [(0.0, 0.0), (2.0e6, 1.0), (3.0, 0.0)];
        assert!(polyline_curvature(&far, false).is_none());
        assert!(rdp_simplify(&far, 1.0).is_none());
    }

    // --- access ---

    #[test]
    fn proof18_audit_over_cap_not_truncated() {
        let colors = vec![0xff00_0000; 257];
        let audit = audit_palette_contrast(&colors);
        assert_eq!(audit.colors, 257);
        assert_eq!(audit.total_pairs, 257 * 256 / 2);
        assert!(audit.pairs.is_empty());
        assert_eq!(audit.aa_normal_pass, 0);
        assert!(audit.truncated);
    }

    #[test]
    fn proof18_confusable_over_cap_and_thresholds() {
        let mut colors = vec![0xff00_0000; 257];
        colors[0] = 0xffff_0000;
        colors[1] = 0xff00_ff00;
        assert!(confusable_pairs(&colors, VisionDeficiency::Deuteranopia, 10.0, 25.0).is_empty());
        let pair = [0xffff_0000, 0xff00_ff00];
        for (distinct, collapsed) in [
            (f32::NAN, 25.0),
            (-1.0, 25.0),
            (10.0, f32::INFINITY),
            (10.0, -1.0),
            (10.0, 25.0),
        ] {
            assert!(
                confusable_pairs(&pair, VisionDeficiency::Deuteranopia, distinct, collapsed)
                    .is_empty(),
                "{distinct} {collapsed}"
            );
        }
    }

    #[test]
    fn proof18_simulate_daltonize_params_refused() {
        let c = flat(2, 2, 0xffff_0000);
        for v in [f32::NAN, f32::INFINITY, -0.1, 1.1] {
            assert!(simulate_canvas(&c, VisionDeficiency::Protanopia, v).is_none());
            assert!(daltonize_canvas(&c, VisionDeficiency::Protanopia, v).is_none());
        }
    }

    #[test]
    fn proof18_gamut_map_lab_invalid() {
        for lab in [
            Lab {
                l: f32::NAN,
                a: 0.0,
                b: 0.0,
            },
            Lab {
                l: 101.0,
                a: 0.0,
                b: 0.0,
            },
            Lab {
                l: -1.0,
                a: 0.0,
                b: 0.0,
            },
            Lab {
                l: 50.0,
                a: f32::INFINITY,
                b: 0.0,
            },
            Lab {
                l: 50.0,
                a: 0.0,
                b: 201.0,
            },
        ] {
            assert_eq!(gamut_map_lab(lab), (0, true), "{lab:?}");
        }
        // A transparent colour has no chromaticity to be
        // inside a gamut.
        assert!(!in_gamut(0x00ff_ffff, ColorGamut::Srgb));
        assert!(!in_gamut(0, ColorGamut::Srgb));
    }

    // --- optical flow forged fields ---

    #[test]
    fn proof18_flow_at_sample_forged() {
        let field = FlowField {
            width: 2,
            height: 1,
            u: vec![1.0, 1.0e30],
            v: vec![0.0, 0.0],
        };
        assert_eq!(field.at(1, 0), (0.0, 0.0));
        assert_eq!(field.sample(0.5, 0.0), (0.0, 0.0));
        // Far outside the field is not edge flow.
        let good = FlowField {
            width: 2,
            height: 1,
            u: vec![3.0, 3.0],
            v: vec![0.0, 0.0],
        };
        assert_eq!(good.sample(-10.0, 0.0), (0.0, 0.0));
        assert_eq!(good.sample(10.0, 0.0), (0.0, 0.0));
    }

    #[test]
    fn proof18_flow_negated_smooth_forged() {
        let forged = FlowField {
            width: 2,
            height: 2,
            u: vec![f32::NAN],
            v: vec![1.0e30, 0.0, 0.0, 0.0],
        };
        let neg = forged.negated();
        assert_eq!(neg.u.len(), 4);
        assert_eq!(neg.v.len(), 4);
        assert!(neg.u.iter().all(|&x| x == 0.0));
        assert!(neg.v.iter().all(|&x| x == 0.0));
        let bad_values = FlowField {
            width: 2,
            height: 1,
            u: vec![f32::NAN, 1.0e30],
            v: vec![0.0, 0.0],
        };
        assert!(smooth_flow(&bad_values, 0, 1).is_none());
    }

    // --- warp mesh ---

    #[test]
    fn proof18_mesh_from_displacements_refused() {
        assert!(MeshWarp::from_displacements(1000, 2, vec![(0.0, 0.0); 130]).is_none());
        assert!(MeshWarp::from_displacements(1, 2, vec![(0.0, 0.0); 4]).is_none());
        for bad in [(f32::NAN, 0.0), (0.0, f32::INFINITY), (8193.0, 0.0)] {
            let mut disp = vec![(0.0, 0.0); 4];
            disp[0] = bad;
            assert!(
                MeshWarp::from_displacements(2, 2, disp).is_none(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn proof18_mesh_forged_accessors() {
        let empty = MeshWarp {
            cols: 0,
            rows: 0,
            displacements: Vec::new(),
        };
        assert!(!empty.is_identity());
        let forged = MeshWarp {
            cols: 2,
            rows: 2,
            displacements: vec![(f32::NAN, 1.0e30); 4],
        };
        assert_eq!(forged.point(0, 0), (0.0, 0.0));
        assert!(!forged.is_identity());
        assert_eq!(forged.energy(), 0.0);
        assert_eq!(forged.max_displacement(), 0.0);
        let c = flat(4, 4, 0xff80_8080);
        assert!(forged.render(&c).is_none());
        let mut mesh = forged.clone();
        assert_eq!(
            liquify(
                &mut mesh,
                4,
                4,
                LiquifyBrush::Forward,
                2.0,
                2.0,
                4.0,
                1.0,
                (1.0, 0.0)
            ),
            0
        );
    }

    #[test]
    fn proof18_liquify_params_refused_unmutated() {
        let base = MeshWarp::new(9, 9);
        for (cx, cy, radius, strength, drag) in [
            (f32::NAN, 50.0, 32.0, 0.5, (10.0, 0.0)),
            (50.0, 50.0, f32::NAN, 0.5, (10.0, 0.0)),
            (50.0, 50.0, 0.0, 0.5, (10.0, 0.0)),
            (50.0, 50.0, -4.0, 0.5, (10.0, 0.0)),
            (50.0, 50.0, 8193.0, 0.5, (10.0, 0.0)),
            (50.0, 50.0, 32.0, f32::NAN, (10.0, 0.0)),
            (50.0, 50.0, 32.0, -0.5, (10.0, 0.0)),
            (50.0, 50.0, 32.0, 1.5, (10.0, 0.0)),
            (50.0, 50.0, 32.0, 0.5, (f32::INFINITY, 0.0)),
        ] {
            let mut mesh = base.clone();
            let moved = liquify(
                &mut mesh,
                100,
                100,
                LiquifyBrush::Forward,
                cx,
                cy,
                radius,
                strength,
                drag,
            );
            assert_eq!(moved, 0, "{cx} {cy} {radius} {strength} {drag:?}");
            assert_eq!(mesh, base);
        }
    }

    #[test]
    fn proof18_analytic_warps_params_refused() {
        let c = flat(8, 8, 0xff80_8080);
        assert!(swirl(&c, f32::NAN, 4.0, 4.0, 1.0).is_none());
        assert!(swirl(&c, 4.0, 4.0, 0.0, 1.0).is_none());
        assert!(swirl(&c, 4.0, 4.0, 4.0, f32::INFINITY).is_none());
        assert!(pinch_bulge(&c, 4.0, 4.0, 4.0, 2.0).is_none());
        assert!(pinch_bulge(&c, 4.0, 4.0, f32::NAN, 0.5).is_none());
        assert!(wave(&c, 4.0, 0.0, 0.0, 0.0).is_none());
        assert!(wave(&c, f32::NAN, 16.0, 0.0, 0.0).is_none());
        assert!(wave(&c, 4.0, 16.0, 0.0, f32::INFINITY).is_none());
        assert!(spherize(&c, 4.0, 4.0, 4.0, f32::NAN).is_none());
        assert!(spherize(&c, 4.0, 4.0, 4.0, -0.1).is_none());
        assert!(displacement_map(&c, &c, f32::NAN, 0.0).is_none());
        assert!(displacement_map(&c, &c, 1025.0, 0.0).is_none());
    }

    #[test]
    fn proof18_mesh_text_noncanonical_refused() {
        let good = "crabby-mesh-warp 1\n2 2\n0 0\n0 0\n0 0\n0 0\n";
        assert!(MeshWarp::from_text(good).is_some());
        for bad in [
            "crabby-mesh-warp 1 \n2 2\n0 0\n0 0\n0 0\n0 0\n",
            "crabby-mesh-warp 1\n2 2\n0 0\n\n0 0\n0 0\n0 0\n",
            "crabby-mesh-warp 1\n2 2\n 0 0\n0 0\n0 0\n0 0\n",
            "crabby-mesh-warp 1\n2 2\n0  0\n0 0\n0 0\n0 0\n",
            "crabby-mesh-warp 1\n2 2\n0 0\n0 0\n0 0\n0 0\n\n",
            "crabby-mesh-warp 1\n2 2 \n0 0\n0 0\n0 0\n0 0\n",
        ] {
            assert!(MeshWarp::from_text(bad).is_none(), "{bad:?}");
        }
    }

    // --- surface maps ---

    #[test]
    fn proof18_height_params_and_field_values() {
        let c = flat(2, 2, 0xff80_8080);
        for gamma in [f32::NAN, f32::INFINITY, 0.0, 0.09, 10.1] {
            assert!(
                height_field(&c, HeightSource::Luma, false, gamma).is_none(),
                "{gamma}"
            );
        }
        for field in [
            vec![f32::NAN, 0.5],
            vec![1.1, 0.5],
            vec![-0.1, 0.5],
            vec![f32::INFINITY, 0.5],
        ] {
            assert!(height_to_canvas(&field, 2, 1).is_none(), "{field:?}");
        }
    }

    #[test]
    fn proof18_normal_params_and_field() {
        let field = vec![0.5f32; 16];
        for strength in [f32::NAN, f32::INFINITY, -1.0, 65.0] {
            assert!(normal_at(&field, 4, 4, 1, 1, strength).is_none());
            assert!(normal_map(&field, 4, 4, strength, false).is_none());
        }
        for bad in [vec![f32::NAN; 16], vec![2.0; 16], vec![-1.0; 16]] {
            assert!(normal_at(&bad, 4, 4, 1, 1, 1.0).is_none());
            assert!(normal_map(&bad, 4, 4, 1.0, false).is_none());
        }
        let c = flat(4, 4, 0xff80_8080);
        assert!(canvas_normal_map(&c, HeightSource::Luma, f32::NAN, false).is_none());
    }

    #[test]
    fn proof18_ao_curvature_params() {
        let field = vec![0.5f32; 16];
        for (radius, strength) in [(0, 1.0), (65, 1.0), (8, f32::NAN), (8, -1.0), (8, 17.0)] {
            assert!(
                ambient_occlusion(&field, 4, 4, radius, strength).is_none(),
                "{radius} {strength}"
            );
        }
        assert!(ambient_occlusion(&[f32::NAN; 16], 4, 4, 8, 1.0).is_none());
        for gain in [f32::NAN, f32::INFINITY, -1.0, 65.0] {
            assert!(curvature_field(&field, 4, 4, gain).is_none(), "{gain}");
        }
        assert!(curvature_field(&[f32::INFINITY; 16], 4, 4, 1.0).is_none());
    }

    #[test]
    fn proof18_relight_params_and_alpha() {
        let c = flat(2, 2, 0xff80_8080);
        for light in [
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
                intensity: f32::NAN,
                ..LightSpec::default()
            },
            LightSpec {
                intensity: 5.0,
                ..LightSpec::default()
            },
            LightSpec {
                ambient: 2.0,
                ..LightSpec::default()
            },
            LightSpec {
                specular: -1.0,
                ..LightSpec::default()
            },
            LightSpec {
                shininess: 0.0,
                ..LightSpec::default()
            },
            LightSpec {
                shininess: 513.0,
                ..LightSpec::default()
            },
        ] {
            assert!(
                relight(&c, HeightSource::Luma, 1.0, &light).is_none(),
                "{light:?}"
            );
        }
        assert!(relight(&c, HeightSource::Luma, f32::NAN, &LightSpec::default()).is_none());
        // Transparent pixels stay canonical transparent black.
        let transparent = canvas(1, 1, vec![0x00ff_ffff]);
        let out = relight(&transparent, HeightSource::Luma, 1.0, &LightSpec::default()).unwrap();
        assert_eq!(out.pixels, vec![0]);
    }

    #[test]
    fn proof18_encode_decode_normal_forged() {
        let flat_encoded = encode_normal((0.0, 0.0, 1.0), false);
        assert_eq!(encode_normal((0.0, 0.0, 0.0), false), flat_encoded);
        assert_eq!(encode_normal((f32::NAN, 0.0, 1.0), false), flat_encoded);
        assert_eq!(
            encode_normal((100.0, 0.0, 0.0), false),
            encode_normal((1.0, 0.0, 0.0), false)
        );
        assert_eq!(decode_normal(0x00ff_ffff, false), (0.0, 0.0, 1.0));
        assert_eq!(decode_normal(0x01ff_ffff, false), (0.0, 0.0, 1.0));
    }

    #[test]
    fn proof18_surface_report_large_canvas() {
        // Over the AO product budget at radius 8, but well
        // inside the surface pixel cap: the report samples
        // occlusion instead of refusing the whole summary.
        let c = Canvas::new(1025, 1024, 0xff80_8080);
        let report = surface_report(&c, HeightSource::Luma, 1.0).unwrap();
        assert!(report.flat_fraction > 0.99);
        assert!(report.mean_occlusion > 0.99);
    }

    // --- procedural ---

    #[test]
    fn proof18_field_stats_normalize_nonfinite() {
        for field in [vec![0.0, 1.0, f32::NAN], vec![0.0, f32::INFINITY]] {
            assert!(field_stats(&field).is_none(), "{field:?}");
            let mut copy = field.clone();
            assert!(normalize_field(&mut copy).is_none());
            assert_eq!(copy.len(), field.len());
            assert!(copy[1] == field[1] || (copy[1].is_nan() && field[1].is_nan()));
        }
    }

    #[test]
    fn proof18_threshold_field_refused_and_canonical() {
        for threshold in [f32::NAN, f32::INFINITY, -1.1, 2.1] {
            assert!(
                threshold_field(&[0.0, 1.0], 2, 1, threshold, 0xff00_0000, 0xffff_ffff).is_none(),
                "{threshold}"
            );
        }
        assert!(threshold_field(&[f32::NAN, 1.0], 2, 1, 0.5, 0xff00_0000, 0xffff_ffff).is_none());
        let out = threshold_field(&[0.0, 1.0], 2, 1, 0.5, 0x00ff_0000, 0x0000_ff00).unwrap();
        assert_eq!(out.pixels, vec![0, 0]);
    }

    #[test]
    fn proof18_pattern_spec_forged() {
        for scale in [f32::NAN, f32::INFINITY, 0.0, 0.01, 257.0] {
            let mut spec = PatternSpec::new(PatternKind::Clouds, 1);
            spec.scale = scale;
            assert!(pattern_field(&spec, 8, 8).is_none(), "scale {scale}");
        }
        for octaves in [0, 11] {
            let mut spec = PatternSpec::new(PatternKind::Clouds, 1);
            spec.octaves = octaves;
            assert!(pattern_field(&spec, 8, 8).is_none(), "octaves {octaves}");
        }
        // Tileable marble at an odd scale has a seam; refuse
        // instead of reporting a seamless tile.
        let mut marble = PatternSpec::new(PatternKind::Marble, 21);
        marble.scale = 5.0;
        marble.tileable = true;
        assert!(pattern_field(&marble, 8, 8).is_none());
        let forged = FbmSpec {
            octaves: 0,
            lacunarity: f32::NAN,
            gain: 99.0,
            frequency: 0.0,
            tile_period: Some(0),
            ..FbmSpec::new(1)
        };
        assert_eq!(fbm(&forged, 0.3, 0.7), 0.0);
        assert_eq!(domain_warped_fbm(&FbmSpec::new(1), 0.3, 0.7, f32::NAN), 0.0);
        assert_eq!(value_noise(1, 0.3, 0.7, Some(0)), 0.0);
        assert_eq!(value_noise(1, 0.3, 0.7, Some(4097)), 0.0);
    }

    // --- raster ---

    #[test]
    fn proof18_raster_shape_params_refused() {
        assert!(arc_points(0.0, 0.0, f32::NAN, 0.0, 90.0).is_empty());
        assert!(arc_points(0.0, 0.0, -1.0, 0.0, 90.0).is_empty());
        assert!(arc_points(0.0, 0.0, 8193.0, 0.0, 90.0).is_empty());
        assert!(arc_points(40_000.0, 0.0, 10.0, 0.0, 90.0).is_empty());
        assert!(arc_points(0.0, 0.0, 10.0, 0.0, 720.0).is_empty());
        // Huge finite angles normalise instead of yielding
        // NaN points.
        let pts = arc_points(0.0, 0.0, 10.0, f32::MAX, f32::MAX);
        assert_eq!(pts.len(), 1);
        assert!(pts[0].0.is_finite() && pts[0].1.is_finite());
        assert!(thick_line(0.0, 0.0, 10.0, 0.0, f32::NAN, LineCap::Butt).is_empty());
        assert!(thick_line(0.0, 0.0, 10.0, 0.0, 0.0, LineCap::Butt).is_empty());
        assert!(thick_line(0.0, 0.0, 40_000.0, 0.0, 2.0, LineCap::Butt).is_empty());
        assert!(bresenham_line(-100_000, 0, 0, 0).is_empty());
        assert!(midpoint_circle(5, 5, -5).is_empty());
        assert!(midpoint_circle(40_000, 5, 5).is_empty());
        assert!(rounded_rect_spans(0, 0, 10, 10, -1).is_empty());
        assert!(rounded_rect_spans(0, 0, -10, 10, 2).is_empty());
    }

    #[test]
    fn proof18_dashed_params_and_vertices() {
        let line = [(0.0, 0.0), (30.0, 0.0)];
        for (dash, gap, phase) in [
            (f32::NAN, 4.0, 0.0),
            (0.0, 4.0, 0.0),
            (6.0, -1.0, 0.0),
            (6.0, 4.0, f32::INFINITY),
            (8193.0, 4.0, 0.0),
        ] {
            assert!(
                dashed_polyline(&line, dash, gap, phase).0.is_empty(),
                "{dash} {gap} {phase}"
            );
        }
        let with_nan = [(0.0, 0.0), (f32::NAN, 0.0), (30.0, 0.0)];
        assert!(dashed_polyline(&with_nan, 6.0, 4.0, 0.0).0.is_empty());
        let many = vec![(0.0, 0.0); 65_537];
        assert!(dashed_polyline(&many, 6.0, 4.0, 0.0).0.is_empty());
    }

    #[test]
    fn proof18_polygon_spans_forged_and_work() {
        let with_nan = [(0.0, 0.0), (10.0, 0.0), (f32::NAN, f32::NAN), (0.0, 10.0)];
        assert!(polygon_spans(&with_nan, RasterFillRule::EvenOdd).is_empty());
        let far = [(0.0, 0.0), (40_000.0, 0.0), (0.0, 10.0)];
        assert!(polygon_spans(&far, RasterFillRule::EvenOdd).is_empty());
        // Rows x vertices past the work budget: refuse
        // whole instead of returning the top rows as the fill.
        let mut tall = vec![(0.0, 0.0); 65_534];
        tall.push((10.0, 0.0));
        tall.push((0.0, 32_768.0));
        assert!(polygon_spans(&tall, RasterFillRule::EvenOdd).is_empty());
    }

    #[test]
    fn proof18_draw_fill_refuse_whole() {
        let mut c = flat(4, 4, 0xff00_0000);
        let before = c.pixels.clone();
        for coverage in [f32::NAN, f32::INFINITY, 2.0, -1.0] {
            let pts = [(0, 0, 1.0), (1, 1, coverage)];
            assert_eq!(draw_coverage(&mut c, &pts, 0xffff_ffff), 0);
            assert_eq!(c.pixels, before);
        }
        let many = vec![(0, 0, 1.0); MAX_RASTER_POINTS + 1];
        assert_eq!(draw_coverage(&mut c, &many, 0xffff_ffff), 0);
        assert_eq!(c.pixels, before);
        let spans = vec![Span { y: 0, x0: 0, x1: 3 }; MAX_RASTER_POINTS + 1];
        assert_eq!(fill_spans(&mut c, &spans, 0xffff_ffff), 0);
        assert_eq!(c.pixels, before);
    }

    // --- text layout ---

    #[test]
    fn proof18_wrap_refused() {
        let advance = monospace_advance(16.0);
        for opts in [
            WrapOptions {
                max_width: f32::NAN,
                word_spacing: 0.0,
                letter_spacing: 0.0,
                break_long_words: true,
            },
            WrapOptions {
                max_width: 0.0,
                word_spacing: 0.0,
                letter_spacing: 0.0,
                break_long_words: true,
            },
            WrapOptions {
                max_width: 100.0,
                word_spacing: f32::NAN,
                letter_spacing: 0.0,
                break_long_words: true,
            },
            WrapOptions {
                max_width: 100.0,
                word_spacing: 0.0,
                letter_spacing: f32::INFINITY,
                break_long_words: true,
            },
        ] {
            assert!(wrap_greedy("hello world", opts, &advance).is_empty());
            assert!(wrap_optimal("hello world", opts, &advance).is_empty());
        }
        let long = "a ".repeat(50_001);
        assert!(wrap_greedy(&long, WrapOptions::new(100.0), &advance).is_empty());
        assert!(wrap_optimal(&long, WrapOptions::new(100.0), &advance).is_empty());
    }

    #[test]
    fn proof18_layout_block_and_tabs_refused() {
        let advance = monospace_advance(16.0);
        for spec in [
            BlockSpec {
                max_width: f32::NAN,
                font_size: 16.0,
                line_height_factor: 1.25,
                align: TextAlign::Left,
                optimal: false,
                max_lines: 0,
            },
            BlockSpec {
                max_width: 100.0,
                font_size: 0.0,
                line_height_factor: 1.25,
                align: TextAlign::Left,
                optimal: false,
                max_lines: 0,
            },
            BlockSpec {
                max_width: 100.0,
                font_size: 16.0,
                line_height_factor: 100.0,
                align: TextAlign::Left,
                optimal: false,
                max_lines: 0,
            },
            BlockSpec {
                max_width: 100.0,
                font_size: 16.0,
                line_height_factor: 1.25,
                align: TextAlign::Left,
                optimal: false,
                max_lines: 10_001,
            },
        ] {
            let layout = layout_block("hello world", spec, &advance);
            assert!(layout.lines.is_empty(), "{spec:?}");
            assert!(layout.truncated, "{spec:?}");
        }
        assert_eq!(expand_tabs("a\tb", 0), "");
        assert_eq!(expand_tabs("a\tb", 33), "");
        assert_eq!(expand_tabs(&"a".repeat(100_001), 4), "");
        // Forged line verdicts and silent truncation.
        let forged = LineBox {
            text: "a b".to_string(),
            width: f32::NAN,
            start_char: 0,
            paragraph_end: false,
            split_fragment: false,
        };
        assert_eq!(raggedness(&[forged.clone()], 100.0), f64::INFINITY);
        assert_eq!(justify_line(&forged, 100.0), (0, 0.0));
        assert_eq!(monospace_advance(f32::NAN)('a'), 0.0);
        let truncated = truncate_to_width(&"a".repeat(100_001), 100_000.0, "...", &|_| 1.0);
        assert!(truncated.ends_with("..."), "len {}", truncated.len());
    }

    // --- poisson scan work ---

    #[test]
    fn proof18_poisson_scan_work_charged() {
        // A tiny-radius field with one large-radius corner:
        // every candidate scans a 127x127 cell neighbourhood,
        // so reaching the point cap is ~1e9 cell visits.
        // Charge the scan and refuse whole instead.
        let points = poisson_disk_variable(700.0, 100.0, 7, &|x, y| {
            if x < 10.0 && y < 10.0 {
                11.0
            } else {
                0.25
            }
        });
        assert!(points.is_empty(), "{} points", points.len());
    }
}
