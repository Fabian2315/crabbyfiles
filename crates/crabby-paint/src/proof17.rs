//! Proof round 17: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-16):
//! - alpha is data, not decoration: patch/quilt/access
//!   paths must not resurrect transparent pixels as opaque
//!   or award near-transparent colours full-strength
//!   verdicts;
//! - forged pub-field structs (NNF, edge evidence, lines,
//!   flow fields) are validated against producer
//!   invariants instead of voting/reporting at full
//!   strength;
//! - truncated scans and out-of-frame samples are not
//!   reported as complete/consistent results;
//! - parameters are refused, not silently clamped into a
//!   different request, and work products are charged
//!   before the materialisation they bound.

#[cfg(test)]
mod tests {
    use crate::access::{audit_palette_contrast, best_text_on, confusable_pairs, VisionDeficiency};
    use crate::canvas::Canvas;
    use crate::hough::{
        hough_lines_from_edges, line_segments, vanishing_point, EdgePoint, HoughLine,
    };
    use crate::leap14::{quilt_texture, QuiltSpec};
    use crate::leap15::{
        correct_sensor_defects, detect_sensor_defects, guided_filter_field, sensor_report,
        BayerPattern,
    };
    use crate::optical_flow::{
        block_matching, curl, divergence, forward_backward_error, interpolate_frames,
        occlusion_mask, smooth_flow, warp_by_flow, FlowField,
    };
    use crate::patchmatch::{
        exemplar_inpaint, nearest_patch, patch_distance, patchmatch, reconstruct,
        synthesize_texture, Nnf,
    };
    use crate::vector_path::{stroke_path, VectorPath};

    fn canvas(w: u32, h: u32, pixels: Vec<u32>) -> Canvas {
        Canvas::from_pixels(w, h, pixels).unwrap()
    }

    fn flat(w: u32, h: u32, px: u32) -> Canvas {
        canvas(w, h, vec![px; (w * h) as usize])
    }

    // --- patchmatch alpha destruction ---

    #[test]
    fn proof17_reconstruct_preserves_alpha() {
        let source = canvas(2, 1, vec![0x80ff_ffff, 0x00ff_0000]);
        let nnf = Nnf {
            target_width: 2,
            target_height: 1,
            source_width: 2,
            source_height: 1,
            radius: 0,
            matches: vec![(0, 0), (1, 0)],
            distances: vec![0.0, 0.0],
        };
        assert_eq!(
            reconstruct(&source, &nnf).unwrap().pixels,
            vec![0x80ff_ffff, 0]
        );
    }

    #[test]
    fn proof17_synthesize_preserves_alpha() {
        let faint = flat(1, 1, 0x80ff_ffff);
        let out = synthesize_texture(&faint, 4, 4, 0, 1, 7).unwrap();
        assert!(
            out.pixels.iter().all(|&p| p == 0x80ff_ffff),
            "{:x?}",
            out.pixels
        );
        let clear = flat(1, 1, 0x00ff_ffff);
        let out = synthesize_texture(&clear, 4, 4, 0, 1, 7).unwrap();
        assert!(out.pixels.iter().all(|&p| p == 0), "{:x?}", out.pixels);
    }

    #[test]
    fn proof17_exemplar_known_and_hole_alpha() {
        // 9x9: a 5x5 centre hole has no fully-known source
        // patch at radius 1 and legitimately refuses.
        let mut c = flat(9, 9, 0x80ff_ffff);
        let mut hole = vec![false; 81];
        hole[40] = true;
        c.pixels[40] = 0;
        let out = exemplar_inpaint(&c, &hole, 1).unwrap();
        assert_eq!(out.pixels[0], 0x80ff_ffff, "known pixel darkened");
        assert_eq!(out.pixels[40], 0x80ff_ffff, "hole fill invisible/wrong");
    }

    #[test]
    fn proof17_exemplar_all_transparent_refuses() {
        let clear = flat(9, 9, 0);
        let mut hole = vec![false; 81];
        hole[40] = true;
        assert!(exemplar_inpaint(&clear, &hole, 1).is_none());
    }

    #[test]
    fn proof17_patch_distance_alpha_channel() {
        let black = flat(1, 1, 0xff00_0000);
        let clear = flat(1, 1, 0x00ff_ffff);
        let d = patch_distance(&black, 0, 0, &clear, 0, 0, 0).unwrap();
        assert!(d > 0.1, "opaque black vs transparent: {d}");
    }

    #[test]
    fn proof17_nearest_patch_alpha() {
        let source = canvas(2, 1, vec![0x00ff_ffff, 0xff00_0000]);
        let black = flat(1, 1, 0xff00_0000);
        assert_eq!(nearest_patch(&source, &black, 0, 0, 0).unwrap().0, 1);
    }

    #[test]
    fn proof17_forged_nnf_reconstruct_refuses() {
        let source = flat(1, 1, 0xffff_0000);
        for (radius, dist) in [(u32::MAX, 0.0f32), (0, f32::NAN), (0, 999.0), (0, -1.0)] {
            let forged = Nnf {
                target_width: 1,
                target_height: 1,
                source_width: 1,
                source_height: 1,
                radius,
                matches: vec![(0, 0)],
                distances: vec![dist],
            };
            assert!(reconstruct(&source, &forged).is_none(), "r{radius} d{dist}");
        }
    }

    #[test]
    fn proof17_forged_nnf_accessors() {
        let forged = Nnf {
            target_width: 2,
            target_height: 1,
            source_width: 1,
            source_height: 1,
            radius: 0,
            matches: vec![(0, 0), (99, 0)],
            distances: vec![-1.0, f32::NAN],
        };
        assert!(forged.mean_distance().is_finite());
        assert_eq!(forged.exact_fraction(), 0.0);
        assert!(forged.at(1, 0).is_none(), "out-of-source match reported");
        assert!(forged.at(0, 0).is_none(), "invalid distance reported");
    }

    #[test]
    fn proof17_patchmatch_param_clamps_refuse() {
        let c = flat(8, 8, 0xff80_8080);
        assert!(patch_distance(&c, 0, 0, &c, 0, 0, 17).is_none());
        assert!(nearest_patch(&c, &c, 0, 0, 17).is_none());
        assert!(patchmatch(&c, &c, 17, 5, 1).is_none());
        assert!(patchmatch(&c, &c, 2, 0, 1).is_none());
        assert!(patchmatch(&c, &c, 2, 65, 1).is_none());
        assert!(synthesize_texture(&c, 8, 8, 17, 1, 1).is_none());
        assert!(synthesize_texture(&c, 8, 8, 2, 0, 1).is_none());
        assert!(synthesize_texture(&c, 8, 8, 2, 33, 1).is_none());
        let mut hole = vec![false; 64];
        hole[27] = true;
        assert!(exemplar_inpaint(&c, &hole, 0).is_none());
        assert!(exemplar_inpaint(&c, &hole, 17).is_none());
    }

    // --- access alpha-1 verdicts ---

    #[test]
    fn proof17_access_audit_alpha1() {
        let audit = audit_palette_contrast(&[0x01ff_ffff, 0x0100_0000]);
        assert!(
            audit.pairs[0].ratio < 1.01,
            "ratio {}",
            audit.pairs[0].ratio
        );
        assert_eq!(audit.aaa_normal_pass, 0);
        // Alpha-128 white over black is ~5.3:1, not 21:1.
        let audit = audit_palette_contrast(&[0x80ff_ffff, 0xff00_0000]);
        assert!(audit.pairs[0].ratio < 7.0, "ratio {}", audit.pairs[0].ratio);
    }

    #[test]
    fn proof17_access_best_text_alpha1() {
        assert_eq!(best_text_on(0x01ff_ffff).0, 0xffff_ffff);
    }

    #[test]
    fn proof17_access_confusable_alpha1() {
        let pairs = confusable_pairs(
            &[0x01ff_0000, 0x0100_ff00],
            VisionDeficiency::Deuteranopia,
            10.0,
            25.0,
        );
        assert!(pairs.is_empty(), "{pairs:?}");
    }

    // --- vector_path stroke ---

    #[test]
    fn proof17_stroke_work_budget() {
        // Every factor in cap, product ~3.4e10 stamp visits.
        // Must refuse whole (0, unmutated) instead of running.
        let pts: Vec<(f32, f32)> = (0..4096)
            .map(|i| {
                if i % 2 == 0 {
                    (0.0, 0.0)
                } else {
                    (511.0, 511.0)
                }
            })
            .collect();
        let path = VectorPath::from_polygon(&pts, false);
        let mut c = flat(512, 512, 0xffff_ffff);
        assert_eq!(stroke_path(&mut c, &path, 512.0, 0xffff_0000), 0);
        assert!(c.pixels.iter().all(|&p| p == 0xffff_ffff));
    }

    #[test]
    fn proof17_stroke_false_ready() {
        let mut c = flat(40, 40, 0xffff_ffff);
        let off = VectorPath::rectangle(-100.0, -100.0, 10.0, 10.0);
        assert_eq!(stroke_path(&mut c, &off, 3.0, 0xffff_0000), 0);
        let on = VectorPath::rectangle(10.0, 10.0, 20.0, 20.0);
        assert_eq!(stroke_path(&mut c, &on, 3.0, 0x00ff_0000), 0);
        for w in [f32::NAN, 0.0, -1.0, f32::INFINITY, 10_000.0] {
            assert_eq!(stroke_path(&mut c, &on, w, 0xffff_0000), 0, "width {w}");
        }
        assert!(c.pixels.iter().all(|&p| p == 0xffff_ffff));
    }

    // --- hough forged evidence ---

    #[test]
    fn proof17_hough_forged_edges_refuse() {
        let e = EdgePoint {
            x: 10,
            y: 10,
            magnitude: 0.0,
            angle: f32::NAN,
        };
        assert!(hough_lines_from_edges(&vec![e; 100], 64, 64, 180, 50, 8).is_none());
        let oob = EdgePoint {
            x: 100_000,
            y: 32,
            magnitude: 4.0,
            angle: 0.0,
        };
        assert!(hough_lines_from_edges(&vec![oob; 100], 64, 64, 180, 50, 8).is_none());
        let huge = EdgePoint {
            x: 10,
            y: 10,
            magnitude: 1e30,
            angle: 0.0,
        };
        assert!(hough_lines_from_edges(&[huge], 64, 64, 180, 1, 8).is_none());
    }

    #[test]
    fn proof17_hough_duplicate_edges_deduped() {
        let e = EdgePoint {
            x: 10,
            y: 10,
            magnitude: 4.0,
            angle: 0.0,
        };
        let lines = hough_lines_from_edges(&vec![e; 100], 64, 64, 180, 50, 8).unwrap();
        assert!(lines.is_empty(), "{lines:?}");
    }

    #[test]
    fn proof17_hough_param_clamps_refuse() {
        let e = EdgePoint {
            x: 10,
            y: 10,
            magnitude: 4.0,
            angle: 0.0,
        };
        assert!(hough_lines_from_edges(&[e], 64, 64, 721, 1, 8).is_none());
        assert!(hough_lines_from_edges(&[e], 64, 64, 180, 0, 8).is_none());
        assert!(hough_lines_from_edges(&[e], 64, 64, 180, 1, 0).is_none());
        assert!(hough_lines_from_edges(&[e], 64, 64, 180, 1, 257).is_none());
    }

    #[test]
    fn proof17_line_segments_forged_support() {
        let e = EdgePoint {
            x: 0,
            y: 0,
            magnitude: 0.0,
            angle: f32::NAN,
        };
        let mut edges = vec![e; 10_000];
        edges.push(EdgePoint {
            x: 100,
            y: 0,
            magnitude: 0.0,
            angle: f32::NAN,
        });
        let line = HoughLine {
            rho: 0.0,
            theta: std::f32::consts::FRAC_PI_2,
            votes: 1,
        };
        assert!(line_segments(&edges, &line, 1.0, 200.0, 50.0).is_empty());
        // Valid but duplicated evidence counts once per pixel.
        let v = EdgePoint {
            x: 0,
            y: 0,
            magnitude: 4.0,
            angle: 0.0,
        };
        let mut edges = vec![v; 10_000];
        edges.push(EdgePoint {
            x: 100,
            y: 0,
            magnitude: 4.0,
            angle: 0.0,
        });
        let segs = line_segments(&edges, &line, 1.0, 200.0, 50.0);
        assert!(segs.iter().all(|s| s.support <= 2), "{segs:?}");
    }

    #[test]
    fn proof17_line_segments_param_clamps_refuse() {
        let edges = [
            EdgePoint {
                x: 0,
                y: 0,
                magnitude: 4.0,
                angle: 0.0,
            },
            EdgePoint {
                x: 100,
                y: 0,
                magnitude: 4.0,
                angle: 0.0,
            },
        ];
        let line = HoughLine {
            rho: 0.0,
            theta: std::f32::consts::FRAC_PI_2,
            votes: 2,
        };
        assert!(!line_segments(&edges, &line, 1.0, 200.0, 50.0).is_empty());
        for (tol, gap, len) in [
            (100.0, 200.0, 50.0),
            (-1.0, 200.0, 50.0),
            (1.0, -1.0, 50.0),
            (1.0, 200.0, -1.0),
            (1.0, 200.0, 99_999.0),
        ] {
            assert!(
                line_segments(&edges, &line, tol, gap, len).is_empty(),
                "tol{tol} gap{gap} len{len}"
            );
        }
        let forged = HoughLine {
            rho: f32::NAN,
            theta: 0.0,
            votes: 2,
        };
        assert!(line_segments(&edges, &forged, 1.0, 200.0, 50.0).is_empty());
        let forged = HoughLine {
            rho: 0.0,
            theta: std::f32::consts::PI,
            votes: 2,
        };
        assert!(line_segments(&edges, &forged, 1.0, 200.0, 50.0).is_empty());
    }

    #[test]
    fn proof17_vanishing_forged_lines_refuse() {
        let l = |rho: f32, theta: f32, votes: u32| HoughLine { rho, theta, votes };
        let lines = [
            l(0.0, 0.0, 1),
            l(0.0, std::f32::consts::FRAC_PI_2, 1),
            l(f32::NAN, 0.0, 100),
        ];
        assert!(vanishing_point(&lines).is_none());
        let lines = [
            l(100.0, 0.0, 0),
            l(0.0, std::f32::consts::FRAC_PI_2, 1),
            l(0.0, 0.0, 1),
        ];
        assert!(vanishing_point(&lines).is_none(), "votes 0 promoted");
        let lines = [
            l(100.0, 0.0, u32::MAX),
            l(0.0, std::f32::consts::FRAC_PI_2, 1),
            l(0.0, 0.0, 1),
        ];
        assert!(vanishing_point(&lines).is_none(), "forged votes dominate");
        let lines = [
            l(0.0, std::f32::consts::PI, 1),
            l(0.0, std::f32::consts::FRAC_PI_2, 1),
        ];
        assert!(vanishing_point(&lines).is_none(), "theta outside [0, pi)");
    }

    // --- optical flow out-of-frame ---

    fn flow(w: u32, h: u32, u: f32, v: f32) -> FlowField {
        FlowField {
            width: w,
            height: h,
            u: vec![u; (w * h) as usize],
            v: vec![v; (w * h) as usize],
        }
    }

    #[test]
    fn proof17_fb_error_out_of_frame() {
        let fwd = flow(4, 1, 10.0, 0.0);
        let bwd = flow(4, 1, -10.0, 0.0);
        let err = forward_backward_error(&fwd, &bwd).unwrap();
        assert!(err.iter().all(|&e| e >= 7.0), "{err:?}");
        assert!(occlusion_mask(&fwd, &bwd, 1.0).unwrap().iter().all(|&m| m));
    }

    #[test]
    fn proof17_occlusion_error_not_capped() {
        let fwd = flow(4, 1, 4096.0, 0.0);
        let bwd = flow(4, 1, 4096.0, 0.0);
        let err = forward_backward_error(&fwd, &bwd).unwrap();
        assert!(err.iter().all(|&e| e > 5000.0), "{err:?}");
        assert!(occlusion_mask(&fwd, &bwd, 5000.0)
            .unwrap()
            .iter()
            .all(|&m| m));
    }

    #[test]
    fn proof17_warp_by_flow_out_of_frame() {
        let red = flat(4, 1, 0xffff_0000);
        let out = warp_by_flow(&red, &flow(4, 1, 10.0, 0.0), 1.0).unwrap();
        assert!(out.pixels.iter().all(|&p| p == 0), "{:x?}", out.pixels);
    }

    #[test]
    fn proof17_interpolate_out_of_frame() {
        let red = flat(4, 1, 0xffff_0000);
        let blue = flat(4, 1, 0xff00_00ff);
        let out = interpolate_frames(&red, &blue, &flow(4, 1, 10.0, 0.0), 0.5).unwrap();
        assert!(out.pixels.iter().all(|&p| p == 0), "{:x?}", out.pixels);
        // Endpoints still return the frames.
        let out = interpolate_frames(&red, &blue, &flow(4, 1, 10.0, 0.0), 0.0).unwrap();
        assert!(out.pixels.iter().all(|&p| p == 0xffff_0000));
        let out = interpolate_frames(&red, &blue, &flow(4, 1, 10.0, 0.0), 1.0).unwrap();
        assert!(out.pixels.iter().all(|&p| p == 0xff00_00ff));
    }

    #[test]
    fn proof17_divergence_curl_boundary() {
        let (w, h) = (33u32, 33u32);
        let mut expand = flow(w, h, 0.0, 0.0);
        let mut rotate = flow(w, h, 0.0, 0.0);
        for y in 0..h {
            for x in 0..w {
                let i = (y * w + x) as usize;
                expand.u[i] = 0.1 * (x as f32 - 16.0);
                expand.v[i] = 0.1 * (y as f32 - 16.0);
                rotate.u[i] = -0.1 * (y as f32 - 16.0);
                rotate.v[i] = 0.1 * (x as f32 - 16.0);
            }
        }
        let div = divergence(&expand).unwrap();
        assert!((div[0] - 0.2).abs() < 1e-5, "corner div {}", div[0]);
        assert!((div[16] - 0.2).abs() < 1e-5, "edge div {}", div[16]);
        let cur = curl(&rotate).unwrap();
        assert!((cur[0] - 0.2).abs() < 1e-5, "corner curl {}", cur[0]);
    }

    #[test]
    fn proof17_block_matching_out_of_frame_candidate() {
        // Rows uniform: a cols 0-3 grey, 4-7 white, 8-15 black;
        // b cols 0-3 white, rest black. Half-out-of-frame dx=-4
        // must not win with a fabricated MAD.
        let (w, h) = (16u32, 8u32);
        let mut pa = vec![0u32; (w * h) as usize];
        let mut pb = vec![0u32; (w * h) as usize];
        for y in 0..h {
            for x in 0..w {
                pa[(y * w + x) as usize] = if x < 4 {
                    0xff80_8080
                } else if x < 8 {
                    0xffff_ffff
                } else {
                    0xff00_0000
                };
                pb[(y * w + x) as usize] = if x < 4 { 0xffff_ffff } else { 0xff00_0000 };
            }
        }
        let vecs = block_matching(&canvas(w, h, pa), &canvas(w, h, pb), 8, 4).unwrap();
        assert!(vecs[0].dx >= 0, "{:?}", vecs[0]);
    }

    #[test]
    fn proof17_flow_param_clamps_refuse() {
        let c = flat(8, 8, 0xff80_8080);
        assert!(block_matching(&c, &c, 0, 4).is_none());
        assert!(block_matching(&c, &c, 129, 4).is_none());
        assert!(block_matching(&c, &c, 8, 65).is_none());
        let f = flow(8, 8, 0.0, 0.0);
        assert!(warp_by_flow(&c, &f, 9.0).is_none());
        assert!(warp_by_flow(&c, &f, -9.0).is_none());
        assert!(interpolate_frames(&c, &c, &f, -0.1).is_none());
        assert!(interpolate_frames(&c, &c, &f, 1.1).is_none());
        assert!(smooth_flow(&f, 17, 1).is_none());
        assert!(smooth_flow(&f, 1, 0).is_none());
        assert!(smooth_flow(&f, 1, 17).is_none());
    }

    #[test]
    fn proof17_flow_stats_forged_dims() {
        let forged = FlowField {
            width: 10,
            height: 10,
            u: vec![5.0],
            v: vec![0.0],
        };
        let stats = forged.stats();
        assert_eq!(stats.mean_speed, 0.0);
        assert_eq!(stats.max_speed, 0.0);
        assert_eq!(stats.moving_fraction, 0.0);
    }

    // --- quilt ---

    #[test]
    fn proof17_quilt_alpha() {
        let spec = QuiltSpec {
            output_width: 8,
            output_height: 8,
            block: 4,
            overlap: 2,
            tolerance: 0.0,
            seed: 1,
        };
        let (out, _) = quilt_texture(&flat(8, 8, 0x01ff_ffff), spec).unwrap();
        assert!(
            out.pixels.iter().all(|&p| p == 0x01ff_ffff),
            "{:x?}",
            out.pixels
        );
        let (out, _) = quilt_texture(&flat(8, 8, 0x00ff_ffff), spec).unwrap();
        assert!(out.pixels.iter().all(|&p| p == 0), "{:x?}", out.pixels);
    }

    #[test]
    fn proof17_quilt_spec_clamps_refuse() {
        let sample = flat(32, 32, 0xff80_8080);
        let base = QuiltSpec {
            output_width: 16,
            output_height: 16,
            block: 8,
            overlap: 2,
            tolerance: 0.1,
            seed: 1,
        };
        assert!(quilt_texture(&sample, base).is_some());
        for spec in [
            QuiltSpec { block: 1, ..base },
            QuiltSpec { block: 257, ..base },
            QuiltSpec { overlap: 0, ..base },
            QuiltSpec { overlap: 8, ..base },
            QuiltSpec {
                tolerance: f32::NAN,
                ..base
            },
            QuiltSpec {
                tolerance: -1.0,
                ..base
            },
            QuiltSpec {
                tolerance: 11.0,
                ..base
            },
            QuiltSpec {
                output_width: 8193,
                output_height: 1,
                ..base
            },
        ] {
            assert!(quilt_texture(&sample, spec).is_none(), "{spec:?}");
        }
    }

    // --- guided filter ---

    #[test]
    fn proof17_guided_huge_finite() {
        // Constant self-guided field is the identity, even at
        // 1e30; overflow must not launder it to zeros.
        let field = vec![1e30f32; 16];
        let out = guided_filter_field(&field, &field, 4, 4, 2, 0.01).unwrap();
        assert!(
            out.iter().all(|&v| (v / 1e30 - 1.0).abs() < 1e-5),
            "{out:?}"
        );
    }

    #[test]
    fn proof17_guided_params_refuse() {
        let guide = vec![0.5f32; 16];
        let input = vec![0.5f32; 16];
        for eps in [f32::NAN, f32::INFINITY, 0.0, -1.0, 100.0] {
            assert!(
                guided_filter_field(&guide, &input, 4, 4, 2, eps).is_none(),
                "eps {eps}"
            );
        }
        assert!(guided_filter_field(&guide, &input, 4, 4, 257, 0.01).is_none());
        let nan_guide = vec![f32::NAN; 16];
        assert!(guided_filter_field(&nan_guide, &input, 4, 4, 2, 0.01).is_none());
        let inf_input = vec![f32::INFINITY; 16];
        assert!(guided_filter_field(&guide, &inf_input, 4, 4, 2, 0.01).is_none());
    }

    // --- sensor defects ---

    #[test]
    fn proof17_sensor_truncation_refuses() {
        // Every pixel a defect: 262,144 total, cap 65,536.
        // A truncated scan must not report as complete, and
        // correction must not "succeed" leaving rows defective.
        let (w, h) = (512usize, 512usize);
        let raw: Vec<f32> = (0..w * h)
            .map(|i| if (i % w) % 4 < 2 { 1.0 } else { 0.0 })
            .collect();
        assert!(detect_sensor_defects(&raw, w, h, BayerPattern::Rggb, 0.25).is_none());
        assert!(correct_sensor_defects(&raw, w, h, BayerPattern::Rggb, 0.25).is_none());
    }

    #[test]
    fn proof17_sensor_invalid_refuses() {
        let nan_raw = vec![f32::NAN; 256];
        assert!(detect_sensor_defects(&nan_raw, 16, 16, BayerPattern::Rggb, 0.25).is_none());
        assert!(correct_sensor_defects(&nan_raw, 16, 16, BayerPattern::Rggb, 0.25).is_none());
        let over_raw = vec![2.0f32; 256];
        assert!(detect_sensor_defects(&over_raw, 16, 16, BayerPattern::Rggb, 0.25).is_none());
        assert!(correct_sensor_defects(&over_raw, 16, 16, BayerPattern::Rggb, 0.25).is_none());
        let clean = vec![0.5f32; 256];
        for t in [f32::NAN, f32::INFINITY, -1.0, 2.0] {
            assert!(
                detect_sensor_defects(&clean, 16, 16, BayerPattern::Rggb, t).is_none(),
                "threshold {t}"
            );
        }
        // Too small to audit: every pixel skipped is not "clean".
        assert!(
            detect_sensor_defects(&[1.0, 0.0, 0.0, 0.0], 2, 2, BayerPattern::Rggb, 0.25).is_none()
        );
        assert!(sensor_report(&flat(1, 1, 0xffff_ffff), 0.25).is_none());
    }
}
