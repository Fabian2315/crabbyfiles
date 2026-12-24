//! Proof round 4: hostile-input / false-ready depth over
//! surfaces earlier rounds did not cover — superpixels,
//! PatchMatch, mesh-warp text, surface maps, restoration,
//! optical flow, registration, contours, procedural fields,
//! watershed, pro-tools paths/dither/frames/tiling, and the
//! text tool's candidate/entry handling.
//!
//! Invariants pinned here:
//! - no panics on hand-built pub-field structs, extreme
//!   dimensions that `Canvas::new` would silently clamp, or
//!   extreme parsed numbers;
//! - alpha-0 (and near-0) stored RGB never influences a
//!   visible result, a match score, or a diff;
//! - work caps are product budgets, not per-factor caps;
//! - a reported success actually did the work (no phantom
//!   touched pixels, no seamless claim on an unblended axis,
//!   no perfect correlation for a flat-vs-textured pair).

#[cfg(test)]
mod tests {
    use crate::canvas::Canvas;
    use crate::contour::{canvas_contours, luma_field};
    use crate::document::TextObject;
    use crate::imaging::{delta_e_2000, wand_report, FillMetric, Lab};
    use crate::optical_flow::{interpolate_frames, warp_by_flow, FlowField};
    use crate::paint_ops::{gradient_color, gradient_fill, GradientKind};
    use crate::patchmatch::{reconstruct, synthesize_texture, Nnf};
    use crate::pro_tools::{
        frame_diff, is_seamless, make_seamless, path_length, quantize_dithered, DitherMethod,
    };
    use crate::procedural::{field_stats, normalize_field, MAX_PROCEDURAL_PIXELS};
    use crate::raster::wu_line;
    use crate::register::{align_translation, template_match, MatchMetric};
    use crate::restore::{convolve_psf, Psf};
    use crate::studio::smudge_stroke;
    use crate::superpixels::{superpixel_mean_canvas, watershed, SuperpixelCenter, SuperpixelMap};
    use crate::surface_maps::ambient_occlusion;
    use crate::text_layout::{
        hit_test, layout_block, measure_text, monospace_advance, wrap_greedy, BlockLayout,
        BlockSpec, LineBox, PlacedLine, WrapOptions,
    };
    use crate::text_tool::{entry_from_object, rasterize_entry, CandidateList, TextEntry};
    use crate::vector_path::{boolean_mask, BoolOp, FillRule, PathNode, VectorPath};
    use crate::warp_mesh::MeshWarp;

    fn canvas(w: u32, h: u32, pixels: Vec<u32>) -> Canvas {
        Canvas::from_pixels(w, h, pixels).expect("test canvas")
    }

    // --- wide hand-built geometry vs Canvas::new clamping -------

    #[test]
    fn wide_superpixel_map_refused_not_panic() {
        // 16384x256 = 4,194,304 labels: passes the pixel cap,
        // but Canvas::new clamps width to 8192, so indexing the
        // clamped buffer by label index panicked.
        let map = SuperpixelMap {
            width: 16_384,
            height: 256,
            labels: vec![0; 16_384 * 256],
            centers: vec![SuperpixelCenter {
                x: 0.0,
                y: 0.0,
                color: 0xffff_0000,
                count: 16_384 * 256,
            }],
        };
        assert!(superpixel_mean_canvas(&map).is_none());
    }

    #[test]
    fn wide_nnf_and_synthesis_refused_not_panic_or_shrunk() {
        let source = canvas(1, 1, vec![0xff20_4060]);
        let n = 16_384usize * 64;
        let nnf = Nnf {
            target_width: 16_384,
            target_height: 64,
            source_width: 1,
            source_height: 1,
            radius: 0,
            matches: vec![(0, 0); n],
            distances: vec![0.0; n],
        };
        assert!(reconstruct(&source, &nnf).is_none());
        // Requested 16384 wide must not silently come back 8192.
        assert!(synthesize_texture(&source, 16_384, 64, 0, 1, 7).is_none());
    }

    #[test]
    fn mesh_text_i64_min_refused_not_panic_or_cap_bypass() {
        let text = "crabby-mesh-warp 1\n2 2\n-9223372036854775808 0\n0 0\n0 0\n0 0\n";
        assert!(MeshWarp::from_text(text).is_none());
        let text = "crabby-mesh-warp 1\n2 2\n0 -9223372036854775808\n0 0\n0 0\n0 0\n";
        assert!(MeshWarp::from_text(text).is_none());
    }

    // --- product work budgets -----------------------------------

    #[test]
    fn ambient_occlusion_product_budget() {
        // 512x512 at radius 64 is 512*512*8*64 = 134M horizon
        // samples; each factor is individually in cap.
        let field = vec![0.5f32; 512 * 512];
        assert!(ambient_occlusion(&field, 512, 512, 64, 1.0).is_none());
        // A modest field/radius still works.
        let small = vec![0.5f32; 64 * 64];
        assert!(ambient_occlusion(&small, 64, 64, 8, 1.0).is_some());
    }

    // --- alpha honesty ------------------------------------------

    #[test]
    fn restore_transparent_rgb_does_not_bleed() {
        let c = canvas(3, 1, vec![0xff00_0000, 0x00ff_ffff, 0xff00_0000]);
        let out = convolve_psf(&c, &Psf::box_psf(3).expect("psf")).expect("convolve");
        assert_eq!(out.pixels[0], 0xff00_0000, "left neighbour tinted");
        assert_eq!(out.pixels[2], 0xff00_0000, "right neighbour tinted");
        assert_eq!(out.pixels[1] >> 24, 0);
        assert_eq!(out.pixels[1] & 0x00ff_ffff, 0, "alpha-0 output canonical");
    }

    #[test]
    fn flow_warp_premultiplied_and_forged_field_refused() {
        let c = canvas(2, 1, vec![0xff00_0000, 0x00ff_ffff]);
        let flow = FlowField {
            width: 2,
            height: 1,
            u: vec![-0.5, 0.0],
            v: vec![0.0, 0.0],
        };
        let out = warp_by_flow(&c, &flow, 1.0).expect("warp");
        // Halfway between opaque black and transparent white:
        // alpha ~128, RGB 0 — not a grey halo.
        assert_eq!(
            out.pixels[0] & 0x00ff_ffff,
            0,
            "halo {:#010x}",
            out.pixels[0]
        );
        let a = out.pixels[0] >> 24;
        assert!((127..=129).contains(&a), "alpha {a}");

        let forged = FlowField {
            width: 2,
            height: 2,
            u: vec![],
            v: vec![],
        };
        let c2 = canvas(2, 2, vec![0xff00_0000; 4]);
        assert!(warp_by_flow(&c2, &forged, 1.0).is_none());
        assert!(interpolate_frames(&c2, &c2, &forged, 0.5).is_none());
        let short = FlowField {
            width: 2,
            height: 2,
            u: vec![0.0; 4],
            v: vec![0.0; 3],
        };
        assert!(warp_by_flow(&c2, &short, 1.0).is_none());
    }

    #[test]
    fn contour_luma_ignores_transparent_rgb() {
        let mut pixels = vec![0xff00_0000; 25];
        pixels[12] = 0x00ff_ffff;
        let c = canvas(5, 5, pixels);
        let field = luma_field(&c).expect("field");
        assert_eq!(field[12], 0.0);
        assert!(canvas_contours(&c, 0.5).expect("contours").is_empty());
    }

    #[test]
    fn frame_diff_ignores_transparent_rgb() {
        let a = canvas(1, 1, vec![0x00ff_0000]);
        let b = canvas(1, 1, vec![0x0000_0000]);
        let d = frame_diff(&a, &b).expect("diff");
        assert_eq!(d.changed_pixels, 0);
        assert_eq!(d.bounds, None);
        assert_eq!(d.mean_abs_delta, 0.0);
    }

    #[test]
    fn dither_near_transparent_residual_scaled_by_alpha() {
        let palette = [0xff00_0000, 0xffff_ffff];
        for first in [0x0080_8080u32, 0x0180_8080] {
            let mut c = canvas(2, 1, vec![first, 0xff8c_8c8c]);
            quantize_dithered(&mut c, &palette, DitherMethod::Atkinson, 1.0, false);
            assert_eq!(
                c.pixels[1],
                0xffff_ffff,
                "alpha {:#04x} flipped opaque neighbour",
                first >> 24
            );
        }
    }

    // --- registration honesty -----------------------------------

    #[test]
    fn flat_vs_textured_is_not_perfect_correlation() {
        // Checkerboard luma 0/254 (mean 127) vs flat 127.
        let mut pixels = Vec::new();
        for y in 0..16u32 {
            for x in 0..16u32 {
                let v = if (x + y) % 2 == 0 { 0 } else { 254 };
                pixels.push(0xff00_0000 | (v << 16) | (v << 8) | v);
            }
        }
        let reference = canvas(16, 16, pixels);
        let flat = Canvas::new(16, 16, 0xff7f_7f7f);
        let al = align_translation(&reference, &flat, 4).expect("alignment");
        assert!(al.score < 0.1, "flat-vs-textured score {}", al.score);
        // Flat template must not perfectly match textured patch.
        let tpl = Canvas::new(4, 4, 0xff7f_7f7f);
        let m = template_match(&reference, &tpl, MatchMetric::Ncc).expect("match");
        assert!(m.score < 0.1, "flat template score {}", m.score);
        // Both flat and equal still correlates perfectly.
        let al2 = align_translation(&flat, &flat, 2).expect("flat alignment");
        assert!(al2.score > 0.99, "identical flats score {}", al2.score);
    }

    // --- procedural / watershed ---------------------------------

    #[test]
    fn normalize_field_refuses_over_cap_instead_of_prefix_stats() {
        let mut field = vec![0.0f32; MAX_PROCEDURAL_PIXELS as usize + 1];
        field[1] = 1.0;
        let last = field.len() - 1;
        field[last] = 100.0;
        assert!(field_stats(&field).is_none());
        assert!(normalize_field(&mut field).is_none());
        assert_eq!(field[last], 100.0, "refused field left untouched");
    }

    #[test]
    fn watershed_max_label_seed_survives() {
        let c = Canvas::new(3, 1, 0xff80_8080);
        let labels = watershed(&c, &[(0, 0, u32::MAX), (2, 0, 1)]).expect("watershed");
        assert_eq!(labels[0], u32::MAX);
        assert_eq!(labels[2], 1);
    }

    // --- pro-tools honesty --------------------------------------

    #[test]
    fn path_length_does_not_join_across_non_finite() {
        // Proof22: an invalid path has no honest length at
        // all (NaN), rather than a partial sum that joins or
        // silently drops segments.
        assert!(path_length(&[(0.0, 0.0), (f32::NAN, 0.0), (3.0, 4.0)]).is_nan());
        assert!(path_length(&[(0.0, 0.0), (3.0, 4.0), (f32::INFINITY, 0.0), (0.0, 0.0)]).is_nan());
    }

    #[test]
    fn make_seamless_single_axis_actually_blends() {
        // 1x8 vertical gradient: only the row axis can blend.
        let pixels: Vec<u32> = (0..8u32)
            .map(|y| {
                let v = y * 255 / 7;
                0xff00_0000 | (v << 16) | (v << 8) | v
            })
            .collect();
        let mut c = canvas(1, 8, pixels);
        assert!(make_seamless(&mut c, 4));
        assert!(is_seamless(&c, 1.0), "claimed seamless but seam remains");
        // And the transposed case.
        let pixels: Vec<u32> = (0..8u32)
            .map(|x| {
                let v = x * 255 / 7;
                0xff00_0000 | (v << 16) | (v << 8) | v
            })
            .collect();
        let mut c = canvas(8, 1, pixels);
        assert!(make_seamless(&mut c, 4));
        assert!(is_seamless(&c, 1.0));
    }

    // --- text tool ----------------------------------------------

    #[test]
    fn candidate_list_huge_page_size_no_overflow() {
        let list = CandidateList::new(vec!["A".into(), "B".into()], 0, 1, usize::MAX);
        assert_eq!(list.page().len(), 2);
        assert!(list
            .page()
            .iter()
            .any(|(i, _, sel)| *i == list.selected && *sel));
    }

    #[test]
    fn rasterize_entry_inconsistent_canvas_touches_nothing() {
        let font = crabby_text::load_ui_font().expect("UI font loads");
        let mut c = Canvas {
            width: 320,
            height: 160,
            pixels: vec![0xffff_ffff],
        };
        let mut entry = TextEntry::new(20.0, 20.0, 48.0, false, 0xff00_0000);
        entry.insert("Crabby");
        assert_eq!(rasterize_entry(&mut c, &font, &entry), 0);
        assert_eq!(c.pixels, vec![0xffff_ffff]);
    }

    #[test]
    fn entry_from_object_family_capped() {
        let obj = TextObject {
            id: 1,
            x: 0.0,
            y: 0.0,
            text: "hi".into(),
            size: 32.0,
            bold: false,
            color: 0xff00_0000,
            family: "x".repeat(10_000),
            width: 10.0,
            height: 10.0,
            raster_origin_x: 0,
            raster_origin_y: 0,
            raster: Canvas::new(1, 1, 0),
        };
        let entry = entry_from_object(&obj);
        assert!(
            entry.family.len() <= 256,
            "family {} bytes",
            entry.family.len()
        );
    }

    // --- paint_ops / raster / vector ----------------------------

    #[test]
    fn gradient_fill_inconsistent_canvas_and_alpha_stops() {
        let mut c = Canvas {
            width: 2,
            height: 2,
            pixels: vec![],
        };
        assert_eq!(
            gradient_fill(
                &mut c,
                None,
                &[(0.0, 0xff00_0000)],
                GradientKind::Linear { angle_deg: 0.0 },
            ),
            0
        );
        assert!(c.pixels.is_empty());
        // Transparent red stop contributes nothing at midpoint.
        assert_eq!(
            gradient_color(&[(0.0, 0x00ff_0000), (1.0, 0xff00_00ff)], 0.5),
            0x8000_00ff
        );
        assert_eq!(
            gradient_color(&[(0.0, 0x00ff_0000), (1.0, 0x0000_ff00)], 0.5),
            0
        );
    }

    #[test]
    fn wu_line_negative_coordinates_coverage() {
        let pts = wu_line(0.0, -0.5, 10.0, -0.5);
        for x in 2..8 {
            let cov: f32 = pts.iter().filter(|p| p.0 == x).map(|p| p.2).sum();
            assert!((cov - 1.0).abs() < 0.01, "column {x} coverage {cov}");
            assert!(pts
                .iter()
                .any(|p| p.0 == x && p.1 == 0 && (p.2 - 0.5).abs() < 0.01));
            assert!(pts
                .iter()
                .any(|p| p.0 == x && p.1 == -1 && (p.2 - 0.5).abs() < 0.01));
        }
    }

    #[test]
    fn flatten_max_path_not_truncated_and_boolean_budget() {
        let mut path = VectorPath::new(false);
        path.nodes = (0..4096)
            .map(|i| PathNode::corner((i as f32, 0.0)))
            .collect();
        assert!(
            (path.length() - 4095.0).abs() < 1.0,
            "length {}",
            path.length()
        );
        // Boolean work budget: 256x256 grid against paths that
        // flatten to hundreds of points is over budget.
        let ring = |r: f32| {
            let mut p = VectorPath::new(true);
            p.nodes = (0..64)
                .map(|i| {
                    let t = i as f32 / 64.0 * std::f32::consts::TAU;
                    PathNode::corner((128.0 + r * t.cos(), 128.0 + r * t.sin()))
                })
                .collect();
            p
        };
        assert!(boolean_mask(
            &ring(100.0),
            &ring(50.0),
            BoolOp::Union,
            256,
            256,
            FillRule::EvenOdd
        )
        .is_none());
        // Small grid still works.
        assert!(boolean_mask(
            &ring(100.0),
            &ring(50.0),
            BoolOp::Union,
            32,
            32,
            FillRule::EvenOdd
        )
        .is_some());
    }

    // --- imaging / studio ---------------------------------------

    #[test]
    fn delta_e_huge_lab_not_zero_and_wand_alpha() {
        let d = delta_e_2000(
            Lab {
                l: 50.0,
                a: 3e38,
                b: 3e38,
            },
            Lab {
                l: 50.0,
                a: -3e38,
                b: -3e38,
            },
        );
        assert!(d > 100.0 || d.is_infinite(), "delta_e {d}");
        let same = Lab {
            l: 50.0,
            a: 10.0,
            b: -10.0,
        };
        assert_eq!(delta_e_2000(same, same), 0.0);

        let c = canvas(2, 1, vec![0x00ff_0000, 0x0000_00ff]);
        let r = wand_report(&c, 0, 0, 0, FillMetric::Chebyshev, true).expect("wand");
        assert_eq!(r.matched, 2);
        assert_eq!(r.mean_color, 0);
    }

    #[test]
    fn smudge_stroke_total_stamp_budget() {
        let mut c = Canvas::new(8192, 1, 0xff80_8080);
        let points: Vec<(f32, f32)> = (0..200)
            .map(|i| {
                if i % 2 == 0 {
                    (0.0, 0.0)
                } else {
                    (8191.0, 0.0)
                }
            })
            .collect();
        let stamps = smudge_stroke(&mut c, &points, 0.5, 0.5, 0.5);
        assert!(stamps <= 262_144, "stamps {stamps}");
    }

    // --- text layout --------------------------------------------

    #[test]
    fn text_layout_spacing_crlf_truncation_hit() {
        let advance = |_: char| 10.0f32;
        let mut opts = WrapOptions::new(50.0);
        opts.letter_spacing = 100.0;
        assert_eq!(measure_text("a b", &advance, 100.0), 230.0);
        let lines = wrap_greedy("a b", opts, &advance);
        assert_eq!(lines.len(), 2, "letter-spacing around space ignored");

        let lines = wrap_greedy("abc\r\n\r\ndef", WrapOptions::new(320.0), &advance);
        let starts: Vec<usize> = lines.iter().map(|l| l.start_char).collect();
        assert_eq!(starts, vec![0, 5, 7]);

        let layout = layout_block(
            &"a\n".repeat(20_000),
            BlockSpec::new(320.0, 16.0),
            &monospace_advance(16.0),
        );
        assert!(layout.truncated, "wrapper cap cut lines silently");

        let forged = BlockLayout {
            lines: vec![PlacedLine {
                line: LineBox {
                    text: "a".into(),
                    width: 10.0,
                    start_char: usize::MAX,
                    paragraph_end: true,
                    split_fragment: false,
                },
                x_offset: 0.0,
                baseline_y: 0.0,
                gap_stretch: 0.0,
            }],
            width: 10.0,
            height: 16.0,
            line_height: 16.0,
            truncated: false,
        };
        // Forged start_char refuses as 0 (proof19), not a
        // click mapped to usize::MAX.
        assert_eq!(hit_test(&forged, 100.0, 0.0, &advance), 0);
    }
}
