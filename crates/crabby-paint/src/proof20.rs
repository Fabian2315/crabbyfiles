//! Proof round 20: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-19):
//! - the proof19 candidates: BezierFit `point_at`/`sample`
//!   clamps, `scaled_quant_table` quality clamp, zernike
//!   `max_order` clamp, `next_pow2` cap, MeshWarp forged
//!   energy/max-displacement reading as identity (0),
//!   DistanceField forged magnitudes;
//! - SVG style `!important`/CSS comments must not draw
//!   hidden art visible;
//! - fresh audit of analyze/access/fusion/pyramid/
//!   quantize/superpixels/atlas/palette: parameters are
//!   refused, not silently clamped, sanitised, truncated
//!   or defaulted into a different request, and forged
//!   pub-field structs are validated against producer
//!   invariants before reporting a complete-looking result.

#[cfg(test)]
mod tests {
    use crate::access::{confusable_pairs, daltonize_color, simulate_color, VisionDeficiency};
    use crate::analyze::{
        canny_edges, clahe, laplacian_edges, plan_batch, plan_poster, plan_print, BatchInput,
        BatchOp, EdgeMap, PaperSize, PrintFit,
    };
    use crate::atlas::{manifest_text, pack_sprites, AtlasPlan, PlacedSprite, SpriteSpec};
    use crate::canvas::Canvas;
    use crate::frequency::next_pow2;
    use crate::fusion::{
        exposure_weight_map, focus_measure, fuse_exposures, render_hdr, sigma_clipped_stack,
        FocusMeasure, FusionWeights, HdrImage,
    };
    use crate::leap14::{scaled_quant_table, JPEG_LUMA_QUANT};
    use crate::leap16::{BezierFit, DistanceField, MAX_POLYLINE_POINTS};
    use crate::leap17::{zernike_moments, MAX_ZERNIKE_ORDER};
    use crate::palette::extract_palette;
    use crate::pyramid::{
        detail_boost, gaussian_pyramid, laplacian_pyramid, max_levels, pyramid_blend, sample_mip,
    };
    use crate::quantize::{
        compare_quantizers, index_map, kmeans_palette, merge_close_colors, octree_palette,
        palette_quality, popularity_palette, sort_palette, PaletteSort,
    };
    use crate::superpixels::{merge_similar, region_grow, slic};
    use crate::svg::parse_svg;
    use crate::warp_mesh::MeshWarp;

    fn flat(w: u32, h: u32, px: u32) -> Canvas {
        Canvas::from_pixels(w, h, vec![px; (w * h) as usize]).unwrap()
    }
    fn scene() -> Canvas {
        let mut c = flat(16, 16, 0xff00_0000);
        for y in 0..16usize {
            for x in 8..16usize {
                c.pixels[y * 16 + x] = 0xffff_ffff;
            }
        }
        c
    }

    // --- SVG !important / comments ---
    #[test]
    fn proof20_svg_important_and_comments_hide() {
        let shapes = |style: &str| {
            parse_svg(&format!(
                "<svg viewBox=\"0 0 10 10\"><rect x=\"0\" y=\"0\" width=\"5\" height=\"5\" style=\"{style}\"/></svg>"
            ))
            .unwrap()
            .shapes
            .len()
        };
        for style in [
            "display:none !important",
            "display: none!important",
            "display:/**/none",
            "display:none/**/!important",
            "display/**/:none",
            "visibility:hidden !important",
            "visibility:collapse /*x*/ ! important",
            "clip-path:url(#c) !important",
        ] {
            assert_eq!(shapes(style), 0, "{style}");
        }
        // No-op values with !important/comments stay visible.
        for style in [
            "display:block !important",
            "visibility:visible !important",
            "clip-path:none !important",
            "clip-path:/**/none",
            "fill-rule:evenodd !important",
        ] {
            assert_eq!(shapes(style), 1, "{style}");
        }
        // Hidden group with !important hides its subtree.
        let doc = parse_svg(
            "<svg viewBox=\"0 0 10 10\"><g style=\"display:none !important\"><rect x=\"0\" y=\"0\" width=\"5\" height=\"5\"/></g></svg>",
        )
        .unwrap();
        assert_eq!(doc.shapes.len(), 0);
    }

    // --- proof19 candidates ---
    fn bezier() -> BezierFit {
        BezierFit {
            p0: (0.0, 0.0),
            p1: (1.0, 2.0),
            p2: (3.0, 2.0),
            p3: (4.0, 0.0),
            max_error: 0.0,
            rms_error: 0.0,
        }
    }
    #[test]
    fn proof20_bezier_point_at_refuses() {
        let f = bezier();
        assert_eq!(f.point_at(0.0), (0.0, 0.0));
        for t in [-0.1, 1.1, f32::NAN, f32::INFINITY] {
            let p = f.point_at(t);
            assert!(p.0.is_nan() && p.1.is_nan(), "t={t} -> {p:?}");
        }
        let mut forged = bezier();
        forged.p1 = (f32::NAN, 0.0);
        assert!(forged.point_at(0.5).0.is_nan());
        forged = bezier();
        forged.p2 = (2.0e6, 0.0);
        assert!(forged.point_at(0.5).0.is_nan());
        forged = bezier();
        forged.max_error = -1.0;
        assert!(forged.point_at(0.5).0.is_nan());
    }
    #[test]
    fn proof20_bezier_sample_refuses() {
        let f = bezier();
        assert_eq!(f.sample(2).len(), 2);
        for n in [0, 1, MAX_POLYLINE_POINTS + 1, usize::MAX] {
            assert!(f.sample(n).is_empty(), "count={n}");
        }
        let mut forged = bezier();
        forged.p0 = (f32::INFINITY, 0.0);
        assert!(forged.sample(4).is_empty());
    }
    #[test]
    fn proof20_scaled_quant_table_refuses() {
        assert!(scaled_quant_table(&JPEG_LUMA_QUANT, 50)
            .iter()
            .all(|&v| v >= 1));
        for q in [0, 101, u32::MAX] {
            assert_eq!(scaled_quant_table(&JPEG_LUMA_QUANT, q), [0u16; 64], "q={q}");
        }
        let mut base = JPEG_LUMA_QUANT;
        base[0] = 0;
        assert_eq!(scaled_quant_table(&base, 50), [0u16; 64]);
        base[0] = 256;
        assert_eq!(scaled_quant_table(&base, 50), [0u16; 64]);
    }
    #[test]
    fn proof20_zernike_order_refuses() {
        let mask = vec![true; 64];
        assert!(zernike_moments(&mask, 8, 8, MAX_ZERNIKE_ORDER).is_some());
        assert!(zernike_moments(&mask, 8, 8, MAX_ZERNIKE_ORDER + 1).is_none());
        assert!(zernike_moments(&mask, 8, 8, u32::MAX).is_none());
    }
    #[test]
    fn proof20_next_pow2_cap_refuses() {
        assert_eq!(next_pow2(1), 1);
        assert_eq!(next_pow2(1024), 1024);
        for n in [0, 1025, 2048, usize::MAX] {
            assert_eq!(next_pow2(n), 0, "n={n}");
        }
    }
    #[test]
    fn proof20_meshwarp_forged_energy_not_identity() {
        let forged = MeshWarp {
            cols: 2,
            rows: 2,
            displacements: vec![(f32::NAN, 0.0); 4],
        };
        assert!(forged.energy().is_nan());
        assert!(forged.max_displacement().is_nan());
        let d = forged.displacement_at(0.5, 0.5);
        assert!(d.0.is_nan() && d.1.is_nan());
        let identity = MeshWarp::new(2, 2);
        assert_eq!(identity.energy(), 0.0);
        assert_eq!(identity.max_displacement(), 0.0);
        // Canvas dims past the canvas cap: refusal sentinel,
        // not an empty "no folds" report (proof21).
        let mut folded = MeshWarp::new(2, 2);
        folded.set_point(1, 0, -100.0, 0.0);
        assert!(!folded.folded_cells(100, 100).is_empty());
        assert_eq!(
            folded.folded_cells(8193, 100),
            vec![(usize::MAX, usize::MAX)]
        );
        assert_eq!(
            folded.folded_cells(100, u32::MAX),
            vec![(usize::MAX, usize::MAX)]
        );
    }
    #[test]
    fn proof20_distance_field_forged_magnitude() {
        let huge = DistanceField {
            width: 2,
            height: 2,
            distances: vec![1.0e30; 4],
        };
        assert_eq!(huge.max_finite(), 0.0);
        assert_eq!(huge.mean_finite(), 0.0);
        assert!(huge.to_canvas(1.0).is_none());
        let neg_inf = DistanceField {
            width: 2,
            height: 2,
            distances: vec![f32::NEG_INFINITY; 4],
        };
        assert!(neg_inf.to_canvas(1.0).is_none());
        assert_eq!(neg_inf.max_finite(), 0.0);
        // Wider than a canvas: refused, not cast/truncated.
        let wide = DistanceField {
            width: 8193,
            height: 1,
            distances: vec![0.0; 8193],
        };
        assert!(wide.to_canvas(1.0).is_none());
    }

    // --- analyze ---
    #[test]
    fn proof20_clahe_params_refuse() {
        let c = scene();
        assert!(clahe(&c, 4, 4.0).is_some());
        for (tiles, clip) in [
            (0, 4.0),
            (33, 4.0),
            (17, 4.0), // more tiles than pixels per side
            (4, 0.5),
            (4, 65.0),
            (4, f32::NAN),
            (4, f32::INFINITY),
        ] {
            assert!(clahe(&c, tiles, clip).is_none(), "{tiles} {clip}");
        }
    }
    #[test]
    fn proof20_canny_params_refuse() {
        let c = scene();
        assert!(canny_edges(&c, 50.0, 150.0).is_some());
        for (lo, hi) in [
            (150.0, 50.0),
            (-1.0, 50.0),
            (50.0, 2041.0),
            (f32::NAN, 150.0),
            (50.0, f32::INFINITY),
        ] {
            assert!(canny_edges(&c, lo, hi).is_none(), "{lo} {hi}");
        }
        // Even a too-small image must not bless bad thresholds.
        assert!(canny_edges(&flat(2, 2, 0xff00_0000), f32::NAN, f32::NAN).is_none());
    }
    #[test]
    fn proof20_laplacian_threshold_refuses() {
        let c = scene();
        assert!(laplacian_edges(&c, 60.0).is_some());
        for t in [-1.0, 1021.0, f32::NAN, f32::INFINITY] {
            assert!(laplacian_edges(&c, t).is_none(), "{t}");
        }
    }
    #[test]
    fn proof20_edge_map_forged() {
        let good = EdgeMap {
            width: 2,
            height: 2,
            edges: vec![true, false, false, false],
            edge_count: 1,
            density: 0.25,
        };
        assert!(good.to_canvas(false).is_some());
        let mut bad = good.clone();
        bad.edge_count = 4;
        assert!(bad.to_canvas(false).is_none());
        bad = good.clone();
        bad.density = 1.0;
        assert!(bad.to_canvas(false).is_none());
        bad = good.clone();
        bad.density = f32::NAN;
        assert!(bad.to_canvas(false).is_none());
        bad = good;
        bad.edges = vec![true; 3];
        bad.edge_count = 3;
        bad.density = 0.75;
        assert!(bad.to_canvas(false).is_none());
    }
    #[test]
    fn proof20_plan_print_margin_refuses() {
        assert!(plan_print(100, 100, PaperSize::A4, false, 10.0, PrintFit::Fit).is_some());
        for m in [-1.0, 200.0, f32::NAN, f32::INFINITY] {
            assert!(
                plan_print(100, 100, PaperSize::A4, false, m, PrintFit::Fit).is_none(),
                "{m}"
            );
        }
    }
    #[test]
    fn proof20_plan_poster_params_refuse() {
        assert!(plan_poster(400, 300, PaperSize::A4, 10.0, 800.0, 10.0).is_some());
        for (margin, target, overlap) in [
            (f32::NAN, 800.0, 10.0),
            (-1.0, 800.0, 10.0),
            (200.0, 800.0, 10.0),
            (10.0, 100_001.0, 10.0),
            (10.0, 800.0, f32::NAN),
            (10.0, 800.0, -1.0),
            (10.0, 800.0, 500.0),
        ] {
            assert!(
                plan_poster(400, 300, PaperSize::A4, margin, target, overlap).is_none(),
                "{margin} {target} {overlap}"
            );
        }
    }
    #[test]
    fn proof20_batch_scale_factor_refuses() {
        let inputs = [BatchInput {
            name: "a.png".into(),
            width: 100,
            height: 100,
        }];
        for factor in [0.0, 0.001, 17.0, f32::NAN, f32::INFINITY] {
            let plan = plan_batch(&inputs, &[BatchOp::Scale { factor }], "{name}");
            assert_eq!(plan.ok, 0, "factor={factor}");
            assert!(plan.items[0].error.is_some());
        }
        // A valid factor whose result exceeds the canvas cap
        // is an error, not a clamped size.
        let big = [BatchInput {
            name: "a.png".into(),
            width: 4000,
            height: 100,
        }];
        let plan = plan_batch(&big, &[BatchOp::Scale { factor: 16.0 }], "{name}");
        assert_eq!(plan.ok, 0);
        assert!(plan.items[0].error.is_some());
    }

    // --- access ---
    #[test]
    fn proof20_simulate_daltonize_color_invalid() {
        for v in [-0.1, 1.1, f32::NAN, f32::INFINITY] {
            assert_eq!(
                simulate_color(0xffff_0000, VisionDeficiency::Protanopia, v),
                0,
                "{v}"
            );
            assert_eq!(
                daltonize_color(0xffff_0000, VisionDeficiency::Protanopia, v),
                0,
                "{v}"
            );
        }
        assert_eq!(
            simulate_color(0xffff_0000, VisionDeficiency::Protanopia, 0.0),
            0xffff_0000
        );
    }
    #[test]
    fn proof20_confusable_thresholds_refuse() {
        let colors = [0xffff_0000, 0xff00_ff00];
        // Inverted / absurd thresholds: empty refusal, even
        // though distinct=0/collapsed=huge would match pairs.
        assert!(confusable_pairs(&colors, VisionDeficiency::Protanopia, 0.0, 1000.0).is_empty());
        assert!(confusable_pairs(&colors, VisionDeficiency::Protanopia, 1000.0, 5.0).is_empty());
    }

    // --- fusion ---
    #[test]
    fn proof20_fusion_weights_refuse() {
        let c = scene();
        for w in [
            FusionWeights {
                contrast: -1.0,
                saturation: 1.0,
                exposedness: 1.0,
            },
            FusionWeights {
                contrast: 9.0,
                saturation: 1.0,
                exposedness: 1.0,
            },
            FusionWeights {
                contrast: f32::NAN,
                saturation: 1.0,
                exposedness: 1.0,
            },
            FusionWeights {
                contrast: 1.0,
                saturation: f32::INFINITY,
                exposedness: 1.0,
            },
        ] {
            assert!(exposure_weight_map(&c, w).is_none(), "{w:?}");
            assert!(fuse_exposures(&[c.clone(), c.clone()], w).is_none());
            // Even a single frame must not bless bad weights.
            assert!(fuse_exposures(&[c.clone()], w).is_none());
        }
        assert!(exposure_weight_map(&c, FusionWeights::default()).is_some());
    }
    #[test]
    fn proof20_focus_smooth_radius_refuses() {
        let c = scene();
        assert!(focus_measure(&c, FocusMeasure::Tenengrad, 16).is_some());
        assert!(focus_measure(&c, FocusMeasure::Tenengrad, 17).is_none());
        assert!(focus_measure(&c, FocusMeasure::Tenengrad, u32::MAX).is_none());
    }
    #[test]
    fn proof20_hdr_key_and_forged_stats() {
        let hdr = HdrImage {
            width: 2,
            height: 2,
            radiance: vec![0.5; 12],
        };
        assert!(render_hdr(&hdr, 0.18).is_some());
        for key in [0.001, 4.1, 100.0] {
            assert!(render_hdr(&hdr, key).is_none(), "{key}");
        }
        // Forged geometry / radiance: statistics are NaN,
        // not a subset average or a fabricated max.
        let forged = HdrImage {
            width: 4,
            height: 4,
            radiance: vec![0.5, -1.0, f32::NAN],
        };
        assert!(forged.log_average_luminance().is_nan());
        assert!(forged.max_radiance().is_nan());
        let neg = HdrImage {
            width: 1,
            height: 1,
            radiance: vec![-1.0, 0.5, 0.5],
        };
        assert!(neg.log_average_luminance().is_nan());
        assert!(neg.max_radiance().is_nan());
    }
    #[test]
    fn proof20_sigma_k_refuses() {
        let frames = [scene(), scene()];
        assert!(sigma_clipped_stack(&frames, 1.5).is_some());
        for k in [0.1, 10.1, 100.0] {
            assert!(sigma_clipped_stack(&frames, k).is_none(), "{k}");
        }
    }

    // --- pyramid ---
    #[test]
    fn proof20_pyramid_levels_and_gain_refuse() {
        let c = scene();
        assert!(gaussian_pyramid(&c, 4).is_some());
        for levels in [0, 6, 100, usize::MAX] {
            assert!(gaussian_pyramid(&c, levels).is_none(), "{levels}");
            assert!(laplacian_pyramid(&c, levels).is_none(), "{levels}");
            assert!(pyramid_blend(&c, &c, &c, levels).is_none(), "{levels}");
        }
        for gain in [-1.0, 4.1, f32::NAN, f32::INFINITY] {
            assert!(detail_boost(&c, 3, gain).is_none(), "{gain}");
        }
        assert!(detail_boost(&c, 3, 1.0).is_some());
    }
    #[test]
    fn proof20_sample_mip_params_and_forged_chain() {
        let chain = gaussian_pyramid(&scene(), 3).unwrap();
        assert!(sample_mip(&chain, 0.5, 0.5, 1.0).is_some());
        for (u, v, level) in [
            (-0.1, 0.5, 0.0),
            (0.5, 1.1, 0.0),
            (0.5, 0.5, -1.0),
            (0.5, 0.5, 3.0),
            (f32::NAN, 0.5, 0.0),
            (0.5, 0.5, f32::INFINITY),
        ] {
            assert!(sample_mip(&chain, u, v, level).is_none(), "{u} {v} {level}");
        }
        // Forged chain: levels that do not halve.
        let forged = vec![scene(), scene()];
        assert!(sample_mip(&forged, 0.5, 0.5, 0.5).is_none());
    }
    #[test]
    fn proof20_max_levels_invalid_dims() {
        assert_eq!(max_levels(16, 16), 5);
        assert_eq!(max_levels(0, 16), 0);
        assert_eq!(max_levels(16, 0), 0);
        assert_eq!(max_levels(8193, 16), 0);
        assert_eq!(max_levels(u32::MAX, u32::MAX), 0);
    }

    // --- quantize / palette ---
    #[test]
    fn proof20_kmeans_params_refuse() {
        let c = scene();
        assert!(kmeans_palette(&c, 2, 42, 32).is_some());
        for (k, iters) in [(0, 32), (257, 32), (2, 0), (2, 101), (2, usize::MAX)] {
            assert!(kmeans_palette(&c, k, 42, iters).is_none(), "{k} {iters}");
        }
    }
    #[test]
    fn proof20_octree_popularity_k_refuses() {
        let c = scene();
        for k in [0, 257, usize::MAX] {
            assert!(octree_palette(&c, k).is_none(), "{k}");
            assert!(popularity_palette(&c, k).is_none(), "{k}");
        }
        assert!(octree_palette(&c, 2).is_some());
        assert!(popularity_palette(&c, 2).is_some());
    }
    #[test]
    fn proof20_merge_close_and_sort_refuse() {
        let palette = [0xffff_0000, 0xfffe_0000, 0xff00_ff00];
        for t in [-1.0, 101.0, f32::NAN, f32::INFINITY] {
            assert!(merge_close_colors(&palette, t).is_empty(), "{t}");
        }
        let over: Vec<u32> = (0..1025).map(|i| 0xff00_0000 | i).collect();
        assert!(merge_close_colors(&over, 1.0).is_empty());
        let over_sort: Vec<u32> = (0..4097).map(|i| 0xff00_0000 | i).collect();
        assert!(sort_palette(&over_sort, PaletteSort::Value).is_empty());
        assert_eq!(sort_palette(&palette, PaletteSort::Value).len(), 3);
    }
    #[test]
    fn proof20_palette_over_cap_refuses() {
        let c = scene();
        let over: Vec<u32> = (0..257).map(|i| 0xff00_0000 | i).collect();
        assert!(palette_quality(&c, &over).is_none());
        assert!(index_map(&c, &over).is_none());
        assert!(palette_quality(&c, &over[..2]).is_some());
    }
    #[test]
    fn proof20_compare_quantizers_invalid_k() {
        let c = scene();
        for k in [0, 257] {
            let cmp = compare_quantizers(&c, k, 42);
            assert!(cmp.kmeans.is_none(), "{k}");
            assert!(cmp.octree.is_none(), "{k}");
            assert!(cmp.popularity.is_none(), "{k}");
            assert!(cmp.median_cut.is_none(), "{k}");
        }
    }
    #[test]
    fn proof20_extract_palette_max_colors_refuses() {
        let c = scene();
        assert!(!extract_palette(&c, 4).colors.is_empty());
        for k in [0, 257, usize::MAX] {
            assert!(extract_palette(&c, k).colors.is_empty(), "{k}");
        }
    }

    // --- superpixels ---
    #[test]
    fn proof20_slic_params_refuse() {
        let c = scene();
        assert!(slic(&c, 4, 10.0, 10).is_some());
        for (k, comp, iters) in [
            (0, 10.0, 10),
            (100_000, 10.0, 10),
            (4, 0.01, 10),
            (4, 101.0, 10),
            (4, f32::NAN, 10),
            (4, 10.0, 0),
            (4, 10.0, 1000),
        ] {
            assert!(slic(&c, k, comp, iters).is_none(), "{k} {comp} {iters}");
        }
    }
    #[test]
    fn proof20_merge_similar_and_region_grow_threshold() {
        let c = scene();
        let map = slic(&c, 4, 10.0, 10).unwrap();
        for t in [-1.0, 443.0, f32::NAN, f32::INFINITY] {
            let merged = merge_similar(&map, t);
            assert_eq!(merged.region_count(), 0, "{t}");
            assert!(merged.labels.is_empty());
            assert!(region_grow(&c, 0, 0, t, false).is_none(), "{t}");
        }
        assert!(region_grow(&c, 0, 0, 10.0, false).is_some());
    }

    // --- atlas ---
    #[test]
    fn proof20_atlas_padding_and_forged_plan() {
        let specs = [SpriteSpec {
            name: "a".into(),
            width: 4,
            height: 4,
        }];
        assert!(pack_sprites(&specs, 64, 64, 257, false).is_err());
        assert!(pack_sprites(&specs, 64, 64, u32::MAX, false).is_err());
        let plan = pack_sprites(&specs, 64, 64, 1, false).unwrap();
        assert!(plan.utilization() > 0.0 && plan.utilization() <= 1.0);
        assert!(!manifest_text(&plan).is_empty());
        // Forged overlapping / out-of-sheet placements.
        let forged = AtlasPlan {
            width: 8,
            height: 8,
            padding: 0,
            placements: vec![
                PlacedSprite {
                    name: "a".into(),
                    x: 0,
                    y: 0,
                    width: 8,
                    height: 8,
                },
                PlacedSprite {
                    name: "a".into(),
                    x: 0,
                    y: 0,
                    width: 8,
                    height: 8,
                },
            ],
        };
        assert!(forged.utilization().is_nan());
        assert!(forged.placement("a").is_none());
        assert!(manifest_text(&forged).is_empty());
        let outside = AtlasPlan {
            width: 8,
            height: 8,
            padding: 0,
            placements: vec![PlacedSprite {
                name: "a".into(),
                x: 100,
                y: 0,
                width: 4,
                height: 4,
            }],
        };
        assert!(outside.utilization().is_nan());
        assert!(manifest_text(&outside).is_empty());
    }
}
