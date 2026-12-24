//! Proof round 25: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-24):
//! - forged pub-field metadata must agree with the data it
//!   describes (spectral peaks, component maps, atlas
//!   padding, CMYK coverage, Laplacian residual, mip
//!   chains) instead of reporting a complete result for a
//!   different object;
//! - parameters and coordinates outside their documented
//!   range refuse (None / empty / NaN / zero sentinel /
//!   unmutated) instead of clamping, defaulting, wrapping
//!   or repairing into a different request (bin index,
//!   RANSAC iterations, noise coordinates, pattern domain,
//!   Delaunay coordinates, liquify canvas size, batch
//!   format/template spellings, flow colour scale, band
//!   spec fields, confusable thresholds);
//! - alpha is part of the colour: semi-transparent pixels
//!   must not answer as opaque (chromaticity/gamut,
//!   inverted height), and an alpha-only difference is a
//!   difference;
//! - finite-but-huge values must not overflow into
//!   inf/NaN/black false-ready results (HDR radiance,
//!   spectrum magnitude, contour geometry), and non-finite
//!   geometry refuses whole instead of summarising a
//!   subset.

#[cfg(test)]
mod tests {
    use crate::access::{chromaticity, confusable_pairs, in_gamut, ColorGamut, VisionDeficiency};
    use crate::analyze::{plan_batch, BatchInput, BatchOp};
    use crate::atlas::{manifest_text, parse_manifest, render_atlas, AtlasPlan, PlacedSprite};
    use crate::canvas::Canvas;
    use crate::cmyk::{halftone_plate, proof, separate, HalftoneMethod};
    use crate::contour::{point_in_polygon, polygon_signed_area, Contour};
    use crate::frequency::{
        frequency_filter, notch_filter, spectrum_canvas, BandKind, BandSpec, SpectralPeak, Spectrum,
    };
    use crate::fusion::{render_hdr, HdrImage};
    use crate::hough::{
        hough_lines_from_edges, line_segments, vanishing_point_ransac, EdgePoint, HoughLine,
    };
    use crate::optical_flow::{flow_to_canvas, FlowField};
    use crate::patchmatch::exemplar_inpaint;
    use crate::procedural::{
        gradient_noise, pattern_field, pattern_value, value_noise, worley, PatternKind, PatternSpec,
    };
    use crate::pyramid::{reconstruct_laplacian, sample_mip, LapLevel};
    use crate::register::{difference_canvas, subpixel_offset};
    use crate::segment::{
        colorize_labels, connected_components, ComponentMap, ComponentStats, Connectivity,
    };
    use crate::surface_maps::{height_field, HeightSource};
    use crate::triangulate::{delaunay, voronoi_cells, Triangulation};
    use crate::warp_mesh::{liquify, LiquifyBrush, MeshWarp};

    fn flat(w: u32, h: u32, px: u32) -> Canvas {
        Canvas::from_pixels(w, h, vec![px; (w * h) as usize]).unwrap()
    }

    // --- frequency ---

    #[test]
    fn proof25_bin_frequency_out_of_range_is_nan() {
        assert_eq!(Spectrum::bin_frequency(0, 8), 0.0);
        assert_eq!(Spectrum::bin_frequency(4, 8), 0.5);
        assert_eq!(Spectrum::bin_frequency(7, 8), -0.125);
        for (index, size) in [(8, 8), (100, 8), (0, 0), (1, 1), (usize::MAX, 8)] {
            assert!(
                Spectrum::bin_frequency(index, size).is_nan(),
                "bin {index}/{size} reported a frequency"
            );
        }
    }

    #[test]
    fn proof25_notch_forged_peak_metadata_refuses() {
        let c = flat(16, 16, 0xff80_8080);
        let good = SpectralPeak {
            x: 2,
            y: 0,
            fx: 0.125,
            fy: 0.0,
            magnitude: 1.0,
            period_px: 8.0,
        };
        assert!(notch_filter(&c, &[good], 2.0).is_some());
        for forged in [
            // Period does not match 1/|f|.
            SpectralPeak {
                period_px: 999.0,
                ..good
            },
            // DC is never a reported peak.
            SpectralPeak {
                x: 0,
                fx: 0.0,
                ..good
            },
            // A zero-magnitude peak is not a peak.
            SpectralPeak {
                magnitude: 0.0,
                ..good
            },
        ] {
            assert!(
                notch_filter(&c, &[forged], 2.0).is_none(),
                "forged peak {forged:?} notched"
            );
        }
    }

    #[test]
    fn proof25_spectrum_huge_and_forged_bins() {
        // Magnitude overflowed via re*re+im*im: the strongest
        // bin rendered black instead of white.
        let spectrum = Spectrum {
            width: 2,
            height: 1,
            source_width: 2,
            source_height: 1,
            bins: vec![(1.0e308, 1.0e308), (0.0, 0.0)],
        };
        let view = spectrum_canvas(&spectrum).unwrap();
        assert_eq!(view.pixels[1], 0xffff_ffff, "strongest bin not white");
        assert!(spectrum.magnitude(0, 0).is_finite());
        // A forged non-finite bin reads as no magnitude/phase,
        // not NaN propagated into reports.
        let forged = Spectrum {
            width: 1,
            height: 1,
            source_width: 1,
            source_height: 1,
            bins: vec![(f64::NAN, f64::INFINITY)],
        };
        assert_eq!(forged.magnitude(0, 0), 0.0);
        assert_eq!(forged.phase(0, 0), 0.0);
    }

    #[test]
    fn proof25_band_spec_irrelevant_cutoff_refuses() {
        // Constructors pin the unused cutoff (low-pass low=0,
        // high-pass high=1); a forged spec carrying a
        // different unused value is not the filter it claims.
        let forged = BandSpec {
            kind: BandKind::LowPass,
            low_cutoff: 1.5,
            high_cutoff: 0.5,
            order: 2,
            keep_dc: true,
        };
        assert_eq!(forged.transfer(0.5), 0.0);
        assert!(frequency_filter(&flat(4, 4, 0xff80_8080), &forged).is_none());
        let forged = BandSpec {
            kind: BandKind::HighPass,
            low_cutoff: 0.5,
            high_cutoff: 0.25,
            order: 2,
            keep_dc: false,
        };
        assert_eq!(forged.transfer(0.5), 0.0);
        assert!(BandSpec::low_pass(0.5).transfer(0.5) > 0.0);
        assert!(BandSpec::high_pass(0.5).transfer(0.5) > 0.0);
    }

    // --- fusion / optical flow ---

    #[test]
    fn proof25_hdr_tiny_radiance_not_black() {
        // The 1e-6 epsilon inside the log swamped radiance
        // far below it: log-average read ~1e-6 for a 1e-30
        // image and Reinhard rendered it black.
        let hdr = HdrImage {
            width: 1,
            height: 1,
            radiance: vec![1.0e-30, 1.0e-30, 1.0e-30],
        };
        let avg = hdr.log_average_luminance();
        assert!(avg > 0.0 && avg < 1.0e-20, "log-average {avg}");
        let out = render_hdr(&hdr, 0.18).unwrap();
        assert_ne!(out.pixels[0], 0xff00_0000, "tiny HDR rendered black");
        // Huge radiance still renders (weighted luminance
        // cannot overflow, but pin the end of the range).
        let hdr = HdrImage {
            width: 1,
            height: 1,
            radiance: vec![3.0e38, 3.0e38, 3.0e38],
        };
        assert!(hdr.log_average_luminance() > 1.0e38);
        assert_ne!(render_hdr(&hdr, 0.18).unwrap().pixels[0], 0xff00_0000);
    }

    #[test]
    fn proof25_flow_to_canvas_max_speed_refuses_nonfinite() {
        let flow = FlowField::zeros(2, 2).unwrap();
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            assert!(flow_to_canvas(&flow, bad).is_none(), "max_speed {bad}");
        }
        // Documented fallback: <= 0 uses the field maximum.
        assert!(flow_to_canvas(&flow, 0.0).is_some());
        assert!(flow_to_canvas(&flow, -1.0).is_some());
        assert!(flow_to_canvas(&flow, 1.0).is_some());
    }

    // --- register ---

    #[test]
    fn proof25_subpixel_centre_must_be_extremum() {
        // Centre is not the peak: a clamped-looking offset
        // was reported for a neighbourhood whose peak is a
        // neighbour.
        let (x, y) = subpixel_offset(&[0.0, 0.0, 0.0, 10.0, 0.0, 9.0, 0.0, 0.0, 0.0], true);
        assert!(x.is_nan() && y.is_nan(), "non-peak centre gave ({x}, {y})");
        let (x, y) = subpixel_offset(&[0.0, 0.0, 0.0, -10.0, 0.0, -9.0, 0.0, 0.0, 0.0], false);
        assert!(x.is_nan() && y.is_nan());
        // A genuine peak still fits.
        let (x, y) = subpixel_offset(&[0.0, 9.0, 0.0, 9.0, 10.0, 9.0, 0.0, 9.0, 0.0], true);
        assert!(x.abs() < 0.01 && y.abs() < 0.01);
    }

    #[test]
    fn proof25_difference_canvas_alpha_only_difference() {
        // Opaque black vs transparent black differ only in
        // alpha; the difference image reported identical.
        let out = difference_canvas(&flat(1, 1, 0xff00_0000), &flat(1, 1, 0), 1.0).unwrap();
        assert_ne!(out.pixels[0], 0xff00_0000, "alpha difference invisible");
        let same = difference_canvas(&flat(1, 1, 0x00ff_ffff), &flat(1, 1, 0), 1.0).unwrap();
        assert_eq!(same.pixels[0], 0xff00_0000);
    }

    // --- segment / atlas ---

    #[test]
    fn proof25_colorize_forged_component_map_refuses() {
        let forged = ComponentMap {
            width: 2,
            height: 1,
            labels: vec![5, 0],
            count: 0,
            components: Vec::new(),
        };
        assert!(colorize_labels(&forged).is_none());
        let forged = ComponentMap {
            width: 2,
            height: 1,
            labels: vec![1, 0],
            count: 1,
            components: vec![ComponentStats {
                id: 1,
                area: 2,
                bbox: (0, 0, 1, 0),
                centroid: (0.5, 0.0),
                perimeter: 4,
                mean_luma: 255.0,
                touches_border: true,
            }],
        };
        assert!(colorize_labels(&forged).is_none(), "area metadata forged");
        let real =
            connected_components(&flat(4, 4, 0xffff_ffff), 128, false, Connectivity::Four).unwrap();
        assert!(colorize_labels(&real).is_some());
    }

    #[test]
    fn proof25_atlas_padding_gap_is_part_of_the_claim() {
        // Padding 10 honoured at the edges but the two
        // sprites touch: the plan/manifest claim a padding
        // the packing does not have.
        let plan = AtlasPlan {
            width: 40,
            height: 30,
            padding: 10,
            placements: vec![
                PlacedSprite {
                    name: "a".into(),
                    x: 10,
                    y: 10,
                    width: 10,
                    height: 10,
                },
                PlacedSprite {
                    name: "b".into(),
                    x: 20,
                    y: 10,
                    width: 10,
                    height: 10,
                },
            ],
        };
        assert!(plan.utilization().is_nan());
        assert!(manifest_text(&plan).is_empty());
        let sprites = vec![
            ("a".to_string(), flat(10, 10, 0xffff_0000)),
            ("b".to_string(), flat(10, 10, 0xff00_ff00)),
        ];
        assert!(render_atlas(&sprites, &plan, 0).is_none());
        assert!(parse_manifest(
            "# crabby-atlas 1 40x30 padding=10\na 10 10 10 10\nb 20 10 10 10\n"
        )
        .is_err());
    }

    #[test]
    fn proof25_manifest_canonical_spelling_only() {
        let good = "# crabby-atlas 1 64x64 padding=4\na 4 4 8 8\n";
        assert!(parse_manifest(good).is_ok());
        for bad in [
            "# crabby-atlas 1 64x64 padding=4\na 4 4 8 8", // no final newline
            "# crabby-atlas 1 64x64 padding=4\r\na 4 4 8 8\r\n",
            "# crabby-atlas 1 64x64 padding=4\n\na 4 4 8 8\n",
            "# crabby-atlas 1 64x64 padding=4\na  4 4 8 8\n",
            "# crabby-atlas 1 64x64 padding=4\na\t4 4 8 8\n",
            " # crabby-atlas 1 64x64 padding=4\na 4 4 8 8\n",
            "# crabby-atlas 1 64x64 padding=4\na 4 4 8 8 \n",
        ] {
            assert!(parse_manifest(bad).is_err(), "manifest accepted {bad:?}");
        }
    }

    // --- hough ---

    #[test]
    fn proof25_hough_conflicting_duplicate_edges_refuse() {
        let e = EdgePoint {
            x: 10,
            y: 10,
            magnitude: 1.0,
            angle: 0.0,
        };
        let conflict = EdgePoint {
            magnitude: 2.0,
            angle: 1.0,
            ..e
        };
        // Exact duplicates dedupe (proof17); conflicting
        // reports for one pixel are forged evidence.
        assert!(hough_lines_from_edges(&[e, e], 64, 64, 180, 1, 8).is_some());
        assert!(hough_lines_from_edges(&[e, conflict], 64, 64, 180, 1, 8).is_none());
        let line = HoughLine {
            rho: 10.0,
            theta: 0.0,
            votes: 1,
        };
        assert!(line_segments(&[e, conflict], &line, 1.0, 10.0, 0.0).is_empty());
    }

    #[test]
    fn proof25_ransac_iterations_refuse_not_clamp() {
        let lines = [
            HoughLine {
                rho: 10.0,
                theta: 0.0,
                votes: 5,
            },
            HoughLine {
                rho: 12.0,
                theta: std::f32::consts::FRAC_PI_2,
                votes: 5,
            },
        ];
        assert!(vanishing_point_ransac(&lines, 1.0, 0, 7).is_none());
        assert!(vanishing_point_ransac(&lines, 1.0, 100_001, 7).is_none());
        assert!(vanishing_point_ransac(&lines, 1.0, 100, 7).is_some());
    }

    // --- procedural ---

    #[test]
    fn proof25_noise_coordinates_refuse_not_clamp() {
        assert_eq!(value_noise(1, 2.0e7, 0.0, None), 0.0);
        assert_eq!(value_noise(1, 0.0, -2.0e7, None), 0.0);
        assert_eq!(gradient_noise(1, 2.0e7, 0.0, None), 0.0);
        let w = worley(1, 2.0e6, 0.0, None);
        assert_eq!((w.f1, w.f2, w.cell_id), (0.0, 0.0, 0));
        // Pattern domain is u, v in 0..=1.
        let mut spec = PatternSpec::new(PatternKind::Checker, 1);
        spec.scale = 4.0;
        assert_eq!(pattern_value(&spec, 1.1, 0.4, 1.0), 0.0);
        assert_eq!(pattern_value(&spec, 0.1, -0.1, 1.0), 0.0);
        assert!(pattern_value(&spec, 0.1, 0.4, 1.0) > 0.0);
    }

    #[test]
    fn proof25_tileable_pattern_needs_integer_aspect() {
        // y is scaled by aspect but the lattice wraps at the
        // x period: a 2:1 canvas claimed seamless tiling
        // with a vertical seam.
        let mut spec = PatternSpec::new(PatternKind::Clouds, 3);
        spec.scale = 4.0;
        spec.tileable = true;
        assert!(pattern_field(&spec, 64, 32).is_none());
        assert!(pattern_field(&spec, 64, 64).is_some());
        assert!(pattern_field(&spec, 32, 64).is_some());
    }

    // --- triangulate ---

    #[test]
    fn proof25_delaunay_coordinates_refuse_not_clamp() {
        assert!(delaunay(&[(0.0, 0.0), (2.0e6, 0.0), (0.0, 10.0)]).is_none());
        assert!(delaunay(&[(0.0, 0.0), (0.0, -2.0e6), (10.0, 0.0)]).is_none());
        assert!(delaunay(&[(0.0, 0.0), (1.0e6, 0.0), (0.0, 10.0)]).is_some());
    }

    #[test]
    fn proof25_voronoi_duplicate_sites_and_huge_bounds_refuse() {
        let dup = Triangulation {
            points: vec![(0.0, 0.0), (0.0, 0.0), (10.0, 0.0)],
            triangles: Vec::new(),
        };
        assert!(voronoi_cells(&dup, (-5.0, -5.0, 15.0, 5.0)).is_empty());
        let tri = delaunay(&[(0.0, 0.0), (10.0, 0.0), (0.0, 10.0)]).unwrap();
        assert!(voronoi_cells(&tri, (-3.0e38, -3.0e38, 3.0e38, 3.0e38)).is_empty());
        assert_eq!(voronoi_cells(&tri, (-5.0, -5.0, 15.0, 15.0)).len(), 3);
    }

    // --- access ---

    #[test]
    fn proof25_chromaticity_semi_transparent_not_opaque() {
        // Alpha-1 red answered with the red primary's
        // chromaticity and in-gamut, as if opaque.
        assert_eq!(chromaticity(0x01ff_0000), (0.3127, 0.3290));
        assert!(!in_gamut(0x01ff_0000, ColorGamut::Srgb));
        assert!(!in_gamut(0x80ff_0000, ColorGamut::Srgb));
        assert!(in_gamut(0xffff_0000, ColorGamut::Srgb));
        assert!(chromaticity(0xffff_0000).0 > 0.6);
    }

    #[test]
    fn proof25_confusable_threshold_order_refuses() {
        // collapsed >= distinct: pairs that did not collapse
        // below the distinctness bar reported as confusable.
        let pair = [0xffff_0000, 0xff00_ff00];
        assert!(confusable_pairs(&pair, VisionDeficiency::Deuteranopia, 10.0, 200.0).is_empty());
        assert!(confusable_pairs(&pair, VisionDeficiency::Deuteranopia, 10.0, 10.0).is_empty());
    }

    // --- pyramid ---

    #[test]
    fn proof25_sample_mip_chain_longer_than_levels_refuses() {
        // 1x1 halves to 1x1, so a forged chain of repeated
        // 1x1 levels passed the halving check.
        let chain = vec![flat(1, 1, 0xffff_0000), flat(1, 1, 0xff00_00ff)];
        assert!(sample_mip(&chain, 0.5, 0.5, 1.0).is_none());
        let real = vec![flat(2, 2, 0xffff_0000), flat(1, 1, 0xffff_0000)];
        assert!(sample_mip(&real, 0.5, 0.5, 1.0).is_some());
    }

    #[test]
    fn proof25_reconstruct_residual_must_be_premultiplied() {
        // Residual planes are premultiplied [A,R,G,B]:
        // RGB past alpha (or with alpha 0) is forged and
        // was un-premultiplied into a fabricated colour.
        for planes in [
            [10.0, 255.0, 0.0, 0.0],
            [0.0, 10.0, 0.0, 0.0],
            [300.0, 0.0, 0.0, 0.0],
        ] {
            let levels = vec![LapLevel {
                width: 1,
                height: 1,
                planes: vec![planes],
            }];
            assert!(reconstruct_laplacian(&levels).is_none(), "{planes:?}");
        }
        let levels = vec![LapLevel {
            width: 1,
            height: 1,
            planes: vec![[255.0, 255.0, 0.0, 0.0]],
        }];
        assert_eq!(
            reconstruct_laplacian(&levels).unwrap().pixels[0],
            0xffff_0000
        );
    }

    // --- warp / contour ---

    #[test]
    fn proof25_liquify_canvas_size_refuses() {
        let mut mesh = MeshWarp::new(3, 3);
        let before = mesh.clone();
        let moved = liquify(
            &mut mesh,
            100_000,
            100,
            LiquifyBrush::Pinch,
            50_000.0,
            50.0,
            8_192.0,
            1.0,
            (0.0, 0.0),
        );
        assert_eq!(moved, 0);
        assert_eq!(mesh, before);
    }

    #[test]
    fn proof25_contour_nonfinite_geometry_refuses_whole() {
        assert!(polygon_signed_area(&[(0.0, 0.0), (10.0, 0.0), (f32::NAN, 10.0)]).is_nan());
        assert!(polygon_signed_area(&[(0.0, 0.0), (3.0e38, 0.0), (0.0, 3.0e38)]).is_nan());
        assert_eq!(
            polygon_signed_area(&[(0.0, 0.0), (10.0, 0.0), (10.0, 10.0), (0.0, 10.0)]),
            100.0
        );
        let square = [(0.0, 0.0), (10.0, 0.0), (10.0, 10.0), (f32::NAN, 10.0)];
        assert!(!point_in_polygon((5.0, 5.0), &square));
    }

    #[test]
    fn proof25_contour_huge_points_no_overflow() {
        let contour = Contour {
            points: vec![(3.0e38, 0.0), (3.0e38, 0.0)],
            closed: false,
        };
        let (cx, _) = contour.centroid().unwrap();
        assert!(cx.is_finite() && cx > 1.0e38, "centroid {cx}");
        let contour = Contour {
            points: vec![(-3.0e38, 0.0), (3.0e38, 0.0)],
            closed: false,
        };
        assert!(contour.length().is_nan(), "length {}", contour.length());
    }

    // --- analyze / surface / patchmatch / cmyk ---

    #[test]
    fn proof25_plan_batch_format_and_template_spellings_refuse() {
        let input = || BatchInput {
            name: "a.png".into(),
            width: 8,
            height: 8,
        };
        for format in ["..png", " png", "png ", "p\u{00f1}g", "."] {
            let plan = plan_batch(
                &[input()],
                &[BatchOp::Convert {
                    format: format.into(),
                }],
                "{name}",
            );
            assert_eq!(plan.failed, 1, "format {format:?} repaired");
        }
        let plan = plan_batch(
            &[input()],
            &[BatchOp::Convert {
                format: ".png".into(),
            }],
            "{name}",
        );
        assert_eq!(plan.ok, 1);
        let plan = plan_batch(&[input()], &[], "{name}-{index:003}");
        assert_eq!(plan.failed, 1, "non-canonical index pad repaired");
        let plan = plan_batch(&[input()], &[], "{name}-{index:03}");
        assert_eq!(plan.ok, 1);
        let plan = plan_batch(
            &[input()],
            &[BatchOp::ResizeFit {
                max_width: 100_000,
                max_height: 100_000,
            }],
            "{name}",
        );
        assert_eq!(plan.failed, 1, "resize-fit box past canvas cap");
    }

    #[test]
    fn proof25_height_field_invert_semi_transparent() {
        // Alpha-1 black inverted to the tallest surface.
        let field = height_field(&flat(1, 1, 0x0100_0000), HeightSource::Luma, true, 1.0).unwrap();
        assert!(field[0] < 0.01, "inverted alpha-1 height {}", field[0]);
        let field = height_field(&flat(1, 1, 0xff00_0000), HeightSource::Luma, true, 1.0).unwrap();
        assert_eq!(field[0], 1.0);
        let field = height_field(&flat(1, 1, 0xffff_ffff), HeightSource::Luma, true, 1.0).unwrap();
        assert_eq!(field[0], 0.0);
    }

    #[test]
    fn proof25_exemplar_hole_free_still_validates() {
        let mut canvas = flat(4, 4, 0xff80_8080);
        canvas.pixels[0] = 0x00ff_ffff;
        let hole = vec![false; 16];
        assert!(exemplar_inpaint(&canvas, &hole, 0).is_none());
        assert!(exemplar_inpaint(&canvas, &hole, 17).is_none());
        let out = exemplar_inpaint(&canvas, &hole, 2).unwrap();
        assert_eq!(out.pixels[0], 0, "alpha-0 stored RGB residue");
    }

    #[test]
    fn proof25_cmyk_proof_coverage_and_halftone_plate_honesty() {
        let mut sep = separate(&flat(2, 2, 0xffff_ffff), 1.0, 4.0).unwrap();
        assert!(proof(&sep).is_some());
        sep.coverage.mean = [99.0; 4];
        assert!(proof(&sep).is_none(), "forged coverage proofed");
        // A non-grey plate is not an ink plate; reading its
        // luma invented an ink amount.
        assert!(halftone_plate(
            &flat(8, 8, 0xffff_0000),
            4,
            0.0,
            HalftoneMethod::DispersedDot
        )
        .is_none());
        assert!(halftone_plate(
            &flat(8, 8, 0xff80_8080),
            4,
            0.0,
            HalftoneMethod::DispersedDot
        )
        .is_some());
    }
}
