//! Proof round 16: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-15):
//! - producers refuse parameters they cannot honour
//!   instead of silently clamping/sanitising them into a
//!   different request (Poisson-disk canvas radii, GrabCut
//!   gamma/iterations, spectral peak/notch parameters);
//! - truncated/sampled inputs are not reported as the
//!   whole input (convex hulls over their caps);
//! - finite inputs do not yield infinite/false-finite
//!   outputs reported as success (FFT overflow, spectrum
//!   magnitude, polygon area past f32 range);
//! - scale disparity does not flush representable results
//!   (homography apply with entries ~1e308 apart);
//! - work products are charged before the materialisation
//!   they bound (deterministic L-system visits, matching
//!   the stochastic expander's budget).

#[cfg(test)]
mod tests {
    use crate::canvas::Canvas;
    use crate::frequency::{
        detect_spectral_peaks, fft_1d, notch_filter, spectrum_of_canvas, SpectralPeak, Spectrum,
        MAX_SPECTRAL_PEAKS,
    };
    use crate::leap14::{grabcut, HomographyMatrix, TrimapLabel, MAX_GRABCUT_ITERATIONS};
    use crate::leap15::poisson_disk_canvas;
    use crate::leap22_geo::{convex_hull22, MAX_SHAPE_POINTS};
    use crate::leap23_gen::LSystem;
    use crate::segment::{convex_hull, polygon_area, MAX_BOUNDARY_POINTS};

    fn canvas(w: u32, h: u32, pixels: Vec<u32>) -> Canvas {
        Canvas::from_pixels(w, h, pixels).unwrap()
    }

    fn flat(w: u32, h: u32, px: u32) -> Canvas {
        canvas(w, h, vec![px; (w * h) as usize])
    }

    // --- proof15 candidates: remaining sane() clamps ---

    #[test]
    fn proof16_poisson_disk_canvas_radius_refuse() {
        let guide = flat(32, 32, 0xff80_8080);
        // Non-finite / out-of-range / inverted radii were
        // sanitised to defaults, sampling at a spacing the
        // caller never asked for while reporting success.
        for (lo, hi) in [
            (f32::NAN, 12.0f32),
            (3.0, f32::INFINITY),
            (0.0, 12.0),
            (-1.0, 12.0),
            (0.1, 12.0),    // below the 0.5 floor
            (600.0, 700.0), // above the 512 cap
            (3.0, 2.0),     // inverted: hi silently raised
            (3.0, 2000.0),  // above the 1024 cap
        ] {
            assert!(
                poisson_disk_canvas(&guide, lo, hi, 7).is_none(),
                "lo {lo} hi {hi}"
            );
        }
        assert!(poisson_disk_canvas(&guide, 3.0, 12.0, 7).is_some());
    }

    #[test]
    fn proof16_grabcut_gamma_iterations_refuse() {
        // Disc on background with a rectangle trimap.
        let mut px = vec![0xff20_2020u32; 32 * 32];
        for y in 10..22usize {
            for x in 10..22usize {
                px[y * 32 + x] = 0xffe0_e0e0;
            }
        }
        let c = canvas(32, 32, px);
        let mut trimap = vec![TrimapLabel::SureBackground; 32 * 32];
        for y in 8..24usize {
            for x in 8..24usize {
                trimap[y * 32 + x] = TrimapLabel::Unknown;
            }
        }
        for gamma in [f32::NAN, f32::INFINITY, -1.0, 20_000.0] {
            assert!(grabcut(&c, &trimap, 2, 4, gamma).is_none(), "gamma {gamma}");
        }
        // Iterations were clamped 1..=MAX: 0 ran one round,
        // a huge request silently ran MAX.
        assert!(grabcut(&c, &trimap, 2, 0, 50.0).is_none());
        assert!(grabcut(&c, &trimap, 2, MAX_GRABCUT_ITERATIONS + 1, 50.0).is_none());
        assert!(grabcut(&c, &trimap, 2, 4, 50.0).is_some());
    }

    #[test]
    fn proof16_homography_apply_entry_disparity() {
        // Scaling every entry by the largest flushes the
        // 1e-308 entries to zero: representable results
        // were refused as horizon points.
        let h = HomographyMatrix {
            m: [1e308, 0.0, 0.0, 0.0, 1e-308, 0.0, 0.0, 0.0, 1.0],
        };
        assert_eq!(h.apply(0.0, 1.0), Some((0.0, 1e-308)));
        let (u, v) = h.apply(1e-308, 0.0).unwrap();
        assert!((u - 1.0).abs() < 1e-15 && v == 0.0, "{u} {v}");
        let h2 = HomographyMatrix {
            m: [1.0, 0.0, 0.0, 0.0, 1e308, 0.0, 0.0, 0.0, 1e-308],
        };
        let (u, v) = h2.apply(1e-308, 0.0).unwrap();
        assert!((u - 1.0).abs() < 1e-15 && v == 0.0, "{u} {v}");
        // Representable extremes stay; genuinely
        // unrepresentable results refuse.
        assert_eq!(h.apply(1.0, 0.0), Some((1e308, 0.0)));
        assert_eq!(h.apply(10.0, 0.0), None);
        // Ordinary cases stay exact.
        assert_eq!(
            HomographyMatrix::translation(3.0, -2.0).apply(1.0, 1.0),
            Some((4.0, -1.0))
        );
    }

    #[test]
    fn proof16_lsystem_deterministic_visit_budget() {
        // One expansion to ~1M stable symbols, then 63 more
        // length-preserving rounds: ~63M symbol visits with
        // no budget (the stochastic expander caps at 8M).
        let sys = LSystem {
            axiom: "F".repeat(4096),
            rules: vec![('F', "G".repeat(244)), ('G', "G".to_string())],
            angle_deg: 90.0,
        };
        assert!(sys.is_valid());
        assert!(sys.expand(8).is_some(), "within budget still expands");
        assert!(sys.expand(64).is_none(), "visit budget refuses");
    }

    // --- truncated inputs reported as whole ---

    #[test]
    fn proof16_convex_hull22_over_cap_refuses() {
        // Points past MAX_SHAPE_POINTS were ignored: the
        // extreme point at the end never reached the hull,
        // yet the prefix hull was reported as the hull.
        let mut pts = vec![(0.0f32, 0.0f32); MAX_SHAPE_POINTS];
        pts[1] = (10.0, 0.0);
        pts[2] = (0.0, 10.0);
        pts.push((100.0, 100.0));
        assert!(convex_hull22(&pts).is_empty());
        // Non-finite points are refused, not ignored: a
        // hull that silently drops a NaN vertex is not the
        // hull of the input.
        assert!(convex_hull22(&[(0.0, 0.0), (1.0, 0.0), (f32::NAN, 1.0)]).is_empty());
        assert_eq!(
            convex_hull22(&[(0.0, 0.0), (1.0, 0.0), (0.0, 1.0)]).len(),
            3
        );
    }

    #[test]
    fn proof16_segment_convex_hull_over_cap_refuses() {
        // Over-cap input was stride-sampled: an extreme
        // point between strides vanished from the hull.
        let mut pts = vec![(0.0f32, 0.0f32); MAX_BOUNDARY_POINTS + 1];
        pts[1] = (10.0, 0.0);
        pts[2] = (0.0, 10.0);
        pts[MAX_BOUNDARY_POINTS] = (100.0, 100.0);
        assert!(convex_hull(&pts).is_empty());
        assert!(convex_hull(&[(0.0, 0.0), (1.0, 0.0), (f32::INFINITY, 1.0)]).is_empty());
        assert_eq!(convex_hull(&[(0.0, 0.0), (1.0, 0.0), (0.0, 1.0)]).len(), 3);
    }

    #[test]
    fn proof16_polygon_area_overflow_refuses() {
        // Area past f32 range saturated to f32::MAX, a
        // finite-looking wrong answer (polygon_area22
        // already refuses with 0).
        let tri = [(0.0f32, 0.0f32), (3.0e38, 0.0), (0.0, 3.0e38)];
        assert_eq!(polygon_area(&tri), 0.0);
        assert_eq!(polygon_area(&[(0.0, 0.0), (2.0, 0.0), (0.0, 2.0)]), 2.0);
    }

    // --- frequency false-ready ---

    fn sine_canvas() -> Canvas {
        let (w, h) = (128u32, 64u32);
        let mut pixels = Vec::new();
        for _y in 0..h {
            for x in 0..w {
                let v = (128.0 + 100.0 * (std::f32::consts::TAU * x as f32 / 8.0).sin())
                    .clamp(0.0, 255.0)
                    .round() as u32;
                pixels.push(0xff00_0000 | (v << 16) | (v << 8) | v);
            }
        }
        canvas(w, h, pixels)
    }

    #[test]
    fn proof16_spectral_peak_params_refuse() {
        let spectrum = spectrum_of_canvas(&sine_canvas()).unwrap();
        assert!(!detect_spectral_peaks(&spectrum, 4, 4.0).is_empty());
        // max_peaks 0 was clamped to 1 and returned a peak
        // nobody asked for; over-cap and non-finite /
        // out-of-range min_radius were sanitised.
        assert!(detect_spectral_peaks(&spectrum, 0, 4.0).is_empty());
        assert!(detect_spectral_peaks(&spectrum, MAX_SPECTRAL_PEAKS + 1, 4.0).is_empty());
        assert!(detect_spectral_peaks(&spectrum, 4, f32::NAN).is_empty());
        assert!(detect_spectral_peaks(&spectrum, 4, 0.0).is_empty());
        assert!(detect_spectral_peaks(&spectrum, 4, -1.0).is_empty());
        assert!(detect_spectral_peaks(&spectrum, 4, 1000.0).is_empty());
    }

    #[test]
    fn proof16_notch_filter_forged_peaks_refuse() {
        let c = sine_canvas();
        let spectrum = spectrum_of_canvas(&c).unwrap();
        let peaks = detect_spectral_peaks(&spectrum, 2, 4.0);
        assert!(notch_filter(&c, &peaks, 2.0).is_some());
        // Radius sanitised to a default.
        assert!(notch_filter(&c, &peaks, f32::NAN).is_none());
        assert!(notch_filter(&c, &peaks, 0.0).is_none());
        assert!(notch_filter(&c, &peaks, 1000.0).is_none());
        // A forged peak with non-finite frequency notched
        // nothing yet reported a cleaned canvas.
        let forged = SpectralPeak {
            x: 0,
            y: 0,
            fx: f64::NAN,
            fy: 0.0,
            magnitude: 1.0,
            period_px: 8.0,
        };
        assert!(notch_filter(&c, &[forged], 2.0).is_none());
        // Peaks past the cap were silently dropped.
        let many = vec![peaks[0]; MAX_SPECTRAL_PEAKS + 1];
        assert!(notch_filter(&c, &many, 2.0).is_none());
        // Empty peak list is not a notch operation.
        assert!(notch_filter(&c, &[], 2.0).is_none());
    }

    #[test]
    fn proof16_fft_overflow_refuses_untouched() {
        // Finite inputs whose transform overflows returned
        // true with inf/NaN bins smeared into the buffer.
        let mut data = vec![(1e308f64, 0.0f64); 4];
        let before = data.clone();
        assert!(!fft_1d(&mut data, false));
        assert_eq!(data, before);
        let mut ok = vec![(1.0f64, 0.0), (0.0, 0.0), (-1.0, 0.0), (0.0, 0.0)];
        assert!(fft_1d(&mut ok, false));
    }

    #[test]
    fn proof16_spectrum_magnitude_and_inverse_finite() {
        // magnitude squared overflowed to inf for a large
        // finite bin; hypot stays finite.
        let spec = Spectrum {
            width: 2,
            height: 1,
            source_width: 2,
            source_height: 1,
            bins: vec![(1e308, 1e308), (0.0, 0.0)],
        };
        assert!(spec.magnitude(0, 0).is_finite());
        // Inverse field cast f64 bins past f32 range to inf
        // and reported success.
        let big = Spectrum {
            width: 1,
            height: 1,
            source_width: 1,
            source_height: 1,
            bins: vec![(1e300, 0.0)],
        };
        assert!(big.inverse_field().is_none());
    }

    // --- leap19-23 audit: alpha, forged structs, scale ---

    #[test]
    fn proof16_halftone_alpha_not_ink() {
        use crate::leap19::{barcode_scanline, direct_binary_search, dot_gain_simulate, DbsSpec};
        // Fully transparent = no ink (composite over
        // white), not full ink from premultiplied luma 0.
        let clear = flat(16, 16, 0x00ff_ffff);
        let report = dot_gain_simulate(&clear, 0.5).unwrap();
        assert_eq!(report.coverage_before, 0.0);
        assert_eq!(report.coverage_after, 0.0);
        assert!(report.canvas.pixels.iter().all(|&p| p == 0));
        // Alpha-1 white is near-white, not a bar / ink.
        let faint = flat(16, 16, 0x01ff_ffff);
        assert!(barcode_scanline(&faint, 0).unwrap().iter().all(|&b| !b));
        let dbs = direct_binary_search(&faint, None, &DbsSpec::default()).unwrap();
        assert!(
            dbs.canvas
                .pixels
                .iter()
                .all(|&p| p >> 24 == 0 || p & 0xff_ffff == 0xff_ffff),
            "alpha-1 white became ink: {:#x}",
            dbs.canvas.pixels[0]
        );
        // Opaque black is still ink / a bar.
        let black = flat(16, 16, 0xff00_0000);
        assert_eq!(dot_gain_simulate(&black, 0.0).unwrap().coverage_before, 1.0);
        assert!(barcode_scanline(&black, 0).unwrap().iter().all(|&b| b));
    }

    #[test]
    fn proof16_nmf_forged_inf_and_zero_relative() {
        use crate::leap20::NmfResult;
        let forged = NmfResult {
            rows: 1,
            cols: 1,
            rank: 1,
            w: vec![1e308],
            h: vec![1e308],
            error_history: vec![],
        };
        // Reconstruction overflowed to inf inside Some.
        assert!(forged.reconstruct().is_none());
        assert!(forged.relative_error(&[1.0]).is_none());
        // Zero original with non-zero reconstruction has no
        // relative error; both-zero is exactly 0.
        let two = NmfResult {
            w: vec![2.0],
            h: vec![1.0],
            ..forged.clone()
        };
        assert!(two.relative_error(&[0.0]).is_none());
        let zero = NmfResult {
            w: vec![0.0],
            h: vec![1.0],
            ..forged
        };
        assert_eq!(zero.relative_error(&[0.0]), Some(0.0));
    }

    #[test]
    fn proof16_heightfield_opposing_extremes() {
        use crate::leap21::{render_terrain, HeightField};
        let field = HeightField::new(2, 1, vec![1e308, -1e308]).unwrap();
        let (lo, hi, mean) = field.range().unwrap();
        assert_eq!((lo, hi), (-1e308, 1e308));
        assert_eq!(mean, 0.0);
        // Span overflow made the middle height NaN, which
        // fell through to the snow stop.
        let field = HeightField::new(3, 1, vec![-1e308, 0.0, 1e308]).unwrap();
        let img = render_terrain(&field, 0.5).unwrap();
        assert_ne!(img.pixels[1], img.pixels[2], "middle rendered as peak");
    }

    #[test]
    fn proof16_pca_low_rank_scale_invariant() {
        use crate::leap20::{low_rank_approx, pca_fit};
        // Squared Gram/covariance hit the Jacobi entry cap:
        // trivially scalable inputs were refused.
        let model = pca_fit(&[vec![1e6], vec![-1e6]]).unwrap();
        assert!(model.eigenvalues[0] > 1e12, "{:?}", model.eigenvalues);
        assert!((model.explained_variance_ratio[0] - 1.0).abs() < 1e-9);
        let (approx, singular) = low_rank_approx(&[2e6], 1, 1, 1).unwrap();
        assert_eq!(approx, vec![2e6]);
        assert_eq!(singular, vec![2e6]);
    }

    #[test]
    fn proof16_disparity_reaction_forged_ranges() {
        use crate::leap20::{stereo_report, DisparityMap, ReactionField};
        let forged = DisparityMap {
            width: 1,
            height: 1,
            disparity: vec![1e30],
            confidence: vec![1.0],
            valid: vec![true],
        };
        assert!(!forged.validate());
        assert!(stereo_report(&forged).is_none());
        // No valid pixels: report fabricated 0.0 disparity.
        let empty = DisparityMap {
            disparity: vec![5.0],
            valid: vec![false],
            ..forged.clone()
        };
        assert!(stereo_report(&empty).is_none());
        // Concentrations are producer-clamped to 0..=1.
        let reaction = ReactionField {
            width: 1,
            height: 1,
            u: vec![0.5],
            v: vec![1e30],
            steps_done: 1,
        };
        assert!(!reaction.validate());
    }

    #[test]
    fn proof16_sdf_scalar_gradient_finite() {
        use crate::leap20::{ScalarField, SdfShape};
        let sphere = SdfShape::Sphere {
            center: [0.0, 0.0, 0.0],
            radius: 1.0,
        };
        // Squared distance overflowed: Some(inf). The true
        // distance is representable.
        assert_eq!(sphere.distance([1e308, 0.0, 0.0]), Some(1e308 - 1.0));
        let field = ScalarField {
            width: 2,
            height: 2,
            depth: 2,
            spacing: f32::MIN_POSITIVE,
            values: vec![-f32::MAX, f32::MAX, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        };
        let grad = field.gradient([0.0, 0.0, 0.0]);
        assert!(
            grad.is_none() || grad.unwrap().iter().all(|v| v.is_finite()),
            "{grad:?}"
        );
    }

    #[test]
    fn proof16_illuminant_and_murray_davies_refuse() {
        use crate::leap22::correct_illuminant;
        use crate::leap23::murray_davies_area;
        let c = flat(4, 4, 0xff80_8080);
        // Impossible illuminants were clamped channel-wise
        // (sign flips included) into arbitrary gains.
        assert!(correct_illuminant(&c, [-1.0, 0.0, 100.0]).is_none());
        assert!(correct_illuminant(&c, [0.5, 0.5, 0.5]).is_some());
        // Numerator overflow: Some(-inf) for in-range input.
        assert!(murray_davies_area(5e-324, 0.0, 1.0).is_none());
        assert!(murray_davies_area(0.9, 0.1, 0.5).is_some());
    }

    #[test]
    fn proof16_gray_scott_zero_spots_honoured() {
        use crate::leap20::{gray_scott, GrayScottSpec};
        // seed_spots 0 was silently raised to 1.
        let spec = GrayScottSpec {
            steps: 0,
            ..GrayScottSpec::default()
        };
        let field = gray_scott(16, 16, &spec, 7, 0).unwrap();
        assert!(field.v.iter().all(|&v| v == 0.0));
        assert!(field.u.iter().all(|&u| u == 1.0));
    }

    #[test]
    fn proof16_chaos_game_probability_scale() {
        use crate::leap23_gen::{chaos_game, Affine2};
        // Probabilities are weights: [1e308, 1e308] is the
        // same game as [1, 1], not an overflow refusal.
        let map = |probability: f64, e: f64| Affine2 {
            a: 0.5,
            b: 0.0,
            c: 0.0,
            d: 0.5,
            e,
            f: 0.0,
            probability,
        };
        let pts = chaos_game(&[map(1e308, 0.0), map(1e308, 0.5)], 16, 3, 4).unwrap();
        assert_eq!(pts.len(), 16);
        assert!(pts.iter().all(|(x, y)| x.is_finite() && y.is_finite()));
    }

    #[test]
    fn proof16_pagerank_modularity_honest() {
        use crate::leap21::{modularity, pagerank, WeightedGraph};
        let graph = WeightedGraph::from_edges(2, &[(0, 1, 1.0)]).unwrap();
        // Gamma overflow produced Some(-inf).
        assert!(modularity(&graph, &[0, 1], 1e308).is_none());
        assert!(modularity(&graph, &[0, 1], 1.0).is_some());
        // Unconverged ranks (tolerance unreachable within
        // the charged budget) were reported as success.
        assert!(pagerank(&graph, 1.0 - 1e-12, 1e-300).is_none());
        assert!(pagerank(&graph, 0.85, 1e-10).is_some());
    }

    // --- non-leap / leap14-18 audit ---

    #[test]
    fn proof16_difference_alpha_honest() {
        use crate::register::{difference_canvas, difference_stats};
        // Alpha-0 stored RGB is invisible: identical to
        // canonical transparent in every metric.
        let a = flat(1, 1, 0x00ff_ffff);
        let b = flat(1, 1, 0x0000_0000);
        let stats = difference_stats(&a, &b).unwrap();
        assert_eq!(stats.mae, 0.0);
        assert_eq!(stats.changed_fraction, 0.0);
        assert_eq!(
            difference_canvas(&a, &b, 1.0).unwrap().pixels[0],
            0xff00_0000
        );
        // Opaque white vs alpha-0 white differ fully.
        let stats = difference_stats(&flat(1, 1, 0xffff_ffff), &a).unwrap();
        assert_eq!(stats.changed_fraction, 1.0);
        assert!(stats.mae > 0.0);
        assert!(stats.psnr_db.is_some());
    }

    #[test]
    fn proof16_poisson_all_masked_refuses() {
        use crate::poisson::{membrane_fill, seamless_clone, PoissonMode};
        // No unmasked boundary: nothing anchors the solve,
        // yet it reported converged success.
        let mut c = flat(4, 4, 0xff80_8080);
        let before = c.pixels.clone();
        assert!(membrane_fill(&mut c, &[true; 16], 100).is_none());
        assert_eq!(c.pixels, before);
        let src = flat(4, 4, 0xff40_4040);
        assert!(
            seamless_clone(&mut c, &src, &[true; 16], PoissonMode::ImportGradients, 100).is_none()
        );
        assert_eq!(c.pixels, before);
        // A mask with boundary still fills.
        let mut mask = [false; 16];
        mask[5] = true;
        assert!(membrane_fill(&mut c, &mask, 100).is_some());
    }

    #[test]
    fn proof16_polygon_offset_huge_and_degenerate() {
        use crate::contour::{polygon_offset, JoinStyle};
        // Edge diffs overflowed: Some(NaN polygon).
        let huge = [
            (-3e38f32, -3e38f32),
            (3e38, -3e38),
            (3e38, 3e38),
            (-3e38, 3e38),
        ];
        let out = polygon_offset(&huge, 1.0, JoinStyle::Bevel);
        assert!(
            out.is_none()
                || out
                    .unwrap()
                    .iter()
                    .all(|p| p.0.is_finite() && p.1.is_finite()),
            "NaN polygon reported"
        );
        // Distance 0 bypassed degenerate validation.
        let collinear = [(0.0f32, 0.0f32), (1.0, 0.0), (2.0, 0.0)];
        assert!(polygon_offset(&collinear, 0.0, JoinStyle::Bevel).is_none());
        let square = [(0.0f32, 0.0f32), (10.0, 0.0), (10.0, 10.0), (0.0, 10.0)];
        assert!(polygon_offset(&square, 0.0, JoinStyle::Bevel).is_some());
    }

    #[test]
    fn proof16_merge_hdr_finite_and_gamma() {
        use crate::fusion::{merge_hdr, render_hdr};
        // Producer emitted inf radiance its own renderer
        // refuses; gamma past the documented range clamped.
        let frame = flat(2, 2, 0xff80_8080);
        if let Some(hdr) = merge_hdr(&[frame.clone()], &[1e-45], 0.5) {
            assert!(render_hdr(&hdr, 0.18).is_some(), "unrenderable HDR");
        }
        assert!(merge_hdr(&[frame.clone()], &[1.0], 100.0).is_none());
        assert!(merge_hdr(&[frame], &[1.0], 2.2).is_some());
    }

    #[test]
    fn proof16_psf_mass_invariant() {
        use crate::restore::{convolve_psf, Psf};
        // Constructors normalise mass to 1; a forged kernel
        // with mass 100 amplified instead of blurring.
        let forged = Psf {
            width: 1,
            height: 1,
            kernel: vec![100.0],
        };
        assert!(convolve_psf(&flat(2, 2, 0xff80_8080), &forged).is_none());
        let honest = Psf {
            width: 1,
            height: 1,
            kernel: vec![1.0],
        };
        assert!(convolve_psf(&flat(2, 2, 0xff80_8080), &honest).is_some());
    }

    #[test]
    fn proof16_foreground_solidity_sparse() {
        use crate::segment::foreground_solidity;
        // Two isolated pixels reported solidity 1.0
        // (perfectly convex blob).
        let mut px = vec![0xffff_ffffu32; 101 * 101];
        px[0] = 0xff00_0000;
        px[100 * 101 + 100] = 0xff00_0000;
        let c = canvas(101, 101, px);
        let solidity = foreground_solidity(&c, 128, true).unwrap();
        assert!(solidity < 0.1, "solidity {solidity}");
        // A solid block is still ~1.
        let block = flat(16, 16, 0xff00_0000);
        assert!(foreground_solidity(&block, 128, true).unwrap() > 0.9);
    }

    #[test]
    fn proof16_atlas_pack_renderable() {
        use crate::atlas::{pack_sprites, parse_manifest, SpriteSpec, MAX_ATLAS_PIXELS};
        // Ok plan the renderer refuses (sheet past the
        // pixel cap).
        let specs = [SpriteSpec {
            name: "big".to_string(),
            width: 8192,
            height: 8192,
        }];
        assert!(pack_sprites(&specs, 8192, 8192, 0, false).is_err());
        let manifest = "# crabby-atlas 1 8192x8192 padding=0\nbig 0 0 8192 8192\n";
        assert!(parse_manifest(manifest).is_err());
        assert!(MAX_ATLAS_PIXELS < 8192 * 8192);
        let small = [SpriteSpec {
            name: "a".to_string(),
            width: 16,
            height: 16,
        }];
        assert!(pack_sprites(&small, 256, 256, 0, false).is_ok());
    }

    #[test]
    fn proof16_alpha0_pack_canonical() {
        use crate::leap15::bit_plane;
        use crate::leap18::{oklab_to_argb, Oklab};
        // Alpha-0 outputs carried stored RGB.
        assert_eq!(
            bit_plane(&flat(1, 1, 0x00ff_ffff), 7).unwrap().pixels[0] >> 24,
            0xff
        );
        assert_eq!(
            oklab_to_argb(
                Oklab {
                    l: 1.0,
                    a: 0.0,
                    b: 0.0
                },
                0
            ),
            Some(0)
        );
    }

    #[test]
    fn proof16_integral_image_forged_identity() {
        use crate::leap17::{rect_variance, IntegralImage};
        // One pixel: sq increment must equal increment^2.
        let forged = IntegralImage {
            width: 1,
            height: 1,
            sum: vec![0.0, 0.0, 0.0, 0.5],
            sq_sum: vec![0.0, 0.0, 0.0, 0.5],
        };
        assert!(rect_variance(&forged, 0, 0, 1, 1).is_none());
        let honest = IntegralImage {
            sq_sum: vec![0.0, 0.0, 0.0, 0.25],
            ..forged
        };
        assert_eq!(rect_variance(&honest, 0, 0, 1, 1), Some(0.0));
    }

    #[test]
    fn proof16_moments_forged_inconsistent() {
        use crate::leap17::{shape_stats, Moments};
        // Raw m20=100 with zero central moments: shape
        // stats reported zero axes.
        let forged = Moments {
            m00: 1.0,
            m10: 0.0,
            m01: 0.0,
            m20: 100.0,
            m11: 0.0,
            m02: 0.0,
            m30: 0.0,
            m21: 0.0,
            m12: 0.0,
            m03: 0.0,
            centroid: (0.0, 0.0),
            mu20: 0.0,
            mu11: 0.0,
            mu02: 0.0,
            mu30: 0.0,
            mu21: 0.0,
            mu12: 0.0,
            mu03: 0.0,
            hu: [0.0; 7],
        };
        assert!(shape_stats(&forged).is_none());
    }

    #[test]
    fn proof16_region_area_bowtie_refuses() {
        use crate::leap18::{region_area, PolygonRegion};
        // Self-intersecting loops have no well-defined
        // area; signed area reported 0 / full square.
        let bowtie = PolygonRegion {
            outer: vec![(0.0, 0.0), (10.0, 10.0), (10.0, 0.0), (0.0, 10.0)],
            holes: vec![],
        };
        assert!(region_area(&bowtie).is_none());
        let holed = PolygonRegion {
            outer: vec![(0.0, 0.0), (10.0, 0.0), (10.0, 10.0), (0.0, 10.0)],
            holes: vec![vec![(2.0, 2.0), (8.0, 8.0), (8.0, 2.0), (2.0, 8.0)]],
        };
        assert!(region_area(&holed).is_none());
    }

    #[test]
    fn proof16_affine_singular_and_tiny() {
        use crate::leap17::estimate_affine;
        // All destinations one point: zero linear model
        // reported as a perfect fit.
        let collapsed = [
            ((0.0f32, 0.0f32), (5.0f32, 5.0f32)),
            ((1.0, 0.0), (5.0, 5.0)),
            ((0.0, 1.0), (5.0, 5.0)),
            ((1.0, 1.0), (5.0, 5.0)),
        ];
        assert!(estimate_affine(&collapsed).is_none());
        // Exact identity at 1e-7 scale is well-posed.
        let s = 1e-7f32;
        let tiny = [
            ((0.0, 0.0), (0.0, 0.0)),
            ((s, 0.0), (s, 0.0)),
            ((0.0, s), (0.0, s)),
        ];
        assert!(estimate_affine(&tiny).is_some());
    }

    #[test]
    fn proof16_stipple_zero_density_and_params() {
        use crate::leap15::stipple_points;
        // Zero darkness density fabricated uniform points.
        let white = flat(32, 32, 0xffff_ffff);
        assert!(stipple_points(&white, 60, 12, 1.0, 1).is_none());
        let black = flat(32, 32, 0xff00_0000);
        assert!(stipple_points(&black, 10, 2, f32::NAN, 1).is_none());
        assert!(stipple_points(&black, 10, 10_000, 1.0, 1).is_none());
        let pts = stipple_points(&black, 10, 2, 1.0, 1).unwrap();
        assert!(pts
            .iter()
            .all(|p| (0.0..32.0).contains(&p.x) && (0.0..32.0).contains(&p.y)));
    }
}
