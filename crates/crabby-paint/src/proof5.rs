//! Proof round 5: hostile-input / false-ready depth over
//! surfaces earlier rounds did not cover — the leap14–23
//! analysis/generation modules, the agent facade's control
//! verbs, and colour-vision accessibility.
//!
//! Invariants pinned here (same family as rounds 1–4):
//! - no panics / unbounded work on hand-built pub-field
//!   structs, extreme parameters, or non-finite input;
//! - alpha-0 stored RGB never influences a visible result,
//!   a score, or an audit verdict;
//! - a reported success actually did the work: a no-op
//!   control verb must not push a phantom undo step or
//!   destroy the redo stack, and a perfect score must not
//!   be awarded to empty/flat/truncated input.

#[cfg(test)]
mod tests {
    use crate::access::{
        audit_palette_contrast, best_text_on, chromaticity, confusable_pairs, daltonize_color,
        in_gamut, simulate_color, ColorGamut, VisionDeficiency,
    };
    use crate::agent::{AgentApi, AgentPermissions};
    use crate::canvas::Canvas;

    fn canvas(w: u32, h: u32, pixels: Vec<u32>) -> Canvas {
        Canvas::from_pixels(w, h, pixels).expect("test canvas")
    }

    fn control_api(canvas: Canvas) -> AgentApi {
        AgentApi::new(
            canvas,
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        )
    }

    // --- agent facade: no-op verbs vs history -------------------

    #[test]
    fn agent_noop_verbs_push_no_undo_and_keep_redo() {
        // Uniform grey; clear to dark grey, then undo so a redo
        // step exists. Every verb below is a genuine no-op on
        // this canvas (off-canvas, same colour, identity filter,
        // same-size resize): none may push a phantom undo step,
        // and none may clear the redo stack (flood_fill /
        // clone_stamp / trim already honour this; the draw /
        // filter / resize verbs did not).
        let mut api = control_api(Canvas::new(4, 4, 0xff80_8080));
        assert!(api.clear(0xff40_4040, true, 1).unwrap());
        api.undo(true, 2).unwrap();
        let before = api.info().unwrap();
        assert_eq!(before.undo_depth, 0);
        assert!(before.can_redo);

        api.draw_rect(-100, -100, -50, -50, 0xffff_0000, true, true, 3)
            .unwrap();
        api.draw_rect(0, 0, 3, 3, 0xff80_8080, true, true, 3)
            .unwrap();
        api.draw_line(-100, -100, -50, -60, 3.0, 0xffff_0000, true, 3)
            .unwrap();
        api.draw_arrow(-100, -100, -50, -60, 3.0, "both", 0xffff_0000, true, 3)
            .unwrap();
        api.draw_bezier(-100, -100, -80, -120, -50, -60, 3.0, 0xffff_0000, true, 3)
            .unwrap();
        api.stamp_symmetric("quad", 4, 2, 2, -100, -100, 4.0, 0xffff_0000, true, 3)
            .unwrap();
        api.apply_filter("grayscale", true, 3).unwrap();
        api.apply_filter("flip-horizontal", true, 3).unwrap();
        api.resize(4, 4, true, 0xff00_0000, true, 3).unwrap();
        api.resize(4, 4, false, 0xffff_ffff, true, 3).unwrap();
        // flood_fill / clone_stamp dropped their phantom undo
        // step by undoing, but push_history had already cleared
        // the real redo stack: the redo they left behind was
        // the unchanged canvas, not the clear.
        assert_eq!(api.flood_fill(0, 0, 0xff80_8080, 0, true, 3).unwrap(), 0);
        assert_eq!(api.clone_stamp(1, 1, 1, 1, 2.0, 1.0, true, 3).unwrap(), 0);

        let after = api.info().unwrap();
        assert_eq!(after.undo_depth, 0, "no-op verbs pushed phantom undo");
        assert!(after.can_redo, "no-op verbs destroyed the redo stack");
        // The redo step is still the real clear.
        api.redo(true, 4).unwrap();
        assert_eq!(api.pick(0, 0).unwrap(), 0xff40_4040);
    }

    #[test]
    fn agent_real_changes_still_push_undo() {
        let mut api = control_api(Canvas::new(4, 4, 0xff80_8080));
        api.draw_rect(0, 0, 1, 1, 0xffff_0000, true, true, 1)
            .unwrap();
        assert_eq!(api.info().unwrap().undo_depth, 1);
        api.apply_filter("invert", true, 2).unwrap();
        assert_eq!(api.info().unwrap().undo_depth, 2);
        api.resize(6, 4, false, 0xff00_0000, true, 3).unwrap();
        assert_eq!(api.info().unwrap().undo_depth, 3);
        api.undo(true, 4).unwrap();
        assert_eq!(api.info().unwrap().width, 4);
    }

    // --- alpha-0 canonicalisation: canvas adjustments -----------

    #[test]
    fn canvas_point_adjustments_keep_transparency_canonical() {
        // Adjustment *layers* already keep alpha-0 canonical
        // (proof round 1); the destructive point adjustments
        // did not: invert turned transparent black into stored
        // white, threshold stored white/black by invisible RGB.
        let src = vec![0x0000_0000, 0x00ff_0000, 0x00ff_ffff, 0xffff_0000];
        let ops: [(&str, fn(&mut Canvas)); 9] = [
            ("invert", |c| c.invert()),
            ("grayscale", |c| c.grayscale()),
            ("sepia", |c| c.sepia()),
            ("posterize", |c| c.posterize(4)),
            ("threshold", |c| c.threshold(128)),
            ("brightness/contrast", |c| {
                c.adjust_brightness_contrast(0.2, 1.5)
            }),
            ("saturation", |c| c.adjust_saturation(2.0)),
            ("levels", |c| c.adjust_levels(0.1, 0.9)),
            ("gamma", |c| c.adjust_gamma(2.2)),
        ];
        for (name, op) in ops {
            let mut c = canvas(4, 1, src.clone());
            op(&mut c);
            assert_eq!(
                &c.pixels[..3],
                &[0, 0, 0],
                "{name} leaked alpha-0 stored RGB: {:08x?}",
                c.pixels
            );
            assert_eq!(c.pixels[3] >> 24, 0xff, "{name} changed opaque alpha");
        }
        // Opaque results are unchanged in kind: invert red -> cyan.
        let mut c = canvas(1, 1, vec![0xffff_0000]);
        c.invert();
        assert_eq!(c.pixels[0], 0xff00_ffff);
    }

    // --- alpha-0 canonicalisation: accessibility ----------------

    #[test]
    fn access_alpha0_stored_rgb_is_invisible() {
        for d in VisionDeficiency::ALL {
            assert_eq!(simulate_color(0x00ff_0000, d, 1.0), 0, "{d:?} simulate");
            assert_eq!(simulate_color(0x00ff_ffff, d, 0.0), 0, "{d:?} severity 0");
            assert_eq!(daltonize_color(0x00ff_0000, d, 1.0), 0, "{d:?} daltonize");
        }
        // Chromaticity of invisible red is that of transparent
        // black (the documented white point), not red's.
        assert_eq!(chromaticity(0x00ff_0000), chromaticity(0));
        // Two fully transparent colours have contrast 1:1, not
        // the 21:1 their stored RGB suggests — an AA/AAA pass
        // for invisible text is a false-ready verdict.
        let audit = audit_palette_contrast(&[0x00ff_ffff, 0x0000_0000]);
        assert_eq!(audit.total_pairs, 1);
        assert!((audit.pairs[0].ratio - 1.0).abs() < 1e-6, "{audit:?}");
        assert_eq!(audit.aa_normal_pass, 0);
        assert_eq!(audit.aaa_normal_pass, 0);
        // Invisible red/green are not a confusable pair: they
        // are the same (transparent) colour to begin with.
        let pairs = confusable_pairs(
            &[0x00ff_0000, 0x0000_ff00],
            VisionDeficiency::Deuteranopia,
            10.0,
            25.0,
        );
        assert!(pairs.is_empty(), "{pairs:?}");
        // Best text on a fully transparent background is the
        // decision for transparent black, not stored white.
        assert_eq!(best_text_on(0x00ff_ffff), best_text_on(0));
        assert_eq!(
            in_gamut(0x00ff_0000, ColorGamut::Srgb),
            in_gamut(0, ColorGamut::Srgb)
        );
        // Opaque behaviour is untouched.
        let audit = audit_palette_contrast(&[0xffff_ffff, 0xff00_0000]);
        assert!((audit.pairs[0].ratio - 21.0).abs() < 0.1);
        assert_eq!(audit.aaa_normal_pass, 1);
    }

    // --- leap19 quality: alpha is part of the image ------------

    #[test]
    fn quality_report_alpha_honesty() {
        use crate::leap19::{quality_report19, quality_verdict, QualityVerdict};
        // Two fully transparent canvases differing only in
        // stored RGB are the same image.
        let a = Canvas::new(8, 8, 0x00ff_ffff);
        let b = Canvas::new(8, 8, 0x0000_0000);
        let r = quality_report19(&a, &b).expect("report");
        assert_eq!(r.mae, 0.0, "{r:?}");
        assert_eq!(r.changed_fraction, 0.0);
        assert_eq!(r.max_abs, 0);
        assert_eq!(quality_verdict(&r), Some(QualityVerdict::Identical));
        // Opaque black vs transparent black is a real change:
        // it must not earn an Identical verdict / zero error.
        let opaque = Canvas::new(8, 8, 0xff00_0000);
        let r = quality_report19(&opaque, &b).expect("report");
        assert_eq!(r.changed_fraction, 1.0, "{r:?}");
        assert!(r.mae > 0.0, "{r:?}");
        assert_ne!(quality_verdict(&r), Some(QualityVerdict::Identical));
        // Semi-transparent stored RGB counts only premultiplied:
        // alpha-128 white vs alpha-128 black differ by ~128 in
        // premultiplied terms, not 255.
        let half_white = Canvas::new(8, 8, 0x80ff_ffff);
        let half_black = Canvas::new(8, 8, 0x8000_0000);
        let r = quality_report19(&half_white, &half_black).expect("report");
        assert!(r.mae < 128.0, "mae {}", r.mae);
    }

    // --- leap14-18 analysis: invisible checkerboard is flat ----

    fn transparent_checkerboard() -> Canvas {
        let mut pixels = Vec::new();
        for y in 0..16u32 {
            for x in 0..16u32 {
                pixels.push(if (x + y) % 2 == 0 {
                    0x00ff_ffff
                } else {
                    0x0000_0000
                });
            }
        }
        canvas(16, 16, pixels)
    }

    #[test]
    fn leap_analysis_ignores_transparent_checkerboard() {
        let c = transparent_checkerboard();
        // Wavelet detail / noise: nothing visible, no detail.
        let w = crate::leap14::wavelet_report(&c, crate::leap14::WaveletKind::Haar, 2)
            .expect("wavelet");
        assert_eq!(w.noise_sigma, 0.0, "{w:?}");
        assert_eq!(w.significant_details, 0, "{w:?}");
        // Canny: no edges in an invisible pattern.
        let canny = crate::leap16::canny_report(&c, 1.0, 0.1, 0.3).expect("canny");
        assert_eq!(canny.edge_count, 0, "{canny:?}");
        assert_eq!(canny.max_magnitude, 0.0, "{canny:?}");
        // GLCM texture: flat, zero contrast.
        let glcm = crate::leap16::glcm_report(&c, 8, 1).expect("glcm");
        assert_eq!(glcm.mean.contrast, 0.0, "{glcm:?}");
        // HOG: no gradient votes.
        let hog = crate::leap17::hog_report(&c).expect("hog");
        assert_eq!(hog.mean_magnitude, 0.0, "{hog:?}");
        // Saliency: same verdict as transparent black.
        let sal = crate::leap17::saliency_report(&c).expect("saliency");
        let flat = crate::leap17::saliency_report(&Canvas::new(16, 16, 0)).expect("flat");
        assert_eq!(sal.max, flat.max);
        assert_eq!(sal.peak.is_some(), flat.peak.is_some());
        // Forensic noise: invisible checkerboard is not sensor noise.
        let noise = crate::leap18::noise_report(&c, 8).expect("noise");
        assert_eq!(noise.median_std, 0.0, "{noise:?}");
        // Phase correlation against transparent black: the
        // invisible pattern must not produce a confident peak
        // that the flat-vs-flat pair does not.
        let flat_c = Canvas::new(16, 16, 0);
        let shift = crate::leap15::phase_correlation(&flat_c, &c).expect("phase");
        let flat_shift = crate::leap15::phase_correlation(&flat_c, &flat_c).expect("phase flat");
        assert!(
            shift.peak <= flat_shift.peak + 1e-9,
            "peak {} vs flat {}",
            shift.peak,
            flat_shift.peak
        );
    }

    #[test]
    fn leap_color_science_alpha0_is_transparent_black() {
        // OKLab / CAM16 of invisible red is that of transparent
        // black, not of opaque red.
        assert_eq!(
            crate::leap18::argb_to_oklab(0x00ff_0000),
            crate::leap18::argb_to_oklab(0)
        );
        let viewing = crate::leap23::Cam16Viewing::srgb_average();
        assert_eq!(
            crate::leap23::cam16_from_argb(0x00ff_0000, &viewing),
            crate::leap23::cam16_from_argb(0, &viewing)
        );
        // Illuminant estimation over a fully transparent canvas
        // sees no light: it must not report the stored RGB as
        // a confident illuminant distinct from transparent black.
        let c = Canvas::new(8, 8, 0x00ff_8040);
        let flat = Canvas::new(8, 8, 0);
        assert_eq!(
            crate::leap22::estimate_illuminant(&c, crate::leap22::ConstancyMethod::GrayWorld),
            crate::leap22::estimate_illuminant(&flat, crate::leap22::ConstancyMethod::GrayWorld)
        );
    }

    // --- degenerate scores must refuse, not award perfect ------

    #[test]
    fn degenerate_scores_refuse() {
        // One cluster has no silhouette / Davies-Bouldin score.
        let pts = [[0.0, 0.0], [1.0, 0.0], [2.0, 0.0]];
        assert!(crate::leap20::silhouette_score(&pts, &[0, 0, 0]).is_none());
        assert!(crate::leap20::davies_bouldin(&pts, &[0, 0, 0]).is_none());
        // All-noise labels likewise.
        assert!(crate::leap20::silhouette_score(&pts, &[-1, -1, -1]).is_none());
        // Collinear points do not define a circle.
        assert!(crate::leap16::fit_circle_kasa(&[(0.0, 0.0), (1.0, 0.0), (2.0, 0.0)]).is_none());
        // Collinear correspondences do not define a homography.
        let pairs = [
            ((0.0, 0.0), (0.0, 0.0)),
            ((1.0, 0.0), (1.0, 0.0)),
            ((2.0, 0.0), (2.0, 0.0)),
            ((3.0, 0.0), (3.0, 0.0)),
        ];
        assert!(crate::leap14::estimate_homography(&pairs).is_none());
        // Empty QR payload / oversized payload refuse.
        assert!(crate::leap22::qr_encode(&[], crate::leap22::QrLevel::M).is_none());
        assert!(crate::leap22::qr_version_for(usize::MAX, crate::leap22::QrLevel::L).is_none());
        // GP leave-one-out with a single sample cannot validate.
        let spec = crate::leap21::GpSpec {
            kernel: crate::leap21::GpKernel::Rbf,
            length_scale: 1.0,
            signal_variance: 1.0,
            noise_variance: 0.01,
            mean: 0.0,
        };
        assert!(crate::leap21::gp_loo_rmse(&[[0.0, 0.0, 1.0]], &spec).is_none());
        assert!(crate::leap21::gp_loo_rmse(&[], &spec).is_none());
    }
}
