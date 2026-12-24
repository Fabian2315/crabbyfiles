//! Proof round 15: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-14):
//! - producers refuse parameters they cannot honour
//!   instead of silently clamping them into a different
//!   request (Poisson spacing/geometry, Gabor kernel
//!   parameters, Chan-Vese spec, GMM shape, warp focal);
//! - forged pub-field structs are validated against their
//!   defining invariants (Gabor kernel taps, structure
//!   tensor PSD, HOG block norms, GMM weights/variances,
//!   QR data modules incl. Reed-Solomon + padding, DLA
//!   seed/steps realizability, homography singularity);
//! - no-evidence inputs do not report success (flat
//!   keypoint descriptors, flat-vs-flat HOG distance,
//!   flat Chan-Vese, inert CMY ink, all-foreground
//!   distance report, box-counting dimension outside
//!   [0, 2]);
//! - near-transparent (alpha-1) stored RGB does not
//!   surface as scene colour (atmospheric light, CAM16);
//! - work/allocation products are charged before the
//!   materialisation they bound (Chan-Vese pixels x
//!   iterations, copy-move windows, box-filter integral
//!   cancellation).

#[cfg(test)]
mod tests {
    use crate::canvas::Canvas;
    use crate::leap14::{
        estimate_homography, fit_gmm, project_point, ransac_homography, warp_bounds,
        warp_projection, GaussianComponent, GaussianMixture, HomographyMatrix, Projection,
    };
    use crate::leap15::{
        demosaic, gabor_kernel, gabor_response, poisson_disk, poisson_disk_variable, BayerPattern,
        DemosaicMethod, GaborKernel,
    };
    use crate::leap16::{chan_vese_segment, distance_report, ChanVeseSpec, StructureTensor};
    use crate::leap17::{describe_keypoints, hog_descriptor, hog_distance, HogSpec, Keypoint};
    use crate::leap18::copy_move_detect;
    use crate::leap22::{
        box_filter_field, estimate_atmospheric_light, qr_encode, qr_render, qr_report,
        transmission_map, QrLevel,
    };
    use crate::leap22_geo::{convex_hull22, polygon_area22};
    use crate::leap23::{cam16_from_argb, invert_cmy, Cam16Viewing, NeugebauerModel};
    use crate::leap23_agents::DlaResult;
    use crate::leap23_gen::{box_counting_dimension, render_turtle, TurtleDrawing, TurtleSegment};
    use crate::pro_tools::Homography;

    fn canvas(w: u32, h: u32, pixels: Vec<u32>) -> Canvas {
        Canvas::from_pixels(w, h, pixels).unwrap()
    }

    fn flat(w: u32, h: u32, px: u32) -> Canvas {
        canvas(w, h, vec![px; (w * h) as usize])
    }

    // --- silent clamps become refusals ---

    #[test]
    fn proof15_poisson_clamps_refuse() {
        // min_dist past the internal 4096 clamp: points
        // would be ~4096 apart, violating the requested
        // minimum spacing while reporting success.
        assert!(poisson_disk(20_000.0, 100.0, 10_000.0, 1).is_empty());
        // Geometry past the 16384 clamp is not sampled
        // over the requested rectangle.
        assert!(poisson_disk(20_000.0, 100.0, 8.0, 1).is_empty());
        assert!(poisson_disk(100.0, 20_000.0, 8.0, 1).is_empty());
        // min_dist below the 0.25 floor is silently
        // coarsened.
        assert!(poisson_disk(10.0, 10.0, 0.1, 1).is_empty());
        // Honest requests still sample.
        assert!(!poisson_disk(100.0, 100.0, 8.0, 1).is_empty());
    }

    #[test]
    fn proof15_poisson_variable_ratio_refuse() {
        // Radius ratio 2..4096: the neighbourhood scan
        // reach is clamped to 64 cells, so large-radius
        // spacing cannot be honoured.
        let pts = poisson_disk_variable(100.0, 100.0, 1, &|x, _| {
            if x < 50.0 {
                2.0
            } else {
                4096.0
            }
        });
        assert!(pts.is_empty(), "{} points", pts.len());
        // A radius field returning non-finite values at
        // probe points is not a spacing field.
        assert!(poisson_disk_variable(100.0, 100.0, 1, &|_, _| f32::NAN).is_empty());
    }

    #[test]
    fn proof15_gabor_kernel_params_refuse() {
        for (wl, ori, bw, aspect) in [
            (1.0f32, 0.0f32, 1.0f32, 0.5f32), // wavelength < 2
            (1000.0, 0.0, 1.0, 0.5),          // wavelength > 512
            (8.0, 0.0, f32::NAN, 0.5),        // bandwidth NaN
            (8.0, 0.0, 0.0, 0.5),             // bandwidth < 0.25
            (8.0, 0.0, 10.0, 0.5),            // bandwidth > 4
            (8.0, 0.0, 1.0, 0.0),             // aspect 0
            (8.0, 0.0, 1.0, 2.0),             // aspect > 1
            (8.0, 0.0, 1.0, f32::NAN),        // aspect NaN
            (8.0, 100.0, 1.0, 0.5),           // orientation precision lost
        ] {
            assert!(
                gabor_kernel(wl, ori, bw, aspect).is_none(),
                "wl {wl} ori {ori} bw {bw} aspect {aspect}"
            );
        }
        assert!(gabor_kernel(8.0, 0.0, 1.0, 0.5).is_some());
    }

    #[test]
    fn proof15_gabor_response_forged_kernel_refuse() {
        let c = flat(8, 8, 0xffff_ffff);
        let forged = |side: usize, even: Vec<f32>, odd: Vec<f32>| GaborKernel {
            side,
            even,
            odd,
            wavelength: 8.0,
            orientation: 0.0,
        };
        // All-zero kernel: magnitude 0 with a fabricated
        // phase of 0 everywhere.
        assert!(gabor_response(&c, &forged(3, vec![0.0; 9], vec![0.0; 9])).is_none());
        // NaN taps are silently skipped by convolution.
        let mut even = vec![0.0; 9];
        even[4] = f32::NAN;
        assert!(gabor_response(&c, &forged(3, even, vec![0.0; 9])).is_none());
        // Even side has no centre tap; producer sides are odd.
        assert!(gabor_response(&c, &forged(2, vec![0.25; 4], vec![0.0; 4])).is_none());
        // Huge taps overflow the magnitude to inf.
        assert!(gabor_response(&c, &forged(3, vec![f32::MAX; 9], vec![0.0; 9])).is_none());
        // A real kernel still responds.
        let real = gabor_kernel(8.0, 0.0, 1.0, 0.5).unwrap();
        assert!(gabor_response(&c, &real).is_some());
    }

    #[test]
    fn proof15_demosaic_degenerate_and_raw_refuse() {
        for method in [DemosaicMethod::Bilinear, DemosaicMethod::Malvar] {
            // A 1-wide / 1-tall Bayer strip never samples
            // one channel; copying the sampled channel into
            // it fabricates colour.
            assert!(demosaic(&[0.5; 4], 1, 4, BayerPattern::Rggb, method).is_none());
            assert!(demosaic(&[0.5; 4], 4, 1, BayerPattern::Rggb, method).is_none());
            assert!(demosaic(&[0.5], 1, 1, BayerPattern::Rggb, method).is_none());
            // Raw samples are documented 0..=1; NaN/out-of-
            // range must not sanitise into black/white.
            for raw in [
                [f32::NAN, 0.0, 0.0, 0.0],
                [2.0, 0.0, 0.0, 0.0],
                [-0.5, 0.0, 0.0, 0.0],
                [f32::INFINITY, 0.0, 0.0, 0.0],
            ] {
                assert!(demosaic(&raw, 2, 2, BayerPattern::Rggb, method).is_none());
            }
            assert!(demosaic(&[0.25; 4], 2, 2, BayerPattern::Rggb, method).is_some());
        }
    }

    // --- forged structs / producer honesty ---

    #[test]
    fn proof15_structure_tensor_forged_psd() {
        let tensor = |jxx: f32, jxy: f32, jyy: f32| StructureTensor {
            width: 1,
            height: 1,
            jxx: vec![jxx],
            jxy: vec![jxy],
            jyy: vec![jyy],
        };
        // det < 0: not a structure tensor. Eigenvalue
        // clamping fabricated perfect coherence.
        let forged = tensor(0.0, 1.0, 0.0);
        assert_eq!(forged.eigenvalues_at(0, 0), (0.0, 0.0));
        assert_eq!(forged.coherence_at(0, 0), 0.0);
        assert_eq!(forged.cornerness_at(0, 0), 0.0);
        // Negative diagonal is equally impossible.
        assert_eq!(tensor(-1.0, 0.0, -1.0).eigenvalues_at(0, 0), (0.0, 0.0));
        // NaN must not surface as a NaN orientation.
        let nan = tensor(f32::NAN, 0.0, 1.0);
        assert_eq!(nan.eigenvalues_at(0, 0), (0.0, 0.0));
        assert_eq!(nan.orientation_at(0, 0), 0.0);
        assert_eq!(nan.coherence_at(0, 0), 0.0);
        // Extreme finite entries stay finite.
        let (l1, l2) = tensor(1.0e38, 1.0e38, 1.0e38).eigenvalues_at(0, 0);
        assert!(l1.is_finite() && l2.is_finite(), "{l1} {l2}");
        // A genuine tensor still measures.
        let real = tensor(2.0, 0.0, 1.0);
        assert_eq!(real.eigenvalues_at(0, 0), (2.0, 1.0));
    }

    #[test]
    fn proof15_distance_report_all_foreground_and_mean() {
        // All foreground: no background exists, so inside
        // distance is undefined -- not max/mean 0 with no
        // deepest point at foreground_fraction 1.
        assert!(distance_report(&flat(4, 4, 0xffff_ffff), 0.5).is_none());
        // Mean inside distance is over foreground pixels,
        // not diluted by background zeros.
        let mut pixels = vec![0xff00_0000; 16];
        for y in 0..4 {
            pixels[y * 4] = 0xffff_ffff;
            pixels[y * 4 + 1] = 0xffff_ffff;
        }
        let report = distance_report(&canvas(4, 4, pixels), 0.5).unwrap();
        assert_eq!(report.foreground_fraction, 0.5);
        assert_eq!(report.max_inside_distance, 2.0);
        assert_eq!(report.mean_inside_distance, 1.5);
        assert_eq!(report.deepest.map(|(x, _)| x), Some(0));
    }

    fn disc_canvas() -> Canvas {
        let mut pixels = vec![0xff00_0000; 32 * 32];
        for y in 0..32i32 {
            for x in 0..32i32 {
                if (x - 16).pow(2) + (y - 16).pow(2) < 100 {
                    pixels[(y * 32 + x) as usize] = 0xffff_ffff;
                }
            }
        }
        canvas(32, 32, pixels)
    }

    #[test]
    fn proof15_chan_vese_spec_and_flat_refuse() {
        // Flat field: the returned "segmentation" was the
        // initial centred circle, fabricated from nothing.
        assert!(chan_vese_segment(&flat(32, 32, 0xff80_8080), ChanVeseSpec::default()).is_none());
        let disc = disc_canvas();
        for spec in [
            ChanVeseSpec {
                iterations: 0,
                ..ChanVeseSpec::default()
            },
            ChanVeseSpec {
                iterations: 2001,
                ..ChanVeseSpec::default()
            },
            ChanVeseSpec {
                mu: f32::NAN,
                ..ChanVeseSpec::default()
            },
            ChanVeseSpec {
                lambda_in: 0.0,
                lambda_out: 0.0,
                ..ChanVeseSpec::default()
            },
            ChanVeseSpec {
                dt: 0.0,
                ..ChanVeseSpec::default()
            },
            ChanVeseSpec {
                dt: f32::INFINITY,
                ..ChanVeseSpec::default()
            },
        ] {
            assert!(chan_vese_segment(&disc, spec).is_none(), "{spec:?}");
        }
        assert!(chan_vese_segment(&disc, ChanVeseSpec::default()).is_some());
    }

    #[test]
    fn proof15_chan_vese_product_cap() {
        // 1024x1024 x 300 iterations is ~314M pixel-steps
        // plus EDT renormalisations; charge the product.
        let mut pixels = vec![0xff00_0000; 1024 * 1024];
        for px in pixels.iter_mut().take(512 * 1024) {
            *px = 0xffff_ffff;
        }
        let spec = ChanVeseSpec {
            iterations: 300,
            ..ChanVeseSpec::default()
        };
        assert!(chan_vese_segment(&canvas(1024, 1024, pixels), spec).is_none());
    }

    #[test]
    fn proof15_homography_singular_dst_refuse() {
        let src = [(0.0, 0.0), (1.0, 0.0), (1.0, 1.0), (0.0, 1.0)];
        // Three collinear destination points: the solved
        // matrix is singular and does not even map its
        // own correspondences.
        let collinear = [(0.0, 0.0), (1.0, 0.0), (2.0, 0.0), (0.0, 1.0)];
        let pairs: Vec<_> = src.iter().copied().zip(collinear).collect();
        assert!(estimate_homography(&pairs).is_none());
        // Duplicate destination points likewise.
        let dup = [(0.0, 0.0), (0.0, 0.0), (1.0, 0.0), (0.0, 1.0)];
        let pairs: Vec<_> = src.iter().copied().zip(dup).collect();
        assert!(estimate_homography(&pairs).is_none());
        // pro_tools twin, documented "no three collinear".
        let src32 = [(0.0f32, 0.0f32), (1.0, 0.0), (1.0, 1.0), (0.0, 1.0)];
        let col32 = [(0.0f32, 0.0f32), (1.0, 0.0), (2.0, 0.0), (0.0, 1.0)];
        assert!(Homography::from_correspondences(src32, col32).is_none());
        // Honest correspondences still solve.
        let pairs: Vec<_> = src.iter().copied().zip(src).collect();
        assert!(estimate_homography(&pairs).is_some());
        assert!(Homography::from_correspondences(src32, src32).is_some());
    }

    #[test]
    fn proof15_describe_flat_refuse() {
        // Producer emitted the all-zero descriptor its own
        // validator (proof13) refuses to match.
        let kp = Keypoint {
            x: 32.0,
            y: 32.0,
            scale: 1.6,
            octave: 0,
            response: 0.1,
            orientation: 0.0,
        };
        assert!(describe_keypoints(&flat(64, 64, 0xff80_8080), &[kp]).is_none());
    }

    #[test]
    fn proof15_hog_zero_and_forged_block_refuse() {
        let spec = HogSpec::default();
        let black = hog_descriptor(&flat(64, 64, 0xff00_0000), spec).unwrap();
        let white = hog_descriptor(&flat(64, 64, 0xffff_ffff), spec).unwrap();
        // Flat vs flat is no evidence, not a perfect match.
        assert_eq!(hog_distance(&black, &white), None);
        // Forged block norms: producer blocks are L2-Hys
        // (norm 0 or ~1); all-ones / all-0.2 blocks have
        // norm 6 / 1.2.
        let mut gradient_pixels = Vec::new();
        for _y in 0..64 {
            for x in 0..64u32 {
                let v = (x * 4) as u32;
                gradient_pixels.push(0xff00_0000 | (v << 16) | (v << 8) | v);
            }
        }
        let real = hog_descriptor(&canvas(64, 64, gradient_pixels), spec).unwrap();
        assert_eq!(hog_distance(&real, &real), Some(0.0));
        for fill in [1.0f32, 0.2] {
            let mut forged = real.clone();
            forged.values = vec![fill; forged.values.len()];
            assert_eq!(hog_distance(&forged, &real), None, "fill {fill}");
        }
    }

    #[test]
    fn proof15_gmm_forged_refuse() {
        let comp = |weight: f64, variance: [f64; 3]| GaussianComponent {
            weight,
            mean: [0.0; 3],
            variance,
        };
        let honest = GaussianMixture {
            components: vec![comp(1.0, [1.0; 3])],
        };
        assert!(honest.log_probability([0.0; 3]).is_finite());
        assert_eq!(honest.assign([0.0; 3]), Some(0));
        for forged in [
            // Infinite weight reported +inf log-probability.
            GaussianMixture {
                components: vec![comp(f64::INFINITY, [1.0; 3])],
            },
            // Negative weight silently floored to 1e-12.
            GaussianMixture {
                components: vec![comp(-1.0, [1.0; 3])],
            },
            // Weights summing to 1.8 are not a mixture.
            GaussianMixture {
                components: vec![comp(0.9, [1.0; 3]), comp(0.9, [1.0; 3])],
            },
            // Negative/zero variance silently floored,
            // fabricating a sharp density at the mean.
            GaussianMixture {
                components: vec![comp(1.0, [-1.0, 1.0, 1.0])],
            },
            GaussianMixture {
                components: vec![comp(1.0, [0.0; 3])],
            },
            // More components than fit_gmm can produce.
            GaussianMixture {
                components: vec![comp(1.0 / 9.0, [1.0; 3]); 9],
            },
        ] {
            assert_eq!(
                forged.log_probability([0.0; 3]),
                f64::NEG_INFINITY,
                "{forged:?}"
            );
            assert_eq!(forged.assign([0.0; 3]), None, "{forged:?}");
        }
        // Component log-density itself refuses forged
        // variance / non-finite colour instead of NaN.
        assert_eq!(
            comp(1.0, [-1.0; 3]).log_density([0.0; 3]),
            f64::NEG_INFINITY
        );
        assert_eq!(
            comp(1.0, [1.0; 3]).log_density([f64::NAN, 0.0, 0.0]),
            f64::NEG_INFINITY
        );
    }

    #[test]
    fn proof15_fit_gmm_params_refuse() {
        let colours = [[10.0, 20.0, 30.0], [200.0, 210.0, 220.0]];
        // components / iterations were silently clamped.
        assert!(fit_gmm(&colours, 0, 2).is_none());
        assert!(fit_gmm(&colours, 9, 2).is_none());
        assert!(fit_gmm(&colours, 3, 2).is_none()); // more than samples
        assert!(fit_gmm(&colours, 2, 201).is_none());
        assert!(fit_gmm(&colours, 2, 2).is_some());
    }

    #[test]
    fn proof15_project_point_extreme_refuse() {
        for proj in [Projection::Cylindrical, Projection::Spherical] {
            // dx/dy overflow to inf, then inf/inf = NaN
            // inside a Some.
            assert_eq!(
                project_point(proj, 1.0e308, 1.0e308, (-1.0e308, -1.0e308), 1.0),
                None
            );
            assert!(project_point(proj, 10.0, 10.0, (0.0, 0.0), 100.0).is_some());
        }
        // focal * dy overflows though the true v is finite.
        assert_eq!(
            project_point(Projection::Cylindrical, 0.0, 1.0e308, (0.0, 0.0), 1.0e308),
            None
        );
    }

    #[test]
    fn proof15_warp_projection_cylindrical_no_wrap() {
        // focal 1: output columns past |u| = pi/2 are
        // outside the forward projection's range and must
        // stay transparent, not wrap via tan periodicity.
        let out =
            warp_projection(&flat(64, 48, 0xffff_ffff), Projection::Cylindrical, 1.0).unwrap();
        for x in 34..64 {
            assert_eq!(out.pixels[24 * 64 + x], 0, "x {x} wrapped");
        }
        assert_ne!(out.pixels[24 * 64 + 32], 0);
        // Non-positive / non-finite focal is not silently
        // replaced with the canvas width.
        for focal in [0.0f32, -5.0, f32::NAN, f32::INFINITY] {
            assert!(
                warp_projection(&flat(8, 8, 0xffff_ffff), Projection::Spherical, focal).is_none(),
                "focal {focal}"
            );
        }
    }

    #[test]
    fn proof15_homography_scale_invariance() {
        // 1e-13 * I is exactly identity projectively;
        // absolute thresholds refused it everywhere.
        let tiny = HomographyMatrix {
            m: [1e-13, 0.0, 0.0, 0.0, 1e-13, 0.0, 0.0, 0.0, 1e-13],
        };
        assert_eq!(tiny.apply(3.0, 4.0), Some((3.0, 4.0)));
        assert!(tiny.inverse().is_some());
        assert_eq!(tiny.normalized().m[8], 1.0);
        assert_eq!(tiny.normalized().apply(3.0, 4.0), Some((3.0, 4.0)));
        // diag(1e-10, 1e-10, 1) inverse is diag(1e10, 1e10, 1).
        let diag = HomographyMatrix {
            m: [1e-10, 0.0, 0.0, 0.0, 1e-10, 0.0, 0.0, 0.0, 1.0],
        };
        let inv = diag.inverse().unwrap();
        assert_eq!(inv.apply(1.0, 1.0), Some((1.0e10, 1.0e10)));
        // Corrected seeded expectation: the true inverse
        // diag(1e-308, 1e-308, 1e308) is representable, so
        // equilibrated inversion returns it (finite)
        // rather than refusing on adjugate overflow.
        let extreme = HomographyMatrix {
            m: [1e308, 0.0, 0.0, 0.0, 1e308, 0.0, 0.0, 0.0, 1e-308],
        };
        let inv = extreme.inverse().unwrap();
        assert!(inv.m.iter().all(|v| v.is_finite()), "{:?}", inv.m);
        assert!((inv.m[0] / 1e-308 - 1.0).abs() < 1e-12, "{}", inv.m[0]);
        assert!((inv.m[8] / 1e308 - 1.0).abs() < 1e-12, "{}", inv.m[8]);
        // Estimation is scale-invariant too.
        let s = 1e-13;
        let pairs = [
            ((0.0, 0.0), (0.0, 0.0)),
            ((s, 0.0), (s, 0.0)),
            ((s, s), (s, s)),
            ((0.0, s), (0.0, s)),
        ];
        let h = estimate_homography(&pairs).unwrap();
        let (u, v) = h.apply(s, s).unwrap();
        assert!((u - s).abs() < 1e-20 && (v - s).abs() < 1e-20, "{u} {v}");
    }

    #[test]
    fn proof15_warp_bounds_horizon_refuse() {
        // Horizon line x = 32 crosses the frame interior:
        // corner-only bounds reported a folded 67x130
        // output as success.
        let h = HomographyMatrix {
            m: [1.0, 0.0, 0.0, 0.0, 1.0, 0.0, -1.0 / 32.0, 0.0, 1.0],
        };
        assert!(warp_bounds(&h, 64, 64).is_none());
        assert!(warp_bounds(&HomographyMatrix::identity(), 64, 64).is_some());
    }

    #[test]
    fn proof15_ransac_nonfinite_refuse() {
        let mut pairs: Vec<((f64, f64), (f64, f64))> = Vec::new();
        for i in 0..8 {
            for j in 0..5 {
                let p = (i as f64 * 10.0, j as f64 * 10.0);
                pairs.push((p, p));
            }
        }
        assert!(ransac_homography(&pairs, 1.0, 100, 7).is_some());
        // A NaN correspondence is hostile input, not an
        // ordinary outlier to silently drop (the estimator
        // and reprojection error both refuse it).
        pairs.push(((f64::NAN, 0.0), (0.0, 0.0)));
        assert!(ransac_homography(&pairs, 1.0, 100, 7).is_none());
        pairs.pop();
        assert!(ransac_homography(&pairs, 1.0, 0, 7).is_none());
    }

    #[test]
    fn proof15_qr_data_forgery_refuse() {
        let code = qr_encode(b"HELLO", QrLevel::M).unwrap();
        assert!(qr_render(&code, 2, 4).is_some());
        assert!(qr_report(&code).is_some());
        // Flip one data module (bottom-right is the first
        // data bit): function modules still match, but
        // the Reed-Solomon syndrome / padding no longer
        // describe any payload.
        let mut forged = code.clone();
        let last = forged.modules.len() - 1;
        forged.modules[last] = !forged.modules[last];
        assert!(qr_render(&forged, 2, 4).is_none());
        assert!(qr_report(&forged).is_none());
        // Flip a module in the middle of the symbol.
        let mut forged = code;
        let mid = forged.modules.len() / 2;
        forged.modules[mid] = !forged.modules[mid];
        assert!(qr_report(&forged).is_none());
    }

    #[test]
    fn proof15_box_filter_integral_cancellation() {
        // Radius 0 is the identity. The integral image
        // summed 1e30 values first, so prefix differences
        // for the small tail cancelled to garbage.
        let mut field = vec![1.0f32; 4096];
        for v in field.iter_mut().take(2048) {
            *v = 1.0e30;
        }
        let out = box_filter_field(&field, 4096, 1, 0).unwrap();
        assert_eq!(out[3000], 1.0);
        assert_eq!(out[4095], 1.0);
        assert_eq!(out[0], 1.0e30);
    }

    #[test]
    fn proof15_atmospheric_alpha1_and_dark_range() {
        // Alpha-1 white is invisible; it must not be
        // selected as the atmospheric light over opaque
        // black.
        let c = canvas(2, 1, vec![0x01ff_ffff, 0xff00_0000]);
        let air = estimate_atmospheric_light(&c, &[1.0, 0.0], 0.5).unwrap();
        assert!(air.iter().all(|&v| v < 0.01), "{air:?}");
        // Forged dark-channel values outside 0..=1 refuse.
        assert!(estimate_atmospheric_light(&c, &[100.0, 0.0], 0.5).is_none());
        assert!(estimate_atmospheric_light(&c, &[-1.0, 0.0], 0.5).is_none());
        // Airlight outside 0..=1 is not clamped into range.
        let grey = flat(4, 4, 0xff80_8080);
        assert!(transmission_map(&grey, [2.0, 0.5, 0.5], 0.95, 1).is_none());
        assert!(transmission_map(&grey, [-1.0, 0.5, 0.5], 0.95, 1).is_none());
        assert!(transmission_map(&grey, [0.5, 0.5, 0.5], 0.95, 1).is_some());
    }

    #[test]
    fn proof15_hull_area_magnitude() {
        // f32 cross products overflowed to inf/NaN at
        // 1e30 coordinates and the hull came back wrong.
        let pts = [
            (0.0f32, 0.0f32),
            (1.0e30, 0.0),
            (1.0e30, 1.0e30),
            (0.0, 1.0e30),
            (5.0e29, 5.0e29),
        ];
        assert_eq!(convex_hull22(&pts).len(), 4);
        // Area beyond f32 range is refused (0 convention),
        // not reported as inf.
        let tri = [(0.0f32, 0.0f32), (1.0e30, 0.0), (0.0, 1.0e30)];
        assert_eq!(polygon_area22(&tri), 0.0);
        assert_eq!(polygon_area22(&[(0.0, 0.0), (2.0, 0.0), (0.0, 2.0)]), 2.0);
    }

    #[test]
    fn proof15_cam16_alpha1_premultiplied() {
        let viewing = Cam16Viewing::srgb_average();
        let opaque = cam16_from_argb(0xffff_0000, &viewing).unwrap();
        let ghost = cam16_from_argb(0x01ff_0000, &viewing).unwrap();
        // Alpha-1 red is (nearly) invisible: it must not
        // report the opaque red appearance correlates.
        assert!(ghost.j < opaque.j * 0.1, "{} vs {}", ghost.j, opaque.j);
        assert!(ghost.c < opaque.c * 0.1, "{} vs {}", ghost.c, opaque.c);
    }

    #[test]
    fn proof15_invert_cmy_inert_ink_refuse() {
        // Make the third ink inert: primaries differing
        // only in that ink are identical, so its coverage
        // is unidentifiable and any returned value is
        // fabricated (the all-flat case was proof13).
        let mut model = NeugebauerModel::default_cmy();
        for mask in 0..4 {
            model.primaries[mask | 4] = model.primaries[mask].clone();
        }
        let target = model.predict(&[0.2, 0.5, 0.7]).unwrap();
        assert!(invert_cmy(&model, [target[0], target[1], target[2]]).is_none());
        // The honest model still inverts.
        let honest = NeugebauerModel::default_cmy();
        let target = honest.predict(&[0.2, 0.5, 0.7]).unwrap();
        assert!(invert_cmy(&honest, [target[0], target[1], target[2]]).is_some());
    }

    #[test]
    fn proof15_box_counting_dimension_range() {
        // Counts 2 -> 5 over resolutions 2 -> 3 give a
        // regression slope of ~2.26, outside the [0, 2]
        // range a planar set can have: refuse rather
        // than report an impossible dimension.
        let mut points = vec![(0.0f64, 0.0f64), (1.0, 1.0)];
        for i in 0..10 {
            for j in 0..10 {
                points.push((0.51 + 0.05 * i as f64, 0.51 + 0.05 * j as f64));
            }
        }
        assert!(box_counting_dimension(&points, &[2, 3]).is_none());
    }

    #[test]
    fn proof15_turtle_width_not_clamped() {
        // Segment width 128 (the spec maximum) rendered
        // with a stamp radius clamped to 32px: the drawn
        // stroke was half its claimed width.
        let drawing = TurtleDrawing {
            segments: vec![TurtleSegment {
                x1: 0.0,
                y1: 0.0,
                x2: 10.0,
                y2: 0.0,
                depth: 0,
                width: 128.0,
            }],
            bounds: (0.0, 0.0, 10.0, 0.0),
            end: (10.0, 0.0),
            max_depth: 0,
            total_length: 10.0,
            draw_count: 1,
            move_count: 0,
        };
        let out = render_turtle(&drawing, 101, 101, 0xff00_0000, 0xffff_ffff).unwrap();
        assert_eq!(out.pixels[50], 0xffff_ffff, "top-centre not stamped");
    }

    #[test]
    fn proof15_dla_forged_seed_and_steps() {
        // A 10-particle cluster with steps_used = 1: each
        // particle after the seed consumes at least one
        // walker step, so this is unrealizable. The seed
        // is also off-centre, which the producer never
        // emits (seed is width/2, height/2).
        let (w, h) = (21usize, 21usize);
        let mut age = vec![-1i64; w * h];
        for i in 0..10usize {
            age[10 * w + 5 + i] = i as i64;
        }
        let forged = DlaResult {
            width: w as u32,
            height: h as u32,
            age: age.clone(),
            particle_count: 10,
            seed_x: 5,
            seed_y: 10,
            radius_of_gyration: 0.0,
            max_radius: 0.0,
            steps_used: 1,
        };
        // Radii recomputed honestly so only seed/steps
        // realizability can refuse it.
        let mut forged = forged;
        let (mut sum_d2, mut max_d2) = (0.0f64, 0.0f64);
        for i in 0..10usize {
            let d2 = (i as f64).powi(2);
            sum_d2 += d2;
            max_d2 = max_d2.max(d2);
        }
        forged.radius_of_gyration = (sum_d2 / 10.0).sqrt();
        forged.max_radius = max_d2.sqrt();
        assert!(!forged.validate());
        // Centred seed but still too few steps.
        let mut age = vec![-1i64; w * h];
        for i in 0..10usize {
            age[10 * w + 10 + i] = i as i64;
        }
        let mut forged2 = DlaResult {
            age,
            seed_x: 10,
            ..forged
        };
        forged2.steps_used = 1;
        assert!(!forged2.validate());
        forged2.steps_used = 9;
        assert!(forged2.validate());
    }

    #[test]
    fn proof15_copy_move_window_cap() {
        // ~1M sliding windows were materialised as
        // signature buckets before any candidate-pair
        // cap; charge/refuse the window count up front.
        let mut pixels = Vec::with_capacity(1024 * 1024);
        let mut state = 0x1234_5678u32;
        for _ in 0..1024 * 1024 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let v = (state >> 24) & 0xff;
            pixels.push(0xff00_0000 | (v << 16) | (v << 8) | v);
        }
        assert!(copy_move_detect(&canvas(1024, 1024, pixels), 8, 1, 0.0).is_none());
    }
}
