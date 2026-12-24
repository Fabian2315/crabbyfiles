//! Proof round 6: hostile-input / false-ready depth over
//! surfaces earlier rounds did not cover — leap20 (stereo /
//! Radon / clustering / factorisation), leap22 (dehaze /
//! colour constancy / pigments), leap22_geo warps,
//! leap23_agents / leap23_gen renderers, font_picker and
//! strings.
//!
//! Invariants pinned here (same family as rounds 1–5):
//! - alpha-0 stored RGB never influences a visible result,
//!   a score, or an estimate, and rendered alpha-0 pixels
//!   are canonical transparent black;
//! - hand-built pub-field structs cannot smuggle
//!   inconsistent geometry/history past `validate()` into
//!   a success answer;
//! - quadratic work/memory terms are charged against the
//!   module work budget, not just the linear term;
//! - extreme-but-finite parameters produce a finite honest
//!   answer or `None`, never `Some(NaN)` / `Some(inf)`.

#[cfg(test)]
mod tests {
    use crate::canvas::Canvas;
    use crate::font_picker::sanitize_family_name;
    use crate::leap20::{
        anaglyph, canvas_color_pca, davies_bouldin, dbscan, dbscan_canvas_colors, fill_occlusions,
        nmf, pca_fit, radon_transform, render_iso_mesh, sdf_volume, CaResult, DbscanResult,
        Dendrogram, DisparityMap, EigenDecomp, IsoMesh, KdTree, Merge, NmfResult, PcaModel,
        SdfShape,
    };
    use crate::leap22::{
        apply_haze, correct_illuminant, dark_channel, dehaze, estimate_atmospheric_light,
        estimate_illuminant, glaze_reflectance, illuminant_angular_error,
        ks_ratio_from_reflectance, mix_pigments, ConstancyMethod, DehazeSpec, Pigment,
    };
    use crate::leap22_geo::{
        gradient_magnitude_volume, raycast_volume, warp_canvas_mls, warp_canvas_tps, MlsKind,
        ScalarVolume, TransferFunction, VolumeCamera, VolumeMode,
    };
    use crate::leap23::{delta_e_cam16_ucs, fit_yule_nielsen_n, Cam16, NeugebauerModel};
    use crate::leap23_agents::{render_dla_shaded, DlaResult};
    use crate::leap23_gen::{
        fractal_stats, render_points_density, render_turtle, FractalField, LSystem, TurtleDrawing,
        TurtleSegment,
    };
    use crate::strings::parse_supported_locale;

    fn canvas(w: u32, h: u32, pixels: Vec<u32>) -> Canvas {
        Canvas::from_pixels(w, h, pixels).expect("test canvas")
    }

    // --- leap20: alpha-0 stored RGB is invisible ---------------

    #[test]
    fn leap20_alpha0_stored_rgb_is_invisible() {
        // Radon integrates premultiplied luma: a transparent
        // white canvas projects exactly like transparent black.
        let white = canvas(4, 4, vec![0x00ff_ffff; 16]);
        let black = canvas(4, 4, vec![0x0000_0000; 16]);
        assert_eq!(
            radon_transform(&white, 4).unwrap().values,
            radon_transform(&black, 4).unwrap().values
        );
        // Anaglyph channels are premultiplied: invisible red /
        // cyan cannot become visible opaque colour.
        let ana = anaglyph(&white, &white).unwrap();
        assert!(ana.pixels.iter().all(|&p| p == 0xff00_0000), "{ana:?}");
        // Colour clustering sees transparent white and
        // transparent black as the same (transparent) colour,
        // distinct from opaque white.
        let mixed = canvas(3, 1, vec![0x00ff_ffff, 0x0000_0000, 0xffff_ffff]);
        let result = dbscan_canvas_colors(&mixed, 10.0, 2).unwrap();
        assert_eq!(result.labels[0], result.labels[1]);
        assert!(result.labels[0] >= 0);
        assert_eq!(result.labels[2], -1);
        // Colour PCA mean is the actual (premultiplied) colour,
        // including for a single-pixel canvas (which used to
        // report a zero-mean identity model for any colour).
        let red = canvas(1, 1, vec![0xffff_0000]);
        assert_eq!(canvas_color_pca(&red).unwrap().mean, vec![255.0, 0.0, 0.0]);
        let ghost = canvas(2, 1, vec![0x00ff_ffff, 0x00ff_ffff]);
        assert_eq!(canvas_color_pca(&ghost).unwrap().mean, vec![0.0, 0.0, 0.0]);
    }

    // --- leap20: quadratic terms are charged -------------------

    #[test]
    fn leap20_clustering_quadratic_work_is_capped() {
        // Davies-Bouldin compares every cluster pair: 24k
        // singleton clusters is ~576M pair ratios, past the
        // module work budget, and must refuse instead of
        // grinding (silhouette already charges n^2).
        let n = 24_000usize;
        let points: Vec<[f64; 1]> = (0..n).map(|i| [i as f64]).collect();
        let labels: Vec<i32> = (0..n).map(|i| i as i32).collect();
        assert!(davies_bouldin(&points, &labels).is_none());
        // DBSCAN materialised every neighbourhood: 7k
        // coincident points is 49M neighbour entries
        // (~400 MB of usize) from a 7k-point input. The total
        // neighbourhood size is now budgeted.
        let coincident = vec![[0.0f64, 0.0]; 7_000];
        assert!(dbscan(&coincident, 1.0, 2).is_none());
        // Ordinary sparse input still clusters.
        let sparse: Vec<[f64; 2]> = (0..100).map(|i| [i as f64 * 10.0, 0.0]).collect();
        assert!(dbscan(&sparse, 1.0, 1).is_some());
    }

    #[test]
    fn leap20_kdtree_huge_query_refused() {
        // Points are capped at 1e9 but queries were not: a
        // 1e308 query made every squared distance inf, so the
        // "nearest" point was an arbitrary tie and the reported
        // distance was inf.
        let tree = KdTree::new(&[[0.0f64, 0.0], [1.0e9, 0.0]]).unwrap();
        assert!(tree.nearest(&[1.0e308, 0.0]).is_none());
        assert!(tree.k_nearest(&[1.0e308, 0.0], 1).is_none());
        assert!(tree.radius_search(&[1.0e308, 0.0], 1.0).is_none());
        assert_eq!(tree.nearest(&[1.0e9, 0.0]).unwrap().0, 1);
    }

    // --- leap20: forged pub-field structs ----------------------

    #[test]
    fn leap20_forged_structs_do_not_validate() {
        // Dendrogram merges that reuse an already-merged
        // cluster (and lie about size) used to validate, and
        // labels_at then silently returned fewer than k
        // clusters.
        let forged = Dendrogram {
            n: 3,
            merges: vec![
                Merge {
                    left: 0,
                    right: 1,
                    height: 1.0,
                    size: 2,
                },
                Merge {
                    left: 0,
                    right: 2,
                    height: 1.0,
                    size: 2,
                },
            ],
        };
        assert!(!forged.validate());
        assert!(forged.labels_at(1).is_none());
        let honest = Dendrogram {
            n: 3,
            merges: vec![
                Merge {
                    left: 0,
                    right: 1,
                    height: 1.0,
                    size: 2,
                },
                Merge {
                    left: 3,
                    right: 2,
                    height: 2.0,
                    size: 3,
                },
            ],
        };
        assert!(honest.validate());
        assert_eq!(honest.labels_at(2).unwrap(), vec![0, 0, 1]);

        // DBSCAN result claiming 100 clusters over one label.
        let forged = DbscanResult {
            labels: vec![0, -1],
            clusters: 100,
            noise: 1,
            core: vec![true, false],
        };
        assert!(!forged.validate());

        // CA result whose history / period / extinction
        // contradict its cells.
        let forged = CaResult {
            width: 2,
            height: 1,
            cells: vec![true, false],
            population_history: vec![999],
            period: Some(0),
            extinct: true,
        };
        assert!(!forged.validate());

        // Eigendecomposition with zero "unit" vectors.
        let forged = EigenDecomp {
            values: vec![1.0, 0.5],
            vectors: vec![vec![0.0, 0.0], vec![0.0, 0.0]],
        };
        assert!(!forged.validate());

        // PCA model with negative eigenvalues / ratios over 1
        // claiming to explain variance it does not hold.
        let forged = PcaModel {
            mean: vec![0.0, 0.0],
            components: vec![vec![1.0, 0.0], vec![0.0, 1.0]],
            eigenvalues: vec![-1.0, 2.0],
            explained_variance_ratio: vec![2.0, 0.0],
        };
        assert!(!forged.validate());
        assert!(forged.components_for_variance(0.5).is_none());
        // Zero variance needs zero components, not one.
        let honest = PcaModel {
            mean: vec![0.0, 0.0],
            components: vec![vec![1.0, 0.0], vec![0.0, 1.0]],
            eigenvalues: vec![3.0, 1.0],
            explained_variance_ratio: vec![0.75, 0.25],
        };
        assert!(honest.validate());
        assert_eq!(honest.components_for_variance(0.0), Some(0));
        assert_eq!(honest.components_for_variance(0.5), Some(1));

        // NMF result whose reconstruction is 100k x 100k
        // (80 GB of f64) from two 100k factor vectors.
        let forged = NmfResult {
            rows: 100_000,
            cols: 100_000,
            rank: 1,
            w: vec![1.0; 100_000],
            h: vec![1.0; 100_000],
            error_history: vec![1.0],
        };
        assert!(!forged.validate());
        assert!(forged.reconstruct().is_none());
    }

    // --- leap22: alpha honesty + finite answers ----------------

    #[test]
    fn leap22_alpha0_stored_rgb_is_invisible() {
        let ghost_white = canvas(2, 2, vec![0x00ff_ffff; 4]);
        assert_eq!(dark_channel(&ghost_white, 1).unwrap(), vec![0.0; 4]);
        // Atmospheric light must not pick invisible white.
        let mixed = canvas(2, 1, vec![0x00ff_ffff, 0xff00_0000]);
        assert_eq!(
            estimate_atmospheric_light(&mixed, &[1.0, 0.0], 0.5).unwrap(),
            [0.0, 0.0, 0.0]
        );
        // Grey-edge derivatives: transparent neighbours are
        // transparent black whatever RGB they store.
        let mut a = vec![0x00ff_ffff; 9];
        a[4] = 0xff80_8080;
        let mut b = vec![0x0000_0000; 9];
        b[4] = 0xff80_8080;
        assert_eq!(
            estimate_illuminant(&canvas(3, 3, a), ConstancyMethod::GrayEdge(1.0)),
            estimate_illuminant(&canvas(3, 3, b), ConstancyMethod::GrayEdge(1.0))
        );
        // Transforms canonicalise alpha-0 output instead of
        // writing transformed invisible RGB under alpha 0.
        let src = canvas(2, 1, vec![0x00ff_0000, 0xff80_8080]);
        let (dehazed, _) = dehaze(&src, DehazeSpec::default()).unwrap();
        assert_eq!(dehazed.pixels[0], 0);
        let hazed = apply_haze(&src, &[1.0, 1.0], [1.0, 1.0, 1.0], 1.0).unwrap();
        assert_eq!(hazed.pixels[0], 0);
        let corrected = correct_illuminant(&src, [0.5, 0.5, 0.5]).unwrap();
        assert_eq!(corrected.pixels[0], 0);
    }

    #[test]
    fn leap22_extreme_finite_inputs_stay_finite() {
        // Angular error overflowed to Some(NaN) for huge
        // finite illuminants.
        let err = illuminant_angular_error([1.0e30, 0.0, 0.0], [0.0, 1.0e30, 0.0]).unwrap();
        assert!((err - 90.0).abs() < 0.01, "{err}");
        let err = illuminant_angular_error([1.0e30, 1.0e30, 0.0], [1.0, 1.0, 0.0]).unwrap();
        assert!(err < 0.01, "{err}");
        // K/S for a near-black reflectance overflowed to
        // Some(inf).
        assert!(ks_ratio_from_reflectance(f32::from_bits(1)).is_none());
        assert_eq!(ks_ratio_from_reflectance(1.0), Some(0.0));
    }

    // --- leap22_geo: warp sampling is premultiplied ------------

    #[test]
    fn leap22_geo_warp_does_not_bleed_transparent_rgb() {
        // Half-pixel shift: output x=1 samples midway between
        // transparent white and opaque black. Straight-alpha
        // bilinear produced half-transparent grey (invisible
        // white made visible); premultiplied sampling gives
        // half-transparent black.
        let row = vec![0x00ff_ffff, 0xff00_0000, 0xff00_0000];
        let src = canvas(3, 3, [row.clone(), row.clone(), row].concat());
        let points = [(0.0, 0.0), (2.0, 0.0), (0.0, 2.0), (2.0, 2.0)];
        let dst: Vec<(f32, f32)> = points.iter().map(|&(x, y)| (x + 0.5, y)).collect();
        let out = warp_canvas_tps(&src, &points, &dst, 0.0).unwrap();
        let px = out.pixels[3 + 1];
        let alpha = px >> 24;
        assert!((120..=136).contains(&alpha), "alpha {alpha} px {px:#010x}");
        assert_eq!(px & 0x00ff_ffff, 0, "px {px:#010x}");
    }

    #[test]
    fn leap22_geo_volume_gradient_is_linear_and_bg_canonical() {
        // Gradient-magnitude over ~900k voxels: per-voxel
        // whole-volume revalidation made this quadratic in
        // the voxel count (not run pre-fix; it would not
        // finish). Validated once, it is linear.
        let volume = ScalarVolume::new([96, 96, 96], vec![0.5; 96 * 96 * 96]).unwrap();
        let gradient = gradient_magnitude_volume(&volume).unwrap();
        assert_eq!(gradient.dims, [96, 96, 96]);
        assert!(gradient.data.iter().all(|&v| v == 0.0));
        // Transparent-white background renders as black, not
        // as visible white.
        let empty = ScalarVolume::new([4, 4, 4], vec![0.0; 64]).unwrap();
        let out = raycast_volume(
            &empty,
            &TransferFunction::smoke(),
            VolumeMode::Composite,
            VolumeCamera {
                width: 4,
                height: 4,
                ..VolumeCamera::default()
            },
            0x00ff_ffff,
        )
        .unwrap();
        assert!(
            out.pixels.iter().all(|&p| p == 0xff00_0000),
            "{:?}",
            out.pixels
        );
    }

    // --- leap23 renderers: canonical alpha-0 -------------------

    #[test]
    fn leap23_renderers_canonicalise_transparent_colours() {
        // DLA shading from transparent white: the seed pixel
        // is canonical transparent black, the background too.
        let dla = DlaResult {
            width: 3,
            height: 1,
            age: vec![1, 0, -1],
            particle_count: 2,
            seed_x: 1,
            seed_y: 0,
            radius_of_gyration: (0.5f64).sqrt(),
            max_radius: 1.0,
            steps_used: 1,
        };
        let out = render_dla_shaded(&dla, 0x00ff_ffff, 0x00ff_ffff, 0xff00_0000).unwrap();
        // Seed pixel (centre, age 0) is canonical
        // transparent black (proof15 centred-seed rule).
        assert_eq!(out.pixels[1], 0);
        assert_eq!(out.pixels[2], 0);

        // Turtle render with transparent bg/colour.
        let drawing = TurtleDrawing {
            segments: vec![TurtleSegment {
                x1: 0.0,
                y1: 0.0,
                x2: 1.0,
                y2: 0.0,
                depth: 0,
                width: 1.0,
            }],
            bounds: (0.0, 0.0, 1.0, 0.0),
            end: (1.0, 0.0),
            max_depth: 0,
            total_length: 1.0,
            draw_count: 1,
            move_count: 0,
        };
        let out = render_turtle(&drawing, 8, 8, 0x00ff_ffff, 0x00ff_0000).unwrap();
        assert!(out.pixels.iter().all(|&p| p == 0), "{:?}", out.pixels);

        // Density shading toward transparent white must not
        // lighten opaque black pixels.
        let out = render_points_density(&[(0.0, 0.0), (1.0, 1.0)], 8, 8, 0xff00_0000, 0x00ff_ffff)
            .unwrap();
        assert!(
            out.pixels.iter().all(|&p| p & 0x00ff_ffff == 0),
            "{:?}",
            out.pixels
        );
    }

    // --- font_picker / strings ---------------------------------

    #[test]
    fn font_name_sanitiser_strips_invisible_tag_chars() {
        // Tag characters / variation selectors / Hangul
        // fillers are invisible: a hostile family name must
        // not group or display as a visual duplicate carrying
        // hidden payload.
        assert_eq!(
            sanitize_family_name("DejaVu Sans\u{e0061}\u{fe0f}\u{3164}"),
            "DejaVu Sans"
        );
        assert_eq!(sanitize_family_name("A\u{e0001}B"), "AB");
    }

    #[test]
    fn locale_suffixes_are_strict() {
        assert_eq!(parse_supported_locale("fr_FR.UTF-8"), Some("fr"));
        assert_eq!(parse_supported_locale("de_DE@euro"), Some("de"));
        // Malformed suffixes used to pass the strict parse.
        assert_eq!(parse_supported_locale("fr@---"), None);
        assert_eq!(parse_supported_locale("fr@euro@euro"), None);
        assert_eq!(parse_supported_locale("fr.UTF-8.UTF-8"), None);
        assert_eq!(parse_supported_locale("fr@euro.UTF-8"), None);
    }
    // --- batch 2: audit-confirmed quadratic / false-ready ---

    #[test]
    fn batch2_fill_occlusions_interpolates() {
        let map = DisparityMap {
            width: 5,
            height: 1,
            disparity: vec![0.0, 99.0, 99.0, 99.0, 8.0],
            confidence: vec![1.0; 5],
            valid: vec![true, false, false, false, true],
        };
        let filled = fill_occlusions(&map).unwrap();
        assert_eq!(filled.disparity, vec![0.0, 2.0, 4.0, 6.0, 8.0]);
    }

    #[test]
    fn batch2_iso_render_cumulative_budget() {
        // Per-face bbox checks reset each face; 45k duplicate
        // faces each scanning ~13k pixels is ~585M pixel
        // tests, past the work budget in aggregate.
        let mesh = IsoMesh {
            vertices: vec![[0.0, 0.0, 0.0], [1.0, 0.0, 0.0], [0.0, 1.0, 0.0]],
            faces: vec![[0, 1, 2]; 45_000],
        };
        assert!(render_iso_mesh(&mesh, 128, 128).is_none());
    }

    #[test]
    fn batch2_nmf_factor_work_charged() {
        // entries*rank*iterations passed, but W is
        // rows*rank = 268M f64 and the Gram work is
        // rank^2*rows: neither was charged.
        let matrix = vec![1.0; 4_194_304];
        assert!(nmf(&matrix, 4_194_304, 1, 64, 1, 0).is_none());
    }

    #[test]
    fn batch2_pigment_forgery_refused() {
        let zero = Pigment {
            name: "x".into(),
            k: [0.0; 3],
            s: [0.0; 3],
        };
        // All-zero pigment is not perfect white.
        assert!(mix_pigments(&[(zero, 1.0)]).is_none());
        let huge = Pigment {
            name: "x".into(),
            k: [3.0e38; 3],
            s: [1.0e-8; 3],
        };
        assert!(glaze_reflectance(&huge, [0.5; 3], 1.0).is_none());
    }

    #[test]
    fn batch2_sdf_volume_and_flat_pca_honest() {
        let sphere = SdfShape::Sphere {
            center: [0.0; 3],
            radius: 1.0,
        };
        assert!(sdf_volume(3, 2, 2, 3.0e38, [0.0; 3], &[sphere], 0.0).is_none());
        // Flat data explains no variance: claiming 100% with
        // all components is false-ready.
        let flat = pca_fit(&[vec![1.0, 2.0], vec![1.0, 2.0]]).unwrap();
        assert_eq!(flat.components_for_variance(0.0), Some(0));
        assert!(flat.components_for_variance(1.0).is_none());
        assert!(flat.components_for_variance(0.5).is_none());
    }

    #[test]
    fn batch2_fold_fraction_and_mls_and_raycast_honest() {
        // eps past jacobian_det's cap made every determinant
        // NaN, counted as unfolded: perfect 0.0 unevaluated.
        let src = [(0.0, 0.0), (2.0, 0.0), (0.0, 2.0), (2.0, 2.0)];
        let warp = crate::leap22_geo::TpsWarp::fit(&src, &src, 0.0).unwrap();
        assert!(warp.fold_fraction((0.0, 0.0, 1.0e9, 1.0e9), 2).is_none());
        assert_eq!(warp.fold_fraction((0.0, 0.0, 2.0, 2.0), 8), Some(0.0));
        assert!(warp.jacobian_det((0.0, 0.0), 5.0e8).is_nan());
        // Collinear inverse control points: affine MLS is
        // singular per-pixel; identity fallback in Some was
        // a half-warped false success.
        let c = canvas(8, 8, vec![0xff80_8080; 64]);
        assert!(warp_canvas_mls(
            &c,
            &[(0.0, 0.0), (0.0, 10.0)],
            &[(0.0, 0.0), (10.0, 0.0)],
            MlsKind::Affine,
            1.0,
        )
        .is_none());
        // Step cap truncating rays before they reach the
        // volume returned an all-background Some.
        let solid = ScalarVolume::new([512, 512, 64], vec![1.0; 512 * 512 * 64]).unwrap();
        assert!(raycast_volume(
            &solid,
            &TransferFunction::smoke(),
            VolumeMode::Composite,
            VolumeCamera {
                width: 8,
                height: 8,
                yaw_deg: 0.0,
                pitch_deg: 0.0,
                step: 0.05
            },
            0xff00_0000,
        )
        .is_none());
    }

    #[test]
    fn batch2_forged_cam16_and_fractal_and_yule() {
        let a = Cam16 {
            j: 50.0,
            c: 0.0,
            h: 0.0,
            q: 50.0,
            m: 0.0,
            s: 0.0,
            hue_quadrature: 0.0,
        };
        let b = Cam16 {
            j: 50.0,
            c: 200.0,
            h: 180.0,
            q: 50.0,
            m: 0.0,
            s: 0.0,
            hue_quadrature: 200.0,
        };
        assert!(!b.validate());
        assert!(delta_e_cam16_ucs(&a, &b).is_none());
        // Interior pixels carry smooth == max_iter.
        let field = FractalField {
            width: 1,
            height: 1,
            max_iter: 10,
            smooth: vec![0.0],
            interior: vec![true],
        };
        assert!(!field.is_valid());
        assert!(fractal_stats(&field).is_none());
        // Zero-coverage sample identifies nothing about n.
        let model = NeugebauerModel::default_cmy();
        let samples = vec![(vec![0.0, 0.0, 0.0], model.primaries[0].clone())];
        assert!(fit_yule_nielsen_n(&model, &samples).is_none());
    }

    #[test]
    fn batch2_lsystem_expand_many_rules() {
        let mut rules: Vec<(char, String)> = vec![(
            'A',
            (0x100u32..0x100 + 64).filter_map(char::from_u32).collect(),
        )];
        for i in 0..63u32 {
            rules.push((char::from_u32(0x400 + i).unwrap(), "A".to_string()));
        }
        let system = LSystem {
            axiom: "A".repeat(64),
            rules,
            angle_deg: 90.0,
        };
        let expanded = system.expand(3).unwrap();
        assert_eq!(expanded.chars().count(), 64 * 64);
    }
}
