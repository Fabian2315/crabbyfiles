//! Proof round 13: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-12):
//! - rendering presentation that changes the art (group
//!   opacity, switch, CSS escapes/transform/class) is
//!   skipped-and-counted, and XML grammar is not repaired
//!   (unquoted/bare attributes, invalid char refs);
//! - inspectors/parsers refuse structurally impossible or
//!   contradictory input (empty PNG IDAT, tRNS on alpha
//!   types, sRGB+iCCP, GPL trailing contradictions);
//! - allocation/work products are capped as products
//!   (SGM volumes, atlas sheet, noise heat, stipple discs,
//!   structure tensor, sample pairs, box-count sorting);
//! - forged pub-field structs are validated against their
//!   defining invariants (DBSCAN sizes, DLA growth order,
//!   GLCM probabilities, quality perfect markers, BVH
//!   scene identity, zero descriptors);
//! - near-transparent RGB never becomes opaque/full-strength
//!   (homography warp, GrayEdge neighbours), extreme finite
//!   spans stay finite, and no-evidence inputs do not earn
//!   perfect scores (flat CMY model, constant box counts,
//!   swapped defocus pair, pure-scatterer glaze limit).

#[cfg(test)]
mod tests {
    use crate::atlas::{render_atlas, AtlasPlan, PlacedSprite};
    use crate::canonical::{is_format_control, is_invisible_name_char};
    use crate::canvas::Canvas;
    use crate::codecs::parse_png_metadata;
    use crate::document::sanitize_layer_name;
    use crate::leap14::{
        depth_from_defocus, fit_gmm, warp_homography, DefocusModel, HomographyMatrix,
    };
    use crate::leap15::{render_stipple, sample_report, SamplePoint};
    use crate::leap16::{structure_tensor, Glcm};
    use crate::leap17::{match_descriptors, Keypoint, KeypointDescriptor, DESCRIPTOR_DIM};
    use crate::leap18::{noise_heat_canvas, NoiseReport};
    use crate::leap19::{quality_verdict, QualityReport19};
    use crate::leap20::{sgm_disparity, DbscanResult, StereoSpec};
    use crate::leap21::{ray_cast_bruteforce, Bvh, RayMaterial, RayPrimitive, RayScene};
    use crate::leap22::{estimate_illuminant, glaze_reflectance, ConstancyMethod, Pigment};
    use crate::leap22_geo::{
        volume_slice, ScalarVolume, SliceAxis, TransferFunction, TransferStop,
    };
    use crate::leap23::{invert_cmy, NeugebauerModel};
    use crate::leap23_agents::DlaResult;
    use crate::leap23_gen::box_counting_dimension;
    use crate::palette::Palette;
    use crate::svg::parse_svg;

    #[test]
    fn proof13_svg_presentation_suppresses_hidden_or_styled_art() {
        // Group opacity, <switch> alternatives, CSS escapes,
        // style transforms and class-styled shapes all drew
        // as plain visible art.
        for text in [
            "<svg viewBox=\"0 0 10 10\"><g opacity=\"0\"><rect width=\"10\" height=\"10\" fill=\"red\"/></g></svg>",
            "<svg viewBox=\"0 0 10 10\"><g style=\"opacity:0\"><rect width=\"10\" height=\"10\" fill=\"red\"/></g></svg>",
            "<svg viewBox=\"0 0 10 10\" opacity=\"0\"><rect width=\"10\" height=\"10\" fill=\"red\"/></svg>",
            "<svg viewBox=\"0 0 10 10\"><rect width=\"10\" height=\"10\" fill=\"red\" style=\"display:\\6e one\"/></svg>",
            "<svg viewBox=\"0 0 10 10\"><rect width=\"10\" height=\"10\" fill=\"red\" style=\"transform:rotate(45deg)\"/></svg>",
            "<svg viewBox=\"0 0 10 10\"><style>.r{fill:red}</style><rect class=\"r\" width=\"10\" height=\"10\"/></svg>",
            "<svg viewBox=\"0 0 10 10\"><rect width=\"10\" height=\"10\" fill=\"red\" visibility=\"collapse\"/></svg>",
            // `!important` and CSS comments do not unhide
            // (Glint cross-review of #922): exact-matching
            // the raw value drew this hidden art visible.
            "<svg viewBox=\"0 0 10 10\"><rect width=\"10\" height=\"10\" fill=\"red\" style=\"display:none !important\"/></svg>",
            "<svg viewBox=\"0 0 10 10\"><rect width=\"10\" height=\"10\" fill=\"red\" style=\"visibility:hidden !IMPORTANT\"/></svg>",
            "<svg viewBox=\"0 0 10 10\"><rect width=\"10\" height=\"10\" fill=\"red\" style=\"visibility:collapse ! important\"/></svg>",
            "<svg viewBox=\"0 0 10 10\"><g style=\"display:/*x*/none !/*x*/important\"><rect width=\"10\" height=\"10\" fill=\"red\"/></g></svg>",
            "<svg viewBox=\"0 0 10 10\"><rect width=\"10\" height=\"10\" fill=\"red\" style=\"display/*;*/:none\"/></svg>",
        ] {
            let doc = parse_svg(text).unwrap();
            assert!(
                doc.shapes.is_empty() && doc.skipped_elements >= 1,
                "{text} drawn as-is: {doc:?}"
            );
        }
        // <switch> renders only the first supported child.
        let doc = parse_svg(
            "<svg viewBox=\"0 0 10 10\"><switch>\
             <rect width=\"10\" height=\"10\" fill=\"red\"/>\
             <rect width=\"10\" height=\"10\" fill=\"blue\"/></switch></svg>",
        )
        .unwrap();
        assert_eq!(doc.shapes.len(), 1, "switch drew every alternative");
        assert_eq!(doc.shapes[0].fill, Some(0xffff_0000));
        // Plain and explicitly-visible shapes still draw.
        let doc = parse_svg(
            "<svg viewBox=\"0 0 10 10\"><g opacity=\"1\">\
             <rect width=\"10\" height=\"10\" fill=\"red\"/></g></svg>",
        )
        .unwrap();
        assert_eq!(doc.shapes.len(), 1);
        // Visible `!important` values and noop-valued
        // declarations still draw.
        for text in [
            "<svg viewBox=\"0 0 10 10\"><rect width=\"10\" height=\"10\" fill=\"red\" style=\"display:block !important\"/></svg>",
            "<svg viewBox=\"0 0 10 10\"><rect width=\"10\" height=\"10\" fill=\"red\" style=\"visibility:visible !important;clip-path:none !important;fill-rule:evenodd !important\"/></svg>",
        ] {
            let doc = parse_svg(text).unwrap();
            assert_eq!(doc.shapes.len(), 1, "{text} wrongly suppressed: {doc:?}");
        }
    }

    #[test]
    fn proof13_svg_attribute_grammar_and_char_refs_refuse() {
        // Unquoted values, missing inter-attribute space,
        // bare junk attributes and invalid character
        // references were repaired into drawn art.
        for text in [
            "<svg viewBox=\"0 0 10 10\"><rect width=\"10\" height=\"10\" fill=red/></svg>",
            "<svg viewBox=\"0 0 10 10\"><rect width=\"10\"height=\"10\" fill=\"red\"/></svg>",
            "<svg viewBox=\"0 0 10 10\"><rect width=\"10\" height=\"10\" fill\"red\"/></svg>",
            "<svg viewBox=\"0 0 10 10\"><rect width=\"10\" height=\"10\" fill=\"r&#0;ed\"/></svg>",
            "<svg viewBox=\"0 0 10 10\"><rect width=\"10\" height=\"10\" fill=\"&#X72;ed\"/></svg>",
            "<svg viewBox=\"0 0 10 10\"><rect width=\"10\" height=\"10\" fill=\"red\"/></svg>junk",
        ] {
            assert!(parse_svg(text).is_err(), "{text} repaired into art");
        }
        // Well-formed markup with a numeric ref still parses.
        let doc = parse_svg(
            "<svg viewBox=\"0 0 10 10\"><rect width=\"10\" height=\"10\" fill=\"&#114;ed\"/></svg>",
        )
        .unwrap();
        assert_eq!(doc.shapes.len(), 1);
        assert_eq!(doc.shapes[0].fill, Some(0xffff_0000));
    }

    #[test]
    fn proof13_svg_root_size_and_degenerate_shapes_honest() {
        // Present-but-invalid root sizes fell back to a
        // default 100x100 viewBox; degenerate shapes
        // vanished without being counted as skipped.
        for text in [
            "<svg width=\"banana\" height=\"10\"><rect width=\"10\" height=\"10\"/></svg>",
            "<svg width=\"-10\" height=\"10\"><rect width=\"10\" height=\"10\"/></svg>",
            "<svg width=\"10\" height=\"0\"><rect width=\"10\" height=\"10\"/></svg>",
        ] {
            assert!(parse_svg(text).is_err(), "{text} silently rescaled");
        }
        for text in [
            "<svg viewBox=\"0 0 10 10\"><rect fill=\"red\"/></svg>",
            "<svg viewBox=\"0 0 10 10\"><path fill=\"red\"/></svg>",
            "<svg viewBox=\"0 0 10 10\"><circle r=\"0\" fill=\"red\"/></svg>",
        ] {
            let doc = parse_svg(text).unwrap();
            assert!(
                doc.shapes.is_empty() && doc.skipped_elements == 1,
                "{text} vanished uncounted: {doc:?}"
            );
        }
        let doc =
            parse_svg("<svg width=\"20\" height=\"10\"><rect width=\"10\" height=\"10\"/></svg>")
                .unwrap();
        assert_eq!(doc.view_box, (0.0, 0.0, 20.0, 10.0));
        assert_eq!(doc.shapes.len(), 1);
    }

    fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = (data.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let crc = crate::leap15::crc32(&out[4..]);
        out.extend_from_slice(&crc.to_be_bytes());
        out
    }

    fn png_with(chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        for c in chunks {
            png.extend_from_slice(c);
        }
        png
    }

    fn ihdr(colour: u8) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&1u32.to_be_bytes());
        d.extend_from_slice(&1u32.to_be_bytes());
        d.extend_from_slice(&[8, colour, 0, 0, 0]);
        png_chunk(b"IHDR", &d)
    }

    #[test]
    fn proof13_png_empty_idat_and_invalid_ancillary_refuse() {
        let idat = png_chunk(b"IDAT", &[0x78, 0x9c, 0x00]);
        let iend = png_chunk(b"IEND", &[]);
        // Zero-length IDAT: nothing a decoder can render.
        let png = png_with(&[ihdr(6), png_chunk(b"IDAT", &[]), iend.clone()]);
        assert!(parse_png_metadata(&png).is_err(), "empty IDAT certified");
        // tRNS is forbidden on alpha colour types and has a
        // fixed length per type elsewhere.
        let png = png_with(&[
            ihdr(6),
            png_chunk(b"tRNS", &[0, 0, 0, 0, 0, 0]),
            idat.clone(),
            iend.clone(),
        ]);
        assert!(parse_png_metadata(&png).is_err(), "tRNS on RGBA certified");
        let png = png_with(&[
            ihdr(2),
            png_chunk(b"tRNS", &[0, 0, 0]),
            idat.clone(),
            iend.clone(),
        ]);
        assert!(parse_png_metadata(&png).is_err(), "short tRNS certified");
        // sRGB and iCCP are mutually exclusive.
        let png = png_with(&[
            ihdr(6),
            png_chunk(b"sRGB", &[0]),
            png_chunk(b"iCCP", b"name\x00\x00\x78\x9c\x00"),
            idat.clone(),
            iend.clone(),
        ]);
        assert!(parse_png_metadata(&png).is_err(), "sRGB+iCCP certified");
        // A valid tRNS (RGB, 6 bytes) still reports.
        let png = png_with(&[ihdr(2), png_chunk(b"tRNS", &[0, 0, 0, 0, 0, 0]), idat, iend]);
        assert!(parse_png_metadata(&png).is_ok());
    }

    #[test]
    fn proof13_gpl_trailing_contradictions_refuse() {
        // Only exact #RRGGBB / i64 tokens were checked; short
        // or alpha hex, floats, exponents and overflowing
        // integers posed as free-text names.
        for line in [
            "0 255 0 #F00",
            "0 255 0 #FF0000FF",
            "255 0 0 255.0",
            "255 0 0 1e2",
            "255 0 0 999999999999999999999999",
            "255 0 0 +12",
        ] {
            let text = format!("GIMP Palette\n{line}\n");
            assert!(
                Palette::from_gpl(&text).is_err(),
                "{line:?} imported as a name"
            );
        }
        // Agreeing hex and real names still import.
        let pal = Palette::from_gpl("GIMP Palette\n255 0 0 #FF0000 Crimson\n").unwrap();
        assert_eq!(pal.colors, vec![0xffff_0000]);
    }

    #[test]
    fn proof13_atlas_render_sheet_pixel_cap() {
        // Each side was capped, their product was not: a
        // forged plan allocated a 20M-pixel sheet for one
        // 1x1 sprite.
        let plan = AtlasPlan {
            width: 5000,
            height: 4000,
            padding: 0,
            placements: vec![PlacedSprite {
                name: "a".to_string(),
                x: 0,
                y: 0,
                width: 1,
                height: 1,
            }],
        };
        let sprites = vec![("a".to_string(), Canvas::new(1, 1, 0xffff_0000))];
        assert!(
            render_atlas(&sprites, &plan, 0).is_none(),
            "over-cap sheet allocated"
        );
        let plan = AtlasPlan {
            width: 4,
            height: 4,
            ..plan
        };
        assert!(render_atlas(&sprites, &plan, 0).is_some());
    }

    #[test]
    fn proof13_canonical_format_set_complete_and_name_zwj() {
        // Two Cf characters escaped the canonical set, and
        // ZWJ/ZWNJ survived name sanitizers despite the
        // module doc promising they are stripped from names.
        for c in ['\u{110bd}', '\u{110cd}'] {
            assert!(is_format_control(c), "U+{:04X} not format", c as u32);
        }
        for c in ['\u{200c}', '\u{200d}'] {
            assert!(is_invisible_name_char(c), "U+{:04X} name-legal", c as u32);
            assert_eq!(sanitize_layer_name(&format!("a{c}b")), "ab");
        }
        // ZWJ stays legal in text content (not format).
        assert!(!is_format_control('\u{200d}'));
    }

    #[test]
    fn proof13_glaze_pure_scatterer_continuous() {
        // k=0 collapsed b*coth to 0: any positive thickness
        // jumped to masstone white over a black substrate.
        let white = Pigment::new("white", [0.0; 3], [1.0; 3]).unwrap();
        let thin = glaze_reflectance(&white, [0.0; 3], 1.0e-9).unwrap();
        assert!(thin.iter().all(|v| *v < 0.01), "thin glaze {thin:?}");
        let unit = glaze_reflectance(&white, [0.0; 3], 1.0).unwrap();
        assert!(
            unit.iter().all(|v| (v - 0.5).abs() < 0.01),
            "unit glaze {unit:?}, want ~0.5"
        );
        let thick = glaze_reflectance(&white, [0.0; 3], 100.0).unwrap();
        assert!(thick.iter().all(|v| *v > 0.98), "thick glaze {thick:?}");
    }

    #[test]
    fn proof13_grayedge_near_transparent_neighbours_ignored() {
        // Only the centre pixel's alpha was checked: alpha-1
        // neighbours drove the derivative at full strength.
        let mut pixels = vec![0xff00_0000u32; 9];
        pixels[3] = 0x01ff_0000; // left of centre
        pixels[5] = 0x0100_0000; // right of centre
        let canvas = Canvas::from_pixels(3, 3, pixels).unwrap();
        assert_eq!(
            estimate_illuminant(&canvas, ConstancyMethod::GrayEdge(1.0)),
            None,
            "alpha-1 stored RGB estimated as illuminant"
        );
    }

    #[test]
    fn proof13_geo_extreme_spans_stay_finite() {
        // Finite extremes overflowed span arithmetic to
        // inf/NaN in histogram, transfer map and slicing.
        let volume = ScalarVolume::new([2, 1, 1], vec![-f32::MAX, f32::MAX]).unwrap();
        assert_eq!(volume.histogram(2), Some(vec![1, 1]));
        let transfer = TransferFunction::new(vec![
            TransferStop {
                value: -f32::MAX,
                rgba: [0.0, 0.0, 0.0, 1.0],
            },
            TransferStop {
                value: f32::MAX,
                rgba: [1.0, 1.0, 1.0, 1.0],
            },
        ])
        .unwrap();
        let mid = transfer.map(0.0);
        assert!(
            mid.iter().all(|v| v.is_finite()) && (mid[0] - 0.5).abs() < 0.01,
            "transfer mid {mid:?}"
        );
        let volume = ScalarVolume::new([1, 1, 1], vec![0.0]).unwrap();
        let slice = volume_slice(&volume, SliceAxis::Z, 0, (-f32::MAX, f32::MAX), 1).unwrap();
        let grey = slice.pixels[0] & 0xff;
        assert!((120..=136).contains(&grey), "slice grey {grey}, want ~128");
    }

    #[test]
    fn proof13_invert_cmy_flat_model_refuses() {
        // Every coverage predicts the same colour: returning
        // [0,0,0] with RMSE 0 claims a unique inversion.
        let model = NeugebauerModel {
            ink_count: 3,
            bands: 3,
            primaries: vec![vec![0.5, 0.5, 0.5]; 8],
            n: 2.0,
        };
        assert_eq!(invert_cmy(&model, [0.5, 0.5, 0.5]), None);
    }

    #[test]
    fn proof13_dla_age_order_growth_realizable() {
        // Final connectivity held, but age 1 teleported five
        // cells from the seed: not a growth order.
        let (w, h) = (11usize, 11usize);
        let mut age = vec![-1i64; w * h];
        age[5 * w + 5] = 0;
        age[5] = 1; // (5,0)
        for (i, y) in (1..=4usize).enumerate() {
            age[y * w + 5] = 2 + i as i64;
        }
        let count = 6usize;
        let (mut sum_d2, mut max_d) = (0.0f64, 0.0f64);
        for (idx, &a) in age.iter().enumerate() {
            if a >= 0 {
                let d2 = ((idx % w) as f64 - 5.0).powi(2) + ((idx / w) as f64 - 5.0).powi(2);
                sum_d2 += d2;
                max_d = max_d.max(d2.sqrt());
            }
        }
        let forged = DlaResult {
            width: w as u32,
            height: h as u32,
            age,
            particle_count: count,
            seed_x: 5,
            seed_y: 5,
            radius_of_gyration: (sum_d2 / count as f64).sqrt(),
            max_radius: max_d,
            steps_used: 0,
        };
        assert!(!forged.validate(), "teleporting age order validated");
    }

    #[test]
    fn proof13_box_counting_constant_counts_no_perfect_fit() {
        // Two points occupy 2 cells at every scale: no
        // scaling evidence, yet dimension 0 with r^2 = 1.
        assert_eq!(
            box_counting_dimension(&[(0.0, 0.0), (1.0, 1.0)], &[2, 4, 8]),
            None
        );
    }

    #[test]
    fn proof13_box_counting_sort_work_charged() {
        // Counting charged points*scales; each scale also
        // sorts every key, which dominated uncharged.
        let points: Vec<(f64, f64)> = (0..250_000)
            .map(|i| ((i % 500) as f64, (i / 500) as f64))
            .collect();
        let scales: Vec<u32> = (0..11).map(|i| 2u32 << i).collect();
        assert_eq!(box_counting_dimension(&points, &scales), None);
        // Ordinary sizes still measure.
        let grid: Vec<(f64, f64)> = (0..64)
            .flat_map(|y| (0..64).map(move |x| (x as f64, y as f64)))
            .collect();
        assert!(box_counting_dimension(&grid, &[2, 4, 8, 16]).is_some());
    }

    #[test]
    fn proof13_dbscan_cluster_sizes_forged_no_panic() {
        // cluster_sizes allocated vec![0; clusters] without
        // validating: usize::MAX panicked, huge counts
        // attempted huge allocations.
        let forged = DbscanResult {
            labels: vec![0],
            clusters: usize::MAX,
            noise: 0,
            core: vec![true],
        };
        assert_eq!(forged.cluster_sizes(), Vec::<usize>::new());
        let honest = DbscanResult {
            labels: vec![0, 0, 1, -1],
            clusters: 2,
            noise: 1,
            core: vec![true, true, true, false],
        };
        assert_eq!(honest.cluster_sizes(), vec![2, 1]);
    }

    #[test]
    fn proof13_sgm_volume_alloc_cap() {
        // The work cap priced passes, not bytes: three live
        // u32 volumes at ~107M entries are ~1.3 GB.
        let canvas = Canvas::new(512, 256, 0xff80_8080);
        let spec = StereoSpec {
            max_disparity: 256,
            ..StereoSpec::default()
        };
        assert!(sgm_disparity(&canvas, &canvas, &spec).is_none());
        let small = Canvas::new(64, 64, 0xff80_8080);
        assert!(sgm_disparity(&small, &small, &StereoSpec::default()).is_some());
    }

    #[test]
    fn proof13_noise_heat_output_pixel_cap() {
        // Each output side was capped, the product was not:
        // a forged report allocated a 20M-pixel heat canvas.
        let report = NoiseReport {
            block: 8,
            cols: 250,
            rows: 200,
            tile_std: vec![1.0; 250 * 200],
            median_std: 1.0,
            max_abs_z: 0.0,
            worst_tile: 0,
            outlier_fraction: 0.0,
        };
        assert!(noise_heat_canvas(&report, 20).is_none());
        assert!(noise_heat_canvas(&report, 2).is_some());
    }

    #[test]
    fn proof13_stipple_disc_work_cap() {
        // Points and radius were capped separately; their
        // product (disc window scans) was not.
        let canvas = Canvas::new(1, 1, 0xffff_ffff);
        let points = vec![SamplePoint { x: 0.0, y: 0.0 }; 8192];
        assert!(render_stipple(&canvas, &points, 32.0, 0xff00_0000, 0xffff_ffff).is_none());
        assert!(render_stipple(&canvas, &points[..16], 2.0, 0xff00_0000, 0xffff_ffff).is_some());
    }

    #[test]
    fn proof13_structure_tensor_work_cap() {
        // Pixels and kernel taps were capped separately;
        // ten separable convolutions multiplied them.
        let canvas = Canvas::new(640, 640, 0xff80_8080);
        assert!(structure_tensor(&canvas, 16.0, 16.0).is_none());
        let small = Canvas::new(64, 64, 0xff80_8080);
        assert!(structure_tensor(&small, 1.0, 2.0).is_some());
    }

    #[test]
    fn proof13_bvh_mismatched_scene_refuses() {
        // A BVH built for one scene silently answered for a
        // different scene with the same primitive count,
        // missing the closer sphere entirely.
        let sphere = |z: f64| RayPrimitive::Sphere {
            center: [0.0, 0.0, z],
            radius: 1.0,
            material: RayMaterial::default(),
        };
        let scene_a = RayScene {
            primitives: vec![sphere(-5.0)],
            ..RayScene::default()
        };
        let scene_b = RayScene {
            primitives: vec![sphere(-5.0), sphere(-3.0)],
            ..RayScene::default()
        };
        let bvh = Bvh::build(&scene_a).unwrap();
        let brute = ray_cast_bruteforce(&scene_b, [0.0, 0.0, 0.0], [0.0, 0.0, -1.0]).unwrap();
        assert!((brute.t - 2.0).abs() < 1e-9);
        assert_eq!(
            bvh.cast(&scene_b, [0.0, 0.0, 0.0], [0.0, 0.0, -1.0]),
            None,
            "BVH answered for a scene it was not built from"
        );
        let hit = bvh
            .cast(&scene_a, [0.0, 0.0, 0.0], [0.0, 0.0, -1.0])
            .unwrap();
        assert!((hit.t - 4.0).abs() < 1e-9);
    }

    #[test]
    fn proof13_warp_alpha1_not_opaque() {
        // Alpha-1 white identity-warped to opaque white.
        let canvas = Canvas::new(4, 4, 0x01ff_ffff);
        let out = warp_homography(&canvas, &HomographyMatrix::identity()).unwrap();
        assert!(
            out.pixels.iter().all(|&px| px >> 24 <= 1),
            "near-transparent became opaque: {:08x}",
            out.pixels[0]
        );
        let opaque = Canvas::new(4, 4, 0xffff_0000);
        let out = warp_homography(&opaque, &HomographyMatrix::identity()).unwrap();
        assert_eq!(out.pixels, vec![0xffff_0000; 16]);
    }

    #[test]
    fn proof13_fit_gmm_extreme_magnitude_refuses() {
        // Finite but unbounded magnitudes overflowed the
        // mean/variance into an infinite mixture.
        assert_eq!(
            fit_gmm(
                &[[1.0e308, 1.0e308, 1.0e308], [1.0e308, 1.0e308, 1.0e308]],
                1,
                1
            ),
            None
        );
        assert!(fit_gmm(&[[10.0, 20.0, 30.0], [200.0, 210.0, 220.0]], 1, 2).is_some());
    }

    #[test]
    fn proof13_defocus_swapped_pair_no_confident_depth() {
        // Blurred-as-sharp contradicts the model (gradient
        // ratio > 1); it clamped to maximum scene blur at
        // high confidence instead of no-evidence.
        let sharp_step = Canvas::from_pixels(
            32,
            8,
            (0..32 * 8)
                .map(|i| {
                    if i % 32 < 16 {
                        0xff00_0000
                    } else {
                        0xffff_ffff
                    }
                })
                .collect(),
        )
        .unwrap();
        let blurred_step = Canvas::from_pixels(
            32,
            8,
            (0..32 * 8)
                .map(|i| {
                    let x = i % 32;
                    let v = ((x as i32 - 12).clamp(0, 8) * 255 / 8) as u32;
                    0xff00_0000 | (v << 16) | (v << 8) | v
                })
                .collect(),
        )
        .unwrap();
        let model = DefocusModel {
            focus_depth: 2.0,
            aperture: 1.0,
            pair_sigma: 1.0,
        };
        let swapped = depth_from_defocus(&blurred_step, &sharp_step, model, false).unwrap();
        assert!(
            swapped
                .confidence
                .iter()
                .zip(&swapped.depth)
                .all(|(&c, &d)| c < 0.5 || d < 20.0),
            "swapped pair earned confident extreme depth"
        );
    }

    #[test]
    fn proof13_sample_report_nonfinite_and_singleton_refuse() {
        // Non-finite points were silently dropped (the report
        // described a different set), and a single point
        // reported min/mean neighbour 0 as if coincident
        // with a neighbour it does not have.
        let points = [
            SamplePoint { x: 0.0, y: 0.0 },
            SamplePoint {
                x: f32::NAN,
                y: 0.0,
            },
            SamplePoint { x: 10.0, y: 0.0 },
        ];
        assert_eq!(sample_report(&points, 20.0, 20.0, 4.0), None);
        assert_eq!(
            sample_report(&[SamplePoint { x: 1.0, y: 1.0 }], 20.0, 20.0, 4.0),
            None
        );
    }

    #[test]
    fn proof13_sample_report_pair_work_cap() {
        // All-pairs neighbour search was uncapped as a
        // product: 8192 points are 67M pair distances.
        let points: Vec<SamplePoint> = (0..8192)
            .map(|i| SamplePoint {
                x: (i % 128) as f32,
                y: (i / 128) as f32,
            })
            .collect();
        assert_eq!(sample_report(&points, 128.0, 64.0, 4.0), None);
        assert!(sample_report(&points[..64], 128.0, 64.0, 4.0).is_some());
    }

    #[test]
    fn proof13_glcm_forged_probabilities_no_impossible_features() {
        // Mass 2, pairs 0: energy/homogeneity/max-probability
        // 2 and entropy -2, impossible for a normalised GLCM.
        let forged = Glcm {
            levels: 2,
            matrix: vec![2.0, 0.0, 0.0, 0.0],
            pairs: 0,
        };
        let f = forged.features();
        assert_eq!(f.energy, 0.0, "forged GLCM energy {}", f.energy);
        assert_eq!(f.entropy, 0.0);
        assert_eq!(f.max_probability, 0.0);
        let honest = Glcm {
            levels: 2,
            matrix: vec![0.5, 0.0, 0.0, 0.5],
            pairs: 10,
        };
        let f = honest.features();
        assert!(f.energy > 0.7 && f.max_probability == 0.5);
    }

    #[test]
    fn proof13_zero_descriptor_no_match() {
        // Two flat (all-zero) descriptors matched at distance
        // 0 with a perfect Lowe ratio: no evidence, a match.
        let kp = Keypoint {
            x: 10.0,
            y: 10.0,
            scale: 2.0,
            octave: 0,
            response: 0.1,
            orientation: 0.0,
        };
        let zero = KeypointDescriptor {
            keypoint: kp,
            values: vec![0.0; DESCRIPTOR_DIM],
        };
        let mut unit_values = vec![0.0; DESCRIPTOR_DIM];
        unit_values[0] = 1.0;
        let unit = KeypointDescriptor {
            keypoint: kp,
            values: unit_values,
        };
        let matches = match_descriptors(&[zero.clone()], &[zero, unit], 0.75);
        assert!(
            matches.as_ref().map_or(true, |m| m.is_empty()),
            "zero descriptors matched: {matches:?}"
        );
    }

    #[test]
    fn proof13_quality_perfect_markers_vs_max_error() {
        // Maximal error everywhere with perfect SSIM/GMS
        // markers earned Excellent.
        let forged = QualityReport19 {
            mae: 255.0,
            rmse: 255.0,
            psnr_db: Some(0.0),
            ssim: 1.0,
            channel_ssim: [1.0, 1.0, 1.0],
            ms_ssim: 1.0,
            ms_scales: 1,
            gmsd: 0.0,
            mean_gms: 1.0,
            changed_fraction: 1.0,
            max_abs: 255,
        };
        assert_eq!(quality_verdict(&forged), None);
    }
}
