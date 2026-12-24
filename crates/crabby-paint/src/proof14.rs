//! Proof round 14: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-13):
//! - alpha-0 stored RGB never surfaces as colour, ink, or
//!   change (QOI/TGA decode+encode, blue-noise halftone,
//!   ink coverage, dirty rect/tiles);
//! - parsers/inspectors refuse contradictory or
//!   non-canonical input instead of silently repairing it
//!   (PNG ancillary chunks + tIME/cHRM, project adjustment
//!   parameters, GPL channel/Columns spellings, atlas
//!   manifest padding, TGA sniff-vs-decode agreement);
//! - forged pub-field structs are validated against their
//!   defining invariants (region holes inside the outer
//!   loop, quality Identical markers, eigen orthogonality,
//!   sinogram bins/values, camera up-parallel, empty atlas
//!   plan, SVG coordinates past the parser cap);
//! - producers never return values their own validators
//!   reject or non-finite results from finite inputs
//!   (depth from disparity, marching tetrahedra, filtered
//!   back-projection, Davies-Bouldin, weighted-graph
//!   degree/total overflow, agent canvas repair allocation,
//!   KdTree k-nearest work).

#[cfg(test)]
mod tests {
    use crate::agent::{AgentApi, AgentPermissions};
    use crate::atlas::{
        parse_manifest, plan_batch_exports, render_atlas, standard_batch_variants, AtlasPlan,
        PlacedSprite,
    };
    use crate::canvas::Canvas;
    use crate::codecs::{
        decode_qoi, decode_tga, encode_qoi, encode_tga, parse_png_metadata, sniff_format,
        ImageFormat,
    };
    use crate::document::{Adjustment, Document};
    use crate::leap18::{dirty_rect, dirty_tiles, region_area, Camera, PolygonRegion, Vec3};
    use crate::leap19::{
        apply_blue_noise_mask, ink_coverage19, quality_report19, quality_verdict, BlueNoiseMask,
        QualityVerdict,
    };
    use crate::leap20::{
        davies_bouldin, depth_from_disparity, filtered_back_projection, marching_tetrahedra,
        DisparityMap, EigenDecomp, KdTree, RampFilter, ScalarField, Sinogram,
    };
    use crate::leap21::{terrain_stats, HeightField, WeightedGraph};
    use crate::lut3d::parse_cube;
    use crate::palette::{extract_palette, Palette};
    use crate::project::{decode_project, encode_project};
    use crate::svg::{export_svg, parse_svg, rasterize_svg, SvgDocument, SvgShape};

    fn canvas(w: u32, h: u32, pixels: Vec<u32>) -> Canvas {
        Canvas::from_pixels(w, h, pixels).unwrap()
    }

    // --- alpha-0 canonicalisation leftovers ---

    #[test]
    fn proof14_qoi_tga_alpha0_canonical() {
        // QOI RGBA op with alpha 0 and red RGB: the stored
        // RGB is invisible and must not decode as a colour.
        let mut qoi = b"qoif".to_vec();
        qoi.extend_from_slice(&1u32.to_be_bytes());
        qoi.extend_from_slice(&1u32.to_be_bytes());
        qoi.extend_from_slice(&[4, 0, 0xff, 255, 0, 0, 0]);
        qoi.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(decode_qoi(&qoi).unwrap().pixels, vec![0]);
        // Encoding a hand-built alpha-0-red canvas must not
        // write the hidden RGB into the file either.
        let c = canvas(2, 1, vec![0x00ff_0000, 0xffff_ffff]);
        assert_eq!(
            decode_qoi(&encode_qoi(&c).unwrap()).unwrap().pixels,
            vec![0, 0xffff_ffff]
        );
        assert_eq!(
            decode_tga(&encode_tga(&c).unwrap()).unwrap().pixels,
            vec![0, 0xffff_ffff]
        );
        // TGA 32bpp BGRA with alpha 0 and red RGB.
        let mut tga = vec![0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        tga.extend_from_slice(&1u16.to_le_bytes());
        tga.extend_from_slice(&1u16.to_le_bytes());
        tga.extend_from_slice(&[32, 0x28, 0, 0, 255, 0]);
        assert_eq!(decode_tga(&tga).unwrap().pixels, vec![0]);
    }

    #[test]
    fn proof14_ink_and_blue_noise_alpha0() {
        // Fully transparent is no ink, whatever RGB is stored.
        let clear = canvas(4, 4, vec![0x00ff_ffff; 16]);
        assert_eq!(ink_coverage19(&clear), Some(0.0));
        let black = canvas(4, 4, vec![0xff00_0000; 16]);
        assert_eq!(ink_coverage19(&black), Some(1.0));
        // Halftone output for alpha-0 pixels is canonical 0,
        // not alpha-0 white/black RGB.
        let mask = BlueNoiseMask {
            size: 2,
            ranks: vec![0, 1, 2, 3],
        };
        let out = apply_blue_noise_mask(&clear, &mask).unwrap();
        assert!(out.pixels.iter().all(|&p| p == 0), "{:08x?}", out.pixels);
    }

    #[test]
    fn proof14_dirty_alpha0_not_a_change() {
        let a = canvas(2, 1, vec![0x00ff_0000, 0xffff_ffff]);
        let b = canvas(2, 1, vec![0x0000_0000, 0xffff_ffff]);
        assert_eq!(dirty_rect(&a, &b, 0), None);
        assert_eq!(dirty_tiles(&a, &b, 1, 0), Some(Vec::new()));
        // A real change still registers.
        let c = canvas(2, 1, vec![0x0000_0000, 0xff00_0000]);
        assert!(dirty_rect(&a, &c, 0).is_some());
    }

    // --- parser / inspector contradictions ---

    fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        fn crc32(bytes: &[u8]) -> u32 {
            let mut crc: u32 = 0xffff_ffff;
            for &byte in bytes {
                crc ^= byte as u32;
                for _ in 0..8 {
                    let mask = (crc & 1).wrapping_neg();
                    crc = (crc >> 1) ^ (0xedb8_8320 & mask);
                }
            }
            !crc
        }
        let mut out = (data.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let crc = crc32(&out[4..]);
        out.extend_from_slice(&crc.to_be_bytes());
        out
    }

    fn png_with(extra: &[(&[u8; 4], Vec<u8>)], color_type: u8) -> Vec<u8> {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&4u32.to_be_bytes());
        ihdr.extend_from_slice(&4u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, color_type, 0, 0, 0]);
        png.extend(png_chunk(b"IHDR", &ihdr));
        for (kind, data) in extra {
            png.extend(png_chunk(kind, data));
        }
        png.extend(png_chunk(b"IDAT", &[0x78, 0x9c, 0x00]));
        png.extend(png_chunk(b"IEND", &[]));
        png
    }

    #[test]
    fn proof14_png_ancillary_contradictions_refuse() {
        // hIST without PLTE, and hIST length not 2*entries.
        assert!(parse_png_metadata(&png_with(&[(b"hIST", vec![0, 1])], 2)).is_err());
        // bKGD length depends on colour type (6 for RGB).
        assert!(parse_png_metadata(&png_with(&[(b"bKGD", vec![0, 1])], 2)).is_err());
        assert!(parse_png_metadata(&png_with(&[(b"bKGD", vec![0; 6])], 2)).is_ok());
        // sBIT length depends on colour type and each value
        // is within the bit depth.
        assert!(parse_png_metadata(&png_with(&[(b"sBIT", vec![8, 8])], 2)).is_err());
        assert!(parse_png_metadata(&png_with(&[(b"sBIT", vec![8, 8, 9])], 2)).is_err());
        assert!(parse_png_metadata(&png_with(&[(b"sBIT", vec![8, 8, 8])], 2)).is_ok());
        // Duplicate ancillary singletons.
        assert!(parse_png_metadata(&png_with(
            &[(b"bKGD", vec![0; 6]), (b"bKGD", vec![0; 6])],
            2
        ))
        .is_err());
        // tIME must be a real calendar date (2023-02-31 is not).
        let feb31 = vec![0x07, 0xe7, 2, 31, 0, 0, 0];
        assert!(parse_png_metadata(&png_with(&[(b"tIME", feb31)], 2)).is_err());
        let feb29_leap = vec![0x07, 0xe8, 2, 29, 0, 0, 0]; // 2024
        assert!(parse_png_metadata(&png_with(&[(b"tIME", feb29_leap)], 2)).is_ok());
        // cHRM white point (0,0) is not a chromaticity.
        assert!(parse_png_metadata(&png_with(&[(b"cHRM", vec![0; 32])], 2)).is_err());
        // pHYs with unit=metre but zero pixels-per-unit.
        let mut phys = vec![0; 9];
        phys[8] = 1;
        assert!(parse_png_metadata(&png_with(&[(b"pHYs", phys)], 2)).is_err());
    }

    fn fnv1a(data: &[u8]) -> u64 {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for &b in data {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash
    }

    #[test]
    fn proof14_project_adjustment_params_canonical() {
        // Mutate the last layer's adjustment tag/params in an
        // otherwise valid project and re-seal the checksum:
        // values no encoder could have written (unused params
        // nonzero/NaN, fractional counts, out-of-range scales)
        // must refuse, not silently sanitise into a different
        // adjustment.
        let mut doc = Document::new(4, 4, 0xffff_ffff);
        doc.add_adjustment_layer(Adjustment::Invert);
        let base = encode_project(&doc);
        assert!(decode_project(&base).is_ok());
        let mutate = |tag: u8, p1: f32, p2: f32| {
            let mut bytes = base.clone();
            let n = bytes.len();
            bytes[n - 17] = tag;
            bytes[n - 16..n - 12].copy_from_slice(&p1.to_le_bytes());
            bytes[n - 12..n - 8].copy_from_slice(&p2.to_le_bytes());
            let sum = fnv1a(&bytes[..n - 8]);
            bytes[n - 8..].copy_from_slice(&sum.to_le_bytes());
            bytes
        };
        for (tag, p1, p2) in [
            (1u8, 999.0f32, 0.0f32), // Invert, unused p1
            (1, f32::NAN, 0.0),      // Invert, NaN p1
            (9, 2.5, 0.0),           // Posterize fractional
            (9, 1.0, 0.0),           // Posterize below 2
            (10, 300.0, 0.0),        // Threshold above 255
            (5, 999.0, 0.0),         // Saturation scale
            (5, 1.0, 1.0),           // Saturation unused p2
            (8, f32::NAN, 0.0),      // Gamma NaN
            (6, f32::INFINITY, 0.0), // HueShift infinite
            (7, 0.9, 0.1),           // Levels black > white
            (18, 99.0, 0.0),         // Median radius
            (4, 5.0, 1.0),           // Brightness out of range
            (6, 360.0, 0.0),         // HueShift a full turn is 0
        ] {
            assert!(
                decode_project(&mutate(tag, p1, p2)).is_err(),
                "tag {tag} p1 {p1} p2 {p2} must refuse"
            );
        }
        // Canonical params still decode.
        assert!(decode_project(&mutate(9, 4.0, 0.0)).is_ok());
        assert!(decode_project(&mutate(5, 1.5, 0.0)).is_ok());
    }

    #[test]
    fn proof14_gpl_noncanonical_spellings_refuse() {
        for text in [
            "GIMP Palette\n+255 0 0\n",
            "GIMP Palette\n0255 0 0\n",
            "GIMP Palette\nColumns: +8\n255 0 0\n",
            "GIMP Palette\nColumns: 08\n255 0 0\n",
        ] {
            assert!(Palette::from_gpl(text).is_err(), "{text:?}");
        }
        assert!(Palette::from_gpl("GIMP Palette\nColumns: 8\n255 0 0\n").is_ok());
    }

    #[test]
    fn proof14_atlas_empty_plan_and_manifest_padding() {
        // An empty forged plan renders nothing, not a blank
        // sheet claiming success (pack/parse both refuse empty).
        let empty = AtlasPlan {
            width: 8,
            height: 8,
            padding: 0,
            placements: Vec::new(),
        };
        assert!(render_atlas(&[], &empty, 0xffff_ffff).is_none());
        // Manifest padding is a claim about the packing:
        // placements must honour it on every side, as
        // pack_sprites emits.
        assert!(parse_manifest("# crabby-atlas 1 64x64 padding=4\na 0 0 8 8\n").is_err());
        assert!(parse_manifest("# crabby-atlas 1 64x64 padding=4\na 4 4 57 56\n").is_err());
        assert!(parse_manifest("# crabby-atlas 1 64x64 padding=4\na 4 4 8 8\n").is_ok());
    }

    #[test]
    fn proof14_sniff_tga_agrees_with_decoder() {
        // A footer signature alone does not make a TGA.
        let mut junk = b"not an image at all, just text".to_vec();
        junk.extend_from_slice(&[0; 8]);
        junk.extend_from_slice(b"TRUEVISION-XFILE.\0");
        assert_ne!(sniff_format(&junk), ImageFormat::Tga);
        // Uncompressed header the decoder refuses (24bpp
        // claiming 8 alpha bits) must not sniff as TGA.
        let mut tga = vec![0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        tga.extend_from_slice(&1u16.to_le_bytes());
        tga.extend_from_slice(&1u16.to_le_bytes());
        tga.extend_from_slice(&[24, 0x28, 0, 0, 255]);
        assert!(decode_tga(&tga).is_err());
        assert_ne!(sniff_format(&tga), ImageFormat::Tga);
        // The valid form still sniffs and decodes.
        tga[17] = 0x20;
        assert_eq!(sniff_format(&tga), ImageFormat::Tga);
        assert!(decode_tga(&tga).is_ok());
    }

    #[test]
    fn proof14_svg_forged_bounds() {
        let shape = |pts: Vec<(f32, f32)>| SvgShape {
            contours: vec![pts],
            closed: true,
            fill: Some(0xffff_0000),
            stroke: None,
            stroke_width: 1.0,
        };
        // Points past the parser's coordinate cap refuse to
        // rasterise (hand-built docs get parser caps).
        let doc = SvgDocument {
            view_box: (0.0, 0.0, 10.0, 10.0),
            shapes: vec![shape(vec![(0.0, 0.0), (2.0e6, 0.0), (0.0, 10.0)])],
            skipped_elements: 0,
            title: None,
        };
        assert!(rasterize_svg(&doc, 10, 10, 0xffff_ffff).is_err());
        // Export must round-trip through our own parser:
        // a huge viewBox is sanitised into range and a shape
        // past the coordinate cap is skipped, not emitted as
        // text parse_svg refuses.
        let doc2 = SvgDocument {
            view_box: (0.0, 0.0, 1.0e30, 10.0),
            shapes: vec![
                shape(vec![(0.0, 0.0), (5.0, 0.0), (0.0, 5.0)]),
                shape(vec![(0.0, 0.0), (2.0e6, 0.0), (0.0, 5.0)]),
            ],
            skipped_elements: 0,
            title: None,
        };
        let back = parse_svg(&export_svg(&doc2)).unwrap();
        assert_eq!(back.shapes.len(), 1);
    }

    // --- forged structs / producer honesty ---

    #[test]
    fn proof14_region_area_hole_outside_outer_refuses() {
        let square = |x: f32, y: f32, s: f32| vec![(x, y), (x + s, y), (x + s, y + s), (x, y + s)];
        let disjoint = PolygonRegion {
            outer: square(0.0, 0.0, 10.0),
            holes: vec![square(100.0, 100.0, 5.0)],
        };
        assert_eq!(region_area(&disjoint), None);
        // Overlapping holes double-subtract: also refused.
        let overlapping = PolygonRegion {
            outer: square(0.0, 0.0, 10.0),
            holes: vec![square(2.0, 2.0, 4.0), square(4.0, 4.0, 4.0)],
        };
        assert_eq!(region_area(&overlapping), None);
        // A genuine hole still measures.
        let genuine = PolygonRegion {
            outer: square(0.0, 0.0, 10.0),
            holes: vec![square(2.0, 2.0, 5.0)],
        };
        assert_eq!(region_area(&genuine), Some(75.0));
    }

    #[test]
    fn proof14_quality_identical_forged_fields_refuse() {
        let c = canvas(8, 8, vec![0xff40_4040; 64]);
        let honest = quality_report19(&c, &c).unwrap();
        assert_eq!(quality_verdict(&honest), Some(QualityVerdict::Identical));
        // Identical markers with impossible GMS/scales.
        let mut forged = honest.clone();
        forged.mean_gms = 0.0;
        assert_eq!(quality_verdict(&forged), None);
        let mut forged = honest;
        forged.ms_scales = 16;
        assert_eq!(quality_verdict(&forged), None);
    }

    #[test]
    fn proof14_depth_from_disparity_never_infinite() {
        let map = DisparityMap {
            width: 1,
            height: 1,
            disparity: vec![f32::MIN_POSITIVE],
            confidence: vec![1.0],
            valid: vec![true],
        };
        assert_eq!(depth_from_disparity(&map, 1.0e7, 1.0e6), None);
        let sane = DisparityMap {
            disparity: vec![10.0],
            ..map
        };
        assert!(depth_from_disparity(&sane, 100.0, 1.0).unwrap()[0].is_finite());
    }

    #[test]
    fn proof14_marching_tetrahedra_output_validates() {
        // spacing at f32::MAX: interpolated vertices overflow
        // to inf; the producer must refuse rather than emit a
        // mesh its own validate() rejects.
        let mut values = Vec::new();
        for _ in 0..4 {
            values.extend([-1.0, -f32::MAX, 1.0]);
        }
        let field = ScalarField {
            width: 3,
            height: 2,
            depth: 2,
            spacing: f32::MAX,
            values,
        };
        assert_eq!(marching_tetrahedra(&field, 0.0), None);
    }

    #[test]
    fn proof14_sinogram_forged_refuses() {
        // Bins inconsistent with the source diagonal and a
        // value no line integral of a [0,1] image can reach.
        let forged = Sinogram {
            angles: 1,
            bins: 1,
            values: vec![f64::MAX],
            source_width: 2,
            source_height: 2,
        };
        assert_eq!(filtered_back_projection(&forged, RampFilter::None), None);
        // Negative line integrals are impossible too.
        let negative = Sinogram {
            angles: 1,
            bins: 4,
            values: vec![0.0, -1.0, 0.0, 0.0],
            source_width: 2,
            source_height: 2,
        };
        assert_eq!(filtered_back_projection(&negative, RampFilter::None), None);
    }

    #[test]
    fn proof14_davies_bouldin_never_infinite() {
        // Coincident centroids with nonzero scatter.
        let points = [[-1.0, 0.0], [1.0, 0.0], [0.0, -1.0], [0.0, 1.0]];
        assert_eq!(davies_bouldin(&points, &[0, 0, 1, 1]), None);
        let separated = [[0.0, 0.0], [0.1, 0.0], [10.0, 0.0], [10.1, 0.0]];
        assert!(davies_bouldin(&separated, &[0, 0, 1, 1])
            .unwrap()
            .is_finite());
    }

    #[test]
    fn proof14_eigen_vectors_must_be_orthogonal() {
        let forged = EigenDecomp {
            values: vec![2.0, 1.0],
            vectors: vec![vec![1.0, 0.0], vec![1.0, 0.0]],
        };
        assert!(!forged.validate());
        let honest = EigenDecomp {
            values: vec![2.0, 1.0],
            vectors: vec![vec![1.0, 0.0], vec![0.0, 1.0]],
        };
        assert!(honest.validate());
    }

    #[test]
    fn proof14_weighted_graph_producer_overflow_refuses() {
        // Degree/total overflow to inf: from_edges must not
        // return a graph its own consumers reject.
        assert!(WeightedGraph::from_edges(3, &[(0, 1, 1.0e308), (0, 2, 1.0e308)]).is_none());
        assert!(WeightedGraph::from_edges(3, &[(0, 1, 1.0), (0, 2, 2.0)]).is_some());
    }

    #[test]
    fn proof14_camera_up_parallel_refuses() {
        // Looking straight down: hard-coded y-up is parallel
        // to the view direction, so the camera can never
        // project; looking_at must say so.
        assert!(Camera::looking_at(Vec3::new(0.0, 5.0, 0.0), Vec3::ZERO).is_none());
        assert!(Camera::looking_at(Vec3::new(0.0, 0.0, 5.0), Vec3::ZERO).is_some());
    }

    #[test]
    fn proof14_kdtree_k_nearest_work_capped() {
        // Sorted-insert into the best list is O(n*k); charge
        // the product like every other quadratic surface.
        let points: Vec<[f64; 2]> = (0..8192).map(|i| [i as f64, 0.0]).collect();
        let tree = KdTree::new(&points).unwrap();
        assert!(tree.k_nearest(&[0.0, 0.0], 8192).is_none());
        assert!(tree.k_nearest(&[0.0, 0.0], 4).is_some());
    }

    #[test]
    fn proof14_agent_forged_canvas_repair_bounded() {
        // Repairing a forged 65536x65536/empty canvas must
        // not allocate the full 8192x8192 product.
        let hostile = Canvas {
            width: 65_536,
            height: 65_536,
            pixels: Vec::new(),
        };
        let api = AgentApi::new(hostile, AgentPermissions::default());
        let info = api.info().unwrap();
        assert!(
            info.width as u64 * info.height as u64 <= 16_777_216,
            "{}x{}",
            info.width,
            info.height
        );
    }
    #[test]
    fn proof14_heightfield_extreme_heights_finite_stats() {
        // Heights are only checked finite: mean/rms overflow
        // to inf for [1e308, 1e308].
        let field = HeightField {
            width: 2,
            height: 1,
            heights: vec![1.0e308, 1.0e308],
        };
        let stats = terrain_stats(&field).unwrap();
        assert!(stats.mean.is_finite() && stats.rms.is_finite(), "{stats:?}");
        assert_eq!(stats.mean, 1.0e308);
        assert_eq!(stats.rms, 0.0);
        let (lo, hi, mean) = field.range().unwrap();
        assert!(lo.is_finite() && hi.is_finite() && mean.is_finite());
    }

    #[test]
    fn proof14_atlas_utilization_clips_to_sheet() {
        // A forged placement wholly outside the sheet is
        // refused as NaN (proof20), not clipped to 0.
        let plan = AtlasPlan {
            width: 8,
            height: 8,
            padding: 0,
            placements: vec![PlacedSprite {
                name: "a".into(),
                x: 100,
                y: 100,
                width: 8,
                height: 8,
            }],
        };
        assert!(plan.utilization().is_nan());
    }

    #[test]
    fn proof14_batch_extension_spellings() {
        // Only an optional single dot + the bare extension:
        // "..png" / " png" / "png." are not spellings to
        // silently repair into a plan.
        for ext in ["..png", " png", "png ", "png.", ". png"] {
            assert!(
                plan_batch_exports("art", 10, 10, ext, &standard_batch_variants()).is_empty(),
                "{ext:?}"
            );
        }
        assert!(!plan_batch_exports("art", 10, 10, ".png", &standard_batch_variants()).is_empty());
        assert!(!plan_batch_exports("art", 10, 10, "PNG", &standard_batch_variants()).is_empty());
    }

    #[test]
    fn proof14_cube_noncanonical_numbers_refuse() {
        let data = "0 0 0\n".repeat(8);
        for text in [
            format!("LUT_3D_SIZE +2\n{data}"),
            format!("LUT_3D_SIZE 02\n{data}"),
            format!("LUT_3D_SIZE 2\n+0.5 0 0\n{}", "0 0 0\n".repeat(7)),
            format!("LUT_3D_SIZE 2\n.5 0 0\n{}", "0 0 0\n".repeat(7)),
            format!("LUT_3D_SIZE 2\n5. 0 0\n{}", "0 0 0\n".repeat(7)),
            format!("LUT_3D_SIZE 2\nDOMAIN_MIN -0 -0 -0\n{data}"),
        ] {
            assert!(parse_cube(&text).is_err(), "{text:?}");
        }
        assert!(parse_cube(&format!("LUT_3D_SIZE 2\n{data}")).is_ok());
    }

    #[test]
    fn proof14_extract_quantize_forged_dims_refuse() {
        // Buffer matches the declared geometry but a side is
        // past the canvas cap every constructor enforces.
        let mut forged = Canvas {
            width: 100_000,
            height: 1,
            pixels: vec![0xffff_0000; 100_000],
        };
        assert!(extract_palette(&forged, 4).colors.is_empty());
        let bw = Palette::new("BW", vec![0xff00_0000, 0xffff_ffff]);
        assert_eq!(forged.quantize_to_palette(&bw, false), 0);
        assert!(forged.pixels.iter().all(|&p| p == 0xffff_0000));
    }
}
