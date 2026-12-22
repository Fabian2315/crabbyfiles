//! Proof round 7: hostile-input / false-ready depth over
//! surfaces earlier rounds did not cover — the SVG element
//! model (non-rendered containers, root discipline,
//! attribute-cap smuggling), codec encoder/decoder cap
//! agreement and TGA sniffing, and the document model's
//! total-pixel budget and forged-field accessors.
//!
//! Invariants pinned here (same family as rounds 1–6):
//! - content a real renderer would not draw (clipPath /
//!   mask / pattern / symbol / marker subtrees, hidden or
//!   transformed groups however spelled, shapes outside
//!   the root) is never drawn, and a second root cannot
//!   reinterpret the first root's shapes;
//! - parser caps refuse instead of truncating: an
//!   attribute past the cap cannot smuggle a transform
//!   past the checks, and over-cap path data is an error,
//!   not silently shortened art;
//! - unparseable paint is skipped-and-counted, never
//!   opaque black; a zero stroke width paints nothing;
//! - rasterise work (scanlines x points, stroke stamps)
//!   is budgeted, not just shape/point counts;
//! - encoders refuse what their own decoders refuse, and
//!   sniffing recognises the RLE TGA the decoder accepts;
//! - every document growth path honours the same
//!   total-layer-pixel budget, and forged pub-field
//!   documents (no layers, extreme raster origins,
//!   out-of-range active) cannot panic or wrap.

#[cfg(test)]
mod tests {
    use crate::canvas::Canvas;
    use crate::codecs::{
        decode_interchange, decode_qoi, encode_ppm, encode_qoi, encode_tga, sniff_format,
        ImageFormat,
    };
    use crate::document::Document;
    use crate::project::{decode_project, encode_project, try_encode_project};
    use crate::svg::{parse_svg, rasterize_svg, SvgDocument, SvgShape};

    const RECT: &str = r##"<rect x="0" y="0" width="10" height="10" fill="#ff0000"/>"##;

    // --- SVG: non-rendered / hidden / out-of-root content ---

    #[test]
    fn svg_non_rendered_containers_are_not_drawn() {
        for container in ["clipPath", "mask", "pattern", "symbol", "marker", "defs"] {
            let text =
                format!(r#"<svg viewBox="0 0 10 10"><{container}>{RECT}</{container}></svg>"#);
            let doc = parse_svg(&text).unwrap();
            assert!(doc.shapes.is_empty(), "{container} content drawn: {doc:?}");
            assert!(doc.skipped_elements >= 1, "{container} not counted");
        }
        // Nested: a shape inside a group inside a clipPath is
        // still clip content, and content after the container
        // closes is drawn again.
        let doc = parse_svg(&format!(
            r#"<svg viewBox="0 0 10 10"><clipPath><g>{RECT}</g></clipPath>{RECT}</svg>"#
        ))
        .unwrap();
        assert_eq!(doc.shapes.len(), 1);
    }

    #[test]
    fn svg_hidden_or_transformed_groups_are_not_drawn() {
        for group_open in [
            r#"<g style="display:none">"#,
            r#"<g style="visibility: hidden">"#,
            r#"<g display="none">"#,
            r#"<g transform="translate(5 5)">"#,
            // Unknown wrappers carry the same presentation
            // attributes in real SVG; descending into them
            // untransformed/visible is wrong art.
            r#"<a transform="rotate(45)">"#,
            r#"<switch style="display:none">"#,
        ] {
            let name = group_open
                .trim_start_matches('<')
                .split([' ', '>'])
                .next()
                .unwrap();
            let text =
                format!(r#"<svg viewBox="0 0 10 10">{group_open}{RECT}</{name}>{RECT}</svg>"#);
            let doc = parse_svg(&text).unwrap();
            assert_eq!(doc.shapes.len(), 1, "{group_open} subtree drawn: {doc:?}");
        }
        // A plain group/link still renders its children.
        let doc = parse_svg(&format!(
            r#"<svg viewBox="0 0 10 10"><g><a>{RECT}</a></g></svg>"#
        ))
        .unwrap();
        assert_eq!(doc.shapes.len(), 1);
    }

    #[test]
    fn svg_root_discipline() {
        // Shapes before/after the root are not part of the
        // document; a second root must not reinterpret the
        // first root's shapes under a new viewBox.
        let doc = parse_svg(&format!(
            r#"{RECT}<svg viewBox="0 0 10 10">{RECT}</svg>{RECT}"#
        ))
        .unwrap();
        assert_eq!(doc.shapes.len(), 1, "out-of-root shapes kept: {doc:?}");
        assert!(
            parse_svg(&format!(
                r#"<svg viewBox="0 0 10 10">{RECT}</svg><svg viewBox="0 0 99 99">{RECT}</svg>"#
            ))
            .is_err(),
            "second root accepted"
        );
        // Nested <svg> is outside the subset: its shapes are
        // skipped, not drawn under the outer viewBox.
        let doc = parse_svg(&format!(
            r#"<svg viewBox="0 0 10 10"><svg viewBox="0 0 99 99">{RECT}</svg>{RECT}</svg>"#
        ))
        .unwrap();
        assert_eq!(doc.shapes.len(), 1);
        assert_eq!(doc.view_box, (0.0, 0.0, 10.0, 10.0));
    }

    #[test]
    fn svg_attribute_cap_cannot_smuggle_transform() {
        // 64 junk attributes push transform/display past the
        // old silent cap; the shape was drawn untransformed.
        let junk: String = (0..64).map(|i| format!(" data-j{i}=\"x\"")).collect();
        for tail in [r#" transform="rotate(45)""#, r#" display="none""#] {
            let text = format!(
                r##"<svg viewBox="0 0 10 10"><rect x="0" y="0" width="5" height="5" fill="#f00"{junk}{tail}/></svg>"##
            );
            match parse_svg(&text) {
                Err(_) => {} // refusing is honest
                Ok(doc) => assert!(doc.shapes.is_empty(), "smuggled past cap: {doc:?}"),
            }
        }
        // Duplicate attributes are an XML error, not
        // first-wins (fill red then fill none drew red).
        assert!(parse_svg(
            r##"<svg viewBox="0 0 10 10"><rect width="5" height="5" fill="#f00" fill="none"/></svg>"##
        )
        .is_err());
    }

    #[test]
    fn svg_over_cap_path_data_is_refused_not_truncated() {
        // Value padded past the attribute cap: the tail
        // segment used to be silently dropped.
        let padding = " ".repeat(262_144);
        let text = format!(
            r##"<svg viewBox="0 0 10 10"><path d="M0 0 L1 1{padding}L9 9" fill="#f00"/></svg>"##
        );
        assert!(parse_svg(&text).is_err(), "truncated path accepted");
    }

    #[test]
    fn svg_unparseable_paint_is_skipped_not_black() {
        for fill in ["url(#grad)", "hsl(0,100%,50%)", "currentColor", "#rgba"] {
            let text = format!(
                r#"<svg viewBox="0 0 10 10"><rect width="10" height="10" fill="{fill}"/></svg>"#
            );
            let doc = parse_svg(&text).unwrap();
            assert!(doc.shapes.is_empty(), "fill={fill} became {doc:?}");
            assert_eq!(doc.skipped_elements, 1);
        }
        // Unparseable opacity is not silently full opacity.
        let doc = parse_svg(
            r##"<svg viewBox="0 0 10 10"><rect width="10" height="10" fill="#f00" opacity="banana"/></svg>"##,
        )
        .unwrap();
        assert!(doc.shapes.is_empty(), "bad opacity drawn opaque: {doc:?}");
        // stroke-width 0 paints no stroke (was a 1px line).
        let doc = parse_svg(
            r##"<svg viewBox="0 0 10 10"><path d="M0 5 L10 5" fill="none" stroke="#f00" stroke-width="0"/></svg>"##,
        )
        .unwrap();
        let canvas = rasterize_svg(&doc, 10, 10, 0xffff_ffff).unwrap();
        assert!(canvas.pixels.iter().all(|&p| p == 0xffff_ffff));
    }

    #[test]
    fn svg_rasterize_work_is_budgeted() {
        // Within every count cap, but fill is
        // height x points: 8192 scanlines x ~1M edges.
        // Must refuse, not run for minutes. (Not run
        // pre-fix: it would not finish.)
        let points: Vec<(f32, f32)> = (0..65_536)
            .map(|i| {
                if i % 2 == 0 {
                    (0.0, 0.0)
                } else {
                    (2048.0, 8192.0)
                }
            })
            .collect();
        let shape = SvgShape {
            contours: vec![points; 16],
            closed: true,
            fill: Some(0xffff_0000),
            stroke: None,
            stroke_width: 1.0,
        };
        let doc = SvgDocument {
            view_box: (0.0, 0.0, 2048.0, 8192.0),
            shapes: vec![shape],
            skipped_elements: 0,
            title: None,
        };
        assert!(rasterize_svg(&doc, 2048, 8192, 0xffff_ffff).is_err());
        // Non-finite hand-built points refuse, not paint
        // through saturated casts.
        let bad = SvgDocument {
            view_box: (0.0, 0.0, 10.0, 10.0),
            shapes: vec![SvgShape {
                contours: vec![vec![(0.0, 0.0), (f32::NAN, 5.0), (10.0, 10.0)]],
                closed: true,
                fill: Some(0xffff_0000),
                stroke: Some(0xff00_ff00),
                stroke_width: 1.0,
            }],
            skipped_elements: 0,
            title: None,
        };
        assert!(rasterize_svg(&bad, 10, 10, 0xffff_ffff).is_err());
    }

    // --- codecs: encoder/decoder agreement, sniffing ---

    #[test]
    fn codec_encoders_refuse_what_decoders_refuse() {
        // 8192x4096 = 33.5M px, past the 16.7M decode cap:
        // encoders used to emit files decode_* rejects.
        let big = Canvas::new(8192, 4096, 0xffff_0000);
        assert!(encode_qoi(&big).is_err());
        assert!(encode_tga(&big).is_err());
        assert!(encode_ppm(&big).is_err());
        // At the cap, round-trip still works.
        let ok = Canvas::new(4096, 4096, 0xffff_0000);
        let bytes = encode_qoi(&ok).unwrap();
        assert_eq!(decode_qoi(&bytes).unwrap().pixels.len(), 4096 * 4096);
    }

    #[test]
    fn rle_tga_is_sniffed_and_decoded() {
        // Hand-built RLE TGA (type 10), 2x1, one raw packet,
        // with the TGA 2.0 footer. decode_tga accepts it;
        // sniffing used to say Unknown (footer slice was
        // 17 bytes compared against a 16-byte signature),
        // so decode_interchange refused a valid file.
        let mut bytes = vec![
            0, 0, 10, // id len, cmap type, image type (RLE truecolor)
            0, 0, 0, 0, 0, // cmap spec
            0, 0, 0, 0, // x/y origin
            2, 0, 1, 0, // width 2, height 1
            24, 0, // bpp, descriptor
        ];
        bytes.extend_from_slice(&[1, 0, 0, 255, 0, 255, 0]); // raw packet: red, green (BGR)
        bytes.extend_from_slice(&[0; 8]); // extension/developer offsets
        bytes.extend_from_slice(b"TRUEVISION-XFILE");
        bytes.extend_from_slice(&[b'.', 0]);
        assert_eq!(sniff_format(&bytes), ImageFormat::Tga);
        let canvas = decode_interchange(&bytes).unwrap();
        assert_eq!(canvas.pixels, vec![0xffff_0000, 0xff00_ff00]);
    }

    // --- document: budget + forged fields ---

    #[test]
    fn document_growth_honours_total_pixel_budget() {
        // resize_canvas refuses >256M total layer pixels;
        // resize/add_layer used to allocate past it.
        // (Pre-fix this allocated ~1 GiB; verified by
        // reading, not run.)
        let mut doc = Document::new(1, 1, 0xffff_ffff);
        for _ in 0..23 {
            assert!(doc.add_layer());
        }
        doc.resize(3300, 3300, 0xffff_ffff); // 24 x 10.89M > 256M
        assert_eq!((doc.width, doc.height), (1, 1), "resize blew the budget");
        // Under budget still resizes.
        doc.resize(3000, 3000, 0xffff_ffff); // 24 x 9M = 216M
        assert_eq!((doc.width, doc.height), (3000, 3000));
        // add_layer at a size where one more layer crosses
        // the budget refuses instead of allocating.
        let mut doc = Document::new(4096, 4096, 0xffff_ffff);
        let mut added = 0;
        while doc.add_layer() {
            added += 1;
            assert!(added <= 24);
        }
        assert!(
            (doc.layers.len() as u64) * 4096 * 4096 <= 256_000_000,
            "add_layer blew the budget: {} layers",
            doc.layers.len()
        );
    }

    #[test]
    fn forged_document_accessors_do_not_panic() {
        // Pub fields: an empty layer list underflowed
        // layers.len() - 1 in the active accessors.
        let mut doc = Document::new(4, 4, 0xffff_ffff);
        doc.layers.clear();
        doc.active = 7;
        // Must not panic; whatever it returns, it is not a
        // layer from this document — so the accessors are
        // only required to survive. (Contract: see report.)
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = doc.active_layer();
        }))
        .expect("active_layer panicked on empty document");
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = doc.active_layer_mut();
        }))
        .expect("active_layer_mut panicked on empty document");
    }

    // --- work budgets: kernel taps / solver snapshots ---

    #[test]
    fn retinex_kernel_taps_are_budgeted() {
        // 1024x1024, 8 scales at sigma 512 (radius 1024):
        // ~8 x 3 channels x 2 passes x 1M px x 2049 taps
        // is ~1e11 operations inside every count cap.
        // Must refuse, not run. (Not run pre-fix.)
        let c = Canvas::new(1024, 1024, 0xff80_8080);
        assert!(crate::leap15::retinex_msr(&c, &[512.0; 8], 1.0, 0.5, false).is_none());
        assert!(crate::leap15::illumination_field(&c, 512.0).is_none());
        // Ordinary scales still work.
        let small = Canvas::new(64, 64, 0xff80_8080);
        assert!(crate::leap15::retinex_msr(&small, &[4.0, 16.0], 1.0, 0.5, false).is_some());
    }

    #[test]
    fn wfc_snapshot_retention_is_budgeted() {
        // 128x128 cells x 16 tiles: each backtrack frame
        // clones the whole possibility grid (256 KiB of
        // bools plus 16k Vec headers) and depth can reach
        // the cell count — gigabytes retained inside every
        // cap. The solver must refuse (budget) rather than
        // retain unbounded snapshots. (Not run pre-fix.)
        let t = 16;
        let tiles = crate::leap21::WfcTiles {
            weights: vec![1.0; t],
            right: vec![vec![true; t]; t],
            down: vec![vec![true; t]; t],
        };
        // All-allowed rules never backtrack, yet every
        // decision pushes a snapshot frame that stays
        // retained until the solve ends: depth = cell
        // count, so even the success path retained
        // gigabytes. A small grid still solves; the
        // 128x128 grid must refuse on the snapshot budget
        // instead of OOMing.
        assert!(crate::leap21::wfc_solve(&tiles, 8, 8, 1, usize::MAX).is_some());
        assert!(crate::leap21::wfc_solve(&tiles, 128, 128, 1, usize::MAX).is_none());
    }

    #[test]
    fn sample_average_inconsistent_canvas_does_not_panic() {
        // Pub fields: 4x4 declared, 4 pixels present.
        // get(0,0) succeeds, then the neighbourhood index
        // ran off the buffer.
        let c = Canvas {
            width: 4,
            height: 4,
            pixels: vec![0xffff_0000; 4],
        };
        assert_eq!(c.sample_average(0, 0, 2), None);
        let ok = Canvas::new(4, 4, 0xffff_0000);
        assert_eq!(ok.sample_average(0, 0, 2), Some(0xffff_0000));
    }

    #[test]
    fn project_active_index_never_wraps() {
        let mut doc = Document::new(4, 4, 0xffff_ffff);
        assert!(doc.add_layer());
        doc.active = 1usize << 32;
        // Checked encoder refuses; unchecked encoder clamps
        // to the last layer (its documented normalisation),
        // never wraps to layer 0.
        assert!(try_encode_project(&doc).is_err());
        let back = decode_project(&encode_project(&doc)).unwrap();
        assert_eq!(back.active, 1);
    }
    // --- batch 2: leap21/23, studio, pro_tools ---

    #[test]
    fn alpha0_invisible_in_heightfield_cam16_smudge() {
        let ghost = Canvas::from_pixels(1, 1, vec![0x00ff_0000]).unwrap();
        let clear = Canvas::from_pixels(1, 1, vec![0x0000_0000]).unwrap();
        assert_eq!(
            crate::leap21::HeightField::from_canvas(&ghost, 1.0)
                .unwrap()
                .heights,
            crate::leap21::HeightField::from_canvas(&clear, 1.0)
                .unwrap()
                .heights
        );
        let viewing =
            crate::leap23::Cam16Viewing::average(crate::leap18::WhitePoint::D65.xyz(), 64.0)
                .unwrap();
        let a = crate::leap23::cam16_canvas_report(&ghost, &viewing).unwrap();
        let b = crate::leap23::cam16_canvas_report(&clear, &viewing).unwrap();
        assert_eq!(a.chromatic_pixels, b.chromatic_pixels);
        assert_eq!(a.mean_c, b.mean_c);
        // Smudge carry must not pick up invisible red.
        let mut c = Canvas::from_pixels(3, 1, vec![0x00ff_0000, 0xff00_00ff, 0xff00_ff00]).unwrap();
        crate::studio::smudge_stroke(&mut c, &[(0.5, 0.5), (1.5, 0.5), (2.5, 0.5)], 0.5, 1.0, 1.0);
        let px = c.pixels[2];
        assert_eq!(
            px >> 16 & 0xff,
            0,
            "invisible red in smudge carry: {px:#010x}"
        );
    }

    #[test]
    fn forged_weighted_graph_pagerank_refused() {
        let g = crate::leap21::WeightedGraph {
            nodes: 2,
            adjacency: vec![vec![(1, 1.0)], vec![(0, 1.0)]],
            degree: vec![1e-300, 1.0],
            total_weight: 0.5,
        };
        assert!(crate::leap21::pagerank(&g, 0.85, 1e-12).is_none());
        let ok = crate::leap21::WeightedGraph::from_edges(2, &[(0, 1, 1.0)]).unwrap();
        let ranks = crate::leap21::pagerank(&ok, 0.85, 1e-12).unwrap();
        assert!((ranks.iter().sum::<f64>() - 1.0).abs() < 1e-9);
    }

    #[test]
    fn cloth_extreme_forces_refused_not_nan() {
        let spec = crate::leap21::ClothSpec {
            steps: 1,
            dt: 0.1,
            gravity: [f64::MAX, 0.0, 0.0],
            wind: [f64::MAX, 0.0, 0.0],
            damping: 1.0,
            iterations: 1,
            spacing: 0.1,
            sphere: None,
        };
        assert!(crate::leap21::simulate_cloth(2, 1, &[false, false], &spec).is_none());
    }

    #[test]
    fn forged_wfc_result_histogram_and_validate() {
        let r = crate::leap21::WfcResult {
            width: 1,
            height: 1,
            grid: vec![usize::MAX],
            nodes: 0,
            backtracks: 0,
        };
        assert!(r.histogram().len() <= crate::leap21::MAX_WFC_TILES);
        let tiles = crate::leap21::WfcTiles {
            weights: vec![1.0, 0.0],
            right: vec![vec![true; 2]; 2],
            down: vec![vec![true; 2]; 2],
        };
        let empty = crate::leap21::WfcResult {
            width: 0,
            height: 0,
            grid: vec![],
            nodes: 0,
            backtracks: 0,
        };
        assert!(!empty.validate(&tiles));
        let zero_weight = crate::leap21::WfcResult {
            width: 1,
            height: 1,
            grid: vec![1],
            nodes: 0,
            backtracks: 0,
        };
        assert!(!zero_weight.validate(&tiles));
    }

    // Work-budget refusals below were not run pre-fix
    // (they would hang/OOM); verified by reading.

    #[test]
    fn ray_render_work_charge_is_multiplicative() {
        // 64 lights x depth 8: cast count scales as
        // (depth+1) x (lights+1), not lights+depth+1.
        let mut scene = crate::leap21::RayScene::default();
        scene.lights = (0..64)
            .map(|_| crate::leap21::RayLight {
                position: [0.0, 10.0, 0.0],
                color: [1.0, 1.0, 1.0],
            })
            .collect();
        let camera = crate::leap21::RayCamera::default();
        assert!(crate::leap21::render_raytraced(&scene, &camera, 2048, 2048, 1, 8).is_none());
    }

    #[test]
    fn studio_and_pro_work_budgets() {
        let mut c = Canvas::new(8192, 8192, 0xffff_ffff);
        let pts: Vec<(f32, f32)> = (0..100_000)
            .map(|i| {
                if i % 2 == 0 {
                    (0.0, 0.0)
                } else {
                    (8191.0, 8191.0)
                }
            })
            .collect();
        let changed = crate::studio::stroke_symmetric(
            &mut c,
            crate::studio::SymmetryMode::Off,
            4096.0,
            4096.0,
            &pts,
            256.0,
            0xffff_0000,
            1.0,
        );
        assert_eq!(changed, 0, "over-budget stroke must refuse");
        let mut big = Canvas::new(4096, 4096, 0xff80_8080);
        let palette: Vec<u32> = (0..1024).map(|i| 0xff00_0000 | i).collect();
        let changed = crate::pro_tools::quantize_dithered(
            &mut big,
            &palette,
            crate::pro_tools::DitherMethod::Atkinson,
            1.0,
            false,
        );
        assert_eq!(changed, 0, "pixels x palette over budget must refuse");
    }
    // --- batch 3: small modules + leap14-18 ---

    #[test]
    fn forged_geometry_panics_refused() {
        // Clamp-then-index: per-axis dimension past 8192.
        let hdr = crate::fusion::HdrImage {
            width: 100_000,
            height: 40,
            radiance: vec![0.0; 12_000_000],
        };
        assert!(crate::fusion::render_hdr(&hdr, 0.18).is_none());
        let hdr0 = crate::fusion::HdrImage {
            width: 4,
            height: 0,
            radiance: vec![],
        };
        assert!(crate::fusion::render_hdr(&hdr0, 0.18).is_none());
        let flow = crate::optical_flow::FlowField {
            width: 100_000,
            height: 40,
            u: vec![0.0; 4_000_000],
            v: vec![0.0; 4_000_000],
        };
        assert!(crate::optical_flow::flow_to_canvas(&flow, 1.0).is_none());
        // Forged field accessors.
        let grad = crate::leap16::GradientField {
            width: 3,
            height: 3,
            gx: vec![0.0],
            gy: vec![0.0],
        };
        assert_eq!(grad.magnitude_at(2, 2), 0.0);
        assert_eq!(grad.direction_at(2, 2), 0.0);
        let dist = crate::leap16::DistanceField {
            width: 3,
            height: 3,
            distances: vec![0.0],
        };
        assert_eq!(dist.at(2, 2), f32::INFINITY);
        let glcm = crate::leap16::Glcm {
            levels: 2,
            matrix: vec![0.25],
            pairs: 1,
        };
        let _ = glcm.features();
        // Checker texture extreme coordinates.
        let _ = crate::brush_engine::TextureKind::Checker.mask(3.0e38, 3.0e38, 1.0);
        // Gabor forged side overflow.
        let kernel = crate::leap15::GaborKernel {
            side: 1 << 33,
            even: vec![],
            odd: vec![],
            wavelength: 8.0,
            orientation: 0.0,
        };
        let c = Canvas::new(4, 4, 0xff80_8080);
        assert!(crate::leap15::gabor_response(&c, &kernel).is_none());
        // Selection mask forged match/bounds.
        let mask = crate::selection_mask::SelectionMask {
            width: 8192,
            height: 8192,
            coverage: vec![255],
        };
        let forged = Canvas {
            width: 8192,
            height: 8192,
            pixels: vec![0xffff_ffff],
        };
        assert!(!mask.matches(&forged));
        assert!(forged.extract_masked(&mask).is_none());
        let empty_mask = crate::selection_mask::SelectionMask {
            width: 100_000,
            height: 100_000,
            coverage: vec![],
        };
        assert_eq!(empty_mask.bounds(), None);
    }

    #[test]
    fn alpha0_and_false_success_batch() {
        // GrabCut cutout must not manufacture opaque red.
        let ghost = Canvas::from_pixels(1, 1, vec![0x00ff_0000]).unwrap();
        let result = crate::leap14::GrabCutResult {
            width: 1,
            height: 1,
            foreground: vec![true],
            foreground_count: 1,
            iterations: 1,
            energy: 0.0,
        };
        assert_eq!(result.cutout(&ghost).unwrap().pixels, vec![0]);
        // Box blur: transparent red must not bleed.
        let c = Canvas::from_pixels(3, 1, vec![0x00ff_0000, 0xff00_0000, 0xff00_0000]).unwrap();
        let blurred = crate::leap17::box_blur_integral(&c, 1).unwrap();
        assert_eq!(blurred.pixels[1] >> 16 & 0xff, 0);
        assert_eq!(blurred.pixels[0], 0);
        // Distance outline must not force opaque.
        let c = Canvas::from_pixels(3, 1, vec![0xffff_ffff, 0x0000_0000, 0x0000_0000]).unwrap();
        let outlined = crate::leap16::distance_outline(&c, 0.5, 4.0, 0x0000_0000).unwrap();
        assert_eq!(outlined.pixels[1] >> 24, 0);
        // Frequency filter: transparent red invisible.
        let c = Canvas::from_pixels(
            4,
            1,
            vec![0xff00_0000, 0x00ff_0000, 0xff00_0000, 0xff00_0000],
        )
        .unwrap();
        let spec = crate::frequency::BandSpec::low_pass(0.5);
        let filtered = crate::frequency::frequency_filter(&c, &spec).unwrap();
        assert_eq!(filtered.pixels[1], 0);
        // False-success returns.
        let id = crate::leap14::HomographyMatrix::identity();
        assert!(crate::leap14::reprojection_error(&id, &[((0.0, 0.0), (f64::NAN, 0.0))]).is_none());
        assert!(crate::leap15::texture_distance(&[-100.0], &[100.0]).is_none());
        let gmm = crate::leap14::GaussianMixture { components: vec![] };
        assert_eq!(gmm.assign([0.0; 3]), None);
        let mut field = vec![-3.0e38f32, 3.0e38];
        assert!(crate::procedural::normalize_field(&mut field).is_some());
        assert_eq!(field, vec![0.0, 1.0]);
    }

    #[test]
    fn forged_integral_and_moments_refused() {
        let mut sum = vec![0.0f64; 121];
        for y in 1..=10 {
            for x in 1..=10 {
                sum[y * 11 + x] = 100.0;
            }
        }
        let ii = crate::leap17::IntegralImage {
            width: 10,
            height: 10,
            sum: sum.clone(),
            sq_sum: sum,
        };
        assert!(crate::leap17::rect_mean(&ii, 0, 0, 1, 1).is_none());
        let moments = crate::leap17::Moments {
            m00: 1.0,
            m10: 0.0,
            m01: 0.0,
            m20: 0.0,
            m11: 0.0,
            m02: 0.0,
            m30: 0.0,
            m21: 0.0,
            m12: 0.0,
            m03: 0.0,
            centroid: (0.0, 0.0),
            mu20: 1e308,
            mu11: 0.0,
            mu02: 1e308,
            mu30: 0.0,
            mu21: 0.0,
            mu12: 0.0,
            mu03: 0.0,
            hu: [0.0; 7],
        };
        assert!(crate::leap17::shape_stats(&moments).is_none());
        // Large-mesh normals: scale-invariant normalize.
        let n = crate::leap18::Vec3::new(16_000_000.0, 0.0, 0.0)
            .normalized()
            .unwrap();
        assert_eq!((n.x, n.y, n.z), (1.0, 0.0, 0.0));
    }
}
