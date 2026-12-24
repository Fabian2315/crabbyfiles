//! Proof round 22: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-21):
//! - document/agent leftovers of the proof21 sweep:
//!   `Document::resize` clamping where `resize_canvas`
//!   refuses, mask-stamp radius/strength clamping, text
//!   move clamping, forged text bounds defaulting in hit
//!   tests, and agent verbs reporting success for requests
//!   their studio/canvas layer refused;
//! - pro-tools path geometry joining across invalid points
//!   and truncating at caps, glyph-layout/animation/dither/
//!   lens/onion/inpaint parameters clamping into success,
//!   and alpha-0 stored RGB deciding inpaint matching;
//! - vector constructors dropping/absolutising invalid
//!   geometry and node edits reporting success while
//!   invalidating the path; forged selection masks
//!   combining; mask/morphology radii clamping; contour
//!   miter/iso clamping; forged raster spans reporting a
//!   plausible area.
//! A parameter outside its documented range is refused
//! (unmutated / `None` / empty / NaN sentinel), never
//! clamped, defaulted, truncated or repaired into a
//! different request that reports success.

#[cfg(test)]
mod tests {
    use crate::agent::{AgentApi, AgentPermissions};
    use crate::canvas::{Canvas, MAX_CANVAS_DIM};
    use crate::contour::{canvas_contours, polygon_offset, JoinStyle};
    use crate::document::{Document, Layer, TextObject};
    use crate::morphology::{
        binary_morphology, dilate, erode, morphology, MorphOp, StructuringElement,
        MAX_MORPH_ITERATIONS, MAX_MORPH_RADIUS,
    };
    use crate::pro_tools::{
        catmull_rom_points, dither_grayscale, inpaint, inpaint_color, layout_text_on_path,
        lens_distort, path_length, path_stats, point_at_distance, point_in_polygon,
        polygon_centroid, polygon_perimeter, polygon_signed_area, quantize_dithered, resample_path,
        simplify_path, smooth_path, Animation, DitherMethod, MAX_PATH_GLYPHS, MAX_PATH_POINTS,
    };
    use crate::raster::{spans_area, Span};
    use crate::selection_mask::{CombineOp, SelectionMask, MAX_MASK_RADIUS};
    use crate::vector_path::{NodeKind, PathNode, VectorPath, MAX_PATH_COORD, MAX_PATH_NODES};

    const RED: u32 = 0xffff_0000;
    const BLUE: u32 = 0xff00_00ff;
    const WHITE: u32 = 0xffff_ffff;
    const BLACK: u32 = 0xff00_0000;
    const CLEAR_RED: u32 = 0x00ff_0000;

    fn flat(w: u32, h: u32, px: u32) -> Canvas {
        Canvas::from_pixels(w, h, vec![px; (w * h) as usize]).unwrap()
    }

    fn text_obj(x: f32, y: f32) -> TextObject {
        TextObject {
            id: 0,
            x,
            y,
            text: "Hi".into(),
            size: 12.0,
            bold: false,
            color: BLACK,
            family: String::new(),
            width: 20.0,
            height: 12.0,
            raster_origin_x: x as i32,
            raster_origin_y: y as i32,
            raster: flat(20, 12, 0),
        }
    }

    // --- Document / agent leftovers ---

    #[test]
    fn proof22_document_resize_refuses_instead_of_clamping() {
        let mut doc = Document::new(4, 4, WHITE);
        doc.layers[0].add_mask(255);
        let before = doc.clone();
        for (w, h) in [(0, 4), (4, 0), (MAX_CANVAS_DIM + 1, 4), (4, u32::MAX)] {
            doc.resize(w, h, RED);
            assert_eq!(doc, before, "resize({w}, {h}) clamped");
        }
        doc.resize(6, 3, RED);
        assert_eq!((doc.width, doc.height), (6, 3));
        assert!(doc.layers[0].has_mask());
    }

    #[test]
    fn proof22_paint_mask_stamp_refuses_clamped_params() {
        let mut layer = Layer::new("L", flat(8, 8, WHITE));
        for (radius, strength) in [
            (0.0, 1.0),
            (-2.0, 1.0),
            (0.49, 1.0),
            (2.0, 1.01),
            (2.0, 2.0),
            (2.0, -0.5),
        ] {
            assert_eq!(
                layer.paint_mask_stamp(4.0, 4.0, radius, 0, strength),
                0,
                "r{radius} s{strength} clamped"
            );
            assert!(layer.mask.is_none(), "refused stamp created a mask");
        }
        assert!(layer.paint_mask_stamp(4.0, 4.0, 2.0, 0, 1.0) > 0);
        assert!(layer.has_mask());
    }

    #[test]
    fn proof22_move_text_object_refuses_out_of_range() {
        let mut doc = Document::new(32, 32, WHITE);
        let id = doc.add_text_object(text_obj(1.0, 1.0)).unwrap();
        for (x, y) in [(100_000.0, 1.0), (1.0, -100_000.0), (f32::NAN, 1.0)] {
            assert!(!doc.move_text_object(0, id, x, y), "move({x}, {y}) clamped");
            let obj = doc.text_object(0, id).unwrap();
            assert_eq!((obj.x, obj.y), (1.0, 1.0));
        }
        assert!(doc.move_text_object(0, id, 5.0, 6.0));
        assert_eq!(doc.text_object(0, id).unwrap().x, 5.0);
    }

    #[test]
    fn proof22_text_object_contains_refuses_forged_bounds() {
        let obj = text_obj(10.0, 10.0);
        assert!(obj.contains(15.0, 15.0, 0.0));
        assert!(!obj.contains(5.0, 15.0, 0.0));
        for pad in [-1.0, f32::NAN, f32::INFINITY] {
            assert!(!obj.contains(15.0, 15.0, pad), "pad {pad} defaulted");
        }
        for (w, h) in [
            (f32::NAN, 12.0),
            (20.0, f32::INFINITY),
            (0.0, 12.0),
            (-5.0, 12.0),
        ] {
            let mut forged = obj.clone();
            forged.width = w;
            forged.height = h;
            assert!(
                !forged.contains(10.5, 10.5, 0.0),
                "bounds {w}x{h} defaulted"
            );
        }
    }

    fn agent(canvas: Canvas) -> AgentApi {
        AgentApi::new(
            canvas,
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: false,
            },
        )
    }

    #[test]
    fn proof22_agent_clone_and_line_refuse_sub_domain_params() {
        // Studio clone radius domain starts at 0.5; the
        // agent verb accepted 0.1 and reported Ok(0).
        let mut api = agent(flat(32, 32, WHITE));
        let before = api.canvas.clone();
        assert!(api.clone_stamp(24, 16, 8, 16, 0.1, 1.0, true, 1).is_err());
        assert!(api.clone_stamp(24, 16, 8, 16, 0.49, 1.0, true, 2).is_err());
        assert_eq!(api.canvas, before);
        // Line width domain matches draw_arrow/draw_bezier.
        assert!(api.draw_line(1, 1, 30, 30, 0.1, RED, true, 3).is_err());
        assert!(api.draw_line(1, 1, 30, 30, 0.49, RED, true, 4).is_err());
        assert_eq!(api.canvas, before);
        assert!(api.draw_line(1, 1, 30, 30, 3.0, RED, true, 5).is_ok());
        assert_ne!(api.canvas, before);
    }

    // --- Pro-tools path geometry ---

    #[test]
    fn proof22_path_ops_refuse_invalid_points() {
        let hostile = [(0.0, 0.0), (f32::NAN, 0.0), (10.0, 0.0)];
        assert!(simplify_path(&hostile, 0.25).is_empty());
        assert!(smooth_path(&hostile, 1, 0.25, false).is_empty());
        assert!(catmull_rom_points(&hostile, 4).is_empty());
        assert!(resample_path(&hostile, 1.0).is_empty());
        assert_eq!(point_at_distance(&hostile, 5.0), None);
        assert!(path_length(&hostile).is_nan());
        assert!(polygon_signed_area(&hostile).is_nan());
        assert!(polygon_perimeter(&hostile).is_nan());
        assert_eq!(polygon_centroid(&hostile), None);
        assert!(!point_in_polygon((5.0, 0.0), &hostile));
        let stats = path_stats(&hostile, 0.25);
        assert_eq!(stats.input_points, 3);
        assert_eq!(stats.simplified_points, 0);
        assert!(stats.length_px.is_nan() && stats.bounds.is_none() && stats.centroid.is_none());
        // Over-cap point lists refuse whole, not truncated.
        let many = vec![(1.0, 1.0); MAX_PATH_POINTS + 1];
        assert!(simplify_path(&many, 0.25).is_empty());
        assert!(path_length(&many).is_nan());
        // Over-coordinate-cap points refuse too.
        let far = [(0.0, 0.0), (2_000_000.0, 0.0)];
        assert!(simplify_path(&far, 0.25).is_empty());
        // Valid paths still work.
        let ok = [(0.0, 0.0), (10.0, 0.0), (10.0, 10.0)];
        assert_eq!(path_length(&ok), 20.0);
        assert!(!simplify_path(&ok, 0.25).is_empty());
        assert_eq!(path_stats(&ok, 0.25).input_points, 3);
    }

    #[test]
    fn proof22_path_params_refuse_instead_of_clamping() {
        let ok = [(0.0, 0.0), (10.0, 0.0), (10.0, 10.0)];
        for eps in [-0.01, 10_000.01, f32::NAN, f32::INFINITY] {
            assert!(simplify_path(&ok, eps).is_empty(), "eps {eps} clamped");
            assert!(path_stats(&ok, eps).length_px.is_nan());
        }
        for (iters, ratio) in [(7, 0.25), (1, 0.009), (1, 0.51), (1, f32::NAN)] {
            assert!(
                smooth_path(&ok, iters, ratio, false).is_empty(),
                "smooth {iters}/{ratio} clamped"
            );
        }
        assert!(!smooth_path(&ok, 6, 0.5, false).is_empty());
        for segs in [0, 65, u32::MAX] {
            assert!(catmull_rom_points(&ok, segs).is_empty(), "segs {segs}");
        }
        for spacing in [0.0, 0.009, -1.0, f32::NAN, 1_000_001.0] {
            assert!(resample_path(&ok, spacing).is_empty(), "spacing {spacing}");
        }
        // Distance past either end refuses instead of
        // clamping to the endpoint.
        assert_eq!(point_at_distance(&ok, -0.01), None);
        assert_eq!(point_at_distance(&ok, 20.01), None);
        assert!(point_at_distance(&ok, 20.0).is_some());
        // Output-cap overflow refuses whole: smoothing a
        // 60k path 6 times or resampling finely must not
        // return a truncated prefix as the whole path.
        let dense: Vec<(f32, f32)> = (0..60_000).map(|i| (i as f32, 0.0)).collect();
        assert!(smooth_path(&dense, 6, 0.25, false).is_empty());
        assert!(catmull_rom_points(&dense, 64).is_empty());
        assert!(resample_path(&[(0.0, 0.0), (10_000.0, 0.0)], 0.01).is_empty());
    }

    #[test]
    fn proof22_layout_text_on_path_refuses_invalid() {
        let path = [(0.0, 0.0), (100.0, 0.0)];
        for widths in [
            vec![f32::NAN],
            vec![-5.0],
            vec![10_001.0],
            vec![5.0; MAX_PATH_GLYPHS + 1],
        ] {
            assert!(
                layout_text_on_path(&path, &widths, 0.0, 0.0).is_empty(),
                "widths clamped/truncated"
            );
        }
        for (start, tracking) in [
            (f32::NAN, 0.0),
            (1_000_001.0, 0.0),
            (0.0, f32::INFINITY),
            (0.0, -100.01),
            (0.0, 10_001.0),
        ] {
            assert!(
                layout_text_on_path(&path, &[5.0], start, tracking).is_empty(),
                "start {start} tracking {tracking} clamped"
            );
        }
        assert!(layout_text_on_path(&[(0.0, 0.0), (f32::NAN, 0.0)], &[5.0], 0.0, 0.0).is_empty());
        assert_eq!(layout_text_on_path(&path, &[5.0, 5.0], 0.0, 1.0).len(), 2);
    }

    // --- Pro-tools dither / animation / lens / inpaint ---

    #[test]
    fn proof22_quantize_dithered_refuses_truncation_and_strength() {
        let mut canvas = flat(1, 1, WHITE);
        let mut palette = vec![BLACK; 1024];
        palette.push(WHITE);
        assert_eq!(
            quantize_dithered(&mut canvas, &palette, DitherMethod::Bayer2, 1.0, false),
            0
        );
        assert_eq!(canvas.pixels, vec![WHITE], "palette truncated");
        for strength in [-0.01, 1.01, f32::NAN, f32::INFINITY] {
            let mut canvas = flat(2, 2, WHITE);
            assert_eq!(
                quantize_dithered(
                    &mut canvas,
                    &[BLACK, WHITE],
                    DitherMethod::Bayer2,
                    strength,
                    false
                ),
                0,
                "strength {strength} clamped/defaulted"
            );
            assert_eq!(canvas, flat(2, 2, WHITE));
        }
        let mut canvas = flat(2, 2, WHITE);
        quantize_dithered(
            &mut canvas,
            &[BLACK, WHITE],
            DitherMethod::Bayer2,
            1.0,
            false,
        );
        for levels in [0, 1, 257, u32::MAX] {
            let mut canvas = flat(2, 2, WHITE);
            assert_eq!(
                dither_grayscale(&mut canvas, levels, DitherMethod::Bayer2, 1.0),
                0,
                "levels {levels} clamped"
            );
            assert_eq!(canvas, flat(2, 2, WHITE));
        }
    }

    #[test]
    fn proof22_animation_durations_and_fps_refuse() {
        let mut anim = Animation::new(4, 4).unwrap();
        for dur in [0, 60_001, u32::MAX] {
            assert!(!anim.add_frame(flat(4, 4, RED), dur), "dur {dur} clamped");
            assert!(!anim.insert_frame(0, flat(4, 4, RED), dur));
        }
        assert_eq!(anim.frame_count(), 0);
        assert!(anim.add_frame(flat(4, 4, RED), 100));
        for dur in [0, 60_001] {
            assert!(!anim.set_duration(0, dur));
            assert_eq!(anim.frame(0).unwrap().duration_ms, 100);
        }
        for fps in [0, 241, 10_000] {
            assert_eq!(anim.retime_fps(fps), 0, "fps {fps} clamped");
            assert_eq!(anim.frame(0).unwrap().duration_ms, 100);
        }
        assert_eq!(anim.retime_fps(50), 20);
        assert_eq!(anim.frame(0).unwrap().duration_ms, 20);
        // Onion-skin counts/opacity refuse instead of clamping.
        assert_eq!(anim.onion_skin(0, 9, 0, 0.5), None);
        assert_eq!(anim.onion_skin(0, 0, 9, 0.5), None);
        for opacity in [-0.01, 1.01, f32::NAN] {
            assert_eq!(anim.onion_skin(0, 0, 0, opacity), None);
        }
        assert!(anim.onion_skin(0, 8, 8, 0.5).is_some());
    }

    #[test]
    fn proof22_lens_distort_refuses_out_of_range_k() {
        let canvas = flat(8, 8, RED);
        for k in [-0.91, 2.01, f32::NAN, f32::INFINITY] {
            assert_eq!(lens_distort(&canvas, k), None, "k {k} clamped");
        }
        assert!(lens_distort(&canvas, -0.9).is_some());
        assert!(lens_distort(&canvas, 2.0).is_some());
    }

    #[test]
    fn proof22_inpaint_alpha0_and_iteration_shrink() {
        // Alpha-0 stored RGB must not decide matching:
        // clear-red is transparent, so a transparent target
        // matches it.
        let mut canvas = Canvas::from_pixels(2, 1, vec![CLEAR_RED, 0xff00_ff00]).unwrap();
        assert_eq!(inpaint_color(&mut canvas, 0, 0, 10), 1);
        // Iteration requests past the cap/budget refuse
        // whole and unmutated instead of silently shrinking.
        let base = Canvas::from_pixels(3, 1, vec![RED, 0, BLUE]).unwrap();
        let mask = [false, true, false];
        for iters in [2_001, u32::MAX] {
            let mut canvas = base.clone();
            assert_eq!(
                inpaint(&mut canvas, &mask, iters),
                0,
                "iters {iters} shrunk"
            );
            assert_eq!(canvas, base);
        }
        let mut canvas = base.clone();
        assert_eq!(inpaint(&mut canvas, &mask, 10), 1);
    }

    // --- Vector path ---

    #[test]
    fn proof22_vector_constructors_refuse_invalid_geometry() {
        assert!(
            VectorPath::from_polygon(&[(0.0, 0.0), (f32::NAN, 0.0), (10.0, 0.0)], false)
                .nodes
                .is_empty()
        );
        let many = vec![(1.0, 1.0); MAX_PATH_NODES + 1];
        assert!(VectorPath::from_polygon(&many, false).nodes.is_empty());
        assert_eq!(
            VectorPath::from_polygon(&[(0.0, 0.0), (10.0, 0.0)], false)
                .nodes
                .len(),
            2
        );
        for (x, y, w, h) in [
            (0.0, 0.0, -10.0, 10.0),
            (0.0, 0.0, 10.0, -10.0),
            (0.0, 0.0, f32::NAN, 10.0),
            (MAX_PATH_COORD, 0.0, 10.0, 10.0),
        ] {
            assert!(
                VectorPath::rectangle(x, y, w, h).nodes.is_empty(),
                "rect {x},{y},{w},{h} repaired"
            );
        }
        assert_eq!(VectorPath::rectangle(0.0, 0.0, 10.0, 10.0).nodes.len(), 4);
        for (cx, cy, rx, ry) in [
            (0.0, 0.0, -40.0, 20.0),
            (0.0, 0.0, 40.0, -20.0),
            (f32::NAN, 0.0, 10.0, 10.0),
            (MAX_PATH_COORD, 0.0, 10.0, 10.0),
        ] {
            assert!(
                VectorPath::ellipse(cx, cy, rx, ry).nodes.is_empty(),
                "ellipse {cx},{cy},{rx},{ry} repaired"
            );
        }
        assert_eq!(VectorPath::ellipse(0.0, 0.0, 40.0, 20.0).nodes.len(), 4);
    }

    #[test]
    fn proof22_vector_node_edits_refuse_invalidating_moves() {
        let node = PathNode {
            anchor: (0.0, 0.0),
            handle_in: (-MAX_PATH_COORD, 0.0),
            handle_out: (MAX_PATH_COORD, 0.0),
            kind: NodeKind::Symmetric,
        };
        let mut path = VectorPath {
            nodes: vec![node],
            closed: false,
        };
        let before = path.clone();
        assert!(!path.move_node(0, (MAX_PATH_COORD, 0.0)));
        assert_eq!(path, before, "invalidating move reported success");
        assert!(path.move_node(0, (0.0, 10.0)));
        assert!(path.is_valid());

        let mut path = VectorPath {
            nodes: vec![PathNode {
                anchor: (MAX_PATH_COORD, 0.0),
                handle_in: (MAX_PATH_COORD - 10.0, 0.0),
                handle_out: (MAX_PATH_COORD, 0.0),
                kind: NodeKind::Symmetric,
            }],
            closed: false,
        };
        let before = path.clone();
        // Mirroring this handle lands past the coord cap.
        assert!(!path.set_handle(0, true, (-MAX_PATH_COORD, 0.0)));
        assert_eq!(path, before);
        assert!(path.set_handle(0, true, (MAX_PATH_COORD, 20.0)));
        assert_eq!(path.nodes[0].handle_in, (MAX_PATH_COORD, -20.0));
        // Transforms and segment sampling refuse instead
        // of clamping/defaulting to identity or an endpoint.
        let rect = VectorPath::rectangle(0.0, 0.0, 10.0, 10.0);
        assert!(rect.translated(f32::NAN, 0.0).nodes.is_empty());
        assert!(rect.translated(MAX_PATH_COORD, 0.0).nodes.is_empty());
        assert!(rect.scaled((0.0, 0.0), f32::NAN, 1.0).nodes.is_empty());
        assert!(rect.scaled((0.0, 0.0), 1001.0, 1.0).nodes.is_empty());
        assert!(rect.rotated((0.0, 0.0), f32::INFINITY).nodes.is_empty());
        assert_eq!(rect.point_on_segment(0, -0.01), None);
        assert_eq!(rect.point_on_segment(0, 1.01), None);
        assert_eq!(rect.point_on_segment(0, f32::NAN), None);
        assert!(rect.point_on_segment(0, 0.5).is_some());
        assert!(rect.flatten(0).is_empty());
        assert!(rect.flatten(257).is_empty());
        assert!(!rect.flatten(16).is_empty());
    }

    // --- Selection mask / morphology / contour / raster ---

    #[test]
    fn proof22_selection_mask_refuses_forged_and_clamped() {
        // Constructors refuse invalid dims (0x0 sentinel,
        // like Canvas::new) instead of clamping to 1x1.
        for (w, h) in [(0, 4), (4, 0), (MAX_CANVAS_DIM + 1, 1)] {
            let mask = SelectionMask::empty(w, h);
            assert_eq!((mask.width, mask.height), (0, 0), "empty({w}, {h}) clamped");
            assert!(mask.coverage.is_empty());
            assert_eq!(SelectionMask::full(w, h).width, 0);
        }
        assert_eq!(SelectionMask::empty(4, 4).coverage.len(), 16);
        // Forged masks do not combine.
        let mut forged = SelectionMask {
            width: 4,
            height: 4,
            coverage: vec![10],
        };
        let other = SelectionMask {
            width: 4,
            height: 4,
            coverage: vec![200],
        };
        assert!(!forged.combine(&other, CombineOp::Add));
        assert_eq!(forged.coverage, vec![10]);
        let mut good = SelectionMask::empty(2, 2);
        assert!(good.combine(&SelectionMask::full(2, 2), CombineOp::Add));
        assert_eq!(good.coverage, vec![255; 4]);
        // Radius past the cap refuses (unmutated) instead
        // of clamping to MAX_MASK_RADIUS.
        let mut mask = SelectionMask::empty(8, 8);
        mask.coverage[0] = 255;
        let before = mask.clone();
        mask.grow(MAX_MASK_RADIUS + 1);
        assert_eq!(mask, before, "grow radius clamped");
        mask.shrink(MAX_MASK_RADIUS + 1);
        assert_eq!(mask, before);
        mask.feather(MAX_MASK_RADIUS + 1);
        assert_eq!(mask, before);
        mask.grow(1);
        assert_ne!(mask, before);
    }

    #[test]
    fn proof22_morphology_refuses_clamped_radius_iterations() {
        assert!(StructuringElement::Rect
            .offsets(MAX_MORPH_RADIUS + 1)
            .is_empty());
        assert!(!StructuringElement::Rect
            .offsets(MAX_MORPH_RADIUS)
            .is_empty());
        let mut canvas = flat(41, 41, BLACK);
        canvas.pixels[20 * 41 + 20] = WHITE;
        for (radius, iters) in [
            (MAX_MORPH_RADIUS + 1, 1),
            (1, MAX_MORPH_ITERATIONS + 1),
            (u32::MAX, u32::MAX),
        ] {
            assert_eq!(
                dilate(&canvas, StructuringElement::Diamond, radius, iters),
                None,
                "dilate r{radius} i{iters} clamped"
            );
            assert_eq!(
                erode(&canvas, StructuringElement::Diamond, radius, iters),
                None
            );
            assert_eq!(
                morphology(
                    &canvas,
                    MorphOp::Open,
                    StructuringElement::Diamond,
                    radius,
                    iters
                ),
                None
            );
            assert_eq!(
                binary_morphology(
                    &canvas,
                    128,
                    MorphOp::Dilate,
                    StructuringElement::Diamond,
                    radius,
                    iters
                ),
                None
            );
        }
        assert!(dilate(&canvas, StructuringElement::Diamond, 1, 1).is_some());
        // Zero iterations stays identity (proof2).
        assert_eq!(
            dilate(&canvas, StructuringElement::Diamond, 1, 0),
            Some(canvas.clone())
        );
    }

    #[test]
    fn proof22_contour_miter_and_iso_refuse() {
        let spike = [(0.0, 0.0), (10.0, 0.0), (10.0, 10.0), (0.0, 10.0)];
        for limit in [0.0, 0.99, 10.01, 100.0, f32::NAN, f32::INFINITY] {
            assert_eq!(
                polygon_offset(&spike, 1.0, JoinStyle::Miter(limit)),
                None,
                "miter {limit} clamped/defaulted"
            );
        }
        assert!(polygon_offset(&spike, 1.0, JoinStyle::Miter(4.0)).is_some());
        let canvas = flat(4, 4, WHITE);
        for iso in [-0.01, 1.01, 2.0, f32::NAN, f32::INFINITY] {
            assert_eq!(canvas_contours(&canvas, iso), None, "iso {iso} clamped");
        }
        assert!(canvas_contours(&canvas, 0.5).is_some());
    }

    #[test]
    fn proof22_spans_area_refuses_forged_spans() {
        let forged = [
            Span {
                y: 0,
                x0: 0,
                x1: i32::MAX,
            },
            Span {
                y: 0,
                x0: 0,
                x1: i32::MAX,
            },
        ];
        assert_eq!(spans_area(&forged), i64::MAX);
        assert_eq!(
            spans_area(&[Span { y: 0, x0: 5, x1: 2 }]),
            i64::MAX,
            "inverted span read as empty area"
        );
        assert_eq!(
            spans_area(&[Span { y: 0, x0: 0, x1: 9 }, Span { y: 1, x0: 0, x1: 9 }]),
            20
        );
        assert_eq!(spans_area(&[]), 0);
    }
}
