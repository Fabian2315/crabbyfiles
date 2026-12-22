//! Proof round 8: hostile-input / false-ready depth over
//! surfaces earlier rounds did not cover — aggregate work
//! and retention products whose factors were each capped
//! separately (brush stamps, palette quantize, animation
//! frames), canvas passes with no pixel cap at all
//! (accessibility simulation, soft proof), forged
//! summary-struct accessors (atlas utilization, histogram
//! mean/range, gamut fraction), and parser/canonicalisation
//! leftovers (brush-preset duplicate keys, cube input-range
//! stages, alpha-0 colours in stamps/hex/ink).
//!
//! Invariants pinned here (same family as rounds 1–7):
//! - a product of individually-capped factors is itself
//!   budgeted, and refusal is whole-operation and
//!   unmutated, never a silently drawn prefix;
//! - forged pub-field summaries cannot report impossible
//!   values (utilization > 1, mean luma > 255) or panic on
//!   overflow;
//! - alpha-0 stored RGB never surfaces as a colour, an ink
//!   load, or a stamp colour;
//! - parser caps and stage keywords refuse instead of
//!   silently reinterpreting the file.
//!
//! A late-hunt supplement adds the same product-term
//! family in stroke/clip/RDP/morph/span/RANSAC/cloth/
//! raytrace/Gabor/Telea paths, premultiplied write-back
//! in WLS/domain-transform smoothing, f64 barycentric
//! and minimum-enclosing-circle geometry, finite boid
//! integration, and structural LiveWireMap validation.

#[cfg(test)]
mod tests {
    use crate::access::{daltonize_canvas, simulate_canvas, VisionDeficiency};
    use crate::atlas::{parse_manifest, render_atlas, AtlasPlan, PlacedSprite};
    use crate::brush_engine::{apply_stamps, plan_stroke, BrushPreset, Stamp};
    use crate::canvas::{Canvas, Histogram};
    use crate::color_mgmt::{
        apply_soft_proof, gamut_report, gamut_warning_mask, naive_total_ink, soft_proof_pixel,
        GamutReport, RenderingIntent,
    };
    use crate::lut3d::{parse_cube, Lut3d, LutMethod};
    use crate::palette::{
        color_distance, extract_palette, format_hex_color, format_hex_color_argb, parse_hex_color,
        Palette,
    };
    use crate::pro_tools::Animation;
    use crate::tone_curve::{ToneCurve, MAX_CURVE_POINTS};
    use crate::warp_mesh::MeshWarp;

    // --- aggregate work / retention products ---

    #[test]
    fn apply_stamps_work_is_budgeted() {
        // 9,000 stamps of radius 512 on a 256x256 canvas:
        // each stamp's clipped bbox is the whole canvas, so
        // the product is ~590M pixel visits inside every
        // individual cap (stamps <= 65,536, radius <= 1024).
        // Must refuse whole and unmutated, not draw a prefix.
        // (Not run pre-fix: it would paint for seconds.)
        let mut canvas = Canvas::new(256, 256, 0xff00_0000);
        let stamps: Vec<Stamp> = (0..9_000)
            .map(|_| Stamp {
                x: 128.0,
                y: 128.0,
                radius: 512.0,
                color: 0xffff_ffff,
                angle_deg: 0.0,
            })
            .collect();
        let changed = apply_stamps(&mut canvas, &BrushPreset::default(), &stamps);
        assert_eq!(changed, 0, "over-budget stamp batch painted");
        assert!(
            canvas.pixels.iter().all(|&p| p == 0xff00_0000),
            "refused stamp batch mutated the canvas"
        );
        // An ordinary batch still paints.
        let one = [Stamp {
            x: 128.0,
            y: 128.0,
            radius: 8.0,
            color: 0xffff_ffff,
            angle_deg: 0.0,
        }];
        assert!(apply_stamps(&mut canvas, &BrushPreset::default(), &one) > 0);
        // A non-finite stamp angle is not a rotation: the
        // stamp is skipped, not painted unrotated.
        let mut canvas = Canvas::new(32, 32, 0xff00_0000);
        let nan_angle = [Stamp {
            x: 16.0,
            y: 16.0,
            radius: 8.0,
            color: 0xffff_ffff,
            angle_deg: f32::NAN,
        }];
        assert_eq!(
            apply_stamps(&mut canvas, &BrushPreset::default(), &nan_angle),
            0
        );
        assert!(canvas.pixels.iter().all(|&p| p == 0xff00_0000));
    }

    #[test]
    fn quantize_to_palette_work_is_budgeted() {
        // 1M pixels x a forged 600-colour palette (Palette
        // fields are pub; `new` truncates to 1024 but a
        // hand-built palette can hold far more, and even a
        // legal 1024 colours x 16M pixels is 16B distance
        // evaluations). The product must refuse unmutated.
        // (Not run pre-fix.)
        let mut canvas = Canvas::new(1024, 1024, 0xff40_4040);
        let palette = Palette {
            name: "forged".into(),
            colors: (0..600).map(|i| 0xff00_0000 | i).collect(),
        };
        assert_eq!(canvas.quantize_to_palette(&palette, false), 0);
        assert!(
            canvas.pixels.iter().all(|&p| p == 0xff40_4040),
            "refused quantize mutated the canvas"
        );
        // Ordinary quantize still works, dither included.
        let mut small = Canvas::new(8, 8, 0xff40_4040);
        let bw = Palette::new("BW", vec![0xff00_0000, 0xffff_ffff]);
        assert!(small.quantize_to_palette(&bw, true) > 0);
        // A forged palette past the colour cap is read as
        // its first MAX colours everywhere, like to_gpl:
        // a colour only present past the cap cannot win.
        let mut colors = vec![0xff00_0000; crate::palette::MAX_PALETTE_COLORS];
        colors.push(0xffff_ffff);
        let forged = Palette {
            name: "forged".into(),
            colors,
        };
        assert_eq!(forged.nearest(0xffff_ffff), Some(0xff00_0000));
    }

    #[test]
    fn animation_total_frame_pixels_are_budgeted() {
        // Frames (<=512) and frame size (<=16.7M px) were
        // capped separately: 512 x 16.7M px is 34 GiB of
        // retained canvases via duplicate_frame alone.
        let mut anim = Animation::new(2048, 2048).unwrap();
        assert!(anim.add_frame(Canvas::new(2048, 2048, 0xff00_0000), 100));
        // Bounded loop: pre-fix duplication never refuses
        // (that is the bug), and running it to the frame
        // cap would retain gigabytes in the test itself.
        let mut duplicated = 0;
        while duplicated < 20 && anim.duplicate_frame(0) {
            duplicated += 1;
        }
        assert!(
            anim.frame_count() as u64 * 2048 * 2048 <= 33_554_432,
            "animation retained {} frames of 2048x2048",
            anim.frame_count()
        );
        // Small animations are unaffected.
        let mut small = Animation::new(8, 8).unwrap();
        for _ in 0..16 {
            assert!(small.add_frame(Canvas::new(8, 8, 0xff00_0000), 100));
        }
        assert_eq!(small.frame_count(), 16);
    }

    #[test]
    fn access_and_soft_proof_canvases_are_pixel_capped() {
        // simulate/daltonize/soft-proof/gamut passes had no
        // pixel cap: a consistent 8192x8192 canvas (67M px)
        // forced a 256 MiB copy per call, where sibling
        // modules cap at 16.7M px. Just over the cap refuses.
        let big = Canvas::new(8192, 2049, 0xffff_0000); // 16,785,408 px
        assert!(simulate_canvas(&big, VisionDeficiency::Protanopia, 1.0).is_none());
        assert!(daltonize_canvas(&big, VisionDeficiency::Protanopia, 1.0).is_none());
        assert!(gamut_warning_mask(&big, 3.0).is_none());
        assert_eq!(gamut_report(&big, 3.0).total_pixels, 0);
        let mut big_mut = big.clone();
        assert_eq!(
            apply_soft_proof(&mut big_mut, RenderingIntent::Perceptual, 3.0),
            0
        );
        assert!(big_mut.pixels.iter().all(|&p| p == 0xffff_0000));
        // Ordinary sizes still work.
        let small = Canvas::new(8, 8, 0xffff_0000);
        assert!(simulate_canvas(&small, VisionDeficiency::Protanopia, 1.0).is_some());
        assert!(gamut_warning_mask(&small, 3.0).is_some());
    }

    // --- forged summary structs ---

    #[test]
    fn forged_atlas_utilization_is_bounded() {
        // Two placements of u32::MAX x u32::MAX overflowed
        // the u64 area sum (debug panic / release wrap) and
        // any overlapping forged plan reported > 1.
        let plan = AtlasPlan {
            width: 10,
            height: 10,
            padding: 0,
            placements: vec![
                PlacedSprite {
                    name: "a".into(),
                    x: 0,
                    y: 0,
                    width: u32::MAX,
                    height: u32::MAX,
                },
                PlacedSprite {
                    name: "b".into(),
                    x: 0,
                    y: 0,
                    width: u32::MAX,
                    height: u32::MAX,
                },
            ],
        };
        let u = plan.utilization();
        assert!((0.0..=1.0).contains(&u), "utilization {u}");
        // Duplicate source names (after sanitising) are
        // ambiguous: render must refuse, not pick the first.
        let plan = AtlasPlan {
            width: 8,
            height: 4,
            padding: 0,
            placements: vec![PlacedSprite {
                name: "a_b".into(),
                x: 0,
                y: 0,
                width: 4,
                height: 4,
            }],
        };
        let sprites = vec![
            ("a b".to_string(), Canvas::new(4, 4, 0xffff_0000)),
            ("a_b".to_string(), Canvas::new(4, 4, 0xff00_ff00)),
        ];
        assert!(render_atlas(&sprites, &plan, 0xff00_0000).is_none());
        // Alpha-0 background/sprite RGB does not survive
        // into the sheet.
        let sheet = render_atlas(
            &[("a_b".to_string(), Canvas::new(4, 4, 0x00ff_0000))],
            &plan,
            0x0000_ff00,
        )
        .unwrap();
        assert!(
            sheet.pixels.iter().all(|&p| p == 0),
            "alpha-0 RGB in sheet: {:08x?}",
            &sheet.pixels[..4]
        );
        // A manifest name that is not already in sanitised
        // form is refused, not silently renamed (renaming
        // can collide two sprites into one identity).
        assert!(parse_manifest("# crabby-atlas 1 8x4 padding=0\na/b 0 0 4 4\n").is_err());
        assert!(parse_manifest("# crabby-atlas 1 8x4 padding=0\na_b 0 0 4 4\n").is_ok());
    }

    #[test]
    fn forged_histogram_accessors_agree_with_bins() {
        // counted is a pub field: counted=1 with a full
        // 255 bin reported mean luma ~1e9; counted=0 with
        // populated bins reported no range.
        let mut hist = Histogram::default();
        hist.luma[255] = u32::MAX;
        hist.counted = 1;
        assert_eq!(hist.mean_luma(), 255.0);
        assert_eq!(hist.luma_range(), Some((255, 255)));
        hist.counted = 0;
        assert_eq!(hist.mean_luma(), 255.0);
        assert_eq!(hist.luma_range(), Some((255, 255)));
        let empty = Histogram {
            counted: 99,
            ..Histogram::default()
        };
        assert_eq!(empty.mean_luma(), 0.0);
        assert_eq!(empty.luma_range(), None);
        // Forged gamut fraction cannot exceed 1.
        let report = GamutReport {
            total_pixels: 2,
            out_of_gamut: 99,
            max_ink: f32::NAN,
            ink_limit: 3.0,
        };
        assert_eq!(report.out_fraction(), 1.0);
    }

    #[test]
    fn forged_mesh_warp_accessors_do_not_panic() {
        // row * cols overflowed usize for forged grid dims.
        let mut mesh = MeshWarp {
            cols: usize::MAX,
            rows: 2,
            displacements: Vec::new(),
        };
        assert_eq!(mesh.point(0, 1), (0.0, 0.0));
        mesh.set_point(0, 1, 5.0, 5.0); // must not panic/write
        assert!(mesh.displacements.is_empty());
        // to_text of a forged mesh still round-trips
        // through from_text (dims clamped, points padded).
        let text = mesh.to_text();
        let back = MeshWarp::from_text(&text).expect("forged mesh text did not round-trip");
        assert_eq!(back.displacements.len(), back.cols * back.rows);
        let scaled = mesh.scaled(2.0);
        assert_eq!(scaled.displacements.len(), scaled.cols * scaled.rows);
        assert!(scaled.cols <= crate::warp_mesh::MAX_MESH_POINTS);
    }

    // --- alpha-0 / canonicalisation leftovers ---

    #[test]
    fn alpha_zero_never_surfaces_as_a_colour() {
        // Planned stamp colours: a transparent base colour
        // (or zero opacity) produced alpha-0 stamps carrying
        // the hidden RGB.
        let preset = BrushPreset::default();
        let stamps = plan_stroke(&preset, &[(0.0, 0.0), (20.0, 0.0)], 0x00ff_0000);
        assert!(!stamps.is_empty());
        assert!(
            stamps.iter().all(|s| s.color == 0),
            "alpha-0 stamp colour leaked: {:08x?}",
            stamps.iter().map(|s| s.color).collect::<Vec<_>>()
        );
        let invisible = BrushPreset {
            opacity: 0.0,
            ..BrushPreset::default()
        };
        let stamps = plan_stroke(&invisible, &[(0.0, 0.0)], 0xffff_0000);
        assert!(stamps.iter().all(|s| s.color == 0));
        // Hex interchange and colour distance.
        assert_eq!(format_hex_color(0x00ff_0000), "#000000");
        assert_eq!(format_hex_color_argb(0x00ff_0000), "#00000000");
        assert_eq!(parse_hex_color("#00ff0000"), Some(0));
        assert_eq!(color_distance(0x00ff_0000, 0x0000_ff00), 0);
        assert_eq!(color_distance(0x00ff_0000, 0xff00_0000), 0);
        // Soft proof / ink: invisible pixels carry no ink
        // and proof to canonical transparent.
        assert_eq!(naive_total_ink(0x00ff_0000), 0.0);
        assert_eq!(
            soft_proof_pixel(0x00ff_0000, RenderingIntent::Saturation, 3.0),
            0
        );
        // Palette extraction from an inconsistent canvas
        // (declared 0x0, buffer full of red) extracts
        // nothing instead of sampling the orphan buffer.
        let forged = Canvas {
            width: 0,
            height: 0,
            pixels: vec![0xffff_0000; 16],
        };
        assert!(extract_palette(&forged, 4).colors.is_empty());
    }

    // --- parser / cap honesty ---

    #[test]
    fn brush_preset_duplicate_keys_refused() {
        // Duplicate known keys silently took the last value:
        // a preset file could show one radius and apply
        // another. Unknown keys stay forward-compatible.
        assert!(BrushPreset::from_text("radius=4\nradius=99\n").is_err());
        assert!(BrushPreset::from_text("name=a\nname=b\n").is_err());
        assert!(BrushPreset::from_text("future=1\nfuture=2\nradius=4\n").is_ok());
        assert!(BrushPreset::from_text("radius=4\nhardness=0.5\n").is_ok());
    }

    #[test]
    fn cube_input_range_stage_refused_and_inf_clamps_high() {
        // LUT_3D_INPUT_RANGE is a real .cube stage that
        // changes every colour; ignoring it (like the 1D
        // stages already refused) silently misrenders.
        let data = "0 0 0\n".repeat(8);
        assert!(parse_cube(&format!("LUT_3D_SIZE 2\nLUT_3D_INPUT_RANGE 0 2\n{data}")).is_err());
        // Infinite strength clamps to full, not to zero
        // (finite_or mapped inf to the 0 fallback).
        let invert = Lut3d::from_fn(2, |[r, g, b]| [1.0 - r, 1.0 - g, 1.0 - b]);
        assert_eq!(
            invert.apply_pixel(0xff00_0000, f32::INFINITY, LutMethod::Trilinear),
            0xffff_ffff
        );
        assert_eq!(
            invert.apply_pixel(0xff00_0000, f32::NEG_INFINITY, LutMethod::Trilinear),
            0xff00_0000
        );
        let sample = invert.sample([f32::INFINITY, 0.0, 0.0], LutMethod::Trilinear);
        assert!((sample[0] - 0.0).abs() < 1e-6, "inf sample {sample:?}");
    }

    #[test]
    fn tone_curve_point_cap_is_exact() {
        // Stride sampling plus a pushed endpoint yielded
        // MAX_CURVE_POINTS + 1 points for some input sizes
        // (e.g. 8192 points -> stride 128 -> 64 + last).
        let raw: Vec<(f32, f32)> = (0..8192)
            .map(|i| {
                let x = i as f32 / 8191.0;
                (x, x)
            })
            .collect();
        let curve = ToneCurve::new(&raw);
        assert!(
            curve.points().len() <= MAX_CURVE_POINTS,
            "{} points past cap",
            curve.points().len()
        );
        // Endpoints survive the downsample.
        assert_eq!(curve.points().first().unwrap().0, 0.0);
        assert_eq!(curve.points().last().unwrap().0, 1.0);
    }

    // --- hunter batch: svg / text / document / font ---

    #[test]
    fn svg_fill_area_is_budgeted_and_hidden_style_whitespace() {
        use crate::svg::{parse_svg, rasterize_svg};
        // CSS whitespace is not just space/tab: newline, CR
        // and form-feed spellings of display:none /
        // visibility:hidden were drawn.
        for style in [
            "display:\nnone",
            "display:\rnone",
            "display:\u{c}none",
            "visibility:\nhidden",
        ] {
            let doc = parse_svg(&format!(
                "<svg viewBox=\"0 0 10 10\"><rect width=\"10\" height=\"10\" style=\"{style}\"/></svg>"
            ))
            .unwrap();
            assert!(doc.shapes.is_empty(), "style {style:?} drawn: {doc:?}");
        }
        // Fill work: scanlines x points was charged, but
        // the filled span area was not. 600 full-canvas
        // rects at 1024x1024 blend ~629M pixels inside
        // every count cap. Must refuse. (Not run pre-fix.)
        let rect = "<rect width=\"1024\" height=\"1024\" fill=\"#ff0000\"/>";
        let doc = parse_svg(&format!(
            "<svg viewBox=\"0 0 1024 1024\">{}</svg>",
            rect.repeat(600)
        ))
        .unwrap();
        assert!(rasterize_svg(&doc, 1024, 1024, 0xff00_0000).is_err());
        // A few full-canvas layers still rasterise.
        let doc = parse_svg(&format!(
            "<svg viewBox=\"0 0 1024 1024\">{}</svg>",
            rect.repeat(4)
        ))
        .unwrap();
        assert!(rasterize_svg(&doc, 1024, 1024, 0xff00_0000).is_ok());
    }

    #[test]
    fn text_entry_512th_char_rasterizes() {
        use crate::text_tool::{make_text_object_ui_font, TextEntry, TEXT_MAX_CHARS};
        // Exactly at the cap, the final character was
        // dropped from the raster (budget charged a phantom
        // leading newline) while retained in the model:
        // non-blank text produced no object at all.
        let mut entry = TextEntry::new(0.0, 0.0, 12.0, false, 0xff00_0000);
        entry.text = format!("{}W", " ".repeat(TEXT_MAX_CHARS - 1));
        assert_eq!(entry.text.chars().count(), TEXT_MAX_CHARS);
        let obj = make_text_object_ui_font(&entry, 4096, 64);
        assert!(obj.is_some(), "512th character never rasterized");
    }

    #[test]
    fn forged_composite_and_resize_do_not_panic_or_hang() {
        use crate::document::{Document, TextObject};
        // composite_over: (oy + ry) * canvas.width overflowed
        // i64 for a forged u32::MAX canvas.
        let obj = TextObject {
            id: 1,
            x: 0.0,
            y: 0.0,
            text: "x".into(),
            size: 12.0,
            bold: false,
            color: 0xff00_0000,
            family: String::new(),
            width: 1.0,
            height: 3.0,
            raster_origin_x: 0,
            raster_origin_y: i32::MAX,
            raster: Canvas {
                width: 1,
                height: 3,
                pixels: vec![0xffff_0000; 3],
            },
        };
        let mut canvas = Canvas {
            width: u32::MAX,
            height: u32::MAX,
            pixels: Vec::new(),
        };
        assert_eq!(obj.composite_over(&mut canvas), 0);
        // resize_anchored iterated the forged source
        // geometry (2e9 x 8192) instead of the destination
        // intersection. (Not run pre-fix: it hangs.)
        let mut forged = Canvas {
            width: 2_000_000_000,
            height: 8192,
            pixels: Vec::new(),
        };
        forged.resize_anchored(8, 8, 0xff00_0000, 0, 0);
        assert_eq!((forged.width, forged.height), (8, 8));
        // Text-id allocation must not create an unsavable
        // document: next = MAX-1 is exhausted for allocation
        // (the last assignable id is MAX-2, leaving the
        // counter at the savable MAX-1).
        let mut doc = Document::new(8, 8, 0xffff_ffff);
        doc.next_text_id = u64::MAX - 1;
        let mut obj2 = obj.clone();
        obj2.raster_origin_y = 0;
        obj2.raster = Canvas::new(1, 1, 0xffff_0000);
        assert_eq!(doc.add_text_object(obj2), None);
        assert!(crate::project::try_encode_project(&doc).is_ok());
        // One below that still allocates and saves.
        doc.next_text_id = u64::MAX - 2;
        let mut obj3 = obj.clone();
        obj3.raster_origin_y = 0;
        obj3.raster = Canvas::new(1, 1, 0xffff_0000);
        assert_eq!(doc.add_text_object(obj3), Some(u64::MAX - 2));
        assert!(crate::project::try_encode_project(&doc).is_ok());
    }

    #[test]
    fn wrap_optimal_fallback_preserves_offsets_and_text() {
        use crate::text_layout::{monospace_advance, wrap_optimal, WrapOptions};
        let advance = monospace_advance(10.0);
        // Paragraph past the DP word cap falls back to
        // greedy: offsets must stay source offsets, not
        // restart at the re-joined paragraph.
        let text = format!("x\n{}", "a ".repeat(5000));
        let lines = wrap_optimal(&text, WrapOptions::new(60.0), &advance);
        assert!(lines.len() > 2);
        assert_eq!(lines[0].start_char, 0);
        assert_eq!(
            lines[1].start_char,
            2,
            "fallback paragraph offsets restarted: {:?}",
            &lines[..3]
        );
        // A split over-long word must not gain spaces.
        let word = "a".repeat(5000);
        let lines = wrap_optimal(&word, WrapOptions::new(6.0), &advance);
        let joined: String = lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(joined, word, "split fragments gained separators");
        assert_eq!(lines[1].start_char, lines[0].text.chars().count());
    }

    #[test]
    fn font_picker_visible_caps_forged_query() {
        use crate::font_picker::{FontFamily, FontPicker};
        let families = vec![FontFamily {
            name: "Alpha Sans".into(),
            face_count: 1,
            covers_latin: true,
            embedded: false,
            path: None,
            face_index: 0,
            db_face: None,
        }];
        // Query is a pub field: set_query caps it, but
        // visible() itself must enforce the cap (a forged
        // 200k-char query made matching quadratic). The
        // token past the cap is ignored, like set_query.
        let mut picker = FontPicker::new(0);
        picker.query = format!("{}zzzz", "a ".repeat(100));
        assert_eq!(picker.visible(&families), vec![0]);
    }

    // --- late-hunt supplement: uncharged product terms and
    // --- premultiplied/validation leftovers ---

    #[test]
    fn stroke_dynamic_work_is_budgeted() {
        use crate::paint_ops::{stroke_dynamic, BrushDynamics, StrokePoint};
        // ~262k stamps of radius 256 on a 1024x1024 canvas:
        // stamp count is capped, stamp area was not
        // (~69B pixel visits). Refuse whole/unmutated.
        // (Not run pre-fix.)
        let mut canvas = Canvas::new(1024, 1024, 0);
        let points: Vec<StrokePoint> = (0..300_000)
            .map(|i| StrokePoint::new(if i % 2 == 0 { 512.0 } else { 524.8 }, 512.0))
            .collect();
        let dynamics = BrushDynamics {
            radius: 256.0,
            spacing: 0.05,
            opacity: 1.0,
            ..BrushDynamics::default()
        };
        assert_eq!(
            stroke_dynamic(&mut canvas, &points, 0xffff_ffff, dynamics),
            0
        );
        assert!(canvas.pixels.iter().all(|&p| p == 0));
    }

    #[test]
    fn jittered_stroke_work_is_budgeted() {
        use crate::imaging::{draw_jittered_stroke, PressureCurve};
        use crate::paint_ops::StrokePoint;
        // Same stamps x area product via sample_stroke.
        // (Not run pre-fix.)
        let mut canvas = Canvas::new(1024, 1024, 0);
        let points: Vec<StrokePoint> = (0..300_000)
            .map(|i| StrokePoint::new(if i % 2 == 0 { 512.0 } else { 524.8 }, 512.0))
            .collect();
        assert_eq!(
            draw_jittered_stroke(
                &mut canvas,
                &points,
                0xffff_ffff,
                256.0,
                0.85,
                12.8,
                0.0,
                1,
                PressureCurve::Linear,
            ),
            0
        );
        assert!(canvas.pixels.iter().all(|&p| p == 0));
    }

    #[test]
    fn simplify_path_quadratic_is_budgeted() {
        use crate::pro_tools::simplify_path;
        // 100k zigzag at epsilon 0: RDP splits next to an
        // endpoint repeatedly (~5B distance evals). The
        // eval budget must stop splitting and keep the
        // unsplit points rather than hang or falsely
        // simplify. (Not run pre-fix.)
        let points: Vec<(f32, f32)> = (0..100_000).map(|i| (i as f32, (i % 2) as f32)).collect();
        let out = simplify_path(&points, 0.0);
        assert_eq!(out.first(), points.first());
        assert_eq!(out.last(), points.last());
        assert!(out.len() > 90_000, "kept {}", out.len());
    }

    #[test]
    fn clip_polygon_convex_product_is_budgeted() {
        use crate::vector_path::clip_polygon_convex;
        // 65,536-gon inside a 65,536-gon: output never
        // grows, so the output cap never fired while
        // clip x subject ran ~4.3B side tests.
        // (Not run pre-fix.)
        let gon = |r: f32| -> Vec<(f32, f32)> {
            (0..65_536)
                .map(|i| {
                    let t = std::f32::consts::TAU * i as f32 / 65_536.0;
                    (r * t.cos(), r * t.sin())
                })
                .collect()
        };
        assert!(clip_polygon_convex(&gon(10.0), &gon(20.0)).is_empty());
        // Ordinary clip still works.
        let subject = vec![(0.0, 0.0), (10.0, 0.0), (10.0, 10.0), (0.0, 10.0)];
        let window = vec![(5.0, -5.0), (15.0, -5.0), (15.0, 15.0), (5.0, 15.0)];
        assert_eq!(clip_polygon_convex(&subject, &window).len(), 4);
    }

    #[test]
    fn selection_morph_matches_naive_and_scales() {
        use crate::selection_mask::SelectionMask;
        // Semantics pinned against the naive definition on
        // a small mask, including outside=0 erosion.
        let mut mask = SelectionMask::empty(9, 7);
        mask.coverage[3 * 9 + 4] = 200;
        mask.coverage[0] = 90;
        let mut grown = mask.clone();
        grown.grow(2);
        assert_eq!(grown.coverage[3 * 9 + 2], 200);
        assert_eq!(grown.coverage[1 * 9 + 4], 200);
        assert_eq!(grown.coverage[0], 90);
        assert_eq!(grown.coverage[6 * 9 + 8], 0);
        let mut full = SelectionMask::full(9, 7);
        full.shrink(2);
        assert_eq!(full.coverage[3 * 9 + 4], 255);
        assert_eq!(full.coverage[0], 0);
        assert_eq!(full.coverage[2 * 9 + 2], 255);
        // 8192x8192 grow(64) was ~17B neighbour visits;
        // sliding-window extremum is O(pixels).
        // (Not run pre-fix.)
        let mut big = SelectionMask::full(8192, 8192);
        big.grow(64);
        assert!(big.coverage.iter().all(|&c| c == 255));
        big.shrink(64);
        assert_eq!(big.coverage[4096 * 8192 + 4096], 255);
        assert_eq!(big.coverage[0], 0);
    }

    #[test]
    fn adaptive_median_charges_channels_and_radii() {
        use crate::restore::adaptive_median;
        // Flat 948x948 at radius 8 passed the old charge
        // (pixels x max window) but runs 3 channels x
        // radii 1..=8 of allocate+sort. (Not run pre-fix.)
        let flat = Canvas::new(948, 948, 0xff80_8080);
        assert!(adaptive_median(&flat, 8).is_none());
        let small = Canvas::new(64, 64, 0xff80_8080);
        assert_eq!(adaptive_median(&small, 8).unwrap(), small);
    }

    #[test]
    fn fill_spans_charges_span_widths() {
        use crate::raster::{fill_spans, Span};
        // 262,144 full-width spans on an 8192x1 canvas:
        // span count capped, widths were not (~2.1B
        // blends). Refuse whole/unmutated.
        // (Not run pre-fix.)
        let mut canvas = Canvas::new(8192, 1, 0xff00_0000);
        let spans = vec![
            Span {
                y: 0,
                x0: 0,
                x1: 8191
            };
            262_144
        ];
        assert_eq!(fill_spans(&mut canvas, &spans, 0xffff_ffff), 0);
        assert!(canvas.pixels.iter().all(|&p| p == 0xff00_0000));
    }

    #[test]
    fn vanishing_point_ransac_product_is_budgeted() {
        use crate::hough::{vanishing_point_ransac, HoughLine};
        // 4,096 lines x 100,000 iterations, each scoring
        // every line with fresh trig. Iterations clamp to
        // the product budget; the common point is still
        // found. (Not run pre-fix.)
        let lines: Vec<HoughLine> = (0..4096)
            .map(|i| {
                let theta = std::f32::consts::PI * i as f32 / 4096.0;
                HoughLine {
                    rho: 100.0 * theta.cos() + 50.0 * theta.sin(),
                    theta,
                    votes: 1,
                }
            })
            .collect();
        let ((x, y), inliers) = vanishing_point_ransac(&lines, 1.0, 100_000, 42).unwrap();
        assert!(
            (x - 100.0).abs() < 1.0 && (y - 50.0).abs() < 1.0,
            "({x}, {y})"
        );
        assert!(inliers > 4000, "{inliers}");
    }

    #[test]
    fn barycentric_huge_coordinates_stay_finite() {
        use crate::triangulate::barycentric;
        // f32 products overflowed to inf/inf = NaN weights
        // returned as Some.
        let w = barycentric((5e37, 5e37), (1e38, 0.0), (0.0, 1e38), (0.0, 0.0)).unwrap();
        assert!(w.iter().all(|v| v.is_finite()), "{w:?}");
        assert!((w[0] - 0.5).abs() < 1e-6 && (w[1] - 0.5).abs() < 1e-6 && w[2].abs() < 1e-6);
    }

    #[test]
    fn render_cloth_rasterisation_is_budgeted() {
        use crate::leap21::{render_cloth, ClothResult};
        // Forged 512x512 cloth whose particles alternate
        // unit-square corners: every quad's triangles
        // scan a ~2041x2041 bbox (~2e12 iterations).
        // (Not run pre-fix.)
        let cloth = ClothResult {
            width: 512,
            height: 512,
            positions: (0..512 * 512)
                .map(|i| [(i % 2) as f64, ((i / 512) % 2) as f64, 0.0])
                .collect(),
            pinned: vec![false; 512 * 512],
            mean_strain: 0.0,
            max_strain: 0.0,
            mean_speed: 0.0,
        };
        assert!(render_cloth(&cloth, 2048, 2048, [1.0, 1.0, 1.0], false).is_none());
    }

    #[test]
    fn render_raytraced_charges_primitives_per_cast() {
        use crate::leap21::{render_raytraced, RayCamera, RayMaterial, RayPrimitive, RayScene};
        // 65,536 concentric spheres collapse the BVH to
        // one leaf; per-cast primitive tests were not in
        // the work charge. (Not run pre-fix.)
        let scene = RayScene {
            primitives: (0..65_536)
                .map(|i| RayPrimitive::Sphere {
                    center: [0.0, 0.0, 0.0],
                    radius: 1.0 + i as f64 * 0.001,
                    material: RayMaterial::default(),
                })
                .collect(),
            lights: Vec::new(),
            background: [0.0, 0.0, 0.0],
        };
        assert!(render_raytraced(&scene, &RayCamera::default(), 256, 256, 1, 0).is_none());
    }

    #[test]
    fn gabor_bank_charges_total_taps() {
        use crate::leap15::gabor_bank_report;
        // Each convolution was capped, the 128-entry bank
        // total was not (~5e11 taps). (Not run pre-fix.)
        let canvas = Canvas::new(700, 700, 0xff80_8080);
        assert!(gabor_bank_report(&canvas, &[512.0; 8], 16).is_none());
        let small = Canvas::new(64, 64, 0xff80_8080);
        assert!(gabor_bank_report(&small, &[8.0], 4).is_some());
    }

    #[test]
    fn telea_charges_hole_times_window() {
        use crate::leap14::telea_inpaint;
        // 2048x2048 all-hole at radius 32: hole pixels x
        // 65x65 window was uncharged (~1.8e10 visits).
        // (Not run pre-fix.)
        let canvas = Canvas::new(2048, 2048, 0xff80_8080);
        let mut hole = vec![true; 2048 * 2048];
        hole[0] = false;
        assert!(telea_inpaint(&canvas, &hole, 32).is_none());
    }

    #[test]
    fn wls_and_domain_transform_unpremultiply() {
        use crate::leap19::{domain_transform_smooth, wls_smooth, DomainTransformSpec, WlsSpec};
        // Uniform semi-transparent white is a fixed point:
        // premultiplied solving must unpremultiply on
        // write-back, not darken by the alpha factor.
        let flat = Canvas::new(16, 16, 0x80ff_ffff);
        let out = domain_transform_smooth(&flat, None, &DomainTransformSpec::default()).unwrap();
        assert!(
            out.pixels.iter().all(|&p| p == 0x80ff_ffff),
            "{:08x}",
            out.pixels[0]
        );
        let out = wls_smooth(&flat, &WlsSpec::default()).unwrap().canvas;
        assert!(
            out.pixels.iter().all(|&p| p == 0x80ff_ffff),
            "{:08x}",
            out.pixels[0]
        );
        // Alpha-0 centre between opaque whites stays
        // canonical transparent black.
        let strip = Canvas::from_pixels(3, 1, vec![0xffff_ffff, 0x00ff_ffff, 0xffff_ffff]).unwrap();
        let spec = DomainTransformSpec {
            sigma_s: 512.0,
            sigma_r: 512.0,
            iterations: 1,
        };
        let out = domain_transform_smooth(&strip, None, &spec).unwrap();
        assert_eq!(out.pixels[1], 0);
    }

    #[test]
    fn min_enclosing_circle_large_offset() {
        use crate::leap22_geo::min_enclosing_circle;
        // f32 circumcentre cancellation at a 1e6 offset
        // returned a circle ~1e5x too large as Some.
        let c = min_enclosing_circle(&[
            (999_999.0, 999_999.0),
            (1_000_000.0, 999_999.0),
            (999_999.5, 999_999.875),
        ])
        .unwrap();
        assert!((c.center.0 - 999_999.5).abs() < 0.05, "{c:?}");
        assert!((c.center.1 - 999_999.29).abs() < 0.05, "{c:?}");
        assert!((c.radius - 0.577).abs() < 0.02, "{c:?}");
    }

    #[test]
    fn boids_tiny_separation_radius_stays_finite() {
        use crate::leap23_agents::{step_boids, BoidFlock, BoidSpec};
        // Coincident boids divided by MIN_POSITIVE
        // separation radius: inf velocity, speed clamp
        // inf x 0 = NaN, returned as Some.
        let flock = BoidFlock {
            positions: vec![(5.0, 5.0), (5.0, 5.0)],
            velocities: vec![(0.0, 0.0), (0.0, 0.0)],
            width: 10.0,
            height: 10.0,
        };
        let spec = BoidSpec {
            count: 2,
            width: 10.0,
            height: 10.0,
            perception_radius: 1.0,
            separation_radius: f64::MIN_POSITIVE,
            separation_weight: 1000.0,
            alignment_weight: 0.0,
            cohesion_weight: 0.0,
            max_speed: 10.0,
            min_speed: 0.0,
            dt: 0.1,
            steps: 1,
            wrap: true,
        };
        let next = step_boids(&flock, &spec).unwrap();
        assert!(next.validate(), "{next:?}");
    }

    #[test]
    fn live_wire_map_forged_teleport_refused() {
        use crate::leap19::LiveWireMap;
        // Parent pointers teleported across the map at
        // zero cost and validate() accepted it.
        let map = LiveWireMap {
            width: 3,
            height: 3,
            seed: (0, 0),
            cost: vec![0.0; 9],
            parent: vec![8, 8, 8, 8, 8, 8, 8, 8, 0],
        };
        assert!(!map.validate());
        assert!(map.path_to(2, 2).is_none());
        assert!(map.cost_to(2, 2).is_none());
    }
}
