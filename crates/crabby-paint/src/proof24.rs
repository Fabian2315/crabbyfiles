//! Proof round 24: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-23):
//! - selection/paint-ops/superpixel/text/font/tone surfaces
//!   that panicked, clamped/defaulted parameters, dropped
//!   or truncated inputs, or reported a complete result for
//!   a different request (polygon dimensions, brush
//!   dynamics, watershed seeds, gradient stops/cycles,
//!   sample radius, forged seam metadata, family-name
//!   truncation, stabilizer flush, forged-canvas replace,
//!   transfer-colour alpha-0 residue);
//! - codec/project/colour/LUT parsers and checked encoders
//!   that mis-decoded or silently repaired hostile input
//!   (QOI linear colourscape, PNG dimensions/IDAT framing
//!   and iTXt UTF-8, project adjustment parameters/pixels
//!   and alpha-0 storage, canonical hex, ICC header/tags,
//!   EXIF known-tag values, ink-limit clamping, cube
//!   negative-zero/underflow, truncated JPEG scan);
//! - imaging/pro-tools parameter surfaces clamping or
//!   defaulting (stroke sampling/drawing, pressure curves,
//!   dominant-colour count, seamless tolerance/blend,
//!   ruler/measure DPI and spacing, guide tolerance).
//! A parameter outside its documented range is refused
//! (unmutated / `None` / empty / `Err` / NaN sentinel),
//! never clamped, defaulted, truncated or repaired into a
//! different request that reports success. Explicit
//! sanitiser helpers (`clamped`, `sanitize_dpi`, ...) stay
//! available for callers who opt into repair.

#[cfg(test)]
mod tests {
    use crate::canonical::parse_canonical_hex_color;
    use crate::canvas::Canvas;
    use crate::codecs::{decode_qoi, encode_qoi, parse_png_metadata};
    use crate::color_mgmt::{
        apply_soft_proof, gamut_report, gamut_warning_mask, gamut_warning_overlay,
        list_jpeg_segments, parse_exif_tiff, parse_icc, soft_proof_pixel, RenderingIntent,
    };
    use crate::document::{Adjustment, Document, Layer};
    use crate::font_picker::{FontFamily, FontPicker, NO_SELECTION};
    use crate::imaging::{
        draw_jittered_stroke, image_stats, sample_stroke, PressureCurve, MAX_DOMINANT_COLORS,
    };
    use crate::lut3d::{parse_cube, Lut3d};
    use crate::paint_ops::{
        gradient_color, gradient_fill, gradient_fill_ex, stroke_dynamic, BrushDynamics,
        GradientKind, GradientRepeat, Stabilizer, StrokePoint,
    };
    use crate::pro_tools::{
        convert_length, is_seamless, make_seamless, measure_points, ruler_ticks, GuideSet,
        MeasureUnit,
    };
    use crate::project::{decode_project, encode_project, try_encode_project};
    use crate::seam_carve::{insert_vertical_seam, remove_vertical_seam, Seam};
    use crate::selection_mask::SelectionMask;
    use crate::superpixels::{watershed, MAX_WATERSHED_SEEDS};
    use crate::tone_curve::transfer_color;

    const WHITE: u32 = 0xffff_ffff;
    const BLACK: u32 = 0xff00_0000;
    const GREY: u32 = 0xff80_8080;
    const RED: u32 = 0xffff_0000;

    fn flat(w: u32, h: u32, px: u32) -> Canvas {
        Canvas::from_pixels(w, h, vec![px; (w * h) as usize]).unwrap()
    }

    // --- selection_mask / paint_ops / superpixels ---

    #[test]
    fn proof24_polygon_invalid_dimensions_refuse_not_panic() {
        let tri = [(0.0, 0.0), (4.0, 0.0), (0.0, 4.0)];
        for (w, h) in [(0, 8), (8, 0), (0, 0), (8193, 8), (8, 8193), (u32::MAX, 8)] {
            let mask = SelectionMask::polygon(w, h, &tri);
            assert_eq!(
                (mask.width, mask.height, mask.coverage.len()),
                (0, 0, 0),
                "polygon {w}x{h} did not refuse as the 0x0 sentinel"
            );
        }
        let ok = SelectionMask::polygon(8, 8, &tri);
        assert_eq!((ok.width, ok.height), (8, 8));
        assert!(ok.coverage.iter().any(|&c| c == 255));
    }

    #[test]
    fn proof24_stroke_dynamic_refuses_invalid_dynamics_and_points() {
        let dot = [StrokePoint::new(10.0, 10.0)];
        let bad_dynamics = [
            BrushDynamics {
                radius: f32::NAN,
                ..Default::default()
            },
            BrushDynamics {
                radius: 10_000.0,
                ..Default::default()
            },
            BrushDynamics {
                radius: 0.1,
                ..Default::default()
            },
            BrushDynamics {
                opacity: f32::NAN,
                ..Default::default()
            },
            BrushDynamics {
                opacity: 2.0,
                ..Default::default()
            },
            BrushDynamics {
                hardness: -0.5,
                ..Default::default()
            },
            BrushDynamics {
                spacing: 0.0,
                ..Default::default()
            },
            BrushDynamics {
                taper_in: 2.0,
                ..Default::default()
            },
            BrushDynamics {
                pressure_size: f32::INFINITY,
                ..Default::default()
            },
            BrushDynamics {
                min_factor: -1.0,
                ..Default::default()
            },
        ];
        for dynamics in bad_dynamics {
            let mut c = flat(20, 20, WHITE);
            assert_eq!(
                stroke_dynamic(&mut c, &dot, BLACK, dynamics),
                0,
                "dynamics {dynamics:?} clamped/defaulted into a stroke"
            );
            assert!(c.pixels.iter().all(|&p| p == WHITE), "canvas mutated");
        }
        // Forged point fields are not clamped/defaulted either.
        for point in [
            StrokePoint {
                x: 10.0,
                y: 10.0,
                pressure: 2.0,
                dt_ms: 0.0,
            },
            StrokePoint {
                x: 10.0,
                y: 10.0,
                pressure: f32::NAN,
                dt_ms: 0.0,
            },
            StrokePoint {
                x: 10.0,
                y: 10.0,
                pressure: 1.0,
                dt_ms: -5.0,
            },
            StrokePoint {
                x: 10.0,
                y: 10.0,
                pressure: 1.0,
                dt_ms: f32::INFINITY,
            },
        ] {
            let mut c = flat(20, 20, WHITE);
            assert_eq!(
                stroke_dynamic(&mut c, &[point], BLACK, BrushDynamics::default()),
                0,
                "point {point:?} repaired into a stroke"
            );
            assert!(c.pixels.iter().all(|&p| p == WHITE));
        }
        // The explicit repair helper still works, and a valid
        // stroke still paints.
        let mut c = flat(20, 20, WHITE);
        assert_eq!(
            stroke_dynamic(&mut c, &dot, BLACK, BrushDynamics::default()),
            1
        );
    }

    #[test]
    fn proof24_watershed_refuses_truncated_oob_duplicate_seeds() {
        let c = flat(4, 1, GREY);
        assert_eq!(
            watershed(&c, &[(0, 0, 1), (3, 0, 2)]),
            Some(vec![1, 1, 2, 2])
        );
        // Out-of-bounds seed silently dropped.
        assert!(watershed(&c, &[(0, 0, 1), (999, 999, 9)]).is_none());
        // Duplicate coordinate: second label silently lost.
        assert!(watershed(&c, &[(0, 0, 1), (0, 0, 2)]).is_none());
        // Past the seed cap: the tail was truncated away.
        let mut seeds = vec![(0, 0, 1)];
        seeds.extend(std::iter::repeat_n((999, 999, 9), MAX_WATERSHED_SEEDS - 1));
        seeds.push((3, 0, 2));
        assert_eq!(seeds.len(), MAX_WATERSHED_SEEDS + 1);
        assert!(watershed(&c, &seeds).is_none(), "seed list truncated");
    }

    #[test]
    fn proof24_gradient_stops_refuse_invalid_positions() {
        for stops in [
            vec![(-1.0, BLACK), (2.0, WHITE)],
            vec![(f32::NAN, RED), (0.0, BLACK), (1.0, WHITE)],
            vec![(2.0, BLACK), (3.0, WHITE)],
            vec![(0.0, BLACK), (f32::INFINITY, WHITE)],
        ] {
            assert_eq!(
                gradient_color(&stops, 0.5),
                0,
                "stops {stops:?} clamped/dropped"
            );
            let mut c = flat(10, 2, GREY);
            assert_eq!(
                gradient_fill(
                    &mut c,
                    None,
                    &stops,
                    GradientKind::Linear { angle_deg: 0.0 }
                ),
                0,
                "fill with stops {stops:?} reported success"
            );
            assert!(c.pixels.iter().all(|&p| p == GREY), "canvas mutated");
        }
        // Unsorted in-range stops and hard edges still work.
        assert_eq!(gradient_color(&[(1.0, WHITE), (0.0, BLACK)], 0.0), BLACK);
        assert_eq!(gradient_color(&[(0.0, BLACK), (1.0, WHITE)], 1.0), WHITE);
    }

    #[test]
    fn proof24_gradient_cycles_refuse_out_of_range() {
        let stops = [(0.0, BLACK), (1.0, WHITE)];
        for cycles in [f32::NAN, f32::INFINITY, 0.0, -100.0, 0.001, 65.0] {
            let mut c = flat(10, 2, GREY);
            assert_eq!(
                gradient_fill_ex(
                    &mut c,
                    None,
                    &stops,
                    GradientKind::Linear { angle_deg: 0.0 },
                    GradientRepeat::Repeat,
                    cycles,
                    false,
                ),
                0,
                "cycles {cycles} clamped/defaulted"
            );
            assert!(c.pixels.iter().all(|&p| p == GREY), "canvas mutated");
        }
        let mut c = flat(10, 2, GREY);
        assert_eq!(
            gradient_fill_ex(
                &mut c,
                None,
                &stops,
                GradientKind::Linear { angle_deg: 0.0 },
                GradientRepeat::Repeat,
                2.0,
                false,
            ),
            20
        );
    }

    #[test]
    fn proof24_sample_average_refuses_over_cap_radius() {
        let c = flat(101, 101, GREY);
        assert_eq!(c.sample_average(50, 50, 32), Some(GREY));
        for radius in [33, 100, u32::MAX] {
            assert_eq!(
                c.sample_average(50, 50, radius),
                None,
                "radius {radius} clamped to 32"
            );
        }
    }

    #[test]
    fn proof24_replace_color_global_refuses_forged_canvas() {
        let mut forged = Canvas {
            width: 0,
            height: 0,
            pixels: vec![RED],
        };
        assert_eq!(forged.replace_color_global(RED, 0xff00_00ff, 0), 0);
        assert_eq!(forged.pixels, vec![RED], "forged canvas mutated");
        let mut wide = Canvas {
            width: 8193,
            height: 1,
            pixels: vec![RED; 8193],
        };
        assert_eq!(wide.replace_color_global(RED, 0xff00_00ff, 0), 0);
        assert!(wide.pixels.iter().all(|&p| p == RED));
        let mut ok = flat(2, 1, RED);
        assert_eq!(ok.replace_color_global(RED, 0xff00_00ff, 0), 2);
    }

    #[test]
    fn proof24_stabilizer_finish_reaches_endpoint() {
        let mut s = Stabilizer::new(0.95);
        assert_eq!(s.push(0.0, 0.0), (0.0, 0.0));
        let tail = s.finish(1_000_000.0, 0.0);
        let (lx, ly) = *tail.last().expect("finish returned no points");
        assert!(
            (lx - 1_000_000.0).abs() < 0.05 && ly.abs() < 0.05,
            "flush truncated at ({lx}, {ly}) after {} points",
            tail.len()
        );
    }

    // --- text_layout / font_picker / tone_curve ---

    #[test]
    fn proof24_seam_forged_metadata_refused() {
        // Replacement for the seeded wrap-optimal case:
        // proof8 pins the greedy fallback as deliberate, so
        // that case was withdrawn (see commit body).
        let c = flat(4, 4, GREY);
        for seam in [
            Seam {
                path: vec![0; 4],
                cost: -100.0,
                mean_energy: -25.0,
            },
            Seam {
                path: vec![0; 4],
                cost: 100.0,
                mean_energy: 999.0,
            },
            Seam {
                path: vec![0; 4],
                cost: 1.0e12,
                mean_energy: 2.5e11,
            },
        ] {
            assert!(
                remove_vertical_seam(&c, &seam).is_none(),
                "forged seam {seam:?} removed"
            );
            assert!(
                insert_vertical_seam(&c, &seam).is_none(),
                "forged seam {seam:?} inserted"
            );
        }
        let ok = Seam {
            path: vec![0; 4],
            cost: 0.0,
            mean_energy: 0.0,
        };
        assert!(remove_vertical_seam(&c, &ok).is_some());
    }

    #[test]
    fn proof24_font_select_name_refuses_truncated_match() {
        let family = FontFamily {
            name: "A".repeat(256),
            face_count: 1,
            covers_latin: true,
            embedded: false,
            path: None,
            face_index: 0,
            db_face: None,
        };
        let families = vec![family];
        let mut picker = FontPicker::new(NO_SELECTION);
        let longer = format!("{}B", "A".repeat(256));
        assert!(
            !picker.select_name(&families, &longer),
            "name past the 256-byte cap truncated into a match"
        );
        assert_eq!(picker.selected, NO_SELECTION, "selection mutated");
        assert!(picker.select_name(&families, &"A".repeat(256)));
        assert_eq!(picker.selected, 0);
    }

    #[test]
    fn proof24_transfer_color_canonicalises_alpha0() {
        let mut c = Canvas::from_pixels(3, 1, vec![0x00ff_0000, GREY, WHITE]).unwrap();
        let reference = flat(3, 1, WHITE);
        assert_eq!(transfer_color(&mut c, &reference, 1.0), Some(2));
        assert_eq!(c.pixels[0], 0, "alpha-0 stored RGB survived the pass");
    }

    // --- codecs ---

    #[test]
    fn proof24_qoi_linear_colorspace_refused() {
        let c = flat(2, 1, RED);
        let mut bytes = encode_qoi(&c).unwrap();
        assert!(decode_qoi(&bytes).is_ok());
        bytes[13] = 1; // linear colourscape: canvas is sRGB
        assert!(
            decode_qoi(&bytes).is_err(),
            "linear QOI silently decoded as sRGB"
        );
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

    fn ihdr(w: u32, h: u32) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&w.to_be_bytes());
        d.extend_from_slice(&h.to_be_bytes());
        d.extend_from_slice(&[8, 6, 0, 0, 0]);
        png_chunk(b"IHDR", &d)
    }

    #[test]
    fn proof24_png_inspector_refuses_huge_dims_and_garbage_idat() {
        let idat = png_chunk(b"IDAT", &[0x78, 0x9c, 0x00]);
        let iend = png_chunk(b"IEND", &[]);
        for (w, h) in [(8193, 1), (1, 8193), (2_147_483_647, 2_147_483_647)] {
            let png = png_with(&[ihdr(w, h), idat.clone(), iend.clone()]);
            assert!(
                parse_png_metadata(&png).is_err(),
                "PNG {w}x{h} certified renderable"
            );
        }
        for payload in [&[0x00][..], &[0xff, 0xff, 0xff][..], &[0x78][..]] {
            let png = png_with(&[ihdr(1, 1), png_chunk(b"IDAT", payload), iend.clone()]);
            assert!(
                parse_png_metadata(&png).is_err(),
                "garbage IDAT {payload:?} certified renderable"
            );
        }
        let ok = png_with(&[ihdr(1, 1), idat, iend]);
        assert!(parse_png_metadata(&ok).is_ok());
    }

    #[test]
    fn proof24_png_itxt_utf8_decoded_not_mojibake() {
        let mut data = Vec::new();
        data.extend_from_slice(b"Title\x00\x00\x00en\x00\x00");
        data.extend_from_slice("café ☃".as_bytes());
        let png = png_with(&[
            ihdr(1, 1),
            png_chunk(b"iTXt", &data),
            png_chunk(b"IDAT", &[0x78, 0x9c, 0x00]),
            png_chunk(b"IEND", &[]),
        ]);
        let meta = parse_png_metadata(&png).unwrap();
        assert_eq!(meta.text.len(), 1);
        assert_eq!(meta.text[0].value, "café ☃");
        // Invalid UTF-8 in iTXt is refused, not Latin-1 mapped.
        let mut bad = Vec::new();
        bad.extend_from_slice(b"Title\x00\x00\x00en\x00\x00");
        bad.extend_from_slice(&[0xff, 0xfe]);
        let png = png_with(&[
            ihdr(1, 1),
            png_chunk(b"iTXt", &bad),
            png_chunk(b"IDAT", &[0x78, 0x9c, 0x00]),
            png_chunk(b"IEND", &[]),
        ]);
        assert!(parse_png_metadata(&png).is_err(), "invalid iTXt UTF-8");
    }

    // --- project / canonical ---

    fn doc_with_adjustment(adjustment: Adjustment) -> Document {
        let mut doc = Document::new(4, 4, WHITE);
        doc.layers.push(Layer::adjustment_layer(4, 4, adjustment));
        doc
    }

    #[test]
    fn proof24_project_checked_encoder_refuses_invalid_adjustment() {
        for adjustment in [
            Adjustment::Gamma { gamma: f32::NAN },
            Adjustment::Gamma { gamma: 100.0 },
            Adjustment::Posterize { levels: 999 },
            Adjustment::Median { radius: 99 },
            Adjustment::Saturation { scale: -5.0 },
        ] {
            let doc = doc_with_adjustment(adjustment);
            assert!(
                try_encode_project(&doc).is_err(),
                "adjustment {adjustment:?} sanitised into the save"
            );
        }
        // Exact hue wrap stays legal (is_valid, not sanitised==self).
        let doc = doc_with_adjustment(Adjustment::HueShift { degrees: 720.0 });
        assert!(try_encode_project(&doc).is_ok());
        let doc = doc_with_adjustment(Adjustment::Gamma { gamma: 2.2 });
        let bytes = try_encode_project(&doc).unwrap();
        assert!(decode_project(&bytes).is_ok());
    }

    #[test]
    fn proof24_project_refuses_adjustment_layer_pixels() {
        let mut doc = doc_with_adjustment(Adjustment::Invert);
        doc.layers[1].canvas.pixels = vec![RED; 16];
        assert!(
            try_encode_project(&doc).is_err(),
            "invisible adjustment-layer pixels saved"
        );
        // The unchecked encoder's bytes must not decode either.
        let bytes = encode_project(&doc);
        assert!(
            decode_project(&bytes).is_err(),
            "adjustment-layer pixels decoded"
        );
    }

    #[test]
    fn proof24_project_refuses_alpha0_stored_rgb() {
        let mut doc = Document::new(2, 1, WHITE);
        doc.layers[0].canvas.pixels[0] = 0x00ff_0000;
        assert!(
            try_encode_project(&doc).is_err(),
            "alpha-0 stored RGB saved verbatim"
        );
        let bytes = encode_project(&doc);
        assert!(
            decode_project(&bytes).is_err(),
            "alpha-0 stored RGB decoded verbatim"
        );
        // Canonical transparent black still round-trips.
        let mut doc = Document::new(2, 1, WHITE);
        doc.layers[0].canvas.pixels[0] = 0;
        let bytes = try_encode_project(&doc).unwrap();
        assert!(decode_project(&bytes).is_ok());
    }

    #[test]
    fn proof24_canonical_hex_refuses_alpha0_rgb() {
        assert_eq!(parse_canonical_hex_color("00ff0000"), None);
        assert_eq!(parse_canonical_hex_color("00000000"), Some(0));
        assert_eq!(parse_canonical_hex_color("80ff0000"), Some(0x80ff_0000));
        assert_eq!(parse_canonical_hex_color("ffff0000"), Some(RED));
    }

    // --- color_mgmt: ICC / EXIF / ink limit / JPEG ---

    fn icc_with(tags: &[(&[u8; 4], u32, u32)], intent: u32) -> Vec<u8> {
        let table_end = 132 + tags.len() * 12;
        let mut b = vec![0u8; table_end + 32];
        let size = b.len() as u32;
        b[0..4].copy_from_slice(&size.to_be_bytes());
        b[8..12].copy_from_slice(&0x0430_0000u32.to_be_bytes());
        b[12..16].copy_from_slice(b"mntr");
        b[16..20].copy_from_slice(b"RGB ");
        b[20..24].copy_from_slice(b"XYZ ");
        b[36..40].copy_from_slice(b"acsp");
        b[64..68].copy_from_slice(&intent.to_be_bytes());
        b[80..84].copy_from_slice(b"CRAB");
        b[128..132].copy_from_slice(&(tags.len() as u32).to_be_bytes());
        for (i, (sig, off, sz)) in tags.iter().enumerate() {
            let at = 132 + i * 12;
            b[at..at + 4].copy_from_slice(*sig);
            b[at + 4..at + 8].copy_from_slice(&off.to_be_bytes());
            b[at + 8..at + 12].copy_from_slice(&sz.to_be_bytes());
        }
        b
    }

    #[test]
    fn proof24_icc_refuses_zero_tags_bad_version_reserved() {
        // Zero tags: a display profile that defines nothing.
        assert!(parse_icc(&icc_with(&[], 1)).is_err(), "zero-tag ICC");
        // Version 0.0 is not an ICC version.
        let mut bad_version = icc_with(&[(b"desc", 144, 16)], 1);
        bad_version[8..12].copy_from_slice(&0u32.to_be_bytes());
        assert!(parse_icc(&bad_version).is_err(), "ICC version 0");
        // Reserved header tail must be zero.
        let mut bad_reserved = icc_with(&[(b"desc", 144, 16)], 1);
        bad_reserved[100..128].fill(0xff);
        assert!(parse_icc(&bad_reserved).is_err(), "ICC reserved tail");
        // Unknown device class / colour space / PCS signatures.
        for (at, sig) in [(12usize, b"XXXX"), (16, b"YYYY"), (20, b"ZZZZ")] {
            let mut bad = icc_with(&[(b"desc", 144, 16)], 1);
            bad[at..at + 4].copy_from_slice(sig);
            assert!(parse_icc(&bad).is_err(), "ICC signature {sig:?} at {at}");
        }
        // Unaligned tag data offset.
        assert!(
            parse_icc(&icc_with(&[(b"desc", 145, 16)], 1)).is_err(),
            "unaligned ICC tag offset"
        );
        assert!(parse_icc(&icc_with(&[(b"desc", 144, 16)], 1)).is_ok());
    }

    fn exif(entries: &[(u16, u16, u32, Vec<u8>)]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(b"II");
        b.extend_from_slice(&42u16.to_le_bytes());
        b.extend_from_slice(&8u32.to_le_bytes());
        b.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        let data_start = 8 + 2 + entries.len() * 12 + 4;
        let mut external: Vec<u8> = Vec::new();
        for (tag, ty, count, raw) in entries {
            b.extend_from_slice(&tag.to_le_bytes());
            b.extend_from_slice(&ty.to_le_bytes());
            b.extend_from_slice(&count.to_le_bytes());
            if raw.len() <= 4 {
                let mut field = raw.clone();
                field.resize(4, 0);
                b.extend_from_slice(&field);
            } else {
                let offset = (data_start + external.len()) as u32;
                b.extend_from_slice(&offset.to_le_bytes());
                external.extend_from_slice(raw);
            }
        }
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&external);
        b
    }

    #[test]
    fn proof24_exif_refuses_invalid_known_tag_values() {
        let short = |v: u16| v.to_le_bytes().to_vec();
        let rat = |n: u32, d: u32| [n.to_le_bytes(), d.to_le_bytes()].concat();
        // (Orientation outside 1..=8 reporting as absent is
        // pinned by proof2; not revisited here.)
        // February 31 is not a date; year zero neither.
        for date in ["2023:02:31 00:00:00", "0000:01:01 00:00:00"] {
            let raw = format!("{date}\x00").into_bytes();
            let bytes = exif(&[(0x0132, 2, raw.len() as u32, raw)]);
            assert!(parse_exif_tiff(&bytes).is_err(), "datetime {date}");
        }
        // Zero resolution numerator.
        let bytes = exif(&[(0x011A, 5, 1, rat(0, 72))]);
        assert!(parse_exif_tiff(&bytes).is_err(), "x-resolution 0/72");
        // Honest values still parse, leap day included.
        let raw = b"2024:02:29 12:00:00\x00".to_vec();
        let bytes = exif(&[
            (0x0112, 3, 1, short(6)),
            (0x011A, 5, 1, rat(72, 1)),
            (0x0132, 2, raw.len() as u32, raw),
        ]);
        let summary = parse_exif_tiff(&bytes).unwrap();
        assert_eq!(summary.orientation, Some(6));
        assert_eq!(summary.x_resolution, Some(72.0));
    }

    #[test]
    fn proof24_ink_limit_refuses_out_of_range() {
        for limit in [f32::NAN, f32::INFINITY, 0.0, 0.5, -5.0, 4.5, 100.0] {
            let mut c = flat(4, 4, 0xff10_2040);
            let before = c.pixels.clone();
            assert_eq!(
                apply_soft_proof(&mut c, RenderingIntent::Perceptual, limit),
                0,
                "ink limit {limit} clamped/defaulted"
            );
            assert_eq!(c.pixels, before, "canvas mutated for limit {limit}");
            assert_eq!(gamut_report(&c, limit).total_pixels, 0);
            assert!(gamut_warning_mask(&c, limit).is_none());
            assert!(gamut_warning_overlay(&c, limit).is_none());
            assert_eq!(
                soft_proof_pixel(0xff10_2040, RenderingIntent::Perceptual, limit),
                0xff10_2040,
                "scalar soft proof repaired limit {limit}"
            );
        }
        // In-range limits still work; alpha-0 canonicalises.
        let mut c = flat(4, 4, 0xff10_2040);
        let _ = apply_soft_proof(&mut c, RenderingIntent::Perceptual, 3.0);
        assert_eq!(gamut_report(&c, 3.0).total_pixels, 16);
        assert!(gamut_warning_mask(&c, 3.0).is_some());
        assert_eq!(
            soft_proof_pixel(0x00ff_0000, RenderingIntent::Perceptual, f32::NAN),
            0
        );
    }

    #[test]
    fn proof24_jpeg_refuses_truncated_scan_and_early_rst() {
        // SOS header then EOF: no scan data, no EOI.
        let truncated = [0xff, 0xd8, 0xff, 0xda, 0x00, 0x06, 1, 2, 3, 4];
        assert!(
            list_jpeg_segments(&truncated).is_err(),
            "truncated JPEG scan certified"
        );
        // Restart marker before any scan.
        let early_rst = [0xff, 0xd8, 0xff, 0xd0, 0xff, 0xd9];
        assert!(list_jpeg_segments(&early_rst).is_err(), "RST before SOS");
        // SOI+EOI stays the pinned minimal Ok (proof2).
        assert!(list_jpeg_segments(&[0xff, 0xd8, 0xff, 0xd9]).is_ok());
        // A scan terminated by EOI lists fine.
        let scan = [
            0xff, 0xd8, 0xff, 0xda, 0x00, 0x06, 1, 2, 3, 4, 0x11, 0x22, 0xff, 0xd9,
        ];
        assert!(list_jpeg_segments(&scan).is_ok());
    }

    // --- lut3d ---

    #[test]
    fn proof24_cube_negative_zero_round_trips_and_underflow_refused() {
        let lut = Lut3d::from_fn(2, |_| [-0.0, -1e-7, 0.5]);
        let text = lut.to_cube_string();
        assert!(
            !text.contains("-0.000000"),
            "encoder emitted negative zero:\n{text}"
        );
        let back = parse_cube(&text).unwrap();
        assert_eq!(back.entry(0, 0, 0), Some([0.0, 0.0, 0.5]));
        // Positive underflow to zero is refused like negative.
        let rows = "1e-50 0 0\n".repeat(8);
        assert!(
            parse_cube(&format!("LUT_3D_SIZE 2\n{rows}")).is_err(),
            "1e-50 silently decoded as 0"
        );
        // Semantic vendor keywords change interpretation; they
        // are not ignorable comments.
        let rows = "0 0 0\n".repeat(8);
        for keyword in ["LUT_3D_ORDER BGR", "GAMMA 2.2", "COLORSPACE LINEAR"] {
            assert!(
                parse_cube(&format!("LUT_3D_SIZE 2\n{keyword}\n{rows}")).is_err(),
                "vendor keyword {keyword} ignored"
            );
        }
    }

    // --- imaging ---

    #[test]
    fn proof24_sample_stroke_refuses_invalid_parameters() {
        let points = [StrokePoint::new(0.0, 0.0), StrokePoint::new(100.0, 0.0)];
        for (spacing, jitter) in [
            (f32::NAN, 0.0),
            (0.0, 0.0),
            (0.1, 0.0),
            (2000.0, 0.0),
            (4.0, f32::NAN),
            (4.0, -1.0),
            (4.0, 300.0),
        ] {
            assert!(
                sample_stroke(&points, spacing, jitter, 1, PressureCurve::Linear).is_empty(),
                "spacing {spacing} jitter {jitter} sanitised"
            );
        }
        // Invalid curve parameters refuse whole.
        for curve in [
            PressureCurve::Gamma(f32::NAN),
            PressureCurve::Gamma(0.0),
            PressureCurve::Gamma(100.0),
            PressureCurve::Bezier {
                x1: -1.0,
                y1: 0.0,
                x2: 1.0,
                y2: 1.0,
            },
            PressureCurve::Bezier {
                x1: 0.0,
                y1: f32::NAN,
                x2: 1.0,
                y2: 1.0,
            },
        ] {
            assert!(
                sample_stroke(&points, 4.0, 0.0, 1, curve).is_empty(),
                "curve {curve:?} clamped/defaulted"
            );
        }
        // Non-finite / forged-pressure points refuse whole
        // instead of being dropped/clamped into another stroke.
        for bad in [
            StrokePoint::new(f32::NAN, 0.0),
            StrokePoint {
                x: 50.0,
                y: 0.0,
                pressure: 2.0,
                dt_ms: 0.0,
            },
        ] {
            let pts = [
                StrokePoint::new(0.0, 0.0),
                bad,
                StrokePoint::new(100.0, 0.0),
            ];
            assert!(
                sample_stroke(&pts, 4.0, 0.0, 1, PressureCurve::Linear).is_empty(),
                "point {bad:?} dropped/repaired"
            );
        }
        assert!(!sample_stroke(&points, 4.0, 0.0, 1, PressureCurve::Linear).is_empty());
    }

    #[test]
    fn proof24_draw_jittered_stroke_refuses_invalid_parameters() {
        let points = [StrokePoint::new(5.0, 5.0), StrokePoint::new(35.0, 5.0)];
        for (radius, hardness) in [
            (f32::NAN, 0.85),
            (0.0, 0.85),
            (1000.0, 0.85),
            (6.0, f32::NAN),
            (6.0, -0.5),
            (6.0, 2.0),
        ] {
            let mut c = flat(40, 10, WHITE);
            assert_eq!(
                draw_jittered_stroke(
                    &mut c,
                    &points,
                    BLACK,
                    radius,
                    hardness,
                    4.0,
                    0.0,
                    1,
                    PressureCurve::Linear,
                ),
                0,
                "radius {radius} hardness {hardness} sanitised"
            );
            assert!(c.pixels.iter().all(|&p| p == WHITE), "canvas mutated");
        }
        let mut c = flat(40, 10, WHITE);
        assert!(
            draw_jittered_stroke(
                &mut c,
                &points,
                BLACK,
                6.0,
                0.85,
                4.0,
                0.0,
                1,
                PressureCurve::Linear,
            ) > 0
        );
    }

    #[test]
    fn proof24_pressure_curve_refuses_invalid() {
        for (curve, pressure) in [
            (PressureCurve::Gamma(f32::NAN), 0.5),
            (PressureCurve::Gamma(0.0), 0.5),
            (PressureCurve::Gamma(100.0), 0.5),
            (
                PressureCurve::Bezier {
                    x1: 2.0,
                    y1: 0.0,
                    x2: 1.0,
                    y2: 1.0,
                },
                0.5,
            ),
            (PressureCurve::Linear, f32::NAN),
            (PressureCurve::Linear, -0.5),
            (PressureCurve::Linear, 1.5),
            (PressureCurve::Linear, f32::INFINITY),
        ] {
            assert!(
                curve.apply(pressure).is_nan(),
                "curve {curve:?} at {pressure} clamped/defaulted"
            );
        }
        assert_eq!(PressureCurve::Linear.apply(0.5), 0.5);
        assert!((PressureCurve::Gamma(2.0).apply(0.5) - 0.25).abs() < 1e-6);
    }

    #[test]
    fn proof24_image_stats_refuses_over_cap_top_n() {
        let c = flat(4, 4, GREY);
        assert!(image_stats(&c, MAX_DOMINANT_COLORS).is_some());
        assert!(image_stats(&c, 0).is_some());
        for top_n in [MAX_DOMINANT_COLORS + 1, 1000, usize::MAX] {
            assert!(
                image_stats(&c, top_n).is_none(),
                "top_n {top_n} clamped to the cap"
            );
        }
    }

    // --- pro_tools ---

    #[test]
    fn proof24_seamless_refuses_invalid_tolerance_and_blend() {
        let seamless = flat(8, 8, GREY);
        assert!(is_seamless(&seamless, 0.0));
        for tolerance in [f32::NAN, f32::INFINITY, -1.0, 256.0, 10_000.0] {
            assert!(
                !is_seamless(&seamless, tolerance),
                "tolerance {tolerance} clamped/defaulted"
            );
        }
        // Blend past half the larger side was clamped; blend 0
        // reported success on a canvas with a real seam.
        let mut seamed = flat(8, 8, BLACK);
        for y in 0..8usize {
            seamed.pixels[y * 8 + 7] = WHITE;
        }
        let before = seamed.pixels.clone();
        assert!(!make_seamless(&mut seamed, 0), "blend 0 claimed seamless");
        assert_eq!(seamed.pixels, before);
        assert!(!make_seamless(&mut seamed, 5), "blend 5 clamped to 4");
        assert_eq!(seamed.pixels, before, "canvas mutated");
        assert!(!make_seamless(&mut seamed, u32::MAX));
        assert_eq!(seamed.pixels, before);
        assert!(make_seamless(&mut seamed, 4));
        // Blend 0 on an already seamless canvas is a true no-op.
        let mut ok = flat(8, 8, GREY);
        assert!(make_seamless(&mut ok, 0));
    }

    #[test]
    fn proof24_ruler_measure_convert_refuse_invalid_dpi_spacing() {
        for (length, dpi, spacing) in [
            (100.0, f32::NAN, 10.0),
            (100.0, 0.0, 10.0),
            (100.0, 10_000.0, 10.0),
            (100.0, 96.0, f32::NAN),
            (100.0, 96.0, 1.0),
            (100.0, 96.0, 10_000.0),
            (100_000.0, 96.0, 10.0),
            (f32::INFINITY, 96.0, 10.0),
        ] {
            assert!(
                ruler_ticks(length, dpi, MeasureUnit::Pixels, spacing).is_empty(),
                "ruler length {length} dpi {dpi} spacing {spacing} sanitised"
            );
        }
        assert!(!ruler_ticks(100.0, 96.0, MeasureUnit::Pixels, 10.0).is_empty());
        for dpi in [f32::NAN, 0.0, -96.0, 10_000.0] {
            assert!(
                measure_points((0.0, 0.0), (3.0, 4.0), dpi, MeasureUnit::Inches).is_none(),
                "measure dpi {dpi} sanitised"
            );
            assert!(
                convert_length(1.0, MeasureUnit::Inches, MeasureUnit::Pixels, dpi).is_nan(),
                "convert dpi {dpi} sanitised"
            );
        }
        assert!(measure_points((0.0, 0.0), (3.0, 4.0), 96.0, MeasureUnit::Inches).is_some());
        assert_eq!(
            convert_length(1.0, MeasureUnit::Inches, MeasureUnit::Pixels, 96.0),
            96.0
        );
    }

    #[test]
    fn proof24_guide_set_refuses_invalid_tolerance() {
        let mut guides = GuideSet::new();
        assert!(guides.add_vertical(50.0));
        for tolerance in [f32::NAN, f32::INFINITY, -1.0, 20_000.0] {
            assert_eq!(
                guides.remove_vertical_near(50.0, tolerance),
                None,
                "tolerance {tolerance} clamped/defaulted"
            );
            assert_eq!(guides.vertical(), &[50.0], "guide set mutated");
            assert!(!guides.move_vertical(50.0, 60.0, tolerance));
            assert_eq!(guides.vertical(), &[50.0]);
        }
        assert_eq!(guides.remove_vertical_near(50.0, 0.0), Some(50.0));
    }
}
