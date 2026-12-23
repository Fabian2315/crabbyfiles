//! Proof round 10: hostile-input / false-ready depth over
//! surfaces earlier rounds did not cover — repair-instead-
//! of-refuse in Paint's own formats and planners, spoofed
//! spellings that display one thing and apply another, and
//! silent truncation at caps.
//!
//! Invariants pinned here (same family as rounds 1-9):
//! - a value no encoder could have written (leading-zero
//!   project version, out-of-range active layer, layer name
//!   the sanitizer would rewrite, text size the clamp would
//!   move) is refused on decode, never silently repaired
//!   into a different document; the checked encoder refuses
//!   what it would otherwise clamp/truncate on save;
//! - XML names are case-sensitive: `<RECT FILL=...>` is not
//!   a red rect, a hidden/transformed root draws nothing,
//!   unclosed/mismatched markup is an error, and a viewBox
//!   is four numbers, not numbers fished out of letters;
//! - batch/atlas planners never silently drop inputs, ops,
//!   variants or template text at a cap, and output names
//!   that collide on case-insensitive / trailing-dot /
//!   reserved-name filesystems are reported as collisions;
//! - a case-variant of a known brush-preset key is an
//!   error, not an ignored unknown key that leaves the
//!   default in place while looking authoritative;
//! - the canonical invisible/format set is complete for
//!   Unicode format controls (Arabic/Syriac format signs
//!   included) and default-ignorable joiners;
//! - sniffing and decoding agree: a file the interchange
//!   decoder accepts is identified as that format;
//! - the strict locale parse does not trim-repair
//!   invisible padding.

#[cfg(test)]
mod tests {
    use crate::analyze::{plan_batch, BatchInput, BatchOp};
    use crate::atlas::plan_batch_exports;
    use crate::brush_engine::BrushPreset;
    use crate::canvas::Canvas;
    use crate::codecs::{decode_interchange, sniff_format, ImageFormat};
    use crate::document::{sanitize_layer_name, Document, TextObject};
    use crate::project::{decode_project, encode_project, is_project, try_encode_project};
    use crate::strings::parse_supported_locale;
    use crate::studio::ExportPreset;
    use crate::svg::parse_svg;
    use crate::text_tool::TextEntry;

    fn fnv1a(data: &[u8]) -> u64 {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for &b in data {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash
    }

    fn reseal(mut bytes: Vec<u8>) -> Vec<u8> {
        let n = bytes.len();
        let sum = fnv1a(&bytes[..n - 8]);
        bytes[n - 8..].copy_from_slice(&sum.to_le_bytes());
        bytes
    }

    fn doc_with_text(size: f32, family: &str) -> Document {
        let mut doc = Document::new(8, 8, 0xffff_ffff);
        doc.layers[0].text_objects.push(TextObject {
            id: 1,
            x: 0.0,
            y: 0.0,
            text: "Hi".into(),
            size,
            bold: false,
            color: 0xff00_0000,
            family: family.into(),
            width: 4.0,
            height: 4.0,
            raster_origin_x: 0,
            raster_origin_y: 0,
            raster: Canvas::new(1, 1, 0),
        });
        doc.next_text_id = 2;
        doc
    }

    // --- project format: refuse, never repair ---

    #[test]
    fn project_magic_version_spelling_is_canonical() {
        let doc = Document::new(4, 4, 0xffff_ffff);
        let good = encode_project(&doc);
        assert!(is_project(&good));
        assert!(decode_project(&good).is_ok());
        // A leading-zero version is a spelling no encoder
        // emits; it must not be reinterpreted as v3.
        for magic in [&b"CRABBYPAINT03\n"[..], b"CRABBYPAINT003\n"] {
            let mut bytes = magic.to_vec();
            bytes.extend_from_slice(&good[b"CRABBYPAINT3\n".len()..]);
            let bytes = reseal(bytes);
            assert!(!is_project(&bytes), "magic {magic:?} sniffed as project");
            assert!(decode_project(&bytes).is_err(), "magic {magic:?} decoded");
        }
    }

    #[test]
    fn project_decode_refuses_out_of_range_active_layer() {
        let doc = Document::new(4, 4, 0xffff_ffff);
        let mut bytes = encode_project(&doc);
        // active u32 sits after magic(13) + width + height.
        bytes[21..25].copy_from_slice(&99u32.to_le_bytes());
        let bytes = reseal(bytes);
        assert!(
            decode_project(&bytes).is_err(),
            "active=99 clamped instead of refused"
        );
    }

    #[test]
    fn project_decode_refuses_layer_names_it_would_rewrite() {
        for name in ["A\u{202e}B", "  Ink  ", "", "   ", "Bad\u{7}Name"] {
            let mut doc = Document::new(4, 4, 0xffff_ffff);
            doc.layers[0].name = name.into();
            let bytes = encode_project(&doc);
            assert!(
                decode_project(&bytes).is_err(),
                "layer name {name:?} repaired on decode"
            );
        }
        // An ordinary name still round-trips.
        let mut doc = Document::new(4, 4, 0xffff_ffff);
        doc.layers[0].name = "Ink \u{2014} top".into();
        let back = decode_project(&encode_project(&doc)).unwrap();
        assert_eq!(back.layers[0].name, "Ink \u{2014} top");
    }

    #[test]
    fn project_decode_refuses_text_size_it_would_clamp() {
        // Patch the stored size bits directly (the
        // unchecked encoder clamps before writing, so a
        // crafted file is the hostile input): header 37 +
        // name 12 + flags 5 + pixels 256 + count 4 + id 8
        // + x/y 8 puts size at offset 330.
        let doc = doc_with_text(24.0, "Serif");
        let good = encode_project(&doc);
        assert!(decode_project(&good).is_ok());
        assert_eq!(
            f32::from_le_bytes(good[330..334].try_into().unwrap()),
            24.0,
            "size offset drifted"
        );
        for size in [f32::NAN, f32::INFINITY, 9999.0, 1.0, 0.0, -12.0] {
            let mut bytes = good.clone();
            bytes[330..334].copy_from_slice(&size.to_bits().to_le_bytes());
            let bytes = reseal(bytes);
            assert!(
                decode_project(&bytes).is_err(),
                "text size {size} clamped on decode"
            );
        }
    }

    #[test]
    fn checked_encoder_refuses_what_it_would_clamp_or_truncate() {
        // Opacity outside 0..=1 would clamp on save and
        // reopen as a different document.
        for opacity in [2.0f32, -0.5, 1.0001] {
            let mut doc = Document::new(4, 4, 0xffff_ffff);
            doc.layers[0].opacity = opacity;
            assert!(
                try_encode_project(&doc).is_err(),
                "opacity {opacity} saved by clamping"
            );
        }
        // A layer name past the stored byte cap would
        // truncate; a name the decoder rewrites (trim /
        // empty) would not round-trip.
        let mut doc = Document::new(4, 4, 0xffff_ffff);
        doc.layers[0].name = "x".repeat(300);
        assert!(try_encode_project(&doc).is_err(), "long name truncated");
        for name in ["  Ink  ", "", "   "] {
            let mut doc = Document::new(4, 4, 0xffff_ffff);
            doc.layers[0].name = name.into();
            assert!(
                try_encode_project(&doc).is_err(),
                "layer name {name:?} saved but rewritten on decode"
            );
        }
        // A text family past the stored byte cap would
        // truncate into a different family.
        let doc = doc_with_text(24.0, &"F".repeat(300));
        assert!(try_encode_project(&doc).is_err(), "long family truncated");
        // Ordinary documents still encode.
        let doc = doc_with_text(24.0, "Serif");
        assert!(try_encode_project(&doc).is_ok());
    }

    // --- SVG: XML case sensitivity, root presentation,
    //     well-formedness, viewBox grammar ---

    #[test]
    fn svg_names_are_case_sensitive() {
        // In XML SVG these are unknown names: no root, no
        // shape, no fill. Lowercasing them draws red art a
        // real renderer would not draw at all.
        assert!(
            parse_svg(
                "<SVG viewBox=\"0 0 10 10\"><RECT x=\"0\" y=\"0\" width=\"5\" height=\"5\"/></SVG>"
            )
            .is_err(),
            "uppercase root accepted"
        );
        let doc = parse_svg(
            "<svg viewBox=\"0 0 10 10\"><RECT x=\"0\" y=\"0\" width=\"5\" height=\"5\" fill=\"#ff0000\"/></svg>",
        )
        .unwrap();
        assert!(
            doc.shapes.is_empty(),
            "uppercase RECT drawn: {:?}",
            doc.shapes
        );
        // FILL is not fill: the rect is default black.
        let doc = parse_svg(
            "<svg viewBox=\"0 0 10 10\"><rect x=\"0\" y=\"0\" width=\"5\" height=\"5\" FILL=\"#ff0000\"/></svg>",
        )
        .unwrap();
        assert_eq!(doc.shapes.len(), 1);
        assert_eq!(
            doc.shapes[0].fill,
            Some(0xff00_0000),
            "FILL honoured as fill"
        );
        // viewbox is not viewBox: ignored, default applies.
        let doc = parse_svg(
            "<svg viewbox=\"0 0 10 10\"><rect x=\"0\" y=\"0\" width=\"5\" height=\"5\"/></svg>",
        )
        .unwrap();
        assert_eq!(doc.view_box, (0.0, 0.0, 100.0, 100.0), "viewbox honoured");
        // clipPath keeps its real spelling and still hides
        // its subtree; the lowercase impostor is unknown.
        let doc = parse_svg(
            "<svg viewBox=\"0 0 10 10\"><clipPath><rect x=\"0\" y=\"0\" width=\"5\" height=\"5\"/></clipPath></svg>",
        )
        .unwrap();
        assert!(doc.shapes.is_empty(), "clipPath subtree drawn");
    }

    #[test]
    fn svg_root_presentation_suppresses_subtree() {
        for root in [
            "<svg viewBox=\"0 0 10 10\" display=\"none\">",
            "<svg viewBox=\"0 0 10 10\" visibility=\"hidden\">",
            "<svg viewBox=\"0 0 10 10\" transform=\"rotate(45)\">",
            "<svg viewBox=\"0 0 10 10\" style=\"display:none\">",
        ] {
            let svg = format!("{root}<rect x=\"0\" y=\"0\" width=\"5\" height=\"5\"/></svg>");
            let doc = parse_svg(&svg).unwrap();
            assert!(doc.shapes.is_empty(), "root {root} drew shapes");
        }
    }

    #[test]
    fn svg_markup_must_be_well_formed() {
        for svg in [
            // Unclosed root / element.
            "<svg viewBox=\"0 0 10 10\"><rect x=\"0\" y=\"0\" width=\"5\" height=\"5\"/>",
            "<svg viewBox=\"0 0 10 10\"><g><rect x=\"0\" y=\"0\" width=\"5\" height=\"5\"/></svg>",
            // Mismatched closer.
            "<svg viewBox=\"0 0 10 10\"><g></rect></g></svg>",
            // Unmatched closer.
            "<svg viewBox=\"0 0 10 10\"></g><rect x=\"0\" y=\"0\" width=\"5\" height=\"5\"/></svg>",
            "</svg><svg viewBox=\"0 0 10 10\"></svg>",
        ] {
            assert!(parse_svg(svg).is_err(), "malformed SVG accepted: {svg}");
        }
        // Well-formed documents still parse.
        let doc = parse_svg(
            "<svg viewBox=\"0 0 10 10\"><g><rect x=\"0\" y=\"0\" width=\"5\" height=\"5\"></rect></g></svg>",
        )
        .unwrap();
        assert_eq!(doc.shapes.len(), 1);
    }

    #[test]
    fn svg_view_box_is_four_numbers_not_fished_letters() {
        for vb in ["0 0 10 10garbage", "M0 0 10 10", "0 0 10", "0 0 10 10 10"] {
            let svg = format!(
                "<svg viewBox=\"{vb}\"><rect x=\"0\" y=\"0\" width=\"5\" height=\"5\"/></svg>"
            );
            assert!(parse_svg(&svg).is_err(), "viewBox {vb:?} accepted");
        }
        let doc = parse_svg(
            "<svg viewBox=\"0,0,10,10\"><rect x=\"0\" y=\"0\" width=\"5\" height=\"5\"/></svg>",
        )
        .unwrap();
        assert_eq!(doc.view_box, (0.0, 0.0, 10.0, 10.0));
    }

    #[test]
    fn svg_first_title_wins() {
        let doc =
            parse_svg("<svg viewBox=\"0 0 10 10\"><title>First</title><title>Second</title></svg>")
                .unwrap();
        assert_eq!(doc.title.as_deref(), Some("First"));
    }

    // --- batch / atlas planners: no silent drops,
    //     filesystem-real collisions ---

    fn input(name: &str) -> BatchInput {
        BatchInput {
            name: name.into(),
            width: 8,
            height: 8,
        }
    }

    #[test]
    fn plan_batch_never_silently_drops_work() {
        // Inputs past the cap are reported failed, not
        // vanished from ok+failed accounting.
        let inputs: Vec<BatchInput> = (0..4097).map(|i| input(&format!("f{i}.png"))).collect();
        let plan = plan_batch(&inputs, &[], "{name}");
        assert_eq!(plan.ok + plan.failed, 4097, "dropped inputs unaccounted");
        assert!(plan.failed >= 1, "over-cap inputs planned as ok");
        // Ops past the cap: the 65th op must not silently
        // vanish (here it would change the extension).
        let mut ops: Vec<BatchOp> = (0..64)
            .map(|_| BatchOp::Convert {
                format: "png".into(),
            })
            .collect();
        ops.push(BatchOp::Convert {
            format: "bmp".into(),
        });
        let plan = plan_batch(&[input("a.png")], &ops, "{name}");
        assert!(
            plan.items[0].error.is_some(),
            "65th op silently dropped: {:?}",
            plan.items[0]
        );
        // An over-long template is an error, not a
        // truncated template planning different names.
        let template = format!("{}-{{name}}", "x".repeat(300));
        let plan = plan_batch(&[input("a.png")], &[], &template);
        assert!(
            plan.items[0].error.is_some(),
            "template truncated silently: {:?}",
            plan.items[0].output_name
        );
    }

    #[test]
    fn plan_batch_collisions_are_filesystem_real() {
        // Case-insensitive filesystems (default macOS /
        // Windows) cannot hold both of these.
        let plan = plan_batch(&[input("A.png"), input("a.png")], &[], "{name}");
        assert_eq!(plan.collisions.len(), 1, "case collision missed: {plan:?}");
        assert!(plan.items[1].error.is_some());
        // Trailing dot/space in a template name collapses
        // onto the plain name on Windows.
        let plan = plan_batch(&[input("a.png"), input("b.png")], &[], "{name}.");
        assert!(
            plan.items
                .iter()
                .all(|i| i.error.is_some() || !i.output_name.ends_with('.')),
            "trailing-dot output planned: {plan:?}"
        );
        // Reserved device names are not plain files.
        let plan = plan_batch(&[input("CON.png")], &[], "{name}");
        assert!(
            plan.items[0].error.is_some()
                || !plan.items[0].output_name.eq_ignore_ascii_case("con.png"),
            "reserved name planned verbatim: {plan:?}"
        );
    }

    #[test]
    fn plan_batch_exports_never_silently_drops_or_spoofs() {
        // Variants past the cap must not vanish silently:
        // the plan reports fewer items only with an
        // explicit marker item/error. (No marker type
        // exists, so over-cap variant lists plan nothing
        // rather than a partial set presented as whole.)
        let variants: Vec<(String, ExportPreset)> = (0..65)
            .map(|i| (format!("v{i}"), ExportPreset::Original))
            .collect();
        let items = plan_batch_exports("art", 8, 8, "png", &variants);
        assert!(
            items.len() == 65 || items.is_empty(),
            "variants silently truncated to {}",
            items.len()
        );
        // Extension spoofing: char-filtering "png.exe" into
        // "pngexe" or accepting "exe" verbatim plans a file
        // that is not what its name claims.
        for ext in ["exe", "png.exe", "p n g", "PNG "] {
            let items =
                plan_batch_exports("art", 8, 8, ext, &[("".into(), ExportPreset::Original)]);
            assert!(
                items.is_empty() || items[0].filename.ends_with(".png"),
                "extension {ext:?} planned as {:?}",
                items.first().map(|i| &i.filename)
            );
        }
        // Case-insensitive dedupe: "A" and "a" suffixes
        // collide on case-insensitive filesystems.
        let items = plan_batch_exports(
            "art",
            8,
            8,
            "png",
            &[
                ("A".into(), ExportPreset::Original),
                ("a".into(), ExportPreset::Original),
            ],
        );
        assert_eq!(items.len(), 2);
        assert!(
            !items[0].filename.eq_ignore_ascii_case(&items[1].filename),
            "case-colliding exports: {items:?}"
        );
    }

    // --- brush preset: case-spoofed known keys ---

    #[test]
    fn brush_preset_case_variant_keys_are_errors() {
        // "Radius=99" looks authoritative but was ignored
        // as an unknown key, leaving the default radius.
        for text in [
            "Radius=99\n",
            "RADIUS=99\n",
            "radius=5\nRadius=99\n",
            "Seed=7\n",
            "\u{feff}radius=5\n",
        ] {
            assert!(
                BrushPreset::from_text(text).is_err(),
                "preset accepted {text:?}"
            );
        }
        // Texture spelling is the encoder's label, not a
        // case/alias repair.
        for text in [
            "texture=Checker\n",
            "texture=crosshatch\n",
            "texture=CROSS-HATCH\n",
        ] {
            assert!(
                BrushPreset::from_text(text).is_err(),
                "preset accepted {text:?}"
            );
        }
        assert!(BrushPreset::from_text("radius=5\ntexture=cross-hatch\n").is_ok());
        // Genuinely unknown keys stay forward-compatible.
        assert!(BrushPreset::from_text("future-key=1\nradius=5\n").is_ok());
    }

    // --- canonical format set completeness ---

    #[test]
    fn format_set_covers_remaining_format_controls() {
        // Unicode Cf format controls and default-ignorable
        // joiners the round-9 set missed.
        for c in [
            '\u{0600}', // arabic number sign
            '\u{0605}', // arabic number mark above
            '\u{06dd}', // arabic end of ayah
            '\u{070f}', // syriac abbreviation mark
            '\u{0890}', // arabic pound mark above
            '\u{0891}', // arabic piastre mark above
            '\u{08e2}', // arabic disputed end of ayah
            '\u{034f}', // combining grapheme joiner
            '\u{180b}', // mongolian free variation selector 1
            '\u{180d}', // mongolian free variation selector 3
            '\u{180f}', // mongolian free variation selector 4
            '\u{17b4}', // khmer inherent aq
            '\u{17b5}', // khmer inherent aa
        ] {
            let raw = format!("A{c}B");
            assert_eq!(
                sanitize_layer_name(&raw),
                "AB",
                "layer name kept U+{:04X}",
                c as u32
            );
            let mut entry = TextEntry::new(0.0, 0.0, 32.0, false, 0xff00_0000);
            entry.insert(&raw);
            assert_eq!(entry.text, "AB", "text kept U+{:04X}", c as u32);
        }
        // Braille blank is a look-alike space in a name.
        assert_eq!(sanitize_layer_name("A\u{2800}B"), "AB");
    }

    // --- codec sniff/decode agreement ---

    #[test]
    fn sniff_agrees_with_interchange_decoder() {
        // Netpbm magic directly followed by a comment is
        // accepted by decode_netpbm, so sniffing must not
        // call it Unknown (decode_interchange refused a
        // file its own decoder accepts).
        let netpbm = b"P6# comment\n1 1\n255\n\xff\x00\x00";
        assert_eq!(sniff_format(netpbm), ImageFormat::Netpbm);
        assert!(decode_interchange(netpbm).is_ok());
        // RLE TGA without a footer: decodable, so sniffed.
        // 2x1, type 10 (RLE truecolor), 24bpp, one raw
        // packet of 2 pixels.
        let mut tga = vec![0u8; 18];
        tga[2] = 10;
        tga[12] = 2; // width
        tga[14] = 1; // height
        tga[16] = 24; // bpp
        tga.extend_from_slice(&[0x01, 0, 0, 255, 0, 255, 0]);
        assert_eq!(
            sniff_format(&tga),
            ImageFormat::Tga,
            "RLE TGA sniffed unknown"
        );
        assert!(decode_interchange(&tga).is_ok());
    }

    // --- strict locale: no trim repair ---

    #[test]
    fn strict_locale_does_not_trim_repair() {
        for tag in [" fr", "fr ", "\u{a0}fr\u{a0}", "\tfr\n", "fr\u{200b}"] {
            assert_eq!(
                parse_supported_locale(tag),
                None,
                "locale {tag:?} trim-repaired"
            );
        }
        assert_eq!(parse_supported_locale("fr_FR.UTF-8"), Some("fr"));
        assert_eq!(parse_supported_locale("fr"), Some("fr"));
    }
}
