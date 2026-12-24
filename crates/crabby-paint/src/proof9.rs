//! Proof round 9: hostile-input / false-ready depth over
//! surfaces earlier rounds did not cover — canonical
//! format-character parity across every text/name
//! sanitizer, and canonical numeric spelling in Paint's
//! own persisted text formats.
//!
//! Invariants pinned here (same family as rounds 1-8):
//! - one canonical invisible/format set (bidi controls,
//!   zero-width marks, soft hyphen, deprecated format
//!   chars, interlinear/shorthand/musical format chars,
//!   tag characters, Egyptian format controls
//!   U+13430..=U+1343F, specials U+FDD0..=U+FDEF and
//!   U+FFF0..=U+FFF8, and plane noncharacters
//!   U+xFFFE/U+xFFFF) is stripped or refused by *every*
//!   name/text sanitizer, not just the ones that happened
//!   to list a bidi subset; ZWJ/ZWNJ and variation
//!   selectors still survive in real text content;
//! - Paint's own text formats (atlas manifest, brush
//!   preset, mesh warp, settings) accept only the numeric
//!   spelling their encoders emit: no `+N`, no `00N`, no
//!   `-0`, no `5.`/`.5`/`5e0` floats, no non-`0`/`1`
//!   booleans, no short/upper-case hex colours. A file
//!   that displays one value and applies another (or that
//!   no encoder could have written) is refused/dropped,
//!   never silently reinterpreted. External interchange
//!   formats (GPL, .cube, SVG, Netpbm) keep their own
//!   grammars and are not tightened here.

#[cfg(test)]
mod tests {
    use crate::atlas::parse_manifest;
    use crate::brush_engine::{sanitize_preset_name, BrushPreset};
    use crate::document::{sanitize_layer_name, Document};
    use crate::font_picker::{sanitize_family_name, FontPicker};
    use crate::leap22::Pigment;
    use crate::lut3d::parse_cube;
    use crate::palette::sanitize_palette_name;
    use crate::project::try_encode_project;
    use crate::svg::{export_svg, parse_svg, SvgDocument};
    use crate::text_tool::TextEntry;
    use crate::warp_mesh::MeshWarp;

    /// The canonical invisible/format set, one sample per
    /// family. Every entry must vanish from names and from
    /// text content (ZWJ/ZWNJ/VS are the deliberate
    /// exceptions, tested separately).
    const FORMAT_SAMPLES: &[char] = &[
        '\u{00ad}',   // soft hyphen
        '\u{061c}',   // arabic letter mark
        '\u{180e}',   // mongolian vowel separator (format)
        '\u{200b}',   // zero-width space
        '\u{200e}',   // left-to-right mark
        '\u{200f}',   // right-to-left mark
        '\u{202a}',   // bidi embedding
        '\u{202e}',   // bidi override
        '\u{2060}',   // word joiner
        '\u{2061}',   // function application (invisible operator)
        '\u{2064}',   // invisible plus
        '\u{2066}',   // bidi isolate
        '\u{206a}',   // deprecated inhibit symmetric swapping
        '\u{206f}',   // deprecated nominal digit shapes
        '\u{feff}',   // BOM / zero-width no-break space
        '\u{fff9}',   // interlinear annotation anchor
        '\u{fffb}',   // interlinear annotation terminator
        '\u{1bca0}',  // shorthand format letter overlap
        '\u{1bca3}',  // shorthand format up step
        '\u{1d173}',  // musical begin beam
        '\u{1d182}',  // musical end phrase
        '\u{e0001}',  // language tag
        '\u{e0061}',  // tag latin small a
        '\u{e007f}',  // cancel tag
        '\u{13430}',  // egyptian format: vertical joiner
        '\u{13438}',  // egyptian format: segment begin
        '\u{1343f}',  // egyptian format: end of segment
        '\u{fdd0}',   // specials noncharacter
        '\u{fdef}',   // specials noncharacter
        '\u{fff0}',   // specials unassigned/format
        '\u{fff8}',   // specials unassigned/format
        '\u{fffe}',   // plane-0 noncharacter
        '\u{ffff}',   // plane-0 noncharacter
        '\u{1fffe}',  // plane-1 noncharacter
        '\u{2ffff}',  // plane-2 noncharacter
        '\u{10ffff}', // last plane noncharacter
    ];

    fn with_samples() -> String {
        let mut s = String::from("A");
        for c in FORMAT_SAMPLES {
            s.push(*c);
            s.push('B');
        }
        s
    }

    fn expected_ab() -> String {
        let mut s = String::from("A");
        for _ in FORMAT_SAMPLES {
            s.push('B');
        }
        s
    }

    // --- canonical format-set parity: names ---

    #[test]
    fn layer_preset_palette_family_names_strip_canonical_format_set() {
        let raw = with_samples();
        let want = expected_ab();
        assert_eq!(sanitize_layer_name(&raw), want, "layer name");
        assert_eq!(sanitize_preset_name(&raw), want, "preset name");
        assert_eq!(sanitize_palette_name(&raw), want, "palette name");
        assert_eq!(sanitize_family_name(&raw), want, "family name");
        // A name of nothing but format chars is empty/default,
        // never an invisible-but-distinct identity.
        let only: String = FORMAT_SAMPLES.iter().collect();
        assert_eq!(sanitize_layer_name(&only), "");
        assert_eq!(sanitize_preset_name(&only), "Brush");
        assert_eq!(sanitize_palette_name(&only), "");
        assert_eq!(sanitize_family_name(&only), "");
    }

    #[test]
    fn name_sanitizers_strip_variation_selectors_and_fillers() {
        // Invisible payload carriers in a *name* (they stay
        // legal in text content): variation selectors and
        // Hangul fillers must not mint look-alike names.
        for c in [
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
        ] {
            let raw = format!("A{c}B");
            assert_eq!(sanitize_layer_name(&raw), "AB", "layer U+{:04X}", c as u32);
            assert_eq!(
                sanitize_preset_name(&raw),
                "AB",
                "preset U+{:04X}",
                c as u32
            );
            assert_eq!(
                sanitize_palette_name(&raw),
                "AB",
                "palette U+{:04X}",
                c as u32
            );
            assert_eq!(
                sanitize_family_name(&raw),
                "AB",
                "family U+{:04X}",
                c as u32
            );
        }
    }

    #[test]
    fn pigment_and_lut_title_strip_canonical_format_set() {
        let raw = with_samples();
        let want = expected_ab();
        let pigment = Pigment::new(&raw, [1.0, 0.0, 0.0], [0.0, 1.0, 0.0]).unwrap();
        assert_eq!(pigment.name, want, "pigment name");

        // .cube TITLE is external text landing in our UI:
        // format chars are stripped on parse, and a forged
        // title cannot smuggle them back out on export.
        let mut cube = format!("TITLE \"{raw}\"\nLUT_3D_SIZE 2\n");
        for _ in 0..8 {
            cube.push_str("0 0 0\n");
        }
        let lut = parse_cube(&cube).unwrap();
        assert_eq!(lut.title().as_deref(), Some(want.as_str()), "cube title");
        let exported = lut.to_cube_string();
        for c in FORMAT_SAMPLES {
            assert!(
                !exported.contains(*c),
                "cube export kept U+{:04X}",
                *c as u32
            );
        }
    }

    #[test]
    fn font_picker_query_strips_canonical_format_set() {
        let mut picker = FontPicker::new(0);
        picker.set_query(&[], with_samples());
        assert_eq!(picker.query, expected_ab());
    }

    // --- canonical format-set parity: text content ---

    #[test]
    fn text_entry_strips_format_set_but_keeps_joiners_and_vs() {
        let mut entry = TextEntry::new(0.0, 0.0, 32.0, false, 0xff00_0000);
        entry.insert(&with_samples());
        assert_eq!(entry.text, expected_ab());
        // ZWJ/ZWNJ (shaping, emoji) and variation selectors
        // (emoji presentation) are real text, not payload.
        let mut entry = TextEntry::new(0.0, 0.0, 32.0, false, 0xff00_0000);
        entry.insert("a\u{200c}b\u{200d}c\u{fe0f}d");
        assert_eq!(entry.text, "a\u{200c}b\u{200d}c\u{fe0f}d");
    }

    #[test]
    fn project_checked_encoder_refuses_format_chars_in_names_and_text() {
        for c in FORMAT_SAMPLES {
            let mut doc = Document::new(4, 4, 0xffff_ffff);
            doc.layers[0].name = format!("A{c}B");
            assert!(
                try_encode_project(&doc).is_err(),
                "layer name U+{:04X} encoded",
                *c as u32
            );
        }
        // Ordinary names still encode.
        let mut doc = Document::new(4, 4, 0xffff_ffff);
        doc.layers[0].name = "Ink \u{2014} top".into();
        assert!(try_encode_project(&doc).is_ok());
    }

    #[test]
    fn svg_title_entities_and_export_strip_format_set() {
        // Numeric character references are the smuggling
        // route: &#x13430; must not decode into the title.
        for c in FORMAT_SAMPLES {
            let svg = format!(
                "<svg viewBox=\"0 0 10 10\"><title>A&#x{:x};B</title>\
                 <rect x=\"0\" y=\"0\" width=\"5\" height=\"5\"/></svg>",
                *c as u32
            );
            let doc = parse_svg(&svg).unwrap();
            assert_eq!(
                doc.title.as_deref(),
                Some("AB"),
                "svg title U+{:04X}",
                *c as u32
            );
        }
        // A forged document title cannot export them either.
        let doc = SvgDocument {
            view_box: (0.0, 0.0, 10.0, 10.0),
            shapes: Vec::new(),
            skipped_elements: 0,
            title: Some(with_samples()),
        };
        let out = export_svg(&doc);
        for c in FORMAT_SAMPLES {
            assert!(!out.contains(*c), "svg export kept U+{:04X}", *c as u32);
        }
    }

    // --- canonical numeric spelling: own text formats ---

    #[test]
    fn atlas_manifest_numbers_are_canonical() {
        // Placement honours the declared padding (proof 14).
        let good = "# crabby-atlas 1 64x64 padding=2\nhero 2 2 16 16\n";
        assert!(parse_manifest(good).is_ok());
        for bad in [
            "# crabby-atlas 1 +64x64 padding=2\nhero 0 0 16 16\n",
            "# crabby-atlas 1 064x64 padding=2\nhero 0 0 16 16\n",
            "# crabby-atlas 1 64x064 padding=2\nhero 0 0 16 16\n",
            "# crabby-atlas 1 64x64 padding=02\nhero 0 0 16 16\n",
            "# crabby-atlas 1 64x64 padding=+2\nhero 0 0 16 16\n",
            "# crabby-atlas 1 64x64 padding=2\nhero +0 0 16 16\n",
            "# crabby-atlas 1 64x64 padding=2\nhero 00 0 16 16\n",
            "# crabby-atlas 1 64x64 padding=2\nhero 0 0 016 16\n",
            "# crabby-atlas 1 64x64 padding=2\nhero 0 0 16 +16\n",
            "# crabby-atlas 1 64x64 padding=2\nhero -0 0 16 16\n",
        ] {
            assert!(parse_manifest(bad).is_err(), "manifest accepted {bad:?}");
        }
    }

    #[test]
    fn brush_preset_numbers_are_canonical() {
        let good = BrushPreset::default().to_text();
        assert!(BrushPreset::from_text(&good).is_ok(), "own output refused");
        assert!(BrushPreset::from_text("radius=5\nopacity=0.5\nseed=7\n").is_ok());
        // Proof round 11 (chief-call): radius=0 is below
        // the sanitiser floor and now refuses instead of
        // clamping to 0.5; in-range zeros still parse.
        assert!(BrushPreset::from_text("opacity=0\nseed=0\n").is_ok());
        for bad in [
            "radius=+5\n",
            "radius=05\n",
            "radius=5.\n",
            "radius=.5\n",
            "radius=5e0\n",
            "radius=5.0\n",
            "radius=-0\n",
            "opacity=-0\n",
            "opacity=0.50\n",
            "opacity=00.5\n",
            "hue_jitter=+90\n",
            "seed=+7\n",
            "seed=007\n",
            "seed=-0\n",
        ] {
            assert!(
                BrushPreset::from_text(bad).is_err(),
                "preset accepted {bad:?}"
            );
        }
    }

    #[test]
    fn mesh_warp_numbers_are_canonical() {
        let good = "crabby-mesh-warp 1\n2 2\n0 0\n-1500 250\n3 -4\n0 0\n";
        assert!(MeshWarp::from_text(good).is_some());
        for bad in [
            "crabby-mesh-warp 1\n+2 2\n0 0\n0 0\n0 0\n0 0\n",
            "crabby-mesh-warp 1\n02 2\n0 0\n0 0\n0 0\n0 0\n",
            "crabby-mesh-warp 1\n2 02\n0 0\n0 0\n0 0\n0 0\n",
            "crabby-mesh-warp 1\n2 2\n+5 0\n0 0\n0 0\n0 0\n",
            "crabby-mesh-warp 1\n2 2\n005 0\n0 0\n0 0\n0 0\n",
            "crabby-mesh-warp 1\n2 2\n-0 0\n0 0\n0 0\n0 0\n",
            "crabby-mesh-warp 1\n2 2\n0 -0\n0 0\n0 0\n0 0\n",
            "crabby-mesh-warp 1\n2 2\n-005 0\n0 0\n0 0\n0 0\n",
        ] {
            assert!(MeshWarp::from_text(bad).is_none(), "mesh accepted {bad:?}");
        }
        // Own output still round-trips.
        let mesh = MeshWarp::from_text(good).unwrap();
        assert!(MeshWarp::from_text(&mesh.to_text()).is_some());
    }
}
