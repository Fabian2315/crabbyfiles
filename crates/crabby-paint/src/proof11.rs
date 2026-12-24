//! Proof round 11: hostile-input / false-ready depth over
//! surfaces earlier rounds did not cover — interchange
//! parsers that swallowed near-miss spellings and
//! contradictory trailing data, inspectors certifying
//! structurally impossible files, forged summary structs
//! earning perfect verdicts, and caps whose refusal was
//! reported as a clean zero / partial success.
//!
//! Invariants pinned here (same family as rounds 1-10):
//! - a near-miss spelling of a known header/key/keyword
//!   is an error, never an ignored unknown that leaves a
//!   default in place while looking authoritative;
//! - contradictory duplicate specifications (GPL hex vs
//!   RGB triple, ICC duplicate tags, EXIF counts) refuse
//!   instead of first-wins;
//! - an inspector's `Ok` means the file is structurally
//!   renderable (PNG IDAT/PLTE/critical-chunk rules) and
//!   every reported field was validated (text/iCCP
//!   framing, EXIF counts/denominators/termination);
//! - encoders/sanitisers are idempotent and emit only
//!   what their own parsers accept (atlas reserved names
//!   at the cap, cube magnitude bound, brush preset
//!   values the sanitiser would clamp);
//! - a refused or truncated computation never reports a
//!   perfect score (dither preview over budget, zero-mass
//!   histograms, forged quality reports, renormalised
//!   saliency peaks, layout truncation flag);
//! - alpha-0 stored RGB never surfaces (sample average,
//!   histogram equalisation early returns, trim colour
//!   mode, superpixel centres);
//! - forged pub-field structs (superpixel labels/counts,
//!   SSIM maps, DLA aggregates) are validated against
//!   their defining invariants before use;
//! - refusal spam cannot evict real audit records, and
//!   the audit trail is read-gated like every other
//!   read verb;
//! - strokes that paint nothing report 0, and strokes
//!   that would exceed a stamp/work cap refuse whole
//!   and unmutated instead of painting a prefix.

#[cfg(test)]
mod tests {
    use crate::agent::{AgentApi, AgentPermissions};
    use crate::analyze::equalize_histogram;
    use crate::atlas::{
        manifest_text, pack_sprites, parse_manifest, sanitize_sprite_name, SpriteSpec,
    };
    use crate::brush_engine::BrushPreset;
    use crate::canvas::Canvas;
    use crate::codecs::parse_png_metadata;
    use crate::color_mgmt::{parse_exif_tiff, parse_icc};
    use crate::leap15::texture_distance;
    use crate::leap16::{lbp_distance, LbpDescriptor};
    use crate::leap17::combine_saliency;
    use crate::leap19::{quality_verdict, QualityReport19, QualityVerdict, SsimMap};
    use crate::leap21::{gp_fit, GpKernel, GpSpec};
    use crate::leap23_agents::{dla_dimension_estimate, DlaResult};
    use crate::lut3d::{parse_cube, Lut3d};
    use crate::paint_ops::{stroke_dynamic, BrushDynamics, StrokePoint};
    use crate::palette::Palette;
    use crate::pro_tools::{dither_preview, DitherMethod};
    use crate::strings::parse_supported_locale;
    use crate::studio::{content_bounds, smudge_stroke, TrimMode};
    use crate::superpixels::{
        merge_similar, superpixel_mean_canvas, SuperpixelCenter, SuperpixelMap,
    };
    use crate::text_layout::{layout_block, monospace_advance, BlockSpec};

    // --- atlas: sanitiser idempotence, case duplicates ---

    #[test]
    fn proof11_atlas_sanitize_idempotent_and_case_duplicates() {
        // A reserved stem at exactly the length cap: the
        // sanitiser inserted '_' past the cap, so its own
        // manifest was refused on re-parse.
        let name = format!("CON.{}", "x".repeat(92));
        assert_eq!(name.len(), 96);
        let clean = sanitize_sprite_name(&name);
        assert!(clean.len() <= 96, "sanitised past cap: {clean:?}");
        assert_eq!(sanitize_sprite_name(&clean), clean, "not idempotent");
        let plan = pack_sprites(
            &[SpriteSpec {
                name,
                width: 4,
                height: 4,
            }],
            64,
            64,
            0,
            false,
        )
        .unwrap();
        let back = parse_manifest(&manifest_text(&plan)).unwrap();
        assert_eq!(back.placements[0].name, plan.placements[0].name);
        // Case-insensitive duplicates collide on the
        // filesystems batch export already guards against.
        let specs = [
            SpriteSpec {
                name: "Hero".into(),
                width: 4,
                height: 4,
            },
            SpriteSpec {
                name: "hero".into(),
                width: 4,
                height: 4,
            },
        ];
        assert!(
            pack_sprites(&specs, 64, 64, 0, false).is_err(),
            "case-duplicate sprites packed"
        );
        let manifest = "# crabby-atlas 1 64x64 padding=0\nHero 0 0 4 4\nhero 8 0 4 4\n";
        assert!(
            parse_manifest(manifest).is_err(),
            "case-duplicate manifest accepted"
        );
    }

    // --- GPL: near-miss headers, contradictory trailing ---

    #[test]
    fn proof11_gpl_header_near_miss_and_trailing_contradiction() {
        for text in [
            "GIMP Palette\nname: Secret\n255 0 0\n",
            "GIMP Palette\nNAME: Secret\n255 0 0\n",
            "GIMP Palette\nName : Secret\n255 0 0\n",
            "GIMP Palette\ncolumns: many\n255 0 0\n",
            "GIMP Palette\nColumns : 0\n255 0 0\n",
            // Duplicate detection must not be bypassable
            // by respelling the second header.
            "GIMP Palette\nName: a\nname: b\n255 0 0\n",
        ] {
            assert!(Palette::from_gpl(text).is_err(), "GPL accepted {text:?}");
        }
        // A trailing hex token contradicting the triple,
        // and a would-be fourth channel, are not a name.
        for text in [
            "GIMP Palette\n255 0 0\t#00FF00\n",
            "GIMP Palette\n255 0 0 999\n",
            "GIMP Palette\n255 0 0 12 34\n",
        ] {
            assert!(Palette::from_gpl(text).is_err(), "GPL accepted {text:?}");
        }
        // Matching hex (as GIMP/Krita write) and word
        // names still import; unknown editor headers too.
        let pal =
            Palette::from_gpl("GIMP Palette\nName: X\nFoo: bar\n255 0 0\t#FF0000\n0 255 0 green\n")
                .unwrap();
        assert_eq!(pal.colors, vec![0xffff_0000, 0xff00_ff00]);
    }

    // --- brush preset: values the sanitiser would move ---

    #[test]
    fn proof11_brush_preset_refuses_clamped_values_and_hash_name() {
        for text in [
            "radius=9999\n",
            "radius=0\n",
            "opacity=2\n",
            "hardness=-1\n",
            "spacing=0\n",
            "hue_jitter=999\n",
            "texture_scale=0\n",
            // '#' truncated the name at parse while the
            // sanitiser deletes it on encode: one name,
            // two presets depending on direction.
            "name=A#B\nradius=5\n",
            "name=\n",
        ] {
            assert!(
                BrushPreset::from_text(text).is_err(),
                "preset accepted {text:?}"
            );
        }
        let long = format!("name={}\n", "x".repeat(200));
        assert!(
            BrushPreset::from_text(&long).is_err(),
            "long name truncated"
        );
        // In-range values and a trailing comment still parse.
        let p = BrushPreset::from_text("name=Ink # main\nradius=512\nopacity=1\n").unwrap();
        assert_eq!(p.name, "Ink");
        assert_eq!(p.radius, 512.0);
        // The encoder's own output still round-trips.
        let text = BrushPreset::default().to_text();
        assert!(BrushPreset::from_text(&text).is_ok());
    }

    // --- cube: garbage lines, title grammar, encoder bound ---

    #[test]
    fn proof11_cube_garbage_title_and_encoder_bound() {
        let rows = "0 0 0\n".repeat(8);
        for head in [
            "NaN 0 0\n",
            "inf 0 0\n",
            "-inf 0 0\n",
            "GARBAGE !!!\n",
            "DOMAIN_MINX 9 9 9\n",
            "LUT_3D_SIZEE 2\n",
            "TITLE unquoted\n",
            "TITLE \"x\" trailing\n",
            "TITLE \"\"\"x\"\"\"\n",
        ] {
            let text = format!("{head}LUT_3D_SIZE 2\n{rows}");
            assert!(parse_cube(&text).is_err(), "cube accepted head {head:?}");
        }
        // A quoted title and a genuine vendor keyword pass.
        let text = format!("TITLE \"My Look\"\nVENDOR_FLAG 1\nLUT_3D_SIZE 2\n{rows}");
        assert_eq!(parse_cube(&text).unwrap().title(), Some("My Look"));
        // The encoder must not emit what the parser
        // refuses: from_fn magnitudes past the parser
        // bound are capped at construction.
        let lut = Lut3d::from_fn(2, |_| [2_000_000.0, -2_000_000.0, 0.5]);
        let back = parse_cube(&lut.to_cube_string()).unwrap();
        assert_eq!(back.entry(0, 0, 0), Some([1_000_000.0, -1_000_000.0, 0.5]));
    }

    // --- PNG metadata: text/iCCP framing ---

    fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = (data.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let crc = crate::leap15::crc32(&out[4..]);
        out.extend_from_slice(&crc.to_be_bytes());
        out
    }

    fn ihdr(colour: u8) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&1u32.to_be_bytes());
        d.extend_from_slice(&1u32.to_be_bytes());
        d.extend_from_slice(&[8, colour, 0, 0, 0]);
        png_chunk(b"IHDR", &d)
    }

    fn png_with(chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        for c in chunks {
            png.extend_from_slice(c);
        }
        png
    }

    #[test]
    fn proof11_png_text_iccp_malformed_not_dropped() {
        let idat = png_chunk(b"IDAT", &[0x78, 0x9c, 0x00]);
        let iend = png_chunk(b"IEND", &[]);
        for (kind, data) in [
            (b"tEXt" as &[u8; 4], b"NoNulHere".as_slice()),
            (b"tEXt", b"\x00value".as_slice()),
            (b"zTXt", b"Key\x00\xff\x78\x9c".as_slice()), // bad compression method
            (b"iCCP", b"NoNul".as_slice()),
            (b"iCCP", b"name\x00".as_slice()), // no method byte/payload
            (b"iCCP", b"name\x00\xff\x78".as_slice()),
            (b"iTXt", b"Key\x00\x02\x00en\x00trans\x00text".as_slice()), // flag 2
            (b"iTXt", b"Key\x00\x00\x00en".as_slice()),                  // missing NULs
            (b"tEXt", b" Key\x00v".as_slice()),                          // leading space keyword
        ] {
            let png = png_with(&[ihdr(6), png_chunk(kind, data), idat.clone(), iend.clone()]);
            assert!(
                parse_png_metadata(&png).is_err(),
                "{} {:?} silently dropped",
                String::from_utf8_lossy(kind),
                data
            );
        }
        // Over-long keyword (PNG caps keywords at 79 bytes).
        let mut data = vec![b'K'; 200];
        data.extend_from_slice(b"\x00v");
        let png = png_with(&[
            ihdr(6),
            png_chunk(b"tEXt", &data),
            idat.clone(),
            iend.clone(),
        ]);
        assert!(
            parse_png_metadata(&png).is_err(),
            "200-byte keyword truncated"
        );
        // Well-formed text/iCCP still report.
        let png = png_with(&[
            ihdr(6),
            png_chunk(b"tEXt", b"Title\x00Hello"),
            png_chunk(b"iCCP", b"sRGB\x00\x00\x78\x9c\x00"),
            idat,
            iend,
        ]);
        let meta = parse_png_metadata(&png).unwrap();
        assert_eq!(meta.text[0].value, "Hello");
        assert_eq!(meta.icc_compressed_bytes, Some(3));
    }

    #[test]
    fn proof11_png_structure_idat_plte_critical() {
        let idat = png_chunk(b"IDAT", &[0x78, 0x9c, 0x00]);
        let iend = png_chunk(b"IEND", &[]);
        // No IDAT: nothing a decoder can render.
        let png = png_with(&[ihdr(6), iend.clone()]);
        assert!(parse_png_metadata(&png).is_err(), "IDAT-less PNG certified");
        // Colour type 3 requires PLTE; greyscale forbids it;
        // PLTE length is a multiple of 3 within bit depth.
        let png = png_with(&[ihdr(3), idat.clone(), iend.clone()]);
        assert!(
            parse_png_metadata(&png).is_err(),
            "palette PNG without PLTE"
        );
        let png = png_with(&[
            ihdr(0),
            png_chunk(b"PLTE", &[0, 0, 0]),
            idat.clone(),
            iend.clone(),
        ]);
        assert!(parse_png_metadata(&png).is_err(), "greyscale PNG with PLTE");
        let png = png_with(&[
            ihdr(3),
            png_chunk(b"PLTE", &[0, 0]),
            idat.clone(),
            iend.clone(),
        ]);
        assert!(
            parse_png_metadata(&png).is_err(),
            "PLTE length not multiple of 3"
        );
        // Unknown critical chunk: a decoder must refuse,
        // so the inspector must not certify it.
        let png = png_with(&[
            ihdr(6),
            png_chunk(b"ABCD", &[1]),
            idat.clone(),
            iend.clone(),
        ]);
        assert!(parse_png_metadata(&png).is_err(), "unknown critical chunk");
        // Reserved bit set in chunk type (third letter
        // lowercase) is invalid for every chunk.
        let png = png_with(&[
            ihdr(6),
            png_chunk(b"abcD", &[1]),
            idat.clone(),
            iend.clone(),
        ]);
        assert!(parse_png_metadata(&png).is_err(), "reserved-bit chunk type");
        // gAMA after IDAT is out of order.
        let png = png_with(&[
            ihdr(6),
            idat.clone(),
            png_chunk(b"gAMA", &45455u32.to_be_bytes()),
            iend.clone(),
        ]);
        assert!(parse_png_metadata(&png).is_err(), "gAMA after IDAT");
        // Non-consecutive IDATs.
        let png = png_with(&[
            ihdr(6),
            idat.clone(),
            png_chunk(b"tEXt", b"K\x00V"),
            idat.clone(),
            iend.clone(),
        ]);
        assert!(parse_png_metadata(&png).is_err(), "split IDAT run");
        // A structurally sound palette PNG passes.
        let png = png_with(&[ihdr(3), png_chunk(b"PLTE", &[255, 0, 0]), idat, iend]);
        assert!(parse_png_metadata(&png).is_ok());
    }

    // --- ICC: duplicate tags, intent, signatures ---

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
    fn proof11_icc_duplicate_tags_intent_signatures() {
        let dup = icc_with(&[(b"desc", 156, 16), (b"desc", 172, 8)], 1);
        assert!(parse_icc(&dup).is_err(), "duplicate ICC tag accepted");
        let bad_intent = icc_with(&[(b"desc", 144, 16)], 99);
        assert!(parse_icc(&bad_intent).is_err(), "intent 99 mapped to None");
        let bad_sig = icc_with(&[(&[0, 1, 2, 3], 144, 16)], 1);
        assert!(parse_icc(&bad_sig).is_err(), "non-printable tag signature");
        let mut bad_class = icc_with(&[(b"desc", 144, 16)], 1);
        bad_class[12..16].copy_from_slice(&[0, 1, 2, 3]);
        assert!(parse_icc(&bad_class).is_err(), "non-printable device class");
        assert!(parse_icc(&icc_with(&[(b"desc", 144, 16)], 1)).is_ok());
    }

    // --- EXIF: counts, denominators, termination ---

    fn exif(entries: &[(u16, u16, u32, Vec<u8>)]) -> Vec<u8> {
        // Little-endian TIFF, IFD0 at 8.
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
        b.extend_from_slice(&0u32.to_le_bytes()); // next IFD
        b.extend_from_slice(&external);
        b
    }

    #[test]
    fn proof11_exif_counts_denominator_embedded_nul() {
        let short = |v: u16| v.to_le_bytes().to_vec();
        // Orientation count 2: first-wins hid the second.
        let bytes = exif(&[(0x0112, 3, 2, [short(6), short(3)].concat())]);
        assert!(parse_exif_tiff(&bytes).is_err(), "orientation count 2");
        // Count 0 is corrupt, not absent.
        let bytes = exif(&[(0x0112, 3, 0, Vec::new())]);
        assert!(parse_exif_tiff(&bytes).is_err(), "orientation count 0");
        // Rational count 2 and denominator 0.
        let rat = |n: u32, d: u32| [n.to_le_bytes(), d.to_le_bytes()].concat();
        let bytes = exif(&[(0x011A, 5, 2, [rat(72, 1), rat(300, 1)].concat())]);
        assert!(parse_exif_tiff(&bytes).is_err(), "rational count 2");
        let bytes = exif(&[(0x011A, 5, 1, rat(72, 0))]);
        assert!(parse_exif_tiff(&bytes).is_err(), "rational denominator 0");
        // Embedded NUL with trailing junk after it.
        let bytes = exif(&[(0x010F, 2, 11, b"Canon\x00EVIL\x00".to_vec())]);
        assert!(parse_exif_tiff(&bytes).is_err(), "embedded NUL junk");
        // DateTime that is not a date.
        let bytes = exif(&[(0x0132, 2, 11, b"not a date\x00".to_vec())]);
        assert!(parse_exif_tiff(&bytes).is_err(), "bogus DateTime");
        let bytes = exif(&[(0x0132, 2, 20, b"2026:13:40 25:61:61\x00".to_vec())]);
        assert!(parse_exif_tiff(&bytes).is_err(), "out-of-range DateTime");
        // Honest entries still parse (missing trailing
        // NUL on ASCII is common in the wild and allowed).
        let bytes = exif(&[
            (0x010F, 2, 5, b"Canon".to_vec()),
            (0x0112, 3, 1, short(6)),
            (0x011A, 5, 1, rat(72, 1)),
            (0x0132, 2, 20, b"2026:12:21 01:44:11\x00".to_vec()),
        ]);
        let summary = parse_exif_tiff(&bytes).unwrap();
        assert_eq!(summary.make.as_deref(), Some("Canon"));
        assert_eq!(summary.orientation, Some(6));
        assert_eq!(summary.x_resolution, Some(72.0));
    }

    // --- dither preview: refusal is not a perfect score ---

    #[test]
    fn proof11_dither_preview_refuses_budget_and_truncated_palette() {
        // pixels x palette past the work budget: the
        // quantizer refuses whole, so the preview must
        // refuse too instead of reporting error 0.
        let canvas = Canvas::new(1024, 600, 0xff80_8080);
        let palette: Vec<u32> = (0..1024u32).map(|i| 0xff00_0000 | i).collect();
        assert!(
            dither_preview(&canvas, &palette, DitherMethod::Bayer4, 1.0).is_none(),
            "over-budget preview reported a score"
        );
        // A palette past the 1024 cap would be truncated
        // before measuring; refuse rather than score
        // against a different palette than supplied.
        let small = Canvas::new(4, 4, 0xff80_8080);
        let big: Vec<u32> = (0..1025u32).map(|i| 0xff00_0000 | i).collect();
        assert!(
            dither_preview(&small, &big, DitherMethod::Bayer4, 1.0).is_none(),
            "truncated-palette preview reported a score"
        );
        assert!(dither_preview(&small, &palette[..4], DitherMethod::Bayer4, 1.0).is_some());
    }

    // --- alpha-0 canonicalisation leftovers ---

    #[test]
    fn proof11_sample_average_canonical_alpha0() {
        let mut canvas = Canvas::new(65, 65, 0);
        canvas.pixels[32 * 65 + 32] = 0x01ff_ffff;
        // Averaged alpha rounds to 0; the stored RGB must
        // not ride along as a colour.
        assert_eq!(canvas.sample_average(32, 32, 32), Some(0));
    }

    #[test]
    fn proof11_equalize_and_trim_alpha0() {
        // Single-luma early return cloned alpha-0 RGB.
        let mut canvas = Canvas::new(2, 1, 0);
        canvas.pixels[0] = 0x00ff_0000;
        canvas.pixels[1] = 0xff00_0000;
        let out = equalize_histogram(&canvas).unwrap();
        assert_eq!(out.pixels[0], 0, "equalize kept invisible RGB");
        // All-transparent early return likewise.
        let mut canvas = Canvas::new(2, 1, 0);
        canvas.pixels[0] = 0x00ff_0000;
        canvas.pixels[1] = 0x0000_ff00;
        let out = equalize_histogram(&canvas).unwrap();
        assert!(out.pixels.iter().all(|&p| p == 0));
        // Trim colour mode: transparent-red margins are
        // empty when the empty colour is transparent.
        let mut canvas = Canvas::new(3, 3, 0x00ff_0000);
        canvas.pixels[4] = 0xff00_0000;
        let bounds = content_bounds(
            &canvas,
            TrimMode::Color {
                color: 0,
                tolerance: 0,
            },
        )
        .unwrap();
        assert_eq!(
            (bounds.x, bounds.y, bounds.width, bounds.height),
            (1, 1, 1, 1)
        );
    }

    // --- layout truncation flag covers the char cap ---

    #[test]
    fn proof11_layout_block_truncated_covers_char_cap() {
        let text = "a ".repeat(60_000); // 120k chars > 100k cap
        let layout = layout_block(
            &text,
            BlockSpec::new(10_000.0, 16.0),
            &monospace_advance(16.0),
        );
        assert!(layout.truncated, "char-cap drop reported complete");
        let layout = layout_block(
            "hello world",
            BlockSpec::new(10_000.0, 16.0),
            &monospace_advance(16.0),
        );
        assert!(!layout.truncated);
    }

    // --- forged quality report / SSIM map ---

    #[test]
    fn proof11_quality_verdict_and_ssim_map_forged() {
        let honest = QualityReport19 {
            mae: 0.0,
            rmse: 0.0,
            psnr_db: None,
            ssim: 1.0,
            channel_ssim: [1.0; 3],
            ms_ssim: 1.0,
            ms_scales: 5,
            gmsd: 0.0,
            mean_gms: 1.0,
            changed_fraction: 0.0,
            max_abs: 0,
        };
        assert_eq!(quality_verdict(&honest), Some(QualityVerdict::Identical));
        // Changed/max say identical; every error field
        // disagrees. Identical must not win by early return.
        let forged = QualityReport19 {
            mae: 100.0,
            rmse: 100.0,
            ssim: -1.0,
            channel_ssim: [999.0; 3],
            ms_ssim: 0.0,
            ms_scales: usize::MAX,
            gmsd: 999.0,
            mean_gms: 999.0,
            ..honest
        };
        assert_eq!(quality_verdict(&forged), None, "forged report Identical");
        // MAE 255 with 0.1% changed pixels is impossible
        // (mae <= 255 * changed_fraction, mae <= max_abs).
        let forged = QualityReport19 {
            mae: 255.0,
            rmse: 255.0,
            psnr_db: Some(0.0),
            ssim: 0.99,
            channel_ssim: [0.99; 3],
            ms_ssim: 0.99,
            gmsd: 0.0,
            mean_gms: 1.0,
            changed_fraction: 0.001,
            max_abs: 255,
            ..honest
        };
        assert_eq!(quality_verdict(&forged), None, "impossible MAE Excellent");
        // SSIM map values/mean outside -1..=1, and a mean
        // that is not the mean of the values.
        let map = SsimMap {
            width: 1,
            height: 1,
            mean: 999.0,
            luminance: 1.0,
            contrast: 1.0,
            structure: 1.0,
            values: vec![-50.0],
        };
        assert!(!map.validate(), "impossible SSIM map validated");
        let map = SsimMap {
            mean: 1.0,
            values: vec![0.0],
            ..map
        };
        assert!(!map.validate(), "SSIM mean != average validated");
    }

    // --- GP far query ---

    #[test]
    fn proof11_gp_matern_far_query_finite() {
        for kernel in [
            GpKernel::Matern32,
            GpKernel::Rbf,
            GpKernel::RationalQuadratic,
        ] {
            let spec = GpSpec {
                kernel,
                ..GpSpec::default()
            };
            let model = gp_fit(&[[0.0, 0.0, 1.0]], &spec).unwrap();
            let pred = model.predict(&[[1e308, 1e308]]).unwrap();
            assert!(
                pred[0].0.is_finite() && pred[0].1.is_finite(),
                "{kernel:?} far query {pred:?}"
            );
            // Infinitely far: prior mean, full variance.
            assert!(pred[0].0.abs() < 1e-9, "{kernel:?} mean {pred:?}");
            assert!((pred[0].1 - 1.0).abs() < 1e-9, "{kernel:?} var {pred:?}");
        }
    }

    // --- saliency combination ---

    #[test]
    fn proof11_combine_saliency_no_fabricated_peak() {
        let field = [0.01f32, 0.005];
        let combined = combine_saliency(&field, &field, 2, 1, 0.5).unwrap();
        assert_eq!(
            combined,
            vec![0.01, 0.005],
            "convex combination renormalised"
        );
        for alpha in [f32::NAN, f32::INFINITY, 2.0, -1.0] {
            assert!(
                combine_saliency(&field, &field, 2, 1, alpha).is_none(),
                "alpha {alpha} clamped/defaulted"
            );
        }
    }

    // --- superpixel forged labels/counts ---

    #[test]
    fn proof11_superpixel_forged_labels_and_counts() {
        let center = |color: u32, count: usize| SuperpixelCenter {
            x: 0.0,
            y: 0.0,
            color,
            count,
        };
        // Label past the centre list rendered black inside
        // a Some; merge clamped it into region 0.
        let map = SuperpixelMap {
            width: 2,
            height: 1,
            labels: vec![0, 99],
            centers: vec![center(0xffff_0000, 2)],
        };
        assert!(
            superpixel_mean_canvas(&map).is_none(),
            "forged label rendered"
        );
        assert_eq!(
            merge_similar(&map, 442.0).labels,
            vec![0, 99],
            "forged label clamped"
        );
        // A forged count saturates merged colours.
        let map = SuperpixelMap {
            width: 2,
            height: 1,
            labels: vec![0, 1],
            centers: vec![center(0xffff_0000, 1_000_000), center(0xff00_00ff, 1)],
        };
        assert_eq!(
            merge_similar(&map, 442.0).region_count(),
            2,
            "forged count merged"
        );
        // Alpha-0 centre colour canonicalises in the mosaic.
        let map = SuperpixelMap {
            width: 1,
            height: 1,
            labels: vec![0],
            centers: vec![center(0x00ff_0000, 1)],
        };
        assert_eq!(superpixel_mean_canvas(&map).unwrap().pixels[0], 0);
    }

    // --- zero-mass histogram distances ---

    #[test]
    fn proof11_zero_mass_histogram_distances() {
        assert_eq!(texture_distance(&[0.0, 0.0], &[0.0, 0.0]), None);
        assert_eq!(texture_distance(&[0.0], &[1.0]), None);
        assert!(texture_distance(&[0.5, 0.5], &[0.5, 0.5]).is_some());
        let zero = LbpDescriptor {
            uniform_histogram: [0.0; 10],
            full_histogram: Vec::new(),
            uniform_fraction: 0.0,
            entropy: 0.0,
        };
        assert_eq!(lbp_distance(&zero, &zero), f64::INFINITY);
        let mut one = LbpDescriptor {
            uniform_histogram: [0.0; 10],
            full_histogram: Vec::new(),
            uniform_fraction: 1.0,
            entropy: 0.0,
        };
        one.uniform_histogram[0] = 1.0;
        assert_eq!(lbp_distance(&zero, &one), f64::INFINITY);
        assert_eq!(lbp_distance(&one, &one), 0.0);
    }

    // --- DLA connectivity ---

    #[test]
    fn proof11_dla_validate_requires_connectivity() {
        // Seed at centre, remaining particles scattered in
        // disconnected corners with radii recomputed to
        // match: every checked invariant holds except the
        // defining one (connected to the seed).
        let (w, h) = (16usize, 16usize);
        let mut age = vec![-1i64; w * h];
        age[8 * w + 8] = 0;
        let spots = [
            (0usize, 0usize),
            (15, 0),
            (0, 15),
            (15, 15),
            (0, 8),
            (15, 8),
        ];
        for (i, (x, y)) in spots.iter().enumerate() {
            age[y * w + x] = (i + 1) as i64;
        }
        let count = spots.len() + 1;
        let (mut sum_d2, mut max_d2) = (0.0f64, 0.0f64);
        for (idx, &a) in age.iter().enumerate() {
            if a >= 0 {
                let d2 = ((idx % w) as f64 - 8.0).powi(2) + ((idx / w) as f64 - 8.0).powi(2);
                sum_d2 += d2;
                max_d2 = max_d2.max(d2);
            }
        }
        let result = DlaResult {
            width: w as u32,
            height: h as u32,
            age,
            particle_count: count,
            seed_x: 8,
            seed_y: 8,
            radius_of_gyration: (sum_d2 / count as f64).sqrt(),
            max_radius: max_d2.sqrt(),
            steps_used: 0,
        };
        assert!(!result.validate(), "disconnected aggregate validated");
        assert!(dla_dimension_estimate(&result).is_none());
    }

    // --- locale subtag shape ---

    #[test]
    fn proof11_locale_subtag_shape() {
        for tag in [
            "fr-1",
            "fr-FR-FR",
            "fr_FR-FR",
            "fr.123",
            "fr.UTF_8",
            "en-aaaaaaaa-bbbbbbbb-cccccccc-dddddddd-eeeeeeee-ffffffff-gggggggg-hhhhhhhh",
        ] {
            assert_eq!(parse_supported_locale(tag), None, "locale {tag:?} accepted");
        }
        for (tag, want) in [
            ("fr_FR.UTF-8", "fr"),
            ("de_DE@euro", "de"),
            ("es-ES", "es"),
            ("fr-Latn-FR", "fr"),
            ("de-CH-1901", "de"),
            ("en_US.UTF-8@euro", "en"),
        ] {
            assert_eq!(parse_supported_locale(tag), Some(want), "locale {tag:?}");
        }
    }

    // --- agent audit eviction / gating ---

    #[test]
    fn proof11_agent_audit_refusals_cannot_evict_and_audit_gated() {
        let mut api = AgentApi::new(
            Canvas::new(4, 4, 0xff00_0000),
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: false,
            },
        );
        api.clear(0xffff_ffff, true, 1).unwrap();
        assert!(api.audit().iter().any(|e| e.ok));
        // A read-only caller spamming refused verbs must
        // not flush the record of the successful clear.
        api.permissions.can_control = false;
        for i in 0..1100 {
            assert!(api.clear(0xff00_0000, true, 2 + i).is_err());
        }
        assert!(
            api.audit().iter().any(|e| e.ok && e.action == "clear"),
            "refusal spam evicted the successful record"
        );
        // The trail itself is read-gated.
        api.permissions.can_read = false;
        assert!(api.audit().is_empty(), "audit leaked without can_read");
    }

    // --- stroke / smudge false counts and partial prefixes ---

    #[test]
    fn proof11_stroke_dynamic_offcanvas_and_stamp_cap() {
        let dynamics = BrushDynamics {
            radius: 0.5,
            spacing: 0.05,
            ..BrushDynamics::default()
        };
        // An off-canvas dot paints nothing and counts 0.
        let mut canvas = Canvas::new(16, 16, 0xffff_ffff);
        let dot = [StrokePoint {
            x: -1000.0,
            y: -1000.0,
            pressure: 1.0,
            dt_ms: 0.0,
        }];
        assert_eq!(stroke_dynamic(&mut canvas, &dot, 0xff00_0000, dynamics), 0);
        assert!(canvas.pixels.iter().all(|&p| p == 0xffff_ffff));
        // A stroke needing more than the stamp cap refuses
        // whole and unmutated, not a painted prefix.
        let mut canvas = Canvas::new(256, 256, 0xffff_ffff);
        let points: Vec<StrokePoint> = (0..501)
            .map(|i| StrokePoint {
                x: if i % 2 == 0 { 0.0 } else { 255.0 },
                y: if i % 2 == 0 { 0.0 } else { 255.0 },
                pressure: 1.0,
                dt_ms: 0.0,
            })
            .collect();
        assert_eq!(
            stroke_dynamic(&mut canvas, &points, 0xff00_0000, dynamics),
            0,
            "over-cap stroke painted a prefix"
        );
        assert!(canvas.pixels.iter().all(|&p| p == 0xffff_ffff));
    }

    #[test]
    fn proof11_smudge_partial_prefix_and_offcanvas_work() {
        // Over the stamp cap: refuse whole, unmutated.
        let mut canvas = Canvas::new(64, 64, 0xff80_8080);
        canvas.pixels[32 * 64] = 0xffff_0000;
        let before = canvas.clone();
        let points: Vec<(f32, f32)> = (0..5001)
            .map(|i| (if i % 2 == 0 { 0.0 } else { 63.0 }, 32.0))
            .collect();
        assert_eq!(smudge_stroke(&mut canvas, &points, 0.5, 1.0, 1.0), 0);
        assert_eq!(canvas, before, "over-cap smudge painted a prefix");
        // Fully off-canvas interpolation is charged: a
        // pathological zigzag refuses instead of running
        // millions of uncharged steps.
        let mut canvas = Canvas::new(64, 64, 0xff80_8080);
        let points: Vec<(f32, f32)> = (0..2001)
            .map(|i| (if i % 2 == 0 { -50_000.0 } else { 50_000.0 }, -10_000.0))
            .collect();
        assert_eq!(smudge_stroke(&mut canvas, &points, 0.5, 1.0, 1.0), 0);
        assert!(canvas.pixels.iter().all(|&p| p == 0xff80_8080));
        // An ordinary smudge still works.
        let mut canvas = Canvas::new(16, 16, 0xffff_ffff);
        canvas.pixels[8 * 16 + 2] = 0xffff_0000;
        assert!(smudge_stroke(&mut canvas, &[(2.0, 8.0), (12.0, 8.0)], 2.0, 1.0, 1.0) > 0);
    }
}
