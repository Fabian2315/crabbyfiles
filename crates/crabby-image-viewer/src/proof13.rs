//! Proof/depth round 13: hostile / false-ready depth.
//!
//! Round 13 seeds the seams rounds 1-12 left: a corrupt
//! second TIFF page auditing clean, QOI colour claims on
//! undecodable op streams, JPEG quant/spectral/table
//! validity, APNG fdAT placement and header singletons,
//! PAM unknown header lines, TGA origin and CUR colour
//! count, PNG duplicate eXIf/sBIT/hIST and control bytes
//! in audit messages, WebP ANIM/ANMF geometry, sRGB name
//! negation spellings, quadratic XMP attribute scan,
//! element/alt fields hidden past occurrence caps,
//! over-cap XMP packets reported partial-as-complete,
//! album-name collisions (case/cleaned/literal-qualified),
//! stale library path index after `get_mut` mutation,
//! forged agent gallery index disagreement, action
//! reasons claiming allowed, bidi copy names, IRB junk
//! before the XMP resource, embed certifying containers
//! strip refuses, non-canonical library sidecar paths,
//! namespace mentions inside quotes/text, raw paths in
//! tool errors, zoom snapping in from a below-floor fit,
//! recents writer alias crowding, forged duplicate-scan
//! reclaimable totals, dangling prefs symlinks, dismiss
//! over cap, absurd convolution weights, gallery alias
//! duplicates, NaN-filter history steps, exposure-label
//! mean/clipping contradictions, and U+2028/U+2029 line
//! separators escaping the sanitizers.
//! Each test failed against the pre-round-13 code unless
//! noted as a guard.

#[cfg(test)]
mod tests {
    use render::Image;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof13-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn jpeg_segment(marker: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0xFF, marker];
        out.extend(((body.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    fn png_chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend((body.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        let mut crc_input = kind.to_vec();
        crc_input.extend_from_slice(body);
        out.extend(crate::hostile::crc32(&crc_input).to_be_bytes());
        out
    }

    fn png_ihdr(w: u32, h: u32, color_type: u8) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend(w.to_be_bytes());
        body.extend(h.to_be_bytes());
        body.extend([8, color_type, 0, 0, 0]);
        png_chunk(b"IHDR", &body)
    }

    fn stored_zlib(raw: &[u8]) -> Vec<u8> {
        let mut out = vec![0x78, 0x01, 0x01];
        out.extend_from_slice(&(raw.len() as u16).to_le_bytes());
        out.extend_from_slice(&(!(raw.len() as u16)).to_le_bytes());
        out.extend_from_slice(raw);
        let (mut a, mut b) = (1u32, 0u32);
        for &byte in raw {
            a = (a + byte as u32) % 65521;
            b = (b + a) % 65521;
        }
        out.extend_from_slice(&((b << 16 | a).to_be_bytes()));
        out
    }

    fn control_perms() -> crate::AgentPermissions {
        crate::AgentPermissions {
            can_read: true,
            can_read_exif: true,
            can_read_location: true,
            can_control: true,
            require_confirmation: false,
        }
    }

    // ------------------------------------------------ formats / audit / colour

    #[test]
    fn audit_tiff_corrupt_second_page_not_clean() {
        // Page 0 decodes; page 1's strip points past EOF.
        // The audit backstop only decoded page 0.
        fn ifd(strip_offset: u32, next: u32) -> Vec<u8> {
            let entries: [(u16, u16, u32, u32); 9] = [
                (256, 4, 1, 1),            // width
                (257, 4, 1, 1),            // height
                (258, 3, 1, 8),            // bits
                (259, 3, 1, 1),            // compression none
                (262, 3, 1, 1),            // photometric black-is-zero
                (273, 4, 1, strip_offset), // strip offset
                (277, 3, 1, 1),            // spp
                (278, 4, 1, 1),            // rows per strip
                (279, 4, 1, 1),            // strip byte counts
            ];
            let mut out = Vec::new();
            out.extend(9u16.to_le_bytes());
            for (tag, typ, count, value) in entries {
                out.extend(tag.to_le_bytes());
                out.extend(typ.to_le_bytes());
                out.extend(count.to_le_bytes());
                out.extend(value.to_le_bytes());
            }
            out.extend(next.to_le_bytes());
            out
        }
        let ifd_len = 2 + 9 * 12 + 4;
        let page1_at = 8 + ifd_len + 2; // header + IFD0 + pixel + pad
        let mut tiff = Vec::new();
        tiff.extend_from_slice(b"II*\0");
        tiff.extend(8u32.to_le_bytes());
        tiff.extend(ifd(8 + ifd_len as u32, page1_at as u32));
        tiff.push(0x7F); // page 0 pixel
        tiff.push(0); // pad
        assert_eq!(tiff.len(), page1_at);
        tiff.extend(ifd(9999, 0));
        assert!(crate::decode_tiff(&tiff).is_ok(), "page 0 seed decodes");
        assert!(
            crate::decode_tiff_page(&tiff, 1).is_err(),
            "page 1 seed is corrupt"
        );
        assert!(
            crate::audit_image(&tiff).has_errors(),
            "corrupt page 2 audited clean: {:?}",
            crate::audit_image(&tiff)
        );
    }

    #[test]
    fn color_qoi_undecodable_ops_not_converted() {
        // End marker + plausible pixel count, but the op
        // stream itself is truncated / overruns: the
        // decoder rejects both, colour claimed converted.
        for body in [&[0xFE][..], &[0xC1][..]] {
            let mut qoi = b"qoif".to_vec();
            qoi.extend(1u32.to_be_bytes());
            qoi.extend(1u32.to_be_bytes());
            qoi.extend([4, 1]); // RGBA, linear
            qoi.extend_from_slice(body);
            qoi.extend([0, 0, 0, 0, 0, 0, 0, 1]);
            assert!(
                crate::decode_qoi(&qoi).is_err(),
                "seed {body:?} undecodable"
            );
            assert!(
                crate::color_info(&qoi).is_none(),
                "undecodable QOI {body:?} claimed converted"
            );
        }
    }

    #[test]
    fn audit_jpeg_quant_spectral_and_table_validity() {
        let sof = |quant: u8| jpeg_segment(0xC0, &[8, 0, 1, 0, 1, 1, 1, 0x11, quant]);
        let sos = |ss: u8, se: u8, ah_al: u8| jpeg_segment(0xDA, &[1, 1, 0x00, ss, se, ah_al]);
        let wrap = |parts: Vec<Vec<u8>>| {
            let mut jpeg = vec![0xFF, 0xD8];
            for part in parts {
                jpeg.extend(part);
            }
            jpeg.push(0x11);
            jpeg.extend([0xFF, 0xD9]);
            jpeg
        };
        // Quant table selector 99 is not a table.
        let jpeg = wrap(vec![sof(99), sos(0, 63, 0)]);
        assert!(crate::audit_image(&jpeg).has_errors(), "quant 99 clean");
        // SOS spectral selection Ss>Se, Ah/Al out of range.
        let jpeg = wrap(vec![sof(0), sos(63, 0, 0xFF)]);
        assert!(crate::audit_image(&jpeg).has_errors(), "bad spectral clean");
        // DQT segment that is not whole tables.
        let jpeg = wrap(vec![
            jpeg_segment(0xDB, &[0, 16, 11]),
            sof(0),
            sos(0, 63, 0),
        ]);
        assert!(crate::audit_image(&jpeg).has_errors(), "short DQT clean");
        // DHT whose counts do not sum to its symbols.
        let mut dht = vec![0x00];
        dht.extend([0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        // counts claim 1 symbol, none follow
        let jpeg = wrap(vec![jpeg_segment(0xC4, &dht), sof(0), sos(0, 63, 0)]);
        assert!(crate::audit_image(&jpeg).has_errors(), "short DHT clean");
        // Guard: the minimal valid shape still audits clean
        // (defined quant/Huffman tables included; proof14
        // audit refuses undefined table references).
        let mut dqt = vec![0u8];
        dqt.extend([1u8; 64]);
        let dht = |class: u8| {
            let mut d = vec![class, 0, 1];
            d.extend([0u8; 14]);
            d.push(0);
            jpeg_segment(0xC4, &d)
        };
        let jpeg = wrap(vec![
            jpeg_segment(0xDB, &dqt),
            dht(0x00),
            dht(0x10),
            sof(0),
            sos(0, 63, 0),
        ]);
        assert!(
            !crate::audit_image(&jpeg).has_errors(),
            "{:?}",
            crate::audit_image(&jpeg)
        );
    }

    fn apng(extra_header: Vec<Vec<u8>>, gap_before_fdat: bool) -> Vec<u8> {
        // 2x1 RGBA APNG, default image excluded, two fdAT frames.
        let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
        out.extend(png_ihdr(2, 1, 6));
        out.extend(png_chunk(b"acTL", &[0, 0, 0, 2, 0, 0, 0, 0]));
        for chunk in extra_header {
            out.extend(chunk);
        }
        let frame = stored_zlib(&[0, 255, 0, 0, 255, 255, 0, 0, 255]);
        out.extend(png_chunk(b"IDAT", &frame));
        let fctl = |seq: u32| {
            let mut d = Vec::new();
            for v in [seq, 2u32, 1, 0, 0] {
                d.extend(v.to_be_bytes());
            }
            d.extend([0, 1, 0, 10, 0, 0]);
            png_chunk(b"fcTL", &d)
        };
        for (seq_f, seq_d) in [(0u32, 1u32), (2, 3)] {
            out.extend(fctl(seq_f));
            if gap_before_fdat && seq_f == 0 {
                out.extend(png_chunk(b"tEXt", b"Comment\0gap"));
            }
            let mut fdat = seq_d.to_be_bytes().to_vec();
            fdat.extend_from_slice(&frame);
            out.extend(png_chunk(b"fdAT", &fdat));
        }
        out.extend(png_chunk(b"IEND", b""));
        out
    }

    #[test]
    fn apng_fdat_placement_and_header_singletons() {
        assert!(
            crate::decode_animation(&apng(vec![], false)).is_some(),
            "seed APNG plays"
        );
        // fdAT must immediately follow its fcTL; a tEXt in
        // between splits the frame the spec defines.
        assert!(
            crate::decode_animation(&apng(vec![], true)).is_none(),
            "fcTL/tEXt/fdAT played"
        );
        // Duplicate singleton header chunks are copied into
        // every rebuilt frame: two gAMA values disagree.
        let dup = apng(
            vec![
                png_chunk(b"gAMA", &45455u32.to_be_bytes()),
                png_chunk(b"gAMA", &100000u32.to_be_bytes()),
            ],
            false,
        );
        assert!(
            crate::decode_animation(&dup).is_none(),
            "duplicate gAMA APNG played"
        );
        let dup = apng(
            vec![
                png_chunk(b"pHYs", &[0, 0, 0x0E, 0xC3, 0, 0, 0x0E, 0xC3, 1]),
                png_chunk(b"pHYs", &[0, 0, 0x0E, 0xC3, 0, 0, 0x0E, 0xC3, 1]),
            ],
            false,
        );
        assert!(
            crate::decode_animation(&dup).is_none(),
            "duplicate pHYs APNG played"
        );
    }

    #[test]
    fn pam_unknown_header_lines_refused() {
        let base = |extra: &str| {
            let mut pam =
                format!("P7\nWIDTH 1\nHEIGHT 1\nDEPTH 1\nMAXVAL 255\n{extra}ENDHDR\n").into_bytes();
            pam.push(7);
            pam
        };
        assert!(crate::decode_pam(&base("")).is_ok(), "seed PAM decodes");
        assert!(
            crate::decode_pam(&base("# a plain comment\n")).is_ok(),
            "comment guard"
        );
        for extra in [
            "width 9999\n",
            "FOO bar\n",
            "P7\n",
            "# evil\u{202e}comment\n",
            "# bell\u{7}comment\n",
        ] {
            let pam = base(extra);
            assert!(
                crate::decode_pam(&pam).is_err(),
                "PAM header line {extra:?} silently dropped"
            );
            assert!(
                crate::audit_image(&pam).has_errors(),
                "PAM header line {extra:?} audited clean"
            );
        }
    }

    #[test]
    fn tga_origin_and_cur_colour_count_refused() {
        // Type-2 24bpp 1x1 with origin (1000,1000): decoded
        // as if the origin were (0,0).
        let mut tga = vec![0u8; 18];
        tga[2] = 2;
        tga[8..10].copy_from_slice(&1000u16.to_le_bytes());
        tga[10..12].copy_from_slice(&1000u16.to_le_bytes());
        tga[12..14].copy_from_slice(&1u16.to_le_bytes());
        tga[14..16].copy_from_slice(&1u16.to_le_bytes());
        tga[16] = 24;
        tga.extend([0, 0, 255]);
        assert!(crate::decode_tga(&tga).is_err(), "TGA origin ignored");
        assert!(crate::audit_image(&tga).has_errors(), "TGA origin clean");
        tga[8..12].copy_from_slice(&[0; 4]);
        assert!(crate::decode_tga(&tga).is_ok(), "origin-0 guard");

        // CUR entry colour-count byte 200 on a 32bpp DIB:
        // the ICO branch validates it, CUR did not.
        let mut dib = Vec::new();
        dib.extend(40u32.to_le_bytes());
        dib.extend(1i32.to_le_bytes());
        dib.extend(2i32.to_le_bytes());
        dib.extend(1u16.to_le_bytes());
        dib.extend(32u16.to_le_bytes());
        dib.extend(0u32.to_le_bytes());
        dib.extend([0u8; 20]);
        dib.extend([0, 0, 255, 255]);
        dib.extend([0, 0, 0, 0]);
        let cur = |colors: u8| {
            let mut out = vec![0, 0, 2, 0, 1, 0, 1, 1, colors, 0];
            out.extend(0u16.to_le_bytes()); // hotspot x
            out.extend(0u16.to_le_bytes()); // hotspot y
            out.extend((dib.len() as u32).to_le_bytes());
            out.extend(22u32.to_le_bytes());
            out.extend(&dib);
            out
        };
        assert!(crate::decode_ico(&cur(0)).is_ok(), "CUR seed decodes");
        assert!(
            crate::decode_ico(&cur(200)).is_err(),
            "CUR colour count 200 accepted"
        );
    }

    #[test]
    fn audit_png_duplicate_singletons_and_kind_sanitized() {
        let idat = stored_zlib(&[0, 255, 0, 0, 255]);
        let build = |middle: Vec<Vec<u8>>| {
            let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
            png.extend(png_ihdr(1, 1, 6));
            for chunk in middle {
                png.extend(chunk);
            }
            png.extend(png_chunk(b"IDAT", &idat));
            png.extend(png_chunk(b"IEND", b""));
            png
        };
        // Duplicate eXIf: the EXIF reader calls it ambiguous,
        // the audit called it two info findings.
        let png = build(vec![
            png_chunk(b"eXIf", b"II*\0"),
            png_chunk(b"eXIf", b"II*\0"),
        ]);
        assert!(crate::audit_image(&png).has_errors(), "dup eXIf clean");
        let png = build(vec![
            png_chunk(b"sBIT", &[8, 8, 8, 8]),
            png_chunk(b"sBIT", &[8, 8, 8, 8]),
        ]);
        assert!(crate::audit_image(&png).has_errors(), "dup sBIT clean");
        let png = build(vec![
            png_chunk(b"hIST", &[0, 1]),
            png_chunk(b"hIST", &[0, 1]),
        ]);
        assert!(crate::audit_image(&png).has_errors(), "dup hIST clean");
        // A chunk type carrying ESC must not inject it into
        // finding messages (log/panel text).
        let png = build(vec![png_chunk(b"\x1b[31", b"x")]);
        let report = crate::audit_image(&png);
        assert!(report.has_errors());
        for finding in &report.findings {
            assert!(
                !finding.message.contains('\u{1b}'),
                "ESC in finding {:?}",
                finding.message
            );
        }
    }

    #[test]
    fn audit_webp_anim_anmf_geometry() {
        fn chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
            let mut out = kind.to_vec();
            out.extend((body.len() as u32).to_le_bytes());
            out.extend_from_slice(body);
            if body.len() % 2 == 1 {
                out.push(0);
            }
            out
        }
        fn wrap(chunks: Vec<u8>) -> Vec<u8> {
            let mut out = b"RIFF".to_vec();
            out.extend(((4 + chunks.len()) as u32).to_le_bytes());
            out.extend(b"WEBP");
            out.extend(chunks);
            out
        }
        // VP8X animation flag, 2x2 canvas.
        let mut vp8x = vec![0x02, 0, 0, 0];
        vp8x.extend([1, 0, 0, 1, 0, 0]);
        let anmf = |x: u32, flags: u8, with_image: bool| {
            let mut body = Vec::new();
            body.extend(&x.to_le_bytes()[..3]);
            body.extend(&0u32.to_le_bytes()[..3]);
            body.extend(&1u32.to_le_bytes()[..3]); // w-1
            body.extend(&1u32.to_le_bytes()[..3]); // h-1
            body.extend(&100u32.to_le_bytes()[..3]); // duration
            body.push(flags);
            if with_image {
                body.extend(chunk(
                    b"VP8 ",
                    &[
                        0x90, 0, 0, 0x9D, 0x01, 0x2A, 2, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    ],
                ));
            }
            chunk(b"ANMF", &body)
        };
        let good = wrap(
            [
                chunk(b"VP8X", &vp8x),
                chunk(b"ANIM", &[0; 6]),
                anmf(0, 0, true),
            ]
            .concat(),
        );
        assert!(
            !crate::audit_image(&good).has_errors(),
            "seed WebP clean: {:?}",
            crate::audit_image(&good)
        );
        // ANIM length 0, ANMF rect off-canvas, reserved
        // flags, no image sub-chunk: all audited clean.
        let bad = wrap(
            [
                chunk(b"VP8X", &vp8x),
                chunk(b"ANIM", &[]),
                anmf(5000, 0xFC, false),
            ]
            .concat(),
        );
        assert!(crate::audit_image(&bad).has_errors(), "bad ANIM/ANMF clean");
    }

    fn icc_jpeg_with_desc(desc: &str) -> Vec<u8> {
        let mut desc_body = b"desc".to_vec();
        desc_body.extend([0; 4]);
        desc_body.extend(((desc.len() + 1) as u32).to_be_bytes());
        desc_body.extend(desc.as_bytes());
        desc_body.push(0);
        let header = 128usize;
        let table = 4 + 12;
        let mut profile = vec![0u8; header + table];
        profile[12..16].copy_from_slice(b"mntr");
        profile[16..20].copy_from_slice(b"RGB ");
        profile[20..24].copy_from_slice(b"XYZ ");
        profile[36..40].copy_from_slice(b"acsp");
        profile[128..132].copy_from_slice(&1u32.to_be_bytes());
        let desc_off = header + table;
        profile[132..136].copy_from_slice(b"desc");
        profile[136..140].copy_from_slice(&(desc_off as u32).to_be_bytes());
        profile[140..144].copy_from_slice(&(desc_body.len() as u32).to_be_bytes());
        profile.extend_from_slice(&desc_body);
        let size = profile.len() as u32;
        profile[0..4].copy_from_slice(&size.to_be_bytes());
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE2];
        jpeg.extend(((2 + 12 + 2 + profile.len()) as u16).to_be_bytes());
        jpeg.extend(b"ICC_PROFILE\0");
        jpeg.extend([1, 1]);
        jpeg.extend_from_slice(&profile);
        jpeg.extend([
            0xFF, 0xDB, 0, 67, 0, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 0xFF, 0xC4, 0, 20, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0xFF, 0xC4, 0, 20, 0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF,
            0xC0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0, 0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 63, 0, 0x11,
            0xFF, 0xD9,
        ]);
        jpeg
    }

    #[test]
    fn color_srgb_name_negation_spellings() {
        // Name-only passthrough: only three exact negation
        // substrings were blocked.
        for desc in [
            "Not  sRGB wide-gamut",
            "Anti-sRGB",
            "Fake sRGB",
            "sRGB-like",
        ] {
            let jpeg = icc_jpeg_with_desc(desc);
            assert_eq!(
                crate::color_info(&jpeg).map(|c| c.conversion),
                Some(crate::Conversion::NotConverted),
                "{desc:?} passed through as sRGB"
            );
        }
        let jpeg = icc_jpeg_with_desc("sRGB IEC61966-2.1");
        assert_eq!(
            crate::color_info(&jpeg).map(|c| c.conversion),
            Some(crate::Conversion::SrgbPassthrough),
            "plain sRGB guard"
        );
    }

    // ------------------------------------------------ metadata / library / agent

    #[test]
    fn xmp_attr_scan_is_linear() {
        // One tag with 20k attribute-name mentions and no
        // '=': quote state was recomputed from scratch per
        // occurrence (quadratic in packet size).
        let mut xml = String::from("<x:xmpmeta><rdf:Description");
        for _ in 0..20_000 {
            xml.push_str(" xmp:Rating");
        }
        xml.push_str("></rdf:Description></x:xmpmeta>");
        let start = std::time::Instant::now();
        let meta = crate::parse_xmp(&xml);
        assert!(meta.rating.is_none());
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "attr scan took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn xmp_element_fields_past_occurrence_cap_ambiguous() {
        // 129 agreeing element ratings hid a disagreeing
        // 130th past the occurrence cap.
        let mut xml = String::from("<x:xmpmeta>");
        for _ in 0..129 {
            xml.push_str("<xmp:Rating>4</xmp:Rating>");
        }
        xml.push_str("<xmp:Rating>1</xmp:Rating></x:xmpmeta>");
        assert_eq!(crate::parse_xmp(&xml).rating, None);
        let mut xml = String::from("<x:xmpmeta>");
        for _ in 0..129 {
            xml.push_str("<xmp:Label>Pick</xmp:Label>");
        }
        xml.push_str("<xmp:Label>Reject</xmp:Label></x:xmpmeta>");
        assert_eq!(crate::parse_xmp(&xml).label, None);
    }

    #[test]
    fn xmp_alt_past_1024_ambiguous() {
        // A disagreeing x-default past the 1024-alternative
        // scan cap was invisible; first x-default won.
        let mut xml = String::from(
            "<x:xmpmeta><dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">One</rdf:li>",
        );
        for _ in 0..1023 {
            xml.push_str("<rdf:li xml:lang=\"fr\">Un</rdf:li>");
        }
        xml.push_str(
            "<rdf:li xml:lang=\"x-default\">Two</rdf:li></rdf:Alt></dc:title></x:xmpmeta>",
        );
        assert_eq!(crate::parse_xmp(&xml).title, None);
    }

    #[test]
    fn xmp_over_cap_packet_refused_whole() {
        // Title before the 1 MiB packet cap, rating after
        // it: partial fields reported as the whole packet.
        let mut packet = String::from(
            "<x:xmpmeta><dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">Early</rdf:li></rdf:Alt></dc:title><!--",
        );
        packet.push_str(&"x".repeat(crate::metadata::MAX_XMP_BYTES));
        packet.push_str("--><rdf:Description xmp:Rating=\"5\"/></x:xmpmeta>");
        assert!(packet.len() > crate::metadata::MAX_XMP_BYTES);
        let meta = crate::parse_xmp(&packet);
        assert_eq!(meta.title, None, "over-cap packet partially reported");
        assert_eq!(meta.rating, None);
        // Same through a PNG iTXt carrier.
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend(png_ihdr(1, 1, 6));
        let mut itxt = b"XML:com.adobe.xmp\0".to_vec();
        itxt.extend([0, 0, 0, 0]);
        itxt.extend(packet.as_bytes());
        png.extend(png_chunk(b"iTXt", &itxt));
        png.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0, 255])));
        png.extend(png_chunk(b"IEND", b""));
        assert_eq!(crate::xmp_metadata(&png).title, None);
    }

    #[test]
    fn library_album_name_collisions_case_cleaned_literal() {
        use crate::library::{PhotoEntry, PhotoLibrary};
        let names = |lib: &PhotoLibrary| {
            let mut seen: Vec<String> = Vec::new();
            for album in lib.albums() {
                let key = album.name.to_lowercase();
                assert!(
                    !seen.contains(&key),
                    "duplicate album name {:?}",
                    album.name
                );
                seen.push(key);
            }
            seen
        };
        // (a) Case-variant folders qualify in albums(); the
        // qualified name must be reserved for user albums.
        let mut lib = PhotoLibrary::new();
        lib.insert(PhotoEntry::new(PathBuf::from("/a/COAST/x.jpg"), 0));
        lib.insert(PhotoEntry::new(PathBuf::from("/b/coast/y.jpg"), 0));
        assert!(
            !lib.create_album("COAST (/a/COAST)"),
            "qualified folder name taken by user album"
        );
        names(&lib);
        // (b) A folder literally named like another folder's
        // qualified name.
        let mut lib = PhotoLibrary::new();
        lib.insert(PhotoEntry::new(PathBuf::from("/a/X/x.jpg"), 0));
        lib.insert(PhotoEntry::new(PathBuf::from("/b/X/y.jpg"), 0));
        lib.insert(PhotoEntry::new(PathBuf::from("/c/X (/a/X)/z.jpg"), 0));
        names(&lib);
        // (c) Bidi in the parent path: albums() cleans it,
        // the reserved check used the raw form.
        let mut lib = PhotoLibrary::new();
        lib.insert(PhotoEntry::new(PathBuf::from("/a\u{202e}/Coast/x.jpg"), 0));
        lib.insert(PhotoEntry::new(PathBuf::from("/b/Coast/y.jpg"), 0));
        assert!(
            !lib.create_album("Coast (/a/Coast)"),
            "cleaned qualified name taken by user album"
        );
        names(&lib);
    }

    #[test]
    fn library_get_mut_path_mutation_reindexes() {
        use crate::library::{PhotoEntry, PhotoLibrary};
        let mut lib = PhotoLibrary::new();
        let a = lib.insert(PhotoEntry::new(PathBuf::from("/p/a.jpg"), 0));
        let b = lib.insert(PhotoEntry::new(PathBuf::from("/p/b.jpg"), 0));
        lib.get_mut(a).unwrap().path = PathBuf::from("/p/c.jpg");
        // Inserting the mutated-to path is a duplicate, not
        // a second photo; inserting the mutated-away path
        // is a new photo, not the renamed one.
        assert_eq!(lib.insert(PhotoEntry::new(PathBuf::from("/p/c.jpg"), 0)), a);
        let a2 = lib.insert(PhotoEntry::new(PathBuf::from("/p/a.jpg"), 0));
        assert_ne!(a2, a);
        assert_ne!(a2, b);
        // Sidecar curation lands on the photo now at the
        // path, not the one that used to be there.
        let applied = lib
            .apply_sidecar_checked(
                "crabby-library 1\nphoto\t/p/c.jpg\t1\t5\nphoto\t/p/a.jpg\t0\t1\n",
            )
            .unwrap();
        assert_eq!(applied, 2);
        assert!(
            lib.get(a).unwrap().favorite,
            "c.jpg curation on renamed photo"
        );
        assert_eq!(lib.get(a2).unwrap().rating, 1);
    }

    #[test]
    fn agent_forged_index_agrees_everywhere() {
        let mut api = crate::AgentApi::new(
            crate::Gallery::new(
                vec![
                    PathBuf::from("/p/a.jpg"),
                    PathBuf::from("/p/b.jpg"),
                    PathBuf::from("/p/c.jpg"),
                ],
                0,
            ),
            control_perms(),
        );
        api.gallery.index = 4; // forged: current() wraps to b.jpg
        let view = api.view_state().unwrap();
        assert_eq!(view.current_name, "b.jpg");
        assert_eq!(view.index, 1, "view index/name disagree");
        let health = api.health().unwrap();
        assert_eq!(health.index, 1, "health index disagrees");
        assert!(health.has_current);
        let listed = api.list_images(10).unwrap();
        assert_eq!(
            listed.iter().filter(|s| s.current).count(),
            1,
            "exactly one current in list"
        );
        assert!(listed[1].current);
        // Sensitive verb with no explicit index acts on the
        // same current photo (file missing: error names the
        // read failure, not a phantom index).
        let err = api.read_exif(None, 1).unwrap_err();
        assert!(!err.contains("no image with index"), "{err}");
    }

    #[test]
    fn agent_actions_reason_names_missing_grant() {
        // can_read_exif without can_read: allowed=false but
        // the reason claimed "allowed except GPS".
        let api = crate::AgentApi::empty(crate::AgentPermissions {
            can_read: false,
            can_read_exif: true,
            can_read_location: false,
            can_control: true,
            require_confirmation: false,
        });
        for action in api.actions() {
            if !action.allowed {
                assert!(
                    !action.reason.starts_with("allowed"),
                    "{} disallowed but reason {:?}",
                    action.name,
                    action.reason
                );
            }
        }
        let read_exif = api
            .actions()
            .into_iter()
            .find(|a| a.name == "read_exif")
            .unwrap();
        assert!(
            read_exif.reason.contains("read"),
            "reason must name the missing read grant: {:?}",
            read_exif.reason
        );
    }

    #[test]
    fn agent_copy_name_sanitizes_bidi_stem() {
        // rename_image refuses bidi names; the strip copy
        // created one from a hostile stem.
        let dir = temp_dir("copyname");
        let photo = dir.join("evil\u{202e}gpj.jpg");
        let img = Image::new(1, 1, vec![0xFFFF_0000]);
        std::fs::write(&photo, crate::encode_jpeg(&img, 85)).unwrap();
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![photo], 0), control_perms());
        let outcome = api.strip_metadata_copy(Some(0), false, true, 1).unwrap();
        let name = outcome
            .path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(
            !name.contains('\u{202e}'),
            "copy name carries bidi override: {name:?}"
        );
        assert!(outcome.path.is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn embed_irb_junk_before_xmp_not_kept() {
        // Junk block before the 0x0424 resource: embed kept
        // the whole APP13 verbatim, old packet included.
        let mut irb = b"JUNK".to_vec();
        irb.extend_from_slice(b"8BIM");
        irb.extend_from_slice(&0x0424u16.to_be_bytes());
        irb.extend_from_slice(&[0, 0]);
        irb.extend_from_slice(&10u32.to_be_bytes());
        irb.extend_from_slice(b"old-secret");
        let mut app13 = b"Photoshop 3.0\0".to_vec();
        app13.extend_from_slice(&irb);
        let mut jpeg = vec![0xFF, 0xD8];
        jpeg.extend(jpeg_segment(0xED, &app13));
        jpeg.extend(jpeg_segment(0xDB, &{
            let mut b = vec![0u8];
            b.extend([16u8; 64]);
            b
        }));
        jpeg.extend(jpeg_segment(0xC4, &{
            let mut b = vec![0u8, 1];
            b.extend([0u8; 15]);
            b.push(0);
            b
        }));
        jpeg.extend(jpeg_segment(0xC4, &{
            let mut b = vec![0x10u8, 1];
            b.extend([0u8; 15]);
            b.push(0);
            b
        }));
        jpeg.extend(jpeg_segment(0xC0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0]));
        jpeg.extend(jpeg_segment(0xDA, &[1, 1, 0x00, 0, 63, 0]));
        jpeg.push(0x11);
        jpeg.extend([0xFF, 0xD9]);
        let meta = crate::XmpMetadata {
            title: Some("New".into()),
            ..Default::default()
        };
        let (out, report) = crate::embed_xmp(&jpeg, &meta).unwrap();
        assert!(
            !out.windows(10).any(|w| w == b"old-secret"),
            "old IRB XMP survived embed"
        );
        assert!(report.replaced_existing);
    }

    #[test]
    fn embed_png_refuses_what_strip_refuses() {
        let idat = stored_zlib(&[0, 255, 0, 0, 255]);
        let build = |middle: Vec<Vec<u8>>, iend: &[u8]| {
            let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
            png.extend(png_ihdr(1, 1, 6));
            for chunk in middle {
                png.extend(chunk);
            }
            png.extend(png_chunk(b"IDAT", &idat));
            png.extend(png_chunk(b"IEND", iend));
            png
        };
        let meta = crate::XmpMetadata {
            title: Some("New".into()),
            ..Default::default()
        };
        // Non-empty IEND.
        let png = build(vec![], b"junk");
        assert!(crate::strip_metadata(&png, false).is_err(), "strip seed");
        assert!(
            crate::embed_xmp(&png, &meta).is_err(),
            "embed kept fat IEND"
        );
        // gAMA of length 100 (smuggled payload in a kept chunk).
        let png = build(vec![png_chunk(b"gAMA", &[0u8; 100])], b"");
        assert!(
            crate::embed_xmp(&png, &meta).is_err(),
            "embed kept fat gAMA"
        );
        // sRGB beside iCCP: colour claim ambiguous.
        let png = build(
            vec![
                png_chunk(b"sRGB", &[0]),
                png_chunk(b"iCCP", b"name\0\0junk"),
            ],
            b"",
        );
        assert!(
            crate::embed_xmp(&png, &meta).is_err(),
            "embed kept iCCP+sRGB"
        );
    }

    #[test]
    fn library_sidecar_canonical_path_form() {
        use crate::library::PhotoLibrary;
        // CRLF line endings: the writer emits LF only.
        assert!(
            PhotoLibrary::validate_sidecar_text("crabby-library 1\r\nphoto\t/p/a.jpg\t1\t5\r\n")
                .is_err(),
            "CRLF sidecar accepted"
        );
        // Raw bidi/control in a path field (writer escapes).
        assert!(
            PhotoLibrary::validate_sidecar_text(
                "crabby-library 1\nphoto\t/p/evil\u{202e}.jpg\t1\t5\n"
            )
            .is_err(),
            "raw bidi path accepted"
        );
        assert!(
            PhotoLibrary::validate_sidecar_text(
                "crabby-library 1\nphoto\t/p/evil\u{1b}.jpg\t1\t5\n"
            )
            .is_err(),
            "raw ESC path accepted"
        );
        // \xNN for printable ASCII, and uppercase hex: not
        // forms the writer emits.
        assert!(
            PhotoLibrary::validate_sidecar_text("crabby-library 1\nphoto\t/p/\\x61.jpg\t1\t5\n")
                .is_err(),
            "\\x61 accepted"
        );
        assert!(
            PhotoLibrary::validate_sidecar_text("crabby-library 1\nphoto\t/p/\\x4A.jpg\t1\t5\n")
                .is_err(),
            "uppercase hex accepted"
        );
        // Guard: the escaped form the writer emits loads.
        assert!(
            PhotoLibrary::validate_sidecar_text(
                "crabby-library 1\nphoto\t/p/evil\\xe2\\x80\\xae.jpg\t1\t5\n"
            )
            .is_ok(),
            "escaped bidi path guard"
        );
    }

    #[test]
    fn xmp_namespace_mention_in_quote_or_text() {
        // A quoted mention of a rebinding is not a
        // declaration; dc fields must not vanish.
        let xml = "<x:xmpmeta><rdf:Description xmlns:dc=\"http://purl.org/dc/elements/1.1/\" \
                   note='xmlns:dc=\"urn:evil\"'><dc:title><rdf:Alt>\
                   <rdf:li xml:lang=\"x-default\">Real</rdf:li></rdf:Alt></dc:title>\
                   </rdf:Description></x:xmpmeta>";
        assert_eq!(crate::parse_xmp(xml).title.as_deref(), Some("Real"));
        let xml = "<x:xmpmeta><dc:description><rdf:Alt>\
                   <rdf:li xml:lang=\"x-default\">see xmlns:dc=\"urn:evil\" here</rdf:li>\
                   </rdf:Alt></dc:description><dc:title><rdf:Alt>\
                   <rdf:li xml:lang=\"x-default\">Real</rdf:li></rdf:Alt></dc:title></x:xmpmeta>";
        assert_eq!(crate::parse_xmp(xml).title.as_deref(), Some("Real"));
        // Guard: a real rebinding still voids dc fields.
        let xml = "<x:xmpmeta><rdf:Description xmlns:dc=\"urn:evil\">\
                   <dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">Fake</rdf:li>\
                   </rdf:Alt></dc:title></rdf:Description></x:xmpmeta>";
        assert_eq!(crate::parse_xmp(xml).title, None);
    }

    // ------------------------------------------------ chrome / tools / view

    #[test]
    fn tools_error_paths_sanitized() {
        // safeio sanitizes its own errors; tools re-added
        // the raw path around them.
        let path = PathBuf::from("/tmp/evil\u{1b}[31m\u{202e}.jpg");
        let err = crate::tools::load_for_export(&path).unwrap_err();
        assert!(!err.contains('\u{1b}'), "ESC in error {err:?}");
        assert!(!err.contains('\u{202e}'), "bidi in error {err:?}");
        let err = crate::tools::facts_for_path(0, &path).unwrap_err();
        assert!(
            !err.contains('\u{1b}') && !err.contains('\u{202e}'),
            "{err:?}"
        );
        // Batch failure names are filesystem-controlled too.
        let dir = temp_dir("batchname");
        let report = crate::tools::export_batch(
            &[("evil\u{202e}gpj.jpg".to_string(), Image::new(0, 0, vec![]))],
            &dir,
            &crate::tools::BatchSettings::default(),
        );
        assert_eq!(report.failures.len(), 1);
        assert!(
            !report.failures[0].contains('\u{202e}'),
            "bidi in failure {:?}",
            report.failures[0]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn view_zoom_from_below_floor_does_not_snap_in() {
        use crate::view::{Rotation, ViewTransform};
        use foundation::{Point, Rect};
        let vp = Rect::new(0.0, 0.0, 800.0, 600.0);
        let mut t = ViewTransform::fit(vp, 100_000, 100_000, Rotation::Deg0);
        assert!(t.scale < crate::view::MIN_SCALE, "fit below floor seed");
        let fit = t.scale;
        // Zooming out (or by 1.0) must not snap zoom in to
        // the interactive floor.
        t.zoom_at(vp, 100_000, 100_000, Point::new(400.0, 300.0), 0.9);
        assert!(t.scale < fit, "zoom-out snapped in: {} -> {}", fit, t.scale);
        let mut t = ViewTransform::fit(vp, 100_000, 100_000, Rotation::Deg0);
        t.zoom_at(vp, 100_000, 100_000, Point::new(400.0, 300.0), 1.0);
        assert_eq!(t.scale, fit);
        // Setting the fit scale explicitly is not a zoom-in.
        let mut t = ViewTransform::fit(vp, 100_000, 100_000, Rotation::Deg0);
        t.set_scale_at(vp, 100_000, 100_000, Point::new(400.0, 300.0), fit);
        assert_eq!(t.scale, fit);
    }

    #[test]
    fn recents_writer_alias_dedupe_before_cap() {
        // Twelve spellings of one file plus a unique 13th:
        // the writer deduped exact paths only, so the
        // unique recent was crowded out on save.
        let mut paths: Vec<PathBuf> = (0..12)
            .map(|i| PathBuf::from(format!("/p/d{i}/../a.jpg")))
            .collect();
        paths.push(PathBuf::from("/p/unique.jpg"));
        let r = crate::Recents { paths };
        let back = crate::Recents::from_text(&r.to_text());
        assert!(
            back.paths.contains(&PathBuf::from("/p/unique.jpg")),
            "unique recent lost: {:?}",
            back.paths
        );
        assert_eq!(back.paths.len(), 2);
    }

    #[test]
    fn duplicate_scan_reclaimable_recomputed_from_facts() {
        use crate::tools::{DuplicateGroup, DuplicateKind, DuplicateScan, PhotoFacts};
        let img = Image::new(2, 2, vec![0xff80_8080; 4]);
        let facts: Vec<PhotoFacts> = (0..2)
            .map(|i| PhotoFacts::from_image(i, format!("{i}.jpg"), 100, 7, &img))
            .collect();
        // Forged group total: facts say 100 reclaimable.
        let scan = DuplicateScan {
            facts,
            groups: vec![DuplicateGroup {
                members: vec![0, 1],
                keeper: 0,
                kind: DuplicateKind::Near,
                max_distance: 0,
                reclaimable_bytes: u64::MAX,
            }],
            failures: vec![],
        };
        assert_eq!(scan.reclaimable_bytes(), 100);
    }

    #[test]
    fn safeio_dangling_prefs_symlink_savable() {
        // Dotfiles symlink whose target does not exist yet:
        // load defaults, save must create the target.
        let dir = temp_dir("dangling");
        let target = dir.join("real-prefs.txt");
        let link = dir.join("prefs.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        crate::safeio::write_prefs_atomic(&link, "a=1\n").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "a=1\n");
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "link preserved"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dismissed_dismiss_over_cap_not_persisted() {
        // Over-cap forged state: save() refuses, so dismiss
        // must not report the dismissal persisted.
        let mut d = crate::tools::DismissedGroups::default();
        for i in 0..=crate::tools::MAX_DISMISSED_GROUPS {
            d.signatures.insert(format!("{i:016x}"));
        }
        let names = vec!["a.jpg".to_string(), "b.jpg".to_string()];
        d.signatures.insert(crate::tools::group_signature(&names));
        assert!(!d.dismiss(&names), "dismiss reported persisted over cap");
    }

    #[test]
    fn convolve3_absurd_weights_refused() {
        // Finite-but-absurd weights packed a solid colour
        // as a successful filter (bias sibling, proof12).
        let img = Image::new(2, 2, vec![0xff80_8080; 4]);
        let mut kernel = [[0.0f32; 3]; 3];
        kernel[1][1] = 1e6;
        let out = crate::convolve3(&img, kernel, 1.0, 0.0);
        assert_eq!((out.width, out.height), (0, 0), "absurd weights accepted");
        // Guard: an ordinary sharpen kernel still applies.
        let kernel = [[0.0, -1.0, 0.0], [-1.0, 5.0, -1.0], [0.0, -1.0, 0.0]];
        let out = crate::convolve3(&img, kernel, 1.0, 0.0);
        assert_eq!((out.width, out.height), (2, 2));
    }

    #[test]
    fn gallery_new_alias_duplicates() {
        // Lexical aliases of one file are one stop, as in
        // recents/library identity.
        let g = crate::Gallery::new(
            vec![
                PathBuf::from("/p/a.jpg"),
                PathBuf::from("/p/./a.jpg"),
                PathBuf::from("/p/x/../a.jpg"),
                PathBuf::from("/p/b.jpg"),
            ],
            2,
        );
        assert_eq!(g.len(), 2);
        assert_eq!(g.current(), Some(std::path::Path::new("/p/a.jpg")));
    }

    #[test]
    fn edit_history_nan_filter_no_endless_steps() {
        // NaN != NaN: identical NaN-filter applies recorded
        // endless no-op undo steps.
        let mut history = crate::EditHistory::default();
        let stack = crate::EditStack::default();
        let blur = crate::Filter::GaussianBlur { sigma: f32::NAN };
        let first = history.apply_with_filter("Blur", stack, blur);
        let second = history.apply_with_filter("Blur", stack, blur);
        assert!(!first || !second, "identical NaN filter recorded twice");
        assert!(history.labels().len() <= 1);
        // Sharpen with NaN amount is identity (is_none) and
        // must not record at all from a default history.
        let mut history = crate::EditHistory::default();
        assert!(!history.apply_with_filter(
            "Sharpen",
            stack,
            crate::Filter::Sharpen {
                amount: f32::NAN,
                sigma: 1.0
            }
        ));
    }

    #[test]
    fn analysis_exposure_label_mean_consistency() {
        // Mean 255 with 100% of pixels at luma <= 2 is
        // impossible; forged summaries printed it anyway.
        assert_eq!(crate::analysis::exposure_label(255.0, 1.0, 0.0), "unknown");
        assert_eq!(crate::analysis::exposure_label(0.0, 0.0, 1.0), "unknown");
        // Guards: consistent extremes still label.
        assert_eq!(
            crate::analysis::exposure_label(250.0, 0.0, 0.9),
            "highlights clipped"
        );
        assert_eq!(
            crate::analysis::exposure_label(5.0, 0.9, 0.0),
            "shadows clipped"
        );
        assert_eq!(crate::analysis::exposure_label(128.0, 0.0, 0.0), "balanced");
    }

    #[test]
    fn line_separators_do_not_escape_sanitizers() {
        // U+2028/U+2029 are not is_control, and were absent
        // from every sanitizer set: log/panel line injection.
        let p = crate::ViewerPrefs::from_text("future=a\u{2028}sort=name\nok=1\n");
        assert_eq!(p.preserved, vec!["ok=1".to_string()]);
        let mut r = crate::Recents::default();
        r.record(PathBuf::from("/p/evil\u{2029}.jpg"));
        let text = r.to_text();
        assert!(!text.contains('\u{2029}'), "{text:?}");
        assert_eq!(crate::Recents::from_text(&text).paths, r.paths);
        let mut history = crate::EditHistory::default();
        let mut stack = crate::EditStack::default();
        stack.adj.brightness = 0.5;
        assert!(history.apply("Bright\u{2028}en", stack));
        assert!(
            history.labels().iter().all(|l| !l.contains('\u{2028}')),
            "{:?}",
            history.labels()
        );
        assert!(!crate::library::PhotoLibrary::new().create_album("Coast\u{2028}"));
    }
}
