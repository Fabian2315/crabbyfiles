//! Proof/depth round 23: hostile / false-ready depth.

#[cfg(test)]
mod tests {
    fn seg(marker: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0xFF, marker];
        out.extend(((body.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }
    fn dqt(id: u8) -> Vec<u8> {
        let mut body = vec![id];
        body.extend([16u8; 64]);
        seg(0xDB, &body)
    }
    fn dht(id: u8) -> Vec<u8> {
        let mut body = vec![id, 1];
        body.extend([0u8; 15]);
        body.push(0);
        seg(0xC4, &body)
    }
    fn sof(marker: u8, precision: u8, comps: &[(u8, u8, u8)]) -> Vec<u8> {
        let mut body = vec![precision];
        body.extend(8u16.to_be_bytes());
        body.extend(8u16.to_be_bytes());
        body.push(comps.len() as u8);
        for &(id, sampling, q) in comps {
            body.extend([id, sampling, q]);
        }
        seg(marker, &body)
    }
    fn scan(comps: &[(u8, u8)], entropy: &[u8]) -> Vec<u8> {
        let mut body = vec![comps.len() as u8];
        for &(id, sel) in comps {
            body.extend([id, sel]);
        }
        body.extend([0, 63, 0]);
        let mut out = seg(0xDA, &body);
        out.extend_from_slice(entropy);
        out
    }
    fn jpeg(parts: Vec<Vec<u8>>) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        for p in parts {
            out.extend(p);
        }
        out.extend([0xFF, 0xD9]);
        out
    }
    fn title_meta() -> crate::XmpMetadata {
        crate::XmpMetadata {
            title: Some("T".into()),
            ..Default::default()
        }
    }
    fn assert_strip_embed_err(data: &[u8], what: &str) {
        assert!(crate::strip_metadata(data, false).is_err(), "strip {what}");
        assert!(
            crate::embed_xmp(data, &title_meta()).is_err(),
            "embed {what}"
        );
    }
    fn png_chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = (body.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        let mut crc_input = kind.to_vec();
        crc_input.extend_from_slice(body);
        out.extend(crate::hostile::crc32(&crc_input).to_be_bytes());
        out
    }
    fn stored_zlib(raw: &[u8]) -> Vec<u8> {
        let mut out = vec![0x78, 0x01, 0x01];
        out.extend((raw.len() as u16).to_le_bytes());
        out.extend((!(raw.len() as u16)).to_le_bytes());
        out.extend_from_slice(raw);
        let (mut a, mut b) = (1u32, 0u32);
        for &byte in raw {
            a = (a + byte as u32) % 65521;
            b = (b + a) % 65521;
        }
        out.extend(((b << 16) | a).to_be_bytes());
        out
    }
    fn png_ihdr(w: u32, h: u32, depth: u8, color_type: u8) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend(w.to_be_bytes());
        body.extend(h.to_be_bytes());
        body.extend([depth, color_type, 0, 0, 0]);
        png_chunk(b"IHDR", &body)
    }
    fn webp_chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = kind.to_vec();
        out.extend((body.len() as u32).to_le_bytes());
        out.extend_from_slice(body);
        if body.len() % 2 == 1 {
            out.push(0);
        }
        out
    }
    fn webp_wrap(chunks: Vec<u8>) -> Vec<u8> {
        let mut out = b"RIFF".to_vec();
        out.extend(((4 + chunks.len()) as u32).to_le_bytes());
        out.extend(b"WEBP");
        out.extend(chunks);
        out
    }
    fn vp8l(w: u32, h: u32) -> Vec<u8> {
        let mut body = vec![0x2F];
        let bits = (w - 1) | ((h - 1) << 14);
        body.extend(bits.to_le_bytes());
        body
    }
    fn icc_profile_min() -> Vec<u8> {
        let mut p = vec![0u8; 132];
        p[0..4].copy_from_slice(&132u32.to_be_bytes());
        p[8] = 4;
        p[12..16].copy_from_slice(b"mntr");
        p[16..20].copy_from_slice(b"RGB ");
        p[20..24].copy_from_slice(b"XYZ ");
        p[36..40].copy_from_slice(b"acsp");
        for (i, v) in [0.9642f64, 1.0, 0.8249].iter().enumerate() {
            let raw = (v * 65536.0).round() as i32;
            p[68 + i * 4..72 + i * 4].copy_from_slice(&raw.to_be_bytes());
        }
        p
    }

    #[test]
    fn jpeg_strip_embed_precision_process() {
        let build = |marker: u8, precision: u8, extra: Vec<Vec<u8>>| {
            let mut parts = extra;
            parts.extend([dqt(0), dht(0x00), dht(0x10)]);
            parts.push(sof(marker, precision, &[(1, 0x11, 0)]));
            parts.push(scan(&[(1, 0)], &[0x11]));
            jpeg(parts)
        };
        // Guards
        assert!(crate::strip_metadata(&build(0xC0, 8, vec![]), false).is_ok());
        // Baseline 12-bit: audit error (proof22)
        let bad = build(0xC0, 12, vec![]);
        assert!(crate::hostile::audit_jpeg(&bad).has_errors());
        assert_strip_embed_err(&bad, "baseline 12-bit");
        // Differential SOF5 without DHP
        let bad = build(0xC5, 8, vec![]);
        assert!(crate::hostile::audit_jpeg(&bad).has_errors());
        assert_strip_embed_err(&bad, "differential without DHP");
        // DHP marker segment carried
        let bad = build(0xC0, 8, vec![seg(0xDE, b"secretpayload")]);
        assert!(crate::hostile::audit_jpeg(&bad).has_errors());
        assert_strip_embed_err(&bad, "DHP segment");
        // AC symbol out of range
        let ac_bad = {
            let mut body = vec![0x10, 1];
            body.extend([0u8; 15]);
            body.push(0x0B);
            seg(0xC4, &body)
        };
        let bad = jpeg(vec![
            dqt(0),
            dht(0x00),
            ac_bad,
            sof(0xC0, 8, &[(1, 0x11, 0)]),
            scan(&[(1, 0)], &[0x11]),
        ]);
        assert!(crate::hostile::audit_jpeg(&bad).has_errors());
        assert_strip_embed_err(&bad, "AC symbol range");
        // Lossless 16-bit: audit ok (proof22 widened), strip must not refuse.
        // Lossless scan spectral: Ss<=7, Se=0, Ah=0 -- build manually.
        let lossless = {
            let mut body = vec![1u8, 1, 0, 0, 0, 0];
            let mut sos = seg(0xDA, &body);
            body.clear();
            sos.extend([0x11]);
            jpeg(vec![
                dqt(0),
                dht(0x00),
                dht(0x10),
                sof(0xC3, 16, &[(1, 0x11, 0)]),
                sos,
            ])
        };
        assert!(
            !crate::hostile::audit_jpeg(&lossless).has_errors(),
            "lossless guard audit: {:?}",
            crate::hostile::audit_jpeg(&lossless).codes()
        );
        assert!(
            crate::strip_metadata(&lossless, false).is_ok(),
            "lossless 16 strip refused"
        );
    }

    #[test]
    fn svg_prefixed_root_canvas_cap() {
        let svg = b"<svg:svg xmlns:svg=\"http://www.w3.org/2000/svg\" width=\"100000\" height=\"100000\"><svg:rect width=\"4\" height=\"4\"/></svg:svg>";
        assert!(
            crate::audit_image(svg).has_errors(),
            "prefixed huge SVG clean: {:?}",
            crate::audit_image(svg).codes()
        );
        let decoy = b"<!-- <svg width=\"4\" height=\"4\"> --><svg xmlns=\"http://www.w3.org/2000/svg\" width=\"100000\" height=\"100000\"><rect width=\"4\" height=\"4\"/></svg>";
        assert!(
            crate::audit_image(decoy).has_errors(),
            "decoy huge SVG clean"
        );
        let nested = b"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"4\" height=\"4\"><svg width=\"100000\" height=\"100000\"><rect width=\"4\" height=\"4\"/></svg></svg>";
        assert!(
            crate::audit_image(nested).has_errors(),
            "nested huge SVG clean"
        );
        let exp = b"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"1e5\" height=\"1e5\"><rect width=\"4\" height=\"4\"/></svg>";
        assert!(
            crate::audit_image(exp).has_errors(),
            "exponent huge SVG clean"
        );
    }

    #[test]
    fn png_invalid_ihdr_metadata_claim() {
        // Color type 2 with bit depth 1 is invalid; XMP still reported?
        let packet = crate::hostile::seed_xmp_packet();
        let mut itxt = b"XML:com.adobe.xmp\0".to_vec();
        itxt.extend([0, 0, 0, 0]);
        itxt.extend_from_slice(packet.as_bytes());
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend(png_ihdr(1, 1, 1, 2));
        png.extend(png_chunk(b"iTXt", &itxt));
        png.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0])));
        png.extend(png_chunk(b"IEND", &[]));
        assert!(crate::audit_image(&png).has_errors(), "guard audit");
        assert_eq!(
            crate::xmp_metadata(&png).title,
            None,
            "invalid IHDR XMP claim"
        );
        // Huge geometry over pixel cap
        let mut png2 = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png2.extend(png_ihdr(100000, 100000, 8, 2));
        png2.extend(png_chunk(b"iTXt", &itxt));
        png2.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0])));
        png2.extend(png_chunk(b"IEND", &[]));
        assert_eq!(crate::xmp_metadata(&png2).title, None, "huge PNG XMP claim");
    }

    #[test]
    fn webp_strip_embed_huge_simple_claim() {
        let huge = webp_wrap(webp_chunk(b"VP8L", &vp8l(16384, 16384)));
        assert!(crate::audit_image(&huge).has_errors(), "guard audit");
        assert!(
            crate::strip_metadata(&huge, false).is_err(),
            "strip huge VP8L"
        );
        assert!(
            crate::embed_xmp(&huge, &title_meta()).is_err(),
            "embed huge VP8L"
        );
    }

    #[test]
    fn ico_nonchosen_entry_mismatch() {
        // Entry0: 2x2 PNG (chosen, largest). Entry1: dir 1x1 but PNG 2x2.
        let mut png2 = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png2.extend(png_ihdr(2, 2, 8, 6));
        png2.extend(png_chunk(
            b"IDAT",
            &stored_zlib(&[
                0, 1, 2, 3, 255, 4, 5, 6, 255, 0, 7, 8, 9, 255, 10, 11, 12, 255,
            ]),
        ));
        png2.extend(png_chunk(b"IEND", &[]));
        let mut ico = vec![0, 0, 1, 0, 2, 0];
        // entry 0
        ico.extend([2, 2, 0, 0]);
        ico.extend(1u16.to_le_bytes());
        ico.extend(32u16.to_le_bytes());
        ico.extend((png2.len() as u32).to_le_bytes());
        ico.extend((6 + 32u32).to_le_bytes());
        // entry 1: claims 1x1, PNG bytes are 2x2
        ico.extend([1, 1, 0, 0]);
        ico.extend(1u16.to_le_bytes());
        ico.extend(32u16.to_le_bytes());
        ico.extend((png2.len() as u32).to_le_bytes());
        ico.extend((6 + 32 + png2.len() as u32).to_le_bytes());
        ico.extend_from_slice(&png2);
        ico.extend_from_slice(&png2);
        // Decoder validates every entry and refuses; audit
        // must not call the same file clean.
        assert!(crate::decode_ico(&ico).is_err(), "guard decode rejects");
        assert!(
            crate::audit_image(&ico).has_errors(),
            "non-chosen PNG dims mismatch clean: {:?}",
            crate::audit_image(&ico).codes()
        );
    }

    #[test]
    fn icc_desc_privacy_strip() {
        // Profile with only a desc tag carrying private text; strip keep-ICC
        // must drop it (desc is free text, not colour data).
        let desc_text = b"GPS 51.5 -0.12 Jane Photographer\0";
        let mut desc = b"desc".to_vec();
        desc.extend([0; 4]);
        desc.extend((desc_text.len() as u32).to_be_bytes());
        desc.extend_from_slice(desc_text);
        // pad desc to 4
        while desc.len() % 4 != 0 {
            desc.push(0);
        }
        let total = 132 + 12 + desc.len();
        let mut profile = vec![0u8; total];
        profile[0..4].copy_from_slice(&(total as u32).to_be_bytes());
        profile[8] = 4;
        profile[12..16].copy_from_slice(b"mntr");
        profile[16..20].copy_from_slice(b"RGB ");
        profile[20..24].copy_from_slice(b"XYZ ");
        profile[36..40].copy_from_slice(b"acsp");
        for (i, v) in [0.9642f64, 1.0, 0.8249].iter().enumerate() {
            let raw = (v * 65536.0).round() as i32;
            profile[68 + i * 4..72 + i * 4].copy_from_slice(&raw.to_be_bytes());
        }
        profile[128..132].copy_from_slice(&1u32.to_be_bytes());
        profile[132..136].copy_from_slice(b"desc");
        profile[136..140].copy_from_slice(&144u32.to_be_bytes());
        profile[140..144].copy_from_slice(&(desc.len() as u32).to_be_bytes());
        profile[144..].copy_from_slice(&desc);
        // PNG iCCP
        let mut iccp = b"ICC\0".to_vec();
        iccp.push(0);
        // stored zlib only handles <65536
        iccp.extend(stored_zlib(&profile));
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend(png_ihdr(1, 1, 8, 2));
        png.extend(png_chunk(b"iCCP", &iccp));
        png.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0])));
        png.extend(png_chunk(b"IEND", &[]));
        let (out, _report) = crate::strip_metadata(&png, false).expect("strip");
        assert!(
            !out.windows(4).any(|w| w == b"iCCP"),
            "desc-only ICC kept by privacy strip"
        );
        let _ = icc_profile_min();
    }

    fn vp8x(flags: u8, w: u32, h: u32) -> Vec<u8> {
        let mut body = vec![0u8; 10];
        body[0] = flags;
        body[4..7].copy_from_slice(&(w - 1).to_le_bytes()[..3]);
        body[7..10].copy_from_slice(&(h - 1).to_le_bytes()[..3]);
        webp_chunk(b"VP8X", &body)
    }
    fn anmf_rect(x: u32, y: u32, w: u32, h: u32, frame_chunks: Vec<u8>) -> Vec<u8> {
        let mut body = vec![0u8; 16];
        body[0..3].copy_from_slice(&(x / 2).to_le_bytes()[..3]);
        body[3..6].copy_from_slice(&(y / 2).to_le_bytes()[..3]);
        body[6..9].copy_from_slice(&(w - 1).to_le_bytes()[..3]);
        body[9..12].copy_from_slice(&(h - 1).to_le_bytes()[..3]);
        body[12] = 100;
        body.extend(frame_chunks);
        webp_chunk(b"ANMF", &body)
    }
    fn iim(dataset: u8, data: &[u8]) -> Vec<u8> {
        let mut out = vec![0x1C, 2, dataset];
        out.extend((data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    }
    fn tiff_entries(entries: &[(u16, u16, u32, u32)], payloads: &[u8]) -> Vec<u8> {
        // entries: tag,type,count,value-or-offset (offsets precomputed by caller)
        let mut tiff = b"II*\0".to_vec();
        tiff.extend(8u32.to_le_bytes());
        tiff.extend((entries.len() as u16).to_le_bytes());
        for &(tag, typ, count, value) in entries {
            tiff.extend(tag.to_le_bytes());
            tiff.extend(typ.to_le_bytes());
            tiff.extend(count.to_le_bytes());
            if typ == 3 && count == 1 {
                tiff.extend((value as u16).to_le_bytes());
                tiff.extend(0u16.to_le_bytes());
            } else {
                tiff.extend(value.to_le_bytes());
            }
        }
        tiff.extend(0u32.to_le_bytes());
        tiff.extend_from_slice(payloads);
        tiff
    }

    #[test]
    fn jpeg_reader_gate_undefined_tables() {
        let packet = crate::hostile::seed_xmp_packet();
        let mut xmp_body = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
        xmp_body.extend_from_slice(packet.as_bytes());
        // No DQT/DHT at all: SOF/SOS reference undefined tables.
        let bad = jpeg(vec![
            seg(0xE1, &xmp_body),
            sof(0xC0, 8, &[(1, 0x11, 0)]),
            scan(&[(1, 0)], &[0x11]),
        ]);
        assert!(crate::hostile::audit_jpeg(&bad).has_errors(), "guard audit");
        assert_eq!(
            crate::xmp_metadata(&bad).title,
            None,
            "undefined-table JPEG XMP claim"
        );
        // Guard: tables defined.
        let good = jpeg(vec![
            seg(0xE1, &xmp_body),
            dqt(0),
            dht(0x00),
            dht(0x10),
            sof(0xC0, 8, &[(1, 0x11, 0)]),
            scan(&[(1, 0)], &[0x11]),
        ]);
        assert_eq!(
            crate::xmp_metadata(&good).title.as_deref(),
            Some("Harbour at dusk"),
            "guard"
        );
    }

    #[test]
    fn png_reader_gate_junk_idat() {
        let packet = crate::hostile::seed_xmp_packet();
        let mut itxt = b"XML:com.adobe.xmp\0".to_vec();
        itxt.extend([0, 0, 0, 0]);
        itxt.extend_from_slice(packet.as_bytes());
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend(png_ihdr(1, 1, 8, 2));
        png.extend(png_chunk(b"iTXt", &itxt));
        png.extend(png_chunk(b"IDAT", b"junkjunk"));
        png.extend(png_chunk(b"IEND", &[]));
        assert_eq!(crate::xmp_metadata(&png).title, None, "junk IDAT XMP claim");
    }

    #[test]
    fn jpeg_strip_truncated_icc_app2() {
        // Valid 1-chunk ICC APP2 + header-only ICC_PROFILE APP2.
        let profile = icc_profile_min();
        let mut app2 = b"ICC_PROFILE\0".to_vec();
        app2.extend([1, 1]);
        app2.extend_from_slice(&profile);
        let good = jpeg(vec![
            seg(0xE2, &app2),
            dqt(0),
            dht(0x00),
            dht(0x10),
            sof(0xC0, 8, &[(1, 0x11, 0)]),
            scan(&[(1, 0)], &[0x11]),
        ]);
        assert!(crate::color_info(&good).is_some(), "guard colour");
        let bad = jpeg(vec![
            seg(0xE2, &app2),
            seg(0xE2, b"ICC_PROFILE\0"),
            dqt(0),
            dht(0x00),
            dht(0x10),
            sof(0xC0, 8, &[(1, 0x11, 0)]),
            scan(&[(1, 0)], &[0x11]),
        ]);
        match crate::strip_metadata(&bad, false) {
            Ok((out, _)) => {
                assert!(
                    crate::color_info(&out).is_some(),
                    "strip kept truncated ICC chunk, voiding kept profile"
                );
                assert!(
                    !crate::hostile::audit_jpeg(&out).has_errors(),
                    "strip output audit"
                );
            }
            Err(_) => {}
        }
    }

    #[test]
    fn png_strip_colour_parity() {
        let cicp = png_chunk(b"cICP", &[9, 13, 0, 1]);
        let base = |extra: Vec<Vec<u8>>, depth: u8, ct: u8, idat: &[u8]| {
            let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
            png.extend(png_ihdr(1, 1, depth, ct));
            for c in extra {
                png.extend(c);
            }
            png.extend(png_chunk(b"IDAT", &stored_zlib(idat)));
            png.extend(png_chunk(b"IEND", &[]));
            png
        };
        // Duplicate cICP
        let bad = base(vec![cicp.clone(), cicp.clone()], 8, 2, &[0, 255, 0, 0]);
        assert!(
            crate::audit_image(&bad).has_errors(),
            "guard dup cICP audit"
        );
        assert!(
            crate::strip_metadata(&bad, false).is_err(),
            "strip dup cICP"
        );
        // cICP + iCCP
        let mut iccp = b"ICC\0".to_vec();
        iccp.push(0);
        iccp.extend(stored_zlib(&icc_profile_min()));
        let bad = base(
            vec![cicp.clone(), png_chunk(b"iCCP", &iccp)],
            8,
            2,
            &[0, 255, 0, 0],
        );
        assert!(
            crate::strip_metadata(&bad, false).is_err(),
            "strip cICP+iCCP"
        );
        assert!(
            crate::color::extract_icc(&bad).is_none(),
            "cICP+iCCP ICC claim"
        );
        assert!(
            crate::embed_xmp(&bad, &title_meta()).is_err(),
            "embed cICP+iCCP"
        );
        // gAMA after PLTE (palette image)
        let plte = png_chunk(b"PLTE", &[255, 0, 0, 0, 255, 0]);
        let gama = png_chunk(b"gAMA", &45455u32.to_be_bytes());
        let bad = base(vec![plte.clone(), gama], 8, 3, &[0, 0]);
        assert!(
            crate::audit_image(&bad).has_errors(),
            "guard gAMA after PLTE audit: {:?}",
            crate::audit_image(&bad).codes()
        );
        // Strip drops late colour chunks (as after IDAT):
        // the output must not keep gAMA after PLTE.
        match crate::strip_metadata(&bad, false) {
            Ok((out, _)) => assert!(
                !out.windows(4).any(|w| w == b"gAMA"),
                "strip kept gAMA after PLTE"
            ),
            Err(_) => {}
        }
        // Oversized PLTE for depth 1 (max 2 entries, 3 given)
        let plte3 = png_chunk(b"PLTE", &[255, 0, 0, 0, 255, 0, 0, 0, 255]);
        let bad = base(vec![plte3], 1, 3, &[0, 0]);
        assert!(crate::audit_image(&bad).has_errors(), "guard PLTE audit");
        assert!(
            crate::strip_metadata(&bad, false).is_err(),
            "strip oversized PLTE"
        );
        assert!(
            crate::embed_xmp(&bad, &title_meta()).is_err(),
            "embed oversized PLTE"
        );
    }

    #[test]
    fn apng_actl_after_plte_strip_embed() {
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend(png_ihdr(1, 1, 3, 8));
        // fix: ihdr(depth,color) -- rebuild properly below
        png.clear();
        png.extend([137, 80, 78, 71, 13, 10, 26, 10]);
        png.extend(png_ihdr(1, 1, 8, 3));
        png.extend(png_chunk(b"PLTE", &[255, 0, 0]));
        let mut actl = 1u32.to_be_bytes().to_vec();
        actl.extend(0u32.to_be_bytes());
        png.extend(png_chunk(b"acTL", &actl));
        let mut fctl = Vec::new();
        for v in [0u32, 1, 1, 0, 0] {
            fctl.extend(v.to_be_bytes());
        }
        fctl.extend([0, 1, 0, 10, 0, 0]);
        png.extend(png_chunk(b"fcTL", &fctl));
        png.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 0])));
        png.extend(png_chunk(b"IEND", &[]));
        assert!(
            crate::audit_image(&png).has_errors(),
            "guard audit {:?}",
            crate::audit_image(&png).codes()
        );
        assert!(
            crate::strip_metadata(&png, false).is_err(),
            "strip acTL after PLTE"
        );
        assert!(
            crate::embed_xmp(&png, &title_meta()).is_err(),
            "embed acTL after PLTE"
        );
    }

    #[test]
    fn webp_strip_embed_junk_vp8() {
        let mut chunks = vp8x(0, 1, 1);
        chunks.extend(webp_chunk(b"VP8 ", &[0]));
        let bad = webp_wrap(chunks);
        assert!(
            crate::strip_metadata(&bad, false).is_err(),
            "strip junk VP8"
        );
        assert!(
            crate::embed_xmp(&bad, &title_meta()).is_err(),
            "embed junk VP8"
        );
        // Simple huge claim already covered; VP8L junk version bits:
        let mut body = vp8l(1, 1);
        body.push(0xFF);
        let bad2 = webp_wrap(webp_chunk(b"VP8L", &body));
        let _ = bad2;
    }

    #[test]
    fn webp_anmf_writer_parity() {
        // Duplicate image sub-chunks in ANMF (strip)
        let mut chunks = vp8x(0x02, 1, 1);
        chunks.extend(webp_chunk(b"ANIM", &[0; 6]));
        let mut frame = webp_chunk(b"VP8L", &vp8l(1, 1));
        frame.extend(webp_chunk(b"VP8L", &vp8l(1, 1)));
        chunks.extend(anmf_rect(0, 0, 1, 1, frame));
        let bad = webp_wrap(chunks);
        assert!(
            crate::audit_image(&bad).has_errors(),
            "guard dup ANMF audit"
        );
        assert!(
            crate::strip_metadata(&bad, false).is_err(),
            "strip dup ANMF image"
        );
        // Frame rect escaping canvas (strip+embed)
        let mut chunks = vp8x(0x02, 1, 1);
        chunks.extend(webp_chunk(b"ANIM", &[0; 6]));
        chunks.extend(anmf_rect(
            100,
            0,
            100,
            1,
            webp_chunk(b"VP8L", &vp8l(100, 1)),
        ));
        let bad = webp_wrap(chunks);
        assert!(crate::audit_image(&bad).has_errors(), "guard escape audit");
        assert!(
            crate::strip_metadata(&bad, false).is_err(),
            "strip escaping ANMF"
        );
        assert!(
            crate::embed_xmp(&bad, &title_meta()).is_err(),
            "embed escaping ANMF"
        );
        // Still + animation (embed)
        let mut chunks = vp8x(0x02, 1, 1);
        chunks.extend(webp_chunk(b"VP8L", &vp8l(1, 1)));
        chunks.extend(webp_chunk(b"ANIM", &[0; 6]));
        chunks.extend(anmf_rect(0, 0, 1, 1, webp_chunk(b"VP8L", &vp8l(1, 1))));
        let bad = webp_wrap(chunks);
        assert!(
            crate::embed_xmp(&bad, &title_meta()).is_err(),
            "embed still+anim"
        );
        assert!(
            crate::strip_metadata(&bad, false).is_err(),
            "strip still+anim"
        );
    }

    #[test]
    fn xmp_empty_duplicate_and_rdf_ns() {
        let packet = "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
            <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" \
            xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\">\
            <rdf:Description xmp:Rating=\"\"/><rdf:Description xmp:Rating=\"5\"/>\
            </rdf:RDF></x:xmpmeta>";
        assert_eq!(
            crate::parse_xmp(packet).rating,
            None,
            "empty duplicate rating"
        );
        let packet2 = "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
            <rdf:RDF xmlns:rdf=\"urn:evil\" \
            xmlns:dc=\"http://purl.org/dc/elements/1.1/\">\
            <rdf:Description><dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">Real</rdf:li></rdf:Alt></dc:title></rdf:Description>\
            </rdf:RDF></x:xmpmeta>";
        assert_eq!(crate::parse_xmp(packet2).title, None, "evil rdf ns title");
    }

    #[test]
    fn xmp_creator_cap() {
        let mut packet = String::from(
            "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF \
             xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" \
             xmlns:dc=\"http://purl.org/dc/elements/1.1/\">\
             <rdf:Description><dc:creator><rdf:Seq>",
        );
        for i in 0..200 {
            packet.push_str(&format!("<rdf:li>{}{:04}</rdf:li>", "n".repeat(100), i));
        }
        packet.push_str("</rdf:Seq></dc:creator></rdf:Description></rdf:RDF></x:xmpmeta>");
        let start = std::time::Instant::now();
        let meta = crate::parse_xmp(&packet);
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        match &meta.creator {
            None => {}
            Some(c) => assert!(c.len() <= 512, "creator unbounded: {}", c.len()),
        }
    }

    #[test]
    fn iptc_caption_and_empty_repeatable() {
        let mut stream = iim(120, &[b'c'; 600]);
        stream.extend(iim(105, b"Harbour"));
        let meta = crate::parse_iim(&stream);
        assert!(
            meta.caption.is_none(),
            "caption silently truncated: {:?}",
            meta.caption.as_ref().map(|c| c.len())
        );
        let mut stream = iim(25, b"");
        stream.extend(iim(25, b"coast"));
        assert!(
            crate::parse_iim(&stream).keywords.is_empty(),
            "empty keyword skipped"
        );
        let mut stream = iim(80, b"   ");
        stream.extend(iim(80, b"Jane"));
        assert_eq!(
            crate::parse_iim(&stream).byline,
            None,
            "blank byline skipped"
        );
    }

    #[test]
    fn exif_duplicate_overlap_evasion() {
        // Two Make entries: first valid external, second overlapping IFD.
        let ifd_len = 2 + 2 * 12 + 4;
        let make_at = 8 + ifd_len;
        let entries = [
            (0x010Fu16, 2u16, 6u32, make_at as u32),
            (0x010F, 2, 64, 8), // offset into IFD itself
        ];
        let tiff = tiff_entries(&entries, b"Canon\0");
        let fields = crate::parse_exif_fields(&tiff);
        assert!(
            !fields.iter().any(|(_, v)| v.contains("Canon")),
            "duplicate Make evasion: {fields:?}"
        );
    }

    #[test]
    fn webp_iccp_after_anim() {
        let mut chunks = vp8x(0x20 | 0x02, 1, 1);
        chunks.extend(webp_chunk(b"ANIM", &[0; 6]));
        chunks.extend(webp_chunk(b"ICCP", &icc_profile_min()));
        chunks.extend(anmf_rect(0, 0, 1, 1, webp_chunk(b"VP8L", &vp8l(1, 1))));
        let bad = webp_wrap(chunks);
        assert!(crate::audit_image(&bad).has_errors(), "guard audit");
        assert!(crate::color_info(&bad).is_none(), "ICCP after ANIM read");
    }

    #[test]
    fn tiff_stub_all_claims() {
        // Only metadata tags, no image: XMP + IPTC + ICC + Make.
        let packet = crate::hostile::seed_xmp_packet();
        let iptc = iim(105, b"Harbour");
        let profile = icc_profile_min();
        let n = 4usize;
        let ifd_len = 2 + n * 12 + 4;
        let mut at = 8 + ifd_len;
        let xmp_at = at;
        at += packet.len();
        let iptc_at = at;
        at += iptc.len();
        let icc_at = at;
        at += profile.len();
        let make_at = at;
        let entries = [
            (700u16, 1u16, packet.len() as u32, xmp_at as u32),
            (33723, 7, iptc.len() as u32, iptc_at as u32),
            (34675, 7, profile.len() as u32, icc_at as u32),
            (0x010F, 2, 6, make_at as u32),
        ];
        let mut payloads = packet.as_bytes().to_vec();
        payloads.extend_from_slice(&iptc);
        payloads.extend_from_slice(&profile);
        payloads.extend_from_slice(b"Canon\0");
        let tiff = tiff_entries(&entries, &payloads);
        assert_eq!(crate::xmp_metadata(&tiff).title, None, "stub XMP");
        assert!(crate::iptc_metadata(&tiff).is_empty(), "stub IPTC");
        assert!(crate::color_info(&tiff).is_none(), "stub ICC");
        // EXIF field reads of a raw TIFF stay ungated by design
        // (EXIF-blob reader); only XMP/IPTC/ICC claims gate.
    }

    #[test]
    fn reader_gate_pixel_caps() {
        // WebP VP8L declaring 16384x16384 with XMP: over the audit
        // pixel cap, yet the reader reported the claim.
        let packet = crate::hostile::seed_xmp_packet();
        let mut chunks = vp8x(0x04, 16384, 16384);
        chunks.extend(webp_chunk(b"VP8L", &vp8l(16384, 16384)));
        chunks.extend(webp_chunk(b"XMP ", packet.as_bytes()));
        let bad = webp_wrap(chunks);
        assert_eq!(crate::xmp_metadata(&bad).title, None, "huge WebP XMP claim");
        // JPEG baseline 12-bit with XMP.
        let mut xmp_body = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
        xmp_body.extend_from_slice(packet.as_bytes());
        let bad = jpeg(vec![
            seg(0xE1, &xmp_body),
            dqt(0),
            dht(0x00),
            dht(0x10),
            sof(0xC0, 12, &[(1, 0x11, 0)]),
            scan(&[(1, 0)], &[0x11]),
        ]);
        assert_eq!(
            crate::xmp_metadata(&bad).title,
            None,
            "baseline-12 JPEG XMP claim"
        );
    }

    #[test]
    fn icc_mluc_gap_not_quadratic() {
        // mluc desc with 256 records whose string extents tile the
        // tag in reverse record order: the gap scan checked every
        // extent per nonzero byte.
        let records = 256usize;
        let str_len = 15_200usize; // even, UTF-16 units
        let table_end = 16 + records * 12;
        let tag_len = table_end + records * str_len;
        let total = 144 + tag_len;
        let mut profile = vec![0u8; total];
        profile[0..4].copy_from_slice(&(total as u32).to_be_bytes());
        profile[8] = 4;
        profile[12..16].copy_from_slice(b"mntr");
        profile[16..20].copy_from_slice(b"RGB ");
        profile[20..24].copy_from_slice(b"XYZ ");
        profile[36..40].copy_from_slice(b"acsp");
        for (i, v) in [0.9642f64, 1.0, 0.8249].iter().enumerate() {
            let raw = (v * 65536.0).round() as i32;
            profile[68 + i * 4..72 + i * 4].copy_from_slice(&raw.to_be_bytes());
        }
        profile[128..132].copy_from_slice(&1u32.to_be_bytes());
        profile[132..136].copy_from_slice(b"desc");
        profile[136..140].copy_from_slice(&144u32.to_be_bytes());
        profile[140..144].copy_from_slice(&(tag_len as u32).to_be_bytes());
        let tag = &mut profile[144..];
        tag[0..4].copy_from_slice(b"mluc");
        tag[8..12].copy_from_slice(&(records as u32).to_be_bytes());
        tag[12..16].copy_from_slice(&12u32.to_be_bytes());
        for i in 0..records {
            let at = 16 + i * 12;
            tag[at] = b'a' + (i / 26) as u8;
            tag[at + 1] = b'a' + (i % 26) as u8;
            tag[at + 2] = b'U';
            tag[at + 3] = b'S';
            tag[at + 4..at + 8].copy_from_slice(&(str_len as u32).to_be_bytes());
            // Reverse tiling: record 0's string is last.
            let off = table_end + (records - 1 - i) * str_len;
            tag[at + 8..at + 12].copy_from_slice(&(off as u32).to_be_bytes());
        }
        for b in &mut tag[table_end..] {
            *b = b'A';
        }
        let mut chunks = vp8x(0x20, 1, 1);
        chunks.extend(webp_chunk(b"ICCP", &profile));
        chunks.extend(webp_chunk(b"VP8L", &vp8l(1, 1)));
        let data = webp_wrap(chunks);
        let start = std::time::Instant::now();
        let _ = crate::color_info(&data);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "mluc gap scan quadratic: {:?}",
            start.elapsed()
        );
    }
}
