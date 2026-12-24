//! Proof/depth round 24: hostile / false-ready depth.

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
    fn jpeg_tail() -> Vec<Vec<u8>> {
        vec![
            dqt(0),
            dht(0x00),
            dht(0x10),
            sof(0xC0, 8, &[(1, 0x11, 0)]),
            scan(&[(1, 0)], &[0x11]),
        ]
    }
    fn title_meta() -> crate::XmpMetadata {
        crate::XmpMetadata {
            title: Some("T".into()),
            ..Default::default()
        }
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
    fn png_wrap(chunks: Vec<Vec<u8>>) -> Vec<u8> {
        let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
        for c in chunks {
            out.extend(c);
        }
        out.extend(png_chunk(b"IEND", &[]));
        out
    }
    fn rgb_png(extra_before_idat: Vec<Vec<u8>>, extra_after_idat: Vec<Vec<u8>>) -> Vec<u8> {
        let mut chunks = vec![png_ihdr(1, 1, 8, 2)];
        chunks.extend(extra_before_idat);
        chunks.push(png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0])));
        chunks.extend(extra_after_idat);
        png_wrap(chunks)
    }
    fn palette_png(after_plte: Vec<Vec<u8>>) -> Vec<u8> {
        let mut chunks = vec![png_ihdr(1, 1, 8, 3), png_chunk(b"PLTE", &[255, 0, 0])];
        chunks.extend(after_plte);
        chunks.push(png_chunk(b"IDAT", &stored_zlib(&[0, 0])));
        png_wrap(chunks)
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
    fn vp8x(flags: u8, w: u32, h: u32) -> Vec<u8> {
        let mut body = vec![0u8; 10];
        body[0] = flags;
        body[4..7].copy_from_slice(&(w - 1).to_le_bytes()[..3]);
        body[7..10].copy_from_slice(&(h - 1).to_le_bytes()[..3]);
        webp_chunk(b"VP8X", &body)
    }
    fn anmf(frame_chunks: Vec<u8>) -> Vec<u8> {
        let mut body = vec![0u8; 16];
        body[12] = 100;
        body.extend(frame_chunks);
        webp_chunk(b"ANMF", &body)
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
    fn packet(descriptions: &str) -> String {
        format!(
            "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
             <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" \
             xmlns:dc=\"http://purl.org/dc/elements/1.1/\" \
             xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\">\
             {descriptions}</rdf:RDF></x:xmpmeta>"
        )
    }
    fn title_packet(title: &str) -> String {
        packet(&format!(
            "<rdf:Description><dc:title><rdf:Alt>\
             <rdf:li xml:lang=\"x-default\">{title}</rdf:li>\
             </rdf:Alt></dc:title></rdf:Description>"
        ))
    }

    #[test]
    fn jpeg_icc_empty_chunk_in_set() {
        // Seq 1/2 carries the whole exact profile; seq 2/2
        // is empty. Audit/strip/embed all reject an empty
        // ICC chunk; the colour reader must not claim it.
        let profile = icc_profile_min();
        let mut app2 = b"ICC_PROFILE\0".to_vec();
        app2.extend([1, 2]);
        app2.extend_from_slice(&profile);
        let mut empty = b"ICC_PROFILE\0".to_vec();
        empty.extend([2, 2]);
        let mut parts = vec![seg(0xE2, &app2), seg(0xE2, &empty)];
        parts.extend(jpeg_tail());
        let bad = jpeg(parts);
        assert!(crate::hostile::audit_jpeg(&bad).has_errors(), "guard audit");
        assert!(
            crate::color_info(&bad).is_none(),
            "empty ICC chunk claimed: {:?}",
            crate::color_info(&bad).map(|i| i.name)
        );
        // Guard: the same profile as a single 1/1 chunk.
        let mut app2 = b"ICC_PROFILE\0".to_vec();
        app2.extend([1, 1]);
        app2.extend_from_slice(&profile);
        let mut parts = vec![seg(0xE2, &app2)];
        parts.extend(jpeg_tail());
        assert!(crate::color_info(&jpeg(parts)).is_some(), "guard colour");
    }

    #[test]
    fn xmp_self_closing_empty_duplicate() {
        // A self-closing element is a stated empty value,
        // exactly like <tag></tag> and attr="": it must
        // void a valued sibling, not hide beside it.
        let p = packet(
            "<rdf:Description xmp:Rating=\"5\"/><rdf:Description><xmp:Rating/></rdf:Description>",
        );
        assert_eq!(crate::parse_xmp(&p).rating, None, "self-closing rating");
        let p = packet(
            "<rdf:Description><dc:title><rdf:Alt>\
             <rdf:li xml:lang=\"x-default\">Real</rdf:li></rdf:Alt></dc:title>\
             <dc:title/></rdf:Description>",
        );
        assert_eq!(crate::parse_xmp(&p).title, None, "self-closing title");
        let p = packet(
            "<rdf:Description xmp:Label=\"Red\"/><rdf:Description><xmp:Label/></rdf:Description>",
        );
        assert_eq!(crate::parse_xmp(&p).label, None, "self-closing label");
        // Guard: valued forms alone still read.
        let p = packet("<rdf:Description xmp:Rating=\"5\"/>");
        assert_eq!(crate::parse_xmp(&p).rating, Some(5), "guard rating");
    }

    #[test]
    fn xmp_empty_li_entries() {
        // Empty/self-closing rdf:li entries are stated
        // empty values: an empty x-default disagrees with
        // a valued alternative, an empty keyword/creator
        // voids the repeatable field (IPTC precedent).
        for empty_li in [
            "<rdf:li xml:lang=\"x-default\"/>",
            "<rdf:li xml:lang=\"x-default\"></rdf:li>",
            "<rdf:li xml:lang=\"x-default\">   </rdf:li>",
        ] {
            let p = packet(&format!(
                "<rdf:Description><dc:title><rdf:Alt>\
                 <rdf:li xml:lang=\"en\">Real</rdf:li>{empty_li}\
                 </rdf:Alt></dc:title></rdf:Description>"
            ));
            assert_eq!(
                crate::parse_xmp(&p).title,
                None,
                "empty x-default li {empty_li}"
            );
        }
        let p = packet(
            "<rdf:Description><dc:subject><rdf:Bag>\
             <rdf:li>coast</rdf:li><rdf:li/></rdf:Bag></dc:subject></rdf:Description>",
        );
        assert!(
            crate::parse_xmp(&p).keywords.is_empty(),
            "empty keyword li: {:?}",
            crate::parse_xmp(&p).keywords
        );
        let p = packet(
            "<rdf:Description><dc:subject><rdf:Bag><rdf:li>coast</rdf:li></rdf:Bag>\
             </dc:subject><dc:subject/></rdf:Description>",
        );
        assert!(
            crate::parse_xmp(&p).keywords.is_empty(),
            "empty subject duplicate: {:?}",
            crate::parse_xmp(&p).keywords
        );
        let p = packet(
            "<rdf:Description><dc:creator><rdf:Seq>\
             <rdf:li>Jane</rdf:li><rdf:li></rdf:li></rdf:Seq></dc:creator></rdf:Description>",
        );
        assert_eq!(crate::parse_xmp(&p).creator, None, "empty creator li");
        // Guards.
        let p = packet(
            "<rdf:Description><dc:subject><rdf:Bag><rdf:li>coast</rdf:li></rdf:Bag>\
             </dc:subject></rdf:Description>",
        );
        assert_eq!(
            crate::parse_xmp(&p).keywords,
            vec!["coast"],
            "guard keywords"
        );
    }

    #[test]
    fn png_embed_strip_colour_after_plte() {
        // Colour chunks after PLTE are audit errors; strip
        // drops them and embed must refuse to certify them
        // (embed only checked iCCP placement).
        let chrm: Vec<u8> = [31270u32, 32900, 64000, 33000, 30000, 60000, 15000, 6000]
            .iter()
            .flat_map(|v| v.to_be_bytes())
            .collect();
        let mdcv: Vec<u8> = {
            let mut body = Vec::new();
            for v in [15635u16, 16450, 32000, 16500, 15000, 30000, 7500, 3000] {
                body.extend(v.to_be_bytes());
            }
            body.extend(10_000_000u32.to_be_bytes());
            body.extend(50u32.to_be_bytes());
            body
        };
        let cases: Vec<(&[u8; 4], Vec<u8>)> = vec![
            (b"gAMA", 45455u32.to_be_bytes().to_vec()),
            (b"cHRM", chrm),
            (b"sRGB", vec![0]),
            (b"sBIT", vec![8]),
            (b"cICP", vec![1, 13, 0, 1]),
            (b"mDCv", mdcv),
            (b"cLLI", {
                let mut b = 1000u32.to_be_bytes().to_vec();
                b.extend(400u32.to_be_bytes());
                b
            }),
        ];
        for (kind, body) in cases {
            let png = palette_png(vec![png_chunk(kind, &body)]);
            assert!(
                crate::audit_image(&png).has_errors(),
                "guard audit {}",
                String::from_utf8_lossy(kind)
            );
            assert!(
                crate::embed_xmp(&png, &title_meta()).is_err(),
                "embed kept {} after PLTE",
                String::from_utf8_lossy(kind)
            );
            let (out, _) = crate::strip_metadata(&png, false).unwrap_or_else(|e| {
                panic!("strip {} after PLTE: {e}", String::from_utf8_lossy(kind))
            });
            assert!(
                !out.windows(4).any(|w| w == kind),
                "strip kept {} after PLTE",
                String::from_utf8_lossy(kind)
            );
        }
    }

    #[test]
    fn png_embed_strip_ancillary_after_idat() {
        // mDCv/cLLI (and sPLT/oFFs/pCAL/sCAL) after IDAT:
        // audit errors, so embed refuses and strip drops
        // instead of certifying/keeping them.
        let mdcv: Vec<u8> = {
            let mut body = Vec::new();
            for v in [15635u16, 16450, 32000, 16500, 15000, 30000, 7500, 3000] {
                body.extend(v.to_be_bytes());
            }
            body.extend(10_000_000u32.to_be_bytes());
            body.extend(50u32.to_be_bytes());
            body
        };
        let cases: Vec<(&[u8; 4], Vec<u8>)> = vec![
            (b"mDCv", mdcv),
            (b"cLLI", {
                let mut b = 1000u32.to_be_bytes().to_vec();
                b.extend(400u32.to_be_bytes());
                b
            }),
        ];
        for (kind, body) in cases {
            let png = rgb_png(vec![], vec![png_chunk(kind, &body)]);
            assert!(
                crate::audit_image(&png).has_errors(),
                "guard audit {} after IDAT",
                String::from_utf8_lossy(kind)
            );
            assert!(
                crate::embed_xmp(&png, &title_meta()).is_err(),
                "embed kept {} after IDAT",
                String::from_utf8_lossy(kind)
            );
            let (out, _) = crate::strip_metadata(&png, false)
                .unwrap_or_else(|e| panic!("strip {}: {e}", String::from_utf8_lossy(kind)));
            assert!(
                !out.windows(4).any(|w| w == kind),
                "strip kept {} after IDAT",
                String::from_utf8_lossy(kind)
            );
        }
    }

    #[test]
    fn png_cicp_reader_claim() {
        // The cICP colour claim must only attach to a chunk
        // strip would keep: valid enums, before PLTE/IDAT,
        // CRC intact. Anything else is malformed, never a
        // primaries/transfer claim.
        let claim_ok =
            |png: &[u8]| crate::color_info(png).is_none_or(|i| i.name.contains("malformed"));
        let bad_enum = rgb_png(vec![png_chunk(b"cICP", &[99, 99, 99, 1])], vec![]);
        assert!(
            crate::audit_image(&bad_enum).has_errors(),
            "guard audit enum"
        );
        assert!(claim_ok(&bad_enum), "invalid cICP enums claimed");
        let late = palette_png(vec![png_chunk(b"cICP", &[9, 16, 0, 1])]);
        assert!(claim_ok(&late), "cICP after PLTE claimed");
        let mut bad_crc_chunk = png_chunk(b"cICP", &[9, 16, 0, 1]);
        let last = bad_crc_chunk.len() - 1;
        bad_crc_chunk[last] ^= 0xFF;
        let bad_crc = rgb_png(vec![bad_crc_chunk], vec![]);
        assert!(claim_ok(&bad_crc), "CRC-bad cICP claimed");
        // Guard: valid non-sRGB cICP before IDAT is claimed.
        let good = rgb_png(vec![png_chunk(b"cICP", &[9, 16, 0, 1])], vec![]);
        let info = crate::color_info(&good).expect("guard cICP claim");
        assert!(
            info.name.contains("primaries 9"),
            "guard name {}",
            info.name
        );
    }

    #[test]
    fn webp_anim_after_anmf() {
        // ANIM must precede the ANMF frames; strip/embed
        // preserved the reversed order audit rejects.
        let mut chunks = vp8x(0x02, 1, 1);
        chunks.extend(anmf(webp_chunk(b"VP8L", &vp8l(1, 1))));
        chunks.extend(webp_chunk(b"ANIM", &[0; 6]));
        let bad = webp_wrap(chunks);
        assert!(crate::audit_image(&bad).has_errors(), "guard audit");
        assert!(
            crate::strip_metadata(&bad, false).is_err(),
            "strip ANIM after ANMF"
        );
        assert!(
            crate::embed_xmp(&bad, &title_meta()).is_err(),
            "embed ANIM after ANMF"
        );
        // Guard: ANIM before ANMF strips/embeds cleanly.
        let mut chunks = vp8x(0x02, 1, 1);
        chunks.extend(webp_chunk(b"ANIM", &[0; 6]));
        chunks.extend(anmf(webp_chunk(b"VP8L", &vp8l(1, 1))));
        let good = webp_wrap(chunks);
        assert!(crate::strip_metadata(&good, false).is_ok(), "guard strip");
        assert!(
            crate::embed_xmp(&good, &title_meta()).is_ok(),
            "guard embed"
        );
    }

    fn exif_blob_with_xmp(packet_text: &str) -> Vec<u8> {
        // TIFF blob: image geometry + strip + tag 700 XMP.
        let entries = 5usize;
        let payload_at = 8 + 2 + entries * 12 + 4;
        let strip_at = payload_at;
        let xmp_at = strip_at + 4;
        let mut tiff = b"II*\0".to_vec();
        tiff.extend(8u32.to_le_bytes());
        tiff.extend((entries as u16).to_le_bytes());
        let entry = |tiff: &mut Vec<u8>, tag: u16, typ: u16, count: u32, value: u32| {
            tiff.extend(tag.to_le_bytes());
            tiff.extend(typ.to_le_bytes());
            tiff.extend(count.to_le_bytes());
            tiff.extend(value.to_le_bytes());
        };
        entry(&mut tiff, 256, 4, 1, 1);
        entry(&mut tiff, 257, 4, 1, 1);
        entry(&mut tiff, 273, 4, 1, strip_at as u32);
        entry(&mut tiff, 279, 4, 1, 4);
        entry(&mut tiff, 700, 1, packet_text.len() as u32, xmp_at as u32);
        tiff.extend(0u32.to_le_bytes());
        tiff.extend([255, 0, 0, 255]);
        tiff.extend_from_slice(packet_text.as_bytes());
        tiff
    }

    #[test]
    fn xmp_in_exif_blob() {
        // Tag 700 inside the EXIF TIFF blob is an XMP
        // carrier like IPTC tags 33723/34377 already are:
        // read it, void on disagreement with APP1, and
        // embed must not preserve it beside a new packet.
        let secret = title_packet("Secret");
        let mut exif_body = b"Exif\0\0".to_vec();
        exif_body.extend(exif_blob_with_xmp(&secret));
        let mut parts = vec![seg(0xE1, &exif_body)];
        parts.extend(jpeg_tail());
        let only_exif = jpeg(parts);
        assert_eq!(
            crate::xmp_metadata(&only_exif).title.as_deref(),
            Some("Secret"),
            "EXIF-blob XMP invisible"
        );
        assert!(
            crate::embed_xmp(&only_exif, &title_meta()).is_err(),
            "embed preserved hidden EXIF XMP beside new packet"
        );
        // APP1 packet disagreeing with the EXIF carrier:
        // ambiguous, not first-wins.
        let mut xmp_body = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
        xmp_body.extend(title_packet("Public").as_bytes());
        let mut parts = vec![seg(0xE1, &xmp_body), seg(0xE1, &exif_body)];
        parts.extend(jpeg_tail());
        let both = jpeg(parts);
        assert_eq!(
            crate::xmp_metadata(&both).title,
            None,
            "APP1 vs EXIF XMP disagreement claimed"
        );
    }

    #[test]
    fn tiff_gate_long8_and_duplicate_geometry() {
        // BigTIFF LONG8 geometry is legal and the decoder
        // reads it; the metadata gate must claim the image.
        let packet_text = title_packet("Big");
        let entries = 5usize;
        let payload_at = 16 + 8 + entries * 20 + 8;
        let strip_at = payload_at as u64;
        let xmp_at = strip_at + 4;
        let mut tiff = b"II+\0".to_vec();
        tiff.extend(8u16.to_le_bytes());
        tiff.extend(0u16.to_le_bytes());
        tiff.extend(16u64.to_le_bytes());
        tiff.extend((entries as u64).to_le_bytes());
        let entry = |tiff: &mut Vec<u8>, tag: u16, typ: u16, count: u64, value: u64| {
            tiff.extend(tag.to_le_bytes());
            tiff.extend(typ.to_le_bytes());
            tiff.extend(count.to_le_bytes());
            tiff.extend(value.to_le_bytes());
        };
        entry(&mut tiff, 256, 16, 1, 1);
        entry(&mut tiff, 257, 16, 1, 1);
        entry(&mut tiff, 273, 16, 1, strip_at);
        entry(&mut tiff, 279, 16, 1, 4);
        entry(&mut tiff, 700, 1, packet_text.len() as u64, xmp_at);
        tiff.extend(0u64.to_le_bytes());
        tiff.extend([255, 0, 0, 255]);
        tiff.extend_from_slice(packet_text.as_bytes());
        assert_eq!(
            crate::xmp_metadata(&tiff).title.as_deref(),
            Some("Big"),
            "BigTIFF LONG8 geometry gate"
        );
        // Duplicate geometry tags are ambiguous (entry
        // order must not decide): no metadata claim.
        let packet_text = title_packet("Dup");
        let entries = 6usize;
        let payload_at = 8 + 2 + entries * 12 + 4;
        let strip_at = payload_at as u32;
        let xmp_at = strip_at + 4;
        let mut tiff = b"II*\0".to_vec();
        tiff.extend(8u32.to_le_bytes());
        tiff.extend((entries as u16).to_le_bytes());
        let entry = |tiff: &mut Vec<u8>, tag: u16, typ: u16, count: u32, value: u32| {
            tiff.extend(tag.to_le_bytes());
            tiff.extend(typ.to_le_bytes());
            tiff.extend(count.to_le_bytes());
            tiff.extend(value.to_le_bytes());
        };
        entry(&mut tiff, 256, 4, 1, 0);
        entry(&mut tiff, 256, 4, 1, 1);
        entry(&mut tiff, 257, 4, 1, 1);
        entry(&mut tiff, 273, 4, 1, strip_at);
        entry(&mut tiff, 279, 4, 1, 4);
        entry(&mut tiff, 700, 1, packet_text.len() as u32, xmp_at);
        tiff.extend(0u32.to_le_bytes());
        tiff.extend([255, 0, 0, 255]);
        tiff.extend_from_slice(packet_text.as_bytes());
        assert_eq!(
            crate::xmp_metadata(&tiff).title,
            None,
            "duplicate width gate claimed"
        );
    }

    #[test]
    fn xmp_field_over_cap_voids() {
        // Fields past the 512-char cap void instead of
        // truncating (IPTC caption / creator precedent):
        // truncation manufactured agreement between values
        // differing only past the cap, and a read->embed
        // round-trip silently rewrote the field.
        let at_cap = "A".repeat(512);
        assert_eq!(
            crate::parse_xmp(&title_packet(&at_cap)).title.as_deref(),
            Some(at_cap.as_str()),
            "guard at-cap title"
        );
        let over = format!("{}X", "A".repeat(512));
        assert_eq!(
            crate::parse_xmp(&title_packet(&over)).title,
            None,
            "over-cap title truncated"
        );
        let p = packet(&format!(
            "<rdf:Description><dc:title><rdf:Alt>\
             <rdf:li xml:lang=\"x-default\">{}X</rdf:li>\
             <rdf:li xml:lang=\"x-default\">{}Y</rdf:li>\
             </rdf:Alt></dc:title></rdf:Description>",
            "A".repeat(512),
            "A".repeat(512)
        ));
        assert_eq!(
            crate::parse_xmp(&p).title,
            None,
            "truncation manufactured title agreement"
        );
        let p = packet(&format!(
            "<rdf:Description><dc:subject><rdf:Bag>\
             <rdf:li>coast</rdf:li><rdf:li>{}</rdf:li>\
             </rdf:Bag></dc:subject></rdf:Description>",
            "k".repeat(600)
        ));
        assert!(
            crate::parse_xmp(&p).keywords.is_empty(),
            "over-cap keyword truncated/deduped: {:?}",
            crate::parse_xmp(&p)
                .keywords
                .iter()
                .map(|k| k.len())
                .collect::<Vec<_>>()
        );
    }
}
