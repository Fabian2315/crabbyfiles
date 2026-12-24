//! Proof/depth round 19: hostile / false-ready depth.
//!
//! Round 19 seeds the proof18 candidate list (SafeIO xattr
//! loss, TIFF segment-vs-segment overlap, ICC tag bodies
//! beyond the named set) plus parity seams it exposed:
//! PNG sTER/gIFx shape and placement, iCCP after PLTE,
//! tRNS/bKGD before PLTE, sPLT frequency order, cHRM/mDCv
//! chromaticity sums, palette indices past PLTE; JPEG JFIF
//! position, Adobe transform vs component count, APP2 ICC
//! sequence shape in audit/embed; GIF graphic-control
//! consumption by plain-text blocks and LZW pixel-count /
//! index exactness; WebP metadata between ANMF frames,
//! VP8 frame-tag fields, animated alpha-flag agreement,
//! EXIF/XMP/ICCP container sub-audits; BMP V4/mask fields,
//! palette indices, V5 embedded-profile colour extraction;
//! TIFF thumbnail extents and known-tag shapes; EXIF flash
//! reserved bits and dimension disagreement; ICC lumi/
//! view/meas/meta/tech/chrm/clro bodies and header class/
//! space/PCS/flags; IPTC dataset shapes, repeatable
//! datasets and per-field length caps; XMP rating/date
//! audit; ICO/CUR hotspot/reserved/duplicate entries.
//! Each test failed against the pre-round-19 code unless
//! noted as a guard.

#[cfg(test)]
mod tests {
    // ------------------------------------------------ JPEG helpers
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
    fn sof(marker: u8, w: u16, h: u16, comps: &[(u8, u8, u8)]) -> Vec<u8> {
        let mut body = vec![8];
        body.extend(h.to_be_bytes());
        body.extend(w.to_be_bytes());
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
    fn tables() -> Vec<Vec<u8>> {
        vec![dqt(0), dht(0x00), dht(0x10)]
    }
    fn gray_jpeg(extra: Vec<Vec<u8>>) -> Vec<u8> {
        let mut parts = extra;
        parts.extend(tables());
        parts.push(sof(0xC0, 8, 8, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], &[0x11]));
        jpeg(parts)
    }
    fn title_meta() -> crate::XmpMetadata {
        crate::XmpMetadata {
            title: Some("T".into()),
            ..Default::default()
        }
    }
    fn assert_jpeg_bad(data: &[u8], what: &str) {
        assert!(
            crate::hostile::audit_jpeg(data).has_errors(),
            "audit {what}: {:?}",
            crate::hostile::audit_jpeg(data).codes()
        );
        assert!(
            crate::embed_xmp(data, &title_meta()).is_err(),
            "embed {what}"
        );
    }
    fn assert_jpeg_good(data: &[u8], what: &str) {
        assert!(
            !crate::hostile::audit_jpeg(data).has_errors(),
            "audit guard {what}: {:?}",
            crate::hostile::audit_jpeg(data).codes()
        );
        assert!(
            crate::embed_xmp(data, &title_meta()).is_ok(),
            "embed guard {what}"
        );
    }
    /// Minimal exact ICC profile: 132-byte header, no tags.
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
    fn jpeg_jfif_position_and_jfxx_without_jfif() {
        // JFIF APP0 is defined immediately after SOI; a JFIF
        // header after the coding tables (or a JFXX extension
        // with no JFIF header at all) is a shape decoders
        // resolve differently from the audit's clean verdict.
        let jfif = seg(0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
        assert_jpeg_good(&gray_jpeg(vec![jfif.clone()]), "JFIF first");
        let mut parts = vec![dqt(0), jfif.clone(), dht(0x00), dht(0x10)];
        parts.push(sof(0xC0, 8, 8, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], &[0x11]));
        assert_jpeg_bad(&jpeg(parts), "JFIF after DQT");
        let jfxx = seg(0xE0, b"JFXX\0\x13\x01\x01\x10\x20\x30");
        assert_jpeg_bad(&gray_jpeg(vec![jfxx.clone()]), "JFXX without JFIF");
        assert_jpeg_good(&gray_jpeg(vec![jfif, jfxx]), "JFIF+JFXX guard");
    }

    #[test]
    fn jpeg_adobe_transform_component_agreement() {
        // Adobe transform 1 is YCbCr (3 components), 2 is
        // YCCK (4), 0 is RGB/CMYK (3/4). A transform naming
        // a colour model the frame cannot hold recolours
        // silently in readers that trust APP14.
        let adobe = |t: u8| {
            let mut body = b"Adobe".to_vec();
            body.extend([0, 100, 0, 0, 0, 0, t]);
            seg(0xEE, &body)
        };
        let frame = |n: u8, t: u8| {
            let comps: Vec<(u8, u8, u8)> = (1..=n).map(|id| (id, 0x11, 0)).collect();
            let scan_comps: Vec<(u8, u8)> = (1..=n).map(|id| (id, 0)).collect();
            let mut parts = vec![adobe(t)];
            parts.extend(tables());
            parts.push(sof(0xC0, 8, 8, &comps));
            parts.push(scan(&scan_comps, &[0x11]));
            jpeg(parts)
        };
        assert_jpeg_bad(&frame(3, 2), "YCCK transform, 3 components");
        assert_jpeg_bad(&frame(4, 1), "YCbCr transform, 4 components");
        assert_jpeg_good(&frame(3, 1), "YCbCr guard");
        assert_jpeg_good(&frame(4, 2), "YCCK guard");
        assert_jpeg_good(&frame(3, 0), "RGB guard");
        assert_jpeg_good(&frame(4, 0), "CMYK guard");
    }

    #[test]
    fn jpeg_icc_app2_sequence_shape() {
        // APP2 ICC sequence fields: seq/count zero, seq past
        // count, a missing chunk, a duplicated seq, or two
        // totals. Strip already drops the malformed set and
        // the colour reader refuses it; audit called it
        // clean and embed carried it verbatim.
        let profile = icc_profile_min();
        let app2 = |seq: u8, count: u8, payload: &[u8]| {
            let mut body = b"ICC_PROFILE\0".to_vec();
            body.extend([seq, count]);
            body.extend_from_slice(payload);
            seg(0xE2, &body)
        };
        for (what, segs) in [
            ("seq 0", vec![app2(0, 1, &profile)]),
            ("count 0", vec![app2(1, 0, &profile)]),
            ("seq past count", vec![app2(2, 1, &profile)]),
            ("missing second chunk", vec![app2(1, 2, &profile[..66])]),
            (
                "duplicate seq",
                vec![app2(1, 2, &profile[..66]), app2(1, 2, &profile[66..])],
            ),
            (
                "two totals",
                vec![app2(1, 2, &profile[..66]), app2(2, 3, &profile[66..])],
            ),
            ("empty payload", vec![app2(1, 1, &[])]),
        ] {
            let data = gray_jpeg(segs);
            assert_jpeg_bad(&data, what);
            let stripped = crate::strip_metadata(&data, false).expect("strip drops ICC set");
            assert!(
                stripped
                    .1
                    .removed
                    .iter()
                    .any(|r| r.contains("malformed ICC")),
                "strip reports malformed ICC ({what}): {:?}",
                stripped.1.removed
            );
        }
        assert_jpeg_good(&gray_jpeg(vec![app2(1, 1, &profile)]), "ICC 1/1 guard");
        assert_jpeg_good(
            &gray_jpeg(vec![app2(2, 2, &profile[66..]), app2(1, 2, &profile[..66])]),
            "ICC 2-chunk out of order guard",
        );
    }

    // ------------------------------------------------ PNG helpers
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
    fn png_ihdr(w: u32, h: u32, color_type: u8) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend(w.to_be_bytes());
        body.extend(h.to_be_bytes());
        body.extend([8, color_type, 0, 0, 0]);
        png_chunk(b"IHDR", &body)
    }
    fn png_with(extra: Vec<Vec<u8>>, after_idat: Vec<Vec<u8>>) -> Vec<u8> {
        let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
        out.extend(png_ihdr(1, 1, 2));
        for c in extra {
            out.extend(c);
        }
        out.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0])));
        for c in after_idat {
            out.extend(c);
        }
        out.extend(png_chunk(b"IEND", &[]));
        out
    }
    fn assert_png_bad(data: &[u8], what: &str) {
        assert!(
            crate::hostile::audit_png(data).has_errors(),
            "audit {what}: {:?}",
            crate::hostile::audit_png(data).codes()
        );
        assert!(
            crate::embed_xmp(data, &title_meta()).is_err(),
            "embed {what}"
        );
    }
    fn assert_png_good(data: &[u8], what: &str) {
        assert!(
            !crate::hostile::audit_png(data).has_errors(),
            "audit guard {what}: {:?}",
            crate::hostile::audit_png(data).codes()
        );
        assert!(
            crate::embed_xmp(data, &title_meta()).is_ok(),
            "embed guard {what}"
        );
    }

    #[test]
    fn png_ster_shape_and_placement() {
        // sTER (stereo indicator): one byte, mode 0/1,
        // singleton, before IDAT. It fell through as unknown
        // ancillary: audit clean, embed carried it verbatim.
        for (what, data) in [
            ("mode 2", png_with(vec![png_chunk(b"sTER", &[2])], vec![])),
            (
                "two bytes",
                png_with(vec![png_chunk(b"sTER", &[0, 0])], vec![]),
            ),
            ("empty", png_with(vec![png_chunk(b"sTER", &[])], vec![])),
            (
                "duplicate",
                png_with(
                    vec![png_chunk(b"sTER", &[0]), png_chunk(b"sTER", &[1])],
                    vec![],
                ),
            ),
            (
                "after IDAT",
                png_with(vec![], vec![png_chunk(b"sTER", &[0])]),
            ),
        ] {
            assert_png_bad(&data, what);
        }
        assert_png_good(&png_with(vec![png_chunk(b"sTER", &[0])], vec![]), "sTER 0");
        assert_png_good(&png_with(vec![png_chunk(b"sTER", &[1])], vec![]), "sTER 1");
    }

    #[test]
    fn png_gifx_shape_and_gif_chunk_placement() {
        // gIFx: 8-byte application id + 3-byte authentication
        // code + data. The GIF-carried chunks (gIFg/gIFt/gIFx)
        // belong before IDAT; after it they describe a frame
        // that has already been read.
        let gifx = png_chunk(b"gIFx", b"APPID123abcdata");
        assert_png_good(&png_with(vec![gifx.clone()], vec![]), "gIFx guard");
        assert_png_bad(
            &png_with(vec![png_chunk(b"gIFx", b"APPID123ab")], vec![]),
            "gIFx 10 bytes",
        );
        assert_png_bad(&png_with(vec![], vec![gifx]), "gIFx after IDAT");
        assert_png_bad(
            &png_with(vec![], vec![png_chunk(b"gIFg", &[0, 0, 0, 10])]),
            "gIFg after IDAT",
        );
        let mut gift = Vec::new();
        for v in [0u32, 0, 8, 8] {
            gift.extend(v.to_be_bytes());
        }
        gift.extend([8, 8, 0, 1, 0, 0, 0, 0]);
        gift.extend(b"Hi");
        assert_png_bad(
            &png_with(vec![], vec![png_chunk(b"gIFt", &gift)]),
            "gIFt after IDAT",
        );
    }

    #[test]
    fn png_iccp_after_plte() {
        // iCCP must precede PLTE (and IDAT): after the palette
        // the colour claim arrives too late for readers that
        // stop at PLTE, yet audit/embed certified it.
        let mut iccp_body = b"P\0\0".to_vec();
        iccp_body.extend(stored_zlib(&icc_profile_min()));
        let iccp = png_chunk(b"iCCP", &iccp_body);
        let plte = png_chunk(b"PLTE", &[255, 0, 0]);
        assert_png_good(
            &png_with(vec![iccp.clone(), plte.clone()], vec![]),
            "iCCP before PLTE guard",
        );
        assert_png_bad(&png_with(vec![plte, iccp], vec![]), "iCCP after PLTE");
    }

    #[test]
    fn png_trns_bkgd_before_plte() {
        // tRNS/bKGD must follow PLTE when a palette is
        // present: before it, palette-index forms are
        // unresolvable and sample forms are ambiguous with
        // the suggested palette that follows.
        let plte = png_chunk(b"PLTE", &[255, 0, 0]);
        let trns = png_chunk(b"tRNS", &[0, 1, 0, 2, 0, 3]);
        let bkgd = png_chunk(b"bKGD", &[0, 1, 0, 2, 0, 3]);
        assert_png_good(
            &png_with(vec![plte.clone(), trns.clone()], vec![]),
            "tRNS after PLTE guard",
        );
        assert_png_good(
            &png_with(vec![plte.clone(), bkgd.clone()], vec![]),
            "bKGD after PLTE guard",
        );
        assert_png_bad(
            &png_with(vec![trns, plte.clone()], vec![]),
            "tRNS before PLTE",
        );
        assert_png_bad(&png_with(vec![bkgd, plte], vec![]), "bKGD before PLTE");
        // No palette at all stays legal.
        assert_png_good(
            &png_with(vec![png_chunk(b"tRNS", &[0, 1, 0, 2, 0, 3])], vec![]),
            "tRNS no PLTE guard",
        );
    }

    #[test]
    fn png_splt_frequency_order() {
        // sPLT entries are in decreasing frequency order;
        // an ascending palette is a shape no writer emits
        // and quantizers that trust the order misread.
        let entry = |freq: u16| {
            let mut e = vec![255, 0, 0, 255];
            e.extend(freq.to_be_bytes());
            e
        };
        let splt = |freqs: &[u16]| {
            let mut body = b"Pal\0\x08".to_vec();
            for f in freqs {
                body.extend(entry(*f));
            }
            png_chunk(b"sPLT", &body)
        };
        assert_png_good(
            &png_with(vec![splt(&[100, 50, 50, 1])], vec![]),
            "sPLT sorted",
        );
        assert_png_bad(&png_with(vec![splt(&[1, 100])], vec![]), "sPLT ascending");
        // 16-bit entries: 10 bytes, frequency last.
        let mut body = b"Pal\0\x10".to_vec();
        for freq in [1u16, 9] {
            body.extend([0u8; 8]);
            body.extend(freq.to_be_bytes());
        }
        assert_png_bad(
            &png_with(vec![png_chunk(b"sPLT", &body)], vec![]),
            "sPLT 16-bit ascending",
        );
    }

    #[test]
    fn png_chrm_mdcv_chromaticity_sums() {
        // Chromaticity pairs are x,y with x+y <= 1: a pair
        // summing past 1 is not a colour, however in-range
        // each component looks alone.
        let chrm = |pairs: [(u32, u32); 4]| {
            let mut body = Vec::new();
            for (x, y) in pairs {
                body.extend(x.to_be_bytes());
                body.extend(y.to_be_bytes());
            }
            png_chunk(b"cHRM", &body)
        };
        let good = [
            (31270, 32900),
            (64000, 33000),
            (30000, 60000),
            (15000, 6000),
        ];
        assert_png_good(&png_with(vec![chrm(good)], vec![]), "cHRM guard");
        let mut bad = good;
        bad[1] = (90000, 90000);
        assert_png_bad(&png_with(vec![chrm(bad)], vec![]), "cHRM red x+y>1");
        let mdcv = |primaries: [(u16, u16); 3]| {
            let mut body = Vec::new();
            for (x, y) in primaries {
                body.extend(x.to_be_bytes());
                body.extend(y.to_be_bytes());
            }
            body.extend(15635u16.to_be_bytes());
            body.extend(16450u16.to_be_bytes());
            body.extend(10_000_000u32.to_be_bytes());
            body.extend(50u32.to_be_bytes());
            png_chunk(b"mDCv", &body)
        };
        let prim = [(32000, 16500), (15000, 30000), (7500, 3000)];
        assert_png_good(&png_with(vec![mdcv(prim)], vec![]), "mDCv guard");
        let mut bad = prim;
        bad[0] = (40000, 40000);
        assert_png_bad(&png_with(vec![mdcv(bad)], vec![]), "mDCv red x+y>1");
    }

    #[test]
    fn png_palette_index_past_plte() {
        // A palette image whose pixels index past PLTE:
        // audit never inflated IDAT, embed's stream check
        // verified filters/rows only, so both certified a
        // file decoders refuse or render with a fallback.
        let build = |index: u8| {
            let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
            out.extend(png_ihdr(2, 1, 3));
            out.extend(png_chunk(b"PLTE", &[255, 0, 0]));
            out.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 0, index])));
            out.extend(png_chunk(b"IEND", &[]));
            out
        };
        assert_png_good(&build(0), "palette index 0 guard");
        assert_png_bad(&build(1), "palette index 1, one entry");
        assert!(
            crate::strip_metadata(&build(1), false).is_err(),
            "strip palette index past PLTE"
        );
    }

    #[test]
    fn exif_xmp_container_subaudit() {
        // EXIF/XMP payloads inside PNG/WebP/JPEG containers
        // were presence-noted only: a corrupt TIFF blob or
        // garbage XMP packet audited clean, and embed kept
        // the EXIF verbatim while replacing the XMP.
        let bad_tiff = b"ZZZZZZZZZZZZ".to_vec();
        let good_tiff = {
            let mut t = b"II*\0".to_vec();
            t.extend(8u32.to_le_bytes());
            t.extend(0u16.to_le_bytes());
            t.extend(0u32.to_le_bytes());
            t
        };
        // PNG eXIf.
        assert_png_bad(
            &png_with(vec![png_chunk(b"eXIf", &bad_tiff)], vec![]),
            "PNG eXIf bad TIFF",
        );
        assert_png_good(
            &png_with(vec![png_chunk(b"eXIf", &good_tiff)], vec![]),
            "PNG eXIf guard",
        );
        // PNG iTXt XMP garbage: audit error (embed replaces).
        let mut itxt = b"XML:com.adobe.xmp\0\0\0\0\0".to_vec();
        itxt.extend(b"not xml at all");
        let data = png_with(vec![png_chunk(b"iTXt", &itxt)], vec![]);
        assert!(
            crate::hostile::audit_png(&data).has_errors(),
            "PNG XMP garbage audit: {:?}",
            crate::hostile::audit_png(&data).codes()
        );
        // JPEG EXIF/XMP APP1.
        let mut exif_seg = b"Exif\0\0".to_vec();
        exif_seg.extend(&bad_tiff);
        assert_jpeg_bad(&gray_jpeg(vec![seg(0xE1, &exif_seg)]), "JPEG EXIF bad TIFF");
        let mut exif_seg = b"Exif\0\0".to_vec();
        exif_seg.extend(&good_tiff);
        assert_jpeg_good(&gray_jpeg(vec![seg(0xE1, &exif_seg)]), "JPEG EXIF guard");
        let mut xmp_seg = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
        xmp_seg.extend(b"not xml at all");
        let data = gray_jpeg(vec![seg(0xE1, &xmp_seg)]);
        assert!(
            crate::hostile::audit_jpeg(&data).has_errors(),
            "JPEG XMP garbage audit: {:?}",
            crate::hostile::audit_jpeg(&data).codes()
        );
    }

    // ------------------------------------------------ GIF helpers
    fn gif_lzw_codes(codes: &[(u16, u8)]) -> Vec<u8> {
        // LSB-first packing of (code, width) pairs.
        let mut out = Vec::new();
        let (mut acc, mut bits) = (0u32, 0u8);
        for &(code, width) in codes {
            acc |= (code as u32) << bits;
            bits += width;
            while bits >= 8 {
                out.push((acc & 0xFF) as u8);
                acc >>= 8;
                bits -= 8;
            }
        }
        if bits > 0 {
            out.push((acc & 0xFF) as u8);
        }
        out
    }
    fn gif_image(w: u16, h: u16, min_code: u8, stream: &[u8]) -> Vec<u8> {
        let mut out = vec![0x2C];
        out.extend(0u16.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(w.to_le_bytes());
        out.extend(h.to_le_bytes());
        out.push(0); // no local table
        out.push(min_code);
        out.push(stream.len() as u8);
        out.extend_from_slice(stream);
        out.push(0);
        out
    }
    fn gif_wrap(blocks: Vec<Vec<u8>>) -> Vec<u8> {
        // 2x1 screen, 2-entry global table.
        let mut out = b"GIF89a".to_vec();
        out.extend(2u16.to_le_bytes());
        out.extend(1u16.to_le_bytes());
        out.extend([0x80, 0, 0]);
        out.extend([0, 0, 0, 255, 255, 255]);
        for b in blocks {
            out.extend(b);
        }
        out.push(0x3B);
        out
    }
    fn gif_gce(delay: u16, trans: Option<u8>) -> Vec<u8> {
        vec![
            0x21,
            0xF9,
            4,
            if trans.is_some() { 1 } else { 0 },
            (delay & 0xFF) as u8,
            (delay >> 8) as u8,
            trans.unwrap_or(0),
            0,
        ]
    }
    fn gif_plaintext() -> Vec<u8> {
        let mut out = vec![0x21, 0x01, 12];
        out.extend(0u16.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(2u16.to_le_bytes());
        out.extend(1u16.to_le_bytes());
        out.extend([1, 1, 0, 1]);
        out.extend([2, b'H', b'i', 0]);
        out
    }

    #[test]
    fn gif_gce_consumed_by_plaintext() {
        // A graphic control extension scopes the next graphic
        // rendering block, and plain text is one: GCE +
        // plain text + GCE + image is legal (the first GCE
        // was consumed by the text), while audit/preflight
        // carried it to the image and called the second GCE
        // a duplicate. A comment does not consume it.
        let stream = gif_lzw_codes(&[(4, 3), (0, 3), (1, 3), (5, 3)]);
        let image = gif_image(2, 1, 2, &stream);
        let data = gif_wrap(vec![
            gif_gce(10, None),
            gif_plaintext(),
            gif_gce(20, None),
            image.clone(),
            gif_gce(20, None),
            image.clone(),
        ]);
        assert!(
            !crate::hostile::audit_gif(&data).has_errors(),
            "GCE/plaintext/GCE/image audit: {:?}",
            crate::hostile::audit_gif(&data).codes()
        );
        // Audit/preflight accept (proof19), but main's render
        // decoder still treats the second GCE as a duplicate
        // (plain text does not clear its pending GCE there),
        // so playback refuses: a cross-crate inconsistency
        // for the chief/reviewer, outside this crate's scope.
        // Fail-closed either way; no false-ready claim.
        assert!(
            crate::decode_animation(&data).is_none(),
            "render decoder duplicate-GCE refusal changed; revisit"
        );
        // Comment between GCE and image: still one GCE.
        let comment = vec![0x21, 0xFE, 2, b'h', b'i', 0];
        let data = gif_wrap(vec![gif_gce(10, None), comment, image.clone()]);
        assert!(
            !crate::hostile::audit_gif(&data).has_errors(),
            "GCE/comment/image guard: {:?}",
            crate::hostile::audit_gif(&data).codes()
        );
        // Two GCEs with only a comment between: duplicate.
        let comment = vec![0x21, 0xFE, 2, b'h', b'i', 0];
        let data = gif_wrap(vec![gif_gce(10, None), comment, gif_gce(20, None), image]);
        assert!(
            crate::hostile::audit_gif(&data).has_errors(),
            "GCE/comment/GCE duplicate clean"
        );
    }

    #[test]
    fn gif_lzw_pixel_count_and_index_exactness() {
        // Audit framed sub-blocks only: LZW streams producing
        // too few/too many pixels, indices past the colour
        // table, or no end-of-information code audited clean.
        let good = gif_lzw_codes(&[(4, 3), (0, 3), (1, 3), (5, 3)]);
        let data = gif_wrap(vec![gif_image(2, 1, 2, &good)]);
        assert!(
            !crate::hostile::audit_gif(&data).has_errors(),
            "GIF LZW guard: {:?}",
            crate::hostile::audit_gif(&data).codes()
        );
        for (what, codes) in [
            ("too few pixels", vec![(4, 3), (0, 3), (5, 3)]),
            (
                "too many pixels",
                vec![(4, 3), (0, 3), (1, 3), (0, 3), (5, 3)],
            ),
            ("index past table", vec![(4, 3), (3, 3), (0, 3), (5, 3)]),
            ("no EOI", vec![(4, 3), (0, 3), (1, 3)]),
            ("no clear code", vec![(0, 3), (1, 3), (5, 3)]),
            ("undefined code", vec![(4, 3), (0, 3), (7, 3), (5, 3)]),
        ] {
            let stream = gif_lzw_codes(&codes);
            let data = gif_wrap(vec![gif_image(2, 1, 2, &stream)]);
            assert!(
                crate::hostile::audit_gif(&data).has_errors(),
                "GIF LZW {what} clean: {:?}",
                crate::hostile::audit_gif(&data).codes()
            );
        }
    }

    // ------------------------------------------------ WebP helpers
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
    fn vp8l_1x1() -> Vec<u8> {
        let mut body = vec![0x2F];
        body.extend(0u32.to_le_bytes());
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
        // x=y=0, w=h=1 (stored minus one), duration 100.
        body[12] = 100;
        body.extend(frame_chunks);
        webp_chunk(b"ANMF", &body)
    }
    fn anim_webp(extra: Vec<Vec<u8>>) -> Vec<u8> {
        // VP8X animation+EXIF+XMP+ICC flags, ANIM, frames,
        // then caller extras interleaved by position marker:
        // extras are inserted between the two frames.
        let mut chunks = vp8x(0x02 | 0x08 | 0x04 | 0x20, 1, 1);
        chunks.extend(webp_chunk(b"ANIM", &[0, 0, 0, 0, 0, 0]));
        chunks.extend(anmf(webp_chunk(b"VP8L", &vp8l_1x1())));
        for e in extra {
            chunks.extend(e);
        }
        chunks.extend(anmf(webp_chunk(b"VP8L", &vp8l_1x1())));
        webp_wrap(chunks)
    }

    #[test]
    fn webp_metadata_between_anmf_frames() {
        // EXIF/XMP belong after all frames and ICCP before
        // ANIM: between ANMF frames they were accepted
        // because a frame had been seen, so readers stopping
        // at the second frame never see metadata the audit
        // certified (and embed kept it there).
        let exif = webp_chunk(b"EXIF", b"II*\0\x08\0\0\0\0\0\0\0\0\0");
        let xmp = webp_chunk(
            b"XMP ",
            b"<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF/></x:xmpmeta>",
        );
        let iccp = webp_chunk(b"ICCP", &icc_profile_min());
        for (what, extra) in [
            ("EXIF between frames", vec![exif.clone()]),
            ("XMP between frames", vec![xmp.clone()]),
            ("ICCP between frames", vec![iccp.clone()]),
        ] {
            let data = anim_webp(extra);
            assert!(
                crate::hostile::audit_webp(&data).has_errors(),
                "audit {what}: {:?}",
                crate::hostile::audit_webp(&data).codes()
            );
            assert!(
                crate::embed_xmp(&data, &title_meta()).is_err(),
                "embed {what}"
            );
        }
        // Guard: ICCP before ANIM, EXIF/XMP after frames.
        let mut chunks = vp8x(0x02 | 0x08 | 0x04 | 0x20, 1, 1);
        chunks.extend(iccp);
        chunks.extend(webp_chunk(b"ANIM", &[0, 0, 0, 0, 0, 0]));
        chunks.extend(anmf(webp_chunk(b"VP8L", &vp8l_1x1())));
        chunks.extend(anmf(webp_chunk(b"VP8L", &vp8l_1x1())));
        chunks.extend(exif);
        chunks.extend(xmp);
        let data = webp_wrap(chunks);
        assert!(
            !crate::hostile::audit_webp(&data).has_errors(),
            "animated metadata guard: {:?}",
            crate::hostile::audit_webp(&data).codes()
        );
        assert!(
            crate::embed_xmp(&data, &title_meta()).is_ok(),
            "embed animated guard"
        );
    }

    #[test]
    fn webp_vp8_frame_tag_fields() {
        // VP8 frame tag: keyframe bit, version (0..=3),
        // show_frame bit, first-partition length. A hidden
        // frame (show_frame=0), a reserved version, or a
        // partition length past the chunk audited clean on
        // magic+dims alone.
        let vp8 = |tag: u32| {
            let mut body = Vec::new();
            body.extend(tag.to_le_bytes()[..3].iter());
            body.extend([0x9D, 0x01, 0x2A]);
            body.extend(1u16.to_le_bytes());
            body.extend(1u16.to_le_bytes());
            body.extend([0u8; 8]);
            webp_wrap(webp_chunk(b"VP8 ", &body))
        };
        // tag: frame_type 0, version 0, show 1, part len 4.
        let good = (4u32 << 5) | (1 << 4);
        assert!(
            !crate::hostile::audit_webp(&vp8(good)).has_errors(),
            "VP8 guard: {:?}",
            crate::hostile::audit_webp(&vp8(good)).codes()
        );
        for (what, tag) in [
            ("show_frame 0", 4u32 << 5),
            ("version 7", (4u32 << 5) | (1 << 4) | (7 << 1)),
            ("partition past chunk", (0xFFFFFu32 << 5) | (1 << 4)),
            ("partition zero", 1u32 << 4),
        ] {
            assert!(
                crate::hostile::audit_webp(&vp8(tag)).has_errors(),
                "VP8 {what} clean"
            );
        }
    }

    #[test]
    fn webp_anim_alpha_flag_agreement() {
        // VP8X alpha flag with animated frames carrying ALPH
        // sub-chunks is legal; audit demanded a top-level
        // ALPH/VP8L and rejected it. Conversely the flag
        // clear beside frame alpha is a disagreement.
        let alph = webp_chunk(b"ALPH", &[0, 0x11]);
        let vp8_1x1 = {
            let mut body = Vec::new();
            body.extend(((4u32 << 5) | (1 << 4)).to_le_bytes()[..3].iter());
            body.extend([0x9D, 0x01, 0x2A]);
            body.extend(1u16.to_le_bytes());
            body.extend(1u16.to_le_bytes());
            body.extend([0u8; 8]);
            webp_chunk(b"VP8 ", &body)
        };
        let build = |flags: u8| {
            let mut frame = alph.clone();
            frame.extend(vp8_1x1.clone());
            let mut chunks = vp8x(flags, 1, 1);
            chunks.extend(webp_chunk(b"ANIM", &[0, 0, 0, 0, 0, 0]));
            chunks.extend(anmf(frame));
            webp_wrap(chunks)
        };
        assert!(
            !crate::hostile::audit_webp(&build(0x02 | 0x10)).has_errors(),
            "animated alpha flag guard: {:?}",
            crate::hostile::audit_webp(&build(0x02 | 0x10)).codes()
        );
        assert!(
            crate::hostile::audit_webp(&build(0x02)).has_errors(),
            "frame alpha without VP8X flag clean"
        );
    }

    #[test]
    fn webp_exif_xmp_iccp_subaudit() {
        // WebP EXIF/XMP/ICCP payloads were presence-noted
        // only (as in PNG/JPEG): garbage EXIF/XMP and a
        // non-profile ICCP audited clean and embed kept
        // EXIF/ICCP verbatim.
        let build = |flags: u8, chunk: Vec<u8>| {
            let mut chunks = vp8x(flags, 1, 1);
            if flags & 0x20 != 0 {
                chunks.extend(chunk);
                chunks.extend(webp_chunk(b"VP8L", &vp8l_1x1()));
            } else {
                chunks.extend(webp_chunk(b"VP8L", &vp8l_1x1()));
                chunks.extend(chunk);
            }
            webp_wrap(chunks)
        };
        for (what, data, embed_refuses) in [
            (
                "EXIF garbage",
                build(0x08, webp_chunk(b"EXIF", b"ZZZZZZZZZZZZ")),
                true,
            ),
            // Embed replaces XMP, so garbage XMP is an audit
            // error but not an embed refusal.
            (
                "XMP garbage",
                build(0x04, webp_chunk(b"XMP ", b"not xml")),
                false,
            ),
            (
                "ICCP garbage",
                build(0x20, webp_chunk(b"ICCP", b"garbage!")),
                true,
            ),
        ] {
            assert!(
                crate::hostile::audit_webp(&data).has_errors(),
                "audit {what}: {:?}",
                crate::hostile::audit_webp(&data).codes()
            );
            assert_eq!(
                crate::embed_xmp(&data, &title_meta()).is_err(),
                embed_refuses,
                "embed {what}"
            );
        }
        let good = build(0x20, webp_chunk(b"ICCP", &icc_profile_min()));
        assert!(
            !crate::hostile::audit_webp(&good).has_errors(),
            "ICCP guard: {:?}",
            crate::hostile::audit_webp(&good).codes()
        );
        assert!(
            crate::embed_xmp(&good, &title_meta()).is_ok(),
            "embed ICCP guard"
        );
    }

    // ------------------------------------------------ BMP helpers
    fn bmp(dib_size: u32, bpp: u16, colors_used: u32, pixels: &[u8]) -> Vec<u8> {
        let palette_entries = if bpp <= 8 {
            if colors_used == 0 {
                1usize << bpp
            } else {
                colors_used as usize
            }
        } else {
            0
        };
        let pixel_offset = 14 + dib_size as usize + palette_entries * 4;
        let mut out = vec![0u8; pixel_offset];
        out[0..2].copy_from_slice(b"BM");
        let total = pixel_offset + pixels.len();
        out[2..6].copy_from_slice(&(total as u32).to_le_bytes());
        out[10..14].copy_from_slice(&(pixel_offset as u32).to_le_bytes());
        out[14..18].copy_from_slice(&dib_size.to_le_bytes());
        out[18..22].copy_from_slice(&2i32.to_le_bytes()); // width
        out[22..26].copy_from_slice(&1i32.to_le_bytes()); // height
        out[26..28].copy_from_slice(&1u16.to_le_bytes()); // planes
        out[28..30].copy_from_slice(&bpp.to_le_bytes());
        out[34..38].copy_from_slice(&(pixels.len() as u32).to_le_bytes());
        out[46..50].copy_from_slice(&colors_used.to_le_bytes());
        out.extend_from_slice(pixels);
        out
    }

    #[test]
    fn bmp_v4_and_mask_fields() {
        // V4 (108-byte) headers carry CSType/endpoints/gamma
        // like V5, and 52/56-byte headers carry bitfield
        // masks that are only meaningful under BI_BITFIELDS:
        // garbage there audited clean because only V5 fields
        // were examined and compression 0 skipped masks.
        let good = bmp(108, 24, 0, &[0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(
            !crate::hostile::audit_bmp(&good).has_errors(),
            "V4 zero guard: {:?}",
            crate::hostile::audit_bmp(&good).codes()
        );
        let mut bad = good.clone();
        bad[14 + 56..14 + 60].copy_from_slice(b"JUNK");
        assert!(
            crate::hostile::audit_bmp(&bad).has_errors(),
            "V4 CSType JUNK clean"
        );
        let mut bad = good.clone();
        // Gamma red negative (signed fixed point).
        bad[14 + 96..14 + 100].copy_from_slice(&(-1i32).to_le_bytes());
        assert!(
            crate::hostile::audit_bmp(&bad).has_errors(),
            "V4 negative gamma clean"
        );
        for dib in [52u32, 56] {
            let mut data = bmp(dib, 24, 0, &[0, 0, 0, 0, 0, 0, 0, 0]);
            // Red mask nonzero under BI_RGB.
            data[14 + 40..14 + 44].copy_from_slice(&0x00FF_0000u32.to_le_bytes());
            assert!(
                crate::hostile::audit_bmp(&data).has_errors(),
                "DIB{dib} masks under BI_RGB clean"
            );
            let data = bmp(dib, 24, 0, &[0, 0, 0, 0, 0, 0, 0, 0]);
            assert!(
                !crate::hostile::audit_bmp(&data).has_errors(),
                "DIB{dib} zero-mask guard: {:?}",
                crate::hostile::audit_bmp(&data).codes()
            );
        }
    }

    #[test]
    fn bmp_palette_index_past_colors_used() {
        // Indexed pixels past the declared palette: audit
        // checked palette geometry, never the indices.
        let good = bmp(40, 8, 2, &[0, 1, 0, 0]);
        assert!(
            !crate::hostile::audit_bmp(&good).has_errors(),
            "BMP palette guard: {:?}",
            crate::hostile::audit_bmp(&good).codes()
        );
        let bad = bmp(40, 8, 2, &[0, 5, 0, 0]);
        assert!(
            crate::hostile::audit_bmp(&bad).has_errors(),
            "BMP index 5 of 2 clean"
        );
        // 4bpp: nibble index 3 with 2 colours.
        let bad = bmp(40, 4, 2, &[0x03, 0, 0, 0]);
        assert!(
            crate::hostile::audit_bmp(&bad).has_errors(),
            "BMP 4bpp index 3 of 2 clean"
        );
        let good = bmp(40, 4, 2, &[0x01, 0, 0, 0]);
        assert!(
            !crate::hostile::audit_bmp(&good).has_errors(),
            "BMP 4bpp guard: {:?}",
            crate::hostile::audit_bmp(&good).codes()
        );
    }

    #[test]
    fn bmp_v5_embedded_icc_colour_info() {
        // A V5 MBED profile is embedded colour data the
        // audit validates, but colour extraction ignored BMP
        // entirely: the viewer reported no profile (sRGB
        // passthrough) for a file declaring one. LINK names
        // an external file and must not be extracted.
        let profile = icc_profile_min();
        let build = |cstype: &[u8; 4]| {
            let mut data = bmp(124, 24, 0, &[0, 0, 0, 0, 0, 0, 0, 0]);
            // Move pixels after the profile: rebuild layout.
            let pixel_offset = 14 + 124 + profile.len();
            data.truncate(14 + 124);
            data.extend_from_slice(&profile);
            data.extend([0u8; 8]);
            let total = data.len() as u32;
            data[2..6].copy_from_slice(&total.to_le_bytes());
            data[10..14].copy_from_slice(&(pixel_offset as u32).to_le_bytes());
            data[14 + 56..14 + 60].copy_from_slice(cstype);
            // bV5ProfileData is relative to the DIB start.
            data[14 + 112..14 + 116].copy_from_slice(&124u32.to_le_bytes());
            data[14 + 116..14 + 120].copy_from_slice(&(profile.len() as u32).to_le_bytes());
            data
        };
        let embedded = build(b"MBED");
        assert!(
            !crate::hostile::audit_bmp(&embedded).has_errors(),
            "V5 MBED audit guard: {:?}",
            crate::hostile::audit_bmp(&embedded).codes()
        );
        let info = crate::color_info(&embedded).expect("BMP MBED profile reported");
        assert_eq!(info.source, "BMP V5 profile");
        let linked = build(b"LINK");
        assert!(
            crate::color_info(&linked).is_none(),
            "LINK external profile extracted as embedded"
        );
    }

    // ------------------------------------------------ TIFF helpers
    fn tiff_ifd(entries: &[(u16, u16, u32, u32)], next: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend((entries.len() as u16).to_le_bytes());
        for &(tag, typ, count, value) in entries {
            out.extend(tag.to_le_bytes());
            out.extend(typ.to_le_bytes());
            out.extend(count.to_le_bytes());
            out.extend(value.to_le_bytes());
        }
        out.extend(next.to_le_bytes());
        out
    }
    fn tiff(entries: &[(u16, u16, u32, u32)]) -> Vec<u8> {
        let mut out = b"II*\0".to_vec();
        out.extend(8u32.to_le_bytes());
        out.extend(tiff_ifd(entries, 0));
        out
    }

    #[test]
    fn tiff_segment_partial_overlap() {
        // Proof18 candidate: pixel segments were checked
        // against directories and values, never each other.
        // Partially overlapping strips (or strip vs tile)
        // decode the same bytes as two different row ranges.
        // An exactly repeated segment is the deliberate
        // dedup form and stays legal (guard).
        let build = |offsets: [u32; 2], counts: [u32; 2]| {
            // 8x2 gray, two strips of one row each; offset and
            // byte-count arrays live after the IFD.
            let entries = [
                (256, 4, 1, 8),
                (257, 4, 1, 2),
                (258, 3, 1, 8),
                (259, 3, 1, 1),
                (262, 3, 1, 1),
                (273, 4, 2, 0),
                (277, 3, 1, 1),
                (278, 4, 1, 1),
                (279, 4, 2, 0),
            ];
            let ifd_len = tiff_ifd(&entries, 0).len();
            let arrays_at = 8 + ifd_len;
            let strip_at = arrays_at + 16;
            let mut entries = entries;
            entries[5].3 = arrays_at as u32;
            entries[8].3 = (arrays_at + 8) as u32;
            let mut out = b"II*\0".to_vec();
            out.extend(8u32.to_le_bytes());
            out.extend(tiff_ifd(&entries, 0));
            for o in offsets {
                out.extend((strip_at as u32 + o).to_le_bytes());
            }
            for c in counts {
                out.extend(c.to_le_bytes());
            }
            out.extend([7u8; 16]);
            out
        };
        assert!(
            !crate::hostile::audit_tiff(&build([0, 8], [8, 8])).has_errors(),
            "disjoint strips guard: {:?}",
            crate::hostile::audit_tiff(&build([0, 8], [8, 8])).codes()
        );
        assert!(
            crate::hostile::audit_tiff(&build([0, 4], [8, 8])).has_errors(),
            "partially overlapping strips clean"
        );
        assert!(
            crate::hostile::audit_tiff(&build([0, 0], [8, 4])).has_errors(),
            "contained strip with different count clean"
        );
    }

    #[test]
    fn tiff_exif_thumbnail_extent() {
        // JPEGInterchangeFormat/Length (513/514) name a byte
        // extent like a strip, but only strip/tile extents
        // were cross-checked: a thumbnail over the IFD, past
        // EOF, or not a JPEG at all audited clean.
        let build = |thumb_at: u32, thumb_len: u32, tail: &[u8]| {
            let entries = [(513, 4, 1, thumb_at), (514, 4, 1, thumb_len)];
            let mut out = tiff(&entries);
            out.extend_from_slice(tail);
            out
        };
        let ifd_end = 8 + tiff_ifd(&[(513, 4, 1, 0), (514, 4, 1, 0)], 0).len();
        let jpeg_thumb = [0xFF, 0xD8, 0xFF, 0xD9];
        // Proof22: thumbnail is sub-audited as JPEG;
        // SOI+EOI with no frame/scan is not clean.
        assert!(
            crate::hostile::audit_exif_tiff(&build(ifd_end as u32, 4, &jpeg_thumb)).has_errors(),
            "empty JPEG thumbnail clean"
        );
        for (what, data) in [
            ("past EOF", build(ifd_end as u32, 100, &jpeg_thumb)),
            ("over IFD", build(8, 4, &jpeg_thumb)),
            ("not a JPEG", build(ifd_end as u32, 4, b"junk")),
            ("zero length", build(ifd_end as u32, 0, &jpeg_thumb)),
            ("offset without length tag", {
                let mut out = tiff(&[(513, 4, 1, ifd_end as u32)]);
                out.extend(jpeg_thumb);
                out
            }),
        ] {
            assert!(
                crate::hostile::audit_exif_tiff(&data).has_errors(),
                "thumbnail {what} clean"
            );
        }
    }

    #[test]
    fn tiff_known_tag_shapes() {
        // Known tags with impossible shapes in a metadata
        // IFD (no image claim, so no decoder backstop):
        // orientation typed LONG (value read as SHORT),
        // invalid DateTime, zero-denominator resolution,
        // undefined ResolutionUnit, forged ExifVersion.
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("orientation LONG", tiff(&[(274, 4, 1, 1)])),
            ("orientation count 2", tiff(&[(274, 3, 2, 0x0001_0001)])),
            ("resolution unit 9", tiff(&[(296, 3, 1, 9)])),
            ("resolution unit LONG", tiff(&[(296, 4, 1, 2)])),
            ("exif version junk", tiff(&[(36864, 7, 4, 0x5858_5858)])),
            ("exif version ASCII", tiff(&[(36864, 2, 5, 0)])),
        ];
        for (what, data) in cases {
            assert!(
                crate::hostile::audit_exif_tiff(&data).has_errors(),
                "{what} clean: {:?}",
                crate::hostile::audit_exif_tiff(&data).codes()
            );
        }
        // DateTime / XResolution with external values.
        let build = |tag: u16, typ: u16, count: u32, value: &[u8]| {
            let ifd_len = tiff_ifd(&[(tag, typ, count, 0)], 0).len();
            let at = 8 + ifd_len;
            let mut out = tiff(&[(tag, typ, count, at as u32)]);
            out.extend_from_slice(value);
            out
        };
        assert!(
            crate::hostile::audit_exif_tiff(&build(306, 2, 20, b"2026:13:40 25:61:61\0"))
                .has_errors(),
            "invalid DateTime clean"
        );
        assert!(
            !crate::hostile::audit_exif_tiff(&build(306, 2, 20, b"2026:12:22 10:00:00\0"))
                .has_errors(),
            "DateTime guard"
        );
        let mut rational = Vec::new();
        rational.extend(72u32.to_le_bytes());
        rational.extend(0u32.to_le_bytes());
        assert!(
            crate::hostile::audit_exif_tiff(&build(282, 5, 1, &rational)).has_errors(),
            "zero-denominator XResolution clean"
        );
        let mut rational = Vec::new();
        rational.extend(0u32.to_le_bytes());
        rational.extend(1u32.to_le_bytes());
        assert!(
            crate::hostile::audit_exif_tiff(&build(282, 5, 1, &rational)).has_errors(),
            "zero XResolution clean"
        );
        assert!(
            !crate::hostile::audit_exif_tiff(&tiff(&[(274, 3, 1, 1), (296, 3, 1, 2)])).has_errors(),
            "known-tag guard"
        );
    }

    #[test]
    fn exif_flash_reserved_and_dimension_disagreement() {
        // Flash bits past bit 6 are reserved: 0xFFFF reported
        // "Fired" as fact. EXIF pixel dimensions disagreeing
        // with the JPEG frame were likewise reported as the
        // image's dimensions.
        let build = |flash: u32, width: u32| {
            // IFD0 -> ExifIFD with Flash/width/height.
            let ifd0_len = tiff_ifd(&[(34665, 4, 1, 0)], 0).len();
            let exif_at = 8 + ifd0_len;
            let mut blob = b"II*\0".to_vec();
            blob.extend(8u32.to_le_bytes());
            blob.extend(tiff_ifd(&[(34665, 4, 1, exif_at as u32)], 0));
            blob.extend(tiff_ifd(
                &[(37385, 3, 1, flash), (40962, 4, 1, width), (40963, 4, 1, 8)],
                0,
            ));
            let mut seg_body = b"Exif\0\0".to_vec();
            seg_body.extend(blob);
            gray_jpeg(vec![seg(0xE1, &seg_body)])
        };
        let fields = crate::parse_exif_fields(&build(0x0001, 8));
        assert!(
            fields.iter().any(|(l, v)| l == "Flash" && v == "Fired"),
            "flash guard: {fields:?}"
        );
        assert!(
            fields.iter().any(|(l, v)| l == "EXIF width" && v == "8"),
            "width guard: {fields:?}"
        );
        let fields = crate::parse_exif_fields(&build(0xFFFF, 8));
        assert!(
            !fields.iter().any(|(l, _)| l == "Flash"),
            "reserved flash bits reported: {fields:?}"
        );
        let fields = crate::parse_exif_fields(&build(0x0001, 999));
        assert!(
            !fields.iter().any(|(l, _)| l == "EXIF width"),
            "disagreeing EXIF width reported: {fields:?}"
        );
    }

    // ------------------------------------------------ ICC helpers
    fn icc_jpeg(tags: Vec<(&[u8; 4], Vec<u8>)>) -> Vec<u8> {
        icc_jpeg_header(tags, &[])
    }
    fn icc_jpeg_header(tags: Vec<(&[u8; 4], Vec<u8>)>, header_edits: &[(usize, &[u8])]) -> Vec<u8> {
        let header = 128usize;
        let table = 4 + tags.len() * 12;
        let mut profile = vec![0u8; header + table];
        profile[8] = 4;
        profile[12..16].copy_from_slice(b"mntr");
        profile[16..20].copy_from_slice(b"RGB ");
        profile[20..24].copy_from_slice(b"XYZ ");
        profile[36..40].copy_from_slice(b"acsp");
        for (i, v) in [0.9642f64, 1.0, 0.8249].iter().enumerate() {
            let raw = (v * 65536.0).round() as i32;
            profile[68 + i * 4..72 + i * 4].copy_from_slice(&raw.to_be_bytes());
        }
        profile[128..132].copy_from_slice(&(tags.len() as u32).to_be_bytes());
        for (i, (sig, body)) in tags.iter().enumerate() {
            let off = profile.len();
            let entry = 132 + i * 12;
            profile[entry..entry + 4].copy_from_slice(*sig);
            profile[entry + 4..entry + 8].copy_from_slice(&(off as u32).to_be_bytes());
            profile[entry + 8..entry + 12].copy_from_slice(&(body.len() as u32).to_be_bytes());
            profile.extend_from_slice(body);
            while profile.len() % 4 != 0 {
                profile.push(0);
            }
        }
        for (at, bytes) in header_edits {
            profile[*at..*at + bytes.len()].copy_from_slice(bytes);
        }
        let size = profile.len() as u32;
        profile[0..4].copy_from_slice(&size.to_be_bytes());
        let mut app2 = b"ICC_PROFILE\0".to_vec();
        app2.extend([1, 1]);
        app2.extend_from_slice(&profile);
        gray_jpeg(vec![seg(0xE2, &app2)])
    }
    fn icc_desc(desc: &str) -> Vec<u8> {
        let mut body = b"desc".to_vec();
        body.extend([0; 4]);
        body.extend(((desc.len() + 1) as u32).to_be_bytes());
        body.extend(desc.as_bytes());
        body.push(0);
        body
    }
    fn mft1() -> Vec<u8> {
        let mut body = b"mft1".to_vec();
        body.extend([0; 4]);
        body.extend([3, 3, 2, 0]);
        for r in 0..3 {
            for c in 0..3 {
                let v: i32 = if r == c { 65536 } else { 0 };
                body.extend(v.to_be_bytes());
            }
        }
        for _ in 0..3 {
            body.extend(0u8..=255);
        }
        body.extend([128u8; 24]);
        for _ in 0..3 {
            body.extend(0u8..=255);
        }
        body
    }
    fn xyz_body(x: f64, y: f64, z: f64) -> Vec<u8> {
        let mut body = b"XYZ ".to_vec();
        body.extend([0; 4]);
        for v in [x, y, z] {
            body.extend(((v * 65536.0).round() as i32).to_be_bytes());
        }
        body
    }
    fn conversion(data: &[u8]) -> Option<crate::Conversion> {
        crate::color_info(data).map(|c| c.conversion)
    }
    fn assert_icc_not_converted(tags: Vec<(&[u8; 4], Vec<u8>)>, what: &str) {
        assert_eq!(
            conversion(&icc_jpeg(tags)),
            Some(crate::Conversion::NotConverted),
            "{what} converted"
        );
    }
    fn icc_base() -> Vec<(&'static [u8; 4], Vec<u8>)> {
        vec![(b"desc", icc_desc("Test")), (b"A2B0", mft1())]
    }

    #[test]
    fn icc_lumi_view_meas_bodies() {
        // Proof18 candidate: named tag bodies beyond the
        // wtpt/bkpt/chad/cprt set. lumi is XYZ with Y>0,
        // view/meas are fixed 36-byte structures with enum
        // fields; garbage beside a valid LUT converted.
        let mut tags = icc_base();
        tags.push((b"lumi", xyz_body(0.0, 80.0, 0.0)));
        assert_eq!(
            conversion(&icc_jpeg(tags)),
            Some(crate::Conversion::ConvertedToSrgb),
            "lumi guard"
        );
        for (what, sig, body) in [
            ("lumi Y=0", b"lumi" as &[u8; 4], xyz_body(0.0, 0.0, 0.0)),
            ("lumi wrong type", b"lumi", b"junkjunkjunkjunkjunk".to_vec()),
            ("view short", b"view", b"view".to_vec()),
            ("meas short", b"meas", b"meas".to_vec()),
        ] {
            let mut tags = icc_base();
            tags.push((sig, body));
            assert_icc_not_converted(tags, what);
        }
        // view: sig, reserved, illuminant XYZ, surround XYZ,
        // illuminant type (0..=8).
        let view = |illum_type: u32| {
            let mut body = b"view".to_vec();
            body.extend([0; 4]);
            for v in [0.9642f64, 1.0, 0.8249, 0.2, 0.2, 0.17] {
                body.extend(((v * 65536.0).round() as i32).to_be_bytes());
            }
            body.extend(illum_type.to_be_bytes());
            body
        };
        let mut tags = icc_base();
        tags.push((b"view", view(1)));
        assert_eq!(
            conversion(&icc_jpeg(tags)),
            Some(crate::Conversion::ConvertedToSrgb),
            "view guard"
        );
        let mut tags = icc_base();
        tags.push((b"view", view(99)));
        assert_icc_not_converted(tags, "view illuminant type 99");
        // meas: sig, reserved, standard observer (0..=2),
        // backing XYZ, geometry (0..=2), flare, illuminant.
        let meas = |observer: u32, geometry: u32| {
            let mut body = b"meas".to_vec();
            body.extend([0; 4]);
            body.extend(observer.to_be_bytes());
            for v in [0.9642f64, 1.0, 0.8249] {
                body.extend(((v * 65536.0).round() as i32).to_be_bytes());
            }
            body.extend(geometry.to_be_bytes());
            body.extend(0i32.to_be_bytes());
            body.extend(1u32.to_be_bytes());
            body
        };
        let mut tags = icc_base();
        tags.push((b"meas", meas(1, 1)));
        assert_eq!(
            conversion(&icc_jpeg(tags)),
            Some(crate::Conversion::ConvertedToSrgb),
            "meas guard"
        );
        let mut tags = icc_base();
        tags.push((b"meas", meas(99, 1)));
        assert_icc_not_converted(tags, "meas observer 99");
        let mut tags = icc_base();
        tags.push((b"meas", meas(1, 99)));
        assert_icc_not_converted(tags, "meas geometry 99");
    }

    #[test]
    fn icc_meta_tech_chrm_clro_bodies() {
        // meta is a dictType, tech a signatureType naming a
        // known technology, chrm a chromaticityType, clro a
        // colorantOrderType whose count matches its bytes.
        for (what, sig, body) in [
            ("meta junk", b"meta" as &[u8; 4], b"junkjunkjunk".to_vec()),
            ("tech junk", b"tech", b"junkjunkjunk".to_vec()),
            ("tech unknown", b"tech", {
                let mut b = b"sig ".to_vec();
                b.extend([0; 4]);
                b.extend(b"zzzz");
                b
            }),
            ("chrm junk", b"chrm", b"junkjunkjunk".to_vec()),
            ("clro count mismatch", b"clro", {
                let mut b = b"clro".to_vec();
                b.extend([0; 4]);
                b.extend(4u32.to_be_bytes());
                b.extend([0, 1]);
                b
            }),
            ("targ junk", b"targ", b"junkjunk".to_vec()),
        ] {
            let mut tags = icc_base();
            tags.push((sig, body));
            assert_icc_not_converted(tags, what);
        }
        // Guards: tech 'CRT ', clro 3 colorants, targ text,
        // chrm with 3 channels of xy pairs.
        let mut tech = b"sig ".to_vec();
        tech.extend([0; 4]);
        tech.extend(b"CRT ");
        let mut clro = b"clro".to_vec();
        clro.extend([0; 4]);
        clro.extend(3u32.to_be_bytes());
        clro.extend([0, 1, 2, 0]);
        let mut targ = b"text".to_vec();
        targ.extend([0; 4]);
        targ.extend(b"target\0");
        let mut chrm = b"chrm".to_vec();
        chrm.extend([0; 4]);
        chrm.extend(3u16.to_be_bytes());
        chrm.extend(0u16.to_be_bytes());
        for v in [0.64f64, 0.33, 0.30, 0.60, 0.15, 0.06] {
            chrm.extend(((v * 65536.0).round() as u32).to_be_bytes());
        }
        let mut tags = icc_base();
        tags.push((b"tech", tech));
        tags.push((b"clro", clro));
        tags.push((b"targ", targ));
        tags.push((b"chrm", chrm));
        assert_eq!(
            conversion(&icc_jpeg(tags)),
            Some(crate::Conversion::ConvertedToSrgb),
            "tech/clro/targ/chrm guard"
        );
    }

    #[test]
    fn icc_header_class_space_pcs_flags() {
        // Header class/space/PCS combinations and reserved
        // flag/attribute bits: a monitor profile claiming a
        // CMYK data space, a PCS that is neither XYZ nor
        // Lab, or reserved flag bits set converted anyway.
        let good = icc_jpeg(icc_base());
        assert_eq!(
            conversion(&good),
            Some(crate::Conversion::ConvertedToSrgb),
            "header guard"
        );
        for (what, edits) in [
            ("CMYK space", vec![(16usize, b"CMYK".as_slice())]),
            ("PCS RGB", vec![(20, b"RGB ".as_slice())]),
            ("unknown class", vec![(12, b"zzzz".as_slice())]),
            ("flags reserved", vec![(44, [0, 0, 0, 4].as_slice())]),
            ("attributes reserved", vec![(56, [0, 0, 0, 1].as_slice())]),
            ("platform junk", vec![(40, [1, 2, 3, 4].as_slice())]),
        ] {
            let data = icc_jpeg_header(icc_base(), &edits);
            assert_eq!(
                conversion(&data),
                Some(crate::Conversion::NotConverted),
                "{what} converted"
            );
        }
    }

    // ------------------------------------------------ IPTC / XMP
    fn iptc_dataset(record: u8, dataset: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![0x1C, record, dataset];
        out.extend((value.len() as u16).to_be_bytes());
        out.extend_from_slice(value);
        out
    }

    #[test]
    fn iptc_dataset_shapes() {
        // Known datasets have fixed shapes: urgency is one
        // digit 0..=8, category 3 chars, time-created
        // HHMMSS±HHMM, country code 3 chars, orientation
        // P/L/S, release/expiration dates and times real.
        for (what, stream) in [
            ("urgency 9", iptc_dataset(2, 10, b"9")),
            ("urgency text", iptc_dataset(2, 10, b"high")),
            ("category long", iptc_dataset(2, 15, b"TOOLONG")),
            ("time created junk", iptc_dataset(2, 60, b"999999+9999")),
            ("time created short", iptc_dataset(2, 60, b"120000")),
            ("release date bad", iptc_dataset(2, 30, b"20261301")),
            ("release time bad", iptc_dataset(2, 35, b"246060+0000")),
            ("country code long", iptc_dataset(2, 100, b"USAA")),
            ("orientation X", iptc_dataset(2, 131, b"X")),
            ("unknown record", iptc_dataset(4, 5, b"Head")),
            ("envelope version junk", iptc_dataset(1, 0, b"xx")),
            // Multibyte char crossing byte 6 of an 11-byte time
            // value: bad shape, never a slicing panic
            // (chief/Glint cross-review blocker on #1000).
            (
                "release time multibyte",
                iptc_dataset(2, 35, "12345\u{e9}1234".as_bytes()),
            ),
            (
                "expiration time multibyte",
                iptc_dataset(2, 38, "12345\u{e9}1234".as_bytes()),
            ),
            (
                "time created multibyte",
                iptc_dataset(2, 60, "12345\u{e9}1234".as_bytes()),
            ),
            (
                "time created multibyte tail",
                iptc_dataset(2, 60, "120000+00\u{e9}".as_bytes()),
            ),
        ] {
            assert!(
                crate::hostile::audit_iptc_stream(&stream).has_errors(),
                "IPTC {what} clean: {:?}",
                crate::hostile::audit_iptc_stream(&stream).codes()
            );
        }
        let mut good = iptc_dataset(2, 10, b"5");
        good.extend(iptc_dataset(2, 15, b"SPO"));
        good.extend(iptc_dataset(2, 60, b"120000+0000"));
        good.extend(iptc_dataset(2, 100, b"USA"));
        good.extend(iptc_dataset(2, 131, b"P"));
        assert!(
            !crate::hostile::audit_iptc_stream(&good).has_errors(),
            "IPTC shape guard: {:?}",
            crate::hostile::audit_iptc_stream(&good).codes()
        );
    }

    #[test]
    fn iptc_repeatable_datasets() {
        // Supplemental categories, bylines, byline titles and
        // contacts repeat legitimately: audit called the
        // second an ambiguous duplicate and the reader voided
        // the byline.
        let mut stream = iptc_dataset(2, 20, b"One");
        stream.extend(iptc_dataset(2, 20, b"Two"));
        stream.extend(iptc_dataset(2, 80, b"Alice"));
        stream.extend(iptc_dataset(2, 80, b"Bob"));
        stream.extend(iptc_dataset(2, 118, b"a@example.com"));
        stream.extend(iptc_dataset(2, 118, b"b@example.com"));
        assert!(
            !crate::hostile::audit_iptc_stream(&stream).has_errors(),
            "repeatable datasets audit: {:?}",
            crate::hostile::audit_iptc_stream(&stream).codes()
        );
        let meta = crate::parse_iim(&stream);
        let byline = meta.byline.expect("byline reported");
        assert!(
            byline.contains("Alice") && byline.contains("Bob"),
            "both bylines reported: {byline}"
        );
    }

    #[test]
    fn iptc_field_length_caps() {
        // Per-dataset maxima (object name 64, city 32,
        // caption 2000, headline 256): oversized fields were
        // truncated by the reader into partial-as-complete
        // values and audited clean under the 8192 cap.
        for (what, dataset, len) in [
            ("object name", 5u8, 100usize),
            ("city", 90, 40),
            ("caption", 120, 2100),
            ("headline", 105, 300),
            ("byline", 80, 40),
            ("credit", 110, 40),
            ("copyright", 116, 200),
            ("country", 101, 100),
        ] {
            let stream = iptc_dataset(2, dataset, &vec![b'A'; len]);
            assert!(
                crate::hostile::audit_iptc_stream(&stream).has_errors(),
                "IPTC {what} {len} bytes clean"
            );
        }
        let stream = iptc_dataset(2, 5, &vec![b'A'; 100]);
        assert_eq!(
            crate::parse_iim(&stream).headline,
            None,
            "oversized object name truncated into headline"
        );
        let stream = iptc_dataset(2, 90, &vec![b'A'; 40]);
        assert_eq!(
            crate::parse_iim(&stream).city,
            None,
            "oversized city truncated"
        );
    }

    #[test]
    fn xmp_audit_rating_and_dates() {
        // The audit doc promised a rating in range; rating 9,
        // a fractional rating, an invalid CreateDate, a
        // ModifyDate before CreateDate, and duplicate ratings
        // all audited clean while the reader voided them.
        let packet = |inner: &str| {
            format!(
                "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF><rdf:Description {inner}/></rdf:RDF></x:xmpmeta>"
            )
        };
        for (what, xml) in [
            ("rating 9", packet("xmp:Rating=\"9\"")),
            ("rating -2", packet("xmp:Rating=\"-2\"")),
            ("rating fractional", packet("xmp:Rating=\"4.5\"")),
            ("create date invalid", packet("xmp:CreateDate=\"2026-13-40\"")),
            (
                "modify before create",
                packet(
                    "xmp:CreateDate=\"2026-12-22T10:00:00Z\" xmp:ModifyDate=\"2026-12-21T10:00:00Z\"",
                ),
            ),
            (
                "duplicate rating",
                packet("xmp:Rating=\"3\" xmp:Rating=\"4\""),
            ),
        ] {
            assert!(
                crate::hostile::audit_xmp_packet(&xml).has_errors(),
                "XMP {what} clean: {:?}",
                crate::hostile::audit_xmp_packet(&xml).codes()
            );
        }
        let good = packet(
            "xmp:Rating=\"4\" xmp:CreateDate=\"2026-12-22T10:00:00Z\" xmp:ModifyDate=\"2026-12-22T11:00:00Z\"",
        );
        assert!(
            !crate::hostile::audit_xmp_packet(&good).has_errors(),
            "XMP rating/date guard: {:?}",
            crate::hostile::audit_xmp_packet(&good).codes()
        );
    }

    // ------------------------------------------------ ICO / CUR
    #[test]
    fn ico_cur_hotspot_reserved_and_duplicates() {
        // CUR hotspot must lie inside the cursor, directory
        // reserved/color-count bytes must agree with the
        // entry, and two entries claiming the same size/depth
        // are ambiguous. All audited clean (entry-overlap was
        // warning-only).
        let png = png_with(vec![], vec![]);
        let build = |kind: u16, entries: &[(u8, u8, u8, u8, u16, u16)]| {
            // entries: w,h,colors,reserved,planes/hotspotX,bpp/hotspotY
            let mut out = vec![0, 0];
            out.extend(kind.to_le_bytes());
            out.extend((entries.len() as u16).to_le_bytes());
            let dir_end = 6 + entries.len() * 16;
            for (i, &(w, h, colors, reserved, a, b)) in entries.iter().enumerate() {
                out.extend([w, h, colors, reserved]);
                out.extend(a.to_le_bytes());
                out.extend(b.to_le_bytes());
                out.extend((png.len() as u32).to_le_bytes());
                out.extend(((dir_end + i * png.len()) as u32).to_le_bytes());
            }
            for _ in entries {
                out.extend(&png);
            }
            out
        };
        assert!(
            !crate::hostile::audit_ico(&build(1, &[(1, 1, 0, 0, 0, 24)])).has_errors(),
            "ICO guard"
        );
        assert!(
            !crate::hostile::audit_ico(&build(2, &[(1, 1, 0, 0, 0, 0)])).has_errors(),
            "CUR guard"
        );
        for (what, data) in [
            ("CUR hotspot outside", build(2, &[(1, 1, 0, 0, 5, 0)])),
            ("entry reserved nonzero", build(1, &[(1, 1, 0, 9, 0, 24)])),
            ("color count at 24bpp", build(1, &[(1, 1, 16, 0, 0, 24)])),
            (
                "duplicate size entries",
                build(1, &[(1, 1, 0, 0, 0, 24), (1, 1, 0, 0, 0, 24)]),
            ),
        ] {
            assert!(
                crate::hostile::audit_ico(&data).has_errors(),
                "ICO {what} clean: {:?}",
                crate::hostile::audit_ico(&data).codes()
            );
        }
    }

    // ------------------------------------------------ SafeIO
    #[cfg(target_os = "linux")]
    #[test]
    fn safeio_xattr_not_lost_silently() {
        // Atomic replace renamed a fresh temp over the file:
        // user xattrs (and ACLs) vanished while save reported
        // success. They must be carried over or the save
        // refused with the original intact.
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        extern "C" {
            fn setxattr(
                path: *const u8,
                name: *const u8,
                value: *const u8,
                size: usize,
                flags: i32,
            ) -> i32;
            fn getxattr(path: *const u8, name: *const u8, value: *mut u8, size: usize) -> isize;
        }
        let dir = std::env::temp_dir().join(format!("crabby-proof19-xattr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("prefs.txt");
        std::fs::write(&path, "a=1\n").unwrap();
        let cpath = CString::new(path.as_os_str().as_bytes()).unwrap();
        let name = CString::new("user.crabby-test").unwrap();
        let value = b"keep-me";
        let rc = unsafe {
            setxattr(
                cpath.as_ptr() as *const u8,
                name.as_ptr() as *const u8,
                value.as_ptr(),
                value.len(),
                0,
            )
        };
        if rc != 0 {
            // Filesystem without user xattrs: nothing to prove.
            std::fs::remove_dir_all(&dir).ok();
            return;
        }
        crate::safeio::write_prefs_atomic(&path, "a=2\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "a=2\n");
        let mut buf = [0u8; 32];
        let n = unsafe {
            getxattr(
                cpath.as_ptr() as *const u8,
                name.as_ptr() as *const u8,
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        assert_eq!(
            &buf[..n.max(0) as usize],
            value,
            "user xattr lost on atomic replace"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
