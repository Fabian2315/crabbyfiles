//! Proof/depth round 15: hostile / false-ready depth.
//!
//! Round 15 seeds the seams rounds 1-14 left: strip/embed
//! JPEG table-definedness parity with audit (the proof14
//! candidate), DAC/Huffman process mismatch, incomplete
//! scan coverage and unused tables kept by strip, spectral
//! rules by process, empty JPEG scans, DRI/DNL/DAC audit
//! grammar, PNG ancillary length/value rules, APNG frames
//! without fdAT, WebP VP8/VP8L header accounting (still
//! and ANMF), GIF background/GCE/disposal, BMP V5
//! gap/trailing/fields, PCX unused palette/padding, TIFF
//! metadata-first pages, absent byte-count tails, BigTIFF
//! offset overflow, JPEGTables splicing, atomic-write
//! hardlinks, XMP keyword scan caps, legacy Photoshop
//! IPTC carrier, IPTC record version, EXIF values
//! overlapping other IFDs, unparseable A2B0 with matrix
//! fallback, unaccounted ICC gap bytes, inexact ICC tag
//! bodies / disagreeing desc records, junk locale shapes,
//! luma_percentile infinities, preserved-line examination
//! caps, recents huge-path encoding, gallery raw vs
//! effective index and forged cap, shuffle-bag shrink,
//! direct gaussian_blur identity, edit-history identity
//! steps, forged duplicate keeper/distance, and library
//! insert identity after duplicate paths.
//! Each test failed against the pre-round-15 code unless
//! noted as a guard.

#[cfg(test)]
mod tests {
    use render::Image;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof15-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn seg(marker: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0xFF, marker];
        out.extend(((body.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }
    fn dqt(id: u8, v: u8) -> Vec<u8> {
        let mut body = vec![id];
        body.extend([v; 64]);
        seg(0xDB, &body)
    }
    fn dht(id: u8) -> Vec<u8> {
        let mut body = vec![id, 1];
        body.extend([0u8; 15]);
        body.push(0);
        seg(0xC4, &body)
    }
    fn sof(marker: u8, comps: &[(u8, u8, u8)]) -> Vec<u8> {
        let mut body = vec![8, 0, 1, 0, 1, comps.len() as u8];
        for &(id, sampling, q) in comps {
            body.extend([id, sampling, q]);
        }
        seg(marker, &body)
    }
    fn sos(comps: &[(u8, u8)], ss: u8, se: u8, ah_al: u8) -> Vec<u8> {
        let mut body = vec![comps.len() as u8];
        for &(id, sel) in comps {
            body.extend([id, sel]);
        }
        body.extend([ss, se, ah_al]);
        seg(0xDA, &body)
    }
    fn jpeg(parts: Vec<Vec<u8>>) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        for p in parts {
            out.extend(p);
        }
        out.push(0x11);
        out.extend([0xFF, 0xD9]);
        out
    }
    fn good_jpeg() -> Vec<u8> {
        jpeg(vec![
            dqt(0, 16),
            dht(0x00),
            dht(0x10),
            sof(0xC0, &[(1, 0x11, 0)]),
            sos(&[(1, 0x00)], 0, 63, 0),
        ])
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
        let mut out = Vec::new();
        out.extend((body.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        let mut crc_input = kind.to_vec();
        crc_input.extend_from_slice(body);
        out.extend(crate::hostile::crc32(&crc_input).to_be_bytes());
        out
    }
    fn png_ihdr(w: u32, h: u32, bit_depth: u8, color_type: u8) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend(w.to_be_bytes());
        body.extend(h.to_be_bytes());
        body.extend([bit_depth, color_type, 0, 0, 0]);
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
    fn png_rgba(before: Vec<Vec<u8>>) -> Vec<u8> {
        let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
        out.extend(png_ihdr(1, 1, 8, 6));
        for c in before {
            out.extend(c);
        }
        out.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0, 255])));
        out.extend(png_chunk(b"IEND", b""));
        out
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
    fn vp8x(flags: u8, w_minus1: u32, h_minus1: u32) -> Vec<u8> {
        let mut body = vec![flags, 0, 0, 0];
        body.extend(&w_minus1.to_le_bytes()[..3]);
        body.extend(&h_minus1.to_le_bytes()[..3]);
        webp_chunk(b"VP8X", &body)
    }
    /// Minimal VP8 keyframe header declaring w x h.
    fn vp8_header(w: u16, h: u16) -> Vec<u8> {
        let mut body = vec![0, 0, 0, 0x9D, 0x01, 0x2A];
        body.extend(w.to_le_bytes());
        body.extend(h.to_le_bytes());
        body
    }
    /// VP8L header declaring w x h (14-bit minus-one fields).
    fn vp8l_header(w: u32, h: u32) -> Vec<u8> {
        let bits = (w - 1) | ((h - 1) << 14);
        let mut body = vec![0x2F];
        body.extend(bits.to_le_bytes());
        body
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

    // ------------------------------------------------ JPEG coding parity

    #[test]
    fn strip_embed_jpeg_table_definedness() {
        let good = good_jpeg();
        assert!(crate::strip_metadata(&good, false).is_ok(), "guard strip");
        assert!(
            crate::embed_xmp(&good, &title_meta()).is_ok(),
            "guard embed"
        );
        // Undefined DQT / DHT: audit errors (proof14),
        // strip/embed certified.
        let no_dqt = jpeg(vec![
            dht(0),
            dht(0x10),
            sof(0xC0, &[(1, 0x11, 0)]),
            sos(&[(1, 0)], 0, 63, 0),
        ]);
        assert_strip_embed_err(&no_dqt, "undefined DQT");
        let no_dht = jpeg(vec![
            dqt(0, 16),
            sof(0xC0, &[(1, 0x11, 0)]),
            sos(&[(1, 0)], 0, 63, 0),
        ]);
        assert_strip_embed_err(&no_dht, "undefined DHT");
        // Redefined with different values.
        let redef = jpeg(vec![
            dqt(0, 16),
            dqt(0, 8),
            dht(0),
            dht(0x10),
            sof(0xC0, &[(1, 0x11, 0)]),
            sos(&[(1, 0)], 0, 63, 0),
        ]);
        assert_strip_embed_err(&redef, "redefined DQT");
        // Tables only after the scan serve no scan.
        let mut late = vec![0xFF, 0xD8];
        late.extend(sof(0xC0, &[(1, 0x11, 0)]));
        late.extend(sos(&[(1, 0)], 0, 63, 0));
        late.push(0x11);
        late.extend(dqt(0, 16));
        late.extend(dht(0));
        late.extend(dht(0x10));
        late.extend([0xFF, 0xD9]);
        assert_strip_embed_err(&late, "late tables");
    }

    #[test]
    fn jpeg_dac_huffman_process_mismatch() {
        // Baseline Huffman SOF0 + DAC, no DHT: DAC
        // suppressed audit's undefined-Huffman errors and
        // strip/embed certified undefined tables.
        let dac_huffman = jpeg(vec![
            dqt(0, 16),
            seg(0xCC, &[0x00, 0x00, 0x10, 0x00]),
            sof(0xC0, &[(1, 0x11, 0)]),
            sos(&[(1, 0)], 0, 63, 0),
        ]);
        assert!(
            crate::audit_image(&dac_huffman).has_errors(),
            "DAC satisfied Huffman scan in audit"
        );
        assert_strip_embed_err(&dac_huffman, "DAC in Huffman process");
        // Arithmetic SOF9 with DHT but no DAC.
        let arith_no_dac = jpeg(vec![
            dqt(0, 16),
            dht(0),
            dht(0x10),
            sof(0xC9, &[(1, 0x11, 0)]),
            sos(&[(1, 0)], 0, 63, 0),
        ]);
        assert!(
            crate::audit_image(&arith_no_dac).has_errors(),
            "arithmetic without DAC clean"
        );
        assert_strip_embed_err(&arith_no_dac, "arithmetic without DAC");
        // Guard: arithmetic with DAC for both selectors.
        let arith = jpeg(vec![
            dqt(0, 16),
            seg(0xCC, &[0x00, 0x00, 0x10, 0x00]),
            sof(0xC9, &[(1, 0x11, 0)]),
            sos(&[(1, 0)], 0, 63, 0),
        ]);
        assert!(
            !crate::audit_image(&arith).has_errors(),
            "arithmetic guard audit: {:?}",
            crate::audit_image(&arith)
        );
        assert!(crate::strip_metadata(&arith, false).is_ok(), "arith strip");
    }

    #[test]
    fn jpeg_incomplete_scan_and_unused_tables() {
        // Baseline 3-component frame, scan covers one.
        let partial = jpeg(vec![
            dqt(0, 16),
            dht(0),
            dht(0x10),
            sof(0xC0, &[(1, 0x11, 0), (2, 0x11, 0), (3, 0x11, 0)]),
            sos(&[(1, 0)], 0, 63, 0),
        ]);
        assert!(
            crate::audit_image(&partial).has_errors(),
            "partial baseline scan clean"
        );
        assert_strip_embed_err(&partial, "partial baseline scan");
        // Unreferenced tables are unaccounted payload a
        // privacy strip carried verbatim.
        let unused = jpeg(vec![
            dqt(0, 16),
            dqt(3, 0x53),
            dht(0),
            dht(0x10),
            dht(0x13),
            sof(0xC0, &[(1, 0x11, 0)]),
            sos(&[(1, 0)], 0, 63, 0),
        ]);
        assert_strip_embed_err(&unused, "unused tables");
    }

    #[test]
    fn jpeg_spectral_process_rules() {
        // Baseline requires Ss=0, Se=63, Ah/Al=0.
        let spectral = jpeg(vec![
            dqt(0, 16),
            dht(0),
            dht(0x10),
            sof(0xC0, &[(1, 0x11, 0)]),
            sos(&[(1, 0)], 10, 20, 0x11),
        ]);
        assert!(crate::audit_image(&spectral).has_errors(), "spectral clean");
        assert_strip_embed_err(&spectral, "baseline spectral");
        // Interleaved scan of 5 components (max 4).
        let comps: Vec<(u8, u8, u8)> = (1..=5).map(|i| (i, 0x11, 0)).collect();
        let scan: Vec<(u8, u8)> = (1..=5).map(|i| (i, 0)).collect();
        let five = jpeg(vec![
            dqt(0, 16),
            dht(0),
            dht(0x10),
            sof(0xC0, &comps),
            sos(&scan, 0, 63, 0),
        ]);
        assert!(crate::audit_image(&five).has_errors(), "5-comp scan clean");
        assert_strip_embed_err(&five, "5-comp scan");
    }

    #[test]
    fn jpeg_empty_scan_audit() {
        // SOS immediately followed by EOI: no entropy
        // bytes for the sole MCU, audited clean.
        let mut empty = vec![0xFF, 0xD8];
        empty.extend(dqt(0, 16));
        empty.extend(dht(0));
        empty.extend(dht(0x10));
        empty.extend(sof(0xC0, &[(1, 0x11, 0)]));
        empty.extend(sos(&[(1, 0)], 0, 63, 0));
        empty.extend([0xFF, 0xD9]);
        assert!(crate::audit_image(&empty).has_errors(), "empty scan clean");
        assert_strip_embed_err(&empty, "empty scan");
    }

    #[test]
    fn jpeg_dri_dnl_dac_audit_grammar() {
        for (marker, body, what) in [
            (0xDDu8, b"\x00\x04GPS=secret".to_vec(), "long DRI"),
            (0xDC, b"\x00\x01GPS=secret".to_vec(), "long DNL"),
            (0xCC, vec![0x00], "odd DAC"),
        ] {
            let data = jpeg(vec![
                dqt(0, 16),
                dht(0),
                dht(0x10),
                seg(marker, &body),
                sof(0xC0, &[(1, 0x11, 0)]),
                sos(&[(1, 0)], 0, 63, 0),
            ]);
            assert!(crate::audit_image(&data).has_errors(), "{what} clean");
        }
    }

    // ------------------------------------------------ PNG / APNG / WebP / GIF / BMP / PCX

    #[test]
    fn png_ancillary_length_value_rules() {
        let good = png_rgba(vec![]);
        assert!(!crate::audit_image(&good).has_errors(), "guard clean");
        let cases: Vec<(Vec<Vec<u8>>, &str)> = vec![
            (vec![png_chunk(b"tRNS", &[0])], "tRNS with alpha"),
            (vec![png_chunk(b"bKGD", &[0])], "short bKGD"),
            (vec![png_chunk(b"hIST", &[0, 1])], "hIST without PLTE"),
            (vec![png_chunk(b"sBIT", &[0, 99])], "sBIT length/value"),
            (
                vec![
                    png_chunk(b"tIME", &[0x07, 0xE8, 13, 40, 25, 61, 61]),
                    png_chunk(b"tIME", &[0x07, 0xE8, 1, 1, 0, 0, 0]),
                ],
                "duplicate/invalid tIME",
            ),
            (
                vec![png_chunk(b"pHYs", &[0, 0, 0x0E, 0xC4, 0, 0, 0x0E, 0xC4, 2])],
                "pHYs unit 2",
            ),
        ];
        for (chunks, what) in cases {
            let data = png_rgba(chunks);
            assert!(crate::audit_image(&data).has_errors(), "{what} clean");
        }
    }

    #[test]
    fn apng_frame_without_fdat_audit() {
        let fctl = |seq: u32| {
            let mut body = Vec::new();
            body.extend(seq.to_be_bytes());
            body.extend(1u32.to_be_bytes());
            body.extend(1u32.to_be_bytes());
            body.extend(0u32.to_be_bytes());
            body.extend(0u32.to_be_bytes());
            body.extend([0, 30, 0, 1, 0, 0]);
            png_chunk(b"fcTL", &body)
        };
        let mut actl = Vec::new();
        actl.extend(2u32.to_be_bytes());
        actl.extend(0u32.to_be_bytes());
        let mut data = vec![137, 80, 78, 71, 13, 10, 26, 10];
        data.extend(png_ihdr(1, 1, 8, 6));
        data.extend(png_chunk(b"acTL", &actl));
        data.extend(fctl(0));
        data.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0, 255])));
        data.extend(fctl(1));
        data.extend(png_chunk(b"IEND", b""));
        assert!(crate::decode_animation(&data).is_none(), "seed no-fdAT");
        assert!(
            crate::audit_image(&data).has_errors(),
            "APNG frame without fdAT clean"
        );
    }

    #[test]
    fn webp_image_header_audit() {
        // Guard: VP8X 1x1 + VP8L 1x1.
        let good = webp_wrap([vp8x(0, 0, 0), webp_chunk(b"VP8L", &vp8l_header(1, 1))].concat());
        assert!(
            !crate::audit_image(&good).has_errors(),
            "guard clean: {:?}",
            crate::audit_image(&good)
        );
        for (chunks, what) in [
            (vec![vp8x(0, 0, 0), webp_chunk(b"VP8 ", &[])], "empty VP8"),
            (
                vec![vp8x(0, 0, 0), webp_chunk(b"VP8L", &[0])],
                "VP8L bad signature",
            ),
            (
                vec![vp8x(0, 0, 0), webp_chunk(b"VP8L", &vp8l_header(2, 1))],
                "VP8L dims vs canvas",
            ),
            (
                vec![vp8x(0, 0, 0), webp_chunk(b"VP8 ", &vp8_header(2, 1))],
                "VP8 dims vs canvas",
            ),
        ] {
            let data = webp_wrap(chunks.concat());
            assert!(crate::audit_image(&data).has_errors(), "{what} clean");
        }
    }

    #[test]
    fn webp_anmf_header_dims_budget() {
        // ANMF rects claim 1x1; the VP8L headers inside
        // declare 10000x10000. Preflight budgeted the
        // rects, audit was clean.
        let anmf = |sub: Vec<u8>| {
            let mut body = Vec::new();
            body.extend([0, 0, 0, 0, 0, 0]);
            body.extend([0, 0, 0, 0, 0, 0]); // 1x1
            body.extend([100, 0, 0, 0]);
            body.extend(sub);
            webp_chunk(b"ANMF", &body)
        };
        let huge = webp_chunk(b"VP8L", &vp8l_header(10000, 10000));
        let data = webp_wrap(
            [
                vp8x(0x02, 0, 0),
                webp_chunk(b"ANIM", &[0; 6]),
                anmf(huge.clone()),
                anmf(huge),
            ]
            .concat(),
        );
        assert!(
            crate::audit_image(&data).has_errors(),
            "ANMF header dims clean"
        );
        assert!(crate::decode_animation(&data).is_none(), "huge ANMF played");
    }

    #[test]
    fn gif_background_gce_disposal() {
        let frame = |gce: Vec<u8>| {
            let mut out = gce;
            out.push(0x2C);
            out.extend([0, 0, 0, 0, 1, 0, 1, 0, 0]);
            out.extend([2, 2, 0x44, 0x01, 0]);
            out
        };
        let gif = |bg: u8, gce: Vec<u8>| {
            let mut out = b"GIF89a".to_vec();
            out.extend([1, 0, 1, 0, 0x80, bg, 0]);
            out.extend([0, 0, 0, 255, 255, 255]);
            out.extend(frame(gce.clone()));
            out.extend(frame(gce));
            out.push(0x3B);
            out
        };
        let good_gce = vec![0x21, 0xF9, 4, 0, 10, 0, 0, 0];
        let good = gif(0, good_gce.clone());
        assert!(!crate::audit_image(&good).has_errors(), "guard clean");
        assert!(crate::decode_animation(&good).is_some(), "guard plays");
        // Background index past the 2-entry GCT.
        let bad = gif(0xFF, good_gce.clone());
        assert!(crate::audit_image(&bad).has_errors(), "bg index clean");
        // Extra sub-block after the GCE body.
        let mut extra = vec![0x21, 0xF9, 4, 0, 10, 0, 0, 1, b'X', 0];
        let bad = gif(0, std::mem::take(&mut extra));
        assert!(crate::audit_image(&bad).has_errors(), "GCE extra clean");
        assert!(crate::decode_animation(&bad).is_none(), "GCE extra played");
        // Reserved disposal 7: audit error, still played.
        let bad = gif(0, vec![0x21, 0xF9, 4, 0x1C, 10, 0, 0, 0]);
        assert!(crate::decode_animation(&bad).is_none(), "disposal 7 played");
    }

    #[test]
    fn bmp_v5_gap_trailing_fields() {
        // V5 (124) DIB, 16 unaccounted gap bytes, trailing
        // payload, colors_used=999 at 24bpp, biSizeImage=1.
        let pixel_offset = 14 + 124 + 16;
        let file_size = pixel_offset + 4 + 6;
        let mut bmp = Vec::new();
        bmp.extend(b"BM");
        bmp.extend((file_size as u32).to_le_bytes());
        bmp.extend([0, 0, 0, 0]);
        bmp.extend((pixel_offset as u32).to_le_bytes());
        bmp.extend(124u32.to_le_bytes());
        bmp.extend(1i32.to_le_bytes());
        bmp.extend(1i32.to_le_bytes());
        bmp.extend(1u16.to_le_bytes());
        bmp.extend(24u16.to_le_bytes());
        bmp.extend(0u32.to_le_bytes()); // compression
        bmp.extend(1u32.to_le_bytes()); // biSizeImage (wrong)
        bmp.extend([0u8; 8]); // ppm
        bmp.extend(999u32.to_le_bytes()); // colors_used
        bmp.extend(0u32.to_le_bytes()); // important
        bmp.resize(14 + 124, 0);
        bmp.extend(b"GPS=secret......");
        bmp.extend([0, 0, 255, 0]);
        bmp.extend(b"SECRET");
        assert_eq!(bmp.len(), file_size);
        assert!(crate::audit_image(&bmp).has_errors(), "V5 junk clean");
    }

    #[test]
    fn pcx_unused_palette_and_padding() {
        let img = Image::new(1, 1, vec![0xFF10_2030]);
        let pcx = crate::encode_pcx(&img);
        assert!(crate::decode_pcx(&pcx).is_ok(), "guard decodes");
        // Nonzero header palette (unused at 24-bit planar).
        let mut bad = pcx.clone();
        bad[16..64].copy_from_slice(&[0x53; 48]);
        assert!(crate::decode_pcx(&bad).is_err(), "unused palette kept");
        assert!(crate::audit_image(&bad).has_errors(), "palette clean");
        // Nonzero scanline padding past the packed width:
        // widen bytes-per-line by one and fill pad bytes.
        let bpl = u16::from_le_bytes([pcx[66], pcx[67]]) as usize;
        let planes = pcx[65] as usize;
        let mut bad = pcx.clone();
        bad[66..68].copy_from_slice(&((bpl + 1) as u16).to_le_bytes());
        let mut data = bad[..128].to_vec();
        for plane in 0..planes {
            data.extend_from_slice(&pcx[128 + plane * bpl..128 + (plane + 1) * bpl]);
            data.push(0xAB);
        }
        assert!(crate::decode_pcx(&data).is_err(), "padding payload kept");
    }

    // ------------------------------------------------ TIFF

    fn tiff_ifd(entries: &[(u16, u16, u32, u32)], next: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend((entries.len() as u16).to_le_bytes());
        for &(tag, typ, count, value) in entries {
            out.extend(tag.to_le_bytes());
            out.extend(typ.to_le_bytes());
            out.extend(count.to_le_bytes());
            if typ == 3 && count == 1 {
                out.extend((value as u16).to_le_bytes());
                out.extend(0u16.to_le_bytes());
            } else {
                out.extend(value.to_le_bytes());
            }
        }
        out.extend(next.to_le_bytes());
        out
    }
    fn gray_entries(strip_at: u32, strip_len: Option<u32>) -> Vec<(u16, u16, u32, u32)> {
        let mut e = vec![
            (256, 4, 1, 1),
            (257, 4, 1, 1),
            (258, 3, 1, 8),
            (259, 3, 1, 1),
            (262, 3, 1, 1),
            (273, 4, 1, strip_at),
            (277, 3, 1, 1),
            (278, 4, 1, 1),
        ];
        if let Some(len) = strip_len {
            e.push((279, 4, 1, len));
        }
        e
    }

    #[test]
    fn tiff_metadata_first_page_hides_corrupt() {
        // IFD0 metadata-only, IFD1 image with strip past
        // EOF: audit skipped decoder agreement entirely.
        let ifd0_len = 2 + 12 + 4;
        let ifd1_at = 8 + ifd0_len;
        let mut tiff = b"II*\0".to_vec();
        tiff.extend(8u32.to_le_bytes());
        // Make ASCII "x\0" inline.
        tiff.extend(tiff_ifd(&[(271, 2, 2, 0x0078)], ifd1_at as u32));
        tiff.extend(tiff_ifd(&gray_entries(99999, Some(1)), 0));
        assert!(crate::decode_tiff_page(&tiff, 1).is_err(), "seed corrupt");
        assert!(
            crate::audit_image(&tiff).has_errors(),
            "corrupt second page clean"
        );
    }

    #[test]
    fn tiff_absent_bytecounts_tail() {
        // No StripByteCounts: strip reads to EOF and the
        // secret tail is silently truncated away.
        let entries = gray_entries(0, None);
        let strip_at = 8 + 2 + entries.len() * 12 + 4;
        let entries = gray_entries(strip_at as u32, None);
        let mut tiff = b"II*\0".to_vec();
        tiff.extend(8u32.to_le_bytes());
        tiff.extend(tiff_ifd(&entries, 0));
        tiff.push(0x40);
        tiff.extend(b"GPS=secret");
        assert!(crate::decode_tiff(&tiff).is_err(), "tail decoded");
        assert!(crate::audit_image(&tiff).has_errors(), "tail clean");
    }

    #[test]
    fn tiff_bigtiff_offset_overflow() {
        // BigTIFF LONG8 strip offset+count = i64::MAX
        // each: unchecked u64 addition panicked (debug).
        let mut tiff = b"II+\0".to_vec();
        tiff.extend(8u16.to_le_bytes());
        tiff.extend(0u16.to_le_bytes());
        tiff.extend(16u64.to_le_bytes());
        let entries: [(u16, u16, u64, u64); 9] = [
            (256, 4, 1, 1),
            (257, 4, 1, 1),
            (258, 3, 1, 8),
            (259, 3, 1, 1),
            (262, 3, 1, 1),
            (273, 16, 1, i64::MAX as u64),
            (277, 3, 1, 1),
            (278, 4, 1, 1),
            (279, 16, 1, i64::MAX as u64),
        ];
        tiff.extend((entries.len() as u64).to_le_bytes());
        for (tag, typ, count, value) in entries {
            tiff.extend(tag.to_le_bytes());
            tiff.extend(typ.to_le_bytes());
            tiff.extend(count.to_le_bytes());
            tiff.extend(value.to_le_bytes());
        }
        tiff.extend(0u64.to_le_bytes());
        assert!(crate::tiff_info(&tiff).is_err(), "overflow info ok");
        assert!(crate::decode_tiff(&tiff).is_err(), "overflow decoded");
        assert!(crate::audit_image(&tiff).has_errors(), "overflow clean");
    }

    #[test]
    fn tiff_jpegtables_splice_refused() {
        // Compression 7; JPEGTables carries an APP1 EXIF
        // segment spliced into the decoded stream.
        let mut tables = vec![0xFF, 0xD8];
        tables.extend(seg(0xE1, b"Exif\0\0GPS=secret"));
        tables.extend(dqt(0, 16));
        tables.extend(dht(0));
        tables.extend(dht(0x10));
        tables.extend([0xFF, 0xD9]);
        let mut strip = vec![0xFF, 0xD8];
        strip.extend(sof(0xC0, &[(1, 0x11, 0)]));
        strip.extend(sos(&[(1, 0)], 0, 63, 0));
        strip.push(0x11);
        strip.extend([0xFF, 0xD9]);
        // Layout: header, IFD, tables, strip.
        let n_entries = 10usize;
        let ifd_len = 2 + n_entries * 12 + 4;
        let tables_at = 8 + ifd_len;
        let strip_at = tables_at + tables.len();
        let entries: Vec<(u16, u16, u32, u32)> = vec![
            (256, 4, 1, 1),
            (257, 4, 1, 1),
            (258, 3, 1, 8),
            (259, 3, 1, 7),
            (262, 3, 1, 1),
            (273, 4, 1, strip_at as u32),
            (277, 3, 1, 1),
            (278, 4, 1, 1),
            (279, 4, 1, strip.len() as u32),
            (347, 7, tables.len() as u32, tables_at as u32),
        ];
        let mut tiff = b"II*\0".to_vec();
        tiff.extend(8u32.to_le_bytes());
        tiff.extend(tiff_ifd(&entries, 0));
        tiff.extend(&tables);
        tiff.extend(&strip);
        // Guard: same file with table-only JPEGTables
        // (APP1 segment removed, offsets rebuilt) decodes.
        {
            let mut clean_tables = vec![0xFF, 0xD8];
            clean_tables.extend(dqt(0, 16));
            clean_tables.extend(dht(0));
            clean_tables.extend(dht(0x10));
            clean_tables.extend([0xFF, 0xD9]);
            let strip_at = tables_at + clean_tables.len();
            let mut entries = entries.clone();
            entries[5].3 = strip_at as u32;
            entries[9].2 = clean_tables.len() as u32;
            let mut clean = b"II*\0".to_vec();
            clean.extend(8u32.to_le_bytes());
            clean.extend(tiff_ifd(&entries, 0));
            clean.extend(&clean_tables);
            clean.extend(&strip);
            assert!(
                crate::decode_tiff(&clean).is_ok(),
                "table-only guard: {:?}",
                crate::decode_tiff(&clean).err()
            );
        }
        assert!(crate::decode_tiff(&tiff).is_err(), "APP1 spliced");
        assert!(crate::audit_image(&tiff).has_errors(), "splice clean");
    }

    #[test]
    fn safeio_hardlink_not_broken_silently() {
        let dir = temp_dir("hardlink");
        let path = dir.join("prefs.txt");
        let alias = dir.join("alias.txt");
        std::fs::write(&path, "sort=name\n").unwrap();
        std::fs::hard_link(&path, &alias).unwrap();
        let result = crate::safeio::write_prefs_atomic(&path, "sort=rating\n");
        assert!(result.is_err(), "hardlinked prefs silently replaced");
        assert_eq!(std::fs::read_to_string(&alias).unwrap(), "sort=name\n");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "sort=name\n");
        std::fs::remove_dir_all(&dir).ok();
    }

    // ------------------------------------------------ metadata / colour

    #[test]
    fn xmp_keyword_scan_cap_partial() {
        // 4096 copies of "a" then "b": b past the li scan
        // cap, partial list reported as complete.
        let mut xml = String::from("<dc:subject><rdf:Bag>");
        for _ in 0..4096 {
            xml.push_str("<rdf:li>a</rdf:li>");
        }
        xml.push_str("<rdf:li>b</rdf:li></rdf:Bag></dc:subject>");
        assert!(
            crate::parse_xmp(&xml).keywords.is_empty(),
            "partial keyword list as complete: {:?}",
            crate::parse_xmp(&xml).keywords
        );
        // Guard: within the cap both survive.
        let mut xml = String::from("<dc:subject><rdf:Bag>");
        for _ in 0..4095 {
            xml.push_str("<rdf:li>a</rdf:li>");
        }
        xml.push_str("<rdf:li>b</rdf:li></rdf:Bag></dc:subject>");
        assert_eq!(crate::parse_xmp(&xml).keywords, vec!["a", "b"]);
    }

    fn iptc_irb(header: &[u8], headline: &str, city: Option<&str>) -> Vec<u8> {
        let mut iim = Vec::new();
        iim.extend([0x1C, 0x02, 105, 0, headline.len() as u8]);
        iim.extend(headline.as_bytes());
        if let Some(city) = city {
            iim.extend([0x1C, 0x02, 0x5A, 0, city.len() as u8]);
            iim.extend(city.as_bytes());
        }
        let mut body = header.to_vec();
        body.extend(b"8BIM");
        body.extend(0x0404u16.to_be_bytes());
        body.extend([0, 0]); // Pascal name padded even
        body.extend((iim.len() as u32).to_be_bytes());
        body.extend(&iim);
        if iim.len() % 2 == 1 {
            body.push(0);
        }
        seg(0xED, &body)
    }

    #[test]
    fn iptc_legacy_photoshop_carrier() {
        let frame = [
            dqt(0, 16),
            dht(0),
            dht(0x10),
            sof(0xC0, &[(1, 0x11, 0)]),
            sos(&[(1, 0)], 0, 63, 0),
        ];
        // Sole legacy carrier was invisible.
        let mut parts = vec![iptc_irb(b"Adobe_Photoshop2.5:", "Legacy", Some("Paris"))];
        parts.extend(frame.iter().cloned());
        let legacy = jpeg(parts);
        let meta = crate::iptc_metadata(&legacy);
        assert_eq!(meta.headline.as_deref(), Some("Legacy"), "legacy invisible");
        assert_eq!(meta.city.as_deref(), Some("Paris"));
        // Legacy beside Photoshop 3.0 is a conflicting
        // second carrier, not silently ignored.
        let mut parts = vec![
            iptc_irb(b"Photoshop 3.0\0", "Real", None),
            iptc_irb(b"Adobe_Photoshop2.5:", "Evil", Some("Secretville")),
        ];
        parts.extend(frame.iter().cloned());
        let both = jpeg(parts);
        assert!(crate::iptc_metadata(&both).is_empty(), "dual carrier read");
    }

    #[test]
    fn iptc_record_version_validated() {
        let headline = [0x1C, 0x02, 105, 0, 4, b'R', b'e', b'a', b'l'];
        // Version 99.
        let mut iim = vec![0x1C, 0x02, 0x00, 0, 2, 0, 99];
        iim.extend(headline);
        assert_eq!(crate::parse_iim(&iim).headline, None, "version 99 read");
        // Duplicate version datasets.
        let mut iim = vec![0x1C, 0x02, 0x00, 0, 2, 0, 2, 0x1C, 0x02, 0x00, 0, 2, 0, 2];
        iim.extend(headline);
        assert_eq!(crate::parse_iim(&iim).headline, None, "dup version read");
        // Guards: correct version, and no version.
        let mut iim = vec![0x1C, 0x02, 0x00, 0, 2, 0, 2];
        iim.extend(headline);
        assert_eq!(crate::parse_iim(&iim).headline.as_deref(), Some("Real"));
        assert_eq!(
            crate::parse_iim(&headline).headline.as_deref(),
            Some("Real")
        );
    }

    #[test]
    fn exif_value_overlaps_other_ifd() {
        // Make's external value points into the GPS IFD's
        // inline value field ("GPS\0"): directory bytes
        // reported as the camera make.
        let ifd0_len = 2 + 2 * 12 + 4;
        let gps_at = 8 + ifd0_len;
        let make_at = gps_at + 2 + 8; // GPS entry value field
        let mut tiff = b"II*\0".to_vec();
        tiff.extend(8u32.to_le_bytes());
        tiff.extend(tiff_ifd(
            &[
                (0x010F, 2, 8, make_at as u32),
                (0x8825, 4, 1, gps_at as u32),
            ],
            0,
        ));
        // GPS IFD: one unknown ASCII entry, inline "GPS\0".
        let mut gps = Vec::new();
        gps.extend(1u16.to_le_bytes());
        gps.extend(0x9999u16.to_le_bytes());
        gps.extend(2u16.to_le_bytes());
        gps.extend(4u32.to_le_bytes());
        gps.extend(b"GPS\0");
        gps.extend(0u32.to_le_bytes());
        tiff.extend(gps);
        let fields = crate::parse_exif_fields(&tiff);
        assert!(
            !fields.iter().any(|(_, v)| v == "GPS"),
            "directory bytes as make: {fields:?}"
        );
    }

    fn icc_jpeg(tags: Vec<(&[u8; 4], Vec<u8>)>, gap: &[u8]) -> Vec<u8> {
        let header = 128usize;
        let table = 4 + tags.len() * 12;
        let mut profile = vec![0u8; header + table];
        profile[12..16].copy_from_slice(b"mntr");
        profile[16..20].copy_from_slice(b"RGB ");
        profile[20..24].copy_from_slice(b"XYZ ");
        profile[36..40].copy_from_slice(b"acsp");
        for (i, v) in [0.9642f64, 1.0, 0.8249].iter().enumerate() {
            let raw = (v * 65536.0).round() as i32;
            profile[68 + i * 4..72 + i * 4].copy_from_slice(&raw.to_be_bytes());
        }
        profile[128..132].copy_from_slice(&(tags.len() as u32).to_be_bytes());
        profile.extend_from_slice(gap);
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
        let size = profile.len() as u32;
        profile[0..4].copy_from_slice(&size.to_be_bytes());
        let mut jpeg = vec![0xFF, 0xD8];
        let mut app2 = b"ICC_PROFILE\0".to_vec();
        app2.extend([1, 1]);
        app2.extend_from_slice(&profile);
        jpeg.extend(seg(0xE2, &app2));
        jpeg.extend(dqt(0, 16));
        jpeg.extend(dht(0));
        jpeg.extend(dht(0x10));
        jpeg.extend(sof(0xC0, &[(1, 0x11, 0)]));
        jpeg.extend(sos(&[(1, 0)], 0, 63, 0));
        jpeg.push(0x11);
        jpeg.extend([0xFF, 0xD9]);
        jpeg
    }
    fn icc_desc(desc: &str) -> Vec<u8> {
        let mut body = b"desc".to_vec();
        body.extend([0; 4]);
        body.extend(((desc.len() + 1) as u32).to_be_bytes());
        body.extend(desc.as_bytes());
        body.push(0);
        body
    }
    fn icc_xyz(x: f64, y: f64, z: f64) -> Vec<u8> {
        let mut body = b"XYZ ".to_vec();
        body.extend([0; 4]);
        for v in [x, y, z] {
            body.extend(((v * 65536.0).round() as i32).to_be_bytes());
        }
        body
    }
    fn icc_trc(gamma: f64) -> Vec<u8> {
        let mut body = b"curv".to_vec();
        body.extend([0; 4]);
        body.extend(1u32.to_be_bytes());
        body.extend(((gamma * 256.0).round() as u16).to_be_bytes());
        body
    }
    fn wide_tags() -> Vec<(&'static [u8; 4], Vec<u8>)> {
        vec![
            (b"desc", icc_desc("Wide")),
            (b"rXYZ", icc_xyz(0.70, 0.30, 0.0)),
            (b"gXYZ", icc_xyz(0.20, 0.70, 0.05)),
            (b"bXYZ", icc_xyz(0.15, 0.05, 0.80)),
            (b"rTRC", icc_trc(2.2)),
            (b"gTRC", icc_trc(2.2)),
            (b"bTRC", icc_trc(2.2)),
        ]
    }

    #[test]
    fn color_a2b0_unparseable_blocks_matrix() {
        let guard = icc_jpeg(wide_tags(), &[]);
        assert_eq!(
            crate::color_info(&guard).map(|c| c.conversion),
            Some(crate::Conversion::ConvertedToSrgb),
            "matrix guard"
        );
        // Malformed A2B0 (mft2 grid 128) beside matrix
        // tags: authoritative LUT ignored, matrix claimed.
        let mut a2b0 = b"mft2".to_vec();
        a2b0.extend([0; 4]);
        a2b0.extend([3, 3, 128, 0]);
        a2b0.extend([0u8; 48]);
        let mut tags = wide_tags();
        tags.push((b"A2B0", a2b0));
        let data = icc_jpeg(tags, &[]);
        assert_eq!(
            crate::color_info(&data).map(|c| c.conversion),
            Some(crate::Conversion::NotConverted),
            "unparseable A2B0 fell back to matrix"
        );
    }

    #[test]
    fn icc_unaccounted_gap_secret() {
        let mut gap = b"SECRET".to_vec();
        gap.resize(64, b'!');
        let data = icc_jpeg(vec![(b"desc", icc_desc("sRGB IEC61966-2.1"))], &gap);
        assert!(
            crate::color::extract_icc(&data).is_none(),
            "gap-secret profile extracted"
        );
        let (out, _) = crate::strip_metadata(&data, false).expect("strip");
        assert!(
            !out.windows(6).any(|w| w == b"SECRET"),
            "strip kept ICC gap secret"
        );
        // Guard: zero gap padding extracts and is kept.
        let data = icc_jpeg(vec![(b"desc", icc_desc("sRGB IEC61966-2.1"))], &[0; 64]);
        assert!(crate::color::extract_icc(&data).is_some(), "zero gap guard");
    }

    #[test]
    fn icc_tag_body_exact_and_desc_disagree() {
        // rXYZ with a second triplet tail.
        let mut rxyz = icc_xyz(0.436, 0.222, 0.014);
        rxyz.extend([0x53; 12]);
        let data = icc_jpeg(
            vec![
                (b"desc", icc_desc("sRGB IEC61966-2.1")),
                (b"rXYZ", rxyz),
                (b"gXYZ", icc_xyz(0.385, 0.717, 0.097)),
                (b"bXYZ", icc_xyz(0.143, 0.061, 0.714)),
                (b"rTRC", icc_trc(2.2)),
                (b"gTRC", icc_trc(2.2)),
                (b"bTRC", icc_trc(2.2)),
            ],
            &[],
        );
        assert_eq!(
            crate::color_info(&data).map(|c| c.conversion),
            Some(crate::Conversion::NotConverted),
            "XYZ tail claimed passthrough"
        );
        // mluc desc: first record xxYY "sRGB", enUS
        // "Display P3" — first record trusted.
        let rec = |lang: &[u8; 2], country: &[u8; 2], text: &str, off: u32| {
            let mut r = Vec::new();
            r.extend_from_slice(lang);
            r.extend_from_slice(country);
            r.extend(((text.len() * 2) as u32).to_be_bytes());
            r.extend(off.to_be_bytes());
            r
        };
        let utf16 =
            |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(|u| u.to_be_bytes()).collect() };
        let head = 8 + 8 + 2 * 12;
        let mut mluc = b"mluc".to_vec();
        mluc.extend([0; 4]);
        mluc.extend(2u32.to_be_bytes());
        mluc.extend(12u32.to_be_bytes());
        mluc.extend(rec(b"xx", b"YY", "sRGB", head as u32));
        mluc.extend(rec(
            b"en",
            b"US",
            "Display P3",
            (head + utf16("sRGB").len()) as u32,
        ));
        mluc.extend(utf16("sRGB"));
        mluc.extend(utf16("Display P3"));
        let data = icc_jpeg(vec![(b"desc", mluc)], &[]);
        assert_ne!(
            crate::color_info(&data).map(|c| c.conversion),
            Some(crate::Conversion::SrgbPassthrough),
            "disagreeing mluc claimed sRGB"
        );
    }

    // ------------------------------------------------ chrome / state

    #[test]
    fn i18n_junk_subtag_shapes() {
        for bad in ["fr-1", "fr-a", "fr-abcdefghij", "fr-FR-FR-FR", "fr-12345"] {
            assert_eq!(crate::i18n::Locale::parse(bad), None, "{bad} parsed");
        }
        let many = format!("fr{}", "-FR".repeat(100));
        assert_eq!(crate::i18n::Locale::parse(&many), None, "100 subtags");
        for (good, want) in [
            ("fr-Latn-FR", crate::i18n::Locale::Fr),
            ("es-419", crate::i18n::Locale::Es),
            ("en_US_POSIX", crate::i18n::Locale::En),
            ("de-DE-1901", crate::i18n::Locale::De),
        ] {
            assert_eq!(crate::i18n::Locale::parse(good), Some(want), "{good}");
        }
        i18n_punctuation_encoding_modifier();
    }

    fn i18n_punctuation_encoding_modifier() {
        for bad in ["fr.-", "fr._", "fr.UTF-8-", "fr@-", "fr@_", "fr@euro_"] {
            assert_eq!(crate::i18n::Locale::parse(bad), None, "{bad} parsed");
        }
        assert_eq!(
            crate::i18n::Locale::parse("fr_FR.UTF-8@euro"),
            Some(crate::i18n::Locale::Fr),
            "guard"
        );
    }

    #[test]
    fn luma_percentile_infinities() {
        let mut hist = crate::Histogram {
            r: [0; 256],
            g: [0; 256],
            b: [0; 256],
            luma: [0; 256],
            total: 10,
        };
        hist.luma[200] = 10;
        assert_eq!(hist.luma_percentile(f32::INFINITY), 200, "+inf black");
        assert_eq!(hist.luma_percentile(f32::NEG_INFINITY), 200, "-inf black");
        assert_eq!(hist.luma_percentile(f32::NAN), 0, "NaN guard");
    }

    #[test]
    fn preserved_examination_cap_drops_valid() {
        let mut preserved = vec!["junk".to_string(); 8192];
        preserved.push("future=1".to_string());
        let prefs = crate::ViewerPrefs {
            preserved: preserved.clone(),
            ..Default::default()
        };
        assert!(
            prefs.to_text().contains("future=1"),
            "prefs examination cap dropped valid line"
        );
        let settings = crate::slideshow::SlideshowSettings {
            preserved,
            ..Default::default()
        };
        assert!(
            settings.to_text().contains("future=1"),
            "slideshow examination cap dropped valid line"
        );
    }

    #[test]
    fn recents_huge_path_not_materialized() {
        let recents = crate::Recents {
            paths: vec![
                PathBuf::from(format!("/{}.jpg", "a".repeat(1_000_000))),
                PathBuf::from("/p/ok.jpg"),
            ],
        };
        let text = recents.to_text();
        assert!(text.contains("/p/ok.jpg"), "valid recent lost");
        assert!(
            text.capacity() < 131_072,
            "huge path encoded before rejection: capacity {}",
            text.capacity()
        );
    }

    #[test]
    fn gallery_agent_effective_index() {
        let mut api = crate::AgentApi::empty(control_perms());
        api.gallery.paths = vec![
            PathBuf::from("/p/a.jpg"),
            PathBuf::from("/p/a.jpg"),
            PathBuf::from("/p/b.jpg"),
        ];
        api.gallery.index = 2;
        let view = api.view_state().unwrap();
        assert_eq!(view.total, 2, "raw total reported");
        assert_eq!(view.current_name, "b.jpg");
        assert_eq!(
            api.gallery.current().map(|p| p.to_path_buf()),
            Some(PathBuf::from("/p/b.jpg")),
            "gallery/agent current disagree"
        );
        let listed = api.list_images(10).unwrap();
        assert_eq!(listed.len(), 2, "duplicate listed");
        assert!(listed[1].current, "b not marked current");
    }

    #[test]
    fn gallery_forged_cap_bypass() {
        let gallery = crate::Gallery {
            paths: (0..6000)
                .map(|i| PathBuf::from(format!("/p/{i:04}.jpg")))
                .collect(),
            index: 5999,
            normalized_len: None,
        };
        assert!(
            gallery.len() <= crate::MAX_GALLERY,
            "forged len {}",
            gallery.len()
        );
        assert_eq!(
            gallery.current().map(|p| p.to_path_buf()),
            Some(PathBuf::from("/p/5999.jpg")),
            "selected past cap not preserved"
        );
    }

    #[test]
    fn shuffle_bag_shrink_remaining() {
        let mut bag = crate::slideshow::ShuffleBag::new(7);
        bag.next(8, 0);
        assert!(bag.remaining() > 0, "seed cycle");
        assert_eq!(bag.next(1, 0), 0);
        assert_eq!(bag.remaining(), 0, "stale cycle after shrink");
    }

    #[test]
    fn gaussian_blur_direct_identity() {
        let img = Image::new(
            2,
            2,
            vec![0xFF00_0000, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFF00_0000],
        );
        for sigma in [0.0, -1.0, f32::NEG_INFINITY] {
            assert_eq!(
                crate::gaussian_blur(&img, sigma).pixels,
                img.pixels,
                "sigma {sigma} destructive"
            );
        }
    }

    #[test]
    fn edit_history_identity_no_step() {
        let mut history = crate::EditHistory::default();
        let identity = crate::EditStack {
            quarter_turns: 2,
            flip_h: true,
            flip_v: true,
            ..Default::default()
        };
        assert!(identity.is_identity(), "seed identity");
        assert!(!history.apply("noop", identity), "identity recorded");
        assert!(!history.can_undo(), "identity undo step");
        let sub_threshold = crate::EditStack {
            straighten_deg: 0.0005,
            ..Default::default()
        };
        assert!(
            !history.apply("noop2", sub_threshold),
            "sub-threshold recorded"
        );
    }

    #[test]
    fn duplicate_scan_forged_keeper_distance() {
        let facts = |index: usize, bytes: u64| crate::PhotoFacts {
            index,
            name: format!("{index}.jpg"),
            width: 100,
            height: 100,
            bytes,
            dhash: 0,
            ahash: 0,
            sharpness: 0.5,
            entropy_bits: 4.0,
            mean_rgb: [100.0, 100.0, 100.0],
            exact_hash: 0,
        };
        let scan = crate::DuplicateScan {
            facts: vec![facts(0, 1000), facts(1, 10)],
            groups: vec![crate::DuplicateGroup {
                members: vec![0, 1],
                keeper: 1,
                kind: crate::DuplicateKind::Near,
                max_distance: 999,
                reclaimable_bytes: 0,
            }],
            failures: Vec::new(),
        };
        assert_eq!(scan.reclaimable_bytes(), 0, "forged group reclaimable");
        assert!(scan.non_keepers().is_empty(), "best photo non-keeper");
    }

    #[test]
    fn library_insert_duplicate_path_identity() {
        let mut lib = crate::PhotoLibrary::default();
        let entry = |path: &str| crate::PhotoEntry {
            id: 0,
            path: PathBuf::from(path),
            name: path.rsplit('/').next().unwrap().to_string(),
            taken_secs: 0,
            size_bytes: 10,
            width: 1,
            height: 1,
            favorite: false,
            rating: 0,
            tags: Vec::new(),
        };
        let a = lib.insert(entry("/p/a.jpg"));
        let b = lib.insert(entry("/p/b.jpg"));
        lib.get_mut(b).unwrap().path = PathBuf::from("/p/a.jpg");
        assert_eq!(
            lib.insert(entry("/p/a.jpg")),
            a,
            "insert attached to mutated duplicate"
        );
    }

    #[test]
    fn icc_profile_exact_shared_tags_and_gap_sweep() {
        // 256 tags sharing/overlapping one body (shared TRC
        // shape) plus a large zero gap: exact. One nonzero
        // byte in the gap, before the body, or after the
        // last range: inexact. Regression for the quadratic
        // per-byte x per-range accounting (Glint #936).
        let count = 256usize;
        let table_end = 132 + count * 12;
        let body_at = table_end + 1_000_000;
        let mut profile = vec![0u8; body_at + 64];
        profile[36..40].copy_from_slice(b"acsp");
        profile[128..132].copy_from_slice(&(count as u32).to_be_bytes());
        for i in 0..count {
            let e = 132 + i * 12;
            profile[e..e + 4].copy_from_slice(b"rTRC");
            // Alternate identical shared body and a body
            // overlapping its tail.
            let (off, size) = if i % 2 == 0 {
                (body_at, 64)
            } else {
                (body_at + 32, 32)
            };
            profile[e + 4..e + 8].copy_from_slice(&(off as u32).to_be_bytes());
            profile[e + 8..e + 12].copy_from_slice(&(size as u32).to_be_bytes());
        }
        for b in &mut profile[body_at..] {
            *b = 0xAB;
        }
        let size = profile.len() as u32;
        profile[0..4].copy_from_slice(&size.to_be_bytes());
        assert!(crate::metadata::profile_exact(&profile), "shared tags");
        let mut gap = profile.clone();
        gap[table_end + 500_000] = 1;
        assert!(!crate::metadata::profile_exact(&gap), "nonzero gap");
        let mut tail = profile;
        tail.push(0);
        let size = tail.len() as u32;
        tail[0..4].copy_from_slice(&size.to_be_bytes());
        assert!(crate::metadata::profile_exact(&tail), "zero tail pad");
        let last = tail.len() - 1;
        tail[last] = 1;
        assert!(!crate::metadata::profile_exact(&tail), "nonzero tail");
    }
}
