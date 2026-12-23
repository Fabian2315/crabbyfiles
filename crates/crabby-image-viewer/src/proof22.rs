//! Proof/depth round 22: hostile / false-ready depth.
//!
//! Round 22 seeds parity seams rounds 1-21 left: APNG
//! fdAT streams audit never inflated, SVG namespace /
//! reference bypasses, JPEG JPG/DHP markers and SOF
//! precision/process and AC symbol ranges, ICO extended
//! DIB headers and PNG-entry trailing payload, WebP ANMF
//! pad bytes and simple-image pixel claims, BMP MBED
//! profile content, TIFF JPEG thumbnails, PCX header
//! palettes, compressed PNG XMP stream exactness, XMP
//! closing-tag attributes and namespace scope, IPTC
//! malformed repeatables / hidden carriers / byline
//! bounds, metadata claims on WebP/BMP stubs, empty-IDAT
//! colour ordering, TIFF metadata payloads overlapping
//! directories, ICC accounting quadratics, and agent /
//! library / gallery forged-entry seams (rename panic,
//! extension/report-name injection, dotfile rename,
//! sidecar length, duplicate-scan and lookup quadratics,
//! contact-sheet crowd-out). Each test failed against
//! the pre-round-22 code unless noted as a guard.

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof22-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn control_perms() -> crate::AgentPermissions {
        crate::AgentPermissions {
            can_read: true,
            can_read_exif: true,
            can_read_location: false,
            can_control: true,
            require_confirmation: true,
        }
    }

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
    fn gray_jpeg(extra: Vec<Vec<u8>>) -> Vec<u8> {
        let mut parts = extra;
        parts.extend([dqt(0), dht(0x00), dht(0x10)]);
        parts.push(sof(0xC0, 8, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], &[0x11]));
        jpeg(parts)
    }
    fn title_meta() -> crate::XmpMetadata {
        crate::XmpMetadata {
            title: Some("T".into()),
            ..Default::default()
        }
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
    fn png_with(extra: Vec<Vec<u8>>) -> Vec<u8> {
        let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
        out.extend(png_ihdr(1, 1, 2));
        for c in extra {
            out.extend(c);
        }
        out.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0])));
        out.extend(png_chunk(b"IEND", &[]));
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
    fn vp8l(w: u32, h: u32) -> Vec<u8> {
        // Signature byte then 14-bit (w-1), 14-bit (h-1).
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
    fn anim_webp() -> Vec<u8> {
        let mut chunks = vp8x(0x02, 1, 1);
        chunks.extend(webp_chunk(b"ANIM", &[0, 0, 0, 0, 0, 0]));
        chunks.extend(anmf(webp_chunk(b"VP8L", &vp8l(1, 1))));
        chunks.extend(anmf(webp_chunk(b"VP8L", &vp8l(1, 1))));
        webp_wrap(chunks)
    }

    // ------------------------------------------------ containers

    #[test]
    fn apng_fdat_stream_inflated_by_audit() {
        // IDAT is inflated exactly by audit, but fdAT
        // payloads were only sequence-checked: a corrupt
        // second frame audited clean while the player
        // fell back to the still.
        let fctl = |seq: u32| {
            let mut d = Vec::new();
            for v in [seq, 1, 1, 0, 0] {
                d.extend(v.to_be_bytes());
            }
            d.extend([0, 1, 0, 10, 0, 0]);
            png_chunk(b"fcTL", &d)
        };
        let fdat = |seq: u32, stream: &[u8]| {
            let mut d = seq.to_be_bytes().to_vec();
            d.extend_from_slice(stream);
            png_chunk(b"fdAT", &d)
        };
        let build = |frame2: &[u8]| {
            let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
            out.extend(png_ihdr(1, 1, 6));
            let mut actl = 2u32.to_be_bytes().to_vec();
            actl.extend(0u32.to_be_bytes());
            out.extend(png_chunk(b"acTL", &actl));
            out.extend(fctl(0));
            out.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0, 255])));
            out.extend(fctl(1));
            out.extend(fdat(2, frame2));
            out.extend(png_chunk(b"IEND", &[]));
            out
        };
        let good = build(&stored_zlib(&[0, 0, 255, 0, 255]));
        assert!(
            !crate::hostile::audit_png(&good).has_errors(),
            "guard: {:?}",
            crate::hostile::audit_png(&good).codes()
        );
        for bad_stream in [&b"junkjunkjunk"[..], &stored_zlib(&[0, 1, 2])] {
            let bad = build(bad_stream);
            assert!(
                crate::hostile::audit_png(&bad).has_errors(),
                "corrupt fdAT clean: {bad_stream:?}"
            );
        }
    }

    #[test]
    fn svg_audit_namespace_and_reference_bypasses() {
        // Proof21 needle search missed namespace-prefixed
        // active elements, string-form @import, src=
        // references, nested active SVG in data: URIs and
        // SMIL href animation.
        let rect = "<rect width=\"4\" height=\"4\" fill=\"red\"/>";
        let cases = [
            format!("<svg xmlns=\"http://www.w3.org/2000/svg\" xmlns:s=\"http://www.w3.org/2000/svg\">{rect}<s:script>alert(1)</s:script></svg>"),
            format!("<svg xmlns=\"http://www.w3.org/2000/svg\" xmlns:s=\"http://www.w3.org/2000/svg\">{rect}<s:foreignObject><body>x</body></s:foreignObject></svg>"),
            format!("<svg xmlns=\"http://www.w3.org/2000/svg\">{rect}<style>@import 'https://example.invalid/x.css';</style></svg>"),
            format!("<svg xmlns=\"http://www.w3.org/2000/svg\">{rect}<image src=\"https://example.invalid/x.png\"/></svg>"),
            format!("<svg xmlns=\"http://www.w3.org/2000/svg\">{rect}<image href=\"data:image/svg+xml;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==\"/></svg>"),
            format!("<svg xmlns=\"http://www.w3.org/2000/svg\">{rect}<a><animate attributeName=\"href\" values=\"javascript:alert(1)\"/></a></svg>"),
            format!("<svg xmlns=\"http://www.w3.org/2000/svg\">{rect}<set attributeName=\"href\" to=\"https://example.invalid/\"/></svg>"),
        ];
        for svg in &cases {
            let report = crate::audit_image(svg.as_bytes());
            assert_eq!(report.format, "SVG", "{svg}");
            assert!(report.has_errors(), "hostile SVG clean: {svg}");
        }
        // Guard: local fragment href and plain style pass.
        let clean = format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\">{rect}<style>.a{{fill:red}}</style><use href=\"#x\"/></svg>"
        );
        assert!(
            !crate::audit_image(clean.as_bytes()).has_errors(),
            "guard: {:?}",
            crate::audit_image(clean.as_bytes()).findings
        );
    }

    #[test]
    fn svg_huge_canvas_claim_refused() {
        // Every raster audit caps the pixel claim; a
        // 100000x100000 SVG canvas audited clean.
        let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"100000\" height=\"100000\"><rect width=\"4\" height=\"4\"/></svg>";
        assert!(crate::audit_image(svg).has_errors(), "huge SVG clean");
        let ok = b"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"4000\" height=\"3000\"><rect width=\"4\" height=\"4\"/></svg>";
        assert!(!crate::audit_image(ok).has_errors(), "guard SVG");
    }

    #[test]
    fn jpeg_jpg_dhp_markers_refused_by_audit() {
        // FFC8 (JPG, reserved) and FFDE (DHP) fell through
        // the reserved-marker arm; strip already refuses
        // C8, so audit and strip disagreed.
        assert!(!crate::hostile::audit_jpeg(&gray_jpeg(vec![])).has_errors());
        for marker in [0xC8u8, 0xDE] {
            let data = gray_jpeg(vec![seg(marker, b"secretpayload")]);
            assert!(
                crate::hostile::audit_jpeg(&data).has_errors(),
                "marker {marker:02X} clean"
            );
        }
    }

    #[test]
    fn jpeg_sof_precision_process_table() {
        // Baseline SOF0 is 8-bit only; differential SOF5
        // needs a hierarchical DHP process. Both audited
        // clean at any of 8/9/12 precision.
        let build = |marker: u8, precision: u8| {
            jpeg(vec![
                dqt(0),
                dht(0x00),
                dht(0x10),
                sof(marker, precision, &[(1, 0x11, 0)]),
                scan(&[(1, 0)], &[0x11]),
            ])
        };
        assert!(!crate::hostile::audit_jpeg(&build(0xC0, 8)).has_errors());
        assert!(!crate::hostile::audit_jpeg(&build(0xC1, 12)).has_errors());
        for (marker, precision) in [(0xC0u8, 9u8), (0xC0, 12), (0xC5, 8), (0xC1, 9)] {
            assert!(
                crate::hostile::audit_jpeg(&build(marker, precision)).has_errors(),
                "SOF {marker:02X} precision {precision} clean"
            );
        }
    }

    #[test]
    fn jpeg_ac_huffman_symbol_range() {
        // DC symbols >11 are refused when referenced; AC
        // symbols were never range-checked. AC SSSS (low
        // nibble) is 0..=10, and 0 only for EOB/ZRL.
        let ac_dht = |symbol: u8| {
            let mut body = vec![0x10, 1];
            body.extend([0u8; 15]);
            body.push(symbol);
            seg(0xC4, &body)
        };
        let build = |symbol: u8| {
            jpeg(vec![
                dqt(0),
                dht(0x00),
                ac_dht(symbol),
                sof(0xC0, 8, &[(1, 0x11, 0)]),
                scan(&[(1, 0)], &[0x11]),
            ])
        };
        assert!(!crate::hostile::audit_jpeg(&build(0x00)).has_errors());
        assert!(!crate::hostile::audit_jpeg(&build(0xF0)).has_errors());
        for symbol in [0x0Bu8, 0x1F, 0x20] {
            assert!(
                crate::hostile::audit_jpeg(&build(symbol)).has_errors(),
                "AC symbol {symbol:02X} clean"
            );
        }
    }

    fn ico_wrap(entry: &[u8]) -> Vec<u8> {
        let mut ico = vec![0, 0, 1, 0, 1, 0, 1, 1, 0, 0];
        ico.extend(1u16.to_le_bytes());
        ico.extend(32u16.to_le_bytes());
        ico.extend((entry.len() as u32).to_le_bytes());
        ico.extend(22u32.to_le_bytes());
        ico.extend_from_slice(entry);
        ico
    }

    #[test]
    fn ico_dib_extended_header_fields_refused() {
        // Only the first 40 DIB bytes were validated: a
        // 124-byte header of 0xFF (masks/CSType/gamma/
        // intent/profile) and negative ppm decoded and
        // audited clean, unlike BMP audit parity.
        let dib = |header_size: u32, fill: u8, ppm: i32| {
            let mut d = vec![fill; header_size as usize];
            d[0..4].copy_from_slice(&header_size.to_le_bytes());
            d[4..8].copy_from_slice(&1i32.to_le_bytes());
            d[8..12].copy_from_slice(&2i32.to_le_bytes());
            d[12..14].copy_from_slice(&1u16.to_le_bytes());
            d[14..16].copy_from_slice(&32u16.to_le_bytes());
            d[16..20].copy_from_slice(&0u32.to_le_bytes());
            d[20..24].copy_from_slice(&0u32.to_le_bytes());
            d[24..28].copy_from_slice(&ppm.to_le_bytes());
            d[28..32].copy_from_slice(&ppm.to_le_bytes());
            d[32..36].copy_from_slice(&0u32.to_le_bytes());
            d[36..40].copy_from_slice(&0u32.to_le_bytes());
            d.extend([10, 20, 30, 255]); // XOR pixel
            d.extend([0, 0, 0, 0]); // AND mask row
            d
        };
        let clean = ico_wrap(&dib(40, 0, 2835));
        assert!(crate::decode_ico(&clean).is_ok(), "guard");
        for bad in [
            dib(124, 0xFF, 2835),
            dib(40, 0, -2835),
            dib(108, 0xFF, 2835),
        ] {
            let ico = ico_wrap(&bad);
            assert!(crate::decode_ico(&ico).is_err(), "extended DIB junk kept");
            assert!(crate::audit_image(&ico).has_errors(), "extended DIB clean");
        }
    }

    #[test]
    fn ico_png_entry_trailing_refused() {
        // Entry tiling is exact, but bytes past the PNG
        // entry's IEND were unaccounted payload: audit
        // propagated only error-level PNG findings and
        // the render decode accepts trailing bytes.
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend(png_ihdr(1, 1, 6));
        png.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0, 255])));
        png.extend(png_chunk(b"IEND", &[]));
        let clean = ico_wrap(&png);
        assert!(crate::decode_ico(&clean).is_ok(), "guard");
        let mut dirty_png = png.clone();
        dirty_png.extend_from_slice(b"secret-trailing");
        let dirty = ico_wrap(&dirty_png);
        assert!(crate::decode_ico(&dirty).is_err(), "trailing PNG kept");
        assert!(
            crate::audit_image(&dirty).has_errors(),
            "trailing PNG clean"
        );
    }

    #[test]
    fn webp_anmf_subchunk_pad_refused() {
        // Top-level chunk pad bytes are checked; the pad
        // after an odd-length sub-chunk inside ANMF was
        // skipped unread (audit and player preflight).
        let good = anim_webp();
        assert!(!crate::audit_image(&good).has_errors(), "guard");
        // VP8L body is 5 bytes, so a pad follows it inside
        // the first ANMF. Find that sub-chunk and dirty
        // its pad byte.
        let pos = good
            .windows(4)
            .position(|w| w == b"VP8L")
            .expect("VP8L sub-chunk");
        let pad_at = pos + 8 + 5;
        assert_eq!(good[pad_at], 0, "fixture pad");
        let mut bad = good.clone();
        bad[pad_at] = 0xAB;
        assert!(crate::audit_image(&bad).has_errors(), "ANMF pad clean");
        assert!(crate::decode_animation(&bad).is_none(), "ANMF pad played");
    }

    #[test]
    fn webp_simple_pixel_claim_cap() {
        // The pixel-claim cap was only checked against
        // the VP8X canvas; a bare VP8L declaring
        // 16384x16384 (268 Mpx) audited clean.
        let small = webp_wrap(webp_chunk(b"VP8L", &vp8l(1, 1)));
        assert!(!crate::audit_image(&small).has_errors(), "guard");
        let huge = webp_wrap(webp_chunk(b"VP8L", &vp8l(16384, 16384)));
        assert!(crate::audit_image(&huge).has_errors(), "simple claim clean");
    }

    fn bmp_v5(profile: &[u8]) -> Vec<u8> {
        // 2x1 24bpp V5 BMP, MBED profile in the gap
        // between header and pixels.
        let pixel_offset = 14 + 124 + profile.len();
        let pixels = [0u8, 0, 255, 0, 255, 0, 0, 0];
        let total = pixel_offset + pixels.len();
        let mut out = vec![0u8; pixel_offset];
        out[0..2].copy_from_slice(b"BM");
        out[2..6].copy_from_slice(&(total as u32).to_le_bytes());
        out[10..14].copy_from_slice(&(pixel_offset as u32).to_le_bytes());
        out[14..18].copy_from_slice(&124u32.to_le_bytes());
        out[18..22].copy_from_slice(&2i32.to_le_bytes());
        out[22..26].copy_from_slice(&1i32.to_le_bytes());
        out[26..28].copy_from_slice(&1u16.to_le_bytes());
        out[28..30].copy_from_slice(&24u16.to_le_bytes());
        out[34..38].copy_from_slice(&(pixels.len() as u32).to_le_bytes());
        // CSType MBED at DIB+56, intent at +104,
        // profile data/size at +112/+116 (file offsets
        // +14).
        out[14 + 56..14 + 60].copy_from_slice(b"MBED");
        out[14 + 112..14 + 116].copy_from_slice(&124u32.to_le_bytes());
        out[14 + 116..14 + 120].copy_from_slice(&(profile.len() as u32).to_le_bytes());
        out[14 + 124..].copy_from_slice(profile);
        out.extend_from_slice(&pixels);
        out
    }

    #[test]
    fn bmp_mbed_profile_content_validated() {
        // Gap accounting only checked that MBED bytes lie
        // inside the declared range; garbage profile
        // content audited clean while the colour reader
        // rejected it.
        let good = bmp_v5(&icc_profile_min());
        assert!(
            !crate::audit_image(&good).has_errors(),
            "guard: {:?}",
            crate::audit_image(&good).codes()
        );
        let bad = bmp_v5(b"not-an-icc-profile-payload!!");
        assert!(crate::color_info(&bad).is_none(), "reader guard");
        assert!(crate::audit_image(&bad).has_errors(), "MBED junk clean");
    }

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
    fn gray_entries(strip_at: u32) -> Vec<(u16, u16, u32, u32)> {
        vec![
            (256, 4, 1, 1),
            (257, 4, 1, 1),
            (258, 3, 1, 8),
            (259, 3, 1, 1),
            (262, 3, 1, 1),
            (273, 4, 1, strip_at),
            (277, 3, 1, 1),
            (278, 4, 1, 1),
            (279, 4, 1, 1),
        ]
    }

    #[test]
    fn tiff_jpeg_thumbnail_subaudited() {
        // Tags 513/514 thumbnail extent was framing-only
        // (SOI/EOI bytes): FFD8 "secret" FFD9 audited
        // clean, unlike EXIF/XMP/ICC sub-audits.
        let build = |thumb: &[u8]| {
            let mut entries = gray_entries(0);
            entries.push((513, 4, 1, 0));
            entries.push((514, 4, 1, thumb.len() as u32));
            let ifd_len = 2 + entries.len() * 12 + 4;
            let strip_at = 8 + ifd_len;
            let thumb_at = strip_at + 1;
            entries[5].3 = strip_at as u32;
            let n = entries.len();
            entries[n - 2].3 = thumb_at as u32;
            let mut tiff = b"II*\0".to_vec();
            tiff.extend(8u32.to_le_bytes());
            tiff.extend(tiff_ifd(&entries, 0));
            tiff.push(0x7F);
            tiff.extend_from_slice(thumb);
            tiff
        };
        let good_thumb = gray_jpeg(vec![]);
        let good = build(&good_thumb);
        assert!(
            !crate::audit_image(&good).has_errors(),
            "guard: {:?}",
            crate::audit_image(&good).codes()
        );
        let bad = build(b"\xff\xd8secret\xff\xd9");
        assert!(crate::audit_image(&bad).has_errors(), "thumb junk clean");
    }

    #[test]
    fn pcx_header_palette_must_mirror_trailer() {
        // With a trailer palette the 48-byte header
        // palette was ignored: it smuggled payload and
        // disagreed with trailer entries 0-15.
        // Hand-build a version-5 8bpp/1-plane 1x1 PCX.
        let build = |header_palette: [u8; 48]| {
            let mut pcx = vec![0u8; 128];
            pcx[0] = 0x0A; // manufacturer
            pcx[1] = 5; // version
            pcx[2] = 1; // RLE
            pcx[3] = 8; // bits per plane
                        // window 0,0 .. 0,0 already zero
            pcx[12..14].copy_from_slice(&72u16.to_le_bytes());
            pcx[14..16].copy_from_slice(&72u16.to_le_bytes());
            pcx[16..64].copy_from_slice(&header_palette);
            pcx[65] = 1; // planes
            pcx[66..68].copy_from_slice(&2u16.to_le_bytes()); // bytes/line (even)
            pcx[68..70].copy_from_slice(&1u16.to_le_bytes()); // palette info
            pcx.extend([1, 0]); // pixel index 1 + pad
            pcx.push(0x0C);
            pcx.extend([0u8; 768]);
            pcx
        };
        let clean = build([0; 48]);
        assert!(
            crate::decode_pcx(&clean).is_ok(),
            "guard: {:?}",
            crate::decode_pcx(&clean).err()
        );
        let dirty = build([0x53; 48]);
        assert!(crate::decode_pcx(&dirty).is_err(), "header palette kept");
        assert!(
            crate::audit_image(&dirty).has_errors(),
            "header palette clean"
        );
    }

    // ------------------------------------------------ metadata

    #[test]
    fn png_compressed_xmp_exact_stream() {
        // Compressed iTXt/zTXt XMP used the lenient
        // inflater: zlib tail bytes, wrong Adler and a
        // compression flag of 2 all still reported title.
        let packet = crate::hostile::seed_xmp_packet();
        let compressed = stored_zlib(packet.as_bytes());
        let itxt = |flag: u8, text: &[u8]| {
            let mut body = b"XML:com.adobe.xmp\0".to_vec();
            body.push(flag);
            body.push(0); // method
            body.extend([0, 0]); // empty language + translated
            body.extend_from_slice(text);
            png_chunk(b"iTXt", &body)
        };
        let good = png_with(vec![itxt(1, &compressed)]);
        assert_eq!(
            crate::xmp_metadata(&good).title.as_deref(),
            Some("Harbour at dusk"),
            "guard"
        );
        let mut tailed = compressed.clone();
        tailed.extend_from_slice(b"SECRET-TAIL");
        let bad = png_with(vec![itxt(1, &tailed)]);
        assert_eq!(crate::xmp_metadata(&bad).title, None, "zlib tail read");
        let mut wrong_adler = compressed.clone();
        let n = wrong_adler.len();
        wrong_adler[n - 1] ^= 0xFF;
        let bad = png_with(vec![itxt(1, &wrong_adler)]);
        assert_eq!(crate::xmp_metadata(&bad).title, None, "bad Adler read");
        let bad = png_with(vec![itxt(2, &compressed)]);
        assert_eq!(crate::xmp_metadata(&bad).title, None, "flag 2 read");
        // zTXt variant with a tail.
        let mut ztxt = b"XML:com.adobe.xmp\0".to_vec();
        ztxt.push(0);
        ztxt.extend_from_slice(&tailed);
        let bad = png_with(vec![png_chunk(b"zTXt", &ztxt)]);
        assert_eq!(crate::xmp_metadata(&bad).title, None, "zTXt tail read");
    }

    #[test]
    fn xmp_closing_tag_attributes_not_fields() {
        // Attribute scanning included closing tags:
        // </rdf:Description xmp:Rating="5"> fabricated a
        // rating from markup that is not an element.
        let packet = "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
            <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" \
            xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\">\
            </rdf:Description xmp:Rating=\"5\" xmp:Label=\"Red\">\
            </rdf:RDF></x:xmpmeta>";
        let meta = crate::parse_xmp(packet);
        assert_eq!(meta.rating, None, "closing-tag rating");
        assert_eq!(meta.label, None, "closing-tag label");
        let good = "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
            <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" \
            xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\">\
            <rdf:Description xmp:Rating=\"5\"/>\
            </rdf:RDF></x:xmpmeta>";
        assert_eq!(crate::parse_xmp(good).rating, Some(5), "guard");
    }

    fn iim(dataset: u8, data: &[u8]) -> Vec<u8> {
        let mut out = vec![0x1C, 2, dataset];
        out.extend((data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    #[test]
    fn iptc_malformed_repeatable_voids_field() {
        // An oversized/non-UTF8 keyword was skipped and
        // the remaining list reported as complete; a
        // malformed repeatable voids the field (like the
        // keyword-overflow rule).
        let mut stream = iim(25, &[b'k'; 65]);
        stream.extend(iim(25, b"coast"));
        stream.extend(iim(105, b"Harbour"));
        let meta = crate::parse_iim(&stream);
        assert!(
            meta.keywords.is_empty(),
            "partial keywords: {:?}",
            meta.keywords
        );
        assert_eq!(meta.headline.as_deref(), Some("Harbour"));
        let mut stream = iim(25, b"coast");
        stream.extend(iim(25, &[0xFF, 0xFE]));
        stream.extend(iim(25, b"dusk"));
        assert!(
            crate::parse_iim(&stream).keywords.is_empty(),
            "non-UTF8 keyword skipped"
        );
        let mut stream = iim(80, &[b'b'; 33]);
        stream.extend(iim(80, b"Jane"));
        assert_eq!(crate::parse_iim(&stream).byline, None, "partial byline");
        // Guard: two valid keywords still report.
        let mut stream = iim(25, b"coast");
        stream.extend(iim(25, b"dusk"));
        assert_eq!(crate::parse_iim(&stream).keywords.len(), 2, "guard");
    }

    #[test]
    fn webp_bmp_stub_metadata_claims() {
        // Proof21 gated PNG/JPEG claims on a structural
        // image; WebP accepted an empty VP8 chunk or a
        // header-only ANMF, and BMP ICC accepted a
        // zero-geometry stub.
        let packet = crate::hostile::seed_xmp_packet();
        let mut chunks = vp8x(0x04, 1, 1); // XMP flag
        chunks.extend(webp_chunk(b"VP8 ", &[]));
        chunks.extend(webp_chunk(b"XMP ", packet.as_bytes()));
        let stub = webp_wrap(chunks);
        assert_eq!(crate::xmp_metadata(&stub).title, None, "empty VP8 XMP");
        let mut chunks = vp8x(0x02 | 0x04, 1, 1);
        chunks.extend(webp_chunk(b"ANIM", &[0; 6]));
        chunks.extend(anmf(vec![])); // frame header only
        chunks.extend(webp_chunk(b"XMP ", packet.as_bytes()));
        let stub = webp_wrap(chunks);
        assert_eq!(
            crate::xmp_metadata(&stub).title,
            None,
            "header-only ANMF XMP"
        );
        // Guard: real VP8L + XMP still reads.
        let mut chunks = vp8x(0x04, 1, 1);
        chunks.extend(webp_chunk(b"VP8L", &vp8l(1, 1)));
        chunks.extend(webp_chunk(b"XMP ", packet.as_bytes()));
        let good = webp_wrap(chunks);
        assert_eq!(
            crate::xmp_metadata(&good).title.as_deref(),
            Some("Harbour at dusk"),
            "guard"
        );
        // BMP zero-geometry MBED stub.
        let mut bmp = bmp_v5(&icc_profile_min());
        bmp[18..22].copy_from_slice(&0i32.to_le_bytes());
        bmp[22..26].copy_from_slice(&0i32.to_le_bytes());
        assert!(crate::color_info(&bmp).is_none(), "BMP stub ICC claim");
        assert!(
            crate::color_info(&bmp_v5(&icc_profile_min())).is_some(),
            "guard"
        );
    }

    #[test]
    fn png_empty_idat_colour_ordering() {
        // Colour reader treats any IDAT as image-data
        // start (late iCCP void), but strip/embed only
        // counted nonempty IDAT, so they kept/certified
        // an ICC the reader voids.
        let iccp = {
            // iCCP: name, NUL, method 0, compressed profile.
            let mut body = b"ICC\0".to_vec();
            body.push(0);
            body.extend(stored_zlib(&icc_profile_min()));
            png_chunk(b"iCCP", &body)
        };
        let build = |empty_first: bool| {
            let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
            out.extend(png_ihdr(1, 1, 2));
            if empty_first {
                out.extend(png_chunk(b"IDAT", &[]));
            }
            out.extend(iccp.clone());
            out.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0])));
            out.extend(png_chunk(b"IEND", &[]));
            out
        };
        let good = build(false);
        assert!(crate::color_info(&good).is_some(), "guard reads ICC");
        let (stripped, _) = crate::strip_metadata(&good, false).expect("guard strip");
        assert!(crate::color_info(&stripped).is_some(), "guard keeps ICC");
        let bad = build(true);
        assert!(crate::color_info(&bad).is_none(), "reader voids late ICC");
        match crate::strip_metadata(&bad, false) {
            Ok((out, report)) => {
                assert!(
                    !out.windows(4).any(|w| w == b"iCCP"),
                    "strip kept reader-void ICC: {report:?}"
                );
            }
            Err(_) => {} // refusing is also consistent
        }
        if let Ok((out, _)) = crate::embed_xmp(&bad, &title_meta()) {
            assert!(
                !crate::hostile::audit_png(&out).has_errors(),
                "embed certified late ICC: {:?}",
                crate::hostile::audit_png(&out).codes()
            );
        }
    }

    #[test]
    fn tiff_metadata_payload_overlapping_directory() {
        // Tag 700 payload overlapping the next IFD was
        // reinterpreted as XMP; EXIF values already
        // reject overlap with any reachable directory.
        let packet = crate::hostile::seed_xmp_packet();
        // IFD0: image entries + XMP tag pointing at the
        // bytes that are also IFD1 (next pointer). IFD1
        // bytes are crafted so the packet starts there:
        // put packet first, then a valid empty IFD after
        // is impossible, so instead alias: next-IFD offset
        // == packet offset. The packet is not a valid
        // IFD, but the claim must void on overlap alone.
        let mut entries = gray_entries(0);
        entries.push((700, 1, packet.len() as u32, 0));
        let ifd_len = 2 + entries.len() * 12 + 4;
        let strip_at = 8 + ifd_len;
        let packet_at = strip_at + 1;
        entries[5].3 = strip_at as u32;
        let n = entries.len();
        entries[n - 1].3 = packet_at as u32;
        let mut tiff = b"II*\0".to_vec();
        tiff.extend(8u32.to_le_bytes());
        tiff.extend(tiff_ifd(&entries, packet_at as u32));
        tiff.push(0x7F);
        tiff.extend_from_slice(packet.as_bytes());
        assert_eq!(
            crate::xmp_metadata(&tiff).title,
            None,
            "XMP aliasing next IFD read"
        );
        // Guard: same packet, no next IFD.
        let mut tiff = b"II*\0".to_vec();
        tiff.extend(8u32.to_le_bytes());
        tiff.extend(tiff_ifd(&entries, 0));
        tiff.push(0x7F);
        tiff.extend_from_slice(packet.as_bytes());
        assert_eq!(
            crate::xmp_metadata(&tiff).title.as_deref(),
            Some("Harbour at dusk"),
            "guard"
        );
    }

    #[test]
    fn iptc_app13_hidden_exif_carrier_voids() {
        // APP13 headline reported clean while a second
        // EXIF IPTC carrier existed but parsed empty:
        // carrier presence, not nonempty parse, decides
        // ambiguity.
        let irb = {
            let mut out = b"8BIM".to_vec();
            out.extend(0x0404u16.to_be_bytes());
            out.extend([0, 0]);
            let iptc = iim(105, b"Harbour");
            out.extend((iptc.len() as u32).to_be_bytes());
            out.extend_from_slice(&iptc);
            if iptc.len() % 2 == 1 {
                out.push(0);
            }
            let mut body = b"Photoshop 3.0\0".to_vec();
            body.extend(out);
            seg(0xED, &body)
        };
        let good = gray_jpeg(vec![irb.clone()]);
        assert_eq!(
            crate::iptc_metadata(&good).headline.as_deref(),
            Some("Harbour"),
            "guard"
        );
        // EXIF TIFF with tag 33723 whose IPTC parses
        // empty (oversized headline only).
        let exif = {
            let iptc = iim(105, &[b'h'; 100]);
            let entries = [(33723u16, 7u16, iptc.len() as u32, 0u32)];
            let ifd_len = 2 + 12 + 4;
            let iptc_at = 8 + ifd_len;
            let mut tiff = b"II*\0".to_vec();
            tiff.extend(8u32.to_le_bytes());
            let mut e = entries;
            e[0].3 = iptc_at as u32;
            tiff.extend(tiff_ifd(&e, 0));
            tiff.extend_from_slice(&iptc);
            let mut body = b"Exif\0\0".to_vec();
            body.extend(tiff);
            seg(0xE1, &body)
        };
        let bad = gray_jpeg(vec![irb, exif]);
        assert!(
            crate::iptc_metadata(&bad).is_empty(),
            "hidden EXIF carrier: {:?}",
            crate::iptc_metadata(&bad).headline
        );
    }

    #[test]
    fn icc_profile_exact_not_quadratic() {
        // Gap accounting scanned every tag extent per
        // nonzero byte: 256 tags with the big extent
        // last made ~1B range checks in colour reads.
        let total = 4 * 1024 * 1024usize;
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
        let tags = 256usize;
        profile[128..132].copy_from_slice(&(tags as u32).to_be_bytes());
        let table_end = 132 + tags * 12;
        // First 255 extents: 4 bytes each at the very end.
        // Last extent: everything from table_end to near
        // the end, filled nonzero.
        let big_start = table_end;
        let big_end = total - 255 * 4;
        for i in 0..tags {
            let at = 132 + i * 12;
            profile[at..at + 4].copy_from_slice(b"desc");
            let (off, size) = if i + 1 == tags {
                (big_start, big_end - big_start)
            } else {
                (big_end + i * 4, 4)
            };
            profile[at + 4..at + 8].copy_from_slice(&(off as u32).to_be_bytes());
            profile[at + 8..at + 12].copy_from_slice(&(size as u32).to_be_bytes());
        }
        for b in &mut profile[big_start..big_end] {
            *b = 0x41;
        }
        // Embed via PNG iCCP (compressed stored blocks
        // would exceed u16; use WebP ICCP raw instead).
        let mut chunks = vp8x(0x20, 1, 1);
        chunks.extend(webp_chunk(b"ICCP", &profile));
        chunks.extend(webp_chunk(b"VP8L", &vp8l(1, 1)));
        let data = webp_wrap(chunks);
        let start = std::time::Instant::now();
        let _ = crate::color_info(&data);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "profile accounting quadratic: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn xmp_namespace_mismatched_close_scope() {
        // A mismatched close never popped the element,
        // so its xmlns:dc declaration leaked to a later
        // sibling and validated a title out of scope.
        let packet = "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
            <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
            <a xmlns:dc=\"http://purl.org/dc/elements/1.1/\"></b>\
            <dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">Real</rdf:li></rdf:Alt></dc:title>\
            </rdf:RDF></x:xmpmeta>";
        assert_eq!(crate::parse_xmp(packet).title, None, "scope leak");
        // Deep nesting + mismatched closes must not be
        // quadratic in the namespace pass.
        let mut deep = String::from("<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">");
        for _ in 0..30_000 {
            deep.push_str("<a>");
        }
        for _ in 0..30_000 {
            deep.push_str("</b>");
        }
        deep.push_str("</x:xmpmeta>");
        let start = std::time::Instant::now();
        let _ = crate::parse_xmp(&deep);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "namespace pass quadratic: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn iptc_byline_bounded_and_dedupe_not_quadratic() {
        // Byline dedupe rescanned the joined string per
        // dataset and the joined byline was unbounded
        // (keywords already cap/void).
        let mut stream = Vec::new();
        for i in 0..6000 {
            let name = format!("{:028}{:04}", i, i);
            stream.extend(iim(80, name.as_bytes()));
        }
        let start = std::time::Instant::now();
        let meta = crate::parse_iim(&stream);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "byline dedupe quadratic: {:?}",
            start.elapsed()
        );
        match &meta.byline {
            None => {}
            Some(b) => assert!(b.len() <= 512, "byline unbounded: {}", b.len()),
        }
        // Guard: a few distinct bylines join in order.
        let mut stream = iim(80, b"Jane");
        stream.extend(iim(80, b"John"));
        assert_eq!(
            crate::parse_iim(&stream).byline.as_deref(),
            Some("Jane; John"),
            "guard"
        );
    }

    // ------------------------------------------------ agent / app

    #[test]
    fn agent_rename_multibyte_stem_no_panic() {
        // valid_basename sliced stem[..3] for the COM/LPT
        // check: a 4-byte stem ending in a multibyte
        // char panicked instead of renaming/refusing.
        let dir = temp_dir("rename-multibyte");
        let photo = dir.join("a.jpg");
        std::fs::write(&photo, b"x").unwrap();
        let mut api =
            crate::AgentApi::new(crate::Gallery::new(vec![photo.clone()], 0), control_perms());
        let renamed = api.rename_image(0, "ab\u{e9}.jpg", true, 1);
        assert!(renamed.is_ok(), "multibyte rename: {renamed:?}");
        assert!(dir.join("ab\u{e9}.jpg").is_file());
        // Guard: device names still refused.
        assert!(api.rename_image(0, "COM1.jpg", true, 2).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_summary_extension_sanitized_capped() {
        // Proof21 cleaned name/path; extension was raw
        // and uncapped, so bidi/control rode into every
        // listing.
        let gallery = crate::Gallery::new(
            vec![
                PathBuf::from("/p/a.\u{202e}gpj"),
                PathBuf::from(format!("/p/b.{}", "x".repeat(100_000))),
                PathBuf::from("/p/c.jpg"),
            ],
            0,
        );
        let api = crate::AgentApi::new(gallery, control_perms());
        let list = api.list_images(10).unwrap();
        assert!(
            !list[0].extension.contains('\u{202e}'),
            "extension injection: {:?}",
            list[0].extension
        );
        assert!(
            list[1].extension.len() <= 4096,
            "extension uncapped: {}",
            list[1].extension.len()
        );
        assert_eq!(list[2].extension, "jpg", "guard");
    }

    #[test]
    fn agent_report_names_sanitized() {
        // Exif/Metadata/Analysis report names and decode
        // errors carried the raw filename; summary and
        // view-state were sanitised in proof21.
        let dir = temp_dir("report-names");
        let img = render::Image::new(4, 4, vec![0xff80_4020; 16]);
        let evil = dir.join("evil\u{202e}\nname.png");
        std::fs::write(&evil, crate::ExportFormat::Png.encode(&img)).unwrap();
        let broken = dir.join("broken\u{202e}\nname.png");
        std::fs::write(&broken, b"not a png").unwrap();
        let mut api =
            crate::AgentApi::new(crate::Gallery::new(vec![evil, broken], 0), control_perms());
        let clean = |s: &str, what: &str| {
            assert!(
                !s.contains('\u{202e}') && !s.contains('\n'),
                "{what} injection: {s:?}"
            );
        };
        clean(&api.read_exif(Some(0), 1).unwrap().name, "exif name");
        clean(
            &api.read_metadata(Some(0), 2).unwrap().name,
            "metadata name",
        );
        clean(
            &api.analyze_image(Some(0), 3).unwrap().name,
            "analysis name",
        );
        let err = api.analyze_image(Some(1), 4).unwrap_err();
        clean(&err, "decode error");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_rename_dotfile_image() {
        // A file literally named ".jpg" is a gallery
        // image with known format, but rename refused
        // every target because Path::extension is None.
        let dir = temp_dir("rename-dotfile");
        let photo = dir.join(".jpg");
        std::fs::write(&photo, b"x").unwrap();
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![photo], 0), control_perms());
        assert!(
            api.rename_image(0, "photo.png", true, 1).is_err(),
            "extension change guard"
        );
        let renamed = api.rename_image(0, "photo.jpg", true, 2);
        assert!(renamed.is_ok(), "dotfile rename: {renamed:?}");
        assert!(dir.join("photo.jpg").is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_rename_sidecar_length_cap() {
        // Basename cap was 255, but the edit sidecar is
        // "<name>.crabbyedit" (+11): a 255-byte rename
        // reported Ok and every later edit failed, or
        // rolled back after moving the photo.
        let dir = temp_dir("rename-sidecar-cap");
        let photo = dir.join("a.jpg");
        std::fs::write(&photo, b"x").unwrap();
        let mut api =
            crate::AgentApi::new(crate::Gallery::new(vec![photo.clone()], 0), control_perms());
        let long = format!("{}.jpg", "n".repeat(251)); // 255 bytes
        assert_eq!(long.len(), 255);
        assert!(
            api.rename_image(0, &long, true, 1).is_err(),
            "255-byte rename accepted"
        );
        assert!(photo.is_file(), "photo moved");
        // With an existing sidecar the same refusal must
        // happen before anything moves.
        std::fs::write(dir.join("a.jpg.crabbyedit"), b"filter none\n").unwrap();
        assert!(api.rename_image(0, &long, true, 3).is_err());
        assert!(photo.is_file(), "photo moved with sidecar");
        assert!(dir.join("a.jpg.crabbyedit").is_file(), "sidecar moved");
        // Guard: 244-byte name (sidecar exactly 255) works.
        let ok_name = format!("{}.jpg", "n".repeat(240));
        assert_eq!(ok_name.len(), 244);
        assert!(api.rename_image(0, &ok_name, true, 2).is_ok(), "244 guard");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_scan_forged_over_cap_not_quadratic() {
        // Grouping caps at MAX_TOOL_PHOTOS, but a forged
        // DuplicateScan validated pairwise with no cap:
        // 4000 identical members = 16M pairs per pass,
        // and reclaimable bytes counted a group no scan
        // could produce.
        let facts: Vec<crate::PhotoFacts> = (0..4000)
            .map(|i| crate::PhotoFacts {
                index: i,
                name: format!("p{i}.jpg"),
                width: 10,
                height: 10,
                bytes: 100,
                dhash: 0,
                ahash: 0,
                sharpness: 1.0,
                entropy_bits: 1.0,
                mean_rgb: [0.0; 3],
                exact_hash: 42,
            })
            .collect();
        let scan = crate::DuplicateScan {
            facts,
            groups: vec![crate::DuplicateGroup {
                members: (0..4000).collect(),
                keeper: 0,
                kind: crate::DuplicateKind::Exact,
                max_distance: 0,
                reclaimable_bytes: 399_900,
            }],
            failures: Vec::new(),
        };
        let start = std::time::Instant::now();
        assert_eq!(scan.reclaimable_bytes(), 0, "over-cap group counted");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "valid_groups quadratic: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn library_insert_name_rederived() {
        // Insert normalised rating/tags but kept a forged
        // display name: search matched the spoofed token
        // and panels printed bidi/control injection.
        let mut lib = crate::PhotoLibrary::new();
        let mut entry = crate::PhotoEntry::new(PathBuf::from("/p/a.jpg"), 0);
        entry.name = "evil\u{202e}gpj\nsecret".into();
        let id = lib.insert(entry);
        let stored = lib.get(id).expect("inserted");
        assert_eq!(stored.name, "a.jpg", "forged name kept");
        assert!(
            lib.search(&crate::PhotoQuery::text("secret")).is_empty(),
            "spoofed token searchable"
        );
        assert_eq!(lib.search(&crate::PhotoQuery::text("a.jpg")).len(), 1);
    }

    #[test]
    fn agent_contact_sheet_skips_unreadable_crowdout() {
        // Only the first 120 paths were attempted: 120
        // missing files crowded out every readable photo
        // and the sheet errored despite a valid scope.
        let dir = temp_dir("contact-crowdout");
        let mut paths: Vec<PathBuf> = (0..120)
            .map(|i| dir.join(format!("missing{i}.png")))
            .collect();
        let img = render::Image::new(4, 4, vec![0xff80_4020; 16]);
        let real = dir.join("real.png");
        std::fs::write(&real, crate::ExportFormat::Png.encode(&img)).unwrap();
        paths.push(real);
        let mut api = crate::AgentApi::new(crate::Gallery::new(paths, 0), control_perms());
        let sheet = api.contact_sheet(crate::BatchSettings::default(), true, 1);
        assert!(sheet.is_ok(), "contact sheet crowd-out: {sheet:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gallery_navigation_not_quadratic() {
        // next() rebuilt the whole effective gallery
        // (hash sets + clones) on every step: one
        // slideshow cycle over a capped gallery was
        // quadratic even when already normalised.
        let paths: Vec<PathBuf> = (0..5000)
            .map(|i| PathBuf::from(format!("/photos/folder-{}/img-{i:05}.jpg", i % 50)))
            .collect();
        let mut gallery = crate::Gallery::new(paths, 0);
        let start = std::time::Instant::now();
        for _ in 0..5000 {
            assert!(gallery.next());
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "navigation quadratic: {:?}",
            start.elapsed()
        );
        assert_eq!(gallery.index, 0, "wrapped to start");
    }

    #[test]
    fn library_id_lookup_not_quadratic() {
        // id_index only covered issuance; get/entry_mut
        // linear-scanned per call, so bulk curation over
        // a large library was quadratic.
        let mut lib = crate::PhotoLibrary::new();
        let mut ids = Vec::new();
        for i in 0..60_000 {
            ids.push(lib.insert(crate::PhotoEntry::new(
                PathBuf::from(format!("/p/img-{i:06}.jpg")),
                0,
            )));
        }
        let start = std::time::Instant::now();
        for &id in ids.iter().rev() {
            assert!(lib.set_favorite(id, true));
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "id lookup quadratic: {:?}",
            start.elapsed()
        );
        assert!(lib.get(ids[0]).unwrap().favorite);
    }
}
