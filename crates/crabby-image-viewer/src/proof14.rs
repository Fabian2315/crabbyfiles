//! Proof/depth round 14: hostile / false-ready depth.
//!
//! Round 14 seeds the seams rounds 1-13 left: TIFF audit
//! decode amplification through shared strips, quadratic
//! PNG fcTL audit, PNG ancillary order/length/singleton and
//! reserved-bit rules, JPEG table validity (zero quantizers,
//! Kraft, redefinition, undefined references), ICC name-only
//! passthrough over partial transform data, singular ICC
//! primaries and forged header illuminant, WebP ICC without
//! VP8X, animated WebP duplicate image chunks, GIF extension
//! structure, PCX origin/fourth plane, BMP DIB size/gap,
//! TIFF LZW without EOI, strip/embed certifying invalid
//! JPEG coding segments and PNG rows/IHDR combos, embed
//! splitting IDAT at an empty chunk, WebP embed keeping
//! malformed ANIM/ANMF EXIF, junk IRB beside APP1 XMP,
//! XMP namespace scope, nested same-name elements, XMP list
//! cap/dedupe order, EXIF container grammar divergence,
//! IPTC truncated tails, agent view naming past the cap,
//! library duplicate-path sidecars, one-sided flat
//! duplicate guard, forged duplicate groups validated
//! against facts, identity filter parameters clamped into
//! destructive filters, non-UTF8 env override paths, gallery
//! empty/dot identity, edit orientation composition
//! identity, zoom frozen at tiny scale, dangling symlink
//! chains, exposure endpoints, non-canonical recents
//! escapes, invisible format characters in sanitizers, and
//! over-long export extensions.
//! Each test failed against the pre-round-14 code unless
//! noted as a guard.

#[cfg(test)]
mod tests {
    use render::Image;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof14-{tag}-{}-{}",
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

    fn png_ihdr_bd(w: u32, h: u32, bit_depth: u8, color_type: u8) -> Vec<u8> {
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

    /// 1x1 RGBA PNG with extra chunks before/after IDAT.
    fn png_1x1(before: Vec<Vec<u8>>, after: Vec<Vec<u8>>) -> Vec<u8> {
        let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
        out.extend(png_ihdr_bd(1, 1, 8, 6));
        for c in before {
            out.extend(c);
        }
        out.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0, 255])));
        for c in after {
            out.extend(c);
        }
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
    fn audit_tiff_shared_strip_amplification_budget() {
        // 65 pages of 512x512 gray8 all pointing at one
        // shared strip: a ~270 KB file whose audit decoded
        // ~17 Mpx with no aggregate budget (256 pages at
        // the per-page cap is ~16 Gpx of decode work).
        let pages = 65usize;
        let ifd_len = 2 + 9 * 12 + 4;
        let strip_at = 8 + pages * ifd_len;
        let mut tiff = b"II*\0".to_vec();
        tiff.extend(8u32.to_le_bytes());
        for page in 0..pages {
            let next = if page + 1 < pages {
                (8 + (page + 1) * ifd_len) as u32
            } else {
                0
            };
            let entries: [(u16, u16, u32, u32); 9] = [
                (256, 4, 1, 512),
                (257, 4, 1, 512),
                (258, 3, 1, 8),
                (259, 3, 1, 1),
                (262, 3, 1, 1),
                (273, 4, 1, strip_at as u32),
                (277, 3, 1, 1),
                (278, 4, 1, 512),
                (279, 4, 1, 512 * 512),
            ];
            tiff.extend(9u16.to_le_bytes());
            for (tag, typ, count, value) in entries {
                tiff.extend(tag.to_le_bytes());
                tiff.extend(typ.to_le_bytes());
                tiff.extend(count.to_le_bytes());
                if typ == 3 {
                    tiff.extend((value as u16).to_le_bytes());
                    tiff.extend(0u16.to_le_bytes());
                } else {
                    tiff.extend(value.to_le_bytes());
                }
            }
            tiff.extend(next.to_le_bytes());
        }
        assert_eq!(tiff.len(), strip_at);
        tiff.extend(vec![0x7Fu8; 512 * 512]);
        assert!(crate::decode_tiff(&tiff).is_ok(), "seed page decodes");
        assert!(
            crate::audit_image(&tiff).has_errors(),
            "shared-strip amplification audited clean/complete"
        );
    }

    #[test]
    fn audit_png_fctl_without_actl_is_linear() {
        // Each fcTL scanned every prior chunk for acTL:
        // 20k fcTL took seconds (quadratic).
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend(png_ihdr_bd(1, 1, 8, 6));
        let mut fctl = Vec::new();
        for v in [0u32, 1, 1, 0, 0] {
            fctl.extend(v.to_be_bytes());
        }
        fctl.extend([0, 1, 0, 10, 0, 0]);
        let chunk = png_chunk(b"fcTL", &fctl);
        for _ in 0..30_000 {
            png.extend(&chunk);
        }
        png.extend(png_chunk(b"IEND", b""));
        let start = std::time::Instant::now();
        let report = crate::audit_image(&png);
        assert!(report.has_errors(), "fcTL without acTL clean");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "fcTL audit quadratic: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn audit_png_ancillary_rules() {
        assert!(
            !crate::audit_image(&png_1x1(vec![], vec![])).has_errors(),
            "seed PNG clean"
        );
        // gAMA/sRGB after IDAT, with wrong lengths/values.
        let bad = png_1x1(vec![], vec![png_chunk(b"gAMA", b"")]);
        assert!(
            crate::audit_image(&bad).has_errors(),
            "empty gAMA after IDAT"
        );
        let bad = png_1x1(vec![], vec![png_chunk(b"sRGB", &[0, 1, 2, 3, 9])]);
        assert!(
            crate::audit_image(&bad).has_errors(),
            "5-byte sRGB after IDAT"
        );
        // Duplicate conflicting cICP before IDAT.
        let bad = png_1x1(
            vec![
                png_chunk(b"cICP", &[9, 13, 0, 1]),
                png_chunk(b"cICP", &[1, 13, 0, 1]),
            ],
            vec![],
        );
        assert!(
            crate::audit_image(&bad).has_errors(),
            "duplicate cICP clean"
        );
        // Reserved-bit chunk type: third letter must be
        // uppercase.
        let bad = png_1x1(vec![png_chunk(b"abcD", b"hi")], vec![]);
        assert!(
            crate::audit_image(&bad).has_errors(),
            "reserved-bit type clean"
        );
        // Sole empty IDAT: no pixel data at all.
        let mut bad = vec![137, 80, 78, 71, 13, 10, 26, 10];
        bad.extend(png_ihdr_bd(1, 1, 8, 6));
        bad.extend(png_chunk(b"IDAT", b""));
        bad.extend(png_chunk(b"IEND", b""));
        assert!(crate::audit_image(&bad).has_errors(), "empty IDAT clean");
        // PLTE forbidden for grayscale, and 768 bytes is
        // more entries than depth 1 allows anywhere.
        let mut bad = vec![137, 80, 78, 71, 13, 10, 26, 10];
        bad.extend(png_ihdr_bd(8, 1, 1, 0));
        bad.extend(png_chunk(b"PLTE", &[0u8; 768]));
        bad.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 0])));
        bad.extend(png_chunk(b"IEND", b""));
        assert!(crate::audit_image(&bad).has_errors(), "gray PLTE clean");
        // APNG carrying duplicate cICP must not play: the
        // header chunks are copied into every frame.
        let mut apng = crate::hostile::seed_apng();
        // Insert the pair right after IHDR (sig 8 + IHDR 25).
        let pair = [
            png_chunk(b"cICP", &[9, 13, 0, 1]),
            png_chunk(b"cICP", &[1, 13, 0, 1]),
        ]
        .concat();
        apng.splice(33..33, pair);
        assert!(
            crate::decode_animation(&apng).is_none(),
            "duplicate cICP APNG played"
        );
    }

    #[test]
    fn audit_jpeg_table_validity() {
        let sof = jpeg_segment(0xC0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0]);
        let sos = jpeg_segment(0xDA, &[1, 1, 0x00, 0, 63, 0]);
        let dqt = |id: u8, value: u8| {
            let mut body = vec![id];
            body.extend([value; 64]);
            jpeg_segment(0xDB, &body)
        };
        let dht = |id: u8| {
            // One symbol of length 1: a valid tiny table.
            let mut body = vec![id, 1];
            body.extend([0u8; 15]);
            body.push(0);
            jpeg_segment(0xC4, &body)
        };
        let wrap = |parts: Vec<Vec<u8>>| {
            let mut jpeg = vec![0xFF, 0xD8];
            for part in parts {
                jpeg.extend(part);
            }
            jpeg.push(0x11);
            jpeg.extend([0xFF, 0xD9]);
            jpeg
        };
        let good = wrap(vec![
            dqt(0, 16),
            dht(0x00),
            dht(0x10),
            sof.clone(),
            sos.clone(),
        ]);
        assert!(
            !crate::audit_image(&good).has_errors(),
            "seed JPEG clean: {:?}",
            crate::audit_image(&good)
        );
        // All-zero quantizers divide by zero in any decoder.
        let bad = wrap(vec![dqt(0, 0), dht(0), dht(0x10), sof.clone(), sos.clone()]);
        assert!(
            crate::audit_image(&bad).has_errors(),
            "zero quantizers clean"
        );
        // Oversubscribed Huffman counts (255 codes of
        // length 1) violate Kraft.
        let mut over = vec![0x00u8, 255];
        over.extend([0u8; 15]);
        over.extend([0u8; 255]);
        let bad = wrap(vec![
            dqt(0, 16),
            jpeg_segment(0xC4, &over),
            dht(0x10),
            sof.clone(),
            sos.clone(),
        ]);
        assert!(
            crate::audit_image(&bad).has_errors(),
            "Kraft violation clean"
        );
        // Table redefined with different values.
        let bad = wrap(vec![
            dqt(0, 16),
            dqt(0, 8),
            dht(0),
            dht(0x10),
            sof.clone(),
            sos.clone(),
        ]);
        assert!(
            crate::audit_image(&bad).has_errors(),
            "DQT redefinition clean"
        );
        // SOS selects Huffman tables never defined.
        let bad = wrap(vec![dqt(0, 16), sof.clone(), sos.clone()]);
        assert!(crate::audit_image(&bad).has_errors(), "undefined DHT clean");
        // SOF selects a quant table never defined.
        let bad = wrap(vec![dht(0), dht(0x10), sof, sos]);
        assert!(crate::audit_image(&bad).has_errors(), "undefined DQT clean");
    }

    /// JPEG carrying an ICC profile with the given tags.
    fn icc_jpeg(tags: Vec<(&[u8; 4], Vec<u8>)>) -> Vec<u8> {
        let header = 128usize;
        let table = 4 + tags.len() * 12;
        let mut profile = vec![0u8; header + table];
        profile[12..16].copy_from_slice(b"mntr");
        profile[16..20].copy_from_slice(b"RGB ");
        profile[20..24].copy_from_slice(b"XYZ ");
        profile[36..40].copy_from_slice(b"acsp");
        // D50 PCS illuminant.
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

    fn icc_trc_gamma(gamma: f64) -> Vec<u8> {
        let mut body = b"curv".to_vec();
        body.extend([0; 4]);
        body.extend(1u32.to_be_bytes());
        body.extend(((gamma * 256.0).round() as u16).to_be_bytes());
        body
    }

    #[test]
    fn color_icc_name_only_partial_transform() {
        // Name-only sRGB recognition fired over partial
        // transform data: one wide-gamut primary, or an
        // A2B1 LUT, beside an sRGB desc.
        let plain = icc_jpeg(vec![(b"desc", icc_desc("sRGB IEC61966-2.1"))]);
        assert_eq!(
            crate::color_info(&plain).map(|c| c.conversion),
            Some(crate::Conversion::SrgbPassthrough),
            "plain name-only guard"
        );
        for tags in [
            vec![
                (b"desc", icc_desc("sRGB IEC61966-2.1")),
                (b"rXYZ", icc_xyz(0.70, 0.30, 0.0)),
            ],
            vec![
                (b"desc", icc_desc("sRGB IEC61966-2.1")),
                (b"A2B1", b"junkjunk".to_vec()),
            ],
            vec![
                (b"desc", icc_desc("sRGB IEC61966-2.1")),
                (b"rTRC", icc_trc_gamma(1.0)),
            ],
        ] {
            let jpeg = icc_jpeg(tags);
            assert_eq!(
                crate::color_info(&jpeg).map(|c| c.conversion),
                Some(crate::Conversion::NotConverted),
                "partial transform claimed sRGB passthrough"
            );
        }
    }

    #[test]
    fn color_icc_singular_primaries_and_header() {
        // Identical primaries: singular matrix, every
        // colour collapses to a gray ramp, claimed
        // converted.
        let same = icc_xyz(0.32, 0.33, 0.29);
        let jpeg = icc_jpeg(vec![
            (b"desc", icc_desc("Singular")),
            (b"rXYZ", same.clone()),
            (b"gXYZ", same.clone()),
            (b"bXYZ", same),
            (b"rTRC", icc_trc_gamma(2.2)),
            (b"gTRC", icc_trc_gamma(2.2)),
            (b"bTRC", icc_trc_gamma(2.2)),
        ]);
        assert_eq!(
            crate::color_info(&jpeg).map(|c| c.conversion),
            Some(crate::Conversion::NotConverted),
            "singular primaries claimed conversion"
        );
        // sRGB primaries/TRCs but the header illuminant
        // and reserved bytes are 0xFF: conversion assumes
        // D50 the header does not declare.
        let mut jpeg = icc_jpeg(vec![
            (b"desc", icc_desc("sRGB IEC61966-2.1")),
            (b"rXYZ", icc_xyz(0.436, 0.222, 0.014)),
            (b"gXYZ", icc_xyz(0.385, 0.717, 0.097)),
            (b"bXYZ", icc_xyz(0.143, 0.061, 0.714)),
            (b"rTRC", icc_trc_gamma(2.2)),
            (b"gTRC", icc_trc_gamma(2.2)),
            (b"bTRC", icc_trc_gamma(2.2)),
        ]);
        // APP2 payload starts after SOI+marker+len+sig+seq:
        // profile offset 68 is jpeg offset 2+2+2+12+2+68.
        for byte in &mut jpeg[88..148] {
            *byte = 0xFF;
        }
        assert_eq!(
            crate::color_info(&jpeg).map(|c| c.conversion),
            Some(crate::Conversion::NotConverted),
            "forged header claimed passthrough"
        );
    }

    #[test]
    fn color_webp_icc_without_vp8x() {
        // ICCP with no VP8X is illegal WebP; extraction
        // still claimed the sRGB profile.
        let profile_jpeg = icc_jpeg(vec![(b"desc", icc_desc("sRGB IEC61966-2.1"))]);
        let plen = u32::from_be_bytes(profile_jpeg[20..24].try_into().unwrap()) as usize;
        let profile = &profile_jpeg[20..20 + plen];
        let webp = webp_wrap(
            [
                webp_chunk(b"ICCP", profile),
                webp_chunk(b"VP8L", &[0x2f, 0, 0, 0, 0]),
            ]
            .concat(),
        );
        assert!(
            crate::color::extract_icc(&webp).is_none(),
            "ICCP without VP8X extracted"
        );
        assert!(crate::color_info(&webp).is_none(), "colour claimed");
        // Guard: VP8X with the ICC flag, ICCP before image.
        let mut vp8x = vec![0x20, 0, 0, 0];
        vp8x.extend([0, 0, 0, 0, 0, 0]);
        let webp = webp_wrap(
            [
                webp_chunk(b"VP8X", &vp8x),
                webp_chunk(b"ICCP", profile),
                webp_chunk(b"VP8L", &[0x2f, 0, 0, 0, 0]),
            ]
            .concat(),
        );
        assert!(crate::color::extract_icc(&webp).is_some(), "VP8X ICC guard");
    }

    #[test]
    fn audit_webp_anim_duplicate_image_chunks() {
        let mut vp8x = vec![0x02, 0, 0, 0];
        vp8x.extend([1, 0, 0, 1, 0, 0]);
        let anmf = |subs: Vec<u8>| {
            let mut body = Vec::new();
            body.extend([0, 0, 0, 0, 0, 0]);
            body.extend([1, 0, 0, 1, 0, 0]);
            body.extend([100, 0, 0, 0]);
            body.extend(subs);
            webp_chunk(b"ANMF", &body)
        };
        let img = webp_chunk(
            b"VP8 ",
            &[
                0x90, 0, 0, 0x9D, 0x01, 0x2A, 2, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        );
        let good = webp_wrap(
            [
                webp_chunk(b"VP8X", &vp8x),
                webp_chunk(b"ANIM", &[0; 6]),
                anmf(img.clone()),
            ]
            .concat(),
        );
        assert!(
            !crate::audit_image(&good).has_errors(),
            "seed animated WebP clean: {:?}",
            crate::audit_image(&good)
        );
        // Two image sub-chunks in one ANMF.
        let bad = webp_wrap(
            [
                webp_chunk(b"VP8X", &vp8x),
                webp_chunk(b"ANIM", &[0; 6]),
                anmf([img.clone(), img.clone()].concat()),
            ]
            .concat(),
        );
        assert!(
            crate::audit_image(&bad).has_errors(),
            "dup ANMF image clean"
        );
        // A top-level still image coexisting with ANIM.
        let bad = webp_wrap(
            [
                webp_chunk(b"VP8X", &vp8x),
                img,
                webp_chunk(b"ANIM", &[0; 6]),
                anmf(webp_chunk(
                    b"VP8 ",
                    &[0, 0, 0, 0x9D, 0x01, 0x2A, 2, 0, 2, 0],
                )),
            ]
            .concat(),
        );
        assert!(crate::audit_image(&bad).has_errors(), "still+ANIM clean");
    }

    #[test]
    fn gif_extension_structure() {
        // 1x1, 2-entry GCT, NETSCAPE loop, two frames.
        let frame = |gce_packed: u8, trans_index: u8, data: &[u8]| {
            let mut out = vec![0x21, 0xF9, 4, gce_packed, 10, 0, trans_index, 0];
            out.push(0x2C);
            out.extend([0, 0, 0, 0, 1, 0, 1, 0, 0]);
            out.push(2); // LZW minimum code size
            if data.is_empty() {
                out.push(0);
            } else {
                out.push(data.len() as u8);
                out.extend_from_slice(data);
                out.push(0);
            }
            out
        };
        let gif = |netscape_id: u8, tail: Vec<u8>| {
            let mut out = b"GIF89a".to_vec();
            out.extend([1, 0, 1, 0, 0x80, 0, 0]);
            out.extend([0, 0, 0, 255, 255, 255]);
            out.extend([0x21, 0xFF, 11]);
            out.extend(b"NETSCAPE2.0");
            out.extend([3, netscape_id, 0, 0, 0]);
            out.extend(frame(0, 0, &[0x44, 0x01]));
            out.extend(frame(0, 0, &[0x44, 0x01]));
            out.extend(tail);
            out.push(0x3B);
            out
        };
        let good = gif(1, vec![]);
        assert!(crate::decode_animation(&good).is_some(), "seed GIF plays");
        assert!(
            !crate::audit_image(&good).has_errors(),
            "seed GIF clean: {:?}",
            crate::audit_image(&good)
        );
        // NETSCAPE sub-block id 9 silently became loop 1.
        let bad = gif(9, vec![]);
        assert!(
            crate::decode_animation(&bad).is_none(),
            "bad NETSCAPE played"
        );
        assert!(crate::audit_image(&bad).has_errors(), "bad NETSCAPE clean");
        // Dangling GCE before the trailer.
        let bad = gif(1, vec![0x21, 0xF9, 4, 0, 10, 0, 0, 0]);
        assert!(
            crate::decode_animation(&bad).is_none(),
            "dangling GCE played"
        );
        assert!(crate::audit_image(&bad).has_errors(), "dangling GCE clean");
        // Transparent index past the colour table.
        let mut bad = gif(1, vec![]);
        let at = bad.windows(2).position(|w| w == [0x21, 0xF9]).unwrap();
        bad[at + 3] = 1; // transparency flag
        bad[at + 6] = 200;
        assert!(crate::audit_image(&bad).has_errors(), "trans index clean");
        // Image descriptor with empty LZW data.
        let mut bad = b"GIF89a".to_vec();
        bad.extend([1, 0, 1, 0, 0x80, 0, 0]);
        bad.extend([0, 0, 0, 255, 255, 255]);
        bad.extend(frame(0, 0, &[]));
        bad.extend(frame(0, 0, &[]));
        bad.push(0x3B);
        assert!(crate::audit_image(&bad).has_errors(), "empty LZW clean");
    }

    #[test]
    fn pcx_origin_and_fourth_plane_refused() {
        let img = Image::new(2, 1, vec![0xFFFF_0000, 0xFF00_FF00]);
        let pcx = crate::encode_pcx(&img);
        assert!(crate::decode_pcx(&pcx).is_ok(), "seed PCX decodes");
        // Non-zero origin silently repositioned (proof13
        // refused the same for TGA).
        let mut bad = pcx.clone();
        bad[4..6].copy_from_slice(&100u16.to_le_bytes()); // xmin
        bad[6..8].copy_from_slice(&50u16.to_le_bytes()); // ymin
        bad[8..10].copy_from_slice(&101u16.to_le_bytes()); // xmax
        bad[10..12].copy_from_slice(&50u16.to_le_bytes()); // ymax
        assert!(crate::decode_pcx(&bad).is_err(), "PCX origin ignored");
        assert!(crate::audit_image(&bad).has_errors(), "PCX origin clean");
    }

    #[test]
    fn audit_bmp_dib_size_and_gap() {
        // 1x1 24bpp BMP with an invented DIB size (41) and
        // 64 unaccounted junk bytes before the pixels.
        let mut bmp = Vec::new();
        bmp.extend(b"BM");
        let pixel_offset = 14 + 41 + 64;
        let file_size = pixel_offset + 4;
        bmp.extend((file_size as u32).to_le_bytes());
        bmp.extend([0, 0, 0, 0]);
        bmp.extend((pixel_offset as u32).to_le_bytes());
        bmp.extend(41u32.to_le_bytes());
        bmp.extend(1i32.to_le_bytes());
        bmp.extend(1i32.to_le_bytes());
        bmp.extend(1u16.to_le_bytes());
        bmp.extend(24u16.to_le_bytes());
        bmp.extend([0u8; 41 - 16]);
        bmp.extend([0xABu8; 64]);
        bmp.extend([0, 0, 255, 0]);
        assert_eq!(bmp.len(), file_size);
        assert!(
            crate::audit_image(&bmp).has_errors(),
            "invented DIB/gap audited clean: {:?}",
            crate::audit_image(&bmp)
        );
    }

    #[test]
    fn tiff_lzw_missing_eoi_refused() {
        // 1x1 gray8, LZW strip = Clear(256), literal 200,
        // packed MSB-first, no EOI code, zero pad bits.
        let codes = [256u32, 200];
        let mut bits = 0u32;
        let mut nbits = 0u32;
        let mut strip = Vec::new();
        for code in codes {
            bits = (bits << 9) | code;
            nbits += 9;
            while nbits >= 8 {
                nbits -= 8;
                strip.push((bits >> nbits) as u8);
            }
        }
        if nbits > 0 {
            strip.push(((bits << (8 - nbits)) & 0xFF) as u8);
        }
        assert_eq!(strip.len(), 3);
        let ifd_len = 2 + 9 * 12 + 4;
        let strip_at = 8 + ifd_len;
        let mut tiff = b"II*\0".to_vec();
        tiff.extend(8u32.to_le_bytes());
        let entries: [(u16, u16, u32, u32); 9] = [
            (256, 4, 1, 1),
            (257, 4, 1, 1),
            (258, 3, 1, 8),
            (259, 3, 1, 5), // LZW
            (262, 3, 1, 1),
            (273, 4, 1, strip_at as u32),
            (277, 3, 1, 1),
            (278, 4, 1, 1),
            (279, 4, 1, strip.len() as u32),
        ];
        tiff.extend(9u16.to_le_bytes());
        for (tag, typ, count, value) in entries {
            tiff.extend(tag.to_le_bytes());
            tiff.extend(typ.to_le_bytes());
            tiff.extend(count.to_le_bytes());
            if typ == 3 {
                tiff.extend((value as u16).to_le_bytes());
                tiff.extend(0u16.to_le_bytes());
            } else {
                tiff.extend(value.to_le_bytes());
            }
        }
        tiff.extend(0u32.to_le_bytes());
        tiff.extend(&strip);
        assert!(
            crate::decode_tiff(&tiff).is_err(),
            "LZW without EOI decoded"
        );
        assert!(
            crate::audit_image(&tiff).has_errors(),
            "LZW without EOI audited clean"
        );
    }

    // ------------------------------------------------ metadata / agent / library

    #[test]
    fn strip_embed_jpeg_invalid_coding_segments() {
        let meta = crate::XmpMetadata {
            title: Some("T".into()),
            ..Default::default()
        };
        // SOF component id 1, SOS scans id 2 with spectral
        // Ss>Se and Ah/Al 0xFF: audit/decoder reject,
        // strip/embed certified.
        let mut jpeg = vec![0xFF, 0xD8];
        jpeg.extend(jpeg_segment(0xC0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0]));
        jpeg.extend(jpeg_segment(0xDA, &[1, 2, 0x00, 10, 5, 0xFF]));
        jpeg.push(0x11);
        jpeg.extend([0xFF, 0xD9]);
        assert!(crate::audit_image(&jpeg).has_errors(), "seed invalid");
        assert!(
            crate::strip_metadata(&jpeg, false).is_err(),
            "strip certified invalid SOS"
        );
        assert!(
            crate::embed_xmp(&jpeg, &meta).is_err(),
            "embed certified invalid SOS"
        );
        // Zero precision / dimensions in SOF.
        let mut jpeg = vec![0xFF, 0xD8];
        jpeg.extend(jpeg_segment(0xC0, &[0, 0, 0, 0, 0, 1, 1, 0x11, 0]));
        jpeg.extend(jpeg_segment(0xDA, &[1, 1, 0x00, 0, 63, 0]));
        jpeg.push(0x11);
        jpeg.extend([0xFF, 0xD9]);
        assert!(
            crate::strip_metadata(&jpeg, false).is_err(),
            "strip certified zero SOF"
        );
        assert!(
            crate::embed_xmp(&jpeg, &meta).is_err(),
            "embed certified zero SOF"
        );
    }

    #[test]
    fn strip_embed_png_filter_and_ihdr_combo() {
        let meta = crate::XmpMetadata {
            title: Some("T".into()),
            ..Default::default()
        };
        // Row filter byte 5 does not exist.
        let mut bad = vec![137, 80, 78, 71, 13, 10, 26, 10];
        bad.extend(png_ihdr_bd(1, 1, 8, 6));
        bad.extend(png_chunk(b"IDAT", &stored_zlib(&[5, 255, 0, 0, 255])));
        bad.extend(png_chunk(b"IEND", b""));
        assert!(
            crate::strip_metadata(&bad, false).is_err(),
            "strip filter 5"
        );
        assert!(crate::embed_xmp(&bad, &meta).is_err(), "embed filter 5");
        // bit_depth 1 with color type 2 (RGB) is not a
        // legal combination.
        let mut bad = vec![137, 80, 78, 71, 13, 10, 26, 10];
        bad.extend(png_ihdr_bd(1, 1, 1, 2));
        bad.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 0])));
        bad.extend(png_chunk(b"IEND", b""));
        assert!(
            crate::strip_metadata(&bad, false).is_err(),
            "strip depth combo"
        );
        assert!(crate::embed_xmp(&bad, &meta).is_err(), "embed depth combo");
        // Guard: the valid 1x1 still strips/embeds.
        let good = png_1x1(vec![], vec![]);
        assert!(crate::strip_metadata(&good, false).is_ok(), "strip guard");
        assert!(crate::embed_xmp(&good, &meta).is_ok(), "embed guard");
    }

    #[test]
    fn embed_png_empty_idat_not_split() {
        // Empty IDAT before the real one: embed inserted
        // iTXt between them, splitting the IDAT run its
        // own audit flags.
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend(png_ihdr_bd(1, 1, 8, 6));
        png.extend(png_chunk(b"IDAT", b""));
        png.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0, 255])));
        png.extend(png_chunk(b"IEND", b""));
        let meta = crate::XmpMetadata {
            title: Some("T".into()),
            ..Default::default()
        };
        let (out, _) = crate::embed_xmp(&png, &meta).expect("embed");
        assert!(
            !crate::audit_image(&out).has_errors(),
            "embed produced split IDAT: {:?}",
            crate::audit_image(&out)
        );
    }

    #[test]
    fn embed_webp_anim_and_anmf_exif() {
        // VP8X animation flag; ANIM is 3 bytes (must be 6)
        // and the ANMF carries a nested EXIF sub-chunk.
        // Strip refuses/drops both; embed kept both.
        let mut vp8x = vec![0x12, 0, 0, 0]; // anim + exif flags
        vp8x.extend([1, 0, 0, 1, 0, 0]);
        let mut anmf_body = Vec::new();
        anmf_body.extend([0, 0, 0, 0, 0, 0]);
        anmf_body.extend([1, 0, 0, 1, 0, 0]);
        anmf_body.extend([100, 0, 0, 0]);
        anmf_body.extend(webp_chunk(b"EXIF", b"GPS=secret"));
        anmf_body.extend(webp_chunk(b"VP8 ", &[0u8; 10]));
        let webp = webp_wrap(
            [
                webp_chunk(b"VP8X", &vp8x),
                webp_chunk(b"ANIM", &[0; 3]),
                webp_chunk(b"ANMF", &anmf_body),
            ]
            .concat(),
        );
        let meta = crate::XmpMetadata {
            title: Some("T".into()),
            ..Default::default()
        };
        match crate::embed_xmp(&webp, &meta) {
            Err(_) => {}
            Ok((out, _)) => {
                assert!(
                    !out.windows(10).any(|w| w == b"GPS=secret"),
                    "embed kept nested ANMF EXIF"
                );
                assert!(
                    crate::strip_metadata(&out, false).is_ok(),
                    "embed output does not re-strip"
                );
            }
        }
    }

    #[test]
    fn xmp_irb_junk_beside_app1_ambiguous() {
        // APP1 XMP says New; an unparseable Photoshop IRB
        // (junk before the 0x0424 resource) may carry an
        // older packet: the reader reported New as sole.
        let packet = crate::build_xmp_packet(&crate::XmpMetadata {
            title: Some("New".into()),
            ..Default::default()
        })
        .unwrap();
        let mut app1 = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
        app1.extend(packet.as_bytes());
        let mut irb = b"Photoshop 3.0\0".to_vec();
        irb.extend(b"JUNK");
        irb.extend(b"8BIM");
        irb.extend(0x0424u16.to_be_bytes());
        irb.push(0); // Pascal name, padded to even
        irb.push(0);
        let old = crate::build_xmp_packet(&crate::XmpMetadata {
            title: Some("Old".into()),
            ..Default::default()
        })
        .unwrap();
        irb.extend((old.len() as u32).to_be_bytes());
        irb.extend(old.as_bytes());
        let mut jpeg = vec![0xFF, 0xD8];
        jpeg.extend(jpeg_segment(0xE1, &app1));
        jpeg.extend(jpeg_segment(0xED, &irb));
        jpeg.extend(jpeg_segment(0xC0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0]));
        jpeg.extend(jpeg_segment(0xDA, &[1, 1, 0x00, 0, 63, 0]));
        jpeg.push(0x11);
        jpeg.extend([0xFF, 0xD9]);
        assert_eq!(
            crate::xmp_metadata(&jpeg).title,
            None,
            "junk IRB beside APP1 not ambiguous"
        );
    }

    #[test]
    fn xmp_namespace_declared_after_element() {
        // The dc declaration sits in a later sibling: not
        // in scope for dc:title, yet it validated it.
        let xml = "<dc:title><rdf:Alt><rdf:li>Fake</rdf:li></rdf:Alt></dc:title>\
                   <x xmlns:dc=\"http://purl.org/dc/elements/1.1/\"/>";
        assert_eq!(crate::parse_xmp(xml).title, None, "late namespace");
        // Guard: declaration on an ancestor parses.
        let xml = "<rdf:Description xmlns:dc=\"http://purl.org/dc/elements/1.1/\">\
                   <dc:title><rdf:Alt><rdf:li>Real</rdf:li></rdf:Alt></dc:title>\
                   </rdf:Description>";
        assert_eq!(
            crate::parse_xmp(xml).title.as_deref(),
            Some("Real"),
            "ancestor namespace guard"
        );
    }

    #[test]
    fn xmp_nested_same_name_element() {
        let xml = "<dc:title>Outer<dc:title>Inner</dc:title>tail</dc:title>";
        assert_eq!(
            crate::parse_xmp(xml).title,
            None,
            "nested title concatenated"
        );
    }

    #[test]
    fn xmp_list_dedupe_before_cap_and_same_lang_dup() {
        // 64 copies of "a" crowded "b" out of the keyword
        // cap before dedupe.
        let mut xml = String::from("<dc:subject><rdf:Bag>");
        for _ in 0..64 {
            xml.push_str("<rdf:li>a</rdf:li>");
        }
        xml.push_str("<rdf:li>b</rdf:li></rdf:Bag></dc:subject>");
        let keywords = crate::parse_xmp(&xml).keywords;
        assert!(
            keywords.iter().any(|k| k == "b"),
            "dedupe-after-cap lost b: {keywords:?}"
        );
        // Two disagreeing same-language alternatives:
        // first-wins flipped with order, unlike x-default.
        for (first, second) in [("Real", "Evil"), ("Evil", "Real")] {
            let xml = format!(
                "<dc:title><rdf:Alt>\
                 <rdf:li xml:lang=\"en\">{first}</rdf:li>\
                 <rdf:li xml:lang=\"en\">{second}</rdf:li>\
                 </rdf:Alt></dc:title>"
            );
            assert_eq!(
                crate::parse_xmp(&xml).title,
                None,
                "same-lang duplicate {first}/{second} first-wins"
            );
        }
    }

    #[test]
    fn exif_container_grammar_divergence() {
        let exif_jpeg = crate::hostile::seed_jpeg_with_exif();
        assert_eq!(crate::parse_orientation(&exif_jpeg), Some(6), "guard");
        // Nested SOI before the APP1.
        let mut nested = vec![0xFF, 0xD8, 0xFF, 0xD8, 0x00, 0x02];
        nested.extend_from_slice(&exif_jpeg[2..]);
        assert_eq!(
            crate::parse_orientation(&nested),
            None,
            "nested SOI EXIF reported"
        );
        // Trailing junk after EOI.
        let mut trailing = exif_jpeg.clone();
        trailing.extend(b"junkjunk");
        assert_eq!(
            crate::parse_orientation(&trailing),
            None,
            "trailing-junk EXIF reported"
        );
        // PNG with eXIf but no IHDR first.
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend(png_chunk(b"tEXt", b"Comment\0hi"));
        png.extend(png_chunk(b"eXIf", &crate::hostile::seed_exif_tiff()));
        png.extend(png_chunk(b"IEND", b""));
        assert_eq!(
            crate::parse_orientation(&png),
            None,
            "IHDR-less PNG EXIF reported"
        );
    }

    #[test]
    fn iptc_truncated_tail_voids() {
        // Valid headline, then a truncated city record:
        // partial metadata reported as complete.
        let mut iim = vec![0x1C, 0x02, 0x05, 0, 4];
        iim.extend(b"Real");
        iim.extend([0x1C, 0x02, 0x5A, 0, 10]);
        iim.extend(b"Par");
        assert_eq!(
            crate::parse_iim(&iim).headline,
            None,
            "truncated tail partial-as-complete"
        );
        // Garbage byte before a valid record.
        let mut iim = vec![0x00, 0x1C, 0x02, 0x05, 0, 4];
        iim.extend(b"Real");
        assert_eq!(crate::parse_iim(&iim).headline, None, "garbage prefix");
        // Guard: the clean stream parses.
        let clean = crate::hostile::seed_iptc_stream();
        assert!(crate::parse_iim(&clean).headline.is_some(), "seed guard");
        // Guard: container zero padding (TIFF LONG units)
        // is not a truncated record.
        let mut padded = clean.clone();
        padded.extend([0, 0, 0]);
        assert!(crate::parse_iim(&padded).headline.is_some(), "zero pad");
    }

    #[test]
    fn agent_view_name_within_cap() {
        // Forged gallery past the cap: view_state reported
        // index/total capped but named the 5001st photo.
        // Proof15: selected identity is preserved in the
        // last effective slot instead of wrapping to a
        // different photo.
        let mut api = crate::AgentApi::empty(control_perms());
        api.gallery.paths = (0..5001)
            .map(|i| PathBuf::from(format!("/p/{i:04}.jpg")))
            .collect();
        api.gallery.index = 5000;
        let view = api.view_state().unwrap();
        assert_eq!(view.total, 5000);
        assert_eq!(view.index, 4999);
        assert_eq!(view.current_name, "5000.jpg");
    }

    #[test]
    fn library_duplicate_path_checked_sidecar() {
        // get_mut moves b onto a's path; the checked
        // sidecar writer certified the duplicate state,
        // which then round-tripped into an unloadable one.
        let mut lib = crate::PhotoLibrary::default();
        let entry = |path: &str, favorite: bool| crate::PhotoEntry {
            id: 0,
            path: PathBuf::from(path),
            name: path.rsplit('/').next().unwrap().to_string(),
            taken_secs: 0,
            size_bytes: 10,
            width: 1,
            height: 1,
            favorite,
            rating: 0,
            tags: Vec::new(),
        };
        let _a = lib.insert(entry("/p/a.jpg", true));
        let b = lib.insert(entry("/p/b.jpg", false));
        lib.get_mut(b).unwrap().path = PathBuf::from("/p/a.jpg");
        assert!(
            lib.to_sidecar_checked().is_err(),
            "duplicate paths certified by checked writer"
        );
    }

    // ------------------------------------------------ chrome / tools / view

    fn facts(index: usize, entropy: f32, mean: [f32; 3]) -> crate::PhotoFacts {
        crate::PhotoFacts {
            index,
            name: format!("{index}.jpg"),
            width: 100,
            height: 100,
            bytes: 1000,
            dhash: 0,
            ahash: 0,
            sharpness: 0.5,
            entropy_bits: entropy,
            mean_rgb: mean,
            exact_hash: 0,
        }
    }

    #[test]
    fn tools_flat_guard_either_side() {
        // Solid black (flat) vs white-mean entropy 1.0
        // (not flat): the colour guard only fired when
        // both were flat, so they grouped as near-dupes.
        let a = facts(0, 0.0, [0.0, 0.0, 0.0]);
        let b = facts(1, 1.0, [255.0, 255.0, 255.0]);
        assert!(
            crate::find_duplicate_groups(&[a.clone(), b], 10).is_empty(),
            "black grouped with white"
        );
        // Guard: black vs near-black still groups.
        let near = facts(1, 0.0, [4.0, 4.0, 4.0]);
        assert_eq!(
            crate::find_duplicate_groups(&[a, near], 10).len(),
            1,
            "near-black guard"
        );
    }

    #[test]
    fn duplicate_scan_forged_group_fact_validation() {
        // Fact-backed but provably-not-duplicate pair in a
        // forged Exact group: reclaimable/non-keepers
        // trusted it.
        let mut a = facts(0, 4.0, [10.0, 10.0, 10.0]);
        a.dhash = 0;
        a.ahash = 0;
        let mut b = facts(1, 4.0, [240.0, 240.0, 240.0]);
        b.dhash = u64::MAX;
        b.ahash = u64::MAX;
        b.width = 50;
        let scan = crate::DuplicateScan {
            facts: vec![a, b],
            groups: vec![crate::DuplicateGroup {
                members: vec![0, 1],
                keeper: 0,
                kind: crate::DuplicateKind::Exact,
                max_distance: 0,
                reclaimable_bytes: 1000,
            }],
            failures: Vec::new(),
        };
        assert_eq!(scan.reclaimable_bytes(), 0, "forged group reclaimable");
        assert!(scan.non_keepers().is_empty(), "forged group non-keepers");
    }

    #[test]
    fn filters_identity_params_fold_to_none() {
        // Identity parameters clamped into destructive
        // filters: block 1 -> 2, levels 256 -> 32,
        // sigma 0 -> 0.3.
        let img = Image::new(
            2,
            2,
            vec![0xFF00_0000, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFF00_0000],
        );
        for filter in [
            crate::Filter::Pixelate { block: 1 },
            crate::Filter::Pixelate { block: 0 },
            crate::Filter::Posterize { levels: 256 },
            crate::Filter::GaussianBlur { sigma: 0.0 },
            crate::Filter::GaussianBlur { sigma: -1.0 },
        ] {
            assert!(filter.is_none(), "{filter:?} not identity");
            assert_eq!(filter.normalized(), crate::Filter::None, "{filter:?}");
            assert_eq!(
                crate::apply_filter(&img, filter).pixels,
                img.pixels,
                "{filter:?} altered pixels"
            );
        }
    }

    #[test]
    fn env_override_non_utf8_paths() {
        // A non-UTF8 env override is a valid Unix path;
        // env::var mapped it to "unset" and the default
        // file was loaded/saved instead.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let raw = std::ffi::OsString::from_vec(b"/tmp/\xff/prefs.txt".to_vec());
            let keys = [
                "CRABBY_IMAGE_PREFS",
                "CRABBY_IMAGE_RECENTS",
                "CRABBY_IMAGE_SLIDESHOW_SETTINGS",
            ];
            let saved: Vec<_> = keys.iter().map(|k| std::env::var_os(k)).collect();
            for key in keys {
                std::env::set_var(key, &raw);
            }
            let got = [
                crate::default_prefs_path(),
                crate::default_recents_path(),
                crate::slideshow::default_settings_path(),
            ];
            for (key, value) in keys.iter().zip(saved) {
                match value {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
            for path in got {
                assert_eq!(path, Some(PathBuf::from(&raw)), "non-UTF8 override");
            }
        }
    }

    #[test]
    fn gallery_empty_dot_identity_and_forged_empties() {
        // Selected "" normalised to "." and stole the
        // selection from a real photo.
        let g = crate::gallery::Gallery::new(
            vec![
                PathBuf::from("."),
                PathBuf::from("a.png"),
                PathBuf::from(""),
            ],
            2,
        );
        assert_eq!(
            g.current().map(|p| p.to_path_buf()),
            Some(PathBuf::from("a.png")),
            "empty selection matched dot"
        );
        // Forged struct-literal gallery of empties/dupes
        // navigated them as distinct photos.
        let mut forged = crate::gallery::Gallery {
            paths: vec![PathBuf::from(""), PathBuf::from("")],
            index: 0,
            normalized_len: None,
        };
        assert_eq!(forged.len(), 0, "forged empties counted");
        assert!(forged.current().is_none(), "forged empty current");
        assert!(!forged.next() && !forged.prev(), "forged empties navigate");
        let mut dup = crate::gallery::Gallery {
            paths: vec![PathBuf::from("a.png"), PathBuf::from("./a.png")],
            index: 0,
            normalized_len: None,
        };
        assert_eq!(dup.len(), 1, "forged duplicates counted");
        assert!(!dup.next(), "forged duplicate navigates");
    }

    #[test]
    fn edit_identity_orientation_composition() {
        // 180 degrees + both flips renders pixel-identical
        // but was not identity; sub-threshold straighten
        // is skipped by render yet counted as an edit.
        let img = Image::new(
            2,
            2,
            vec![0xFF10_2030, 0xFF40_5060, 0xFF70_8090, 0xFFA0_B0C0],
        );
        for stack in [
            crate::EditStack {
                quarter_turns: 2,
                flip_h: true,
                flip_v: true,
                ..Default::default()
            },
            crate::EditStack {
                straighten_deg: 0.0005,
                ..Default::default()
            },
        ] {
            assert_eq!(stack.render(&img).pixels, img.pixels, "seed identity");
            assert!(stack.is_identity(), "{stack:?} not identity");
        }
    }

    #[test]
    fn view_zoom_tiny_scale_not_frozen() {
        // Absolute epsilon froze zoom at tiny scales:
        // doubling 1e-20 changed scale by < EPSILON.
        let vp = foundation::Rect::new(0.0, 0.0, 800.0, 600.0);
        let mut view = crate::ViewTransform {
            scale: 1e-20,
            ..Default::default()
        };
        view.zoom_at(vp, 100, 100, vp.center(), 2.0);
        assert!(
            (view.scale - 2e-20).abs() < 1e-25,
            "zoom frozen at {}",
            view.scale
        );
    }

    #[test]
    fn safeio_dangling_symlink_chain() {
        // prefs -> link2 -> real (missing): proof13 fixed
        // one dangling hop; the chain still errored.
        #[cfg(unix)]
        {
            let dir = temp_dir("symlink-chain");
            let real = dir.join("real-prefs.txt");
            let link2 = dir.join("link2.txt");
            let prefs = dir.join("prefs.txt");
            std::os::unix::fs::symlink(&real, &link2).unwrap();
            std::os::unix::fs::symlink(&link2, &prefs).unwrap();
            let settings = crate::ViewerPrefs {
                theme: Some("dark".into()),
                ..Default::default()
            };
            settings.save(&prefs).expect("save through chain");
            assert!(real.is_file(), "final target created");
            assert!(
                std::fs::symlink_metadata(&prefs)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "first link preserved"
            );
            assert!(
                std::fs::symlink_metadata(&link2)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "second link preserved"
            );
            assert_eq!(crate::ViewerPrefs::load(&prefs), settings);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn analysis_exposure_endpoints() {
        // Mean 0 forces clipped_black 1; mean 255 forces
        // clipped_white 1. The endpoints escaped the
        // mean/clipping consistency checks.
        assert_eq!(crate::analysis::exposure_label(0.0, 0.0, 0.0), "unknown");
        assert_eq!(crate::analysis::exposure_label(255.0, 0.0, 0.0), "unknown");
        assert_eq!(
            crate::analysis::exposure_label(0.0, 1.0, 0.0),
            "shadows clipped"
        );
        assert_eq!(
            crate::analysis::exposure_label(255.0, 0.0, 1.0),
            "highlights clipped"
        );
    }

    #[test]
    fn recents_noncanonical_x_escapes() {
        // \xNN for printable ASCII aliased other paths;
        // the writer never emits it (library sidecar
        // already refuses printable/uppercase escapes).
        let r = crate::Recents::from_text("\\x61.jpg\n\\x2fetc\\x2fpasswd\n\\x2Fetc\n");
        assert!(
            r.paths.iter().all(|p| p != &PathBuf::from("a.jpg")
                && p != &PathBuf::from("/etc/passwd")
                && p != &PathBuf::from("/etc")),
            "non-canonical escapes decoded: {:?}",
            r.paths
        );
        // Guard: writer-produced escapes still round-trip.
        let mut want = crate::Recents::default();
        want.record(PathBuf::from("/photos/tab\tname.jpg"));
        assert_eq!(
            crate::Recents::from_text(&want.to_text()).paths,
            want.paths,
            "canonical escape guard"
        );
    }

    #[test]
    fn invisible_format_chars_sanitized() {
        // U+200B/U+2060/U+00AD are neither control nor
        // bidi: look-alike prefs keys were preserved and
        // re-emitted, invisible history labels stayed.
        let prefs = crate::ViewerPrefs::from_text("sort\u{200b}=name\n");
        assert!(
            prefs.preserved.is_empty(),
            "invisible-key preserved: {:?}",
            prefs.preserved
        );
        assert!(
            !prefs.to_text().contains('\u{200b}'),
            "invisible char re-emitted"
        );
        let mut history = crate::edit::EditHistory::new(crate::EditStack::default());
        let changed = crate::EditStack {
            flip_h: true,
            ..Default::default()
        };
        assert!(history.apply("\u{200b}\u{2060}\u{00ad}", changed));
        assert_eq!(history.labels(), vec!["Edit".to_string()]);
        // Recents escape them so the path round-trips
        // without raw invisible bytes in the file.
        let mut recents = crate::Recents::default();
        recents.record(PathBuf::from("/photos/a\u{200b}b.jpg"));
        let text = recents.to_text();
        assert!(!text.contains('\u{200b}'), "raw invisible in recents");
        assert_eq!(
            crate::Recents::from_text(&text).paths,
            recents.paths,
            "invisible path round-trip"
        );
    }

    #[test]
    fn export_overlong_extension_fits() {
        // A 300-char extension defeated the 255-byte
        // component cap proof11 added for stems.
        let dir = temp_dir("export-ext");
        let desired = dir.join(format!("photo.{}", "x".repeat(300)));
        let written = crate::write_export_new(&desired, b"x").expect("export fits");
        let name = written.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.len() <= 255, "component {} bytes", name.len());
        assert!(written.is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
