//! Proof/depth round 25: hostile / false-ready depth.

#[cfg(test)]
mod tests {
    // ------------------------------------------------ helpers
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
    fn sof(comps: &[(u8, u8, u8)]) -> Vec<u8> {
        let mut body = vec![8u8];
        body.extend(8u16.to_be_bytes());
        body.extend(8u16.to_be_bytes());
        body.push(comps.len() as u8);
        for &(id, sampling, q) in comps {
            body.extend([id, sampling, q]);
        }
        seg(0xC0, &body)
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
            sof(&[(1, 0x11, 0)]),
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
    fn rgb_png(extra: Vec<Vec<u8>>) -> Vec<u8> {
        let mut chunks = vec![png_ihdr(1, 1, 8, 2)];
        chunks.extend(extra);
        chunks.push(png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0])));
        png_wrap(chunks)
    }
    fn xmp_itxt(packet: &[u8]) -> Vec<u8> {
        let mut body = b"XML:com.adobe.xmp\0".to_vec();
        body.extend([0, 0, 0, 0]);
        body.extend_from_slice(packet);
        png_chunk(b"iTXt", &body)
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
    /// Classic TIFF, IFD0 at 8, entries verbatim, then tail.
    fn tiff(entries: &[(u16, u16, u32, u32)], next: u32, tail: &[u8]) -> Vec<u8> {
        let mut out = b"II*\0".to_vec();
        out.extend(8u32.to_le_bytes());
        out.extend((entries.len() as u16).to_le_bytes());
        for &(tag, ty, count, value) in entries {
            out.extend(tag.to_le_bytes());
            out.extend(ty.to_le_bytes());
            out.extend(count.to_le_bytes());
            out.extend(value.to_le_bytes());
        }
        out.extend(next.to_le_bytes());
        out.extend_from_slice(tail);
        out
    }
    fn tiff_tail_at(entries: usize) -> u32 {
        (8 + 2 + entries * 12 + 4) as u32
    }
    /// EXIF TIFF blob: geometry + strip + one payload tag.
    fn exif_blob(tag: u16, ty: u16, payload: &[u8]) -> Vec<u8> {
        let entries = 5usize;
        let strip_at = tiff_tail_at(entries);
        let payload_at = strip_at + 4;
        let count = if ty == 3 {
            (payload.len() / 2) as u32
        } else {
            payload.len() as u32
        };
        let mut tail = vec![255, 0, 0, 255];
        tail.extend_from_slice(payload);
        tiff(
            &[
                (256, 4, 1, 1),
                (257, 4, 1, 1),
                (273, 4, 1, strip_at),
                (279, 4, 1, 4),
                (tag, ty, count, payload_at),
            ],
            0,
            &tail,
        )
    }
    fn gif_lzw_codes(codes: &[(u16, u8)]) -> Vec<u8> {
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
    fn gif_image(packed: u8, stream: &[u8]) -> Vec<u8> {
        let mut out = vec![0x2C];
        out.extend(0u16.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(2u16.to_le_bytes());
        out.extend(1u16.to_le_bytes());
        out.push(packed);
        out.push(2);
        out.push(stream.len() as u8);
        out.extend_from_slice(stream);
        out.push(0);
        out
    }
    fn gif_wrap(packed: u8, gct: bool, blocks: Vec<Vec<u8>>) -> Vec<u8> {
        let mut out = b"GIF89a".to_vec();
        out.extend(2u16.to_le_bytes());
        out.extend(1u16.to_le_bytes());
        out.extend([packed, 0, 0]);
        if gct {
            out.extend([0, 0, 0, 255, 255, 255]);
        }
        for b in blocks {
            out.extend(b);
        }
        out.push(0x3B);
        out
    }
    fn gif_gce(packed: u8, index: u8) -> Vec<u8> {
        vec![0x21, 0xF9, 4, packed, 10, 0, index, 0]
    }
    fn apng(extra: Vec<Vec<u8>>, color_type: u8) -> Vec<u8> {
        // 2x1 APNG, default image excluded, two fdAT frames.
        let (raw, ihdr) = if color_type == 3 {
            (vec![0, 0, 1], png_ihdr(2, 1, 8, 3))
        } else {
            (
                vec![0, 255, 0, 0, 255, 255, 0, 0, 255],
                png_ihdr(2, 1, 8, 6),
            )
        };
        let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
        out.extend(ihdr);
        out.extend(png_chunk(b"acTL", &[0, 0, 0, 2, 0, 0, 0, 0]));
        for chunk in extra {
            out.extend(chunk);
        }
        let frame = stored_zlib(&raw);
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
            let mut fdat = seq_d.to_be_bytes().to_vec();
            fdat.extend_from_slice(&frame);
            out.extend(png_chunk(b"fdAT", &fdat));
        }
        out.extend(png_chunk(b"IEND", b""));
        out
    }

    // ------------------------------------------------ edit
    #[test]
    fn crop_full_exact_past_f32() {
        // FULL crop dropped the last column/row past 2^24:
        // src as f32 rounds down and ceil cannot recover it.
        let full = crate::edit::CropRect::FULL;
        assert_eq!(full.pixel_bounds(16_777_217, 3), (0, 0, 16_777_217, 3));
        assert_eq!(full.pixel_bounds(3, 16_777_217), (0, 0, 3, 16_777_217));
        assert_eq!(
            crate::edit::EditStack::default().output_dims(16_777_217, 3),
            (16_777_217, 3)
        );
        // Guard: ordinary geometry unchanged.
        assert_eq!(full.pixel_bounds(640, 480), (0, 0, 640, 480));
    }

    #[test]
    fn edit_history_commit_from_no_movement_keeps_redo() {
        // A no-movement drag commit after undo cleared the
        // redo future although nothing branched (a drag that
        // did move already cleared it in replace_current).
        let mut hist = crate::EditHistory::default();
        let mut edited = crate::edit::EditStack::default();
        edited.adj.brightness = 0.5;
        assert!(hist.apply("brighten", edited));
        assert!(hist.undo().is_some());
        let current = hist.current();
        assert!(!hist.commit_from("drag", current));
        assert!(hist.can_redo(), "no-movement commit ate redo");
        assert!(hist.redo().is_some());
    }

    // ------------------------------------------------ animation parity
    #[test]
    fn webp_anim_flag_payload_pad_parity() {
        // Real 3-frame animated WebP (proof7 fixture), mutated.
        const HEX: &str = "524946462c02000057454250565038580a000000020000003f00002f0000414e494d06000000000000000000414e4d46060100000000000000003f00002f00006400000256503820ee000000f008009d012a400030003e6d309447242322212aa800800d89401947420fc03f2035c2c403f8061007f6bfecdbe81c001e53bec53fb45fa93ece44c801f9fc025b86c2c0f3e00e9eb2615b42d437040000fef90ad5d169c9a3909308df712fa9ffd2b1f1affe0d528c73e38244dd38826255dab7c0fe79bd51ff2e14d5de5eb8bf63963eede411c4306540cc78b3d4f39fdb7139f9beef0868f8f4be66bc223e3565325bf44cfd88eb49b1372dbfbce7bd7b9ba3ebcfad2fb8aa309dab7c5aa0318ca0aa4847f24bf9e6477ade004e968d47de738448ba4f7f882f48209a21fd185e9b5d8478c22f369140000000414e4d4668000000020000050000230000130000c80000005650382050000000f403009d012a240014003e6d2c91458300800000d894018d5500fc40fc00e402e0000497c970960000fef5b87fffb2b0223c93007f41eb02af218d5f0518b0e79d08a5ee0b5041e220654976f7800000414e4d46820000000a00000500002200001300002c010000565038206a0000001405009d012a230014003e6d2e934582aac00000d896200ce67b17907e12fe006f80fc007600648000ef2fe782faf2694000fef90f9d52769daa54efffd94cd3dbd24ee0d0cee2f06593b837ff9ea517f28ec1404caf87a45bb792f00fc555356bf84dc631f06c000000";
        let base: Vec<u8> = (0..HEX.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&HEX[i..i + 2], 16).unwrap())
            .collect();
        assert!(crate::decode_animation(&base).is_some(), "guard plays");
        let fix_riff = |data: &mut [u8]| {
            let size = (data.len() - 8) as u32;
            data[4..8].copy_from_slice(&size.to_le_bytes());
        };
        // Flag claimed, chunk absent (EXIF/XMP/ICC/alpha).
        for bit in [0x08u8, 0x04, 0x20, 0x10] {
            let mut bad = base.clone();
            bad[20] |= bit;
            assert!(
                crate::audit_image(&bad).has_errors(),
                "guard audit {bit:#x}"
            );
            assert!(
                crate::decode_animation(&bad).is_none(),
                "flag {bit:#x} without chunk played"
            );
        }
        // Chunk present, flag clear; garbage payloads, flag set.
        let exif = exif_blob(700, 1, title_packet("x").as_bytes());
        let mut bad = base.clone();
        bad.extend(webp_chunk(b"EXIF", &exif));
        fix_riff(&mut bad);
        assert!(
            crate::decode_animation(&bad).is_none(),
            "EXIF no flag played"
        );
        for (bit, chunk) in [
            (0x08u8, webp_chunk(b"EXIF", b"junkjunk")),
            (0x04, webp_chunk(b"XMP ", b"not xml at all")),
        ] {
            let mut bad = base.clone();
            bad[20] |= bit;
            bad.extend(chunk);
            fix_riff(&mut bad);
            assert!(crate::audit_image(&bad).has_errors(), "guard audit payload");
            assert!(
                crate::decode_animation(&bad).is_none(),
                "garbage payload played"
            );
        }
        // Garbage ICCP before ANIM (ANIM chunk at offset 30).
        let mut bad = base[..30].to_vec();
        bad[20] |= 0x20;
        bad.extend(webp_chunk(b"ICCP", b"junk"));
        bad.extend_from_slice(&base[30..]);
        fix_riff(&mut bad);
        assert!(
            crate::decode_animation(&bad).is_none(),
            "garbage ICCP played"
        );
        // ALPH sub-chunk in first ANMF, alpha flag clear.
        // First ANMF at 44; sub-chunks start at 44+8+16=68.
        let mut bad = base[..68].to_vec();
        bad.extend(webp_chunk(b"ALPH", &[0, 128]));
        bad.extend_from_slice(&base[68..]);
        let anmf_len = u32::from_le_bytes(base[48..52].try_into().unwrap()) + 10;
        bad[48..52].copy_from_slice(&anmf_len.to_le_bytes());
        fix_riff(&mut bad);
        assert!(crate::audit_image(&bad).has_errors(), "guard audit ALPH");
        assert!(
            crate::decode_animation(&bad).is_none(),
            "ALPH no flag played"
        );
        // Nonzero pad byte on an odd-length top-level chunk.
        let mut bad = base.clone();
        bad[20] |= 0x04;
        let mut xmp = webp_chunk(b"XMP ", format!("{} ", title_packet("x")).as_bytes());
        if (title_packet("x").len() + 1) % 2 == 0 {
            xmp = webp_chunk(b"XMP ", title_packet("x").as_bytes());
        }
        let last = xmp.len() - 1;
        xmp[last] = 0xFF;
        bad.extend(xmp);
        fix_riff(&mut bad);
        assert!(crate::audit_image(&bad).has_errors(), "guard audit pad");
        assert!(
            crate::decode_animation(&bad).is_none(),
            "nonzero pad played"
        );
    }

    #[test]
    fn gif_preflight_bits_index_lzw_parity() {
        let good_stream = gif_lzw_codes(&[(4, 3), (0, 3), (1, 3), (5, 3)]);
        let frame = gif_image(0, &good_stream);
        let good = gif_wrap(0x80, true, vec![frame.clone(), frame.clone()]);
        assert!(crate::decode_animation(&good).is_some(), "guard plays");
        // GCT size bits with no GCT (frames carry LCTs).
        let mut lct_frame = gif_image(0x80, &good_stream);
        // insert 2-entry LCT after the descriptor
        let tail = lct_frame.split_off(10);
        lct_frame.extend([0, 0, 0, 255, 255, 255]);
        lct_frame.extend(tail);
        let bad = gif_wrap(0x07, false, vec![lct_frame.clone(), lct_frame]);
        assert!(
            crate::audit_image(&bad).has_errors(),
            "guard audit GCT bits"
        );
        assert!(
            crate::decode_animation(&bad).is_none(),
            "GCT size bits played"
        );
        // LCT size bits with no LCT.
        let bad = gif_wrap(
            0x80,
            true,
            vec![gif_image(0x07, &good_stream), frame.clone()],
        );
        assert!(
            crate::decode_animation(&bad).is_none(),
            "LCT size bits played"
        );
        // GCE transparent-index byte set, flag clear.
        let bad = gif_wrap(
            0x80,
            true,
            vec![gif_gce(0, 99), frame.clone(), frame.clone()],
        );
        assert!(
            crate::audit_image(&bad).has_errors(),
            "guard audit GCE index"
        );
        assert!(
            crate::decode_animation(&bad).is_none(),
            "GCE index byte played"
        );
        // LZW inexactness: too many / no EOI / no clear.
        for (what, codes) in [
            ("too many", vec![(4, 3), (0, 3), (1, 3), (0, 3), (5, 3)]),
            ("no EOI", vec![(4, 3), (0, 3), (1, 3)]),
            ("no clear", vec![(0, 3), (1, 3), (5, 3)]),
        ] {
            let stream = gif_lzw_codes(&codes);
            let bad = gif_wrap(0x80, true, vec![frame.clone(), gif_image(0, &stream)]);
            assert!(crate::audit_image(&bad).has_errors(), "guard audit {what}");
            assert!(crate::decode_animation(&bad).is_none(), "LZW {what} played");
        }
    }

    #[test]
    fn apng_ancillary_parity() {
        assert!(crate::decode_animation(&apng(vec![], 6)).is_some(), "guard");
        let time = || png_chunk(b"tIME", &[0x07, 0xE8, 1, 1, 0, 0, 0]);
        let offs = || png_chunk(b"oFFs", &[0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let ster = || png_chunk(b"sTER", &[0]);
        let cases: Vec<(&str, Vec<Vec<u8>>, u8)> = vec![
            ("dup tIME", vec![time(), time()], 6),
            ("dup oFFs", vec![offs(), offs()], 6),
            ("dup sTER", vec![ster(), ster()], 6),
            (
                "gAMA after PLTE",
                vec![
                    png_chunk(b"PLTE", &[255, 0, 0, 0, 255, 0]),
                    png_chunk(b"gAMA", &45455u32.to_be_bytes()),
                ],
                3,
            ),
            (
                "cICP+sRGB",
                vec![png_chunk(b"cICP", &[1, 13, 0, 1]), png_chunk(b"sRGB", &[0])],
                6,
            ),
            ("garbage eXIf", vec![png_chunk(b"eXIf", b"junkjunk")], 6),
            ("tRNS type6", vec![png_chunk(b"tRNS", &[0, 0])], 6),
            (
                "tRNS before PLTE",
                vec![
                    png_chunk(b"tRNS", &[128]),
                    png_chunk(b"PLTE", &[255, 0, 0, 0, 255, 0]),
                ],
                3,
            ),
            (
                "tRNS past PLTE",
                vec![
                    png_chunk(b"PLTE", &[255, 0, 0, 0, 255, 0]),
                    png_chunk(b"tRNS", &[1, 2, 3]),
                ],
                3,
            ),
            ("hIST no PLTE", vec![png_chunk(b"hIST", &[0, 1])], 6),
            ("bKGD wrong len type6", vec![png_chunk(b"bKGD", &[0, 0])], 6),
            (
                "sBIT past depth",
                vec![png_chunk(b"sBIT", &[9, 8, 8, 8])],
                6,
            ),
            (
                "dup sPLT name",
                vec![
                    png_chunk(b"sPLT", b"pal\0\x08\xff\x00\x00\xff\x00\x01"),
                    png_chunk(b"sPLT", b"pal\0\x08\x00\xff\x00\xff\x00\x01"),
                ],
                6,
            ),
        ];
        for (what, extra, ct) in cases {
            let bad = apng(extra, ct);
            assert!(
                crate::audit_image(&bad).has_errors(),
                "guard audit {what}: {:?}",
                crate::audit_image(&bad).codes()
            );
            assert!(
                crate::decode_animation(&bad).is_none(),
                "APNG {what} played"
            );
        }
    }

    // ------------------------------------------------ formats
    #[test]
    fn ico_duplicate_entries_refused() {
        // Two 1x1 32bpp PNG entries: first silently won.
        let png = |r: u8| {
            png_wrap(vec![
                png_ihdr(1, 1, 8, 6),
                png_chunk(b"IDAT", &stored_zlib(&[0, r, 0, 0, 255])),
            ])
        };
        let (red, blue) = (png(255), png(0));
        let mut ico = vec![0, 0, 1, 0, 2, 0];
        let entry = |ico: &mut Vec<u8>, len: usize, off: usize| {
            ico.extend([1, 1, 0, 0]);
            ico.extend(1u16.to_le_bytes());
            ico.extend(32u16.to_le_bytes());
            ico.extend((len as u32).to_le_bytes());
            ico.extend((off as u32).to_le_bytes());
        };
        entry(&mut ico, red.len(), 6 + 32);
        entry(&mut ico, blue.len(), 6 + 32 + red.len());
        ico.extend(&red);
        ico.extend(&blue);
        assert!(crate::audit_image(&ico).has_errors(), "guard audit dup ICO");
        assert!(
            crate::decode_ico(&ico).is_err(),
            "duplicate ICO entry decoded"
        );
        // Guard: one entry decodes.
        let mut ico = vec![0, 0, 1, 0, 1, 0];
        entry(&mut ico, red.len(), 6 + 16);
        ico.extend(&red);
        assert!(crate::decode_ico(&ico).is_ok(), "guard ICO");
    }

    #[test]
    fn tga_cmap15_alpha_bit() {
        // cmap_depth 15 + descriptor alpha_bits=1: declared
        // alpha silently dropped (decoded opaque); truecolor
        // 15 already rejects the declaration.
        let mut tga = vec![0u8; 18];
        tga[1] = 1; // colormap
        tga[2] = 1; // colormapped
        tga[5] = 1; // cmap_len 1
        tga[7] = 15; // cmap_depth
        tga[12] = 1; // w
        tga[14] = 1; // h
        tga[16] = 8; // index depth
        tga[17] = 0x21; // top origin + 1 alpha bit
        tga.extend(0x7C00u16.to_le_bytes()); // red, bit15 clear
        tga.push(0); // index
        assert!(!crate::is_tga(&tga), "cmap15 alpha claim accepted");
        assert!(crate::decode_tga(&tga).is_err(), "cmap15 alpha decoded");
        // Guard: depth-16 twin honours the bit (transparent).
        tga[7] = 16;
        let img = crate::decode_tga(&tga).expect("guard cmap16");
        assert_eq!(img.pixels[0] >> 24, 0, "guard cmap16 alpha");
    }

    #[test]
    fn pam_unicode_whitespace_refused() {
        // NBSP is not PAM grammar whitespace (sidecar parser
        // precedent); trim/split_whitespace are Unicode-aware.
        let mut pam = "P7\nWIDTH\u{a0}1\nHEIGHT 1\nDEPTH 1\nMAXVAL 255\nENDHDR\n"
            .as_bytes()
            .to_vec();
        pam.push(7);
        assert!(crate::decode_pam(&pam).is_err(), "NBSP PAM decoded");
        assert!(
            crate::hostile::audit_pam(&pam).has_errors(),
            "NBSP PAM audited clean"
        );
        let mut good = b"P7\nWIDTH 1\nHEIGHT 1\nDEPTH 1\nMAXVAL 255\nENDHDR\n".to_vec();
        good.push(7);
        assert!(crate::decode_pam(&good).is_ok(), "guard PAM");
    }

    // ------------------------------------------------ metadata / colour
    #[test]
    fn exif_icc_carrier() {
        // Tag 34675 inside the EXIF blob: read alone, void
        // beside a primary ICC, embed refuses (proof24 XMP
        // tag-700 analogue). ICC bytes preserved exactly.
        let profile = icc_profile_min();
        let blob = exif_blob(34675, 7, &profile);
        let mut exif_body = b"Exif\0\0".to_vec();
        exif_body.extend(&blob);
        let mut parts = vec![seg(0xE1, &exif_body)];
        parts.extend(jpeg_tail());
        let only_exif = jpeg(parts);
        assert!(
            crate::color_info(&only_exif).is_some(),
            "EXIF-blob ICC invisible"
        );
        assert!(
            crate::embed_xmp(&only_exif, &title_meta()).is_err(),
            "embed preserved hidden EXIF ICC beside new packet"
        );
        // Primary APP2 profile beside the EXIF carrier:
        // ambiguous, not first-wins.
        let mut app2 = b"ICC_PROFILE\0".to_vec();
        app2.extend([1, 1]);
        app2.extend_from_slice(&profile);
        let mut parts = vec![seg(0xE2, &app2), seg(0xE1, &exif_body)];
        parts.extend(jpeg_tail());
        let both = jpeg(parts);
        assert!(
            crate::color_info(&both).is_none(),
            "APP2 vs EXIF ICC claimed: {:?}",
            crate::color_info(&both).map(|i| i.name)
        );
    }

    #[test]
    fn embed_unreadable_exif_xmp_carrier() {
        // Present-but-unreadable tag 700 (wrong type) in PNG
        // eXIf: embed preserved it beside the new packet,
        // making the embedded packet itself unreadable.
        let blob = exif_blob(700, 3, title_packet("Secret").as_bytes());
        let png = rgb_png(vec![png_chunk(b"eXIf", &blob)]);
        assert_eq!(crate::xmp_metadata(&png).title, None, "guard unreadable");
        assert!(
            crate::embed_xmp(&png, &title_meta()).is_err(),
            "embed preserved unreadable EXIF XMP carrier"
        );
    }

    #[test]
    fn xmp_invalid_utf8_voids() {
        // Lossy repair reported U+FFFD title as fact; audit
        // requires UTF-8. IPTC non-UTF8 already voids.
        let mut packet_bytes = title_packet("Real").into_bytes();
        let at = packet_bytes.windows(4).position(|w| w == b"Real").unwrap();
        packet_bytes[at] = 0xFF;
        let png = rgb_png(vec![xmp_itxt(&packet_bytes)]);
        assert!(crate::audit_image(&png).has_errors(), "guard audit utf8");
        assert_eq!(
            crate::xmp_metadata(&png).title,
            None,
            "invalid-UTF8 XMP lossy-claimed"
        );
        let good = rgb_png(vec![xmp_itxt(title_packet("Real").as_bytes())]);
        assert_eq!(crate::xmp_metadata(&good).title.as_deref(), Some("Real"));
    }

    #[test]
    fn png_strip_keeps_valid_mdcv_clli() {
        // Valid in-order mDCv/cLLI silently dropped by strip
        // while cICP was kept (HDR colour recolouring).
        let mdcv: Vec<u8> = {
            let mut body = Vec::new();
            for v in [15635u16, 16450, 32000, 16500, 15000, 30000, 7500, 3000] {
                body.extend(v.to_be_bytes());
            }
            body.extend(10_000_000u32.to_be_bytes());
            body.extend(50u32.to_be_bytes());
            body
        };
        let clli: Vec<u8> = {
            let mut b = 1000u32.to_be_bytes().to_vec();
            b.extend(400u32.to_be_bytes());
            b
        };
        let png = rgb_png(vec![
            png_chunk(b"cICP", &[9, 16, 0, 1]),
            png_chunk(b"mDCv", &mdcv),
            png_chunk(b"cLLI", &clli),
        ]);
        assert!(!crate::audit_image(&png).has_errors(), "guard audit HDR");
        let (out, _) = crate::strip_metadata(&png, false).expect("strip HDR");
        for kind in [b"mDCv", b"cLLI"] {
            assert!(
                out.windows(4).any(|w| w == kind),
                "strip dropped valid {}",
                String::from_utf8_lossy(kind)
            );
        }
        assert!(!crate::audit_image(&out).has_errors(), "strip output audit");
    }

    #[test]
    fn xmp_lang_case_and_duplicate_attr() {
        // Language tags are case-insensitive; duplicate
        // xml:lang on one li is malformed. Both evaded the
        // duplicate-disagreement voiding.
        let p = packet(
            "<rdf:Description><dc:title><rdf:Alt>\
             <rdf:li xml:lang=\"en\">Alpha</rdf:li>\
             <rdf:li xml:lang=\"EN\">Beta</rdf:li>\
             </rdf:Alt></dc:title></rdf:Description>",
        );
        assert_eq!(crate::parse_xmp(&p).title, None, "en/EN disagreement");
        let p = packet(
            "<rdf:Description><dc:title><rdf:Alt>\
             <rdf:li xml:lang=\"x-default\">Alpha</rdf:li>\
             <rdf:li xml:lang=\"X-DEFAULT\">Beta</rdf:li>\
             </rdf:Alt></dc:title></rdf:Description>",
        );
        assert_eq!(crate::parse_xmp(&p).title, None, "x-default case duplicate");
        let p = packet(
            "<rdf:Description><dc:title><rdf:Alt>\
             <rdf:li xml:lang=\"en\" xml:lang=\"fr\">Alpha</rdf:li>\
             </rdf:Alt></dc:title></rdf:Description>",
        );
        assert_eq!(crate::parse_xmp(&p).title, None, "duplicate xml:lang attr");
        // Guard: agreeing case variants still read.
        let p = packet(
            "<rdf:Description><dc:title><rdf:Alt>\
             <rdf:li xml:lang=\"en\">Alpha</rdf:li>\
             <rdf:li xml:lang=\"EN\">Alpha</rdf:li>\
             </rdf:Alt></dc:title></rdf:Description>",
        );
        assert_eq!(crate::parse_xmp(&p).title.as_deref(), Some("Alpha"));
    }

    #[test]
    fn xmp_empty_label_voids() {
        // Sole empty/blank Label parsed to Some("") and a
        // read->embed round-trip then errored on it.
        for label in ["", "   "] {
            let p = packet(&format!("<rdf:Description xmp:Label=\"{label}\"/>"));
            assert_eq!(crate::parse_xmp(&p).label, None, "empty label {label:?}");
        }
        let p = packet("<rdf:Description xmp:Label=\"Red\"/>");
        assert_eq!(crate::parse_xmp(&p).label.as_deref(), Some("Red"));
    }

    #[test]
    fn reader_gate_png_depth() {
        // XMP claimed for PNGs strip/embed/audit refuse:
        // IDAT bad CRC, row filter 5, palette index past PLTE.
        let pkt = || xmp_itxt(title_packet("T").as_bytes());
        let mut bad_idat = png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0]));
        let last = bad_idat.len() - 1;
        bad_idat[last] ^= 0xFF;
        let png = png_wrap(vec![png_ihdr(1, 1, 8, 2), pkt(), bad_idat]);
        assert_eq!(crate::xmp_metadata(&png).title, None, "IDAT CRC gate");
        let png = png_wrap(vec![
            png_ihdr(1, 1, 8, 2),
            pkt(),
            png_chunk(b"IDAT", &stored_zlib(&[5, 255, 0, 0])),
        ]);
        assert_eq!(crate::xmp_metadata(&png).title, None, "filter-5 gate");
        let png = png_wrap(vec![
            png_ihdr(1, 1, 8, 3),
            pkt(),
            png_chunk(b"PLTE", &[255, 0, 0]),
            png_chunk(b"IDAT", &stored_zlib(&[0, 1])),
        ]);
        assert_eq!(crate::xmp_metadata(&png).title, None, "palette index gate");
        // Guard.
        let png = rgb_png(vec![pkt()]);
        assert_eq!(crate::xmp_metadata(&png).title.as_deref(), Some("T"));
    }

    #[test]
    fn reader_gate_jpeg_webp_tiff_depth() {
        let pkt = title_packet("T");
        let mut xmp_body = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
        xmp_body.extend(pkt.as_bytes());
        // JPEG: empty entropy; SOS component id not in SOF.
        let mut parts = vec![seg(0xE1, &xmp_body), dqt(0), dht(0), dht(0x10)];
        parts.push(sof(&[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], &[]));
        assert_eq!(
            crate::xmp_metadata(&jpeg(parts)).title,
            None,
            "empty entropy gate"
        );
        let mut parts = vec![seg(0xE1, &xmp_body), dqt(0), dht(0), dht(0x10)];
        parts.push(sof(&[(1, 0x11, 0)]));
        parts.push(scan(&[(99, 0)], &[0x11]));
        assert_eq!(crate::xmp_metadata(&jpeg(parts)).title, None, "SOS id gate");
        // WebP: VP8X canvas 2x2 vs VP8L 1x1; duplicate VP8L.
        let mut chunks = vp8x(0x04, 2, 2);
        chunks.extend(webp_chunk(b"VP8L", &vp8l(1, 1)));
        chunks.extend(webp_chunk(b"XMP ", pkt.as_bytes()));
        assert_eq!(
            crate::xmp_metadata(&webp_wrap(chunks)).title,
            None,
            "canvas mismatch gate"
        );
        let mut chunks = vp8x(0x04, 1, 1);
        chunks.extend(webp_chunk(b"VP8L", &vp8l(1, 1)));
        chunks.extend(webp_chunk(b"VP8L", &vp8l(1, 1)));
        chunks.extend(webp_chunk(b"XMP ", pkt.as_bytes()));
        assert_eq!(
            crate::xmp_metadata(&webp_wrap(chunks)).title,
            None,
            "duplicate VP8L gate"
        );
        // TIFF: strip byte count past EOF.
        let entries = 5usize;
        let strip_at = tiff_tail_at(entries);
        let xmp_at = strip_at + 4;
        let mut tail = vec![255, 0, 0, 255];
        tail.extend(pkt.as_bytes());
        let bad = tiff(
            &[
                (256, 4, 1, 1),
                (257, 4, 1, 1),
                (273, 4, 1, strip_at),
                (279, 4, 1, 999_999),
                (700, 1, pkt.len() as u32, xmp_at),
            ],
            0,
            &tail,
        );
        assert_eq!(
            crate::xmp_metadata(&bad).title,
            None,
            "TIFF strip extent gate"
        );
    }

    #[test]
    fn icc_desc_truncation_manufactures_srgb() {
        // Name-only profile whose desc negation sits past
        // the read cap / an interior NUL: truncation claimed
        // sRGB passthrough.
        let profile_with_desc = |desc: &[u8]| -> Vec<u8> {
            // header 128 + count 4 + entry 12 + desc body
            let body_at = 128 + 4 + 12;
            let mut body = b"desc".to_vec();
            body.extend([0; 4]);
            body.extend(((desc.len() + 1) as u32).to_be_bytes());
            body.extend_from_slice(desc);
            body.push(0);
            let total = body_at + body.len();
            let mut p = vec![0u8; total];
            p[0..4].copy_from_slice(&(total as u32).to_be_bytes());
            p[8] = 4;
            p[12..16].copy_from_slice(b"mntr");
            p[16..20].copy_from_slice(b"RGB ");
            p[20..24].copy_from_slice(b"XYZ ");
            p[36..40].copy_from_slice(b"acsp");
            for (i, v) in [0.9642f64, 1.0, 0.8249].iter().enumerate() {
                let raw = (v * 65536.0).round() as i32;
                p[68 + i * 4..72 + i * 4].copy_from_slice(&raw.to_be_bytes());
            }
            p[128..132].copy_from_slice(&1u32.to_be_bytes());
            p[132..136].copy_from_slice(b"desc");
            p[136..140].copy_from_slice(&(body_at as u32).to_be_bytes());
            p[140..144].copy_from_slice(&(body.len() as u32).to_be_bytes());
            p[body_at..].copy_from_slice(&body);
            p
        };
        let jpeg_with = |profile: &[u8]| {
            let mut app2 = b"ICC_PROFILE\0".to_vec();
            app2.extend([1, 1]);
            app2.extend_from_slice(profile);
            let mut parts = vec![seg(0xE2, &app2)];
            parts.extend(jpeg_tail());
            jpeg(parts)
        };
        let mut desc = b"sRGB".to_vec();
        desc.extend(vec![b' '; 2100]);
        desc.extend(b"Not");
        let info = crate::color_info(&jpeg_with(&profile_with_desc(&desc)));
        assert!(
            info.as_ref().is_none_or(|i| !i.name.contains("sRGB")),
            "over-cap desc claimed sRGB: {:?}",
            info.as_ref().map(|i| &i.name)
        );
        let info = crate::color_info(&jpeg_with(&profile_with_desc(b"sRGB\0Not")));
        assert!(
            info.as_ref().is_none_or(|i| !i.name.contains("sRGB")),
            "interior-NUL desc claimed sRGB: {:?}",
            info.as_ref().map(|i| &i.name)
        );
        // Guard: plain sRGB name still recognised.
        let info = crate::color_info(&jpeg_with(&profile_with_desc(b"sRGB")));
        assert!(
            info.is_some_and(|i| i.name.contains("sRGB")),
            "guard sRGB desc"
        );
    }

    // ------------------------------------------------ TIFF / EXIF audit
    #[test]
    fn tiff_segment_extents_past_100k() {
        // >100k strips: extent audit silently stopped, so
        // strips pointing into page 2's IFD audited clean.
        let n = 100_001u32;
        // Layout: IFD0 (7 entries) | offsets array | counts
        // array | IFD1 | strip byte for guard.
        let ifd0_len = 2 + 7 * 12 + 4;
        let offsets_at = 8 + ifd0_len;
        let counts_at = offsets_at + (n as usize) * 4;
        let ifd1_at = counts_at + (n as usize) * 4;
        let build = |strip_target: u32| {
            let mut out = b"II*\0".to_vec();
            out.extend(8u32.to_le_bytes());
            out.extend(7u16.to_le_bytes());
            let entry = |out: &mut Vec<u8>, tag: u16, ty: u16, count: u32, value: u32| {
                out.extend(tag.to_le_bytes());
                out.extend(ty.to_le_bytes());
                out.extend(count.to_le_bytes());
                out.extend(value.to_le_bytes());
            };
            entry(&mut out, 256, 4, 1, 1);
            entry(&mut out, 257, 4, 1, n);
            entry(&mut out, 258, 3, 1, 8);
            entry(&mut out, 262, 3, 1, 1);
            entry(&mut out, 273, 4, n, offsets_at as u32);
            entry(&mut out, 278, 4, 1, 1);
            entry(&mut out, 279, 4, n, counts_at as u32);
            out.extend((ifd1_at as u32).to_le_bytes());
            for _ in 0..n {
                out.extend(strip_target.to_le_bytes());
            }
            for _ in 0..n {
                out.extend(1u32.to_le_bytes());
            }
            // IFD1: valid 1x1, strip = byte after IFD1.
            let strip1 = ifd1_at + 2 + 6 * 12 + 4;
            out.extend(6u16.to_le_bytes());
            entry(&mut out, 256, 4, 1, 1);
            entry(&mut out, 257, 4, 1, 1);
            entry(&mut out, 258, 3, 1, 8);
            entry(&mut out, 262, 3, 1, 1);
            entry(&mut out, 273, 4, 1, strip1 as u32);
            entry(&mut out, 279, 4, 1, 1);
            out.extend(0u32.to_le_bytes());
            out.push(0x7F);
            out
        };
        let pixel_at = (ifd1_at + 2 + 6 * 12 + 4) as u32;
        let guard = build(pixel_at);
        let bad = build(ifd1_at as u32);
        assert!(
            crate::hostile::audit_tiff(&bad).error_count()
                > crate::hostile::audit_tiff(&guard).error_count(),
            "100k strips into IFD audited like guard: guard {:?} bad {:?}",
            crate::hostile::audit_tiff(&guard).codes(),
            crate::hostile::audit_tiff(&bad).codes()
        );
    }

    #[test]
    fn tiff_tag_types_enforced() {
        // Every scalar BYTE-typed decoded + audited clean;
        // classic-TIFF LONG8 width split decoder/audit.
        let entries = 8usize;
        let strip_at = tiff_tail_at(entries);
        let byte_typed = tiff(
            &[
                (256, 1, 1, 1),
                (257, 1, 1, 1),
                (258, 1, 1, 8),
                (259, 1, 1, 1),
                (262, 1, 1, 2),
                (273, 1, 1, strip_at as u8 as u32),
                (277, 1, 1, 3),
                (279, 1, 1, 3),
            ],
            0,
            &[255, 0, 0],
        );
        assert!(
            crate::hostile::audit_tiff(&byte_typed).has_errors(),
            "BYTE-typed geometry audited clean"
        );
        assert!(
            crate::decode_tiff(&byte_typed).is_err(),
            "BYTE-typed geometry decoded"
        );
        // Seeded fixture correction: the 6-entry files
        // below have their tail at tiff_tail_at(6), not
        // the 8-entry strip_at (110, past their 87-byte
        // EOF), so the guard strip pointed outside the
        // file and could never decode.
        let strip_at6 = tiff_tail_at(6);
        let long8_classic = tiff(
            &[
                (256, 16, 1, 1),
                (257, 4, 1, 1),
                (258, 3, 1, 8),
                (262, 3, 1, 1),
                (273, 4, 1, strip_at6),
                (279, 4, 1, 1),
            ],
            0,
            &[0x7F],
        );
        assert!(
            crate::decode_tiff(&long8_classic).is_err(),
            "classic LONG8 width decoded"
        );
        // Guard: SHORT/LONG forms decode.
        let good = tiff(
            &[
                (256, 3, 1, 1),
                (257, 4, 1, 1),
                (258, 3, 1, 8),
                (262, 3, 1, 1),
                (273, 4, 1, strip_at6),
                (279, 4, 1, 1),
            ],
            0,
            &[0x7F],
        );
        assert!(crate::decode_tiff(&good).is_ok(), "guard TIFF types");
    }

    #[test]
    fn exif_pixel_dims_raw_tiff() {
        // PixelXDimension disagreement was vacuous for raw
        // TIFF (container_dims handled JPEG/PNG/WebP only).
        // IFD0 8x8 + ExifIFD pointer; ExifIFD after strip.
        let entries = 7usize;
        let strip_at = tiff_tail_at(entries);
        let exif_at = strip_at + 64;
        let mut tail = vec![0u8; 64];
        // ExifIFD: PixelX=999, PixelY=8
        tail.extend(2u16.to_le_bytes());
        for (tag, value) in [(40962u16, 999u32), (40963, 8)] {
            tail.extend(tag.to_le_bytes());
            tail.extend(4u16.to_le_bytes());
            tail.extend(1u32.to_le_bytes());
            tail.extend(value.to_le_bytes());
        }
        tail.extend(0u32.to_le_bytes());
        let data = tiff(
            &[
                (256, 4, 1, 8),
                (257, 4, 1, 8),
                (258, 3, 1, 8),
                (262, 3, 1, 1),
                (273, 4, 1, strip_at),
                (279, 4, 1, 64),
                (34665, 4, 1, exif_at),
            ],
            0,
            &tail,
        );
        let fields = crate::parse_exif_fields(&data);
        assert!(
            !fields
                .iter()
                .any(|(k, v)| k.contains("width") && v == "999"),
            "raw TIFF EXIF width 999 claimed: {fields:?}"
        );
    }

    #[test]
    fn gps_audit_shapes() {
        // Forged GPS audited clean while the reader dropped
        // it: version 02 02 02 02, ref "X", lat 999, altref 9.
        // IFD0: GPS pointer only. GPS IFD in tail.
        let entries = 1usize;
        let gps_at = tiff_tail_at(entries);
        let mut tail = Vec::new();
        let gps_entries: Vec<(u16, u16, u32, u32)> = vec![
            (0, 1, 4, 0x0202_0202),
            (1, 2, 2, u32::from_le_bytes([b'X', 0, 0, 0])),
            (5, 1, 1, 9),
        ];
        tail.extend((gps_entries.len() as u16).to_le_bytes());
        for &(tag, ty, count, value) in &gps_entries {
            tail.extend(tag.to_le_bytes());
            tail.extend(ty.to_le_bytes());
            tail.extend(count.to_le_bytes());
            tail.extend(value.to_le_bytes());
        }
        tail.extend(0u32.to_le_bytes());
        let data = tiff(&[(34853, 4, 1, gps_at)], 0, &tail);
        assert!(
            crate::hostile::audit_exif_tiff(&data).has_errors(),
            "forged GPS audited clean: {:?}",
            crate::hostile::audit_exif_tiff(&data).codes()
        );
    }

    #[test]
    fn ifd_ifd_partial_overlap() {
        // ExifIFD target inside IFD0's own entry field,
        // parsing as an empty IFD, audited clean.
        let mut data = b"II*\0".to_vec();
        data.extend(8u32.to_le_bytes());
        data.extend(1u16.to_le_bytes());
        data.extend(34665u16.to_le_bytes());
        data.extend(4u16.to_le_bytes());
        data.extend(1u32.to_le_bytes());
        data.extend(20u32.to_le_bytes()); // value = 20, inside IFD0
        data.extend(0u32.to_le_bytes());
        // offset 20 is the count field of... bytes 20..22 are
        // the high half of the value (0), 22..26 next ptr (0):
        // an empty IFD at 20.
        assert_eq!(data.len(), 26);
        assert!(
            crate::hostile::audit_exif_tiff(&data).has_errors(),
            "IFD-in-IFD audited clean: {:?}",
            crate::hostile::audit_exif_tiff(&data).codes()
        );
    }

    #[test]
    fn exif_ascii_overcap_and_control_void() {
        // 600-char Make truncated to 512 as fact; control/
        // bidi chars joined into a string never stated.
        let make_at = tiff_tail_at(1);
        let mut tail = vec![b'A'; 600];
        tail.push(0);
        let data = tiff(&[(271, 2, 601, make_at)], 0, &tail);
        let fields = crate::parse_exif_fields(&data);
        assert!(
            !fields.iter().any(|(k, _)| k == "Camera make"),
            "over-cap Make truncated-claimed: {:?}",
            fields.iter().map(|(k, v)| (k, v.len())).collect::<Vec<_>>()
        );
        let mut tail = b"Can\x01on\xe2\x80\x8fX\0".to_vec();
        let data = tiff(&[(271, 2, tail.len() as u32, make_at)], 0, &tail);
        tail.clear();
        let fields = crate::parse_exif_fields(&data);
        assert!(
            !fields.iter().any(|(k, _)| k == "Camera make"),
            "control-joined Make claimed: {fields:?}"
        );
        // Guard: ordinary Make reads.
        let data = tiff(&[(271, 2, 6, make_at)], 0, b"Canon\0");
        assert!(
            crate::parse_exif_fields(&data)
                .iter()
                .any(|(k, v)| k == "Camera make" && v == "Canon"),
            "guard Make"
        );
    }

    // ------------------------------------------------ library / agent / prefs
    #[test]
    fn album_qualified_name_roundtrip() {
        // User album created before colliding folders was
        // renamed in albums() output; displayed name did
        // not round-trip through lookup verbs.
        let mut lib = crate::PhotoLibrary::new();
        assert!(lib.create_album("Coast (/a/Coast)"));
        let id = lib.insert(crate::PhotoEntry::new("/a/Coast/x.jpg".into(), 0));
        lib.insert(crate::PhotoEntry::new("/b/Coast/y.jpg".into(), 0));
        let albums = lib.albums();
        let user = albums
            .iter()
            .find(|a| matches!(a.kind, crate::library::AlbumKind::User))
            .expect("user album listed");
        assert_eq!(
            user.name, "Coast (/a/Coast)",
            "user album renamed in output"
        );
        assert!(
            lib.add_to_album(&user.name.clone(), id),
            "displayed name lookup"
        );
    }

    #[test]
    fn rename_sidecar_directory_refused() {
        // A directory named *.crabbyedit was moved by rename
        // instead of refusing before touching the photo.
        let dir = std::env::temp_dir().join(format!(
            "crabby-viewer-proof25-rename-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let old = dir.join("a.jpg");
        std::fs::write(&old, b"jpeg").unwrap();
        std::fs::create_dir(dir.join("a.jpg.crabbyedit")).unwrap();
        let perms = crate::AgentPermissions {
            can_control: true,
            require_confirmation: false,
            ..Default::default()
        };
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![old.clone()], 0), perms);
        assert!(
            api.rename_image(0, "b.jpg", true, 1_700_000_100).is_err(),
            "directory sidecar renamed"
        );
        assert!(old.exists(), "photo moved despite sidecar refusal");
        assert!(dir.join("a.jpg.crabbyedit").is_dir(), "sidecar dir moved");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn prefs_dangling_symlink_into_new_dir_saves() {
        // prefs.txt -> sub/prefs.txt with sub/ absent could
        // never save (temp created in missing target dir).
        let dir = std::env::temp_dir().join(format!(
            "crabby-viewer-proof25-prefs-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let link = dir.join("prefs.txt");
        std::os::unix::fs::symlink("sub/prefs.txt", &link).unwrap();
        crate::ViewerPrefs::default()
            .save(&link)
            .expect("dangling symlink save");
        assert!(dir.join("sub/prefs.txt").exists(), "target not written");
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "link replaced"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
