//! Proof/depth round 16: hostile / false-ready depth.
//!
//! Round 16 seeds the seams rounds 1-15 left (the proof15
//! candidate list plus audit-warning escalations): JPEG
//! restart-marker sequence vs DRI, standalone markers kept
//! by strip/embed, progressive spectral coverage /
//! successive-approximation completeness, duplicate scan
//! coverage, DNL placement, DHT symbol ranges, MCU
//! sampling budget, unreferenced tables in audit, JFIF
//! APP0 shape; GIF reserved-field and extension-shape
//! parity between audit and animation preflight; PCX
//! zero DPI and final-byte padding bits; BMP V5 profile
//! range overlap/past-EOF and header fields; TIFF SubIFD
//! image claims and duplicate/order/overlap warnings;
//! ICC lut8/lut16 and mAB tag-body exact tail accounting;
//! XMP namespace scope (closed-sibling declarations);
//! view device_scale out-of-range clamping; atomic-write
//! mode preservation and read-only targets; WebP reserved
//! bytes/padding and BMP size-field lies as errors.
//! Each test failed against the pre-round-16 code unless
//! noted as a guard.

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof16-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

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
    /// Assemble parts; each scan part already includes its
    /// entropy bytes after the SOS segment.
    fn jpeg(parts: Vec<Vec<u8>>) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        for p in parts {
            out.extend(p);
        }
        out.extend([0xFF, 0xD9]);
        out
    }
    fn scan(comps: &[(u8, u8)], ss: u8, se: u8, ah_al: u8, entropy: &[u8]) -> Vec<u8> {
        let mut out = sos(comps, ss, se, ah_al);
        out.extend_from_slice(entropy);
        out
    }
    fn tables() -> Vec<Vec<u8>> {
        vec![dqt(0), dht(0x00), dht(0x10)]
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
        assert!(crate::strip_metadata(data, false).is_err(), "strip {what}");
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
            crate::strip_metadata(data, false).is_ok(),
            "strip guard {what}"
        );
        assert!(
            crate::embed_xmp(data, &title_meta()).is_ok(),
            "embed guard {what}"
        );
    }
    fn baseline(entropy: &[u8], before: Vec<Vec<u8>>) -> Vec<u8> {
        let mut parts = tables();
        parts.extend(before);
        parts.push(sof(0xC0, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 63, 0, entropy));
        jpeg(parts)
    }

    #[test]
    fn jpeg_rst_without_dri() {
        // RST0 in entropy with no DRI anywhere: restart
        // markers only exist inside a restart interval.
        let data = baseline(&[0x11, 0xFF, 0xD0, 0x22], vec![]);
        assert_jpeg_bad(&data, "RST without DRI");
        // DRI 0 disables restart markers just as surely.
        let data = baseline(&[0x11, 0xFF, 0xD0, 0x22], vec![seg(0xDD, &[0, 0])]);
        assert_jpeg_bad(&data, "RST with DRI 0");
    }

    #[test]
    fn jpeg_rst_sequence_vs_dri() {
        let dri = || seg(0xDD, &[0, 1]);
        // First restart of a scan is RST0, then RST1..RST7
        // cycling: RST1 first / RST0 then RST2 are broken
        // sequences a decoder resyncs past silently.
        let data = baseline(&[0x11, 0xFF, 0xD1, 0x22], vec![dri()]);
        assert_jpeg_bad(&data, "RST1 first");
        let data = baseline(&[0x11, 0xFF, 0xD0, 0x22, 0xFF, 0xD2, 0x33], vec![dri()]);
        assert_jpeg_bad(&data, "RST0 then RST2");
        // Guard: RST0, RST1 in order with DRI set (24x8 is
        // three MCUs, so exactly two restart markers;
        // proof17 made the count exact).
        let mut parts = tables();
        parts.push(dri());
        parts.push(seg(0xC0, &[8, 0, 8, 0, 24, 1, 1, 0x11, 0]));
        parts.push(scan(
            &[(1, 0)],
            0,
            63,
            0,
            &[0x11, 0xFF, 0xD0, 0x22, 0xFF, 0xD1, 0x33],
        ));
        assert_jpeg_good(&jpeg(parts), "RST0 RST1 with DRI");
        // Guard: no restart markers at all (interval larger
        // than the scan) is fine.
        let data = baseline(&[0x11, 0x22], vec![dri()]);
        assert_jpeg_good(&data, "DRI without RST");
    }

    #[test]
    fn jpeg_standalone_outside_scan() {
        // TEM / RSTn between segments: audit warned only,
        // and strip/embed kept them verbatim.
        for marker in [0x01u8, 0xD3] {
            let mut parts = tables();
            parts.push(vec![0xFF, marker]);
            parts.push(sof(0xC0, &[(1, 0x11, 0)]));
            parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11]));
            assert_jpeg_bad(&jpeg(parts), "standalone outside scan");
        }
    }

    #[test]
    fn jpeg_progressive_incomplete_spectral() {
        let prog = |scans: Vec<Vec<u8>>| {
            let mut parts = tables();
            parts.push(sof(0xC2, &[(1, 0x11, 0)]));
            parts.extend(scans);
            jpeg(parts)
        };
        // DC only: AC coefficients never arrive.
        let data = prog(vec![scan(&[(1, 0)], 0, 0, 0, &[0x11])]);
        assert_jpeg_bad(&data, "progressive DC only");
        // DC + AC 1..=5: coefficients 6..=63 missing.
        let data = prog(vec![
            scan(&[(1, 0)], 0, 0, 0, &[0x11]),
            scan(&[(1, 0)], 1, 5, 0, &[0x11]),
        ]);
        assert_jpeg_bad(&data, "progressive partial AC");
        // Guard: DC + full AC band.
        let data = prog(vec![
            scan(&[(1, 0)], 0, 0, 0, &[0x11]),
            scan(&[(1, 0)], 1, 63, 0, &[0x11]),
        ]);
        assert_jpeg_good(&data, "progressive complete");
    }

    #[test]
    fn jpeg_progressive_order_and_refinement() {
        let prog = |scans: Vec<Vec<u8>>| {
            let mut parts = tables();
            parts.push(sof(0xC2, &[(1, 0x11, 0)]));
            parts.extend(scans);
            jpeg(parts)
        };
        // AC scan before any DC scan for the component.
        let data = prog(vec![
            scan(&[(1, 0)], 1, 63, 0, &[0x11]),
            scan(&[(1, 0)], 0, 0, 0, &[0x11]),
        ]);
        assert_jpeg_bad(&data, "AC before DC");
        // Refinement whose Ah is not the previous Al
        // (first DC Al=1, refinement Ah=0).
        let data = prog(vec![
            scan(&[(1, 0)], 0, 0, 0x01, &[0x11]),
            scan(&[(1, 0)], 0, 0, 0x00, &[0x11]),
            scan(&[(1, 0)], 1, 63, 0, &[0x11]),
        ]);
        assert_jpeg_bad(&data, "refinement Ah mismatch");
        // Successive approximation never refined to Al=0:
        // low bits of every coefficient are missing.
        let data = prog(vec![
            scan(&[(1, 0)], 0, 0, 0x01, &[0x11]),
            scan(&[(1, 0)], 1, 63, 0x01, &[0x11]),
        ]);
        assert_jpeg_bad(&data, "unrefined Al=1");
        // Guard: proper two-step successive approximation.
        let data = prog(vec![
            scan(&[(1, 0)], 0, 0, 0x01, &[0x11]),
            scan(&[(1, 0)], 0, 0, 0x10, &[0x11]),
            scan(&[(1, 0)], 1, 63, 0, &[0x11]),
        ]);
        assert_jpeg_good(&data, "successive approximation complete");
    }

    #[test]
    fn jpeg_duplicate_scan_coverage() {
        // Baseline component scanned twice: second scan
        // redefines the same coefficients.
        let mut parts = tables();
        parts.push(sof(0xC0, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11]));
        parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x22]));
        assert_jpeg_bad(&jpeg(parts), "baseline duplicate scan");
        // Progressive exact-duplicate DC scan.
        let mut parts = tables();
        parts.push(sof(0xC2, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 0, 0, &[0x11]));
        parts.push(scan(&[(1, 0)], 0, 0, 0, &[0x22]));
        parts.push(scan(&[(1, 0)], 1, 63, 0, &[0x33]));
        assert_jpeg_bad(&jpeg(parts), "progressive duplicate DC");
    }

    #[test]
    fn jpeg_dnl_placement() {
        // DNL before any scan defines nothing.
        let data = baseline(&[0x11], vec![seg(0xDC, &[0, 1])]);
        assert_jpeg_bad(&data, "DNL before SOS");
        // DNL after the scan but SOF already declares a
        // height: two disagreeing line counts.
        let mut parts = tables();
        parts.push(sof(0xC0, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11]));
        parts.push(seg(0xDC, &[0, 7]));
        assert_jpeg_bad(&jpeg(parts), "DNL with declared height");
    }

    #[test]
    fn jpeg_dht_symbol_ranges() {
        // DC table symbol 12: DC categories run 0..=11.
        let mut body = vec![0x00, 1];
        body.extend([0u8; 15]);
        body.push(12);
        let mut parts = vec![dqt(0), seg(0xC4, &body), dht(0x10)];
        parts.push(sof(0xC0, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11]));
        assert_jpeg_bad(&jpeg(parts), "DC symbol 12");
        // Duplicate symbol in one table: two codewords for
        // one symbol is not a Huffman table a writer emits.
        let mut body = vec![0x10, 0, 2];
        body.extend([0u8; 14]);
        body.extend([0x00, 0x00]);
        let mut parts = vec![dqt(0), dht(0x00), seg(0xC4, &body)];
        parts.push(sof(0xC0, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11]));
        assert_jpeg_bad(&jpeg(parts), "duplicate DHT symbol");
    }

    #[test]
    fn jpeg_sampling_mcu_budget() {
        // 4 components at 4x4/1x1/1x1/1x1 sampling: an
        // interleaved MCU would hold 19 blocks (max 10).
        let mut parts = tables();
        parts.push(sof(
            0xC0,
            &[(1, 0x44, 0), (2, 0x11, 0), (3, 0x11, 0), (4, 0x11, 0)],
        ));
        parts.push(scan(&[(1, 0), (2, 0), (3, 0), (4, 0)], 0, 63, 0, &[0x11]));
        assert_jpeg_bad(&jpeg(parts), "MCU block budget");
    }

    #[test]
    fn jpeg_unreferenced_tables_audit() {
        // Defined-but-unreferenced DQT/DHT: strip/embed
        // already refuse; audit called it clean.
        let mut parts = tables();
        parts.push(dqt(1));
        parts.push(dht(0x01));
        parts.push(sof(0xC0, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11]));
        let data = jpeg(parts);
        assert!(
            crate::hostile::audit_jpeg(&data).has_errors(),
            "audit unreferenced tables: {:?}",
            crate::hostile::audit_jpeg(&data).codes()
        );
    }

    #[test]
    fn jpeg_app0_jfif_shape() {
        let jfif = |body: &[u8]| {
            let mut parts = vec![seg(0xE0, body)];
            parts.extend(tables());
            parts.push(sof(0xC0, &[(1, 0x11, 0)]));
            parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11]));
            jpeg(parts)
        };
        // Thumbnail declared 2x2 but no thumbnail bytes.
        let mut body = b"JFIF\0".to_vec();
        body.extend([1, 1, 0, 0, 1, 0, 1, 2, 2]);
        assert_jpeg_bad(&jfif(&body), "JFIF thumbnail missing");
        // Density unit 3 is undefined.
        let mut body = b"JFIF\0".to_vec();
        body.extend([1, 1, 3, 0, 1, 0, 1, 0, 0]);
        assert_jpeg_bad(&jfif(&body), "JFIF density unit 3");
        // Zero density with a unit set.
        let mut body = b"JFIF\0".to_vec();
        body.extend([1, 1, 1, 0, 0, 0, 1, 0, 0]);
        assert_jpeg_bad(&jfif(&body), "JFIF zero density");
        // Guard: well-formed JFIF header, no thumbnail.
        let mut body = b"JFIF\0".to_vec();
        body.extend([1, 1, 1, 0, 72, 0, 72, 0, 0]);
        assert_jpeg_good(&jfif(&body), "JFIF well-formed");
    }

    // ------------------------------------------------ GIF helpers
    fn gif(frames: usize) -> Vec<u8> {
        let mut out = b"GIF89a".to_vec();
        out.extend([1, 0, 1, 0, 0x80, 0, 0]); // 1x1, GCT 2 entries
        out.extend([0, 0, 0, 255, 255, 255]);
        for _ in 0..frames {
            out.extend([0x21, 0xF9, 4, 0, 10, 0, 0, 0]); // GCE
            out.extend([0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0]); // descriptor
            out.extend([2, 2, 0x44, 0x01, 0]); // LZW min 2, 1px, EOI
        }
        out.push(0x3B);
        out
    }

    #[test]
    fn gif_audit_reserved_errors() {
        assert!(!crate::hostile::audit_gif(&gif(1)).has_errors(), "guard");
        // GCE reserved bits: preflight refuses, audit warned.
        let mut data = gif(1);
        data[13 + 6 + 3] |= 0xE0;
        assert!(
            crate::hostile::audit_gif(&data).has_errors(),
            "GCE reserved"
        );
        // Descriptor reserved bits.
        let mut data = gif(1);
        let desc = 13 + 6 + 8;
        data[desc + 9] |= 0x18;
        assert!(
            crate::hostile::audit_gif(&data).has_errors(),
            "descriptor reserved"
        );
        // GCE in a GIF87a file.
        let mut data = gif(1);
        data[3..6].copy_from_slice(b"87a");
        assert!(crate::hostile::audit_gif(&data).has_errors(), "GCE in 87a");
        // Background index set with no GCT.
        let mut data = gif(1);
        data[10] = 0x00; // no GCT flag (table bytes become blocks...)
        data[11] = 1;
        assert!(
            crate::hostile::audit_gif(&data).has_errors(),
            "background without GCT"
        );
        // Trailing bytes after the trailer.
        let mut data = gif(1);
        data.push(0x42);
        assert!(
            crate::hostile::audit_gif(&data).has_errors(),
            "trailing after trailer"
        );
    }

    #[test]
    fn gif_extension_shapes_audit() {
        let with_ext = |ext: &[u8]| {
            let mut out = b"GIF89a".to_vec();
            out.extend([1, 0, 1, 0, 0x80, 0, 0]);
            out.extend([0, 0, 0, 255, 255, 255]);
            out.extend_from_slice(ext);
            out.extend([0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0]);
            out.extend([2, 2, 0x44, 0x01, 0]);
            out.push(0x3B);
            out
        };
        // Application extension whose first sub-block is
        // not the 11-byte application identifier.
        let data = with_ext(&[0x21, 0xFF, 5, b'A', b'B', b'C', b'D', b'E', 0]);
        assert!(
            crate::hostile::audit_gif(&data).has_errors(),
            "app ext short id"
        );
        // Plain-text extension whose first sub-block is not
        // the 12-byte text grid header.
        let data = with_ext(&[0x21, 0x01, 3, 1, 2, 3, 0]);
        assert!(
            crate::hostile::audit_gif(&data).has_errors(),
            "plain text short header"
        );
        // Unknown extension label.
        let data = with_ext(&[0x21, 0x99, 1, 7, 0]);
        assert!(
            crate::hostile::audit_gif(&data).has_errors(),
            "unknown extension label"
        );
    }

    #[test]
    fn gif_preflight_parity() {
        assert!(crate::decode_animation(&gif(2)).is_some(), "guard animates");
        // Background index outside the 2-entry GCT.
        let mut data = gif(2);
        data[11] = 5;
        assert!(crate::decode_animation(&data).is_none(), "bg outside GCT");
        // Transparent index outside the colour table.
        let mut data = gif(2);
        let gce = 13 + 6;
        data[gce + 3] = 1; // transparency flag
        data[gce + 6] = 5; // transparent index
        assert!(crate::decode_animation(&data).is_none(), "trans outside");
        // Descriptor reserved bits.
        let mut data = gif(2);
        let desc = 13 + 6 + 8;
        data[desc + 9] |= 0x18;
        assert!(
            crate::decode_animation(&data).is_none(),
            "descriptor reserved"
        );
        // Application extension with a short identifier.
        let mut data = b"GIF89a".to_vec();
        data.extend([1, 0, 1, 0, 0x80, 0, 0]);
        data.extend([0, 0, 0, 255, 255, 255]);
        data.extend([0x21, 0xFF, 5, b'A', b'B', b'C', b'D', b'E', 0]);
        data.extend_from_slice(&gif(2)[19..]);
        assert!(crate::decode_animation(&data).is_none(), "app ext shape");
        // Trailing byte after the trailer already refuses
        // (guard) and GCE reserved already refuses (guard).
        let mut data = gif(2);
        data.push(1);
        assert!(crate::decode_animation(&data).is_none(), "trailing guard");
    }

    // ------------------------------------------------ PCX helpers
    fn pcx_mono(dpi: (u16, u16), row: [u8; 2]) -> Vec<u8> {
        // 1bpp, 1 plane, 5x1, bpl 2.
        let mut out = vec![0u8; 128];
        out[0] = 0x0A;
        out[1] = 5;
        out[2] = 1;
        out[3] = 1;
        out[8..10].copy_from_slice(&4u16.to_le_bytes()); // xmax
        out[12..14].copy_from_slice(&dpi.0.to_le_bytes());
        out[14..16].copy_from_slice(&dpi.1.to_le_bytes());
        out[65] = 1; // planes
        out[66..68].copy_from_slice(&2u16.to_le_bytes()); // bpl
        out[68..70].copy_from_slice(&1u16.to_le_bytes()); // palette info
        out.extend_from_slice(&row);
        out
    }

    #[test]
    fn pcx_zero_dpi() {
        assert!(
            crate::formats::decode_pcx(&pcx_mono((72, 72), [0xA8, 0])).is_ok(),
            "guard"
        );
        for dpi in [(0, 72), (72, 0), (0, 0)] {
            let data = pcx_mono(dpi, [0xA8, 0]);
            assert!(
                crate::formats::decode_pcx(&data).is_err(),
                "zero DPI {dpi:?} decoded"
            );
            assert!(
                crate::hostile::audit_pcx(&data).has_errors(),
                "zero DPI {dpi:?} audited clean"
            );
        }
    }

    #[test]
    fn pcx_padding_bits() {
        // Width 5 at 1bpp: low 3 bits of the packed byte
        // are padding; payload there carried clean.
        let data = pcx_mono((72, 72), [0xAF, 0]);
        assert!(
            crate::formats::decode_pcx(&data).is_err(),
            "padding bits decoded"
        );
        assert!(
            crate::hostile::audit_pcx(&data).has_errors(),
            "padding bits clean"
        );
    }

    // ------------------------------------------------ BMP helpers
    fn bmp(dib: u32, pixel_offset: u32, total: usize) -> Vec<u8> {
        let mut out = vec![0u8; total];
        out[0..2].copy_from_slice(b"BM");
        out[2..6].copy_from_slice(&(total as u32).to_le_bytes());
        out[10..14].copy_from_slice(&pixel_offset.to_le_bytes());
        out[14..18].copy_from_slice(&dib.to_le_bytes());
        out[18..22].copy_from_slice(&1u32.to_le_bytes()); // width
        out[22..26].copy_from_slice(&1u32.to_le_bytes()); // height
        out[26..28].copy_from_slice(&1u16.to_le_bytes()); // planes
        out[28..30].copy_from_slice(&24u16.to_le_bytes()); // bpp
        out
    }

    #[test]
    fn bmp_v5_profile_overlap_past_eof() {
        // V5, gap of 16 bytes before pixels, profile range
        // starting inside the DIB header (offset 86 from
        // header start = file 100) covering the gap.
        let mut data = bmp(124, 138 + 16, 138 + 16 + 4);
        data[14 + 112..14 + 116].copy_from_slice(&86u32.to_le_bytes());
        data[14 + 116..14 + 120].copy_from_slice(&54u32.to_le_bytes());
        assert!(
            crate::hostile::audit_bmp(&data).has_errors(),
            "profile overlapping header accounted gap: {:?}",
            crate::hostile::audit_bmp(&data).codes()
        );
        // Profile range covering the gap but running past
        // EOF: the declared profile is truncated.
        let mut data = bmp(124, 138 + 16, 138 + 16 + 4);
        data[14 + 112..14 + 116].copy_from_slice(&124u32.to_le_bytes());
        data[14 + 116..14 + 120].copy_from_slice(&4096u32.to_le_bytes());
        assert!(
            crate::hostile::audit_bmp(&data).has_errors(),
            "profile past EOF accounted gap"
        );
        // Profile range overlapping the pixel array while
        // accounting trailing bytes.
        let mut data = bmp(124, 138, 138 + 4 + 16);
        data[14 + 112..14 + 116].copy_from_slice(&124u32.to_le_bytes());
        data[14 + 116..14 + 120].copy_from_slice(&20u32.to_le_bytes());
        assert!(
            crate::hostile::audit_bmp(&data).has_errors(),
            "profile overlapping pixels accounted trailing"
        );
        // Guard: profile exactly in the gap.
        let mut data = bmp(124, 138 + 16, 138 + 16 + 4);
        data[14 + 112..14 + 116].copy_from_slice(&124u32.to_le_bytes());
        data[14 + 116..14 + 120].copy_from_slice(&16u32.to_le_bytes());
        assert!(
            !crate::hostile::audit_bmp(&data).has_errors(),
            "profile-in-gap guard: {:?}",
            crate::hostile::audit_bmp(&data).codes()
        );
    }

    #[test]
    fn bmp_v5_fields_and_size_lie() {
        // Guard: plain V5 1x1.
        assert!(
            !crate::hostile::audit_bmp(&bmp(124, 138, 142)).has_errors(),
            "guard"
        );
        // bV5Reserved nonzero.
        let mut data = bmp(124, 138, 142);
        data[14 + 120] = 1;
        assert!(crate::hostile::audit_bmp(&data).has_errors(), "V5 reserved");
        // bV5Intent 3 is not an LCS_GM_* value (1/2/4/8).
        let mut data = bmp(124, 138, 142);
        data[14 + 108..14 + 112].copy_from_slice(&3u32.to_le_bytes());
        assert!(crate::hostile::audit_bmp(&data).has_errors(), "V5 intent");
        // bV5CSType garbage.
        let mut data = bmp(124, 138, 142);
        data[14 + 56..14 + 60].copy_from_slice(b"JUNK");
        assert!(crate::hostile::audit_bmp(&data).has_errors(), "V5 CSType");
        // biClrImportant past the palette (24bpp: none).
        let mut data = bmp(40, 54, 58);
        data[50..54].copy_from_slice(&7u32.to_le_bytes());
        assert!(
            crate::hostile::audit_bmp(&data).has_errors(),
            "clrImportant"
        );
        // Negative pixels-per-metre.
        let mut data = bmp(40, 54, 58);
        data[38..42].copy_from_slice(&(-2835i32).to_le_bytes());
        assert!(
            crate::hostile::audit_bmp(&data).has_errors(),
            "negative ppm"
        );
        // Declared file size lies (nonzero, wrong): warning
        // only before.
        let mut data = bmp(40, 54, 58);
        data[2..6].copy_from_slice(&9999u32.to_le_bytes());
        assert!(crate::hostile::audit_bmp(&data).has_errors(), "size lie");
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
    fn tiff_subifd_image_claim() {
        // Metadata-only IFD0 pointing at a SubIFD that
        // claims a corrupt image (strip past EOF): the
        // claim walk never descended into SubIFDs, so
        // decoder agreement never ran.
        let ifd0 = tiff_ifd(&[(330, 4, 1, 0)], 0); // patched below
        let sub_at = 8 + ifd0.len();
        let mut out = b"II*\0".to_vec();
        out.extend(8u32.to_le_bytes());
        out.extend(tiff_ifd(&[(330, 4, 1, sub_at as u32)], 0));
        out.extend(tiff_ifd(
            &[
                (256, 4, 1, 1),
                (257, 4, 1, 1),
                (258, 3, 1, 8),
                (259, 3, 1, 1),
                (262, 3, 1, 1),
                (273, 4, 1, 9999),
                (277, 3, 1, 1),
                (278, 4, 1, 1),
                (279, 4, 1, 1),
            ],
            0,
        ));
        assert!(
            crate::hostile::audit_tiff(&out).has_errors(),
            "SubIFD corrupt image audited clean: {:?}",
            crate::hostile::audit_tiff(&out).codes()
        );
    }

    #[test]
    fn bigtiff_subifd_huge_count_no_overflow() {
        // BigTIFF SubIFD (tag 330) count >= 2^61: count*8
        // overflowed in the claim walk (debug panic /
        // release wrap misclassifying as inline).
        let mut out = b"II+\0".to_vec();
        out.extend(8u16.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(16u64.to_le_bytes());
        out.extend(1u64.to_le_bytes()); // one entry
        out.extend(330u16.to_le_bytes());
        out.extend(18u16.to_le_bytes()); // IFD8
        out.extend((1u64 << 61).to_le_bytes());
        out.extend(0u64.to_le_bytes());
        out.extend(0u64.to_le_bytes()); // next IFD
        assert!(
            crate::hostile::audit_tiff(&out).has_errors(),
            "huge BigTIFF SubIFD count audited clean: {:?}",
            crate::hostile::audit_tiff(&out).codes()
        );
    }

    #[test]
    fn jpeg_dc_symbol_cap_by_precision() {
        // 12-bit samples: DC category 12 is legitimate;
        // 13 is not. 8-bit cap stays 11 (jpeg_dht_symbol_ranges).
        // Extended sequential SOF1 carries 12-bit; baseline
        // SOF0 is 8-bit only (proof22 precision table).
        let dc_table = |sym: u8| {
            let mut body = vec![0x00, 1];
            body.extend([0u8; 15]);
            body.push(sym);
            seg(0xC4, &body)
        };
        let sof12 = seg(0xC1, &[12, 0, 1, 0, 1, 1, 1, 0x11, 0]);
        let mut parts = vec![dqt(0), dc_table(12), dht(0x10), sof12.clone()];
        parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11]));
        assert_jpeg_good(&jpeg(parts), "12-bit DC symbol 12");
        let mut parts = vec![dqt(0), dc_table(13), dht(0x10), sof12];
        parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11]));
        assert_jpeg_bad(&jpeg(parts), "12-bit DC symbol 13");
    }

    #[test]
    fn tiff_duplicate_order_orientation_errors() {
        // Duplicate tag: readers disagree first/last-wins.
        let data = tiff(&[(0x010F, 2, 2, 0x0041), (0x010F, 2, 2, 0x0042)]);
        assert!(
            crate::hostile::audit_tiff(&data).has_errors(),
            "duplicate tag"
        );
        // Tags out of ascending order (spec requires it;
        // binary-search readers miss the second).
        let data = tiff(&[(0x0110, 2, 2, 0x0041), (0x010F, 2, 2, 0x0042)]);
        assert!(crate::hostile::audit_tiff(&data).has_errors(), "tag order");
        // Orientation outside 1..=8.
        let data = tiff(&[(274, 3, 1, 9)]);
        assert!(
            crate::hostile::audit_tiff(&data).has_errors(),
            "orientation 9"
        );
        // BigTIFF-only type in a classic TIFF.
        let data = tiff(&[(0x010F, 16, 1, 65)]);
        assert!(
            crate::hostile::audit_tiff(&data).has_errors(),
            "type 16 classic"
        );
        // Odd IFD offset (word alignment required).
        let mut out = b"II*\0".to_vec();
        out.extend(9u32.to_le_bytes());
        out.push(0);
        out.extend(tiff_ifd(&[(0x010F, 2, 2, 0x0041)], 0));
        assert!(
            crate::hostile::audit_tiff(&out).has_errors(),
            "odd IFD offset"
        );
    }

    #[test]
    fn tiff_value_overlap_errors() {
        // External value pointing into its own IFD entry
        // array: directory bytes read as the value.
        let data = tiff(&[(0x010F, 2, 8, 10)]);
        assert!(
            crate::hostile::audit_tiff(&data).has_errors(),
            "value overlaps IFD"
        );
        // External value pointing into the TIFF header.
        let mut out = tiff(&[(0x010F, 2, 8, 0)]);
        out.extend([0u8; 16]);
        assert!(
            crate::hostile::audit_tiff(&out).has_errors(),
            "value overlaps header"
        );
    }

    // ------------------------------------------------ ICC helpers
    fn icc_jpeg(tags: Vec<(&[u8; 4], Vec<u8>)>) -> Vec<u8> {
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
        jpeg.extend(dqt(0));
        jpeg.extend(dht(0));
        jpeg.extend(dht(0x10));
        jpeg.extend(sof(0xC0, &[(1, 0x11, 0)]));
        jpeg.extend(scan(&[(1, 0)], 0, 63, 0, &[0x11]));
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
    fn mft1() -> Vec<u8> {
        let mut body = b"mft1".to_vec();
        body.extend([0; 4]); // reserved
        body.extend([3, 3, 2, 0]); // in, out, grid, pad
        for r in 0..3 {
            for c in 0..3 {
                let v: i32 = if r == c { 65536 } else { 0 };
                body.extend(v.to_be_bytes());
            }
        }
        for _ in 0..3 {
            body.extend(0u8..=255); // input tables
        }
        body.extend([128u8; 24]); // CLUT 2^3 nodes x 3
        for _ in 0..3 {
            body.extend(0u8..=255); // output tables
        }
        body
    }
    fn conversion(data: &[u8]) -> Option<crate::Conversion> {
        crate::color_info(data).map(|c| c.conversion)
    }

    #[test]
    fn icc_mft_tail_and_reserved() {
        let guard = icc_jpeg(vec![(b"desc", icc_desc("Wide")), (b"A2B0", mft1())]);
        assert_eq!(
            conversion(&guard),
            Some(crate::Conversion::ConvertedToSrgb),
            "mft1 guard"
        );
        // Trailing tail inside the tag body: unaccounted
        // bytes converted anyway.
        let mut body = mft1();
        body.extend([0x53; 64]);
        let data = icc_jpeg(vec![(b"desc", icc_desc("Wide")), (b"A2B0", body)]);
        assert_eq!(
            conversion(&data),
            Some(crate::Conversion::NotConverted),
            "mft1 tail"
        );
        // Reserved field / pad byte nonzero.
        for at in [4usize, 11] {
            let mut body = mft1();
            body[at] = 1;
            let data = icc_jpeg(vec![(b"desc", icc_desc("Wide")), (b"A2B0", body)]);
            assert_eq!(
                conversion(&data),
                Some(crate::Conversion::NotConverted),
                "mft1 reserved byte {at}"
            );
        }
    }

    fn mab() -> Vec<u8> {
        // B curves only (legal mAB): three curv gamma 1.0.
        let curve = |gamma: u16| {
            let mut c = b"curv".to_vec();
            c.extend([0; 4]);
            c.extend(1u32.to_be_bytes());
            c.extend(gamma.to_be_bytes());
            c.extend([0, 0]); // alignment padding
            c
        };
        let mut body = b"mAB ".to_vec();
        body.extend([0; 4]);
        body.extend([3, 3, 0, 0]);
        body.extend(32u32.to_be_bytes()); // B curves at 32
        body.extend([0; 16]); // matrix/M/CLUT/A offsets
        for _ in 0..3 {
            body.extend(curve(256));
        }
        body
    }

    #[test]
    fn icc_mab_tail_and_reserved() {
        let guard = icc_jpeg(vec![(b"desc", icc_desc("Wide")), (b"A2B0", mab())]);
        assert_eq!(
            conversion(&guard),
            Some(crate::Conversion::ConvertedToSrgb),
            "mAB guard"
        );
        // Trailing tail past the last stage.
        let mut body = mab();
        body.extend([0x53; 32]);
        let data = icc_jpeg(vec![(b"desc", icc_desc("Wide")), (b"A2B0", body)]);
        assert_eq!(
            conversion(&data),
            Some(crate::Conversion::NotConverted),
            "mAB tail"
        );
        // Nonzero curve alignment padding.
        let mut body = mab();
        let last = body.len() - 1;
        body[last] = 0x53;
        let data = icc_jpeg(vec![(b"desc", icc_desc("Wide")), (b"A2B0", body)]);
        assert_eq!(
            conversion(&data),
            Some(crate::Conversion::NotConverted),
            "mAB curve padding"
        );
        // Stage offset not 4-byte aligned.
        let mut body = mab();
        body[12..16].copy_from_slice(&33u32.to_be_bytes());
        let data = icc_jpeg(vec![(b"desc", icc_desc("Wide")), (b"A2B0", body)]);
        assert_eq!(
            conversion(&data),
            Some(crate::Conversion::NotConverted),
            "mAB unaligned stage"
        );
        // Reserved header bytes nonzero.
        let mut body = mab();
        body[10] = 1;
        let data = icc_jpeg(vec![(b"desc", icc_desc("Wide")), (b"A2B0", body)]);
        assert_eq!(
            conversion(&data),
            Some(crate::Conversion::NotConverted),
            "mAB reserved"
        );
    }

    // ------------------------------------------------ XMP scope
    #[test]
    fn xmp_namespace_scope_closed_sibling() {
        // Evil declaration inside a closed sibling element
        // is out of scope for the real Description: it
        // voided every dc field before.
        let xml = "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
            <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
            <note xmlns:dc=\"urn:evil\"/>\
            <rdf:Description rdf:about=\"\" \
              xmlns:dc=\"http://purl.org/dc/elements/1.1/\">\
            <dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">Real</rdf:li></rdf:Alt></dc:title>\
            </rdf:Description></rdf:RDF></x:xmpmeta>";
        assert_eq!(
            crate::metadata::parse_xmp(xml).title.as_deref(),
            Some("Real"),
            "closed-sibling evil decl voided title"
        );
        // Correct declaration only inside a closed sibling:
        // the dc:title use has no in-scope declaration, and
        // a packet that declares dc somewhere must not get
        // the undeclared-tolerant pass for an out-of-scope
        // use.
        let xml = "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
            <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
            <note xmlns:dc=\"http://purl.org/dc/elements/1.1/\"/>\
            <rdf:Description rdf:about=\"\">\
            <dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">Fake</rdf:li></rdf:Alt></dc:title>\
            </rdf:Description></rdf:RDF></x:xmpmeta>";
        assert_eq!(
            crate::metadata::parse_xmp(xml).title,
            None,
            "closed-sibling decl validated out-of-scope use"
        );
    }

    // ------------------------------------------------ view
    #[test]
    fn view_device_scale_out_of_range() {
        use render::{Framebuffer, Image};
        let img = Image::new(1, 1, vec![0xFFFF_0000]);
        for k in [0.1f32, 0.24, 16.5, 100.0] {
            let mut fb = Framebuffer::new(50, 50);
            crate::view::blit_fit(
                &mut fb,
                &img,
                foundation::Rect::new(0.0, 0.0, 50.0, 50.0),
                k,
                false,
            );
            assert!(
                fb.pixels().iter().all(|&p| p == 0),
                "device_scale {k} painted at clamped geometry"
            );
        }
        // Guard: in-range scale paints.
        let mut fb = Framebuffer::new(50, 50);
        crate::view::blit_fit(
            &mut fb,
            &img,
            foundation::Rect::new(0.0, 0.0, 50.0, 50.0),
            1.0,
            false,
        );
        assert!(fb.pixels().iter().any(|&p| p != 0), "guard paints");
    }

    // ------------------------------------------------ safeio
    #[cfg(unix)]
    #[test]
    fn safeio_preserves_existing_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("mode");
        let p = dir.join("prefs.txt");
        std::fs::write(&p, "a=1\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        crate::safeio::write_prefs_atomic(&p, "a=2\n").unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "existing mode silently tightened");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "a=2\n");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn safeio_readonly_existing_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("readonly");
        let p = dir.join("prefs.txt");
        std::fs::write(&p, "a=1\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o444)).unwrap();
        assert!(
            crate::safeio::write_prefs_atomic(&p, "a=2\n").is_err(),
            "read-only prefs silently replaced"
        );
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "a=1\n");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }

    // ------------------------------------------------ WebP warnings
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
        // VP8L header declaring 1x1.
        let mut body = vec![0x2F];
        body.extend(0u32.to_le_bytes());
        body
    }

    #[test]
    fn webp_reserved_and_padding_errors() {
        // Guard: VP8X + VP8L.
        let mut vp8x = vec![0u8; 10];
        let good =
            webp_wrap([webp_chunk(b"VP8X", &vp8x), webp_chunk(b"VP8L", &vp8l_1x1())].concat());
        assert!(
            !crate::hostile::audit_webp(&good).has_errors(),
            "guard: {:?}",
            crate::hostile::audit_webp(&good).codes()
        );
        // VP8X reserved bytes nonzero.
        vp8x[1] = 1;
        let data =
            webp_wrap([webp_chunk(b"VP8X", &vp8x), webp_chunk(b"VP8L", &vp8l_1x1())].concat());
        assert!(
            crate::hostile::audit_webp(&data).has_errors(),
            "VP8X reserved"
        );
        // VP8X reserved flag bits set.
        let mut vp8x = vec![0u8; 10];
        vp8x[0] = 0x01;
        let data =
            webp_wrap([webp_chunk(b"VP8X", &vp8x), webp_chunk(b"VP8L", &vp8l_1x1())].concat());
        assert!(
            crate::hostile::audit_webp(&data).has_errors(),
            "VP8X reserved flags"
        );
        // Nonzero chunk pad byte (unaccounted payload).
        let mut chunks = webp_chunk(b"VP8L", &vp8l_1x1());
        // VP8L body is 5 bytes; pad byte is the last byte.
        let last = chunks.len() - 1;
        chunks[last] = 0x53;
        let data = webp_wrap(chunks);
        assert!(
            crate::hostile::audit_webp(&data).has_errors(),
            "nonzero pad"
        );
        // RIFF size field lies.
        let mut data = webp_wrap(webp_chunk(b"VP8L", &vp8l_1x1()));
        data[4..8].copy_from_slice(&9999u32.to_le_bytes());
        assert!(
            crate::hostile::audit_webp(&data).has_errors(),
            "RIFF size lie"
        );
    }
}
