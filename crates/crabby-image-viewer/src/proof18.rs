//! Proof/depth round 18: hostile / false-ready depth.
//!
//! Round 18 seeds the proof17 candidate list plus parity
//! seams it exposed: TIFF value/segment extents crossing
//! IFD boundaries, partially shared value extents, IFD/IFD8
//! pointer types, BigTIFF reserved header, value alignment
//! and degenerate pointers; legal JPEG DNL heights (RST
//! count, pixel cap, placement); PNG sPLT/oFFs/gIFg/gIFt/
//! pCAL/sCAL shapes, cLLI/tIME/eXIf embed parity, bKGD/tRNS
//! value ranges, zTXt/iTXt field exactness; APNG strip/embed
//! semantics, first-frame sub-rectangle and interlaced fdAT
//! accounting; ICC wtpt/bkpt/chad/cprt and matrix-tag bodies
//! beside a valid LUT, ICC header fields; audit warnings the
//! decoders already reject (PAM/PFM/farbfeld/PCX trailing,
//! ICO overlaps, TGA footer); WebP metadata before the image
//! chunk; IPTC bad-date/interior-NUL/oversized datasets.
//! Each test failed against the pre-round-18 code unless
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
    fn sos(comps: &[(u8, u8)], ss: u8, se: u8, ah_al: u8) -> Vec<u8> {
        let mut body = vec![comps.len() as u8];
        for &(id, sel) in comps {
            body.extend([id, sel]);
        }
        body.extend([ss, se, ah_al]);
        seg(0xDA, &body)
    }
    fn scan(comps: &[(u8, u8)], ss: u8, se: u8, ah_al: u8, entropy: &[u8]) -> Vec<u8> {
        let mut out = sos(comps, ss, se, ah_al);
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
    fn dri(v: u16) -> Vec<u8> {
        seg(0xDD, &v.to_be_bytes())
    }
    fn dnl(v: u16) -> Vec<u8> {
        seg(0xDC, &v.to_be_bytes())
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
    fn gray8(strip: u32, extra: &[(u16, u16, u32, u32)]) -> Vec<(u16, u16, u32, u32)> {
        let mut e = vec![
            (256, 4, 1, 8),
            (257, 4, 1, 1),
            (258, 3, 1, 8),
            (259, 3, 1, 1),
            (262, 3, 1, 1),
            (273, 4, 1, strip),
            (277, 3, 1, 1),
            (278, 4, 1, 1),
            (279, 4, 1, 8),
        ];
        e.extend_from_slice(extra);
        e
    }
    fn big_ifd(entries: &[(u16, u16, u64, u64)], next: u64) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend((entries.len() as u64).to_le_bytes());
        for &(tag, typ, count, value) in entries {
            out.extend(tag.to_le_bytes());
            out.extend(typ.to_le_bytes());
            out.extend(count.to_le_bytes());
            out.extend(value.to_le_bytes());
        }
        out.extend(next.to_le_bytes());
        out
    }
    fn big_header(reserved: u16) -> Vec<u8> {
        let mut out = b"II+\0".to_vec();
        out.extend(8u16.to_le_bytes());
        out.extend(reserved.to_le_bytes());
        out.extend(16u64.to_le_bytes());
        out
    }

    #[test]
    fn tiff_value_overlaps_other_ifd_strip() {
        // Proof17 cross-checked value extents against other
        // IFDs, never against pixel segments: an Exif value
        // laid over IFD0's strip reads pixel bytes as Make.
        let ifd0_len = tiff_ifd(&gray8(0, &[(34665, 4, 1, 0)]), 0).len();
        let exif_at = 8 + ifd0_len;
        let strip_at = exif_at + tiff_ifd(&[(271, 2, 8, 0)], 0).len();
        let mut out = b"II*\0".to_vec();
        out.extend(8u32.to_le_bytes());
        out.extend(tiff_ifd(
            &gray8(strip_at as u32, &[(34665, 4, 1, exif_at as u32)]),
            0,
        ));
        out.extend(tiff_ifd(&[(271, 2, 8, strip_at as u32)], 0));
        out.extend(b"Canon12\0");
        assert!(
            crate::hostile::audit_tiff(&out).has_errors(),
            "Exif value over strip: {:?}",
            crate::hostile::audit_tiff(&out).codes()
        );
    }

    #[test]
    fn tiff_segment_overlaps_other_page_ifd() {
        // Page 1's strip points into page 2's entry array:
        // only overlap with its *own* IFD was refused.
        let page_len = tiff_ifd(&gray8(0, &[]), 0).len();
        let ifd1_at = 8 + page_len;
        let strip1_at = ifd1_at + page_len;
        let mut out = b"II*\0".to_vec();
        out.extend(8u32.to_le_bytes());
        out.extend(tiff_ifd(&gray8((ifd1_at + 2) as u32, &[]), ifd1_at as u32));
        out.extend(tiff_ifd(&gray8(strip1_at as u32, &[]), 0));
        out.extend([7u8; 8]);
        assert!(
            crate::hostile::audit_tiff(&out).has_errors(),
            "strip over IFD1: {:?}",
            crate::hostile::audit_tiff(&out).codes()
        );
    }

    #[test]
    fn tiff_partial_shared_value_extents() {
        // X/YResolution rationals sharing half their bytes:
        // value extents were never checked against each
        // other. Exactly identical extents (writer dedup of
        // Make/Model) stay legal (guard).
        let entries = gray8(0, &[(282, 5, 1, 0), (283, 5, 1, 0)]);
        let ifd_len = tiff_ifd(&entries, 0).len();
        let strip_at = 8 + ifd_len;
        let vals_at = strip_at + 8;
        let entries = gray8(
            strip_at as u32,
            &[
                (282, 5, 1, vals_at as u32),
                (283, 5, 1, (vals_at + 4) as u32),
            ],
        );
        let mut out = b"II*\0".to_vec();
        out.extend(8u32.to_le_bytes());
        out.extend(tiff_ifd(&entries, 0));
        out.extend([7u8; 8]);
        out.extend([0u8; 12]);
        assert!(
            crate::hostile::audit_tiff(&out).has_errors(),
            "partially shared rationals: {:?}",
            crate::hostile::audit_tiff(&out).codes()
        );
        let ifd_len = tiff_ifd(&[(271, 2, 6, 0), (272, 2, 6, 0)], 0).len();
        let at = (8 + ifd_len) as u32;
        let mut out = tiff(&[(271, 2, 6, at), (272, 2, 6, at)]);
        out.extend(b"Canon\0");
        assert!(
            !crate::hostile::audit_tiff(&out).has_errors(),
            "identical shared extent guard: {:?}",
            crate::hostile::audit_tiff(&out).codes()
        );
    }

    #[test]
    fn tiff_pointer_types_ifd_ifd8() {
        // Pointer tags may be LONG, IFD (13) or, in BigTIFF,
        // IFD8 (18) / LONG8 (16): the spec-valid forms were
        // audit errors and the walkers misread their units,
        // so Exif fields behind an IFD8 pointer vanished.
        // Classic IFD-typed SubIFDs + Exif pointers.
        let ifd0_len = tiff_ifd(&[(330, 13, 1, 0), (34665, 13, 1, 0)], 0).len();
        let sub_at = 8 + ifd0_len;
        let exif_at = sub_at + tiff_ifd(&[(271, 2, 2, 0x41)], 0).len();
        let mut out = b"II*\0".to_vec();
        out.extend(8u32.to_le_bytes());
        out.extend(tiff_ifd(
            &[(330, 13, 1, sub_at as u32), (34665, 13, 1, exif_at as u32)],
            0,
        ));
        out.extend(tiff_ifd(&[(271, 2, 2, 0x41)], 0));
        out.extend(tiff_ifd(&[(34855, 3, 1, 200)], 0));
        assert!(
            !crate::hostile::audit_tiff(&out).has_errors(),
            "classic IFD pointers: {:?}",
            crate::hostile::audit_tiff(&out).codes()
        );
        assert!(
            crate::parse_exif_fields(&out)
                .iter()
                .any(|(l, v)| l == "ISO" && v == "200"),
            "ISO behind IFD pointer: {:?}",
            crate::parse_exif_fields(&out)
        );
        // BigTIFF: SubIFDs as an IFD (13) array of two,
        // Exif as IFD8, GPS as plain LONG.
        let ifd0 = big_ifd(&[(330, 13, 2, 0), (34665, 18, 1, 0), (34853, 4, 1, 0)], 0);
        let sub_len = big_ifd(&[(271, 2, 2, 0x41)], 0).len();
        // Two IFD-typed offsets fit the 8-byte value field:
        // the array is inline, not an offset to an array.
        let sub1_at = 16 + ifd0.len();
        let sub2_at = sub1_at + sub_len;
        let exif_at = sub2_at + sub_len;
        let gps_at = exif_at + sub_len;
        let mut out = big_header(0);
        out.extend(big_ifd(
            &[
                (330, 13, 2, sub1_at as u64 | ((sub2_at as u64) << 32)),
                (34665, 18, 1, exif_at as u64),
                (34853, 4, 1, gps_at as u64),
            ],
            0,
        ));
        out.extend(big_ifd(&[(271, 2, 2, 0x41)], 0));
        out.extend(big_ifd(&[(272, 2, 2, 0x42)], 0));
        out.extend(big_ifd(&[(34855, 3, 1, 200)], 0));
        out.extend(big_ifd(&[(0, 1, 4, 0x00030202)], 0));
        assert!(
            !crate::hostile::audit_tiff(&out).has_errors(),
            "BigTIFF pointer types: {:?}",
            crate::hostile::audit_tiff(&out).codes()
        );
        assert!(
            crate::parse_exif_fields(&out)
                .iter()
                .any(|(l, v)| l == "ISO" && v == "200"),
            "ISO behind IFD8 pointer: {:?}",
            crate::parse_exif_fields(&out)
        );
    }

    #[test]
    fn bigtiff_reserved_header_audit() {
        // Every reader refuses a nonzero BigTIFF reserved
        // field; a metadata-only file (no image claim, so
        // no decoder backstop) audited clean.
        let mut out = big_header(1);
        out.extend(big_ifd(&[(271, 2, 2, 0x41)], 0));
        assert!(
            crate::hostile::audit_tiff(&out).has_errors(),
            "reserved=1 clean: {:?}",
            crate::hostile::audit_tiff(&out).codes()
        );
        let mut out = big_header(0);
        out.extend(big_ifd(&[(271, 2, 2, 0x41)], 0));
        assert!(
            !crate::hostile::audit_tiff(&out).has_errors(),
            "reserved=0 guard: {:?}",
            crate::hostile::audit_tiff(&out).codes()
        );
    }

    #[test]
    fn tiff_value_alignment_and_degenerate_pointers() {
        // External values are word-aligned (8-byte in
        // BigTIFF); an ASCII value at an odd offset, a
        // zero-count SubIFDs and a zero Exif pointer are
        // degenerate shapes no writer produces.
        let ifd_len = tiff_ifd(&[(271, 2, 8, 0)], 0).len();
        let odd_at = 8 + ifd_len + 1;
        let mut out = b"II*\0".to_vec();
        out.extend(8u32.to_le_bytes());
        out.extend(tiff_ifd(&[(271, 2, 8, odd_at as u32)], 0));
        out.push(0);
        out.extend(b"Canon12\0");
        assert!(
            crate::hostile::audit_tiff(&out).has_errors(),
            "odd value offset clean"
        );
        for entries in [
            vec![(330u16, 4u16, 0u32, 0u32)],
            vec![(34665, 4, 1, 0)],
            vec![(34853, 4, 1, 0)],
            vec![(40965, 4, 1, 0)],
        ] {
            let data = tiff(&entries);
            assert!(
                crate::hostile::audit_tiff(&data).has_errors(),
                "degenerate pointer {entries:?} clean"
            );
        }
        // BigTIFF value at a 4-but-not-8-aligned offset.
        let ifd = big_ifd(&[(271, 2, 9, 0)], 0);
        let at = 16 + ifd.len() + 2; // 54: 2-aligned, not 8
        let mut out = big_header(0);
        out.extend(big_ifd(&[(271, 2, 9, at as u64)], 0));
        out.extend([0u8; 2]);
        out.extend(b"Canon123\0");
        assert!(
            crate::hostile::audit_tiff(&out).has_errors(),
            "BigTIFF value not 8-aligned clean"
        );
    }

    #[test]
    fn jpeg_dnl_legal_height() {
        // SOF height 0 + DNL after the first scan is the
        // legal deferred-height form: it errored everywhere,
        // so no DNL file could ever be clean.
        let mut parts = tables();
        parts.push(sof(0xC0, 8, 0, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11]));
        parts.push(dnl(8));
        assert_jpeg_good(&jpeg(parts), "legal DNL");
        // DRI=1, 16 wide, DNL height 8: two MCUs, one RST.
        let mut parts = tables();
        parts.push(dri(1));
        parts.push(sof(0xC0, 16, 0, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11, 0xFF, 0xD0, 0x22]));
        parts.push(dnl(8));
        assert_jpeg_good(&jpeg(parts), "legal DNL with RST");
    }

    #[test]
    fn jpeg_dnl_rst_count_and_cap() {
        // Guard first: the legal form must be clean, or
        // every bad form below passes for the wrong reason.
        let mut parts = tables();
        parts.push(sof(0xC0, 8, 0, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11]));
        parts.push(dnl(8));
        assert_jpeg_good(&jpeg(parts), "legal DNL guard");
        // The DNL height binds the first scan retroactively:
        // RST count and the pixel cap were never checked
        // against it (the value was discarded).
        let mut parts = tables();
        parts.push(dri(1));
        parts.push(sof(0xC0, 8, 0, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11]));
        parts.push(dnl(24)); // 3 MCUs, DRI=1 wants 2 RSTs
        assert_jpeg_bad(&jpeg(parts), "DNL RST count too few");
        let mut parts = tables();
        parts.push(dri(1));
        parts.push(sof(0xC0, 8, 0, &[(1, 0x11, 0)]));
        parts.push(scan(
            &[(1, 0)],
            0,
            63,
            0,
            &[0x11, 0xFF, 0xD0, 0x22, 0xFF, 0xD1, 0x33],
        ));
        parts.push(dnl(8)); // 1 MCU, no RST belongs
        assert_jpeg_bad(&jpeg(parts), "DNL RST count too many");
        let mut parts = tables();
        parts.push(sof(0xC0, 20000, 0, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11]));
        parts.push(dnl(20000)); // 400M pixels, over the cap
        assert_jpeg_bad(&jpeg(parts), "DNL pixel cap");
        let mut parts = tables();
        parts.push(sof(0xC0, 8, 0, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11]));
        parts.push(dnl(0));
        assert_jpeg_bad(&jpeg(parts), "DNL zero height");
    }

    #[test]
    fn jpeg_dnl_placement_and_missing() {
        // Guard first, as above.
        let mut parts = tables();
        parts.push(sof(0xC0, 8, 0, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11]));
        parts.push(dnl(8));
        assert_jpeg_good(&jpeg(parts), "legal DNL guard");
        // DNL belongs immediately after the first scan, once,
        // and a height-0 SOF with no DNL is still no image.
        let mut parts = tables();
        parts.push(sof(0xC0, 8, 0, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11]));
        assert_jpeg_bad(&jpeg(parts), "height 0, no DNL");
        // After the second (progressive) scan.
        let mut parts = tables();
        parts.push(sof(0xC2, 8, 0, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 0, 0, &[0x11]));
        parts.push(scan(&[(1, 0)], 1, 63, 0, &[0x22]));
        parts.push(dnl(8));
        assert_jpeg_bad(&jpeg(parts), "DNL after second scan");
        // Intervening segment between scan and DNL.
        let mut parts = tables();
        parts.push(sof(0xC0, 8, 0, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11]));
        parts.push(seg(0xFE, b"comment"));
        parts.push(dnl(8));
        assert_jpeg_bad(&jpeg(parts), "DNL not immediately after scan");
        // Duplicate DNL.
        let mut parts = tables();
        parts.push(sof(0xC0, 8, 0, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11]));
        parts.push(dnl(8));
        parts.push(dnl(8));
        assert_jpeg_bad(&jpeg(parts), "duplicate DNL");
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
    fn png_ihdr(w: u32, h: u32, color_type: u8, interlace: u8) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend(w.to_be_bytes());
        body.extend(h.to_be_bytes());
        body.extend([8, color_type, 0, 0, interlace]);
        png_chunk(b"IHDR", &body)
    }
    fn png_with(extra: Vec<Vec<u8>>, after_idat: Vec<Vec<u8>>) -> Vec<u8> {
        let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
        out.extend(png_ihdr(1, 1, 2, 0));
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
    fn png_splt_shape() {
        // sPLT: palette name, sample depth 8/16, whole
        // entries (6 or 10 bytes), at least one. It fell
        // through as unknown ancillary: audit clean, embed
        // carried it verbatim.
        for body in [
            b"Pal".to_vec(),                            // no NUL/depth
            b"Pal\0\x09".to_vec(),                      // depth 9
            b"Pal\0\x08\x01\x02\x03\x04\x05".to_vec(),  // truncated entry
            b"Pal\0\x08".to_vec(),                      // zero entries
            b"\0\x08\x01\x02\x03\x04\x00\x01".to_vec(), // empty name
            b"Pal\0\x10\x01\x02\x03".to_vec(),          // truncated 16-bit entry
        ] {
            let data = png_with(vec![png_chunk(b"sPLT", &body)], vec![]);
            assert_png_bad(&data, "malformed sPLT");
        }
        let data = png_with(
            vec![png_chunk(b"sPLT", b"Pal\0\x08\xff\x00\x00\xff\x00\x01")],
            vec![],
        );
        assert_png_good(&data, "sPLT depth 8");
        let data = png_with(
            vec![png_chunk(
                b"sPLT",
                b"Pal\0\x10\xff\xff\x00\x00\x00\x00\xff\xff\x00\x01",
            )],
            vec![],
        );
        assert_png_good(&data, "sPLT depth 16");
    }

    #[test]
    fn png_splt_duplicate_name_and_placement() {
        // Palette names are unique per file and sPLT
        // precedes IDAT; a second "Pal" is ambiguous.
        let splt = |name: &[u8]| {
            let mut body = name.to_vec();
            body.extend(b"\0\x08\xff\x00\x00\xff\x00\x01");
            png_chunk(b"sPLT", &body)
        };
        let data = png_with(vec![splt(b"Pal"), splt(b"Pal")], vec![]);
        assert_png_bad(&data, "duplicate sPLT name");
        let data = png_with(vec![], vec![splt(b"Pal")]);
        assert_png_bad(&data, "sPLT after IDAT");
        let data = png_with(vec![splt(b"Pal"), splt(b"Other")], vec![]);
        assert_png_good(&data, "two sPLT names");
    }

    #[test]
    fn png_offs_gifg_gift_shape() {
        // oFFs is 9 bytes, unit 0/1, singleton, before IDAT.
        let mut offs = Vec::new();
        offs.extend(10i32.to_be_bytes());
        offs.extend((-5i32).to_be_bytes());
        offs.push(1);
        assert_png_good(&png_with(vec![png_chunk(b"oFFs", &offs)], vec![]), "oFFs");
        let mut bad_unit = offs.clone();
        *bad_unit.last_mut().unwrap() = 2;
        assert_png_bad(
            &png_with(vec![png_chunk(b"oFFs", &bad_unit)], vec![]),
            "oFFs unit 2",
        );
        assert_png_bad(
            &png_with(vec![png_chunk(b"oFFs", &offs[..8])], vec![]),
            "oFFs 8 bytes",
        );
        assert_png_bad(
            &png_with(
                vec![png_chunk(b"oFFs", &offs), png_chunk(b"oFFs", &offs)],
                vec![],
            ),
            "duplicate oFFs",
        );
        assert_png_bad(
            &png_with(vec![], vec![png_chunk(b"oFFs", &offs)]),
            "oFFs after IDAT",
        );
        // gIFg is 4 bytes: disposal 0..=3, input flag 0/1,
        // delay u16.
        assert_png_good(
            &png_with(vec![png_chunk(b"gIFg", &[1, 0, 0, 10])], vec![]),
            "gIFg",
        );
        for body in [
            &[7u8, 0, 0, 10][..],
            &[1, 2, 0, 10][..],
            &[1, 0, 0, 10, 99][..],
        ] {
            assert_png_bad(
                &png_with(vec![png_chunk(b"gIFg", body)], vec![]),
                "gIFg shape",
            );
        }
        // gIFt is a 24-byte plain-text grid header + text:
        // zero cell/grid dimensions are the GIF plain-text
        // violations proof17 refused one container over.
        let mut gift = Vec::new();
        for v in [0u32, 0, 1, 1] {
            gift.extend(v.to_be_bytes()); // left, top, grid w, grid h
        }
        gift.extend([1, 1]); // cell w, cell h
        gift.extend([0, 0, 0, 255, 255, 255]); // fg, bg
        gift.extend(b"hi");
        assert_png_good(&png_with(vec![png_chunk(b"gIFt", &gift)], vec![]), "gIFt");
        assert_png_bad(
            &png_with(vec![png_chunk(b"gIFt", &gift[..10])], vec![]),
            "gIFt truncated",
        );
        let mut zero_cell = gift.clone();
        zero_cell[16] = 0;
        assert_png_bad(
            &png_with(vec![png_chunk(b"gIFt", &zero_cell)], vec![]),
            "gIFt zero cell width",
        );
        let mut zero_grid = gift.clone();
        zero_grid[8..12].copy_from_slice(&0u32.to_be_bytes());
        assert_png_bad(
            &png_with(vec![png_chunk(b"gIFt", &zero_grid)], vec![]),
            "gIFt zero grid width",
        );
    }

    #[test]
    fn png_pcal_scal_shape() {
        // pCAL: calibration name, x0, x1, equation type
        // 0..=3, parameter count matching the type, unit
        // name, NUL-separated ASCII parameters.
        let pcal = |eq: u8, params: &[&str]| {
            let mut body = b"Cal\0".to_vec();
            body.extend(0i32.to_be_bytes());
            body.extend(255i32.to_be_bytes());
            body.push(eq);
            body.push(params.len() as u8);
            body.extend(b"unit\0");
            body.extend(params.join("\0").as_bytes());
            png_chunk(b"pCAL", &body)
        };
        assert_png_good(&png_with(vec![pcal(0, &["0", "1"])], vec![]), "pCAL linear");
        assert_png_bad(&png_with(vec![pcal(9, &["0", "1"])], vec![]), "pCAL eq 9");
        assert_png_bad(
            &png_with(vec![pcal(0, &["0"])], vec![]),
            "pCAL param count for type",
        );
        assert_png_bad(
            &png_with(vec![pcal(0, &["0", "junk!"])], vec![]),
            "pCAL non-numeric param",
        );
        assert_png_bad(
            &png_with(vec![pcal(0, &["0", "1"]), pcal(0, &["0", "2"])], vec![]),
            "duplicate pCAL",
        );
        // sCAL: unit 1/2, positive ASCII width, NUL, height.
        assert_png_good(
            &png_with(vec![png_chunk(b"sCAL", b"\x011.5\02.5")], vec![]),
            "sCAL",
        );
        for body in [
            &b"\x031.5\02.5"[..],
            b"\x010\02.5",
            b"\x01-1\02",
            b"\x01nan\02",
        ] {
            assert_png_bad(
                &png_with(vec![png_chunk(b"sCAL", body)], vec![]),
                "sCAL shape",
            );
        }
        assert_png_bad(
            &png_with(
                vec![
                    png_chunk(b"sCAL", b"\x011\01"),
                    png_chunk(b"sCAL", b"\x012\02"),
                ],
                vec![],
            ),
            "duplicate sCAL",
        );
    }

    #[test]
    fn png_clli_time_exif_embed_parity() {
        // cLLI/tIME/eXIf duplicates and malformed values
        // were audit errors embed carried verbatim (strip
        // drops them, so this is audit+embed parity).
        let clli = |max_cll: u32, max_fall: u32| {
            let mut body = max_cll.to_be_bytes().to_vec();
            body.extend(max_fall.to_be_bytes());
            png_chunk(b"cLLI", &body)
        };
        assert_png_good(&png_with(vec![clli(1000, 400)], vec![]), "cLLI");
        assert_png_bad(
            &png_with(vec![clli(1000, 400), clli(1000, 400)], vec![]),
            "duplicate cLLI",
        );
        assert_png_bad(&png_with(vec![clli(400, 1000)], vec![]), "cLLI FALL > CLL");
        assert_png_bad(
            &png_with(vec![png_chunk(b"cLLI", &[0u8; 7])], vec![]),
            "cLLI 7 bytes",
        );
        let time = [0x07, 0xEA, 12, 22, 12, 0, 0]; // 2026-12-22
        assert_png_good(&png_with(vec![png_chunk(b"tIME", &time)], vec![]), "tIME");
        let mut bad_time = time;
        bad_time[2] = 13;
        assert_png_bad(
            &png_with(vec![png_chunk(b"tIME", &bad_time)], vec![]),
            "tIME month 13",
        );
        assert_png_bad(
            &png_with(
                vec![png_chunk(b"tIME", &time), png_chunk(b"tIME", &time)],
                vec![],
            ),
            "duplicate tIME",
        );
        let exif = {
            let mut t = b"II*\0".to_vec();
            t.extend(8u32.to_le_bytes());
            t.extend(tiff_ifd(&[(0x010F, 2, 2, 0x0041)], 0));
            t
        };
        assert_png_bad(
            &png_with(
                vec![png_chunk(b"eXIf", &exif), png_chunk(b"eXIf", &exif)],
                vec![],
            ),
            "duplicate eXIf",
        );
    }

    #[test]
    fn png_bkgd_trns_value_range() {
        // bKGD/tRNS sample values must fit the bit depth:
        // a gray background of 300 at depth 8 is a colour
        // no reader can show the same way.
        let gray = |extra: Vec<Vec<u8>>| {
            let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
            out.extend(png_ihdr(1, 1, 0, 0));
            for c in extra {
                out.extend(c);
            }
            out.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 128])));
            out.extend(png_chunk(b"IEND", &[]));
            out
        };
        assert_png_good(
            &gray(vec![png_chunk(b"bKGD", &255u16.to_be_bytes())]),
            "bKGD 255",
        );
        assert_png_bad(
            &gray(vec![png_chunk(b"bKGD", &300u16.to_be_bytes())]),
            "bKGD 300",
        );
        assert_png_bad(
            &gray(vec![png_chunk(b"tRNS", &300u16.to_be_bytes())]),
            "tRNS 300",
        );
        let mut trns = Vec::new();
        for v in [255u16, 256, 0] {
            trns.extend(v.to_be_bytes());
        }
        assert_png_bad(
            &png_with(vec![png_chunk(b"tRNS", &trns)], vec![]),
            "RGB tRNS component 256",
        );
    }

    #[test]
    fn png_ztxt_itxt_field_exactness() {
        // zTXt text is a zlib stream: a tail past its end
        // (or non-zlib bytes) smuggled payload in a chunk
        // embed certifies. iTXt language tags and translated
        // keywords have shapes too.
        let mut ztxt = b"Key\0\0".to_vec();
        ztxt.extend(stored_zlib(b"hello"));
        assert_png_good(&png_with(vec![png_chunk(b"zTXt", &ztxt)], vec![]), "zTXt");
        let mut tail = ztxt.clone();
        tail.extend(b"secret");
        assert_png_bad(
            &png_with(vec![png_chunk(b"zTXt", &tail)], vec![]),
            "zTXt tail",
        );
        assert_png_bad(
            &png_with(vec![png_chunk(b"zTXt", b"Key\0\0not-zlib")], vec![]),
            "zTXt not zlib",
        );
        // Compressed iTXt likewise.
        let mut itxt = b"Key\0\x01\0en\0Key\0".to_vec();
        itxt.extend(stored_zlib("héllo".as_bytes()));
        assert_png_good(
            &png_with(vec![png_chunk(b"iTXt", &itxt)], vec![]),
            "iTXt compressed",
        );
        let mut itxt_tail = itxt.clone();
        itxt_tail.extend(b"secret");
        assert_png_bad(
            &png_with(vec![png_chunk(b"iTXt", &itxt_tail)], vec![]),
            "iTXt compressed tail",
        );
        assert_png_bad(
            &png_with(
                vec![png_chunk(b"iTXt", b"Key\0\0\0en US!\0Key\0text")],
                vec![],
            ),
            "iTXt language tag shape",
        );
        assert_png_bad(
            &png_with(
                vec![png_chunk(b"iTXt", b"Key\0\0\0en\0K\xffy\0text")],
                vec![],
            ),
            "iTXt translated keyword not UTF-8",
        );
    }

    // ------------------------------------------------ APNG helpers
    fn fctl(seq: u32, w: u32, h: u32, x: u32, y: u32, dispose: u8, blend: u8) -> Vec<u8> {
        let mut d = Vec::new();
        for v in [seq, w, h, x, y] {
            d.extend(v.to_be_bytes());
        }
        d.extend([0, 1, 0, 10, dispose, blend]);
        png_chunk(b"fcTL", &d)
    }
    fn apng(actl_frames: u32, chunks: Vec<Vec<u8>>) -> Vec<u8> {
        let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
        out.extend(png_ihdr(2, 1, 6, 0));
        let mut actl = actl_frames.to_be_bytes().to_vec();
        actl.extend(0u32.to_be_bytes());
        out.extend(png_chunk(b"acTL", &actl));
        for c in chunks {
            out.extend(c);
        }
        out.extend(png_chunk(b"IEND", &[]));
        out
    }
    fn frame2x1() -> Vec<u8> {
        stored_zlib(&[0, 255, 0, 0, 255, 255, 0, 0, 255])
    }
    fn fdat(seq: u32, stream: &[u8]) -> Vec<u8> {
        let mut d = seq.to_be_bytes().to_vec();
        d.extend_from_slice(stream);
        png_chunk(b"fdAT", &d)
    }
    fn assert_strip_embed_err(data: &[u8], what: &str) {
        assert!(crate::strip_metadata(data, false).is_err(), "strip {what}");
        assert!(
            crate::embed_xmp(data, &title_meta()).is_err(),
            "embed {what}"
        );
    }

    #[test]
    fn apng_strip_embed_semantics() {
        // Audit and the player refuse bad dispose/blend,
        // acTL count lies and sequence gaps; strip/embed
        // checked only chunk lengths and carried them.
        let good = apng(
            2,
            vec![
                png_chunk(b"IDAT", &frame2x1()),
                fctl(0, 2, 1, 0, 0, 0, 0),
                fdat(1, &frame2x1()),
                fctl(2, 2, 1, 0, 0, 0, 0),
                fdat(3, &frame2x1()),
            ],
        );
        assert!(crate::strip_metadata(&good, false).is_ok(), "strip guard");
        assert!(
            crate::embed_xmp(&good, &title_meta()).is_ok(),
            "embed guard"
        );
        let bad_ops = apng(
            1,
            vec![
                png_chunk(b"IDAT", &frame2x1()),
                fctl(0, 2, 1, 0, 0, 99, 99),
                fdat(1, &frame2x1()),
            ],
        );
        assert_strip_embed_err(&bad_ops, "dispose/blend 99");
        let bad_count = apng(
            5,
            vec![
                png_chunk(b"IDAT", &frame2x1()),
                fctl(0, 2, 1, 0, 0, 0, 0),
                fdat(1, &frame2x1()),
            ],
        );
        assert_strip_embed_err(&bad_count, "acTL declares 5, one fcTL");
        let zero = apng(0, vec![png_chunk(b"IDAT", &frame2x1())]);
        assert_strip_embed_err(&zero, "acTL zero frames");
        let gap = apng(
            1,
            vec![
                png_chunk(b"IDAT", &frame2x1()),
                fctl(0, 2, 1, 0, 0, 0, 0),
                fdat(7, &frame2x1()),
            ],
        );
        assert_strip_embed_err(&gap, "fdAT sequence gap");
        let out_of_canvas = apng(
            1,
            vec![
                png_chunk(b"IDAT", &frame2x1()),
                fctl(0, 2, 1, 1, 0, 0, 0),
                fdat(1, &frame2x1()),
            ],
        );
        assert_strip_embed_err(&out_of_canvas, "fcTL outside canvas");
    }

    #[test]
    fn apng_first_fctl_subrect() {
        // fcTL before IDAT makes the default image frame 1,
        // so it must be the full canvas at (0,0): the player
        // refused, audit/strip/embed certified a 1x1 IDAT
        // under a 2x1 IHDR.
        let data = apng(
            2,
            vec![
                fctl(0, 1, 1, 1, 0, 0, 0),
                png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0, 255])),
                fctl(1, 2, 1, 0, 0, 0, 0),
                fdat(2, &frame2x1()),
            ],
        );
        assert!(
            crate::hostile::audit_png(&data).has_errors(),
            "audit first-frame subrect: {:?}",
            crate::hostile::audit_png(&data).codes()
        );
        assert_strip_embed_err(&data, "first-frame subrect");
        // Guard: full-canvas first fcTL.
        let data = apng(
            2,
            vec![
                fctl(0, 2, 1, 0, 0, 0, 0),
                png_chunk(b"IDAT", &frame2x1()),
                fctl(1, 2, 1, 0, 0, 0, 0),
                fdat(2, &frame2x1()),
            ],
        );
        assert!(
            !crate::hostile::audit_png(&data).has_errors(),
            "full-canvas guard: {:?}",
            crate::hostile::audit_png(&data).codes()
        );
        assert!(crate::strip_metadata(&data, false).is_ok(), "strip guard");
        assert!(
            crate::embed_xmp(&data, &title_meta()).is_ok(),
            "embed guard"
        );
    }

    #[test]
    fn apng_interlaced_fdat() {
        // fdAT uses the IHDR interlace method: strip/embed
        // sized fdAT streams as non-interlaced, certifying
        // frames the player decodes as Adam7 (and refusing
        // correct Adam7 frames).
        // 8x8 RGBA: non-interlaced raw is 8*(1+32)=264,
        // Adam7 raw is 271.
        let build = |fdat_raw: usize| {
            let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
            out.extend(png_ihdr(8, 8, 6, 1));
            let mut actl = 1u32.to_be_bytes().to_vec();
            actl.extend(0u32.to_be_bytes());
            out.extend(png_chunk(b"acTL", &actl));
            out.extend(png_chunk(b"IDAT", &stored_zlib(&vec![0u8; 271])));
            out.extend(fctl(0, 8, 8, 0, 0, 0, 0));
            out.extend(fdat(1, &stored_zlib(&vec![0u8; fdat_raw])));
            out.extend(png_chunk(b"IEND", &[]));
            out
        };
        assert_strip_embed_err(&build(264), "non-interlaced fdAT under Adam7 IHDR");
        let good = build(271);
        assert!(
            crate::strip_metadata(&good, false).is_ok(),
            "strip Adam7 fdAT guard"
        );
        assert!(
            crate::embed_xmp(&good, &title_meta()).is_ok(),
            "embed Adam7 fdAT guard"
        );
    }

    // ------------------------------------------------ ICC helpers
    fn icc_jpeg(tags: Vec<(&[u8; 4], Vec<u8>)>) -> Vec<u8> {
        let header = 128usize;
        let table = 4 + tags.len() * 12;
        let mut profile = vec![0u8; header + table];
        profile[8] = 4; // version 4.0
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
        jpeg.extend(sof(0xC0, 1, 1, &[(1, 0x11, 0)]));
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
    fn assert_not_converted(tags: Vec<(&[u8; 4], Vec<u8>)>, what: &str) {
        let data = icc_jpeg(tags);
        assert_eq!(
            conversion(&data),
            Some(crate::Conversion::NotConverted),
            "{what} converted"
        );
    }

    #[test]
    fn icc_wtpt_bkpt_malformed() {
        // wtpt/bkpt are XYZ tags: a garbage white/black
        // point beside a valid A2B0 still converted (only
        // primaries' XYZ bodies were ever parsed).
        let base = || vec![(b"desc", icc_desc("Test")), (b"A2B0", mft1())];
        let mut tags = base();
        tags.push((b"wtpt", xyz_body(0.9642, 1.0, 0.8249)));
        tags.push((b"bkpt", xyz_body(0.0, 0.0, 0.0)));
        assert_eq!(
            conversion(&icc_jpeg(tags)),
            Some(crate::Conversion::ConvertedToSrgb),
            "wtpt/bkpt guard"
        );
        for (sig, body) in [
            (b"wtpt", b"junkjunkjunkjunkjunk".to_vec()),
            (b"wtpt", xyz_body(-1.0, 1.0, 0.8)),
            (b"bkpt", xyz_body(0.0, 0.0, 0.0)[..16].to_vec()),
            (b"bkpt", {
                let mut b = xyz_body(0.0, 0.0, 0.0);
                b[4] = 1; // reserved byte
                b
            }),
        ] {
            let mut tags = base();
            tags.push((sig, body));
            assert_not_converted(tags, "malformed wtpt/bkpt");
        }
    }

    #[test]
    fn icc_chad_cprt_malformed() {
        // chad is an sf32 3x3 adaptation matrix, cprt a
        // text/desc/mluc tag: neither body was ever read.
        let chad = |scale: i32| {
            let mut body = b"sf32".to_vec();
            body.extend([0; 4]);
            for i in 0..9 {
                let v = if i % 4 == 0 { scale } else { 0 };
                body.extend(v.to_be_bytes());
            }
            body
        };
        let base = || vec![(b"desc", icc_desc("Test")), (b"A2B0", mft1())];
        let mut tags = base();
        tags.push((b"chad", chad(65536)));
        let mut cprt = b"text".to_vec();
        cprt.extend([0; 4]);
        cprt.extend(b"Copyright\0");
        tags.push((b"cprt", cprt));
        assert_eq!(
            conversion(&icc_jpeg(tags)),
            Some(crate::Conversion::ConvertedToSrgb),
            "chad/cprt guard"
        );
        let mut tags = base();
        tags.push((b"chad", chad(0))); // singular matrix
        assert_not_converted(tags, "singular chad");
        let mut tags = base();
        tags.push((b"chad", chad(65536)[..40].to_vec()));
        assert_not_converted(tags, "truncated chad");
        let mut tags = base();
        tags.push((b"cprt", b"junkjunk".to_vec()));
        assert_not_converted(tags, "garbage cprt");
        let mut tags = base();
        let mut cprt = b"text".to_vec();
        cprt.extend([0; 4]);
        cprt.extend(b"Copyright"); // no NUL terminator
        tags.push((b"cprt", cprt));
        assert_not_converted(tags, "unterminated cprt text");
    }

    #[test]
    fn icc_matrix_tags_malformed_beside_lut() {
        // A malformed rXYZ/rTRC/kTRC beside a valid A2B0:
        // proof17 made every transform tag parse exactly,
        // matrix tags were only read when they were the
        // conversion path.
        let base = || vec![(b"desc", icc_desc("Test")), (b"A2B0", mft1())];
        let mut tags = base();
        tags.push((b"rXYZ", b"junkjunkjunkjunkjunk".to_vec()));
        assert_not_converted(tags, "garbage rXYZ beside LUT");
        let mut tags = base();
        tags.push((b"rTRC", b"junkjunk".to_vec()));
        assert_not_converted(tags, "garbage rTRC beside LUT");
        let mut tags = base();
        tags.push((b"kTRC", b"junkjunk".to_vec()));
        assert_not_converted(tags, "garbage kTRC beside LUT");
        // Guard: well-formed matrix tags beside the LUT.
        let mut tags = base();
        tags.push((b"rXYZ", xyz_body(0.436, 0.222, 0.014)));
        let mut curv = b"curv".to_vec();
        curv.extend([0; 4]);
        curv.extend(1u32.to_be_bytes());
        curv.extend(0x0233u16.to_be_bytes()); // gamma 2.2
        tags.push((b"rTRC", curv));
        assert_eq!(
            conversion(&icc_jpeg(tags)),
            Some(crate::Conversion::ConvertedToSrgb),
            "matrix tags guard"
        );
    }

    #[test]
    fn icc_header_fields() {
        // Rendering intent is 0..=3, version major is a
        // real ICC version, the creation date is a date:
        // none of the header past the illuminant was read.
        // Profile starts at byte 20 of the JPEG fixture.
        let good = icc_jpeg(vec![(b"desc", icc_desc("Test")), (b"A2B0", mft1())]);
        assert_eq!(
            conversion(&good),
            Some(crate::Conversion::ConvertedToSrgb),
            "header guard"
        );
        for (at, bytes) in [
            (20 + 64, vec![0, 0, 0, 99]),  // rendering intent
            (20 + 8, vec![9, 0, 0, 0]),    // version 9.0
            (20 + 8, vec![4, 0x2A, 0, 0]), // minor not BCD
            (20 + 24, vec![0x07, 0xEA, 0, 13, 0, 32, 0, 1, 0, 0, 0, 0]), // month 13
        ] {
            let mut data = good.clone();
            data[at..at + bytes.len()].copy_from_slice(&bytes);
            assert_eq!(
                conversion(&data),
                Some(crate::Conversion::NotConverted),
                "header field at {at} converted"
            );
        }
    }

    #[test]
    fn icc_tag_extent_overlap_and_alignment() {
        // Tag data starts on a 4-byte boundary and extents
        // do not partially overlap (identical sharing is
        // the legal dedup form, guard).
        let good = icc_jpeg(vec![(b"desc", icc_desc("Test")), (b"A2B0", mft1())]);
        // Tag table at profile+128 (JPEG byte 148); A2B0 is
        // the second entry. Shift its offset by 2 (into the
        // desc padding): unaligned and partially overlapping.
        let mut data = good.clone();
        let entry = 20 + 132 + 12;
        let off = u32::from_be_bytes(data[entry + 4..entry + 8].try_into().unwrap());
        data[entry + 4..entry + 8].copy_from_slice(&(off + 2).to_be_bytes());
        // Extraction may refuse the profile outright
        // (None) or report it unconverted; either is a
        // refusal, conversion is the defect.
        assert_ne!(
            conversion(&data),
            Some(crate::Conversion::ConvertedToSrgb),
            "unaligned/overlapping tag extent converted"
        );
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
    fn vp8x(flags: u8) -> Vec<u8> {
        let mut body = vec![0u8; 10];
        body[0] = flags;
        webp_chunk(b"VP8X", &body)
    }

    #[test]
    fn webp_metadata_before_image() {
        // EXIF/XMP belong after the image chunk (spec
        // order); before it was a warning audit/strip/embed
        // all certified, and readers that stop at the image
        // never see the metadata a privacy UI reports.
        let mut chunks = vp8x(0x08); // EXIF flag
        chunks.extend(webp_chunk(b"EXIF", b"II*\0\x08\0\0\0\0\0\0\0\0\0"));
        chunks.extend(webp_chunk(b"VP8L", &vp8l_1x1()));
        let data = webp_wrap(chunks);
        assert!(
            crate::hostile::audit_webp(&data).has_errors(),
            "audit EXIF before image: {:?}",
            crate::hostile::audit_webp(&data).codes()
        );
        // Strip drops the EXIF chunk (privacy goal met,
        // reported); embed keeping it early must refuse.
        let stripped = crate::strip_metadata(&data, false).expect("strip drops EXIF");
        assert!(
            stripped.1.removed.iter().any(|r| r == "EXIF"),
            "strip reports EXIF removal"
        );
        assert!(
            crate::embed_xmp(&data, &title_meta()).is_err(),
            "embed EXIF before image"
        );
        // Guard: EXIF after the image.
        let mut chunks = vp8x(0x08);
        chunks.extend(webp_chunk(b"VP8L", &vp8l_1x1()));
        chunks.extend(webp_chunk(b"EXIF", b"II*\0\x08\0\0\0\0\0\0\0\0\0"));
        let data = webp_wrap(chunks);
        assert!(
            !crate::hostile::audit_webp(&data).has_errors(),
            "EXIF after image guard: {:?}",
            crate::hostile::audit_webp(&data).codes()
        );
        assert!(crate::strip_metadata(&data, false).is_ok(), "strip guard");
        assert!(
            crate::embed_xmp(&data, &title_meta()).is_ok(),
            "embed guard"
        );
    }

    #[test]
    fn ico_png_entry_subaudit_is_error() {
        // A PNG entry whose own audit fails (gAMA zero)
        // decodes fine, so the ICO audit only warned: the
        // icon reported clean carrying a corrupt PNG.
        let png = png_with(vec![png_chunk(b"gAMA", &0u32.to_be_bytes())], vec![]);
        let mut ico = vec![0, 0, 1, 0, 1, 0];
        ico.extend([1, 1, 0, 0]);
        ico.extend(0u16.to_le_bytes()); // planes
        ico.extend(24u16.to_le_bytes()); // bpp
        ico.extend((png.len() as u32).to_le_bytes());
        ico.extend(22u32.to_le_bytes());
        ico.extend(&png);
        assert!(
            crate::hostile::audit_ico(&ico).has_errors(),
            "ICO PNG entry findings warning-only: {:?}",
            crate::hostile::audit_ico(&ico).codes()
        );
        // Guard: clean PNG entry.
        let png = png_with(vec![], vec![]);
        let mut ico = vec![0, 0, 1, 0, 1, 0];
        ico.extend([1, 1, 0, 0]);
        ico.extend(0u16.to_le_bytes());
        ico.extend(24u16.to_le_bytes());
        ico.extend((png.len() as u32).to_le_bytes());
        ico.extend(22u32.to_le_bytes());
        ico.extend(&png);
        assert!(
            !crate::hostile::audit_ico(&ico).has_errors(),
            "ICO guard: {:?}",
            crate::hostile::audit_ico(&ico).codes()
        );
    }

    #[test]
    fn iptc_bad_date_nul_and_oversized_audit() {
        // Bad date was still a warning, an interior NUL
        // truncated the reader's field silently, and an
        // oversized dataset was warning-only while the
        // reader truncates it to a partial-as-complete field.
        let dataset = |ds: u8, value: &[u8]| {
            let mut out = vec![0x1C, 2, ds];
            out.extend((value.len() as u16).to_be_bytes());
            out.extend_from_slice(value);
            out
        };
        assert!(
            crate::hostile::audit_iptc_stream(&dataset(55, b"20261301")).has_errors(),
            "bad date warning-only"
        );
        assert!(
            crate::hostile::audit_iptc_stream(&dataset(5, b"Head\0secret")).has_errors(),
            "interior NUL clean"
        );
        assert_eq!(
            crate::parse_iim(&dataset(5, b"Head\0secret")).headline,
            None,
            "reader reported truncated headline"
        );
        assert!(
            crate::hostile::audit_iptc_stream(&dataset(5, &[b'A'; 9000])).has_errors(),
            "oversized dataset warning-only"
        );
        assert!(
            !crate::hostile::audit_iptc_stream(&dataset(55, b"20261222")).has_errors(),
            "date guard"
        );
    }

    #[test]
    fn xmp_audit_warnings_are_errors() {
        // No RDF structure (lookalike fields), an unclosed
        // known element, and entity-dense packets were
        // warnings: the audit reported them not-clean only
        // to callers who read warnings.
        assert!(
            crate::hostile::audit_xmp_packet("<dc:title>Hi</dc:title>").has_errors(),
            "no RDF structure warning-only"
        );
        assert!(
            crate::hostile::audit_xmp_packet(
                "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF><rdf:Description><dc:title>Hi</rdf:Description></rdf:RDF></x:xmpmeta>"
            )
            .has_errors(),
            "unclosed dc:title warning-only"
        );
        let dense = format!(
            "<x:xmpmeta><rdf:RDF><rdf:Description>{}</rdf:Description></rdf:RDF></x:xmpmeta>",
            "&amp;".repeat(5000)
        );
        assert!(
            crate::hostile::audit_xmp_packet(&dense).has_errors(),
            "entity-dense warning-only"
        );
        assert!(
            !crate::hostile::audit_xmp_packet(
                "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF><rdf:Description><dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">Hi</rdf:li></rdf:Alt></dc:title></rdf:Description></rdf:RDF></x:xmpmeta>"
            )
            .has_errors(),
            "xmp guard"
        );
    }
}
