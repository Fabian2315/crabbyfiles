//! Proof/depth round 17: hostile / false-ready depth.
//!
//! Round 17 seeds the proof16 candidate list plus parity
//! seams it exposed: JPEG restart-marker count vs MCU
//! geometry and DRI redefinition, Adobe APP14 / JFXX APP0
//! shape; GIF ANIMEXTS loop extension, sort flags without
//! tables, 87a extension labels, plain-text grid shape;
//! TIFF unknown field types, value extents overlapping
//! other IFDs, odd sub-IFD offsets, pointer-tag shape,
//! Exif/GPS image claims; ICC B2A/A2B1 tag-body exactness
//! and reserved bytes in desc/curv/para/XYZ/mluc; PNG
//! gAMA/pHYs/cHRM/cICP values, text-chunk keyword shape,
//! eXIf placement, iCCP shape in audit; WebP ALPH shape
//! and placement, metadata without VP8X, empty metadata
//! chunks; BMP palette reserved bytes, row padding, V5
//! profile/CSType agreement; atomic-write special mode
//! bits; XMP duplicate namespace declarations; IPTC
//! extended-length canonicality and keyword-cap honesty.
//! Each test failed against the pre-round-17 code unless
//! noted as a guard.

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof17-{tag}-{}-{}",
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

    #[test]
    fn jpeg_rst_count_too_many() {
        // 1x1 single component is one MCU: with DRI=1 no
        // restart marker exists in the scan at all (RSTn
        // follows every interval except the last). Proof16
        // checked sequence, not count.
        let mut parts = tables();
        parts.push(dri(1));
        parts.push(sof(0xC0, 1, 1, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11, 0xFF, 0xD0, 0x22]));
        assert_jpeg_bad(&jpeg(parts), "RST in a one-MCU scan");
        // Guard: 16x8 is two MCUs, DRI=1 means exactly one RST.
        let mut parts = tables();
        parts.push(dri(1));
        parts.push(sof(0xC0, 16, 8, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11, 0xFF, 0xD0, 0x22]));
        assert_jpeg_good(&jpeg(parts), "one RST for two MCUs");
    }

    #[test]
    fn jpeg_rst_count_too_few() {
        // 32x8 single component is four MCUs; DRI=1 demands
        // three restart markers, the scan carries one.
        let mut parts = tables();
        parts.push(dri(1));
        parts.push(sof(0xC0, 32, 8, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11, 0xFF, 0xD0, 0x22]));
        assert_jpeg_bad(&jpeg(parts), "missing restart markers");
        // No restart markers at all under DRI=1, two MCUs.
        let mut parts = tables();
        parts.push(dri(1));
        parts.push(sof(0xC0, 16, 8, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11, 0x22]));
        assert_jpeg_bad(&jpeg(parts), "no restart markers under DRI=1");
    }

    #[test]
    fn jpeg_rst_count_interleaved_geometry() {
        // 32x8, comp1 sampled 2x1, comp2 1x1. Interleaved
        // DC scan: MCU is 16x8, two MCUs, DRI=1 => one RST.
        // AC scan of comp1 alone is non-interleaved: its
        // 32-sample width is four blocks => three RSTs.
        let build = |ac_entropy: &[u8]| {
            let mut parts = tables();
            parts.push(dri(1));
            parts.push(sof(0xC2, 32, 8, &[(1, 0x21, 0), (2, 0x11, 0)]));
            parts.push(scan(&[(1, 0), (2, 0)], 0, 0, 0, &[0x11, 0xFF, 0xD0, 0x22]));
            parts.push(scan(&[(1, 0)], 1, 63, 0, ac_entropy));
            parts.push(scan(&[(2, 0)], 1, 63, 0, &[0x11, 0xFF, 0xD0, 0x22]));
            jpeg(parts)
        };
        // AC comp1 with one RST where three belong.
        assert_jpeg_bad(&build(&[0x11, 0xFF, 0xD0, 0x22]), "AC RST count");
        // Guard: three RSTs in the comp1 AC scan, one in
        // comp2's (16 samples = two blocks).
        assert_jpeg_good(
            &build(&[0x11, 0xFF, 0xD0, 0x22, 0xFF, 0xD1, 0x33, 0xFF, 0xD2, 0x44]),
            "progressive RST counts",
        );
    }

    #[test]
    fn jpeg_dri_redefinition() {
        // A second DRI (same or different value, before or
        // between scans) redefines the restart interval
        // mid-stream: readers disagree which scans it binds.
        for second in [1u16, 2] {
            let mut parts = tables();
            parts.push(dri(1));
            parts.push(dri(second));
            parts.push(sof(0xC0, 1, 1, &[(1, 0x11, 0)]));
            parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11]));
            assert_jpeg_bad(&jpeg(parts), "duplicate DRI before scan");
        }
        let mut parts = tables();
        parts.push(dri(1));
        parts.push(sof(0xC2, 1, 1, &[(1, 0x11, 0)]));
        parts.push(scan(&[(1, 0)], 0, 0, 0, &[0x11]));
        parts.push(dri(2));
        parts.push(scan(&[(1, 0)], 1, 63, 0, &[0x11]));
        assert_jpeg_bad(&jpeg(parts), "DRI changed between scans");
    }

    #[test]
    fn jpeg_adobe_app14_shape() {
        let adobe = |transform: u8| {
            let mut body = b"Adobe".to_vec();
            body.extend([0, 100, 0, 0, 0, 0, transform]);
            seg(0xEE, &body)
        };
        let build = |extra: Vec<Vec<u8>>| {
            let mut parts = extra;
            parts.extend(tables());
            parts.push(sof(0xC0, 1, 1, &[(1, 0x11, 0)]));
            parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11]));
            jpeg(parts)
        };
        // Transform flag is 0/1/2; 3 recolours by guesswork
        // and strip kept the segment verbatim.
        assert_jpeg_bad(&build(vec![adobe(3)]), "Adobe transform 3");
        // Two Adobe segments disagreeing on the transform.
        assert_jpeg_bad(&build(vec![adobe(1), adobe(2)]), "duplicate Adobe APP14");
        assert_jpeg_good(&build(vec![adobe(0)]), "Adobe transform 0");
    }

    #[test]
    fn jpeg_jfxx_shape() {
        let build = |body: Vec<u8>| {
            let mut jfif = b"JFIF\0".to_vec();
            jfif.extend([1, 1, 0, 0, 1, 0, 1, 0, 0]);
            let mut parts = vec![seg(0xE0, &jfif), seg(0xE0, &body)];
            parts.extend(tables());
            parts.push(sof(0xC0, 1, 1, &[(1, 0x11, 0)]));
            parts.push(scan(&[(1, 0)], 0, 63, 0, &[0x11]));
            jpeg(parts)
        };
        // JFXX extension code 0x99 is undefined; 0x10 is a
        // JPEG thumbnail, 0x11/0x13 palette thumbnails with
        // exact sizes. Audit ignored JFXX entirely.
        let mut body = b"JFXX\0".to_vec();
        body.extend([0x99, 1, 2, 3]);
        assert_jpeg_bad(&build(body), "JFXX extension 0x99");
        // 0x11 thumbnail declares 2x2 but carries no pixels.
        let mut body = b"JFXX\0".to_vec();
        body.extend([0x11, 2, 2]);
        body.extend([0u8; 768]); // palette only, pixels missing
        assert_jpeg_bad(&build(body), "JFXX thumbnail truncated");
        // Guard: 0x11 with palette + 2x2 indexed pixels.
        let mut body = b"JFXX\0".to_vec();
        body.extend([0x11, 2, 2]);
        body.extend([0u8; 768 + 4]);
        assert_jpeg_good(&build(body), "JFXX palette thumbnail");
    }

    // ------------------------------------------------ GIF helpers
    fn gif_with(before_frames: &[u8], frames: usize) -> Vec<u8> {
        let mut out = b"GIF89a".to_vec();
        out.extend([1, 0, 1, 0, 0x80, 0, 0]);
        out.extend([0, 0, 0, 255, 255, 255]);
        out.extend_from_slice(before_frames);
        for _ in 0..frames {
            out.extend([0x21, 0xF9, 4, 0, 10, 0, 0, 0]);
            out.extend([0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0]);
            out.extend([2, 2, 0x44, 0x01, 0]);
        }
        out.push(0x3B);
        out
    }
    fn loop_ext(id: &[u8; 11], count: u16) -> Vec<u8> {
        let mut out = vec![0x21, 0xFF, 11];
        out.extend_from_slice(id);
        out.extend([3, 1]);
        out.extend(count.to_le_bytes());
        out.push(0);
        out
    }

    #[test]
    fn gif_animexts_loop_honoured() {
        // ANIMEXTS1.0 is the other looping extension: a
        // count-0 ANIMEXTS animation played once.
        let data = gif_with(&loop_ext(b"ANIMEXTS1.0", 0), 2);
        let anim = crate::decode_animation(&data).expect("animates");
        assert_eq!(anim.loop_count, None, "ANIMEXTS 0 loops forever");
        let data = gif_with(&loop_ext(b"ANIMEXTS1.0", 3), 2);
        let anim = crate::decode_animation(&data).expect("animates");
        assert_eq!(anim.loop_count, Some(3), "ANIMEXTS count 3");
    }

    #[test]
    fn gif_animexts_shape() {
        // Malformed ANIMEXTS sub-block, duplicate ANIMEXTS,
        // and NETSCAPE+ANIMEXTS together are ambiguous loop
        // claims audit/preflight waved through.
        let mut bad = vec![0x21, 0xFF, 11];
        bad.extend_from_slice(b"ANIMEXTS1.0");
        bad.extend([3, 9, 0, 0, 0]); // sub-block id 9, not 1
        let data = gif_with(&bad, 2);
        assert!(crate::hostile::audit_gif(&data).has_errors(), "ANIMEXTS id");
        assert!(crate::decode_animation(&data).is_none(), "ANIMEXTS id anim");
        let dup = [loop_ext(b"ANIMEXTS1.0", 2), loop_ext(b"ANIMEXTS1.0", 5)].concat();
        let data = gif_with(&dup, 2);
        assert!(
            crate::hostile::audit_gif(&data).has_errors(),
            "duplicate ANIMEXTS"
        );
        assert!(
            crate::decode_animation(&data).is_none(),
            "dup ANIMEXTS anim"
        );
        let both = [loop_ext(b"NETSCAPE2.0", 2), loop_ext(b"ANIMEXTS1.0", 5)].concat();
        let data = gif_with(&both, 2);
        assert!(
            crate::hostile::audit_gif(&data).has_errors(),
            "NETSCAPE+ANIMEXTS"
        );
        assert!(crate::decode_animation(&data).is_none(), "both loops anim");
    }

    #[test]
    fn gif_sort_flag_without_table() {
        // LSD sort flag set with no GCT, and descriptor sort
        // flag set with no LCT: the flag describes a table
        // that does not exist.
        let mut data = b"GIF89a".to_vec();
        data.extend([1, 0, 1, 0, 0x08, 0, 0]); // sort, no GCT
        for _ in 0..2 {
            data.extend([0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0x80]); // LCT 2
            data.extend([0, 0, 0, 255, 255, 255]);
            data.extend([2, 2, 0x44, 0x01, 0]);
        }
        data.push(0x3B);
        assert!(
            crate::hostile::audit_gif(&data).has_errors(),
            "LSD sort without GCT"
        );
        assert!(crate::decode_animation(&data).is_none(), "sort anim");
        let mut data = gif_with(&[], 2);
        let desc = 13 + 6;
        data[desc + 9] |= 0x20; // descriptor sort, no LCT
        assert!(
            crate::hostile::audit_gif(&data).has_errors(),
            "descriptor sort without LCT"
        );
        assert!(crate::decode_animation(&data).is_none(), "desc sort anim");
    }

    #[test]
    fn gif_87a_extensions() {
        // Application/plain-text/comment extensions are
        // GIF89a features; in an 87a file they are undefined
        // blocks (GCE already errors).
        for ext in [
            loop_ext(b"NETSCAPE2.0", 0),
            vec![0x21, 0xFE, 2, b'h', b'i', 0],
        ] {
            let mut data = gif_with(&ext, 2);
            data[3..6].copy_from_slice(b"87a");
            assert!(
                crate::hostile::audit_gif(&data).has_errors(),
                "extension in 87a"
            );
            assert!(crate::decode_animation(&data).is_none(), "87a ext anim");
        }
    }

    #[test]
    fn gif_plaintext_grid_shape() {
        // Plain-text header: grid rect, cell size, fg/bg
        // indices. A grid escaping the screen, zero cells,
        // or colours outside the GCT rendered by guesswork.
        let text_ext = |grid: [u8; 12]| {
            let mut out = vec![0x21, 0x01, 12];
            out.extend(grid);
            out.extend([2, b'h', b'i', 0]);
            out
        };
        // Grid 10x10 on a 1x1 screen.
        let data = gif_with(&text_ext([0, 0, 0, 0, 10, 0, 10, 0, 1, 1, 0, 1]), 2);
        assert!(
            crate::hostile::audit_gif(&data).has_errors(),
            "text grid outside screen"
        );
        assert!(crate::decode_animation(&data).is_none(), "text grid anim");
        // Zero cell width.
        let data = gif_with(&text_ext([0, 0, 0, 0, 1, 0, 1, 0, 0, 1, 0, 1]), 2);
        assert!(
            crate::hostile::audit_gif(&data).has_errors(),
            "text zero cell"
        );
        // Foreground index outside the 2-entry GCT.
        let data = gif_with(&text_ext([0, 0, 0, 0, 1, 0, 1, 0, 1, 1, 7, 1]), 2);
        assert!(
            crate::hostile::audit_gif(&data).has_errors(),
            "text fg outside GCT"
        );
        // Guard: 1x1 grid, 1x1 cells, colours in range.
        let data = gif_with(&text_ext([0, 0, 0, 0, 1, 0, 1, 0, 1, 1, 0, 1]), 2);
        assert!(
            !crate::hostile::audit_gif(&data).has_errors(),
            "text guard: {:?}",
            crate::hostile::audit_gif(&data).codes()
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
    fn tiff_unknown_field_type_error() {
        // Unknown type was a warning: the value extent is
        // unknowable, so the audit never examined those
        // bytes at all.
        let data = tiff(&[(0x010F, 99, 1, 65)]);
        assert!(
            crate::hostile::audit_tiff(&data).has_errors(),
            "unknown type"
        );
        assert!(
            crate::hostile::audit_exif_tiff(&data).has_errors(),
            "unknown type exif"
        );
    }

    #[test]
    fn tiff_value_overlaps_other_ifd() {
        // IFD0's external ASCII value points into IFD1's
        // entry array; only overlap with its *own* IFD was
        // checked. Also: extent starting before its own
        // IFD and ending inside it, and covering the
        // next-IFD pointer field.
        let ifd0 = tiff_ifd(&[(0x010F, 2, 8, 0)], 0);
        let ifd1_at = 8 + ifd0.len();
        let mut out = b"II*\0".to_vec();
        out.extend(8u32.to_le_bytes());
        out.extend(tiff_ifd(
            &[(0x010F, 2, 8, (ifd1_at + 2) as u32)],
            ifd1_at as u32,
        ));
        out.extend(tiff_ifd(&[(0x0110, 2, 2, 0x0041)], 0));
        assert!(
            crate::hostile::audit_tiff(&out).has_errors(),
            "value overlaps IFD1"
        );
        // IFD at 16, value at 14 (8 bytes) ends inside it.
        let mut out = b"II*\0".to_vec();
        out.extend(16u32.to_le_bytes());
        out.extend([0u8; 8]);
        out.extend(tiff_ifd(&[(0x010F, 2, 8, 14)], 0));
        assert!(
            crate::hostile::audit_tiff(&out).has_errors(),
            "value extent ends inside own IFD"
        );
        // Value covering the next-pointer field (entries
        // end at 22 for one entry at 8; value 20..28).
        let mut out = b"II*\0".to_vec();
        out.extend(8u32.to_le_bytes());
        out.extend(tiff_ifd(&[(0x010F, 2, 8, 20)], 0));
        out.extend([0u8; 8]);
        assert!(
            crate::hostile::audit_tiff(&out).has_errors(),
            "value overlaps next pointer"
        );
    }

    #[test]
    fn tiff_odd_sub_ifd_offsets() {
        // Only IFD0's alignment was checked: an odd next,
        // Exif or SubIFD pointer is the same word-alignment
        // violation one hop later.
        let ifd0 = tiff_ifd(&[(0x010F, 2, 2, 0x0041)], 0);
        let odd_at = 8 + ifd0.len() + 1;
        let mut out = b"II*\0".to_vec();
        out.extend(8u32.to_le_bytes());
        out.extend(tiff_ifd(&[(0x010F, 2, 2, 0x0041)], odd_at as u32));
        out.push(0);
        out.extend(tiff_ifd(&[(0x0110, 2, 2, 0x0042)], 0));
        assert!(
            crate::hostile::audit_tiff(&out).has_errors(),
            "odd next IFD"
        );
        for tag in [330u16, 34665, 34853] {
            let ifd0 = tiff_ifd(&[(tag, 4, 1, 0)], 0);
            let odd_at = 8 + ifd0.len() + 1;
            let mut out = b"II*\0".to_vec();
            out.extend(8u32.to_le_bytes());
            out.extend(tiff_ifd(&[(tag, 4, 1, odd_at as u32)], 0));
            out.push(0);
            out.extend(tiff_ifd(&[(0x010F, 2, 2, 0x0041)], 0));
            assert!(
                crate::hostile::audit_tiff(&out).has_errors(),
                "odd pointer tag {tag}"
            );
        }
    }

    #[test]
    fn tiff_pointer_tag_shape() {
        // Exif/GPS/Interop pointers are one LONG; SubIFDs
        // is a LONG array. Other types/counts were walked
        // as pointers anyway (or not at all).
        let sub_at = 8 + tiff_ifd(&[(34665, 2, 8, 0)], 0).len();
        let mut out = b"II*\0".to_vec();
        out.extend(8u32.to_le_bytes());
        out.extend(tiff_ifd(&[(34665, 2, 8, sub_at as u32)], 0));
        out.extend(tiff_ifd(&[(0x010F, 2, 2, 0x0041)], 0));
        assert!(
            crate::hostile::audit_tiff(&out).has_errors(),
            "Exif pointer as ASCII"
        );
        // GPS pointer with count 2 (two directories?).
        let mut out = b"II*\0".to_vec();
        out.extend(8u32.to_le_bytes());
        let ifd0 = tiff_ifd(&[(34853, 4, 2, 0)], 0);
        let arr_at = 8 + ifd0.len();
        out.extend(tiff_ifd(&[(34853, 4, 2, arr_at as u32)], 0));
        out.extend((arr_at as u32 + 8).to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(tiff_ifd(&[(0x010F, 2, 2, 0x0041)], 0));
        assert!(
            crate::hostile::audit_tiff(&out).has_errors(),
            "GPS pointer count 2"
        );
        // SubIFDs as SHORT array.
        let mut out = b"II*\0".to_vec();
        out.extend(8u32.to_le_bytes());
        let ifd0 = tiff_ifd(&[(330, 3, 2, 0)], 0);
        let sub_at = 8 + ifd0.len();
        out.extend(tiff_ifd(
            &[(330, 3, 2, sub_at as u32 | ((sub_at as u32) << 16))],
            0,
        ));
        out.extend(tiff_ifd(&[(0x010F, 2, 2, 0x0041)], 0));
        assert!(
            crate::hostile::audit_tiff(&out).has_errors(),
            "SubIFDs as SHORTs"
        );
    }

    #[test]
    fn tiff_exif_gps_image_claim() {
        // A metadata IFD0 whose Exif (or GPS) pointer leads
        // to an IFD claiming a corrupt image: the claim
        // walk followed the chain and SubIFDs only, so
        // decoder agreement never ran (proof16 candidate).
        for tag in [34665u16, 34853] {
            let ifd0 = tiff_ifd(&[(tag, 4, 1, 0)], 0);
            let sub_at = 8 + ifd0.len();
            let mut out = b"II*\0".to_vec();
            out.extend(8u32.to_le_bytes());
            out.extend(tiff_ifd(&[(tag, 4, 1, sub_at as u32)], 0));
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
                "corrupt image behind tag {tag}: {:?}",
                crate::hostile::audit_tiff(&out).codes()
            );
        }
    }

    #[test]
    fn tiff_ascii_value_shape() {
        // ASCII values are NUL-terminated with nothing
        // after the terminator: "Canon\0JUNK" smuggled a
        // tail every reader truncates differently, and an
        // unterminated string is not the stated value.
        let build = |value: &[u8]| {
            let ifd0 = tiff_ifd(&[(0x010F, 2, value.len() as u32, 0)], 0);
            let at = 8 + ifd0.len();
            let mut out = b"II*\0".to_vec();
            out.extend(8u32.to_le_bytes());
            out.extend(tiff_ifd(&[(0x010F, 2, value.len() as u32, at as u32)], 0));
            out.extend_from_slice(value);
            out
        };
        assert!(
            crate::hostile::audit_tiff(&build(b"Canon\0JUNK")).has_errors(),
            "ASCII tail after NUL"
        );
        assert!(
            crate::hostile::audit_tiff(&build(b"CanonX")).has_errors(),
            "ASCII unterminated"
        );
        assert!(
            !crate::hostile::audit_tiff(&build(b"Canon\0")).has_errors(),
            "ASCII guard"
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
    fn conversion(data: &[u8]) -> Option<crate::Conversion> {
        crate::color_info(data).map(|c| c.conversion)
    }

    #[test]
    fn icc_b2a_a2b1_malformed_body() {
        // A2B0 exactness was proof16; a garbage B2A0/A2B1
        // beside a valid A2B0 still converted (the profile
        // is not the transform it claims, and strip keeps
        // it whole).
        let guard = icc_jpeg(vec![(b"desc", icc_desc("Wide")), (b"A2B0", mft1())]);
        assert_eq!(
            conversion(&guard),
            Some(crate::Conversion::ConvertedToSrgb),
            "guard"
        );
        for sig in [b"B2A0", b"A2B1", b"B2A2"] {
            let mut bad = mft1();
            bad.extend([0x53; 64]); // tail past the tables
            let data = icc_jpeg(vec![
                (b"desc", icc_desc("Wide")),
                (b"A2B0", mft1()),
                (sig, bad),
            ]);
            assert_eq!(
                conversion(&data),
                Some(crate::Conversion::NotConverted),
                "{} tail",
                String::from_utf8_lossy(sig)
            );
        }
        // B2A bodies are mBA, not mAB: an mAB signature in
        // B2A0 is the wrong direction's type.
        let mut mab = b"mAB ".to_vec();
        mab.extend([0; 28]);
        let data = icc_jpeg(vec![
            (b"desc", icc_desc("Wide")),
            (b"A2B0", mft1()),
            (b"B2A0", mab),
        ]);
        assert_eq!(
            conversion(&data),
            Some(crate::Conversion::NotConverted),
            "mAB in B2A0"
        );
    }

    #[test]
    fn icc_reserved_bytes_in_tag_bodies() {
        // Reserved fields (bytes 4..8) of desc/curv/XYZ
        // bodies were never checked: nonzero reserved is
        // unaccounted payload in a kept profile.
        let xyz = |col: [f64; 3]| {
            let mut body = b"XYZ ".to_vec();
            body.extend([0; 4]);
            for v in col {
                body.extend(((v * 65536.0).round() as i32).to_be_bytes());
            }
            body
        };
        let prim = [
            [0.4360657, 0.2224885, 0.0139160],
            [0.3851471, 0.7168732, 0.0970764],
            [0.1430664, 0.0606079, 0.7140961],
        ];
        let curv = |gamma: u16| {
            let mut body = b"curv".to_vec();
            body.extend([0; 4]);
            body.extend(1u32.to_be_bytes());
            body.extend(gamma.to_be_bytes());
            body
        };
        let matrix_profile = |desc: Vec<u8>, rxyz: Vec<u8>, rtrc: Vec<u8>| {
            icc_jpeg(vec![
                (b"desc", desc),
                (b"rXYZ", rxyz),
                (b"gXYZ", xyz(prim[1])),
                (b"bXYZ", xyz(prim[2])),
                (b"rTRC", rtrc),
                (b"gTRC", curv(563)),
                (b"bTRC", curv(563)),
            ])
        };
        let guard = matrix_profile(icc_desc("Wide"), xyz(prim[0]), curv(563));
        assert_eq!(
            conversion(&guard),
            Some(crate::Conversion::SrgbPassthrough),
            "matrix guard"
        );
        let mut desc = icc_desc("Wide");
        desc[4] = 1;
        assert_eq!(
            conversion(&matrix_profile(desc, xyz(prim[0]), curv(563))),
            Some(crate::Conversion::NotConverted),
            "desc reserved"
        );
        let mut rxyz = xyz(prim[0]);
        rxyz[5] = 1;
        assert_eq!(
            conversion(&matrix_profile(icc_desc("Wide"), rxyz, curv(563))),
            Some(crate::Conversion::NotConverted),
            "XYZ reserved"
        );
        let mut rtrc = curv(563);
        rtrc[6] = 1;
        assert_eq!(
            conversion(&matrix_profile(icc_desc("Wide"), xyz(prim[0]), rtrc)),
            Some(crate::Conversion::NotConverted),
            "curv reserved"
        );
    }

    #[test]
    fn icc_mluc_gap_and_duplicate_records() {
        // mluc: nonzero bytes between the record table and
        // the strings, and two enUS records disagreeing,
        // named the profile by first record.
        let mluc = |records: &[(&[u8; 2], &[u8; 2], &str)], gap: u8| {
            let mut body = b"mluc".to_vec();
            body.extend([0; 4]);
            body.extend((records.len() as u32).to_be_bytes());
            body.extend(12u32.to_be_bytes());
            let strings_at = 16 + records.len() * 12 + 8;
            let mut strings = vec![gap; 8];
            for (lang, country, text) in records {
                let off = strings_at + strings.len() - 8;
                let units: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_be_bytes()).collect();
                body.extend_from_slice(*lang);
                body.extend_from_slice(*country);
                body.extend((units.len() as u32).to_be_bytes());
                body.extend((off as u32).to_be_bytes());
                strings.extend(units);
            }
            body.extend(strings);
            body
        };
        let profile = |desc: Vec<u8>| icc_jpeg(vec![(b"desc", desc), (b"A2B0", mft1())]);
        let guard = profile(mluc(&[(b"en", b"US", "Wide")], 0));
        assert_eq!(
            conversion(&guard),
            Some(crate::Conversion::ConvertedToSrgb),
            "mluc guard"
        );
        let gap = profile(mluc(&[(b"en", b"US", "Wide")], 0x53));
        assert_eq!(
            conversion(&gap),
            Some(crate::Conversion::NotConverted),
            "mluc gap payload"
        );
        let dup = profile(mluc(&[(b"en", b"US", "Wide"), (b"en", b"US", "Other")], 0));
        assert_eq!(
            conversion(&dup),
            Some(crate::Conversion::NotConverted),
            "mluc duplicate enUS"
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
    fn png_with(extra: Vec<Vec<u8>>, after_idat: Vec<Vec<u8>>) -> Vec<u8> {
        let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
        let mut ihdr = Vec::new();
        ihdr.extend(1u32.to_be_bytes());
        ihdr.extend(1u32.to_be_bytes());
        ihdr.extend([8, 2, 0, 0, 0]);
        out.extend(png_chunk(b"IHDR", &ihdr));
        for c in extra {
            out.extend(c);
        }
        // Stored zlib of one RGB scanline [0, 255, 0, 0].
        let raw = [0u8, 255, 0, 0];
        let mut idat = vec![0x78, 0x01, 1, 4, 0, 0xFB, 0xFF];
        idat.extend(raw);
        let (mut a, mut b) = (1u32, 0u32);
        for &byte in &raw {
            a = (a + byte as u32) % 65521;
            b = (b + a) % 65521;
        }
        idat.extend(((b << 16) | a).to_be_bytes());
        out.extend(png_chunk(b"IDAT", &idat));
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

    #[test]
    fn png_ancillary_values() {
        // gAMA 0 (gamma undefined), pHYs zero density,
        // cHRM all-zero primaries: lengths were checked,
        // values were not; strip kept them, embed too.
        let data = png_with(vec![png_chunk(b"gAMA", &0u32.to_be_bytes())], vec![]);
        assert_png_bad(&data, "gAMA zero");
        let mut phys = Vec::new();
        phys.extend(0u32.to_be_bytes());
        phys.extend(2835u32.to_be_bytes());
        phys.push(1);
        let data = png_with(vec![png_chunk(b"pHYs", &phys)], vec![]);
        assert_png_bad(&data, "pHYs zero x density");
        let data = png_with(vec![png_chunk(b"cHRM", &[0u8; 32])], vec![]);
        assert_png_bad(&data, "cHRM zero primaries");
        // Guards.
        let data = png_with(vec![png_chunk(b"gAMA", &45455u32.to_be_bytes())], vec![]);
        assert!(!crate::hostile::audit_png(&data).has_errors(), "gAMA guard");
        assert!(
            crate::embed_xmp(&data, &title_meta()).is_ok(),
            "embed guard"
        );
    }

    #[test]
    fn png_cicp_values() {
        // cICP: primaries/transfer/matrix enums and the
        // full-range flag (0/1). Reserved values described
        // a colour space no reader can name.
        let data = png_with(vec![png_chunk(b"cICP", &[1, 13, 0, 2])], vec![]);
        assert_png_bad(&data, "cICP full-range 2");
        let data = png_with(vec![png_chunk(b"cICP", &[99, 99, 99, 1])], vec![]);
        assert_png_bad(&data, "cICP reserved enums");
        let data = png_with(vec![png_chunk(b"cICP", &[9, 16, 0, 1])], vec![]);
        assert!(
            !crate::hostile::audit_png(&data).has_errors(),
            "cICP guard: {:?}",
            crate::hostile::audit_png(&data).codes()
        );
    }

    #[test]
    fn png_text_chunk_shape() {
        // Keyword: 1-79 printable Latin-1, no leading/
        // trailing/consecutive spaces. zTXt/iTXt
        // compression method is 0; iTXt flag 0/1 and its
        // NUL-separated fields must exist.
        let data = png_with(vec![png_chunk(b"tEXt", b"  Key\0value")], vec![]);
        assert_png_bad(&data, "tEXt keyword leading spaces");
        let data = png_with(vec![png_chunk(b"tEXt", b"Key\0va\0lue")], vec![]);
        assert_png_bad(&data, "tEXt interior NUL in text");
        let data = png_with(vec![png_chunk(b"zTXt", b"Key\0\x01junk")], vec![]);
        assert_png_bad(&data, "zTXt compression method 1");
        let data = png_with(
            vec![png_chunk(b"iTXt", b"Key\0\x02\0en\0Key\0text")],
            vec![],
        );
        assert_png_bad(&data, "iTXt compression flag 2");
        let data = png_with(vec![png_chunk(b"iTXt", b"Key\0\0\0en")], vec![]);
        assert_png_bad(&data, "iTXt missing fields");
        let data = png_with(vec![png_chunk(b"tEXt", b"Title\0Hello")], vec![]);
        assert!(!crate::hostile::audit_png(&data).has_errors(), "tEXt guard");
        assert!(
            crate::embed_xmp(&data, &title_meta()).is_ok(),
            "embed guard"
        );
    }

    #[test]
    fn png_exif_placement_and_iccp_shape() {
        // eXIf after IDAT is out of spec order (readers
        // that stop at IDAT miss it; embed kept it late).
        let exif = {
            let mut t = b"II*\0".to_vec();
            t.extend(8u32.to_le_bytes());
            t.extend(tiff_ifd(&[(0x010F, 2, 2, 0x0041)], 0));
            t
        };
        let data = png_with(vec![], vec![png_chunk(b"eXIf", &exif)]);
        assert_png_bad(&data, "eXIf after IDAT");
        // iCCP with an empty name / compression method 1 /
        // non-zlib profile: audit only noted presence.
        for body in [
            b"\0\0junk".to_vec(),
            b"Name\0\x01junk".to_vec(),
            b"Name\0\0not-zlib".to_vec(),
        ] {
            let data = png_with(vec![png_chunk(b"iCCP", &body)], vec![]);
            assert_png_bad(&data, "malformed iCCP");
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
    fn vp8x(flags: u8) -> Vec<u8> {
        let mut body = vec![0u8; 10];
        body[0] = flags;
        webp_chunk(b"VP8X", &body)
    }
    fn assert_webp_bad(data: &[u8], what: &str) {
        assert!(
            crate::hostile::audit_webp(data).has_errors(),
            "audit {what}: {:?}",
            crate::hostile::audit_webp(data).codes()
        );
        assert!(crate::strip_metadata(data, false).is_err(), "strip {what}");
        assert!(
            crate::embed_xmp(data, &title_meta()).is_err(),
            "embed {what}"
        );
    }

    #[test]
    fn webp_alph_shape_and_placement() {
        // ALPH header byte: compression 0/1, filter 0..=3,
        // preprocessing 0/1, reserved zero. ALPH belongs
        // before a VP8 image inside VP8X; beside VP8L (or
        // after the image, or with no VP8X) it is a second
        // alpha claim. Strip kept it verbatim everywhere.
        let alph = |head: u8| webp_chunk(b"ALPH", &[head, 0x10, 0x20]);
        // Reserved/compression bits set in the header byte.
        let data = webp_wrap([vp8x(0x10), alph(0xC2), webp_chunk(b"VP8L", &vp8l_1x1())].concat());
        assert_webp_bad(&data, "ALPH reserved header bits");
        // Empty ALPH (no header byte at all).
        let data = webp_wrap(
            [
                vp8x(0x10),
                webp_chunk(b"ALPH", &[]),
                webp_chunk(b"VP8L", &vp8l_1x1()),
            ]
            .concat(),
        );
        assert_webp_bad(&data, "empty ALPH");
        // ALPH after the image chunk.
        let data = webp_wrap([vp8x(0x10), webp_chunk(b"VP8L", &vp8l_1x1()), alph(0)].concat());
        assert_webp_bad(&data, "ALPH after image / beside VP8L");
        // ALPH with no VP8X at all.
        let data = webp_wrap([alph(0), webp_chunk(b"VP8L", &vp8l_1x1())].concat());
        assert!(
            crate::hostile::audit_webp(&data).has_errors(),
            "ALPH without VP8X"
        );
    }

    #[test]
    fn webp_metadata_without_vp8x() {
        // EXIF/XMP/ICCP chunks in a simple (non-VP8X) file:
        // the extended container is what declares them;
        // flag-checking readers never see them while strip
        // reported them removed from a "clean" file.
        for kind in [b"EXIF", b"XMP ", b"ICCP"] {
            let data = webp_wrap(
                [
                    webp_chunk(b"VP8L", &vp8l_1x1()),
                    webp_chunk(kind, b"payload!"),
                ]
                .concat(),
            );
            assert!(
                crate::hostile::audit_webp(&data).has_errors(),
                "{} without VP8X",
                String::from_utf8_lossy(kind)
            );
        }
        // Empty EXIF/XMP chunk inside VP8X with its flag
        // set: a metadata claim with no metadata.
        let data = webp_wrap(
            [
                vp8x(0x08),
                webp_chunk(b"VP8L", &vp8l_1x1()),
                webp_chunk(b"EXIF", &[]),
            ]
            .concat(),
        );
        assert!(
            crate::hostile::audit_webp(&data).has_errors(),
            "empty EXIF chunk"
        );
    }

    #[test]
    fn webp_chunk_fourcc_and_flag_parity() {
        // Chunk ids are printable ASCII; a control-byte
        // FourCC is framing junk. A chunk present with its
        // VP8X flag clear was warning-only while the
        // reverse (flag without chunk) already errors.
        let data = webp_wrap(
            [
                vp8x(0),
                webp_chunk(b"VP8L", &vp8l_1x1()),
                webp_chunk(b"\x01\x02\x03\x04", b"junk"),
            ]
            .concat(),
        );
        assert!(
            crate::hostile::audit_webp(&data).has_errors(),
            "non-ASCII FourCC"
        );
        let data = webp_wrap(
            [
                vp8x(0),
                webp_chunk(b"VP8L", &vp8l_1x1()),
                webp_chunk(b"EXIF", b"payload!"),
            ]
            .concat(),
        );
        assert!(
            crate::hostile::audit_webp(&data).has_errors(),
            "EXIF chunk with flag clear"
        );
    }

    // ------------------------------------------------ BMP
    fn bmp(dib: u32, pixel_offset: u32, total: usize) -> Vec<u8> {
        let mut out = vec![0u8; total];
        out[0..2].copy_from_slice(b"BM");
        out[2..6].copy_from_slice(&(total as u32).to_le_bytes());
        out[10..14].copy_from_slice(&pixel_offset.to_le_bytes());
        out[14..18].copy_from_slice(&dib.to_le_bytes());
        out[18..22].copy_from_slice(&1u32.to_le_bytes());
        out[22..26].copy_from_slice(&1u32.to_le_bytes());
        out[26..28].copy_from_slice(&1u16.to_le_bytes());
        out[28..30].copy_from_slice(&24u16.to_le_bytes());
        out
    }

    #[test]
    fn bmp_palette_reserved_and_row_padding() {
        // 8bpp palette entries are RGBQUAD with a reserved
        // zero byte; row padding to the 4-byte stride is
        // zero. Payload in either audited clean.
        let mut data = bmp(40, 54 + 4, 54 + 4 + 4);
        data[28..30].copy_from_slice(&8u16.to_le_bytes());
        data[46..50].copy_from_slice(&1u32.to_le_bytes()); // one colour
        data[54 + 3] = 0x53; // palette reserved byte
        assert!(
            crate::hostile::audit_bmp(&data).has_errors(),
            "palette reserved byte"
        );
        // 1x1 24bpp: 3 pixel bytes + 1 padding byte.
        let mut data = bmp(40, 54, 58);
        data[57] = 0x53;
        assert!(
            crate::hostile::audit_bmp(&data).has_errors(),
            "row padding byte"
        );
        assert!(
            !crate::hostile::audit_bmp(&bmp(40, 54, 58)).has_errors(),
            "padding guard"
        );
    }

    #[test]
    fn bmp_v5_profile_cstype_agreement() {
        // CSType LINK/MBED promises an embedded/linked
        // profile range; sRGB/Win with a profile range
        // contradicts itself. Both audited clean when the
        // range happened to account the gap bytes.
        let build = |cstype: &[u8; 4], profile_len: u32| {
            let mut data = bmp(124, 138 + 16, 138 + 16 + 4);
            data[14 + 56..14 + 60].copy_from_slice(cstype);
            data[14 + 112..14 + 116].copy_from_slice(&124u32.to_le_bytes());
            data[14 + 116..14 + 120].copy_from_slice(&profile_len.to_le_bytes());
            data
        };
        assert!(
            crate::hostile::audit_bmp(&build(b"MBED", 0)).has_errors(),
            "MBED without profile range"
        );
        assert!(
            crate::hostile::audit_bmp(&build(b"sRGB", 16)).has_errors(),
            "sRGB with profile range"
        );
        // Proof22: MBED range content must be an exact
        // ICC profile; 16 junk bytes no longer guard-clean.
        assert!(
            crate::hostile::audit_bmp(&build(b"MBED", 16)).has_errors(),
            "MBED junk profile clean"
        );
    }

    // ------------------------------------------------ safeio
    #[cfg(unix)]
    #[test]
    fn safeio_special_mode_bits_not_dropped() {
        use std::os::unix::fs::PermissionsExt;
        // Proof16 preserved 0o777; setuid/setgid/sticky
        // bits were silently dropped by the rename.
        let dir = temp_dir("special-mode");
        let p = dir.join("prefs.txt");
        std::fs::write(&p, "a=1\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o4644)).unwrap();
        match crate::safeio::write_prefs_atomic(&p, "a=2\n") {
            Ok(()) => {
                let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o7777;
                assert_eq!(mode, 0o4644, "setuid bit silently dropped");
            }
            Err(_) => {
                assert_eq!(std::fs::read_to_string(&p).unwrap(), "a=1\n");
            }
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    // ------------------------------------------------ XMP / IPTC
    #[test]
    fn xmp_duplicate_namespace_declaration() {
        // Two xmlns:dc declarations on one element is not
        // well-formed XML; the first (correct) one won and
        // the evil second was ignored.
        let xml = "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
            <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
            <rdf:Description rdf:about=\"\" \
              xmlns:dc=\"http://purl.org/dc/elements/1.1/\" \
              xmlns:dc=\"urn:evil\">\
            <dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">Real</rdf:li></rdf:Alt></dc:title>\
            </rdf:Description></rdf:RDF></x:xmpmeta>";
        assert_eq!(crate::metadata::parse_xmp(xml).title, None);
    }

    #[test]
    fn iptc_extended_length_canonical() {
        // Extended length form for a value that fits the
        // short form, or with leading zero length bytes,
        // is non-canonical framing readers split on.
        let mut stream = vec![0x1C, 2, 105, 0x80, 0x01, 5];
        stream.extend(b"Hello");
        assert_eq!(crate::metadata::parse_iim(&stream).headline, None);
        assert!(
            crate::hostile::audit_iptc_stream(&stream).has_errors(),
            "extended length for 5 bytes"
        );
        let mut stream = vec![0x1C, 2, 105, 0x80, 0x03, 0, 0, 5];
        stream.extend(b"Hello");
        assert_eq!(crate::metadata::parse_iim(&stream).headline, None);
        // Guard: plain short form.
        let mut stream = vec![0x1C, 2, 105, 0, 5];
        stream.extend(b"Hello");
        assert_eq!(
            crate::metadata::parse_iim(&stream).headline.as_deref(),
            Some("Hello")
        );
    }

    #[test]
    fn iptc_keyword_cap_not_partial() {
        // Keywords past the 64 cap were silently dropped
        // while the rest of the record reported complete
        // (the XMP keyword rule from proof15, IPTC side).
        let mut stream = Vec::new();
        for i in 0..70 {
            let kw = format!("kw{i}");
            stream.extend([0x1C, 2, 25, 0, kw.len() as u8]);
            stream.extend(kw.as_bytes());
        }
        stream.extend([0x1C, 2, 105, 0, 5]);
        stream.extend(b"Hello");
        let meta = crate::metadata::parse_iim(&stream);
        assert!(
            meta.keywords.is_empty(),
            "partial keyword list reported: {}",
            meta.keywords.len()
        );
        assert_eq!(meta.headline.as_deref(), Some("Hello"));
    }
}
