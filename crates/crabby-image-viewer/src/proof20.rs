//! Proof/depth round 20: hostile / false-ready depth.
//!
//! Round 20 seeds parity seams rounds 1-19 left: IPTC
//! headline/object-name and keyword/charset honesty, JPEG
//! duplicate EXIF and garbage APP2 ICC in embed, IPTC in a
//! JPEG EXIF blob, TIFF payload extents crossing their IFD,
//! ICC text/private tags surviving a keep-ICC strip, PNG
//! cICP colour claims, mAB parametric curves, WebP
//! reserved/pad bytes and ANIM/ANMF pairing in strip/embed,
//! metadata claims on image-less containers, BMP V5 MBED
//! overlap, IRB junk replacement claims, XMP creator lists
//! and end-tag whitespace, ICC header signatures/dates,
//! plus container and app-logic seams detailed per test.
//! Each test failed against the pre-round-20 code unless
//! noted as a guard.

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
    fn conversion(data: &[u8]) -> Option<crate::Conversion> {
        crate::color_info(data).map(|c| c.conversion)
    }
    fn icc_base() -> Vec<(&'static [u8; 4], Vec<u8>)> {
        vec![(b"desc", icc_desc("Test")), (b"A2B0", mft1())]
    }

    fn iptc_dataset(record: u8, dataset: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![0x1C, record, dataset];
        out.extend((value.len() as u16).to_be_bytes());
        out.extend_from_slice(value);
        out
    }

    #[test]
    fn iptc_headline_is_2_105_not_object_name() {
        // IIM 2:05 is Object Name, 2:105 is Headline. The
        // reader mapped 5 to headline and ignored 105, so
        // the panel fabricated a headline and hid the real
        // one (audit caps already encode both maxima).
        let mut s = iptc_dataset(2, 5, b"ObjectName");
        s.extend(iptc_dataset(2, 105, b"Real Headline"));
        let m = crate::parse_iim(&s);
        assert_eq!(m.headline.as_deref(), Some("Real Headline"));
        let only_name = crate::parse_iim(&iptc_dataset(2, 5, b"ObjectName"));
        assert_eq!(only_name.headline, None, "object name as headline");
        // Duplicate / oversized headline voids like others.
        let mut dup = iptc_dataset(2, 105, b"One");
        dup.extend(iptc_dataset(2, 105, b"Two"));
        assert_eq!(crate::parse_iim(&dup).headline, None);
        let long = crate::parse_iim(&iptc_dataset(2, 105, &[b'x'; 257]));
        assert_eq!(long.headline, None, "oversized headline truncated");
        let at_cap = crate::parse_iim(&iptc_dataset(2, 105, &[b'x'; 256]));
        assert_eq!(at_cap.headline.map(|h| h.len()), Some(256));
    }

    #[test]
    fn iptc_keyword_length_cap_and_dedupe() {
        // Keywords (2:25) have a 64-byte spec maximum like
        // every other surfaced dataset; they had no cap, so
        // overlong keywords reported whole and two distinct
        // 600-char keywords truncated to the same 512 chars
        // and deduped into one.
        let at_cap = crate::parse_iim(&iptc_dataset(2, 25, &[b'k'; 64]));
        assert_eq!(at_cap.keywords.len(), 1);
        let over = crate::parse_iim(&iptc_dataset(2, 25, &[b'k'; 65]));
        assert!(
            over.keywords.is_empty(),
            "65-char keyword: {:?}",
            over.keywords
        );
        let mut a = vec![b'a'; 600];
        let mut b = vec![b'a'; 600];
        a[599] = b'x';
        b[599] = b'y';
        let mut s = iptc_dataset(2, 25, &a);
        s.extend(iptc_dataset(2, 25, &b));
        s.extend(iptc_dataset(2, 25, b"valid"));
        let m = crate::parse_iim(&s);
        // Proof22: malformed repeatable keywords void the
        // whole field rather than reporting the survivors.
        assert!(m.keywords.is_empty(), "{:?}", m.keywords);
    }

    #[test]
    fn iptc_charset_and_non_utf8_honesty() {
        // 1:90 declares the coded character set; it was
        // skipped and text always lossy-UTF8-decoded, so
        // Latin-1 "Caf\xe9" reported as "Caf\u{fffd}" and
        // distinct byte strings collapsed together.
        let latin = {
            let mut s = iptc_dataset(1, 90, b"\x1b.A");
            s.extend(iptc_dataset(2, 90, b"Caf\xe9"));
            s
        };
        assert_eq!(
            crate::parse_iim(&latin).city,
            None,
            "declared Latin-1 mangled"
        );
        // No declaration: non-UTF8 bytes void the field
        // rather than reporting replacement characters.
        let raw = crate::parse_iim(&iptc_dataset(2, 90, b"Caf\xe9"));
        assert_eq!(raw.city, None, "non-UTF8 city: {:?}", raw.city);
        // UTF-8 declaration and pure ASCII still report.
        let utf8 = {
            let mut s = iptc_dataset(1, 90, b"\x1b%G");
            s.extend(iptc_dataset(2, 90, "Café".as_bytes()));
            s
        };
        assert_eq!(crate::parse_iim(&utf8).city.as_deref(), Some("Café"));
        assert_eq!(
            crate::parse_iim(&iptc_dataset(2, 90, b"Paris"))
                .city
                .as_deref(),
            Some("Paris")
        );
        // Audit agrees: a non-UTF8 / non-UTF8-declared
        // stream is not clean.
        assert!(crate::hostile::audit_iptc_stream(&latin).has_errors());
        assert!(!crate::hostile::audit_iptc_stream(&utf8).has_errors());
    }

    #[test]
    fn xmp_creator_seq_all_values() {
        // dc:creator is an rdf:Seq: every co-creator counts.
        // The Alt-oriented reader took the first li and
        // presented Alice as the sole creator.
        let xml = "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
            <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
            <rdf:Description xmlns:dc=\"http://purl.org/dc/elements/1.1/\">\
            <dc:creator><rdf:Seq><rdf:li>Alice</rdf:li>\
            <rdf:li>Bob</rdf:li></rdf:Seq></dc:creator>\
            </rdf:Description></rdf:RDF></x:xmpmeta>";
        assert_eq!(crate::parse_xmp(xml).creator.as_deref(), Some("Alice; Bob"));
        let single = xml.replace("<rdf:li>Bob</rdf:li>", "");
        assert_eq!(crate::parse_xmp(&single).creator.as_deref(), Some("Alice"));
    }

    #[test]
    fn xmp_end_tag_whitespace() {
        // `</dc:title >` is legal XML; exact-substring close
        // search dropped the field, or spanned into the
        // next element when a later exact close existed.
        let xml = "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
            <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
            <rdf:Description xmlns:dc=\"http://purl.org/dc/elements/1.1/\">\
            <dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">Harbour</rdf:li >\
            </rdf:Alt></dc:title >\
            </rdf:Description></rdf:RDF></x:xmpmeta>";
        assert_eq!(crate::parse_xmp(xml).title.as_deref(), Some("Harbour"));
        let plain = xml.replace("</rdf:li >", "</rdf:li>").replace(
            "<dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">Harbour</rdf:li></rdf:Alt></dc:title >",
            "<dc:title>Harbour</dc:title >",
        );
        assert_eq!(crate::parse_xmp(&plain).title.as_deref(), Some("Harbour"));
    }

    #[test]
    fn icc_header_model_cmm_and_real_date() {
        // Device model (52) and CMM (4) signatures were the
        // two header signatures never checked, and the
        // creation date accepted February 31 / year 0 with
        // month+day set: a malformed header converted.
        let base = icc_base();
        assert_eq!(
            conversion(&icc_jpeg(base.clone())),
            Some(crate::Conversion::ConvertedToSrgb),
            "guard"
        );
        for (what, edits) in [
            ("model junk", vec![(52usize, &[1u8, 2, 3, 4][..])]),
            ("cmm junk", vec![(4usize, &[1u8, 2, 3, 4][..])]),
            (
                "feb 31",
                vec![(24usize, &[0x07u8, 0xEA, 0, 2, 0, 31, 0, 0, 0, 0, 0, 0][..])],
            ),
            (
                "year zero dated",
                vec![(24usize, &[0u8, 0, 0, 6, 0, 15, 0, 0, 0, 0, 0, 0][..])],
            ),
            (
                "apr 31",
                vec![(24usize, &[0x07u8, 0xEA, 0, 4, 0, 31, 0, 0, 0, 0, 0, 0][..])],
            ),
        ] {
            assert_eq!(
                conversion(&icc_jpeg_header(base.clone(), &edits)),
                Some(crate::Conversion::NotConverted),
                "{what} converted"
            );
        }
        // Real date + printable model/CMM guard.
        let good = icc_jpeg_header(
            base,
            &[
                (4, b"lcms"),
                (52, b"Cam1"),
                (24, &[0x07, 0xEA, 0, 2, 0, 28, 0, 1, 0, 2, 0, 3]),
            ],
        );
        assert_eq!(
            conversion(&good),
            Some(crate::Conversion::ConvertedToSrgb),
            "dated guard"
        );
    }

    fn good_tiff() -> Vec<u8> {
        let mut t = b"II*\0".to_vec();
        t.extend(8u32.to_le_bytes());
        t.extend(0u16.to_le_bytes());
        t.extend(0u32.to_le_bytes());
        t
    }
    fn exif_seg(tiff: &[u8]) -> Vec<u8> {
        let mut body = b"Exif\0\0".to_vec();
        body.extend_from_slice(tiff);
        seg(0xE1, &body)
    }
    fn irb_block(id: u16, data: &[u8]) -> Vec<u8> {
        let mut out = b"8BIM".to_vec();
        out.extend(id.to_be_bytes());
        out.extend([0, 0]); // empty Pascal name + pad
        out.extend((data.len() as u32).to_be_bytes());
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(0);
        }
        out
    }
    fn app13(irb: &[u8]) -> Vec<u8> {
        let mut body = b"Photoshop 3.0\0".to_vec();
        body.extend_from_slice(irb);
        seg(0xED, &body)
    }

    #[test]
    fn jpeg_embed_duplicate_exif_refused() {
        // Two individually well-formed EXIF APP1 blocks: the
        // reader calls that ambiguous, PNG/WebP embed refuse
        // duplicate eXIf/EXIF, but JPEG embed copied both
        // (hidden GPS included) and reported success.
        let one = gray_jpeg(vec![exif_seg(&good_tiff())]);
        assert!(crate::embed_xmp(&one, &title_meta()).is_ok(), "guard");
        let two = gray_jpeg(vec![exif_seg(&good_tiff()), exif_seg(&good_tiff())]);
        assert!(
            crate::embed_xmp(&two, &title_meta()).is_err(),
            "duplicate EXIF embedded"
        );
        assert!(
            crate::hostile::audit_jpeg(&two).has_errors(),
            "duplicate EXIF audit: {:?}",
            crate::hostile::audit_jpeg(&two).codes()
        );
    }

    #[test]
    fn jpeg_embed_garbage_app2_icc_refused() {
        // Embed checked only the APP2 sequence shape, never
        // the assembled profile: arbitrary bytes rode through
        // under an ICC label the colour reader rejects.
        let mut app2 = b"ICC_PROFILE\0".to_vec();
        app2.extend([1, 1]);
        app2.extend(b"SECRET-GPS-51.5,-0.12-not-a-profile");
        let data = gray_jpeg(vec![seg(0xE2, &app2)]);
        assert!(
            crate::embed_xmp(&data, &title_meta()).is_err(),
            "garbage APP2 embedded"
        );
        assert!(crate::color_info(&data).is_none());
        let mut app2 = b"ICC_PROFILE\0".to_vec();
        app2.extend([1, 1]);
        app2.extend(icc_profile_min());
        let good = gray_jpeg(vec![seg(0xE2, &app2)]);
        assert!(crate::embed_xmp(&good, &title_meta()).is_ok(), "guard");
    }

    #[test]
    fn jpeg_embed_irb_junk_without_xmp_not_replaced() {
        // Unparseable IRB returned "dropped" whether or not
        // an XMP resource existed: embed claimed a
        // replacement and silently deleted IPTC resources.
        // Junk with a hidden XMP resource still drops
        // (proof13); junk alone is kept and not a replace.
        let junk = gray_jpeg(vec![app13(b"JUNKJUNK")]);
        let (out, report) = crate::embed_xmp(&junk, &title_meta()).expect("junk embed");
        assert!(!report.replaced_existing, "junk claimed as replaced XMP");
        assert!(
            out.windows(8).any(|w| w == b"JUNKJUNK"),
            "junk APP13 silently deleted"
        );
        let iptc = iptc_dataset(2, 90, b"Paris");
        let mut irb = irb_block(0x0404, &iptc);
        irb.extend(b"JUNKTAIL");
        let data = gray_jpeg(vec![app13(&irb)]);
        let (out, report) = crate::embed_xmp(&data, &title_meta()).expect("iptc+junk embed");
        assert!(!report.replaced_existing);
        assert_eq!(crate::iptc_metadata(&out).city.as_deref(), Some("Paris"));
        // Guard: junk hiding an XMP resource drops + replaced.
        let mut irb = b"JUNK".to_vec();
        irb.extend(irb_block(0x0424, b"<x:xmpmeta>old</x:xmpmeta>"));
        let data = gray_jpeg(vec![app13(&irb)]);
        let (out, report) = crate::embed_xmp(&data, &title_meta()).expect("junk+xmp embed");
        assert!(report.replaced_existing, "hidden XMP not replaced");
        assert!(!out.windows(3).any(|w| w == b"old"), "old XMP kept");
    }

    #[test]
    fn iptc_inside_jpeg_exif_blob_reported() {
        // Tag 33723 inside a JPEG EXIF TIFF blob: PNG/WebP/
        // raw-TIFF readers report it, the JPEG branch only
        // looked at APP13, so a location carrier read clean.
        let mut iim = iptc_dataset(2, 90, b"Paris");
        while iim.len() % 4 != 0 {
            iim.push(0);
        }
        // TIFF: header, IFD0 (1 entry) at 8, payload after.
        let payload_at = 8 + 2 + 12 + 4;
        let mut tiff = b"II*\0".to_vec();
        tiff.extend(8u32.to_le_bytes());
        tiff.extend(tiff_ifd(
            &[(33723, 4, (iim.len() / 4) as u32, payload_at)],
            0,
        ));
        tiff.extend_from_slice(&iim);
        let data = gray_jpeg(vec![exif_seg(&tiff)]);
        assert_eq!(
            crate::iptc_metadata(&data).city.as_deref(),
            Some("Paris"),
            "JPEG EXIF IPTC invisible"
        );
        // APP13 disagreeing with EXIF IPTC is ambiguous.
        let other = iptc_dataset(2, 90, b"London");
        let both = gray_jpeg(vec![exif_seg(&tiff), app13(&irb_block(0x0404, &other))]);
        assert_eq!(
            crate::iptc_metadata(&both).city,
            None,
            "APP13 vs EXIF IPTC first-wins"
        );
    }

    #[test]
    fn tiff_tag_payload_crossing_own_ifd_refused() {
        // tiff_tag_bytes only refused payloads starting
        // inside the IFD; one starting before it and
        // extending through it returned parser geometry as
        // XMP, and the next-IFD pointer was unprotected.
        // IFD0 at 64, one entry (tag 700, 100 bytes at 54):
        // payload 54..154 crosses IFD 64..78 + next ptr.
        let mut data = vec![0u8; 200];
        data[0..4].copy_from_slice(b"II*\0");
        data[4..8].copy_from_slice(&64u32.to_le_bytes());
        data[64..66].copy_from_slice(&1u16.to_le_bytes());
        data[66..68].copy_from_slice(&700u16.to_le_bytes());
        data[68..70].copy_from_slice(&1u16.to_le_bytes());
        data[70..74].copy_from_slice(&100u32.to_le_bytes());
        data[74..78].copy_from_slice(&54u32.to_le_bytes());
        data[54..64].copy_from_slice(b"<x:xmpmeta");
        assert!(
            crate::metadata::extract_xmp(&data).is_none(),
            "payload crossing IFD extracted as XMP"
        );
        // Guard: payload wholly after IFD + next pointer,
        // with image geometry/strip entries present.
        let mut good = vec![0u8; 200];
        good[0..4].copy_from_slice(b"II*\0");
        good[4..8].copy_from_slice(&8u32.to_le_bytes());
        let packet = b"<x:xmpmeta></x:xmpmeta>";
        let packet_at = 8 + 2 + 5 * 12 + 4;
        good[8..10].copy_from_slice(&5u16.to_le_bytes());
        for (i, (tag, ty, n, v)) in [
            (256u16, 4u16, 1u32, 1u32),
            (257, 4, 1, 1),
            (273, 4, 1, packet_at as u32),
            (279, 4, 1, 1),
            (700, 1, packet.len() as u32, packet_at as u32),
        ]
        .iter()
        .enumerate()
        {
            let at = 10 + i * 12;
            good[at..at + 2].copy_from_slice(&tag.to_le_bytes());
            good[at + 2..at + 4].copy_from_slice(&ty.to_le_bytes());
            good[at + 4..at + 8].copy_from_slice(&n.to_le_bytes());
            good[at + 8..at + 12].copy_from_slice(&v.to_le_bytes());
        }
        good[packet_at..packet_at + packet.len()].copy_from_slice(packet);
        assert!(crate::metadata::extract_xmp(&good).is_some(), "guard");
    }

    #[test]
    fn metadata_claims_need_an_image() {
        // Header-only stubs: GPS/title/ICC reported for
        // containers with no frame/scan/IDAT/image chunk,
        // which strip/embed refuse outright.
        let exif = crate::hostile::seed_exif_tiff();
        let jpeg_stub = jpeg(vec![exif_seg(&exif)]);
        assert!(
            crate::parse_exif_fields(&jpeg_stub).is_empty(),
            "EXIF from JPEG stub: {:?}",
            crate::parse_exif_fields(&jpeg_stub)
        );
        let xmp_seg = {
            let mut body = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
            body.extend(crate::hostile::seed_xmp_packet().as_bytes());
            seg(0xE1, &body)
        };
        assert_eq!(
            crate::xmp_metadata(&jpeg(vec![xmp_seg.clone()])).title,
            None,
            "XMP title from JPEG stub"
        );
        assert_eq!(
            crate::xmp_metadata(&gray_jpeg(vec![xmp_seg]))
                .title
                .as_deref(),
            Some("Harbour at dusk"),
            "XMP guard"
        );
        // PNG IHDR + iTXt XMP + IEND, no IDAT.
        let mut itxt = b"XML:com.adobe.xmp\0\0\0\0\0".to_vec();
        itxt.extend(crate::hostile::seed_xmp_packet().as_bytes());
        let mut png_stub = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png_stub.extend(png_ihdr(1, 1, 2));
        png_stub.extend(png_chunk(b"iTXt", &itxt));
        png_stub.extend(png_chunk(b"IEND", &[]));
        assert_eq!(crate::xmp_metadata(&png_stub).title, None, "PNG stub XMP");
        // WebP VP8X + XMP, no image chunk.
        let mut chunks = vp8x(0x04, 1, 1);
        chunks.extend(webp_chunk(
            b"XMP ",
            crate::hostile::seed_xmp_packet().as_bytes(),
        ));
        assert_eq!(
            crate::xmp_metadata(&webp_wrap(chunks)).title,
            None,
            "WebP stub XMP"
        );
        // JPEG APP2 ICC only.
        let mut app2 = b"ICC_PROFILE\0".to_vec();
        app2.extend([1, 1]);
        app2.extend(icc_profile_min());
        assert!(
            crate::color_info(&jpeg(vec![seg(0xE2, &app2)])).is_none(),
            "ICC claim from JPEG stub"
        );
    }

    #[test]
    fn strip_keep_icc_drops_text_and_private_tags() {
        // profile_exact accounts bytes only: a cprt text tag
        // or private tag carrying GPS/photographer text
        // survived a keep-ICC strip verbatim.
        let cprt = {
            let mut b = b"text".to_vec();
            b.extend([0; 4]);
            b.extend(b"GPS 51.5,-0.12 Jane\0");
            b
        };
        let mut tags = icc_base();
        tags.push((b"cprt", cprt));
        let data = icc_jpeg(tags);
        let (out, report) = crate::strip_metadata(&data, false).expect("strip");
        assert!(
            !out.windows(3).any(|w| w == b"GPS"),
            "cprt text survived keep-ICC strip"
        );
        assert!(
            report.removed.iter().any(|r| r.contains("ICC")),
            "ICC drop unreported: {:?}",
            report.removed
        );
        let mut tags = icc_base();
        tags.push((b"priv", b"SECRET-LOCATION-TEXT".to_vec()));
        let (out, _) = crate::strip_metadata(&icc_jpeg(tags), false).expect("strip priv");
        assert!(!out.windows(6).any(|w| w == b"SECRET"), "private tag kept");
        // Guard: colour-only profile is kept.
        let (out, _) = crate::strip_metadata(&icc_jpeg(icc_base()), false).expect("strip guard");
        assert!(crate::color_info(&out).is_some(), "colour ICC dropped");
    }

    #[test]
    fn png_cicp_colour_claim_honoured() {
        // cICP BT.2020/PQ was ignored by the colour reader
        // (implicit sRGB) and dropped by strip as generic
        // ancillary, silently recolouring the clean copy.
        let cicp = png_chunk(b"cICP", &[9, 16, 0, 1]);
        let data = png_with(vec![cicp], vec![]);
        let info = crate::color_info(&data).expect("cICP claim reported");
        assert_eq!(info.conversion, crate::Conversion::NotConverted);
        assert_eq!(info.source, "PNG cICP");
        let (out, _) = crate::strip_metadata(&data, false).expect("strip cICP");
        assert!(
            out.windows(4).any(|w| w == b"cICP"),
            "strip dropped cICP colour claim"
        );
        // sRGB cICP guard: no not-converted claim.
        let srgb = png_with(vec![png_chunk(b"cICP", &[1, 13, 0, 1])], vec![]);
        assert!(
            crate::color_info(&srgb)
                .is_none_or(|i| i.conversion != crate::Conversion::NotConverted),
            "sRGB cICP guard"
        );
    }

    #[test]
    fn icc_mab_parametric_b_curves_convert() {
        // Legal mAB B-curves-only with para curves: curve_len
        // demanded the slice be exactly one curve, but
        // parse_curves passes the remaining tag, so the
        // first of three para curves always failed.
        let para = {
            let mut c = b"para".to_vec();
            c.extend([0; 4]);
            c.extend(0u16.to_be_bytes()); // type 0: gamma only
            c.extend([0; 2]);
            c.extend(65536i32.to_be_bytes()); // gamma 1.0
            c
        };
        let mut body = b"mAB ".to_vec();
        body.extend([0; 4]);
        body.extend([3, 3, 0, 0]);
        body.extend(32u32.to_be_bytes());
        body.extend([0; 16]);
        for _ in 0..3 {
            body.extend_from_slice(&para);
        }
        let data = icc_jpeg(vec![(b"desc", icc_desc("Wide")), (b"A2B0", body)]);
        assert_eq!(
            conversion(&data),
            Some(crate::Conversion::ConvertedToSrgb),
            "para B-curves not converted"
        );
    }

    #[test]
    fn webp_strip_embed_reserved_and_pad_bytes() {
        // VP8X reserved bytes, chunk pad bytes and ANMF
        // reserved flag bits are payload space audit
        // rejects; strip/embed copied them verbatim.
        let mut vp8x_body = vec![0u8; 10];
        vp8x_body[1..4].copy_from_slice(b"GPS");
        vp8x_body[4] = 0;
        let mut chunks = webp_chunk(b"VP8X", &vp8x_body);
        // VP8L body is 5 bytes (odd): pad byte 'S'.
        let mut vp8l = b"VP8L".to_vec();
        vp8l.extend(5u32.to_le_bytes());
        vp8l.extend(vp8l_1x1());
        vp8l.push(b'S');
        chunks.extend(vp8l);
        let data = webp_wrap(chunks);
        for (what, out) in [
            ("strip", crate::strip_metadata(&data, false).map(|r| r.0)),
            ("embed", crate::embed_xmp(&data, &title_meta()).map(|r| r.0)),
        ] {
            let out = out.unwrap_or_else(|e| panic!("{what}: {e}"));
            assert!(
                !out.windows(3).any(|w| w == b"GPS"),
                "{what} kept VP8X reserved bytes"
            );
            assert!(
                !crate::hostile::audit_webp(&out).has_errors(),
                "{what} output audit: {:?}",
                crate::hostile::audit_webp(&out).codes()
            );
        }
        // ANMF reserved flag bits.
        let mut frame = vec![0u8; 16];
        frame[12] = 100;
        frame[15] = 0x04;
        frame.extend(webp_chunk(b"VP8L", &vp8l_1x1()));
        let mut chunks = vp8x(0x02, 1, 1);
        chunks.extend(webp_chunk(b"ANIM", &[0; 6]));
        chunks.extend(webp_chunk(b"ANMF", &frame));
        chunks.extend(anmf(webp_chunk(b"VP8L", &vp8l_1x1())));
        let data = webp_wrap(chunks);
        let (out, _) = crate::strip_metadata(&data, false).expect("strip ANMF");
        assert!(
            !crate::hostile::audit_webp(&out).has_errors(),
            "ANMF reserved bits kept: {:?}",
            crate::hostile::audit_webp(&out).codes()
        );
    }

    #[test]
    fn webp_strip_embed_anim_anmf_pairing() {
        // ANIM without ANMF and ANMF without ANIM are
        // containers audit/decoder reject; strip/embed
        // certified both.
        let mut chunks = vp8x(0x02, 1, 1);
        chunks.extend(webp_chunk(b"ANIM", &[0; 6]));
        chunks.extend(webp_chunk(b"VP8L", &vp8l_1x1()));
        let anim_only = webp_wrap(chunks);
        assert!(
            crate::strip_metadata(&anim_only, false).is_err(),
            "ANIM-only strip"
        );
        assert!(
            crate::embed_xmp(&anim_only, &title_meta()).is_err(),
            "ANIM-only embed"
        );
        let mut chunks = vp8x(0x02, 1, 1);
        chunks.extend(anmf(webp_chunk(b"VP8L", &vp8l_1x1())));
        chunks.extend(anmf(webp_chunk(b"VP8L", &vp8l_1x1())));
        let anmf_only = webp_wrap(chunks);
        assert!(
            crate::strip_metadata(&anmf_only, false).is_err(),
            "ANMF-only strip"
        );
        assert!(
            crate::embed_xmp(&anmf_only, &title_meta()).is_err(),
            "ANMF-only embed"
        );
        // Guards: animated pair and plain still.
        assert!(
            crate::strip_metadata(&anim_webp(vec![]), false).is_ok(),
            "anim guard"
        );
        let still = webp_wrap(webp_chunk(b"VP8L", &vp8l_1x1()));
        assert!(crate::strip_metadata(&still, false).is_ok(), "still guard");
    }

    #[test]
    fn bmp_v5_mbed_profile_overlap_and_header_lies() {
        // MBED extraction checked only offset>=124: the
        // "profile" could be the pixel array itself, with
        // bfReserved/bfSize lies ignored.
        let profile = icc_profile_min();
        let build = |pixel_offset: usize, reserved: u8, size_lie: bool| {
            let mut data = bmp(124, 24, 0, &[0; 8]);
            data.truncate(14 + 124);
            data.extend_from_slice(&profile);
            data.extend([0u8; 8]);
            let total = data.len() as u32;
            data[2..6].copy_from_slice(&(if size_lie { total + 9 } else { total }).to_le_bytes());
            data[6] = reserved;
            data[10..14].copy_from_slice(&(pixel_offset as u32).to_le_bytes());
            data[14 + 56..14 + 60].copy_from_slice(b"MBED");
            data[14 + 112..14 + 116].copy_from_slice(&124u32.to_le_bytes());
            data[14 + 116..14 + 120].copy_from_slice(&(profile.len() as u32).to_le_bytes());
            data
        };
        let good_at = 14 + 124 + profile.len();
        assert!(
            crate::color_info(&build(good_at, 0, false)).is_some(),
            "guard"
        );
        assert!(
            crate::color_info(&build(14 + 124, 0, false)).is_none(),
            "profile overlapping pixels extracted"
        );
        assert!(
            crate::color_info(&build(good_at, 1, false)).is_none(),
            "bfReserved nonzero extracted"
        );
        assert!(
            crate::color_info(&build(good_at, 0, true)).is_none(),
            "bfSize lie extracted"
        );
    }
    #[test]
    fn png_audit_inflates_non_palette_idat() {
        // Only palette IDAT was inflated: garbage image
        // data in an RGB PNG audited clean while strip/
        // embed/decoder refuse it.
        let mut data = vec![137, 80, 78, 71, 13, 10, 26, 10];
        data.extend(png_ihdr(1, 1, 2));
        data.extend(png_chunk(b"IDAT", b"junkjunk"));
        data.extend(png_chunk(b"IEND", &[]));
        assert!(
            crate::hostile::audit_png(&data).has_errors(),
            "garbage IDAT audit: {:?}",
            crate::hostile::audit_png(&data).codes()
        );
        // Truncated zlib (valid header, short rows) too.
        let mut data = vec![137, 80, 78, 71, 13, 10, 26, 10];
        data.extend(png_ihdr(2, 2, 2));
        data.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0])));
        data.extend(png_chunk(b"IEND", &[]));
        assert!(crate::hostile::audit_png(&data).has_errors(), "short rows");
        assert_png_good(&png_with(vec![], vec![]), "IDAT guard");
    }

    #[test]
    fn png_strip_embed_palette_without_plte_refused() {
        // Colour type 3 with no PLTE: audit/decoder refuse,
        // strip/embed certified the PLTE-less output.
        let mut data = vec![137, 80, 78, 71, 13, 10, 26, 10];
        data.extend(png_ihdr(1, 1, 3));
        data.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 0])));
        data.extend(png_chunk(b"IEND", &[]));
        assert!(
            crate::strip_metadata(&data, false).is_err(),
            "strip no PLTE"
        );
        assert!(
            crate::embed_xmp(&data, &title_meta()).is_err(),
            "embed no PLTE"
        );
        let mut good = vec![137, 80, 78, 71, 13, 10, 26, 10];
        good.extend(png_ihdr(1, 1, 3));
        good.extend(png_chunk(b"PLTE", &[0, 0, 0, 255, 255, 255]));
        good.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 0])));
        good.extend(png_chunk(b"IEND", &[]));
        assert!(crate::strip_metadata(&good, false).is_ok(), "guard");
        assert!(crate::embed_xmp(&good, &title_meta()).is_ok(), "guard");
    }

    #[test]
    fn webp_still_alpha_flag_agreement() {
        // Proof19 fixed animated alpha agreement; the still
        // case audited clean both ways (VP8L alpha bit vs
        // VP8X flag, top-level ALPH with flag clear).
        let alpha_vp8l = webp_chunk(b"VP8L", &[0x2F, 0, 0, 0, 0x10]);
        let mut chunks = vp8x(0, 1, 1);
        chunks.extend(alpha_vp8l.clone());
        assert!(
            crate::hostile::audit_webp(&webp_wrap(chunks)).has_errors(),
            "VP8L alpha, flag clear"
        );
        let mut chunks = vp8x(0x10, 1, 1);
        chunks.extend(webp_chunk(b"VP8L", &vp8l_1x1()));
        assert!(
            crate::hostile::audit_webp(&webp_wrap(chunks)).has_errors(),
            "flag set, no alpha"
        );
        let mut chunks = vp8x(0x10, 1, 1);
        chunks.extend(alpha_vp8l);
        assert!(
            !crate::hostile::audit_webp(&webp_wrap(chunks)).has_errors(),
            "alpha guard"
        );
        let mut chunks = vp8x(0, 1, 1);
        chunks.extend(webp_chunk(b"VP8L", &vp8l_1x1()));
        assert!(
            !crate::hostile::audit_webp(&webp_wrap(chunks)).has_errors(),
            "no-alpha guard"
        );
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
    fn gif_image(w: u16, h: u16, min_code: u8, stream: &[u8]) -> Vec<u8> {
        let mut out = vec![0x2C];
        out.extend(0u16.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(w.to_le_bytes());
        out.extend(h.to_le_bytes());
        out.push(0);
        out.push(min_code);
        out.push(stream.len() as u8);
        out.extend_from_slice(stream);
        out.push(0);
        out
    }
    fn gif_wrap(blocks: Vec<Vec<u8>>) -> Vec<u8> {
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

    #[test]
    fn gif_table_size_bits_and_gce_index_byte() {
        // Colour-table size bits are meaningless without
        // their table, and the GCE transparent-index byte
        // is defined only under its flag: nonzero values
        // are smuggled payload in a "clean" file.
        // Clear=4, pixels 0,1, EOI=5 at 3-bit codes... use
        // min code 2: clear 4, 0, 1, eoi 5.
        let stream = gif_lzw_codes(&[(4, 3), (0, 3), (1, 3), (5, 3)]);
        let img = gif_image(2, 1, 2, &stream);
        assert!(
            !crate::hostile::audit_gif(&gif_wrap(vec![img.clone()])).has_errors(),
            "GIF guard: {:?}",
            crate::hostile::audit_gif(&gif_wrap(vec![img.clone()])).codes()
        );
        // Header size bits set, no global table (local one).
        let mut data = b"GIF89a".to_vec();
        data.extend(2u16.to_le_bytes());
        data.extend(1u16.to_le_bytes());
        data.extend([0x07, 0, 0]);
        let mut local = vec![0x2C];
        local.extend(0u16.to_le_bytes());
        local.extend(0u16.to_le_bytes());
        local.extend(2u16.to_le_bytes());
        local.extend(1u16.to_le_bytes());
        local.push(0x80); // LCT present, 2 entries
        local.extend([0, 0, 0, 255, 255, 255]);
        local.push(2);
        local.push(stream.len() as u8);
        local.extend_from_slice(&stream);
        local.push(0);
        data.extend(local);
        data.push(0x3B);
        assert!(
            crate::hostile::audit_gif(&data).has_errors(),
            "GCT size bits without table"
        );
        // Descriptor size bits set, no local table.
        let mut desc = img.clone();
        desc[9] = 0x07;
        assert!(
            crate::hostile::audit_gif(&gif_wrap(vec![desc])).has_errors(),
            "LCT size bits without table"
        );
        // GCE index byte nonzero, transparency flag clear.
        let gce = vec![0x21, 0xF9, 4, 0, 10, 0, 99, 0];
        assert!(
            crate::hostile::audit_gif(&gif_wrap(vec![gce, img.clone()])).has_errors(),
            "GCE index byte without flag"
        );
        let gce = vec![0x21, 0xF9, 4, 1, 10, 0, 1, 0];
        assert!(
            !crate::hostile::audit_gif(&gif_wrap(vec![gce, img])).has_errors(),
            "GCE guard"
        );
    }

    #[test]
    fn bmp_padding_bits_and_clr_important() {
        // Sub-byte row padding bits inside the last used
        // byte (PCX already refuses these) and
        // biClrImportant past colors_used audited clean.
        let bad = bmp(40, 1, 2, &[0x3F, 0, 0, 0]);
        assert!(
            crate::hostile::audit_bmp(&bad).has_errors(),
            "1bpp padding bits: {:?}",
            crate::hostile::audit_bmp(&bad).codes()
        );
        let good = bmp(40, 1, 2, &[0x80, 0, 0, 0]);
        assert!(
            !crate::hostile::audit_bmp(&good).has_errors(),
            "padding guard"
        );
        let mut important = bmp(40, 8, 2, &[0, 1, 0, 0]);
        important[50..54].copy_from_slice(&200u32.to_le_bytes());
        assert!(
            crate::hostile::audit_bmp(&important).has_errors(),
            "clrImportant past colors_used"
        );
        let mut important = bmp(40, 8, 2, &[0, 1, 0, 0]);
        important[50..54].copy_from_slice(&2u32.to_le_bytes());
        assert!(
            !crate::hostile::audit_bmp(&important).has_errors(),
            "clrImportant guard"
        );
    }

    #[test]
    fn bmp_v5_gamma_and_masks_checked() {
        // V4 negative gamma and 52/56 masks under BI_RGB
        // were fixed in proof19; V5 (and V4 masks) carry
        // the same fields unchecked.
        let mut v5 = bmp(124, 24, 0, &[0; 8]);
        v5[14 + 96..14 + 100].copy_from_slice(&(-1i32).to_le_bytes());
        assert!(
            crate::hostile::audit_bmp(&v5).has_errors(),
            "V5 negative gamma"
        );
        let mut v5 = bmp(124, 24, 0, &[0; 8]);
        v5[14 + 40..14 + 44].copy_from_slice(&0x00FF_0000u32.to_le_bytes());
        assert!(
            crate::hostile::audit_bmp(&v5).has_errors(),
            "V5 mask under BI_RGB"
        );
        let mut v4 = bmp(108, 24, 0, &[0; 8]);
        v4[14 + 40..14 + 44].copy_from_slice(&0x00FF_0000u32.to_le_bytes());
        assert!(
            crate::hostile::audit_bmp(&v4).has_errors(),
            "V4 mask under BI_RGB"
        );
        let mut good = bmp(124, 24, 0, &[0; 8]);
        good[14 + 96..14 + 100].copy_from_slice(&0x0002_0000i32.to_le_bytes());
        assert!(!crate::hostile::audit_bmp(&good).has_errors(), "V5 guard");
    }

    #[test]
    fn tiff_inline_padding_zero_count_and_datetime_type() {
        // Inline value-field padding, count-0 tags with a
        // payload in the value field, and DateTime typed
        // non-ASCII all audited clean.
        let pad = tiff(&[(274, 3, 1, 0x5353_0001)]);
        assert!(
            crate::hostile::audit_tiff(&pad).has_errors(),
            "inline padding: {:?}",
            crate::hostile::audit_tiff(&pad).codes()
        );
        let zero = tiff(&[(65000, 1, 0, 0x5243_4553)]);
        assert!(
            crate::hostile::audit_tiff(&zero).has_errors(),
            "zero-count payload"
        );
        let dt = tiff(&[(306, 4, 1, 20261222)]);
        assert!(
            crate::hostile::audit_tiff(&dt).has_errors(),
            "DateTime LONG"
        );
        let good = tiff(&[(274, 3, 1, 1)]);
        assert!(!crate::hostile::audit_tiff(&good).has_errors(), "guard");
    }

    #[test]
    fn jpeg_reserved_markers_and_duplicate_jfif() {
        // Reserved JPGn/EXP markers fell through audit and
        // embed copied them; duplicate JFIF was kept by
        // strip/embed though audit errors.
        for marker in [0xF0u8, 0xDF, 0xF7] {
            let data = gray_jpeg(vec![seg(marker, b"secret")]);
            assert!(
                crate::hostile::audit_jpeg(&data).has_errors(),
                "reserved marker {marker:02X} audit"
            );
            assert!(
                crate::embed_xmp(&data, &title_meta()).is_err(),
                "reserved marker {marker:02X} embed"
            );
        }
        let jfif = seg(0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
        let dup = gray_jpeg(vec![jfif.clone(), jfif]);
        assert!(
            crate::embed_xmp(&dup, &title_meta()).is_err(),
            "dup JFIF embed"
        );
        let (out, _) = crate::strip_metadata(&dup, false).expect("strip dup JFIF");
        assert_eq!(
            out.windows(4).filter(|w| *w == b"JFIF").count(),
            1,
            "strip kept both JFIF headers"
        );
    }

    #[test]
    fn png_embed_strip_colour_chunk_parity() {
        // Embed kept late/unknown/conflicting colour chunks
        // audit errors on; strip+embed kept bad bKGD/tRNS/
        // PLTE shapes.
        let late = png_with(vec![], vec![png_chunk(b"gAMA", &45455u32.to_be_bytes())]);
        assert!(
            crate::embed_xmp(&late, &title_meta()).is_err(),
            "late gAMA embed"
        );
        let unknown = png_with(vec![png_chunk(b"ABCD", b"secret")], vec![]);
        assert!(
            crate::embed_xmp(&unknown, &title_meta()).is_err(),
            "unknown critical embed"
        );
        // cICP + iCCP conflict.
        let mut iccp = b"ICC\0".to_vec();
        iccp.push(0);
        iccp.extend(stored_zlib(&icc_profile_min()));
        let conflict = png_with(
            vec![
                png_chunk(b"cICP", &[9, 16, 0, 1]),
                png_chunk(b"iCCP", &iccp),
            ],
            vec![],
        );
        assert!(
            crate::embed_xmp(&conflict, &title_meta()).is_err(),
            "cICP+iCCP embed"
        );
        // Palette bKGD index past PLTE, empty tRNS.
        let palette = |extra: Vec<Vec<u8>>| {
            let mut data = vec![137, 80, 78, 71, 13, 10, 26, 10];
            data.extend(png_ihdr(1, 1, 3));
            data.extend(png_chunk(b"PLTE", &[0, 0, 0, 255, 255, 255]));
            for c in extra {
                data.extend(c);
            }
            data.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 0])));
            data.extend(png_chunk(b"IEND", &[]));
            data
        };
        for (what, data) in [
            ("bKGD past PLTE", palette(vec![png_chunk(b"bKGD", &[200])])),
            ("empty tRNS", palette(vec![png_chunk(b"tRNS", &[])])),
        ] {
            // Strip drops the malformed chunk (clean output);
            // embed must refuse to certify it.
            let (out, _) = crate::strip_metadata(&data, false).expect("strip cleans");
            assert!(
                !crate::hostile::audit_png(&out).has_errors(),
                "strip {what} output: {:?}",
                crate::hostile::audit_png(&out).codes()
            );
            assert!(
                crate::embed_xmp(&data, &title_meta()).is_err(),
                "embed {what}"
            );
        }
        assert!(
            crate::strip_metadata(&palette(vec![png_chunk(b"bKGD", &[1])]), false).is_ok(),
            "bKGD guard"
        );
        // PLTE in a grayscale image.
        let mut gray = vec![137, 80, 78, 71, 13, 10, 26, 10];
        gray.extend(png_ihdr(1, 1, 0));
        gray.extend(png_chunk(b"PLTE", &[0, 0, 0]));
        gray.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 128])));
        gray.extend(png_chunk(b"IEND", &[]));
        let (out, _) = crate::strip_metadata(&gray, false).expect("strip gray PLTE");
        assert!(
            !crate::hostile::audit_png(&out).has_errors(),
            "gray PLTE strip output"
        );
        assert!(
            crate::embed_xmp(&gray, &title_meta()).is_err(),
            "embed gray PLTE"
        );
    }

    #[test]
    fn recents_c1_control_path_roundtrip() {
        // U+0085 escaped by codepoint as \x85, which the
        // loader decodes as the single byte 0x85: the
        // recent reopened a different (non-UTF8) path.
        let mut r = crate::Recents::default();
        r.record(std::path::PathBuf::from("/photos/a\u{85}.jpg"));
        let back = crate::Recents::from_text(&r.to_text());
        assert_eq!(back.paths, r.paths, "C1 recent round-trip");
        let mut r = crate::Recents::default();
        r.record(std::path::PathBuf::from("/photos/plain.jpg"));
        assert_eq!(crate::Recents::from_text(&r.to_text()).paths, r.paths);
    }

    #[test]
    fn sharpen_nonpositive_sigma_is_identity_everywhere() {
        // Direct apply renders identity (blur sigma<=0),
        // but normalized() clamped sigma to 0.3 and history
        // then actually sharpened.
        let f = crate::filters::Filter::Sharpen {
            amount: 1.0,
            sigma: 0.0,
        };
        assert!(f.is_none(), "sharpen sigma 0 not identity");
        assert_eq!(f.normalized(), crate::filters::Filter::None);
        let f = crate::filters::Filter::Sharpen {
            amount: 1.0,
            sigma: -2.0,
        };
        assert!(f.is_none());
        let f = crate::filters::Filter::Sharpen {
            amount: 1.0,
            sigma: 1.0,
        };
        assert!(!f.is_none(), "sharpen guard");
    }

    #[test]
    fn edit_history_semantic_noop_clears_redo() {
        // A semantic-identity apply updated panel state but
        // left redo armed: redo resurrected the undone edit
        // and discarded the flip state.
        let mut hist = crate::edit::EditHistory::default();
        let mut bright = crate::edit::EditStack::default();
        bright.adj.brightness = 0.5;
        assert!(hist.apply("Brightness", bright));
        assert!(hist.undo().is_some());
        assert!(hist.can_redo());
        let mut flips = crate::edit::EditStack::default();
        flips.quarter_turns = 2;
        flips.flip_h = true;
        flips.flip_v = true;
        assert!(!hist.apply("Flip", flips), "semantic noop recorded");
        assert!(!hist.can_redo(), "redo survived panel-state change");
        assert_eq!(hist.current().quarter_turns, 2);
    }

    #[test]
    fn library_reserved_base_folder_album_name() {
        // A folder named Favorites gets the qualified album
        // name; creating a user album with that exact name
        // succeeded and albums() silently renamed it.
        let mut lib = crate::PhotoLibrary::new();
        lib.insert(crate::library::PhotoEntry::new(
            std::path::PathBuf::from("/pics/Favorites/x.jpg"),
            0,
        ));
        let names: Vec<String> = lib.albums().iter().map(|a| a.name.clone()).collect();
        assert!(
            names.iter().any(|n| n == "Favorites (/pics/Favorites)"),
            "qualified folder album: {names:?}"
        );
        assert!(
            !lib.create_album("Favorites (/pics/Favorites)"),
            "reserved qualified name created"
        );
        assert!(lib.create_album("My Album"), "album guard");
    }

    #[test]
    fn locale_bcp47_extension_and_private_use() {
        // Valid extension/private-use subtags were rejected,
        // and an unparseable LC_ALL is absolute, so a
        // French user with a calendar extension got English.
        assert_eq!(
            crate::i18n::Locale::parse("fr-FR-u-ca-buddhist"),
            Some(crate::i18n::Locale::Fr)
        );
        assert_eq!(
            crate::i18n::Locale::parse("de-DE-x-private"),
            Some(crate::i18n::Locale::De)
        );
        assert_eq!(
            crate::i18n::Locale::parse("es-ES-u-nu-latn"),
            Some(crate::i18n::Locale::Es)
        );
        assert_eq!(
            crate::i18n::Locale::parse("fr-FR-u"),
            None,
            "bare singleton"
        );
        assert_eq!(
            crate::i18n::Locale::parse("fr-FR"),
            Some(crate::i18n::Locale::Fr),
            "guard"
        );
    }

    #[test]
    fn exposure_label_impossible_mean_clipping() {
        // Mean 1 with no clipped blacks / mean 254 with no
        // clipped whites are arithmetically impossible.
        assert_eq!(crate::analysis::exposure_label(1.0, 0.0, 0.0), "unknown");
        assert_eq!(crate::analysis::exposure_label(254.0, 0.0, 0.0), "unknown");
        assert_eq!(crate::analysis::exposure_label(128.0, 0.0, 0.0), "balanced");
        assert_eq!(
            crate::analysis::exposure_label(20.0, 0.5, 0.0),
            "shadows clipped"
        );
    }
}
