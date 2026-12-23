//! Proof/depth round 3: hostile / false-ready depth.
//!
//! Round 1 hardened parsers in isolation, round 2 checked
//! that surfaces agree. Round 3 seeds the shapes those
//! rounds missed: recursion depth as an allocation vector
//! (Photoshop IRB), duplicate singleton metadata resolved
//! first-wins, language alternatives read in file order
//! instead of `x-default`, container feature flags that
//! disagree with the chunks present, APNG chunk-order
//! violations the compositor silently repaired, a TIFF
//! page chain that truncated itself into a page count,
//! and icon/PCX geometry the directory contradicted.
//! Each test here failed against the pre-round-3 code.

#[cfg(test)]
mod tests {
    fn iim(datasets: &[(u8, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (dataset, text) in datasets {
            out.extend([0x1C, 2, *dataset]);
            out.extend_from_slice(&(text.len() as u16).to_be_bytes());
            out.extend_from_slice(text.as_bytes());
        }
        out
    }

    fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]) {
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        let mut crc_input = kind.to_vec();
        crc_input.extend_from_slice(body);
        out.extend_from_slice(&crate::hostile::crc32(&crc_input).to_be_bytes());
    }

    fn webp_wrap(chunks: Vec<u8>) -> Vec<u8> {
        let mut body = b"WEBP".to_vec();
        body.extend_from_slice(&chunks);
        let mut out = b"RIFF".to_vec();
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    fn webp_chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut v = kind.to_vec();
        v.extend_from_slice(&(body.len() as u32).to_le_bytes());
        v.extend_from_slice(body);
        if body.len() % 2 == 1 {
            v.push(0);
        }
        v
    }

    #[test]
    fn iptc_duplicate_singletons_and_bad_date_are_ambiguous() {
        // Two headlines: entry order must not decide which
        // one the viewer reports (the audit already flags
        // the duplicate; the reader took the first).
        let meta = crate::parse_iim(&iim(&[(5, "First"), (5, "Second"), (80, "Remy")]));
        assert_eq!(meta.headline, None, "{meta:?}");
        assert_eq!(meta.byline.as_deref(), Some("Remy"));
        // Identical duplicates are still duplicates.
        let meta = crate::parse_iim(&iim(&[(5, "Same"), (5, "Same")]));
        assert_eq!(meta.headline, None);
        // A non-date in the date dataset is not a date to
        // report verbatim.
        let meta = crate::parse_iim(&iim(&[(55, "99999999")]));
        assert_eq!(meta.date_created, None, "{meta:?}");
        let meta = crate::parse_iim(&iim(&[(55, "20230229")]));
        assert_eq!(meta.date_created, None);
        let meta = crate::parse_iim(&iim(&[(55, "20240229"), (55, "20240229")]));
        assert_eq!(meta.date_created, None, "duplicate date is ambiguous");
    }

    #[test]
    fn photoshop_irb_many_blocks_is_iterative_not_recursive() {
        // 20,000 IPTC resources in one TIFF Photoshop tag:
        // the old duplicate scan recursed once per IPTC
        // block, so a ~240 KiB tag overflowed the stack.
        // Duplicate IPTC is ambiguous -> no IPTC, no crash.
        let mut irb = Vec::new();
        for _ in 0..20_000 {
            irb.extend_from_slice(b"8BIM");
            irb.extend_from_slice(&0x0404u16.to_be_bytes());
            irb.extend([0, 0]); // empty Pascal name, padded
            let payload = iim(&[(5, "x")]);
            irb.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            irb.extend_from_slice(&payload);
            if payload.len() % 2 == 1 {
                irb.push(0);
            }
        }
        // TIFF with a single 34377 (Photoshop IRB) tag.
        let ifd_len = 2 + 12 + 4;
        let payload_at = 8 + ifd_len;
        let mut tiff = b"II".to_vec();
        tiff.extend_from_slice(&42u16.to_le_bytes());
        tiff.extend_from_slice(&8u32.to_le_bytes());
        tiff.extend_from_slice(&1u16.to_le_bytes());
        tiff.extend_from_slice(&34377u16.to_le_bytes());
        tiff.extend_from_slice(&7u16.to_le_bytes()); // UNDEFINED
        tiff.extend_from_slice(&(irb.len() as u32).to_le_bytes());
        tiff.extend_from_slice(&(payload_at as u32).to_le_bytes());
        tiff.extend_from_slice(&0u32.to_le_bytes());
        tiff.extend_from_slice(&irb);
        assert!(crate::iptc_metadata(&tiff).is_empty());
    }

    #[test]
    fn xmp_x_default_cdata_and_duplicate_rating() {
        // Language alternatives: x-default is the title,
        // not whichever language the writer listed first.
        let xml = "<x:xmpmeta><dc:title><rdf:Alt>\
                   <rdf:li xml:lang=\"fr\">Titre</rdf:li>\
                   <rdf:li xml:lang=\"x-default\">Title</rdf:li>\
                   </rdf:Alt></dc:title></x:xmpmeta>";
        assert_eq!(crate::parse_xmp(xml).title.as_deref(), Some("Title"));
        // CDATA text is text, not markup to strip.
        let xml = "<x:xmpmeta><dc:title><rdf:Alt>\
                   <rdf:li xml:lang=\"x-default\"><![CDATA[A < B & C]]></rdf:li>\
                   </rdf:Alt></dc:title></x:xmpmeta>";
        assert_eq!(crate::parse_xmp(xml).title.as_deref(), Some("A < B & C"));
        // Two ratings disagree: neither wins.
        let xml = "<x:xmpmeta><rdf:Description xmp:Rating=\"5\"/>\
                   <rdf:Description xmp:Rating=\"1\"/></x:xmpmeta>";
        assert_eq!(crate::parse_xmp(xml).rating, None);
        let xml = "<x:xmpmeta><rdf:Description xmp:Rating=\"5\">\
                   <xmp:Rating>1</xmp:Rating></rdf:Description></x:xmpmeta>";
        assert_eq!(crate::parse_xmp(xml).rating, None);
        // A comment mentioning a rating is not a rating.
        let xml = "<x:xmpmeta><!-- xmp:Rating=\"5\" -->\
                   <rdf:Description xmp:Rating=\"3\"/></x:xmpmeta>";
        assert_eq!(crate::parse_xmp(xml).rating, Some(3));
    }

    #[test]
    fn webp_metadata_chunks_must_agree_with_vp8x_flags() {
        let exif = crate::hostile::seed_exif_tiff();
        let packet = crate::hostile::seed_xmp_packet();
        let vp8 = webp_chunk(b"VP8 ", &[0x30, 0, 0, 0x9D, 1, 0x2A, 1, 0, 1, 0, 0]);
        // No VP8X at all: EXIF/XMP chunks in a simple WebP
        // are not extended-format metadata.
        let mut chunks = vp8.clone();
        chunks.extend(webp_chunk(b"EXIF", &exif));
        chunks.extend(webp_chunk(b"XMP ", packet.as_bytes()));
        let webp = webp_wrap(chunks);
        assert!(crate::parse_exif_fields(&webp).is_empty());
        assert!(crate::xmp_metadata(&webp).is_empty());
        // VP8X present but flags clear: same disagreement
        // the ICC reader already refused.
        let mut chunks = webp_chunk(b"VP8X", &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        chunks.extend(vp8.clone());
        chunks.extend(webp_chunk(b"EXIF", &exif));
        chunks.extend(webp_chunk(b"XMP ", packet.as_bytes()));
        let webp = webp_wrap(chunks);
        assert!(crate::parse_exif_fields(&webp).is_empty());
        assert!(crate::xmp_metadata(&webp).is_empty());
        // Flags set (EXIF 0x08 | XMP 0x04): both read.
        let mut chunks = webp_chunk(b"VP8X", &[0x0C, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        chunks.extend(vp8);
        chunks.extend(webp_chunk(b"EXIF", &exif));
        chunks.extend(webp_chunk(b"XMP ", packet.as_bytes()));
        let webp = webp_wrap(chunks);
        assert!(!crate::parse_exif_fields(&webp).is_empty());
        assert!(!crate::xmp_metadata(&webp).is_empty());
    }

    #[test]
    fn exif_duplicate_tags_interior_nul_and_absurd_ranges() {
        // IFD0: Make twice (different), Orientation twice,
        // Model with an interior NUL, ExifIFD pointer to an
        // IFD claiming f/1000000 and a 999999 mm focal.
        let make1 = b"FirstCam\0";
        let make2 = b"SecondCam\0";
        let model = b"CC-1\0SMUGGLED";
        // Layout: header 8, IFD0 (5 entries) 8..74,
        // strings, ExifIFD (2 entries), rationals.
        let strings_at = 8 + 2 + 5 * 12 + 4;
        let make2_at = strings_at + make1.len();
        let model_at = make2_at + make2.len();
        let exif_at = model_at + model.len();
        let rationals_at = exif_at + 2 + 2 * 12 + 4;
        let mut t = b"II".to_vec();
        t.extend_from_slice(&42u16.to_le_bytes());
        t.extend_from_slice(&8u32.to_le_bytes());
        t.extend_from_slice(&5u16.to_le_bytes());
        let entry = |t: &mut Vec<u8>, tag: u16, ty: u16, count: u32, field: [u8; 4]| {
            t.extend_from_slice(&tag.to_le_bytes());
            t.extend_from_slice(&ty.to_le_bytes());
            t.extend_from_slice(&count.to_le_bytes());
            t.extend_from_slice(&field);
        };
        entry(
            &mut t,
            0x010F,
            2,
            make1.len() as u32,
            (strings_at as u32).to_le_bytes(),
        );
        entry(
            &mut t,
            0x010F,
            2,
            make2.len() as u32,
            (make2_at as u32).to_le_bytes(),
        );
        entry(
            &mut t,
            0x0110,
            2,
            model.len() as u32,
            (model_at as u32).to_le_bytes(),
        );
        entry(&mut t, 0x0112, 3, 1, [6, 0, 0, 0]);
        entry(&mut t, 0x8769, 4, 1, (exif_at as u32).to_le_bytes());
        t.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(t.len(), strings_at);
        t.extend_from_slice(make1);
        t.extend_from_slice(make2);
        t.extend_from_slice(model);
        assert_eq!(t.len(), exif_at);
        t.extend_from_slice(&2u16.to_le_bytes());
        entry(&mut t, 0x829D, 5, 1, (rationals_at as u32).to_le_bytes());
        entry(
            &mut t,
            0x920A,
            5,
            1,
            ((rationals_at + 8) as u32).to_le_bytes(),
        );
        t.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(t.len(), rationals_at);
        t.extend_from_slice(&1_000_000u32.to_le_bytes());
        t.extend_from_slice(&1u32.to_le_bytes());
        t.extend_from_slice(&999_999u32.to_le_bytes());
        t.extend_from_slice(&1u32.to_le_bytes());

        let fields = crate::parse_exif_fields(&t);
        let get = |k: &str| fields.iter().find(|(l, _)| l == k).map(|(_, v)| v.as_str());
        assert_eq!(get("Camera make"), None, "duplicate Make: {fields:?}");
        // Proof21: an interior NUL with a nonzero tail is
        // audit-invalid ASCII (tiff-bad-ascii-value); the
        // field voids instead of reporting the truncated
        // prefix (supersedes the proof3 truncation pin).
        assert_eq!(get("Camera model"), None, "interior NUL voids the field");
        assert_eq!(get("Aperture"), None, "f/1000000 is not an aperture");
        assert_eq!(get("Focal length"), None, "999999 mm is not a focal length");

        // Duplicate orientation: neither value wins.
        let mut dup = b"II".to_vec();
        dup.extend_from_slice(&42u16.to_le_bytes());
        dup.extend_from_slice(&8u32.to_le_bytes());
        dup.extend_from_slice(&2u16.to_le_bytes());
        entry(&mut dup, 0x0112, 3, 1, [6, 0, 0, 0]);
        entry(&mut dup, 0x0112, 3, 1, [3, 0, 0, 0]);
        dup.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(crate::parse_orientation(&dup), None);
    }

    #[test]
    fn apng_chunk_order_violations_are_not_animations() {
        let seed = crate::hostile::seed_apng();
        assert!(crate::decode_animation(&seed).is_some());
        // Split the seed into chunks so cases can re-order.
        let mut chunks: Vec<Vec<u8>> = Vec::new();
        let mut pos = 8usize;
        while pos + 8 <= seed.len() {
            let len = u32::from_be_bytes(seed[pos..pos + 4].try_into().unwrap()) as usize;
            chunks.push(seed[pos..pos + 12 + len].to_vec());
            pos += 12 + len;
        }
        let kinds: Vec<&[u8]> = chunks.iter().map(|c| &c[4..8]).collect();
        assert_eq!(
            kinds,
            [b"IHDR", b"acTL", b"fcTL", b"IDAT", b"fcTL", b"fdAT", b"IEND"]
        );
        let join = |parts: &[Vec<u8>]| {
            let mut out = seed[..8].to_vec();
            for p in parts {
                out.extend_from_slice(p);
            }
            out
        };
        let text = {
            let mut v = Vec::new();
            png_chunk(&mut v, b"tEXt", b"k\0v");
            v
        };
        // IHDR not first (acTL before IHDR).
        let mut parts = vec![chunks[1].clone(), chunks[0].clone()];
        parts.extend_from_slice(&chunks[2..]);
        assert!(
            crate::decode_animation(&join(&parts)).is_none(),
            "acTL before IHDR"
        );
        // Ancillary chunk between IDAT and the next fcTL is
        // fine; between two IDATs it breaks consecutiveness.
        // Split the IDAT payload in two around a tEXt.
        let idat_body = &chunks[3][8..chunks[3].len() - 4];
        let half = idat_body.len() / 2;
        let mut idat1 = Vec::new();
        png_chunk(&mut idat1, b"IDAT", &idat_body[..half]);
        let mut idat2 = Vec::new();
        png_chunk(&mut idat2, b"IDAT", &idat_body[half..]);
        let parts = vec![
            chunks[0].clone(),
            chunks[1].clone(),
            chunks[2].clone(),
            idat1.clone(),
            text.clone(),
            idat2.clone(),
            chunks[4].clone(),
            chunks[5].clone(),
            chunks[6].clone(),
        ];
        assert!(
            crate::decode_animation(&join(&parts)).is_none(),
            "non-consecutive IDAT"
        );
        // Consecutive split IDAT still animates.
        let parts = vec![
            chunks[0].clone(),
            chunks[1].clone(),
            chunks[2].clone(),
            idat1,
            idat2,
            chunks[4].clone(),
            chunks[5].clone(),
            chunks[6].clone(),
        ];
        assert!(crate::decode_animation(&join(&parts)).is_some());
        // Unknown critical chunk before IDAT.
        let mut unknown = Vec::new();
        png_chunk(&mut unknown, b"ABCD", b"junk");
        let mut parts = vec![chunks[0].clone(), unknown];
        parts.extend_from_slice(&chunks[1..]);
        assert!(
            crate::decode_animation(&join(&parts)).is_none(),
            "unknown critical chunk"
        );
    }

    #[test]
    fn tiff_page_chain_must_not_truncate_itself_into_a_count() {
        let seed = crate::hostile::seed_tiff();
        assert_eq!(crate::tiff_info(&seed).unwrap().pages, 1);
        // Next-IFD pointer past EOF: the chain is corrupt,
        // not a one-page file.
        let mut bad = seed.clone();
        let next_at = 8 + 2 + 9 * 12;
        bad[next_at..next_at + 4].copy_from_slice(&999_999u32.to_le_bytes());
        assert!(
            crate::tiff_info(&bad).is_err(),
            "{:?}",
            crate::tiff_info(&bad)
        );
        assert!(crate::decode_tiff(&bad).is_err());
        // Next-IFD pointer into the header.
        let mut bad = seed.clone();
        bad[next_at..next_at + 4].copy_from_slice(&4u32.to_le_bytes());
        assert!(crate::tiff_info(&bad).is_err());
        // IFD missing its next-IFD field entirely: entries
        // fit, the pointer does not. Truncate a copy whose
        // strip precedes... seed layout is IFD, bits, strip;
        // build the truncated-IFD shape directly instead:
        // header + count 0 and nothing else.
        let mut trunc = b"II".to_vec();
        trunc.extend_from_slice(&42u16.to_le_bytes());
        trunc.extend_from_slice(&8u32.to_le_bytes());
        trunc.extend_from_slice(&0u16.to_le_bytes());
        assert!(crate::tiff_info(&trunc).is_err());
    }

    #[test]
    fn ico_directory_contradictions_and_trailing_bytes() {
        // One valid 1x1 32bpp entry (from the formats
        // fixtures' shape) plus appended junk.
        let mut dib = Vec::new();
        dib.extend_from_slice(&40u32.to_le_bytes());
        dib.extend_from_slice(&1i32.to_le_bytes());
        dib.extend_from_slice(&2i32.to_le_bytes()); // XOR+AND height
        dib.extend_from_slice(&1u16.to_le_bytes());
        dib.extend_from_slice(&32u16.to_le_bytes());
        dib.extend_from_slice(&[0u8; 24]);
        dib.extend_from_slice(&[0, 0, 255, 255]); // BGRA red
        dib.extend_from_slice(&[0u8; 4]); // AND mask row
        let mut ico = vec![0, 0, 1, 0, 1, 0, 1, 1, 0, 0];
        ico.extend_from_slice(&1u16.to_le_bytes());
        ico.extend_from_slice(&32u16.to_le_bytes());
        ico.extend_from_slice(&(dib.len() as u32).to_le_bytes());
        ico.extend_from_slice(&22u32.to_le_bytes());
        ico.extend_from_slice(&dib);
        assert!(crate::decode_ico(&ico).is_ok());
        let mut appended = ico.clone();
        appended.extend_from_slice(b"smuggled");
        assert!(crate::decode_ico(&appended).is_err(), "trailing bytes");
        // A second entry pointing past EOF is corrupt even
        // though the first entry decodes: the directory
        // describes the file, not just the chosen entry.
        let mut two = vec![0, 0, 1, 0, 2, 0];
        two.extend_from_slice(&ico[6..22]);
        let mut bad_entry = ico[6..22].to_vec();
        bad_entry[12..16].copy_from_slice(&999_999u32.to_le_bytes());
        two.extend_from_slice(&bad_entry);
        // Fix the first entry's offset for the larger dir.
        two[18..22].copy_from_slice(&38u32.to_le_bytes());
        two.extend_from_slice(&dib);
        assert!(crate::decode_ico(&two).is_err(), "entry past EOF");
        // CUR hotspot outside the icon.
        let mut cur = ico.clone();
        cur[2] = 2; // CUR
        cur[10..12].copy_from_slice(&5u16.to_le_bytes()); // hotspot x
        cur[12..14].copy_from_slice(&0u16.to_le_bytes()); // hotspot y
        assert!(crate::decode_ico(&cur).is_err(), "hotspot outside");
    }

    #[test]
    fn pcx_version_and_grayscale_contradictions() {
        // Valid 2x1 grayscale 8bpp version 5.
        let mut gray = vec![0u8; 128];
        gray[0] = 0x0A;
        gray[12] = 72; // hdpi (proof16: zero DPI refused)
        gray[14] = 72; // vdpi
        gray[1] = 5;
        gray[2] = 1;
        gray[3] = 8;
        gray[8] = 1;
        gray[65] = 1;
        gray[66] = 2;
        gray[68] = 2;
        gray.extend([10, 0xC1, 200]);
        assert!(crate::decode_pcx(&gray).is_ok());
        // Version 1 was never a PCX version.
        let mut v1 = gray.clone();
        v1[1] = 1;
        assert!(!crate::is_pcx(&v1));
        assert!(crate::decode_pcx(&v1).is_err());
        // Grayscale palette-info on a planar-RGB file.
        let mut planar = vec![0u8; 128];
        planar[0] = 0x0A;
        planar[12] = 72; // hdpi (proof16: zero DPI refused)
        planar[14] = 72; // vdpi
        planar[1] = 5;
        planar[2] = 1;
        planar[3] = 8;
        planar[65] = 3;
        planar[66] = 2;
        planar[68] = 2; // grayscale
        planar.extend([0xC2, 255, 0xC2, 0, 0xC2, 0]);
        assert!(crate::decode_pcx(&planar).is_err());
        // Non-zero filler in the reserved tail of the header.
        let mut filler = gray.clone();
        filler[100] = 0xFF;
        assert!(crate::decode_pcx(&filler).is_err());
    }

    #[test]
    fn jpeg_metadata_after_eoi_is_ambiguous_not_invisible() {
        // Header XMP + a second XMP appended after EOI:
        // readers reported the header packet as if the
        // appended one did not exist.
        let img = crate::synthetic_photo(1, 8, 8);
        let mut jpeg = crate::encode_jpeg(&img, 85);
        let packet = crate::hostile::seed_xmp_packet();
        let mut payload = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
        payload.extend_from_slice(packet.as_bytes());
        let mut seg = vec![0xFF, 0xE1];
        seg.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
        seg.extend_from_slice(&payload);
        jpeg.splice(2..2, seg.iter().copied());
        assert!(!crate::xmp_metadata(&jpeg).is_empty());
        let mut appended = jpeg.clone();
        appended.extend_from_slice(&seg);
        assert!(
            crate::xmp_metadata(&appended).is_empty(),
            "appended XMP after EOI must not be invisible"
        );
        // Plain trailing junk likewise voids the claim.
        let mut junk = jpeg;
        junk.extend_from_slice(b"junk");
        assert!(crate::xmp_metadata(&junk).is_empty());
    }

    #[test]
    fn qoi_linear_claim_requires_a_qoi_header() {
        // "qoif" + a colorspace byte is not a linear image.
        let mut stub = b"qoif".to_vec();
        stub.extend([0u8; 9]);
        stub.push(1); // colorspace at offset 13
        assert!(crate::color_info(&stub).is_none());
        // Zero dimensions with a full-length header.
        let mut zero = b"qoif".to_vec();
        zero.extend_from_slice(&0u32.to_be_bytes());
        zero.extend_from_slice(&0u32.to_be_bytes());
        zero.extend([3, 1]);
        zero.extend([0, 0, 0, 0, 0, 0, 0, 1]);
        assert!(crate::color_info(&zero).is_none());
    }
}
