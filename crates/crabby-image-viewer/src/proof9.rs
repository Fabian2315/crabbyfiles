//! Proof/depth round 9: hostile / false-ready depth.
//!
//! Round 9 seeds the seams earlier rounds left: iCCP name /
//! post-zlib-tail and multi-chunk JPEG ICC strip smuggling,
//! embed leaving old XMP in noncanonical carriers, readers
//! blind to duplicate XMP carriers and to IPTC inside PNG /
//! WebP EXIF blobs, XMP namespace rebinding with whitespace
//! around `=` and `>` inside attribute values, EXIF reported
//! from truncated JPEGs and from offsets into the TIFF
//! header, strip keeping late colour chunks its reader
//! voids, embed certifying ambiguous containers, mixed
//! VP8+VP8L WebP and VP8L alpha-flag disagreement, ICC
//! sRGB passthrough past an unparseable A2B0 / CMYK space,
//! parametric-TRC breakpoint discontinuity, XMP build
//! whitespace dishonesty, audit/decoder disagreement
//! (QOI/BMP), PCX/ICO reserved fields, WebP animation
//! reserved flags, forged player state, unicode search
//! casefolding, POSIX locale modifiers, duplicate prefs
//! keys, forged analysis reports, format-name magic
//! minimums, and non-finite convolution kernels. Each test
//! failed against the pre-round-9 code unless noted as a
//! guard.

#[cfg(test)]
mod tests {
    use render::Image;

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len().max(1)).any(|w| w == needle)
    }

    fn jpeg_seg(marker: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0xFF, marker];
        out.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn jpeg(extra: Vec<u8>) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        out.extend(extra);
        // Proof15: strip/embed require defined tables.
        out.extend(jpeg_seg(0xDB, &{
            let mut b = vec![0u8];
            b.extend([16u8; 64]);
            b
        }));
        out.extend(jpeg_seg(0xC4, &{
            let mut b = vec![0u8, 1];
            b.extend([0u8; 15]);
            b.push(0);
            b
        }));
        out.extend(jpeg_seg(0xC4, &{
            let mut b = vec![0x10u8, 1];
            b.extend([0u8; 15]);
            b.push(0);
            b
        }));
        out.extend(jpeg_seg(0xC0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0]));
        out.extend(jpeg_seg(0xDA, &[1, 1, 0, 0, 63, 0]));
        out.extend_from_slice(&[0x11, 0x22, 0xFF, 0xD9]);
        out
    }

    fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = (data.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let mut crc_input = kind.to_vec();
        crc_input.extend_from_slice(data);
        out.extend_from_slice(&crate::hostile::crc32(&crc_input).to_be_bytes());
        out
    }

    const PNG_IDAT_1PX: &[u8] = &[
        0x78, 0x01, 0x01, 0x04, 0x00, 0xFB, 0xFF, 0, 255, 0, 0, 0x03, 0x01, 0x01, 0x00,
    ];

    fn png(extra: Vec<u8>) -> Vec<u8> {
        let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
        out.extend(png_chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
        out.extend(extra);
        out.extend(png_chunk(b"IDAT", PNG_IDAT_1PX));
        out.extend(png_chunk(b"IEND", &[]));
        out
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

    fn webp_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = kind.to_vec();
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(0);
        }
        out
    }

    fn webp(chunks: Vec<u8>) -> Vec<u8> {
        let mut out = b"RIFF".to_vec();
        out.extend_from_slice(&((4 + chunks.len()) as u32).to_le_bytes());
        out.extend_from_slice(b"WEBP");
        out.extend(chunks);
        out
    }

    fn vp8x(flags: u8) -> Vec<u8> {
        let mut body = vec![flags, 0, 0, 0];
        body.extend_from_slice(&[0; 6]); // 1x1 canvas
        webp_chunk(b"VP8X", &body)
    }

    // ------------------------------------------------------ ICC fixtures

    fn s15(v: f64) -> [u8; 4] {
        ((v * 65536.0).round() as i32).to_be_bytes()
    }

    fn icc_profile(space: &[u8; 4], tags: Vec<(&[u8; 4], Vec<u8>)>) -> Vec<u8> {
        let mut out = vec![0u8; 128];
        out[12..16].copy_from_slice(b"mntr");
        out[16..20].copy_from_slice(space);
        out[20..24].copy_from_slice(b"XYZ ");
        out[36..40].copy_from_slice(b"acsp");
        out.extend_from_slice(&(tags.len() as u32).to_be_bytes());
        let mut offset = 132 + tags.len() * 12;
        let mut body = Vec::new();
        for (sig, data) in &tags {
            out.extend_from_slice(*sig);
            out.extend_from_slice(&(offset as u32).to_be_bytes());
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            body.extend_from_slice(data);
            let pad = (4 - data.len() % 4) % 4;
            body.extend(vec![0u8; pad]);
            offset += data.len() + pad;
        }
        out.extend(body);
        let size = out.len() as u32;
        out[0..4].copy_from_slice(&size.to_be_bytes());
        out
    }

    fn desc_tag(text: &[u8]) -> Vec<u8> {
        let mut out = b"desc".to_vec();
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(text.len() as u32).to_be_bytes());
        out.extend_from_slice(text);
        out
    }

    fn xyz_tag(xyz: [f64; 3]) -> Vec<u8> {
        let mut out = b"XYZ ".to_vec();
        out.extend_from_slice(&[0; 4]);
        for v in xyz {
            out.extend_from_slice(&s15(v));
        }
        out
    }

    fn para_tag(params: [f64; 7]) -> Vec<u8> {
        let mut out = b"para".to_vec();
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&[0; 2]);
        for v in params {
            out.extend_from_slice(&s15(v));
        }
        out
    }

    fn plain_profile() -> Vec<u8> {
        icc_profile(
            b"RGB ",
            vec![
                (b"desc", desc_tag(b"Plain\0")),
                (b"wtpt", xyz_tag([0.9642, 1.0, 0.8249])),
            ],
        )
    }

    // ------------------------------------------------------ iCCP / JPEG ICC strip

    #[test]
    fn png_iccp_name_and_zlib_tail_smuggle() {
        // The profile name is capped at 79 printable Latin-1
        // chars by the PNG spec and the zlib stream must end
        // exactly: a 5 KB "name" and bytes after the Adler
        // are payload a privacy strip carried through inside
        // a kept iCCP, and extract_icc ignored the tail.
        let profile = plain_profile();
        let mut body = vec![b'N'; 200];
        body.extend_from_slice(b"SECRET-NAME");
        body.push(0);
        body.push(0);
        body.extend(stored_zlib(&profile));
        body.extend_from_slice(b"SECRET-TAIL");
        let data = png(png_chunk(b"iCCP", &body));
        let (out, report) = crate::strip_metadata(&data, false).unwrap();
        assert!(!contains(&out, b"SECRET-NAME"), "iCCP name survived strip");
        assert!(!contains(&out, b"SECRET-TAIL"), "iCCP tail survived strip");
        assert!(!report.removed.is_empty(), "strip reported nothing removed");
        assert!(
            crate::color::extract_icc(&data).is_none(),
            "extract_icc accepted smuggled iCCP"
        );
        // Guard: a spec-shaped iCCP is kept and read.
        let mut body = b"Plain\0\0".to_vec();
        body.extend(stored_zlib(&profile));
        let data = png(png_chunk(b"iCCP", &body));
        let (out, _) = crate::strip_metadata(&data, false).unwrap();
        assert!(contains(&out, b"iCCP"), "valid iCCP dropped by strip");
        assert!(crate::color::extract_icc(&data).is_some());
    }

    #[test]
    fn jpeg_multichunk_icc_strip_validates_set() {
        // Exact-profile validation only applied to
        // single-chunk ICC: any multi-chunk set with sane
        // seq/total bytes was kept verbatim, secrets and
        // all, while the reader rejected the assembly.
        let secret = |seq: u8, total: u8, text: &[u8]| {
            let mut payload = b"ICC_PROFILE\0".to_vec();
            payload.extend_from_slice(&[seq, total]);
            payload.extend_from_slice(text);
            jpeg_seg(0xE2, &payload)
        };
        for extra in [
            [secret(1, 2, b"SECRET-A"), secret(2, 2, b"SECRET-B")].concat(),
            secret(1, 2, b"SECRET-LONE"),
            [secret(1, 2, b"SECRET-A"), secret(1, 2, b"SECRET-B")].concat(),
            [secret(1, 2, b"SECRET-A"), secret(2, 3, b"SECRET-B")].concat(),
        ] {
            let (out, report) = crate::strip_metadata(&jpeg(extra), false).unwrap();
            assert!(!contains(&out, b"SECRET"), "multi-chunk ICC secret kept");
            assert!(!report.removed.is_empty(), "strip reported nothing");
        }
        // Guard: a genuine two-chunk profile is kept whole.
        let profile = plain_profile();
        let half = profile.len() / 2;
        let extra = [
            secret(1, 2, &profile[..half]),
            secret(2, 2, &profile[half..]),
        ]
        .concat();
        let data = jpeg(extra);
        let (out, _) = crate::strip_metadata(&data, false).unwrap();
        assert!(contains(&out, b"ICC_PROFILE"), "valid chunked ICC dropped");
        assert!(crate::color::extract_icc(&data).is_some());
    }

    // ------------------------------------------------------ embed old-XMP carriers

    fn irb_block(id: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = b"8BIM".to_vec();
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&[0, 0]); // empty Pascal name, padded even
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        if payload.len() % 2 == 1 {
            out.push(0);
        }
        out
    }

    #[test]
    fn embed_removes_noncanonical_old_xmp_carriers() {
        // Embed required the exact NUL-terminated XMP
        // namespace and the exact `Photoshop 3.0\0` header:
        // a no-NUL APP1 and an `Adobe_Photoshop2.5:` APP13
        // carrying IRB 0x0424 XMP survived beside the new
        // packet, unreported. Strip already removed the
        // no-NUL APP1 as XMP; embed disagreed.
        let meta = crate::XmpMetadata {
            title: Some("New".into()),
            ..Default::default()
        };
        let mut app1 = b"http://ns.adobe.com/xap/1.0/".to_vec();
        app1.extend_from_slice(b"<x:xmpmeta>SECRET-NONUL</x:xmpmeta>");
        let mut app13 = b"Adobe_Photoshop2.5:".to_vec();
        app13.extend(irb_block(0x0424, b"<x:xmpmeta>SECRET-25</x:xmpmeta>"));
        let mut extra = jpeg_seg(0xE1, &app1);
        extra.extend(jpeg_seg(0xED, &app13));
        let (out, report) = crate::embed_xmp(&jpeg(extra), &meta).unwrap();
        assert!(!contains(&out, b"SECRET-NONUL"), "no-NUL old XMP kept");
        assert!(!contains(&out, b"SECRET-25"), "Photoshop2.5 old XMP kept");
        assert!(report.replaced_existing, "replacement not reported");
        assert_eq!(crate::xmp_metadata(&out).title.as_deref(), Some("New"));
        // Strip removes the Photoshop2.5 carrier too.
        let mut app13 = b"Adobe_Photoshop2.5:".to_vec();
        app13.extend(irb_block(0x0404, b"\x1c\x02\x05\x00\x04SECRET"));
        let (out, _) = crate::strip_metadata(&jpeg(jpeg_seg(0xED, &app13)), false).unwrap();
        assert!(!contains(&out, b"SECRET"), "Photoshop2.5 survived strip");
    }

    // ------------------------------------------------------ XMP reader

    #[test]
    fn xmp_namespace_rebind_whitespace_around_equals() {
        // `xmlns:dc = "urn:evil"` is valid XML; the
        // rebinding check searched for the literal
        // `xmlns:dc=` and reported the rebound title as
        // Dublin Core.
        for xml in [
            "<x xmlns:dc = \"urn:evil\"><dc:title>Fake</dc:title></x>",
            "<x xmlns:dc\t=\n'urn:evil'><dc:title>Fake</dc:title></x>",
            "<x xmlns:xmp = \"urn:evil\" xmp:Rating=\"5\"></x>",
        ] {
            let m = crate::parse_xmp(xml);
            assert!(m.title.is_none(), "rebound dc title accepted: {xml}");
            assert!(m.rating.is_none(), "rebound xmp rating accepted: {xml}");
        }
        // Guard: the real namespace, spaced, still parses.
        let m = crate::parse_xmp(
            "<x xmlns:dc = \"http://purl.org/dc/elements/1.1/\"><dc:title>Real</dc:title></x>",
        );
        assert_eq!(m.title.as_deref(), Some("Real"));
    }

    #[test]
    fn xmp_attribute_value_gt_not_body() {
        // Tag-end scans were quote-unaware: a `>` inside an
        // attribute value started the element body
        // mid-attribute, fabricating `b">Real` titles.
        let m = crate::parse_xmp(
            "<x:xmpmeta><dc:title note=\"a>b\">Real</dc:title>\
             <dc:subject><rdf:Bag><rdf:li note='a>b'>keyword</rdf:li></rdf:Bag></dc:subject>\
             </x:xmpmeta>",
        );
        assert_eq!(m.title.as_deref(), Some("Real"));
        assert_eq!(m.keywords, vec!["keyword".to_string()]);
    }

    #[test]
    fn xmp_duplicate_carriers_are_ambiguous() {
        // Same-carrier duplicates already void the packet;
        // a second packet in a different carrier (PNG tEXt
        // beside iTXt, JPEG IRB 0x0424 beside APP1) was
        // invisible and the first title reported as the
        // unambiguous story, though embed removes both.
        let packet = |t: &str| format!("<x:xmpmeta><dc:title>{t}</dc:title></x:xmpmeta>");
        let mut itxt = b"XML:com.adobe.xmp\0\0\0\0\0".to_vec();
        itxt.extend_from_slice(packet("New").as_bytes());
        let mut text = b"XML:com.adobe.xmp\0".to_vec();
        text.extend_from_slice(packet("Old").as_bytes());
        let mut extra = png_chunk(b"iTXt", &itxt);
        extra.extend(png_chunk(b"tEXt", &text));
        assert!(
            crate::xmp_metadata(&png(extra)).title.is_none(),
            "PNG iTXt+tEXt XMP not ambiguous"
        );
        let mut app1 = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
        app1.extend_from_slice(packet("New").as_bytes());
        let mut app13 = b"Photoshop 3.0\0".to_vec();
        app13.extend(irb_block(0x0424, packet("Old").as_bytes()));
        let mut extra = jpeg_seg(0xE1, &app1);
        extra.extend(jpeg_seg(0xED, &app13));
        assert!(
            crate::xmp_metadata(&jpeg(extra)).title.is_none(),
            "JPEG APP1+IRB XMP not ambiguous"
        );
        // Guard: a lone tEXt packet still reads.
        let mut text = b"XML:com.adobe.xmp\0".to_vec();
        text.extend_from_slice(packet("Solo").as_bytes());
        assert_eq!(
            crate::xmp_metadata(&png(png_chunk(b"tEXt", &text)))
                .title
                .as_deref(),
            Some("Solo")
        );
    }

    #[test]
    fn jpeg_app1_xmp_ambiguous_with_duplicate_or_malformed_irb_xmp() {
        // Cross-review (PR #876): the APP13 check asked
        // `photoshop_irb_resource(..).is_some()`, but that
        // helper returns None on duplicate 0x0424 resources
        // and on malformed/truncated IRB tails — so APP1
        // XMP beside two IRB packets (or one plus a garbage
        // tail) read as unambiguous while embed removes
        // both. Presence must be tri-state: absent / one /
        // duplicate-or-malformed, and anything but absent
        // voids the APP1 packet.
        let packet = |t: &str| format!("<x:xmpmeta><dc:title>{t}</dc:title></x:xmpmeta>");
        let app1 = || {
            let mut p = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
            p.extend_from_slice(packet("New").as_bytes());
            jpeg_seg(0xE1, &p)
        };
        // Duplicate 0x0424 resources in one APP13.
        let mut app13 = b"Photoshop 3.0\0".to_vec();
        app13.extend(irb_block(0x0424, packet("Old").as_bytes()));
        app13.extend(irb_block(0x0424, packet("Older").as_bytes()));
        let mut extra = app1();
        extra.extend(jpeg_seg(0xED, &app13));
        assert!(
            crate::xmp_metadata(&jpeg(extra)).title.is_none(),
            "duplicate IRB 0x0424 beside APP1 not ambiguous"
        );
        // One 0x0424 plus a malformed tail (legacy header).
        let mut app13 = b"Adobe_Photoshop2.5:".to_vec();
        app13.extend(irb_block(0x0424, packet("Old").as_bytes()));
        app13.extend_from_slice(b"GARBAGE-TAIL");
        let mut extra = app1();
        extra.extend(jpeg_seg(0xED, &app13));
        assert!(
            crate::xmp_metadata(&jpeg(extra)).title.is_none(),
            "IRB 0x0424 with malformed tail beside APP1 not ambiguous"
        );
        // Malformed IRB with no readable 0x0424: absence
        // cannot be proven, so it voids too.
        let mut app13 = b"Photoshop 3.0\0".to_vec();
        app13.extend_from_slice(b"GARBAGE-TAIL");
        let mut extra = app1();
        extra.extend(jpeg_seg(0xED, &app13));
        assert!(
            crate::xmp_metadata(&jpeg(extra)).title.is_none(),
            "malformed IRB beside APP1 not ambiguous"
        );
        // Guard: a well-formed APP13 carrying only IPTC
        // (0x0404) leaves the APP1 packet unambiguous.
        let mut app13 = b"Photoshop 3.0\0".to_vec();
        app13.extend(irb_block(0x0404, b"\x1c\x02\x05\x00\x04Name"));
        let mut extra = app1();
        extra.extend(jpeg_seg(0xED, &app13));
        assert_eq!(
            crate::xmp_metadata(&jpeg(extra)).title.as_deref(),
            Some("New"),
            "IPTC-only APP13 voided APP1 XMP"
        );
    }

    #[test]
    fn jpeg_icc_stub_segment_does_not_ride_along() {
        // Cross-review (PR #876), same class: strip
        // collected ICC chunks only at seg.len() >= 14 but
        // kept any ICC_PROFILE segment when the collected
        // set was valid, so a 12-13-byte stub (no seq/total
        // pair) rode along in the "clean" copy. The reader
        // voids the whole set on a stub. Proof23 landing
        // refined strip: the stub itself is dropped as
        // malformed and the valid set is kept (dropping the
        // good profile too was the overreach); this test
        // pins that contract -- exactly one ICC segment,
        // the valid one, survives.
        let profile = plain_profile();
        let mut valid = b"ICC_PROFILE\0".to_vec();
        valid.extend_from_slice(&[1, 1]);
        valid.extend_from_slice(&profile);
        for stub in [b"ICC_PROFILE\0".to_vec(), b"ICC_PROFILE\0S".to_vec()] {
            let mut extra = jpeg_seg(0xE2, &valid);
            extra.extend(jpeg_seg(0xE2, &stub));
            let data = jpeg(extra);
            assert!(
                crate::color::extract_icc(&data).is_none(),
                "reader accepted ICC set with stub"
            );
            let (out, report) = crate::strip_metadata(&data, false).unwrap();
            assert_eq!(
                out.windows(b"ICC_PROFILE".len())
                    .filter(|w| *w == b"ICC_PROFILE")
                    .count(),
                1,
                "ICC stub ({} bytes) rode along beside the valid set",
                stub.len()
            );
            assert!(
                report.removed.iter().any(|r| r.contains("ICC")),
                "strip did not report the dropped stub: {:?}",
                report.removed
            );
        }
        // Guard: the valid profile alone is still kept.
        let (out, _) = crate::strip_metadata(&jpeg(jpeg_seg(0xE2, &valid)), false).unwrap();
        assert!(contains(&out, b"ICC_PROFILE"), "valid ICC dropped");
    }

    #[test]
    fn build_xmp_whitespace_honesty() {
        // Duplicate detection ran pre-normalization and
        // whitespace-only fields vanished silently: embed
        // reported success for a packet whose re-read
        // differed from what was asked to write.
        let dup = crate::XmpMetadata {
            keywords: vec!["a  b".into(), "a b".into()],
            ..Default::default()
        };
        assert!(
            crate::build_xmp_packet(&dup).is_err(),
            "normalized dup kept"
        );
        let blank_title = crate::XmpMetadata {
            title: Some("   ".into()),
            rating: Some(4),
            ..Default::default()
        };
        assert!(
            crate::build_xmp_packet(&blank_title).is_err(),
            "whitespace-only title silently dropped"
        );
        let empty_kw = crate::XmpMetadata {
            keywords: vec!["".into(), "coast".into()],
            ..Default::default()
        };
        assert!(
            crate::build_xmp_packet(&empty_kw).is_err(),
            "empty keyword silently dropped"
        );
        // Guard: ordinary fields round-trip.
        let ok = crate::XmpMetadata {
            title: Some("Harbour".into()),
            keywords: vec!["coast".into()],
            ..Default::default()
        };
        let packet = crate::build_xmp_packet(&ok).unwrap();
        assert_eq!(crate::parse_xmp(&packet).title.as_deref(), Some("Harbour"));
    }

    // ------------------------------------------------------ EXIF reader

    fn exif_tiff_make(offset: u32) -> Vec<u8> {
        // II*\0, IFD0 at 8: one Make entry (ASCII, count 10)
        // whose value lives at `offset`; string at 26.
        let mut t = b"II*\0".to_vec();
        t.extend_from_slice(&8u32.to_le_bytes());
        t.extend_from_slice(&1u16.to_le_bytes());
        t.extend_from_slice(&0x010Fu16.to_le_bytes());
        t.extend_from_slice(&2u16.to_le_bytes());
        t.extend_from_slice(&10u32.to_le_bytes());
        t.extend_from_slice(&offset.to_le_bytes());
        t.extend_from_slice(&0u32.to_le_bytes());
        t.extend_from_slice(b"CrabbyCam\0");
        t
    }

    fn exif_jpeg(tiff: &[u8], tail: &[u8]) -> Vec<u8> {
        let mut payload = b"Exif\0\0".to_vec();
        payload.extend_from_slice(tiff);
        let mut out = vec![0xFF, 0xD8];
        out.extend(jpeg_seg(0xE1, &payload));
        out.extend_from_slice(tail);
        out
    }

    #[test]
    fn exif_truncated_jpeg_reports_no_fields() {
        // Entropy data running to EOF (no EOI) returned the
        // header EXIF as fact, though strip/embed refuse
        // the file as truncated and the XMP/IPTC/ICC
        // walkers void it entirely.
        let tiff = exif_tiff_make(26);
        let mut tail = jpeg_seg(0xDB, &{
            let mut b = vec![0u8];
            b.extend([16u8; 64]);
            b
        });
        tail.extend(jpeg_seg(0xC4, &{
            let mut b = vec![0u8, 1];
            b.extend([0u8; 15]);
            b.push(0);
            b
        }));
        tail.extend(jpeg_seg(0xC4, &{
            let mut b = vec![0x10u8, 1];
            b.extend([0u8; 15]);
            b.push(0);
            b
        }));
        tail.extend(jpeg_seg(0xC0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0]));
        tail.extend(jpeg_seg(0xDA, &[1, 1, 0, 0, 63, 0]));
        tail.extend_from_slice(&[0x11, 0x22, 0x33]);
        let fields = crate::parse_exif_fields(&exif_jpeg(&tiff, &tail));
        assert!(
            fields.is_empty(),
            "truncated JPEG EXIF reported: {fields:?}"
        );
        // Guard: the same file with EOI reports the make.
        tail.extend_from_slice(&[0xFF, 0xD9]);
        let fields = crate::parse_exif_fields(&exif_jpeg(&tiff, &tail));
        assert!(
            fields
                .iter()
                .any(|(l, v)| l == "Camera make" && v == "CrabbyCam"),
            "complete JPEG EXIF lost: {fields:?}"
        );
    }

    #[test]
    fn exif_value_offset_into_header_omitted() {
        // A Make value offset of 0 dereferenced the TIFF
        // header itself and reported Camera make "II*" —
        // fabricated from parser geometry. The metadata
        // TIFF reader already rejects payload pointing
        // into the header/IFD; EXIF had no equivalent.
        let tiff = exif_tiff_make(0);
        let fields = crate::parse_exif_fields(&exif_jpeg(&tiff, &[0xFF, 0xD9]));
        assert!(
            !fields.iter().any(|(l, _)| l == "Camera make"),
            "header bytes reported as make: {fields:?}"
        );
        // Offset into the IFD entry array itself likewise.
        let tiff = exif_tiff_make(10);
        let fields = crate::parse_exif_fields(&exif_jpeg(&tiff, &[0xFF, 0xD9]));
        assert!(
            !fields.iter().any(|(l, _)| l == "Camera make"),
            "IFD bytes reported as make: {fields:?}"
        );
    }

    // ------------------------------------------------------ strip/embed agreement

    #[test]
    fn strip_drops_late_colour_chunks() {
        // Strip kept an iCCP after IDAT (and ICCP after the
        // WebP image chunk) and reported a clean strip,
        // but its own reader voids late colour chunks: the
        // "clean" output's colour claim disagreed with
        // what strip certified.
        let profile = plain_profile();
        let mut iccp = b"Plain\0\0".to_vec();
        iccp.extend(stored_zlib(&profile));
        let mut data = vec![137, 80, 78, 71, 13, 10, 26, 10];
        data.extend(png_chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
        data.extend(png_chunk(b"IDAT", PNG_IDAT_1PX));
        data.extend(png_chunk(b"iCCP", &iccp));
        data.extend(png_chunk(b"IEND", &[]));
        let (out, report) = crate::strip_metadata(&data, false).unwrap();
        assert!(!contains(&out, b"iCCP"), "late iCCP kept by strip");
        assert!(!report.removed.is_empty(), "late iCCP removal unreported");

        let mut chunks = vp8x(0x20);
        chunks.extend(webp_chunk(
            b"VP8 ",
            &[0x30, 0, 0, 0x9D, 1, 0x2A, 1, 0, 1, 0, 0],
        ));
        chunks.extend(webp_chunk(b"ICCP", &profile));
        let (out, report) = crate::strip_metadata(&webp(chunks), false).unwrap();
        assert!(!contains(&out, b"ICCP"), "late ICCP kept by strip");
        assert!(!report.removed.is_empty(), "late ICCP removal unreported");
    }

    #[test]
    fn embed_refuses_ambiguous_containers() {
        // Embed certified containers strip refuses: split
        // IDAT, duplicate gAMA, duplicate WebP ICCP. The
        // output re-strip then refused / ICC read as
        // ambiguous, though embed reported success.
        let meta = crate::XmpMetadata {
            title: Some("New".into()),
            ..Default::default()
        };
        let mut split = vec![137, 80, 78, 71, 13, 10, 26, 10];
        split.extend(png_chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
        split.extend(png_chunk(b"IDAT", &PNG_IDAT_1PX[..8]));
        split.extend(png_chunk(b"gAMA", &45455u32.to_be_bytes()));
        split.extend(png_chunk(b"IDAT", &PNG_IDAT_1PX[8..]));
        split.extend(png_chunk(b"IEND", &[]));
        assert!(
            crate::embed_xmp(&split, &meta).is_err(),
            "embed accepted split IDAT"
        );
        let mut dup = png_chunk(b"gAMA", &45455u32.to_be_bytes());
        dup.extend(png_chunk(b"gAMA", &45455u32.to_be_bytes()));
        assert!(
            crate::embed_xmp(&png(dup), &meta).is_err(),
            "embed accepted duplicate gAMA"
        );
        let profile = plain_profile();
        let mut chunks = vp8x(0x20);
        chunks.extend(webp_chunk(b"ICCP", &profile));
        chunks.extend(webp_chunk(b"ICCP", &profile));
        chunks.extend(webp_chunk(
            b"VP8 ",
            &[0x30, 0, 0, 0x9D, 1, 0x2A, 1, 0, 1, 0, 0],
        ));
        assert!(
            crate::embed_xmp(&webp(chunks), &meta).is_err(),
            "embed accepted duplicate ICCP"
        );
    }

    #[test]
    fn webp_mixed_image_chunks_and_vp8l_alpha_flag() {
        // Duplicate detection was per-kind: VP8 + VP8L (two
        // image chunks) strip/embed certified. And the
        // VP8X alpha flag was only preserved, never derived
        // from the VP8L bitstream header, so output
        // declared no alpha for an alpha image.
        let mut chunks = vp8x(0);
        chunks.extend(webp_chunk(
            b"VP8 ",
            &[0x30, 0, 0, 0x9D, 1, 0x2A, 1, 0, 1, 0, 0],
        ));
        chunks.extend(webp_chunk(b"VP8L", &[0x2F, 0, 0, 0, 0]));
        assert!(
            crate::strip_metadata(&webp(chunks.clone()), false).is_err(),
            "strip accepted VP8+VP8L"
        );
        let meta = crate::XmpMetadata {
            title: Some("New".into()),
            ..Default::default()
        };
        assert!(
            crate::embed_xmp(&webp(chunks), &meta).is_err(),
            "embed accepted VP8+VP8L"
        );
        // VP8L header: 0x2F, then 14-bit w-1, 14-bit h-1,
        // alpha bit, 3-bit version. 1x1 with alpha set:
        let mut chunks = vp8x(0);
        chunks.extend(webp_chunk(b"VP8L", &[0x2F, 0, 0, 0, 0x10]));
        let (out, _) = crate::strip_metadata(&webp(chunks), false).unwrap();
        // VP8X flags byte: RIFF(12) + chunk header(8).
        assert_eq!(out[20] & 0x10, 0x10, "VP8X alpha flag not derived");
    }

    // ------------------------------------------------------ ICC conversion claims

    fn jpeg_with_icc(profile: &[u8]) -> Vec<u8> {
        let mut payload = b"ICC_PROFILE\0".to_vec();
        payload.extend_from_slice(&[1, 1]);
        payload.extend_from_slice(profile);
        jpeg(jpeg_seg(0xE2, &payload))
    }

    #[test]
    fn icc_srgb_passthrough_blocked_by_unparseable_lut_and_cmyk() {
        // Name-only sRGB passthrough fired when an A2B0
        // tag was present but unparseable (lut: None), and
        // the primaries branch never checked the data
        // space: a CMYK profile with sRGB primaries passed
        // through as sRGB.
        let mut lut = b"mft2".to_vec();
        lut.extend_from_slice(&[0; 44]);
        lut.push(128); // grid points: parser rejects > 64
        lut.extend_from_slice(&[0; 32]);
        let profile = icc_profile(
            b"RGB ",
            vec![(b"desc", desc_tag(b"sRGB\0")), (b"A2B0", lut)],
        );
        let info = crate::color::color_info(&jpeg_with_icc(&profile)).unwrap();
        assert_eq!(
            info.conversion,
            crate::color::Conversion::NotConverted,
            "unparseable A2B0 still passed through"
        );
        let gamma = para_tag([2.2, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0]);
        let profile = icc_profile(
            b"CMYK",
            vec![
                (b"desc", desc_tag(b"sRGB\0")),
                (b"rXYZ", xyz_tag([0.4360657, 0.2224885, 0.0139160])),
                (b"gXYZ", xyz_tag([0.3851471, 0.7168732, 0.0970764])),
                (b"bXYZ", xyz_tag([0.1430664, 0.0606079, 0.7140961])),
                (b"rTRC", gamma.clone()),
                (b"gTRC", gamma.clone()),
                (b"bTRC", gamma),
            ],
        );
        let info = crate::color::color_info(&jpeg_with_icc(&profile)).unwrap();
        assert_eq!(
            info.conversion,
            crate::color::Conversion::NotConverted,
            "CMYK space passed through as sRGB"
        );
    }

    #[test]
    fn icc_para_trc_discontinuity_rejected() {
        // Type 4 [g,a,b,c,d,e,f] = [0.5,10,-5.3125,0.1,
        // 0.53125,0,0.4]: probes at 1/16 steps look
        // monotone and the analytic base check passes, but
        // the curve collapses from ~0.45 just below d to
        // ~0 just above it — a band of values inverts
        // while conversion is claimed.
        let trc = para_tag([0.5, 10.0, -5.3125, 0.1, 0.53125, 0.0, 0.4]);
        let profile = icc_profile(
            b"RGB ",
            vec![
                (b"desc", desc_tag(b"Wide\0")),
                (b"rXYZ", xyz_tag([0.4360657, 0.2224885, 0.0139160])),
                (b"gXYZ", xyz_tag([0.3851471, 0.7168732, 0.0970764])),
                (b"bXYZ", xyz_tag([0.1430664, 0.0606079, 0.7140961])),
                (b"rTRC", trc.clone()),
                (b"gTRC", trc.clone()),
                (b"bTRC", trc),
            ],
        );
        let info = crate::color::color_info(&jpeg_with_icc(&profile)).unwrap();
        assert_eq!(
            info.conversion,
            crate::color::Conversion::NotConverted,
            "discontinuous TRC claimed converted"
        );
    }

    // ------------------------------------------------------ IPTC in EXIF blobs

    fn tiff_with_iptc(iim: &[u8]) -> Vec<u8> {
        // II*\0, IFD0 at 8: one entry, tag 33723 (IPTC),
        // type UNDEFINED(7), count = iim len, value after IFD.
        // Tag 33723 is LONG-typed, count in 4-byte units.
        let mut padded = iim.to_vec();
        while padded.len() % 4 != 0 {
            padded.push(0);
        }
        let mut t = b"II*\0".to_vec();
        t.extend_from_slice(&8u32.to_le_bytes());
        t.extend_from_slice(&1u16.to_le_bytes());
        t.extend_from_slice(&33723u16.to_le_bytes());
        t.extend_from_slice(&4u16.to_le_bytes());
        t.extend_from_slice(&((padded.len() / 4) as u32).to_le_bytes());
        t.extend_from_slice(&26u32.to_le_bytes());
        t.extend_from_slice(&0u32.to_le_bytes());
        t.extend_from_slice(&padded);
        t
    }

    fn iim_city() -> Vec<u8> {
        // 0x1C record 2 dataset 90 (city) "Secretville",
        // dataset 105 (headline) "Headline".
        let mut out = vec![0x1C, 2, 90];
        out.extend_from_slice(&11u16.to_be_bytes());
        out.extend_from_slice(b"Secretville");
        out.extend_from_slice(&[0x1C, 2, 105]);
        out.extend_from_slice(&8u16.to_be_bytes());
        out.extend_from_slice(b"Headline");
        out
    }

    #[test]
    fn iptc_read_from_png_and_webp_exif_blobs() {
        // iptc_metadata dispatched only on TIFF/JPEG/raw
        // IIM: IPTC (city included) inside a PNG eXIf or
        // WebP EXIF TIFF blob read as empty, though the
        // same blob's EXIF fields were reported.
        let blob = tiff_with_iptc(&iim_city());
        let data = png(png_chunk(b"eXIf", &blob));
        let iptc = crate::iptc_metadata(&data);
        assert_eq!(iptc.city.as_deref(), Some("Secretville"), "PNG eXIf IPTC");
        assert_eq!(iptc.headline.as_deref(), Some("Headline"));
        let mut chunks = vp8x(0x08);
        chunks.extend(webp_chunk(
            b"VP8 ",
            &[0x30, 0, 0, 0x9D, 1, 0x2A, 1, 0, 1, 0, 0],
        ));
        chunks.extend(webp_chunk(b"EXIF", &blob));
        let iptc = crate::iptc_metadata(&webp(chunks));
        assert_eq!(iptc.city.as_deref(), Some("Secretville"), "WebP EXIF IPTC");
    }

    // ------------------------------------------------------ formats / audit agreement

    #[test]
    fn audit_qoi_trailing_ops_is_error() {
        // The decoder refuses trailing op bytes; the audit
        // called them a warning, so a file the viewer
        // cannot open audited without errors.
        let img = Image::new(1, 1, vec![0xFF11_2233]);
        let mut data = crate::encode_qoi(&img);
        let end = data.split_off(data.len() - 8);
        data.push(0x00); // unused INDEX op after the last pixel
        data.extend(end);
        assert!(crate::decode_qoi(&data).is_err(), "seed: decoder refuses");
        let report = crate::audit_image(&data);
        assert!(report.has_errors(), "audit clean on trailing QOI ops");
    }

    #[test]
    fn pcx_reserved_byte_refused() {
        // Header byte 64 is reserved (must be zero); the
        // filler check covered 70..128 only, so payload
        // hid at 64 in a "valid" PCX.
        let img = Image::new(2, 1, vec![0xFFFF_0000, 0xFF00_FF00]);
        let mut data = crate::encode_pcx(&img);
        assert!(crate::decode_pcx(&data).is_ok(), "seed is valid");
        data[64] = 0x53;
        assert!(crate::decode_pcx(&data).is_err(), "reserved byte accepted");
        assert!(
            crate::audit_image(&data).has_errors(),
            "audit clean on reserved byte"
        );
    }

    #[test]
    fn ico_reserved_word_refused() {
        // Guard: ICONDIR reserved word must be zero
        // (already refused pre-round-9; pinned here).
        let mut dib = Vec::new();
        dib.extend(40u32.to_le_bytes());
        dib.extend(1i32.to_le_bytes());
        dib.extend(2i32.to_le_bytes());
        dib.extend(1u16.to_le_bytes());
        dib.extend(32u16.to_le_bytes());
        dib.extend(0u32.to_le_bytes());
        dib.extend(8u32.to_le_bytes());
        dib.extend([0u8; 16]);
        dib.extend([0, 0, 255, 255]);
        dib.extend([0, 0, 0, 0]);
        let mut ico = vec![0x34, 0x12, 1, 0, 1, 0, 1, 1, 0, 0];
        ico.extend(1u16.to_le_bytes());
        ico.extend(32u16.to_le_bytes());
        ico.extend((dib.len() as u32).to_le_bytes());
        ico.extend(22u32.to_le_bytes());
        ico.extend(&dib);
        assert!(crate::decode_ico(&ico).is_err(), "reserved word accepted");
        assert!(
            crate::audit_image(&ico).has_errors(),
            "audit clean on reserved word"
        );
    }

    #[test]
    fn audit_bmp_rle_and_reserved_agreement() {
        // RLE compression (1/2) audited as a warning-only
        // "not audited further" with no errors, and the
        // reserved header bytes were never checked: a BMP
        // the decoder refuses (or payload in reserved
        // bytes) presented as error-free.
        let img = Image::new(2, 2, vec![0xFF11_2233; 4]);
        let mut data = crate::edit::encode_bmp(&img);
        assert!(!crate::audit_image(&data).has_errors(), "seed is clean");
        data[30] = 1; // BI_RLE8
        assert!(
            crate::audit_image(&data).has_errors(),
            "RLE BMP audited error-free"
        );
        let mut data = crate::edit::encode_bmp(&img);
        data[6] = 0x53; // reserved bytes 6..10
        assert!(
            crate::audit_image(&data).has_errors(),
            "reserved BMP bytes audited clean"
        );
    }

    #[test]
    fn webp_anim_reserved_flags_refused() {
        // ANMF flag reserved bits (only dispose/blend in
        // the low two bits are defined) decoded as a clean
        // animation. Real animated WebP fixture (same
        // bytes as the anim module tests), first ANMF
        // flags byte mutated.
        let hex = "524946462c02000057454250565038580a000000020000003f00002f0000414e494d06000000000000000000414e4d46060100000000000000003f00002f00006400000256503820ee000000f008009d012a400030003e6d309447242322212aa800800d89401947420fc03f2035c2c403f8061007f6bfecdbe81c001e53bec53fb45fa93ece44c801f9fc025b86c2c0f3e00e9eb2615b42d437040000fef90ad5d169c9a3909308df712fa9ffd2b1f1affe0d528c73e38244dd38826255dab7c0fe79bd51ff2e14d5de5eb8bf63963eede411c4306540cc78b3d4f39fdb7139f9beef0868f8f4be66bc223e3565325bf44cfd88eb49b1372dbfbce7bd7b9ba3ebcfad2fb8aa309dab7c5aa0318ca0aa4847f24bf9e6477ade004e968d47de738448ba4f7f882f48209a21fd185e9b5d8478c22f369140000000414e4d4668000000020000050000230000130000c80000005650382050000000f403009d012a240014003e6d2c91458300800000d894018d5500fc40fc00e402e0000497c970960000fef5b87fffb2b0223c93007f41eb02af218d5f0518b0e79d08a5ee0b5041e220654976f7800000414e4d46820000000a00000500002200001300002c010000565038206a0000001405009d012a230014003e6d2e934582aac00000d896200ce67b17907e12fe006f80fc007600648000ef2fe782faf2694000fef90f9d52769daa54efffd94cd3dbd24ee0d0cee2f06593b837ff9ea517f28ec1404caf87a45bb792f00fc555356bf84dc631f06c000000";
        let mut data: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        assert!(
            crate::anim::decode_animation(&data).is_some(),
            "seed animation should decode"
        );
        let anmf = data
            .windows(4)
            .position(|w| w == b"ANMF")
            .expect("ANMF chunk");
        data[anmf + 8 + 15] |= 0x04; // reserved flag bit
        assert!(
            crate::anim::decode_animation(&data).is_none(),
            "ANMF reserved flag accepted"
        );
    }

    #[test]
    fn player_zero_loop_restart_and_single_frame_finish() {
        // restart() on a zero-loop animation reported
        // playing (chip said "P to pause") though it plays
        // zero times; a single-frame finite animation
        // never finished however much time elapsed.
        let frame = crate::anim::AnimFrame {
            image: Image::new(1, 1, vec![0xFF00_0000]),
            delay_ms: 100,
        };
        let zero = crate::anim::Animation {
            kind: crate::anim::AnimKind::Gif,
            width: 1,
            height: 1,
            frames: vec![frame.clone(), frame.clone()],
            loop_count: Some(0),
        };
        let mut player = crate::anim::Player::new(zero);
        assert!(player.finished && !player.playing);
        player.restart();
        assert!(
            player.finished && !player.playing,
            "zero-loop restart claims playing"
        );
        let single = crate::anim::Animation {
            kind: crate::anim::AnimKind::Gif,
            width: 1,
            height: 1,
            frames: vec![frame],
            loop_count: Some(1),
        };
        let mut player = crate::anim::Player::new(single);
        player.advance(10_000);
        assert!(player.finished, "single-frame finite loop never finishes");
    }

    // ------------------------------------------------------ library / prefs / locale

    #[test]
    fn library_search_unicode_casefold() {
        // Tag identity dedupes ASCII-case-insensitively,
        // but search folded ASCII only: a photo tagged
        // "CAFÉ" was unfindable by "café" (and the tag
        // facet disagreed with the text search).
        let mut lib = crate::PhotoLibrary::new();
        let id = lib.insert(crate::library::PhotoEntry::new("/pics/café.jpg".into(), 0));
        assert!(lib.add_tag(id, "CAFÉ"));
        let by_text = lib.search(&crate::library::PhotoQuery::text("café"));
        assert_eq!(by_text.len(), 1, "unicode text search missed");
        let by_tag = lib.search(&crate::library::PhotoQuery {
            tag: Some("café".into()),
            ..Default::default()
        });
        assert_eq!(by_tag.len(), 1, "unicode tag facet missed");
    }

    #[test]
    fn locale_posix_modifier_and_c_locale() {
        // POSIX locale names carry an `@modifier` suffix
        // (fr_FR@euro) and C.UTF-8 is English: parse
        // split on -_. only, so fr@euro fell back to
        // English and C.UTF-8 parsed as nothing.
        use crate::i18n::Locale;
        assert_eq!(Locale::parse("fr_FR@euro"), Some(Locale::Fr));
        assert_eq!(Locale::parse("de_DE.UTF-8@euro"), Some(Locale::De));
        assert_eq!(Locale::parse("C.UTF-8"), Some(Locale::En));
        assert_eq!(Locale::parse("POSIX"), Some(Locale::En));
    }

    #[test]
    fn prefs_slideshow_duplicate_keys_ambiguous() {
        // Duplicate known keys silently resolved
        // last-valid-wins, and duplicate preserved keys
        // accumulated: the file's stated settings were
        // whichever line came last, unreported.
        let p = crate::ViewerPrefs::from_text("sort=name\nsort=oldest\n");
        assert_eq!(
            p.sort,
            crate::library::PhotoSort::NewestFirst,
            "duplicate sort resolved silently"
        );
        let p = crate::ViewerPrefs::from_text("future=1\nfuture=2\n");
        assert_eq!(p.preserved.len(), 1, "duplicate preserved keys kept");
        let s =
            crate::slideshow::SlideshowSettings::from_text("interval_secs=5\ninterval_secs=9\n");
        assert_eq!(
            s.interval_secs,
            crate::slideshow::DEFAULT_INTERVAL_SECS,
            "duplicate interval resolved silently"
        );
        // Guard: single keys still apply.
        let p = crate::ViewerPrefs::from_text("sort=name\n");
        assert_eq!(p.sort, crate::library::PhotoSort::Name);
    }

    // ------------------------------------------------------ analysis / names / filters

    #[test]
    fn analysis_forged_dims_and_nan_labels() {
        // A forged 100x100 image with no pixels reported
        // width/height 100 with 0 megapixels and "empty"
        // orientation; NaN exposure labelled "balanced".
        // Image::new pads short buffers; forge via fields.
        let mut forged = Image::new(1, 1, vec![0xFF00_0000]);
        forged.width = 100;
        forged.height = 100;
        let a = crate::analyze(&forged);
        assert_eq!((a.width, a.height), (0, 0), "forged dims reported");
        assert_eq!(
            crate::analysis::exposure_label(f32::NAN, 0.0, 0.0),
            "unknown",
            "NaN exposure labelled balanced"
        );
        assert_eq!(
            crate::analysis::exposure_label(128.0, f32::NAN, 0.0),
            "unknown",
            "NaN clipping labelled balanced"
        );
    }

    #[test]
    fn format_name_minimum_magic_and_pbm() {
        // Two magic bytes claimed a format: "BM" garbage
        // was BMP, FF D8 alone was JPEG, and P1/P4 (PBM)
        // reported as PPM/PGM.
        assert_eq!(crate::format_name(b"BM"), "Image");
        assert_eq!(crate::format_name(&[0xFF, 0xD8]), "Image");
        assert_eq!(crate::format_name(b"P1\n1 1\n0\n"), "PBM");
        assert_eq!(crate::format_name(b"P2\n1 1\n255\n0\n"), "PGM");
        assert_eq!(crate::format_name(b"P6\n1 1\n255\n\0\0\0"), "PPM");
        // Guards: real magics still name.
        assert_eq!(crate::format_name(&[0xFF, 0xD8, 0xFF, 0xE0]), "JPEG");
        let bmp = crate::edit::encode_bmp(&Image::new(1, 1, vec![0xFF00_0000]));
        assert_eq!(crate::format_name(&bmp), "BMP");
    }

    #[test]
    fn convolve3_nonfinite_kernel_refused() {
        // A NaN/Inf kernel or bias produced a black image
        // reported as a successful filter; refuse as empty
        // like an inconsistent source.
        let img = Image::new(2, 2, vec![0xFF80_8080; 4]);
        let nan_kernel = [[0.0; 3], [0.0, f32::NAN, 0.0], [0.0; 3]];
        assert_eq!(crate::convolve3(&img, nan_kernel, 1.0, 0.0).width, 0);
        let identity = [[0.0; 3], [0.0, 1.0, 0.0], [0.0; 3]];
        assert_eq!(
            crate::convolve3(&img, identity, 1.0, f32::INFINITY).width,
            0
        );
        // Guard: finite kernel still filters.
        assert_eq!(
            crate::convolve3(&img, identity, 1.0, 0.0).pixels,
            img.pixels
        );
    }

    #[test]
    fn agent_search_unicode_casefold() {
        // Agent search folded ASCII only: "café" never
        // matched "CAFÉ.jpg" though the verb claims
        // case-insensitive search.
        let api = crate::AgentApi::new(
            crate::gallery::Gallery::new(vec!["/pics/CAFÉ.jpg".into()], 0),
            crate::AgentPermissions {
                can_read: true,
                ..Default::default()
            },
        );
        let hits = api.search_images("café", 10).unwrap();
        assert_eq!(hits.len(), 1, "unicode agent search missed");
    }

    #[test]
    fn library_unicode_tag_album_identity() {
        // Tag/album identity folded ASCII only, so "CAFÉ"
        // and "café" coexisted as distinct tags/albums
        // while search (now unicode-folded) conflates them.
        let mut lib = crate::PhotoLibrary::new();
        let id = lib.insert(crate::library::PhotoEntry::new("/pics/a.jpg".into(), 0));
        assert!(lib.add_tag(id, "CAFÉ"));
        assert!(!lib.add_tag(id, "café"), "unicode duplicate tag added");
        assert!(lib.create_album("CAFÉ"));
        assert!(!lib.create_album("café"), "unicode duplicate album created");
    }

    #[test]
    fn prefs_value_case_insensitivity() {
        // theme/info_open folded case but sort/format/
        // resample/batch_scope did not: a hand-edited
        // `export_format=JPG` silently reverted to PNG.
        let p = crate::ViewerPrefs::from_text(
            "sort=NAME\nexport_format=JPG\nresample=AREA\nbatch_scope=KEEPERS\ninfo_open=ON\n",
        );
        assert_eq!(p.sort, crate::library::PhotoSort::Name);
        assert_eq!(p.export_format, crate::edit::ExportFormat::Jpeg);
        assert_eq!(p.resample, crate::filters::Resample::AreaAverage);
        assert_eq!(p.batch_scope, crate::tools::BatchScope::Keepers);
        assert!(p.info_open);
    }

    #[test]
    fn gallery_hidden_image_file_listed() {
        // A file literally named ".jpg" has no Path
        // extension, so the gallery silently excluded a
        // real image file from its own folder.
        assert!(crate::gallery::is_image_path(std::path::Path::new(".jpg")));
        assert!(crate::gallery::is_image_path(std::path::Path::new(
            "/pics/.PNG"
        )));
        assert!(!crate::gallery::is_image_path(std::path::Path::new(
            "/pics/.hidden"
        )));
    }

    #[test]
    fn xmp_rating_fraction_not_truncated() {
        // Guard: a fractional rating is not a rating.
        let m = crate::parse_xmp("<x xmp:Rating=\"4.5\"></x>");
        assert!(m.rating.is_none());
        let m = crate::parse_xmp("<x xmp:Rating=\"4\"></x>");
        assert_eq!(m.rating, Some(4));
    }

    #[test]
    fn strip_embed_tiff_refused() {
        // Guard: TIFF is not a strip/embed container; the
        // refusal is named, never a silent copy-through.
        let img = Image::new(1, 1, vec![0xFF11_2233]);
        let tiff = crate::encode_tiff(&img);
        assert!(crate::strip_metadata(&tiff, false).is_err());
        let meta = crate::XmpMetadata {
            title: Some("New".into()),
            ..Default::default()
        };
        assert!(crate::embed_xmp(&tiff, &meta).is_err());
    }

    #[test]
    fn jpeg_restart_markers_audit_clean() {
        // Guard: own encoder restart markers decode and
        // audit without errors.
        let img = crate::synthetic_photo(3, 64, 48);
        let data = crate::jpeg_encode::encode_jpeg_with_options(
            &img,
            crate::jpeg_encode::JpegOptions {
                quality: 90,
                subsampling: crate::jpeg_encode::JpegSubsampling::S420,
                restart_interval: 1,
            },
        );
        assert!(!data.is_empty());
        assert!(crate::decode_still(&data).is_ok());
        assert!(!crate::audit_image(&data).has_errors());
    }

    #[test]
    fn slideshow_shuffle_bag_shrink_no_repeat() {
        // Guard: gallery shrink mid-cycle restarts the bag
        // without repeating the current photo.
        let mut bag = crate::slideshow::ShuffleBag::new(42);
        bag.restart(5, 0);
        let _ = bag.next(5, 0);
        for current in [0usize, 1] {
            let next = bag.next(2, current);
            assert!(next < 2 && next != current, "shrink repeat/out of range");
        }
    }

    #[test]
    fn tiff_alpha_roundtrip() {
        // Guard: own TIFF encoder alpha survives decode.
        let img = Image::new(2, 1, vec![0x8011_2233, 0xFF44_5566]);
        let back = crate::decode_tiff(&crate::encode_tiff(&img)).unwrap();
        assert_eq!(back.pixels, img.pixels);
    }

    #[test]
    fn agent_list_limit_zero_is_empty() {
        // Guard: limit 0 lists nothing, not everything.
        let api = crate::AgentApi::new(
            crate::gallery::Gallery::new(vec!["/pics/a.jpg".into()], 0),
            crate::AgentPermissions {
                can_read: true,
                ..Default::default()
            },
        );
        assert!(api.list_images(0).unwrap().is_empty());
        assert_eq!(api.list_images(10).unwrap().len(), 1);
    }
}
