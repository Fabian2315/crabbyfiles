//! Proof/depth round 6: hostile / false-ready depth.
//!
//! Round 6 seeds the seams the earlier rounds left: a privacy
//! strip that carried arbitrary payload inside nominally
//! fixed-size kept chunks/segments (and inside WebP ANMF
//! subchunks), an XMP embed that left VP8X feature flags
//! describing chunks that were not there (or hiding ones that
//! were), a quadratic declaration scan in XMP normalisation,
//! unvalidated XMP create dates, ICC parametric curves whose
//! negative base hid between validation probes, an ICC
//! description whose interior NUL concatenated a forged
//! "sRGB" name, EXIF shooting data where IFD0 shadowed the
//! authoritative ExifIFD and multi-value singletons read
//! their first element, TIFF segments whose declared bytes
//! past the stream end were copied/decoded per repeated tile,
//! ICO entries nobody validated (plus unaccounted gaps), TGA
//! footer areas that accounted for no bytes, a rename that
//! adopted a pre-planted target edit sidecar, an edit undo
//! that wrote ghost sidecars for missing photos, unknown
//! filter labels that every edit verb accepted but export
//! rejected, IPTC city/country leaking past the location
//! grant, a duplicate scan whose byte budget only charged
//! successes, and agent copy names whose char cap let
//! multibyte stems exceed the filename limit. Each test here
//! failed against the pre-round-6 code unless noted as a
//! guard.

#[cfg(test)]
mod tests {
    use render::Image;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof6-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    fn perms() -> crate::AgentPermissions {
        crate::AgentPermissions {
            can_read: true,
            can_read_exif: true,
            can_read_location: false,
            can_control: true,
            require_confirmation: true,
        }
    }

    // -------------------------------------------------- metadata strip

    fn crc32(kind: &[u8], data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in kind.iter().chain(data.iter()) {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = (data.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        out.extend_from_slice(&crc32(kind, data).to_be_bytes());
        out
    }

    fn png_with(extra: Vec<u8>, iend_data: &[u8]) -> Vec<u8> {
        let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
        // IHDR: 1x1, 8-bit truecolour.
        out.extend(png_chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
        out.extend(extra);
        out.extend(png_chunk(
            b"IDAT",
            &[0x78, 0x01, 1, 4, 0, 0xFB, 0xFF, 0, 255, 0, 0, 3, 1, 1, 0],
        ));
        out.extend(png_chunk(b"IEND", iend_data));
        out
    }

    #[test]
    fn strip_png_fixed_chunks_cannot_smuggle_payload() {
        // gAMA is 4 bytes, sRGB 1, pHYs 9, cHRM 32: a kept
        // chunk longer than its definition carried the tail
        // through a privacy strip verbatim and unreported.
        for (kind, mut data) in [
            (*b"gAMA", 45455u32.to_be_bytes().to_vec()),
            (*b"sRGB", vec![0u8]),
            (*b"pHYs", vec![0u8; 9]),
            (*b"cHRM", vec![0u8; 32]),
            (*b"acTL", vec![0u8; 8]),
            (*b"fcTL", vec![0u8; 26]),
        ] {
            data.extend_from_slice(b"GPS=secret");
            let png = png_with(png_chunk(&kind, &data), &[]);
            let (clean, report) = crate::metadata::strip_metadata(&png, false)
                .unwrap_or_else(|e| panic!("{}: {e}", String::from_utf8_lossy(&kind)));
            assert!(
                !contains(&clean, b"GPS=secret"),
                "{} payload survived the strip",
                String::from_utf8_lossy(&kind)
            );
            assert!(
                !report.removed.is_empty(),
                "{} removal was not reported",
                String::from_utf8_lossy(&kind)
            );
        }
        // IEND is defined empty; a payload there is structural
        // forgery, not a chunk to drop quietly.
        let png = png_with(Vec::new(), b"GPS=secret");
        assert!(crate::metadata::strip_metadata(&png, false).is_err());
        // Guard: a well-formed gAMA is still kept.
        let png = png_with(png_chunk(b"gAMA", &45455u32.to_be_bytes()), &[]);
        let (clean, _) = crate::metadata::strip_metadata(&png, false).unwrap();
        assert!(contains(&clean, b"gAMA"));
    }

    fn jpeg_segment(marker: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0xFF, marker];
        out.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn jpeg_with(extra: Vec<u8>) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        out.extend(extra);
        // SOF0 1x1, one component; SOS; entropy; EOI.
        // Proof15: strip/embed require defined tables.
        out.extend(jpeg_segment(0xDB, &{
            let mut b = vec![0u8];
            b.extend([16u8; 64]);
            b
        }));
        out.extend(jpeg_segment(0xC4, &{
            let mut b = vec![0u8, 1];
            b.extend([0u8; 15]);
            b.push(0);
            b
        }));
        out.extend(jpeg_segment(0xC4, &{
            let mut b = vec![0x10u8, 1];
            b.extend([0u8; 15]);
            b.push(0);
            b
        }));
        out.extend(jpeg_segment(0xC0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0]));
        out.extend(jpeg_segment(0xDA, &[1, 1, 0, 0, 63, 0]));
        out.extend_from_slice(&[0x11, 0x22, 0xFF, 0xD9]);
        out
    }

    #[test]
    fn strip_jpeg_fixed_segments_cannot_smuggle_payload() {
        // DRI (restart interval) and DNL (number of lines) are
        // 2-byte payloads; the strip kept both markers verbatim
        // at any length.
        for marker in [0xDD, 0xDC] {
            let mut payload = vec![0u8, 4];
            payload.extend_from_slice(b"GPS=secret");
            let jpg = jpeg_with(jpeg_segment(marker, &payload));
            assert!(
                crate::metadata::strip_metadata(&jpg, false).is_err(),
                "marker {marker:#x} with oversized payload stripped clean"
            );
        }
        // Guard: a well-formed DRI is kept.
        let jpg = jpeg_with(jpeg_segment(0xDD, &[0, 4]));
        let (clean, _) = crate::metadata::strip_metadata(&jpg, false).unwrap();
        assert!(contains(&clean, &[0xFF, 0xDD, 0, 4, 0, 4]));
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
        let mut data = vec![flags, 0, 0, 0];
        data.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // 1x1 canvas
        webp_chunk(b"VP8X", &data)
    }

    #[test]
    fn strip_webp_fixed_chunks_and_anmf_subchunks() {
        // VP8X is 10 bytes, ANIM 6: oversized forms smuggled
        // their tails through the strip.
        let mut chunks = vp8x(0);
        chunks.extend(webp_chunk(
            b"VP8 ",
            &[0x30, 0, 0, 0x9D, 1, 0x2A, 1, 0, 1, 0, 0],
        ));
        let mut bad = chunks.clone();
        bad.splice(18..18, *b"GPS=secret");
        // Fix the VP8X length to cover the smuggled tail.
        bad[16] = 20;
        let bad = webp(bad);
        assert!(crate::metadata::strip_metadata(&bad, false).is_err());

        let mut chunks = vp8x(0b0000_0010);
        chunks.extend(webp_chunk(b"ANIM", &[0, 0, 0, 0, 0, 0, b'G', b'P', b'S']));
        chunks.extend(webp_chunk(
            b"VP8 ",
            &[0x30, 0, 0, 0x9D, 1, 0x2A, 1, 0, 1, 0, 0],
        ));
        assert!(crate::metadata::strip_metadata(&webp(chunks), false).is_err());

        // ANMF carries nested subchunks after its 16-byte frame
        // header; an EXIF subchunk inside was never inspected.
        let mut anmf = vec![0u8; 16];
        anmf.extend(webp_chunk(b"EXIF", b"GPS=secret"));
        anmf.extend(webp_chunk(
            b"VP8 ",
            &[0x30, 0, 0, 0x9D, 1, 0x2A, 1, 0, 1, 0, 0],
        ));
        let mut chunks = vp8x(0b0000_0010);
        chunks.extend(webp_chunk(b"ANIM", &[0; 6]));
        chunks.extend(webp_chunk(b"ANMF", &anmf));
        let (clean, report) = crate::metadata::strip_metadata(&webp(chunks), false).unwrap();
        assert!(!contains(&clean, b"GPS=secret"), "ANMF EXIF survived");
        assert!(!report.removed.is_empty(), "ANMF removal unreported");
        assert!(contains(&clean, b"ANMF"), "frame itself must stay");
    }

    #[test]
    fn embed_webp_recomputes_vp8x_flags() {
        let meta = crate::metadata::XmpMetadata {
            title: Some("Dusk".into()),
            ..Default::default()
        };
        // EXIF chunk present but its flag clear: the embed
        // only ORed in the XMP flag, so the "tagged copy"
        // hid the EXIF from every flag-checking reader.
        let mut chunks = vp8x(0);
        chunks.extend(webp_chunk(
            b"VP8 ",
            &[0x30, 0, 0, 0x9D, 1, 0x2A, 1, 0, 1, 0, 0],
        ));
        chunks.extend(webp_chunk(b"EXIF", b"II*\0\x08\0\0\0\0\0\0\0\0\0"));
        let (out, _) = crate::metadata::embed_xmp(&webp(chunks), &meta).unwrap();
        assert_eq!(out[20] & 0b0000_1100, 0b0000_1100, "EXIF+XMP flags");
        // Converse: flags claiming ICC/animation with no such
        // chunk must not survive the embed either.
        let mut chunks = vp8x(0b0010_1010);
        chunks.extend(webp_chunk(
            b"VP8 ",
            &[0x30, 0, 0, 0x9D, 1, 0x2A, 1, 0, 1, 0, 0],
        ));
        let (out, _) = crate::metadata::embed_xmp(&webp(chunks), &meta).unwrap();
        assert_eq!(out[20], 0b0000_0100, "only the XMP flag is true");
    }

    #[test]
    fn xmp_declaration_scan_is_linear() {
        // Each `<!>` made normalisation search for a `[` that
        // only exists at the end of the packet: quadratic in a
        // 1 MiB packet.
        let mut packet = "<!>".repeat(333_000);
        packet.push_str(
            "[<x:xmpmeta><rdf:RDF><rdf:Description xmp:Rating=\"5\"/></rdf:RDF></x:xmpmeta>",
        );
        let start = std::time::Instant::now();
        let meta = crate::metadata::parse_xmp(&packet);
        assert_eq!(meta.rating, Some(5));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "declaration scan took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn xmp_create_date_must_be_a_date() {
        let packet = |date: &str| {
            format!(
                "<x:xmpmeta><rdf:RDF><rdf:Description>\
                 <xmp:CreateDate>{date}</xmp:CreateDate>\
                 </rdf:Description></rdf:RDF></x:xmpmeta>"
            )
        };
        assert_eq!(
            crate::metadata::parse_xmp(&packet("9999-99-99T99:99:99")).create_date,
            None
        );
        assert_eq!(
            crate::metadata::parse_xmp(&packet("2023-02-29")).create_date,
            None,
            "2023 is not a leap year"
        );
        assert_eq!(
            crate::metadata::parse_xmp(&packet("2024-02-29T23:59:59+05:30"))
                .create_date
                .as_deref(),
            Some("2024-02-29T23:59:59+05:30")
        );
        let bad = crate::metadata::XmpMetadata {
            create_date: Some("not-a-date".into()),
            ..Default::default()
        };
        assert!(crate::metadata::build_xmp_packet(&bad).is_err());
    }

    // ------------------------------------------------------ ICC / EXIF

    fn s15(v: f64) -> [u8; 4] {
        ((v * 65536.0).round() as i32).to_be_bytes()
    }

    fn icc_profile(tags: Vec<(&[u8; 4], Vec<u8>)>) -> Vec<u8> {
        let mut out = vec![0u8; 128];
        out[12..16].copy_from_slice(b"mntr");
        out[16..20].copy_from_slice(b"RGB ");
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

    fn desc_tag(declared: u32, bytes: &[u8]) -> Vec<u8> {
        let mut out = b"desc".to_vec();
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&declared.to_be_bytes());
        out.extend_from_slice(bytes);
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

    fn jpeg_with_icc(profile: &[u8]) -> Vec<u8> {
        let mut payload = b"ICC_PROFILE\0".to_vec();
        payload.extend_from_slice(&[1, 1]);
        payload.extend_from_slice(profile);
        let mut out = vec![0xFF, 0xD8];
        out.extend(jpeg_segment(0xE2, &payload));
        out.extend_from_slice(&[
            0xFF, 0xDB, 0, 67, 0, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 0xFF, 0xC4, 0, 20, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0xFF, 0xC4, 0, 20, 0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF,
            0xC0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0, 0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 63, 0, 0x11,
            0xFF, 0xD9,
        ]);
        out
    }

    #[test]
    fn icc_parametric_trc_negative_base_rejected() {
        // Type 4, [g,a,b,c,d,e,f] = [2.2, 1, -0.54, 0, 0.51,
        // 0, 0]: the 17 validation probes all land on the
        // linear branch or a small positive base, but channel
        // values just past d=0.51 raise a negative base to a
        // fractional power: NaN, rendered as a black band in a
        // "converted" image.
        let trc = para_tag([2.2, 1.0, -0.54, 0.0, 0.51, 0.0, 0.0]);
        let profile = icc_profile(vec![
            (b"desc", desc_tag(5, b"Wide\0")),
            (b"rXYZ", xyz_tag([0.4360657, 0.2224885, 0.0139160])),
            (b"gXYZ", xyz_tag([0.3851471, 0.7168732, 0.0970764])),
            (b"bXYZ", xyz_tag([0.1430664, 0.0606079, 0.7140961])),
            (b"rTRC", trc.clone()),
            (b"gTRC", trc.clone()),
            (b"bTRC", trc),
        ]);
        let info = crate::color::color_info(&jpeg_with_icc(&profile)).unwrap();
        assert_eq!(info.conversion, crate::color::Conversion::NotConverted);
    }

    #[test]
    fn icc_desc_nul_and_declared_length() {
        // Interior NUL was filtered out, concatenating "Not"
        // and "sRGB" into a name-only sRGB passthrough.
        let profile = icc_profile(vec![(b"desc", desc_tag(9, b"Not\0sRGB\0"))]);
        let info = crate::color::color_info(&jpeg_with_icc(&profile)).unwrap();
        assert_eq!(info.name, "Not");
        assert_eq!(info.conversion, crate::color::Conversion::NotConverted);
        // A desc declaring 100000 bytes with only ~3000 in the
        // tag was read as its first 2048 and trusted.
        let mut bytes = b"sRGB\0".to_vec();
        bytes.extend(vec![b' '; 3000]);
        let profile = icc_profile(vec![(b"desc", desc_tag(100_000, &bytes))]);
        let info = crate::color::color_info(&jpeg_with_icc(&profile)).unwrap();
        assert_eq!(info.conversion, crate::color::Conversion::NotConverted);
    }

    type Entry = (u16, u16, u32, Vec<u8>);

    fn shorts(values: &[u16]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    fn longs(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    fn ifd_bytes(entries: &[Entry], ifd_offset: usize) -> Vec<u8> {
        let mut out = (entries.len() as u16).to_le_bytes().to_vec();
        let external_at = ifd_offset + 2 + entries.len() * 12 + 4;
        let mut external = Vec::new();
        for (tag, ty, count, value) in entries {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&ty.to_le_bytes());
            out.extend_from_slice(&count.to_le_bytes());
            if value.len() <= 4 {
                let mut field = value.clone();
                field.resize(4, 0);
                out.extend_from_slice(&field);
            } else {
                out.extend_from_slice(&((external_at + external.len()) as u32).to_le_bytes());
                external.extend_from_slice(value);
                if external.len() % 2 == 1 {
                    external.push(0);
                }
            }
        }
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend(external);
        out
    }

    #[test]
    fn exif_exififd_wins_and_singletons_are_single() {
        // IFD0 ISO 100 shadowed ExifIFD ISO 6400 (first label
        // wins), and count-2 Orientation/Shutter read element
        // zero of an ambiguous pair.
        let exif_entries: Vec<Entry> = vec![
            (
                0x829A,
                5,
                2,
                [1u32, 250, 2, 1]
                    .iter()
                    .flat_map(|v| v.to_le_bytes())
                    .collect(),
            ),
            (0x8827, 3, 1, shorts(&[6400])),
        ];
        let ifd0_len = |ptr: u32| {
            ifd_bytes(
                &[
                    (0x0112, 4, 2, longs(&[6, 3])),
                    (0x8827, 3, 1, shorts(&[100])),
                    (0x8769, 4, 1, longs(&[ptr])),
                ],
                8,
            )
            .len()
        };
        let exif_at = 8 + ifd0_len(0);
        let mut tiff = b"II".to_vec();
        tiff.extend_from_slice(&42u16.to_le_bytes());
        tiff.extend_from_slice(&8u32.to_le_bytes());
        tiff.extend(ifd_bytes(
            &[
                (0x0112, 4, 2, longs(&[6, 3])),
                (0x8827, 3, 1, shorts(&[100])),
                (0x8769, 4, 1, longs(&[exif_at as u32])),
            ],
            8,
        ));
        tiff.extend(ifd_bytes(&exif_entries, exif_at));
        let fields = crate::exif::parse_exif_fields(&tiff);
        let get = |label: &str| {
            fields
                .iter()
                .find(|(l, _)| l == label)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(get("ISO"), Some("6400"), "ExifIFD is authoritative");
        assert_eq!(get("Orientation"), None, "count-2 singleton is ambiguous");
        assert_eq!(get("Shutter"), None, "count-2 singleton is ambiguous");
    }

    // ------------------------------------------------------ TIFF / ICO / TGA

    fn build_tiff<F: Fn(usize) -> Vec<Entry>>(make: F, segment: &[u8]) -> Vec<u8> {
        let probe = make(0);
        let segment_at = 8 + ifd_bytes(&probe, 8).len();
        let entries = make(segment_at);
        let mut out = b"II".to_vec();
        out.extend_from_slice(&42u16.to_le_bytes());
        out.extend_from_slice(&8u32.to_le_bytes());
        out.extend(ifd_bytes(&entries, 8));
        assert_eq!(out.len(), segment_at);
        out.extend_from_slice(segment);
        out
    }

    #[test]
    fn tiff_jpeg_segment_trailing_bytes_refused() {
        // 200 one-pixel tiles all declaring the same segment:
        // a valid 1x1 JPEG plus 100 KB of junk after EOI. The
        // declared stream was copied and decoded per tile,
        // junk included, and the file reported clean.
        let jpeg = crate::edit::ExportFormat::Jpeg.encode(&Image::new(1, 1, vec![0xff20_4060]));
        let mut segment = jpeg;
        segment.extend(vec![0xABu8; 100_000]);
        let declared = segment.len() as u32;
        let data = build_tiff(
            |seg_at| {
                vec![
                    (256, 4, 1, longs(&[20])),
                    (257, 4, 1, longs(&[10])),
                    (258, 3, 3, shorts(&[8, 8, 8])),
                    (259, 3, 1, shorts(&[7])),
                    (262, 3, 1, shorts(&[2])),
                    (277, 3, 1, shorts(&[3])),
                    (284, 3, 1, shorts(&[1])),
                    (322, 4, 1, longs(&[1])),
                    (323, 4, 1, longs(&[1])),
                    (324, 4, 200, longs(&vec![seg_at as u32; 200])),
                    (325, 4, 200, longs(&vec![declared; 200])),
                ]
            },
            &segment,
        );
        assert!(crate::tiff::decode_tiff(&data).is_err());
    }

    #[test]
    fn tiff_segment_declared_trailing_bytes_refused() {
        // PackBits segment that fills the strip in 2 bytes but
        // declares 1002: the extra 1000 bytes were silently
        // ignored. Same for an uncompressed strip declaring
        // past its geometry.
        for (compression, mut segment) in [
            (32773u16, vec![0xFBu8, 0x40]),
            (1u16, vec![10u8, 20, 30, 40, 50, 60]),
        ] {
            segment.extend(vec![0xCDu8; 1000]);
            let declared = segment.len() as u32;
            let data = build_tiff(
                |seg_at| {
                    vec![
                        (256, 4, 1, longs(&[2])),
                        (257, 4, 1, longs(&[1])),
                        (258, 3, 3, shorts(&[8, 8, 8])),
                        (259, 3, 1, shorts(&[compression])),
                        (262, 3, 1, shorts(&[2])),
                        (273, 4, 1, longs(&[seg_at as u32])),
                        (277, 3, 1, shorts(&[3])),
                        (278, 4, 1, longs(&[1])),
                        (279, 4, 1, longs(&[declared])),
                        (284, 3, 1, shorts(&[1])),
                    ]
                },
                &segment,
            );
            assert!(
                crate::tiff::decode_tiff(&data).is_err(),
                "compression {compression} trailing bytes accepted"
            );
        }
    }

    fn ico(entries: &[(u8, u8, u16, Vec<u8>)], gap: usize) -> Vec<u8> {
        let mut out = vec![0, 0, 1, 0];
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        let mut offset = 6 + entries.len() * 16 + gap;
        for (w, h, bpp, data) in entries {
            out.push(*w);
            out.push(*h);
            out.push(0);
            out.push(0);
            out.extend_from_slice(&1u16.to_le_bytes());
            out.extend_from_slice(&bpp.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(offset as u32).to_le_bytes());
            offset += data.len();
        }
        out.extend(vec![0xEEu8; gap]);
        for (_, _, _, data) in entries {
            out.extend_from_slice(data);
        }
        out
    }

    #[test]
    fn ico_every_entry_validated_and_no_gaps() {
        let png = crate::edit::ExportFormat::Png.encode(&Image::new(1, 1, vec![0xff20_4060]));
        // Only the largest entry was decoded; a garbage second
        // entry rode along in a "clean" icon.
        let data = ico(&[(1, 1, 32, png.clone()), (1, 1, 32, vec![0xFF; 32])], 0);
        assert!(crate::formats::decode_ico(&data).is_err());
        // Bytes between the directory and the first entry are
        // accounted by nobody.
        let data = ico(&[(1, 1, 32, png.clone()), (1, 1, 32, png)], 100);
        assert!(crate::formats::decode_ico(&data).is_err());
    }

    #[test]
    fn tga_footer_areas_must_account_for_bytes() {
        let mut tga = vec![0u8; 18];
        tga[2] = 2; // truecolour
        tga[12..14].copy_from_slice(&1u16.to_le_bytes());
        tga[14..16].copy_from_slice(&1u16.to_le_bytes());
        tga[16] = 24;
        tga[17] = 0x20; // top origin
        tga.extend_from_slice(&[0, 0, 255]); // one BGR pixel
        let pixel_end = tga.len();
        // 100 junk bytes, then a footer whose extension offset
        // points at the last junk byte: accounted for nothing.
        let mut bad = tga.clone();
        bad.extend(vec![0x5Au8; 100]);
        let footer_at = bad.len();
        bad.extend_from_slice(&((footer_at - 1) as u32).to_le_bytes());
        bad.extend_from_slice(&0u32.to_le_bytes());
        bad.extend_from_slice(b"TRUEVISION-XFILE.\0");
        assert!(crate::formats::decode_tga(&bad).is_err());
        // Guard: a real 495-byte extension area tiling the gap
        // still decodes.
        let mut good = tga.clone();
        let mut ext = 495u16.to_le_bytes().to_vec();
        ext.resize(495, 0);
        good.extend(ext);
        good.extend_from_slice(&(pixel_end as u32).to_le_bytes());
        good.extend_from_slice(&0u32.to_le_bytes());
        good.extend_from_slice(b"TRUEVISION-XFILE.\0");
        assert!(crate::formats::decode_tga(&good).is_ok());
        // Guard: an empty developer directory (count 0).
        let mut good = tga;
        good.extend_from_slice(&0u16.to_le_bytes());
        good.extend_from_slice(&0u32.to_le_bytes());
        good.extend_from_slice(&(pixel_end as u32).to_le_bytes());
        good.extend_from_slice(b"TRUEVISION-XFILE.\0");
        assert!(crate::formats::decode_tga(&good).is_ok());
    }

    // ------------------------------------------------------ agent / tools

    #[test]
    fn rename_cannot_adopt_planted_target_sidecar() {
        // old.jpg has no edit; a sidecar planted at the target
        // name was silently adopted by the renamed photo.
        let dir = temp_dir("rename-adopt");
        let old = dir.join("old.jpg");
        std::fs::write(&old, b"jpeg").unwrap();
        std::fs::write(
            dir.join("new.jpg.crabbyedit"),
            "crabby-edit 1\nbrightness 0.5000\n",
        )
        .unwrap();
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![old.clone()], 0), perms());
        assert!(api.rename_image(0, "new.jpg", true, 1).is_err());
        assert!(old.exists());
        assert_eq!(api.gallery.paths, vec![old]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_edit_refuses_ghost_and_nonimage() {
        let dir = temp_dir("restore-ghost");
        // Photo deleted externally: undo wrote a fresh ghost
        // sidecar and reported success.
        let ghost = dir.join("ghost.jpg");
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![ghost.clone()], 0), perms());
        assert!(api
            .restore_edit(0, None, Some("crabby-edit 1\nbrightness 0.5000\n"), true, 1)
            .is_err());
        assert!(!dir.join("ghost.jpg.crabbyedit").exists());
        // Non-image gallery entry: undo deleted its sidecar.
        let notes = dir.join("notes.txt");
        std::fs::write(&notes, b"text").unwrap();
        let sidecar = dir.join("notes.txt.crabbyedit");
        std::fs::write(&sidecar, "crabby-edit 1\nbrightness 0.5000\n").unwrap();
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![notes], 0), perms());
        assert!(api
            .restore_edit(0, Some("crabby-edit 1\nbrightness 0.5000\n"), None, true, 2)
            .is_err());
        assert!(sidecar.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_filter_label_is_corrupt_everywhere() {
        // Accepted by from_sidecar/current_edit/edit/restore,
        // rejected only at export: the photo was unexportable
        // while every edit verb reported success.
        assert!(crate::edit::EditStack::from_sidecar("crabby-edit 1\nfilter Evil\n").is_none());
        assert!(
            crate::edit::EditStack::from_sidecar("crabby-edit 1\nfilter Gaussian Blur\n").is_some()
        );
        // Tab-separated label: parsed by from_sidecar but the
        // export/agent line scans looked for "filter " and
        // silently dropped it.
        let dir = temp_dir("filter-tab");
        let photo = dir.join("a.png");
        let img = Image::new(1, 1, vec![0xffff_ffff]);
        std::fs::write(&photo, crate::edit::ExportFormat::Png.encode(&img)).unwrap();
        std::fs::write(
            dir.join("a.png.crabbyedit"),
            "crabby-edit 1\nfilter\tInvert\n",
        )
        .unwrap();
        let exported = crate::tools::load_for_export(&photo).unwrap();
        assert_eq!(exported.pixels[0] & 0x00ff_ffff, 0, "Invert applied");
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![photo], 0), perms());
        let outcome = api
            .edit_image(0, crate::edit::EditStack::default(), true, 1)
            .unwrap();
        assert!(
            outcome
                .applied_sidecar
                .as_deref()
                .is_some_and(|t| t.contains("Invert")),
            "identity edit dropped the tab-form filter: {:?}",
            outcome.applied_sidecar
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn iptc_city_country_need_location_grant() {
        // EXIF GPS is behind can_read_location; IPTC
        // city/country in the same report were not.
        let iim = |dataset: u8, text: &str| {
            let mut out = vec![0x1C, 2, dataset];
            out.extend_from_slice(&(text.len() as u16).to_be_bytes());
            out.extend_from_slice(text.as_bytes());
            out
        };
        let mut iptc = iim(105, "Headline");
        iptc.extend(iim(90, "Paris"));
        iptc.extend(iim(101, "France"));
        let mut irb = b"8BIM".to_vec();
        irb.extend_from_slice(&0x0404u16.to_be_bytes());
        irb.extend_from_slice(&[0, 0]); // empty Pascal name, padded
        irb.extend_from_slice(&(iptc.len() as u32).to_be_bytes());
        irb.extend_from_slice(&iptc);
        if iptc.len() % 2 == 1 {
            irb.push(0);
        }
        let mut payload = b"Photoshop 3.0\0".to_vec();
        payload.extend(irb);
        let dir = temp_dir("iptc-location");
        let photo = dir.join("a.jpg");
        std::fs::write(&photo, jpeg_with(jpeg_segment(0xED, &payload))).unwrap();
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![photo], 0), perms());
        let report = api.read_metadata(None, 1).unwrap();
        assert_eq!(report.iptc.headline.as_deref(), Some("Headline"));
        assert_eq!(report.iptc.city, None);
        assert_eq!(report.iptc.country, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_scan_charges_failed_files() {
        // The aggregate byte budget only charged successes:
        // nine 512 MiB undecodable files were all read whole
        // and the 4 GiB budget never tripped.
        let dir = temp_dir("scan-charge");
        let mut paths = Vec::new();
        for i in 0..9 {
            let path = dir.join(format!("big{i}.jpg"));
            let file = std::fs::File::create(&path).unwrap();
            file.set_len(512 * 1024 * 1024).unwrap();
            paths.push(path);
        }
        let scan = crate::tools::scan_paths(&paths, 0);
        assert!(
            scan.failures.iter().any(|f| f.contains("scan budget")),
            "budget never tripped: {:?}",
            scan.failures
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_copy_names_fit_filename_limit() {
        // The stem cap counted chars, not bytes: 62 four-byte
        // chars passed it and "-clean.jpg" pushed the
        // component past 255 bytes. A long extension was not
        // capped at all.
        let dir = temp_dir("copy-name");
        let jpeg = crate::edit::ExportFormat::Jpeg.encode(&Image::new(4, 4, vec![0xff80_4020; 16]));
        for name in [
            format!("{}.jpg", "𐍈".repeat(62)),
            format!("a.{}", "x".repeat(250)),
        ] {
            let photo = dir.join(&name);
            std::fs::write(&photo, &jpeg).unwrap();
            let mut api = crate::AgentApi::new(crate::Gallery::new(vec![photo], 0), perms());
            let outcome = api
                .strip_metadata_copy(None, false, true, 1)
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            let written = outcome.path.file_name().unwrap().to_string_lossy();
            assert!(written.len() <= 255, "{written} is {} bytes", written.len());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
