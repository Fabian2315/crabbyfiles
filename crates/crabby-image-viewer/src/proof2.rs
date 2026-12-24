//! Proof/depth round 2: cross-surface consistency harness.
//!
//! Round 1 hardened each parser in isolation (ICC/BigTIFF/
//! export hostile surfaces, then GIF palette / PCX trailer /
//! aggregate TIFF work). The failures that remained were
//! mostly *disagreements between surfaces*: a metadata
//! reader first-winning a duplicate the audit flagged, a
//! strip that reported success on a frameless JPEG, an embed
//! that preserved the old packet it claimed to replace, an
//! audit whose findings cap silently swallowed its own
//! errors, a colour claim ("converted to sRGB") for a
//! profile whose curve evaluated to NaN.
//!
//! [`hard_violations`] is the executable form of that
//! lesson: it runs every untrusted-bytes surface over one
//! input and checks the claims they make against each
//! other. A violation is never "the file is weird" (the
//! audit's job) — it is "two surfaces contradicted each
//! other", which is always a viewer bug.

use render::Image;

/// Cap on violations returned, mirroring the audit cap.
pub const MAX_VIOLATIONS: usize = 32;

fn has_forbidden_text(s: &str) -> bool {
    s.chars().any(|c| {
        (c.is_control() && !c.is_whitespace())
            || matches!(c, '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
    })
}

/// Cross-check every parser surface over `data` and return
/// hard invariant violations (empty = surfaces agree).
/// Bounded: encode round-trips only run on small decoded
/// images, and every underlying parser is already capped.
pub fn hard_violations(data: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |msg: String| {
        if out.len() < MAX_VIOLATIONS {
            out.push(msg);
        }
    };

    // Corpus harness invariants (geometry, caps, strip honesty).
    let outcomes = crate::hostile::run_parsers(data);
    for v in outcomes.invariant_violations {
        push(v);
    }

    // Audit accounting: stored + suppressed must add up, and
    // a suppressed error must still count as an error.
    let audit = crate::hostile::audit_image(data);
    if audit.findings.len() > crate::hostile::MAX_FINDINGS {
        push("audit findings over cap".into());
    }
    let stored_errors = audit
        .findings
        .iter()
        .filter(|f| f.severity == crate::hostile::Severity::Error)
        .count();
    if audit.error_count() != stored_errors + audit.suppressed_errors {
        push("audit error accounting disagrees with stored findings".into());
    }
    if audit.suppressed_errors > 0 && !audit.has_errors() {
        push("audit suppressed errors but reports no errors".into());
    }
    if audit.is_clean() && audit.suppressed > 0 {
        push("audit claims clean with suppressed findings".into());
    }

    // Metadata text hygiene across all three readers.
    for (label, value) in crate::parse_exif_fields(data) {
        if has_forbidden_text(&value) {
            push(format!("EXIF field {label} carries control/bidi text"));
        }
    }
    let xmp = crate::xmp_metadata(data);
    for value in [&xmp.title, &xmp.description, &xmp.creator, &xmp.label]
        .into_iter()
        .flatten()
    {
        if has_forbidden_text(value) {
            push("XMP field carries control/bidi text".into());
        }
    }
    for kw in &xmp.keywords {
        if has_forbidden_text(kw) {
            push("XMP keyword carries control/bidi text".into());
        }
    }
    let iptc = crate::iptc_metadata(data);
    for value in [&iptc.headline, &iptc.caption, &iptc.byline]
        .into_iter()
        .flatten()
    {
        if has_forbidden_text(value) {
            push("IPTC field carries control/bidi text".into());
        }
    }

    // Colour claim vs pixel behaviour: passthrough and
    // not-converted must not touch pixels; converted must
    // be a claim the profile actually supports (checked by
    // re-deriving info, which the NaN-curve fix gates).
    let probe = Image::new(2, 1, vec![0xFF80_4020, 0xFF10_2030]);
    if let Some(info) = crate::color_info(data) {
        let (converted, info2) = crate::apply_color_profile(data, probe.clone());
        if info2.as_ref() != Some(&info) {
            push("color_info and apply_color_profile disagree".into());
        }
        match info.conversion {
            crate::Conversion::SrgbPassthrough | crate::Conversion::NotConverted => {
                if converted.pixels != probe.pixels {
                    push(format!(
                        "colour claim {} but pixels changed",
                        info.conversion.label()
                    ));
                }
            }
            crate::Conversion::ConvertedToSrgb => {}
        }
    }

    // Strip honesty beyond re-strip: the stripped output
    // must audit without metadata-presence findings and
    // keep the decoded geometry.
    if let Ok((clean, _)) = crate::strip_metadata(data, true) {
        let clean_audit = crate::hostile::audit_image(&clean);
        for code in [
            "jpeg-exif-present",
            "jpeg-xmp-present",
            "jpeg-iptc-present",
            "jpeg-comment-present",
            "png-exif-present",
            "png-text-present",
            "webp-exif-present",
            "webp-xmp-present",
            "jpeg-duplicate-metadata",
        ] {
            if clean_audit.has_code(code) {
                push(format!("stripped output still audits as {code}"));
            }
        }
        if let (Ok(before), Ok(after)) = (crate::decode_still(data), crate::decode_still(&clean)) {
            if (before.width, before.height) != (after.width, after.height) {
                push("strip changed decoded geometry".into());
            }
        }
        // Embed round-trip on the stripped copy: the packet
        // written must be the packet read back, exactly once.
        let meta = crate::XmpMetadata {
            title: Some("Proof2 Title".into()),
            rating: Some(3),
            ..Default::default()
        };
        if let Ok((tagged, _)) = crate::embed_xmp(&clean, &meta) {
            let read = crate::xmp_metadata(&tagged);
            if read.title.as_deref() != Some("Proof2 Title") || read.rating != Some(3) {
                push("embed_xmp output does not read back as written".into());
            }
            if crate::hostile::audit_image(&tagged).has_code("jpeg-duplicate-metadata") {
                push("embed_xmp output carries duplicate metadata".into());
            }
        }
    }

    // Animation budget is a retention promise.
    if let Some(anim) = crate::decode_animation(data) {
        if anim.frames.len() > 10_000 {
            push("animation over frame budget".into());
        }
        let total = anim.width as u64 * anim.height as u64 * anim.frames.len() as u64;
        if total > 128 * 1024 * 1024 {
            push("animation over composited-pixel budget".into());
        }
    }

    // Encoder round-trips on small decoded images: every
    // export encoder must produce a file its own decoder
    // (and the audit) accepts at the same geometry.
    if let Ok(img) = crate::decode_still(data) {
        if img.width as u64 * img.height as u64 <= 1_000_000 {
            let encoders: [(&str, Vec<u8>); 6] = [
                ("qoi", crate::encode_qoi(&img)),
                ("tga", crate::encode_tga(&img)),
                ("gif", crate::formats::encode_gif(&img)),
                ("pcx", crate::encode_pcx(&img)),
                ("pam", crate::encode_pam(&img)),
                ("tiff", crate::encode_tiff(&img)),
            ];
            for (name, bytes) in encoders {
                if bytes.is_empty() {
                    continue;
                }
                match crate::decode_still(&bytes) {
                    Ok(back) => {
                        if (back.width, back.height) != (img.width, img.height) {
                            push(format!("{name} round-trip changed geometry"));
                        }
                    }
                    Err(e) => push(format!("{name} encoder output does not decode: {e}")),
                }
                let enc_audit = crate::hostile::audit_image(&bytes);
                if enc_audit.has_errors() {
                    push(format!(
                        "{name} encoder output audits with errors: {}",
                        enc_audit.summary()
                    ));
                }
            }
        }
    }

    out
}

/// Seeded cross-check sweep: mutate each seed and require
/// surface agreement on every case. Returns the first
/// violations found (bounded), for test diagnostics.
pub fn cross_check_sweep(seeds: &[Vec<u8>], iterations: usize, seed: u64) -> Vec<String> {
    let mut rng = crate::hostile::Rng::new(seed);
    let mut violations = Vec::new();
    for base in seeds {
        for _ in 0..iterations {
            let rounds = 1 + rng.below(8);
            let case = crate::hostile::mutate(base, &mut rng, rounds);
            for v in hard_violations(&case) {
                if violations.len() < MAX_VIOLATIONS {
                    violations.push(v);
                }
            }
        }
    }
    violations
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hostile::{audit_image, seed_corpus};

    fn jpeg_segment(marker: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![0xFF, marker];
        v.extend(((payload.len() + 2) as u16).to_be_bytes());
        v.extend(payload);
        v
    }
    fn sof0(w: u16, h: u16) -> Vec<u8> {
        jpeg_segment(
            0xC0,
            &[
                8,
                (h >> 8) as u8,
                h as u8,
                (w >> 8) as u8,
                w as u8,
                1,
                1,
                0x11,
                0,
            ],
        )
    }
    fn sos() -> Vec<u8> {
        let mut v = jpeg_segment(0xDA, &[1, 1, 0, 0, 63, 0]);
        v.extend([0x11, 0x22, 0xFF, 0x00, 0x33]); // entropy incl. stuffed FF
        v
    }
    fn sof2(w: u16, h: u16) -> Vec<u8> {
        // Progressive frame (proof16: duplicate baseline
        // scans are refused, so interleaved-XMP fixtures
        // use a real DC + AC scan pair).
        jpeg_segment(
            0xC2,
            &[
                8,
                (h >> 8) as u8,
                h as u8,
                (w >> 8) as u8,
                w as u8,
                1,
                1,
                0x11,
                0,
            ],
        )
    }
    fn sos_dc() -> Vec<u8> {
        let mut v = jpeg_segment(0xDA, &[1, 1, 0, 0, 0, 0]);
        v.extend([0x11, 0x22]);
        v
    }
    fn sos_ac() -> Vec<u8> {
        let mut v = jpeg_segment(0xDA, &[1, 1, 0, 1, 63, 0]);
        v.extend([0x33, 0x44]);
        v
    }
    fn jpeg_tables() -> Vec<u8> {
        let mut v = jpeg_segment(0xDB, &{
            let mut b = vec![0u8];
            b.extend([16u8; 64]);
            b
        });
        v.extend(jpeg_segment(0xC4, &{
            let mut b = vec![0u8, 1];
            b.extend([0u8; 15]);
            b.push(0);
            b
        }));
        v.extend(jpeg_segment(0xC4, &{
            let mut b = vec![0x10u8, 1];
            b.extend([0u8; 15]);
            b.push(0);
            b
        }));
        v
    }
    fn minimal_jpeg(extra_before: &[u8]) -> Vec<u8> {
        let mut v = vec![0xFF, 0xD8];
        v.extend(extra_before);
        // Proof15: strip/embed require defined tables.
        v.extend(jpeg_segment(0xDB, &{
            let mut b = vec![0u8];
            b.extend([16u8; 64]);
            b
        }));
        v.extend(jpeg_segment(0xC4, &{
            let mut b = vec![0u8, 1];
            b.extend([0u8; 15]);
            b.push(0);
            b
        }));
        v.extend(jpeg_segment(0xC4, &{
            let mut b = vec![0x10u8, 1];
            b.extend([0u8; 15]);
            b.push(0);
            b
        }));
        v.extend(sof0(2, 2));
        v.extend(sos());
        v.extend([0xFF, 0xD9]);
        v
    }
    fn xmp_app1(title: &str) -> Vec<u8> {
        let packet = format!(
            "<x:xmpmeta><rdf:RDF><rdf:Description><dc:title><rdf:Alt><rdf:li>{title}</rdf:li></rdf:Alt></dc:title></rdf:Description></rdf:RDF></x:xmpmeta>"
        );
        let mut payload = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
        payload.extend(packet.as_bytes());
        jpeg_segment(0xE1, &payload)
    }
    fn png_chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut v = (body.len() as u32).to_be_bytes().to_vec();
        v.extend(kind);
        v.extend(body);
        let mut crc_input = kind.to_vec();
        crc_input.extend(body);
        v.extend(crate::hostile::crc32(&crc_input).to_be_bytes());
        v
    }
    fn webp_chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut v = kind.to_vec();
        v.extend((body.len() as u32).to_le_bytes());
        v.extend(body);
        if body.len() % 2 == 1 {
            v.push(0);
        }
        v
    }
    fn webp_wrap(chunks: Vec<u8>) -> Vec<u8> {
        let mut out = b"RIFF".to_vec();
        out.extend(((4 + chunks.len()) as u32).to_le_bytes());
        out.extend(b"WEBP");
        out.extend(chunks);
        out
    }

    #[test]
    fn seeds_have_no_hard_violations() {
        for (name, seed) in seed_corpus() {
            let v = hard_violations(&seed);
            assert!(v.is_empty(), "seed {name}: {v:?}");
        }
    }

    #[test]
    fn seeded_cross_check_sweep_agrees() {
        let seeds: Vec<Vec<u8>> = seed_corpus().into_iter().map(|(_, s)| s).collect();
        let v = cross_check_sweep(&seeds, 12, 0xC0FFEE);
        assert!(v.is_empty(), "{v:?}");
    }

    #[test]
    fn audit_findings_cap_cannot_swallow_errors() {
        // 128 COM segments fill the findings cap with info;
        // the missing-SOF/SOS errors generated afterwards
        // must still count.
        let mut jpeg = vec![0xFF, 0xD8];
        for _ in 0..128 {
            jpeg.extend(jpeg_segment(0xFE, &[]));
        }
        jpeg.extend([0xFF, 0xD9]);
        let report = audit_image(&jpeg);
        assert!(report.has_errors(), "{report:?}");
        assert!(report.suppressed_errors >= 2, "{report:?}");
        assert!(!report.is_clean());
        assert!(
            report.summary().contains("suppressed"),
            "{}",
            report.summary()
        );
    }

    #[test]
    fn jpeg_audit_duplicate_sof_sos_order_and_components() {
        let mut dup = vec![0xFF, 0xD8];
        dup.extend(sof0(2, 2));
        dup.extend(sof0(4, 4));
        dup.extend(sos());
        dup.extend([0xFF, 0xD9]);
        assert!(audit_image(&dup).has_code("jpeg-duplicate-sof"));

        let mut early_sos = vec![0xFF, 0xD8];
        early_sos.extend(sos());
        early_sos.extend([0xFF, 0xD9]);
        assert!(audit_image(&early_sos).has_code("jpeg-sos-before-sof"));

        // SOF declaring 3 components in a 1-component segment.
        let bad = minimal_jpeg(&jpeg_segment(0xC0, &[8, 0, 2, 0, 2, 3, 1, 0x11, 0]));
        assert!(audit_image(&bad).has_code("jpeg-bad-sof-components"));
        // Precision 99 is not a JPEG precision.
        let bad = minimal_jpeg(&jpeg_segment(0xC0, &[99, 0, 2, 0, 2, 1, 1, 0x11, 0]));
        assert!(audit_image(&bad).has_code("jpeg-bad-sof-precision"));
    }

    #[test]
    fn duplicate_metadata_is_ambiguous_not_first_wins() {
        // Two XMP packets with different titles.
        let mut jpeg = vec![0xFF, 0xD8];
        jpeg.extend(xmp_app1("First"));
        jpeg.extend(xmp_app1("Second"));
        jpeg.extend(sof0(2, 2));
        jpeg.extend(sos());
        jpeg.extend([0xFF, 0xD9]);
        assert!(crate::xmp_metadata(&jpeg).title.is_none());
        assert!(audit_image(&jpeg).has_code("jpeg-duplicate-metadata"));

        // XMP between scans (progressive shape): reader,
        // audit and strip must agree it exists — and strip
        // removes it.
        let mut prog = vec![0xFF, 0xD8];
        prog.extend(jpeg_tables());
        prog.extend(sof2(2, 2));
        prog.extend(sos_dc());
        prog.extend(xmp_app1("Interleaved"));
        prog.extend(sos_ac());
        prog.extend([0xFF, 0xD9]);
        assert_eq!(
            crate::xmp_metadata(&prog).title.as_deref(),
            Some("Interleaved")
        );
        let (clean, _) = crate::strip_metadata(&prog, false).unwrap();
        assert!(crate::xmp_metadata(&clean).title.is_none());
        assert!(hard_violations(&prog).is_empty());
    }

    #[test]
    fn embed_replaces_interleaved_appended_and_extended_xmp() {
        let meta = crate::XmpMetadata {
            title: Some("New".into()),
            ..Default::default()
        };
        // Old packet between scans.
        let mut prog = vec![0xFF, 0xD8];
        prog.extend(jpeg_tables());
        prog.extend(sof2(2, 2));
        prog.extend(sos_dc());
        prog.extend(xmp_app1("Old"));
        prog.extend(sos_ac());
        prog.extend([0xFF, 0xD9]);
        let (tagged, report) = crate::embed_xmp(&prog, &meta).unwrap();
        assert!(report.replaced_existing);
        assert_eq!(crate::xmp_metadata(&tagged).title.as_deref(), Some("New"));
        assert!(!tagged.windows(3).any(|w| w == b"Old"));

        // Old packet appended after EOI.
        let mut appended = minimal_jpeg(&[]);
        appended.extend(xmp_app1("Appended"));
        let (tagged, _) = crate::embed_xmp(&appended, &meta).unwrap();
        assert!(!tagged.windows(8).any(|w| w == b"Appended"));

        // Extended XMP packet is dropped too.
        let mut ext_payload = b"http://ns.adobe.com/xmp/extension/\0".to_vec();
        ext_payload.extend(b"guid-and-overflow");
        let with_ext = minimal_jpeg(&jpeg_segment(0xE1, &ext_payload));
        let (tagged, report) = crate::embed_xmp(&with_ext, &meta).unwrap();
        assert!(report.replaced_existing);
        assert!(!tagged.windows(9).any(|w| w == b"guid-and-"));

        // Frameless JPEGs are not embeddable.
        assert!(crate::embed_xmp(&[0xFF, 0xD8, 0xFF, 0xD9], &meta).is_err());
    }

    #[test]
    fn strip_requires_a_complete_jpeg_and_keeps_adobe_transform() {
        assert!(crate::strip_metadata(&[0xFF, 0xD8, 0xFF, 0xD9], false).is_err());
        let mut truncated = vec![0xFF, 0xD8];
        truncated.extend(sof0(2, 2));
        truncated.extend(sos()); // entropy, no EOI
        assert!(crate::strip_metadata(&truncated, false).is_err());

        // JFIF thumbnail + MP-Extension APP2 removed; Adobe
        // APP14 transform kept.
        let mut jfif = b"JFIF\0".to_vec();
        jfif.extend([1, 1, 0, 0, 1, 0, 1, 1, 1]); // thumb 1x1
        jfif.extend([255, 0, 0]);
        let mut jpeg = vec![0xFF, 0xD8];
        jpeg.extend(jpeg_segment(0xE0, &jfif));
        jpeg.extend(jpeg_segment(0xE2, b"MP Extension\0secret"));
        let mut adobe = b"Adobe".to_vec();
        adobe.extend([0, 100, 0, 0, 0, 0, 0]);
        jpeg.extend(jpeg_segment(0xEE, &adobe));
        jpeg.extend(jpeg_tables());
        jpeg.extend(sof0(2, 2));
        jpeg.extend(sos());
        jpeg.extend([0xFF, 0xD9]);
        let (clean, report) = crate::strip_metadata(&jpeg, false).unwrap();
        assert!(!clean.windows(6).any(|w| w == b"secret"));
        assert!(clean.windows(5).any(|w| w == b"Adobe"));
        assert!(report.removed.iter().any(|r| r.contains("APP2")));
    }

    #[test]
    fn strip_png_webp_unknown_chunks_and_trailing() {
        // PNG with a private ancillary chunk + trailing junk.
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend(png_chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
        png.extend(png_chunk(b"prVt", b"gps-secret"));
        png.extend(png_chunk(
            b"IDAT",
            &[0x78, 0x01, 1, 4, 0, 0xFB, 0xFF, 0, 255, 0, 0, 3, 1, 1, 0],
        ));
        png.extend(png_chunk(b"IEND", &[]));
        png.extend(b"appended");
        let (clean, report) = crate::strip_metadata(&png, false).unwrap();
        assert!(!clean.windows(10).any(|w| w == b"gps-secret"));
        assert!(!clean.windows(8).any(|w| w == b"appended"));
        assert!(report.removed.iter().any(|r| r.contains("trailing")));

        // WebP unknown chunk removed; VP8X-only refused.
        let mut chunks = webp_chunk(b"VP8X", &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        chunks.extend(webp_chunk(
            b"VP8 ",
            &[0x30, 0, 0, 0x9D, 1, 0x2A, 1, 0, 1, 0, 0],
        ));
        chunks.extend(webp_chunk(b"SECR", b"location"));
        let webp = webp_wrap(chunks);
        let (clean, _) = crate::strip_metadata(&webp, false).unwrap();
        assert!(!clean.windows(8).any(|w| w == b"location"));
        let no_image = webp_wrap(webp_chunk(b"VP8X", &[0; 10]));
        assert!(crate::strip_metadata(&no_image, false).is_err());
        let meta = crate::XmpMetadata {
            title: Some("T".into()),
            ..Default::default()
        };
        assert!(crate::embed_xmp(&no_image, &meta).is_err());
    }

    #[test]
    fn audit_pam_pfm_huge_dimensions_do_not_overflow() {
        // w*h*depth saturates u64; the old trailing multiply
        // panicked in debug and wrapped in release.
        let pam = b"P7\nWIDTH 9223372036854775808\nHEIGHT 2\nDEPTH 4\nMAXVAL 65535\nENDHDR\n";
        let report = crate::hostile::audit_pam(pam);
        assert!(report.has_errors());
        let pfm = b"PF\n9223372036854775808 2\n-1.0\n";
        assert!(crate::hostile::audit_pfm(pfm).has_errors());
        // ENDHDR mentioned in a comment is not the header end.
        let pam2 = b"P7\n# ENDHDR\nWIDTH 1\nHEIGHT 1\nDEPTH 1\nMAXVAL 255\nENDHDR\n\x7f";
        assert!(!crate::hostile::audit_pam(pam2).has_errors());
        assert!(crate::decode_pam(pam2).is_ok());
    }

    #[test]
    fn gif_webp_png_audit_strictness() {
        // GIF image descriptor outside the logical screen.
        let mut gif = b"GIF89a".to_vec();
        gif.extend([2, 0, 2, 0, 0x80, 0, 0]); // 2x2, GCT 2 entries
        gif.extend([0; 6]);
        gif.push(0x2C);
        gif.extend([1, 0, 0, 0, 2, 0, 2, 0, 0]); // at x=1, w=2 > screen
        gif.push(2);
        gif.extend([2, 0x44, 0x01, 0]);
        gif.push(0x3B);
        assert!(audit_image(&gif).has_code("gif-image-outside-screen"));

        // WebP duplicate ICCP + VP8X not first.
        let mut chunks = webp_chunk(b"VP8 ", &[0x10, 2, 0, 0x9D, 1, 0x2A, 1, 0, 1, 0]);
        chunks.extend(webp_chunk(b"VP8X", &[0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        chunks.extend(webp_chunk(b"ICCP", b"a"));
        chunks.extend(webp_chunk(b"ICCP", b"b"));
        let report = audit_image(&webp_wrap(chunks));
        assert!(report.has_code("webp-duplicate-chunk"), "{report:?}");
        assert!(report.has_code("webp-vp8x-not-first"), "{report:?}");

        // PNG duplicate PLTE + non-consecutive IDAT.
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend(png_chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 3, 0, 0, 0]));
        png.extend(png_chunk(b"PLTE", &[0, 0, 0]));
        png.extend(png_chunk(b"PLTE", &[255, 255, 255]));
        png.extend(png_chunk(b"IDAT", &[0x78, 0x01]));
        png.extend(png_chunk(b"tEXt", b"k\0v"));
        png.extend(png_chunk(b"IDAT", &[0x78, 0x01]));
        png.extend(png_chunk(b"IEND", &[]));
        let report = audit_image(&png);
        assert!(
            report.has_code("png-duplicate-singleton-chunk"),
            "{report:?}"
        );
        assert!(report.has_code("png-idat-not-consecutive"), "{report:?}");
    }

    #[test]
    fn exif_bigtiff_huge_ifd_and_pointer_value_and_sanitization() {
        // BigTIFF IFD offset near usize::MAX: no panic, no fields.
        let mut big = b"MM".to_vec();
        big.extend(43u16.to_be_bytes());
        big.extend(8u16.to_be_bytes());
        big.extend(0u16.to_be_bytes());
        big.extend((u64::MAX - 4).to_be_bytes());
        assert!(crate::parse_exif_fields(&big).is_empty());
        assert!(crate::parse_orientation(&big).is_none());

        // ISO as SHORT count 3 (value is an offset pointer):
        // the pointer bytes must not be reported as ISO.
        // Layout: header, IFD0(1 entry), value array at 26.
        let mut tiff = b"II".to_vec();
        tiff.extend(42u16.to_le_bytes());
        tiff.extend(8u32.to_le_bytes());
        tiff.extend(1u16.to_le_bytes());
        tiff.extend(0x8827u16.to_le_bytes()); // ISO
        tiff.extend(3u16.to_le_bytes()); // SHORT
        tiff.extend(3u32.to_le_bytes()); // count 3 -> offset
        tiff.extend(26u32.to_le_bytes());
        tiff.extend(0u32.to_le_bytes()); // next IFD
        tiff.extend(400u16.to_le_bytes());
        tiff.extend(0u16.to_le_bytes());
        tiff.extend(0u16.to_le_bytes());
        let fields = crate::parse_exif_fields(&tiff);
        assert!(
            fields.iter().any(|(l, v)| l == "ISO" && v == "400"),
            "{fields:?}"
        );
    }

    #[test]
    fn pcx_grayscale_and_missing_palette_and_padded_bpl() {
        // Grayscale 8bpp version 5, palette info 2, no trailer.
        let mut gray = vec![0u8; 128];
        gray[0] = 0x0A;
        gray[12] = 72; // hdpi (proof16: zero DPI refused)
        gray[14] = 72; // vdpi
        gray[1] = 5;
        gray[2] = 1;
        gray[3] = 8;
        gray[8] = 1; // xmax=1 -> w=2
        gray[65] = 1;
        gray[66] = 2; // bpl
        gray[68] = 2; // grayscale
        gray.extend([10, 0xC1, 200]); // 200 >= 0xC0 needs an RLE escape
        let img = crate::decode_pcx(&gray).unwrap();
        assert_eq!(img.pixels[1] & 0xFF, 200);

        // Same but colour (info 1) with no trailer: refused.
        let mut colour = gray.clone();
        colour[68] = 1;
        assert!(crate::decode_pcx(&colour).is_err());

        // Heavily padded bytes-per-line is valid-large, not forged.
        let mut padded = vec![0u8; 128];
        padded[0] = 0x0A;
        padded[12] = 72; // hdpi (proof16: zero DPI refused)
        padded[14] = 72; // vdpi
        padded[1] = 5;
        padded[2] = 1;
        padded[3] = 8;
        padded[65] = 3;
        padded[68] = 1;
        padded[66] = 200; // bpl 200 for w=1
                          // Proof15: padding bytes must be zero (nonzero
                          // padding is a secret carrier); bpl itself stays
                          // heavily padded.
        for _ in 0..3 {
            padded.extend([
                0xC1,
                7,
                0xC0 | 63,
                0,
                0xC0 | 63,
                0,
                0xC0 | 63,
                0,
                0xC0 | 10,
                0,
            ]);
        }
        assert!(crate::decode_pcx(&padded).is_ok());

        // Invalid bpp/planes combo is not a PCX.
        let mut bad = gray.clone();
        bad[3] = 4;
        bad[65] = 3;
        assert!(!crate::is_pcx(&bad));
    }

    #[test]
    fn pam_tga_ico_strictness() {
        // PAM extra tokens / BLACKANDWHITE maxval.
        assert!(crate::decode_pam(
            b"P7\nWIDTH 1 junk\nHEIGHT 1\nDEPTH 1\nMAXVAL 255\nENDHDR\n\x00"
        )
        .is_err());
        assert!(crate::decode_pam(
            b"P7\nWIDTH 1\nHEIGHT 1\nDEPTH 1\nMAXVAL 255\nTUPLTYPE BLACKANDWHITE\nENDHDR\n\x00"
        )
        .is_err());
        // TGA footer with unaccounted bytes before it.
        let img = Image::new(1, 1, vec![0xFFFF_0000]);
        let mut tga = crate::encode_tga(&img);
        tga.extend(b"smuggled-metadata!");
        tga.extend([0u8; 8]); // ext/dev offsets zero
        tga.extend(b"TRUEVISION-XFILE.\0");
        assert!(crate::decode_tga(&tga).is_err());
        // ICO entry overlapping the directory.
        let mut ico = vec![0, 0, 1, 0, 1, 0, 1, 1, 0, 0];
        ico.extend(1u16.to_le_bytes());
        ico.extend(32u16.to_le_bytes());
        ico.extend(40u32.to_le_bytes());
        ico.extend(6u32.to_le_bytes()); // offset into directory
        ico.extend([0u8; 40]);
        assert!(crate::decode_ico(&ico).is_err());
    }
}
