//! Proof/depth round 8: hostile / false-ready depth.
//!
//! Round 8 seeds the seams earlier rounds left: XMP date
//! validation panicking on multibyte zone text, forged
//! rating/IPTC values reaching writers and info rows, JPEG
//! APP10/APP15 and PNG iTXt metadata surviving strip, WebP
//! XMP after the image chunk, agent metadata verbs not
//! requiring the EXIF grant, XMP past the agent prefix cap
//! reported as absent, library path-identity and album-name
//! ambiguity, gallery alias selection, recents writer
//! dropping valid entries, checked contact-sheet / export
//! false-success, fit/view forged-state repair, duplicate
//! grouping truncation, and forged histogram/facts stats.
//! Each test failed against the pre-round-8 code unless
//! noted as a guard.

#[cfg(test)]
mod tests {
    use render::Image;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof8-{tag}-{}-{}",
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
        haystack.windows(needle.len().max(1)).any(|w| w == needle)
    }

    // ------------------------------------------------ XMP dates / forged metadata

    #[test]
    fn xmp_date_multibyte_zone_does_not_panic() {
        // Zone text with a multibyte char at byte 2: the
        // validator sliced &zone[..2] on a non-char-boundary
        // and panicked on hostile XMP.
        for zone in ["+a\u{e9}b", "+\u{e9}ab", "+12\u{e9}4", "+\u{1f600}"] {
            let xml = format!(
                "<x:xmpmeta><xmp:CreateDate>2024-01-01T00:00:00{zone}</xmp:CreateDate></x:xmpmeta>"
            );
            let m = crate::parse_xmp(&xml);
            assert!(m.create_date.is_none(), "zone {zone:?} accepted");
        }
        // A well-formed zone still parses.
        let ok = crate::parse_xmp(
            "<x:xmpmeta><xmp:CreateDate>2024-01-01T00:00:00+05:30</xmp:CreateDate></x:xmpmeta>",
        );
        assert_eq!(ok.create_date.as_deref(), Some("2024-01-01T00:00:00+05:30"));
    }

    #[test]
    fn build_xmp_rejects_out_of_range_rating() {
        // rating is documented -1 or 0..=5; the packet builder
        // wrote any forged i8 verbatim, producing a packet the
        // reader itself then refused (write-then-unreadable).
        for rating in [6i8, 127, -2, -128] {
            let meta = crate::XmpMetadata {
                rating: Some(rating),
                ..Default::default()
            };
            assert!(
                crate::build_xmp_packet(&meta).is_err(),
                "rating {rating} written"
            );
        }
        for rating in [-1i8, 0, 5] {
            let meta = crate::XmpMetadata {
                rating: Some(rating),
                ..Default::default()
            };
            let packet = crate::build_xmp_packet(&meta).unwrap();
            assert_eq!(crate::parse_xmp(&packet).rating, Some(rating));
        }
    }

    #[test]
    fn forged_iptc_fields_are_sanitized_like_xmp() {
        // XmpMetadata::fields() sanitizes forged values;
        // IptcMetadata::fields() cloned them raw, so control
        // characters / unbounded text reached the info panel
        // and agent report verbatim.
        let iptc = crate::metadata::IptcMetadata {
            headline: Some(format!("bad\u{1b}[31m{}", "x".repeat(5000))),
            keywords: (0..500).map(|i| format!("k{i}\u{7}")).collect(),
            ..Default::default()
        };
        let fields = iptc.fields();
        for (_, value) in &fields {
            assert!(
                !value.chars().any(|c| c.is_control()),
                "control char in {value:?}"
            );
            assert!(value.chars().count() <= 600, "oversized field row");
        }
        // Keyword row is capped like the parser's.
        let kw = fields
            .iter()
            .find(|(label, _)| label == "IPTC keywords")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        assert!(kw.matches(", ").count() < 100, "keyword row unbounded");
    }

    // ------------------------------------------------ strip/embed carriers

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

    #[test]
    fn strip_jpeg_removes_app10_and_app15() {
        // APP10 (multimedia) and APP15 (graphic arts) are
        // metadata carriers like the other APPn segments;
        // strip kept them while reporting success.
        let mut extra = jpeg_seg(0xEA, b"SECRET-APP10");
        extra.extend(jpeg_seg(0xEF, b"SECRET-APP15"));
        let (out, report) = crate::strip_metadata(&jpeg(extra), false).unwrap();
        assert!(!contains(&out, b"SECRET-APP10"), "APP10 survived strip");
        assert!(!contains(&out, b"SECRET-APP15"), "APP15 survived strip");
        assert!(report.removed.iter().any(|r| r.contains("APP10")));
        assert!(report.removed.iter().any(|r| r.contains("APP15")));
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

    #[test]
    fn strip_png_removes_itxt_text() {
        // iTXt (plain and compressed) is a text carrier like
        // tEXt/zTXt; strip kept it, secrets included.
        let mut plain = b"Comment\0\0\0\0\0".to_vec();
        plain.extend_from_slice(b"SECRET-ITXT-PLAIN");
        let mut compressed = b"Description\0\x01\0\0\0".to_vec();
        compressed.extend(stored_zlib(b"SECRET-ITXT-COMPRESSED"));
        let mut extra = png_chunk(b"iTXt", &plain);
        extra.extend(png_chunk(b"iTXt", &compressed));
        let (out, report) = crate::strip_metadata(&png(extra), false).unwrap();
        assert!(!contains(&out, b"SECRET-ITXT-PLAIN"), "plain iTXt survived");
        assert!(
            !contains(&out, b"iTXt"),
            "compressed iTXt chunk survived strip"
        );
        assert!(report.removed.iter().any(|r| r.contains("iTXt")));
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

    #[test]
    fn webp_xmp_after_image_chunk_is_read_and_stripped() {
        // The WebP spec places XMP after the image data; the
        // reader only looked before VP8/VP8L, so spec-order
        // files reported no XMP and strip left it in place.
        let packet = "<x:xmpmeta><dc:title>AfterImage</dc:title></x:xmpmeta>";
        let mut vp8x = vec![0x04, 0, 0, 0];
        vp8x.extend_from_slice(&[0; 6]);
        let mut chunks = webp_chunk(b"VP8X", &vp8x);
        chunks.extend(webp_chunk(
            b"VP8 ",
            &[0x30, 0, 0, 0x9D, 1, 0x2A, 1, 0, 1, 0, 0],
        ));
        chunks.extend(webp_chunk(b"XMP ", packet.as_bytes()));
        let data = webp(chunks);
        assert_eq!(
            crate::xmp_metadata(&data).title.as_deref(),
            Some("AfterImage"),
            "XMP after image chunk not read"
        );
        let (out, _) = crate::strip_metadata(&data, false).unwrap();
        assert!(!contains(&out, b"AfterImage"), "XMP survived strip");
        assert!(crate::xmp_metadata(&out).title.is_none());
    }

    // ------------------------------------------------ agent permission / prefix

    fn agent_with(perms: crate::AgentPermissions, paths: Vec<PathBuf>) -> crate::AgentApi {
        crate::AgentApi::new(crate::gallery::Gallery::new(paths, 0), perms)
    }

    #[test]
    fn agent_metadata_write_verbs_need_exif_grant() {
        // strip/write copies read and rewrite the file's
        // metadata; read+control alone (no EXIF grant) could
        // destroy or replace metadata the agent may not read.
        let dir = temp_dir("agent-meta-perms");
        let photo = dir.join("a.jpg");
        std::fs::write(&photo, jpeg(Vec::new())).unwrap();
        let perms = crate::AgentPermissions {
            can_read: true,
            can_read_exif: false,
            can_read_location: false,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = agent_with(perms, vec![photo.clone()]);
        assert!(
            api.strip_metadata_copy(None, false, true, 0).is_err(),
            "strip allowed without EXIF grant"
        );
        let meta = crate::XmpMetadata {
            title: Some("T".into()),
            ..Default::default()
        };
        assert!(
            api.write_metadata_copy(None, &meta, true, 0).is_err(),
            "write allowed without EXIF grant"
        );
        // With the grant both work (guard against over-gating).
        let perms = crate::AgentPermissions {
            can_read_exif: true,
            ..perms
        };
        let mut api = agent_with(perms, vec![photo]);
        assert!(api.strip_metadata_copy(None, false, true, 0).is_ok());
        assert!(api.write_metadata_copy(None, &meta, true, 0).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_xmp_past_prefix_cap_is_reported_truncated() {
        // XMP after a >2 MiB pad: read_metadata reported an
        // empty metadata set with prefix_truncated=false
        // because the file-size check compared against the
        // prefix length it had itself capped... (seeded: the
        // report must flag truncation whenever the file is
        // larger than the prefix actually read).
        let dir = temp_dir("agent-xmp-prefix");
        let photo = dir.join("big.png");
        let mut extra = png_chunk(b"tEXt", &{
            let mut d = b"Pad\0".to_vec();
            d.extend(std::iter::repeat_n(b'x', 2 * 1024 * 1024));
            d
        });
        let mut xmp = b"XML:com.adobe.xmp\0".to_vec();
        xmp.extend_from_slice(b"<x:xmpmeta><dc:title>Late</dc:title></x:xmpmeta>");
        extra.extend(png_chunk(b"tEXt", &xmp));
        std::fs::write(&photo, png(extra)).unwrap();
        let perms = crate::AgentPermissions {
            can_read: true,
            can_read_exif: true,
            can_read_location: false,
            can_control: false,
            require_confirmation: true,
        };
        let mut api = agent_with(perms, vec![photo]);
        let report = api.read_metadata(None, 0).unwrap();
        assert!(
            report.prefix_truncated,
            "XMP past prefix cap reported as fully read"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ------------------------------------------------ library identity / albums

    #[test]
    fn library_sidecar_photo_path_spelling_normalized() {
        // Album members were normalized on apply, photo
        // records were not: a respelled photo path silently
        // lost favorite/rating and the next save clobbered it.
        let mut lib = crate::PhotoLibrary::new();
        let id = lib.insert(crate::library::PhotoEntry::new("/pics/a.jpg".into(), 0));
        let applied = lib
            .apply_sidecar_checked("crabby-library 1\nphoto\t/pics/sub/../a.jpg\t1\t5\n")
            .unwrap();
        assert_eq!(applied, 1);
        let photo = lib.get(id).unwrap();
        assert!(photo.favorite);
        assert_eq!(photo.rating, 5);
    }

    #[test]
    fn library_sidecar_reserved_album_is_an_error() {
        // A reserved-name album record was silently dropped
        // with Ok, so the next save erased it without a word.
        let mut lib = crate::PhotoLibrary::new();
        lib.insert(crate::library::PhotoEntry::new("/pics/a.jpg".into(), 0));
        assert!(lib
            .apply_sidecar_checked("crabby-library 1\nalbum\tFavorites\t/pics/a.jpg\n")
            .is_err());
        assert!(lib.user_albums().is_empty());
    }

    #[test]
    fn library_parent_dir_identity_is_lexical() {
        // ".." popped a previous ".." and could not pop at
        // the root: distinct dirs merged, same file split.
        let mut lib = crate::PhotoLibrary::new();
        let a = lib.insert(crate::library::PhotoEntry::new("../..".into(), 0));
        let b = lib.insert(crate::library::PhotoEntry::new(".".into(), 0));
        assert_ne!(a, b, "../.. merged with .");
        let c = lib.insert(crate::library::PhotoEntry::new("/a.jpg".into(), 0));
        let d = lib.insert(crate::library::PhotoEntry::new("/../a.jpg".into(), 0));
        assert_eq!(c, d, "/../a.jpg split from /a.jpg");
        let e = lib.insert(crate::library::PhotoEntry::new("x/../../y.jpg".into(), 0));
        let f = lib.insert(crate::library::PhotoEntry::new("../y.jpg".into(), 0));
        assert_eq!(e, f);
    }

    #[test]
    fn create_album_refuses_folder_and_month_names() {
        // Reserved names covered only the static smart
        // albums; a user album named like a folder/month
        // album made name lookup ambiguous again.
        let mut lib = crate::PhotoLibrary::new();
        // 2024-06-15 UTC.
        lib.insert(crate::library::PhotoEntry::new(
            "/pics/Coast/a.jpg".into(),
            1_718_409_600,
        ));
        assert!(!lib.create_album("Coast"), "folder-name album allowed");
        assert!(!lib.create_album("June 2024"), "month-name album allowed");
        assert!(lib.create_album("Best of Coast"));
    }

    // ------------------------------------------------ gallery / recents

    #[cfg(unix)]
    #[test]
    fn gallery_respelled_target_selects_itself_not_alias() {
        // Opening dir/./z-real.png selected a-alias.png (the
        // first canonical-equal entry) instead of z-real.png.
        let dir = temp_dir("gallery-alias");
        std::fs::write(dir.join("z-real.png"), b"x").unwrap();
        std::os::unix::fs::symlink(dir.join("z-real.png"), dir.join("a-alias.png")).unwrap();
        let (paths, index) = crate::scan_gallery(&dir.join("./z-real.png"));
        assert_eq!(
            paths[index].file_name().unwrap().to_string_lossy(),
            "z-real.png"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recents_writer_keeps_valid_entries_past_bad_ones() {
        // One over-cap path (or a run of empties) made the
        // writer stop before later valid recents, while
        // save() still reported success.
        let huge = PathBuf::from(format!("/{}", "a".repeat(70_000)));
        let r = crate::Recents {
            paths: vec![huge, PathBuf::from("/photos/a.jpg")],
        };
        let back = crate::Recents::from_text(&r.to_text());
        assert!(back.paths.contains(&PathBuf::from("/photos/a.jpg")));

        let mut paths: Vec<PathBuf> = (0..12).map(|_| PathBuf::new()).collect();
        paths.push(PathBuf::from("/photos/b.jpg"));
        let r = crate::Recents { paths };
        let back = crate::Recents::from_text(&r.to_text());
        assert!(back.paths.contains(&PathBuf::from("/photos/b.jpg")));
    }

    // ------------------------------------------------ tools / export false-success

    #[test]
    fn contact_sheet_checked_refuses_inconsistent_entries() {
        // Checked/write paths succeeded with a sheet of blank
        // labelled cells when every entry image was forged
        // (dims disagreeing with pixels / empty).
        // Image::new pads short buffers; forge via fields.
        let mut forged = Image::new(1, 1, vec![0xff00_0000]);
        forged.width = 100;
        forged.height = 100;
        let entries = vec![
            ("a.jpg".to_string(), forged),
            ("b.jpg".to_string(), Image::new(0, 0, Vec::new())),
        ];
        assert!(
            crate::tools::contact_sheet_checked(&entries, 2).is_err(),
            "checked sheet accepted inconsistent entries"
        );
        let dir = temp_dir("sheet-inconsistent");
        assert!(
            crate::tools::write_contact_sheet(
                &entries,
                &dir,
                &crate::tools::BatchSettings::default()
            )
            .is_err(),
            "write_contact_sheet wrote a blank sheet"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn render_export_empty_bytes_report_zero_dims() {
        // JPEG encoder refuses width > 65535 with empty
        // bytes; render_export still reported the real dims,
        // so callers trusting dims false-reported an export.
        let img = Image::new(70_000, 1, vec![0xff80_8080; 70_000]);
        let (bytes, w, h) = crate::render_export(
            &crate::EditStack::default(),
            &img,
            crate::filters::Filter::None,
            0,
            crate::filters::Resample::Bicubic,
            crate::ExportFormat::Jpeg,
        );
        assert!(bytes.is_empty());
        assert_eq!((w, h), (0, 0));
    }

    #[test]
    fn duplicate_groups_checked_refuses_past_cap() {
        // analysis::duplicate_groups silently sliced input to
        // 5000; the checked variant must refuse instead.
        let pairs: Vec<(u64, u64)> = (0..5001u64).map(|i| (i, i.wrapping_mul(0x9E37))).collect();
        // SEEDED pre-fix form: checked API does not exist yet;
        // the unchecked call silently truncates instead.
        assert!(crate::analysis::duplicate_groups_checked(&pairs, 0).is_err());
        assert!(crate::analysis::duplicate_groups_checked(&pairs[..10], 0).is_ok());
    }

    #[test]
    fn exact_duplicates_require_consistent_facts() {
        // Forged facts (0x0 dims, NaN sharpness/entropy)
        // grouped as "exact copies" with reclaimable bytes,
        // bypassing near-match's finite checks.
        let fact = |index: usize, w: u32, h: u32, sharp: f32| crate::tools::PhotoFacts {
            index,
            name: format!("{index}.jpg"),
            width: w,
            height: h,
            bytes: 1000,
            dhash: 0,
            ahash: 0,
            sharpness: sharp,
            entropy_bits: f32::NAN,
            mean_rgb: [0.0; 3],
            exact_hash: 42,
        };
        let groups = crate::tools::find_duplicate_groups(
            &[fact(0, 0, 0, f32::NAN), fact(1, 0, 0, f32::NAN)],
            5,
        );
        assert!(groups.is_empty(), "forged facts grouped: {groups:?}");
        // Consistent exact copies still group (guard).
        let mut a = fact(0, 10, 10, 0.5);
        let mut b = fact(1, 10, 10, 0.5);
        a.entropy_bits = 2.0;
        b.entropy_bits = 2.0;
        let groups = crate::tools::find_duplicate_groups(&[a, b], 5);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].kind, crate::tools::DuplicateKind::Exact);
    }

    // ------------------------------------------------ view / fit

    #[test]
    fn fit_scale_actually_fits_huge_images() {
        // The zoom floor (MIN_SCALE) clamped fit, so a
        // 100k x 100k image "fit" at 2000x2000 in a 100px
        // viewport, contradicting fit's contract.
        use foundation::Rect;
        let vp = Rect::new(0.0, 0.0, 100.0, 100.0);
        let t = crate::ViewTransform::fit(vp, 100_000, 100_000, crate::view::Rotation::Deg0);
        let r = t.display_rect(vp, 100_000, 100_000);
        assert!(
            r.width() <= 100.01 && r.height() <= 100.01,
            "fit displayed {}x{}",
            r.width(),
            r.height()
        );
    }

    #[test]
    fn forged_view_transform_is_repaired() {
        use foundation::{Point, Rect};
        let vp = Rect::new(0.0, 0.0, 100.0, 100.0);
        // NaN scale: set_scale_at was a permanent no-op while
        // zoom_at/clamp_pan repair it.
        let mut t = crate::ViewTransform {
            scale: f32::NAN,
            ..Default::default()
        };
        t.set_scale_at(vp, 100, 100, Point::new(50.0, 50.0), 2.0);
        assert_eq!(t.scale, 2.0);
        // Subnormal scale: factor overflowed to inf and the
        // zoom was dropped.
        let mut t = crate::ViewTransform {
            scale: f32::MIN_POSITIVE / 1e30,
            ..Default::default()
        };
        t.set_scale_at(vp, 100, 100, Point::new(50.0, 50.0), 2.0);
        assert_eq!(t.scale, 2.0);
        // Non-finite viewport must not leak NaN coordinates.
        let t = crate::ViewTransform::default();
        let p = t.screen_to_image(
            Rect::new(f32::NAN, 0.0, 100.0, 100.0),
            100,
            100,
            Point::new(10.0, 10.0),
        );
        assert_eq!(p, Point::ZERO);
    }

    // ------------------------------------------------ forged stats

    #[test]
    fn forged_histogram_and_mismatched_auto_enhance() {
        // total = u64::MAX with one bin at 0: percentile
        // reported 255 for an all-black histogram.
        let mut hist = crate::edit::Histogram {
            r: [0; 256],
            g: [0; 256],
            b: [0; 256],
            luma: [0; 256],
            total: u64::MAX,
        };
        hist.luma[0] = 1;
        assert_eq!(hist.luma_percentile(0.01), 0);
        assert_eq!(hist.clipped().0, 1.0);
        // auto_enhance on a dims/pixels mismatch invented
        // adjustments where analyze() reports "empty".
        let mut bogus = Image::new(1, 1, vec![0xffff_ffff]);
        bogus.width = 100;
        bogus.height = 100;
        assert_eq!(
            crate::auto_enhance(&bogus),
            crate::edit::Adjustments::default()
        );
    }

    #[test]
    fn all_transparent_analysis_is_honest() {
        // Fully transparent image: summary claimed a mean
        // luma / exposure label for pixels that display as
        // nothing.
        let img = Image::new(4, 4, vec![0x00ff_ffff; 16]);
        let a = crate::analyze(&img);
        assert_eq!(a.transparent_fraction, 1.0);
        assert!(
            a.summary().contains("transparent"),
            "summary hides transparency: {}",
            a.summary()
        );
    }

    // ------------------------------------------------ batch 2: forged state

    #[test]
    fn agent_actions_agree_with_metadata_gate() {
        // The action catalog claimed strip/write allowed
        // under read+control alone; the verbs now also need
        // the EXIF grant, and the catalog must say so.
        let perms = crate::AgentPermissions {
            can_read: true,
            can_read_exif: false,
            can_read_location: false,
            can_control: true,
            require_confirmation: true,
        };
        let api = agent_with(perms, Vec::new());
        for name in ["strip_metadata_copy", "write_metadata_copy"] {
            let action = api.actions().into_iter().find(|a| a.name == name).unwrap();
            assert!(
                !action.allowed,
                "{name} catalogued allowed without EXIF grant"
            );
        }
    }

    #[test]
    fn dismiss_with_forged_signatures_not_reported_saved() {
        // dismiss() returned true (persisted) even when the
        // existing forged signatures make save() refuse.
        let mut d = crate::tools::DismissedGroups::default();
        d.signatures.insert("not-a-signature".into());
        assert!(!d.dismiss(&["a.jpg".into(), "b.jpg".into()]));
    }

    #[test]
    fn group_signature_dedupes_member_names() {
        // The same group listed with a duplicate member name
        // signed differently, so a dismissal did not stick.
        assert_eq!(
            crate::tools::group_signature(&["a.jpg".into(), "a.jpg".into(), "b.jpg".into()]),
            crate::tools::group_signature(&["b.jpg".into(), "a.jpg".into()])
        );
    }

    #[test]
    fn edit_history_labels_are_capped() {
        // A forged megabyte label was retained verbatim in
        // history (and cloned on every undo/redo).
        let mut hist = crate::edit::EditHistory::default();
        let mut stack = crate::EditStack::default();
        stack.adj.brightness = 0.5;
        assert!(hist.apply("x".repeat(1_000_000), stack));
        assert!(hist.labels()[0].chars().count() <= 256);
        assert!(hist.undo().unwrap().chars().count() <= 256);
    }

    #[test]
    fn library_insert_normalizes_forged_tags() {
        // insert clamped rating but kept forged tags raw:
        // past the sidecar cap, duplicated, control-laden —
        // curation the next save silently truncated.
        let mut lib = crate::PhotoLibrary::new();
        let mut photo = crate::library::PhotoEntry::new("/pics/a.jpg".into(), 0);
        photo.tags = (0..500).map(|i| format!("tag{i}")).collect();
        photo.tags.push("TAG0".into());
        photo.tags.push("bad\u{1b}tag".into());
        let id = lib.insert(photo);
        let tags = &lib.get(id).unwrap().tags;
        assert!(
            tags.len() <= crate::library::MAX_PHOTO_TAGS,
            "{} tags kept",
            tags.len()
        );
        assert!(!tags.iter().any(|t| t.chars().any(|c| c.is_control())));
        let lower: Vec<String> = tags.iter().map(|t| t.to_ascii_lowercase()).collect();
        let mut deduped = lower.clone();
        deduped.sort();
        deduped.dedup();
        assert_eq!(lower.len(), deduped.len(), "duplicate tags kept");
    }

    #[test]
    fn natural_cmp_is_antisymmetric_on_unicode() {
        // Guard: ordering must stay total/antisymmetric for
        // multibyte lowercase expansions (sort_by panics on
        // inconsistent comparators).
        let names = [
            "\u{130}1.jpg",
            "i2.jpg",
            "\u{130}.jpg",
            "I10.jpg",
            "ss.jpg",
            "\u{df}.jpg",
        ];
        for a in names {
            for b in names {
                assert_eq!(
                    crate::gallery::natural_cmp(a, b),
                    crate::gallery::natural_cmp(b, a).reverse(),
                    "{a:?} vs {b:?}"
                );
            }
        }
        let mut sorted = names.to_vec();
        sorted.sort_by(|a, b| crate::gallery::natural_cmp(a, b));
    }

    // ------------------------------------------------ batch 3: audit/strip agreement

    fn apng_with_default_idat(idat: &[u8]) -> Vec<u8> {
        // 2x1 RGBA APNG whose default image is excluded
        // (first fcTL after IDAT); frames are valid fdAT.
        let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&2u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        out.extend(png_chunk(b"IHDR", &ihdr));
        let mut actl = Vec::new();
        actl.extend_from_slice(&2u32.to_be_bytes());
        actl.extend_from_slice(&0u32.to_be_bytes());
        out.extend(png_chunk(b"acTL", &actl));
        out.extend(png_chunk(b"IDAT", idat));
        let fctl = |seq: u32| {
            let mut d = Vec::new();
            for v in [seq, 2u32, 1, 0, 0] {
                d.extend_from_slice(&v.to_be_bytes());
            }
            d.extend_from_slice(&1u16.to_be_bytes());
            d.extend_from_slice(&10u16.to_be_bytes());
            d.extend([0, 0]);
            d
        };
        let frame = stored_zlib(&[0, 255, 0, 0, 255, 255, 0, 0, 255]);
        for (seq_f, seq_d) in [(0u32, 1u32), (2, 3)] {
            out.extend(png_chunk(b"fcTL", &fctl(seq_f)));
            let mut fdat = seq_d.to_be_bytes().to_vec();
            fdat.extend_from_slice(&frame);
            out.extend(png_chunk(b"fdAT", &fdat));
        }
        out.extend(png_chunk(b"IEND", &[]));
        out
    }

    #[test]
    fn apng_excluded_default_image_must_decode() {
        // Garbage/empty default IDAT played as a valid
        // animation; the still path rejects the same file.
        let valid = stored_zlib(&[0, 255, 255, 255, 255, 255, 255, 255, 255]);
        assert!(crate::decode_animation(&apng_with_default_idat(&valid)).is_some());
        for bad in [&b"garbage"[..], &b""[..]] {
            assert!(
                crate::decode_animation(&apng_with_default_idat(bad)).is_none(),
                "excluded default image {bad:?} accepted"
            );
        }
    }

    #[test]
    fn gif_duplicate_loop_and_gce_refused() {
        // Duplicate NETSCAPE2.0 loop blocks / GCEs were
        // last-wins with a clean audit: ambiguous structure.
        let frame = [0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x44, 0x01, 0];
        let netscape = |count: u16| {
            let mut v = vec![0x21, 0xFF, 0x0B];
            v.extend_from_slice(b"NETSCAPE2.0");
            v.extend_from_slice(&[3, 1]);
            v.extend_from_slice(&count.to_le_bytes());
            v.push(0);
            v
        };
        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&[1, 0, 1, 0, 0x80, 0, 0]);
        gif.extend_from_slice(&[0, 0, 0, 255, 255, 255]);
        gif.extend(netscape(2));
        gif.extend(netscape(5));
        gif.extend(frame);
        gif.extend(frame);
        gif.push(0x3B);
        assert!(
            crate::decode_animation(&gif).is_none(),
            "duplicate loop accepted"
        );
        assert!(
            crate::audit_image(&gif).has_errors(),
            "audit clean on duplicate loop"
        );

        // Two GCEs before one frame.
        let gce = [0x21, 0xF9, 4, 0, 10, 0, 0, 0];
        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&[1, 0, 1, 0, 0x80, 0, 0]);
        gif.extend_from_slice(&[0, 0, 0, 255, 255, 255]);
        gif.extend(gce);
        gif.extend(gce);
        gif.extend(frame);
        gif.extend(frame);
        gif.push(0x3B);
        assert!(
            crate::decode_animation(&gif).is_none(),
            "duplicate GCE accepted"
        );
        assert!(
            crate::audit_image(&gif).has_errors(),
            "audit clean on duplicate GCE"
        );
    }

    #[test]
    fn audit_tiff_no_image_and_segment_past_eof() {
        // Audit called a zero-entry IFD and a strip past EOF
        // clean; the decoder rejects both.
        let empty_ifd: [u8; 14] = [0x49, 0x49, 0x2A, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(crate::decode_tiff(&empty_ifd).is_err());
        assert!(
            crate::audit_image(&empty_ifd).has_errors(),
            "audit clean on imageless TIFF"
        );
        let mut seed = crate::hostile::seed_tiff();
        // Patch StripOffsets value (entry 273) past EOF: find
        // the tag in IFD0 and rewrite its value field.
        let mut patched = false;
        for at in (10..seed.len() - 12).step_by(12) {
            if u16::from_le_bytes(seed[at..at + 2].try_into().unwrap()) == 273 {
                seed[at + 8..at + 12].copy_from_slice(&9999u32.to_le_bytes());
                patched = true;
            }
        }
        assert!(patched);
        assert!(crate::decode_tiff(&seed).is_err());
        assert!(
            crate::audit_image(&seed).has_errors(),
            "audit clean on strip past EOF"
        );
    }

    #[test]
    fn audit_tga_agrees_with_decoder() {
        let img = Image::new(1, 1, vec![0xffff_0000]);
        let mut trailing = crate::encode_tga(&img);
        trailing.extend_from_slice(b"XYZ");
        assert!(crate::decode_tga(&trailing).is_err());
        assert!(
            crate::audit_image(&trailing).has_errors(),
            "audit clean on trailing junk"
        );
        // RLE packet crossing a scanline (2x2, run of 4).
        let mut tga = vec![0u8; 18];
        tga[2] = 10;
        tga[12..14].copy_from_slice(&2u16.to_le_bytes());
        tga[14..16].copy_from_slice(&2u16.to_le_bytes());
        tga[16] = 24;
        tga[17] = 0x20;
        tga.extend_from_slice(&[0x83, 0, 0, 255]);
        assert!(crate::decode_tga(&tga).is_err());
        assert!(
            crate::audit_image(&tga).has_errors(),
            "audit clean on scanline-crossing RLE"
        );
        // Colormap index out of range (type 1, 1 entry, index 7).
        let mut tga = vec![0u8; 18];
        tga[1] = 1;
        tga[2] = 1;
        tga[5..7].copy_from_slice(&1u16.to_le_bytes());
        tga[7] = 24;
        tga[12..14].copy_from_slice(&1u16.to_le_bytes());
        tga[14..16].copy_from_slice(&1u16.to_le_bytes());
        tga[16] = 8;
        tga[17] = 0x20;
        tga.extend_from_slice(&[0, 0, 255, 7]);
        assert!(crate::decode_tga(&tga).is_err());
        assert!(
            crate::audit_image(&tga).has_errors(),
            "audit clean on colormap index"
        );
    }

    #[test]
    fn audit_pcx_agrees_with_decoder() {
        let img = Image::new(2, 1, vec![0xffff_0000, 0xff00_ff00]);
        let pcx = crate::encode_pcx(&img);
        for (at, value, what) in [
            (68usize, 0u8, "palette-info 0"),
            (100, 1, "reserved filler"),
        ] {
            let mut bad = pcx.clone();
            bad[at] = value;
            assert!(crate::decode_pcx(&bad).is_err(), "decoder accepts {what}");
            assert!(
                crate::audit_image(&bad).has_errors(),
                "audit clean on {what}"
            );
        }
    }

    #[test]
    fn audit_ico_agrees_with_decoder() {
        // 1x1 32bpp ICO/DIB.
        let mut dib = Vec::new();
        dib.extend_from_slice(&40u32.to_le_bytes());
        dib.extend_from_slice(&1i32.to_le_bytes());
        dib.extend_from_slice(&2i32.to_le_bytes());
        dib.extend_from_slice(&1u16.to_le_bytes());
        dib.extend_from_slice(&32u16.to_le_bytes());
        dib.extend_from_slice(&[0u8; 24]);
        dib.extend_from_slice(&[0, 0, 255, 255]);
        dib.extend_from_slice(&[0u8; 4]);
        let ico = |dib: &[u8]| {
            let mut out = vec![0, 0, 1, 0, 1, 0, 1, 1, 0, 0];
            out.extend_from_slice(&1u16.to_le_bytes());
            out.extend_from_slice(&32u16.to_le_bytes());
            out.extend_from_slice(&(dib.len() as u32).to_le_bytes());
            out.extend_from_slice(&22u32.to_le_bytes());
            out.extend_from_slice(dib);
            out
        };
        let good = ico(&dib);
        assert!(crate::decode_ico(&good).is_ok());
        let mut trailing = good.clone();
        trailing.push(0xAA);
        assert!(crate::decode_ico(&trailing).is_err());
        assert!(
            crate::audit_image(&trailing).has_errors(),
            "audit clean on trailing byte"
        );
        // DIB compression = 1.
        let mut bad_dib = dib.clone();
        bad_dib[16..20].copy_from_slice(&1u32.to_le_bytes());
        let bad = ico(&bad_dib);
        assert!(crate::decode_ico(&bad).is_err());
        assert!(
            crate::audit_image(&bad).has_errors(),
            "audit clean on DIB compression"
        );
    }

    #[test]
    fn audit_png_duplicate_actl() {
        let seed = crate::hostile::seed_apng();
        // Insert a second acTL (3 frames) before the real one:
        // order-dependent clean audit before the fix.
        let actl_at = seed.windows(4).position(|w| w == b"acTL").unwrap() - 4;
        let mut dup = seed[..actl_at].to_vec();
        let mut actl = Vec::new();
        actl.extend_from_slice(&3u32.to_be_bytes());
        actl.extend_from_slice(&0u32.to_be_bytes());
        dup.extend(png_chunk(b"acTL", &actl));
        dup.extend_from_slice(&seed[actl_at..]);
        assert!(crate::decode_animation(&dup).is_none());
        assert!(
            crate::audit_image(&dup).has_errors(),
            "audit clean on duplicate acTL"
        );
    }

    #[test]
    fn strip_jpeg_malformed_icc_dropped() {
        // APP2 "ICC_PROFILE\0" + secret is not a profile; the
        // reader rejects it, strip kept it verbatim.
        let mut payload = b"ICC_PROFILE\0".to_vec();
        payload.extend_from_slice(&[1, 1]);
        payload.extend_from_slice(b"GPS=secret-not-a-profile");
        let data = jpeg(jpeg_seg(0xE2, &payload));
        let (out, report) = crate::strip_metadata(&data, false).unwrap();
        assert!(
            !contains(&out, b"GPS=secret"),
            "malformed ICC survived strip"
        );
        assert!(report.removed.iter().any(|r| r.contains("ICC")));
    }

    #[test]
    fn strip_webp_duplicate_image_chunk_refused() {
        let mut vp8x = vec![0u8; 10];
        vp8x[0] = 0x04;
        let mut chunks = webp_chunk(b"VP8X", &vp8x);
        chunks.extend(webp_chunk(b"VP8 ", &[0u8; 10]));
        chunks.extend(webp_chunk(b"VP8 ", b"GPS=secret"));
        assert!(
            crate::strip_metadata(&webp(chunks), false).is_err(),
            "duplicate VP8 chunk certified clean"
        );
    }

    #[test]
    fn strip_png_duplicate_singleton_and_split_idat_refused() {
        // Duplicate gAMA with different values.
        let mut extra = png_chunk(b"gAMA", &45455u32.to_be_bytes());
        extra.extend(png_chunk(b"gAMA", &100000u32.to_be_bytes()));
        assert!(
            crate::strip_metadata(&png(extra), false).is_err(),
            "duplicate gAMA kept"
        );
        // IDAT split around a gAMA: output would be invalid PNG.
        let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
        out.extend(png_chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
        let idat = PNG_IDAT_1PX;
        out.extend(png_chunk(b"IDAT", &idat[..5]));
        out.extend(png_chunk(b"gAMA", &45455u32.to_be_bytes()));
        out.extend(png_chunk(b"IDAT", &idat[5..]));
        out.extend(png_chunk(b"IEND", &[]));
        assert!(
            crate::strip_metadata(&out, false).is_err(),
            "split IDAT kept"
        );
        // IHDR compression/filter methods must be 0.
        let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
        out.extend(png_chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 1, 1, 0]));
        out.extend(png_chunk(b"IDAT", PNG_IDAT_1PX));
        out.extend(png_chunk(b"IEND", &[]));
        assert!(
            crate::strip_metadata(&out, false).is_err(),
            "bad IHDR methods kept"
        );
    }

    #[test]
    fn png_zlib_secret_before_adler_refused() {
        // Secret inserted between deflate end and the Adler-32:
        // tail comparison alone certified it.
        let mut idat = PNG_IDAT_1PX[..PNG_IDAT_1PX.len() - 4].to_vec();
        idat.extend_from_slice(b"GPS=secret");
        idat.extend_from_slice(&PNG_IDAT_1PX[PNG_IDAT_1PX.len() - 4..]);
        let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
        out.extend(png_chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
        out.extend(png_chunk(b"IDAT", &idat));
        out.extend(png_chunk(b"IEND", &[]));
        assert!(
            crate::strip_metadata(&out, false).is_err(),
            "secret before Adler kept"
        );
    }

    #[test]
    fn embed_malformed_irb_old_xmp_not_kept() {
        // APP13 IRB with a 0x0424 XMP resource plus an
        // unparseable tail: embed kept the old packet and
        // reported replaced_existing=false.
        let mut irb = b"Photoshop 3.0\0".to_vec();
        irb.extend_from_slice(b"8BIM");
        irb.extend_from_slice(&0x0424u16.to_be_bytes());
        irb.extend_from_slice(&[0, 0]); // Pascal name, empty, padded to even
        let packet = b"<x:xmpmeta><dc:title>old-secret</dc:title></x:xmpmeta>";
        irb.extend_from_slice(&(packet.len() as u32).to_be_bytes());
        irb.extend_from_slice(packet);
        if packet.len() % 2 == 1 {
            irb.push(0);
        }
        irb.extend_from_slice(b"JUNK");
        let data = jpeg(jpeg_seg(0xED, &irb));
        let meta = crate::XmpMetadata {
            title: Some("New".into()),
            ..Default::default()
        };
        match crate::embed_xmp(&data, &meta) {
            Ok((out, report)) => {
                assert!(!contains(&out, b"old-secret"), "old XMP kept beside new");
                assert!(report.replaced_existing);
            }
            Err(_) => {} // refusing the malformed carrier is honest too
        }
    }

    #[test]
    fn xmp_attribute_value_is_not_a_title() {
        // Markup inside an attribute value / rebound namespace
        // fabricated a dc:title.
        let xml = r#"<rdf:Description xmlns:dc="urn:evil" note="<dc:title>Fake</dc:title>"/>"#;
        assert_eq!(crate::parse_xmp(xml).title, None);
        let xml = r#"<x xmlns:dc="urn:evil"><dc:title>Fake</dc:title></x>"#;
        assert_eq!(crate::parse_xmp(xml).title, None);
    }

    #[test]
    fn sensitive_agent_reads_need_can_read() {
        // EXIF grant alone (can_read=false) yielded metadata,
        // analysis, audit and duplicates; grants nest.
        let dir = temp_dir("agent-nested-grants");
        let photo = dir.join("a.jpg");
        std::fs::write(&photo, jpeg(Vec::new())).unwrap();
        let perms = crate::AgentPermissions {
            can_read: false,
            can_read_exif: true,
            can_read_location: false,
            can_control: false,
            require_confirmation: true,
        };
        let mut api = agent_with(perms, vec![photo]);
        assert!(api.read_exif(None, 0).is_err());
        assert!(api.read_metadata(None, 0).is_err());
        assert!(api.analyze_image(None, 0).is_err());
        assert!(api.audit_image(None, 0).is_err());
        assert!(api.find_duplicates(None, 0).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
