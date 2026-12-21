//! Proof/depth round 11: hostile / false-ready depth.
//!
//! Round 11 seeds the seams rounds 1-10 left: duplicate
//! prefs/slideshow values that only differ before clamping,
//! forged preserved-line duplicates and control/bidi lines,
//! an uncapped directly-constructed gallery, view transforms
//! destroyed by invalid viewports or far-away zoom anchors,
//! thumbnails that crop instead of fit, semantic edit
//! identity, oversized/headerless edit sidecars, history
//! label injection and stale redo branches, mismatched
//! histogram input, export names past the filename limit or
//! lossy-mangled, overflowing convolution weights, the
//! analysis sample cap, forged analysis/audit/colour
//! summaries, BMFF compatible brands and box shapes, SVG
//! root forms, ISO-639-2 locales, forged library ratings
//! and bidi curation, raw control/bidi bytes in persisted
//! paths, and forged animation/player state. Each test
//! failed against the pre-round-11 code unless noted as a
//! guard.

#[cfg(test)]
mod tests {
    use render::Image;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof11-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn prefs_clamp_alias_duplicates_are_not_ambiguous() {
        // 101 and 200 are one clamped quality (100), not two
        // conflicting values resetting to the default 90.
        // Proof10 canonicalised spelling aliases; clamping is
        // the same alias one step later.
        let p = crate::ViewerPrefs::from_text(
            "export_jpeg_quality=101\nexport_jpeg_quality=200\n\
             export_max_dim=70000\nexport_max_dim=80000\n\
             contact_cols=9\ncontact_cols=10\n",
        );
        assert_eq!(p.export_jpeg_quality, 100);
        assert_eq!(p.export_max_dim, 65_536);
        assert_eq!(p.contact_cols, 8);
        let p = crate::ViewerPrefs::from_text("contact_cols=0\ncontact_cols=1\n");
        assert_eq!(p.contact_cols, 2);
        // A genuinely conflicting duplicate still resets.
        let p = crate::ViewerPrefs::from_text("export_jpeg_quality=50\nexport_jpeg_quality=200\n");
        assert_eq!(p.export_jpeg_quality, 90);
    }

    #[test]
    fn slideshow_clamp_alias_duplicates_are_not_ambiguous() {
        let s =
            crate::slideshow::SlideshowSettings::from_text("interval_secs=31\ninterval_secs=99\n");
        assert_eq!(s.interval_secs, 30);
        let s =
            crate::slideshow::SlideshowSettings::from_text("interval_secs=5\ninterval_secs=99\n");
        assert_eq!(s.interval_secs, 3, "conflict resets to default");
    }

    #[test]
    fn preserved_lines_dedupe_and_refuse_controls() {
        // A forged preserved vec with duplicate unknown keys
        // (case variants) was emitted whole; the loader keeps
        // only the first, so the save silently lost the rest.
        // Control/bidi preserved lines were emitted raw.
        let p = crate::ViewerPrefs {
            preserved: vec![
                "future=1".into(),
                "Future=2".into(),
                "evil=\u{1b}[31m".into(),
                "spoof=\u{202e}gpj".into(),
                "ok=3".into(),
            ],
            ..Default::default()
        };
        let text = p.to_text();
        assert!(text.contains("future=1\n"), "{text:?}");
        assert!(!text.contains("Future=2"), "{text:?}");
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{202e}'),
            "{text:?}"
        );
        assert_eq!(
            crate::ViewerPrefs::from_text(&text).preserved,
            vec!["future=1".to_string(), "ok=3".to_string()]
        );
        // The loader drops control/bidi preserved lines too,
        // instead of carrying them into the next save.
        let p = crate::ViewerPrefs::from_text("evil=\u{1b}[31m\nok=1\n");
        assert_eq!(p.preserved, vec!["ok=1".to_string()]);

        let s = crate::slideshow::SlideshowSettings {
            preserved: vec![
                "future=1".into(),
                "FUTURE=2".into(),
                "evil=\u{202e}x".into(),
            ],
            ..Default::default()
        };
        let text = s.to_text();
        assert!(text.contains("future=1\n"), "{text:?}");
        assert!(
            !text.contains("FUTURE=2") && !text.contains('\u{202e}'),
            "{text:?}"
        );
        let s = crate::slideshow::SlideshowSettings::from_text("evil=\u{1b}[31m\nok=1\n");
        assert_eq!(s.preserved, vec!["ok=1".to_string()]);
    }

    #[test]
    fn gallery_new_caps_and_keeps_selection() {
        // Gallery::new held whatever it was handed: the scan
        // and agent paths cap at MAX_GALLERY, direct
        // construction did not.
        let paths: Vec<PathBuf> = (0..6000)
            .map(|i| PathBuf::from(format!("/p/{i}.jpg")))
            .collect();
        let g = crate::Gallery::new(paths.clone(), 5999);
        assert_eq!(g.len(), crate::gallery::MAX_GALLERY);
        assert_eq!(g.current(), Some(PathBuf::from("/p/5999.jpg").as_path()));
        assert_eq!(g.index, crate::gallery::MAX_GALLERY - 1);
        let g = crate::Gallery::new(paths, 10);
        assert_eq!(g.len(), crate::gallery::MAX_GALLERY);
        assert_eq!(g.index, 10);
        assert_eq!(g.current(), Some(PathBuf::from("/p/10.jpg").as_path()));
    }

    #[test]
    fn gallery_natural_cmp_uses_full_lowercase_expansion() {
        // İ lowercases to i + combining dot. Comparing only
        // the first folded char made the combining mark the
        // next compared character instead of the real one.
        assert_eq!(
            crate::gallery::natural_cmp("\u{130}b", "i\u{307}a"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            crate::gallery::natural_cmp("\u{130}a", "i\u{307}b"),
            std::cmp::Ordering::Less
        );
    }

    #[test]
    fn scan_gallery_missing_target_is_incomplete() {
        // A missing target reported the same (empty, complete)
        // as an empty folder: "could not look" must not read
        // as "nothing there".
        let dir = temp_dir("missing");
        let (paths, _, truncated) = crate::gallery::scan_gallery_capped(&dir.join("gone.jpg"));
        assert!(paths.is_empty());
        assert!(truncated, "missing target is an incomplete scan");
        let (paths, _, truncated) = crate::gallery::scan_gallery_capped(&dir);
        assert!(paths.is_empty());
        assert!(!truncated, "empty folder is a complete scan");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn view_clamp_pan_invalid_viewport_is_noop() {
        // Proof10 made zoom/set-scale with an invalid viewport
        // no-ops; clamp_pan still zeroed the pan (NaN max()
        // collapses to 0) and repaired the scale.
        use foundation::{Point, Rect};
        for vp in [
            Rect::new(f32::NAN, 0.0, 800.0, 600.0),
            Rect::new(0.0, 0.0, 0.0, 600.0),
            Rect::new(0.0, 0.0, 800.0, -1.0),
        ] {
            let mut t = crate::ViewTransform {
                scale: 2.0,
                pan: Point::new(10.0, -5.0),
                rotation: crate::Rotation::Deg0,
            };
            t.clamp_pan(vp, 400, 300);
            assert_eq!(t.scale, 2.0);
            assert_eq!(t.pan, Point::new(10.0, -5.0));
        }
        // Zero image dimensions likewise.
        let mut t = crate::ViewTransform {
            scale: 2.0,
            pan: Point::new(10.0, -5.0),
            rotation: crate::Rotation::Deg0,
        };
        t.clamp_pan(Rect::new(0.0, 0.0, 800.0, 600.0), 0, 300);
        assert_eq!(t.pan, Point::new(10.0, -5.0));
    }

    #[test]
    fn view_zoom_anchor_outside_viewport_is_refused() {
        // A far-away anchor overflowed the pan arithmetic and
        // the image jumped to centre at the new scale: the
        // zoom claimed to keep a point fixed that was never
        // on screen.
        use foundation::{Point, Rect};
        let vp = Rect::new(0.0, 0.0, 800.0, 600.0);
        let mut t = crate::ViewTransform::fit(vp, 400, 300, crate::Rotation::Deg0);
        let before = t;
        t.zoom_at(vp, 400, 300, Point::new(10_000.0, 300.0), 2.0);
        assert_eq!(t, before);
        t.set_scale_at(vp, 400, 300, Point::new(-50.0, 300.0), 2.0);
        assert_eq!(t, before);
        // Guard: an anchor on the viewport edge still zooms.
        t.zoom_at(vp, 400, 300, Point::new(800.0, 600.0), 2.0);
        assert!(t.scale > before.scale);
    }

    #[test]
    fn blit_fit_huge_image_actually_fits() {
        // The interactive zoom floor (MIN_SCALE) clamped the
        // fit scale, so a huge image in a small cell was
        // centre-cropped instead of fitted whole — the same
        // lie fit_scale already refuses to tell.
        use foundation::Rect;
        let mut pixels = vec![0xff00_00ffu32; 1000 * 1000];
        for y in 0..1000 {
            for x in 0..100 {
                pixels[y * 1000 + x] = 0xffff_0000;
            }
        }
        let img = Image::new(1000, 1000, pixels);
        let mut fb = render::Framebuffer::new(10, 10);
        fb.fill(foundation::Color::WHITE);
        crate::view::blit_fit(&mut fb, &img, Rect::new(0.0, 0.0, 10.0, 10.0), 1.0, false);
        let left = fb.pixels()[5 * 10];
        let right = fb.pixels()[5 * 10 + 9];
        assert_eq!(
            left >> 16 & 0xff,
            0xff,
            "left edge is the red stripe: {left:08x}"
        );
        assert_eq!(right & 0xff, 0xff, "right edge is blue: {right:08x}");
    }

    #[test]
    fn edit_identity_is_semantic() {
        // Forged values that clamp to neutral/full reported
        // "edited" while rendering the identity.
        let mut adj = crate::Adjustments::default();
        adj.brightness = f32::NAN;
        assert!(adj.is_neutral());
        adj.brightness = 0.5;
        assert!(!adj.is_neutral());

        let crop = crate::edit::CropRect {
            x: -1.0,
            y: -1.0,
            w: 2.0,
            h: 2.0,
        };
        assert!(crop.is_full());

        let stack = crate::EditStack {
            crop,
            quarter_turns: 4,
            straighten_deg: f32::NAN,
            ..Default::default()
        };
        assert!(stack.is_identity());
    }

    #[test]
    fn sidecar_filter_label_refuses_oversized_and_headerless() {
        // The raw-text scan accepted input past the sidecar
        // load cap and text with no (or a future) header,
        // where from_sidecar refuses both whole.
        let big = format!("crabby-edit 1\nfilter Blur\n{}", "x".repeat(70_000));
        assert_eq!(crate::edit::sidecar_filter_label(&big), None);
        assert_eq!(crate::edit::sidecar_filter_label("filter Blur\n"), None);
        assert_eq!(
            crate::edit::sidecar_filter_label("crabby-edit 2\nfilter Blur\n"),
            None
        );
        // Guard: a well-formed sidecar still resolves.
        assert_eq!(
            crate::edit::sidecar_filter_label("crabby-edit 1\nfilter Blur\n"),
            Some("Blur")
        );
    }

    #[test]
    fn history_labels_sanitized_and_replace_clears_redo() {
        let mut hist = crate::EditHistory::default();
        let mut next = crate::EditStack::default();
        next.adj.brightness = 0.5;
        assert!(hist.apply("Evil\u{1b}[31m\u{202e}edit\nline", next));
        let labels = hist.labels();
        assert_eq!(labels.len(), 1);
        assert!(
            !labels[0].chars().any(|c| c.is_control() || c == '\u{202e}'),
            "{:?}",
            labels[0]
        );
        // Undo, then a live-drag replace is a new branch: the
        // redo stack must not resurrect the undone state over
        // the drag.
        assert!(hist.undo().is_some());
        assert!(hist.can_redo());
        let mut dragged = crate::EditStack::default();
        dragged.adj.contrast = 0.25;
        hist.replace_current(dragged);
        assert!(!hist.can_redo());
        assert!(hist.redo().is_none());
    }

    #[test]
    fn histogram_compute_refuses_mismatched_dims() {
        // Pixel payload with no matching geometry was counted
        // as a real histogram.
        // Forge the mismatch through the pub fields
        // (Image::new itself normalises storage).
        let mut img = Image::new(1, 1, vec![0xffff_ffff]);
        img.width = 0;
        img.height = 0;
        let hist = crate::Histogram::compute(&img);
        assert_eq!(hist.total, 0);
        let mut img = Image::new(2, 2, vec![0xffff_ffff; 4]);
        img.pixels.truncate(3);
        let hist = crate::Histogram::compute(&img);
        assert_eq!(hist.total, 0);
        assert!(hist.luma.iter().all(|&n| n == 0));
        // Guard: a consistent image still counts.
        let hist = crate::Histogram::compute(&Image::new(2, 2, vec![0xffff_ffff; 4]));
        assert_eq!(hist.total, 4);
    }

    #[test]
    fn write_export_new_long_and_nonutf8_names() {
        let dir = temp_dir("export-name");
        // A 254-byte desired name that already exists: the
        // numbered sibling overflowed the component limit
        // and the export failed instead of fitting.
        let desired = dir.join(format!("{}.jpg", "a".repeat(250)));
        std::fs::write(&desired, b"old").unwrap();
        let written = crate::write_export_new(&desired, b"new").unwrap();
        let name = written.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.len() <= 255, "{name}");
        assert!(name.ends_with("-2.jpg"), "{name}");
        assert_eq!(std::fs::read(&written).unwrap(), b"new");
        assert_eq!(std::fs::read(&desired).unwrap(), b"old");

        // A non-UTF8 stem was lossy-mangled into U+FFFD in
        // the numbered sibling, naming a different file.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let desired = dir.join(std::ffi::OsStr::from_bytes(b"bad\xffname.jpg"));
            std::fs::write(&desired, b"old").unwrap();
            let written = crate::write_export_new(&desired, b"new").unwrap();
            let bytes = written.file_name().unwrap().as_bytes();
            assert!(bytes.contains(&0xff), "{bytes:?}");
            assert!(bytes.ends_with(b"-2.jpg"), "{bytes:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn convolve3_overflowing_weights_refused() {
        // Finite kernel/divisor whose quotient overflows
        // produced an infinite-weight black/white image
        // reported as a successful filter.
        let img = Image::new(2, 2, vec![0xFF80_8080; 4]);
        let kernel = [[0.0; 3], [0.0, 1e38, 0.0], [0.0; 3]];
        assert_eq!(crate::convolve3(&img, kernel, 1e-38, 0.0).width, 0);
        // Divisor 0 = kernel sum, and the sum itself overflowed.
        let kernel = [[1e38; 3]; 3];
        assert_eq!(crate::convolve3(&img, kernel, 0.0, 0.0).width, 0);
        // Guard: ordinary weights still convolve.
        let kernel = [[0.0; 3], [0.0, 2.0, 0.0], [0.0; 3]];
        assert_eq!(crate::convolve3(&img, kernel, 2.0, 0.0).width, 2);
    }

    #[test]
    fn analyze_sample_cap_is_hard() {
        // stride = total / MAX_SAMPLES sampled nearly twice
        // the cap just under 2x it.
        let pixels: Vec<u32> = (0..524_287)
            .map(|i| if i % 2 == 0 { 0xffff_ffff } else { 0xff00_0000 })
            .collect();
        let img = Image::new(524_287, 1, pixels);
        let a = crate::analyze(&img);
        // Stride 2 samples only the even (white) pixels.
        assert!(a.mean_luma > 250.0, "mean_luma {}", a.mean_luma);
    }

    #[test]
    fn analysis_summary_forged_fields_are_honest() {
        let a = crate::ImageAnalysis {
            width: 100,
            height: 50,
            megapixels: 999.0,
            aspect_ratio: 0.01,
            orientation: "portrait",
            mean_luma: 9999.0,
            mean_rgb: [0.0; 3],
            clipped_black: 0.0,
            clipped_white: 0.0,
            transparent_fraction: 2.0,
            sharpness: 0.5,
            entropy_bits: 1.0,
            palette: vec![
                crate::PaletteColor {
                    r: 255,
                    g: 0,
                    b: 0,
                    share: f32::NAN,
                },
                crate::PaletteColor {
                    r: 0,
                    g: 255,
                    b: 0,
                    share: 0.0,
                },
                crate::PaletteColor {
                    r: 0,
                    g: 0,
                    b: 255,
                    share: 0.5,
                },
            ],
            dhash: 0,
            ahash: 0,
        };
        let s = a.summary();
        assert!(!s.contains("fully transparent"), "{s}");
        assert!(!s.contains("9999"), "{s}");
        assert!(s.contains("unknown"), "{s}");
        assert!(s.contains("#0000FF"), "{s}");
        assert!(!s.contains("#FF0000") && !s.contains("#00FF00"), "{s}");
        // Guard: exactly-fully-transparent still says so.
        let mut a = a;
        a.transparent_fraction = 1.0;
        assert!(a.summary().contains("fully transparent"));
    }

    #[test]
    fn format_name_bmff_jxl_and_svg_forms() {
        let ftyp = |brand: &[u8; 4]| {
            let mut d = vec![0, 0, 0, 24];
            d.extend(b"ftyp");
            d.extend(brand);
            d.extend([0; 8]);
            d
        };
        assert_eq!(crate::format_name(&ftyp(b"avif")), "AVIF");
        assert_eq!(crate::format_name(&ftyp(b"heic")), "HEIC/HEIF");
        assert_eq!(crate::format_name(&ftyp(b"jxl ")), "JPEG XL");
        assert_eq!(crate::format_name(&[0xFF, 0x0A]), "JPEG XL");
        // Prefixed SVG root and a doctype internal subset
        // (whose first '>' is inside the subset).
        assert_eq!(
            crate::format_name(b"<svg:svg xmlns:svg=\"http://www.w3.org/2000/svg\"></svg:svg>"),
            "SVG"
        );
        assert_eq!(
            crate::format_name(
                b"<!DOCTYPE svg [ <!ENTITY x \"y\"> ]><svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"
            ),
            "SVG"
        );
        // Guards: HTML embedding an SVG, and a lookalike tag.
        assert_eq!(crate::format_name(b"<html><svg></svg></html>"), "Image");
        assert_eq!(crate::format_name(b"<svgx></svgx>"), "Image");
    }

    #[test]
    fn bmff_compatible_brands_and_box_shape() {
        // Major brand isom with an avif compatible brand is
        // still an AVIF the viewer cannot decode; the named
        // refusal must not fall through to a generic error.
        let mut d = Vec::new();
        d.extend(28u32.to_be_bytes());
        d.extend(b"ftyp");
        d.extend(b"isom");
        d.extend(0u32.to_be_bytes());
        d.extend(b"isom");
        d.extend(b"avif");
        assert_eq!(crate::unsupported_bmff_brand(&d), Some("AVIF"));
        assert!(crate::decode_still(&d).unwrap_err().contains("AVIF"));

        // A box too small to contain a major brand contains
        // no brand at all, whatever bytes follow it.
        let mut d = Vec::new();
        d.extend(8u32.to_be_bytes());
        d.extend(b"ftyp");
        d.extend(b"avif");
        d.extend([0; 8]);
        assert_eq!(crate::unsupported_bmff_brand(&d), None);

        // Largesize form: size 1, 64-bit size, then brands.
        let mut d = Vec::new();
        d.extend(1u32.to_be_bytes());
        d.extend(b"ftyp");
        d.extend(24u64.to_be_bytes());
        d.extend(b"avif");
        d.extend(0u32.to_be_bytes());
        assert_eq!(crate::unsupported_bmff_brand(&d), Some("AVIF"));
    }

    #[test]
    fn locale_iso3_and_exact_lang_token() {
        use crate::i18n::Locale;
        assert_eq!(Locale::parse("fra_FR.UTF-8"), Some(Locale::Fr));
        assert_eq!(Locale::parse("deu_DE"), Some(Locale::De));
        assert_eq!(Locale::parse("ger_DE"), Some(Locale::De));
        assert_eq!(Locale::parse("spa_ES"), Some(Locale::Es));
        assert_eq!(Locale::parse("eng_US"), Some(Locale::En));
        // The language token itself was never validated:
        // one-letter and digit-bearing tokens, and C/POSIX
        // with subtags, are not locales a writer produced.
        assert_eq!(Locale::parse("f"), None);
        assert_eq!(Locale::parse("fr1"), None);
        assert_eq!(Locale::parse("c-foo"), None);
        assert_eq!(Locale::parse("posix-foo"), None);
        // Guards.
        assert_eq!(Locale::parse("C.UTF-8"), Some(Locale::En));
        assert_eq!(Locale::parse("fr-Latn-FR"), Some(Locale::Fr));
    }

    #[test]
    fn library_forged_rating_is_not_top_rated() {
        let mut lib = crate::PhotoLibrary::new();
        let id = lib.insert(crate::library::PhotoEntry::new(
            PathBuf::from("/p/a.jpg"),
            1_700_000_000,
        ));
        lib.get_mut(id).unwrap().rating = 200;
        let albums = lib.albums();
        assert!(
            !albums
                .iter()
                .any(|a| a.kind == crate::library::AlbumKind::TopRated),
            "{albums:?}"
        );
        // Guard: a real 4-star photo is top rated.
        lib.get_mut(id).unwrap().rating = 4;
        assert!(lib
            .albums()
            .iter()
            .any(|a| a.kind == crate::library::AlbumKind::TopRated));
    }

    #[test]
    fn library_bidi_curation_refused() {
        let mut lib = crate::PhotoLibrary::new();
        let id = lib.insert(crate::library::PhotoEntry::new(
            PathBuf::from("/p/a.jpg"),
            1_700_000_000,
        ));
        assert!(!lib.create_album("Coast\u{202e}evil"));
        assert!(!lib.add_tag(id, "coast\u{202e}evil"));
        // Insert sanitises bidi out of forged tags like it
        // already sanitised control characters.
        let mut entry = crate::library::PhotoEntry::new(PathBuf::from("/p/b.jpg"), 0);
        entry.tags = vec!["ok\u{202e}evil".into(), "fine".into()];
        let id2 = lib.insert(entry);
        assert_eq!(lib.get(id2).unwrap().tags, vec!["okevil", "fine"]);
        // A forged bidi tag is not a tag-cloud entry and
        // makes the checked writer refuse rather than emit.
        lib.get_mut(id).unwrap().tags.push("spoof\u{202e}x".into());
        assert!(!lib.tags().iter().any(|(t, _)| t.contains('\u{202e}')));
        assert!(lib.to_sidecar_checked().is_err());
    }

    #[test]
    fn library_sidecar_path_controls_escaped() {
        // A UTF-8 path carrying ESC/bidi was written raw
        // into the sidecar (the non-UTF8 form already
        // escaped byte-wise).
        let path = PathBuf::from("/pics/evil\u{1b}[31m\u{202e}.jpg");
        let mut lib = crate::PhotoLibrary::new();
        let id = lib.insert(crate::library::PhotoEntry::new(path.clone(), 0));
        lib.set_favorite(id, true);
        let text = lib.to_sidecar_checked().unwrap();
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{202e}'),
            "{text:?}"
        );
        let mut back = crate::PhotoLibrary::new();
        let id2 = back.insert(crate::library::PhotoEntry::new(path, 0));
        assert_eq!(back.apply_sidecar_checked(&text).unwrap(), 1);
        assert!(back.get(id2).unwrap().favorite);
    }

    #[test]
    fn recents_bidi_escaped_and_record_normalizes() {
        let mut r = crate::Recents::default();
        r.record(PathBuf::from("/p/evil\u{202e}gpj.jpg"));
        let text = r.to_text();
        assert!(!text.contains('\u{202e}'), "{text:?}");
        assert_eq!(crate::Recents::from_text(&text).paths, r.paths);

        // Forged duplicate/empty entries survived record()
        // and disagreed with the persisted list.
        let mut r = crate::Recents {
            paths: vec![
                PathBuf::from("/p/a.jpg"),
                PathBuf::from("/p/a.jpg"),
                PathBuf::new(),
                PathBuf::from("/p/b.jpg"),
            ],
        };
        r.record(PathBuf::from("/p/c.jpg"));
        assert_eq!(
            r.paths,
            vec![
                PathBuf::from("/p/c.jpg"),
                PathBuf::from("/p/a.jpg"),
                PathBuf::from("/p/b.jpg")
            ]
        );
    }

    #[test]
    fn safeio_error_paths_sanitized_and_config_name_checked() {
        // Error strings carry filesystem-controlled paths
        // into logs/panels: raw ESC/bidi must not ride along.
        let dir = temp_dir("safeio");
        let weird = dir.join("evil\u{1b}[31m\u{202e}");
        std::fs::create_dir_all(&weird).unwrap();
        let err = crate::safeio::read_bounded(&weird, 1024, "image file").unwrap_err();
        let msg = err.to_string();
        assert!(
            !msg.contains('\u{1b}') && !msg.contains('\u{202e}'),
            "{msg:?}"
        );
        // A config file name with control characters is not
        // a bare file name.
        assert_eq!(crate::safeio::home_config_path("evil\u{1b}.txt"), None);
        assert_eq!(crate::safeio::home_config_path("a\0b.txt"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hostile_audit_forged_counters_are_not_clean() {
        // suppressed_errors without suppressed read as clean
        // while has_errors said otherwise.
        let mut report = crate::AuditReport::new("PNG");
        report.suppressed_errors = 1;
        assert!(report.has_errors());
        assert!(!report.is_clean());
        assert!(!report.summary().contains("no structural findings"));

        // Suppressed warnings were counted nowhere:
        // warning_count stopped at the findings cap.
        let mut report = crate::AuditReport::new("PNG");
        for _ in 0..130 {
            report.warning("x-warning", "w");
        }
        assert_eq!(report.warning_count(), 130);
        assert!(
            report.summary().contains("130 warning"),
            "{}",
            report.summary()
        );

        // error_count overflowed on forged counters, and a
        // forged format string injected controls.
        let mut report = crate::AuditReport::new("PNG\u{1b}[31m");
        report.error("x-error", "e");
        report.suppressed_errors = usize::MAX;
        assert_eq!(report.error_count(), usize::MAX);
        assert!(
            !report.summary().contains('\u{1b}'),
            "{:?}",
            report.summary()
        );
    }

    #[test]
    fn metadata_keywords_past_blank_cap_and_forged_dates() {
        // 64 blank forged keywords hid the real 65th, and
        // is_empty agreed with the lie.
        let mut keywords = vec!["  ".to_string(); 64];
        keywords.push("coast".into());
        let meta = crate::metadata::XmpMetadata {
            keywords,
            create_date: Some("not-a-date".into()),
            ..Default::default()
        };
        let fields = meta.fields();
        assert!(
            fields.iter().any(|(l, v)| l == "Keywords" && v == "coast"),
            "{fields:?}"
        );
        assert!(!fields.iter().any(|(l, _)| l == "Created"), "{fields:?}");
        assert!(!meta.is_empty());
        // Guard: a real date still displays.
        let meta = crate::metadata::XmpMetadata {
            create_date: Some("2026-12-18".into()),
            ..Default::default()
        };
        assert!(meta.fields().iter().any(|(l, _)| l == "Created"));

        let iptc = crate::metadata::IptcMetadata {
            date_created: Some("9999-99-99".into()),
            ..Default::default()
        };
        assert!(iptc.fields().is_empty(), "{:?}", iptc.fields());
        let iptc = crate::metadata::IptcMetadata {
            date_created: Some("2026-12-18".into()),
            ..Default::default()
        };
        assert!(iptc.fields().iter().any(|(l, _)| l == "Date created"));
    }

    #[test]
    fn color_summary_forged_source_and_name() {
        let info = crate::ColorInfo {
            name: "  Display P3\u{202e}  ".into(),
            source: "",
            conversion: crate::Conversion::ConvertedToSrgb,
        };
        let s = info.summary();
        assert!(s.starts_with("Display P3 ("), "{s:?}");
        assert!(s.contains("unknown source"), "{s:?}");
        assert!(!s.contains('\u{202e}'), "{s:?}");
    }

    #[test]
    fn anim_summary_and_player_forged_state() {
        // An empty animation summarised as looping forever.
        let anim = crate::Animation {
            kind: crate::anim::AnimKind::Gif,
            width: 0,
            height: 0,
            frames: Vec::new(),
            loop_count: None,
        };
        let s = anim.summary();
        assert!(s.contains("no frames"), "{s}");
        assert!(!s.contains("loops forever"), "{s}");

        // Stepping a finished finite animation resurrected
        // it as paused-not-finished.
        let frame = |px: u32| crate::anim::AnimFrame {
            image: Image::new(1, 1, vec![px]),
            delay_ms: 100,
        };
        let anim = crate::Animation {
            kind: crate::anim::AnimKind::Gif,
            width: 1,
            height: 1,
            frames: vec![frame(0xff00_0000), frame(0xffff_ffff)],
            loop_count: Some(1),
        };
        let mut player = crate::Player::new(anim);
        assert!(player.advance(200));
        assert!(player.finished);
        player.step_frame(-1);
        assert!(player.finished, "stepping must not un-finish");
        assert!(!player.playing);

        // Toggling a forged zero-loop player only paused it.
        let anim = crate::Animation {
            kind: crate::anim::AnimKind::Gif,
            width: 1,
            height: 1,
            frames: vec![frame(0xff00_0000), frame(0xffff_ffff)],
            loop_count: Some(0),
        };
        let mut player = crate::Player::new(anim);
        player.finished = false;
        player.playing = true;
        player.toggle_play();
        assert!(player.finished && !player.playing);
    }
}
