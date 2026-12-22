//! Proof/depth round 10: hostile / false-ready depth.
//!
//! Round 10 seeds the seams rounds 1-9 left: canonical-alias
//! duplicate prefs/slideshow keys resetting as if conflicting,
//! case-variant known keys silently preserved instead of read,
//! raw-text parsers accepting input past their load caps,
//! control bytes in recents paths, non-UTF8 gallery extensions,
//! an uncapped shuffle bag, locale grammar/precedence, forged
//! view/analysis/player/library/tools/metadata state reported
//! as fact, exact format-name magic, and reserved/padding
//! bytes in ICO entries. Each test failed against the
//! pre-round-10 code unless noted as a guard.

#[cfg(test)]
mod tests {
    use render::Image;
    use std::path::PathBuf;

    #[test]
    fn prefs_alias_duplicates_are_not_ambiguous() {
        // `jpg` then `jpeg` is one value spelled two ways,
        // not two conflicting values: proof9's duplicate rule
        // compared raw spellings and reset the setting.
        let p = crate::ViewerPrefs::from_text(
            "export_format=jpg\nexport_format=jpeg\ninfo_open=on\ninfo_open=true\n\
             export_jpeg_quality=085\nexport_jpeg_quality=85\ntheme=DARK\ntheme=dark\n",
        );
        assert_eq!(p.export_format, crate::edit::ExportFormat::Jpeg);
        assert!(p.info_open);
        assert_eq!(p.export_jpeg_quality, 85);
        assert_eq!(p.theme.as_deref(), Some("dark"));
        let p = crate::ViewerPrefs::from_text(
            "export_format=ff\nexport_format=farbfeld\nexport_max_dim=+2048\n\
             export_max_dim=2048\nbatch_scope=ALL\nbatch_scope=all\n",
        );
        assert_eq!(p.export_format, crate::edit::ExportFormat::Farbfeld);
        assert_eq!(p.export_max_dim, 2048);
        // A genuinely conflicting duplicate still resets.
        let p = crate::ViewerPrefs::from_text("export_format=jpg\nexport_format=png\n");
        assert_eq!(p.export_format, crate::edit::ExportFormat::Png);
        let p = crate::ViewerPrefs::from_text("export_format=png\nexport_format=jpg\n");
        assert_eq!(
            p.export_format,
            crate::edit::ExportFormat::Png,
            "conflict resets to default, not last-wins"
        );
    }

    #[test]
    fn slideshow_alias_duplicates_are_not_ambiguous() {
        let s = crate::slideshow::SlideshowSettings::from_text(
            "loop=on\nloop=true\nshuffle=1\nshuffle=yes\ninterval_secs=03\ninterval_secs=3\n",
        );
        assert!(s.loop_on && s.shuffle);
        assert_eq!(s.interval_secs, 3);
        let s = crate::slideshow::SlideshowSettings::from_text("loop=off\nloop=on\n");
        assert!(s.loop_on, "conflict resets to the default (on)");
    }

    #[test]
    fn prefs_slideshow_keys_are_case_insensitive() {
        // Values folded case (proof9) but keys did not:
        // `SORT=name` was preserved as an unknown future key
        // and the setting silently never applied.
        let p = crate::ViewerPrefs::from_text("SORT=name\nTheme=Dark\nEXPORT_FORMAT=jpg\n");
        assert_eq!(p.sort, crate::library::PhotoSort::Name);
        assert_eq!(p.theme.as_deref(), Some("dark"));
        assert_eq!(p.export_format, crate::edit::ExportFormat::Jpeg);
        assert!(p.preserved.is_empty(), "{:?}", p.preserved);
        // Case-variant duplicates are still duplicates.
        let p = crate::ViewerPrefs::from_text("sort=name\nSORT=rating\n");
        assert_eq!(p.sort, crate::library::PhotoSort::NewestFirst);
        // A forged preserved line naming a known key in any
        // case must not be emitted to inject on reload.
        let forged = crate::ViewerPrefs {
            preserved: vec!["Sort=rating".into(), "future=zap".into()],
            ..Default::default()
        };
        let text = forged.to_text();
        assert!(!text.contains("Sort=rating"), "{text}");
        assert!(text.contains("future=zap"), "{text}");
        let s = crate::slideshow::SlideshowSettings::from_text("LOOP=off\nInterval_Secs=7\n");
        assert!(!s.loop_on);
        assert_eq!(s.interval_secs, 7);
        assert!(s.preserved.is_empty());
        let forged = crate::slideshow::SlideshowSettings {
            preserved: vec!["Loop=off".into()],
            ..Default::default()
        };
        assert!(!forged.to_text().contains("Loop=off"));
    }

    #[test]
    fn text_parsers_refuse_oversized_input_whole() {
        // The file loads are bounded at 64 KiB, but the raw
        // text parsers accepted unbounded input: millions of
        // unknown keys grew the duplicate-tracking vec
        // quadratically. Past the cap = defaults, whole.
        let big = format!("sort=name\n{}", "future=zap\n".repeat(10_000));
        assert!(big.len() > crate::safeio::MAX_PREFS_BYTES as usize);
        assert_eq!(
            crate::ViewerPrefs::from_text(&big),
            crate::ViewerPrefs::default()
        );
        let big = format!("loop=off\n{}", "future=zap\n".repeat(10_000));
        assert_eq!(
            crate::slideshow::SlideshowSettings::from_text(&big),
            crate::slideshow::SlideshowSettings::default()
        );
        let big = format!("/photos/a.jpg\n{}", "/photos/b.jpg\n".repeat(10_000));
        assert!(crate::Recents::from_text(&big).paths.is_empty());
        // Dismissed-groups sidecar: same whole-refusal.
        let big = format!(
            "# Crabby Image Viewer dismissed duplicate groups\ndismissed 0123456789abcdef\n{}",
            "junk\n".repeat(1_000_000)
        );
        assert!(crate::tools::DismissedGroups::from_text(&big)
            .signatures
            .is_empty());
        assert!(crate::tools::DismissedGroups::from_text_checked(&big).is_err());
    }

    #[test]
    fn recents_control_bytes_are_escaped() {
        // A path carrying NUL/ESC was written raw into the
        // recents file (terminal/log injection on cat, and a
        // line the loader's own escaping never produces).
        let mut r = crate::Recents::default();
        r.record(PathBuf::from("/photos/a\u{1b}[31m.jpg"));
        r.record(PathBuf::from("/photos/b\u{0}.jpg"));
        let text = r.to_text();
        assert!(
            !text.chars().any(|c| c.is_control() && c != '\n'),
            "{text:?}"
        );
        assert_eq!(crate::Recents::from_text(&text).paths, r.paths);
        // Guards: literal backslash-x and tab round-trip.
        let mut r = crate::Recents::default();
        r.record(PathBuf::from("/photos/literal\\x41.jpg"));
        r.record(PathBuf::from("/photos/tab\tname.jpg"));
        assert_eq!(crate::Recents::from_text(&r.to_text()).paths, r.paths);
    }

    #[cfg(unix)]
    #[test]
    fn gallery_nonutf8_stem_still_has_extension() {
        use std::os::unix::ffi::OsStringExt;
        // A non-UTF8 stem made `extension().to_str()` fail
        // and the photo vanished from its own folder gallery.
        let p = PathBuf::from(std::ffi::OsString::from_vec(b"/pics/\xff\xfe.jpg".to_vec()));
        assert!(crate::gallery::is_image_path(&p));
        let p = PathBuf::from(std::ffi::OsString::from_vec(b"/pics/\xff.txt".to_vec()));
        assert!(!crate::gallery::is_image_path(&p));
        let p = PathBuf::from(std::ffi::OsString::from_vec(b"/pics/.\xff".to_vec()));
        assert!(!crate::gallery::is_image_path(&p));
    }

    #[test]
    fn shuffle_bag_length_is_capped() {
        // `next(usize::MAX, ..)` collected a permutation of
        // the claimed gallery: allocation as a forged length.
        // The gallery itself caps at MAX_GALLERY.
        let mut bag = crate::slideshow::ShuffleBag::new(7);
        let drawn = bag.next(2_000_000, 0);
        assert!(drawn < crate::gallery::MAX_GALLERY, "{drawn}");
        assert!(bag.remaining() <= crate::gallery::MAX_GALLERY);
        let mut bag = crate::slideshow::ShuffleBag::new(7);
        bag.restart(2_000_000, 0);
        assert!(bag.remaining() <= crate::gallery::MAX_GALLERY);
    }

    #[test]
    fn locale_grammar_and_precedence() {
        use crate::i18n::{locale_from_vars, Locale};
        // Guards: real POSIX/BCP47 shapes still parse.
        assert_eq!(Locale::parse("fr_FR.UTF-8@euro"), Some(Locale::Fr));
        assert_eq!(Locale::parse("es-419"), Some(Locale::Es));
        assert_eq!(Locale::parse("en_US_POSIX"), Some(Locale::En));
        assert_eq!(Locale::parse("C.UTF-8"), Some(Locale::En));
        // Empty/double modifiers and empty subtags are not
        // locales a writer produced.
        for bad in ["fr@", "fr@euro@x", "fr--FR", "fr_FR.", "f", "french", "123"] {
            assert_eq!(Locale::parse(bad), None, "{bad}");
        }
        // LC_MESSAGES outranks LANG; an explicit-but-invalid
        // override stops the fallthrough instead of silently
        // using a lower-precedence locale.
        assert_eq!(
            locale_from_vars(None, None, None, Some("de_DE"), Some("fr_FR")),
            Locale::De
        );
        assert_eq!(
            locale_from_vars(Some("xx_YY"), None, None, None, Some("fr_FR")),
            Locale::En
        );
        assert_eq!(
            locale_from_vars(None, None, Some("xx"), Some("fr_FR"), Some("fr_FR")),
            Locale::En,
            "LC_ALL is absolute even when unparseable"
        );
        assert_eq!(
            locale_from_vars(Some(""), None, None, None, Some("fr_FR")),
            Locale::Fr,
            "empty override is unset, not invalid"
        );
    }

    #[test]
    fn view_zoom_invalid_viewport_is_noop_and_forged_display_sane() {
        use crate::view::{Rotation, ViewTransform};
        use foundation::{Point, Rect};
        let mut t = ViewTransform {
            scale: 2.0,
            pan: Point::new(10.0, -5.0),
            rotation: Rotation::Deg0,
        };
        // A NaN/empty viewport zoomed anyway and zeroed pan.
        t.zoom_at(
            Rect::new(f32::NAN, 0.0, 100.0, 100.0),
            400,
            300,
            Point::new(50.0, 50.0),
            2.0,
        );
        assert_eq!(t.scale, 2.0);
        assert_eq!(t.pan, Point::new(10.0, -5.0));
        t.set_scale_at(
            Rect::new(0.0, 0.0, 0.0, 100.0),
            400,
            300,
            Point::new(50.0, 50.0),
            4.0,
        );
        assert_eq!(t.scale, 2.0);
        // Forged scale/pan reported NaN geometry to layout.
        let forged = ViewTransform {
            scale: f32::NAN,
            pan: Point::new(f32::INFINITY, f32::NAN),
            rotation: Rotation::Deg90,
        };
        let (dw, dh) = forged.displayed_size(400, 300);
        assert!(dw.is_finite() && dh.is_finite() && dw > 0.0 && dh > 0.0);
        let rect = forged.display_rect(Rect::new(0.0, 0.0, 800.0, 600.0), 400, 300);
        assert!(rect.left().is_finite() && rect.top().is_finite());
        assert!(rect.width().is_finite() && rect.height().is_finite());
    }

    #[test]
    fn blit_nonpositive_device_scale_paints_nothing() {
        use foundation::Rect;
        let img = Image::new(1, 1, vec![0xFFFF_0000]);
        for k in [0.0f32, -1.0, f32::NAN, f32::INFINITY] {
            let mut fb = render::Framebuffer::new(20, 20);
            fb.fill(foundation::Color::WHITE);
            crate::view::blit_fit(&mut fb, &img, Rect::new(0.0, 0.0, 20.0, 20.0), k, false);
            assert!(
                fb.pixels().iter().all(|&p| p == 0xFFFF_FFFF),
                "device_scale {k} painted"
            );
        }
        // Guard: a real scale still paints.
        let mut fb = render::Framebuffer::new(20, 20);
        fb.fill(foundation::Color::WHITE);
        crate::view::blit_fit(&mut fb, &img, Rect::new(0.0, 0.0, 20.0, 20.0), 1.0, false);
        assert!(fb.pixels().iter().any(|&p| p != 0xFFFF_FFFF));
    }

    #[test]
    fn analysis_labels_reject_forged_ranges() {
        use crate::analysis::{exposure_label, sharpness_label, similarity_label};
        assert_eq!(similarity_label(65), "unknown");
        assert_eq!(similarity_label(u32::MAX), "unknown");
        assert_eq!(similarity_label(64), "different");
        assert_eq!(sharpness_label(-1.0), "unknown");
        assert_eq!(sharpness_label(2.0), "unknown");
        assert_eq!(sharpness_label(0.5), "very detailed");
        assert_eq!(exposure_label(300.0, 0.0, 0.0), "unknown");
        assert_eq!(exposure_label(128.0, -0.5, 0.0), "unknown");
        assert_eq!(exposure_label(128.0, 0.0, 1.5), "unknown");
        assert_eq!(exposure_label(128.0, 0.0, 0.0), "balanced");
    }

    #[test]
    fn analysis_summary_forged_inconsistent_is_honest() {
        let forged = crate::analysis::ImageAnalysis {
            width: 0,
            height: 0,
            megapixels: f64::NAN,
            aspect_ratio: f32::INFINITY,
            orientation: "landscape",
            mean_luma: f32::NAN,
            mean_rgb: [0.0; 3],
            clipped_black: 0.0,
            clipped_white: 0.0,
            transparent_fraction: 2.0,
            sharpness: 0.5,
            entropy_bits: 0.0,
            palette: Vec::new(),
            dhash: 0,
            ahash: 0,
        };
        assert_eq!(forged.summary(), "No image to analyse");
        // Orientation text is not free-form either.
        let mut forged2 = forged.clone();
        forged2.width = 10;
        forged2.height = 10;
        forged2.megapixels = 0.0001;
        forged2.aspect_ratio = 1.0;
        forged2.orientation = "sideways\u{1b}[31m";
        forged2.mean_luma = 128.0;
        forged2.transparent_fraction = 0.0;
        let s = forged2.summary();
        assert!(!s.contains('\u{1b}'), "{s:?}");
        assert!(s.contains("square"), "{s}");
    }

    #[test]
    fn duplicate_groups_checked_rejects_conflicts() {
        // Same id, two different hashes: first-wins silently
        // grouped (or not) on whichever came first.
        assert!(
            crate::analysis::duplicate_groups_checked(&[(1, 0), (1, u64::MAX), (2, 0)], 5).is_err()
        );
        // A distance past the hash width groups everything.
        assert!(crate::analysis::duplicate_groups_checked(&[(1, 0), (2, u64::MAX)], 65).is_err());
        // Guards: identical duplicate ids and sane distances.
        assert_eq!(
            crate::analysis::duplicate_groups_checked(&[(1, 0), (1, 0), (2, 1)], 5).unwrap(),
            vec![vec![1, 2]]
        );
    }

    fn anim(loop_count: Option<u32>, delays: &[u32]) -> crate::Animation {
        crate::Animation {
            kind: crate::anim::AnimKind::Gif,
            width: 1,
            height: 1,
            frames: delays
                .iter()
                .map(|&d| crate::anim::AnimFrame {
                    image: Image::new(1, 1, vec![0xFF00_0000]),
                    delay_ms: d,
                })
                .collect(),
            loop_count,
        }
    }

    #[test]
    fn player_single_frame_uses_effective_delay_and_forged_passes_finish() {
        // One frame, authored delay 0: shown for the 20 ms
        // floor, but playback finished after 1 ms.
        let mut p = crate::Player::new(anim(Some(1), &[0]));
        assert!(!p.advance(19));
        assert!(!p.finished);
        assert!(p.advance(1));
        assert!(p.finished);
        // Forged passes_done at/past the loop total played a
        // whole extra pass before finishing.
        let mut p = crate::Player::new(anim(Some(2), &[100, 100]));
        p.passes_done = 2;
        p.playing = true;
        p.finished = false;
        assert!(p.advance(1));
        assert!(p.finished && !p.playing);
        assert_eq!(p.frame, 0, "no extra pass was played");
    }

    #[test]
    fn player_zero_loop_step_and_empty_never_play() {
        // Stepping a zero-loop animation cleared `finished`,
        // then toggle started playback of a 0-play animation.
        let mut p = crate::Player::new(anim(Some(0), &[100, 100]));
        assert!(p.finished);
        p.step_frame(1);
        assert!(p.finished, "zero loops stays finished after a step");
        p.toggle_play();
        assert!(p.finished && !p.playing);
        // An empty frame list is not a playing animation.
        let mut p = crate::Player::new(anim(None, &[]));
        assert!(!p.playing && p.finished);
        p.restart();
        assert!(!p.playing && p.finished);
        p.toggle_play();
        assert!(!p.playing);
    }

    #[test]
    fn animation_summary_grammar() {
        assert!(anim(Some(1), &[100]).summary().contains("1 frame ·"));
        assert!(anim(None, &[]).summary().contains("0 frames"));
        assert!(anim(None, &[100, 100]).summary().contains("2 frames"));
    }

    #[test]
    fn edit_sliders_and_aspect_forged_values() {
        // Slider rows reported forged out-of-range values the
        // renderer would clamp away.
        let adj = crate::edit::Adjustments {
            brightness: 99.0,
            exposure_ev: f32::NAN,
            vignette: -3.0,
            ..Default::default()
        };
        for (label, value, lo, hi) in adj.sliders() {
            assert!(
                value.is_finite() && (lo..=hi).contains(&value),
                "{label} {value} outside {lo}..={hi}"
            );
        }
        // Original aspect of a zero-width source is not 0.0.
        assert_eq!(crate::edit::AspectPreset::Original.ratio(0, 100), None);
        assert_eq!(crate::edit::AspectPreset::Original.ratio(100, 0), None);
        assert_eq!(crate::edit::AspectPreset::Original.ratio(4, 2), Some(2.0));
    }

    #[test]
    fn histogram_forged_bins_and_transparent_auto_enhance() {
        // channel_means trusted `total` over the bins (the
        // reverse of clipped()): forged total 0 hid real bins.
        let mut hist = crate::edit::Histogram::compute(&Image::new(1, 1, vec![0xFFFF_FFFF]));
        hist.total = 0;
        assert_eq!(hist.channel_means(), [255.0, 255.0, 255.0]);
        // Fully transparent pixels have no visible colour:
        // counting their RGB payload made auto-enhance
        // "correct" an invisible image.
        let clear = Image::new(4, 4, vec![0x00FF_FFFF; 16]);
        assert_eq!(crate::edit::Histogram::compute(&clear).total, 0);
        assert_eq!(
            crate::edit::auto_enhance(&clear),
            crate::edit::Adjustments::default()
        );
    }

    #[test]
    fn library_query_forged_facets() {
        let mut photo = crate::library::PhotoEntry::new(PathBuf::from("/p/a.jpg"), 1);
        photo.rating = 5;
        photo.tags = vec!["coast".into()];
        // min_rating past the 5-star scale matched 5-star
        // photos after clamping the query, not the photo.
        let q = crate::library::PhotoQuery {
            min_rating: 6,
            ..Default::default()
        };
        assert!(!q.matches(&photo));
        // A padded tag query matches the stored tag.
        let q = crate::library::PhotoQuery {
            tag: Some("  Coast ".into()),
            ..Default::default()
        };
        assert!(q.matches(&photo));
        // A forged rating past the scale is not a 5-star photo.
        photo.rating = 9;
        let q = crate::library::PhotoQuery {
            min_rating: 5,
            ..Default::default()
        };
        assert!(!q.matches(&photo));
    }

    #[test]
    fn library_year_month_extremes_do_not_panic() {
        for secs in [i64::MAX, i64::MIN, -1, 0] {
            let (year, month) = crate::library::year_month(secs);
            assert!((1..=12).contains(&month), "{secs} -> {year}-{month}");
        }
        assert_eq!(crate::library::year_month(0), (1970, 1));
        assert_eq!(crate::library::year_month(-1), (1969, 12));
    }

    #[test]
    fn library_album_reserved_qualified_and_controls() {
        let mut lib = crate::library::PhotoLibrary::new();
        lib.insert(crate::library::PhotoEntry::new(
            PathBuf::from("/a/Coast/x.jpg"),
            1_767_225_600,
        ));
        lib.insert(crate::library::PhotoEntry::new(
            PathBuf::from("/b/Coast/y.jpg"),
            1_767_225_600,
        ));
        // The qualified folder album name is taken too.
        assert!(!lib.create_album("Coast (/a/Coast)"));
        assert!(!lib.create_album("coast (/b/coast)"));
        // Control characters in album/tag names reached the
        // sidecar and the Albums surface verbatim.
        assert!(!lib.create_album("bad\u{1b}[31m"));
        let id = lib.photos()[0].id;
        assert!(!lib.add_tag(id, "bad\u{7}tag"));
        assert!(lib.add_tag(id, "good"));
        // A pre-1970 photo is Undated; its civil month name
        // must not be reserved as if a month album existed.
        let mut lib = crate::library::PhotoLibrary::new();
        lib.insert(crate::library::PhotoEntry::new(
            PathBuf::from("/p/old.jpg"),
            -86_400, // 1969-12-31
        ));
        assert!(lib.create_album("December 1969"));
    }

    #[test]
    fn library_tag_cloud_sanitized() {
        let mut lib = crate::library::PhotoLibrary::new();
        let mut photo = crate::library::PhotoEntry::new(PathBuf::from("/p/a.jpg"), 1);
        photo.tags = vec!["Coast".into(), "coast".into(), "".into(), "  ".into()];
        lib.insert(photo);
        // One tag, original casing, no empty entries.
        assert_eq!(lib.tags(), vec![("Coast".to_string(), 1)]);
    }

    #[test]
    fn library_sidecar_noncanonical_rating_and_control_tag() {
        for bad in [
            "crabby-library 1\nphoto\t/p/a.jpg\t0\t+5\n",
            "crabby-library 1\nphoto\t/p/a.jpg\t0\t05\n",
            "crabby-library 1\nphoto\t/p/a.jpg\t0\t5\tbad\u{7}tag\n",
            "crabby-library 1\nalbum\tbad\u{1b}name\n",
        ] {
            assert!(
                crate::library::PhotoLibrary::validate_sidecar_text(bad).is_err(),
                "{bad:?}"
            );
        }
        assert!(crate::library::PhotoLibrary::validate_sidecar_text(
            "crabby-library 1\nphoto\t/p/a.jpg\t1\t5\tcoast\n"
        )
        .is_ok());
    }

    fn facts(index: usize) -> crate::tools::PhotoFacts {
        crate::tools::PhotoFacts {
            index,
            name: format!("p{index}.jpg"),
            width: 100,
            height: 100,
            bytes: 1000,
            dhash: 0,
            ahash: 0,
            sharpness: 0.5,
            entropy_bits: 4.0,
            mean_rgb: [10.0, 20.0, 30.0],
            exact_hash: 42,
        }
    }

    #[test]
    fn tools_facts_forged_ranges_and_exact_stats() {
        // Out-of-domain stats grouped as exact copies.
        let mut a = facts(0);
        a.sharpness = 99.0;
        let mut b = facts(1);
        b.sharpness = 99.0;
        assert!(crate::tools::find_duplicate_groups(&[a, b], 5).is_empty());
        // Identical bytes imply identical stats: differing
        // mean colour is not an exact copy (near at best,
        // and flat-colour distance refuses here).
        let mut a = facts(0);
        a.entropy_bits = 0.0;
        let mut b = facts(1);
        b.entropy_bits = 0.0;
        b.mean_rgb = [250.0, 250.0, 250.0];
        assert!(crate::tools::find_duplicate_groups(&[a, b], 5).is_empty());
        // from_image with mismatched dims reports 0x0 facts,
        // not the claimed geometry.
        let mut forged = Image::new(2, 2, vec![0xFF00_0000; 4]);
        forged.width = 100;
        forged.height = 100;
        let f = crate::tools::PhotoFacts::from_image(0, "x.jpg".into(), 10, 7, &forged);
        assert_eq!((f.width, f.height), (0, 0));
    }

    #[test]
    fn tools_checked_conflicts_and_dismiss_empty() {
        let mut conflicting = facts(0);
        conflicting.dhash = u64::MAX;
        conflicting.exact_hash = 43;
        assert!(
            crate::tools::find_duplicate_groups_checked(&[facts(0), conflicting, facts(1)], 5)
                .is_err()
        );
        assert!(crate::tools::find_duplicate_groups_checked(&[facts(0), facts(1)], 65).is_err());
        assert!(crate::tools::find_duplicate_groups_checked(&[facts(0), facts(1)], 5).is_ok());
        // Dismissing a non-group reported success and made
        // the empty/singleton "group" read as dismissed.
        let mut d = crate::tools::DismissedGroups::default();
        assert!(!d.dismiss(&[]));
        assert!(!d.dismiss(&["only.jpg".into()]));
        assert!(!d.is_dismissed(&[]));
        assert!(!d.is_dismissed(&["only.jpg".into()]));
        assert!(d.dismiss(&["a.jpg".into(), "b.jpg".into()]));
        // Forged signatures are not serialized.
        let forged = crate::tools::DismissedGroups {
            signatures: ["not-a-sig".to_string(), "0123456789abcdef".to_string()]
                .into_iter()
                .collect(),
        };
        let text = forged.to_text();
        assert!(!text.contains("not-a-sig"), "{text}");
        assert!(text.contains("0123456789abcdef"), "{text}");
    }

    #[test]
    fn metadata_fields_forged_empty_control_rating() {
        let xmp = crate::metadata::XmpMetadata {
            title: Some("\u{1b}\u{7}".into()),
            creator: Some(String::new()),
            keywords: vec![String::new(), "\u{7}".into()],
            rating: Some(99),
            ..Default::default()
        };
        // No empty/control-only rows; an out-of-range rating
        // is not "5 / 5".
        assert!(xmp.fields().is_empty(), "{:?}", xmp.fields());
        assert!(xmp.is_empty());
        let blank = crate::metadata::XmpMetadata {
            title: Some("  ".into()),
            keywords: vec![String::new()],
            ..Default::default()
        };
        assert!(blank.is_empty(), "blank fields are empty metadata");
        assert!(blank.fields().is_empty());
        let iptc = crate::metadata::IptcMetadata {
            headline: Some("\u{0}".into()),
            keywords: vec![" ".into()],
            ..Default::default()
        };
        assert!(iptc.fields().is_empty(), "{:?}", iptc.fields());
        assert!(iptc.is_empty());
        // Guards: real fields and rejected rating still show.
        let xmp = crate::metadata::XmpMetadata {
            title: Some("Coast".into()),
            rating: Some(-1),
            ..Default::default()
        };
        assert_eq!(xmp.fields().len(), 2);
        assert!(!xmp.is_empty());
    }

    #[test]
    fn color_summary_sanitizes_forged_name() {
        let info = crate::color::ColorInfo {
            name: "Evil\u{1b}[31m\nForged".into(),
            source: "PNG iCCP",
            conversion: crate::color::Conversion::NotConverted,
        };
        let s = info.summary();
        assert!(!s.chars().any(|c| c.is_control()), "{s:?}");
        assert!(s.contains("Evil"), "{s}");
    }

    #[test]
    fn format_name_strict_magic_svg_and_cur() {
        // Third JPEG byte is a marker prefix, PNM magic is a
        // token, QOI/farbfeld names need their full headers,
        // BMP reserved bytes are zero.
        assert_eq!(crate::format_name(&[0xFF, 0xD8, 0x00, 0xE0]), "Image");
        assert_eq!(crate::format_name(b"P10 1 1\n"), "Image");
        assert_eq!(crate::format_name(b"qoif"), "Image");
        assert_eq!(crate::format_name(b"farbfeld"), "Image");
        let mut bmp = vec![0u8; 54];
        bmp[0..2].copy_from_slice(b"BM");
        bmp[6] = 1; // reserved
        assert_eq!(crate::format_name(&bmp), "Image");
        // SVG decodes in this viewer; it named as "Image".
        assert_eq!(crate::format_name(b"<svg xmlns='x'></svg>"), "SVG");
        assert_eq!(
            crate::format_name(b"<?xml version='1.0'?><svg></svg>"),
            "SVG"
        );
        assert_eq!(crate::format_name(b"<html><svg></svg>"), "Image");
        // CUR is not ICO.
        assert_eq!(crate::format_name(&[0, 0, 2, 0, 1, 0]), "CUR");
        assert_eq!(crate::format_name(&[0, 0, 1, 0, 1, 0]), "ICO");
    }

    #[test]
    fn human_bytes_rounding_promotes_unit() {
        // 1024.0 KB is 1.0 MB spelled honestly.
        assert_eq!(crate::human_bytes(1_048_575), "1.0 MB");
        assert_eq!(crate::human_bytes(1023), "1023 B");
        assert_eq!(crate::human_bytes(1024), "1.0 KB");
        assert_eq!(crate::human_bytes(1536), "1.5 KB");
    }

    #[test]
    fn agent_gallery_cap_and_forged_state() {
        let paths: Vec<PathBuf> = (0..6000)
            .map(|i| PathBuf::from(format!("/p/{i}.jpg")))
            .collect();
        let mut api = crate::AgentApi::new(
            crate::Gallery::new(paths, 5999),
            crate::AgentPermissions::default(),
        );
        assert_eq!(api.gallery.len(), crate::agent::MAX_GALLERY);
        assert!(api.gallery.index < crate::agent::MAX_GALLERY);
        // Forged growth past the cap is not searched either.
        api.gallery.paths.push(PathBuf::from("/p/needle.jpg"));
        assert!(api.search_images("needle", 10).unwrap().is_empty());
        // Forged index/scale are reported sanely.
        api.gallery.index = usize::MAX;
        api.transform.scale = f32::NAN;
        let health = api.health().unwrap();
        assert!(health.index < health.total);
        assert!(health.scale.is_finite());
        let view = api.view_state().unwrap();
        assert!(view.index < view.total);
        assert!(view.scale.is_finite());
    }

    #[test]
    fn agent_summary_hidden_extension() {
        let api = crate::AgentApi::new(
            crate::Gallery::new(vec![PathBuf::from("/p/.jpg")], 0),
            crate::AgentPermissions::default(),
        );
        let list = api.list_images(10).unwrap();
        assert_eq!(list[0].extension, "jpg");
    }

    #[test]
    fn pfm_exact_numeric_grammar() {
        // `+1` width / `.5` scale are not the header grammar
        // the writer (or the spec examples) produce; PAM
        // already rejects signed numbers.
        let body = [0u8; 12];
        let mut d = b"PF\n+1 1\n-1.0\n".to_vec();
        d.extend(body);
        assert!(crate::formats::decode_pfm(&d).is_err());
        let mut d = b"PF\n1 1\n-.5\n".to_vec();
        d.extend(body);
        assert!(crate::formats::decode_pfm(&d).is_err());
        let mut d = b"PF\n1 1\n-1.0\n".to_vec();
        d.extend(body);
        assert!(crate::formats::decode_pfm(&d).is_ok());
    }

    #[test]
    fn ico_padding_and_palette_reserved_bytes() {
        // 1x1 8bpp DIB: palette + XOR row (1 byte + 3 pad)
        // + AND row (4 bytes). Nonzero padding/reserved
        // bytes are smuggled payload in a "clean" icon.
        let build = |palette_reserved: u8, xor_pad: u8, mask_pad: u8| {
            let mut dib = Vec::new();
            dib.extend(40u32.to_le_bytes());
            dib.extend(1i32.to_le_bytes());
            dib.extend(2i32.to_le_bytes());
            dib.extend(1u16.to_le_bytes());
            dib.extend(8u16.to_le_bytes());
            dib.extend([0u8; 24]);
            for i in 0..256u32 {
                dib.extend([i as u8, i as u8, i as u8, palette_reserved]);
            }
            dib.extend([7, xor_pad, 0, 0]); // XOR row + padding
            dib.extend([0, mask_pad, 0, 0]); // AND row + padding
            let mut ico = vec![0, 0, 1, 0, 1, 0, 1, 1, 0, 0];
            ico.extend(1u16.to_le_bytes());
            ico.extend(8u16.to_le_bytes());
            ico.extend((dib.len() as u32).to_le_bytes());
            ico.extend(22u32.to_le_bytes());
            ico.extend(&dib);
            ico
        };
        assert!(crate::formats::decode_ico(&build(0, 0, 0)).is_ok());
        assert!(crate::formats::decode_ico(&build(1, 0, 0)).is_err());
        assert!(crate::formats::decode_ico(&build(0, 1, 0)).is_err());
        assert!(crate::formats::decode_ico(&build(0, 0, 1)).is_err());
    }

    #[test]
    fn edit_sidecar_filter_label_single_known_normalized() {
        // Duplicate/unknown filter lines: first-wins here
        // disagreed with from_sidecar, which rejects both.
        assert_eq!(
            crate::edit::sidecar_filter_label("crabby-edit 1\nfilter Blur\nfilter Invert\n"),
            None
        );
        assert_eq!(
            crate::edit::sidecar_filter_label("crabby-edit 1\nfilter Sparkle\n"),
            None
        );
        assert_eq!(
            crate::edit::sidecar_filter_label("crabby-edit 1\nfilter\tGaussian   Blur\n"),
            Some("Gaussian Blur")
        );
        assert_eq!(crate::edit::sidecar_filter_label("crabby-edit 1\n"), None);
    }

    #[test]
    fn convolve3_nonfinite_divisor_refused() {
        // Proof9 refused non-finite kernel/bias; a NaN/Inf
        // divisor silently fell back to the kernel sum.
        let img = Image::new(2, 2, vec![0xFF80_8080; 4]);
        let kernel = [[0.0; 3], [0.0, 1.0, 0.0], [0.0; 3]];
        for divisor in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            assert_eq!(crate::convolve3(&img, kernel, divisor, 0.0).width, 0);
        }
        // Guard: divisor 0 still means kernel sum.
        assert_eq!(crate::convolve3(&img, kernel, 0.0, 0.0).width, 2);
    }
}
