//! Proof/depth round 4: hostile / false-ready depth.
//!
//! Round 3 seeded container-order and duplicate-singleton
//! shapes. Round 4 seeds the seams between surfaces that each
//! looked fine alone: permission gates that file verbs walked
//! around, a gallery cap that silently swapped the opened
//! photo, sidecar applies that dropped curation past a cap
//! yet reported success, signature framing that let one
//! dismissed group dismiss another, dimension/pixel-count
//! mismatches that panicked or claimed empty pixels were a
//! full frame, and transparent pixels counted as clipped
//! white. Each test here failed against the pre-round-4 code
//! unless noted as a guard.

#[cfg(test)]
mod tests {
    use render::Image;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof4-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn transparent_pixels_are_not_clipped_white() {
        // Fully transparent white is invisible: it must not
        // report as clipped highlights, a white mean, or a
        // white palette, and its hash must match transparent
        // black (both display as nothing).
        let white = Image::new(8, 8, vec![0x00ff_ffff; 64]);
        let black = Image::new(8, 8, vec![0x0000_0000; 64]);
        let a = crate::analyze(&white);
        assert_eq!(a.transparent_fraction, 1.0);
        assert_eq!(a.clipped_white, 0.0, "{a:?}");
        assert_eq!(a.mean_luma, 0.0, "{a:?}");
        assert!(a.palette.is_empty(), "{a:?}");
        assert_eq!(
            crate::analysis::dhash(&white),
            crate::analysis::dhash(&black)
        );
        assert_eq!(
            crate::analysis::ahash(&white),
            crate::analysis::ahash(&black)
        );
        // Half-transparent white over nothing is mid-gray-ish,
        // not clipped white either.
        let half = Image::new(8, 8, vec![0x80ff_ffff; 64]);
        let a = crate::analyze(&half);
        assert_eq!(a.clipped_white, 0.0, "{a:?}");
        assert!(a.mean_luma > 100.0 && a.mean_luma < 160.0, "{a:?}");
    }

    #[test]
    fn mismatched_dimensions_never_panic_or_claim_pixels() {
        // Hand-built inconsistent Images (dims disagree with
        // the pixel buffer) reached index arithmetic that
        // panicked (Pixelate, edit render) or returned the
        // claimed dims with no pixels (i32 loop truncation).
        // Image::new normalises, so inconsistency arrives
        // via the public fields (as in prior rounds).
        let mut bogus = Image::new(2, 2, vec![0xff00_0000; 4]);
        bogus.width = 100_000;
        bogus.height = 100_000;
        let out = crate::apply_filter(&bogus, crate::filters::Filter::Pixelate { block: 12 });
        assert_eq!((out.width, out.height, out.pixels.len()), (0, 0, 0));
        let out = crate::EditStack::default().render(&bogus);
        assert_eq!((out.width, out.height, out.pixels.len()), (0, 0, 0));
        let mut huge = Image::new(1, 1, vec![0xff00_0000]);
        huge.width = u32::MAX;
        let out = crate::filters::convolve3(&huge, [[0.0; 3]; 3], 1.0, 0.0);
        assert_eq!((out.width, out.height), (0, 0));
        let out = crate::filters::gaussian_blur(&huge, 1.0);
        assert_eq!((out.width, out.height), (0, 0));
        let out = crate::apply_filter(&huge, crate::filters::Filter::EdgeDetect);
        assert_eq!((out.width, out.height), (0, 0));
        // Histogram bars: an absurd bar count is capped, not
        // an allocation attempt / index overflow.
        let hist = crate::edit::Histogram::compute(&Image::new(1, 1, vec![0xff80_8080]));
        assert!(hist.luma_bars(usize::MAX).len() <= 4096);
        assert!(hist.channel_bars(usize::MAX)[0].len() <= 4096);
    }

    #[test]
    fn gallery_index_overflow_and_alias_selection() {
        let mut g = crate::Gallery::new(vec![PathBuf::from("a.png"), PathBuf::from("b.png")], 0);
        g.index = usize::MAX;
        assert!(g.prev());
        assert!(g.index < 2);
        g.index = usize::MAX;
        assert!(g.next());
        assert!(g.index < 2);
        // Opening the real file selects the real file, not an
        // earlier symlink alias to the same inode.
        #[cfg(unix)]
        {
            let dir = temp_dir("alias");
            std::fs::write(dir.join("z-real.png"), b"x").unwrap();
            std::os::unix::fs::symlink(dir.join("z-real.png"), dir.join("a-alias.png")).unwrap();
            let (paths, index) = crate::scan_gallery(&dir.join("z-real.png"));
            assert_eq!(
                paths[index].file_name().unwrap(),
                "z-real.png",
                "{paths:?} at {index}"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn contact_sheet_partial_failure_is_audited() {
        // One good photo, one corrupt: the sheet succeeds
        // for the good one but the audit must say a photo
        // was skipped, not claim a complete sheet.
        let dir = temp_dir("sheet-partial");
        let good = dir.join("good.png");
        let img = Image::new(4, 4, vec![0xff80_4020; 16]);
        std::fs::write(&good, crate::edit::ExportFormat::Png.encode(&img)).unwrap();
        let bad = dir.join("bad.png");
        std::fs::write(&bad, b"not a png").unwrap();
        let perms = crate::AgentPermissions {
            can_control: true,
            ..Default::default()
        };
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![good, bad], 0), perms);
        api.contact_sheet(crate::tools::BatchSettings::default(), true, 1)
            .unwrap();
        let detail = &api.audit().last().unwrap().detail;
        assert!(
            detail.contains("1 unreadable") || detail.contains("1 skipped"),
            "audit hides partial failure: {detail}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn library_writer_never_emits_unloadable_sidecar() {
        // Tags mutated through the public entry fields past
        // the sidecar caps used to serialize into a sidecar
        // the checked loader rejects whole.
        let mut lib = crate::library::PhotoLibrary::new();
        let id = lib.insert(crate::library::PhotoEntry::new(
            PathBuf::from("/photos/a.jpg"),
            0,
        ));
        let entry = lib.get_mut(id).unwrap();
        entry.favorite = true;
        entry.tags = (0..100).map(|i| format!("tag{i}")).collect();
        entry.tags.push("  padded  ".into());
        entry.tags.push("TAG0".into());
        let text = lib.to_sidecar();
        assert!(
            crate::library::PhotoLibrary::validate_sidecar_text(&text).is_ok(),
            "{text}"
        );
    }

    #[test]
    fn prefs_and_slideshow_invalid_or_injected_lines() {
        // A later invalid value must not clobber an earlier
        // valid one (sort/format already behaved this way;
        // theme/info_open did not).
        let p = crate::ViewerPrefs::from_text(
            "theme=dark\ntheme=neon\ninfo_open=on\ninfo_open=maybe\n",
        );
        assert_eq!(p.theme.as_deref(), Some("dark"));
        assert!(p.info_open);
        // to_text/label report the clamped interval save()
        // would persist, and preserved lines cannot inject
        // known keys or extra lines on reload.
        let s = crate::slideshow::SlideshowSettings {
            interval_secs: 999,
            loop_on: true,
            shuffle: false,
            preserved: vec!["future=zap\nloop=off".into(), "interval_secs=1".into()],
        };
        assert!(s.label().starts_with("30s"), "{}", s.label());
        let back = crate::slideshow::SlideshowSettings::from_text(&s.to_text());
        assert_eq!(back.interval_secs, 30);
        assert!(back.loop_on, "preserved injection flipped loop: {back:?}");
        let p = crate::ViewerPrefs {
            preserved: vec!["future=zap\nsort=name".into()],
            ..Default::default()
        };
        let back = crate::ViewerPrefs::from_text(&p.to_text());
        assert_eq!(back.sort, crate::library::PhotoSort::NewestFirst);
    }

    #[test]
    fn duplicate_signature_framing_and_flat_nan_guard() {
        // Newline framing: these are different groups and
        // must not share a dismissal signature.
        let a = crate::tools::group_signature(&["a\nb".into(), "c".into()]);
        let b = crate::tools::group_signature(&["a".into(), "b\nc".into()]);
        assert_ne!(a, b);
        // Flat-image guard with NaN mean colour: NaN distance
        // compared false against the threshold and black /
        // white flat frames grouped as duplicates.
        let facts = |index: usize, mean: f32| crate::tools::PhotoFacts {
            index,
            name: format!("{index}.jpg"),
            width: 100,
            height: 100,
            bytes: 100,
            dhash: 0,
            ahash: 0,
            sharpness: 0.0,
            entropy_bits: 0.0,
            mean_rgb: [mean; 3],
            exact_hash: 0,
        };
        let groups = crate::tools::find_duplicate_groups(
            &[facts(0, f32::NAN), facts(1, 255.0)],
            crate::tools::DEFAULT_MAX_DISTANCE,
        );
        assert!(groups.is_empty(), "{groups:?}");
        // Duplicate gallery indices are one photo, not a
        // group with itself; reclaimable never double-counts.
        let groups = crate::tools::find_duplicate_groups(
            &[facts(0, 10.0), facts(0, 10.0)],
            crate::tools::DEFAULT_MAX_DISTANCE,
        );
        assert!(groups.is_empty(), "{groups:?}");
    }

    #[test]
    fn batch_export_empty_encode_is_failure_not_written_file() {
        let dir = temp_dir("batch-empty");
        let mut bogus = Image::new(2, 2, vec![0xff00_0000; 4]);
        bogus.width = 10;
        bogus.height = 10;
        let entries = vec![("bogus.jpg".to_string(), bogus)];
        let report =
            crate::tools::export_batch(&entries, &dir, &crate::tools::BatchSettings::default());
        assert!(report.written.is_empty(), "{report:?}");
        assert_eq!(report.failures.len(), 1, "{report:?}");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_for_export_filter_line_and_sidecar_path() {
        // The sidecar parser trims lines, so a filter line
        // with leading spaces is valid there; the export
        // loader's raw prefix search missed it and silently
        // exported unfiltered.
        let dir = temp_dir("filter-line");
        let photo = dir.join("a.png");
        let img = Image::new(4, 4, vec![0xff80_4020; 16]);
        std::fs::write(&photo, crate::edit::ExportFormat::Png.encode(&img)).unwrap();
        std::fs::write(
            dir.join("a.png.crabbyedit"),
            "crabby-edit 1\n  filter Invert\n",
        )
        .unwrap();
        let out = crate::tools::load_for_export(&photo).unwrap();
        assert_eq!(out.pixel(0, 0) & 0x00ff_ffff, 0x00_7f_bf_df);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn library_sidecar_cap_drop_is_error_not_silent() {
        // Album cap reached in the live library: applying a
        // sidecar that adds another album dropped it and
        // returned Ok, so the next save clobbered it.
        let mut lib = crate::library::PhotoLibrary::new();
        let id = lib.insert(crate::library::PhotoEntry::new(
            PathBuf::from("/photos/a.jpg"),
            0,
        ));
        for i in 0..crate::library::MAX_LIBRARY_ALBUMS {
            assert!(lib.create_album(&format!("album-{i}")));
        }
        let text = "crabby-library 1\nalbum\tone-more\t/photos/a.jpg\n";
        assert!(lib.apply_sidecar_checked(text).is_err());
        assert_eq!(lib.user_albums().len(), crate::library::MAX_LIBRARY_ALBUMS);
        let _ = id;
        // Oversized text is refused by the parser itself,
        // not only by callers' bounded reads.
        let big = format!("crabby-library 1\nphoto\t{}\t1\t0\n", "x".repeat(5_000_000));
        assert!(crate::library::PhotoLibrary::validate_sidecar_text(&big).is_err());
        // Search tokens past the old cap still filter.
        let mut lib = crate::library::PhotoLibrary::new();
        lib.insert(crate::library::PhotoEntry::new(
            PathBuf::from("/photos/coast.jpg"),
            0,
        ));
        let query = crate::library::PhotoQuery::text(
            "coast coast coast coast coast coast coast coast coast coast coast coast coast coast coast coast coast zzzmissing",
        );
        assert!(lib.search(&query).is_empty());
    }

    #[test]
    fn agent_file_verbs_need_read_and_scope_grants() {
        // Control + confirmation alone must not obtain photo
        // copies/paths or content-derived selections when
        // read / EXIF grants are withheld.
        let dir = temp_dir("agent-perms");
        let photo = dir.join("a.png");
        let img = Image::new(4, 4, vec![0xff80_4020; 16]);
        std::fs::write(&photo, crate::edit::ExportFormat::Png.encode(&img)).unwrap();
        let perms = crate::AgentPermissions {
            can_read: false,
            can_read_exif: false,
            can_read_location: false,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![photo.clone()], 0), perms);
        assert!(api
            .batch_export(crate::tools::BatchSettings::default(), true, 1)
            .is_err());
        assert!(api
            .contact_sheet(crate::tools::BatchSettings::default(), true, 2)
            .is_err());
        assert!(api.strip_metadata_copy(Some(0), false, true, 3).is_err());
        assert!(api.copy_path_to_clipboard(0, true, 4).is_err());
        assert!(api.rename_image(0, "b.png", true, 5).is_err());
        assert!(api.open_gallery(&dir, true, 6).is_err());
        assert!(photo.exists(), "refused verbs changed nothing");
        // Keepers scope runs the duplicate scan: EXIF grant
        // required even with read+control.
        let perms = crate::AgentPermissions {
            can_read: true,
            can_read_exif: false,
            can_read_location: false,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![photo.clone()], 0), perms);
        let settings = crate::tools::BatchSettings {
            scope: crate::tools::BatchScope::Keepers,
            ..Default::default()
        };
        assert!(api.batch_export(settings, true, 7).is_err());
        let settings = crate::tools::BatchSettings {
            scope: crate::tools::BatchScope::Favorites,
            ..Default::default()
        };
        assert!(api.batch_export(settings, true, 8).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_open_gallery_preserves_explicit_and_refuses_nonimage() {
        // Existing target that is neither file nor folder
        // (FIFO): refuse and keep the previous gallery
        // instead of replacing it with Ok((0, 0)).
        let dir = temp_dir("agent-open");
        let perms = crate::AgentPermissions {
            can_control: true,
            ..Default::default()
        };
        let keep = dir.join("keep.png");
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![keep.clone()], 0), perms);
        #[cfg(unix)]
        {
            let fifo = dir.join("pipe.png");
            assert!(std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success());
            assert!(api.open_gallery(&fifo, true, 1).is_err());
            assert_eq!(api.gallery.paths, vec![keep.clone()]);
        }
        // Empty folder is a legitimate open of zero images.
        let empty = temp_dir("agent-open-empty");
        let (total, _) = api.open_gallery(&empty, true, 2).unwrap();
        assert_eq!(total, 0);
        let _ = std::fs::remove_dir_all(&empty);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rename_moves_edit_sidecar_and_never_overwrites() {
        let dir = temp_dir("rename-sidecar");
        let old = dir.join("a.jpg");
        std::fs::write(&old, b"jpeg").unwrap();
        std::fs::write(
            dir.join("a.jpg.crabbyedit"),
            "crabby-edit 1\nbrightness 0.1000\n",
        )
        .unwrap();
        // Target sidecar already exists: rename must refuse
        // rather than orphan/overwrite either sidecar.
        std::fs::write(
            dir.join("b.jpg.crabbyedit"),
            "crabby-edit 1\nbrightness 0.2000\n",
        )
        .unwrap();
        let perms = crate::AgentPermissions {
            can_control: true,
            ..Default::default()
        };
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![old.clone()], 0), perms);
        assert!(api.rename_image(0, "b.jpg", true, 1).is_err());
        assert!(old.exists());
        std::fs::remove_file(dir.join("b.jpg.crabbyedit")).unwrap();
        let (_, new) = api.rename_image(0, "b.jpg", true, 2).unwrap();
        assert!(new.exists());
        assert_eq!(
            std::fs::read_to_string(dir.join("b.jpg.crabbyedit")).unwrap(),
            "crabby-edit 1\nbrightness 0.1000\n"
        );
        assert!(!dir.join("a.jpg.crabbyedit").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn edit_sidecar_out_of_domain_and_nonfinite_hue() {
        // Strict parse claimed in-domain values; brightness
        // 999 was silently clamped to a different edit.
        assert!(crate::EditStack::from_sidecar("crabby-edit 1\nbrightness 999\n").is_none());
        assert!(crate::EditStack::from_sidecar("crabby-edit 1\ncrop -1 0 2 1\n").is_none());
        assert!(crate::EditStack::from_sidecar("crabby-edit 1\nstraighten 99\n").is_none());
        assert!(crate::EditStack::from_sidecar("crabby-edit 1\nbrightness 0.5\n").is_some());
        // Agent finite check missed hue/grayscale/sepia.
        let dir = temp_dir("edit-nan");
        let photo = dir.join("a.jpg");
        std::fs::write(&photo, b"jpeg").unwrap();
        let perms = crate::AgentPermissions {
            can_control: true,
            ..Default::default()
        };
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![photo], 0), perms);
        let mut stack = crate::EditStack::default();
        stack.adj.hue_degrees = f32::NAN;
        assert!(api.edit_image(0, stack, true, 1).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn recents_non_utf8_round_trip() {
        use std::os::unix::ffi::OsStringExt;
        let weird = PathBuf::from(std::ffi::OsString::from_vec(
            b"/photos/bad-\xff-name.jpg".to_vec(),
        ));
        let mut r = crate::Recents::default();
        r.record(weird.clone());
        let back = crate::Recents::from_text(&r.to_text());
        assert_eq!(back.paths, vec![weird]);
    }

    #[test]
    fn view_nan_scale_and_zoom_are_inert() {
        use foundation::{Point, Rect};
        let vp = Rect::new(0.0, 0.0, 800.0, 600.0);
        let mut t = crate::ViewTransform::default();
        t.zoom_at(vp, 100, 100, Point::new(400.0, 300.0), f32::NAN);
        assert!(t.scale.is_finite() && t.pan.x.is_finite() && t.pan.y.is_finite());
        t.set_scale_at(vp, 100, 100, Point::new(400.0, 300.0), f32::INFINITY);
        assert!(t.scale.is_finite());
        let mut t = crate::ViewTransform {
            scale: f32::NAN,
            pan: Point::new(f32::NAN, f32::INFINITY),
            rotation: crate::Rotation::Deg0,
        };
        t.clamp_pan(vp, 100, 100);
        assert!(t.pan.x.is_finite() && t.pan.y.is_finite(), "{t:?}");
        assert!(crate::view::fit_scale(vp, 100, 100, crate::Rotation::Deg0).is_finite());
        let nan_vp = Rect::new(0.0, 0.0, f32::NAN, 600.0);
        assert!(crate::view::fit_scale(nan_vp, 100, 100, crate::Rotation::Deg0).is_finite());
    }
}
