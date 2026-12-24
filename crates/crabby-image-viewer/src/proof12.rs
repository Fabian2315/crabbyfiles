//! Proof/depth round 12: hostile / false-ready depth.
//!
//! Round 12 seeds the seams rounds 1-11 left: numeric
//! overflow spellings that bypass clamping and duplicate
//! conflicts, preserved lines lost behind dropped duplicates,
//! recents/gallery identity normalisation, forged view scale
//! past the zoom ceiling, a filter honoured from a corrupt
//! edit sidecar and non-canonical sidecar grammar, identity
//! filters and absurd convolution bias, analysis totals that
//! lie (nearly-opaque "fully transparent", palette/clipping
//! shares past 100%), dismissed/duplicate-scan forged state,
//! agent gallery-cap bypass and directory/bidi renames,
//! library album collisions and identity breakage, XMP
//! attributes fabricated from inside other attribute values
//! and `x-default` hidden past the alternative cap, audits
//! that downgrade decoder-rejected PAM/PFM/farbfeld, BMP
//! pixel-array overlap/trailing data, TIFF SubIFDs past the
//! walk cap, JPEG SOS components that do not match SOF,
//! orphan APNG fdAT and out-of-canvas fcTL, a sole EXIF
//! block interleaved between JPEG scans, colour claims on a
//! QOI stub or a malformed A2B0 entry, a TIFF strip whose
//! under-reported byte count hides IFD overlap, and bidi
//! marks (U+061C/U+200E/U+200F) escaping the sanitizers.
//! Each test failed against the pre-round-12 code unless
//! noted as a guard.

#[cfg(test)]
mod tests {
    use render::Image;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof12-{tag}-{}-{}",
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
    fn prefs_slideshow_overflow_spellings_clamp_and_conflict() {
        // 300 overflowed u8 and read as "invalid" (default
        // 90) while 200 clamped to 100; a max-dim past u32
        // read as 0 = unlimited. Overflow is a big number,
        // not a non-number.
        let p = crate::ViewerPrefs::from_text(
            "export_jpeg_quality=300\nexport_max_dim=4294967296\ncontact_cols=4294967296\n",
        );
        assert_eq!(p.export_jpeg_quality, 100);
        assert_eq!(p.export_max_dim, 65_536);
        assert_eq!(p.contact_cols, 8);
        // ...and it participates in duplicate conflicts.
        let p = crate::ViewerPrefs::from_text("export_jpeg_quality=50\nexport_jpeg_quality=300\n");
        assert_eq!(p.export_jpeg_quality, 90, "conflict resets to default");
        let s =
            crate::slideshow::SlideshowSettings::from_text("interval_secs=18446744073709551616\n");
        assert_eq!(s.interval_secs, 30);
        let s = crate::slideshow::SlideshowSettings::from_text(
            "interval_secs=5\ninterval_secs=18446744073709551616\n",
        );
        assert_eq!(s.interval_secs, 3, "conflict resets to default");
    }

    #[test]
    fn preserved_dropped_line_does_not_claim_key_or_crowd_writer() {
        // A control-bearing preserved line was dropped but
        // still claimed its key, so the valid second line
        // was lost as a "duplicate".
        let p = crate::ViewerPrefs::from_text("future=\u{1b}[31m\nfuture=2\n");
        assert_eq!(p.preserved, vec!["future=2".to_string()]);
        let s = crate::slideshow::SlideshowSettings::from_text("future=\u{1b}[31m\nfuture=2\n");
        assert_eq!(s.preserved, vec!["future=2".to_string()]);
        // The writer capped examined lines, not emitted
        // ones: 256 duplicates crowded out a valid line.
        let mut preserved = vec!["future=1".to_string(); 256];
        preserved.push("ok=2".to_string());
        let p = crate::ViewerPrefs {
            preserved,
            ..Default::default()
        };
        assert!(p.to_text().contains("ok=2\n"), "{}", p.to_text());
        // A preserved line that does not fit the byte cap
        // must be skipped, not stop the writer before a
        // later short line that would fit.
        let mut preserved: Vec<String> = (0..70)
            .map(|i| format!("k{i:02}={}", "x".repeat(1000)))
            .collect();
        preserved.push("ok=2".to_string());
        let p = crate::ViewerPrefs {
            preserved,
            ..Default::default()
        };
        let text = p.to_text();
        assert!(text.contains("ok=2\n"), "short line after over-cap lines");
        assert!(text.len() as u64 <= crate::safeio::MAX_PREFS_BYTES);
    }

    #[test]
    fn recents_record_dedupes_before_cap() {
        // Truncating before dedupe dropped the unique 13th
        // entry behind twelve copies of one path.
        let mut paths = vec![PathBuf::from("/p/a.jpg"); 12];
        paths.push(PathBuf::from("/p/unique.jpg"));
        let mut r = crate::Recents { paths };
        r.record(PathBuf::from("/p/new.jpg"));
        assert_eq!(
            r.paths,
            vec![
                PathBuf::from("/p/new.jpg"),
                PathBuf::from("/p/a.jpg"),
                PathBuf::from("/p/unique.jpg"),
            ]
        );
    }

    #[test]
    fn recents_unknown_escape_literal_and_alias_dedupe() {
        // `\q` is not an escape the writer produces; eating
        // the backslash pointed the recent at another file.
        // `sub/..` aliases are the same recent as the plain
        // spelling (library identity already collapses them).
        let r = crate::Recents::from_text("/p/\\q.jpg\n/p/a.jpg\n/p/sub/../a.jpg\n");
        assert_eq!(
            r.paths,
            vec![PathBuf::from("/p/\\q.jpg"), PathBuf::from("/p/a.jpg")]
        );
        let mut r = crate::Recents::default();
        r.record(PathBuf::from("/p/a.jpg"));
        r.record(PathBuf::from("/p/sub/../a.jpg"));
        assert_eq!(r.paths.len(), 1);
    }

    #[test]
    fn gallery_new_filters_empty_dupes_and_forged_index_agrees() {
        let g = crate::Gallery::new(
            vec![
                PathBuf::new(),
                PathBuf::from("/p/a.jpg"),
                PathBuf::from("/p/a.jpg"),
                PathBuf::from("/p/b.jpg"),
            ],
            3,
        );
        assert_eq!(
            g.paths,
            vec![PathBuf::from("/p/a.jpg"), PathBuf::from("/p/b.jpg")]
        );
        assert_eq!(g.index, 1, "selection identity survives filtering");
        // Forged index: current/select/navigation must agree
        // on one normalised position.
        let mut g = crate::Gallery {
            paths: vec![PathBuf::from("/p/a.jpg"), PathBuf::from("/p/b.jpg")],
            index: usize::MAX,
            normalized_len: None,
        };
        assert_eq!(g.current(), Some(std::path::Path::new("/p/b.jpg")));
        assert!(!g.select(1), "already effectively selected");
        assert!(g.next());
        assert_eq!(g.index, 0);
    }

    #[test]
    fn view_forged_scale_above_max_is_finite() {
        use foundation::{Point, Rect};
        let mut t = crate::ViewTransform {
            scale: f32::MAX,
            pan: Point::ZERO,
            rotation: crate::Rotation::Deg0,
        };
        let (dw, dh) = t.displayed_size(400, 300);
        assert!(dw.is_finite() && dh.is_finite(), "{dw}x{dh}");
        assert_eq!((dw, dh), (400.0 * 32.0, 300.0 * 32.0));
        let rect = t.display_rect(Rect::new(0.0, 0.0, 800.0, 600.0), 400, 300);
        assert!(rect.width().is_finite() && rect.height().is_finite());
        t.clamp_pan(Rect::new(0.0, 0.0, 800.0, 600.0), 400, 300);
        assert_eq!(t.scale, 32.0);
        // A far-away screen point must not report inf image
        // coordinates.
        let p = t.screen_to_image(
            Rect::new(0.0, 0.0, 800.0, 600.0),
            400,
            300,
            Point::new(3.0e38, 0.0),
        );
        assert!(p.x.is_finite() && p.y.is_finite(), "{p:?}");
    }

    #[test]
    fn sidecar_filter_label_refuses_corrupt_sidecar() {
        // The filter was honoured from a sidecar the stack
        // parser rejects whole (out-of-domain value, unknown
        // key, duplicate key): half an edit applied.
        for text in [
            "crabby-edit 1\nbrightness 999\nfilter Blur\n",
            "crabby-edit 1\nfuture 1\nfilter Blur\n",
            "crabby-edit 1\nbrightness 0.1\nbrightness 0.2\nfilter Blur\n",
        ] {
            assert_eq!(crate::edit::sidecar_filter_label(text), None, "{text:?}");
            assert!(crate::EditStack::from_sidecar(text).is_none());
        }
        // Guard: a valid sidecar still reports its filter.
        assert_eq!(
            crate::edit::sidecar_filter_label("crabby-edit 1\nbrightness 0.1\nfilter Blur\n"),
            Some("Blur")
        );
    }

    #[test]
    fn edit_sidecar_grammar_is_canonical() {
        // Documented exact header / strict structural parse,
        // but padded headers, Unicode-whitespace separators,
        // signed/exponent/shorthand floats and values a hair
        // past the domain all parsed (and clamped).
        for text in [
            " crabby-edit 1 \nbrightness 0.5\n",
            "crabby-edit 1\nbrightness\u{a0}0.5\n",
            "crabby-edit 1\nbrightness +5e-1\n",
            "crabby-edit 1\nbrightness .5\n",
            "crabby-edit 1\nbrightness 5.\n",
            "crabby-edit 1\nbrightness 1.001\n",
            "crabby-edit 1\ncrop 0.5 0 0.501 1\n",
        ] {
            assert!(crate::EditStack::from_sidecar(text).is_none(), "{text:?}");
        }
        // Guards: writer output and old fixed-decimal
        // sidecars still parse.
        let stack = crate::EditStack::default();
        assert_eq!(
            crate::EditStack::from_sidecar(&stack.to_sidecar()),
            Some(stack)
        );
        assert!(crate::EditStack::from_sidecar("crabby-edit 1\nbrightness 0.5000\n").is_some());
        assert!(crate::EditStack::from_sidecar("crabby-edit 1\nbrightness -0.5\n").is_some());
    }

    #[test]
    fn filter_identity_sharpen_is_none() {
        // Amount clamps to 0 on apply (identity render) but
        // is_none said a Sharpen step was applied.
        for amount in [-1.0, 0.0, f32::NAN] {
            let f = crate::filters::Filter::Sharpen {
                amount,
                sigma: f32::NAN,
            };
            assert!(f.is_none(), "amount {amount}");
        }
        assert!(!crate::filters::Filter::Sharpen {
            amount: 0.5,
            sigma: 1.0
        }
        .is_none());
    }

    #[test]
    fn convolve3_absurd_bias_refused() {
        // A finite-but-absurd bias packed as a solid colour
        // image reported as a successful filter.
        let img = Image::new(2, 2, vec![0xff80_8080; 4]);
        for bias in [1.0e38, -1.0e38, 10_000.0] {
            let out = crate::convolve3(&img, [[0.0; 3]; 3], 0.0, bias);
            assert_eq!((out.width, out.height), (0, 0), "bias {bias}");
        }
        // Guard: the emboss bias (128) still works.
        let out = crate::convolve3(&img, [[0.0; 3]; 3], 0.0, 128.0);
        assert_eq!((out.width, out.height), (2, 2));
    }

    #[test]
    fn analysis_nearly_opaque_is_not_fully_transparent() {
        // Alpha 249 counted as "transparent" (<250), so a
        // nearly opaque image summarised as fully
        // transparent with no palette/mean.
        let a = crate::analyze(&Image::new(1, 1, vec![0xf9ff_ffff]));
        assert_eq!(a.transparent_fraction, 0.0);
        assert!(
            !a.summary().contains("fully transparent"),
            "{}",
            a.summary()
        );
        // Guard: alpha 0 everywhere still is.
        let a = crate::analyze(&Image::new(1, 1, vec![0x00ff_ffff]));
        assert_eq!(a.transparent_fraction, 1.0);
        assert!(a.summary().contains("fully transparent"));
    }

    #[test]
    fn analysis_forged_palette_and_clipping_totals_are_honest() {
        // Per-field range checks passed shares totalling
        // 300% and clipped fractions totalling 120%.
        let mut a = crate::analyze(&Image::new(1, 1, vec![0xffff_ffff]));
        a.clipped_black = 0.6;
        a.clipped_white = 0.6;
        a.palette = vec![
            crate::PaletteColor {
                r: 255,
                g: 0,
                b: 0,
                share: 1.0,
            },
            crate::PaletteColor {
                r: 0,
                g: 255,
                b: 0,
                share: 1.0,
            },
            crate::PaletteColor {
                r: 0,
                g: 0,
                b: 255,
                share: 1.0,
            },
        ];
        let summary = a.summary();
        assert!(!summary.contains("palette"), "{summary}");
        assert!(summary.contains("unknown"), "{summary}");
        assert_eq!(crate::analysis::exposure_label(128.0, 0.6, 0.6), "unknown");
    }

    #[test]
    fn dismissed_save_refuses_forged_and_overcap() {
        // save() validated the sanitized text, so forged /
        // over-cap signatures silently dropped while save
        // reported Ok.
        let dir = temp_dir("dismissed");
        let path = dir.join("dismissed.txt");
        let mut d = crate::tools::DismissedGroups::default();
        d.signatures.insert("not-a-signature".into());
        d.signatures.insert("0123456789abcdef".into());
        assert!(d.save(&path).is_err());
        assert!(!path.exists(), "refused save must not write");
        let mut d = crate::tools::DismissedGroups::default();
        for i in 0..=crate::tools::MAX_DISMISSED_GROUPS {
            d.signatures.insert(format!("{i:016x}"));
        }
        assert!(d.save(&path).is_err());
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_scan_forged_groups_do_not_double_count() {
        use crate::tools::{DuplicateGroup, DuplicateKind, DuplicateScan, PhotoFacts};
        let img = Image::new(2, 2, vec![0xff80_8080; 4]);
        let facts: Vec<PhotoFacts> = (0..3)
            .map(|i| PhotoFacts::from_image(i, format!("{i}.jpg"), 100, 7, &img))
            .collect();
        let group = DuplicateGroup {
            members: vec![0, 1],
            keeper: 0,
            kind: DuplicateKind::Near,
            max_distance: 0,
            reclaimable_bytes: 50,
        };
        // Duplicate + overlapping groups: counted once, the
        // overlapping later group ignored.
        let overlap = DuplicateGroup {
            members: vec![1, 2],
            keeper: 1,
            kind: DuplicateKind::Near,
            max_distance: 0,
            reclaimable_bytes: 999,
        };
        let scan = DuplicateScan {
            facts: facts.clone(),
            groups: vec![group.clone(), group.clone(), overlap],
            failures: vec![],
        };
        // Proof13: reclaimable recomputed from facts
        // (one 100-byte non-keeper), not the forged
        // group total of 50.
        assert_eq!(scan.reclaimable_bytes(), 100);
        assert_eq!(scan.non_keepers(), [1].into_iter().collect());
        // A group with no backing facts and a keeper who is
        // not a member counts for nothing.
        let forged = DuplicateGroup {
            members: vec![0, 1],
            keeper: 99,
            kind: DuplicateKind::Near,
            max_distance: 0,
            reclaimable_bytes: 100,
        };
        let scan = DuplicateScan {
            facts: vec![],
            groups: vec![forged.clone(), forged],
            failures: vec![],
        };
        assert_eq!(scan.reclaimable_bytes(), 0);
        assert!(scan.non_keepers().is_empty());
    }

    fn control_perms() -> crate::AgentPermissions {
        crate::AgentPermissions {
            can_read: true,
            can_read_exif: true,
            can_read_location: true,
            can_control: true,
            require_confirmation: false,
        }
    }

    #[test]
    fn agent_forged_gallery_over_cap_is_refused_and_health_honest() {
        // AgentApi::new caps the gallery, but growing the
        // public vec afterwards bypassed the cap in health
        // and file verbs.
        let mut api = crate::AgentApi::new(
            crate::Gallery::new(vec![PathBuf::from("/p/a.jpg")], 0),
            control_perms(),
        );
        // Proof15: distinct paths (duplicates dedupe in
        // the effective gallery).
        api.gallery.paths = (0..=crate::agent::MAX_GALLERY)
            .map(|i| PathBuf::from(format!("/p/{i}.jpg")))
            .collect();
        let health = api.health().unwrap();
        assert_eq!(health.total, crate::agent::MAX_GALLERY);
        assert!(!health.consistent, "over-cap gallery is not consistent");
        assert_eq!(api.view_state().unwrap().total, crate::agent::MAX_GALLERY);
        assert!(api
            .copy_path_to_clipboard(crate::agent::MAX_GALLERY, true, 1)
            .is_err());
        assert!(api
            .select_image(crate::agent::MAX_GALLERY, true, 1)
            .is_err());
    }

    #[test]
    fn agent_rename_refuses_directory_and_bidi_name() {
        let dir = temp_dir("rename");
        std::fs::create_dir(dir.join("photo.jpg")).unwrap();
        std::fs::write(dir.join("a.jpg"), b"x").unwrap();
        let mut api = crate::AgentApi::new(
            crate::Gallery::new(vec![dir.join("photo.jpg"), dir.join("a.jpg")], 0),
            control_perms(),
        );
        // A directory named like a photo is not a photo.
        assert!(api.rename_image(0, "new.jpg", true, 1).is_err());
        assert!(dir.join("photo.jpg").is_dir());
        // Bidi override in a created name spoofs the
        // extension in every listing.
        assert!(api.rename_image(1, "evil\u{202e}gpj.jpg", true, 1).is_err());
        assert!(api.rename_image(1, "evil\u{200f}.jpg", true, 1).is_err());
        assert!(dir.join("a.jpg").is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn library_bidi_marks_and_folder_album_names_sanitized() {
        use crate::library::{PhotoEntry, PhotoLibrary};
        let mut lib = PhotoLibrary::new();
        // U+200F/U+061C bidi marks escaped the forbidden set.
        assert!(!lib.create_album("Coast\u{200f}"));
        let id = lib.insert(PhotoEntry::new(
            PathBuf::from("/pics/evil\u{202e}gpj/a.jpg"),
            0,
        ));
        assert!(!lib.add_tag(id, "coast\u{61c}"));
        // Folder album names used the raw basename, bidi
        // override included, while folder() sanitises.
        for album in lib.albums() {
            assert!(
                !album.name.contains('\u{202e}'),
                "album name {:?}",
                album.name
            );
        }
    }

    #[test]
    fn library_album_name_collisions_are_qualified() {
        use crate::library::{AlbumKind, PhotoEntry, PhotoLibrary};
        // User album created first; a later folder insert
        // must not produce a second album with the same name.
        let mut lib = PhotoLibrary::new();
        assert!(lib.create_album("Coast"));
        lib.insert(PhotoEntry::new(PathBuf::from("/pics/Coast/a.jpg"), 0));
        let names: Vec<String> = lib.albums().into_iter().map(|a| a.name).collect();
        assert_eq!(
            names.iter().filter(|n| n.as_str() == "Coast").count(),
            1,
            "{names:?}"
        );
        // A favourite in a folder named Favorites: smart and
        // folder albums must not share the name.
        let mut lib = PhotoLibrary::new();
        let id = lib.insert(PhotoEntry::new(PathBuf::from("/pics/Favorites/b.jpg"), 0));
        assert!(lib.set_favorite(id, true));
        let albums = lib.albums();
        assert_eq!(
            albums.iter().filter(|a| a.name == "Favorites").count(),
            1,
            "{albums:?}"
        );
        assert!(albums
            .iter()
            .any(|a| a.kind == AlbumKind::Folder && a.name != "Favorites"));
        // Case-variant basenames collide under the
        // case-insensitive album identity.
        let mut lib = PhotoLibrary::new();
        lib.insert(PhotoEntry::new(PathBuf::from("/a/Coast/x.jpg"), 0));
        lib.insert(PhotoEntry::new(PathBuf::from("/b/coast/y.jpg"), 0));
        let folder_names: Vec<String> = lib
            .albums()
            .into_iter()
            .filter(|a| a.kind == AlbumKind::Folder)
            .map(|a| a.name)
            .collect();
        assert_eq!(folder_names.len(), 2);
        assert!(
            folder_names.iter().all(|n| n.contains('(')),
            "both qualified: {folder_names:?}"
        );
    }

    #[test]
    fn library_identity_empty_duplicate_id_and_checked_sidecar() {
        use crate::library::{PhotoEntry, PhotoLibrary};
        let mut lib = PhotoLibrary::new();
        // An empty path is not a photo (its checked sidecar
        // was unloadable).
        assert_eq!(lib.insert(PhotoEntry::new(PathBuf::new(), 0)), 0);
        assert!(lib.is_empty());
        // A forged id must not make the next insert reuse it.
        let a = lib.insert(PhotoEntry::new(PathBuf::from("/p/a.jpg"), 0));
        lib.get_mut(a).unwrap().id = 2;
        let b = lib.insert(PhotoEntry::new(PathBuf::from("/p/b.jpg"), 0));
        assert_ne!(b, 2);
        assert_eq!(lib.get(b).unwrap().path, PathBuf::from("/p/b.jpg"));
        assert!(lib.remove(b));
        assert_eq!(lib.len(), 1, "remove takes only its photo");
        // Duplicate photo paths (via get_mut) must make the
        // checked writer refuse, not emit a sidecar its own
        // loader rejects.
        let mut lib = PhotoLibrary::new();
        let a = lib.insert(PhotoEntry::new(PathBuf::from("/p/a.jpg"), 0));
        let b = lib.insert(PhotoEntry::new(PathBuf::from("/p/b.jpg"), 0));
        lib.get_mut(b).unwrap().path = PathBuf::from("/p/a.jpg");
        assert!(lib.set_favorite(a, true));
        assert!(lib.set_favorite(b, true));
        assert!(lib.to_sidecar_checked().is_err());
        // Empty path via get_mut likewise.
        lib.get_mut(b).unwrap().path = PathBuf::new();
        assert!(lib.to_sidecar_checked().is_err());
    }

    #[test]
    fn library_forged_rating_unfiltered_search_still_lists() {
        use crate::library::{PhotoEntry, PhotoLibrary, PhotoQuery};
        let mut lib = PhotoLibrary::new();
        let id = lib.insert(PhotoEntry::new(PathBuf::from("/p/a.jpg"), 0));
        lib.get_mut(id).unwrap().rating = 200;
        // No rating facet: the photo exists and must list.
        assert_eq!(lib.search(&PhotoQuery::default()).len(), 1);
        // A positive minimum still excludes the forged
        // rating (it is not a 5-star photo).
        let q = PhotoQuery {
            min_rating: 1,
            ..Default::default()
        };
        assert!(lib.search(&q).is_empty());
    }

    #[test]
    fn xmp_attr_inside_other_attr_value_not_fabricated() {
        // The rating text sits inside the note value, not
        // in an attribute of its own.
        let m = crate::parse_xmp("<rdf:Description note=' xmp:Rating=\"5\" xmp:Label=\"Red\"'/>");
        assert_eq!(m.rating, None);
        assert_eq!(m.label, None);
        // Guard: real attributes still parse.
        let m = crate::parse_xmp("<rdf:Description xmp:Rating=\"5\" xmp:Label=\"Red\"/>");
        assert_eq!(m.rating, Some(5));
        assert_eq!(m.label.as_deref(), Some("Red"));
        // Same shape for xml:lang inside an rdf:li note.
        let m = crate::parse_xmp(
            "<dc:title><rdf:Alt>\
             <rdf:li xml:lang=\"fr\">French</rdf:li>\
             <rdf:li note=\" xml:lang='x-default'\">FakeDefault</rdf:li>\
             </rdf:Alt></dc:title>",
        );
        assert_eq!(m.title.as_deref(), Some("French"));
    }

    #[test]
    fn xmp_alt_xdefault_past_cap_not_hidden() {
        // 64 alternatives filled the entry cap, so the
        // x-default (and a disagreeing duplicate past the
        // cap) was never seen and file order won.
        let mut xml = String::from("<dc:title><rdf:Alt>");
        for i in 0..64 {
            xml.push_str(&format!("<rdf:li xml:lang=\"fr\">A{i}</rdf:li>"));
        }
        xml.push_str("<rdf:li xml:lang=\"x-default\">Real</rdf:li></rdf:Alt></dc:title>");
        assert_eq!(crate::parse_xmp(&xml).title.as_deref(), Some("Real"));
        let mut xml = String::from("<dc:title><rdf:Alt>");
        for i in 0..64 {
            xml.push_str(&format!("<rdf:li xml:lang=\"fr\">A{i}</rdf:li>"));
        }
        xml.push_str(
            "<rdf:li xml:lang=\"x-default\">One</rdf:li>\
             <rdf:li xml:lang=\"x-default\">Two</rdf:li></rdf:Alt></dc:title>",
        );
        assert_eq!(crate::parse_xmp(&xml).title, None, "ambiguous defaults");
    }

    #[test]
    fn audit_pam_pfm_farbfeld_decoder_agreement() {
        // Files the decoder rejects audited clean or
        // warning-only (no decoder-agreement backstop).
        let pam_extra: &[u8] =
            b"P7\nWIDTH 1\nHEIGHT 1\nDEPTH 1\nMAXVAL 255\nTUPLTYPE GRAYSCALE extra\nENDHDR\n\x7f";
        assert!(crate::decode_still(pam_extra).is_err());
        assert!(crate::audit_image(pam_extra).has_errors());
        let pam_trailing: &[u8] =
            b"P7\nWIDTH 1\nHEIGHT 1\nDEPTH 1\nMAXVAL 255\nTUPLTYPE GRAYSCALE\nENDHDR\n\x7f\x7f";
        assert!(crate::audit_image(pam_trailing).has_errors());
        let mut pfm = b"Pf\n+1 1\n-1.0\n".to_vec();
        pfm.extend(0.5f32.to_le_bytes());
        assert!(crate::decode_still(&pfm).is_err());
        assert!(crate::audit_image(&pfm).has_errors());
        let mut pfm = b"Pf\n1 1\n-1.0\n".to_vec();
        pfm.extend(0.5f32.to_le_bytes());
        pfm.push(0);
        assert!(crate::audit_image(&pfm).has_errors());
        let mut ff = b"farbfeld".to_vec();
        ff.extend(1u32.to_be_bytes());
        ff.extend(1u32.to_be_bytes());
        ff.extend([0xff; 9]);
        assert!(crate::audit_image(&ff).has_errors());
    }

    #[test]
    fn audit_report_push_saturates_forged_counters() {
        // Proof11 made the readers saturating; push still
        // overflowed forged counters (panic in debug, wrap
        // to clean in release).
        let mut report = crate::hostile::AuditReport::new("PNG");
        for _ in 0..128 {
            report.info("x", "y");
        }
        report.suppressed = usize::MAX;
        report.suppressed_errors = usize::MAX;
        report.suppressed_warnings = usize::MAX;
        report.error("x", "y");
        report.warning("x", "y");
        assert!(report.has_errors());
        assert!(!report.is_clean());
        assert_eq!(report.error_count(), usize::MAX);
    }

    fn bmp_2x2() -> Vec<u8> {
        let mut bmp = Vec::new();
        bmp.extend_from_slice(b"BM");
        bmp.extend_from_slice(&70u32.to_le_bytes());
        bmp.extend([0; 4]);
        bmp.extend_from_slice(&54u32.to_le_bytes());
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&2i32.to_le_bytes());
        bmp.extend_from_slice(&2i32.to_le_bytes());
        bmp.extend_from_slice(&1u16.to_le_bytes());
        bmp.extend_from_slice(&24u16.to_le_bytes());
        bmp.extend([0; 24]);
        bmp.extend([0u8; 16]);
        bmp
    }

    #[test]
    fn audit_bmp_pixel_offset_overlap_and_trailing() {
        let bmp = bmp_2x2();
        assert!(!crate::audit_image(&bmp).has_errors(), "guard");
        // Pixel array inside the DIB header.
        let mut overlap = bmp.clone();
        overlap[10..14].copy_from_slice(&14u32.to_le_bytes());
        assert!(crate::audit_image(&overlap).has_errors());
        // Unaccounted trailing payload (declared size
        // updated to match, so only the accounting lies).
        let mut trailing = bmp.clone();
        trailing.extend([1, 2, 3, 4]);
        trailing[2..6].copy_from_slice(&74u32.to_le_bytes());
        assert!(crate::audit_image(&trailing).has_errors());
    }

    #[test]
    fn audit_tiff_subifds_past_cap_not_silent() {
        // 65 SubIFD pointers: the walk stopped at 64 with
        // no finding, never examining the bad 65th.
        let mut tiff = Vec::new();
        tiff.extend_from_slice(b"II*\0");
        tiff.extend_from_slice(&8u32.to_le_bytes());
        tiff.extend_from_slice(&1u16.to_le_bytes()); // one entry
        tiff.extend_from_slice(&330u16.to_le_bytes()); // SubIFDs
        tiff.extend_from_slice(&4u16.to_le_bytes()); // LONG
        tiff.extend_from_slice(&65u32.to_le_bytes()); // count
        tiff.extend_from_slice(&26u32.to_le_bytes()); // array at 26
        tiff.extend_from_slice(&0u32.to_le_bytes()); // next IFD
        assert_eq!(tiff.len(), 26);
        for _ in 0..64 {
            tiff.extend_from_slice(&0u32.to_le_bytes());
        }
        tiff.extend_from_slice(&9999u32.to_le_bytes());
        assert!(crate::audit_image(&tiff).has_errors());
    }

    fn jpeg_segment(marker: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0xFF, marker];
        out.extend(((body.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn audit_jpeg_sos_components_match_sof() {
        // SOS references component 99 (SOF declares only 1)
        // with invalid Huffman selectors 0xF/0xF.
        let mut jpeg = vec![0xFF, 0xD8];
        jpeg.extend(jpeg_segment(0xC0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0]));
        jpeg.extend(jpeg_segment(0xDA, &[1, 99, 0xFF, 0, 63, 0]));
        jpeg.push(0x11);
        jpeg.extend([0xFF, 0xD9]);
        assert!(crate::audit_image(&jpeg).has_errors());
        // Guard: matching component and selectors audit clean.
        let mut jpeg = vec![0xFF, 0xD8];
        // Defined quant/Huffman tables (proof14 audit
        // refuses undefined table references).
        let mut dqt = vec![0u8];
        dqt.extend([1u8; 64]);
        jpeg.extend(jpeg_segment(0xDB, &dqt));
        for class in [0x00u8, 0x10] {
            let mut dht = vec![class, 0, 1];
            dht.extend([0u8; 14]);
            dht.push(0);
            jpeg.extend(jpeg_segment(0xC4, &dht));
        }
        jpeg.extend(jpeg_segment(0xC0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0]));
        jpeg.extend(jpeg_segment(0xDA, &[1, 1, 0x00, 0, 63, 0]));
        jpeg.push(0x11);
        jpeg.extend([0xFF, 0xD9]);
        assert!(
            !crate::audit_image(&jpeg).has_errors(),
            "{:?}",
            crate::audit_image(&jpeg)
        );
    }

    fn png_chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend((body.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        let mut crc_input = kind.to_vec();
        crc_input.extend_from_slice(body);
        out.extend(crate::hostile::crc32(&crc_input).to_be_bytes());
        out
    }

    fn png_ihdr(w: u32, h: u32) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend(w.to_be_bytes());
        body.extend(h.to_be_bytes());
        body.extend([8, 6, 0, 0, 0]);
        png_chunk(b"IHDR", &body)
    }

    #[test]
    fn audit_png_orphan_fdat_and_fctl_out_of_canvas() {
        // fdAT with no acTL/fcTL at all.
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend(png_ihdr(1, 1));
        png.extend(png_chunk(b"IDAT", b"junk"));
        png.extend(png_chunk(b"fdAT", &[0, 0, 0, 0, 1, 2, 3]));
        png.extend(png_chunk(b"IEND", b""));
        assert!(crate::audit_image(&png).has_errors());
        // fcTL frame rectangle outside the IHDR canvas.
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend(png_ihdr(2, 2));
        png.extend(png_chunk(b"acTL", &[0, 0, 0, 1, 0, 0, 0, 0]));
        let mut fctl = Vec::new();
        for v in [0u32, 100, 100, 50, 50] {
            fctl.extend(v.to_be_bytes());
        }
        fctl.extend([0, 1, 0, 30, 0, 0]); // delay 1/30, dispose/blend 0
        png.extend(png_chunk(b"fcTL", &fctl));
        png.extend(png_chunk(b"IDAT", b"junk"));
        png.extend(png_chunk(b"IEND", b""));
        assert!(crate::audit_image(&png).has_errors());
    }

    #[test]
    fn exif_sole_interleaved_block_not_reported() {
        // A sole EXIF APP1 between scans is smuggled
        // metadata, not header metadata.
        let exif = crate::hostile::seed_exif_tiff();
        let mut app1 = b"Exif\0\0".to_vec();
        app1.extend_from_slice(&exif);
        let mut tables = jpeg_segment(0xDB, &{
            let mut b = vec![0u8];
            b.extend([16u8; 64]);
            b
        });
        tables.extend(jpeg_segment(0xC4, &{
            let mut b = vec![0u8, 1];
            b.extend([0u8; 15]);
            b.push(0);
            b
        }));
        tables.extend(jpeg_segment(0xC4, &{
            let mut b = vec![0x10u8, 1];
            b.extend([0u8; 15]);
            b.push(0);
            b
        }));
        let sof = jpeg_segment(0xC0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0]);
        let sos = jpeg_segment(0xDA, &[1, 1, 0x00, 0, 63, 0]);
        let mut jpeg = vec![0xFF, 0xD8];
        jpeg.extend(&tables);
        jpeg.extend(&sof);
        jpeg.extend(&sos);
        jpeg.push(0x11);
        jpeg.extend(jpeg_segment(0xE1, &app1));
        jpeg.extend(&sos);
        jpeg.push(0x11);
        jpeg.extend([0xFF, 0xD9]);
        assert!(
            crate::parse_exif_fields(&jpeg).is_empty(),
            "{:?}",
            crate::parse_exif_fields(&jpeg)
        );
        // Guard: header EXIF still reports.
        let mut jpeg = vec![0xFF, 0xD8];
        jpeg.extend(jpeg_segment(0xE1, &app1));
        jpeg.extend(&tables);
        jpeg.extend(&sof);
        jpeg.extend(&sos);
        jpeg.push(0x11);
        jpeg.extend([0xFF, 0xD9]);
        assert!(!crate::parse_exif_fields(&jpeg).is_empty());
    }

    #[test]
    fn color_qoi_stub_and_malformed_a2b0_not_converted() {
        // A 10-gigapixel QOI header stub with no stream
        // claimed "converted to sRGB".
        let mut qoi = b"qoif".to_vec();
        qoi.extend(100_000u32.to_be_bytes());
        qoi.extend(100_000u32.to_be_bytes());
        qoi.extend([4, 1]);
        qoi.extend([0; 8]);
        assert!(crate::color_info(&qoi).is_none());
        // Guard: a real 1x1 linear QOI still claims it.
        let mut qoi = b"qoif".to_vec();
        qoi.extend(1u32.to_be_bytes());
        qoi.extend(1u32.to_be_bytes());
        qoi.extend([4, 1]);
        qoi.extend([0xFF, 255, 255, 255, 255]);
        qoi.extend([0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(
            crate::color_info(&qoi).map(|c| c.conversion),
            Some(crate::Conversion::ConvertedToSrgb)
        );
        // An A2B0 tag entry with a forged offset is present
        // but malformed: name-only sRGB passthrough must
        // not fire over it.
        let mut desc = b"desc".to_vec();
        desc.extend([0; 4]);
        desc.extend(5u32.to_be_bytes());
        desc.extend(b"sRGB\0");
        let header = 128usize;
        let table = 4 + 2 * 12;
        let mut profile = vec![0u8; header + table];
        profile[12..16].copy_from_slice(b"mntr");
        profile[16..20].copy_from_slice(b"RGB ");
        profile[20..24].copy_from_slice(b"XYZ ");
        profile[36..40].copy_from_slice(b"acsp");
        profile[128..132].copy_from_slice(&2u32.to_be_bytes());
        let desc_off = header + table;
        profile[132..136].copy_from_slice(b"desc");
        profile[136..140].copy_from_slice(&(desc_off as u32).to_be_bytes());
        profile[140..144].copy_from_slice(&(desc.len() as u32).to_be_bytes());
        profile[144..148].copy_from_slice(b"A2B0");
        profile[148..152].copy_from_slice(&0u32.to_be_bytes());
        profile[152..156].copy_from_slice(&32u32.to_be_bytes());
        profile.extend_from_slice(&desc);
        let size = profile.len() as u32;
        profile[0..4].copy_from_slice(&size.to_be_bytes());
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE2];
        jpeg.extend(((2 + 12 + 2 + profile.len()) as u16).to_be_bytes());
        jpeg.extend(b"ICC_PROFILE\0");
        jpeg.extend([1, 1]);
        jpeg.extend_from_slice(&profile);
        jpeg.extend([0xFF, 0xD9]);
        // Proof15: a forged tag offset makes the profile
        // unaccounted as a whole; extraction refuses it
        // rather than reporting it not-converted.
        assert!(crate::color_info(&jpeg).is_none());
    }

    #[test]
    fn tiff_strip_underreported_count_overlap_refused() {
        // Strip at 60 with declared count 1, but the
        // uncompressed read expands to the expected 12
        // bytes (60..72), overlapping the IFD at 64. The
        // overlap check used the declared count.
        let mut tiff = vec![0u8; 200];
        tiff[0..4].copy_from_slice(b"II*\0");
        tiff[4..8].copy_from_slice(&64u32.to_le_bytes());
        // BitsPerSample array at 52.
        for i in 0..3 {
            tiff[52 + i * 2..54 + i * 2].copy_from_slice(&8u16.to_le_bytes());
        }
        let entries: [(u16, u16, u32, u32); 10] = [
            (256, 4, 1, 2),  // width
            (257, 4, 1, 2),  // height
            (258, 3, 3, 52), // bits
            (259, 3, 1, 1),  // compression none
            (262, 3, 1, 2),  // photometric RGB
            (273, 4, 1, 60), // strip offset
            (277, 3, 1, 3),  // spp
            (278, 4, 1, 2),  // rows per strip
            (279, 4, 1, 1),  // strip byte counts (under-reported)
            (284, 3, 1, 1),  // planar
        ];
        tiff[64..66].copy_from_slice(&10u16.to_le_bytes());
        for (i, (tag, typ, count, value)) in entries.iter().enumerate() {
            let at = 66 + i * 12;
            tiff[at..at + 2].copy_from_slice(&tag.to_le_bytes());
            tiff[at + 2..at + 4].copy_from_slice(&typ.to_le_bytes());
            tiff[at + 4..at + 8].copy_from_slice(&count.to_le_bytes());
            tiff[at + 8..at + 12].copy_from_slice(&value.to_le_bytes());
        }
        assert!(crate::decode_tiff(&tiff).is_err());
    }

    #[test]
    fn bidi_marks_do_not_escape_sanitizers() {
        // U+061C/U+200E/U+200F were absent from every
        // control/bidi set: preserved prefs lines, recents
        // paths and history labels carried them raw.
        let p = crate::ViewerPrefs::from_text("future=\u{200f}x\nok=1\n");
        assert_eq!(p.preserved, vec!["ok=1".to_string()]);
        let mut r = crate::Recents::default();
        r.record(PathBuf::from("/p/evil\u{200e}.jpg"));
        let text = r.to_text();
        assert!(!text.contains('\u{200e}'), "{text:?}");
        assert_eq!(crate::Recents::from_text(&text).paths, r.paths);
        let mut history = crate::EditHistory::default();
        let mut stack = crate::EditStack::default();
        stack.adj.brightness = 0.5;
        assert!(history.apply("Bright\u{61c}en", stack));
        assert!(
            history.labels().iter().all(|l| !l.contains('\u{61c}')),
            "{:?}",
            history.labels()
        );
    }
}
