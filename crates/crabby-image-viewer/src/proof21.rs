//! Proof/depth round 21: hostile / false-ready depth.
//!
//! Round 21 seeds parity seams rounds 1-20 left: ICO
//! sub-byte padding bits, Netpbm/SVG audit coverage,
//! metadata claims on structurally image-less PNG/JPEG,
//! forged duplicate-group distance self-certification,
//! dihedral edit equivalence and drag-commit no-ops,
//! agent facade effective-gallery seams (construction
//! cap, export/favorites base folder, summary/copy
//! sanitisation, rename stale-target/reserved/field-cap),
//! quadratic scans (locale variants, reserved album
//! names, forged-gallery listing, library insert ids),
//! area-average extreme-ratio exactness, finite-overflow
//! view geometry, and assorted false-ready labels.
//! Each test failed against the pre-round-21 code unless
//! noted as a guard.

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof21-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn control_perms() -> crate::AgentPermissions {
        crate::AgentPermissions {
            can_read: true,
            can_read_exif: true,
            can_read_location: false,
            can_control: true,
            require_confirmation: true,
        }
    }

    fn seg(marker: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0xFF, marker];
        out.extend(((body.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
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

    // ------------------------------------------------ ICO

    /// ICO with a `w`x1 DIB at `bpp`; `xor`/`mask` are the
    /// full padded rows.
    fn ico_dib(w: u8, bpp: u16, xor: &[u8], mask: &[u8]) -> Vec<u8> {
        let mut dib = Vec::new();
        dib.extend(40u32.to_le_bytes());
        dib.extend((w as i32).to_le_bytes());
        dib.extend(2i32.to_le_bytes());
        dib.extend(1u16.to_le_bytes());
        dib.extend(bpp.to_le_bytes());
        dib.extend([0u8; 24]);
        if bpp <= 8 {
            for i in 0..(1u32 << bpp) {
                dib.extend([i as u8, i as u8, i as u8, 0]);
            }
        }
        dib.extend_from_slice(xor);
        dib.extend_from_slice(mask);
        let colors = if bpp < 8 { 1u8 << bpp } else { 0 };
        let mut ico = vec![0, 0, 1, 0, 1, 0, w, 1, colors, 0];
        ico.extend(1u16.to_le_bytes());
        ico.extend(bpp.to_le_bytes());
        ico.extend((dib.len() as u32).to_le_bytes());
        ico.extend(22u32.to_le_bytes());
        ico.extend(&dib);
        ico
    }

    #[test]
    fn ico_subbyte_xor_padding_bits_refused() {
        // Proof10 checked XOR row *byte* padding; the
        // padding bits inside the final used byte (1bpp
        // width 5, 4bpp width 3) still smuggled payload.
        let clean1 = ico_dib(5, 1, &[0b1010_1000, 0, 0, 0], &[0, 0, 0, 0]);
        assert!(crate::decode_ico(&clean1).is_ok(), "1bpp guard");
        let dirty1 = ico_dib(5, 1, &[0b1010_1001, 0, 0, 0], &[0, 0, 0, 0]);
        assert!(crate::decode_ico(&dirty1).is_err(), "1bpp pad bits");
        assert!(crate::audit_image(&dirty1).has_errors(), "1bpp audit");
        let clean4 = ico_dib(3, 4, &[0x12, 0x30, 0, 0], &[0, 0, 0, 0]);
        assert!(crate::decode_ico(&clean4).is_ok(), "4bpp guard");
        let dirty4 = ico_dib(3, 4, &[0x12, 0x31, 0, 0], &[0, 0, 0, 0]);
        assert!(crate::decode_ico(&dirty4).is_err(), "4bpp pad nibble");
    }

    #[test]
    fn ico_and_mask_padding_bits_refused() {
        // AND-mask bits past the width are padding too:
        // width 5 leaves 3 pad bits in the used byte.
        let clean = ico_dib(5, 8, &[1, 2, 3, 4, 5, 0, 0, 0], &[0b0000_1000, 0, 0, 0]);
        assert!(crate::decode_ico(&clean).is_ok(), "mask guard");
        let dirty = ico_dib(5, 8, &[1, 2, 3, 4, 5, 0, 0, 0], &[0b0000_0001, 0, 0, 0]);
        assert!(crate::decode_ico(&dirty).is_err(), "mask pad bits");
        assert!(crate::audit_image(&dirty).has_errors(), "mask audit");
    }

    // ------------------------------------------------ PNM / SVG audit

    #[test]
    fn pnm_audit_recognizes_valid_variants() {
        // PPM/PGM/PBM decode in this viewer and are gallery
        // formats, but audit_image called every one
        // "unknown-format" — a clean photo audited as an
        // error, and a hostile one got no structural verdict.
        let cases: &[(&[u8], &str)] = &[
            (b"P6\n1 1\n255\n\x10\x20\x30", "PPM"),
            (b"P5\n2 1\n255\n\x10\x20", "PGM"),
            (b"P4\n8 1\n\xaa", "PBM"),
            (b"P3\n1 1\n255\n16 32 48\n", "PPM"),
            (b"P2\n2 1\n15\n3 15\n", "PGM"),
            (b"P1\n4 1\n0 1 0 1\n", "PBM"),
            (b"P6 # comment\n1 1\n65535\n\x00\x01\x00\x02\x00\x03", "PPM"),
        ];
        for (data, format) in cases {
            let report = crate::audit_image(data);
            assert_eq!(report.format, *format, "{data:?}");
            assert!(
                !report.has_errors(),
                "{format} clean: {:?}",
                report.findings
            );
            assert!(crate::decode_still(data).is_ok(), "{format} decodes");
        }
    }

    #[test]
    fn pnm_audit_refuses_hostile_variants() {
        let cases: &[&[u8]] = &[
            b"P6\n1 1\n0\n\x00\x00\x00",       // maxval 0
            b"P6\n1 1\n65536\n\x00\x00\x00",   // maxval past 16-bit
            b"P6\n0 1\n255\n",                 // zero width
            b"P6\n1 1\n255\n\x00\x00",         // truncated raster
            b"P6\n1 1\n255\n\x00\x00\x00\x00", // trailing raster byte
            b"P6\n1 1\n255\r\n\x00\x00\x00",   // CRLF sep shifts raster
            b"P3\n1 1\n255\n0 0 256\n",        // sample past maxval
            b"P3\n1 1\n255\n0 0 -1\n",         // negative sample
            b"P2\n2 1\n255\n7\n",              // too few samples
            b"P1\n4 1\n0 1 2 1\n",             // PBM sample not 0/1
            b"P4\n5 1\n\xa9",                  // PBM pad bits set
            b"P5\n1 1\n255\n\x00\x00",         // trailing byte
            b"P6\n100000 100000\n255\n\x00",   // pixel claim bomb
        ];
        for data in cases {
            let report = crate::audit_image(data);
            assert!(report.has_errors(), "hostile PNM clean: {data:?}");
            assert_ne!(report.format, "unknown", "no verdict: {data:?}");
        }
    }

    #[test]
    fn svg_audit_recognizes_and_refuses_active_content() {
        let clean = b"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"4\" height=\"4\"><rect width=\"4\" height=\"4\" fill=\"red\"/></svg>";
        let report = crate::audit_image(clean);
        assert_eq!(report.format, "SVG");
        assert!(!report.has_errors(), "clean SVG: {:?}", report.findings);
        for hostile in [
            &b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>"[..],
            b"<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(1)\"></svg>",
            b"<!DOCTYPE svg [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><svg xmlns=\"http://www.w3.org/2000/svg\"><text>&xxe;</text></svg>",
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"><a href=\"javascript:alert(1)\"><rect width=\"4\" height=\"4\"/></a></svg>",
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"https://example.invalid/x.png\"/></svg>",
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"><foreignObject><body xmlns=\"http://www.w3.org/1999/xhtml\">x</body></foreignObject></svg>",
        ] {
            let report = crate::audit_image(hostile);
            assert_eq!(report.format, "SVG", "{hostile:?}");
            assert!(report.has_errors(), "hostile SVG clean: {hostile:?}");
        }
        // HTML embedding an SVG is not an SVG image.
        assert!(crate::audit_image(b"<html><body><svg></svg></body></html>").has_errors());
    }

    #[test]
    fn netpbm_and_jfif_extensions_are_gallery_images() {
        // format_name recognises Netpbm/JPEG content, but
        // .pnm/.jfif files never entered the gallery.
        assert!(crate::is_image_path(std::path::Path::new("/p/a.pnm")));
        assert!(crate::is_image_path(std::path::Path::new("/p/a.jfif")));
        assert!(crate::is_image_path(std::path::Path::new("/p/a.PNM")));
    }

    // ------------------------------------------------ metadata containers

    #[test]
    fn metadata_claims_need_structural_image_png_jpeg() {
        // Proof20: claims need an image-bearing container.
        // PNG IDAT+IEND with no IHDR (and a bad-CRC IHDR
        // variant) still reported XMP; a JPEG whose SOS
        // precedes any SOF did too.
        let mut itxt = b"XML:com.adobe.xmp\0\0\0\0\0".to_vec();
        itxt.extend(crate::hostile::seed_xmp_packet().as_bytes());
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend(png_chunk(b"iTXt", &itxt));
        png.extend(png_chunk(b"IDAT", &[0x78, 0x01, 0x00]));
        png.extend(png_chunk(b"IEND", &[]));
        assert_eq!(crate::xmp_metadata(&png).title, None, "PNG no IHDR");
        // IHDR present but CRC-corrupt.
        let mut ihdr_body = Vec::new();
        ihdr_body.extend(1u32.to_be_bytes());
        ihdr_body.extend(1u32.to_be_bytes());
        ihdr_body.extend([8, 2, 0, 0, 0]);
        let mut bad_ihdr = png_chunk(b"IHDR", &ihdr_body);
        let n = bad_ihdr.len();
        bad_ihdr[n - 1] ^= 0xFF;
        let mut png2 = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png2.extend(bad_ihdr);
        png2.extend(png_chunk(b"iTXt", &itxt));
        png2.extend(png_chunk(b"IDAT", &[0x78, 0x01, 0x00]));
        png2.extend(png_chunk(b"IEND", &[]));
        assert_eq!(crate::xmp_metadata(&png2).title, None, "PNG bad IHDR CRC");
        // JPEG: XMP, then SOS scan, then SOF after the scan.
        let mut xmp_body = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
        xmp_body.extend(crate::hostile::seed_xmp_packet().as_bytes());
        let mut jpeg = vec![0xFF, 0xD8];
        jpeg.extend(seg(0xE1, &xmp_body));
        jpeg.extend(seg(0xDA, &[1, 1, 0, 0, 63, 0]));
        jpeg.push(0x11);
        jpeg.extend(seg(0xC0, &[8, 0, 8, 0, 8, 1, 1, 0x11, 0]));
        jpeg.extend([0xFF, 0xD9]);
        assert_eq!(
            crate::xmp_metadata(&jpeg).title,
            None,
            "JPEG SOS before SOF"
        );
    }
    // ------------------------------------------------ agent facade

    #[test]
    fn agent_new_preserves_selected_past_raw_duplicates() {
        // AgentApi::new truncated the raw vec to the cap
        // before dedupe: a selected unique photo after
        // cap-many duplicates/empties vanished, unlike
        // Gallery::new / effective_paths.
        let mut paths: Vec<PathBuf> = (0..crate::MAX_GALLERY)
            .map(|_| PathBuf::from("/p/dup.jpg"))
            .collect();
        paths.push(PathBuf::from("/p/selected.jpg"));
        let index = paths.len() - 1;
        let api = crate::AgentApi::new(
            crate::Gallery {
                paths,
                index,
                normalized_len: None,
            },
            control_perms(),
        );
        let list = api.list_images(10).unwrap();
        assert_eq!(list.len(), 2, "{list:?}");
        assert_eq!(list[1].name, "selected.jpg");
        assert!(list[1].current, "selected stays current: {list:?}");
        assert_eq!(api.view_state().unwrap().total, 2);
    }

    #[test]
    fn agent_export_and_favorites_use_effective_first_path() {
        // Forged gallery ["", photo]: health/list see one
        // photo, but export_dir/favorite_paths took the raw
        // first path (no parent) and reported no gallery /
        // no favorites.
        let dir = temp_dir("effective-first");
        let photo = dir.join("a.png");
        let img = render::Image::new(4, 4, vec![0xff80_4020; 16]);
        std::fs::write(&photo, crate::ExportFormat::Png.encode(&img)).unwrap();
        std::fs::write(
            dir.join(".crabby-library"),
            format!("crabby-library 1\nphoto\t{}\t1\t0\n", photo.display()),
        )
        .unwrap();
        let gallery = crate::Gallery {
            paths: vec![PathBuf::new(), photo.clone()],
            index: 1,
            normalized_len: None,
        };
        let mut api = crate::AgentApi::new(gallery, control_perms());
        assert_eq!(api.health().unwrap().total, 1);
        let settings = crate::BatchSettings {
            scope: crate::BatchScope::Favorites,
            ..Default::default()
        };
        let report = api
            .batch_export(settings, true, 1)
            .expect("favorites export over effective gallery");
        assert_eq!(report.written.len(), 1, "{report:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_summary_sanitizes_bidi_and_controls() {
        // ImageSummary name/path rode raw into agent/panel
        // text: a bidi-override filename spoofs its
        // extension in every listing that prints it.
        let gallery = crate::Gallery::new(vec![PathBuf::from("/p/evil\u{202e}gpj.jpg")], 0);
        let api = crate::AgentApi::new(gallery, control_perms());
        let list = api.list_images(10).unwrap();
        assert!(
            !list[0].name.contains('\u{202e}') && !list[0].path.contains('\u{202e}'),
            "bidi in summary: {list:?}"
        );
    }

    #[test]
    fn agent_copy_path_refuses_nonimage_and_control() {
        let dir = temp_dir("copy-path");
        let photo = dir.join("a.jpg");
        std::fs::write(&photo, b"x").unwrap();
        let notes = dir.join("notes.txt");
        std::fs::write(&notes, b"x").unwrap();
        let gallery = crate::Gallery::new(
            vec![
                dir.join("missing.jpg"),
                notes,
                photo.clone(),
                dir.join("evil\nname.jpg"),
            ],
            2,
        );
        let mut api = crate::AgentApi::new(gallery, control_perms());
        // Guard: a missing image's path text is exact.
        assert!(
            api.copy_path_to_clipboard(0, true, 1).is_ok(),
            "missing guard"
        );
        assert!(api.copy_path_to_clipboard(1, true, 2).is_err(), "non-image");
        // Guard: the real photo still copies.
        assert_eq!(
            api.copy_path_to_clipboard(2, true, 3).unwrap(),
            photo.display().to_string()
        );
        assert!(api.copy_path_to_clipboard(3, true, 4).is_err(), "control");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_identity_edit_filter_none_removes_sidecar() {
        // `filter None` is semantically no filter; an
        // identity edit rewrote an identity sidecar instead
        // of removing it, reporting applied_sidecar Some.
        let dir = temp_dir("filter-none");
        let photo = dir.join("a.jpg");
        std::fs::write(&photo, b"x").unwrap();
        let sidecar = dir.join("a.jpg.crabbyedit");
        let mut text = crate::EditStack::default().to_sidecar();
        text.push_str("filter None\n");
        std::fs::write(&sidecar, &text).unwrap();
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![photo], 0), control_perms());
        let outcome = api
            .edit_image(0, crate::EditStack::default(), true, 1)
            .unwrap();
        assert_eq!(outcome.applied_sidecar, None);
        assert!(!sidecar.exists(), "identity sidecar removed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_restore_edit_audit_action_is_restore() {
        let dir = temp_dir("restore-audit");
        let photo = dir.join("a.jpg");
        std::fs::write(&photo, b"x").unwrap();
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![photo], 0), control_perms());
        assert!(api
            .restore_edit(0, Some("not a sidecar"), None, true, 1)
            .is_err());
        assert_eq!(api.audit().last().unwrap().action, "restore_edit");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_rename_refuses_stale_gallery_target_and_reserved() {
        let dir = temp_dir("rename-stale");
        let photo = dir.join("a.jpg");
        std::fs::write(&photo, b"x").unwrap();
        // b.jpg is a stale gallery entry (file deleted):
        // renaming onto it duplicated the gallery entry.
        let gallery = crate::Gallery::new(vec![photo.clone(), dir.join("b.jpg")], 0);
        let mut api = crate::AgentApi::new(gallery, control_perms());
        assert!(
            api.rename_image(0, "b.jpg", true, 1).is_err(),
            "stale target"
        );
        assert!(photo.is_file());
        // Windows device names are not plain basenames.
        for name in ["CON.jpg", "aux.jpg", "com1.jpg", "LPT9.jpg", "nul.jpg"] {
            assert!(api.rename_image(0, name, true, 2).is_err(), "{name}");
        }
        assert!(photo.is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_rename_library_rewrite_field_cap_refused() {
        // Bidi directory names escape byte-wise in the
        // library sidecar, so the escaped path field can
        // sit just under the 4096-byte loader cap while
        // the real path is short. Renaming to a long
        // basename rewrote the sidecar past the cap and
        // reported success; the loader then rejects it.
        let dir = temp_dir("rename-field-cap");
        let bidi = "\u{202e}".repeat(80); // 240 bytes, escapes to 960 chars
        let mut deep = dir.clone();
        for _ in 0..4 {
            deep = deep.join(&bidi);
        }
        std::fs::create_dir_all(&deep).unwrap();
        let photo = deep.join("a.jpg");
        std::fs::write(&photo, b"x").unwrap();
        // Escaped field for the old path, as the library
        // writer produces it.
        let esc = |p: &std::path::Path| -> String {
            let mut out = String::new();
            for c in p.to_str().unwrap().chars() {
                if c == '\u{202e}' {
                    for b in c.encode_utf8(&mut [0u8; 4]).as_bytes() {
                        out.push_str(&format!("\\x{b:02x}"));
                    }
                } else {
                    out.push(c);
                }
            }
            out
        };
        let old_field = esc(&photo);
        assert!(old_field.len() < 4096, "fixture field {}", old_field.len());
        let sidecar = deep.join(".crabby-library");
        std::fs::write(
            &sidecar,
            format!("crabby-library 1\nphoto\t{old_field}\t1\t0\n"),
        )
        .unwrap();
        let mut api =
            crate::AgentApi::new(crate::Gallery::new(vec![photo.clone()], 0), control_perms());
        let long_name = format!("{}.jpg", "n".repeat(200));
        assert!(
            api.rename_image(0, &long_name, true, 1).is_err(),
            "rename past sidecar field cap refused"
        );
        assert!(photo.is_file(), "photo unmoved");
        let text = std::fs::read_to_string(&sidecar).unwrap();
        assert!(crate::PhotoLibrary::validate_sidecar_text(&text).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ------------------------------------------------ duplicates / edit

    #[test]
    fn duplicate_scan_forged_near_group_cannot_self_certify() {
        // valid_groups used the group's claimed
        // max_distance as the near-match threshold: two
        // opposite-hash photos forged into a Near group
        // at distance 64 counted reclaimable bytes. The
        // agent caps scan distance at 20.
        let fact = |index: usize, dhash: u64| crate::PhotoFacts {
            index,
            name: format!("{index}.jpg"),
            width: 100,
            height: 100,
            bytes: 1000,
            dhash,
            ahash: 0,
            sharpness: 0.5,
            entropy_bits: 4.0,
            mean_rgb: [10.0, 20.0, 30.0],
            exact_hash: 0,
        };
        for distance in [21u32, 64] {
            let scan = crate::DuplicateScan {
                facts: vec![fact(0, 0), fact(1, u64::MAX)],
                groups: vec![crate::DuplicateGroup {
                    members: vec![0, 1],
                    keeper: 0,
                    kind: crate::DuplicateKind::Near,
                    max_distance: distance,
                    reclaimable_bytes: 1000,
                }],
                failures: Vec::new(),
            };
            // distance 21 claims a pairwise distance the
            // facts do not have; 64 matches the facts but
            // is past every scan threshold the product uses.
            assert_eq!(scan.reclaimable_bytes(), 0, "distance {distance}");
            assert!(scan.non_keepers().is_empty(), "distance {distance}");
        }
    }

    #[test]
    fn edit_dihedral_equivalence_is_semantic_noop() {
        // (1 turn + flip_h) and (3 turns + flip_v) render
        // pixel-identically; canonical() only folded
        // both-flips, so applying one over the other
        // recorded a history step and cleared redo.
        let a = crate::EditStack {
            quarter_turns: 1,
            flip_h: true,
            ..Default::default()
        };
        let b = crate::EditStack {
            quarter_turns: 3,
            flip_v: true,
            ..Default::default()
        };
        let mut history = crate::EditHistory::new(a);
        assert!(!history.apply("Transpose", b), "dihedral no-op");
        assert!(!history.can_undo());
        // flip_v alone is a half-turn + flip_h.
        let c = crate::EditStack {
            flip_v: true,
            ..Default::default()
        };
        let d = crate::EditStack {
            quarter_turns: 2,
            flip_h: true,
            ..Default::default()
        };
        let mut history = crate::EditHistory::new(c);
        assert!(!history.apply("Flip", d), "flip_v equivalence");
        assert!(!history.can_undo());
    }

    #[test]
    fn edit_commit_from_semantic_noop_records_nothing() {
        // Drag-commit compared exact stacks only: ending
        // a drag on a render-identity stack recorded an
        // undo step that undoes nothing.
        let mut history = crate::EditHistory::default();
        history.replace_current(crate::EditStack {
            quarter_turns: 2,
            flip_h: true,
            flip_v: true,
            ..Default::default()
        });
        assert!(!history.commit_from("Flip", crate::EditStack::default()));
        assert!(!history.can_undo());
        // Sub-threshold straighten drag likewise.
        let mut history = crate::EditHistory::default();
        history.replace_current(crate::EditStack {
            straighten_deg: 0.0005,
            ..Default::default()
        });
        assert!(!history.commit_from("Straighten", crate::EditStack::default()));
        assert!(!history.can_undo());
    }

    // ------------------------------------------------ quadratic scans

    #[test]
    fn locale_parse_many_variants_not_quadratic() {
        // shape_ok already knew >12 subtags is junk, but
        // the loop still lowercased and linearly searched
        // every distinct variant: quadratic on junk input.
        let mut s = String::from("fr");
        for i in 0..30_000 {
            s.push_str(&format!("-a{i:04}"));
        }
        let start = std::time::Instant::now();
        assert_eq!(crate::i18n::Locale::parse(&s), None);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(1),
            "locale parse took {:?}",
            start.elapsed()
        );
        // Guard: real locales still parse.
        assert_eq!(
            crate::i18n::Locale::parse("fr-FR"),
            Some(crate::i18n::Locale::Fr)
        );
    }

    #[test]
    fn album_reserved_name_check_not_quadratic() {
        // album_name_reserved scanned every photo (with
        // format!/to_lowercase per photo) for every
        // folder: folders x photos per create_album.
        let mut library = crate::PhotoLibrary::new();
        for i in 0..3_000 {
            library.insert(crate::PhotoEntry::new(
                PathBuf::from(format!("/photos/folder{i}/a.jpg")),
                1_700_000_000,
            ));
        }
        let start = std::time::Instant::now();
        assert!(library.create_album("New Album"));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(1),
            "create_album took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn agent_list_forged_duplicates_not_quadratic() {
        // summary() called gallery.is_empty() — a full
        // effective() collect over the raw vec — for every
        // listed photo: a duplicate-heavy forged gallery
        // made a capped 200-item list scan 200x the vec.
        let mut paths: Vec<PathBuf> = (0..200)
            .map(|i| PathBuf::from(format!("/p/{i}.jpg")))
            .collect();
        paths.extend((0..3_000_000).map(|_| PathBuf::from("/p/0.jpg")));
        let mut api = crate::AgentApi::empty(control_perms());
        // Forge after construction: the public vec can
        // grow past every cap the constructor applied.
        api.gallery.paths = paths;
        api.gallery.index = 0;
        let start = std::time::Instant::now();
        let list = api.list_images(200).unwrap();
        assert_eq!(list.len(), 200);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(8),
            "list_images took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn library_insert_ids_not_quadratic() {
        // insert scanned every photo id to check the next
        // id is unused: building a catalog was O(n^2).
        let mut library = crate::PhotoLibrary::new();
        let start = std::time::Instant::now();
        for i in 0..60_000 {
            library.insert(crate::PhotoEntry::new(
                PathBuf::from(format!("/photos/{i}.jpg")),
                0,
            ));
        }
        assert_eq!(library.len(), 60_000);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "insert loop took {:?}",
            start.elapsed()
        );
    }

    // ------------------------------------------------ misc false-ready

    #[test]
    fn area_average_extreme_downscale_is_exact() {
        // f32 sequential accumulation over millions of
        // tiny weights stagnates: an all-white 8M-wide
        // strip downscaled to 1x1 came out grey, and the
        // weight vec materialised one entry per source
        // pixel.
        let img = render::Image::new(8_000_000, 1, vec![0xFFFF_FFFF; 8_000_000]);
        let out = crate::resize_image(&img, 1, 1, crate::Resample::AreaAverage);
        assert_eq!(out.pixels, vec![0xFFFF_FFFF], "white stays white");
        let mut pixels = vec![0xFF00_0000; 4_000_000];
        pixels.extend(vec![0xFFFF_FFFF; 4_000_000]);
        let img = render::Image::new(8_000_000, 1, pixels);
        let out = crate::resize_image(&img, 1, 1, crate::Resample::AreaAverage);
        let v = out.pixels[0] & 0xFF;
        assert!((127..=128).contains(&v), "half/half average {v}");
    }

    #[test]
    fn display_rect_finite_overflow_stays_finite() {
        // Finite-but-huge pan/viewport overflowed to inf
        // geometry (or silently teleported to the origin
        // when the viewport centre overflowed).
        use foundation::{Point, Rect};
        let transform = crate::ViewTransform {
            scale: 1.0,
            pan: Point::new(3.0e38, 0.0),
            rotation: crate::Rotation::Deg0,
        };
        let rect = transform.display_rect(Rect::new(3.0e38, 0.0, 800.0, 600.0), 400, 300);
        assert!(rect.left().is_finite(), "left {}", rect.left());
        assert!(rect.top().is_finite(), "top {}", rect.top());
        let rect = transform.display_rect(Rect::new(3.0e38, 0.0, 3.0e38, 600.0), 400, 300);
        assert!(
            rect.left().is_finite(),
            "centre-overflow left {}",
            rect.left()
        );
    }

    #[test]
    fn human_bytes_reaches_exabytes() {
        // Units stopped at PB: u64::MAX printed as
        // thousands of PB.
        assert_eq!(crate::human_bytes(1 << 60), "1.0 EB");
        assert_eq!(crate::human_bytes(u64::MAX), "16.0 EB");
        assert_eq!(crate::human_bytes(1 << 50), "1.0 PB");
    }

    #[test]
    fn folder_album_whitespace_names_qualified() {
        // Folders "Coast" and "Coast " produced two
        // visually identical folder albums; "Favorites "
        // evaded the reserved-name qualification.
        let mut library = crate::PhotoLibrary::new();
        library.insert(crate::PhotoEntry::new(PathBuf::from("/a/Coast/x.jpg"), 0));
        library.insert(crate::PhotoEntry::new(PathBuf::from("/b/Coast /y.jpg"), 0));
        library.insert(crate::PhotoEntry::new(
            PathBuf::from("/c/Favorites /z.jpg"),
            0,
        ));
        let albums = library.albums();
        let names: Vec<&str> = albums.iter().map(|a| a.name.as_str()).collect();
        let trimmed: Vec<&str> = names.iter().map(|n| n.trim()).collect();
        let mut deduped = trimmed.clone();
        deduped.sort_unstable();
        deduped.dedup();
        assert_eq!(trimmed.len(), deduped.len(), "ambiguous names {names:?}");
        assert!(
            !names
                .iter()
                .any(|n| n.trim() == "Favorites" && *n != "Favorites"),
            "reserved evasion {names:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_export_new_preserves_nonutf8_extension() {
        // A non-UTF8 extension was popped byte-by-byte
        // until empty: photo.\xffjpg exported as "photo.".
        use std::os::unix::ffi::OsStringExt;
        let dir = temp_dir("export-ext");
        let name = std::ffi::OsString::from_vec(b"photo.\xffjpg".to_vec());
        let desired = dir.join(name);
        let written = crate::write_export_new(&desired, b"bytes").unwrap();
        assert_eq!(written, desired);
        assert!(written.is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn exif_directory_ranges_not_recomputed_per_entry() {
        // entries() recomputed directory_ranges() — a
        // walk of up to 64 IFDs x 512 entries — for every
        // external-value entry: a chained-IFD TIFF made
        // EXIF parsing quadratic in directory size.
        let ifd_size = 2 + 512 * 12 + 4;
        let n_ifds = 64usize;
        let str_at = 8 + n_ifds * ifd_size;
        let mut t = Vec::new();
        t.extend_from_slice(b"II*\0");
        t.extend(8u32.to_le_bytes());
        for i in 0..n_ifds {
            let ifd_at = 8 + i * ifd_size;
            t.extend(512u16.to_le_bytes());
            for j in 0..512u16 {
                // One Make plus distinct private tags:
                // duplicate tags reject the directory.
                let tag = if j == 0 { 0x010F } else { 0xC000 + j };
                t.extend(tag.to_le_bytes());
                t.extend(2u16.to_le_bytes()); // ASCII
                t.extend(8u32.to_le_bytes());
                t.extend((str_at as u32).to_le_bytes());
            }
            let next = if i + 1 < n_ifds { ifd_at + ifd_size } else { 0 };
            t.extend((next as u32).to_le_bytes());
        }
        t.extend_from_slice(b"Canon\0\0\0");
        let start = std::time::Instant::now();
        let fields = crate::parse_exif_fields(&t);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(1),
            "parse_exif_fields took {:?}",
            start.elapsed()
        );
        assert!(
            fields
                .iter()
                .any(|(k, v)| k == "Camera make" && v == "Canon"),
            "{fields:?}"
        );
    }

    #[test]
    fn recents_forged_duplicates_not_rescanned_with_normalisation() {
        // record/to_text normalised (allocating) every
        // forged duplicate entry: a duplicate-heavy
        // recents vec made both linear-with-allocations
        // over millions of copies of one path.
        let mut recents = crate::Recents {
            paths: (0..3_000_000).map(|_| PathBuf::from("/p/a.jpg")).collect(),
        };
        let start = std::time::Instant::now();
        recents.record(PathBuf::from("/p/b.jpg"));
        let text = recents.to_text();
        assert!(
            start.elapsed() < std::time::Duration::from_millis(2500),
            "recents record+to_text took {:?}",
            start.elapsed()
        );
        assert_eq!(recents.paths.len(), 2);
        assert!(text.contains("/p/b.jpg") && text.contains("/p/a.jpg"));
    }

    #[test]
    fn agent_view_state_current_name_sanitized() {
        let gallery = crate::Gallery::new(vec![PathBuf::from("/p/evil\u{202e}gpj.jpg")], 0);
        let api = crate::AgentApi::new(gallery, control_perms());
        let state = api.view_state().unwrap();
        assert!(
            !state.current_name.contains('\u{202e}'),
            "bidi in view_state: {:?}",
            state.current_name
        );
    }

    // ------------------------------------------------ container hunt round 2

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

    fn vp8x(flags: u8, w: u32, h: u32) -> Vec<u8> {
        let mut body = vec![0u8; 10];
        body[0] = flags;
        body[4..7].copy_from_slice(&(w - 1).to_le_bytes()[..3]);
        body[7..10].copy_from_slice(&(h - 1).to_le_bytes()[..3]);
        webp_chunk(b"VP8X", &body)
    }

    fn vp8l_1x1() -> Vec<u8> {
        let mut body = vec![0x2F];
        body.extend(0u32.to_le_bytes());
        body
    }

    fn anmf() -> Vec<u8> {
        let mut body = vec![0u8; 16];
        body[12] = 100;
        body.extend(webp_chunk(b"VP8L", &vp8l_1x1()));
        webp_chunk(b"ANMF", &body)
    }

    fn anim_webp() -> Vec<u8> {
        let mut chunks = vp8x(0x02, 1, 1);
        chunks.extend(webp_chunk(b"ANIM", &[0, 0, 0, 0, 0, 0]));
        chunks.extend(anmf());
        chunks.extend(anmf());
        webp_wrap(chunks)
    }

    #[test]
    fn tiff_audit_segment_extents_not_quadratic() {
        // 100k identical strip segments (legal dedup form)
        // hit a pairwise extent cross-check: ~5e9 iterations
        // from an 800 KiB file in a "cheap structural" audit.
        let n = 100_000u32;
        let offsets_at = 64u32;
        let counts_at = offsets_at + n * 4;
        let pixel_at = counts_at + n * 4;
        let mut t = Vec::new();
        t.extend_from_slice(b"II*\0");
        t.extend(8u32.to_le_bytes());
        t.extend(4u16.to_le_bytes());
        for (tag, count, value) in [
            (256u16, 1u32, 1u32),
            (257, 1, 1),
            (273, n, offsets_at),
            (279, n, counts_at),
        ] {
            t.extend(tag.to_le_bytes());
            t.extend(4u16.to_le_bytes());
            t.extend(count.to_le_bytes());
            t.extend(value.to_le_bytes());
        }
        t.extend(0u32.to_le_bytes());
        t.resize(offsets_at as usize, 0);
        for _ in 0..n {
            t.extend(pixel_at.to_le_bytes());
        }
        for _ in 0..n {
            t.extend(1u32.to_le_bytes());
        }
        t.push(0);
        let start = std::time::Instant::now();
        let report = crate::audit_image(&t);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "audit_tiff took {:?}",
            start.elapsed()
        );
        assert!(
            !report.has_code("tiff-segments-overlap"),
            "identical segments are dedup: {:?}",
            report.codes()
        );
    }

    #[test]
    fn png_strip_late_plte_refused() {
        // PLTE after IDAT was dropped as "late" while the
        // palette-presence check passed: strip emitted a
        // colour-type-3 PNG with no PLTE, which own
        // audit/decoder reject. Embed already refused.
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend(png_ihdr(1, 1, 3));
        png.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 0])));
        png.extend(png_chunk(b"PLTE", &[0, 0, 0]));
        png.extend(png_chunk(b"IEND", &[]));
        assert!(
            crate::strip_metadata(&png, false).is_err(),
            "late PLTE strip"
        );
        // Guard: PLTE before IDAT strips clean and stays valid.
        let mut good = vec![137, 80, 78, 71, 13, 10, 26, 10];
        good.extend(png_ihdr(1, 1, 3));
        good.extend(png_chunk(b"PLTE", &[0, 0, 0]));
        good.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 0])));
        good.extend(png_chunk(b"IEND", &[]));
        let (out, _) = crate::strip_metadata(&good, false).expect("guard strip");
        assert!(!crate::audit_image(&out).has_errors(), "guard output valid");
    }

    #[test]
    fn webp_animation_riff_size_lie_refused() {
        // Preflight scanned past the declared RIFF end (to
        // count smuggled frames) but never checked the RIFF
        // size itself: an audit-invalid container played.
        // Real PIL animated WebP (proof7 fixture).
        let hex = "524946462c02000057454250565038580a000000020000003f00002f0000414e494d06000000000000000000414e4d46060100000000000000003f00002f00006400000256503820ee000000f008009d012a400030003e6d309447242322212aa800800d89401947420fc03f2035c2c403f8061007f6bfecdbe81c001e53bec53fb45fa93ece44c801f9fc025b86c2c0f3e00e9eb2615b42d437040000fef90ad5d169c9a3909308df712fa9ffd2b1f1affe0d528c73e38244dd38826255dab7c0fe79bd51ff2e14d5de5eb8bf63963eede411c4306540cc78b3d4f39fdb7139f9beef0868f8f4be66bc223e3565325bf44cfd88eb49b1372dbfbce7bd7b9ba3ebcfad2fb8aa309dab7c5aa0318ca0aa4847f24bf9e6477ade004e968d47de738448ba4f7f882f48209a21fd185e9b5d8478c22f369140000000414e4d4668000000020000050000230000130000c80000005650382050000000f403009d012a240014003e6d2c91458300800000d894018d5500fc40fc00e402e0000497c970960000fef5b87fffb2b0223c93007f41eb02af218d5f0518b0e79d08a5ee0b5041e220654976f7800000414e4d46820000000a00000500002200001300002c010000565038206a0000001405009d012a230014003e6d2e934582aac00000d896200ce67b17907e12fe006f80fc007600648000ef2fe782faf2694000fef90f9d52769daa54efffd94cd3dbd24ee0d0cee2f06593b837ff9ea517f28ec1404caf87a45bb792f00fc555356bf84dc631f06c000000";
        let good: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        assert!(crate::decode_animation(&good).is_some(), "guard plays");
        let mut lie = good.clone();
        // RIFF size covering only VP8X (12 header + 18 chunk).
        lie[4..8].copy_from_slice(&(4u32 + 18).to_le_bytes());
        assert!(crate::audit_image(&lie).has_errors(), "audit rejects lie");
        assert!(
            crate::decode_animation(&lie).is_none(),
            "player refuses lie"
        );
    }

    #[test]
    fn apng_malformed_post_idat_ancillary_refused() {
        // Post-IDAT ancillary chunks were ignored without
        // length/value/placement validation: a CRC-correct
        // gAMA of length 3 audited as an error yet played.
        let seed = crate::hostile::seed_apng();
        assert!(crate::decode_animation(&seed).is_some(), "guard plays");
        let mut bad = seed[..seed.len() - 12].to_vec();
        bad.extend(png_chunk(b"gAMA", &[0, 0, 0]));
        bad.extend(&seed[seed.len() - 12..]);
        assert!(crate::audit_image(&bad).has_errors(), "audit rejects gAMA");
        assert!(
            crate::decode_animation(&bad).is_none(),
            "player refuses gAMA"
        );
    }

    #[test]
    fn webp_strip_refuses_audit_invalid_shapes() {
        // Strip final checks missed still+animation and
        // extended chunks without VP8X: output audited
        // invalid while strip reported success.
        let mut chunks = vp8x(0x02, 1, 1);
        chunks.extend(webp_chunk(b"VP8L", &vp8l_1x1()));
        chunks.extend(webp_chunk(b"ANIM", &[0, 0, 0, 0, 0, 0]));
        chunks.extend(anmf());
        assert!(
            crate::strip_metadata(&webp_wrap(chunks), false).is_err(),
            "still+anim strip"
        );
        let mut chunks = webp_chunk(b"ANIM", &[0, 0, 0, 0, 0, 0]);
        chunks.extend(anmf());
        assert!(
            crate::strip_metadata(&webp_wrap(chunks), false).is_err(),
            "ANIM/ANMF without VP8X strip"
        );
        // Guard: plain animated WebP strips clean.
        assert!(crate::strip_metadata(&anim_webp(), false).is_ok(), "guard");
    }

    #[test]
    fn png_embed_refuses_bad_chunk_type() {
        // Embed checked unknown critical chunks but copied
        // reserved-bit / non-letter chunk types audit rejects.
        for kind in [b"abcD", b"a\x01CD"] {
            let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
            png.extend(png_ihdr(1, 1, 2));
            png.extend(png_chunk(kind, &[1, 2, 3]));
            png.extend(png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0])));
            png.extend(png_chunk(b"IEND", &[]));
            let meta = crate::XmpMetadata {
                title: Some("T".into()),
                ..Default::default()
            };
            assert!(crate::embed_xmp(&png, &meta).is_err(), "embed {kind:?}");
            assert!(
                crate::strip_metadata(&png, false).is_err(),
                "strip {kind:?}"
            );
        }
    }

    #[test]
    fn exif_ascii_interior_nul_voided() {
        // ascii() truncated at an interior NUL: "Canon\0JUNK"
        // reported Camera make = Canon while audit errors
        // tiff-bad-ascii-value. Unterminated likewise.
        let build = |value: &[u8]| -> Vec<u8> {
            let mut t = Vec::new();
            t.extend_from_slice(b"II*\0");
            t.extend(8u32.to_le_bytes());
            t.extend(1u16.to_le_bytes());
            t.extend(0x010Fu16.to_le_bytes());
            t.extend(2u16.to_le_bytes());
            t.extend((value.len() as u32).to_le_bytes());
            t.extend(26u32.to_le_bytes());
            t.extend(0u32.to_le_bytes());
            assert_eq!(t.len(), 26);
            t.extend_from_slice(value);
            t
        };
        for bad in [&b"Canon\0JUNK"[..], b"CanonX"] {
            let fields = crate::parse_exif_fields(&build(bad));
            assert!(
                !fields.iter().any(|(k, _)| k == "Camera make"),
                "interior NUL/unterminated make reported: {fields:?}"
            );
        }
        let fields = crate::parse_exif_fields(&build(b"Canon\0"));
        assert!(
            fields
                .iter()
                .any(|(k, v)| k == "Camera make" && v == "Canon"),
            "guard: {fields:?}"
        );
    }

    #[test]
    fn xmp_markup_inside_attribute_value_not_normalized() {
        // normalize_xml stripped comments/CDATA/PI without
        // tracking quoted-attribute context: a raw '<' in an
        // attribute (malformed XML) fabricated field values.
        for packet in [
            "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\"><rdf:Description xmp:Label=\"Red<!--x-->Blue\"/></rdf:RDF></x:xmpmeta>",
            "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\"><rdf:Description xmp:Rating=\"5<!--x-->\"/></rdf:RDF></x:xmpmeta>",
            "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\"><rdf:Description xmp:Label=\"Red<![CDATA[x]]>Blue\"/></rdf:RDF></x:xmpmeta>",
        ] {
            let meta = crate::metadata::parse_xmp(packet);
            assert_eq!(meta.label, None, "fabricated label from {packet}");
            assert_eq!(meta.rating, None, "fabricated rating from {packet}");
        }
        // Guard: a plain attribute still parses.
        let meta = crate::metadata::parse_xmp(
            "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\"><rdf:Description xmp:Label=\"Red\"/></rdf:RDF></x:xmpmeta>",
        );
        assert_eq!(meta.label.as_deref(), Some("Red"));
    }
}
