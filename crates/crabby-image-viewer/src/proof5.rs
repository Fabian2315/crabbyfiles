//! Proof/depth round 5: hostile / false-ready depth.
//!
//! Round 4 seeded permission gates file verbs walked around.
//! Round 5 seeds the next seams: a contact sheet that ignored
//! its scope (and the scope's EXIF gate), rename as a sidecar
//! injection vector, agent opens of non-images / unreadable
//! folders reported as empty galleries, library sidecars the
//! writer emitted but the loader rejected (or that silently
//! named a different path), same-inode aliases counted as
//! reclaimable copies, XMP entity slicing on a multibyte
//! boundary, processing-instruction fields, embed silently
//! dropping trailing/partial container data, and forged
//! histogram/edit/prefs state. Each test here failed against
//! the pre-round-5 code unless noted as a guard.

#[cfg(test)]
mod tests {
    use render::Image;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof5-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_png(dir: &std::path::Path, name: &str) -> PathBuf {
        let path = dir.join(name);
        let img = Image::new(4, 4, vec![0xff80_4020; 16]);
        std::fs::write(&path, crate::edit::ExportFormat::Png.encode(&img)).unwrap();
        path
    }

    #[test]
    fn contact_sheet_honours_scope_and_its_gate() {
        // Scope was defined for "batch export / contact
        // sheet" but the agent sheet always took the first
        // 120 gallery paths: Favorites with no favorites and
        // no EXIF grant still produced a sheet of everything.
        let dir = temp_dir("sheet-scope");
        let a = write_png(&dir, "a.png");
        let b = write_png(&dir, "b.png");
        let perms = crate::AgentPermissions {
            can_read: true,
            can_read_exif: false,
            can_read_location: false,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![a.clone(), b], 0), perms);
        for scope in [
            crate::tools::BatchScope::Favorites,
            crate::tools::BatchScope::Keepers,
        ] {
            let settings = crate::tools::BatchSettings {
                scope,
                ..Default::default()
            };
            assert!(api.contact_sheet(settings, true, 1).is_err(), "{scope:?}");
        }
        assert!(!dir.join("crabby-export").exists());
        // With the grant but still no favorites: named
        // refusal, not a sheet of the whole gallery.
        let perms = crate::AgentPermissions {
            can_read_exif: true,
            ..perms
        };
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![a], 0), perms);
        let settings = crate::tools::BatchSettings {
            scope: crate::tools::BatchScope::Favorites,
            ..Default::default()
        };
        assert!(api.contact_sheet(settings, true, 2).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rename_cannot_inject_sidecars_or_change_format() {
        let dir = temp_dir("rename-inject");
        let payload = dir.join("payload.jpg");
        std::fs::write(&payload, b"crabby-edit 1\nbrightness 0.5000\n").unwrap();
        let victim = dir.join("victim.jpg");
        std::fs::write(&victim, b"jpeg").unwrap();
        let perms = crate::AgentPermissions {
            can_control: true,
            ..Default::default()
        };
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![payload.clone()], 0), perms);
        // Renaming onto another photo's edit sidecar, onto
        // the library/duplicates sidecars, or to a different
        // format extension must all refuse.
        for name in [
            "victim.jpg.crabbyedit",
            ".crabby-library",
            ".crabby-duplicates",
            "payload.png",
            "payload",
            "payload.txt",
        ] {
            assert!(api.rename_image(0, name, true, 1).is_err(), "{name}");
            assert!(payload.exists(), "{name}");
        }
        assert!(!dir.join("victim.jpg.crabbyedit").exists());
        // Same-format rename still works.
        assert!(api.rename_image(0, "renamed.JPG", true, 2).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_open_refuses_nonimage_and_unreadable() {
        let dir = temp_dir("open-nonimage");
        let keep = write_png(&dir, "keep.png");
        let secret = dir.join("id_rsa");
        std::fs::write(&secret, b"key").unwrap();
        let perms = crate::AgentPermissions {
            can_control: true,
            ..Default::default()
        };
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![keep.clone()], 0), perms);
        assert!(api.open_gallery(&secret, true, 1).is_err());
        assert_eq!(api.gallery.paths, vec![keep]);
        // A bare filename's siblings are the cwd's images:
        // parent "" read_dir failed and the gallery silently
        // shrank to just the opened file.
        let (paths, index) = crate::scan_gallery(std::path::Path::new("keep.png"));
        let _ = (paths, index); // cwd-dependent; the dir form below is the check
        let sub = temp_dir("open-bare");
        write_png(&sub, "a.png");
        let b = write_png(&sub, "b.png");
        let (paths, index) = crate::scan_gallery(&b);
        assert_eq!(paths.len(), 2);
        assert_eq!(paths[index], b);
        let _ = std::fs::remove_dir_all(&sub);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn agent_open_unreadable_dir_preserves_gallery() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("open-unreadable");
        let keep = write_png(&dir, "keep.png");
        let locked = dir.join("locked");
        std::fs::create_dir_all(&locked).unwrap();
        write_png(&locked, "a.png");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read_dir(&locked).is_ok() {
            // Running as root: permission bits do not bite.
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let perms = crate::AgentPermissions {
            can_control: true,
            ..Default::default()
        };
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![keep.clone()], 0), perms);
        let result = api.open_gallery(&locked, true, 1);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(result.is_err(), "{result:?}");
        assert_eq!(api.gallery.paths, vec![keep]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn library_writer_paths_round_trip_or_skip() {
        // Default library must assign real ids (derived
        // Default started at the sentinel 0).
        let mut def = crate::library::PhotoLibrary::default();
        assert_ne!(
            def.insert(crate::library::PhotoEntry::new(PathBuf::from("/a.jpg"), 0)),
            0
        );
        // Over-long path field: writer emitted a sidecar the
        // checked loader rejects whole.
        let mut lib = crate::library::PhotoLibrary::new();
        let long = PathBuf::from(format!("/photos/{}.jpg", "a".repeat(5000)));
        let id = lib.insert(crate::library::PhotoEntry::new(long, 0));
        lib.set_favorite(id, true);
        let text = lib.to_sidecar();
        assert!(
            crate::library::PhotoLibrary::validate_sidecar_text(&text).is_ok(),
            "writer emitted unloadable sidecar"
        );
        // Non-UTF8 path: display() lossy-mangled it, so the
        // sidecar validated but applied to nothing (or to a
        // different U+FFFD-named photo).
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let weird = PathBuf::from(std::ffi::OsString::from_vec(
                b"/photos/bad-\xff.jpg".to_vec(),
            ));
            let mut lib = crate::library::PhotoLibrary::new();
            let id = lib.insert(crate::library::PhotoEntry::new(weird.clone(), 0));
            lib.set_favorite(id, true);
            assert!(lib.create_album("Keepers"));
            assert!(lib.add_to_album("Keepers", id));
            let text = lib.to_sidecar();
            let mut back = crate::library::PhotoLibrary::new();
            back.insert(crate::library::PhotoEntry::new(weird, 0));
            assert_eq!(back.apply_sidecar_checked(&text).unwrap(), 1, "{text}");
            assert!(back.photos()[0].favorite);
            assert_eq!(back.user_albums()[0].photo_ids.len(), 1);
        }
    }

    #[test]
    fn duplicate_scan_same_inode_is_not_reclaimable() {
        let dir = temp_dir("dup-alias");
        let a = write_png(&dir, "a.png");
        let b = dir.join("b.png");
        std::fs::hard_link(&a, &b).unwrap();
        let scan = crate::tools::scan_paths(&[a.clone(), b], 5);
        assert_eq!(scan.reclaimable_bytes(), 0, "{scan:?}");
        #[cfg(unix)]
        {
            let c = dir.join("c.png");
            std::os::unix::fs::symlink(&a, &c).unwrap();
            let scan = crate::tools::scan_paths(&[a, c], 5);
            assert_eq!(scan.reclaimable_bytes(), 0, "{scan:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_small_false_successes() {
        let dir = temp_dir("agent-small");
        let photo = write_png(&dir, "a.png");
        let perms = crate::AgentPermissions {
            can_control: true,
            ..Default::default()
        };
        let api = crate::AgentApi::new(crate::Gallery::new(vec![photo.clone()], 0), perms);
        // limit=0 means zero results, not one.
        assert!(api.search_images("a", 0).unwrap().is_empty());
        // Actions metadata: a file verb that is not allowed
        // must not carry an "allowed" reason.
        let perms = crate::AgentPermissions {
            can_read: false,
            can_control: true,
            ..Default::default()
        };
        let api2 = crate::AgentApi::new(crate::Gallery::new(vec![photo.clone()], 0), perms);
        for action in api2.actions() {
            if !action.allowed {
                assert!(
                    !action.reason.starts_with("allowed"),
                    "{}: {}",
                    action.name,
                    action.reason
                );
            }
        }
        // rotate_view reports the rotation it applied even
        // without the read grant (it returned 0).
        let mut api2 = api2;
        assert_eq!(api2.rotate_view(true, 1).unwrap(), 90);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn edit_image_missing_photo_and_corrupt_current() {
        let dir = temp_dir("edit-missing");
        let missing = dir.join("gone.jpg");
        let perms = crate::AgentPermissions {
            can_control: true,
            ..Default::default()
        };
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![missing.clone()], 0), perms);
        let mut stack = crate::EditStack::default();
        stack.adj.brightness = 0.5;
        assert!(api.edit_image(0, stack, true, 1).is_err());
        assert!(!dir.join("gone.jpg.crabbyedit").exists());
        assert!(api
            .edit_image(0, crate::EditStack::default(), true, 2)
            .is_err());
        // current_edit on a corrupt sidecar reported the
        // identity edit, hiding the corruption edit_image
        // refuses on.
        let photo = write_png(&dir, "a.png");
        std::fs::write(dir.join("a.png.crabbyedit"), "crabby-edit 99\n").unwrap();
        let api = crate::AgentApi::new(crate::Gallery::new(vec![photo], 0), perms);
        assert!(api.current_edit(0).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn safeio_long_sidecar_name_still_writes() {
        // A valid 255-byte file name plus the atomic-write
        // temp suffix exceeded the component limit, so the
        // sidecar could never be saved.
        let dir = temp_dir("safeio-long");
        let name = format!("{}.crabbyedit", "a".repeat(255 - ".crabbyedit".len()));
        let path = dir.join(&name);
        crate::safeio::write_edit_sidecar_atomic(&path, "crabby-edit 1\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "crabby-edit 1\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shuffle_bag_stale_current_and_recents_escape() {
        // current past the gallery end restarted the bag on
        // every draw (and the stale check scanned the whole
        // order per draw: a cycle was quadratic).
        let mut bag = crate::slideshow::ShuffleBag::new(7);
        let mut seen = Vec::new();
        for _ in 0..5 {
            seen.push(bag.next(6, usize::MAX));
        }
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), 5, "{seen:?}");
        // An invalid \x escape in recents ate the following
        // characters instead of surviving literally.
        let r = crate::Recents::from_text("# Crabby Image Viewer recent photos\n/a\\xZZb.jpg\n");
        assert_eq!(r.paths, vec![PathBuf::from("/a\\xZZb.jpg")]);
    }

    #[test]
    fn xmp_entity_window_multibyte_and_pi_fields() {
        // The 11-byte entity window sliced inside a
        // multibyte char after '&' and panicked.
        let m = crate::parse_xmp("<dc:title>&\u{20ac}\u{20ac}\u{20ac}\u{20ac}</dc:title>");
        assert!(m.title.is_some(), "{m:?}");
        // Fields inside a processing instruction / doctype
        // are not packet fields.
        let m = crate::parse_xmp(
            "<?pi <dc:title>Fake</dc:title> xmp:Rating=\"5\"?><dc:title>Real</dc:title>",
        );
        assert_eq!(m.title.as_deref(), Some("Real"), "{m:?}");
        assert_eq!(m.rating, None, "{m:?}");
    }

    #[test]
    fn build_xmp_packet_never_silently_truncates() {
        let meta = crate::XmpMetadata {
            title: Some("x".repeat(600)),
            ..Default::default()
        };
        assert!(crate::build_xmp_packet(&meta).is_err());
        let meta = crate::XmpMetadata {
            keywords: (0..100).map(|i| format!("k{i}")).collect(),
            ..Default::default()
        };
        assert!(crate::build_xmp_packet(&meta).is_err());
        let meta = crate::XmpMetadata {
            title: Some("bad\u{202e}title".into()),
            ..Default::default()
        };
        assert!(crate::build_xmp_packet(&meta).is_err());
        // In-cap metadata still builds and round-trips.
        let meta = crate::XmpMetadata {
            title: Some("Dusk".into()),
            keywords: vec!["coast".into()],
            rating: Some(4),
            ..Default::default()
        };
        let packet = crate::build_xmp_packet(&meta).unwrap();
        assert_eq!(crate::parse_xmp(&packet).title.as_deref(), Some("Dusk"));
    }

    #[test]
    fn embed_never_silently_drops_container_data() {
        let meta = crate::XmpMetadata {
            title: Some("Dusk".into()),
            ..Default::default()
        };
        // PNG with trailing bytes after IEND.
        let img = Image::new(2, 2, vec![0xff80_4020; 4]);
        let mut png = crate::edit::ExportFormat::Png.encode(&img);
        png.extend_from_slice(b"trailing-secret");
        assert!(crate::embed_xmp(&png, &meta).is_err());
        // JPEG with trailing bytes after EOI.
        let mut jpeg = crate::encode_jpeg(&img, 85);
        jpeg.extend_from_slice(b"trailing-secret");
        assert!(crate::embed_xmp(&jpeg, &meta).is_err());
        // Guard: an appended old-XMP APP1 after EOI is
        // replaced and reported, per the proof2 contract.
        let mut jpeg = crate::encode_jpeg(&img, 85);
        let payload = b"http://ns.adobe.com/xap/1.0/\0old-packet";
        jpeg.extend([0xFF, 0xE1]);
        jpeg.extend(((payload.len() + 2) as u16).to_be_bytes());
        jpeg.extend(payload);
        let (tagged, report) = crate::embed_xmp(&jpeg, &meta).unwrap();
        assert!(report.replaced_existing);
        assert!(!tagged.windows(10).any(|w| w == b"old-packet"));
        // WebP with a partial trailing chunk inside RIFF.
        let mut chunks = Vec::new();
        chunks.extend(b"VP8 ");
        chunks.extend(10u32.to_le_bytes());
        chunks.extend([0x10, 2, 0, 0x9D, 1, 0x2A, 2, 0, 2, 0]);
        chunks.extend(b"EXIF"); // header with no payload room
        let mut webp = b"RIFF".to_vec();
        webp.extend(((4 + chunks.len()) as u32).to_le_bytes());
        webp.extend(b"WEBP");
        webp.extend(chunks);
        assert!(crate::embed_xmp(&webp, &meta).is_err());
    }

    #[test]
    fn forged_histogram_never_overflows_or_exceeds() {
        let mut hist = crate::edit::Histogram::compute(&Image::new(1, 1, vec![0xff80_8080]));
        hist.r = [u32::MAX; 256];
        hist.luma = [u32::MAX; 256];
        hist.total = 1;
        let bars = hist.channel_bars(16);
        assert!(bars[0].iter().all(|v| v.is_finite() && *v <= 1.0));
        assert!(hist
            .luma_bars(16)
            .iter()
            .all(|v| v.is_finite() && *v <= 1.0));
        let (black, white) = hist.clipped();
        assert!(black <= 1.0 && white <= 1.0, "{black} {white}");
        assert!(hist.channel_means()[0] <= 255.0);
        assert_eq!(hist.luma_percentile(f32::NAN), 0);
    }

    #[test]
    fn edit_sidecar_zero_crop_and_oversized_text() {
        // A zero-size crop clamped into a different edit
        // instead of rejecting as out-of-domain.
        assert!(crate::EditStack::from_sidecar("crabby-edit 1\ncrop 0 0 0 1\n").is_none());
        assert!(crate::EditStack::from_sidecar("crabby-edit 1\ncrop 0.5 0 0.01 1\n").is_none());
        // Oversized text (the load cap is 64 KiB) with a
        // token-dense filter line materialized huge vectors.
        let big = format!("crabby-edit 1\nfilter {}\n", "x ".repeat(100_000));
        assert!(crate::EditStack::from_sidecar(&big).is_none());
    }

    #[test]
    fn prefs_preserved_lines_are_capped() {
        let text: String = (0..10_000).map(|i| format!("future{i}=x\n")).collect();
        let p = crate::ViewerPrefs::from_text(&text);
        assert!(p.preserved.len() <= 256, "{}", p.preserved.len());
        assert!(p.to_text().len() <= 64 * 1024);
        let s = crate::slideshow::SlideshowSettings::from_text(&text);
        assert!(s.preserved.len() <= 256, "{}", s.preserved.len());
        assert!(s.to_text().len() <= 64 * 1024);
    }
    #[test]
    fn animation_preflight_failure_is_fail_closed() {
        // A truncated trailing chunk made webp_preflight
        // return None, and decode_animation fell through to
        // the decoder anyway: the pre-allocation budget
        // could be bypassed by appending junk, and a
        // structurally broken animation was claimed ready.
        fn unhex(s: &str) -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        }
        let webp = unhex("524946462c02000057454250565038580a000000020000003f00002f0000414e494d06000000000000000000414e4d46060100000000000000003f00002f00006400000256503820ee000000f008009d012a400030003e6d309447242322212aa800800d89401947420fc03f2035c2c403f8061007f6bfecdbe81c001e53bec53fb45fa93ece44c801f9fc025b86c2c0f3e00e9eb2615b42d437040000fef90ad5d169c9a3909308df712fa9ffd2b1f1affe0d528c73e38244dd38826255dab7c0fe79bd51ff2e14d5de5eb8bf63963eede411c4306540cc78b3d4f39fdb7139f9beef0868f8f4be66bc223e3565325bf44cfd88eb49b1372dbfbce7bd7b9ba3ebcfad2fb8aa309dab7c5aa0318ca0aa4847f24bf9e6477ade004e968d47de738448ba4f7f882f48209a21fd185e9b5d8478c22f369140000000414e4d4668000000020000050000230000130000c80000005650382050000000f403009d012a240014003e6d2c91458300800000d894018d5500fc40fc00e402e0000497c970960000fef5b87fffb2b0223c93007f41eb02af218d5f0518b0e79d08a5ee0b5041e220654976f7800000414e4d46820000000a00000500002200001300002c010000565038206a0000001405009d012a230014003e6d2e934582aac00000d896200ce67b17907e12fe006f80fc007600648000ef2fe782faf2694000fef90f9d52769daa54efffd94cd3dbd24ee0d0cee2f06593b837ff9ea517f28ec1404caf87a45bb792f00fc555356bf84dc631f06c000000");
        assert!(crate::decode_animation(&webp).is_some());
        let mut broken = webp.clone();
        broken.extend(b"ANMF");
        broken.extend(0xffff_ffffu32.to_le_bytes());
        assert!(crate::decode_animation(&broken).is_none());
        let mut broken = webp;
        broken.extend(b"junk!");
        assert!(crate::decode_animation(&broken).is_none());
        // GIF: junk before the trailer / after it likewise.
        let gif = unhex("4749463839610c000a00810000ff000014141400000000000021ff0b4e45545343415045322e30030103000021f904040a0000002c000000000c000a0000081e0003081c48b0a0c18200122a34a87021c2860018423c48b1a2c58b0703020021f9040d140002002c02000200080006008100ff0014141400000000000008190003081c2840c0408206030058c850204386051f2e8c2831200021f90405050002002c0400040008000600810000ff14141400000000000008190003081c2840c0408206030058c850204386051f2e8c283120003b");
        assert!(crate::decode_animation(&gif).is_some());
        let mut broken = gif.clone();
        broken.insert(broken.len() - 1, 0x00);
        assert!(crate::decode_animation(&broken).is_none());
        let mut broken = gif;
        broken.extend(b"junk");
        assert!(crate::decode_animation(&broken).is_none());
    }
}
