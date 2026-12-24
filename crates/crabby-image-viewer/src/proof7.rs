//! Proof/depth round 7: hostile / false-ready depth.
//!
//! Round 7 seeds the seams the earlier rounds left: TIFF
//! Deflate/JPEG/segment-overlap/float strictness and
//! repeated-segment memoisation, TGA/ICO/PCX header
//! agreement, GIF/WebP animation structure, JPEG coding
//! segment and PNG zlib-stream accounting in strip/embed,
//! old-XMP carriers embed used to leave behind, WebP/ICC
//! reader accounting, GPS-altitude and prefix-truncation
//! agent reporting, library curation identity/truncation,
//! and writer round-trip exactness (recents/prefs/edit
//! sidecar). Each test here failed against the
//! pre-round-7 code unless noted as a guard or a checked-
//! API regression; the module docs in the fixed files
//! describe the individual contracts.

#[cfg(test)]
mod tests {
    use render::Image;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof7-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    // ------------------------------------------------ contact sheet

    #[test]
    fn contact_sheet_mismatched_image_does_not_panic() {
        // A hand-built Image whose pixel count disagrees with
        // its dimensions: resize_image returns 0x0 for it, and
        // the sheet then indexed thumb.pixel(x, y) over the
        // *requested* thumbnail size — a panic, not a blank
        // cell.
        let bad = Image::new(4, 4, vec![0xffff_0000; 3]);
        let good = Image::new(2, 2, vec![0xff00_ff00; 4]);
        let sheet =
            crate::tools::contact_sheet(&[("bad.png".into(), bad), ("good.png".into(), good)], 2);
        assert_eq!(sheet.pixels.len(), (sheet.width * sheet.height) as usize);
        // The good thumbnail still paints (green somewhere).
        assert!(sheet.pixels.iter().any(|p| (p >> 8) & 0xff == 0xff));
    }

    // ------------------------------------------------ view blitter

    #[test]
    fn blit_nonfinite_pan_and_viewport_paint_nothing() {
        use foundation::{Point, Rect};
        use render::Framebuffer;
        let img = Image::new(2, 1, vec![0xffff_0000, 0xff00_00ff]);
        for (vp, pan) in [
            (Rect::new(0.0, 0.0, 100.0, 100.0), Point::new(f32::NAN, 0.0)),
            (
                Rect::new(0.0, 0.0, 100.0, 100.0),
                Point::new(0.0, f32::INFINITY),
            ),
            (Rect::new(f32::NAN, 0.0, 100.0, 100.0), Point::new(0.0, 0.0)),
            (
                Rect::new(0.0, 0.0, f32::INFINITY, 100.0),
                Point::new(0.0, 0.0),
            ),
        ] {
            let mut fb = Framebuffer::new(100, 100);
            fb.fill(foundation::Color::WHITE);
            let t = crate::ViewTransform {
                scale: 10.0,
                pan,
                rotation: crate::view::Rotation::Deg0,
            };
            crate::blit_transformed(&mut fb, &img, vp, &t, 1.0);
            assert!(
                fb.pixels().iter().all(|&p| p == 0xffff_ffff),
                "non-finite pan/viewport painted pixels"
            );
        }
        // zoom_at with a non-finite anchor must not poison pan
        // (it reset pan to 0 but still changed the scale, so
        // the view jumped instead of ignoring the gesture).
        let mut t = crate::ViewTransform::default();
        t.zoom_at(
            Rect::new(0.0, 0.0, 100.0, 100.0),
            10,
            10,
            Point::new(f32::NAN, 0.0),
            2.0,
        );
        assert_eq!(t.scale, 1.0);
        assert_eq!(t.pan, Point::ZERO);
    }

    // ------------------------------------------------ export alpha

    #[test]
    fn ppm_bmp_export_flattens_alpha_on_white() {
        // JPEG/PCX export flatten alpha onto white and say so;
        // PPM/BMP silently dropped the alpha byte, so a fully
        // transparent red pixel exported as saturated red.
        let img = Image::new(2, 1, vec![0x00ff_0000, 0x8000_00ff]);
        let ppm = crate::encode_ppm(&img);
        let body = &ppm[ppm.len() - 6..];
        assert_eq!(&body[0..3], &[255, 255, 255], "transparent -> white");
        // Half-transparent blue over white is pale blue, not blue.
        assert!(body[3] > 100 && body[5] == 255, "{body:?}");
        let bmp = crate::encode_bmp(&img);
        // Bottom-up BGR rows after the 54-byte header.
        assert_eq!(&bmp[54..57], &[255, 255, 255], "transparent -> white");
        assert!(bmp[57] == 255 && bmp[59] > 100, "{:?}", &bmp[57..60]);
    }

    // ------------------------------------------------ animation structure

    fn two_frame_gif() -> Vec<u8> {
        // Splice the single image block of an encoded still
        // GIF twice: a valid 2-frame GIF89a, no loop ext.
        let still = crate::encode_gif(&Image::new(2, 2, vec![0xffff_0000; 4]));
        let gct = 3 * (1usize << ((still[10] & 0x07) + 1));
        let image_at = 13 + gct;
        assert_eq!(still[image_at], 0x2C);
        let mut out = still[..image_at].to_vec();
        out.extend_from_slice(&still[image_at..still.len() - 1]);
        out.extend_from_slice(&still[image_at..still.len() - 1]);
        out.push(0x3B);
        out
    }

    #[test]
    fn gif_animation_requires_trailer_and_screen() {
        let gif = two_frame_gif();
        assert!(crate::decode_animation(&gif).is_some(), "seed is valid");
        // Missing trailer: a truncated container claimed as a
        // complete animation (the audit calls it an error).
        let truncated = &gif[..gif.len() - 1];
        assert!(crate::decode_animation(truncated).is_none());
        // Logical screen 0x0 with 2x2 frames inside it.
        let mut zero_screen = gif.clone();
        zero_screen[6..10].copy_from_slice(&[0, 0, 0, 0]);
        assert!(crate::decode_animation(&zero_screen).is_none());
        // Frame descriptor outside the logical screen.
        let mut outside = gif.clone();
        let gct = 3 * (1usize << ((outside[10] & 0x07) + 1));
        let desc = 13 + gct;
        outside[desc + 1..desc + 3].copy_from_slice(&5u16.to_le_bytes());
        assert!(crate::decode_animation(&outside).is_none());
    }

    const WEBP_ANIM_HEX: &str = "524946462c02000057454250565038580a000000020000003f00002f0000414e494d06000000000000000000414e4d46060100000000000000003f00002f00006400000256503820ee000000f008009d012a400030003e6d309447242322212aa800800d89401947420fc03f2035c2c403f8061007f6bfecdbe81c001e53bec53fb45fa93ece44c801f9fc025b86c2c0f3e00e9eb2615b42d437040000fef90ad5d169c9a3909308df712fa9ffd2b1f1affe0d528c73e38244dd38826255dab7c0fe79bd51ff2e14d5de5eb8bf63963eede411c4306540cc78b3d4f39fdb7139f9beef0868f8f4be66bc223e3565325bf44cfd88eb49b1372dbfbce7bd7b9ba3ebcfad2fb8aa309dab7c5aa0318ca0aa4847f24bf9e6477ade004e968d47de738448ba4f7f882f48209a21fd185e9b5d8478c22f369140000000414e4d4668000000020000050000230000130000c80000005650382050000000f403009d012a240014003e6d2c91458300800000d894018d5500fc40fc00e402e0000497c970960000fef5b87fffb2b0223c93007f41eb02af218d5f0518b0e79d08a5ee0b5041e220654976f7800000414e4d46820000000a00000500002200001300002c010000565038206a0000001405009d012a230014003e6d2e934582aac00000d896200ce67b17907e12fe006f80fc007600648000ef2fe782faf2694000fef90f9d52769daa54efffd94cd3dbd24ee0d0cee2f06593b837ff9ea517f28ec1404caf87a45bb792f00fc555356bf84dc631f06c000000";

    fn webp_anim() -> Vec<u8> {
        (0..WEBP_ANIM_HEX.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&WEBP_ANIM_HEX[i..i + 2], 16).unwrap())
            .collect()
    }

    fn webp_chunks(data: &[u8]) -> Vec<(usize, usize)> {
        // (offset, total length incl. header and pad)
        let mut out = Vec::new();
        let mut pos = 12usize;
        while pos + 8 <= data.len() {
            let len = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
            out.push((pos, 8 + len + (len & 1)));
            pos += 8 + len + (len & 1);
        }
        out
    }

    fn fix_riff_size(data: &mut [u8]) {
        let size = (data.len() - 8) as u32;
        data[4..8].copy_from_slice(&size.to_le_bytes());
    }

    #[test]
    fn webp_animation_structure_must_agree() {
        let webp = webp_anim();
        assert!(crate::decode_animation(&webp).is_some(), "seed is valid");
        let chunks = webp_chunks(&webp);
        let kind = |i: usize| &webp[chunks[i].0..chunks[i].0 + 4];
        assert_eq!(kind(0), b"VP8X");
        assert_eq!(kind(1), b"ANIM");
        assert_eq!(kind(2), b"ANMF");

        // VP8X animation flag clear but ANIM/ANMF present:
        // the container says "still", the frames say otherwise.
        let mut no_flag = webp.clone();
        no_flag[20] &= !0x02;
        assert!(crate::decode_animation(&no_flag).is_none());

        // ANIM removed entirely: ANMF frames with no ANIM.
        let (anim_at, anim_len) = chunks[1];
        let mut no_anim = webp[..anim_at].to_vec();
        no_anim.extend_from_slice(&webp[anim_at + anim_len..]);
        fix_riff_size(&mut no_anim);
        assert!(crate::decode_animation(&no_anim).is_none());

        // ANIM moved after the first ANMF.
        let (anmf_at, anmf_len) = chunks[2];
        let mut late_anim = webp[..anim_at].to_vec();
        late_anim.extend_from_slice(&webp[anmf_at..anmf_at + anmf_len]);
        late_anim.extend_from_slice(&webp[anim_at..anim_at + anim_len]);
        late_anim.extend_from_slice(&webp[anmf_at + anmf_len..]);
        fix_riff_size(&mut late_anim);
        assert!(crate::decode_animation(&late_anim).is_none());

        // ANMF frame rect placed outside the VP8X canvas
        // (x offset is stored divided by 2, 24-bit LE).
        let mut outside = webp.clone();
        let body = anmf_at + 8;
        outside[body..body + 3].copy_from_slice(&[0xff, 0xff, 0x00]);
        assert!(crate::decode_animation(&outside).is_none());
    }

    // ------------------------------------------------ recents / prefs writers

    #[test]
    fn recents_writer_round_trips_header_named_and_empty() {
        let mut r = crate::Recents::default();
        r.record(PathBuf::from("# Crabby Image Viewer recent photos"));
        r.record(PathBuf::from("/photos/a.jpg"));
        let back = crate::Recents::from_text(&r.to_text());
        assert_eq!(back.paths, r.paths);
        // An empty path is not a recent: recording it wrote an
        // empty line the loader drops, so the in-memory list
        // and the persisted list disagreed.
        let mut r2 = crate::Recents::default();
        r2.record(PathBuf::new());
        assert!(r2.paths.is_empty());
    }

    #[test]
    fn prefs_writers_stay_loadable() {
        // 256 preserved lines of 1024 bytes each is 256 KiB:
        // to_text emitted a file the 64 KiB bounded load
        // rejects whole, so save() failed and known settings
        // could never persist again.
        let preserved: Vec<String> = (0..256)
            .map(|i| format!("future{i}={}", "x".repeat(1000)))
            .collect();
        let prefs = crate::ViewerPrefs {
            preserved: preserved.clone(),
            ..Default::default()
        };
        let text = prefs.to_text();
        assert!(
            text.len() as u64 <= crate::safeio::MAX_PREFS_BYTES,
            "prefs text {} bytes",
            text.len()
        );
        let back = crate::ViewerPrefs::from_text(&text);
        assert_eq!(back.sort, prefs.sort);
        assert!(!back.preserved.is_empty());

        let show = crate::slideshow::SlideshowSettings {
            preserved,
            ..Default::default()
        };
        let text = show.to_text();
        assert!(text.len() as u64 <= crate::safeio::MAX_PREFS_BYTES);
        assert!(!crate::slideshow::SlideshowSettings::from_text(&text)
            .preserved
            .is_empty());

        // Preserved lines the loader would drop (comment
        // lines, over-long lines) are not emitted at all.
        let prefs = crate::ViewerPrefs {
            preserved: vec![
                "#future=zap".into(),
                format!("long={}", "y".repeat(2000)),
                "ok=1".into(),
            ],
            ..Default::default()
        };
        let back = crate::ViewerPrefs::from_text(&prefs.to_text());
        assert_eq!(back.preserved, vec!["ok=1".to_string()]);
    }

    // ------------------------------------------------ fit / resize math

    #[test]
    fn fit_dims_exact_for_large_dimensions() {
        // f32 cannot represent 2^24+1: the fit came back one
        // pixel short of the box it was asked to fill.
        assert_eq!(
            crate::fit_dims(16_777_217, 1, 16_777_217, 1, false),
            (16_777_217, 1)
        );
        assert_eq!(crate::fit_dims(4000, 3000, 2048, 2048, false), (2048, 1536));
        assert_eq!(crate::fit_dims(800, 600, 2048, 2048, false), (800, 600));
        assert_eq!(crate::fit_dims(3, 2, 2, 2, false), (2, 1));
        assert_eq!(crate::fit_dims(1, 1_000_000, 100, 100, false), (1, 100));
        // Upscale allowed, exact rational rounding.
        assert_eq!(crate::fit_dims(3, 2, 100, 100, true), (100, 67));
    }

    #[test]
    fn area_average_extreme_aspect_is_not_quadratic_memory() {
        // 1x1 -> 2_000_000x1 area-average materialised one
        // weight Vec per destination column (and symmetrically
        // per row): memory proportional to the long edge in
        // Vec headers, far past the output itself. The result
        // must still be exact.
        let img = Image::new(1, 1, vec![0xff40_8040]);
        let out = crate::resize_image(&img, 2_000_000, 1, crate::Resample::AreaAverage);
        assert_eq!((out.width, out.height), (2_000_000, 1));
        assert!(out.pixels.iter().all(|&p| p == 0xff40_8040));
        let out = crate::resize_image(&img, 1, 2_000_000, crate::Resample::AreaAverage);
        assert_eq!((out.width, out.height), (1, 2_000_000));
        assert!(out.pixels.iter().all(|&p| p == 0xff40_8040));
        // Downscale correctness is unchanged.
        let src = Image::new(
            2,
            2,
            vec![0xff00_0000, 0xffff_ffff, 0xffff_ffff, 0xff00_0000],
        );
        let avg = crate::resize_image(&src, 1, 1, crate::Resample::AreaAverage);
        assert!((avg.pixel(0, 0) & 0xff).abs_diff(128) <= 1);
    }

    // ------------------------------------------------ gallery / library / player

    #[test]
    fn gallery_unreadable_dir_is_reported_incomplete() {
        // An unreadable/missing folder scanned as an empty,
        // complete gallery: "no photos" and "could not look"
        // were indistinguishable to the caller.
        let (paths, truncated) =
            crate::gallery::scan_dir_capped(std::path::Path::new("/nonexistent-crabby-dir-xyz"));
        assert!(paths.is_empty());
        assert!(truncated, "incomplete scan must say so");
        let dir = temp_dir("gallery");
        std::fs::write(dir.join("a.png"), b"x").unwrap();
        let (paths, truncated) = crate::gallery::scan_dir_capped(&dir);
        assert_eq!(paths.len(), 1);
        assert!(!truncated);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn library_album_names_are_unambiguous_and_trimmed() {
        let mut lib = crate::PhotoLibrary::new();
        let id = lib.insert(crate::library::PhotoEntry::new(
            PathBuf::from("/p/a.jpg"),
            0,
        ));
        // A user album named like a smart album made the
        // Albums surface ambiguous (two "Favorites").
        assert!(!lib.create_album("Favorites"));
        assert!(!lib.create_album("all photos"));
        assert!(lib.create_album("  Coast  "));
        // create trims; the other verbs must agree on the name.
        assert!(lib.add_to_album(" Coast ", id));
        assert!(lib.remove_from_album("Coast", id));
        assert!(lib.delete_album(" coast "));
    }

    #[test]
    fn player_zero_loop_count_and_empty_chip() {
        let frame = |d| crate::anim::AnimFrame {
            image: Image::new(1, 1, vec![0xff00_0000]),
            delay_ms: d,
        };
        let anim = crate::Animation {
            kind: crate::anim::AnimKind::Gif,
            width: 1,
            height: 1,
            frames: vec![frame(100), frame(100)],
            loop_count: Some(0),
        };
        assert_eq!(anim.loop_label(), "plays 0 times");
        let mut player = crate::anim::Player::new(anim);
        // Zero plays means finished, not "play once".
        player.advance(1);
        assert!(player.finished);
        assert_eq!(player.frame, 0);

        let empty = crate::Animation {
            kind: crate::anim::AnimKind::Gif,
            width: 0,
            height: 0,
            frames: Vec::new(),
            loop_count: None,
        };
        let player = crate::anim::Player::new(empty);
        assert!(
            player.chip_label().contains("frame 0/0"),
            "{}",
            player.chip_label()
        );
    }
    // ------------------------------------------------ TGA / ICO / PCX structure

    fn tga_header(
        img_type: u8,
        cmap_type: u8,
        cmap_len: u16,
        cmap_depth: u8,
        w: u16,
        h: u16,
        depth: u8,
        descriptor: u8,
    ) -> Vec<u8> {
        let mut out = vec![0u8; 18];
        out[1] = cmap_type;
        out[2] = img_type;
        out[5..7].copy_from_slice(&cmap_len.to_le_bytes());
        out[7] = cmap_depth;
        out[12..14].copy_from_slice(&w.to_le_bytes());
        out[14..16].copy_from_slice(&h.to_le_bytes());
        out[16] = depth;
        out[17] = descriptor;
        out
    }

    #[test]
    fn tga_colormap_fields_validated_for_every_type() {
        // Truecolor TGA carrying a colormap whose entry depth
        // is not a real depth: the colormap walk fed 1-byte
        // entries to a 32bpp pixel reader (panic), because
        // only colormapped types validated cmap_depth.
        for cmap_depth in [1u8, 7, 8, 17, 33, 255] {
            let mut data = tga_header(2, 1, 2, cmap_depth, 1, 1, 24, 0x20);
            data.extend([0u8; 64]);
            data.extend([0, 0, 255]);
            assert!(
                crate::decode_tga(&data).is_err(),
                "cmap_depth {cmap_depth} accepted"
            );
        }
        // Colormap start+length past the index space.
        let mut data = tga_header(1, 1, 2, 24, 1, 1, 8, 0x20);
        data[3..5].copy_from_slice(&65535u16.to_le_bytes());
        data.extend([0u8; 6]);
        data.push(0);
        assert!(crate::decode_tga(&data).is_err());
        // A valid truecolor file with a real colormap still
        // decodes (the map is skipped, not misread).
        let mut data = tga_header(2, 1, 1, 24, 1, 1, 24, 0x20);
        data.extend([9, 9, 9]);
        data.extend([0, 0, 255]);
        assert_eq!(crate::decode_tga(&data).unwrap().pixels, vec![0xffff_0000]);
    }

    #[test]
    fn tga_rle_packet_must_not_cross_scanline() {
        // One run packet of 4 pixels in a 2x2 image crosses
        // the scanline boundary the spec (and our encoder)
        // forbids; other readers resync per row and show a
        // different picture.
        let mut data = tga_header(10, 0, 0, 0, 2, 2, 24, 0x20);
        data.push(0x83);
        data.extend([0, 0, 255]);
        assert!(crate::decode_tga(&data).is_err());
        // Per-row packets decode fine.
        let mut data = tga_header(10, 0, 0, 0, 2, 2, 24, 0x20);
        data.push(0x81);
        data.extend([0, 0, 255]);
        data.push(0x81);
        data.extend([0, 255, 0]);
        assert_eq!(crate::decode_tga(&data).unwrap().pixels.len(), 4);
    }

    #[test]
    fn ico_dib_header_fields_must_agree() {
        // 1x1 32bpp DIB entry; mutate header fields that
        // contradict the bitmap that follows.
        let dib = |mutate: &dyn Fn(&mut Vec<u8>)| -> Vec<u8> {
            let mut d = Vec::new();
            d.extend(40u32.to_le_bytes());
            d.extend(1i32.to_le_bytes());
            d.extend(2i32.to_le_bytes());
            d.extend(1u16.to_le_bytes());
            d.extend(32u16.to_le_bytes());
            d.extend(0u32.to_le_bytes()); // compression
            d.extend(8u32.to_le_bytes()); // image size: xor+mask
            d.extend([0u8; 16]);
            d.extend([0, 0, 255, 255]); // xor pixel
            d.extend([0, 0, 0, 0]); // and mask row
            mutate(&mut d);
            let mut ico = vec![0, 0, 1, 0, 1, 0, 1, 1, 0, 0];
            ico.extend(1u16.to_le_bytes());
            ico.extend(32u16.to_le_bytes());
            ico.extend((d.len() as u32).to_le_bytes());
            ico.extend(22u32.to_le_bytes());
            ico.extend(&d);
            ico
        };
        assert!(crate::decode_ico(&dib(&|_| {})).is_ok(), "seed is valid");
        // colors_used on a truecolor DIB (no palette follows).
        let bad = dib(&|d| d[32..36].copy_from_slice(&7u32.to_le_bytes()));
        assert!(crate::decode_ico(&bad).is_err(), "colors_used");
        // Declared image size disagreeing with xor+mask.
        let bad = dib(&|d| d[20..24].copy_from_slice(&999u32.to_le_bytes()));
        assert!(crate::decode_ico(&bad).is_err(), "image size");
        // Important-colors past the palette size.
        let bad = dib(&|d| d[36..40].copy_from_slice(&3u32.to_le_bytes()));
        assert!(crate::decode_ico(&bad).is_err(), "important colors");
    }

    #[test]
    fn pcx_rle_run_must_not_cross_plane() {
        // 24-bit planar PCX, 2x1: each plane scanline is
        // bpl=2 bytes. One run of 6 fills the whole row
        // buffer across plane boundaries; per-plane readers
        // resync and show different colours.
        let mut data = vec![0u8; 128];
        data[0] = 0x0A;
        data[12] = 72; // hdpi (proof16: zero DPI refused)
        data[14] = 72; // vdpi
        data[1] = 5;
        data[2] = 1;
        data[3] = 8;
        data[8..10].copy_from_slice(&1u16.to_le_bytes()); // xmax
        data[65] = 3;
        data[66..68].copy_from_slice(&2u16.to_le_bytes()); // bpl
        data[68..70].copy_from_slice(&1u16.to_le_bytes());
        let mut crossed = data.clone();
        crossed.extend([0xC6, 200]);
        assert!(crate::decode_pcx(&crossed).is_err());
        // Per-plane runs decode fine.
        let mut ok = data;
        ok.extend([0xC2, 200, 0xC2, 100, 0xC2, 50]);
        let img = crate::decode_pcx(&ok).unwrap();
        assert_eq!(img.pixels, vec![0xffc8_6432, 0xffc8_6432]);
    }

    // ------------------------------------------------ TIFF depth

    type TEntry = (u16, u16, u32, Vec<u8>);

    fn tshorts(values: &[u16]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    fn tlongs(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    fn tifd_bytes(entries: &[TEntry], ifd_offset: usize) -> Vec<u8> {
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

    fn build_tiff7<F: Fn(usize) -> Vec<TEntry>>(make: F, segment: &[u8]) -> Vec<u8> {
        let probe = make(0);
        let segment_at = 8 + tifd_bytes(&probe, 8).len();
        let entries = make(segment_at);
        let mut out = b"II".to_vec();
        out.extend_from_slice(&42u16.to_le_bytes());
        out.extend_from_slice(&8u32.to_le_bytes());
        out.extend(tifd_bytes(&entries, 8));
        assert_eq!(out.len(), segment_at);
        out.extend_from_slice(segment);
        out
    }

    fn rgb_tiff(compression: u16, segment: &[u8]) -> Vec<u8> {
        let declared = segment.len() as u32;
        build_tiff7(
            |seg_at| {
                vec![
                    (256, 4, 1, tlongs(&[2])),
                    (257, 4, 1, tlongs(&[1])),
                    (258, 3, 3, tshorts(&[8, 8, 8])),
                    (259, 3, 1, tshorts(&[compression])),
                    (262, 3, 1, tshorts(&[2])),
                    (273, 4, 1, tlongs(&[seg_at as u32])),
                    (277, 3, 1, tshorts(&[3])),
                    (278, 4, 1, tlongs(&[1])),
                    (279, 4, 1, tlongs(&[declared])),
                    (284, 3, 1, tshorts(&[1])),
                ]
            },
            segment,
        )
    }

    #[test]
    fn tiff_deflate_stream_must_end_at_declared_count() {
        // zlib stream of 10,20,30,40,50,60. Declared trailing
        // bytes, a truncated Adler-32 and a flipped Adler
        // were all accepted: the Deflate arm ignored the
        // exactness every other compression honours.
        let stream: [u8; 14] = [
            0x78, 0x9c, 0xe3, 0x12, 0x91, 0xd3, 0x30, 0xb2, 0x01, 0x00, 0x02, 0x36, 0x00, 0xd3,
        ];
        let ok = rgb_tiff(8, &stream);
        assert_eq!(
            crate::tiff::decode_tiff(&ok).unwrap().pixels,
            vec![0xff0a_141e, 0xff28_323c]
        );
        let mut trailing = stream.to_vec();
        trailing.extend(vec![0xCDu8; 1000]);
        assert!(
            crate::tiff::decode_tiff(&rgb_tiff(8, &trailing)).is_err(),
            "trailing"
        );
        assert!(
            crate::tiff::decode_tiff(&rgb_tiff(8, &stream[..stream.len() - 4])).is_err(),
            "missing Adler"
        );
        let mut flipped = stream;
        flipped[13] ^= 0xff;
        assert!(
            crate::tiff::decode_tiff(&rgb_tiff(8, &flipped)).is_err(),
            "bad Adler"
        );
    }

    #[test]
    fn tiff_jpeg_components_must_match_photometric() {
        // A 3-component colour JPEG inside a 1-sample
        // grayscale TIFF decoded as colour; a CMYK TIFF
        // accepted the same RGB stream with no ink conversion.
        let jpeg = crate::edit::ExportFormat::Jpeg.encode(&Image::new(1, 1, vec![0xffff_0000]));
        let declared = jpeg.len() as u32;
        for (photometric, spp, bits) in [(1u16, 1u16, vec![8u16]), (5, 4, vec![8, 8, 8, 8])] {
            let data = build_tiff7(
                |seg_at| {
                    vec![
                        (256, 4, 1, tlongs(&[1])),
                        (257, 4, 1, tlongs(&[1])),
                        (258, 3, bits.len() as u32, tshorts(&bits)),
                        (259, 3, 1, tshorts(&[7])),
                        (262, 3, 1, tshorts(&[photometric])),
                        (273, 4, 1, tlongs(&[seg_at as u32])),
                        (277, 3, 1, tshorts(&[spp])),
                        (278, 4, 1, tlongs(&[1])),
                        (279, 4, 1, tlongs(&[declared])),
                        (284, 3, 1, tshorts(&[1])),
                    ]
                },
                &jpeg,
            );
            assert!(
                crate::tiff::decode_tiff(&data).is_err(),
                "photometric {photometric} accepted a colour JPEG"
            );
        }
    }

    #[test]
    fn tiff_segment_must_not_overlap_ifd() {
        // Strip offset pointing into the IFD itself: the
        // entry-count byte decoded as the pixel.
        let data = build_tiff7(
            |_seg_at| {
                vec![
                    (256, 4, 1, tlongs(&[1])),
                    (257, 4, 1, tlongs(&[1])),
                    (258, 3, 1, tshorts(&[8])),
                    (259, 3, 1, tshorts(&[1])),
                    (262, 3, 1, tshorts(&[1])),
                    (273, 4, 1, tlongs(&[8])),
                    (277, 3, 1, tshorts(&[1])),
                    (278, 4, 1, tlongs(&[1])),
                    (279, 4, 1, tlongs(&[1])),
                    (284, 3, 1, tshorts(&[1])),
                ]
            },
            &[0x40],
        );
        assert!(crate::tiff::decode_tiff(&data).is_err());
    }

    #[test]
    fn tiff_float_inf_and_undefined_format_refused() {
        // NaN samples are refused; +/-Inf clamped silently to
        // white/black. SampleFormat 4 (undefined) decoded as
        // unsigned by guesswork.
        let mut segment = Vec::new();
        segment.extend(f32::INFINITY.to_le_bytes());
        segment.extend(f32::NEG_INFINITY.to_le_bytes());
        let declared = segment.len() as u32;
        let float_tiff = |format: u16, segment: &[u8], declared: u32| {
            build_tiff7(
                |seg_at| {
                    vec![
                        (256, 4, 1, tlongs(&[2])),
                        (257, 4, 1, tlongs(&[1])),
                        (258, 3, 1, tshorts(&[32])),
                        (259, 3, 1, tshorts(&[1])),
                        (262, 3, 1, tshorts(&[1])),
                        (273, 4, 1, tlongs(&[seg_at as u32])),
                        (277, 3, 1, tshorts(&[1])),
                        (278, 4, 1, tlongs(&[1])),
                        (279, 4, 1, tlongs(&[declared])),
                        (284, 3, 1, tshorts(&[1])),
                        (339, 3, 1, tshorts(&[format])),
                    ]
                },
                segment,
            )
        };
        assert!(
            crate::tiff::decode_tiff(&float_tiff(3, &segment, declared)).is_err(),
            "Inf"
        );
        let ints = [0x40u8, 0, 0, 0];
        assert!(
            crate::tiff::decode_tiff(&float_tiff(4, &ints, 4)).is_err(),
            "undefined format"
        );
    }

    #[test]
    fn tiff_repeated_segment_decoded_once() {
        // Guard: 2000 1x1 tiles sharing one PackBits segment
        // of 600k no-op bytes. Without
        // segment memoisation this rescans the no-ops per
        // tile (~1.2e9 iterations from a 600 KB file).
        let mut segment = vec![0x80u8; 600_000];
        segment.extend([0x00, 0x40]);
        let data = build_tiff7(
            |seg_at| {
                vec![
                    (256, 4, 1, tlongs(&[50])),
                    (257, 4, 1, tlongs(&[40])),
                    (258, 3, 1, tshorts(&[8])),
                    (259, 3, 1, tshorts(&[32773])),
                    (262, 3, 1, tshorts(&[1])),
                    (277, 3, 1, tshorts(&[1])),
                    (284, 3, 1, tshorts(&[1])),
                    (322, 4, 1, tlongs(&[1])),
                    (323, 4, 1, tlongs(&[1])),
                    (324, 4, 2000, tlongs(&vec![seg_at as u32; 2000])),
                    // Proof15: byte counts are required.
                    (325, 4, 2000, tlongs(&vec![600_002u32; 2000])),
                ]
            },
            &segment,
        );
        let img = crate::tiff::decode_tiff(&data).unwrap();
        assert!(img.pixels.iter().all(|&p| p == 0xff40_4040));
    }

    // ------------------------------------------------ TGA alpha / footer, ICO/CUR, PCX, audit

    #[test]
    fn tga_colormap_alpha_is_honoured() {
        // 32-bit colormap entry with alpha 0: the descriptor
        // alpha-bits rule keyed on the 8-bit index depth, so
        // alpha could neither be declared nor read — the
        // entry decoded opaque.
        for descriptor in [0x20u8, 0x28] {
            let mut data = tga_header(1, 1, 1, 32, 1, 1, 8, descriptor);
            data.extend([0, 0, 255, 0]); // BGRA transparent red
            data.push(0);
            assert_eq!(
                crate::decode_tga(&data).unwrap().pixels,
                vec![0x00ff_0000],
                "descriptor {descriptor:#x}"
            );
        }
        // 16-bit colormap entry, bit 15 clear = transparent.
        let mut data = tga_header(1, 1, 1, 16, 1, 1, 8, 0x20);
        data.extend(0x7c00u16.to_le_bytes()); // red, no alpha bit
        data.push(0);
        assert_eq!(crate::decode_tga(&data).unwrap().pixels[0] >> 24, 0);
    }

    #[test]
    fn tga_extension_area_is_exactly_495() {
        // A 1000-byte "extension area" (first u16 = 1000)
        // accounted for 1000 junk bytes under a valid footer;
        // the TGA 2.0 extension area is fixed at 495 bytes.
        let mut data = tga_header(2, 0, 0, 0, 1, 1, 24, 0x20);
        data.extend([0, 0, 255]);
        let ext_at = data.len();
        let mut ext = vec![0xABu8; 1000];
        ext[0..2].copy_from_slice(&1000u16.to_le_bytes());
        data.extend(ext);
        data.extend((ext_at as u32).to_le_bytes());
        data.extend(0u32.to_le_bytes());
        data.extend(b"TRUEVISION-XFILE.\0");
        assert!(crate::decode_tga(&data).is_err());
    }

    #[test]
    fn ico_png_entry_bpp_and_cur_selection() {
        // Directory bpp 7 on a PNG entry was never checked
        // (the dir-vs-DIB check is DIB-only) and fed the
        // largest-entry selection key.
        let png = crate::edit::ExportFormat::Png.encode(&Image::new(1, 1, vec![0xffff_0000]));
        let mut ico = vec![0, 0, 1, 0, 1, 0, 1, 1, 0, 0];
        ico.extend(1u16.to_le_bytes());
        ico.extend(7u16.to_le_bytes()); // bpp 7
        ico.extend((png.len() as u32).to_le_bytes());
        ico.extend(22u32.to_le_bytes());
        ico.extend(&png);
        assert!(crate::decode_ico(&ico).is_err());

        // CUR: the planes/bpp fields are the hotspot, so
        // entry selection must not maximise hotspot-Y as if
        // it were depth. Two 2x2 entries: 32bpp hotspot
        // (0,0) vs 1bpp hotspot (0,1).
        let dib32 = {
            let mut d = Vec::new();
            d.extend(40u32.to_le_bytes());
            d.extend(2i32.to_le_bytes());
            d.extend(4i32.to_le_bytes());
            d.extend(1u16.to_le_bytes());
            d.extend(32u16.to_le_bytes());
            d.extend([0u8; 24]);
            d.extend([0, 0, 255, 255, 0, 0, 255, 255]);
            d.extend([0, 0, 255, 255, 0, 0, 255, 255]);
            d.extend([0u8; 8]);
            d
        };
        let dib1 = {
            let mut d = Vec::new();
            d.extend(40u32.to_le_bytes());
            d.extend(2i32.to_le_bytes());
            d.extend(4i32.to_le_bytes());
            d.extend(1u16.to_le_bytes());
            d.extend(1u16.to_le_bytes());
            d.extend([0u8; 24]);
            d.extend([0, 0, 0, 0, 255, 255, 255, 0]); // palette
            d.extend([0b1100_0000, 0, 0, 0, 0b1100_0000, 0, 0, 0]); // xor
            d.extend([0u8; 8]); // and mask
            d
        };
        let mut cur = vec![0, 0, 2, 0, 2, 0];
        let first_at = 6 + 32;
        for (hot_y, len, at) in [
            (0u16, dib32.len(), first_at),
            (1u16, dib1.len(), first_at + dib32.len()),
        ] {
            cur.extend([2, 2, 0, 0]);
            cur.extend(0u16.to_le_bytes()); // hotspot x
            cur.extend(hot_y.to_le_bytes());
            cur.extend((len as u32).to_le_bytes());
            cur.extend((at as u32).to_le_bytes());
        }
        cur.extend(&dib32);
        cur.extend(&dib1);
        let img = crate::decode_ico(&cur).unwrap();
        assert_eq!(img.pixels[0], 0xffff_0000, "32bpp entry must win");
    }

    #[test]
    fn pcx_version_and_palette_info_must_agree() {
        // Version 0 predates 24-bit planar PCX; palette-info
        // 0 is undefined. Both decoded as colour anyway.
        let pcx = |version: u8, palette_info: u16| -> Vec<u8> {
            let mut data = vec![0u8; 128];
            data[0] = 0x0A;
            data[12] = 72; // hdpi (proof16: zero DPI refused)
            data[14] = 72; // vdpi
            data[1] = version;
            data[2] = 1;
            data[3] = 8;
            data[8..10].copy_from_slice(&1u16.to_le_bytes());
            data[65] = 3;
            data[66..68].copy_from_slice(&2u16.to_le_bytes());
            data[68..70].copy_from_slice(&palette_info.to_le_bytes());
            data.extend([0xC2, 200, 0xC2, 100, 0xC2, 50]);
            data
        };
        assert!(crate::decode_pcx(&pcx(5, 1)).is_ok(), "seed is valid");
        assert!(crate::decode_pcx(&pcx(0, 1)).is_err(), "version 0 planar");
        assert!(crate::decode_pcx(&pcx(5, 0)).is_err(), "palette info 0");
    }

    #[test]
    fn audit_agrees_with_decoder_on_sample_errors() {
        // Audit reported clean on files the decoder refuses:
        // QOI index-to-transparent in a 3-channel stream,
        // PAM sample past MAXVAL, PFM NaN sample.
        let mut qoi = b"qoif".to_vec();
        qoi.extend(1u32.to_be_bytes());
        qoi.extend(1u32.to_be_bytes());
        qoi.extend([3, 0, 0x00]);
        qoi.extend([0, 0, 0, 0, 0, 0, 0, 1]);
        assert!(crate::decode_qoi(&qoi).is_err());
        assert!(crate::audit_image(&qoi).has_errors(), "qoi audit");

        let mut pam =
            b"P7\nWIDTH 1\nHEIGHT 1\nDEPTH 1\nMAXVAL 100\nTUPLTYPE GRAYSCALE\nENDHDR\n".to_vec();
        pam.push(200);
        assert!(crate::decode_pam(&pam).is_err());
        assert!(crate::audit_image(&pam).has_errors(), "pam audit");

        let mut pfm = b"Pf\n1 1\n-1.0\n".to_vec();
        pfm.extend(f32::NAN.to_le_bytes());
        assert!(crate::decode_pfm(&pfm).is_err());
        assert!(crate::audit_image(&pfm).has_errors(), "pfm audit");
    }

    // ------------------------------------------------ batch 4: metadata/agent hunters

    fn contains7(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    fn perms7() -> crate::AgentPermissions {
        crate::AgentPermissions {
            can_read: true,
            can_read_exif: true,
            can_read_location: false,
            can_control: true,
            require_confirmation: true,
        }
    }

    fn jpeg_seg7(marker: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0xFF, marker];
        out.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn jpeg7(extra: Vec<u8>) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        out.extend(extra);
        // Proof15: strip/embed require defined tables.
        out.extend(jpeg_seg7(0xDB, &{
            let mut b = vec![0u8];
            b.extend([16u8; 64]);
            b
        }));
        out.extend(jpeg_seg7(0xC4, &{
            let mut b = vec![0u8, 1];
            b.extend([0u8; 15]);
            b.push(0);
            b
        }));
        out.extend(jpeg_seg7(0xC4, &{
            let mut b = vec![0x10u8, 1];
            b.extend([0u8; 15]);
            b.push(0);
            b
        }));
        out.extend(jpeg_seg7(0xC0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0]));
        out.extend(jpeg_seg7(0xDA, &[1, 1, 0, 0, 63, 0]));
        out.extend_from_slice(&[0x11, 0x22, 0xFF, 0xD9]);
        out
    }

    fn png_chunk7(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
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

    fn png7(extra: Vec<u8>) -> Vec<u8> {
        let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
        out.extend(png_chunk7(
            b"IHDR",
            &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0],
        ));
        out.extend(extra);
        out.extend(png_chunk7(b"IDAT", PNG_IDAT_1PX));
        out.extend(png_chunk7(b"IEND", &[]));
        out
    }

    fn webp_chunk7(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = kind.to_vec();
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(0);
        }
        out
    }

    fn webp7(chunks: Vec<u8>) -> Vec<u8> {
        let mut out = b"RIFF".to_vec();
        out.extend_from_slice(&((4 + chunks.len()) as u32).to_le_bytes());
        out.extend_from_slice(b"WEBP");
        out.extend(chunks);
        out
    }

    fn vp8x7(flags: u8) -> Vec<u8> {
        let mut data = vec![flags, 0, 0, 0];
        data.extend_from_slice(&[0; 6]);
        webp_chunk7(b"VP8X", &data)
    }

    fn stored_zlib7(raw: &[u8]) -> Vec<u8> {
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

    fn altitude_tiff7() -> Vec<u8> {
        let mut t = Vec::new();
        let u16le = |v: &mut Vec<u8>, x: u16| v.extend_from_slice(&x.to_le_bytes());
        let u32le = |v: &mut Vec<u8>, x: u32| v.extend_from_slice(&x.to_le_bytes());
        t.extend_from_slice(b"II");
        u16le(&mut t, 42);
        u32le(&mut t, 8);
        u16le(&mut t, 1);
        u16le(&mut t, 0x8825);
        u16le(&mut t, 4);
        u32le(&mut t, 1);
        u32le(&mut t, 26);
        u32le(&mut t, 0);
        assert_eq!(t.len(), 26);
        u16le(&mut t, 2);
        u16le(&mut t, 5); // GPSAltitudeRef, byte, 0
        u16le(&mut t, 1);
        u32le(&mut t, 1);
        u32le(&mut t, 0);
        u16le(&mut t, 6); // GPSAltitude, rational at 56
        u16le(&mut t, 5);
        u32le(&mut t, 1);
        u32le(&mut t, 56);
        u32le(&mut t, 0);
        assert_eq!(t.len(), 56);
        u32le(&mut t, 1600);
        u32le(&mut t, 1);
        t
    }

    #[test]
    fn gps_altitude_withheld_without_location_grant() {
        let tiff = altitude_tiff7();
        let mut jpeg = vec![0xFF, 0xD8];
        let mut payload = b"Exif\0\0".to_vec();
        payload.extend_from_slice(&tiff);
        jpeg.extend(jpeg_seg7(0xE1, &payload));
        jpeg.extend_from_slice(&[
            0xFF, 0xDB, 0, 67, 0, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 0xFF, 0xC4, 0, 20, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0xFF, 0xC4, 0, 20, 0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF,
            0xC0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0, 0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 63, 0, 0x11,
            0xFF, 0xD9,
        ]);
        let dir = temp_dir("altitude");
        let photo = dir.join("alt.jpg");
        std::fs::write(&photo, &jpeg).unwrap();
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![photo], 0), perms7());
        let report = api.read_exif(None, 1).unwrap();
        assert!(
            report
                .fields
                .iter()
                .all(|(l, _)| l != "Altitude" && l != "GPS"),
            "altitude leaked: {:?}",
            report.fields
        );
        assert!(report.location_withheld);
        api.permissions.can_read_location = true;
        let report = api.read_exif(None, 2).unwrap();
        assert!(report
            .fields
            .iter()
            .any(|(l, v)| l == "Altitude" && v == "1600 m"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn strip_jpeg_coding_segments_have_exact_lengths() {
        assert!(crate::metadata::strip_metadata(&jpeg7(vec![]), false).is_ok());
        let secret = b"GPS=secret";
        let mut variants: Vec<Vec<u8>> = Vec::new();
        // SOS payload longer than Ns defines.
        let mut v = vec![0xFF, 0xD8];
        v.extend(jpeg_seg7(0xC0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0]));
        let mut sos = vec![1, 1, 0, 0, 63, 0];
        sos.extend_from_slice(secret);
        v.extend(jpeg_seg7(0xDA, &sos));
        v.extend_from_slice(&[0x11, 0x22, 0xFF, 0xD9]);
        variants.push(v);
        // SOF payload longer than component count defines.
        let mut sof = vec![8, 0, 1, 0, 1, 1, 1, 0x11, 0];
        sof.extend_from_slice(secret);
        let mut v = vec![0xFF, 0xD8];
        v.extend(jpeg_seg7(0xC0, &sof));
        v.extend(jpeg_seg7(0xDA, &[1, 1, 0, 0, 63, 0]));
        v.extend_from_slice(&[0x11, 0x22, 0xFF, 0xD9]);
        variants.push(v);
        // DQT table + tail; DHT table + tail; reserved JPG;
        // DAC with undefined conditioning bytes.
        let mut dqt = vec![0u8];
        dqt.extend([16u8; 64]);
        dqt.extend_from_slice(secret);
        variants.push(jpeg7(jpeg_seg7(0xDB, &dqt)));
        let mut dht = vec![0u8, 0, 1];
        dht.extend([0u8; 14]);
        dht.push(0); // one symbol
        dht.extend_from_slice(secret);
        variants.push(jpeg7(jpeg_seg7(0xC4, &dht)));
        variants.push(jpeg7(jpeg_seg7(0xC8, secret)));
        variants.push(jpeg7(jpeg_seg7(0xCC, secret)));
        for (i, jpg) in variants.iter().enumerate() {
            assert!(
                crate::metadata::strip_metadata(jpg, false).is_err(),
                "variant {i} stripped clean"
            );
        }
    }

    #[test]
    fn png_idat_and_fdat_zlib_tail_rejected() {
        assert!(crate::metadata::strip_metadata(&png7(vec![]), false).is_ok());
        let mut idat = PNG_IDAT_1PX.to_vec();
        idat.extend_from_slice(b"GPS=secret");
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend(png_chunk7(
            b"IHDR",
            &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0],
        ));
        png.extend(png_chunk7(b"IDAT", &idat));
        png.extend(png_chunk7(b"IEND", &[]));
        assert!(
            crate::metadata::strip_metadata(&png, false).is_err(),
            "IDAT tail"
        );
        let meta = crate::XmpMetadata {
            title: Some("New".into()),
            ..Default::default()
        };
        assert!(
            crate::metadata::embed_xmp(&png, &meta).is_err(),
            "embed IDAT tail"
        );
        // APNG fdAT carries the same zlib stream shape.
        let fctl = |seq: u32| {
            let mut d = vec![0u8; 26];
            d[0..4].copy_from_slice(&seq.to_be_bytes());
            d[4..8].copy_from_slice(&1u32.to_be_bytes());
            d[8..12].copy_from_slice(&1u32.to_be_bytes());
            png_chunk7(b"fcTL", &d)
        };
        let mut apng = vec![137, 80, 78, 71, 13, 10, 26, 10];
        apng.extend(png_chunk7(
            b"IHDR",
            &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0],
        ));
        apng.extend(png_chunk7(b"acTL", &[0, 0, 0, 2, 0, 0, 0, 0]));
        apng.extend(fctl(0));
        apng.extend(png_chunk7(b"IDAT", PNG_IDAT_1PX));
        apng.extend(fctl(1));
        let mut fdat = 2u32.to_be_bytes().to_vec();
        fdat.extend_from_slice(&idat);
        apng.extend(png_chunk7(b"fdAT", &fdat));
        apng.extend(png_chunk7(b"IEND", &[]));
        assert!(
            crate::metadata::strip_metadata(&apng, false).is_err(),
            "fdAT tail"
        );
    }

    #[test]
    fn embed_xmp_removes_noncanonical_old_carriers() {
        let meta = crate::XmpMetadata {
            title: Some("New".into()),
            ..Default::default()
        };
        // WebP ANMF subchunk XMP.
        let mut anmf = vec![0u8; 16];
        anmf.extend(webp_chunk7(b"XMP ", b"old-secret"));
        anmf.extend(webp_chunk7(
            b"VP8 ",
            &[0x30, 0, 0, 0x9D, 1, 0x2A, 1, 0, 1, 0, 0],
        ));
        let mut chunks = vp8x7(0b0000_0010);
        chunks.extend(webp_chunk7(b"ANIM", &[0; 6]));
        chunks.extend(webp_chunk7(b"ANMF", &anmf));
        let (out, report) = crate::metadata::embed_xmp(&webp7(chunks), &meta).unwrap();
        assert!(!contains7(&out, b"old-secret"), "ANMF XMP survived embed");
        assert!(report.replaced_existing);
        // JPEG APP13 Photoshop IRB resource 0x0424 (XMP).
        let mut irb = b"8BIM".to_vec();
        irb.extend_from_slice(&0x0424u16.to_be_bytes());
        irb.extend_from_slice(&[0, 0]); // empty Pascal name + pad
        irb.extend_from_slice(&10u32.to_be_bytes());
        irb.extend_from_slice(b"old-secret");
        let mut app13 = b"Photoshop 3.0\0".to_vec();
        app13.extend_from_slice(&irb);
        let (out, report) =
            crate::metadata::embed_xmp(&jpeg7(jpeg_seg7(0xED, &app13)), &meta).unwrap();
        assert!(!contains7(&out, b"old-secret"), "IRB XMP survived embed");
        assert!(report.replaced_existing);
        // PNG tEXt XMP keyword.
        let png = png7(png_chunk7(b"tEXt", b"XML:com.adobe.xmp\0old-secret"));
        let (out, report) = crate::metadata::embed_xmp(&png, &meta).unwrap();
        assert!(!contains7(&out, b"old-secret"), "tEXt XMP survived embed");
        assert!(report.replaced_existing);
    }

    #[test]
    fn webp_metadata_readers_reject_trailing_accounting() {
        let packet = crate::metadata::build_xmp_packet(&crate::XmpMetadata {
            title: Some("Titled".into()),
            ..Default::default()
        })
        .unwrap();
        let mut chunks = vp8x7(0x04);
        chunks.extend(webp_chunk7(
            b"VP8 ",
            &[0x30, 0, 0, 0x9D, 1, 0x2A, 1, 0, 1, 0, 0],
        ));
        chunks.extend(webp_chunk7(b"XMP ", packet.as_bytes()));
        let good = webp7(chunks);
        assert_eq!(crate::xmp_metadata(&good).title.as_deref(), Some("Titled"));
        let mut junk = good.clone();
        junk.extend_from_slice(b"junk");
        assert!(crate::xmp_metadata(&junk).title.is_none(), "past RIFF");
        let mut partial = good.clone();
        partial.extend_from_slice(b"junk");
        let size = (partial.len() - 8) as u32;
        partial[4..8].copy_from_slice(&size.to_le_bytes());
        assert!(
            crate::xmp_metadata(&partial).title.is_none(),
            "partial chunk"
        );
        let mut over = good.clone();
        let size = u32::from_le_bytes(over[4..8].try_into().unwrap()) + 1000;
        over[4..8].copy_from_slice(&size.to_le_bytes());
        assert!(crate::xmp_metadata(&over).title.is_none(), "RIFF past EOF");
        // EXIF reader, same accounting.
        let mut chunks = vp8x7(0x08);
        chunks.extend(webp_chunk7(
            b"VP8 ",
            &[0x30, 0, 0, 0x9D, 1, 0x2A, 1, 0, 1, 0, 0],
        ));
        chunks.extend(webp_chunk7(b"EXIF", &altitude_tiff7()));
        let good = webp7(chunks);
        assert!(crate::parse_exif_fields(&good)
            .iter()
            .any(|(l, _)| l == "Altitude"));
        let mut junk = good;
        junk.extend_from_slice(b"junk");
        assert!(crate::parse_exif_fields(&junk)
            .iter()
            .all(|(l, _)| l != "Altitude"));
        // ICC reader, same accounting.
        let mut profile = vec![0u8; 132];
        profile[0..4].copy_from_slice(&132u32.to_be_bytes());
        profile[12..16].copy_from_slice(b"mntr");
        profile[16..20].copy_from_slice(b"RGB ");
        profile[20..24].copy_from_slice(b"XYZ ");
        profile[36..40].copy_from_slice(b"acsp");
        let mut chunks = vp8x7(0x20);
        chunks.extend(webp_chunk7(b"ICCP", &profile));
        chunks.extend(webp_chunk7(
            b"VP8 ",
            &[0x30, 0, 0, 0x9D, 1, 0x2A, 1, 0, 1, 0, 0],
        ));
        let good = webp7(chunks);
        assert!(crate::color::extract_icc(&good).is_some());
        let mut junk = good;
        junk.extend_from_slice(b"junk");
        assert!(crate::color::extract_icc(&junk).is_none());
    }

    #[test]
    fn icc_late_duplicate_and_declared_tail() {
        let profile = |fill: u8| {
            let mut p = vec![fill; 132];
            p[0..4].copy_from_slice(&132u32.to_be_bytes());
            p[12..16].copy_from_slice(b"mntr");
            p[16..20].copy_from_slice(b"RGB ");
            p[20..24].copy_from_slice(b"XYZ ");
            p[36..40].copy_from_slice(b"acsp");
            p[128..132].copy_from_slice(&0u32.to_be_bytes());
            p
        };
        let app2 = |p: &[u8]| {
            let mut payload = b"ICC_PROFILE\0".to_vec();
            payload.extend_from_slice(&[1, 1]);
            payload.extend_from_slice(p);
            jpeg_seg7(0xE2, &payload)
        };
        // Second profile after SOS, and after EOI.
        let mut jpg = vec![0xFF, 0xD8];
        jpg.extend(app2(&profile(1)));
        jpg.extend(jpeg_seg7(0xC0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0]));
        jpg.extend(jpeg_seg7(0xDA, &[1, 1, 0, 0, 63, 0]));
        jpg.extend_from_slice(&[0x11, 0x22]);
        jpg.extend(app2(&profile(2)));
        jpg.extend_from_slice(&[0xFF, 0xD9]);
        assert!(crate::color::extract_icc(&jpg).is_none(), "ICC after SOS");
        let mut jpg = jpeg7(app2(&profile(1)));
        jpg.extend(app2(&profile(2)));
        assert!(crate::color::extract_icc(&jpg).is_none(), "ICC after EOI");
        // PNG: iCCP after IDAT, and sRGB after IDAT.
        let iccp = |p: &[u8]| {
            let mut d = b"prof\0".to_vec();
            d.push(0);
            d.extend(stored_zlib7(p));
            png_chunk7(b"iCCP", &d)
        };
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend(png_chunk7(
            b"IHDR",
            &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0],
        ));
        png.extend(iccp(&profile(1)));
        png.extend(png_chunk7(b"IDAT", PNG_IDAT_1PX));
        png.extend(iccp(&profile(2)));
        png.extend(png_chunk7(b"IEND", &[]));
        assert!(crate::color::extract_icc(&png).is_none(), "iCCP after IDAT");
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend(png_chunk7(
            b"IHDR",
            &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0],
        ));
        png.extend(iccp(&profile(1)));
        png.extend(png_chunk7(b"IDAT", PNG_IDAT_1PX));
        png.extend(png_chunk7(b"sRGB", &[0]));
        png.extend(png_chunk7(b"IEND", &[]));
        assert!(crate::color::extract_icc(&png).is_none(), "sRGB after IDAT");
        // Bytes past the profile's declared size are not ICC.
        let mut tailed = profile(1);
        tailed.extend_from_slice(b"GPS=secret");
        let png = png7(iccp(&tailed));
        assert!(crate::color::extract_icc(&png).is_none(), "declared tail");
        match crate::metadata::strip_metadata(&png, false) {
            Ok((clean, _)) => assert!(!contains7(&clean, b"GPS=secret"), "strip kept ICC tail"),
            Err(_) => {}
        }
    }

    #[test]
    fn xmp_text_content_is_not_a_property() {
        let m = crate::parse_xmp(
            "<x:xmpmeta><dc:description><rdf:Alt><rdf:li xml:lang=\"x-default\">She wrote xmp:Rating=\"5\" and xmp:Label=\"Red\" on it</rdf:li></rdf:Alt></dc:description></x:xmpmeta>",
        );
        assert_eq!(m.rating, None);
        assert_eq!(m.label, None);
        let m = crate::parse_xmp(
            "<x:xmpmeta><dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">First</rdf:li><rdf:li xml:lang=\"x-default\">Second</rdf:li></rdf:Alt></dc:title></x:xmpmeta>",
        );
        assert_eq!(m.title, None, "duplicate x-default is ambiguous");
    }

    #[test]
    fn tiff_iptc_dual_source_is_ambiguous() {
        let iim = |headline: &[u8]| {
            let mut d = vec![0x1C, 2, 5];
            d.extend_from_slice(&(headline.len() as u16).to_be_bytes());
            d.extend_from_slice(headline);
            d
        };
        let irb = |headline: &[u8]| {
            let block = iim(headline);
            let mut d = b"8BIM".to_vec();
            d.extend_from_slice(&0x0404u16.to_be_bytes());
            d.extend_from_slice(&[0, 0]);
            d.extend_from_slice(&(block.len() as u32).to_be_bytes());
            d.extend_from_slice(&block);
            if block.len() % 2 == 1 {
                d.push(0);
            }
            d
        };
        let tiff = |entries: Vec<(u16, u16, u32, Vec<u8>)>| {
            // Header + IFD at 8; external values after the IFD.
            let ifd_len = 2 + entries.len() * 12 + 4;
            let mut out = b"II".to_vec();
            out.extend_from_slice(&42u16.to_le_bytes());
            out.extend_from_slice(&8u32.to_le_bytes());
            out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
            let mut external = Vec::new();
            for (tag, ty, count, value) in &entries {
                out.extend_from_slice(&tag.to_le_bytes());
                out.extend_from_slice(&ty.to_le_bytes());
                out.extend_from_slice(&count.to_le_bytes());
                if value.len() <= 4 {
                    let mut field = value.clone();
                    field.resize(4, 0);
                    out.extend_from_slice(&field);
                } else {
                    out.extend_from_slice(&((8 + ifd_len + external.len()) as u32).to_le_bytes());
                    external.extend_from_slice(value);
                    if external.len() % 2 == 1 {
                        external.push(0);
                    }
                }
            }
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend(external);
            out
        };
        // 33723 is LONG units: pad IIM to a multiple of 4.
        let mut first = iim(b"First!!");
        first.resize(12, 0);
        let both = tiff(vec![
            (33723, 4, 3, first.clone()),
            (34377, 7, irb(b"Second").len() as u32, irb(b"Second")),
        ]);
        assert!(crate::iptc_metadata(&both).is_empty(), "dual IPTC sources");
        let dup = tiff(vec![
            (33723, 4, 3, first.clone()),
            (33723, 4, 3, first),
            (34377, 7, irb(b"Second").len() as u32, irb(b"Second")),
        ]);
        assert!(
            crate::iptc_metadata(&dup).is_empty(),
            "duplicate 33723 + IRB"
        );
    }

    #[test]
    fn strip_anmf_removed_report_is_bounded_and_sanitized() {
        let mut anmf = vec![0u8; 16];
        for i in 0..2000u32 {
            let kind = [
                b'A' + (i % 26) as u8,
                b'A' + ((i / 26) % 26) as u8,
                b'A' + ((i / 676) % 26) as u8,
                b'Z',
            ];
            anmf.extend(webp_chunk7(&kind, &[]));
        }
        anmf.extend(webp_chunk7(&[b'A', b'\n', b'B', b'C'], &[]));
        anmf.extend(webp_chunk7(
            b"VP8 ",
            &[0x30, 0, 0, 0x9D, 1, 0x2A, 1, 0, 1, 0, 0],
        ));
        let mut chunks = vp8x7(0b0000_0010);
        chunks.extend(webp_chunk7(b"ANIM", &[0; 6]));
        chunks.extend(webp_chunk7(b"ANMF", &anmf));
        let (_, report) = crate::metadata::strip_metadata(&webp7(chunks), false).unwrap();
        assert!(
            report.removed.len() <= 8,
            "removed: {}",
            report.removed.len()
        );
        assert!(report.removed.iter().all(|r| !r.contains('\n')));
    }

    #[test]
    fn strip_embed_reject_ambiguous_containers() {
        let meta = crate::XmpMetadata {
            title: Some("New".into()),
            ..Default::default()
        };
        // Duplicate IHDR.
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend(png_chunk7(
            b"IHDR",
            &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0],
        ));
        png.extend(png_chunk7(
            b"IHDR",
            &[0, 0, 0x27, 0x0F, 0, 0, 0x27, 0x0F, 8, 2, 0, 0, 0],
        ));
        png.extend(png_chunk7(b"IDAT", PNG_IDAT_1PX));
        png.extend(png_chunk7(b"IEND", &[]));
        assert!(
            crate::metadata::strip_metadata(&png, false).is_err(),
            "dup IHDR strip"
        );
        assert!(
            crate::metadata::embed_xmp(&png, &meta).is_err(),
            "dup IHDR embed"
        );
        // Duplicate SOF; SOS before SOF.
        let mut jpg = vec![0xFF, 0xD8];
        jpg.extend(jpeg_seg7(0xC0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0]));
        jpg.extend(jpeg_seg7(0xC0, &[8, 0, 100, 0, 100, 1, 1, 0x11, 0]));
        jpg.extend(jpeg_seg7(0xDA, &[1, 1, 0, 0, 63, 0]));
        jpg.extend_from_slice(&[0x11, 0x22, 0xFF, 0xD9]);
        assert!(
            crate::metadata::strip_metadata(&jpg, false).is_err(),
            "dup SOF strip"
        );
        assert!(
            crate::metadata::embed_xmp(&jpg, &meta).is_err(),
            "dup SOF embed"
        );
        let mut jpg = vec![0xFF, 0xD8];
        jpg.extend(jpeg_seg7(0xDA, &[1, 1, 0, 0, 63, 0]));
        jpg.extend_from_slice(&[0x11, 0x22]);
        jpg.extend(jpeg_seg7(0xC0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0]));
        jpg.extend_from_slice(&[0xFF, 0xD9]);
        assert!(
            crate::metadata::strip_metadata(&jpg, false).is_err(),
            "SOS first strip"
        );
        assert!(
            crate::metadata::embed_xmp(&jpg, &meta).is_err(),
            "SOS first embed"
        );
        // WebP RIFF size past EOF; ANMF with no frame image.
        let mut chunks = vp8x7(0);
        chunks.extend(webp_chunk7(
            b"VP8 ",
            &[0x30, 0, 0, 0x9D, 1, 0x2A, 1, 0, 1, 0, 0],
        ));
        let mut webp = webp7(chunks);
        let size = u32::from_le_bytes(webp[4..8].try_into().unwrap()) + 1000;
        webp[4..8].copy_from_slice(&size.to_le_bytes());
        assert!(
            crate::metadata::strip_metadata(&webp, false).is_err(),
            "RIFF past EOF"
        );
        let mut chunks = vp8x7(0b0000_0010);
        chunks.extend(webp_chunk7(b"ANIM", &[0; 6]));
        chunks.extend(webp_chunk7(b"ANMF", &[0; 16]));
        assert!(
            crate::metadata::strip_metadata(&webp7(chunks.clone()), false).is_err(),
            "ANMF no image strip"
        );
        assert!(
            crate::metadata::embed_xmp(&webp7(chunks), &meta).is_err(),
            "ANMF no image embed"
        );
    }

    #[test]
    fn rename_image_updates_library_curation() {
        let dir = temp_dir("rename-library");
        let photo = dir.join("a.png");
        std::fs::write(
            &photo,
            crate::ExportFormat::Png.encode(&Image::new(1, 1, vec![0xffff_0000])),
        )
        .unwrap();
        std::fs::write(
            dir.join(".crabby-library"),
            format!("crabby-library 1\nphoto\t{}\t1\t5\n", photo.display()),
        )
        .unwrap();
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![photo], 0), perms7());
        let (_, new) = api.rename_image(0, "b.png", true, 1).unwrap();
        let text = std::fs::read_to_string(dir.join(".crabby-library")).unwrap();
        assert!(text.contains(&new.display().to_string()), "{text}");
        assert!(!text.contains("a.png"), "{text}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn filter_label_internal_whitespace_agrees_everywhere() {
        let dir = temp_dir("filter-label");
        let photo = dir.join("a.png");
        std::fs::write(
            &photo,
            crate::ExportFormat::Png.encode(&Image::new(2, 2, vec![0xffff_0000; 4])),
        )
        .unwrap();
        std::fs::write(
            dir.join("a.png.crabbyedit"),
            "crabby-edit 1\nfilter Gaussian  Blur\n",
        )
        .unwrap();
        assert!(crate::tools::load_for_export(&photo).is_ok());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn agent_copies_named_by_content_not_extension() {
        let dir = temp_dir("copy-ext");
        let photo = dir.join("a.png");
        std::fs::write(&photo, jpeg7(vec![])).unwrap();
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![photo], 0), perms7());
        let out = api.strip_metadata_copy(Some(0), false, true, 1).unwrap();
        assert_eq!(out.path.extension().unwrap(), "jpg", "{:?}", out.path);
        let meta = crate::XmpMetadata {
            title: Some("New".into()),
            ..Default::default()
        };
        let out = api.write_metadata_copy(Some(0), &meta, true, 2).unwrap();
        assert_eq!(out.path.extension().unwrap(), "jpg", "{:?}", out.path);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn folder_albums_do_not_merge_same_basename() {
        let mut lib = crate::PhotoLibrary::new();
        lib.insert(crate::PhotoEntry::new(PathBuf::from("/a/Coast/x.jpg"), 0));
        lib.insert(crate::PhotoEntry::new(PathBuf::from("/b/Coast/y.jpg"), 0));
        let folders: Vec<_> = lib
            .albums()
            .into_iter()
            .filter(|a| a.kind == crate::AlbumKind::Folder)
            .collect();
        assert_eq!(folders.len(), 2, "{folders:?}");
        assert_ne!(folders[0].name, folders[1].name);
        assert!(folders.iter().all(|a| a.photo_ids.len() == 1));
    }

    #[test]
    fn library_sidecar_path_spelling_matches() {
        let mut lib = crate::PhotoLibrary::new();
        let id = lib.insert(crate::PhotoEntry::new(
            PathBuf::from("/pics/sub/../a.jpg"),
            0,
        ));
        let applied = lib
            .apply_sidecar_checked("crabby-library 1\nphoto\t/pics/a.jpg\t1\t5\n")
            .unwrap();
        assert_eq!(applied, 1);
        assert!(lib.get(id).unwrap().favorite);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_prefs_save_writes_through() {
        let dir = temp_dir("prefs-link");
        let target = dir.join("real-prefs.txt");
        std::fs::write(&target, "theme=dark\n").unwrap();
        let link = dir.join("prefs.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        crate::safeio::write_prefs_atomic(&link, "theme=light\n").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "theme=light\n");
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn edit_sidecar_round_trips_exact_values() {
        let mut stack = crate::EditStack::default();
        stack.adj.brightness = 0.00004;
        stack.crop.x = 0.000004;
        stack.crop.w = 0.999996;
        stack.straighten_deg = 0.0004;
        stack.adj.hue_degrees = 0.0004;
        let back = crate::EditStack::from_sidecar(&stack.to_sidecar()).unwrap();
        assert_eq!(back, stack.clamped());
    }

    #[test]
    fn prefix_reads_report_truncation() {
        // Metadata past the 2 MiB prefix read as "no GPS /
        // no metadata" with no truncation signal.
        let dir = temp_dir("prefix");
        let photo = dir.join("big.jpg");
        let mut jpeg = vec![0xFF, 0xD8];
        for _ in 0..33 {
            jpeg.extend(jpeg_seg7(0xE2, &vec![0u8; 65533]));
        }
        let mut payload = b"Exif\0\0".to_vec();
        payload.extend_from_slice(&altitude_tiff7());
        jpeg.extend(jpeg_seg7(0xE1, &payload));
        jpeg.extend_from_slice(&[0xFF, 0xD9]);
        std::fs::write(&photo, &jpeg).unwrap();
        let mut api = crate::AgentApi::new(crate::Gallery::new(vec![photo], 0), perms7());
        let report = api.read_exif(None, 1).unwrap();
        assert!(report.prefix_truncated);
        let report = api.read_metadata(None, 2).unwrap();
        assert!(report.prefix_truncated);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn library_checked_writer_refuses_truncation() {
        let mut lib = crate::PhotoLibrary::new();
        for i in 0..5000 {
            let id = lib.insert(crate::PhotoEntry::new(
                PathBuf::from(format!("/pics/{}/i{i}.jpg", "a".repeat(900))),
                0,
            ));
            lib.set_favorite(id, true);
        }
        assert!(lib.to_sidecar_checked().is_err());
        // Small library still serializes checked.
        let mut lib = crate::PhotoLibrary::new();
        let id = lib.insert(crate::PhotoEntry::new(PathBuf::from("/pics/a.jpg"), 0));
        lib.set_favorite(id, true);
        assert!(lib.to_sidecar_checked().unwrap().contains("a.jpg"));
    }

    #[test]
    fn checked_tools_refuse_silent_truncation() {
        let entries: Vec<(String, Image)> = (0..800)
            .map(|i| (format!("p{i}.jpg"), Image::new(1, 1, vec![0xff00_0000])))
            .collect();
        assert!(crate::tools::contact_sheet_checked(&entries, 8).is_err());
        let facts: Vec<crate::PhotoFacts> = (0..2002)
            .map(|i| crate::PhotoFacts {
                index: i,
                name: format!("p{i}.jpg"),
                width: 100,
                height: 100,
                bytes: 1000 + i as u64,
                exact_hash: i as u64 + 1,
                dhash: i as u64,
                ahash: i as u64,
                sharpness: 1.0,
                entropy_bits: 5.0,
                mean_rgb: [0.5, 0.5, 0.5],
            })
            .collect();
        assert!(crate::tools::find_duplicate_groups_checked(&facts, 0).is_err());
    }
}
