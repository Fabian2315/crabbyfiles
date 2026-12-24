//! Animated image playback model: one format-neutral animation
//! (composited frames + per-frame delays + loop count) over the
//! render crate's GIF and WebP animation decoders, plus a pure
//! playback state machine the chrome drives with elapsed time.
//!
//! Before this module the viewer special-cased GIF in `main.rs`
//! and animated WebP files silently showed only their first
//! frame (the still `decode_image` path), even though
//! `render::webp::decode_webp_animation` already composited
//! every frame. Loop counts were also ignored: every GIF looped
//! forever regardless of its NETSCAPE2.0 count.
//!
//! Loop semantics, normalised across formats:
//! - `loop_count: None` loops forever (GIF NETSCAPE2.0 count 0,
//!   WebP ANIM count 0).
//! - `Some(1)` plays once. That includes a GIF with no looping
//!   extension at all, which per spec plays once (browsers do
//!   the same); the old viewer looped those forever.
//! - `Some(n)` plays `n` times in total, then holds the last
//!   frame (`Player::finished`).
//!
//! APNG (PNG 3rd-ed. / APNG spec: `acTL`/`fcTL`/`fdAT`) is
//! decoded here rather than in render: each frame's image data
//! is rebuilt into a standalone PNG (frame-sized IHDR + the
//! file's PLTE/tRNS and other pre-IDAT chunks) and run through
//! render's PNG decoder, then composited onto the canvas with
//! the frame's dispose (none/background/previous) and blend
//! (source/over) ops. A default image that precedes the first
//! `fcTL` is not part of the animation, per spec. `num_plays`
//! 0 loops forever; delays are `delay_num/delay_den` seconds
//! with a zero denominator read as 100.
//!
//! Honest limits: frames are fully composited in memory (no
//! streaming; APNG is capped at 10,000 frames and 128 M
//! composited pixels, beyond which the still default image
//! shows), and frame delays below 20 ms are clamped to 20 ms
//! (the viewer's long-standing floor; browsers clamp tiny GIF
//! delays harder, to 100 ms).

use render::gif::decode_gif_animation;
use render::image::decode_png;
use render::webp::decode_webp_animation;
use render::Image;

/// Minimum displayed frame duration, milliseconds.
pub const MIN_FRAME_MS: u32 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnimKind {
    Gif,
    WebP,
    Apng,
}

impl AnimKind {
    pub fn label(self) -> &'static str {
        match self {
            AnimKind::Gif => "GIF",
            AnimKind::WebP => "WebP",
            AnimKind::Apng => "APNG",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AnimFrame {
    pub image: Image,
    /// Authored display duration in milliseconds.
    pub delay_ms: u32,
}

impl AnimFrame {
    /// Duration actually shown (see module docs for the floor).
    pub fn effective_delay_ms(&self) -> u32 {
        self.delay_ms.max(MIN_FRAME_MS)
    }
}

#[derive(Debug, Clone)]
pub struct Animation {
    pub kind: AnimKind,
    pub width: u32,
    pub height: u32,
    pub frames: Vec<AnimFrame>,
    /// `None` loops forever; `Some(n)` plays `n` times total.
    pub loop_count: Option<u32>,
}

impl Animation {
    /// One full pass duration using effective (clamped) delays.
    pub fn pass_duration_ms(&self) -> u64 {
        self.frames
            .iter()
            .map(|f| f.effective_delay_ms() as u64)
            .sum()
    }

    pub fn loop_label(&self) -> String {
        match self.loop_count {
            None => "loops forever".into(),
            Some(0) => "plays 0 times".into(),
            Some(1) => "plays once".into(),
            Some(n) => format!("loops {n}\u{d7}"),
        }
    }

    /// Info-panel / chip summary, e.g. "WebP \u{b7} 12 frames \u{b7} 1.2 s \u{b7} loops forever".
    pub fn summary(&self) -> String {
        if self.frames.is_empty() {
            return format!(
                "{} \u{b7} 0 frames \u{b7} 0.0 s \u{b7} no frames",
                self.kind.label()
            );
        }
        format!(
            "{} \u{b7} {} frame{} \u{b7} {:.1} s \u{b7} {}",
            self.kind.label(),
            self.frames.len(),
            if self.frames.len() == 1 { "" } else { "s" },
            self.pass_duration_ms() as f64 / 1000.0,
            self.loop_label()
        )
    }
}

/// Decode `data` as an animation when it is a multi-frame GIF,
/// WebP or APNG. Returns `None` for still images and for anything the
/// animation decoders reject, so the caller falls through to the
/// still path, which surfaces the real decode error.
/// Aggregate retention cap for GIF/WebP animations (APNG has
/// its own): past it the still first frame shows instead of
/// retaining/cloning unbounded composited frames. The render
/// decoders already allocated the frames; this bounds what the
/// viewer keeps and colour-converts per frame.
const MAX_ANIM_FRAMES: usize = 10_000;
const MAX_ANIM_TOTAL_PIXELS: u64 = 128 * 1024 * 1024;

fn within_anim_budget(frames: usize, width: u32, height: u32) -> bool {
    frames <= MAX_ANIM_FRAMES
        && (width as u64)
            .checked_mul(height as u64)
            .and_then(|px| px.checked_mul(frames as u64))
            .is_some_and(|total| total <= MAX_ANIM_TOTAL_PIXELS)
}

/// Count GIF image descriptors + logical screen without
/// decoding, so an over-budget animation is refused before
/// the render decoder allocates every composited frame
/// (the budget check after decoding bounded retention, not
/// the allocation itself). `None` = cannot preflight;
/// fall through to the decoder's own verdict.
fn gif_preflight(data: &[u8]) -> Option<(usize, u32, u32, Option<u16>)> {
    if data.len() < 13 || !(data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a")) {
        return None;
    }
    let w = u16::from_le_bytes([data[6], data[7]]) as u32;
    let h = u16::from_le_bytes([data[8], data[9]]) as u32;
    if w == 0 || h == 0 {
        // A zero logical screen with frames inside it is a
        // forged container, not an animation.
        return Some((MAX_ANIM_FRAMES + 1, w, h, None));
    }
    let packed = data[10];
    if packed & 0x08 != 0 && packed & 0x80 == 0 {
        // Sort flag describing a GCT that does not exist.
        return Some((MAX_ANIM_FRAMES + 1, w, h, None));
    }
    // Background index must name a GCT entry (audit
    // errors; the decoder ignored it and played).
    let gct_entries = if packed & 0x80 != 0 {
        1usize << ((packed & 0x07) + 1)
    } else {
        0
    };
    if (gct_entries == 0 && data[11] != 0)
        || data[11] as usize >= gct_entries.max(1) && gct_entries > 0
    {
        return Some((MAX_ANIM_FRAMES + 1, w, h, None));
    }
    let mut pos = 13usize;
    if packed & 0x80 != 0 {
        pos += 3 * (1usize << ((packed & 0x07) + 1));
    }
    if pos > data.len() {
        return None;
    }
    let sub_blocks = |mut pos: usize| -> Option<usize> {
        loop {
            let n = *data.get(pos)? as usize;
            pos += 1;
            if n == 0 {
                return Some(pos);
            }
            pos = pos.checked_add(n)?;
            if pos > data.len() {
                return None;
            }
        }
    };
    let mut frames = 0usize;
    let mut trailer = false;
    // Duplicate NETSCAPE2.0 loop blocks / GCEs are ambiguous
    // (decoder resolves last-wins); refuse the animation.
    let mut seen_loop_ext = false;
    let mut animexts_loop: Option<u16> = None;
    let mut gce_pending = false;
    let mut pending_trans: Option<usize> = None;
    while pos < data.len() {
        match data[pos] {
            0x3B => {
                // Trailing bytes after the trailer are
                // appended data the decoder ignores; claim
                // no animation from a broken container.
                if pos + 1 != data.len() || gce_pending {
                    // A dangling GCE before the trailer
                    // controls no frame.
                    return Some((MAX_ANIM_FRAMES + 1, w, h, None));
                }
                trailer = true;
                break;
            }
            0x21 => {
                let label = *data.get(pos + 1)?;
                if data.starts_with(b"GIF87a") {
                    // Extensions are a GIF89a feature.
                    return Some((MAX_ANIM_FRAMES + 1, w, h, None));
                }
                if label == 0x01 {
                    // Plain text is a graphic rendering block:
                    // it consumes a pending GCE (audit parity).
                    gce_pending = false;
                    pending_trans = None;
                }
                if label == 0x01 && data.get(pos + 2) == Some(&12) {
                    let le = |at: usize| -> u32 {
                        u16::from_le_bytes([
                            data.get(at).copied().unwrap_or(0),
                            data.get(at + 1).copied().unwrap_or(0),
                        ]) as u32
                    };
                    let (gl, gt, gw, gh) = (le(pos + 3), le(pos + 5), le(pos + 7), le(pos + 9));
                    let (cw, ch) = (
                        data.get(pos + 11).copied().unwrap_or(0),
                        data.get(pos + 12).copied().unwrap_or(0),
                    );
                    let (fg, bg) = (
                        data.get(pos + 13).copied().unwrap_or(0) as usize,
                        data.get(pos + 14).copied().unwrap_or(0) as usize,
                    );
                    if gw == 0
                        || gh == 0
                        || gl + gw > w
                        || gt + gh > h
                        || cw == 0
                        || ch == 0
                        || fg >= gct_entries
                        || bg >= gct_entries
                    {
                        return Some((MAX_ANIM_FRAMES + 1, w, h, None));
                    }
                }
                // Extension shapes at parity with audit:
                // app = 11-byte id, plain text = 12-byte
                // header, unknown labels undefined.
                let shape_ok = match label {
                    0xF9 | 0xFE => true,
                    0xFF => data.get(pos + 2) == Some(&11),
                    0x01 => data.get(pos + 2) == Some(&12),
                    _ => false,
                };
                if !shape_ok {
                    return Some((MAX_ANIM_FRAMES + 1, w, h, None));
                }
                if label == 0xFF
                    && data.get(pos + 2) == Some(&11)
                    && data
                        .get(pos + 3..pos + 14)
                        .is_some_and(|id| id == b"NETSCAPE2.0" || id == b"ANIMEXTS1.0")
                {
                    if seen_loop_ext {
                        return Some((MAX_ANIM_FRAMES + 1, w, h, None));
                    }
                    seen_loop_ext = true;
                    if data.get(pos + 3..pos + 14) == Some(b"ANIMEXTS1.0".as_slice())
                        && data.get(pos + 14) == Some(&3)
                        && data.get(pos + 15) == Some(&1)
                        && data.get(pos + 18) == Some(&0)
                    {
                        // The render decoder only reads
                        // NETSCAPE2.0; ANIMEXTS1.0 is the
                        // same loop claim in other dress.
                        animexts_loop = Some(u16::from_le_bytes([data[pos + 16], data[pos + 17]]));
                    }
                    // Loop sub-block is exactly 03 01 lo hi
                    // 00 before the first frame; id 9
                    // silently became a loop count of 1.
                    if frames > 0
                        || data.get(pos + 14) != Some(&3)
                        || data.get(pos + 15) != Some(&1)
                        || data.get(pos + 18) != Some(&0)
                    {
                        return Some((MAX_ANIM_FRAMES + 1, w, h, None));
                    }
                }
                if label == 0xF9 {
                    // Exactly one 4-byte block + terminator,
                    // disposal 0..=3, no reserved bits:
                    // disposal 7 played as "other".
                    let packed_gce = data.get(pos + 3).copied().unwrap_or(0xFF);
                    if gce_pending
                        || data.get(pos + 2) != Some(&4)
                        || data.get(pos + 7) != Some(&0)
                        || (packed_gce >> 2) & 0x07 > 3
                        || packed_gce & 0xE0 != 0
                    {
                        return Some((MAX_ANIM_FRAMES + 1, w, h, None));
                    }
                    if packed_gce & 1 != 0 {
                        pending_trans = data.get(pos + 6).map(|&b| b as usize);
                    }
                    gce_pending = true;
                }
                pos = sub_blocks(pos + 2)?;
            }
            0x2C => {
                gce_pending = false;
                frames += 1;
                if frames > MAX_ANIM_FRAMES {
                    return Some((frames, w, h, None));
                }
                // Frame rect must lie inside the logical
                // screen (the audit errors on this; the
                // decoder clipped and played it anyway).
                let le16 = |at: usize| -> Option<u32> {
                    Some(u16::from_le_bytes([*data.get(at)?, *data.get(at + 1)?]) as u32)
                };
                let (left, top, iw, ih) = (
                    le16(pos + 1)?,
                    le16(pos + 3)?,
                    le16(pos + 5)?,
                    le16(pos + 7)?,
                );
                if iw == 0 || ih == 0 || left + iw > w || top + ih > h {
                    return Some((MAX_ANIM_FRAMES + 1, w, h, None));
                }
                let ipacked = *data.get(pos + 9)?;
                // Descriptor reserved bits, a colour table
                // to draw from, and a transparent index
                // inside it: audit errors, decoder played.
                let table_entries = if ipacked & 0x80 != 0 {
                    1usize << ((ipacked & 0x07) + 1)
                } else {
                    gct_entries
                };
                if ipacked & 0x18 != 0
                    || (ipacked & 0x20 != 0 && ipacked & 0x80 == 0)
                    || table_entries == 0
                    || pending_trans.take().is_some_and(|i| i >= table_entries)
                {
                    return Some((MAX_ANIM_FRAMES + 1, w, h, None));
                }
                pos += 10;
                if ipacked & 0x80 != 0 {
                    pos += 3 * (1usize << ((ipacked & 0x07) + 1));
                    if pos > data.len() {
                        return None;
                    }
                }
                // LZW minimum code size 2..=8 and non-empty
                // image data, as audit requires.
                match data.get(pos) {
                    Some(&min_code) if (2..=8).contains(&min_code) => {}
                    _ => return Some((MAX_ANIM_FRAMES + 1, w, h, None)),
                }
                if data.get(pos + 1) == Some(&0) {
                    return Some((MAX_ANIM_FRAMES + 1, w, h, None));
                }
                pos = sub_blocks(pos + 1)?;
            }
            _ => return None,
        }
    }
    if !trailer {
        // Truncated container: the frames present are not a
        // complete animation.
        return Some((MAX_ANIM_FRAMES + 1, w, h, None));
    }
    Some((frames, w, h, animexts_loop))
}

/// Count WebP ANMF frames + VP8X canvas without decoding,
/// for the same pre-allocation budget refusal as GIF.
/// Returns (frames, canvas_w, canvas_h, frame_rect_pixels).
/// The scan covers the whole buffer, not just the declared
/// RIFF length: the render decoder ignores a RIFF size lie
/// and decodes ANMF chunks appended past it, so preflight
/// counting only inside the declared end let a small RIFF
/// header smuggle 100k frames past the budget. Frame rect
/// pixels are summed too: a 1x1 canvas with 10000 frames
/// each declaring a 10000x10000 sub-image passed a
/// canvas-only budget while the decoder decoded each
/// sub-image in full. Duplicate VP8X/ANIM or a short ANIM
/// are structural lies the decoder resolves last-wins;
/// preflight reports them over-budget so no animation is
/// claimed from them.
fn webp_preflight(data: &[u8]) -> Option<(usize, u32, u32, u64)> {
    let end = data.len();
    // The declared RIFF size must account for every byte:
    // scanning past it counts smuggled frames for the
    // budget, but a size lie is itself audit-invalid and
    // the player must not play the container.
    let riff_size = u32::from_le_bytes(data.get(4..8)?.try_into().ok()?) as usize;
    let riff_mismatch = riff_size.checked_add(8) != Some(end);
    let mut pos = 12usize;
    let (mut frames, mut canvas) = (0usize, None);
    let mut rect_pixels: u64 = 0;
    let (mut seen_vp8x, mut seen_anim) = (false, false);
    let mut vp8x_flags: Option<u8> = None;
    // Frame rects (x, y, w, h), checked against the canvas
    // at the end (VP8X order is itself part of the check).
    let mut rects: Vec<(u64, u64, u64, u64)> = Vec::new();
    let mut invalid = riff_mismatch;
    let mut seen_still = false;
    let mut metadata_after_frame = false;
    let mut seen_metadata: Vec<[u8; 4]> = Vec::new();
    while pos + 8 <= end {
        let kind = &data[pos..pos + 4];
        let len = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().ok()?) as usize;
        // A truncated chunk used to return None here, and
        // the caller fell through to the decoder: appending
        // a broken chunk header bypassed the whole
        // pre-allocation budget. Structural failure is
        // over-budget, never "cannot preflight".
        let Some(body) = pos
            .checked_add(8)
            .and_then(|at| at.checked_add(len))
            .and_then(|stop| data.get(pos + 8..stop))
        else {
            return Some((MAX_ANIM_FRAMES + 1, 1, 1, rect_pixels));
        };
        if kind == b"VP8X" {
            if seen_vp8x || len != 10 || pos != 12 {
                invalid = true;
            }
            seen_vp8x = true;
            if len >= 10 {
                // Reserved flag bits / reserved bytes are
                // audit errors the player ignored.
                if body[0] & 0b1100_0001 != 0 || body[1..4].iter().any(|&b| b != 0) {
                    invalid = true;
                }
                vp8x_flags = Some(body[0]);
                let w = (body[4] as u32 | (body[5] as u32) << 8 | (body[6] as u32) << 16) + 1;
                let h = (body[7] as u32 | (body[8] as u32) << 8 | (body[9] as u32) << 16) + 1;
                canvas = Some((w, h));
            }
        }
        if kind == b"VP8 " || kind == b"VP8L" || kind == b"ALPH" {
            seen_still = true;
        }
        // Metadata placement mirrors audit: ICCP precedes
        // the animation, EXIF/XMP follow all frames, each
        // at most once; unknown top-level chunks are not
        // part of an animated WebP the player certifies.
        match kind {
            b"VP8X" | b"ANIM" | b"ANMF" | b"VP8 " | b"VP8L" | b"ALPH" => {}
            b"ICCP" | b"EXIF" | b"XMP " => {
                let key: [u8; 4] = kind.try_into().unwrap();
                if seen_metadata.contains(&key) {
                    invalid = true;
                }
                seen_metadata.push(key);
                if kind == b"ICCP" && (seen_anim || frames > 0) {
                    invalid = true;
                }
                if kind != b"ICCP" && frames > 0 {
                    metadata_after_frame = true;
                }
                if kind != b"ICCP" && frames == 0 && seen_anim {
                    invalid = true;
                }
            }
            _ => invalid = true,
        }
        if kind == b"ANMF" && metadata_after_frame {
            invalid = true;
        }
        if kind == b"ANIM" {
            if seen_anim || len != 6 || frames > 0 {
                // ANIM after the first ANMF is out of order.
                invalid = true;
            }
            seen_anim = true;
        }
        if kind == b"ANMF" {
            if !seen_anim {
                invalid = true;
            }
            frames += 1;
            if body.len() >= 16 {
                // ANMF flags: only dispose (bit0) and blend
                // (bit1) are defined; reserved bits set is a
                // container the decoder played as clean.
                if body[15] & !0b11 != 0 {
                    invalid = true;
                }
                let fx = (body[0] as u64 | (body[1] as u64) << 8 | (body[2] as u64) << 16) * 2;
                let fy = (body[3] as u64 | (body[4] as u64) << 8 | (body[5] as u64) << 16) * 2;
                let fw = (body[6] as u64 | (body[7] as u64) << 8 | (body[8] as u64) << 16) + 1;
                let fh = (body[9] as u64 | (body[10] as u64) << 8 | (body[11] as u64) << 16) + 1;
                rects.push((fx, fy, fw, fh));
                rect_pixels = rect_pixels.saturating_add(fw.saturating_mul(fh));
                // Exactly one image sub-chunk (optional
                // ALPH first); duplicates/metadata nested
                // in a frame played last-wins or leaked.
                let mut sub = &body[16..];
                let (mut images, mut alphs) = (0usize, 0usize);
                while sub.len() >= 8 {
                    let sub_len = u32::from_le_bytes(sub[4..8].try_into().unwrap()) as usize;
                    let sub_end = 8 + sub_len + (sub_len & 1);
                    if sub_end > sub.len() {
                        invalid = true;
                        break;
                    }
                    if sub_len % 2 == 1 && sub[8 + sub_len] != 0 {
                        invalid = true; // nonzero pad byte
                    }
                    match &sub[0..4] {
                        b"VP8 " | b"VP8L" => {
                            images += 1;
                            // The inner bitstream header, not
                            // the ANMF rect, sizes the decode:
                            // a 1x1 rect around a 10000x10000
                            // VP8L bypassed the pixel budget.
                            let kind: [u8; 4] = sub[0..4].try_into().unwrap();
                            if crate::hostile::webp_image_dims(&kind, &sub[8..8 + sub_len])
                                != Some((fw, fh))
                            {
                                invalid = true;
                            }
                        }
                        b"ALPH" => {
                            alphs += 1;
                            if images > 0 {
                                invalid = true;
                            }
                        }
                        _ => invalid = true,
                    }
                    sub = &sub[sub_end..];
                }
                if images != 1 || alphs > 1 || !sub.is_empty() {
                    invalid = true;
                }
            } else {
                invalid = true;
            }
            if frames > MAX_ANIM_FRAMES || rect_pixels > MAX_ANIM_TOTAL_PIXELS {
                let (w, h) = canvas.unwrap_or((1, 1));
                return Some((frames, w, h, rect_pixels));
            }
        }
        let Some(next) = pos.checked_add(8 + len + (len & 1)) else {
            return Some((MAX_ANIM_FRAMES + 1, 1, 1, rect_pixels));
        };
        pos = next;
    }
    if pos != end {
        invalid = true; // partial trailing chunk
    }
    // The VP8X animation flag, the ANIM chunk and the ANMF
    // frames must all agree, and every frame rect must lie
    // inside the canvas: the decoder played containers
    // where the flag said "still", ANIM was missing/late,
    // or a frame sat wholly outside the canvas.
    let flag_anim = vp8x_flags.is_some_and(|f| f & 0x02 != 0);
    if (frames > 0 || seen_anim) && !flag_anim {
        invalid = true;
    }
    if flag_anim && !seen_anim {
        invalid = true;
    }
    if seen_anim && seen_still {
        invalid = true;
    }
    if let Some((cw, ch)) = canvas {
        if rects
            .iter()
            .any(|&(x, y, fw, fh)| x + fw > cw as u64 || y + fh > ch as u64)
        {
            invalid = true;
        }
    }
    if invalid || (frames > 0 && canvas.is_none()) {
        return Some((MAX_ANIM_FRAMES + 1, 1, 1, rect_pixels));
    }
    let (w, h) = canvas?;
    Some((frames, w, h, rect_pixels))
}

/// Audit parity for a decoded multi-frame animation: the
/// player must not claim (and play) a container the structural
/// audit errors on. The preflights above/below re-implemented
/// audit rules one seeded case at a time and kept drifting
/// (WebP VP8X flag/chunk and payload parity, GIF table-size
/// bits / GCE index byte / LZW exactness, APNG ancillary
/// order/duplication/context), so the audit is the single
/// source of truth here instead of a second copy of it in
/// this module. Fail closed, never repair: on any audit
/// error the animation is refused and the caller falls
/// through to the still path, exactly as for a preflight
/// refusal. That includes errors in metadata payloads
/// (EXIF/XMP/ICC) that do not affect the frames themselves.
///
/// The one exemption is `png-audit-pixel-budget`: that code
/// is the audit's own incomplete-work marker (it caps its
/// IDAT/fdAT inflate at 16.7 Mpx), not a container
/// invalidity, and the APNG path has already decoded every
/// frame at its declared size under the stricter composited
/// budget. Exempting it keeps a large-but-valid APNG inside
/// the animation budget playable; every other error, and any
/// suppressed error past the findings cap, refuses.
///
/// Callers invoke this only after the existing preflight /
/// budget checks and a successful multi-frame decode, so
/// stills and over-budget containers never pay for an audit
/// and the audit never runs ahead of the allocation budget.
fn audit_parity_ok(data: &[u8]) -> bool {
    let report = crate::hostile::audit_image(data);
    report.suppressed_errors == 0
        && report.findings.iter().all(|finding| {
            finding.severity != crate::hostile::Severity::Error
                || finding.code == "png-audit-pixel-budget"
        })
}

pub fn decode_animation(data: &[u8]) -> Option<Animation> {
    if data.starts_with(b"GIF8") {
        // Fail closed: a GIF the preflight cannot walk is
        // not handed to the decoder to allocate frames the
        // budget never counted.
        let Some((frames, w, h, animexts_loop)) = gif_preflight(data) else {
            return None;
        };
        if frames >= 2 && !within_anim_budget(frames, w, h) {
            return None;
        }
        let gif = decode_gif_animation(data).ok()?;
        if gif.frames.len() < 2 || !within_anim_budget(gif.frames.len(), gif.width, gif.height) {
            return None;
        }
        if !audit_parity_ok(data) {
            return None;
        }
        return Some(Animation {
            kind: AnimKind::Gif,
            width: gif.width,
            height: gif.height,
            frames: gif
                .frames
                .into_iter()
                .map(|f| AnimFrame {
                    image: f.image,
                    delay_ms: f.delay_ms,
                })
                .collect(),
            // No NETSCAPE2.0 extension: play once. Count 0: forever.
            loop_count: match gif.loop_count.or(animexts_loop) {
                None => Some(1),
                Some(0) => None,
                Some(n) => Some(n as u32),
            },
        });
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        if let Some((frames, w, h, rect_pixels)) = webp_preflight(data) {
            if frames >= 2
                && (!within_anim_budget(frames, w, h) || rect_pixels > MAX_ANIM_TOTAL_PIXELS)
            {
                return None;
            }
        }
        let webp = decode_webp_animation(data).ok()?;
        if webp.frames.len() < 2 || !within_anim_budget(webp.frames.len(), webp.width, webp.height)
        {
            return None;
        }
        if !audit_parity_ok(data) {
            return None;
        }
        return Some(Animation {
            kind: AnimKind::WebP,
            width: webp.width,
            height: webp.height,
            frames: webp
                .frames
                .into_iter()
                .map(|f| AnimFrame {
                    image: f.image,
                    delay_ms: f.delay_ms,
                })
                .collect(),
            loop_count: webp.loop_count,
        });
    }
    if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        // decode_apng only returns multi-frame animations
        // inside its composited budget; audit parity then
        // decides whether the container may be claimed.
        let anim = decode_apng(data)?;
        return audit_parity_ok(data).then_some(anim);
    }
    None
}

// ------------------------------------------------------------------ APNG

/// Caps so a crafted APNG cannot force unbounded compositing;
/// past them `decode_animation` returns `None` and the viewer
/// shows the still default image instead.
const APNG_MAX_FRAMES: u32 = 10_000;
const APNG_MAX_COMPOSITED_PIXELS: u64 = 128 * 1024 * 1024;

fn png_crc32(kind: &[u8], data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in kind.iter().chain(data) {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

struct ApngFrameSpec {
    width: u32,
    height: u32,
    x: u32,
    y: u32,
    delay_ms: u32,
    dispose: u8, // 0 none, 1 background, 2 previous
    blend: u8,   // 0 source, 1 over
    /// Concatenated zlib stream (IDAT payloads for a first frame
    /// that is the default image, fdAT payloads otherwise).
    data: Vec<u8>,
}

/// Decode an APNG into composited frames. `None` for a still PNG
/// (no `acTL`, or a single frame) and for anything malformed, so
/// the caller falls through to the still path, which surfaces
/// the real decode error for a corrupt file.
fn decode_apng(data: &[u8]) -> Option<Animation> {
    let mut pos = 8usize;
    let mut ihdr: Option<&[u8]> = None;
    let mut canvas = (0u32, 0u32);
    // Pre-IDAT chunks a rebuilt frame PNG needs (PLTE, tRNS, ...),
    // kept verbatim with their CRCs; acTL/fcTL are excluded.
    let mut header_chunks: Vec<&[u8]> = Vec::new();
    let mut num_frames = 0u32;
    let mut num_plays = 0u32;
    let mut seen_actl = false;
    let mut seen_idat = false;
    let mut next_seq = 0u32;
    let mut specs: Vec<ApngFrameSpec> = Vec::new();
    // True when the latest fcTL opened an fdAT-collecting frame
    // (as opposed to the default-image first frame, fed by IDAT).
    let mut fdat_open = false;
    let mut seen_fdat = false;
    let mut idat_ended = false;
    let mut default_is_first_frame = false;
    // Excluded default image data, validated after the walk:
    // garbage IDAT played as a valid animation.
    let mut default_data: Vec<u8> = Vec::new();
    let mut seen_iend = false;
    let mut seen_plte = false;
    let mut seen_header_singletons: Vec<[u8; 4]> = Vec::new();
    let mut prev_kind: [u8; 4] = [0; 4];
    let mut chunk_index = 0usize;
    // Header chunks are copied into every rebuilt frame PNG:
    // an unbounded pile of tiny pre-IDAT chunks times the
    // frame count is quadratic copy work from a small file.
    let mut header_bytes = 0usize;

    while pos + 8 <= data.len() {
        let len = u32::from_be_bytes(data[pos..pos + 4].try_into().ok()?) as usize;
        let kind = &data[pos + 4..pos + 8];
        let end = pos.checked_add(12)?.checked_add(len)?;
        if end > data.len() {
            return None;
        }
        let chunk = &data[pos + 8..pos + 8 + len];
        let stored_crc = u32::from_be_bytes(data[pos + 8 + len..end].try_into().ok()?);
        if png_crc32(kind, chunk) != stored_crc {
            return None;
        }
        // Chunk order is part of the format, not a hint:
        // IHDR first, IDAT/fdAT runs consecutive (an
        // ancillary chunk between them splits the zlib
        // stream the spec says is one), and no unknown
        // critical chunk anywhere. The compositor used to
        // repair all three silently and play the result
        // as a well-formed animation.
        if chunk_index == 0 && kind != b"IHDR" {
            return None;
        }
        if kind == b"IDAT" && seen_idat && &prev_kind != b"IDAT" {
            return None;
        }
        // fdAT immediately follows its fcTL (or another
        // fdAT of the same frame) — including the first
        // fdAT, which the seen_fdat gate exempted.
        if kind == b"fdAT" && &prev_kind != b"fdAT" && &prev_kind != b"fcTL" {
            return None;
        }
        if kind[0].is_ascii_uppercase() && !matches!(kind, b"IHDR" | b"PLTE" | b"IDAT" | b"IEND") {
            return None;
        }
        // Reserved-bit chunk types are not valid PNG and
        // must not be copied into rebuilt frames.
        if kind[2].is_ascii_lowercase() {
            return None;
        }
        prev_kind = kind.try_into().ok()?;
        chunk_index += 1;
        match kind {
            b"IHDR" => {
                if ihdr.is_some() || len != 13 {
                    return None;
                }
                canvas = (
                    u32::from_be_bytes(chunk[0..4].try_into().ok()?),
                    u32::from_be_bytes(chunk[4..8].try_into().ok()?),
                );
                if canvas.0 == 0 || canvas.1 == 0 {
                    return None;
                }
                ihdr = Some(chunk);
            }
            b"acTL" => {
                // Must follow IHDR, precede IDAT, appear once.
                // (Before IHDR the canvas is still 0x0, so the
                // composited-pixel cap below would pass any
                // frame count and the later canvas allocation
                // would be attacker-sized.)
                // acTL must precede PLTE as well as IDAT
                // (APNG spec chunk order).
                if ihdr.is_none() || seen_actl || seen_idat || seen_plte || len != 8 {
                    return None;
                }
                seen_actl = true;
                num_frames = u32::from_be_bytes(chunk[0..4].try_into().ok()?);
                num_plays = u32::from_be_bytes(chunk[4..8].try_into().ok()?);
                if num_frames == 0 || num_frames > APNG_MAX_FRAMES {
                    return None;
                }
                let pixels = canvas.0 as u64 * canvas.1 as u64;
                if pixels.checked_mul(num_frames as u64)? > APNG_MAX_COMPOSITED_PIXELS {
                    return None;
                }
            }
            b"fcTL" => {
                if seen_idat {
                    idat_ended = true;
                }
                if !seen_actl || len != 26 {
                    return None;
                }
                let seq = u32::from_be_bytes(chunk[0..4].try_into().ok()?);
                if seq != next_seq {
                    return None;
                }
                next_seq += 1;
                let be32 = |i: usize| u32::from_be_bytes(chunk[i..i + 4].try_into().unwrap());
                let (w, h, x, y) = (be32(4), be32(8), be32(12), be32(16));
                if w == 0 || h == 0 || x.checked_add(w)? > canvas.0 || y.checked_add(h)? > canvas.1
                {
                    return None;
                }
                let delay_num = u16::from_be_bytes(chunk[20..22].try_into().ok()?) as u32;
                let delay_den = u16::from_be_bytes(chunk[22..24].try_into().ok()?) as u32;
                let den = if delay_den == 0 { 100 } else { delay_den };
                let delay_ms = (delay_num * 1000 + den / 2) / den;
                let (dispose, blend) = (chunk[24], chunk[25]);
                if dispose > 2 || blend > 1 {
                    return None;
                }
                if specs.len() as u32 >= num_frames {
                    // More fcTL than acTL declared: refuse
                    // during the walk instead of collecting
                    // unbounded specs from a small acTL lie.
                    return None;
                }
                if !seen_idat {
                    // fcTL before IDAT: the default image is the
                    // first frame; a second such fcTL is invalid.
                    // Its geometry must be the whole canvas at
                    // the origin (APNG spec), not a sub-rect
                    // the IDAT data was never encoded for.
                    if !specs.is_empty() || w != canvas.0 || h != canvas.1 || x != 0 || y != 0 {
                        return None;
                    }
                    default_is_first_frame = true;
                    fdat_open = false;
                } else {
                    fdat_open = true;
                }
                specs.push(ApngFrameSpec {
                    width: w,
                    height: h,
                    x,
                    y,
                    delay_ms,
                    dispose,
                    blend,
                    data: Vec::new(),
                });
            }
            b"IDAT" => {
                if seen_fdat || idat_ended {
                    return None;
                }
                seen_idat = true;
                if default_is_first_frame && specs.len() == 1 {
                    specs[0].data.extend_from_slice(chunk);
                } else {
                    default_data.extend_from_slice(chunk);
                }
            }
            b"fdAT" => {
                if !seen_actl || len < 4 || !fdat_open {
                    return None;
                }
                seen_fdat = true;
                let seq = u32::from_be_bytes(chunk[0..4].try_into().ok()?);
                if seq != next_seq {
                    return None;
                }
                next_seq += 1;
                specs.last_mut()?.data.extend_from_slice(&chunk[4..]);
            }
            b"IEND" => {
                if len != 0 {
                    return None;
                }
                seen_iend = true;
                pos = end;
                break;
            }
            _ => {
                // Ancillary chunks anywhere (not just before
                // IDAT) must be well-formed: a post-IDAT gAMA
                // of length 3 or a non-letter chunk type
                // audited as an error yet played.
                if !kind.iter().all(|b| b.is_ascii_alphabetic())
                    || !crate::hostile::png_ancillary_value_ok(kind, chunk)
                {
                    return None;
                }
                if seen_idat
                    && matches!(
                        kind,
                        b"gAMA"
                            | b"cHRM"
                            | b"sRGB"
                            | b"iCCP"
                            | b"sBIT"
                            | b"bKGD"
                            | b"hIST"
                            | b"tRNS"
                            | b"pHYs"
                            | b"cICP"
                            | b"mDCv"
                            | b"cLLI"
                            | b"eXIf"
                            | b"sPLT"
                            | b"oFFs"
                            | b"pCAL"
                            | b"sCAL"
                            | b"sTER"
                            | b"gIFg"
                            | b"gIFt"
                            | b"gIFx"
                    )
                {
                    return None;
                }
                if kind == b"PLTE" {
                    if seen_plte || seen_idat {
                        return None;
                    }
                    seen_plte = true;
                }
                // Singleton header chunks are copied into
                // every rebuilt frame: duplicates (two gAMA
                // values) and the iCCP+sRGB conflict make
                // colour facts ambiguous, as audit/strip
                // already refuse.
                if !seen_idat
                    && matches!(
                        kind,
                        b"gAMA"
                            | b"cHRM"
                            | b"sRGB"
                            | b"iCCP"
                            | b"tRNS"
                            | b"bKGD"
                            | b"hIST"
                            | b"sBIT"
                            | b"pHYs"
                            | b"eXIf"
                            | b"cICP"
                            | b"mDCv"
                            | b"cLLI"
                    )
                {
                    let key: [u8; 4] = kind.try_into().ok()?;
                    if seen_header_singletons.contains(&key)
                        || (kind == b"iCCP" && seen_header_singletons.contains(b"sRGB"))
                        || (kind == b"sRGB" && seen_header_singletons.contains(b"iCCP"))
                    {
                        return None;
                    }
                    seen_header_singletons.push(key);
                }
                if !seen_idat {
                    header_bytes += end - pos;
                    if header_bytes > 1024 * 1024 || header_chunks.len() >= 256 {
                        return None;
                    }
                    header_chunks.push(&data[pos..end]);
                }
            }
        }
        pos = end;
    }
    let ihdr = ihdr?;
    if seen_iend && pos < data.len() {
        // Trailing bytes after IEND are appended data, not
        // part of the animation.
        return None;
    }
    // A missing IEND means the file was truncated mid-stream;
    // playing it as a complete animation is false-ready.
    if !seen_iend || !seen_actl || specs.len() < 2 || specs.len() as u32 != num_frames {
        return None;
    }
    // Re-check the composited budget against the final canvas
    // before allocating it, whatever order chunks arrived in.
    let canvas_pixels = canvas.0 as u64 * canvas.1 as u64;
    if canvas_pixels.checked_mul(specs.len() as u64)? > APNG_MAX_COMPOSITED_PIXELS {
        return None;
    }
    if specs.iter().any(|f| f.data.is_empty()) || !seen_idat {
        return None;
    }
    if !default_is_first_frame {
        // The excluded default image must still be a
        // decodable still at canvas size.
        let spec = ApngFrameSpec {
            width: canvas.0,
            height: canvas.1,
            x: 0,
            y: 0,
            delay_ms: 0,
            dispose: 0,
            blend: 0,
            data: default_data,
        };
        let img = decode_apng_frame(ihdr, &header_chunks, &spec)?;
        if img.width != canvas.0 || img.height != canvas.1 {
            return None;
        }
    }
    // Header chunks are copied into every rebuilt frame
    // PNG and re-parsed/CRC-checked there: 1 MiB of header
    // x 10000 frames was ~10 GiB of work from a ~1.2 MB
    // file while the pixel budget passed. Bound the
    // product, not just each factor.
    if (header_bytes as u64).saturating_mul(specs.len() as u64) > 64 * 1024 * 1024 {
        return None;
    }

    // Composite: canvas starts fully transparent.
    let (cw, ch) = canvas;
    let mut canvas_px = vec![0u32; (cw as usize).checked_mul(ch as usize)?];
    let mut frames = Vec::with_capacity(specs.len());
    for (i, spec) in specs.iter().enumerate() {
        let frame_img = decode_apng_frame(ihdr, &header_chunks, spec)?;
        if frame_img.width != spec.width || frame_img.height != spec.height {
            return None;
        }
        // Dispose PREVIOUS on the first frame acts as BACKGROUND.
        let dispose = if i == 0 && spec.dispose == 2 {
            1
        } else {
            spec.dispose
        };
        let previous = if dispose == 2 {
            Some(canvas_px.clone())
        } else {
            None
        };
        for row in 0..spec.height {
            for col in 0..spec.width {
                let src = frame_img.pixels[(row * spec.width + col) as usize];
                let idx = ((spec.y + row) * cw + (spec.x + col)) as usize;
                canvas_px[idx] = if spec.blend == 0 {
                    src
                } else {
                    blend_over(src, canvas_px[idx])
                };
            }
        }
        frames.push(AnimFrame {
            image: Image::new(cw, ch, canvas_px.clone()),
            delay_ms: spec.delay_ms,
        });
        match dispose {
            1 => {
                for row in 0..spec.height {
                    for col in 0..spec.width {
                        canvas_px[((spec.y + row) * cw + (spec.x + col)) as usize] = 0;
                    }
                }
            }
            2 => canvas_px = previous?,
            _ => {}
        }
    }
    Some(Animation {
        kind: AnimKind::Apng,
        width: cw,
        height: ch,
        frames,
        loop_count: if num_plays == 0 {
            None
        } else {
            Some(num_plays)
        },
    })
}

/// Rebuild one frame as a standalone PNG (frame-sized IHDR, the
/// file's pre-IDAT chunks, the frame's zlib stream as IDAT) and
/// decode it with render's PNG decoder, inheriting every color
/// type / bit depth / interlace it supports.
fn decode_apng_frame(ihdr: &[u8], header_chunks: &[&[u8]], spec: &ApngFrameSpec) -> Option<Image> {
    let mut png = Vec::with_capacity(8 + 25 + spec.data.len() + 64);
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    let mut frame_ihdr = ihdr.to_vec();
    frame_ihdr[0..4].copy_from_slice(&spec.width.to_be_bytes());
    frame_ihdr[4..8].copy_from_slice(&spec.height.to_be_bytes());
    push_png_chunk(&mut png, b"IHDR", &frame_ihdr);
    for chunk in header_chunks {
        png.extend_from_slice(chunk);
    }
    push_png_chunk(&mut png, b"IDAT", &spec.data);
    push_png_chunk(&mut png, b"IEND", &[]);
    decode_png(&png).ok()
}

fn push_png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    out.extend_from_slice(&png_crc32(kind, data).to_be_bytes());
}

/// Source-over alpha compositing of ARGB8888 pixels (straight,
/// non-premultiplied alpha, as PNG stores it), rounded.
fn blend_over(src: u32, dst: u32) -> u32 {
    let sa = (src >> 24) & 0xff;
    if sa == 0xff {
        return src;
    }
    if sa == 0 {
        return dst;
    }
    let da = (dst >> 24) & 0xff;
    // out_a = sa + da*(1-sa), in 0..=255 fixed point.
    let out_a = sa + (da * (255 - sa) + 127) / 255;
    if out_a == 0 {
        return 0;
    }
    let mut out = out_a << 24;
    for shift in [16, 8, 0] {
        let sc = (src >> shift) & 0xff;
        let dc = (dst >> shift) & 0xff;
        // (sc*sa + dc*da*(1-sa)) / out_a, all scaled by 255.
        let num = sc * sa * 255 + dc * da * (255 - sa);
        let den = out_a * 255;
        out |= ((num + den / 2) / den).min(255) << shift;
    }
    out
}

/// Playback state machine. The chrome feeds elapsed wall time;
/// all frame/loop arithmetic lives here so it is unit-testable
/// without a window or a clock.
#[derive(Debug, Clone)]
pub struct Player {
    pub anim: Animation,
    /// Index of the frame currently shown.
    pub frame: usize,
    /// Completed full passes.
    pub passes_done: u32,
    pub playing: bool,
    /// True once a finite loop count is exhausted; the last
    /// frame stays up until `restart`.
    pub finished: bool,
    /// Milliseconds already spent on the current frame.
    carry_ms: u64,
}

impl Player {
    pub fn new(anim: Animation) -> Self {
        // A zero loop count plays zero times: finished from
        // the start, not "play once".
        let zero_plays = anim.loop_count == Some(0) || anim.frames.is_empty();
        Self {
            anim,
            frame: 0,
            passes_done: 0,
            playing: !zero_plays,
            finished: zero_plays,
            carry_ms: 0,
        }
    }

    pub fn current_image(&self) -> &Image {
        // Animation/Player fields are pub: an empty frame list
        // or an out-of-range frame index (set by a caller)
        // must not panic the chrome. Fall back to a 1x1
        // transparent placeholder for the empty case.
        if self.anim.frames.is_empty() {
            static PLACEHOLDER: std::sync::OnceLock<Image> = std::sync::OnceLock::new();
            return PLACEHOLDER.get_or_init(|| Image::new(1, 1, vec![0]));
        }
        &self.anim.frames[self.frame.min(self.anim.frames.len() - 1)].image
    }

    pub fn toggle_play(&mut self) {
        // A zero-loop/empty animation plays zero times,
        // whatever forged playing/finished flags say.
        if self.anim.loop_count == Some(0) || self.anim.frames.is_empty() {
            self.finished = true;
            self.playing = false;
            return;
        }
        if self.finished {
            self.restart();
        } else {
            self.playing = !self.playing;
        }
    }

    pub fn restart(&mut self) {
        self.frame = 0;
        self.passes_done = 0;
        self.carry_ms = 0;
        // Zero loops (or no frames) plays zero times even
        // on restart.
        let zero_plays = self.anim.loop_count == Some(0) || self.anim.frames.is_empty();
        self.finished = zero_plays;
        self.playing = !zero_plays;
    }

    /// Step one frame forward/backward (wrapping), pausing
    /// playback so the chosen frame stays up for inspection.
    /// Returns the new frame index.
    pub fn step_frame(&mut self, delta: i32) -> usize {
        let n = self.anim.frames.len();
        if n == 0 {
            return 0;
        }
        self.playing = false;
        // Stepping must not resurrect a finished (or
        // zero-loop) animation as paused-not-finished.
        self.finished = self.finished || self.anim.loop_count == Some(0);
        self.carry_ms = 0;
        // i64 math: frame/n as i32 truncates for huge values.
        let cur = self.frame.min(n - 1) as i64;
        self.frame = (cur + delta as i64).rem_euclid(n as i64) as usize;
        self.frame
    }

    /// Advance by `elapsed_ms`. Returns true when the shown frame
    /// changed (or playback finished), so the chrome redraws.
    /// Large elapsed values skip whole passes arithmetically
    /// instead of iterating frame by frame.
    pub fn advance(&mut self, elapsed_ms: u64) -> bool {
        if self.anim.frames.is_empty() {
            let changed = !self.finished || self.playing;
            self.finished = true;
            self.playing = false;
            return changed;
        }
        // Forged passes_done at/past the total: finish now,
        // do not play a whole extra pass first.
        if let Some(total) = self.anim.loop_count.filter(|&n| n > 0) {
            if self.passes_done >= total && !self.finished {
                self.finished = true;
                self.playing = false;
                return true;
            }
        }
        if self.anim.loop_count == Some(0) && !self.finished {
            self.finished = true;
            self.playing = false;
            return true;
        }
        if !self.anim.frames.is_empty() {
            self.frame = self.frame.min(self.anim.frames.len() - 1);
        }
        if !self.playing || self.finished {
            return false;
        }
        if self.anim.frames.len() < 2 {
            // A single finite frame still finishes after
            // delay * loops; it never finished before.
            if self.anim.frames.len() == 1 {
                if let Some(loops) = self.anim.loop_count.filter(|&n| n > 0) {
                    let total = (self.anim.frames[0].effective_delay_ms() as u64)
                        .saturating_mul(loops as u64);
                    self.carry_ms = self.carry_ms.saturating_add(elapsed_ms);
                    if self.carry_ms >= total {
                        self.passes_done = loops;
                        self.finished = true;
                        self.playing = false;
                        return true;
                    }
                }
            }
            return false;
        }
        let before = (self.frame, self.finished, self.passes_done);
        let pass_ms = self.anim.pass_duration_ms().max(1);
        let mut budget = self.carry_ms.saturating_add(elapsed_ms);
        // Skip whole passes when looping forever or when enough
        // passes remain; never skip past a finite end.
        if budget >= pass_ms {
            let whole = budget / pass_ms;
            let skip = match self.anim.loop_count {
                None => whole,
                Some(total) => {
                    let remaining = total.saturating_sub(self.passes_done) as u64;
                    // Keep the final pass to walk frame by frame so
                    // we land on (and hold) the last frame.
                    whole.min(remaining.saturating_sub(1))
                }
            };
            if skip > 0 {
                // skip can exceed u32 for absurd elapsed values;
                // saturate instead of truncating the cast.
                self.passes_done = self
                    .passes_done
                    .saturating_add(skip.min(u32::MAX as u64) as u32);
                budget -= skip * pass_ms;
            }
        }
        loop {
            let delay = self.anim.frames[self.frame].effective_delay_ms() as u64;
            if budget < delay {
                break;
            }
            budget -= delay;
            if self.frame + 1 < self.anim.frames.len() {
                self.frame += 1;
            } else {
                // End of a pass.
                self.passes_done = self.passes_done.saturating_add(1);
                if let Some(total) = self.anim.loop_count {
                    if self.passes_done >= total {
                        self.finished = true;
                        self.playing = false;
                        budget = 0;
                        break;
                    }
                }
                self.frame = 0;
            }
        }
        self.carry_ms = budget;
        (self.frame, self.finished, self.passes_done) != before
    }

    /// Chip text, e.g. "WebP animation \u{b7} frame 2/12 \u{b7} loops forever \u{b7} P to pause".
    pub fn chip_label(&self) -> String {
        let state = if self.finished {
            " \u{b7} finished \u{b7} P to replay"
        } else if self.playing {
            " \u{b7} P to pause"
        } else {
            " \u{b7} paused \u{b7} P to play"
        };
        format!(
            "{} animation \u{b7} frame {}/{} \u{b7} {}{}",
            self.anim.kind.label(),
            if self.anim.frames.is_empty() {
                0
            } else {
                self.frame.min(self.anim.frames.len() - 1) + 1
            },
            self.anim.frames.len(),
            self.anim.loop_label(),
            state
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // Same animated fixtures the render crate tests against
    // (webp_fixture_anim.hex / gif_fixture_anim3.hex there):
    // 64x48 WebP, 3 frames, loop forever; 12x10 GIF, 3 frames,
    // delays totalling 350 ms, NETSCAPE loop count 3.
    const WEBP_ANIM: &str = "524946462c02000057454250565038580a000000020000003f00002f0000414e494d06000000000000000000414e4d46060100000000000000003f00002f00006400000256503820ee000000f008009d012a400030003e6d309447242322212aa800800d89401947420fc03f2035c2c403f8061007f6bfecdbe81c001e53bec53fb45fa93ece44c801f9fc025b86c2c0f3e00e9eb2615b42d437040000fef90ad5d169c9a3909308df712fa9ffd2b1f1affe0d528c73e38244dd38826255dab7c0fe79bd51ff2e14d5de5eb8bf63963eede411c4306540cc78b3d4f39fdb7139f9beef0868f8f4be66bc223e3565325bf44cfd88eb49b1372dbfbce7bd7b9ba3ebcfad2fb8aa309dab7c5aa0318ca0aa4847f24bf9e6477ade004e968d47de738448ba4f7f882f48209a21fd185e9b5d8478c22f369140000000414e4d4668000000020000050000230000130000c80000005650382050000000f403009d012a240014003e6d2c91458300800000d894018d5500fc40fc00e402e0000497c970960000fef5b87fffb2b0223c93007f41eb02af218d5f0518b0e79d08a5ee0b5041e220654976f7800000414e4d46820000000a00000500002200001300002c010000565038206a0000001405009d012a230014003e6d2e934582aac00000d896200ce67b17907e12fe006f80fc007600648000ef2fe782faf2694000fef90f9d52769daa54efffd94cd3dbd24ee0d0cee2f06593b837ff9ea517f28ec1404caf87a45bb792f00fc555356bf84dc631f06c000000";
    const GIF_ANIM: &str = "4749463839610c000a00810000ff000014141400000000000021ff0b4e45545343415045322e30030103000021f904040a0000002c000000000c000a0000081e0003081c48b0a0c18200122a34a87021c2860018423c48b1a2c58b0703020021f9040d140002002c02000200080006008100ff0014141400000000000008190003081c2840c0408206030058c850204386051f2e8c2831200021f90405050002002c0400040008000600810000ff14141400000000000008190003081c2840c0408206030058c850204386051f2e8c283120003b";

    fn synthetic(loop_count: Option<u32>, delays: &[u32]) -> Animation {
        Animation {
            kind: AnimKind::WebP,
            width: 2,
            height: 2,
            frames: delays
                .iter()
                .enumerate()
                .map(|(i, &d)| AnimFrame {
                    image: Image::new(2, 2, vec![0xff00_0000 | i as u32; 4]),
                    delay_ms: d,
                })
                .collect(),
            loop_count,
        }
    }

    #[test]
    fn animated_webp_decodes_all_frames() {
        let anim = decode_animation(&unhex(WEBP_ANIM)).expect("animated webp");
        assert_eq!(anim.kind, AnimKind::WebP);
        assert_eq!((anim.width, anim.height), (64, 48));
        assert_eq!(anim.frames.len(), 3);
        assert_eq!(anim.loop_count, None, "ANIM count 0 loops forever");
        assert!(anim.summary().contains("loops forever"));
    }

    #[test]
    fn animated_gif_keeps_netscape_loop_count() {
        let anim = decode_animation(&unhex(GIF_ANIM)).expect("animated gif");
        assert_eq!(anim.kind, AnimKind::Gif);
        assert_eq!(anim.frames.len(), 3);
        assert_eq!(anim.loop_count, Some(3));
        assert_eq!(anim.pass_duration_ms(), 350);
    }

    #[test]
    fn still_and_garbage_inputs_are_not_animations() {
        assert!(decode_animation(b"not an image").is_none());
        assert!(decode_animation(&[]).is_none());
        // Truncated animated WebP falls through to the still path.
        let data = unhex(WEBP_ANIM);
        assert!(decode_animation(&data[..data.len() / 2]).is_none());
    }

    #[test]
    fn player_advances_and_wraps_forever() {
        let mut p = Player::new(synthetic(None, &[100, 100, 100]));
        assert!(!p.advance(50));
        assert_eq!(p.frame, 0);
        assert!(p.advance(60));
        assert_eq!(p.frame, 1);
        assert!(p.advance(200));
        assert_eq!(p.frame, 0, "wrapped to first frame");
        assert!(!p.finished);
        // Huge elapsed skips passes arithmetically, still lands right.
        assert!(p.advance(300 * 1000 + 100));
        assert_eq!(p.frame, 1);
    }

    #[test]
    fn player_honours_finite_loop_count_and_holds_last_frame() {
        let mut p = Player::new(synthetic(Some(2), &[100, 100]));
        assert!(p.advance(200)); // pass 1 done, back to frame 0
        assert_eq!((p.frame, p.passes_done, p.finished), (0, 1, false));
        assert!(p.advance(100));
        assert_eq!(p.frame, 1);
        assert!(p.advance(100)); // final pass ends on last frame
        assert!(p.finished);
        assert_eq!(p.frame, 1, "holds last frame");
        assert!(!p.advance(10_000), "finished player does not move");
        p.toggle_play(); // replay
        assert_eq!((p.frame, p.finished, p.playing), (0, false, true));
    }

    #[test]
    fn player_plays_once_and_pauses() {
        let mut p = Player::new(synthetic(Some(1), &[50, 50, 50]));
        p.toggle_play();
        assert!(!p.advance(500), "paused");
        p.toggle_play();
        assert!(p.advance(500));
        assert!(p.finished);
        assert_eq!(p.frame, 2);
        assert!(p.chip_label().contains("finished"));
    }

    #[test]
    fn tiny_delays_are_clamped_to_the_floor() {
        let anim = synthetic(None, &[0, 1, 10]);
        assert_eq!(anim.pass_duration_ms(), 3 * MIN_FRAME_MS as u64);
    }
    // PIL 10.2-written APNG (4x3, 3 frames, loop 2): frame 1 is
    // the default image (fcTL before IDAT, 100 ms), frame 2 a
    // 2x2 half-transparent blue sub-rect blended OVER (50 ms,
    // dispose BACKGROUND), frame 3 a 2x1 opaque yellow sub-rect
    // with SOURCE blend (200 ms). Expected pixels below are the
    // APNG-spec composite; PIL's own seek agrees on RGB and on
    // the background-disposal clearing (its reported alpha for
    // frame 2 is 191, where source-over of 128 over opaque is
    // 255 per spec).
    const APNG_PIL: &str = "89504e470d0a1a0a0000000d4948445200000004000000030806000000b4f4aec6000000086163544c000000030000000220e3dbec0000001a6663544c0000000000000004000000030000000000000000006403e8000025725fe60000001749444154789c633c2127f79f010930ca9d401340570100bd13060d092eb4fe0000001a6663544c0000000100000002000000020000000000000000003203e8010143695e75000000186664415400000002789c639493bbd3c0c0c0c0c0c400050017f8019c954f84440000001a6663544c000000030000000200000001000000000000000000c803e80000d31aaece000000156664415400000004789c63fc7047e33f0303030300138102f59900108d0000000049454e44ae426082";

    #[test]
    fn pil_apng_decodes_composites_and_loops() {
        let anim = decode_animation(&unhex(APNG_PIL)).expect("animated png");
        assert_eq!(anim.kind, AnimKind::Apng);
        assert_eq!((anim.width, anim.height), (4, 3));
        assert_eq!(anim.frames.len(), 3);
        assert_eq!(anim.loop_count, Some(2));
        let delays: Vec<u32> = anim.frames.iter().map(|f| f.delay_ms).collect();
        assert_eq!(delays, [100, 50, 200]);
        // Frame 1: rows red / green / red.
        assert_eq!(anim.frames[0].image.pixel(0, 0), 0xffc8_1e1e);
        assert_eq!(anim.frames[0].image.pixel(3, 1), 0xff1e_c81e);
        // Frame 2: (30,30,220,128) over (200,30,30,255) and over
        // (30,200,30,255) in the top-left 2x2; rest untouched.
        assert_eq!(anim.frames[1].image.pixel(0, 0), 0xff73_1e7d);
        assert_eq!(anim.frames[1].image.pixel(1, 1), 0xff1e_737d);
        assert_eq!(anim.frames[1].image.pixel(2, 0), 0xffc8_1e1e);
        // Frame 3: background disposal cleared the 2x2 rect, then
        // opaque yellow SOURCE-painted the top row of it.
        assert_eq!(anim.frames[2].image.pixel(0, 0), 0xfff0_dc28);
        assert_eq!(anim.frames[2].image.pixel(0, 1), 0x0000_0000);
        assert_eq!(anim.frames[2].image.pixel(2, 1), 0xff1e_c81e);
        assert!(anim.summary().starts_with("APNG"));
    }

    fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
        push_png_chunk(out, kind, data);
    }

    /// zlib stream of stored (uncompressed) blocks.
    fn zlib_stored(raw: &[u8]) -> Vec<u8> {
        let mut out = vec![0x78, 0x01];
        for (i, block) in raw.chunks(65_535).enumerate() {
            let last = (i + 1) * 65_535 >= raw.len();
            out.push(last as u8);
            out.extend_from_slice(&(block.len() as u16).to_le_bytes());
            out.extend_from_slice(&(!(block.len() as u16)).to_le_bytes());
            out.extend_from_slice(block);
        }
        let (mut a, mut b) = (1u32, 0u32);
        for &byte in raw {
            a = (a + byte as u32) % 65_521;
            b = (b + a) % 65_521;
        }
        out.extend_from_slice(&((b << 16) | a).to_be_bytes());
        out
    }

    /// RGBA8 scanlines (filter 0) for a solid `w`x`h` frame.
    fn solid_rgba(w: u32, h: u32, rgba: [u8; 4]) -> Vec<u8> {
        let mut raw = Vec::new();
        for _ in 0..h {
            raw.push(0);
            for _ in 0..w {
                raw.extend_from_slice(&rgba);
            }
        }
        zlib_stored(&raw)
    }

    fn fctl(
        seq: u32,
        w: u32,
        h: u32,
        x: u32,
        y: u32,
        num: u16,
        den: u16,
        dispose: u8,
        blend: u8,
    ) -> Vec<u8> {
        let mut d = Vec::new();
        for v in [seq, w, h, x, y] {
            d.extend_from_slice(&v.to_be_bytes());
        }
        d.extend_from_slice(&num.to_be_bytes());
        d.extend_from_slice(&den.to_be_bytes());
        d.push(dispose);
        d.push(blend);
        d
    }

    #[test]
    fn apng_default_image_excluded_and_dispose_previous() {
        // 2x1 canvas; default image (opaque white) is NOT a frame
        // (first fcTL follows IDAT). Frame A: opaque red, dispose
        // PREVIOUS. Frame B: half-transparent green 1x1 OVER at
        // x=1. Because A disposed to previous (transparent), B
        // composites over transparency, not over red. Delay
        // denominator 0 reads as 100; num_plays 0 loops forever.
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&2u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        chunk(&mut png, b"IHDR", &ihdr);
        let mut actl = Vec::new();
        actl.extend_from_slice(&2u32.to_be_bytes());
        actl.extend_from_slice(&0u32.to_be_bytes());
        chunk(&mut png, b"acTL", &actl);
        chunk(&mut png, b"IDAT", &solid_rgba(2, 1, [255, 255, 255, 255]));
        chunk(&mut png, b"fcTL", &fctl(0, 2, 1, 0, 0, 1, 0, 2, 0));
        let mut fdat = 1u32.to_be_bytes().to_vec();
        fdat.extend_from_slice(&solid_rgba(2, 1, [255, 0, 0, 255]));
        chunk(&mut png, b"fdAT", &fdat);
        chunk(&mut png, b"fcTL", &fctl(2, 1, 1, 1, 0, 1, 4, 0, 1));
        let mut fdat = 3u32.to_be_bytes().to_vec();
        fdat.extend_from_slice(&solid_rgba(1, 1, [0, 255, 0, 128]));
        chunk(&mut png, b"fdAT", &fdat);
        chunk(&mut png, b"IEND", &[]);

        let anim = decode_animation(&png).expect("apng");
        assert_eq!(anim.kind, AnimKind::Apng);
        assert_eq!(anim.loop_count, None, "num_plays 0 loops forever");
        assert_eq!(anim.frames[0].delay_ms, 10, "1/100 s");
        assert_eq!(anim.frames[1].delay_ms, 250, "1/4 s");
        assert_eq!(anim.frames[0].image.pixels, [0xffff_0000, 0xffff_0000]);
        assert_eq!(anim.frames[1].image.pixels, [0x0000_0000, 0x8000_ff00]);
    }

    #[test]
    fn apng_rejects_still_single_frame_and_broken_files() {
        // Still PNG (no acTL): not an animation.
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        chunk(&mut png, b"IHDR", &ihdr);
        chunk(&mut png, b"IDAT", &solid_rgba(1, 1, [9, 9, 9, 255]));
        chunk(&mut png, b"IEND", &[]);
        assert!(decode_animation(&png).is_none());

        // Truncations and single-byte corruptions of a real APNG
        // never panic; they either decode or fall through.
        let data = unhex(APNG_PIL);
        for cut in 0..data.len() {
            let _ = decode_animation(&data[..cut]);
        }
        for i in (0..data.len()).step_by(7) {
            let mut mutated = data.clone();
            mutated[i] ^= 0xff;
            let _ = decode_animation(&mutated);
        }
        // A frame rect escaping the canvas is rejected, not clipped.
        let mut bad = data.clone();
        // fcTL of frame 2 starts after IHDR+acTL+fcTL+IDAT chunks;
        // corrupt its width via a rebuilt file instead: flip the
        // acTL frame count so it disagrees with the fcTL count.
        bad[44] = 9; // acTL num_frames low byte (offset in fixture)
        assert!(decode_animation(&bad).is_none());
    }

    #[test]
    fn blend_over_matches_source_over_math() {
        assert_eq!(blend_over(0xff11_2233, 0xff44_5566), 0xff11_2233);
        assert_eq!(blend_over(0x0011_2233, 0xff44_5566), 0xff44_5566);
        // Half-transparent white over opaque black: mid grey.
        assert_eq!(blend_over(0x80ff_ffff, 0xff00_0000), 0xff80_8080);
        // Half over half: alpha 128 + 128*127/255 = 192.
        assert_eq!(blend_over(0x80ff_0000, 0x8000_00ff) >> 24, 192);
    }
    #[test]
    fn step_frame_wraps_and_pauses() {
        let frames: Vec<AnimFrame> = (0..3)
            .map(|i| AnimFrame {
                image: Image::new(1, 1, vec![0xff00_0000 | i]),
                delay_ms: 100,
            })
            .collect();
        let mut player = Player::new(Animation {
            kind: AnimKind::Gif,
            width: 1,
            height: 1,
            frames,
            loop_count: None,
        });
        assert_eq!(player.step_frame(1), 1);
        assert!(!player.playing);
        assert_eq!(player.step_frame(-1), 0);
        assert_eq!(player.step_frame(-1), 2, "wraps backward");
        assert_eq!(player.step_frame(1), 0, "wraps forward");
    }
}

#[cfg(test)]
mod chunk4_tests {
    use super::*;

    #[test]
    fn apng_actl_before_ihdr_cannot_bypass_pixel_cap() {
        // acTL first (canvas still 0x0), then a huge IHDR:
        // the composited-pixel cap must still refuse this
        // instead of allocating an attacker-sized canvas.
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        let mut actl = Vec::new();
        actl.extend_from_slice(&2u32.to_be_bytes());
        actl.extend_from_slice(&0u32.to_be_bytes());
        push_png_chunk(&mut png, b"acTL", &actl);
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&100_000u32.to_be_bytes());
        ihdr.extend_from_slice(&100_000u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        push_png_chunk(&mut png, b"IHDR", &ihdr);
        push_png_chunk(&mut png, b"IEND", &[]);
        assert!(decode_animation(&png).is_none());
    }

    #[test]
    fn apng_without_iend_is_not_complete() {
        let apng = crate::hostile::seed_apng();
        assert!(decode_animation(&apng).is_some());
        let truncated = &apng[..apng.len() - 12];
        assert!(decode_animation(truncated).is_none());
    }

    #[test]
    fn player_tolerates_empty_and_out_of_range_state() {
        let empty = Animation {
            kind: AnimKind::Gif,
            width: 0,
            height: 0,
            frames: Vec::new(),
            loop_count: None,
        };
        let mut player = Player::new(empty);
        assert_eq!(player.current_image().width, 1, "placeholder, no panic");
        assert!(!player.advance(u64::MAX));
        assert_eq!(player.step_frame(1), 0);

        let frames = vec![AnimFrame {
            image: Image::new(1, 1, vec![0xff00_0000]),
            delay_ms: 100,
        }];
        let mut player = Player::new(Animation {
            kind: AnimKind::Gif,
            width: 1,
            height: 1,
            frames,
            loop_count: None,
        });
        player.frame = 999;
        let _ = player.current_image();
        player.advance(u64::MAX);
        assert!(player.frame < 1);
    }
}
