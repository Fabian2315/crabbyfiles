//! Recorded display list: the bridge between the CPU [`Painter`] and
//! the GPU quad pipeline.
//!
//! Draw code paints through a recording painter
//! ([`Painter::recording`]); every operation becomes a [`GpuQuad`] in
//! painter's order, with the current clip captured as a
//! [`QuadBatch`] scissor. Backgrounds, rows, borders, lines (icon
//! strokes), gradients, and shadows are SDF quads; text is glyph-atlas
//! quads (deduplicated per frame); thumbnails/previews are image-atlas
//! quads; filled polygons (folder/page icon shapes, which have no SDF
//! quad form) are rasterized once per unique shape into a tile of the
//! image atlas and drawn as image quads — still one batched GPU draw
//! sequence, with the CPU work bounded by the number of *unique* icon
//! shapes, not the number of rows.
//!
//! The same scene can be replayed onto a CPU [`Framebuffer`]
//! ([`Scene::render_cpu`]) with output identical to painting directly
//! (same ops, same order, same clip pixel set, same integer blending
//! for glyphs/tiles/images). That is the fallback when Vulkan is
//! unavailable or presentation fails mid-frame: the frame is never
//! lost and never changes appearance. GPU output matches the CPU
//! replay up to float-vs-integer rounding (a few units per channel at
//! anti-aliased edges; measured in tests and `docs/PERFORMANCE.md`).
//!
//! Legacy clip semantics are preserved exactly: shape ops honor the
//! painter clip, while glyph and image blits ignore it (they always
//! have — text is fitted/clipped by layout code instead). Unifying
//! that is a separate, visible behavior change.

use std::collections::HashMap;

use crabby_text::AlphaBitmap;
use foundation::{Color, Point, Rect};

use crate::framebuffer::Framebuffer;
use crate::gpu::{GlyphAtlas, GpuImage, GpuQuad, QuadBatch};
use crate::image::Image;
use crate::painter::Painter;

/// Per-frame scene composition, for perf logging and honest reporting
/// of what ran on the GPU vs the CPU.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SceneStats {
    pub quads: usize,
    pub sdf_quads: usize,
    pub glyph_quads: usize,
    pub image_quads: usize,
    pub batches: usize,
    /// Unique glyph bitmaps packed into the atlas.
    pub unique_glyphs: usize,
    /// Unique polygon shapes CPU-rasterized into atlas tiles.
    pub polygon_tiles: usize,
    pub glyph_atlas_bytes: usize,
    pub image_atlas_bytes: usize,
    /// Atlas capacity exceeded: scene cannot be presented or replayed;
    /// the caller must redraw with the CPU painter.
    pub overflow: bool,
}

const GLYPH_ATLAS_W: u32 = 1024;
const GLYPH_ATLAS_MAX_H: u32 = 2048;
const IMAGE_ATLAS_W: u32 = 2048;
const IMAGE_ATLAS_MAX_H: u32 = 4096;

/// Shelf packer over a growable pixel buffer (`bpp` bytes per pixel).
struct Atlas {
    width: u32,
    max_height: u32,
    bpp: usize,
    pixels: Vec<u8>,
    shelf_x: u32,
    shelf_y: u32,
    shelf_h: u32,
    used_height: u32,
}

impl Atlas {
    fn new(width: u32, max_height: u32, bpp: usize) -> Self {
        Self {
            width,
            max_height,
            bpp,
            pixels: Vec::new(),
            shelf_x: 0,
            shelf_y: 0,
            shelf_h: 0,
            used_height: 0,
        }
    }

    /// Allocate a `w`x`h` tile with `pad` px of padding on every side
    /// (linear-filter bleed guard). Returns the inner tile origin.
    fn pack(&mut self, w: u32, h: u32, pad: u32) -> Option<(u32, u32)> {
        let aw = w.checked_add(pad.checked_mul(2)?)?;
        let ah = h.checked_add(pad.checked_mul(2)?)?;
        if aw > self.width || ah > self.max_height {
            return None;
        }
        if self.shelf_x + aw > self.width {
            self.shelf_y += self.shelf_h;
            self.shelf_x = 0;
            self.shelf_h = 0;
        }
        if self.shelf_y + ah > self.max_height {
            return None;
        }
        let (x, y) = (self.shelf_x + pad, self.shelf_y + pad);
        self.shelf_x += aw;
        self.shelf_h = self.shelf_h.max(ah);
        self.used_height = self.used_height.max(self.shelf_y + ah);
        let needed = (self.width * self.used_height) as usize * self.bpp;
        if self.pixels.len() < needed {
            self.pixels.resize(needed, 0);
        }
        Some((x, y))
    }

    fn set_pixel(&mut self, x: u32, y: u32, bytes: &[u8]) {
        let i = ((y * self.width + x) as usize) * self.bpp;
        self.pixels[i..i + self.bpp].copy_from_slice(&bytes[..self.bpp]);
    }

    fn pixel(&self, x: u32, y: u32) -> &[u8] {
        let i = ((y * self.width + x) as usize) * self.bpp;
        &self.pixels[i..i + self.bpp]
    }

    /// Trim to the used height (at least 1 row) for upload.
    fn finish(mut self) -> (u32, u32, Vec<u8>) {
        let height = self.used_height.max(1);
        self.pixels
            .truncate((self.width * height) as usize * self.bpp);
        if self.pixels.is_empty() {
            self.pixels
                .resize((self.width * height) as usize * self.bpp, 0);
        }
        (self.width, height, self.pixels)
    }
}

fn fnv1a(bytes: &[u8], mut hash: u64) -> u64 {
    // 8 bytes at a time: atlas hashing runs per frame.
    let mut chunks = bytes.chunks_exact(8);
    for chunk in &mut chunks {
        hash ^= u64::from_le_bytes(chunk.try_into().expect("8 bytes"));
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    for &byte in chunks.remainder() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn color_f32(color: Color) -> [f32; 4] {
    [
        f32::from(color.r) / 255.0,
        f32::from(color.g) / 255.0,
        f32::from(color.b) / 255.0,
        f32::from(color.a) / 255.0,
    ]
}

fn color_from_f32(color: [f32; 4]) -> Color {
    let ch = |v: f32| (v.clamp(0.0, 1.0) * 255.0).round() as u8;
    Color::rgba(ch(color[0]), ch(color[1]), ch(color[2]), ch(color[3]))
}

/// Integer scissor for a float clip, matching the CPU rasterizer's
/// pixel-center rule: pixel `x` is drawn iff `left - 0.5 <= x <
/// right - 0.5`.
fn clip_scissor(clip: Rect, width: u32, height: u32) -> [i32; 4] {
    // Dimensions past i32::MAX would wrap negative in the cast
    // and panic the clamp; cap them (no real surface is wider).
    let width = width.min(i32::MAX as u32) as i32;
    let height = height.min(i32::MAX as u32) as i32;
    let x0 = ((clip.left() - 0.5).ceil() as i32).clamp(0, width);
    let y0 = ((clip.top() - 0.5).ceil() as i32).clamp(0, height);
    let x1 = ((clip.right() - 0.5).ceil() as i32).clamp(x0, width);
    let y1 = ((clip.bottom() - 0.5).ceil() as i32).clamp(y0, height);
    [x0, y0, x1 - x0, y1 - y0]
}

/// A recorded frame: quads + clip batches + packed atlases.
pub struct Scene {
    width: u32,
    height: u32,
    quads: Vec<GpuQuad>,
    batches: Vec<QuadBatch>,
    glyph_atlas: Atlas,
    image_atlas: Atlas,
    /// hash -> (x, y, w, h) candidates for glyph dedup.
    glyph_cache: HashMap<u64, Vec<(u32, u32, u32, u32)>>,
    /// hash -> (relative points, color, x, y, w, h) for polygon tiles.
    polygon_cache: HashMap<u64, Vec<(Vec<Point>, Color, u32, u32, u32, u32)>>,
    stats: SceneStats,
    finished: Option<(GlyphAtlas, GpuImage)>,
}

impl Scene {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            quads: Vec::new(),
            batches: Vec::new(),
            glyph_atlas: Atlas::new(GLYPH_ATLAS_W, GLYPH_ATLAS_MAX_H, 1),
            image_atlas: Atlas::new(IMAGE_ATLAS_W, IMAGE_ATLAS_MAX_H, 4),
            glyph_cache: HashMap::new(),
            polygon_cache: HashMap::new(),
            stats: SceneStats::default(),
            finished: None,
        }
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn quads(&self) -> &[GpuQuad] {
        &self.quads
    }

    pub fn batches(&self) -> &[QuadBatch] {
        &self.batches
    }

    pub fn stats(&self) -> SceneStats {
        let mut stats = self.stats;
        stats.quads = self.quads.len();
        stats.batches = self.batches.len();
        if let Some((glyph, image)) = &self.finished {
            stats.glyph_atlas_bytes = glyph.alpha.len();
            stats.image_atlas_bytes = image.rgba.len();
        }
        stats
    }

    pub fn overflow(&self) -> bool {
        self.stats.overflow
    }

    /// Seal the atlases (trim to used height). Call once after
    /// recording, before presenting or replaying.
    pub fn finish(&mut self) {
        if self.finished.is_some() {
            return;
        }
        let glyph_h = self.glyph_atlas.used_height.max(1);
        let image_h = self.image_atlas.used_height.max(1);
        self.normalize_uvs(glyph_h, image_h);
        // Atlases are moved out via replacement with empty ones.
        let glyph = std::mem::replace(
            &mut self.glyph_atlas,
            Atlas::new(GLYPH_ATLAS_W, GLYPH_ATLAS_MAX_H, 1),
        );
        let image = std::mem::replace(
            &mut self.image_atlas,
            Atlas::new(IMAGE_ATLAS_W, IMAGE_ATLAS_MAX_H, 4),
        );
        let (gw, gh, alpha) = glyph.finish();
        let (iw, ih, rgba) = image.finish();
        self.finished = Some((
            GlyphAtlas {
                width: gw,
                height: gh,
                alpha,
            },
            GpuImage {
                width: iw,
                height: ih,
                rgba,
            },
        ));
    }

    pub fn glyph_atlas(&self) -> Option<&GlyphAtlas> {
        self.finished.as_ref().map(|(g, _)| g)
    }

    pub fn image_atlas(&self) -> Option<&GpuImage> {
        self.finished.as_ref().map(|(_, i)| i)
    }

    /// Content hash for identical-frame skipping. Covers quads,
    /// batches, and atlas bytes.
    pub fn content_hash(&self) -> u64 {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        let mut mix = |bytes: &[u8]| hash = fnv1a(bytes, hash);
        mix(&self.width.to_le_bytes());
        mix(&self.height.to_le_bytes());
        // Overflow and seal state are part of the frame's
        // identity: a capped/sealed scene must never hash as
        // the complete frame it truncated.
        mix(&[
            u8::from(self.stats.overflow),
            u8::from(self.finished.is_some()),
        ]);
        for quad in &self.quads {
            // GpuQuad is plain data; hash its discriminant + fields
            // via a stable textual-free encoding of the float bits.
            let (tag, values): (u8, [f32; 10]) = match *quad {
                GpuQuad::RoundedRect {
                    rect,
                    radius,
                    color,
                } => (
                    0,
                    [
                        rect[0], rect[1], rect[2], rect[3], radius, color[0], color[1], color[2],
                        color[3], 0.0,
                    ],
                ),
                GpuQuad::Glyph { rect, uv, color } => (
                    1,
                    [
                        rect[0], rect[1], rect[2], rect[3], uv[0], uv[1], uv[2], uv[3], color[0],
                        color[3],
                    ],
                ),
                GpuQuad::Image { rect, uv, color } => (
                    2,
                    [
                        rect[0], rect[1], rect[2], rect[3], uv[0], uv[1], uv[2], uv[3], color[0],
                        color[3],
                    ],
                ),
                GpuQuad::Border {
                    rect,
                    radius,
                    width,
                    color,
                } => (
                    3,
                    [
                        rect[0], rect[1], rect[2], rect[3], radius, width, color[0], color[1],
                        color[2], color[3],
                    ],
                ),
                GpuQuad::Line {
                    from,
                    to,
                    width,
                    color,
                } => (
                    4,
                    [
                        from[0], from[1], to[0], to[1], width, color[0], color[1], color[2],
                        color[3], 0.0,
                    ],
                ),
                GpuQuad::Gradient {
                    rect,
                    radius,
                    top,
                    bottom,
                } => (
                    5,
                    [
                        rect[0], rect[1], rect[2], rect[3], radius, top[0], top[3], bottom[0],
                        bottom[3], 0.0,
                    ],
                ),
                GpuQuad::Shadow {
                    rect,
                    radius,
                    offset,
                    blur,
                    color,
                } => (
                    6,
                    [
                        rect[0], rect[1], rect[2], rect[3], radius, offset[0], offset[1], blur,
                        color[0], color[3],
                    ],
                ),
            };
            mix(&[tag]);
            for value in values {
                mix(&value.to_bits().to_le_bytes());
            }
            // Full color for glyph/image/gradient (channels the
            // compact encoding above only sampled).
            match *quad {
                GpuQuad::Glyph { color, .. } | GpuQuad::Image { color, .. } => {
                    for value in color {
                        mix(&value.to_bits().to_le_bytes());
                    }
                }
                GpuQuad::Gradient { top, bottom, .. } => {
                    for value in top.iter().chain(bottom.iter()) {
                        mix(&value.to_bits().to_le_bytes());
                    }
                }
                GpuQuad::Shadow { color, .. } => {
                    for value in color {
                        mix(&value.to_bits().to_le_bytes());
                    }
                }
                _ => {}
            }
        }
        for batch in &self.batches {
            for value in batch.clip {
                mix(&value.to_le_bytes());
            }
            mix(&batch.start.to_le_bytes());
            mix(&batch.count.to_le_bytes());
        }
        if let Some((glyph, image)) = &self.finished {
            mix(&glyph.width.to_le_bytes());
            mix(&glyph.height.to_le_bytes());
            mix(&glyph.alpha);
            mix(&image.width.to_le_bytes());
            mix(&image.height.to_le_bytes());
            mix(&image.rgba);
        } else {
            // Before finish() the atlas pixels are the frame
            // content too; hashing only quad UVs would collide
            // scenes that differ only in glyph/image coverage.
            mix(&self.glyph_atlas.used_height.to_le_bytes());
            mix(&self.glyph_atlas.pixels);
            mix(&self.image_atlas.used_height.to_le_bytes());
            mix(&self.image_atlas.pixels);
        }
        hash
    }

    /// True when recording is sealed by finish(): further
    /// recording is refused and reported as overflow (caller
    /// redraws on CPU) instead of appending quads whose UVs
    /// were never normalized or indexing the emptied atlases
    /// through the dedup caches.
    fn sealed(&mut self) -> bool {
        if self.finished.is_some() {
            self.stats.overflow = true;
            true
        } else {
            false
        }
    }

    fn push_quad(&mut self, quad: GpuQuad, clip: Rect) {
        if self.sealed() {
            return;
        }
        // Bounded display list: past the cap the scene reports
        // overflow (caller redraws on CPU) instead of growing
        // without limit under a runaway/hostile draw routine.
        const MAX_QUADS: usize = 131_072;
        if self.quads.len() >= MAX_QUADS {
            self.stats.overflow = true;
            return;
        }
        let scissor = clip_scissor(clip, self.width, self.height);
        match self.batches.last_mut() {
            Some(batch) if batch.clip == scissor => batch.count += 1,
            _ => self.batches.push(QuadBatch {
                clip: scissor,
                start: self.quads.len() as u32,
                count: 1,
            }),
        }
        match quad {
            GpuQuad::Glyph { .. } => self.stats.glyph_quads += 1,
            GpuQuad::Image { .. } => self.stats.image_quads += 1,
            _ => self.stats.sdf_quads += 1,
        }
        self.quads.push(quad);
    }

    fn full_clip(&self) -> Rect {
        Rect::new(0.0, 0.0, self.width as f32, self.height as f32)
    }

    // -- Recording entry points (called by Painter) -------------------

    pub(crate) fn fill_rect(&mut self, rect: Rect, color: Color, clip: Rect) {
        self.rounded_rect(rect, 0.0, color, clip);
    }

    pub(crate) fn rounded_rect(&mut self, rect: Rect, radius: f32, color: Color, clip: Rect) {
        if !finite_rect(rect) || rect.is_empty() || color.a == 0 {
            return;
        }
        let radius = sane_nonneg(radius, 4096.0);
        self.push_quad(
            GpuQuad::RoundedRect {
                rect: [rect.x(), rect.y(), rect.width(), rect.height()],
                radius,
                color: color_f32(color),
            },
            clip,
        );
    }

    pub(crate) fn border(&mut self, rect: Rect, radius: f32, width: f32, color: Color, clip: Rect) {
        if !finite_rect(rect)
            || rect.is_empty()
            || !(width > 0.0 && width.is_finite())
            || color.a == 0
        {
            return;
        }
        let radius = sane_nonneg(radius, 4096.0);
        let width = width.min(4096.0);
        self.push_quad(
            GpuQuad::Border {
                rect: [rect.x(), rect.y(), rect.width(), rect.height()],
                radius,
                width,
                color: color_f32(color),
            },
            clip,
        );
    }

    pub(crate) fn line(&mut self, from: Point, to: Point, width: f32, color: Color, clip: Rect) {
        if !(width > 0.0 && width.is_finite())
            || color.a == 0
            || !(from.x.is_finite() && from.y.is_finite() && to.x.is_finite() && to.y.is_finite())
        {
            return;
        }
        let width = width.min(4096.0);
        self.push_quad(
            GpuQuad::Line {
                from: [from.x, from.y],
                to: [to.x, to.y],
                width,
                color: color_f32(color),
            },
            clip,
        );
    }

    pub(crate) fn circle(&mut self, center: Point, radius: f32, color: Color, clip: Rect) {
        if !(radius > 0.0 && radius.is_finite())
            || color.a == 0
            || !(center.x.is_finite() && center.y.is_finite())
        {
            return;
        }
        let radius = radius.min(1_000_000.0);
        self.rounded_rect(
            Rect::new(
                center.x - radius,
                center.y - radius,
                radius * 2.0,
                radius * 2.0,
            ),
            radius,
            color,
            clip,
        );
    }

    pub(crate) fn circle_border(
        &mut self,
        center: Point,
        radius: f32,
        width: f32,
        color: Color,
        clip: Rect,
    ) {
        if !(radius > 0.0 && radius.is_finite())
            || !(width > 0.0 && width.is_finite())
            || color.a == 0
            || !(center.x.is_finite() && center.y.is_finite())
        {
            return;
        }
        let radius = radius.min(1_000_000.0);
        let width = width.min(4096.0);
        // Border whose stroke path is the circle of `radius`:
        // outer rect/radius grow by half the stroke width.
        let outer = radius + width / 2.0;
        self.border(
            Rect::new(center.x - outer, center.y - outer, outer * 2.0, outer * 2.0),
            outer,
            width,
            color,
            clip,
        );
    }

    pub(crate) fn gradient(
        &mut self,
        rect: Rect,
        radius: f32,
        top: Color,
        bottom: Color,
        clip: Rect,
    ) {
        if !finite_rect(rect) || rect.is_empty() || (top.a == 0 && bottom.a == 0) {
            return;
        }
        let radius = sane_nonneg(radius, 4096.0);
        self.push_quad(
            GpuQuad::Gradient {
                rect: [rect.x(), rect.y(), rect.width(), rect.height()],
                radius,
                top: color_f32(top),
                bottom: color_f32(bottom),
            },
            clip,
        );
    }

    pub(crate) fn shadow(
        &mut self,
        rect: Rect,
        radius: f32,
        offset: Point,
        blur: f32,
        color: Color,
        clip: Rect,
    ) {
        if !finite_rect(rect)
            || rect.is_empty()
            || !(blur > 0.0 && blur.is_finite())
            || color.a == 0
            || !(offset.x.is_finite() && offset.y.is_finite())
        {
            return;
        }
        let radius = sane_nonneg(radius, 4096.0);
        let blur = blur.min(512.0);
        self.push_quad(
            GpuQuad::Shadow {
                rect: [rect.x(), rect.y(), rect.width(), rect.height()],
                radius,
                offset: [offset.x, offset.y],
                blur,
                color: color_f32(color),
            },
            clip,
        );
    }

    /// Filled polygon: rasterize the unique shape into an image-atlas
    /// tile (deduplicated by relative points + color + size) and draw
    /// it as a 1:1 image quad under the painter clip.
    pub(crate) fn polygon(&mut self, points: &[Point], color: Color, clip: Rect) {
        if self.sealed() {
            return;
        }
        if points.len() < 3
            || color.a == 0
            || points.iter().any(|p| !(p.x.is_finite() && p.y.is_finite()))
        {
            return;
        }
        let (mut min_x, mut min_y) = (f32::MAX, f32::MAX);
        let (mut max_x, mut max_y) = (f32::MIN, f32::MIN);
        for pt in points {
            min_x = min_x.min(pt.x);
            min_y = min_y.min(pt.y);
            max_x = max_x.max(pt.x);
            max_y = max_y.max(pt.y);
        }
        // Extreme finite coordinates must not overflow the
        // tile-origin arithmetic, and a tile that cannot fit
        // the atlas reports overflow instead of wrapping.
        if min_x < i32::MIN as f32
            || max_x > i32::MAX as f32
            || min_y < i32::MIN as f32
            || max_y > i32::MAX as f32
            || max_x - min_x > (IMAGE_ATLAS_W - 2) as f32
            || max_y - min_y > (IMAGE_ATLAS_MAX_H - 2) as f32
        {
            self.stats.overflow = true;
            return;
        }
        // Tile covers the AA fringe: 1px around the bounding box.
        let origin_x = (min_x.floor() as i32).saturating_sub(1);
        let origin_y = (min_y.floor() as i32).saturating_sub(1);
        let tile_w = (max_x.ceil() as i64 + 1 - i64::from(origin_x)).max(1) as u32;
        let tile_h = (max_y.ceil() as i64 + 1 - i64::from(origin_y)).max(1) as u32;
        let relative: Vec<Point> = points
            .iter()
            .map(|pt| Point::new(pt.x - origin_x as f32, pt.y - origin_y as f32))
            .collect();
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        hash = fnv1a(&color.to_argb_u32().to_le_bytes(), hash);
        hash = fnv1a(&tile_w.to_le_bytes(), hash);
        hash = fnv1a(&tile_h.to_le_bytes(), hash);
        for pt in &relative {
            hash = fnv1a(&pt.x.to_bits().to_le_bytes(), hash);
            hash = fnv1a(&pt.y.to_bits().to_le_bytes(), hash);
        }
        let cached = self.polygon_cache.get(&hash).and_then(|candidates| {
            candidates
                .iter()
                .find(|(pts, c, _, _, w, h)| {
                    *c == color
                        && *w == tile_w
                        && *h == tile_h
                        && pts.len() == relative.len()
                        && pts
                            .iter()
                            .zip(&relative)
                            .all(|(a, b)| a.x == b.x && a.y == b.y)
                })
                .map(|(_, _, x, y, _, _)| (*x, *y))
        });
        let (tile_x, tile_y) = match cached {
            Some(pos) => pos,
            None => {
                let Some((x, y)) = self.image_atlas.pack(tile_w, tile_h, 1) else {
                    self.stats.overflow = true;
                    return;
                };
                // Rasterize over transparent; straight-alpha tile
                // pixels composite identically to direct painting.
                let mut tile = Framebuffer::new(tile_w, tile_h);
                {
                    let mut painter = Painter::new(&mut tile);
                    painter.polygon(&relative, color);
                }
                for row in 0..tile_h {
                    for col in 0..tile_w {
                        let px = tile.get_pixel(col as i32, row as i32);
                        self.image_atlas
                            .set_pixel(x + col, y + row, &[px.r, px.g, px.b, px.a]);
                    }
                }
                self.polygon_cache
                    .entry(hash)
                    .or_default()
                    .push((relative, color, x, y, tile_w, tile_h));
                self.stats.polygon_tiles += 1;
                (x, y)
            }
        };
        // UVs are stored in atlas pixel space during recording (the
        // finished atlas height is not known yet) and normalized to
        // 0..1 by finish().
        self.push_quad(
            GpuQuad::Image {
                rect: [
                    origin_x as f32,
                    origin_y as f32,
                    tile_w as f32,
                    tile_h as f32,
                ],
                uv: [
                    tile_x as f32,
                    tile_y as f32,
                    (tile_x + tile_w) as f32,
                    (tile_y + tile_h) as f32,
                ],
                color: [1.0, 1.0, 1.0, 1.0],
            },
            clip,
        );
    }

    /// Glyph coverage bitmap at integer position. Ignores the painter
    /// clip, matching the legacy CPU blit.
    pub(crate) fn glyph(&mut self, bmp: &AlphaBitmap, x: i32, y: i32, color: Color) {
        if self.sealed() {
            return;
        }
        if bmp.width == 0
            || bmp.height == 0
            || color.a == 0
            || (bmp.data.len() as u64) < u64::from(bmp.width) * u64::from(bmp.height)
        {
            return;
        }
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        hash = fnv1a(&bmp.width.to_le_bytes(), hash);
        hash = fnv1a(&bmp.height.to_le_bytes(), hash);
        hash = fnv1a(
            &bmp.data[..(u64::from(bmp.width) * u64::from(bmp.height)) as usize],
            hash,
        );
        let cached = self.glyph_cache.get(&hash).and_then(|candidates| {
            candidates
                .iter()
                .find(|&&(gx, gy, gw, gh)| {
                    gw == bmp.width
                        && gh == bmp.height
                        && (0..gh).all(|row| {
                            (0..gw).all(|col| {
                                self.glyph_atlas.pixel(gx + col, gy + row)[0]
                                    == bmp.data[(row * gw + col) as usize]
                            })
                        })
                })
                .map(|&(gx, gy, _, _)| (gx, gy))
        });
        let (gx, gy) = match cached {
            Some(pos) => pos,
            None => {
                let Some((x, y)) = self.glyph_atlas.pack(bmp.width, bmp.height, 1) else {
                    self.stats.overflow = true;
                    return;
                };
                for row in 0..bmp.height {
                    for col in 0..bmp.width {
                        let cov = bmp.data[(row * bmp.width + col) as usize];
                        self.glyph_atlas.set_pixel(x + col, y + row, &[cov]);
                    }
                }
                self.glyph_cache
                    .entry(hash)
                    .or_default()
                    .push((x, y, bmp.width, bmp.height));
                self.stats.unique_glyphs += 1;
                (x, y)
            }
        };
        let clip = self.full_clip();
        self.push_quad(
            GpuQuad::Glyph {
                rect: [x as f32, y as f32, bmp.width as f32, bmp.height as f32],
                uv: [
                    gx as f32,
                    gy as f32,
                    (gx + bmp.width) as f32,
                    (gy + bmp.height) as f32,
                ],
                color: color_f32(color),
            },
            clip,
        );
    }

    /// Image scaled to fit `max_w`x`max_h` (never up), matching the
    /// legacy CPU blit geometry. Ignores the painter clip. Returns
    /// the drawn height.
    pub(crate) fn image_scaled(
        &mut self,
        img: &Image,
        x: f32,
        y: f32,
        max_w: f32,
        max_h: f32,
    ) -> f32 {
        if self.sealed() {
            return 0.0;
        }
        if img.is_empty()
            || !img.is_consistent()
            || !(x.is_finite() && y.is_finite() && max_w.is_finite() && max_h.is_finite())
            || max_w <= 0.0
            || max_h <= 0.0
        {
            return 0.0;
        }
        let scale = (max_w / img.width as f32)
            .min(max_h / img.height as f32)
            .min(1.0);
        let dw = ((img.width as f32 * scale) as u32).max(1);
        let dh = ((img.height as f32 * scale) as u32).max(1);
        let Some((tx, ty)) = self.image_atlas.pack(img.width, img.height, 1) else {
            self.stats.overflow = true;
            return dh as f32;
        };
        for row in 0..img.height {
            for col in 0..img.width {
                let px = Color::from_argb_u32(img.pixel(col, row));
                self.image_atlas
                    .set_pixel(tx + col, ty + row, &[px.r, px.g, px.b, px.a]);
            }
        }
        // Edge-replicate the 1px pad so linear sampling at the tile
        // border clamps like the CPU bilinear sampler instead of
        // bleeding into neighbouring tiles.
        for col in 0..img.width {
            let top = self.image_atlas.pixel(tx + col, ty).to_vec();
            let bottom = self
                .image_atlas
                .pixel(tx + col, ty + img.height - 1)
                .to_vec();
            self.image_atlas.set_pixel(tx + col, ty - 1, &top);
            self.image_atlas
                .set_pixel(tx + col, ty + img.height, &bottom);
        }
        for row in 0..img.height {
            let left = self.image_atlas.pixel(tx, ty + row).to_vec();
            let right = self
                .image_atlas
                .pixel(tx + img.width - 1, ty + row)
                .to_vec();
            self.image_atlas.set_pixel(tx - 1, ty + row, &left);
            self.image_atlas.set_pixel(tx + img.width, ty + row, &right);
        }
        let clip = self.full_clip();
        self.push_quad(
            GpuQuad::Image {
                rect: [(x as i32) as f32, (y as i32) as f32, dw as f32, dh as f32],
                uv: [
                    tx as f32,
                    ty as f32,
                    (tx + img.width) as f32,
                    (ty + img.height) as f32,
                ],
                color: [1.0, 1.0, 1.0, 1.0],
            },
            clip,
        );
        dh as f32
    }

    /// Normalize pixel-space UVs (stored during recording, when the
    /// finished atlas height was unknown) to 0..1. Idempotent via the
    /// `finished` seal: call through [`Scene::finish`].
    fn normalize_uvs(&mut self, glyph_h: u32, image_h: u32) {
        let (gw, ih) = (GLYPH_ATLAS_W as f32, IMAGE_ATLAS_W as f32);
        for quad in &mut self.quads {
            match quad {
                GpuQuad::Glyph { uv, .. } => {
                    uv[0] /= gw;
                    uv[2] /= gw;
                    uv[1] /= glyph_h as f32;
                    uv[3] /= glyph_h as f32;
                }
                GpuQuad::Image { uv, .. } => {
                    uv[0] /= ih;
                    uv[2] /= ih;
                    uv[1] /= image_h as f32;
                    uv[3] /= image_h as f32;
                }
                _ => {}
            }
        }
    }

    /// Replay onto a CPU framebuffer (must be scene-sized; resized by
    /// the caller). Identical to direct CPU painting; see module docs.
    /// Requires [`Scene::finish`] first.
    pub fn render_cpu(&self, fb: &mut Framebuffer) {
        if fb.is_empty() {
            return;
        }
        let Some((glyph_atlas, image_atlas)) = &self.finished else {
            debug_assert!(false, "Scene::render_cpu before finish()");
            return;
        };
        let mut quad_index = 0usize;
        for batch in &self.batches {
            let clip = Rect::new(
                batch.clip[0] as f32,
                batch.clip[1] as f32,
                batch.clip[2] as f32,
                batch.clip[3] as f32,
            );
            for _ in 0..batch.count {
                let Some(&quad) = self.quads.get(quad_index) else {
                    return;
                };
                quad_index += 1;
                match quad {
                    GpuQuad::RoundedRect {
                        rect,
                        radius,
                        color,
                    } => {
                        let mut p = Painter::new(fb);
                        p.set_clip(clip);
                        p.rounded_rect(
                            Rect::new(rect[0], rect[1], rect[2], rect[3]),
                            radius,
                            color_from_f32(color),
                        );
                    }
                    GpuQuad::Border {
                        rect,
                        radius,
                        width,
                        color,
                    } => {
                        let mut p = Painter::new(fb);
                        p.set_clip(clip);
                        p.border(
                            Rect::new(rect[0], rect[1], rect[2], rect[3]),
                            radius,
                            width,
                            color_from_f32(color),
                        );
                    }
                    GpuQuad::Line {
                        from,
                        to,
                        width,
                        color,
                    } => {
                        let mut p = Painter::new(fb);
                        p.set_clip(clip);
                        p.line(
                            Point::new(from[0], from[1]),
                            Point::new(to[0], to[1]),
                            width,
                            color_from_f32(color),
                        );
                    }
                    GpuQuad::Gradient {
                        rect,
                        radius,
                        top,
                        bottom,
                    } => {
                        let mut p = Painter::new(fb);
                        p.set_clip(clip);
                        p.rounded_rect_gradient(
                            Rect::new(rect[0], rect[1], rect[2], rect[3]),
                            radius,
                            color_from_f32(top),
                            color_from_f32(bottom),
                        );
                    }
                    GpuQuad::Shadow {
                        rect,
                        radius,
                        offset,
                        blur,
                        color,
                    } => {
                        let mut p = Painter::new(fb);
                        p.set_clip(clip);
                        p.shadow(
                            Rect::new(rect[0], rect[1], rect[2], rect[3]),
                            radius,
                            Point::new(offset[0], offset[1]),
                            blur,
                            color_from_f32(color),
                        );
                    }
                    GpuQuad::Glyph { rect, uv, color } => {
                        let (sx, sy, sw, sh) =
                            uv_to_pixels(uv, glyph_atlas.width, glyph_atlas.height);
                        blit_glyph_atlas(
                            fb,
                            glyph_atlas,
                            sx,
                            sy,
                            sw,
                            sh,
                            rect[0] as i32,
                            rect[1] as i32,
                            color_from_f32(color),
                        );
                    }
                    GpuQuad::Image { rect, uv, color } => {
                        let (sx, sy, sw, sh) =
                            uv_to_pixels(uv, image_atlas.width, image_atlas.height);
                        blit_image_atlas(
                            fb,
                            image_atlas,
                            sx,
                            sy,
                            sw,
                            sh,
                            rect,
                            color_from_f32(color),
                            batch.clip,
                        );
                    }
                }
            }
        }
    }
}

fn finite_rect(rect: Rect) -> bool {
    rect.x().is_finite()
        && rect.y().is_finite()
        && rect.width().is_finite()
        && rect.height().is_finite()
}

fn sane_nonneg(v: f32, max: f32) -> f32 {
    if v.is_finite() {
        v.clamp(0.0, max)
    } else {
        0.0
    }
}

fn uv_to_pixels(uv: [f32; 4], atlas_w: u32, atlas_h: u32) -> (u32, u32, u32, u32) {
    let px = |v: f32, dim: u32| {
        if v.is_finite() {
            (v.clamp(0.0, 1.0) * dim as f32).round() as u32
        } else {
            0
        }
    };
    let x0 = px(uv[0], atlas_w);
    let y0 = px(uv[1], atlas_h);
    let x1 = px(uv[2], atlas_w);
    let y1 = px(uv[3], atlas_h);
    (x0, y0, x1.saturating_sub(x0), y1.saturating_sub(y0))
}

/// CPU glyph blit with the legacy integer alpha math
/// (`a = coverage * color.a / 255`, truncating).
fn blit_glyph_atlas(
    fb: &mut Framebuffer,
    atlas: &GlyphAtlas,
    sx: u32,
    sy: u32,
    sw: u32,
    sh: u32,
    x: i32,
    y: i32,
    color: Color,
) {
    if color.a == 0 || fb.is_empty() {
        return;
    }
    let fw = fb.width() as i32;
    let fh = fb.height() as i32;
    let x0 = x.max(0);
    let x1 = (x + sw as i32).min(fw);
    if x1 <= x0 {
        return;
    }
    let pixels = fb.pixels_mut();
    for row in 0..sh as i32 {
        let fy = y + row;
        if fy < 0 || fy >= fh {
            continue;
        }
        let src_row = ((sy as i32 + row) * atlas.width as i32) as usize;
        let dst_row = (fy * fw) as usize;
        for fx in x0..x1 {
            let cov = atlas.alpha[src_row + (sx as i32 + (fx - x)) as usize];
            if cov == 0 {
                continue;
            }
            let a = (u32::from(cov) * u32::from(color.a) / 255) as u8;
            if a == 0 {
                continue;
            }
            let i = dst_row + fx as usize;
            pixels[i] = if a == 255 {
                color.to_argb_u32()
            } else {
                Color::rgba(color.r, color.g, color.b, a)
                    .blend_over(Color::from_argb_u32(pixels[i]))
                    .to_argb_u32()
            };
        }
    }
}

/// CPU image-quad blit: 1:1 tiles (polygon shapes, unscaled images)
/// blend pixel-exactly under the batch clip; scaled images use the
/// legacy bilinear formula. `color` is white for scene quads but is
/// honored for completeness.
#[allow(clippy::too_many_arguments)]
fn blit_image_atlas(
    fb: &mut Framebuffer,
    atlas: &GpuImage,
    sx: u32,
    sy: u32,
    sw: u32,
    sh: u32,
    rect: [f32; 4],
    color: Color,
    clip: [i32; 4],
) {
    let (ox, oy) = (rect[0] as i32, rect[1] as i32);
    let (dw, dh) = (rect[2] as i32, rect[3] as i32);
    if dw <= 0 || dh <= 0 || sw == 0 || sh == 0 || fb.is_empty() {
        return;
    }
    let sample = |cx: u32, cy: u32| -> Color {
        let i = (((sy + cy) * atlas.width + (sx + cx)) as usize) * 4;
        Color::rgba(
            atlas.rgba[i],
            atlas.rgba[i + 1],
            atlas.rgba[i + 2],
            atlas.rgba[i + 3],
        )
    };
    let tint = |px: Color| -> Color {
        if color == Color::WHITE {
            px
        } else {
            Color::rgba(
                (u32::from(px.r) * u32::from(color.r) / 255) as u8,
                (u32::from(px.g) * u32::from(color.g) / 255) as u8,
                (u32::from(px.b) * u32::from(color.b) / 255) as u8,
                (u32::from(px.a) * u32::from(color.a) / 255) as u8,
            )
        }
    };
    let fw = fb.width() as i32;
    let fh = fb.height() as i32;
    // 1:1 path honors the batch clip (polygon tiles); the scaled
    // path is a thumbnail/preview blit, which ignores clip by legacy
    // semantics (its batch clip is the full frame anyway).
    let one_to_one = dw == sw as i32 && dh == sh as i32;
    let pixels = fb.pixels_mut();
    for dy in 0..dh {
        let fy = oy + dy;
        if fy < 0 || fy >= fh {
            continue;
        }
        if one_to_one && (fy < clip[1] || fy >= clip[1] + clip[3]) {
            continue;
        }
        for dx in 0..dw {
            let fx = ox + dx;
            if fx < 0 || fx >= fw {
                continue;
            }
            if one_to_one && (fx < clip[0] || fx >= clip[0] + clip[2]) {
                continue;
            }
            let px = if one_to_one {
                sample(dx as u32, dy as u32)
            } else {
                let x_ratio = sw as f32 / dw as f32;
                let y_ratio = sh as f32 / dh as f32;
                let src_y = (dy as f32 + 0.5) * y_ratio - 0.5;
                let y0 = src_y.floor().max(0.0) as u32;
                let y1 = (y0 + 1).min(sh - 1);
                let fy_frac = (src_y - y0 as f32).clamp(0.0, 1.0);
                let src_x = (dx as f32 + 0.5) * x_ratio - 0.5;
                let x0 = src_x.floor().max(0.0) as u32;
                let x1 = (x0 + 1).min(sw - 1);
                let fx_frac = (src_x - x0 as f32).clamp(0.0, 1.0);
                let c00 = sample(x0, y0);
                let c10 = sample(x1, y0);
                let c01 = sample(x0, y1);
                let c11 = sample(x1, y1);
                let channel = |a: u8, b: u8, c: u8, d: u8| -> u8 {
                    let top = f32::from(a) + (f32::from(b) - f32::from(a)) * fx_frac;
                    let bottom = f32::from(c) + (f32::from(d) - f32::from(c)) * fx_frac;
                    (top + (bottom - top) * fy_frac).round().clamp(0.0, 255.0) as u8
                };
                Color::rgba(
                    channel(c00.r, c10.r, c01.r, c11.r),
                    channel(c00.g, c10.g, c01.g, c11.g),
                    channel(c00.b, c10.b, c01.b, c11.b),
                    channel(c00.a, c10.a, c01.a, c11.a),
                )
            };
            let px = tint(px);
            if px.a == 0 {
                continue;
            }
            let i = (fy * fw + fx) as usize;
            pixels[i] = if px.a == 255 {
                px.to_argb_u32()
            } else {
                px.blend_over(Color::from_argb_u32(pixels[i])).to_argb_u32()
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_scene() -> Scene {
        let mut scene = Scene::new(120, 90);
        {
            let mut p = Painter::recording(&mut scene);
            p.clear(Color::rgb(240, 240, 240));
            p.shadow(
                Rect::new(20.0, 20.0, 60.0, 40.0),
                8.0,
                Point::new(0.0, 4.0),
                12.0,
                Color::rgba(0, 0, 0, 120),
            );
            p.rounded_rect_gradient(
                Rect::new(20.0, 20.0, 60.0, 40.0),
                8.0,
                Color::WHITE,
                Color::rgb(200, 210, 230),
            );
            p.border(
                Rect::new(20.0, 20.0, 60.0, 40.0),
                8.0,
                1.5,
                Color::rgb(90, 90, 90),
            );
            p.line(
                Point::new(25.0, 55.0),
                Point::new(75.0, 30.0),
                3.0,
                Color::rgb(200, 40, 40),
            );
            p.circle(Point::new(95.0, 30.0), 10.0, Color::rgb(40, 160, 60));
            p.circle_border(Point::new(95.0, 62.0), 9.0, 2.5, Color::rgb(40, 60, 200));
            // Folder-ish polygon, drawn twice (dedup) + clipped row.
            let folder = [
                Point::new(8.0, 68.0),
                Point::new(20.0, 68.0),
                Point::new(24.0, 72.0),
                Point::new(36.0, 72.0),
                Point::new(36.0, 84.0),
                Point::new(8.0, 84.0),
            ];
            p.polygon(&folder, Color::rgb(255, 201, 61));
            let folder2: Vec<Point> = folder
                .iter()
                .map(|pt| Point::new(pt.x + 40.0, pt.y))
                .collect();
            p.polygon(&folder2, Color::rgb(255, 201, 61));
            p.push_clip(Rect::new(0.0, 0.0, 50.0, 90.0));
            p.fill_rect(
                Rect::new(40.0, 5.0, 40.0, 10.0),
                Color::rgba(0, 120, 215, 160),
            );
            p.pop_clip();
            // Glyph bitmap (checker coverage).
            let mut data = vec![0u8; 8 * 10];
            for y in 0..10 {
                for x in 0..8 {
                    data[y * 8 + x] = if (x + y) % 2 == 0 { 255 } else { 90 };
                }
            }
            let bmp = AlphaBitmap {
                width: 8,
                height: 10,
                left: 0,
                top: 0,
                data,
            };
            p.glyph(&bmp, 88, 70, Color::BLACK);
            p.glyph(&bmp, 100, 70, Color::rgb(180, 0, 0));
            // Scaled image.
            let img = Image::new(
                4,
                4,
                (0..16)
                    .map(|i| {
                        Color::rgba((i * 16) as u8, 128, 255 - (i * 16) as u8, 255).to_argb_u32()
                    })
                    .collect(),
            );
            p.image_scaled(&img, 52.0, 66.0, 18.0, 18.0);
        }
        scene.finish();
        scene
    }

    fn direct_cpu() -> Framebuffer {
        let mut fb = Framebuffer::new(120, 90);
        {
            let mut p = Painter::new(&mut fb);
            p.clear(Color::rgb(240, 240, 240));
            p.shadow(
                Rect::new(20.0, 20.0, 60.0, 40.0),
                8.0,
                Point::new(0.0, 4.0),
                12.0,
                Color::rgba(0, 0, 0, 120),
            );
            p.rounded_rect_gradient(
                Rect::new(20.0, 20.0, 60.0, 40.0),
                8.0,
                Color::WHITE,
                Color::rgb(200, 210, 230),
            );
            p.border(
                Rect::new(20.0, 20.0, 60.0, 40.0),
                8.0,
                1.5,
                Color::rgb(90, 90, 90),
            );
            p.line(
                Point::new(25.0, 55.0),
                Point::new(75.0, 30.0),
                3.0,
                Color::rgb(200, 40, 40),
            );
            p.circle(Point::new(95.0, 30.0), 10.0, Color::rgb(40, 160, 60));
            p.circle_border(Point::new(95.0, 62.0), 9.0, 2.5, Color::rgb(40, 60, 200));
            let folder = [
                Point::new(8.0, 68.0),
                Point::new(20.0, 68.0),
                Point::new(24.0, 72.0),
                Point::new(36.0, 72.0),
                Point::new(36.0, 84.0),
                Point::new(8.0, 84.0),
            ];
            p.polygon(&folder, Color::rgb(255, 201, 61));
            let folder2: Vec<Point> = folder
                .iter()
                .map(|pt| Point::new(pt.x + 40.0, pt.y))
                .collect();
            p.polygon(&folder2, Color::rgb(255, 201, 61));
            p.push_clip(Rect::new(0.0, 0.0, 50.0, 90.0));
            p.fill_rect(
                Rect::new(40.0, 5.0, 40.0, 10.0),
                Color::rgba(0, 120, 215, 160),
            );
            p.pop_clip();
            let mut data = vec![0u8; 8 * 10];
            for y in 0..10 {
                for x in 0..8 {
                    data[y * 8 + x] = if (x + y) % 2 == 0 { 255 } else { 90 };
                }
            }
            let bmp = AlphaBitmap {
                width: 8,
                height: 10,
                left: 0,
                top: 0,
                data,
            };
            p.glyph(&bmp, 88, 70, Color::BLACK);
            p.glyph(&bmp, 100, 70, Color::rgb(180, 0, 0));
            let img = Image::new(
                4,
                4,
                (0..16)
                    .map(|i| {
                        Color::rgba((i * 16) as u8, 128, 255 - (i * 16) as u8, 255).to_argb_u32()
                    })
                    .collect(),
            );
            p.image_scaled(&img, 52.0, 66.0, 18.0, 18.0);
        }
        fb
    }

    #[test]
    fn scene_replay_matches_direct_cpu_exactly() {
        let scene = sample_scene();
        let mut replay = Framebuffer::new(120, 90);
        scene.render_cpu(&mut replay);
        let direct = direct_cpu();
        let differing = replay
            .pixels()
            .iter()
            .zip(direct.pixels())
            .filter(|(a, b)| a != b)
            .count();
        assert_eq!(differing, 0, "scene CPU replay must be pixel-identical");
    }

    #[test]
    fn scene_stats_and_dedup() {
        let scene = sample_scene();
        let stats = scene.stats();
        assert!(!stats.overflow);
        assert_eq!(stats.unique_glyphs, 1, "same bitmap twice packs once");
        assert_eq!(stats.polygon_tiles, 1, "same folder shape packs once");
        assert_eq!(stats.glyph_quads, 2);
        // 2 polygon tiles + 1 scaled image.
        assert_eq!(stats.image_quads, 3);
        assert!(stats.sdf_quads >= 7);
        assert_eq!(
            stats.quads,
            stats.sdf_quads + stats.glyph_quads + stats.image_quads
        );
        // Batches partition the quads.
        let covered: u32 = scene.batches().iter().map(|b| b.count).sum();
        assert_eq!(covered as usize, scene.quads().len());
    }

    #[test]
    fn scene_hash_stable_and_sensitive() {
        let a = sample_scene();
        let b = sample_scene();
        assert_eq!(a.content_hash(), b.content_hash());
        let mut c = Scene::new(120, 90);
        {
            let mut p = Painter::recording(&mut c);
            p.clear(Color::BLACK);
        }
        c.finish();
        assert_ne!(a.content_hash(), c.content_hash());
    }

    #[test]
    fn scene_gpu_matches_cpu_replay() {
        // End-to-end on lavapipe where available: the whole scene
        // (SDF shapes, border, line, gradient, shadow, glyph atlas,
        // polygon tiles, scaled image, clip batch) through the Vulkan
        // pipeline vs the CPU replay.
        let scene = sample_scene();
        let mut cpu = Framebuffer::new(120, 90);
        scene.render_cpu(&mut cpu);
        let result = match crate::gpu::render_quads_offscreen_batched(
            120,
            90,
            [0.0, 0.0, 0.0, 1.0],
            scene.quads(),
            scene.batches(),
            scene.glyph_atlas(),
            scene.image_atlas(),
        ) {
            Ok(result) => result,
            Err(crate::gpu::GpuError::Unsupported(why)) => {
                eprintln!("skipping scene GPU comparison: {why}");
                return;
            }
            Err(other) => panic!("scene render should succeed or be Unsupported, got {other}"),
        };
        let mut max_diff = 0i32;
        let mut differing = 0usize;
        let mut sum_sq = 0f64;
        for y in 0..90i32 {
            for x in 0..120i32 {
                let gpu = result.pixels[(y * 120 + x) as usize];
                let cpu_px = cpu.get_pixel(x, y);
                let cpu = [cpu_px.r, cpu_px.g, cpu_px.b, cpu_px.a];
                let diff = (0..4)
                    .map(|ch| (i32::from(gpu[ch]) - i32::from(cpu[ch])).abs())
                    .max()
                    .unwrap();
                max_diff = max_diff.max(diff);
                if diff > 0 {
                    differing += 1;
                }
                sum_sq += f64::from(diff) * f64::from(diff);
            }
        }
        let rmse = (sum_sq / (120.0 * 90.0)).sqrt();
        eprintln!(
            "scene gpu vs cpu on {}: max channel diff {max_diff}, {differing} pixels differ, rmse {rmse:.3}",
            result.device_name
        );
        // Float GPU blending vs integer CPU blending at AA edges;
        // anything beyond a few units is a real divergence.
        assert!(max_diff <= 4, "max channel diff {max_diff}");
        assert!(rmse < 0.5, "rmse {rmse}");
    }
    #[test]
    fn scene_quad_cap_reports_overflow_instead_of_growing() {
        let mut scene = Scene::new(64, 64);
        {
            let mut p = Painter::recording(&mut scene);
            for i in 0..140_000 {
                p.fill_rect(Rect::new((i % 64) as f32, 0.0, 1.0, 1.0), Color::WHITE);
            }
        }
        assert!(scene.overflow());
        assert!(scene.quads().len() <= 131_072);
        assert_eq!(scene.stats().quads, scene.quads().len());
        scene.finish();
        // Replay of a capped scene is still safe.
        let mut fb = Framebuffer::new(64, 64);
        scene.render_cpu(&mut fb);
    }

    #[test]
    fn uv_to_pixels_clamps_hostile_uvs() {
        assert_eq!(
            uv_to_pixels([f32::NAN, -1.0, 2.0, f32::INFINITY], 100, 50),
            (0, 0, 100, 0)
        );
        assert_eq!(
            uv_to_pixels([0.1, 0.2, 0.3, 0.4], 100, 50),
            (10, 10, 20, 10)
        );
    }

    #[test]
    fn proof77_scene_sealed_and_extreme_geometry() {
        // Recording after finish() must not append quads, must
        // not index the sealed (emptied) atlases through the
        // dedup caches, and must report overflow so the caller
        // redraws instead of presenting a stale frame.
        let bmp = AlphaBitmap {
            width: 2,
            height: 2,
            left: 0,
            top: 0,
            data: vec![255, 128, 64, 32],
        };
        let mut scene = Scene::new(32, 32);
        {
            let mut p = Painter::recording(&mut scene);
            p.glyph(&bmp, 0, 0, Color::BLACK);
            p.polygon(
                &[
                    Point::new(0.0, 0.0),
                    Point::new(8.0, 0.0),
                    Point::new(8.0, 8.0),
                ],
                Color::BLACK,
            );
        }
        scene.finish();
        let quads_before = scene.quads().len();
        let hash_before = scene.content_hash();
        {
            let mut p = Painter::recording(&mut scene);
            p.glyph(&bmp, 4, 4, Color::BLACK);
            p.polygon(
                &[
                    Point::new(0.0, 0.0),
                    Point::new(8.0, 0.0),
                    Point::new(8.0, 8.0),
                ],
                Color::BLACK,
            );
            p.fill_rect(Rect::new(0.0, 0.0, 4.0, 4.0), Color::WHITE);
        }
        assert_eq!(scene.quads().len(), quads_before, "sealed scene grew");
        assert!(scene.overflow(), "sealed recording must report overflow");
        assert_ne!(scene.content_hash(), hash_before, "overflow must hash");

        // Extreme finite polygon coordinates must not overflow
        // the tile-origin arithmetic; the tile cannot fit the
        // atlas, so overflow is reported and no quad records.
        let mut scene = Scene::new(32, 32);
        {
            let mut p = Painter::recording(&mut scene);
            p.polygon(
                &[
                    Point::new(-1e30, -1e30),
                    Point::new(1e30, -1e30),
                    Point::new(0.0, 1e30),
                ],
                Color::BLACK,
            );
        }
        assert!(scene.overflow(), "extreme polygon overflow");
        assert!(scene.quads().is_empty(), "extreme polygon recorded");

        // Scene dimensions past i32::MAX must not panic the
        // clip-scissor clamp.
        let mut scene = Scene::new(u32::MAX, 10);
        {
            let mut p = Painter::recording(&mut scene);
            p.fill_rect(Rect::new(0.0, 0.0, 4.0, 4.0), Color::WHITE);
        }
        assert_eq!(scene.quads().len(), 1);

        // Content hash before finish() must cover atlas pixels:
        // two scenes differing only in glyph coverage must not
        // hash identically (identical-frame skipping would
        // present the wrong glyph).
        let glyph_scene = |cov: u8| {
            let mut scene = Scene::new(32, 32);
            let bmp = AlphaBitmap {
                width: 1,
                height: 1,
                left: 0,
                top: 0,
                data: vec![cov],
            };
            {
                let mut p = Painter::recording(&mut scene);
                p.glyph(&bmp, 0, 0, Color::BLACK);
            }
            scene
        };
        assert_ne!(
            glyph_scene(0).content_hash(),
            glyph_scene(255).content_hash(),
            "unfinished atlas not hashed"
        );
    }
}
