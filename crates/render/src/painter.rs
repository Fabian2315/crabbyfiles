//! Anti-aliased 2D painter, in two modes with one API:
//!
//! - CPU mode ([`Painter::new`]): shapes are rasterized into a
//!   [`Framebuffer`] with signed-distance fields — for each pixel in
//!   the shape's bounding box we compute the signed distance to the
//!   edge and turn it into coverage (`clamp(0.5 - distance)`), which
//!   gives clean 1px anti-aliased edges at any position, including
//!   fractional coordinates. This is the always-works baseline.
//! - Recording mode ([`Painter::recording`]): the same calls append
//!   GPU quads to a [`Scene`](crate::scene::Scene) display list
//!   (SDF quads, glyph-atlas quads, image-atlas quads) for the Vulkan
//!   presenter, with CPU replay as the identical-output fallback.
//!
//! Draw code does not know which mode it is in.
//!
//! HiDPI: draw code always uses *logical* pixels. [`Painter::set_scale`]
//! (called once per frame with the window's scale factor) makes every
//! coordinate, radius, line width, and clip land in *device* pixels
//! in the framebuffer/scene, so a 150% display gets a 1.5×
//! framebuffer rendered crisply instead of an upscaled 1× one. Glyph
//! bitmaps are the one exception: the text renderer rasterizes them
//! at `size * scale` and the painter only scales their position.

use crabby_text::AlphaBitmap;
use foundation::{Color, Point, Rect, ScaleFactor};

use crate::framebuffer::Framebuffer;
use crate::image::Image;
use crate::scene::Scene;

/// Per-corner elliptical radii in CSS corner order
/// (top-left, top-right, bottom-right, bottom-left); each
/// corner is `(horizontal, vertical)` in logical pixels. A
/// corner with either radius zero is square. Callers resolve
/// percentages and corner-overlap scaling before handing
/// radii here (the browser engine does, per CSS Backgrounds);
/// the painter only clamps negatives/non-finite values away.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct CornerRadii {
    pub corners: [(f32, f32); 4],
}

impl CornerRadii {
    pub const ZERO: CornerRadii = CornerRadii {
        corners: [(0.0, 0.0); 4],
    };
    pub fn uniform(radius: f32) -> CornerRadii {
        CornerRadii {
            corners: [(radius, radius); 4],
        }
    }
    pub fn is_zero(&self) -> bool {
        self.corners.iter().all(|&(rx, ry)| !(rx > 0.0 && ry > 0.0))
    }
    /// Radii scaled by `k` (device-pixel conversion), with
    /// square corners normalized to `(0, 0)`.
    fn scaled(&self, k: f32) -> CornerRadii {
        let mut corners = [(0.0, 0.0); 4];
        for (out, &(rx, ry)) in corners.iter_mut().zip(&self.corners) {
            if rx > 0.0 && ry > 0.0 && rx.is_finite() && ry.is_finite() {
                *out = (rx * k, ry * k);
            }
        }
        CornerRadii { corners }
    }
    /// Radii shrunk by a uniform inset (border width): the
    /// inner curve of a border ring / padding box.
    fn inset(&self, by: f32) -> CornerRadii {
        let mut corners = [(0.0, 0.0); 4];
        for (out, &(rx, ry)) in corners.iter_mut().zip(&self.corners) {
            let (rx, ry) = ((rx - by).max(0.0), (ry - by).max(0.0));
            if rx > 0.0 && ry > 0.0 {
                *out = (rx, ry);
            }
        }
        CornerRadii { corners }
    }
}

/// One rounded clip shape on the painter's clip stack, in
/// device pixels. `clip_x`/`clip_y` model one-axis clipping
/// (CSS `overflow-x: clip` with `overflow-y: visible`): the
/// corner curve cuts only where the point is inside the box
/// on the visible axis too, so content past the box on the
/// visible axis is untouched.
#[derive(Clone, Copy, Debug)]
struct RoundedClipShape {
    rect: Rect,
    radii: CornerRadii,
    clip_x: bool,
    clip_y: bool,
}

enum Target<'a> {
    Cpu(&'a mut Framebuffer),
    Scene(&'a mut Scene),
}

/// Draws shapes into a framebuffer or records them into a scene,
/// honoring a clip rectangle.
pub struct Painter<'a> {
    target: Target<'a>,
    width: u32,
    height: u32,
    /// Current clip in *device* pixels.
    clip: Rect,
    /// Rounded clip shapes (device px) intersected with
    /// `clip`; empty in the common rectangular case.
    rounded_clips: Vec<RoundedClipShape>,
    /// Saved `(clip, rounded_clips.len())` per push, capped at
    /// MAX_CLIP_DEPTH entries; deeper pushes only bump
    /// `clip_overflow` (clip stays empty) so storage is bounded
    /// while push/pop stay balanced.
    clip_stack: Vec<(Rect, usize)>,
    clip_overflow: usize,
    clip_overflow_saved: Option<(Rect, usize)>,
    scale: ScaleFactor,
}

impl<'a> Painter<'a> {
    pub fn new(fb: &'a mut Framebuffer) -> Self {
        let (width, height) = (fb.width(), fb.height());
        let clip = Rect::new(0.0, 0.0, width as f32, height as f32);
        Self {
            target: Target::Cpu(fb),
            width,
            height,
            clip,
            rounded_clips: Vec::new(),
            clip_stack: Vec::new(),
            clip_overflow: 0,
            clip_overflow_saved: None,
            scale: ScaleFactor::ONE,
        }
    }

    /// Record into a scene display list instead of rasterizing.
    pub fn recording(scene: &'a mut Scene) -> Self {
        let (width, height) = (scene.width(), scene.height());
        let clip = Rect::new(0.0, 0.0, width as f32, height as f32);
        Self {
            target: Target::Scene(scene),
            width,
            height,
            clip,
            rounded_clips: Vec::new(),
            clip_stack: Vec::new(),
            clip_overflow: 0,
            clip_overflow_saved: None,
            scale: ScaleFactor::ONE,
        }
    }

    pub fn is_recording(&self) -> bool {
        matches!(self.target, Target::Scene(_))
    }

    /// Set the display scale factor for this frame. Call right after
    /// construction, before drawing: all subsequent coordinates are
    /// logical pixels and are converted to device pixels here. The
    /// framebuffer/scene must already be sized in device pixels
    /// (`logical * scale`).
    pub fn set_scale(&mut self, scale: f32) {
        self.scale = ScaleFactor::new(scale);
    }

    pub fn scale(&self) -> f32 {
        self.scale.get()
    }

    fn s(&self, v: f32) -> f32 {
        v * self.scale.get()
    }
    fn rect_s(&self, r: Rect) -> Rect {
        let k = self.scale.get();
        Rect::new(r.x() * k, r.y() * k, r.width() * k, r.height() * k)
    }
    fn point_s(&self, p: Point) -> Point {
        self.scale.point_to_device(p)
    }

    /// CPU target with no pixel storage (over-cap geometry):
    /// rasterizing into it is a no-op, and scanning its claimed
    /// clip would be an unbounded loop/allocation.
    fn cpu_empty(&self) -> bool {
        matches!(&self.target, Target::Cpu(fb) if fb.is_empty())
    }

    fn fb(&mut self) -> &mut Framebuffer {
        match &mut self.target {
            Target::Cpu(fb) => fb,
            Target::Scene(_) => unreachable!("CPU rasterizer in recording mode"),
        }
    }

    /// Current clip in logical pixels.
    pub fn clip(&self) -> Rect {
        let k = self.scale.get();
        Rect::new(
            self.clip.x() / k,
            self.clip.y() / k,
            self.clip.width() / k,
            self.clip.height() / k,
        )
    }

    /// Current clip nesting depth (diagnostics / leak checks).
    pub fn clip_depth(&self) -> usize {
        self.clip_stack.len() + self.clip_overflow
    }

    /// Restrict subsequent drawing to `rect` intersected with the current
    /// clip. Pair with [`Painter::pop_clip`].
    pub fn push_clip(&mut self, rect: Rect) {
        // Bounded storage: a draw routine that pushes without
        // popping (or hostile layout recursion) must not grow
        // the stack without limit. Past the cap only a counter
        // grows and the clip collapses to empty (visible-but-
        // safe); pops unwind the counter first, then the stack.
        const MAX_CLIP_DEPTH: usize = 64;
        if self.clip_overflow > 0 || self.clip_stack.len() >= MAX_CLIP_DEPTH {
            if self.clip_overflow == 0 {
                self.clip_overflow_saved = Some((self.clip, self.rounded_clips.len()));
            }
            self.clip_overflow += 1;
            self.clip = Rect::ZERO;
            return;
        }
        self.clip_stack.push((self.clip, self.rounded_clips.len()));
        // Snap clip edges to device pixels: a fractional clip edge
        // would let a half-covered seam of the clipped content show.
        let device = self.scale.rect_to_device(rect);
        self.clip = self.clip.intersect(device).unwrap_or(Rect::ZERO);
    }

    /// Like [`Painter::push_clip`], but the clip shape is the
    /// rounded rectangle `rect` with per-corner elliptical
    /// `radii` (CSS `border-radius` + `overflow` clipping):
    /// drawing is cut by the corner curves with 1px
    /// anti-aliased coverage on the CPU path, for fills, text
    /// glyphs, and images alike. Nested rounded clips
    /// intersect. In recording (GPU scene) mode the shape
    /// degrades to its bounding-rect scissor -- the scene has
    /// no rounded-scissor quad yet (labeled limit; the
    /// browser paints on the CPU path).
    pub fn push_rounded_clip(&mut self, rect: Rect, radii: CornerRadii) {
        self.push_rounded_clip_axes(rect, radii, true, true);
    }

    /// [`Painter::push_rounded_clip`] for one-axis clipping:
    /// with `clip_y == false` only the left/right edges and
    /// the corner curves (where the point is vertically
    /// inside the box) cut; content above/below the box
    /// paints untouched, matching CSS one-axis `overflow`.
    pub fn push_rounded_clip_axes(
        &mut self,
        rect: Rect,
        radii: CornerRadii,
        clip_x: bool,
        clip_y: bool,
    ) {
        // The scissor bounds only the clipped axes; a visible
        // axis expands to a large span so spill paints, and
        // the shape below cuts the corner curve.
        const SPAN: f32 = 1_000_000.0;
        self.push_clip(Rect::new(
            if clip_x { rect.x() } else { -SPAN },
            if clip_y { rect.y() } else { -SPAN },
            if clip_x { rect.width() } else { SPAN * 2.0 },
            if clip_y { rect.height() } else { SPAN * 2.0 },
        ));
        if !radii.is_zero() && self.clip_overflow == 0 {
            // The shape keeps the unsnapped device rect: its
            // curve is anti-aliased, unlike the hard scissor.
            self.rounded_clips.push(RoundedClipShape {
                rect: self.rect_s(rect),
                radii: radii.scaled(self.scale.get()),
                clip_x,
                clip_y,
            });
        }
    }

    pub fn pop_clip(&mut self) {
        if self.clip_overflow > 0 {
            self.clip_overflow -= 1;
            if self.clip_overflow == 0 {
                if let Some((prev, rounded_len)) = self.clip_overflow_saved.take() {
                    self.clip = prev;
                    self.rounded_clips.truncate(rounded_len);
                }
            }
            return;
        }
        if let Some((prev, rounded_len)) = self.clip_stack.pop() {
            self.clip = prev;
            self.rounded_clips.truncate(rounded_len);
        }
    }

    /// Coverage multiplier (0..=1) of the rounded clip stack
    /// at a device-pixel point; 1 when no rounded clip is
    /// active or the point is clear of every corner curve.
    fn rounded_clip_coverage(&self, px: f32, py: f32) -> f32 {
        let mut coverage = 1.0f32;
        for shape in &self.rounded_clips {
            coverage *= rounded_clip_shape_coverage(px, py, shape);
            if coverage <= 0.0 {
                return 0.0;
            }
        }
        coverage
    }

    /// Set the clip directly (intersected with the framebuffer bounds).
    pub fn set_clip(&mut self, rect: Rect) {
        self.rounded_clips.clear();
        let bounds = Rect::new(0.0, 0.0, self.width as f32, self.height as f32);
        let device = self.scale.rect_to_device(rect);
        self.clip = bounds.intersect(device).unwrap_or(Rect::ZERO);
    }

    pub fn clear(&mut self, color: Color) {
        // Respect clip: fill only the clipped region (already in
        // device pixels, so bypass the logical transform).
        let clip = self.clip;
        self.fill_rect_phys(clip, color);
    }

    /// Rasterize a shape defined by a signed-distance function.
    /// `bounds` is the region to scan; `sdf` returns negative inside.
    fn rasterize<F: Fn(f32, f32) -> f32>(&mut self, bounds: Rect, color: Color, sdf: F) {
        if self.cpu_empty()
            || color.a == 0
            || !(bounds.x().is_finite()
                && bounds.y().is_finite()
                && bounds.width().is_finite()
                && bounds.height().is_finite())
        {
            return;
        }
        let region = match bounds.inflate(1.0).intersect(self.clip) {
            Some(r) => r,
            None => return,
        };
        let x0 = region.left().floor() as i32;
        let y0 = region.top().floor() as i32;
        let x1 = region.right().ceil() as i32;
        let y1 = region.bottom().ceil() as i32;
        // Pixel centers inside the clip: plot() re-checks this per
        // pixel, so clamp the scan to it once. Centers are at x+0.5,
        // so x must satisfy clip.left()-0.5 <= x < clip.right()-0.5.
        let cx0 = x0.max((self.clip.left() - 0.5).ceil() as i32);
        let cy0 = y0.max((self.clip.top() - 0.5).ceil() as i32);
        let cx1 = x1.min((self.clip.right() - 0.5).ceil() as i32);
        let cy1 = y1.min((self.clip.bottom() - 0.5).ceil() as i32);
        let opaque = color.is_opaque();
        for y in cy0..cy1 {
            // Interior run of full-coverage pixels, flushed as one
            // span fill (the common case for large shapes).
            let mut span_start: Option<i32> = None;
            for x in cx0..cx1 {
                let d = sdf(x as f32 + 0.5, y as f32 + 0.5);
                let mut coverage = (0.5 - d).clamp(0.0, 1.0);
                if coverage > 0.0 && !self.rounded_clips.is_empty() {
                    coverage *= self.rounded_clip_coverage(x as f32 + 0.5, y as f32 + 0.5);
                }
                if opaque && coverage >= 1.0 {
                    if span_start.is_none() {
                        span_start = Some(x);
                    }
                    continue;
                }
                if let Some(s) = span_start.take() {
                    self.fb().fill_span(y, s, x, color);
                }
                if coverage > 0.0 {
                    self.fb().set_pixel(x, y, color.scale_alpha(coverage));
                }
            }
            if let Some(s) = span_start {
                self.fb().fill_span(y, s, cx1, color);
            }
        }
    }

    /// Pixel scan bounds for `bounds` (device px), clamped to
    /// the clip exactly as [`Self::rasterize`] clamps: pixel
    /// centres inside the clip only. `None` when empty.
    fn scan_bounds(&self, bounds: Rect) -> Option<(i32, i32, i32, i32)> {
        if self.cpu_empty()
            || !(bounds.x().is_finite()
                && bounds.y().is_finite()
                && bounds.width().is_finite()
                && bounds.height().is_finite())
        {
            return None;
        }
        let region = bounds.inflate(1.0).intersect(self.clip)?;
        let cx0 = (region.left().floor() as i32).max((self.clip.left() - 0.5).ceil() as i32);
        let cy0 = (region.top().floor() as i32).max((self.clip.top() - 0.5).ceil() as i32);
        let cx1 = (region.right().ceil() as i32).min((self.clip.right() - 0.5).ceil() as i32);
        let cy1 = (region.bottom().ceil() as i32).min((self.clip.bottom() - 0.5).ceil() as i32);
        if cx1 <= cx0 || cy1 <= cy0 {
            None
        } else {
            Some((cx0, cy0, cx1, cy1))
        }
    }

    /// Paint a full-coverage span on row `y` (coverage exactly
    /// 1 before the rounded-clip stack, which is applied per
    /// pixel when present). Bit-identical to the per-pixel
    /// SDF path for pixels whose coverage saturates.
    fn paint_span(&mut self, y: i32, x0: i32, x1: i32, color: Color) {
        if x1 <= x0 || color.a == 0 {
            return;
        }
        if self.rounded_clips.is_empty() {
            if color.is_opaque() {
                self.fb().fill_span(y, x0, x1, color);
            } else {
                self.fb().blend_span(y, x0, x1, color);
            }
        } else {
            for x in x0..x1 {
                let coverage = self.rounded_clip_coverage(x as f32 + 0.5, y as f32 + 0.5);
                if coverage > 0.0 {
                    self.fb().set_pixel(x, y, color.scale_alpha(coverage));
                }
            }
        }
    }

    /// Paint one row of a shape whose coverage is `cov(px, py)`
    /// (0..=1, before rounded clips): pixels in `full` have
    /// coverage exactly 1 and go through the span path;
    /// pixels in `any` but outside `full` evaluate `cov`
    /// exactly as the SDF rasterizer did. Callers derive
    /// `any`/`full` analytically (shrinking `full` and
    /// expanding `any` by a hair) so output is bit-identical
    /// to scanning every pixel, at a fraction of the cost:
    /// interiors of cards, shadows, glows and washes are spans,
    /// not per-pixel distance fields.
    fn paint_row<F: Fn(f32, f32) -> f32>(
        &mut self,
        y: i32,
        any: (i32, i32),
        full: (i32, i32),
        color: Color,
        cov: &F,
    ) {
        let clip_x0 = (self.clip.left() - 0.5).ceil() as i32;
        let clip_x1 = (self.clip.right() - 0.5).ceil() as i32;
        let any = (any.0.max(clip_x0), any.1.min(clip_x1));
        let full = (full.0.max(any.0), full.1.min(any.1));
        if any.1 <= any.0 || color.a == 0 {
            return;
        }
        let py = y as f32 + 0.5;
        let edge = |p: &mut Self, x0: i32, x1: i32| {
            for x in x0..x1 {
                let px = x as f32 + 0.5;
                let mut coverage = cov(px, py);
                if coverage > 0.0 && !p.rounded_clips.is_empty() {
                    coverage *= p.rounded_clip_coverage(px, py);
                }
                if coverage > 0.0 {
                    p.fb().set_pixel(x, y, color.scale_alpha(coverage));
                }
            }
        };
        if full.1 <= full.0 {
            edge(self, any.0, any.1);
            return;
        }
        edge(self, any.0, full.0);
        self.paint_span(y, full.0, full.1, color);
        edge(self, full.1, any.1);
    }

    /// Paint a static, fully-opaque layer (the suite wallpaper
    /// background) from a small thread-local cache: the first
    /// frame at a given key/size/scale runs `paint` into a
    /// cached framebuffer, later frames copy it (one memcpy
    /// per row) instead of re-rasterizing glows, ribbons and
    /// washes over the whole window on every hover repaint.
    /// `paint` must cover the whole `logical_w` x `logical_h`
    /// rect opaquely; the copy is raw, so translucent edges
    /// would not composite over prior contents. Falls back to
    /// painting directly when recording, clipped, rounded-
    /// clipped, fractional-sized or oversized.
    pub fn cached_layer(
        &mut self,
        key: u64,
        logical_w: f32,
        logical_h: f32,
        paint: impl FnOnce(&mut Painter),
    ) {
        let k = self.scale.get();
        // Cap at the framebuffer: apps size it as
        // trunc(logical * scale), so ceil can exceed it by a
        // pixel at fractional scales and would disable the
        // cache entirely. The layer painter clips identically
        // to direct painting either way.
        let dw = (logical_w * k).ceil().min(self.width as f32);
        let dh = (logical_h * k).ceil().min(self.height as f32);
        let usable = !self.is_recording()
            && !self.cpu_empty()
            && self.rounded_clips.is_empty()
            && logical_w.fract() == 0.0
            && logical_h.fract() == 0.0
            && logical_w > 0.0
            && logical_h > 0.0
            && dw >= 1.0
            && dh >= 1.0
            && dw * dh <= 20_000_000.0
            && self.clip.left() <= 0.0
            && self.clip.top() <= 0.0
            && self.clip.right() >= dw
            && self.clip.bottom() >= dh;
        if !usable {
            paint(self);
            return;
        }
        let (dw, dh) = (dw as u32, dh as u32);
        // Mix size/scale into the caller key so a resize or
        // DPI change can never blit a stale-sized layer.
        let mut full_key = key ^ 0x9e37_79b9_7f4a_7c15;
        for v in [
            u64::from(dw),
            u64::from(dh),
            u64::from(k.to_bits()),
            u64::from(logical_w.to_bits()),
            u64::from(logical_h.to_bits()),
        ] {
            full_key = (full_key ^ v).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            full_key ^= full_key >> 27;
        }
        thread_local! {
            static LAYERS: std::cell::RefCell<Vec<(u64, Framebuffer)>> =
                const { std::cell::RefCell::new(Vec::new()) };
        }
        let hit = LAYERS.with(|layers| {
            let mut layers = layers.borrow_mut();
            if let Some(pos) = layers.iter().position(|(k2, _)| *k2 == full_key) {
                let entry = layers.remove(pos);
                let (src_w, src_h) = (entry.1.width(), entry.1.height());
                let copy_w = src_w.min(self.width);
                let copy_h = src_h.min(self.height);
                if copy_w > 0 && copy_h > 0 {
                    let dst_w = self.width as usize;
                    let fb = self.fb();
                    for row in 0..copy_h as usize {
                        let s = row * src_w as usize;
                        let d = row * dst_w;
                        let n = copy_w as usize;
                        if s + n <= entry.1.pixels().len() && d + n <= fb.pixels().len() {
                            fb.pixels_mut()[d..d + n].copy_from_slice(&entry.1.pixels()[s..s + n]);
                        }
                    }
                }
                layers.insert(0, entry);
                true
            } else {
                false
            }
        });
        if hit {
            return;
        }
        let mut layer = Framebuffer::new(dw, dh);
        if layer.is_empty() {
            paint(self);
            return;
        }
        {
            let mut lp = Painter::new(&mut layer);
            lp.set_scale(k);
            paint(&mut lp);
        }
        // Blit the fresh layer, then retain it (two entries:
        // theme switches back and forth stay cached).
        let copy_w = dw.min(self.width);
        let copy_h = dh.min(self.height);
        if copy_w > 0 && copy_h > 0 {
            let dst_w = self.width as usize;
            let fb = self.fb();
            for row in 0..copy_h as usize {
                let s = row * dw as usize;
                let d = row * dst_w;
                let n = copy_w as usize;
                if s + n <= layer.pixels().len() && d + n <= fb.pixels().len() {
                    fb.pixels_mut()[d..d + n].copy_from_slice(&layer.pixels()[s..s + n]);
                }
            }
        }
        LAYERS.with(|layers| {
            let mut layers = layers.borrow_mut();
            layers.retain(|(k2, _)| *k2 != full_key);
            layers.insert(0, (full_key, layer));
            layers.truncate(2);
        });
    }

    /// Filled rectangle with anti-aliased edges.
    pub fn fill_rect(&mut self, rect: Rect, color: Color) {
        let rect = self.rect_s(rect);
        self.fill_rect_phys(rect, color);
    }

    fn fill_rect_phys(&mut self, rect: Rect, color: Color) {
        if let Target::Scene(scene) = &mut self.target {
            scene.fill_rect(rect, color, self.clip);
            return;
        }
        if rect.is_empty() || self.cpu_empty() {
            return;
        }
        // Fast path: fully opaque, pixel-aligned, inside clip.
        if color.is_opaque()
            && self.rounded_clips.is_empty()
            && rect.x().fract() == 0.0
            && rect.y().fract() == 0.0
            && rect.width().fract() == 0.0
            && rect.height().fract() == 0.0
        {
            if let Some(region) = rect.intersect(self.clip) {
                let x0 = region.left().ceil() as i32;
                let y0 = region.top().ceil() as i32;
                let x1 = region.right().floor() as i32;
                let y1 = region.bottom().floor() as i32;
                for y in y0..y1 {
                    self.fb().fill_span(y, x0, x1, color);
                }
                return;
            }
            return;
        }
        if color.a == 0 {
            return;
        }
        // Interval rows: interior rows are one span (the
        // translucent full-window wash and fractional
        // wallpaper bands were per-pixel SDF + float blends);
        // only the two edge rows evaluate the SDF.
        let Some((_, cy0, _, cy1)) = self.scan_bounds(rect) else {
            return;
        };
        let cx = rect.center().x;
        for y in cy0..cy1 {
            let py = y as f32 + 0.5;
            if py <= rect.top() - 0.5 || py >= rect.bottom() + 0.5 {
                continue;
            }
            let any = interval_px(cx, rect.width() / 2.0 + 0.52);
            let full = if py >= rect.top() + 0.5 && py <= rect.bottom() - 0.5 {
                interval_px(cx, rect.width() / 2.0 - 0.52)
            } else {
                (1, 0)
            };
            self.paint_row(y, any, full, color, &|px, py| {
                (0.5 - rect_sdf(px, py, rect)).clamp(0.0, 1.0)
            });
        }
    }

    /// Filled rounded rectangle with anti-aliased edges.
    /// `radius` is clamped to half the smaller side.
    pub fn rounded_rect(&mut self, rect: Rect, radius: f32, color: Color) {
        let (rect, radius) = (self.rect_s(rect), self.s(radius));
        self.rounded_rect_phys(rect, radius, color);
    }

    fn rounded_rect_phys(&mut self, rect: Rect, radius: f32, color: Color) {
        if let Target::Scene(scene) = &mut self.target {
            scene.rounded_rect(rect, radius, color, self.clip);
            return;
        }
        if rect.is_empty() {
            return;
        }
        let r = clamp_radius(rect, radius);
        if r <= 0.0 {
            self.fill_rect_phys(rect, color);
            return;
        }
        if color.a == 0 {
            return;
        }
        let Some((_, cy0, _, cy1)) = self.scan_bounds(rect) else {
            return;
        };
        let cx = rect.center().x;
        for y in cy0..cy1 {
            let py = y as f32 + 0.5;
            let any = rounded_row_half(rect, r, py, 0.5)
                .map(|half| interval_px(cx, half + 0.02))
                .unwrap_or((1, 0));
            let full = rounded_row_half(rect, r, py, -0.5)
                .map(|half| interval_px(cx, half - 0.02))
                .unwrap_or((1, 0));
            self.paint_row(y, any, full, color, &|px, py| {
                (0.5 - rounded_rect_sdf(px, py, rect, r)).clamp(0.0, 1.0)
            });
        }
    }

    /// Stroked rounded-rectangle border, drawn inside `rect`.
    pub fn border(&mut self, rect: Rect, radius: f32, width: f32, color: Color) {
        let (rect, radius, width) = (self.rect_s(rect), self.s(radius), self.s(width));
        self.border_phys(rect, radius, width, color);
    }

    fn border_phys(&mut self, rect: Rect, radius: f32, width: f32, color: Color) {
        if let Target::Scene(scene) = &mut self.target {
            scene.border(rect, radius, width, color, self.clip);
            return;
        }
        if rect.is_empty() || width <= 0.0 {
            return;
        }
        let r = clamp_radius(rect, radius);
        let half = width / 2.0;
        // Stroke centered on the path inset by half the width, so the outer
        // edge aligns with `rect`.
        let path = rect.inflate(-half);
        let path_r = (r - half).max(0.0);
        if color.a == 0 {
            return;
        }
        // Scan only the ring band: per row, pixels with
        // coverage are exactly those between the outer
        // interval (d_path < half + 0.5) and the inner
        // interval (d_path <= -(half + 0.5), coverage 0).
        // The old code evaluated the SDF over the whole rect
        // interior for every card and button border. (A
        // straight strip margin would be wrong at corners,
        // where the ring curves inward.)
        let Some((cx0, cy0, cx1, cy1)) = self.scan_bounds(rect) else {
            return;
        };
        let cx = path.center().x;
        for y in cy0..cy1 {
            let py = y as f32 + 0.5;
            let Some(outer) =
                rounded_row_half(path, path_r, py, half + 0.5).map(|h| interval_px(cx, h + 0.02))
            else {
                continue;
            };
            let outer = (outer.0.max(cx0), outer.1.min(cx1));
            if outer.1 <= outer.0 {
                continue;
            }
            let inner = rounded_row_half(path, path_r, py, -(half + 0.5))
                .map(|h| interval_px(cx, h - 0.02))
                .unwrap_or((1, 0));
            let ranges: [(i32, i32); 2] = if inner.1 > inner.0 {
                [
                    (outer.0, inner.0.min(outer.1)),
                    (inner.1.max(outer.0), outer.1),
                ]
            } else {
                [outer, (outer.1, outer.1)]
            };
            for (x0, x1) in ranges {
                for x in x0..x1 {
                    let px = x as f32 + 0.5;
                    let d = rounded_rect_sdf(px, py, path, path_r).abs() - half;
                    let mut coverage = (0.5 - d).clamp(0.0, 1.0);
                    if coverage > 0.0 && !self.rounded_clips.is_empty() {
                        coverage *= self.rounded_clip_coverage(px, py);
                    }
                    if coverage > 0.0 {
                        self.fb().set_pixel(x, y, color.scale_alpha(coverage));
                    }
                }
            }
        }
    }

    /// Filled rectangle with per-corner elliptical radii
    /// (CSS `border-radius` background painting), anti-aliased
    /// via the corner-ellipse signed distance. Zero radii
    /// degrade to [`Painter::fill_rect`]. Recording mode
    /// approximates the curve with an arc-segment polygon tile
    /// (the scene has no per-corner quad yet).
    pub fn rounded_rect_corners(&mut self, rect: Rect, radii: CornerRadii, color: Color) {
        let (rect, radii) = (self.rect_s(rect), radii.scaled(self.scale.get()));
        if radii.is_zero() {
            self.fill_rect_phys(rect, color);
            return;
        }
        if let Target::Scene(scene) = &mut self.target {
            let points = rounded_corners_points(rect, &radii);
            scene.polygon(&points, color, self.clip);
            return;
        }
        if rect.is_empty() {
            return;
        }
        self.rasterize(rect, color, |px, py| {
            rounded_corners_sdf(px, py, rect, &radii)
        });
    }

    /// Border ring inside `rect` following per-corner
    /// elliptical radii: the area between the outer curve
    /// (`radii`) and the inner curve (`radii` shrunk by
    /// `width`), anti-aliased on both edges. Recording mode
    /// approximates with a bridged polygon ring tile (a faint
    /// AA seam where the bridge crosses the ring is possible;
    /// the CPU path is exact).
    pub fn border_corners(&mut self, rect: Rect, radii: CornerRadii, width: f32, color: Color) {
        let (rect, radii, width) = (
            self.rect_s(rect),
            radii.scaled(self.scale.get()),
            self.s(width),
        );
        if rect.is_empty() || width <= 0.0 || color.a == 0 {
            return;
        }
        let inner_rect = rect.inflate(-width);
        let inner_radii = radii.inset(width);
        if let Target::Scene(scene) = &mut self.target {
            let mut points = rounded_corners_points(rect, &radii);
            if !inner_rect.is_empty() {
                // Bridge to the inner loop, reversed, so the
                // even-odd tile fill leaves the interior hollow.
                let mut inner = rounded_corners_points(inner_rect, &inner_radii);
                inner.reverse();
                points.extend(inner);
            }
            scene.polygon(&points, color, self.clip);
            return;
        }
        self.rasterize(rect, color, |px, py| {
            let outer = rounded_corners_sdf(px, py, rect, &radii);
            if inner_rect.is_empty() {
                return outer;
            }
            let inner = rounded_corners_sdf(px, py, inner_rect, &inner_radii);
            outer.max(-inner)
        });
    }

    /// Straight line segment with round caps, anti-aliased.
    pub fn line(&mut self, from: Point, to: Point, width: f32, color: Color) {
        let (from, to, width) = (self.point_s(from), self.point_s(to), self.s(width));
        self.line_phys(from, to, width, color);
    }

    fn line_phys(&mut self, from: Point, to: Point, width: f32, color: Color) {
        if let Target::Scene(scene) = &mut self.target {
            scene.line(from, to, width, color, self.clip);
            return;
        }
        if width <= 0.0 {
            return;
        }
        if color.a == 0
            || !(from.x.is_finite() && from.y.is_finite() && to.x.is_finite() && to.y.is_finite())
        {
            return;
        }
        let bounds = Rect::from_corners(from, to).inflate(width / 2.0);
        let half = width / 2.0;
        // Capsule row intervals: a long diagonal line's
        // bounding box is window-sized, but each row's
        // coverage is a narrow interval around the segment.
        let Some((_, cy0, _, cy1)) = self.scan_bounds(bounds) else {
            return;
        };
        for y in cy0..cy1 {
            let py = y as f32 + 0.5;
            let any = capsule_row_interval(from, to, py, half + 0.5)
                .map(|(lo, hi)| range_px(lo - 0.02, hi + 0.02))
                .unwrap_or((1, 0));
            let full = if half > 0.5 {
                capsule_row_interval(from, to, py, half - 0.5)
                    .map(|(lo, hi)| range_px(lo + 0.02, hi - 0.02))
                    .unwrap_or((1, 0))
            } else {
                (1, 0)
            };
            self.paint_row(y, any, full, color, &|px, py| {
                (0.5 - (segment_distance(px, py, from, to) - half)).clamp(0.0, 1.0)
            });
        }
    }

    /// Filled circle with anti-aliased edge.
    pub fn circle(&mut self, center: Point, radius: f32, color: Color) {
        let (center, radius) = (self.point_s(center), self.s(radius));
        self.circle_phys(center, radius, color);
    }

    fn circle_phys(&mut self, center: Point, radius: f32, color: Color) {
        if let Target::Scene(scene) = &mut self.target {
            scene.circle(center, radius, color, self.clip);
            return;
        }
        if radius <= 0.0 {
            return;
        }
        if color.a == 0 {
            return;
        }
        let bounds = Rect::new(
            center.x - radius,
            center.y - radius,
            radius * 2.0,
            radius * 2.0,
        );
        // Row intervals: the wallpaper glows are huge
        // translucent circles; their interiors are one blend
        // span per row instead of a sqrt + float blend per
        // pixel over the bounding square.
        let Some((_, cy0, _, cy1)) = self.scan_bounds(bounds) else {
            return;
        };
        for y in cy0..cy1 {
            let py = y as f32 + 0.5;
            let dy = py - center.y;
            let any = if dy.abs() < radius + 0.5 {
                interval_px(
                    center.x,
                    ((radius + 0.5) * (radius + 0.5) - dy * dy).max(0.0).sqrt() + 0.02,
                )
            } else {
                (1, 0)
            };
            let full = if radius > 0.5 && dy.abs() <= radius - 0.5 {
                interval_px(
                    center.x,
                    ((radius - 0.5) * (radius - 0.5) - dy * dy).max(0.0).sqrt() - 0.02,
                )
            } else {
                (1, 0)
            };
            self.paint_row(y, any, full, color, &|px, py| {
                let dx = px - center.x;
                let dy = py - center.y;
                (0.5 - ((dx * dx + dy * dy).sqrt() - radius)).clamp(0.0, 1.0)
            });
        }
    }

    /// Stroked circle outline.
    pub fn circle_border(&mut self, center: Point, radius: f32, width: f32, color: Color) {
        let (center, radius, width) = (self.point_s(center), self.s(radius), self.s(width));
        self.circle_border_phys(center, radius, width, color);
    }

    fn circle_border_phys(&mut self, center: Point, radius: f32, width: f32, color: Color) {
        if let Target::Scene(scene) = &mut self.target {
            scene.circle_border(center, radius, width, color, self.clip);
            return;
        }
        if radius <= 0.0 || width <= 0.0 {
            return;
        }
        if color.a == 0 {
            return;
        }
        let half = width / 2.0;
        let bounds = Rect::new(
            center.x - radius - half,
            center.y - radius - half,
            (radius + half) * 2.0,
            (radius + half) * 2.0,
        );
        // Annulus scan: only pixels whose distance can fall
        // in the AA band evaluate the SDF; the disk interior
        // (contour rings are hundreds of px across) is skipped.
        let Some((cx0, cy0, cx1, cy1)) = self.scan_bounds(bounds) else {
            return;
        };
        let outer_r = radius + half + 0.5;
        let inner_r = radius - half - 0.5;
        for y in cy0..cy1 {
            let py = y as f32 + 0.5;
            let dy = py - center.y;
            if dy.abs() >= outer_r {
                continue;
            }
            let outer = (outer_r * outer_r - dy * dy).max(0.0).sqrt() + 1.0;
            let (mut lo, mut hi) = interval_px(center.x, outer);
            lo = lo.max(cx0);
            hi = hi.min(cx1);
            let inner = if inner_r > 0.0 && dy.abs() < inner_r {
                (inner_r * inner_r - dy * dy).max(0.0).sqrt() - 1.0
            } else {
                0.0
            };
            let ranges: [(i32, i32); 2] = if inner > 0.0 {
                let (il, ih) = interval_px(center.x, inner);
                [(lo, il.min(hi)), (ih.max(lo), hi)]
            } else {
                [(lo, hi), (hi, hi)]
            };
            for (x0, x1) in ranges {
                for x in x0..x1 {
                    let px = x as f32 + 0.5;
                    let dx = px - center.x;
                    let d = ((dx * dx + dy * dy).sqrt() - radius).abs() - half;
                    let mut coverage = (0.5 - d).clamp(0.0, 1.0);
                    if coverage > 0.0 && !self.rounded_clips.is_empty() {
                        coverage *= self.rounded_clip_coverage(px, py);
                    }
                    if coverage > 0.0 {
                        self.fb().set_pixel(x, y, color.scale_alpha(coverage));
                    }
                }
            }
        }
    }

    /// Filled polygon (even-odd), anti-aliased via signed distance to
    /// the nearest edge. Used for vector icons (folder tabs, play
    /// triangles, document folds, chevrons).
    pub fn polygon(&mut self, points: &[Point], color: Color) {
        // Past the cap refuse the whole polygon: drawing the
        // truncated point list would paint a different shape
        // than the caller asked for.
        if points.len() > 4096 {
            return;
        }
        if self.scale.is_one() {
            self.polygon_phys(points, color);
        } else {
            let scaled: Vec<Point> = points.iter().map(|p| self.point_s(*p)).collect();
            self.polygon_phys(&scaled, color);
        }
    }

    fn polygon_phys(&mut self, points: &[Point], color: Color) {
        // Bounded + finite: the CPU scan is O(bbox * points), so
        // an unbounded/hostile point list is a frame-time DoS.
        const MAX_POLYGON_POINTS: usize = 4096;
        if points.len() > MAX_POLYGON_POINTS {
            return;
        }
        if points.iter().any(|p| !(p.x.is_finite() && p.y.is_finite())) {
            return;
        }
        if let Target::Scene(scene) = &mut self.target {
            scene.polygon(points, color, self.clip);
            return;
        }
        if points.len() < 3 || color.a == 0 {
            return;
        }
        // NB: Rect::union treats zero-size rects as empty, so compute
        // the bounding box directly from point extremes.
        let (mut min_x, mut min_y) = (f32::MAX, f32::MAX);
        let (mut max_x, mut max_y) = (f32::MIN, f32::MIN);
        for pt in points {
            min_x = min_x.min(pt.x);
            min_y = min_y.min(pt.y);
            max_x = max_x.max(pt.x);
            max_y = max_y.max(pt.y);
        }
        let bounds = Rect::new(min_x, min_y, max_x - min_x, max_y - min_y);
        let pts: Vec<Point> = points.to_vec();
        let cov = |px: f32, py: f32| -> f32 {
            let mut dist = f32::MAX;
            let mut inside = false;
            let n = pts.len();
            for i in 0..n {
                let a = pts[i];
                let b = pts[(i + 1) % n];
                dist = dist.min(segment_distance(px, py, a, b));
                // Ray cast to +x for the sign.
                if (a.y > py) != (b.y > py) {
                    let x_cross = a.x + (py - a.y) / (b.y - a.y) * (b.x - a.x);
                    if px < x_cross {
                        inside = !inside;
                    }
                }
            }
            let d = if inside { -dist } else { dist };
            (0.5 - d).clamp(0.0, 1.0)
        };
        if color.a == 0 {
            return;
        }
        // Scanline fill: per row, even-odd crossings give the
        // inside intervals; pixels farther than the AA band
        // from every crossing (margin from the crossing
        // edge's slope, so perpendicular distance > 0.5) are
        // full-coverage spans. Only edge-band pixels evaluate
        // segment distances. The wallpaper ribbons are
        // window-sized translucent polygons: the old code ran
        // 4 segment distances + a float blend per pixel over
        // half the window, every frame. Rows near a vertex
        // (where a near-horizontal edge can pass within the
        // AA band without crossing the row) and rows with a
        // near-horizontal crossing edge fall back to exact
        // per-pixel coverage over the row.
        let Some((cx0, cy0, cx1, cy1)) = self.scan_bounds(bounds) else {
            return;
        };
        let n = pts.len();
        let mut crossings: Vec<(f32, f32)> = Vec::with_capacity(n); // (x, margin)
        let mut spans: Vec<(i32, i32)> = Vec::with_capacity(n / 2 + 1);
        for y in cy0..cy1 {
            let py = y as f32 + 0.5;
            crossings.clear();
            let mut exact_row = pts.iter().any(|pt| (pt.y - py).abs() <= 1.0);
            for i in 0..n {
                let a = pts[i];
                let b = pts[(i + 1) % n];
                if (a.y > py) != (b.y > py) {
                    let dy = b.y - a.y;
                    let len = ((b.x - a.x) * (b.x - a.x) + dy * dy).sqrt();
                    // Horizontal distance at which perpendicular
                    // distance to this edge reaches 0.5, +1px.
                    let margin = 0.5 * len / dy.abs() + 1.0;
                    if !(margin <= 64.0) {
                        exact_row = true;
                    }
                    let x_cross = a.x + (py - a.y) / dy * (b.x - a.x);
                    crossings.push((x_cross, margin.min(64.0)));
                }
            }
            if exact_row || crossings.len() % 2 == 1 {
                for x in cx0..cx1 {
                    let px = x as f32 + 0.5;
                    let mut coverage = cov(px, py);
                    if coverage > 0.0 && !self.rounded_clips.is_empty() {
                        coverage *= self.rounded_clip_coverage(px, py);
                    }
                    if coverage > 0.0 {
                        self.fb().set_pixel(x, y, color.scale_alpha(coverage));
                    }
                }
                continue;
            }
            if crossings.is_empty() {
                continue;
            }
            crossings.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
            // Any-coverage range: extreme crossings expanded
            // by their margins (a pixel beyond that is > 0.5
            // from every edge that crosses this row, and rows
            // near vertices took the exact path).
            let any_lo = crossings
                .iter()
                .map(|&(x, m)| x - m)
                .fold(f32::INFINITY, f32::min)
                .floor() as i32
                - 1;
            let any_hi = crossings
                .iter()
                .map(|&(x, m)| x + m)
                .fold(f32::NEG_INFINITY, f32::max)
                .ceil() as i32
                + 1;
            let any = (any_lo.max(cx0), any_hi.min(cx1));
            // Full-coverage spans inside each crossing pair.
            spans.clear();
            for pair in crossings.chunks_exact(2) {
                let (lx, lm) = pair[0];
                let (rx, rm) = pair[1];
                let x0 = (lx + lm - 0.5).ceil() as i32;
                let x1 = (rx - rm - 0.5).floor() as i32 + 1;
                if x1 > x0 {
                    spans.push((x0.max(any.0), x1.min(any.1)));
                }
            }
            // Edge pixels: any-range minus spans, exact cov.
            let mut cursor = any.0;
            for &(sx0, sx1) in &spans {
                for x in cursor..sx0.min(any.1) {
                    let px = x as f32 + 0.5;
                    let mut coverage = cov(px, py);
                    if coverage > 0.0 && !self.rounded_clips.is_empty() {
                        coverage *= self.rounded_clip_coverage(px, py);
                    }
                    if coverage > 0.0 {
                        self.fb().set_pixel(x, y, color.scale_alpha(coverage));
                    }
                }
                self.paint_span(y, sx0, sx1, color);
                cursor = cursor.max(sx1);
            }
            for x in cursor..any.1 {
                let px = x as f32 + 0.5;
                let mut coverage = cov(px, py);
                if coverage > 0.0 && !self.rounded_clips.is_empty() {
                    coverage *= self.rounded_clip_coverage(px, py);
                }
                if coverage > 0.0 {
                    self.fb().set_pixel(x, y, color.scale_alpha(coverage));
                }
            }
        }
    }

    /// Vertical linear gradient inside a rounded rectangle. Gives
    /// surfaces the subtle top-light depth of WinUI/Mica materials
    /// instead of flat fills.
    pub fn rounded_rect_gradient(&mut self, rect: Rect, radius: f32, top: Color, bottom: Color) {
        let (rect, radius) = (self.rect_s(rect), self.s(radius));
        self.rounded_rect_gradient_phys(rect, radius, top, bottom);
    }

    fn rounded_rect_gradient_phys(&mut self, rect: Rect, radius: f32, top: Color, bottom: Color) {
        if let Target::Scene(scene) = &mut self.target {
            scene.gradient(rect, radius, top, bottom, self.clip);
            return;
        }
        if rect.is_empty() || rect.height() <= 0.0 || self.cpu_empty() {
            return;
        }
        // True SDF coverage with a per-row color lerp — the same
        // model the GPU gradient quad evaluates (per-vertex color
        // interpolation + SDF factor), so CPU and GPU corners match.
        // (The old row-band approximation cut corners differently.)
        // Row intervals keep the interior a span fill; only the
        // AA edge pixels evaluate the SDF.
        let r = clamp_radius(rect, radius);
        let Some((_, cy0, _, cy1)) = self.scan_bounds(rect) else {
            return;
        };
        let cx = rect.center().x;
        for y in cy0..cy1 {
            let cy = y as f32 + 0.5;
            let t = ((cy - rect.top()) / rect.height()).clamp(0.0, 1.0);
            let color = top.lerp(bottom, t);
            if color.a == 0 {
                continue;
            }
            let any = rounded_row_half(rect, r, cy, 0.5)
                .map(|half| interval_px(cx, half + 0.02))
                .unwrap_or((1, 0));
            let full = rounded_row_half(rect, r, cy, -0.5)
                .map(|half| interval_px(cx, half - 0.02))
                .unwrap_or((1, 0));
            self.paint_row(y, any, full, color, &|px, py| {
                (0.5 - rounded_rect_sdf(px, py, rect, r)).clamp(0.0, 1.0)
            });
        }
    }

    /// Glass material panel: frosted backdrop blur + tint + SDF edge
    /// highlight with a refraction offset near the rim.
    ///
    /// CPU mode samples the already-painted backdrop, averages a 3x3
    /// tap grid spread by `blur` (box-blur approximation), shifts the
    /// sample toward the panel centre near the edge (refraction),
    /// blends `tint` over it, and adds a specular rim + top sheen.
    /// Recording (GPU) mode has no backdrop texture in the scene, so
    /// it approximates with a translucent gradient + rim border quad;
    /// the Vulkan presenter blends it over the frame identically in
    /// spirit. Technique inspired by the Rust glass-UI ecosystem
    /// (rust-glass, glassloom, egui-glass); implementation is ours.
    pub fn glass_panel(&mut self, rect: Rect, radius: f32, tint: Color, blur: f32) {
        let (rect, radius, blur) = (self.rect_s(rect), self.s(radius), self.s(blur));
        if matches!(self.target, Target::Scene(_)) {
            let top = tint.lerp(Color::WHITE, 0.18);
            self.rounded_rect_gradient_phys(rect, radius, top, tint);
            self.border_phys(rect, radius, self.s(1.0), Color::WHITE.with_alpha(90));
            return;
        }
        if rect.is_empty()
            || self.cpu_empty()
            || !(rect.x().is_finite()
                && rect.y().is_finite()
                && rect.width().is_finite()
                && rect.height().is_finite())
        {
            return;
        }
        // Blur is a sample spread, not a size: clamp hostile
        // values so the snapshot margin cannot overflow/allocate.
        let blur = if blur.is_finite() {
            blur.clamp(0.0, 64.0)
        } else {
            0.0
        };
        let r = clamp_radius(rect, radius);
        let region = match rect.inflate(1.0).intersect(self.clip) {
            Some(v) => v,
            None => return,
        };
        // Snapshot only this panel's backdrop region (with blur
        // margin) before writing -- never the whole window, and
        // downsampled: a blur kernel is low-frequency, so at blur
        // >= 4 a half/quarter-resolution snapshot is visually
        // identical while copying 4-16x fewer pixels. The buffer
        // is the framebuffer's reusable scratch, so steady-state
        // glass chrome allocates nothing per panel or per frame.
        let step: i32 = if blur >= 8.0 {
            4
        } else if blur >= 4.0 {
            2
        } else {
            1
        };
        let m = blur.ceil() as i32 + 2;
        let sx0 = region.left().floor() as i32 - m;
        let sy0 = region.top().floor() as i32 - m;
        let sx1 = region.right().ceil() as i32 + m;
        let sy1 = region.bottom().ceil() as i32 + m;
        let (sw, sh) = (
            (((sx1 - sx0).max(0) + step - 1) / step) as usize,
            (((sy1 - sy0).max(0) + step - 1) / step) as usize,
        );
        let mut snap = self.fb().take_glass_scratch();
        snap.clear();
        snap.resize(sw * sh, Color::TRANSPARENT);
        {
            let fb = self.fb();
            let (fw, fh) = (fb.width() as i32, fb.height() as i32);
            let pixels = fb.pixels();
            for y in 0..sh {
                let sy = sy0 + y as i32 * step;
                if sy < 0 || sy >= fh {
                    continue;
                }
                let src_row = sy as usize * fw as usize;
                for x in 0..sw {
                    let sx = sx0 + x as i32 * step;
                    if sx >= 0 && sx < fw {
                        snap[y * sw + x] = Color::from_argb_u32(pixels[src_row + sx as usize]);
                    }
                }
            }
        }
        let sample = |snap: &[Color], x: f32, y: f32| -> Color {
            let ix = (((x.round() as i32 - sx0) / step).clamp(0, sw as i32 - 1)) as usize;
            let iy = (((y.round() as i32 - sy0) / step).clamp(0, sh as i32 - 1)) as usize;
            snap[iy * sw + ix]
        };
        let cx0 = (region.left().floor() as i32).max((self.clip.left() - 0.5).ceil() as i32);
        let cy0 = (region.top().floor() as i32).max((self.clip.top() - 0.5).ceil() as i32);
        let cx1 = (region.right().ceil() as i32).min((self.clip.right() - 0.5).ceil() as i32);
        let cy1 = (region.bottom().ceil() as i32).min((self.clip.bottom() - 0.5).ceil() as i32);
        let center = rect.center();
        // Deep-interior fast path (no rounded clips): pixels
        // with d <= -12 have coverage 1, no refraction bend
        // and no rim, so their colour is tint-over-blurred-
        // backdrop plus row sheen. That is integer math with
        // precomputed tap indices and a per-row sheen LUT,
        // bit-identical to the float path below (backdrop
        // average truncates the same, tint blend over an
        // opaque backdrop is the exact integer form, the LUT
        // evaluates the same lerp formula). The old loop ran
        // an SDF, 9 dividing sample lookups and two float
        // blends for every interior pixel of every glass
        // panel, which made Glass frames several times slower
        // than Light/Dark.
        let fast_interior = self.rounded_clips.is_empty() && sw > 0 && sh > 0;
        let tap_ix: Vec<[usize; 3]> = if fast_interior {
            (cx0..cx1)
                .map(|x| {
                    let px = x as f32 + 0.5;
                    [-1.0f32, 0.0, 1.0].map(|ox| {
                        (((px + ox * blur * 0.5).round() as i32 - sx0) / step)
                            .clamp(0, sw as i32 - 1) as usize
                    })
                })
                .collect()
        } else {
            Vec::new()
        };
        let tint_a = u32::from(tint.a);
        let tint_inv = 255 - tint_a;
        let (tint_r, tint_g, tint_b) = (
            u32::from(tint.r) * tint_a,
            u32::from(tint.g) * tint_a,
            u32::from(tint.b) * tint_a,
        );
        for y in cy0..cy1 {
            let py = y as f32 + 0.5;
            // Top sheen depends only on the row; hoist it out of the
            // per-pixel loop (it was a division per pixel).
            let sheen = (1.0 - (py - rect.top()) / rect.height().max(1.0)).clamp(0.0, 1.0) * 0.10;
            let interior = if fast_interior {
                rounded_row_half(rect, r, py, -12.0)
                    .map(|half| interval_px(center.x, half - 0.02))
                    .map(|(a, b)| (a.max(cx0), b.min(cx1)))
                    .filter(|(a, b)| b > a)
            } else {
                None
            };
            // Edge band (and everything, when not fast): the
            // exact original per-pixel path.
            let edge_ranges: [(i32, i32); 2] = match interior {
                Some((ix0, ix1)) => [(cx0, ix0), (ix1, cx1)],
                None => [(cx0, cx1), (cx1, cx1)],
            };
            for (ex0, ex1) in edge_ranges {
                for x in ex0..ex1 {
                    let px = x as f32 + 0.5;
                    let d = rounded_rect_sdf(px, py, rect, r);
                    let coverage = (0.5 - d).clamp(0.0, 1.0) * self.rounded_clip_coverage(px, py);
                    if coverage <= 0.0 {
                        continue;
                    }
                    // Refraction: bend sample toward centre within 12px of
                    // rim. Deep interior (d <= -12) has bend exactly 0, so
                    // skip the sqrt/direction math there -- most panel
                    // pixels are interior, and output is bit-identical.
                    let (bx, by) = if d <= -12.0 {
                        (px, py)
                    } else {
                        let bend = ((1.0 + d / 12.0).clamp(0.0, 1.0)).powi(2) * 5.0;
                        let (dx, dy) = (center.x - px, center.y - py);
                        let len = (dx * dx + dy * dy).sqrt().max(1.0);
                        (px + dx / len * bend, py + dy / len * bend)
                    };
                    // 3x3 box blur taps.
                    let (mut rr, mut gg, mut bb, mut n) = (0f32, 0f32, 0f32, 0f32);
                    for oy in [-1.0, 0.0, 1.0] {
                        for ox in [-1.0, 0.0, 1.0] {
                            let c = sample(&snap, bx + ox * blur * 0.5, by + oy * blur * 0.5);
                            rr += c.r as f32;
                            gg += c.g as f32;
                            bb += c.b as f32;
                            n += 1.0;
                        }
                    }
                    let backdrop = Color::rgb((rr / n) as u8, (gg / n) as u8, (bb / n) as u8);
                    let mut out = tint.blend_over(backdrop);
                    out = out.lerp(Color::WHITE, sheen);
                    // Specular rim only exists within 1.6px of the edge;
                    // elsewhere its alpha is 0 and blending is identity.
                    if d.abs() < 1.6 {
                        let rim = (1.0 - (d.abs() / 1.6)).clamp(0.0, 1.0);
                        out = Color::WHITE.with_alpha((rim * 110.0) as u8).blend_over(out);
                    }
                    self.fb()
                        .set_pixel(x, y, out.with_alpha((coverage * 255.0) as u8));
                }
            }
            if let Some((ix0, ix1)) = interior {
                let tap_iy = [-1.0f32, 0.0, 1.0].map(|oy| {
                    (((py + oy * blur * 0.5).round() as i32 - sy0) / step).clamp(0, sh as i32 - 1)
                        as usize
                        * sw
                });
                let mut lut = [0u8; 256];
                for (v, out) in lut.iter_mut().enumerate() {
                    *out = (v as f32 + (255.0 - v as f32) * sheen).round() as u8;
                }
                let fb = self.fb();
                let fw = fb.width() as usize;
                if y >= 0 && (y as usize) < fb.height() as usize {
                    let row = y as usize * fw;
                    let pixels = fb.pixels_mut();
                    for x in ix0..ix1 {
                        let ixs = tap_ix[(x - cx0) as usize];
                        let (mut rr, mut gg, mut bb) = (0u32, 0u32, 0u32);
                        for iy in tap_iy {
                            for ix in ixs {
                                let c = snap[iy + ix];
                                rr += u32::from(c.r);
                                gg += u32::from(c.g);
                                bb += u32::from(c.b);
                            }
                        }
                        let r_out = lut[((tint_r + (rr / 9) * tint_inv + 127) / 255) as usize];
                        let g_out = lut[((tint_g + (gg / 9) * tint_inv + 127) / 255) as usize];
                        let b_out = lut[((tint_b + (bb / 9) * tint_inv + 127) / 255) as usize];
                        if x >= 0 && (x as usize) < fw {
                            pixels[row + x as usize] = 0xff00_0000
                                | (u32::from(r_out) << 16)
                                | (u32::from(g_out) << 8)
                                | u32::from(b_out);
                        }
                    }
                }
            }
        }
        self.fb().put_glass_scratch(snap);
    }

    /// Soft drop shadow for a rounded rectangle: alpha falls off smoothly
    /// with distance from the shape (a blur approximation — no convolution
    /// passes, so it is cheap and resolution independent).
    ///
    /// Draw the shadow before the shape itself. `offset` shifts the shadow,
    /// `blur` is the falloff radius in pixels.
    pub fn shadow(&mut self, rect: Rect, radius: f32, offset: Point, blur: f32, color: Color) {
        let (rect, radius, offset, blur) = (
            self.rect_s(rect),
            self.s(radius),
            self.point_s(offset),
            self.s(blur),
        );
        self.shadow_phys(rect, radius, offset, blur, color);
    }

    fn shadow_phys(&mut self, rect: Rect, radius: f32, offset: Point, blur: f32, color: Color) {
        if let Target::Scene(scene) = &mut self.target {
            scene.shadow(rect, radius, offset, blur, color, self.clip);
            return;
        }
        if rect.is_empty()
            || self.cpu_empty()
            || !(blur > 0.0)
            || color.a == 0
            || !(offset.x.is_finite() && offset.y.is_finite())
        {
            return;
        }
        let blur = blur.min(512.0);
        let r = clamp_radius(rect, radius);
        let shifted = rect.translate(offset.x, offset.y);
        let bounds = shifted.inflate(blur);
        // Interior (d <= 0) is full strength: one blend span
        // per row. Only the falloff band evaluates the SDF.
        // The old code ran SDF + plot() over the whole
        // card-plus-blur area for every card/button shadow,
        // which dominated suite frame time.
        let Some((_, cy0, _, cy1)) = self.scan_bounds(bounds) else {
            return;
        };
        let cx = shifted.center().x;
        for y in cy0..cy1 {
            let py = y as f32 + 0.5;
            let any = rounded_row_half(shifted, r, py, blur)
                .map(|half| interval_px(cx, half + 0.02))
                .unwrap_or((1, 0));
            let full = rounded_row_half(shifted, r, py, 0.0)
                .map(|half| interval_px(cx, half - 0.02))
                .unwrap_or((1, 0));
            self.paint_row(y, any, full, color, &|px, py| {
                let d = rounded_rect_sdf(px, py, shifted, r);
                let t = (1.0 - (d / blur)).clamp(0.0, 1.0);
                t * t * (3.0 - 2.0 * t) // smoothstep
            });
        }
    }

    /// Blend a glyph coverage bitmap at integer position,
    /// clipped to the current clip rectangle. In recording mode
    /// this becomes a glyph-atlas quad.
    pub fn glyph(&mut self, bmp: &AlphaBitmap, x: i32, y: i32, color: Color) {
        self.glyph_at(bmp, x as f32, y as f32, color);
    }

    /// Blend a glyph bitmap whose top-left corner is at logical
    /// `(x, y)`. The bitmap itself must already be rasterized at
    /// device resolution (`font size * scale`); only its position
    /// is scaled here, rounded to the nearest device pixel.
    pub fn glyph_at(&mut self, bmp: &AlphaBitmap, x: f32, y: f32, color: Color) {
        let dx = (x * self.scale.get()).round() as i32;
        let dy = (y * self.scale.get()).round() as i32;
        self.glyph_phys(bmp, dx, dy, color);
    }

    fn glyph_phys(&mut self, bmp: &AlphaBitmap, x: i32, y: i32, color: Color) {
        // Validate before the scene branch too: the atlas copy
        // indexes bmp.data by claimed geometry.
        if bmp.width == 0
            || bmp.height == 0
            || color.a == 0
            || (bmp.data.len() as u64) < u64::from(bmp.width) * u64::from(bmp.height)
        {
            return;
        }
        if let Target::Scene(scene) = &mut self.target {
            scene.glyph(bmp, x, y, color);
            return;
        }
        if self.cpu_empty() {
            return;
        }
        let clip = self.clip;
        let rounded = self.rounded_clips.clone();
        let cx0 = clip.x().floor() as i32;
        let cy0 = clip.y().floor() as i32;
        let cx1 = (clip.x() + clip.width()).ceil() as i32;
        let cy1 = (clip.y() + clip.height()).ceil() as i32;
        let fb = self.fb();
        let fw = fb.width() as i32;
        let fh = fb.height() as i32;
        let x0 = x.max(0).max(cx0);
        let x1 = x
            .saturating_add(bmp.width.min(i32::MAX as u32) as i32)
            .min(fw)
            .min(cx1);
        if x1 <= x0 {
            return;
        }
        let pixels = fb.pixels_mut();
        for row in 0..bmp.height {
            let fy = y.saturating_add(row.min(i32::MAX as u32) as i32);
            if fy < 0 || fy >= fh || fy < cy0 || fy >= cy1 {
                continue;
            }
            let src_row = (u64::from(row) * u64::from(bmp.width)) as usize;
            let dst_row = (fy * fw) as usize;
            for fx in x0..x1 {
                let cov = bmp.data[src_row + (fx - x) as usize];
                if cov == 0 {
                    continue;
                }
                let cov = if rounded.is_empty() {
                    cov
                } else {
                    let c = rounded
                        .iter()
                        .map(|shape| {
                            rounded_clip_shape_coverage(fx as f32 + 0.5, fy as f32 + 0.5, shape)
                        })
                        .product::<f32>();
                    (f32::from(cov) * c).round() as u8
                };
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

    /// Draw `img` scaled to fit `max_w`x`max_h` (never up) with
    /// bilinear sampling; returns the drawn height. Ignores the clip
    /// rectangle (legacy thumbnail-blit semantics). In recording
    /// mode this becomes an image-atlas quad sampled by the GPU.
    pub fn image_scaled(&mut self, img: &Image, x: f32, y: f32, max_w: f32, max_h: f32) -> f32 {
        // Fit box scales to device pixels, so thumbnails use the
        // extra resolution instead of being upscaled; the returned
        // height is logical again for layout.
        let k = self.scale.get();
        self.image_scaled_phys(img, x * k, y * k, max_w * k, max_h * k) / k
    }

    /// Draw `img` stretched to exactly `rect` (logical pixels),
    /// bilinear-sampled, alpha-blended, and clipped to the
    /// current clip rectangle. Unlike [`Painter::image_scaled`]
    /// this upscales and honors the clip, which page layout
    /// (browser images inside a scrolled canvas) requires.
    pub fn image_rect(&mut self, img: &Image, rect: Rect) {
        if img.is_empty()
            || !img.is_consistent()
            || !(rect.width() > 0.0 && rect.height() > 0.0)
            || !(rect.x().is_finite()
                && rect.y().is_finite()
                && rect.width().is_finite()
                && rect.height().is_finite())
        {
            return;
        }
        let k = self.scale.get();
        if let Target::Scene(scene) = &mut self.target {
            scene.image_scaled(
                img,
                rect.x() * k,
                rect.y() * k,
                rect.width() * k,
                rect.height() * k,
            );
            return;
        }
        let clip = self.clip;
        let rounded = self.rounded_clips.clone();
        if self.fb().is_empty() {
            return;
        }
        let x0 = (rect.x() * k).floor() as i32;
        let y0 = (rect.y() * k).floor() as i32;
        let x1 = ((rect.x() + rect.width()) * k).ceil() as i32;
        let y1 = ((rect.y() + rect.height()) * k).ceil() as i32;
        let cx0 = clip.x().floor() as i32;
        let cy0 = clip.y().floor() as i32;
        let cx1 = (clip.x() + clip.width()).ceil() as i32;
        let cy1 = (clip.y() + clip.height()).ceil() as i32;
        let fb = self.fb();
        let fw = fb.width() as i32;
        let fh = fb.height() as i32;
        let pixels = fb.pixels_mut();
        // Device size in i64: a rect spanning past both i32
        // edges saturates x0/x1, and their difference must not
        // overflow i32.
        let dw = (i64::from(x1) - i64::from(x0)).max(1) as f32;
        let dh = (i64::from(y1) - i64::from(y0)).max(1) as f32;
        for fy in y0.max(cy0).max(0)..y1.min(cy1).min(fh) {
            let v = (i64::from(fy) - i64::from(y0)) as f32;
            let sy = ((v + 0.5) / dh) * img.height as f32 - 0.5;
            let sy0 = sy.floor().max(0.0) as u32;
            let sy1 = (sy0 + 1).min(img.height - 1);
            let fy_frac = (sy - sy0 as f32).clamp(0.0, 1.0);
            let row0 = (sy0 * img.width) as usize;
            let row1 = (sy1 * img.width) as usize;
            for fx in x0.max(cx0).max(0)..x1.min(cx1).min(fw) {
                let u = (i64::from(fx) - i64::from(x0)) as f32;
                let sx = ((u + 0.5) / dw) * img.width as f32 - 0.5;
                let sx0 = sx.floor().max(0.0) as u32;
                let sx1 = (sx0 + 1).min(img.width - 1);
                let fx_frac = (sx - sx0 as f32).clamp(0.0, 1.0);
                let c00 = img.pixels[row0 + sx0 as usize];
                let c10 = img.pixels[row0 + sx1 as usize];
                let c01 = img.pixels[row1 + sx0 as usize];
                let c11 = img.pixels[row1 + sx1 as usize];
                let mut px = 0u32;
                for shift in [24, 16, 8, 0] {
                    let v00 = ((c00 >> shift) & 0xff) as f32;
                    let v10 = ((c10 >> shift) & 0xff) as f32;
                    let v01 = ((c01 >> shift) & 0xff) as f32;
                    let v11 = ((c11 >> shift) & 0xff) as f32;
                    let top = v00 + (v10 - v00) * fx_frac;
                    let bottom = v01 + (v11 - v01) * fx_frac;
                    let val = (top + (bottom - top) * fy_frac).round().clamp(0.0, 255.0) as u32;
                    px |= val << shift;
                }
                let mut a = px >> 24;
                if a == 0 {
                    continue;
                }
                if !rounded.is_empty() {
                    let c = rounded
                        .iter()
                        .map(|shape| {
                            rounded_clip_shape_coverage(fx as f32 + 0.5, fy as f32 + 0.5, shape)
                        })
                        .product::<f32>();
                    a = (a as f32 * c).round() as u32;
                    if a == 0 {
                        continue;
                    }
                }
                let i = (fy * fw + fx) as usize;
                pixels[i] = if a == 255 {
                    px
                } else {
                    let mut src = Color::from_argb_u32(px);
                    src.a = a as u8;
                    src.blend_over(Color::from_argb_u32(pixels[i]))
                        .to_argb_u32()
                };
            }
        }
    }

    fn image_scaled_phys(&mut self, img: &Image, x: f32, y: f32, max_w: f32, max_h: f32) -> f32 {
        // Validate before the scene branch too: the atlas copy
        // loops over claimed image geometry.
        if img.is_empty()
            || !img.is_consistent()
            || !(max_w.is_finite() && max_h.is_finite() && x.is_finite() && y.is_finite())
            || max_w <= 0.0
            || max_h <= 0.0
        {
            return 0.0;
        }
        if let Target::Scene(scene) = &mut self.target {
            return scene.image_scaled(img, x, y, max_w, max_h);
        }
        if self.fb().is_empty() {
            return 0.0;
        }
        let scale = (max_w / img.width as f32)
            .min(max_h / img.height as f32)
            .min(1.0);
        let dw = ((img.width as f32 * scale) as u32).max(1);
        let dh = ((img.height as f32 * scale) as u32).max(1);
        // Bilinear-sample directly into the framebuffer: allocating a
        // scaled copy of the image on every frame was a major cost
        // in gallery/preview redraws.
        let fb = self.fb();
        let fw = fb.width() as i32;
        let fh = fb.height() as i32;
        let (ox, oy) = (x as i32, y as i32);
        let x_ratio = img.width as f32 / dw as f32;
        let y_ratio = img.height as f32 / dh as f32;
        let pixels = fb.pixels_mut();
        for dy in 0..dh as i32 {
            let fy = oy.saturating_add(dy);
            if fy < 0 || fy >= fh {
                continue;
            }
            let sy = (dy as f32 + 0.5) * y_ratio - 0.5;
            let y0 = sy.floor().max(0.0) as u32;
            let y1 = (y0 + 1).min(img.height - 1);
            let fy_frac = (sy - y0 as f32).clamp(0.0, 1.0);
            let row0 = (y0 * img.width) as usize;
            let row1 = (y1 * img.width) as usize;
            let dst_row = (fy * fw) as usize;
            for dx in 0..dw as i32 {
                let fx = ox.saturating_add(dx);
                if fx < 0 || fx >= fw {
                    continue;
                }
                let sx = (dx as f32 + 0.5) * x_ratio - 0.5;
                let x0 = sx.floor().max(0.0) as u32;
                let x1 = (x0 + 1).min(img.width - 1);
                let fx_frac = (sx - x0 as f32).clamp(0.0, 1.0);
                let c00 = img.pixels[row0 + x0 as usize];
                let c10 = img.pixels[row0 + x1 as usize];
                let c01 = img.pixels[row1 + x0 as usize];
                let c11 = img.pixels[row1 + x1 as usize];
                let mut px = 0u32;
                for shift in [24, 16, 8, 0] {
                    let v00 = ((c00 >> shift) & 0xff) as f32;
                    let v10 = ((c10 >> shift) & 0xff) as f32;
                    let v01 = ((c01 >> shift) & 0xff) as f32;
                    let v11 = ((c11 >> shift) & 0xff) as f32;
                    let top = v00 + (v10 - v00) * fx_frac;
                    let bottom = v01 + (v11 - v01) * fx_frac;
                    let v = (top + (bottom - top) * fy_frac).round().clamp(0.0, 255.0) as u32;
                    px |= v << shift;
                }
                let a = px >> 24;
                if a == 0 {
                    continue;
                }
                let i = dst_row + fx as usize;
                pixels[i] = if a == 255 {
                    px
                } else {
                    Color::from_argb_u32(px)
                        .blend_over(Color::from_argb_u32(pixels[i]))
                        .to_argb_u32()
                };
            }
        }
        dh as f32
    }
}

/// Signed distance to a rectangle with per-corner elliptical
/// radii (negative inside). In a corner's quadrant the
/// distance is the ellipse implicit function over its
/// gradient magnitude -- a close approximation near the
/// curve, which is where the 1px AA band reads it; straight
/// regions use the exact rectangle distance. Honest limit:
/// far from the curve the value is approximate, but coverage
/// saturates there either way.
fn rounded_corners_sdf(px: f32, py: f32, rect: Rect, radii: &CornerRadii) -> f32 {
    // (corner index, ellipse center) for the quadrant the
    // point falls in, when that corner is rounded.
    let [tl, tr, br, bl] = radii.corners;
    let corner = if px < rect.left() + tl.0 && py < rect.top() + tl.1 && tl.0 > 0.0 {
        Some((tl, rect.left() + tl.0, rect.top() + tl.1))
    } else if px > rect.right() - tr.0 && py < rect.top() + tr.1 && tr.0 > 0.0 {
        Some((tr, rect.right() - tr.0, rect.top() + tr.1))
    } else if px > rect.right() - br.0 && py > rect.bottom() - br.1 && br.0 > 0.0 {
        Some((br, rect.right() - br.0, rect.bottom() - br.1))
    } else if px < rect.left() + bl.0 && py > rect.bottom() - bl.1 && bl.0 > 0.0 {
        Some((bl, rect.left() + bl.0, rect.bottom() - bl.1))
    } else {
        None
    };
    match corner {
        Some(((rx, ry), cx, cy)) => {
            let (dx, dy) = (px - cx, py - cy);
            let f = (dx / rx).powi(2) + (dy / ry).powi(2) - 1.0;
            let grad = ((2.0 * dx / (rx * rx)).powi(2) + (2.0 * dy / (ry * ry)).powi(2)).sqrt();
            if grad > 0.0 {
                f / grad
            } else {
                -rx.min(ry)
            }
        }
        None => rect_sdf(px, py, rect),
    }
}

/// Coverage of one rounded clip shape at a device point.
/// Points clear of the corner bands inside the box are fully
/// covered; outside the box on a clipped axis coverage is
/// zero (the rect scissor already enforces that, this keeps
/// the function self-contained for glyph/image paths), and
/// outside on a visible axis coverage is full.
fn rounded_clip_shape_coverage(px: f32, py: f32, shape: &RoundedClipShape) -> f32 {
    let rect = shape.rect;
    let inside_x = px >= rect.left() && px < rect.right();
    let inside_y = py >= rect.top() && py < rect.bottom();
    if shape.clip_x && !inside_x {
        // Anti-alias the straight edge like the shape SDF.
        let d = (rect.left() - px).max(px - rect.right());
        return (0.5 - d).clamp(0.0, 1.0);
    }
    if shape.clip_y && !inside_y {
        let d = (rect.top() - py).max(py - rect.bottom());
        return (0.5 - d).clamp(0.0, 1.0);
    }
    if !inside_x || !inside_y {
        // Past the box on a visible axis: no cut.
        return 1.0;
    }
    (0.5 - rounded_corners_sdf(px, py, rect, &shape.radii)).clamp(0.0, 1.0)
}

/// Arc-segment polygon approximating a per-corner rounded
/// rectangle (recording-mode tiles). Segment count grows
/// with radius so large curves stay smooth, capped so a
/// huge radius cannot explode the tile rasterization.
fn rounded_corners_points(rect: Rect, radii: &CornerRadii) -> Vec<Point> {
    let [tl, tr, br, bl] = radii.corners;
    // (radii, center, start angle) walking clockwise from
    // the top-left corner's top point.
    let corners = [
        (
            tl,
            rect.left() + tl.0,
            rect.top() + tl.1,
            std::f32::consts::PI,
        ),
        (
            tr,
            rect.right() - tr.0,
            rect.top() + tr.1,
            -std::f32::consts::FRAC_PI_2,
        ),
        (br, rect.right() - br.0, rect.bottom() - br.1, 0.0),
        (
            bl,
            rect.left() + bl.0,
            rect.bottom() - bl.1,
            std::f32::consts::FRAC_PI_2,
        ),
    ];
    let mut points = Vec::new();
    for ((rx, ry), cx, cy, start) in corners {
        if rx <= 0.0 || ry <= 0.0 {
            // Square corner: the rect corner itself.
            let x = if cx <= rect.center().x {
                rect.left()
            } else {
                rect.right()
            };
            let y = if cy <= rect.center().y {
                rect.top()
            } else {
                rect.bottom()
            };
            points.push(Point::new(x, y));
            continue;
        }
        let segments = ((rx.max(ry) / 4.0).ceil() as usize).clamp(4, 24);
        for i in 0..=segments {
            let angle = start + std::f32::consts::FRAC_PI_2 * i as f32 / segments as f32;
            points.push(Point::new(cx + rx * angle.cos(), cy + ry * angle.sin()));
        }
    }
    points
}

fn clamp_radius(rect: Rect, radius: f32) -> f32 {
    radius
        .max(0.0)
        .min(rect.width() / 2.0)
        .min(rect.height() / 2.0)
}

/// Signed distance to an axis-aligned rectangle (negative inside).
fn rect_sdf(px: f32, py: f32, rect: Rect) -> f32 {
    let dx = (rect.left() - px).max(px - rect.right());
    let dy = (rect.top() - py).max(py - rect.bottom());
    if dx > 0.0 && dy > 0.0 {
        (dx * dx + dy * dy).sqrt()
    } else {
        dx.max(dy)
    }
}

/// Pixel x-range `[x0, x1)` whose centres lie within
/// `half` of `center` horizontally. Empty when `half < 0`.
fn interval_px(center: f32, half: f32) -> (i32, i32) {
    if !(half >= 0.0) || !center.is_finite() {
        return (1, 0);
    }
    let x0 = (center - half - 0.5).ceil();
    let x1 = (center + half - 0.5).floor() + 1.0;
    // Clamp before casting: hostile geometry must not wrap.
    (
        x0.clamp(-1_000_000.0, 1_000_000.0) as i32,
        x1.clamp(-1_000_000.0, 1_000_000.0) as i32,
    )
}

/// Pixel x-range `[x0, x1)` whose centres lie in `[lo, hi]`.
fn range_px(lo: f32, hi: f32) -> (i32, i32) {
    if !(lo <= hi) || !lo.is_finite() || !hi.is_finite() {
        return (1, 0);
    }
    (
        (lo - 0.5).ceil().clamp(-1_000_000.0, 1_000_000.0) as i32,
        ((hi - 0.5).floor() + 1.0).clamp(-1_000_000.0, 1_000_000.0) as i32,
    )
}

/// Horizontal interval of points at height `py` within
/// distance `t` of segment `a`-`b` (capsule cross-section),
/// or `None` when the row misses the capsule.
fn capsule_row_interval(a: Point, b: Point, py: f32, t: f32) -> Option<(f32, f32)> {
    if t < 0.0 {
        return None;
    }
    let mut lo = f32::INFINITY;
    let mut hi = f32::NEG_INFINITY;
    // Endpoint disks.
    for p in [a, b] {
        let dy = py - p.y;
        if dy.abs() <= t {
            let dx = (t * t - dy * dy).max(0.0).sqrt();
            lo = lo.min(p.x - dx);
            hi = hi.max(p.x + dx);
        }
    }
    // Strip around the infinite line, trimmed to where the
    // projection falls on the segment.
    let (dx, dy) = (b.x - a.x, b.y - a.y);
    let len_sq = dx * dx + dy * dy;
    if len_sq > 0.0 && dy != 0.0 {
        let len = len_sq.sqrt();
        let center = a.x + (py - a.y) / dy * dx;
        let half_w = t * len / dy.abs();
        let (mut s_lo, mut s_hi) = (center - half_w, center + half_w);
        // Projection parameter u(px) in [0, 1] as a px range.
        if dx != 0.0 {
            let px_at = |u: f32| a.x + (u * len_sq - (py - a.y) * dy) / dx;
            let (p0, p1) = (px_at(0.0), px_at(1.0));
            s_lo = s_lo.max(p0.min(p1));
            s_hi = s_hi.min(p0.max(p1));
        } else if !(0.0..=1.0).contains(&((py - a.y) / dy)) {
            s_lo = 1.0;
            s_hi = 0.0;
        }
        if s_lo <= s_hi {
            lo = lo.min(s_lo);
            hi = hi.max(s_hi);
        }
    }
    if lo <= hi {
        Some((lo, hi))
    } else {
        None
    }
}

/// Half-width of the horizontal interval where the rounded
/// rect SDF at row `py` is `<= t`, or `None` when no pixel
/// on the row qualifies. Exact inversion of
/// [`rounded_rect_sdf`] along the row.
fn rounded_row_half(rect: Rect, radius: f32, py: f32, t: f32) -> Option<f32> {
    let center = rect.center();
    let a = rect.width() / 2.0 - radius;
    let b = rect.height() / 2.0 - radius;
    let qy = (py - center.y).abs() - b;
    let s = t + radius;
    if qy > s {
        None
    } else if qy <= 0.0 {
        Some(a + s)
    } else {
        Some(a + (s * s - qy * qy).max(0.0).sqrt())
    }
}

/// Signed distance to a rounded rectangle (negative inside).
fn rounded_rect_sdf(px: f32, py: f32, rect: Rect, radius: f32) -> f32 {
    let center = rect.center();
    let half_w = rect.width() / 2.0 - radius;
    let half_h = rect.height() / 2.0 - radius;
    let qx = (px - center.x).abs() - half_w;
    let qy = (py - center.y).abs() - half_h;
    let outside = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
    let inside = qx.max(qy).min(0.0);
    outside + inside - radius
}

/// Distance from a point to a line segment.
fn segment_distance(px: f32, py: f32, a: Point, b: Point) -> f32 {
    let abx = b.x - a.x;
    let aby = b.y - a.y;
    let len_sq = abx * abx + aby * aby;
    let t = if len_sq == 0.0 {
        0.0
    } else {
        (((px - a.x) * abx + (py - a.y) * aby) / len_sq).clamp(0.0, 1.0)
    };
    let cx = a.x + abx * t;
    let cy = a.y + aby * t;
    ((px - cx).powi(2) + (py - cy).powi(2)).sqrt()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fb_with_bg(w: u32, h: u32) -> Framebuffer {
        let mut fb = Framebuffer::new(w, h);
        fb.fill(Color::WHITE);
        fb
    }

    /// Patterned opaque backdrop so blends are observable.
    fn fb_pattern(w: u32, h: u32) -> Framebuffer {
        let mut fb = Framebuffer::new(w, h);
        for y in 0..h as i32 {
            for x in 0..w as i32 {
                fb.set_pixel_raw(
                    x,
                    y,
                    Color::rgb(
                        ((x * 37 + y * 11) % 251) as u8,
                        ((x * 17 + y * 29) % 241) as u8,
                        ((x * 7 + y * 43) % 239) as u8,
                    ),
                );
            }
        }
        fb
    }

    fn assert_same_pixels(fast: &Framebuffer, slow: &Framebuffer, ctx: &str) {
        let mut diffs = 0usize;
        let mut first = None;
        for (i, (a, b)) in fast.pixels().iter().zip(slow.pixels()).enumerate() {
            if a != b {
                diffs += 1;
                if first.is_none() {
                    first = Some((i % fast.width() as usize, i / fast.width() as usize, *a, *b));
                }
            }
        }
        assert_eq!(diffs, 0, "{ctx}: first diff {first:?}");
    }

    #[test]
    fn fast_paths_bit_identical_to_sdf_rasterize() {
        // Every interval/span fast path must produce exactly
        // the pixels the per-pixel SDF rasterizer produced,
        // for opaque and translucent colors, fractional
        // geometry, and under a clip.
        let colors = [
            Color::rgb(200, 40, 60),
            Color::rgb(200, 40, 60).with_alpha(90),
            Color::WHITE.with_alpha(34),
        ];
        let rects = [
            Rect::new(10.0, 12.0, 180.0, 90.0),
            Rect::new(10.4, 12.7, 179.3, 89.6),
            Rect::new(-20.5, -10.25, 120.0, 70.0),
            Rect::new(30.0, 20.0, 3.0, 2.0),
            Rect::new(30.3, 20.6, 0.8, 0.9),
        ];
        for color in colors {
            for rect in rects {
                for clipped in [false, true] {
                    let mut fast = fb_pattern(220, 130);
                    let mut slow = fb_pattern(220, 130);
                    {
                        let mut p = Painter::new(&mut fast);
                        if clipped {
                            p.push_clip(Rect::new(15.0, 18.0, 150.0, 80.0));
                        }
                        p.fill_rect(rect, color);
                        p.rounded_rect(rect, 14.0, color);
                        p.border(rect, 14.0, 1.4, color);
                        p.shadow(rect, 14.0, Point::new(0.0, 3.0), 10.0, color);
                        p.circle(Point::new(110.3, 65.7), 48.0, color);
                        p.circle_border(Point::new(110.3, 65.7), 48.0, 1.2, color);
                        p.polygon(
                            &[
                                Point::new(20.0, 120.0),
                                Point::new(120.0, 8.0),
                                Point::new(190.0, 8.0),
                                Point::new(90.0, 120.0),
                            ],
                            color,
                        );
                        p.line(Point::new(5.0, 125.0), Point::new(215.0, 5.0), 3.0, color);
                        p.line(Point::new(5.0, 60.0), Point::new(215.0, 62.0), 1.0, color);
                        p.line(Point::new(60.0, 5.0), Point::new(62.0, 125.0), 2.0, color);
                    }
                    {
                        let mut p = Painter::new(&mut slow);
                        if clipped {
                            p.push_clip(Rect::new(15.0, 18.0, 150.0, 80.0));
                        }
                        p.rasterize(rect, color, |px, py| rect_sdf(px, py, rect));
                        let r = clamp_radius(rect, 14.0);
                        p.rasterize(rect, color, |px, py| rounded_rect_sdf(px, py, rect, r));
                        let half = 0.7;
                        let path = rect.inflate(-half);
                        let path_r = (r - half).max(0.0);
                        p.rasterize(rect, color, |px, py| {
                            rounded_rect_sdf(px, py, path, path_r).abs() - half
                        });
                        // Shadow reference: coverage-mapped SDF.
                        let shifted = rect.translate(0.0, 3.0);
                        let bounds = shifted.inflate(10.0);
                        if let Some(region) = bounds.intersect(p.clip) {
                            for y in region.top().floor() as i32..region.bottom().ceil() as i32 {
                                for x in region.left().floor() as i32..region.right().ceil() as i32
                                {
                                    let px = x as f32 + 0.5;
                                    let py = y as f32 + 0.5;
                                    if px < p.clip.left()
                                        || px >= p.clip.right()
                                        || py < p.clip.top()
                                        || py >= p.clip.bottom()
                                    {
                                        continue;
                                    }
                                    let d = rounded_rect_sdf(px, py, shifted, r);
                                    let t = (1.0 - d / 10.0).clamp(0.0, 1.0);
                                    let cov = t * t * (3.0 - 2.0 * t);
                                    if cov > 0.0 {
                                        p.fb().set_pixel(x, y, color.scale_alpha(cov));
                                    }
                                }
                            }
                        }
                        let c = Point::new(110.3, 65.7);
                        p.rasterize(
                            Rect::new(c.x - 48.0, c.y - 48.0, 96.0, 96.0),
                            color,
                            |px, py| {
                                let dx = px - c.x;
                                let dy = py - c.y;
                                (dx * dx + dy * dy).sqrt() - 48.0
                            },
                        );
                        p.rasterize(
                            Rect::new(c.x - 48.6, c.y - 48.6, 97.2, 97.2),
                            color,
                            |px, py| {
                                let dx = px - c.x;
                                let dy = py - c.y;
                                ((dx * dx + dy * dy).sqrt() - 48.0).abs() - 0.6
                            },
                        );
                        let pts = [
                            Point::new(20.0, 120.0),
                            Point::new(120.0, 8.0),
                            Point::new(190.0, 8.0),
                            Point::new(90.0, 120.0),
                        ];
                        p.rasterize(Rect::new(20.0, 8.0, 170.0, 112.0), color, |px, py| {
                            let mut dist = f32::MAX;
                            let mut inside = false;
                            for i in 0..pts.len() {
                                let a = pts[i];
                                let b = pts[(i + 1) % pts.len()];
                                dist = dist.min(segment_distance(px, py, a, b));
                                if (a.y > py) != (b.y > py) {
                                    let xc = a.x + (py - a.y) / (b.y - a.y) * (b.x - a.x);
                                    if px < xc {
                                        inside = !inside;
                                    }
                                }
                            }
                            if inside {
                                -dist
                            } else {
                                dist
                            }
                        });
                        for (a, b, w) in [
                            (Point::new(5.0, 125.0), Point::new(215.0, 5.0), 3.0f32),
                            (Point::new(5.0, 60.0), Point::new(215.0, 62.0), 1.0),
                            (Point::new(60.0, 5.0), Point::new(62.0, 125.0), 2.0),
                        ] {
                            let bounds = Rect::from_corners(a, b).inflate(w / 2.0);
                            p.rasterize(bounds, color, |px, py| {
                                segment_distance(px, py, a, b) - w / 2.0
                            });
                        }
                    }
                    assert_same_pixels(
                        &fast,
                        &slow,
                        &format!("color {color:?} rect {rect:?} clipped {clipped}"),
                    );
                }
            }
        }
        // Gradient equivalence (per-row color + SDF coverage).
        for rect in rects {
            let mut fast = fb_pattern(220, 130);
            let mut slow = fb_pattern(220, 130);
            {
                let mut p = Painter::new(&mut fast);
                p.rounded_rect_gradient(
                    rect,
                    14.0,
                    Color::rgb(250, 240, 230),
                    Color::rgb(210, 200, 180).with_alpha(200),
                );
            }
            {
                let mut p = Painter::new(&mut slow);
                let r = clamp_radius(rect, 14.0);
                for y in 0..130 {
                    let cy = y as f32 + 0.5;
                    let t = ((cy - rect.top()) / rect.height()).clamp(0.0, 1.0);
                    let color = Color::rgb(250, 240, 230)
                        .lerp(Color::rgb(210, 200, 180).with_alpha(200), t);
                    for x in 0..220 {
                        let px = x as f32 + 0.5;
                        let cov = (0.5 - rounded_rect_sdf(px, cy, rect, r)).clamp(0.0, 1.0);
                        if cov > 0.0 {
                            p.fb().set_pixel(x, y, color.scale_alpha(cov));
                        }
                    }
                }
            }
            assert_same_pixels(&fast, &slow, &format!("gradient rect {rect:?}"));
        }
    }

    #[test]
    fn cached_layer_matches_direct_paint_and_reuses() {
        let paint = |p: &mut Painter| {
            p.fill_rect(Rect::new(0.0, 0.0, 200.0, 120.0), Color::rgb(20, 40, 80));
            p.circle(Point::new(150.0, 30.0), 60.0, Color::WHITE.with_alpha(40));
            p.fill_rect(
                Rect::new(0.0, 0.0, 200.0, 120.0),
                Color::rgb(240, 235, 220).with_alpha(150),
            );
        };
        let mut direct = fb_pattern(200, 120);
        {
            let mut p = Painter::new(&mut direct);
            paint(&mut p);
        }
        for _ in 0..2 {
            // Second pass is the cache hit; both must match.
            let mut cached = fb_pattern(200, 120);
            {
                let mut p = Painter::new(&mut cached);
                p.cached_layer(0xabcd_0001, 200.0, 120.0, paint);
            }
            assert_eq!(cached.pixels(), direct.pixels());
        }
    }

    #[test]
    fn fill_rect_aligned() {
        let mut fb = fb_with_bg(20, 20);
        {
            let mut p = Painter::new(&mut fb);
            p.fill_rect(Rect::new(5.0, 5.0, 10.0, 10.0), Color::BLACK);
        }
        assert_eq!(fb.get_pixel(5, 5), Color::BLACK);
        assert_eq!(fb.get_pixel(14, 14), Color::BLACK);
        assert_eq!(fb.get_pixel(15, 15), Color::WHITE);
        assert_eq!(fb.get_pixel(4, 5), Color::WHITE);
    }

    #[test]
    fn fill_rect_fractional_edges_antialiased() {
        let mut fb = fb_with_bg(20, 20);
        {
            let mut p = Painter::new(&mut fb);
            p.fill_rect(Rect::new(5.5, 5.0, 10.0, 10.0), Color::BLACK);
        }
        // Edge pixel is partially covered: gray, not black or white.
        let edge = fb.get_pixel(5, 10);
        assert!(edge.r > 0 && edge.r < 255, "edge pixel: {edge:?}");
        assert_eq!(fb.get_pixel(10, 10), Color::BLACK);
    }

    #[test]
    fn rounded_rect_corners_cut() {
        let mut fb = fb_with_bg(40, 40);
        {
            let mut p = Painter::new(&mut fb);
            p.rounded_rect(Rect::new(5.0, 5.0, 30.0, 30.0), 10.0, Color::BLACK);
        }
        assert_eq!(fb.get_pixel(20, 20), Color::BLACK); // center
        assert_eq!(fb.get_pixel(5, 5), Color::WHITE); // corner cut away
        assert_eq!(fb.get_pixel(20, 5), Color::BLACK); // top edge middle
    }

    #[test]
    fn border_is_hollow() {
        let mut fb = fb_with_bg(40, 40);
        {
            let mut p = Painter::new(&mut fb);
            p.border(Rect::new(5.0, 5.0, 30.0, 30.0), 6.0, 2.0, Color::BLACK);
        }
        assert_eq!(fb.get_pixel(20, 20), Color::WHITE); // interior untouched
        assert_eq!(fb.get_pixel(20, 5), Color::BLACK); // top border
        assert_eq!(fb.get_pixel(20, 34), Color::BLACK); // bottom border
    }

    #[test]
    fn line_and_circle() {
        let mut fb = fb_with_bg(40, 40);
        {
            let mut p = Painter::new(&mut fb);
            p.line(
                Point::new(2.0, 20.0),
                Point::new(38.0, 20.0),
                3.0,
                Color::BLACK,
            );
            p.circle(Point::new(20.0, 10.0), 5.0, Color::rgb(255, 0, 0));
        }
        assert_eq!(fb.get_pixel(20, 20), Color::BLACK);
        assert_eq!(fb.get_pixel(20, 26), Color::WHITE);
        assert_eq!(fb.get_pixel(20, 10), Color::rgb(255, 0, 0));
        assert_eq!(fb.get_pixel(20, 3), Color::WHITE);
    }

    #[test]
    fn clip_restricts_drawing() {
        let mut fb = fb_with_bg(40, 40);
        {
            let mut p = Painter::new(&mut fb);
            p.push_clip(Rect::new(0.0, 0.0, 10.0, 40.0));
            p.fill_rect(Rect::new(0.0, 0.0, 40.0, 40.0), Color::BLACK);
            p.pop_clip();
            // After pop, drawing works everywhere again.
            p.fill_rect(Rect::new(30.0, 30.0, 5.0, 5.0), Color::rgb(255, 0, 0));
        }
        assert_eq!(fb.get_pixel(5, 20), Color::BLACK);
        assert_eq!(fb.get_pixel(20, 20), Color::WHITE); // clipped out
        assert_eq!(fb.get_pixel(32, 32), Color::rgb(255, 0, 0));
    }

    #[test]
    fn nested_clip_intersects() {
        let mut fb = fb_with_bg(40, 40);
        {
            let mut p = Painter::new(&mut fb);
            p.push_clip(Rect::new(0.0, 0.0, 30.0, 30.0));
            p.push_clip(Rect::new(10.0, 10.0, 30.0, 30.0));
            assert_eq!(p.clip(), Rect::new(10.0, 10.0, 20.0, 20.0));
            p.fill_rect(Rect::new(0.0, 0.0, 40.0, 40.0), Color::BLACK);
            p.pop_clip();
            p.pop_clip();
        }
        assert_eq!(fb.get_pixel(15, 15), Color::BLACK);
        assert_eq!(fb.get_pixel(5, 5), Color::WHITE);
        assert_eq!(fb.get_pixel(35, 35), Color::WHITE);
    }

    #[test]
    fn shadow_falls_off() {
        let mut fb = fb_with_bg(80, 80);
        {
            let mut p = Painter::new(&mut fb);
            p.shadow(
                Rect::new(20.0, 20.0, 40.0, 40.0),
                8.0,
                Point::new(0.0, 4.0),
                12.0,
                Color::rgba(0, 0, 0, 160),
            );
        }
        let near = fb.get_pixel(40, 66).r; // just below the shape
        let far = fb.get_pixel(40, 78).r; // far below
        assert!(near < 255, "shadow should darken near pixels");
        assert!(far > near, "shadow should fade with distance");
        assert_eq!(fb.get_pixel(2, 2), Color::WHITE); // untouched corner
    }

    #[test]
    fn translucent_fill_blends() {
        let mut fb = fb_with_bg(10, 10);
        {
            let mut p = Painter::new(&mut fb);
            p.fill_rect(Rect::new(0.0, 0.0, 10.0, 10.0), Color::rgba(0, 0, 0, 128));
        }
        let px = fb.get_pixel(5, 5);
        assert!((px.r as i32 - 127).abs() <= 1);
        assert_eq!(px.a, 255);
    }

    #[test]
    fn polygon_triangle_and_gradient() {
        let mut fb = fb_with_bg(40, 40);
        {
            let mut p = Painter::new(&mut fb);
            p.polygon(
                &[
                    Point::new(20.0, 4.0),
                    Point::new(36.0, 36.0),
                    Point::new(4.0, 36.0),
                ],
                Color::BLACK,
            );
            p.rounded_rect_gradient(
                Rect::new(2.0, 2.0, 10.0, 20.0),
                4.0,
                Color::WHITE,
                Color::BLACK,
            );
        }
        assert_eq!(fb.get_pixel(20, 30), Color::BLACK); // inside triangle
        assert_eq!(fb.get_pixel(38, 6), Color::WHITE); // outside triangle
        assert!(fb.get_pixel(7, 4).r > 200); // gradient top light
        assert!(fb.get_pixel(7, 20).r < 60); // gradient bottom dark
        assert_eq!(fb.get_pixel(2, 2), Color::WHITE); // corner cut
    }

    #[test]
    fn drawing_outside_framebuffer_is_safe() {
        let mut fb = fb_with_bg(10, 10);
        let mut p = Painter::new(&mut fb);
        p.fill_rect(Rect::new(-50.0, -50.0, 30.0, 30.0), Color::BLACK);
        p.circle(Point::new(-100.0, -100.0), 10.0, Color::BLACK);
        p.line(
            Point::new(-10.0, -10.0),
            Point::new(-5.0, -5.0),
            2.0,
            Color::BLACK,
        );
        p.rounded_rect(Rect::new(100.0, 100.0, 10.0, 10.0), 3.0, Color::BLACK);
        assert!(fb
            .pixels()
            .iter()
            .all(|&px| px == Color::WHITE.to_argb_u32()));
    }
    #[test]
    fn scale_transforms_shapes_and_clip() {
        // 40x40 logical at 150% = 60x60 device framebuffer.
        let mut fb = fb_with_bg(60, 60);
        {
            let mut p = Painter::new(&mut fb);
            p.set_scale(1.5);
            assert_eq!(p.scale(), 1.5);
            p.fill_rect(Rect::new(10.0, 10.0, 10.0, 10.0), Color::BLACK);
            // Clip in logical pixels restricts device drawing.
            p.push_clip(Rect::new(0.0, 0.0, 30.0, 40.0));
            assert_eq!(p.clip(), Rect::new(0.0, 0.0, 30.0, 40.0));
            p.fill_rect(Rect::new(20.0, 30.0, 20.0, 10.0), Color::rgb(255, 0, 0));
            p.pop_clip();
        }
        // Logical (10,10)-(20,20) -> device (15,15)-(30,30).
        assert_eq!(fb.get_pixel(15, 15), Color::BLACK);
        assert_eq!(fb.get_pixel(29, 29), Color::BLACK);
        assert_eq!(fb.get_pixel(14, 15), Color::WHITE);
        assert_eq!(fb.get_pixel(30, 15), Color::WHITE);
        // Red rect logical x 20..40 clipped at logical 30:
        // device x 30..45 painted, 45+ untouched.
        assert_eq!(fb.get_pixel(44, 50), Color::rgb(255, 0, 0));
        assert_eq!(fb.get_pixel(45, 50), Color::WHITE);
    }

    #[test]
    fn scale_glyph_position_and_image() {
        let mut fb = fb_with_bg(90, 90);
        let bmp = AlphaBitmap {
            width: 2,
            height: 2,
            left: 0,
            top: 2,
            data: vec![255, 255, 255, 255],
        };
        let img = Image::new(40, 20, vec![Color::BLACK.to_argb_u32(); 800]);
        let drawn_h;
        {
            let mut p = Painter::new(&mut fb);
            p.set_scale(1.5);
            // Logical (10, 10) -> device (15, 15); bitmap is already
            // device-resolution, so it covers exactly 2x2 device px.
            p.glyph_at(&bmp, 10.0, 10.0, Color::BLACK);
            drawn_h = p.image_scaled(&img, 0.0, 20.0, 20.0, 20.0);
        }
        assert_eq!(fb.get_pixel(15, 15), Color::BLACK);
        assert_eq!(fb.get_pixel(16, 16), Color::BLACK);
        assert_eq!(fb.get_pixel(17, 15), Color::WHITE);
        // Image 40x20 into logical 20x20 box: drawn 20x10 logical
        // (30x15 device), height reported back in logical pixels.
        assert_eq!(drawn_h, 10.0);
        assert_eq!(fb.get_pixel(29, 30 + 14), Color::BLACK);
        assert_eq!(fb.get_pixel(30, 44), Color::WHITE);
    }

    #[test]
    fn scale_recording_scene_is_device_pixels() {
        let mut scene = Scene::new(1770, 1140);
        {
            let mut p = Painter::recording(&mut scene);
            p.set_scale(1.5);
            p.fill_rect(Rect::new(100.0, 50.0, 200.0, 40.0), Color::BLACK);
        }
        scene.finish();
        assert_eq!(scene.stats().quads, 1);
        // Quad geometry is in device pixels for the swapchain.
        let dbg = format!("{:?}", scene.quads()[0]);
        assert!(dbg.contains("150.0"), "quad not scaled: {dbg}");
        assert!(dbg.contains("300.0"), "quad not scaled: {dbg}");
    }

    #[test]
    fn glass_panel_blurs_backdrop_and_rims() {
        // Sharp black/white split backdrop; glass over the seam must
        // produce intermediate (blurred) pixels, not a hard edge.
        let mut fb = Framebuffer::new(120, 80);
        fb.fill(Color::WHITE);
        {
            let mut p = Painter::new(&mut fb);
            p.fill_rect(Rect::new(60.0, 0.0, 60.0, 80.0), Color::BLACK);
        }
        {
            let mut p = Painter::new(&mut fb);
            p.glass_panel(
                Rect::new(20.0, 10.0, 80.0, 60.0),
                12.0,
                Color::rgb(0x1e, 0x3a, 0x5f).with_alpha(90),
                16.0,
            );
        }
        let seam = fb.get_pixel(60, 40);
        assert!(seam.r > 30 && seam.r < 225, "seam not blurred: {seam:?}");
        // Outside panel untouched; rim brighter than interior near top edge.
        assert_eq!(fb.get_pixel(2, 2), Color::WHITE);
        assert!(fb.get_pixel(60, 10).luminance() > fb.get_pixel(60, 40).luminance());
        // Recording mode records quads without panicking.
        let mut scene = Scene::new(200, 120);
        {
            let mut p = Painter::recording(&mut scene);
            p.glass_panel(
                Rect::new(10.0, 10.0, 100.0, 60.0),
                12.0,
                Color::WHITE.with_alpha(80),
                14.0,
            );
        }
        scene.finish();
        assert!(scene.stats().quads >= 2);
    }

    #[test]
    fn glass_interior_pixel_is_exact() {
        // Golden pixel pinning the interior fast paths (no refraction
        // sqrt, no rim blend, row-hoisted sheen): output must stay
        // bit-identical to the unoptimized formula. Uniform white
        // backdrop, tint rgba(30,58,95,90) blends to (176,185,199),
        // row sheen at y=40 lerps toward white to (180,188,202).
        let mut fb = Framebuffer::new(120, 80);
        fb.fill(Color::WHITE);
        {
            let mut p = Painter::new(&mut fb);
            p.glass_panel(
                Rect::new(20.0, 10.0, 80.0, 60.0),
                12.0,
                Color::rgb(30, 58, 95).with_alpha(90),
                16.0,
            );
        }
        assert_eq!(fb.get_pixel(60, 40), Color::rgb(180, 188, 202));
    }

    #[test]
    fn glass_backdrop_snapshot_is_region_sized_and_reused() {
        // Large window, small panel: snapshot must be panel-sized
        // (downsampled), not window-sized, and its buffer retained
        // for the next panel/frame instead of reallocating.
        let mut fb = Framebuffer::new(1920, 1080);
        fb.fill(Color::rgb(0x12, 0x22, 0x38));
        {
            let mut p = Painter::new(&mut fb);
            p.glass_panel(
                Rect::new(100.0, 100.0, 300.0, 80.0),
                12.0,
                Color::WHITE.with_alpha(60),
                16.0,
            );
        }
        let cap = fb.glass_scratch_capacity();
        assert!(cap > 0, "scratch not retained");
        // Quarter-res snapshot of ~332x112 region, far below window.
        assert!(cap < 20_000, "snapshot too large: {cap}");
        {
            let mut p = Painter::new(&mut fb);
            p.glass_panel(
                Rect::new(100.0, 100.0, 300.0, 80.0),
                12.0,
                Color::WHITE.with_alpha(60),
                16.0,
            );
        }
        assert_eq!(fb.glass_scratch_capacity(), cap, "buffer reallocated");
    }

    #[test]
    fn corner_radii_fill_cuts_elliptical_corners() {
        let mut fb = fb_with_bg(100, 60);
        {
            let mut p = Painter::new(&mut fb);
            // Wide, shallow ellipse corners (40x15), square BR.
            let radii = CornerRadii {
                corners: [(40.0, 15.0), (40.0, 15.0), (0.0, 0.0), (40.0, 15.0)],
            };
            p.rounded_rect_corners(Rect::new(0.0, 0.0, 100.0, 60.0), radii, Color::BLACK);
        }
        assert_eq!(fb.get_pixel(1, 1), Color::WHITE, "TL cutout");
        assert_eq!(fb.get_pixel(98, 1), Color::WHITE, "TR cutout");
        assert_eq!(fb.get_pixel(1, 58), Color::WHITE, "BL cutout");
        assert_eq!(fb.get_pixel(99, 59), Color::BLACK, "square BR fills");
        assert_eq!(fb.get_pixel(50, 30), Color::BLACK, "center");
        assert_eq!(fb.get_pixel(50, 1), Color::BLACK, "top edge center");
        assert_eq!(fb.get_pixel(2, 14), Color::BLACK, "inside ellipse flank");
    }

    #[test]
    fn border_corners_ring_is_hollow_and_rounded() {
        let mut fb = fb_with_bg(100, 60);
        {
            let mut p = Painter::new(&mut fb);
            p.border_corners(
                Rect::new(0.0, 0.0, 100.0, 60.0),
                CornerRadii::uniform(20.0),
                6.0,
                Color::BLACK,
            );
        }
        assert_eq!(fb.get_pixel(1, 1), Color::WHITE, "outer corner cut");
        assert_eq!(fb.get_pixel(50, 2), Color::BLACK, "top ring");
        assert_eq!(fb.get_pixel(50, 30), Color::WHITE, "hollow interior");
        assert_eq!(fb.get_pixel(7, 7), Color::BLACK, "corner ring band");
        assert_eq!(fb.get_pixel(97, 30), Color::BLACK, "right ring");
    }

    #[test]
    fn rounded_clip_cuts_fill_glyph_and_image() {
        let mut fb = fb_with_bg(80, 80);
        {
            let mut p = Painter::new(&mut fb);
            p.push_rounded_clip(Rect::new(0.0, 0.0, 80.0, 80.0), CornerRadii::uniform(40.0));
            p.fill_rect(Rect::new(0.0, 0.0, 80.0, 80.0), Color::BLACK);
            // Glyph block in the corner cutout must not paint;
            // one at the center must.
            let bmp = AlphaBitmap {
                width: 4,
                height: 4,
                left: 0,
                top: 4,
                data: vec![255; 16],
            };
            p.glyph(&bmp, 0, 0, Color::rgb(255, 0, 0));
            p.glyph(&bmp, 38, 38, Color::rgb(255, 0, 0));
            // Image in the corner cutout likewise.
            let img = crate::image::Image::new(4, 4, vec![0xffff_0000; 16]);
            p.image_rect(&img, Rect::new(76.0, 0.0, 4.0, 4.0));
            p.pop_clip();
            // After pop, corner painting works again.
            p.fill_rect(Rect::new(0.0, 76.0, 4.0, 4.0), Color::BLACK);
        }
        assert_eq!(fb.get_pixel(1, 1), Color::WHITE, "fill+glyph corner cut");
        assert_eq!(fb.get_pixel(78, 1), Color::WHITE, "image corner cut");
        assert_eq!(fb.get_pixel(40, 40), Color::rgb(255, 0, 0), "glyph center");
        assert_eq!(fb.get_pixel(40, 10), Color::BLACK, "fill inside curve");
        assert_eq!(fb.get_pixel(1, 78), Color::BLACK, "pop restores painting");
    }

    #[test]
    fn rounded_clip_one_axis_and_nested() {
        let mut fb = fb_with_bg(100, 100);
        {
            let mut p = Painter::new(&mut fb);
            // Clip x only, box y 30..70: corner curve cuts
            // inside the box, content above it spills.
            p.push_rounded_clip_axes(
                Rect::new(0.0, 30.0, 100.0, 40.0),
                CornerRadii::uniform(20.0),
                true,
                false,
            );
            p.fill_rect(Rect::new(0.0, 0.0, 100.0, 100.0), Color::BLACK);
            p.pop_clip();
        }
        assert_eq!(
            fb.get_pixel(1, 1),
            Color::BLACK,
            "visible axis spills above box"
        );
        assert_eq!(fb.get_pixel(50, 5), Color::BLACK, "above box paints");
        assert_eq!(fb.get_pixel(1, 32), Color::WHITE, "corner cut inside box");
        assert_eq!(fb.get_pixel(50, 32), Color::BLACK, "inside box paints");
        // The one-axis shape itself: coverage above the box
        // is full at the corner x, zero inside the cutout.
        let shape = RoundedClipShape {
            rect: Rect::new(0.0, 30.0, 100.0, 40.0),
            radii: CornerRadii::uniform(20.0),
            clip_x: true,
            clip_y: false,
        };
        assert_eq!(rounded_clip_shape_coverage(2.0, 5.0, &shape), 1.0);
        assert_eq!(rounded_clip_shape_coverage(2.0, 32.0, &shape), 0.0);
        assert_eq!(rounded_clip_shape_coverage(50.0, 32.0, &shape), 1.0);
        assert_eq!(rounded_clip_shape_coverage(102.0, 50.0, &shape), 0.0);
        // Nested rounded clips intersect: inner small circle
        // inside outer rounded box.
        let mut fb = fb_with_bg(100, 100);
        {
            let mut p = Painter::new(&mut fb);
            p.push_rounded_clip(
                Rect::new(0.0, 0.0, 100.0, 100.0),
                CornerRadii::uniform(24.0),
            );
            p.push_rounded_clip(
                Rect::new(25.0, 25.0, 50.0, 50.0),
                CornerRadii::uniform(25.0),
            );
            p.fill_rect(Rect::new(0.0, 0.0, 100.0, 100.0), Color::BLACK);
            p.pop_clip();
            p.pop_clip();
        }
        assert_eq!(fb.get_pixel(50, 50), Color::BLACK);
        assert_eq!(fb.get_pixel(27, 27), Color::WHITE, "inner corner cut");
        assert_eq!(fb.get_pixel(10, 50), Color::WHITE, "outside inner box");
    }
    #[test]
    fn hostile_geometry_never_panics_or_hangs() {
        let mut fb = Framebuffer::new(32, 32);
        fb.fill(Color::BLACK);
        let mut p = Painter::new(&mut fb);
        let nan = Rect::new(f32::NAN, 0.0, 10.0, 10.0);
        let inf = Rect::new(0.0, 0.0, f32::INFINITY, f32::INFINITY);
        for r in [nan, inf, Rect::new(-1e9, -1e9, 2e9, 2e9)] {
            p.fill_rect(r, Color::WHITE);
            p.rounded_rect(r, f32::NAN, Color::WHITE);
            p.border(r, 4.0, f32::INFINITY, Color::WHITE);
            p.rounded_rect_gradient(r, 4.0, Color::WHITE, Color::BLACK);
            p.glass_panel(r, 4.0, Color::WHITE, f32::INFINITY);
            p.shadow(
                r,
                4.0,
                Point::new(f32::NAN, 0.0),
                f32::INFINITY,
                Color::BLACK,
            );
        }
        p.line(
            Point::new(f32::NAN, 0.0),
            Point::new(10.0, 10.0),
            2.0,
            Color::WHITE,
        );
        p.circle(Point::new(16.0, 16.0), f32::INFINITY, Color::WHITE);
        p.circle_border(Point::new(16.0, 16.0), 8.0, f32::NAN, Color::WHITE);
        // Polygon: NaN points rejected, huge lists capped.
        p.polygon(
            &[
                Point::new(0.0, 0.0),
                Point::new(f32::NAN, 5.0),
                Point::new(5.0, 5.0),
            ],
            Color::WHITE,
        );
        let many: Vec<Point> = (0..100_000)
            .map(|i| Point::new((i % 32) as f32, (i / 32 % 32) as f32))
            .collect();
        p.polygon(&many, Color::WHITE);
        // Clip stack: balanced past the cap, depth reported.
        for _ in 0..200 {
            p.push_clip(Rect::new(0.0, 0.0, 32.0, 32.0));
        }
        assert_eq!(p.clip_depth(), 200);
        for _ in 0..200 {
            p.pop_clip();
        }
        assert_eq!(p.clip_depth(), 0);
        p.pop_clip(); // extra pop is a no-op
                      // Short glyph/image storage is rejected, not indexed.
        let bmp = AlphaBitmap {
            width: 8,
            height: 8,
            left: 0,
            top: 0,
            data: vec![255; 4],
        };
        p.glyph(&bmp, 0, 0, Color::WHITE);
        let bad = Image {
            width: 8,
            height: 8,
            pixels: vec![0xffff_ffff; 2],
        };
        assert_eq!(p.image_scaled(&bad, 0.0, 0.0, 16.0, 16.0), 0.0);
        p.image_rect(&bad, Rect::new(0.0, 0.0, 16.0, 16.0));
        assert_eq!(
            p.image_scaled(&bad, f32::NAN, 0.0, f32::INFINITY, 16.0),
            0.0
        );
        // Recording mode: hostile geometry must not reach the
        // scene as NaN/inf quads (GPU validation would reject
        // the whole frame), and short glyph/image storage must
        // not be atlas-copied.
        let mut scene = crate::scene::Scene::new(32, 32);
        {
            let mut rp = Painter::recording(&mut scene);
            rp.fill_rect(nan, Color::WHITE);
            rp.fill_rect(inf, Color::WHITE);
            rp.rounded_rect(nan, f32::NAN, Color::WHITE);
            rp.border(inf, 4.0, f32::INFINITY, Color::WHITE);
            rp.line(
                Point::new(f32::NAN, 0.0),
                Point::new(10.0, 10.0),
                2.0,
                Color::WHITE,
            );
            rp.circle(Point::new(16.0, 16.0), f32::INFINITY, Color::WHITE);
            rp.shadow(
                Rect::new(0.0, 0.0, 10.0, 10.0),
                4.0,
                Point::new(f32::NAN, 0.0),
                f32::INFINITY,
                Color::BLACK,
            );
            rp.glyph(&bmp, 0, 0, Color::WHITE);
            assert_eq!(rp.image_scaled(&bad, 0.0, 0.0, 16.0, 16.0), 0.0);
            // One valid shape still records.
            rp.fill_rect(Rect::new(0.0, 0.0, 4.0, 4.0), Color::WHITE);
        }
        assert_eq!(scene.quads().len(), 1, "only the valid quad records");
        // Normal painting still works afterwards.
        p.fill_rect(Rect::new(0.0, 0.0, 4.0, 4.0), Color::rgb(255, 0, 0));
        drop(p);
        assert_eq!(fb.get_pixel(1, 1), Color::rgb(255, 0, 0));
    }

    #[test]
    fn proof77_painter_extreme_coordinates_and_polygon_cap() {
        let mut fb = fb_with_bg(16, 16);
        let img = Image::new(2, 2, vec![0xffff_0000; 4]);
        {
            let mut p = Painter::new(&mut fb);
            // Glyph origin at the i32 edge: origin + width must
            // not overflow.
            let bmp = AlphaBitmap {
                width: 2,
                height: 1,
                left: 0,
                top: 0,
                data: vec![255, 255],
            };
            p.glyph(&bmp, i32::MAX, 0, Color::BLACK);
            p.glyph(&bmp, 0, i32::MAX, Color::BLACK);
            // Image rect spanning past both i32 edges: the
            // device-size subtraction must not overflow.
            p.image_rect(&img, Rect::new(-1e30, 0.0, 2e30, 10.0));
            // Scaled image at a saturating origin: origin + dy
            // must not overflow.
            assert_eq!(p.image_scaled(&img, 1e30, 1e30, 2.0, 2.0), 2.0);
            // A polygon past the point cap refuses whole instead
            // of silently drawing the truncated shape (a
            // different shape than the caller asked for).
            let mut points = vec![
                Point::new(0.0, 0.0),
                Point::new(16.0, 0.0),
                Point::new(16.0, 16.0),
                Point::new(0.0, 16.0),
            ];
            points.resize(5000, Point::new(0.0, 0.0));
            p.polygon(&points, Color::BLACK);
        }
        // (8,14) is inside the polygon square but below the
        // image_rect band above, so only the polygon could
        // have painted it.
        assert_eq!(
            fb.get_pixel(8, 14),
            Color::WHITE,
            "over-cap polygon must not draw truncated"
        );
    }
}
