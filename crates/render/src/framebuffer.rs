//! A CPU pixel buffer: `width * height` ARGB `u32`s, row-major.

use foundation::Color;

/// An in-memory image the painter draws into and the platform layer blits
/// to the window.
#[derive(Debug, Clone, PartialEq)]
pub struct Framebuffer {
    width: u32,
    height: u32,
    pixels: Vec<u32>,
    /// Reusable glass-backdrop snapshot buffer. Lives here (not in the
    /// per-frame Painter) so its capacity survives across frames and
    /// panels: glass chrome never allocates after the first frame.
    glass_scratch: Vec<Color>,
}

/// Hard pixel cap for a framebuffer (aligned with the image
/// decoders' 100M cap): a hostile/corrupt window size must not
/// force a multi-gigabyte allocation or an overflow panic.
/// Oversized requests yield an empty buffer that still reports
/// the requested dimensions; every accessor is bounds-guarded
/// against the actual pixel storage, so painting into it is a
/// safe no-op and the presenter can detect `is_empty()`.
pub const MAX_FRAMEBUFFER_PIXELS: u64 = 100_000_000;

fn alloc_pixels(width: u32, height: u32) -> Vec<u32> {
    let count = u64::from(width) * u64::from(height);
    if count == 0 || count > MAX_FRAMEBUFFER_PIXELS {
        return Vec::new();
    }
    let mut pixels = Vec::new();
    // try_reserve: allocation failure degrades to empty, never abort.
    if pixels.try_reserve_exact(count as usize).is_err() {
        return Vec::new();
    }
    pixels.resize(count as usize, 0);
    pixels
}

impl Framebuffer {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            pixels: alloc_pixels(width, height),
            glass_scratch: Vec::new(),
        }
    }

    /// True when there is no usable pixel storage (zero size,
    /// over the pixel cap, or allocation failure).
    pub fn is_empty(&self) -> bool {
        self.pixels.is_empty()
    }

    /// Bytes of pixel storage actually allocated.
    pub fn byte_len(&self) -> usize {
        self.pixels.len() * 4
    }

    /// Deterministic FNV-1a checksum of dimensions + pixels, for
    /// identical-frame skipping and golden tests.
    pub fn checksum(&self) -> u64 {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        let mut mix = |v: u32| {
            hash ^= u64::from(v);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        };
        mix(self.width);
        mix(self.height);
        for &px in &self.pixels {
            mix(px);
        }
        hash
    }

    /// Take the reusable glass snapshot buffer (capacity retained).
    pub fn take_glass_scratch(&mut self) -> Vec<Color> {
        std::mem::take(&mut self.glass_scratch)
    }

    /// Return the glass snapshot buffer for reuse next panel/frame.
    pub fn put_glass_scratch(&mut self, scratch: Vec<Color>) {
        // Retention is bounded by the canvas: a scratch grown
        // for an oversized/offscreen region must not pin that
        // allocation for the framebuffer's whole lifetime.
        let cap =
            (u64::from(self.width) * u64::from(self.height)).min(MAX_FRAMEBUFFER_PIXELS) as usize;
        if scratch.capacity() <= cap && scratch.capacity() > self.glass_scratch.capacity() {
            self.glass_scratch = scratch;
        }
    }

    /// Capacity of the retained glass snapshot buffer (tests/metrics).
    pub fn glass_scratch_capacity(&self) -> usize {
        self.glass_scratch.capacity()
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn pixels(&self) -> &[u32] {
        &self.pixels
    }

    pub fn pixels_mut(&mut self) -> &mut [u32] {
        &mut self.pixels
    }

    /// Resize, discarding previous contents. The pixel
    /// allocation is reused when its capacity already fits
    /// (resize drags and swap-with-previous-frame loops then
    /// allocate nothing); contents are zeroed either way.
    pub fn resize(&mut self, width: u32, height: u32) {
        self.width = width;
        self.height = height;
        let count = u64::from(width) * u64::from(height);
        if count == 0 || count > MAX_FRAMEBUFFER_PIXELS {
            self.pixels = Vec::new();
        } else if self.pixels.capacity() >= count as usize {
            self.pixels.clear();
            self.pixels.resize(count as usize, 0);
        } else {
            self.pixels = alloc_pixels(width, height);
        }
        let cap = (u64::from(width) * u64::from(height)).min(MAX_FRAMEBUFFER_PIXELS) as usize;
        if self.glass_scratch.capacity() > cap {
            self.glass_scratch = Vec::new();
        }
    }

    /// Fill every pixel with a color (no blending).
    pub fn fill(&mut self, color: Color) {
        self.pixels.fill(color.to_argb_u32());
    }

    fn index(&self, x: i32, y: i32) -> Option<usize> {
        if x < 0 || y < 0 || x >= self.width as i32 || y >= self.height as i32 {
            None
        } else {
            let i = (y as usize) * (self.width as usize) + (x as usize);
            (i < self.pixels.len()).then_some(i)
        }
    }

    /// Read a pixel; out-of-bounds returns transparent.
    pub fn get_pixel(&self, x: i32, y: i32) -> Color {
        match self.index(x, y) {
            Some(i) => Color::from_argb_u32(self.pixels[i]),
            None => Color::TRANSPARENT,
        }
    }

    /// Alpha-blend `color` over the pixel at (x, y). Out-of-bounds writes
    /// are ignored.
    pub fn set_pixel(&mut self, x: i32, y: i32, color: Color) {
        if color.a == 0 {
            return;
        }
        if let Some(i) = self.index(x, y) {
            if color.a == 255 {
                self.pixels[i] = color.to_argb_u32();
            } else {
                let dst = Color::from_argb_u32(self.pixels[i]);
                self.pixels[i] = color.blend_over(dst).to_argb_u32();
            }
        }
    }

    /// Write a pixel without blending. Out-of-bounds writes are ignored.
    pub fn set_pixel_raw(&mut self, x: i32, y: i32, color: Color) {
        if let Some(i) = self.index(x, y) {
            self.pixels[i] = color.to_argb_u32();
        }
    }

    /// Fill the horizontal span `x0..x1` on row `y` without blending.
    /// Out-of-bounds parts are clipped. This is the painter's hot path:
    /// one slice fill instead of per-pixel bounds checks.
    pub fn fill_span(&mut self, y: i32, x0: i32, x1: i32, color: Color) {
        if y < 0 || y >= self.height as i32 {
            return;
        }
        let x0 = x0.max(0);
        let x1 = x1.min(self.width as i32);
        if x1 <= x0 {
            return;
        }
        let row = y as usize * self.width as usize;
        let (a, b) = (row + x0 as usize, row + x1 as usize);
        if b <= self.pixels.len() {
            self.pixels[a..b].fill(color.to_argb_u32());
        }
    }

    /// Alpha-blend a horizontal span (coverage-scaled color),
    /// clipped. The translucent counterpart of [`Self::fill_span`].
    pub fn blend_span(&mut self, y: i32, x0: i32, x1: i32, color: Color) {
        if color.a == 0 || y < 0 || y >= self.height as i32 {
            return;
        }
        if color.a == 255 {
            self.fill_span(y, x0, x1, color);
            return;
        }
        let x0 = x0.max(0);
        let x1 = x1.min(self.width as i32);
        if x1 <= x0 {
            return;
        }
        let row = y as usize * self.width as usize;
        let (a, b) = (row + x0 as usize, row + x1 as usize);
        if b > self.pixels.len() {
            return;
        }
        // Integer source-over for the common opaque backdrop:
        // (s*a + d*(255-a)) / 255 rounded, which is exactly the
        // float `blend_over` result when dst alpha is 255 (the
        // rational value is never within float error of a .5
        // boundary). Non-opaque pixels keep the exact float path.
        let sa = u32::from(color.a);
        let inv = 255 - sa;
        let (sr, sg, sb) = (
            u32::from(color.r) * sa,
            u32::from(color.g) * sa,
            u32::from(color.b) * sa,
        );
        for px in &mut self.pixels[a..b] {
            let dst = *px;
            if dst >> 24 == 0xff {
                let r = (sr + ((dst >> 16) & 0xff) * inv + 127) / 255;
                let g = (sg + ((dst >> 8) & 0xff) * inv + 127) / 255;
                let bl = (sb + (dst & 0xff) * inv + 127) / 255;
                *px = 0xff00_0000 | (r << 16) | (g << 8) | bl;
            } else {
                *px = color.blend_over(Color::from_argb_u32(dst)).to_argb_u32();
            }
        }
    }

    /// Fill an axis-aligned rect (device pixels, clipped, no
    /// blending for opaque colors). Coordinates may be negative
    /// or overflow-prone; all math is saturating/clamped.
    pub fn fill_rect(&mut self, x: i32, y: i32, width: i32, height: i32, color: Color) {
        if width <= 0 || height <= 0 || color.a == 0 {
            return;
        }
        let x1 = x.saturating_add(width);
        let y1 = y.saturating_add(height);
        for row in y.max(0)..y1.min(self.height as i32) {
            if color.a == 255 {
                self.fill_span(row, x, x1, color);
            } else {
                self.blend_span(row, x, x1, color);
            }
        }
    }

    /// Copy `src` over this buffer at (`dx`, `dy`), clipped on
    /// every edge (raw copy, no blending). Source pixels outside
    /// its actual storage are skipped.
    pub fn blit_from(&mut self, src: &Framebuffer, dx: i32, dy: i32) {
        if self.is_empty() || src.is_empty() {
            return;
        }
        // Row-slice copies of the clipped intersection (the
        // per-pixel form made cached-background blits and
        // thumbnail copies needlessly slow).
        let sx0 = dx.saturating_neg().max(0);
        let sy0 = dy.saturating_neg().max(0);
        let dx0 = dx.max(0);
        let dy0 = dy.max(0);
        let copy_w = (src.width as i32 - sx0).min(self.width as i32 - dx0);
        let copy_h = (src.height as i32 - sy0).min(self.height as i32 - dy0);
        if copy_w <= 0 || copy_h <= 0 {
            return;
        }
        for row in 0..copy_h {
            let s_row = (sy0 + row) as usize * src.width as usize + sx0 as usize;
            let d_row = (dy0 + row) as usize * self.width as usize + dx0 as usize;
            let n = copy_w as usize;
            if s_row + n <= src.pixels.len() && d_row + n <= self.pixels.len() {
                self.pixels[d_row..d_row + n].copy_from_slice(&src.pixels[s_row..s_row + n]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_fill_and_read() {
        let mut fb = Framebuffer::new(4, 3);
        assert_eq!(fb.width(), 4);
        assert_eq!(fb.height(), 3);
        assert_eq!(fb.pixels().len(), 12);
        fb.fill(Color::rgb(10, 20, 30));
        assert_eq!(fb.get_pixel(0, 0), Color::rgb(10, 20, 30));
        assert_eq!(fb.get_pixel(3, 2), Color::rgb(10, 20, 30));
        assert_eq!(fb.get_pixel(4, 0), Color::TRANSPARENT);
        assert_eq!(fb.get_pixel(-1, 0), Color::TRANSPARENT);
    }

    #[test]
    fn set_pixel_blends() {
        let mut fb = Framebuffer::new(2, 2);
        fb.fill(Color::BLACK);
        fb.set_pixel(0, 0, Color::rgba(255, 255, 255, 128));
        let p = fb.get_pixel(0, 0);
        assert!((p.r as i32 - 128).abs() <= 1);
        assert_eq!(p.a, 255);
        // Opaque write replaces.
        fb.set_pixel(0, 0, Color::rgb(255, 0, 0));
        assert_eq!(fb.get_pixel(0, 0), Color::rgb(255, 0, 0));
        // Transparent write is a no-op.
        fb.set_pixel(0, 0, Color::TRANSPARENT);
        assert_eq!(fb.get_pixel(0, 0), Color::rgb(255, 0, 0));
    }

    #[test]
    fn out_of_bounds_writes_ignored() {
        let mut fb = Framebuffer::new(2, 2);
        fb.set_pixel(-1, 0, Color::WHITE);
        fb.set_pixel(0, 5, Color::WHITE);
        fb.set_pixel_raw(100, 100, Color::WHITE);
        assert!(fb.pixels().iter().all(|&p| p == 0));
    }

    #[test]
    fn resize_discards() {
        let mut fb = Framebuffer::new(2, 2);
        fb.fill(Color::WHITE);
        fb.resize(3, 1);
        assert_eq!(fb.pixels().len(), 3);
        assert_eq!(fb.get_pixel(0, 0), Color::TRANSPARENT);
    }
    #[test]
    fn hostile_dimensions_never_panic_or_overallocate() {
        for (w, h) in [(u32::MAX, u32::MAX), (100_000, 100_000), (0, 10), (10, 0)] {
            let mut fb = Framebuffer::new(w, h);
            assert!(fb.is_empty(), "{w}x{h}");
            fb.fill(Color::WHITE);
            fb.set_pixel(0, 0, Color::WHITE);
            fb.fill_span(0, i32::MIN, i32::MAX, Color::WHITE);
            fb.fill_rect(i32::MIN, i32::MIN, i32::MAX, i32::MAX, Color::WHITE);
            assert_eq!(fb.get_pixel(0, 0), Color::TRANSPARENT);
            fb.resize(w, h);
            assert!(fb.is_empty());
        }
    }

    #[test]
    fn fill_rect_blend_span_blit_and_checksum() {
        let mut fb = Framebuffer::new(6, 4);
        fb.fill(Color::BLACK);
        fb.fill_rect(-2, 1, 5, 2, Color::rgb(255, 0, 0));
        assert_eq!(fb.get_pixel(0, 1), Color::rgb(255, 0, 0));
        assert_eq!(fb.get_pixel(2, 2), Color::rgb(255, 0, 0));
        assert_eq!(fb.get_pixel(3, 1), Color::BLACK);
        assert_eq!(fb.get_pixel(0, 0), Color::BLACK);
        let before = fb.checksum();
        fb.blend_span(0, 0, 6, Color::rgba(255, 255, 255, 128));
        assert_ne!(fb.checksum(), before);
        assert!((fb.get_pixel(0, 0).r as i32 - 128).abs() <= 1);
        // Deterministic: identical buffers hash identically.
        let mut other = Framebuffer::new(6, 4);
        other.pixels_mut().copy_from_slice(fb.pixels());
        assert_eq!(fb.checksum(), other.checksum());
        // Blit clipped on right/bottom and negative origin.
        let mut src = Framebuffer::new(3, 3);
        src.fill(Color::rgb(0, 255, 0));
        fb.blit_from(&src, 4, 2);
        assert_eq!(fb.get_pixel(5, 3), Color::rgb(0, 255, 0));
        fb.blit_from(&src, -1, -1);
        assert_eq!(fb.get_pixel(0, 0), Color::rgb(0, 255, 0));
        assert_eq!(fb.byte_len(), 6 * 4 * 4);
    }
    #[test]
    fn proof63_glass_scratch_retention_bounded_by_canvas() {
        let mut fb = Framebuffer::new(4, 3);
        let mut big = Vec::with_capacity(100_000);
        big.resize(100_000, Color::BLACK);
        fb.put_glass_scratch(big);
        assert!(
            fb.glass_scratch_capacity() <= 12,
            "cap {}",
            fb.glass_scratch_capacity()
        );
        // A scratch that fits the canvas is still retained for reuse.
        let mut fits = Vec::with_capacity(12);
        fits.resize(12, Color::BLACK);
        fb.put_glass_scratch(fits);
        assert_eq!(fb.glass_scratch_capacity(), 12);
    }
}
