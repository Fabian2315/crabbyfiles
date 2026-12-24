//! Zoom / pan / rotate view transform plus the bilinear blitter that
//! paints a decoded image into the framebuffer under that transform.
//!
//! The painter's `image_scaled` is fit-only (never upscales, no pan),
//! which is right for thumbnails but not for a viewer. This module is
//! the viewer-grade path: arbitrary scale, pan clamped to the
//! viewport, 90-degree rotation, alpha over whatever is beneath
//! (the checkerboard), clipped to the viewport. Pure math + pixels,
//! so every behaviour is unit-tested without a window.

use foundation::{Color, Point, Rect};
use render::{Framebuffer, Image};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Rotation {
    #[default]
    Deg0,
    Deg90,
    Deg180,
    Deg270,
}

impl Rotation {
    pub fn turned(self) -> Self {
        match self {
            Self::Deg0 => Self::Deg90,
            Self::Deg90 => Self::Deg180,
            Self::Deg180 => Self::Deg270,
            Self::Deg270 => Self::Deg0,
        }
    }
    pub fn is_sideways(self) -> bool {
        matches!(self, Self::Deg90 | Self::Deg270)
    }
    /// Dimensions after rotation.
    pub fn dims(self, w: u32, h: u32) -> (u32, u32) {
        if self.is_sideways() {
            (h, w)
        } else {
            (w, h)
        }
    }
}

pub const MIN_SCALE: f32 = 0.02;
pub const MAX_SCALE: f32 = 32.0;

/// Scale (logical px per image px), pan (image-centre offset from
/// viewport centre, logical px) and rotation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ViewTransform {
    pub scale: f32,
    pub pan: Point,
    pub rotation: Rotation,
}

impl Default for ViewTransform {
    fn default() -> Self {
        Self {
            scale: 1.0,
            pan: Point::ZERO,
            rotation: Rotation::Deg0,
        }
    }
}

impl ViewTransform {
    /// Fit the whole (rotated) image inside `vp`, centred. Upscales
    /// small images, unlike the thumbnail painter: a 200px icon in a
    /// photo viewer should fill the window, not sit at native size.
    pub fn fit(vp: Rect, img_w: u32, img_h: u32, rotation: Rotation) -> Self {
        Self {
            scale: fit_scale(vp, img_w, img_h, rotation),
            pan: Point::ZERO,
            rotation,
        }
    }

    pub fn displayed_size(&self, img_w: u32, img_h: u32) -> (f32, f32) {
        let (rw, rh) = self.rotation.dims(img_w, img_h);
        // Forged scale reported NaN/inf geometry to
        // layout: past MAX_SCALE is forged state (fit and
        // zoom never produce it), so clamp like the agent
        // facade's sane_scale.
        let scale = if self.scale.is_finite() && self.scale > 0.0 {
            self.scale.min(MAX_SCALE)
        } else {
            1.0
        };
        (rw as f32 * scale, rh as f32 * scale)
    }

    /// Where the rotated image lands on screen (logical px).
    pub fn display_rect(&self, vp: Rect, img_w: u32, img_h: u32) -> Rect {
        let (dw, dh) = self.displayed_size(img_w, img_h);
        // f64 centre/pan math, clamped finite: finite
        // forged pan/viewport near f32::MAX overflowed
        // to inf geometry, and an overflowing centre
        // silently teleported the rect to the origin.
        let sane = |v: f32| if v.is_finite() { v as f64 } else { 0.0 };
        let clamp = |v: f64| v.clamp(-1.0e38, 1.0e38) as f32;
        Rect::new(
            clamp(sane(vp.x()) + sane(vp.width()) / 2.0 + sane(self.pan.x) - dw as f64 / 2.0),
            clamp(sane(vp.y()) + sane(vp.height()) / 2.0 + sane(self.pan.y) - dh as f64 / 2.0),
            dw,
            dh,
        )
    }

    /// Keep the image covering / centred: an axis smaller than the
    /// viewport is centred (pan 0); a larger axis may pan only until
    /// its edge meets the viewport edge, never past it into void.
    pub fn clamp_pan(&mut self, vp: Rect, img_w: u32, img_h: u32) {
        // An invalid viewport/image is a no-op (as in
        // zoom_at): NaN geometry collapsed the pan limits
        // to 0 and destroyed a valid pan.
        if img_w == 0
            || img_h == 0
            || !vp.x().is_finite()
            || !vp.y().is_finite()
            || !vp.width().is_finite()
            || !vp.height().is_finite()
            || vp.width() <= 0.0
            || vp.height() <= 0.0
        {
            return;
        }
        // Non-finite scale/pan (hostile state) must not
        // propagate: NaN pan survived clamp and poisoned
        // every later transform.
        if !self.scale.is_finite() || self.scale <= 0.0 {
            self.scale = 1.0;
        }
        self.scale = self.scale.min(MAX_SCALE);
        let (dw, dh) = self.displayed_size(img_w, img_h);
        let max_x = ((dw - vp.width()) / 2.0).max(0.0);
        let max_y = ((dh - vp.height()) / 2.0).max(0.0);
        let clamp_axis = |v: f32, max: f32| {
            if v.is_finite() && max.is_finite() {
                v.clamp(-max, max)
            } else {
                0.0
            }
        };
        self.pan.x = clamp_axis(self.pan.x, max_x);
        self.pan.y = clamp_axis(self.pan.y, max_y);
    }

    /// Multiply scale by `factor`, keeping the image point under
    /// `anchor` (screen logical px) fixed under the cursor — the
    /// behaviour that makes wheel zoom feel right.
    pub fn zoom_at(&mut self, vp: Rect, img_w: u32, img_h: u32, anchor: Point, factor: f32) {
        if img_w == 0
            || img_h == 0
            || !vp.x().is_finite()
            || !vp.y().is_finite()
            || !vp.width().is_finite()
            || !vp.height().is_finite()
            || vp.width() <= 0.0
            || vp.height() <= 0.0
            || !factor.is_finite()
            || factor <= 0.0
            || !anchor.x.is_finite()
            || !anchor.y.is_finite()
            // The anchor is a screen point: outside the
            // viewport it overflowed the pan arithmetic and
            // the image jumped instead of zooming in place.
            || anchor.x < vp.left()
            || anchor.x > vp.right()
            || anchor.y < vp.top()
            || anchor.y > vp.bottom()
        {
            return;
        }
        if !self.scale.is_finite() || self.scale <= 0.0 {
            self.scale = 1.0;
        }
        self.scale = self.scale.min(MAX_SCALE);
        if !self.pan.x.is_finite() {
            self.pan.x = 0.0;
        }
        if !self.pan.y.is_finite() {
            self.pan.y = 0.0;
        }
        let old = self.scale;
        // Fit legitimately sits below MIN_SCALE for huge
        // images: the floor must not snap a zoom-out (or
        // factor 1.0) into a zoom-in, nor freeze it.
        let floor = if old < MIN_SCALE {
            f32::MIN_POSITIVE
        } else {
            MIN_SCALE
        };
        let new = (old * factor).clamp(floor, MAX_SCALE);
        // Relative, not absolute: at a tiny fit scale an
        // absolute epsilon froze every zoom step.
        if new == old {
            return;
        }
        let c = vp.center();
        // Anchor relative to the image centre, rescaled.
        let rel = Point::new(anchor.x - (c.x + self.pan.x), anchor.y - (c.y + self.pan.y));
        let ratio = new / old;
        self.pan = Point::new(
            anchor.x - c.x - rel.x * ratio,
            anchor.y - c.y - rel.y * ratio,
        );
        self.scale = new;
        self.clamp_pan(vp, img_w, img_h);
    }

    /// Set an absolute scale (1.0 = 100%), zooming around `anchor`.
    pub fn set_scale_at(&mut self, vp: Rect, img_w: u32, img_h: u32, anchor: Point, scale: f32) {
        if scale.is_finite()
            && scale > 0.0
            && vp.x().is_finite()
            && vp.y().is_finite()
            && vp.width().is_finite()
            && vp.height().is_finite()
            && vp.width() > 0.0
            && vp.height() > 0.0
            && anchor.x.is_finite()
            && anchor.y.is_finite()
            && anchor.x >= vp.left()
            && anchor.x <= vp.right()
            && anchor.y >= vp.top()
            && anchor.y <= vp.bottom()
        {
            // Repair forged scale like zoom_at/clamp_pan do:
            // NaN made this a permanent no-op, and a
            // subnormal scale overflowed the factor to inf.
            if !self.scale.is_finite() || self.scale <= 0.0 {
                self.scale = 1.0;
            }
            self.scale = self.scale.min(MAX_SCALE);
            let factor = scale / self.scale;
            if factor.is_finite() && factor > 0.0 {
                self.zoom_at(vp, img_w, img_h, anchor, factor);
            } else {
                // Direct set: zoom_at's factor path cannot
                // represent this ratio.
                self.scale = scale.clamp(MIN_SCALE.min(self.scale), MAX_SCALE);
                self.clamp_pan(vp, img_w, img_h);
            }
        }
    }

    /// Image-space (rotated) coordinates under a screen point.
    pub fn screen_to_image(&self, vp: Rect, img_w: u32, img_h: u32, p: Point) -> Point {
        if !self.scale.is_finite()
            || self.scale <= 0.0
            || !self.pan.x.is_finite()
            || !self.pan.y.is_finite()
            || !p.x.is_finite()
            || !p.y.is_finite()
            || !vp.x().is_finite()
            || !vp.y().is_finite()
            || !vp.width().is_finite()
            || !vp.height().is_finite()
        {
            return Point::ZERO;
        }
        let (rw, rh) = self.rotation.dims(img_w, img_h);
        let c = vp.center();
        let scale = self.scale.min(MAX_SCALE);
        let out = Point::new(
            (p.x - (c.x + self.pan.x)) / scale + rw as f32 / 2.0,
            (p.y - (c.y + self.pan.y)) / scale + rh as f32 / 2.0,
        );
        // A far-away point divided by a tiny scale
        // overflowed to inf image coordinates.
        if out.x.is_finite() && out.y.is_finite() {
            out
        } else {
            Point::ZERO
        }
    }
}

pub fn fit_scale(vp: Rect, img_w: u32, img_h: u32, rotation: Rotation) -> f32 {
    let (rw, rh) = rotation.dims(img_w, img_h);
    if rw == 0
        || rh == 0
        || !vp.width().is_finite()
        || !vp.height().is_finite()
        || vp.width() <= 0.0
        || vp.height() <= 0.0
    {
        return 1.0;
    }
    // Fit means the whole image inside the viewport: the
    // interactive zoom floor must not clamp fit, or a huge
    // image "fits" overflowing the window many times over.
    (vp.width() / rw as f32)
        .min(vp.height() / rh as f32)
        .clamp(f32::MIN_POSITIVE, MAX_SCALE)
}

/// Map rotated-image coordinates back to original-image coordinates.
fn unrotate(rotation: Rotation, rx: f32, ry: f32, img_w: u32, img_h: u32) -> (f32, f32) {
    match rotation {
        Rotation::Deg0 => (rx, ry),
        // CW: orig (x,y) -> rot (h-y, x); inverse x=ry, y=h-rx.
        Rotation::Deg90 => (ry, img_h as f32 - rx),
        Rotation::Deg180 => (img_w as f32 - rx, img_h as f32 - ry),
        // 270 CW: orig (x,y) -> rot (y, w-x); inverse x=w-ry, y=rx.
        Rotation::Deg270 => (img_w as f32 - ry, rx),
    }
}

fn sample_bilinear(img: &Image, x: f32, y: f32) -> u32 {
    let sx = (x - 0.5).clamp(0.0, (img.width - 1) as f32);
    let sy = (y - 0.5).clamp(0.0, (img.height - 1) as f32);
    let x0 = sx.floor() as u32;
    let y0 = sy.floor() as u32;
    let x1 = (x0 + 1).min(img.width - 1);
    let y1 = (y0 + 1).min(img.height - 1);
    let fx = sx - x0 as f32;
    let fy = sy - y0 as f32;
    let (c00, c10, c01, c11) = (
        img.pixel(x0, y0),
        img.pixel(x1, y0),
        img.pixel(x0, y1),
        img.pixel(x1, y1),
    );
    let mut out = 0u32;
    for shift in [24, 16, 8, 0] {
        let v = |c: u32| ((c >> shift) & 0xff) as f32;
        let top = v(c00) + (v(c10) - v(c00)) * fx;
        let bottom = v(c01) + (v(c11) - v(c01)) * fx;
        out |= ((top + (bottom - top) * fy).round().clamp(0.0, 255.0) as u32) << shift;
    }
    out
}

/// Paint `img` into `fb` under `t`, clipped to viewport `vp`.
/// `vp`/`t` are logical px; `device_scale` maps logical to fb px.
pub fn blit_transformed(
    fb: &mut Framebuffer,
    img: &Image,
    vp: Rect,
    t: &ViewTransform,
    device_scale: f32,
) {
    if img.width == 0
        || img.height == 0
        || !t.scale.is_finite()
        || t.scale <= 0.0
        // A non-finite pan/viewport used to slip past the
        // clip math (NaN comparisons are all false) and
        // paint the corner pixel across the viewport.
        || !t.pan.x.is_finite()
        || !t.pan.y.is_finite()
        || !vp.left().is_finite()
        || !vp.top().is_finite()
        || !vp.width().is_finite()
        || !vp.height().is_finite()
        || vp.width() <= 0.0
        || vp.height() <= 0.0
        || img.pixels.len() as u64 != img.width as u64 * img.height as u64
    {
        return;
    }
    // A device scale outside the range real displays
    // report is forged state, not a request to paint at
    // a silently clamped geometry (the image landed at
    // the wrong size/position while looking painted).
    if !device_scale.is_finite() || !(0.25..=16.0).contains(&device_scale) {
        return;
    }
    let k = device_scale;
    let rect = t.display_rect(vp, img.width, img.height);
    let clip = match rect.intersect(vp) {
        Some(r) => r,
        None => return,
    };
    let x0 = (clip.left() * k).floor() as i32;
    let y0 = (clip.top() * k).floor() as i32;
    let x1 = (clip.right() * k).ceil() as i32;
    let y1 = (clip.bottom() * k).ceil() as i32;
    let (fw, fh) = (fb.width() as i32, fb.height() as i32);
    let pixels = fb.pixels_mut();
    for fy in y0.max(0)..y1.min(fh) {
        let ly = (fy as f32 + 0.5) / k;
        for fx in x0.max(0)..x1.min(fw) {
            let lx = (fx as f32 + 0.5) / k;
            let rp = t.screen_to_image(vp, img.width, img.height, Point::new(lx, ly));
            let (rw, rh) = t.rotation.dims(img.width, img.height);
            if rp.x < 0.0 || rp.y < 0.0 || rp.x >= rw as f32 || rp.y >= rh as f32 {
                continue;
            }
            let (ox, oy) = unrotate(t.rotation, rp.x, rp.y, img.width, img.height);
            let px = sample_bilinear(img, ox, oy);
            let a = px >> 24;
            if a == 0 {
                continue;
            }
            let i = (fy * fw + fx) as usize;
            pixels[i] = if a == 255 {
                px
            } else {
                Color::from_argb_u32(px)
                    .blend_over(Color::from_argb_u32(pixels[i]))
                    .to_argb_u32()
            };
        }
    }
}

/// Paint `img` fitted inside `rect` (thumbnails / grid cells).
/// `cover` fills the rect and crops; otherwise letterboxes.
pub fn blit_fit(fb: &mut Framebuffer, img: &Image, rect: Rect, device_scale: f32, cover: bool) {
    if img.width == 0 || img.height == 0 {
        return;
    }
    let sx = rect.width() / img.width as f32;
    let sy = rect.height() / img.height as f32;
    let scale = if cover { sx.max(sy) } else { sx.min(sy) };
    let t = ViewTransform {
        // No interactive-zoom floor here: fitting a huge
        // image into a small cell needs a scale below
        // MIN_SCALE, or the thumbnail centre-crops instead
        // of fitting whole (see fit_scale).
        scale: if scale.is_finite() && scale > 0.0 {
            scale.min(MAX_SCALE)
        } else {
            1.0
        },
        pan: Point::ZERO,
        rotation: Rotation::Deg0,
    };
    blit_transformed(fb, img, rect, &t, device_scale);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vp() -> Rect {
        Rect::new(0.0, 0.0, 800.0, 600.0)
    }

    #[test]
    fn fit_letterboxes_and_upscales() {
        let t = ViewTransform::fit(vp(), 1600, 600, Rotation::Deg0);
        assert!((t.scale - 0.5).abs() < 1e-6);
        assert_eq!(t.display_rect(vp(), 1600, 600).height(), 300.0);
        // Small image upscales to fill.
        let t = ViewTransform::fit(vp(), 200, 100, Rotation::Deg0);
        assert!((t.scale - 4.0).abs() < 1e-6);
        // Sideways rotation swaps the fit axes.
        let t = ViewTransform::fit(vp(), 1600, 600, Rotation::Deg90);
        assert!((t.scale - 600.0 / 1600.0).abs() < 1e-6);
    }

    #[test]
    fn zoom_keeps_anchor_point_fixed() {
        let mut t = ViewTransform::fit(vp(), 4000, 3000, Rotation::Deg0);
        let anchor = Point::new(600.0, 150.0);
        let before = t.screen_to_image(vp(), 4000, 3000, anchor);
        t.zoom_at(vp(), 4000, 3000, anchor, 2.5);
        let after = t.screen_to_image(vp(), 4000, 3000, anchor);
        assert!((before.x - after.x).abs() < 0.5, "{before:?} vs {after:?}");
        assert!((before.y - after.y).abs() < 0.5);
        assert!((t.scale - 0.5).abs() < 1e-6);
    }

    #[test]
    fn pan_clamps_to_edges_and_centres_small() {
        let mut t = ViewTransform {
            scale: 1.0,
            pan: Point::new(10_000.0, -10_000.0),
            rotation: Rotation::Deg0,
        };
        t.clamp_pan(vp(), 1600, 1200);
        assert_eq!(t.pan, Point::new(400.0, -300.0));
        // Smaller than viewport: forced centre.
        t.scale = 0.25;
        t.clamp_pan(vp(), 1600, 1200);
        assert_eq!(t.pan, Point::ZERO);
    }

    #[test]
    fn zoom_clamps_scale() {
        let mut t = ViewTransform::fit(vp(), 100, 100, Rotation::Deg0);
        t.zoom_at(vp(), 100, 100, vp().center(), 1e9);
        assert_eq!(t.scale, MAX_SCALE);
        t.zoom_at(vp(), 100, 100, vp().center(), 1e-9);
        assert_eq!(t.scale, MIN_SCALE);
    }

    fn two_tone() -> Image {
        // 2x1: red | blue.
        Image::new(2, 1, vec![0xffff_0000, 0xff00_00ff])
    }

    #[test]
    fn blit_paints_and_rotates() {
        let img = two_tone();
        let mut fb = Framebuffer::new(100, 100);
        let t = ViewTransform::fit(Rect::new(0.0, 0.0, 100.0, 100.0), 2, 1, Rotation::Deg0);
        blit_transformed(&mut fb, &img, Rect::new(0.0, 0.0, 100.0, 100.0), &t, 1.0);
        assert_eq!(fb.pixels()[50 * 100 + 30] >> 16 & 0xff, 0xff, "left is red");
        assert_eq!(fb.pixels()[50 * 100 + 70] & 0xff, 0xff, "right is blue");

        // Rotated 90 CW: red goes to the top, blue to the bottom.
        let mut fb = Framebuffer::new(100, 100);
        let t = ViewTransform::fit(Rect::new(0.0, 0.0, 100.0, 100.0), 2, 1, Rotation::Deg90);
        blit_transformed(&mut fb, &img, Rect::new(0.0, 0.0, 100.0, 100.0), &t, 1.0);
        assert_eq!(fb.pixels()[30 * 100 + 50] >> 16 & 0xff, 0xff, "top is red");
        assert_eq!(fb.pixels()[70 * 100 + 50] & 0xff, 0xff, "bottom is blue");
    }

    #[test]
    fn blit_clips_to_viewport_and_blends_alpha() {
        let img = Image::new(1, 1, vec![0x80ff_0000]); // 50% red
        let mut fb = Framebuffer::new(50, 50);
        fb.fill(Color::WHITE);
        let t = ViewTransform {
            scale: 100.0,
            pan: Point::ZERO,
            rotation: Rotation::Deg0,
        };
        blit_transformed(&mut fb, &img, Rect::new(10.0, 10.0, 20.0, 20.0), &t, 1.0);
        assert_eq!(fb.pixels()[0], 0xffff_ffff, "outside viewport untouched");
        let inside = fb.pixels()[20 * 50 + 20];
        assert!(
            inside >> 16 & 0xff > 0xf0 && (inside >> 8 & 0xff) < 0x90,
            "blended {inside:08x}"
        );
    }
}
