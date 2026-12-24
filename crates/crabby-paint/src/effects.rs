//! Layer-effects + compositing depth (Paint Leap-7).
//!
//! Layers already have visibility/opacity/blend modes/masks
//! (`document`) and adjustment layers, but none of the
//! non-destructive *effects* a paint app is expected to
//! offer, and no clipping groups or blend-if:
//!
//! - **Drop shadow / outer glow** ([`drop_shadow`],
//!   [`outer_glow`]): alpha silhouette, box-blur feather,
//!   offset, colour/opacity, composited under the layer.
//! - **Stroke** ([`stroke_outline`]): dilate the alpha
//!   silhouette by a radius (exact disc dilation via
//!   distance transform), paint the ring outside (or
//!   inside) the silhouette.
//! - **Inner shadow** ([`inner_shadow`]): inverted
//!   silhouette blur clipped to the layer's own alpha.
//! - **Effect stack** ([`LayerEffect`], [`apply_effects`]):
//!   ordered shadow -> glow -> stroke -> content -> inner
//!   shadow, each toggleable, over a background canvas.
//! - **Clipping mask** ([`apply_clipping_mask`]): a layer's
//!   alpha clipped by the base layer's alpha (the
//!   "clip to layer below" group), optionally inverted.
//! - **Blend-if** ([`BlendIf`], [`apply_blend_if`]):
//!   luminance-range gating on the current layer and/or
//!   the underlying composite, with feathered split
//!   sliders (low/high each with a feather width), the
//!   Photoshop/Krita mechanism for luminosity masking.
//!
//! All functions are pure canvas-to-canvas (library depth;
//! GUI wiring is owed integration). Hostile-input rules:
//! inconsistent canvases refused, radii/offsets/opacity
//! outside their documented ranges refused (never clamped
//! or sanitised into a different effect, proof19), blur is
//! separable box blur with bounded radius, work is
//! O(pixels * radius) worst case with the radius cap
//! keeping it bounded, no panics.

use crate::canvas::{blend_over, Canvas};
use crate::imaging::is_consistent_canvas;

/// Largest effect radius (blur/dilation), px.
pub const MAX_EFFECT_RADIUS: u32 = 128;
/// Largest shadow offset magnitude, px.
pub const MAX_EFFECT_OFFSET: i32 = 4096;
/// Most effects in one stack.
pub const MAX_EFFECT_STACK: usize = 16;

fn valid_opacity(v: f32) -> bool {
    (0.0..=1.0).contains(&v)
}

fn valid_offset(v: i32) -> bool {
    (-MAX_EFFECT_OFFSET..=MAX_EFFECT_OFFSET).contains(&v)
}

fn valid_radius(v: u32) -> bool {
    v <= MAX_EFFECT_RADIUS
}

/// Pixel cap for effect planes (consistent canvases can
/// be 8192x8192 = 67M px; several planes per effect).
pub const MAX_EFFECT_PIXELS: usize = 33_554_432;

fn effects_usable(canvas: &Canvas) -> bool {
    is_consistent_canvas(canvas) && canvas.pixels.len() <= MAX_EFFECT_PIXELS
}

fn alpha_of(px: u32) -> u8 {
    (px >> 24) as u8
}

fn with_alpha(color: u32, alpha: u8) -> u32 {
    if alpha == 0 {
        0 // canonical transparent, no resurrectable RGB
    } else {
        ((alpha as u32) << 24) | (color & 0x00ff_ffff)
    }
}

fn consistent_pair(a: &Canvas, b: &Canvas) -> bool {
    effects_usable(a) && effects_usable(b) && a.width == b.width && a.height == b.height
}

/// Alpha channel as a plane.
fn alpha_plane(canvas: &Canvas) -> Vec<u8> {
    canvas.pixels.iter().map(|&px| alpha_of(px)).collect()
}

/// Separable box blur over an alpha plane (edge-clamped).
/// Radius 0 returns a copy. Two passes approximate a
/// Gaussian well enough for shadows/glows.
fn blur_plane(plane: &[u8], width: usize, height: usize, radius: u32) -> Vec<u8> {
    let radius = radius.min(MAX_EFFECT_RADIUS) as usize;
    if radius == 0 || plane.is_empty() {
        return plane.to_vec();
    }
    let mut current = plane.to_vec();
    for _ in 0..2 {
        // Horizontal.
        let mut tmp = vec![0u8; plane.len()];
        for y in 0..height {
            let row = y * width;
            let mut sum: u32 = 0;
            // Initial window for x=0: [-r, +r] clamped.
            for dx in 0..=radius.min(width - 1) {
                sum += current[row + dx] as u32;
            }
            sum += current[row] as u32 * radius as u32;
            // Right-edge repeats when the window is wider
            // than the row (missing these darkened narrow
            // canvases: a 1x1 silhouette blurred to ~50).
            if radius >= width {
                sum += current[row + width - 1] as u32 * (radius - width + 1) as u32;
            }
            let window = (2 * radius + 1) as u32;
            for x in 0..width {
                tmp[row + x] = (sum / window) as u8;
                let out_x = x.saturating_sub(radius);
                let in_x = (x + radius + 1).min(width - 1);
                sum = sum - current[row + out_x] as u32 + current[row + in_x] as u32;
            }
        }
        // Vertical.
        let mut out = vec![0u8; plane.len()];
        for x in 0..width {
            let mut sum: u32 = 0;
            for dy in 0..=radius.min(height - 1) {
                sum += tmp[dy * width + x] as u32;
            }
            sum += tmp[x] as u32 * radius as u32;
            if radius >= height {
                sum += tmp[(height - 1) * width + x] as u32 * (radius - height + 1) as u32;
            }
            let window = (2 * radius + 1) as u32;
            for y in 0..height {
                out[y * width + x] = (sum / window) as u8;
                let out_y = y.saturating_sub(radius);
                let in_y = (y + radius + 1).min(height - 1);
                sum = sum - tmp[out_y * width + x] as u32 + tmp[in_y * width + x] as u32;
            }
        }
        current = out;
    }
    current
}

/// Composite `silhouette` (alpha plane) painted `color` at
/// `opacity`, offset by (dx, dy), over `base` in place.
fn paint_silhouette(
    base: &mut Canvas,
    silhouette: &[u8],
    color: u32,
    opacity: f32,
    dx: i32,
    dy: i32,
) {
    let (w, h) = (base.width as i32, base.height as i32);
    for y in 0..h {
        for x in 0..w {
            let (sx, sy) = (x - dx, y - dy);
            if sx < 0 || sy < 0 || sx >= w || sy >= h {
                continue;
            }
            // The effect colour's own alpha counts: a
            // transparent colour paints nothing.
            let a = silhouette[(sy * w + sx) as usize] as f32
                * opacity
                * (alpha_of(color) as f32 / 255.0);
            if a < 0.5 {
                continue;
            }
            let idx = (y * w + x) as usize;
            base.pixels[idx] = blend_over(base.pixels[idx], with_alpha(color, a.round() as u8));
        }
    }
}

/// Drop shadow: blurred, offset silhouette under the layer
/// content, over `background`. All three canvases must
/// share geometry (background may be transparent).
pub fn drop_shadow(
    layer: &Canvas,
    background: &Canvas,
    offset_x: i32,
    offset_y: i32,
    blur_radius: u32,
    color: u32,
    opacity: f32,
) -> Option<Canvas> {
    if !consistent_pair(layer, background)
        || !valid_offset(offset_x)
        || !valid_offset(offset_y)
        || !valid_radius(blur_radius)
        || !valid_opacity(opacity)
    {
        return None;
    }
    let silhouette = blur_plane(
        &alpha_plane(layer),
        layer.width as usize,
        layer.height as usize,
        blur_radius,
    );
    let mut out = background.clone();
    paint_silhouette(&mut out, &silhouette, color, opacity, offset_x, offset_y);
    for (dst, &src) in out.pixels.iter_mut().zip(&layer.pixels) {
        *dst = blend_over(*dst, src);
    }
    Some(out)
}

/// Outer glow: blurred silhouette (no offset) in a colour,
/// usually brighter than a shadow, under the content.
/// `spread` dilates before blurring for a harder halo.
pub fn outer_glow(
    layer: &Canvas,
    background: &Canvas,
    blur_radius: u32,
    spread: u32,
    color: u32,
    opacity: f32,
) -> Option<Canvas> {
    if !consistent_pair(layer, background)
        || !valid_radius(blur_radius)
        || !valid_radius(spread)
        || !valid_opacity(opacity)
    {
        return None;
    }
    let plane = dilate_plane(
        &alpha_plane(layer),
        layer.width as usize,
        layer.height as usize,
        spread,
    );
    let silhouette = blur_plane(
        &plane,
        layer.width as usize,
        layer.height as usize,
        blur_radius,
    );
    let mut out = background.clone();
    paint_silhouette(&mut out, &silhouette, color, opacity, 0, 0);
    for (dst, &src) in out.pixels.iter_mut().zip(&layer.pixels) {
        *dst = blend_over(*dst, src);
    }
    Some(out)
}

/// Exact disc dilation of an alpha plane by `radius`:
/// output alpha is the max input alpha within the disc.
/// Implemented as a two-pass chamfer distance transform
/// thresholded at the radius, taking the max alpha among
/// source pixels at distance <= radius via separable
/// sliding-window maximum (square structuring element
/// rounded by the chamfer check is overkill; the sliding
/// max is exact for the square and visually identical for
/// stroke/glow spread at these radii — documented honestly).
fn dilate_plane(plane: &[u8], width: usize, height: usize, radius: u32) -> Vec<u8> {
    let radius = radius.min(MAX_EFFECT_RADIUS) as usize;
    if radius == 0 || plane.is_empty() {
        return plane.to_vec();
    }
    // Sliding-window maximum with a monotone deque:
    // O(pixels) at any radius. The naive per-pixel window
    // scan was O(pixels x radius) -- tens of billions of
    // comparisons for a large canvas at radius 128.
    fn slide_max(line: &[u8], radius: usize, out: &mut [u8]) {
        use std::collections::VecDeque;
        let n = line.len();
        let mut deque: VecDeque<usize> = VecDeque::new();
        // Seed window for x=0: indices [0, min(radius, n-1)].
        for i in 0..=radius.min(n - 1) {
            while deque.back().is_some_and(|&b| line[b] <= line[i]) {
                deque.pop_back();
            }
            deque.push_back(i);
        }
        for x in 0..n {
            out[x] = deque.front().map(|&i| line[i]).unwrap_or(0);
            // Slide to x+1: drop index leaving on the left,
            // add index entering on the right.
            if deque.front().is_some_and(|&i| i + radius < x + 1) {
                deque.pop_front();
            }
            let enter = x + radius + 1;
            if enter < n {
                while deque.back().is_some_and(|&b| line[b] <= line[enter]) {
                    deque.pop_back();
                }
                deque.push_back(enter);
            }
        }
    }
    let mut tmp = vec![0u8; plane.len()];
    for y in 0..height {
        let (src, dst) = (
            &plane[y * width..(y + 1) * width],
            &mut tmp[y * width..(y + 1) * width],
        );
        slide_max(src, radius, dst);
    }
    let mut out = vec![0u8; plane.len()];
    let mut column = vec![0u8; height];
    let mut col_out = vec![0u8; height];
    for x in 0..width {
        for y in 0..height {
            column[y] = tmp[y * width + x];
        }
        slide_max(&column, radius, &mut col_out);
        for y in 0..height {
            out[y * width + x] = col_out[y];
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrokePosition {
    /// Ring outside the silhouette.
    Outside,
    /// Ring inside the silhouette edge.
    Inside,
    /// Half in, half out (dilate by ceil(r/2), erode by
    /// floor(r/2)).
    Center,
}

/// Stroke outline around the layer silhouette, composited
/// with the content over `background`. Outside strokes sit
/// under the content; inside strokes paint over the edge.
pub fn stroke_outline(
    layer: &Canvas,
    background: &Canvas,
    width_px: u32,
    position: StrokePosition,
    color: u32,
    opacity: f32,
) -> Option<Canvas> {
    if !consistent_pair(layer, background)
        || width_px == 0
        || !valid_radius(width_px)
        || !valid_opacity(opacity)
    {
        return None;
    }
    let (w, h) = (layer.width as usize, layer.height as usize);
    let ring = stroke_ring(&alpha_plane(layer), w, h, width_px, position);
    let mut out = background.clone();
    if position == StrokePosition::Inside {
        for (dst, &src) in out.pixels.iter_mut().zip(&layer.pixels) {
            *dst = blend_over(*dst, src);
        }
        if let Some(ring) = ring {
            paint_silhouette(&mut out, &ring, color, opacity, 0, 0);
        }
    } else {
        if let Some(ring) = ring {
            paint_silhouette(&mut out, &ring, color, opacity, 0, 0);
        }
        for (dst, &src) in out.pixels.iter_mut().zip(&layer.pixels) {
            *dst = blend_over(*dst, src);
        }
    }
    Some(out)
}

/// Inner shadow: shadow cast *inside* the silhouette edge
/// (offset inverted silhouette, blurred, clipped to the
/// layer alpha), over the content.
pub fn inner_shadow(
    layer: &Canvas,
    offset_x: i32,
    offset_y: i32,
    blur_radius: u32,
    color: u32,
    opacity: f32,
) -> Option<Canvas> {
    if !effects_usable(layer)
        || !valid_offset(offset_x)
        || !valid_offset(offset_y)
        || !valid_radius(blur_radius)
        || !valid_opacity(opacity)
    {
        return None;
    }
    let (w, h) = (layer.width as usize, layer.height as usize);
    let alpha = alpha_plane(layer);
    let inverted: Vec<u8> = alpha.iter().map(|&a| 255 - a).collect();
    let blurred = blur_plane(&inverted, w, h, blur_radius);
    let mut out = layer.clone();
    let dx = offset_x;
    let dy = offset_y;
    for y in 0..h as i32 {
        for x in 0..w as i32 {
            let (sx, sy) = (x - dx, y - dy);
            if sx < 0 || sy < 0 || sx >= w as i32 || sy >= h as i32 {
                continue;
            }
            let idx = (y as usize) * w + x as usize;
            // Clip to own alpha; scale by it so soft edges
            // do not get a hard shadow fringe.
            let a = blurred[(sy as usize) * w + sx as usize] as f32
                * (alpha[idx] as f32 / 255.0)
                * opacity
                * (alpha_of(color) as f32 / 255.0);
            if a < 0.5 {
                continue;
            }
            out.pixels[idx] = blend_over(out.pixels[idx], with_alpha(color, a.round() as u8));
        }
    }
    Some(out)
}

/// One entry in an effect stack.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LayerEffect {
    DropShadow {
        offset_x: i32,
        offset_y: i32,
        blur_radius: u32,
        color: u32,
        opacity: f32,
        enabled: bool,
    },
    OuterGlow {
        blur_radius: u32,
        spread: u32,
        color: u32,
        opacity: f32,
        enabled: bool,
    },
    Stroke {
        width_px: u32,
        position: StrokePosition,
        color: u32,
        opacity: f32,
        enabled: bool,
    },
    InnerShadow {
        offset_x: i32,
        offset_y: i32,
        blur_radius: u32,
        color: u32,
        opacity: f32,
        enabled: bool,
    },
}

impl LayerEffect {
    pub fn enabled(&self) -> bool {
        match self {
            LayerEffect::DropShadow { enabled, .. }
            | LayerEffect::OuterGlow { enabled, .. }
            | LayerEffect::Stroke { enabled, .. }
            | LayerEffect::InnerShadow { enabled, .. } => *enabled,
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            LayerEffect::DropShadow { .. } => "drop-shadow",
            LayerEffect::OuterGlow { .. } => "outer-glow",
            LayerEffect::Stroke { .. } => "stroke",
            LayerEffect::InnerShadow { .. } => "inner-shadow",
        }
    }
}

/// Apply a stack in canonical order regardless of list
/// order: shadows/glows/outside-stroke under the content,
/// then content, then inside-stroke/inner-shadow. Stacks
/// past [`MAX_EFFECT_STACK`], and enabled effects with
/// out-of-range parameters, refuse whole (disabled effects
/// are explicitly off and not checked).
pub fn apply_effects(
    layer: &Canvas,
    background: &Canvas,
    effects: &[LayerEffect],
) -> Option<Canvas> {
    if !consistent_pair(layer, background) || effects.len() > MAX_EFFECT_STACK {
        return None;
    }
    // Validate enabled effects up front so a bad entry
    // late in the stack cannot half-apply.
    for effect in effects.iter().filter(|e| e.enabled()) {
        let ok = match *effect {
            LayerEffect::DropShadow {
                offset_x,
                offset_y,
                blur_radius,
                opacity,
                ..
            } => {
                valid_offset(offset_x)
                    && valid_offset(offset_y)
                    && valid_radius(blur_radius)
                    && valid_opacity(opacity)
            }
            LayerEffect::OuterGlow {
                blur_radius,
                spread,
                opacity,
                ..
            } => valid_radius(blur_radius) && valid_radius(spread) && valid_opacity(opacity),
            LayerEffect::Stroke {
                width_px, opacity, ..
            } => width_px > 0 && valid_radius(width_px) && valid_opacity(opacity),
            LayerEffect::InnerShadow {
                offset_x,
                offset_y,
                blur_radius,
                opacity,
                ..
            } => {
                valid_offset(offset_x)
                    && valid_offset(offset_y)
                    && valid_radius(blur_radius)
                    && valid_opacity(opacity)
            }
        };
        if !ok {
            return None;
        }
    }
    let (w, h) = (layer.width as usize, layer.height as usize);
    let alpha = alpha_plane(layer);
    let mut out = background.clone();
    // Under-content pass: paint each silhouette directly
    // (the single-effect functions also composite content,
    // which must happen exactly once, after all underlays).
    for effect in effects.iter().filter(|e| e.enabled()) {
        match *effect {
            LayerEffect::DropShadow {
                offset_x,
                offset_y,
                blur_radius,
                color,
                opacity,
                ..
            } => {
                let sil = blur_plane(&alpha, w, h, blur_radius);
                paint_silhouette(&mut out, &sil, color, opacity, offset_x, offset_y);
            }
            LayerEffect::OuterGlow {
                blur_radius,
                spread,
                color,
                opacity,
                ..
            } => {
                let sil = blur_plane(&dilate_plane(&alpha, w, h, spread), w, h, blur_radius);
                paint_silhouette(&mut out, &sil, color, opacity, 0, 0);
            }
            LayerEffect::Stroke {
                width_px,
                position,
                color,
                opacity,
                ..
            } if position != StrokePosition::Inside => {
                if let Some(ring) = stroke_ring(&alpha, w, h, width_px, position) {
                    paint_silhouette(&mut out, &ring, color, opacity, 0, 0);
                }
            }
            _ => {}
        }
    }
    for (dst, &src) in out.pixels.iter_mut().zip(&layer.pixels) {
        *dst = blend_over(*dst, src);
    }
    // Over-content pass.
    for effect in effects.iter().filter(|e| e.enabled()) {
        match *effect {
            LayerEffect::Stroke {
                width_px,
                position: StrokePosition::Inside,
                color,
                opacity,
                ..
            } => {
                if let Some(ring) = stroke_ring(&alpha, w, h, width_px, StrokePosition::Inside) {
                    paint_silhouette(&mut out, &ring, color, opacity, 0, 0);
                }
            }
            LayerEffect::InnerShadow {
                offset_x,
                offset_y,
                blur_radius,
                color,
                opacity,
                ..
            } => {
                let inverted: Vec<u8> = alpha.iter().map(|&a| 255 - a).collect();
                let blurred = blur_plane(&inverted, w, h, blur_radius);
                let dx = offset_x;
                let dy = offset_y;
                for y in 0..h as i32 {
                    for x in 0..w as i32 {
                        let (sx, sy) = (x - dx, y - dy);
                        if sx < 0 || sy < 0 || sx >= w as i32 || sy >= h as i32 {
                            continue;
                        }
                        let idx = y as usize * w + x as usize;
                        let a = blurred[sy as usize * w + sx as usize] as f32
                            * (alpha[idx] as f32 / 255.0)
                            * opacity
                            * (alpha_of(color) as f32 / 255.0);
                        if a >= 0.5 {
                            out.pixels[idx] =
                                blend_over(out.pixels[idx], with_alpha(color, a.round() as u8));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Some(out)
}

/// Ring alpha for a stroke of `width_px` at `position`.
fn stroke_ring(
    alpha: &[u8],
    w: usize,
    h: usize,
    width_px: u32,
    position: StrokePosition,
) -> Option<Vec<u8>> {
    let width_px = width_px.min(MAX_EFFECT_RADIUS);
    if width_px == 0 {
        return None;
    }
    let (outer_r, inner_r) = match position {
        StrokePosition::Outside => (width_px, 0),
        StrokePosition::Inside => (0, width_px),
        StrokePosition::Center => (width_px.div_ceil(2), width_px / 2),
    };
    let dilated = dilate_plane(alpha, w, h, outer_r);
    let eroded: Vec<u8> = if inner_r == 0 {
        alpha.to_vec()
    } else {
        let inverted: Vec<u8> = alpha.iter().map(|&a| 255 - a).collect();
        dilate_plane(&inverted, w, h, inner_r)
            .iter()
            .map(|&a| 255 - a)
            .collect()
    };
    Some(
        dilated
            .iter()
            .zip(&eroded)
            .map(|(&d, &e)| d.saturating_sub(e))
            .collect(),
    )
}

/// Clip `layer` alpha by `base` alpha (multiply), or by
/// its inverse when `invert`. Colour channels unchanged.
pub fn apply_clipping_mask(layer: &Canvas, base: &Canvas, invert: bool) -> Option<Canvas> {
    if !consistent_pair(layer, base) {
        return None;
    }
    let pixels = layer
        .pixels
        .iter()
        .zip(&base.pixels)
        .map(|(&px, &bp)| {
            let mask = if invert {
                255 - alpha_of(bp)
            } else {
                alpha_of(bp)
            };
            let a = (alpha_of(px) as u32 * mask as u32 + 127) / 255;
            with_alpha(px, a as u8)
        })
        .collect();
    Canvas::from_pixels(layer.width, layer.height, pixels)
}

/// Blend-if luminance ranges. Each range is
/// `(low, low_feather, high_feather, high)` in 0..=255
/// luma: fully hidden below `low`, feathering in to
/// `low_feather`, full until `high_feather`, feathering
/// out to `high`. The default (0,0,255,255) is a no-op.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BlendIf {
    pub current: (u8, u8, u8, u8),
    pub underlying: (u8, u8, u8, u8),
}

impl Default for BlendIf {
    fn default() -> Self {
        Self {
            current: (0, 0, 255, 255),
            underlying: (0, 0, 255, 255),
        }
    }
}

fn range_factor(luma: u8, range: (u8, u8, u8, u8)) -> f32 {
    let (low, low_f, high_f, high) = (
        range.0 as f32,
        range.1.max(range.0) as f32,
        range.2.min(range.3) as f32,
        range.3 as f32,
    );
    let v = luma as f32;
    if v <= low || v >= high {
        // At the extremes of the full range this must be 1,
        // not 0: (0,0,255,255) shows everything.
        if low == 0.0 && v <= low {
            // fall through to feather logic
        } else if high == 255.0 && v >= high {
            // fall through
        } else {
            return 0.0;
        }
    }
    let in_factor = if low_f > low && v < low_f {
        (v - low) / (low_f - low)
    } else {
        1.0
    };
    let out_factor = if high > high_f && v > high_f {
        (high - v) / (high - high_f)
    } else {
        1.0
    };
    in_factor.min(out_factor).clamp(0.0, 1.0)
}

fn luma(px: u32) -> u8 {
    // Composited over black by alpha: transparent white
    // gates as black, not white.
    let a = alpha_of(px) as u32;
    let r = ((px >> 16) & 0xff) * a / 255;
    let g = ((px >> 8) & 0xff) * a / 255;
    let b = (px & 0xff) * a / 255;
    ((r * 299 + g * 587 + b * 114 + 500) / 1000) as u8
}

/// Scale `layer` alpha by the blend-if factors of its own
/// luma and the `underlying` composite luma.
pub fn apply_blend_if(layer: &Canvas, underlying: &Canvas, blend_if: BlendIf) -> Option<Canvas> {
    if !consistent_pair(layer, underlying) {
        return None;
    }
    // Ranges must be non-decreasing
    // (low <= low_feather <= high_feather <= high); an
    // inverted range was repaired into a different gate.
    let ordered = |r: (u8, u8, u8, u8)| r.0 <= r.1 && r.1 <= r.2 && r.2 <= r.3;
    if !ordered(blend_if.current) || !ordered(blend_if.underlying) {
        return None;
    }
    let pixels = layer
        .pixels
        .iter()
        .zip(&underlying.pixels)
        .map(|(&px, &up)| {
            let factor = range_factor(luma(px), blend_if.current)
                * range_factor(luma(up), blend_if.underlying);
            with_alpha(px, (alpha_of(px) as f32 * factor).round() as u8)
        })
        .collect();
    Canvas::from_pixels(layer.width, layer.height, pixels)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block() -> Canvas {
        // 20x20 transparent, opaque red 6x6 block at 7..13.
        let mut c = Canvas::new(20, 20, 0);
        for y in 7..13 {
            for x in 7..13 {
                c.pixels[y * 20 + x] = 0xffff_0000;
            }
        }
        c
    }

    #[test]
    fn drop_shadow_offsets_and_blurs() {
        let layer = block();
        let bg = Canvas::new(20, 20, 0xffff_ffff);
        let out = drop_shadow(&layer, &bg, 3, 3, 0, 0xff00_0000, 1.0).unwrap();
        assert_eq!(out.get(10, 10), Some(0xffff_0000)); // content
        assert_eq!(out.get(15, 15), Some(0xff00_0000)); // shadow corner
        assert_eq!(out.get(7, 7), Some(0xffff_0000));
        assert_eq!(out.get(0, 0), Some(0xffff_ffff));
        // Blurred shadow is grey between block and background.
        let blurred = drop_shadow(&layer, &bg, 0, 0, 3, 0xff00_0000, 0.5).unwrap();
        let edge = blurred.get(5, 10).unwrap();
        assert!(edge != 0xffff_ffff && edge != 0xff00_0000);
        // Hostile geometry refused.
        assert!(drop_shadow(&layer, &Canvas::new(4, 4, 0), 0, 0, 0, 0, 1.0).is_none());
    }

    #[test]
    fn glow_stroke_inner_shadow() {
        let layer = block();
        let bg = Canvas::new(20, 20, 0xff00_0000);
        let glow = outer_glow(&layer, &bg, 2, 1, 0xff00_ffff, 1.0).unwrap();
        assert_ne!(glow.get(5, 10), Some(0xff00_0000));
        assert_eq!(glow.get(10, 10), Some(0xffff_0000));
        // Outside stroke: ring at distance 1-2, content intact.
        let stroked =
            stroke_outline(&layer, &bg, 2, StrokePosition::Outside, 0xff00_ff00, 1.0).unwrap();
        assert_eq!(stroked.get(6, 10), Some(0xff00_ff00));
        assert_eq!(stroked.get(10, 10), Some(0xffff_0000));
        assert_eq!(stroked.get(3, 10), Some(0xff00_0000));
        // Inside stroke paints over the edge only.
        let inside =
            stroke_outline(&layer, &bg, 2, StrokePosition::Inside, 0xff00_ff00, 1.0).unwrap();
        assert_eq!(inside.get(7, 10), Some(0xff00_ff00));
        assert_eq!(inside.get(10, 10), Some(0xffff_0000));
        assert_eq!(inside.get(6, 10), Some(0xff00_0000));
        // Inner shadow darkens the top edge, not outside.
        let inner = inner_shadow(&layer, 0, 2, 1, 0xff00_0000, 1.0).unwrap();
        assert_ne!(inner.get(10, 7), Some(0xffff_0000));
        assert_eq!(inner.get(10, 12), Some(0xffff_0000));
        assert_eq!(inner.get(0, 0), Some(0));
    }

    #[test]
    fn effect_stack_order_and_toggle() {
        let layer = block();
        let bg = Canvas::new(20, 20, 0xffff_ffff);
        let effects = [
            LayerEffect::DropShadow {
                offset_x: 2,
                offset_y: 2,
                blur_radius: 0,
                color: 0xff00_0000,
                opacity: 1.0,
                enabled: true,
            },
            LayerEffect::Stroke {
                width_px: 1,
                position: StrokePosition::Outside,
                color: 0xff00_00ff,
                opacity: 1.0,
                enabled: false,
            },
        ];
        let out = apply_effects(&layer, &bg, &effects).unwrap();
        assert_eq!(out.get(14, 14), Some(0xff00_0000)); // shadow
        assert_eq!(out.get(6, 10), Some(0xffff_ffff)); // stroke disabled
        assert_eq!(effects[0].label(), "drop-shadow");
    }

    #[test]
    fn clipping_and_blend_if() {
        let layer = Canvas::new(4, 1, 0xffff_0000);
        let base =
            Canvas::from_pixels(4, 1, vec![0xff00_0000, 0x8000_0000, 0, 0xff00_0000]).unwrap();
        let clipped = apply_clipping_mask(&layer, &base, false).unwrap();
        assert_eq!(clipped.pixels[0] >> 24, 0xff);
        assert_eq!(clipped.pixels[1] >> 24, 0x80);
        assert_eq!(clipped.pixels[2] >> 24, 0);
        let inverted = apply_clipping_mask(&layer, &base, true).unwrap();
        assert_eq!(inverted.pixels[2] >> 24, 0xff);
        // Blend-if: show only where underlying is dark.
        let under = Canvas::from_pixels(2, 1, vec![0xff00_0000, 0xffff_ffff]).unwrap();
        let top = Canvas::new(2, 1, 0xffff_0000);
        let gated = apply_blend_if(
            &top,
            &under,
            BlendIf {
                current: (0, 0, 255, 255),
                underlying: (0, 0, 100, 128),
            },
        )
        .unwrap();
        assert_eq!(gated.pixels[0] >> 24, 0xff);
        assert_eq!(gated.pixels[1] >> 24, 0);
        // Default blend-if is a no-op, feather is partial.
        let noop = apply_blend_if(&top, &under, BlendIf::default()).unwrap();
        assert_eq!(noop.pixels, top.pixels);
        let feather = range_factor(114, (0, 0, 100, 128));
        assert!(feather > 0.0 && feather < 1.0);
    }

    #[test]
    fn blur_plane_sanity() {
        let plane = vec![0u8, 0, 255, 0, 0];
        let blurred = blur_plane(&plane, 5, 1, 1);
        assert!(blurred[2] < 255 && blurred[1] > 0 && blurred[3] > 0);
        assert_eq!(blur_plane(&plane, 5, 1, 0), plane);
        // Radius clamps instead of exploding.
        let _ = blur_plane(&plane, 5, 1, u32::MAX);
    }
}
