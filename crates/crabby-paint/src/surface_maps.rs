//! Surface-map depth (Paint Leap-10).
//!
//! Paint could emboss (a fixed 3x3 luma trick in `canvas`)
//! but had no notion of a *surface*: no height field, no
//! normal map, no relighting. Texture artists and game-art
//! workflows need exactly that chain, and it is pure math
//! over a canvas:
//!
//! - **Height extraction** ([`height_field`]): luma or alpha
//!   as a `0..1` height field, with optional inversion and
//!   gamma, plus [`height_to_canvas`] to view/edit it.
//! - **Normal maps** ([`normal_map`], [`normal_field`]):
//!   Sobel gradients of the height field encoded tangent-
//!   space (RGB = XYZ, the blue-dominant texture every engine
//!   expects), with strength control and OpenGL/DirectX green
//!   convention switch; [`decode_normal`] reads one back.
//! - **Relighting** ([`relight`]): Blinn-Phong shading of
//!   the canvas (or a flat albedo) under a directional light
//!   using the derived normals — preview how artwork reads
//!   as a relief under raking light, with specular control.
//! - **Ambient occlusion** ([`ambient_occlusion`]): horizon-
//!   based AO from the height field (bounded directional
//!   sampling), the contact-shadow map that grounds relief.
//! - **Curvature** ([`curvature_map`]): Laplacian of height,
//!   split into cavity/peak emphasis for edge-wear masks.
//! - **Report** ([`surface_report`]): mean normal, slope
//!   statistics, flat/steep coverage — the read-only summary
//!   an agent verb can return without disclosing pixels.
//!
//! Hostile-input rules: inconsistent canvases refused, work
//! capped by pixel count, light/strength parameters
//! sanitised, no panics or unwraps on caller data.

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

/// Pixel cap for surface-map work.
pub const MAX_SURFACE_PIXELS: u64 = 16_777_216;
/// Horizon samples per direction for AO (bounded work).
pub const MAX_AO_RADIUS: u32 = 64;
/// Total horizon samples one AO pass may march
/// (pixels x 8 directions x radius): a product budget, so a
/// max-size field at max radius is refused, not marched.
pub const MAX_AO_WORK: u64 = 67_108_864;

/// Which channel becomes height.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeightSource {
    /// Rec. 601 luma, alpha-weighted (transparent = 0).
    Luma,
    /// Alpha channel alone (silhouette relief).
    Alpha,
    /// Maximum RGB channel (value), alpha-weighted.
    Value,
}

fn canvas_ok(canvas: &Canvas) -> bool {
    is_consistent_canvas(canvas) && canvas.width as u64 * canvas.height as u64 <= MAX_SURFACE_PIXELS
}

fn height_of(px: u32, source: HeightSource) -> f32 {
    let a = ((px >> 24) & 0xff) as f32 / 255.0;
    let r = ((px >> 16) & 0xff) as f32 / 255.0;
    let g = ((px >> 8) & 0xff) as f32 / 255.0;
    let b = (px & 0xff) as f32 / 255.0;
    match source {
        HeightSource::Luma => (0.299 * r + 0.587 * g + 0.114 * b) * a,
        HeightSource::Alpha => a,
        HeightSource::Value => r.max(g).max(b) * a,
    }
}

/// Extract a height field (`0..1`, row-major) from a canvas.
/// `invert` flips it; `gamma` (sanitised 0.1..=10) reshapes
/// the response. `None` on an inconsistent/oversized canvas.
pub fn height_field(
    canvas: &Canvas,
    source: HeightSource,
    invert: bool,
    gamma: f32,
) -> Option<Vec<f32>> {
    if !canvas_ok(canvas) || !(0.1..=10.0).contains(&gamma) {
        return None;
    }
    Some(
        canvas
            .pixels
            .iter()
            .map(|&px| {
                let mut h = height_of(px, source).clamp(0.0, 1.0);
                if invert {
                    // Invert the premultiplied height
                    // (proof25): alpha - h, so alpha-1
                    // black is near 0, not the tallest
                    // surface; opaque inverts as 1 - h and
                    // transparent stays 0 (proof19).
                    h = (px >> 24) as f32 / 255.0 - h;
                }
                h.powf(gamma)
            })
            .collect(),
    )
}

/// View a height field as a grayscale canvas (opaque).
pub fn height_to_canvas(field: &[f32], width: u32, height: u32) -> Option<Canvas> {
    if width == 0
        || height == 0
        || width as u64 * height as u64 > MAX_SURFACE_PIXELS
        || field.len() as u64 != width as u64 * height as u64
    {
        return None;
    }
    if field.iter().any(|&h| !(0.0..=1.0).contains(&h)) {
        return None;
    }
    let pixels: Vec<u32> = field
        .iter()
        .map(|&h| {
            let v = (h * 255.0).round() as u32;
            0xff00_0000 | (v << 16) | (v << 8) | v
        })
        .collect();
    Canvas::from_pixels(width, height, pixels)
}

fn field_ok(field: &[f32], width: u32, height: u32) -> bool {
    // Height fields are 0..=1 by construction; forged
    // non-finite/out-of-range samples are refused whole
    // instead of sanitising to flat/open (proof18).
    width >= 1
        && height >= 1
        && width as u64 * height as u64 <= MAX_SURFACE_PIXELS
        && field.len() as u64 == width as u64 * height as u64
        && field.iter().all(|&h| (0.0..=1.0).contains(&h))
}

fn sample(field: &[f32], width: u32, height: u32, x: i32, y: i32) -> f32 {
    let sx = x.clamp(0, width as i32 - 1) as usize;
    let sy = y.clamp(0, height as i32 - 1) as usize;
    field[sy * width as usize + sx]
}

/// Sobel gradient of a height field at one pixel.
fn gradient(field: &[f32], width: u32, height: u32, x: i32, y: i32) -> (f32, f32) {
    let tl = sample(field, width, height, x - 1, y - 1);
    let tc = sample(field, width, height, x, y - 1);
    let tr = sample(field, width, height, x + 1, y - 1);
    let ml = sample(field, width, height, x - 1, y);
    let mr = sample(field, width, height, x + 1, y);
    let bl = sample(field, width, height, x - 1, y + 1);
    let bc = sample(field, width, height, x, y + 1);
    let br = sample(field, width, height, x + 1, y + 1);
    let gx = (tr + 2.0 * mr + br) - (tl + 2.0 * ml + bl);
    let gy = (bl + 2.0 * bc + br) - (tl + 2.0 * tc + tr);
    (gx / 8.0, gy / 8.0)
}

/// Unit surface normal at one pixel of a height field.
/// `strength` scales the gradient (sanitised 0..=64); a flat
/// field yields `(0, 0, 1)` everywhere.
pub fn normal_at(
    field: &[f32],
    width: u32,
    height: u32,
    x: u32,
    y: u32,
    strength: f32,
) -> Option<(f32, f32, f32)> {
    if !field_ok(field, width, height)
        || x >= width
        || y >= height
        || !(0.0..=64.0).contains(&strength)
    {
        return None;
    }
    let (gx, gy) = gradient(field, width, height, x as i32, y as i32);
    let n = (-gx * strength, gy * strength, 1.0);
    // Note: image y grows downward; tangent-space convention
    // wants +Y up the image for OpenGL-style maps, hence the
    // sign on gy above (height increasing downward tilts the
    // normal up-screen).
    let len = (n.0 * n.0 + n.1 * n.1 + n.2 * n.2).sqrt().max(1e-9);
    Some((n.0 / len, n.1 / len, n.2 / len))
}

/// The full normal field for a height field.
pub fn normal_field(
    field: &[f32],
    width: u32,
    height: u32,
    strength: f32,
) -> Option<Vec<(f32, f32, f32)>> {
    if !field_ok(field, width, height) || !(0.0..=64.0).contains(&strength) {
        return None;
    }
    // Validate once, then compute directly: routing through
    // normal_at re-validated the whole field per pixel.
    let mut out = Vec::with_capacity(field.len());
    for y in 0..height {
        for x in 0..width {
            let (gx, gy) = gradient(field, width, height, x as i32, y as i32);
            let n = (-gx * strength, gy * strength, 1.0);
            let len = (n.0 * n.0 + n.1 * n.1 + n.2 * n.2).sqrt().max(1e-9);
            out.push((n.0 / len, n.1 / len, n.2 / len));
        }
    }
    Some(out)
}

/// Encode a unit normal as a tangent-space RGB pixel.
/// `flip_green` selects the DirectX convention (green = -Y)
/// instead of OpenGL (green = +Y).
pub fn encode_normal(normal: (f32, f32, f32), flip_green: bool) -> u32 {
    // Normalise first (proof18): componentwise clamping
    // distorted forged non-unit normals, and the zero /
    // non-finite normal encoded as a diagonal instead of
    // flat.
    let len = (normal.0 as f64)
        .hypot(normal.1 as f64)
        .hypot(normal.2 as f64);
    let n = if len.is_finite() && len > 1e-9 {
        (
            (normal.0 as f64 / len) as f32,
            (normal.1 as f64 / len) as f32,
            (normal.2 as f64 / len) as f32,
        )
    } else {
        (0.0, 0.0, 1.0)
    };
    let enc = |v: f32| -> u32 {
        ((v.clamp(-1.0, 1.0) * 0.5 + 0.5) * 255.0)
            .round()
            .clamp(0.0, 255.0) as u32
    };
    let y = if flip_green { -n.1 } else { n.1 };
    0xff00_0000 | (enc(n.0) << 16) | (enc(y) << 8) | enc(n.2)
}

/// Decode a tangent-space normal pixel back to a unit vector.
pub fn decode_normal(px: u32, flip_green: bool) -> (f32, f32, f32) {
    // Encoded normals are opaque; a non-opaque pixel's
    // stored RGB must not drive the direction (proof18).
    if px >> 24 != 0xff {
        return (0.0, 0.0, 1.0);
    }
    let dec = |shift: u32| -> f32 { ((px >> shift) & 0xff) as f32 / 255.0 * 2.0 - 1.0 };
    let mut n = (dec(16), dec(8), dec(0));
    if flip_green {
        n.1 = -n.1;
    }
    let len = (n.0 * n.0 + n.1 * n.1 + n.2 * n.2).sqrt();
    if len < 1e-9 {
        (0.0, 0.0, 1.0)
    } else {
        (n.0 / len, n.1 / len, n.2 / len)
    }
}

/// Tangent-space normal map canvas from a height field.
pub fn normal_map(
    field: &[f32],
    width: u32,
    height: u32,
    strength: f32,
    flip_green: bool,
) -> Option<Canvas> {
    let normals = normal_field(field, width, height, strength)?;
    let pixels: Vec<u32> = normals
        .iter()
        .map(|&n| encode_normal(n, flip_green))
        .collect();
    Canvas::from_pixels(width, height, pixels)
}

/// Convenience: canvas -> height -> normal map in one call.
pub fn canvas_normal_map(
    canvas: &Canvas,
    source: HeightSource,
    strength: f32,
    flip_green: bool,
) -> Option<Canvas> {
    let field = height_field(canvas, source, false, 1.0)?;
    normal_map(&field, canvas.width, canvas.height, strength, flip_green)
}

/// Directional-light parameters for [`relight`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LightSpec {
    /// Azimuth in radians (0 = from the right, CCW).
    pub azimuth: f32,
    /// Elevation in radians above the surface (0..pi/2).
    pub elevation: f32,
    /// Diffuse intensity (sanitised 0..=4).
    pub intensity: f32,
    /// Ambient floor 0..1 so shadows are not pure black.
    pub ambient: f32,
    /// Blinn-Phong specular strength 0..1.
    pub specular: f32,
    /// Specular exponent (shininess, sanitised 1..=512).
    pub shininess: f32,
}

impl Default for LightSpec {
    fn default() -> Self {
        Self {
            azimuth: std::f32::consts::FRAC_PI_4,
            elevation: std::f32::consts::FRAC_PI_4,
            intensity: 1.0,
            ambient: 0.15,
            specular: 0.25,
            shininess: 32.0,
        }
    }
}

impl LightSpec {
    fn valid(&self) -> bool {
        // Azimuth is periodic: any finite value is the
        // same light as its wrapped equivalent.
        self.azimuth.is_finite()
            && (0.0..=std::f32::consts::FRAC_PI_2).contains(&self.elevation)
            && (0.0..=4.0).contains(&self.intensity)
            && (0.0..=1.0).contains(&self.ambient)
            && (0.0..=1.0).contains(&self.specular)
            && (1.0..=512.0).contains(&self.shininess)
    }

    /// Unit vector toward the light (x right, y up-screen,
    /// z out of the surface). Azimuth wraps modulo a turn
    /// (computed in f64 so large finite azimuths keep
    /// their direction); a non-finite azimuth or an
    /// elevation outside `0..=pi/2` is the zero vector,
    /// never a default light.
    pub fn direction(&self) -> (f32, f32, f32) {
        if !self.azimuth.is_finite()
            || !(0.0..=std::f32::consts::FRAC_PI_2).contains(&self.elevation)
        {
            return (0.0, 0.0, 0.0);
        }
        let azimuth = (self.azimuth as f64).rem_euclid(std::f64::consts::TAU);
        let (sin_a, cos_a) = azimuth.sin_cos();
        let (sin_e, cos_e) = self.elevation.sin_cos();
        (
            (cos_e as f64 * cos_a) as f32,
            (cos_e as f64 * sin_a) as f32,
            sin_e,
        )
    }
}

/// Relight a canvas as a relief: normals come from its own
/// height field, albedo from its colours (alpha preserved).
/// `strength` is the normal strength. This is the honest
/// "preview as embossed/engraved surface" operation.
pub fn relight(
    canvas: &Canvas,
    source: HeightSource,
    strength: f32,
    light: &LightSpec,
) -> Option<Canvas> {
    if !light.valid() {
        return None;
    }
    let field = height_field(canvas, source, false, 1.0)?;
    let normals = normal_field(&field, canvas.width, canvas.height, strength)?;
    let l = light.direction();
    let (intensity, ambient, specular, shininess) = (
        light.intensity,
        light.ambient,
        light.specular,
        light.shininess,
    );
    // Half-vector between light and view (0,0,1).
    let h = (l.0, l.1, l.2 + 1.0);
    let h_len = (h.0 * h.0 + h.1 * h.1 + h.2 * h.2).sqrt().max(1e-9);
    let h = (h.0 / h_len, h.1 / h_len, h.2 / h_len);
    let mut pixels = Vec::with_capacity(canvas.pixels.len());
    for (i, &px) in canvas.pixels.iter().enumerate() {
        let n = normals[i];
        let diffuse = (n.0 * l.0 + n.1 * l.1 + n.2 * l.2).max(0.0);
        let spec = (n.0 * h.0 + n.1 * h.1 + n.2 * h.2).max(0.0).powf(shininess) * specular;
        let shade = ambient + intensity * diffuse;
        let chan = |shift: u32| -> u32 {
            let c = ((px >> shift) & 0xff) as f32 / 255.0;
            ((c * shade + spec) * 255.0).round().clamp(0.0, 255.0) as u32
        };
        // Transparent stays canonical transparent black:
        // specular must not resurrect stored RGB (proof18).
        if px >> 24 == 0 {
            pixels.push(0);
        } else {
            pixels.push((px & 0xff00_0000) | (chan(16) << 16) | (chan(8) << 8) | chan(0));
        }
    }
    Canvas::from_pixels(canvas.width, canvas.height, pixels)
}

/// Horizon-based ambient occlusion from a height field:
/// for 8 compass directions, march up to `radius` pixels and
/// record the highest horizon angle; occlusion is how much
/// of the hemisphere those horizons block. Output `0..1`
/// (1 = fully open). Work is capped as a product: radius
/// clamps to [`MAX_AO_RADIUS`] and pixels x directions x
/// radius must fit [`MAX_AO_WORK`], else `None`.
pub fn ambient_occlusion(
    field: &[f32],
    width: u32,
    height: u32,
    radius: u32,
    strength: f32,
) -> Option<Vec<f32>> {
    if !field_ok(field, width, height)
        || !(1..=MAX_AO_RADIUS).contains(&radius)
        || !(0.0..=16.0).contains(&strength)
    {
        return None;
    }
    let radius = radius as i32;
    if (field.len() as u64)
        .checked_mul(8)
        .and_then(|w| w.checked_mul(radius as u64))
        .map_or(true, |w| w > MAX_AO_WORK)
    {
        return None;
    }
    const DIRS: [(i32, i32); 8] = [
        (1, 0),
        (1, 1),
        (0, 1),
        (-1, 1),
        (-1, 0),
        (-1, -1),
        (0, -1),
        (1, -1),
    ];
    let mut out = Vec::with_capacity(field.len());
    for y in 0..height as i32 {
        for x in 0..width as i32 {
            let h0 = sample(field, width, height, x, y);
            let mut occlusion = 0.0f32;
            for (dx, dy) in DIRS {
                let mut horizon = 0.0f32;
                for step in 1..=radius {
                    let sx = x + dx * step;
                    let sy = y + dy * step;
                    if sx < 0 || sy < 0 || sx >= width as i32 || sy >= height as i32 {
                        break;
                    }
                    let dh = sample(field, width, height, sx, sy) - h0;
                    let dist = step as f32 * ((dx * dx + dy * dy) as f32).sqrt();
                    // Height is 0..1 over the whole canvas;
                    // scale so a full-height wall at radius
                    // distance blocks substantially.
                    let angle = (dh * strength * radius as f32 / dist).atan();
                    horizon = horizon.max(angle);
                }
                occlusion += horizon.sin().max(0.0);
            }
            out.push((1.0 - occlusion / DIRS.len() as f32).clamp(0.0, 1.0));
        }
    }
    Some(out)
}

/// Curvature (Laplacian) of a height field, mapped to
/// `0..1` with 0.5 flat: below 0.5 is concave (cavities,
/// where dirt/wear collects), above is convex (peaks/edges).
/// `gain` amplifies (sanitised 0..=64).
pub fn curvature_field(field: &[f32], width: u32, height: u32, gain: f32) -> Option<Vec<f32>> {
    if !field_ok(field, width, height) || !(0.0..=64.0).contains(&gain) {
        return None;
    }
    let mut out = Vec::with_capacity(field.len());
    for y in 0..height as i32 {
        for x in 0..width as i32 {
            let c = sample(field, width, height, x, y);
            let lap = sample(field, width, height, x - 1, y)
                + sample(field, width, height, x + 1, y)
                + sample(field, width, height, x, y - 1)
                + sample(field, width, height, x, y + 1)
                - 4.0 * c;
            // Negated so convex peaks read bright (>0.5).
            out.push((0.5 - lap * gain).clamp(0.0, 1.0));
        }
    }
    Some(out)
}

/// Curvature as a viewable grayscale canvas.
pub fn curvature_map(canvas: &Canvas, source: HeightSource, gain: f32) -> Option<Canvas> {
    let field = height_field(canvas, source, false, 1.0)?;
    let curvature = curvature_field(&field, canvas.width, canvas.height, gain)?;
    height_to_canvas(&curvature, canvas.width, canvas.height)
}

/// Read-only surface summary (no pixel disclosure).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SurfaceReport {
    pub width: u32,
    pub height: u32,
    /// Mean height 0..1.
    pub mean_height: f32,
    pub min_height: f32,
    pub max_height: f32,
    /// Mean unit normal.
    pub mean_normal: (f32, f32, f32),
    /// Mean slope angle from flat, radians.
    pub mean_slope: f32,
    /// Fraction of pixels within 5 degrees of flat.
    pub flat_fraction: f32,
    /// Fraction of pixels steeper than 45 degrees.
    pub steep_fraction: f32,
    /// Mean ambient occlusion (1 = open), sampled at a
    /// bounded radius so the report stays cheap.
    pub mean_occlusion: f32,
}

/// Summarise a canvas's implied surface.
pub fn surface_report(
    canvas: &Canvas,
    source: HeightSource,
    strength: f32,
) -> Option<SurfaceReport> {
    let field = height_field(canvas, source, false, 1.0)?;
    let normals = normal_field(&field, canvas.width, canvas.height, strength)?;
    let n = field.len() as f32;
    let (mut sum_h, mut min_h, mut max_h) = (0.0f32, f32::MAX, f32::MIN);
    for &h in &field {
        sum_h += h;
        min_h = min_h.min(h);
        max_h = max_h.max(h);
    }
    let (mut mx, mut my, mut mz, mut slope_sum) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
    let (mut flat, mut steep) = (0usize, 0usize);
    for &(nx, ny, nz) in &normals {
        mx += nx;
        my += ny;
        mz += nz;
        let slope = nz.clamp(-1.0, 1.0).acos();
        slope_sum += slope;
        if slope < 0.0873 {
            flat += 1;
        }
        if slope > std::f32::consts::FRAC_PI_4 {
            steep += 1;
        }
    }
    // Mean occlusion is sampled: above ~1M pixels the
    // radius-8 AO product budget refused the whole report
    // despite the 16.7M-pixel surface cap (proof18).
    // Downsample the field by stride to at most ~1024x1024
    // before marching horizons.
    let mean_occlusion = {
        let (w, h) = (canvas.width, canvas.height);
        let stride = ((w.max(h) as f64 / 1024.0).ceil() as u32).max(1);
        if stride == 1 {
            let ao = ambient_occlusion(&field, w, h, 8, 1.0)?;
            ao.iter().sum::<f32>() / ao.len().max(1) as f32
        } else {
            let sw = w.div_ceil(stride);
            let sh = h.div_ceil(stride);
            let mut sub = Vec::with_capacity((sw * sh) as usize);
            for sy in 0..sh {
                for sx in 0..sw {
                    let x = (sx * stride).min(w - 1);
                    let y = (sy * stride).min(h - 1);
                    sub.push(field[(y * w + x) as usize]);
                }
            }
            let ao = ambient_occlusion(&sub, sw, sh, 8, 1.0)?;
            ao.iter().sum::<f32>() / ao.len().max(1) as f32
        }
    };
    Some(SurfaceReport {
        width: canvas.width,
        height: canvas.height,
        mean_height: sum_h / n,
        min_height: min_h,
        max_height: max_h,
        mean_normal: (mx / n, my / n, mz / n),
        mean_slope: slope_sum / n,
        flat_fraction: flat as f32 / n,
        steep_fraction: steep as f32 / n,
        mean_occlusion,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ramp_canvas(w: u32, h: u32) -> Canvas {
        // Height increases to the right.
        let mut pixels = Vec::new();
        for _y in 0..h {
            for x in 0..w {
                let v = x * 255 / (w - 1).max(1);
                pixels.push(0xff00_0000 | (v << 16) | (v << 8) | v);
            }
        }
        Canvas::from_pixels(w, h, pixels).unwrap()
    }

    #[test]
    fn flat_canvas_has_up_normals() {
        let canvas = Canvas::new(16, 16, 0xff80_8080);
        let map = canvas_normal_map(&canvas, HeightSource::Luma, 2.0, false).unwrap();
        // Flat normal (0,0,1) encodes to ~(128,128,255).
        for &px in &map.pixels {
            assert!(((px >> 16) & 0xff).abs_diff(128) <= 1);
            assert!(((px >> 8) & 0xff).abs_diff(128) <= 1);
            assert_eq!(px & 0xff, 255);
        }
        let report = surface_report(&canvas, HeightSource::Luma, 2.0).unwrap();
        assert!(report.flat_fraction > 0.99);
        assert!(report.mean_slope < 0.01);
        assert!(report.mean_occlusion > 0.99);
    }

    #[test]
    fn ramp_tilts_normal_against_slope() {
        let canvas = ramp_canvas(32, 8);
        let field = height_field(&canvas, HeightSource::Luma, false, 1.0).unwrap();
        let n = normal_at(&field, 32, 8, 16, 4, 4.0).unwrap();
        assert!(n.0 < -0.1, "height rising right tilts normal left: {n:?}");
        assert!(n.1.abs() < 0.01);
        assert!(n.2 > 0.5);
        let len = (n.0 * n.0 + n.1 * n.1 + n.2 * n.2).sqrt();
        assert!((len - 1.0).abs() < 1e-5);
    }

    #[test]
    fn normal_encode_decode_round_trip_and_green_flip() {
        let n = (0.3f32, -0.4f32, 0.866f32);
        let len = (n.0 * n.0 + n.1 * n.1 + n.2 * n.2).sqrt();
        let n = (n.0 / len, n.1 / len, n.2 / len);
        for flip in [false, true] {
            let decoded = decode_normal(encode_normal(n, flip), flip);
            assert!((decoded.0 - n.0).abs() < 0.01);
            assert!((decoded.1 - n.1).abs() < 0.01);
            assert!((decoded.2 - n.2).abs() < 0.01);
        }
        // Decoding with the wrong convention flips Y.
        let wrong = decode_normal(encode_normal(n, false), true);
        assert!((wrong.1 + n.1).abs() < 0.01);
        assert!(decode_normal(0xff80_80ff, false).2 > 0.99);
    }

    #[test]
    fn height_sources_invert_and_gamma() {
        let canvas = Canvas::from_pixels(2, 1, vec![0xffff_0000, 0x0000_00ff]).unwrap();
        let luma = height_field(&canvas, HeightSource::Luma, false, 1.0).unwrap();
        assert!((luma[0] - 0.299).abs() < 0.01);
        assert_eq!(luma[1], 0.0, "transparent has no height");
        let alpha = height_field(&canvas, HeightSource::Alpha, false, 1.0).unwrap();
        assert_eq!(alpha, vec![1.0, 0.0]);
        let inverted = height_field(&canvas, HeightSource::Alpha, true, 1.0).unwrap();
        // Transparent stays 0 even inverted (proof19).
        assert_eq!(inverted, vec![0.0, 0.0]);
        let gamma = height_field(&canvas, HeightSource::Luma, false, 2.0).unwrap();
        assert!(gamma[0] < luma[0]);
    }

    #[test]
    fn relight_responds_to_light_direction() {
        let canvas = ramp_canvas(32, 16);
        let from_right = LightSpec {
            azimuth: 0.0,
            elevation: 0.6,
            specular: 0.0,
            ..LightSpec::default()
        };
        let from_left = LightSpec {
            azimuth: std::f32::consts::PI,
            ..from_right
        };
        let a = relight(&canvas, HeightSource::Luma, 4.0, &from_right).unwrap();
        let b = relight(&canvas, HeightSource::Luma, 4.0, &from_left).unwrap();
        assert_ne!(a.pixels, b.pixels);
        // Slope faces left, so light from the left is brighter
        // at the centre than light from the right.
        let centre = 8 * 32 + 16;
        assert!(((b.pixels[centre] >> 16) & 0xff) > ((a.pixels[centre] >> 16) & 0xff));
        // Alpha preserved.
        assert_eq!(a.pixels[centre] >> 24, 0xff);
    }

    #[test]
    fn ambient_occlusion_darkens_pits() {
        // Flat field with a deep pit in the middle: pit walls
        // occlude the pit floor's neighbours... actually the
        // floor sees high horizons all around.
        let (w, h) = (33u32, 33u32);
        let mut field = vec![1.0f32; (w * h) as usize];
        for y in 14..19 {
            for x in 14..19 {
                field[(y * w + x) as usize] = 0.0;
            }
        }
        let ao = ambient_occlusion(&field, w, h, 8, 1.0).unwrap();
        let pit = ao[(16 * w + 16) as usize];
        let open = ao[0];
        assert!(pit < open - 0.05, "pit {pit} open {open}");
        assert!((0.0..=1.0).contains(&pit));
        // Flat field is fully open.
        let flat = ambient_occlusion(&vec![0.5; 64], 8, 8, 4, 1.0).unwrap();
        assert!(flat.iter().all(|&v| v > 0.999));
    }

    #[test]
    fn curvature_signs() {
        // Single peak: centre convex (>0.5), ring concave.
        let mut field = vec![0.0f32; 25];
        field[12] = 1.0;
        let curv = curvature_field(&field, 5, 5, 0.25).unwrap();
        assert!(curv[12] > 0.5, "convex peak reads bright: {}", curv[12]);
        assert!(curv[11] < 0.5, "concave ring reads dark");
        assert_eq!(curv[0], 0.5, "far field flat");
        let canvas = ramp_canvas(16, 16);
        assert!(curvature_map(&canvas, HeightSource::Luma, 2.0).is_some());
    }

    #[test]
    fn hostile_inputs_refused_or_sanitised() {
        let bad = Canvas {
            width: 4,
            height: 4,
            pixels: vec![0; 2],
        };
        assert!(height_field(&bad, HeightSource::Luma, false, 1.0).is_none());
        assert!(surface_report(&bad, HeightSource::Luma, 1.0).is_none());
        assert!(normal_at(&[0.0; 4], 2, 2, 5, 0, 1.0).is_none());
        assert!(normal_field(&[0.0; 3], 2, 2, 1.0).is_none());
        assert!(height_to_canvas(&[0.0; 3], 2, 2).is_none());
        // NaN field samples / parameters refuse (proof18).
        let nan_field = vec![f32::NAN; 16];
        assert!(normal_map(&nan_field, 4, 4, f32::NAN, false).is_none());
        assert!(ambient_occlusion(&nan_field, 4, 4, 10_000, f32::INFINITY).is_none());
    }

    #[test]
    fn light_direction_is_unit() {
        for azimuth in [0.0, 1.0, -2.0, 100.0] {
            let light = LightSpec {
                azimuth,
                elevation: 0.9,
                ..LightSpec::default()
            };
            let d = light.direction();
            let len = (d.0 * d.0 + d.1 * d.1 + d.2 * d.2).sqrt();
            assert!((len - 1.0).abs() < 1e-5);
            assert!(d.2 > 0.0);
        }
        // Non-finite azimuth is the zero vector (proof19).
        let light = LightSpec {
            azimuth: f32::NAN,
            elevation: 0.9,
            ..LightSpec::default()
        };
        assert_eq!(light.direction(), (0.0, 0.0, 0.0));
    }
}
