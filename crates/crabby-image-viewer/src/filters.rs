//! Filter pipeline and export resizing for Crabby Image Viewer.
//!
//! [`crate::edit::EditStack`] covers crop/rotate/adjustments
//! non-destructively. This module adds the spatial half of an editor:
//!
//! - **Convolution filters**: Gaussian blur (separable, any sigma),
//!   unsharp-mask sharpen, Sobel edge detect, emboss, 3x3 median
//!   (noise reduction that keeps edges), pixelate, posterize, invert.
//! - **Resampling**: nearest, bilinear, Catmull-Rom bicubic, and
//!   area-average (the right choice for big downscales), plus
//!   aspect-preserving fit dimensions.
//! - **Export composition**: [`render_export`] runs edit stack ->
//!   filter -> resize-to-fit -> encode, so an export at "max 2048px"
//!   is one call and previews/exports share the same pixels.
//!
//! All functions are pure over [`Image`] (ARGB u32 pixels) and never
//! mutate the source. Alpha is filtered/resampled like any channel
//! except posterize/invert, which keep alpha untouched.
//!
//! Honest limits: filters are single-pass CPU, no GPU; bicubic can
//! overshoot (clamped); area-average is box sampling, not Lanczos.

use render::Image;

use crate::edit::{EditStack, ExportFormat};

/// A spatial/point filter. Parameters are clamped on apply.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Filter {
    None,
    /// Separable Gaussian, sigma in pixels (0.3..=32).
    GaussianBlur {
        sigma: f32,
    },
    /// Unsharp mask: out = in + amount * (in - blur(in, sigma)).
    Sharpen {
        amount: f32,
        sigma: f32,
    },
    /// Sobel gradient magnitude, grayscale.
    EdgeDetect,
    /// Directional emboss (light from top-left), grayscale +128.
    Emboss,
    /// 3x3 per-channel median (salt-and-pepper removal).
    Median3,
    /// Mosaic blocks of `block` pixels (2..=256), area-averaged.
    Pixelate {
        block: u32,
    },
    /// Quantize each channel to `levels` steps (2..=32).
    Posterize {
        levels: u32,
    },
    Invert,
}

impl Filter {
    pub fn label(self) -> &'static str {
        match self {
            Filter::None => "None",
            Filter::GaussianBlur { .. } => "Gaussian Blur",
            Filter::Sharpen { .. } => "Sharpen",
            Filter::EdgeDetect => "Edge Detect",
            Filter::Emboss => "Emboss",
            Filter::Median3 => "Median (denoise)",
            Filter::Pixelate { .. } => "Pixelate",
            Filter::Posterize { .. } => "Posterize",
            Filter::Invert => "Invert",
        }
    }
    /// Canonical form apply/history compare by: parameters
    /// clamped as apply_filter clamps them, NaN resolved
    /// as apply_filter resolves it, identity Sharpen
    /// folded to None. NaN != NaN recorded endless no-op
    /// history steps.
    pub fn normalized(self) -> Self {
        match self {
            // Identity parameters fold to None like
            // Sharpen amount 0: clamping sigma 0 to 0.3,
            // block 1 to 2, levels 256 to 32 turned an
            // identity choice into a destructive filter.
            Filter::GaussianBlur { sigma } if !sigma.is_nan() && sigma <= 0.0 => Filter::None,
            Filter::Pixelate { block } if block <= 1 => Filter::None,
            Filter::Posterize { levels } if levels >= 256 => Filter::None,
            Filter::GaussianBlur { sigma } => Filter::GaussianBlur {
                sigma: if sigma.is_nan() {
                    1.0
                } else {
                    sigma.clamp(0.3, 32.0)
                },
            },
            Filter::Sharpen { amount, sigma } => {
                if amount.is_nan() || amount <= 0.0 || (!sigma.is_nan() && sigma <= 0.0) {
                    Filter::None
                } else {
                    Filter::Sharpen {
                        amount: amount.clamp(0.0, 4.0),
                        sigma: if sigma.is_nan() {
                            1.0
                        } else {
                            sigma.clamp(0.3, 32.0)
                        },
                    }
                }
            }
            Filter::Pixelate { block } => Filter::Pixelate {
                block: block.clamp(2, 256),
            },
            Filter::Posterize { levels } => Filter::Posterize {
                levels: levels.clamp(2, 32),
            },
            other => other,
        }
    }
    pub fn is_none(&self) -> bool {
        // Semantic, like the edit identity checks: a
        // Sharpen whose amount clamps to 0 renders the
        // identity, so it is not an applied step.
        match self {
            Filter::None => true,
            Filter::Sharpen { amount, sigma } => {
                amount.is_nan() || *amount <= 0.0 || (!sigma.is_nan() && *sigma <= 0.0)
            }
            Filter::GaussianBlur { sigma } => !sigma.is_nan() && *sigma <= 0.0,
            Filter::Pixelate { block } => *block <= 1,
            Filter::Posterize { levels } => *levels >= 256,
            _ => false,
        }
    }
}

fn channels(px: u32) -> [f32; 4] {
    [
        ((px >> 24) & 0xff) as f32,
        ((px >> 16) & 0xff) as f32,
        ((px >> 8) & 0xff) as f32,
        (px & 0xff) as f32,
    ]
}

fn pack(c: [f32; 4]) -> u32 {
    // NaN channels (hostile filter params) pack as 0, never
    // propagate into a silently-black-but-valid-looking image
    // via `NaN as u32` without a decision.
    let q = |v: f32| {
        if v.is_nan() {
            0
        } else {
            (v.clamp(0.0, 255.0).round() as u32) & 0xff
        }
    };
    (q(c[0]) << 24) | (q(c[1]) << 16) | (q(c[2]) << 8) | q(c[3])
}

fn clamp_xy(img: &Image, x: i64, y: i64) -> u32 {
    // i64 bounds: width past i32::MAX cast negative and made
    // `clamp(0, negative)` panic.
    let cx = x.clamp(0, img.width.saturating_sub(1) as i64) as u32;
    let cy = y.clamp(0, img.height.saturating_sub(1) as i64) as u32;
    img.pixel(cx, cy)
}

/// Dimension/pixel-count agreement every filter needs: a
/// mismatched hand-built Image used to panic on index math
/// (Pixelate) or return claimed dims with no pixels (i32
/// loop truncation past 2^31).
fn consistent(img: &Image) -> bool {
    img.width > 0
        && img.height > 0
        && img.pixels.len() as u64 == img.width as u64 * img.height as u64
}

/// 3x3 convolution with edge-clamped sampling. `divisor` 0 = sum of
/// kernel (or 1 when the sum is 0, e.g. edge kernels).
pub fn convolve3(img: &Image, kernel: [[f32; 3]; 3], divisor: f32, bias: f32) -> Image {
    // A non-finite kernel/bias produced a black image
    // reported as a successful filter.
    // Bias is in channel units (emboss uses 128): a
    // finite-but-absurd bias packed as a solid colour
    // reported as a successful filter.
    if !consistent(img)
        || !bias.is_finite()
        || bias.abs() > 1024.0
        || (divisor != 0.0 && !divisor.is_finite())
        || kernel.iter().flatten().any(|v| !v.is_finite())
    {
        return Image::new(0, 0, Vec::new());
    }
    let sum: f32 = kernel.iter().flatten().sum();
    if divisor == 0.0 && !sum.is_finite() {
        // Divisor 0 means the kernel sum, and the sum
        // itself overflowed: no finite weights exist.
        return Image::new(0, 0, Vec::new());
    }
    let div = if divisor != 0.0 && divisor.is_finite() {
        divisor
    } else if sum != 0.0 && sum.is_finite() {
        sum
    } else {
        1.0
    };
    // Finite kernel/divisor can still overflow in the
    // quotient or the accumulation (1e38 / 1e-38): refuse
    // rather than pack an infinite-weight image as a
    // successful filter.
    let weight_sum: f32 = kernel.iter().flatten().map(|v| (v / div).abs()).sum();
    // Finite-but-absurd weights (centre 1e6) packed a
    // solid colour as a successful filter, like the
    // absurd-bias case. Real kernels sum to single digits.
    if !weight_sum.is_finite()
        || weight_sum > 64.0
        || !(bias.abs() + 255.0 * weight_sum).is_finite()
    {
        return Image::new(0, 0, Vec::new());
    }
    let mut out = Vec::with_capacity(img.pixels.len());
    for y in 0..img.height {
        for x in 0..img.width {
            let mut acc = [bias; 4];
            // Alpha is preserved, not convolved: zero-sum kernels
            // (emboss/edge) would otherwise erase it.
            acc[0] = ((img.pixel(x, y) >> 24) & 0xff) as f32;
            for ky in -1..=1i32 {
                for kx in -1..=1i32 {
                    let w = kernel[(ky + 1) as usize][(kx + 1) as usize] / div;
                    let c = channels(clamp_xy(img, x as i64 + kx as i64, y as i64 + ky as i64));
                    for i in 1..4 {
                        acc[i] += c[i] * w;
                    }
                }
            }
            out.push(pack(acc));
        }
    }
    Image::new(img.width, img.height, out)
}

/// Separable Gaussian blur. Radius = ceil(3*sigma), weights
/// normalized; two 1D passes (O(w*h*radius), not radius^2).
pub fn gaussian_blur(img: &Image, sigma: f32) -> Image {
    if !consistent(img) {
        return Image::new(0, 0, Vec::new());
    }
    // Non-positive sigma is identity, as Filter
    // normalization already promises; clamping to 0.3
    // made the direct call destructive.
    if sigma <= 0.0 {
        return img.clone();
    }
    let sigma = if sigma.is_nan() {
        1.0
    } else {
        sigma.clamp(0.3, 32.0)
    };
    let radius = ((sigma * 3.0).ceil() as i32).max(1);
    let mut weights: Vec<f32> = (-radius..=radius)
        .map(|i| (-(i as f32).powi(2) / (2.0 * sigma * sigma)).exp())
        .collect();
    let total: f32 = weights.iter().sum();
    for w in &mut weights {
        *w /= total;
    }
    let pass = |src: &Image, horizontal: bool| -> Image {
        let mut out = Vec::with_capacity(src.pixels.len());
        for y in 0..src.height {
            for x in 0..src.width {
                let mut acc = [0.0f32; 4];
                for (i, w) in weights.iter().enumerate() {
                    let d = i as i32 - radius;
                    let px = if horizontal {
                        clamp_xy(src, x as i64 + d as i64, y as i64)
                    } else {
                        clamp_xy(src, x as i64, y as i64 + d as i64)
                    };
                    let c = channels(px);
                    for ch in 0..4 {
                        acc[ch] += c[ch] * w;
                    }
                }
                out.push(pack(acc));
            }
        }
        Image::new(src.width, src.height, out)
    };
    pass(&pass(img, true), false)
}

fn luma(px: u32) -> f32 {
    let c = channels(px);
    0.299 * c[1] + 0.587 * c[2] + 0.114 * c[3]
}

/// Apply a filter, returning a new image; the source is untouched.
pub fn apply_filter(img: &Image, filter: Filter) -> Image {
    if !consistent(img) {
        return Image::new(0, 0, Vec::new());
    }
    // Identity parameters render the identity, never the
    // clamped destructive filter.
    let filter = if filter.is_none() {
        Filter::None
    } else {
        filter
    };
    match filter {
        Filter::None => Image::new(img.width, img.height, img.pixels.clone()),
        Filter::GaussianBlur { sigma } => gaussian_blur(img, sigma),
        Filter::Sharpen { amount, sigma } => {
            let amount = if amount.is_nan() {
                0.0
            } else {
                amount.clamp(0.0, 4.0)
            };
            let blurred = gaussian_blur(img, sigma);
            let out = img
                .pixels
                .iter()
                .zip(blurred.pixels.iter())
                .map(|(orig, blur)| {
                    let o = channels(*orig);
                    let b = channels(*blur);
                    pack([
                        o[0],
                        o[1] + amount * (o[1] - b[1]),
                        o[2] + amount * (o[2] - b[2]),
                        o[3] + amount * (o[3] - b[3]),
                    ])
                })
                .collect();
            Image::new(img.width, img.height, out)
        }
        Filter::EdgeDetect => {
            let gx = [[-1.0, 0.0, 1.0], [-2.0, 0.0, 2.0], [-1.0, 0.0, 1.0]];
            let gy = [[-1.0, -2.0, -1.0], [0.0, 0.0, 0.0], [1.0, 2.0, 1.0]];
            let mut out = Vec::with_capacity(img.pixels.len());
            for y in 0..img.height {
                for x in 0..img.width {
                    let (mut sx, mut sy) = (0.0f32, 0.0f32);
                    for ky in -1..=1i32 {
                        for kx in -1..=1i32 {
                            let l = luma(clamp_xy(img, x as i64 + kx as i64, y as i64 + ky as i64));
                            sx += l * gx[(ky + 1) as usize][(kx + 1) as usize];
                            sy += l * gy[(ky + 1) as usize][(kx + 1) as usize];
                        }
                    }
                    let mag = (sx * sx + sy * sy).sqrt().clamp(0.0, 255.0);
                    let a = (img.pixel(x, y) >> 24) & 0xff;
                    out.push(pack([a as f32, mag, mag, mag]));
                }
            }
            Image::new(img.width, img.height, out)
        }
        Filter::Emboss => convolve3(
            img,
            [[-2.0, -1.0, 0.0], [-1.0, 0.0, 1.0], [0.0, 1.0, 2.0]],
            1.0,
            128.0,
        ),
        Filter::Median3 => {
            let mut out = Vec::with_capacity(img.pixels.len());
            for y in 0..img.height {
                for x in 0..img.width {
                    let mut per_channel: [[u8; 9]; 4] = [[0; 9]; 4];
                    let mut n = 0;
                    for ky in -1..=1i32 {
                        for kx in -1..=1i32 {
                            let px = clamp_xy(img, x as i64 + kx as i64, y as i64 + ky as i64);
                            for ch in 0..4 {
                                per_channel[ch][n] = ((px >> (24 - 8 * ch)) & 0xff) as u8;
                            }
                            n += 1;
                        }
                    }
                    let mut c = [0.0f32; 4];
                    for ch in 0..4 {
                        per_channel[ch].sort_unstable();
                        c[ch] = per_channel[ch][4] as f32;
                    }
                    out.push(pack(c));
                }
            }
            Image::new(img.width, img.height, out)
        }
        Filter::Pixelate { block } => {
            let block = block.clamp(2, 256);
            let mut out = vec![0u32; img.pixels.len()];
            let mut by = 0;
            while by < img.height {
                let mut bx = 0;
                while bx < img.width {
                    let (x1, y1) = ((bx + block).min(img.width), (by + block).min(img.height));
                    let mut acc = [0.0f32; 4];
                    let mut n = 0.0f32;
                    for y in by..y1 {
                        for x in bx..x1 {
                            let c = channels(img.pixel(x, y));
                            for ch in 0..4 {
                                acc[ch] += c[ch];
                            }
                            n += 1.0;
                        }
                    }
                    let avg = pack([acc[0] / n, acc[1] / n, acc[2] / n, acc[3] / n]);
                    for y in by..y1 {
                        for x in bx..x1 {
                            out[(y as u64 * img.width as u64 + x as u64) as usize] = avg;
                        }
                    }
                    bx += block;
                }
                by += block;
            }
            Image::new(img.width, img.height, out)
        }
        Filter::Posterize { levels } => {
            let levels = levels.clamp(2, 32) as f32;
            let q = |v: f32| (v / 255.0 * (levels - 1.0)).round() / (levels - 1.0) * 255.0;
            let out = img
                .pixels
                .iter()
                .map(|px| {
                    let c = channels(*px);
                    pack([c[0], q(c[1]), q(c[2]), q(c[3])])
                })
                .collect();
            Image::new(img.width, img.height, out)
        }
        Filter::Invert => {
            let out = img
                .pixels
                .iter()
                .map(|px| (px & 0xff00_0000) | (!px & 0x00ff_ffff))
                .collect();
            Image::new(img.width, img.height, out)
        }
    }
}

/// Resampling algorithm for [`resize_image`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resample {
    Nearest,
    Bilinear,
    /// Catmull-Rom bicubic: sharper than bilinear, slight ringing.
    Bicubic,
    /// Box area average: correct for large downscales, soft upscale.
    AreaAverage,
}

impl Resample {
    pub fn label(self) -> &'static str {
        match self {
            Resample::Nearest => "Nearest",
            Resample::Bilinear => "Bilinear",
            Resample::Bicubic => "Bicubic",
            Resample::AreaAverage => "Area Average",
        }
    }
}

/// Aspect-preserving dimensions fitting `w`x`h` inside
/// `max_w`x`max_h`. Never upscales unless `allow_upscale`.
pub fn fit_dims(w: u32, h: u32, max_w: u32, max_h: u32, allow_upscale: bool) -> (u32, u32) {
    if w == 0 || h == 0 || max_w == 0 || max_h == 0 {
        return (0, 0);
    }
    if !allow_upscale && w <= max_w && h <= max_h {
        return (w, h);
    }
    // Exact rational scale: f32 cannot represent dimensions
    // past 2^24, so a 16777217px image fitted into a
    // 16777217px box came back a pixel short. The limiting
    // axis is whichever of max_w/w, max_h/h is smaller;
    // compare by cross-multiplication in u128.
    let round_div =
        |num: u128, den: u128| -> u32 { ((num + den / 2) / den).min(u32::MAX as u128) as u32 };
    if max_w as u128 * h as u128 <= max_h as u128 * w as u128 {
        // Width limits: w' = max_w, h' = h * max_w / w.
        (
            max_w,
            round_div(h as u128 * max_w as u128, w as u128).clamp(1, max_h),
        )
    } else {
        (
            round_div(w as u128 * max_h as u128, h as u128).clamp(1, max_w),
            max_h,
        )
    }
}

fn catmull_rom(t: f32) -> f32 {
    let t = t.abs();
    if t <= 1.0 {
        1.5 * t.powi(3) - 2.5 * t.powi(2) + 1.0
    } else if t < 2.0 {
        -0.5 * t.powi(3) + 2.5 * t.powi(2) - 4.0 * t + 2.0
    } else {
        0.0
    }
}

/// Separable area-average: horizontal pass to
/// (width, src_h), then vertical to (width, height), each
/// 1D box-weighted by fractional coverage. The direct 2D
/// box scan was quadratic under anisotropic resize
/// (100000x1000 -> 1000x100000 scanned 100 source cells
/// per destination pixel: 10^10 iterations inside the
/// pixel caps). Separable work is O(source + intermediate
/// + destination).
fn area_average(img: &Image, width: u32, height: u32) -> Image {
    // Weights for one destination index, computed on demand
    // into a reused buffer: materialising a Vec per
    // destination index made a 1x1 -> 100M x 1 upscale
    // allocate 100M Vec headers before writing a pixel.
    fn axis_weights(src: u32, dst: u32, d: u32, weights: &mut Vec<(u32, f32)>) {
        weights.clear();
        let scale = src as f64 / dst as f64;
        let (f0, f1) = (d as f64 * scale, (d as f64 + 1.0) * scale);
        let mut i = f0.floor() as i64;
        while (i as f64) < f1 {
            let w = ((i as f64 + 1.0).min(f1) - (i as f64).max(f0)).max(0.0);
            if w > 0.0 {
                weights.push((i.clamp(0, src as i64 - 1) as u32, (w / scale) as f32));
            }
            i += 1;
        }
    }
    // Pass order keeps the intermediate within the pixel
    // cap: horizontal-first is width*src_h, vertical-first
    // is src_w*height; one of them is always <= max(source,
    // destination) when both are capped.
    let horiz_first = width as u64 * img.height as u64 <= img.width as u64 * height as u64;
    let (first_w, first_h) = if horiz_first {
        (width, img.height)
    } else {
        (img.width, height)
    };
    let mut weights: Vec<(u32, f32)> = Vec::new();
    let mut mid: Vec<[f32; 4]> = Vec::with_capacity((first_w as u64 * first_h as u64) as usize);
    if horiz_first {
        for y in 0..img.height {
            for dx in 0..width {
                axis_weights(img.width, width, dx, &mut weights);
                let mut acc = [0.0f32; 4];
                for &(x, w) in &weights {
                    let c = channels(img.pixel(x, y));
                    for ch in 0..4 {
                        acc[ch] += c[ch] * w;
                    }
                }
                mid.push(acc);
            }
        }
    } else {
        for dy in 0..height {
            axis_weights(img.height, height, dy, &mut weights);
            for x in 0..img.width {
                let mut acc = [0.0f32; 4];
                for &(y, w) in &weights {
                    let c = channels(img.pixel(x, y));
                    for ch in 0..4 {
                        acc[ch] += c[ch] * w;
                    }
                }
                mid.push(acc);
            }
        }
    }
    let mut out = Vec::with_capacity((width as u64 * height as u64) as usize);
    if horiz_first {
        for dy in 0..height {
            axis_weights(img.height, height, dy, &mut weights);
            for x in 0..width {
                let mut acc = [0.0f32; 4];
                for &(y, w) in &weights {
                    let c = mid[(y as u64 * width as u64 + x as u64) as usize];
                    for ch in 0..4 {
                        acc[ch] += c[ch] * w;
                    }
                }
                out.push(pack(acc));
            }
        }
    } else {
        for y in 0..height {
            for dx in 0..width {
                axis_weights(img.width, width, dx, &mut weights);
                let mut acc = [0.0f32; 4];
                for &(x, w) in &weights {
                    let c = mid[(y as u64 * img.width as u64 + x as u64) as usize];
                    for ch in 0..4 {
                        acc[ch] += c[ch] * w;
                    }
                }
                out.push(pack(acc));
            }
        }
    }
    Image::new(width, height, out)
}

/// Resize to exact dimensions with the chosen resampler.
/// Same-size resize returns an exact copy for every algorithm.
pub fn resize_image(img: &Image, width: u32, height: u32, how: Resample) -> Image {
    // Output pixel cap matching the decoders: width*height as
    // u32 overflowed (panic in debug) for absurd targets, and
    // a mismatched source would panic in pixel().
    if img.width == 0
        || img.height == 0
        || width == 0
        || height == 0
        || width as u64 * height as u64 > 100_000_000
        || img.pixels.len() as u64 != img.width as u64 * img.height as u64
    {
        return Image::new(0, 0, Vec::new());
    }
    if width == img.width && height == img.height {
        return Image::new(width, height, img.pixels.clone());
    }
    if how == Resample::AreaAverage {
        return area_average(img, width, height);
    }
    let sx = img.width as f32 / width as f32;
    let sy = img.height as f32 / height as f32;
    let mut out = Vec::with_capacity((width as u64 * height as u64) as usize);
    for dy in 0..height {
        for dx in 0..width {
            let px = match how {
                Resample::Nearest => {
                    let x = (((dx as f32 + 0.5) * sx) as u32).min(img.width - 1);
                    let y = (((dy as f32 + 0.5) * sy) as u32).min(img.height - 1);
                    img.pixel(x, y)
                }
                Resample::Bilinear => {
                    let fx = (dx as f32 + 0.5) * sx - 0.5;
                    let fy = (dy as f32 + 0.5) * sy - 0.5;
                    let (x0, y0) = (fx.floor() as i32, fy.floor() as i32);
                    let (tx, ty) = (fx - x0 as f32, fy - y0 as f32);
                    let mut acc = [0.0f32; 4];
                    for (ox, oy, w) in [
                        (0, 0, (1.0 - tx) * (1.0 - ty)),
                        (1, 0, tx * (1.0 - ty)),
                        (0, 1, (1.0 - tx) * ty),
                        (1, 1, tx * ty),
                    ] {
                        let c =
                            channels(clamp_xy(img, x0 as i64 + ox as i64, y0 as i64 + oy as i64));
                        for ch in 0..4 {
                            acc[ch] += c[ch] * w;
                        }
                    }
                    pack(acc)
                }
                Resample::Bicubic => {
                    let fx = (dx as f32 + 0.5) * sx - 0.5;
                    let fy = (dy as f32 + 0.5) * sy - 0.5;
                    let (x0, y0) = (fx.floor() as i32, fy.floor() as i32);
                    let mut acc = [0.0f32; 4];
                    for oy in -1..=2i32 {
                        for ox in -1..=2i32 {
                            let w = catmull_rom(fx - (x0 + ox) as f32)
                                * catmull_rom(fy - (y0 + oy) as f32);
                            let c = channels(clamp_xy(
                                img,
                                x0 as i64 + ox as i64,
                                y0 as i64 + oy as i64,
                            ));
                            for ch in 0..4 {
                                acc[ch] += c[ch] * w;
                            }
                        }
                    }
                    pack(acc)
                }
                Resample::AreaAverage => unreachable!("handled above"),
            };
            out.push(px);
        }
    }
    Image::new(width, height, out)
}

/// Full export pipeline: non-destructive edit stack, then filter,
/// then resize to fit `max_dim` on the long edge (never upscaling),
/// then encode. `max_dim` 0 = keep full size. Returns encoded bytes
/// plus the exported dimensions so callers can report honestly.
pub fn render_export(
    stack: &EditStack,
    src: &Image,
    filter: Filter,
    max_dim: u32,
    resample: Resample,
    format: ExportFormat,
) -> (Vec<u8>, u32, u32) {
    render_export_with_quality(
        stack,
        src,
        filter,
        max_dim,
        resample,
        format,
        crate::jpeg_encode::DEFAULT_JPEG_QUALITY,
    )
}

/// [`render_export`] with an explicit JPEG quality (1..=100;
/// ignored by PNG/PPM/BMP).
#[allow(clippy::too_many_arguments)]
pub fn render_export_with_quality(
    stack: &EditStack,
    src: &Image,
    filter: Filter,
    max_dim: u32,
    resample: Resample,
    format: ExportFormat,
    jpeg_quality: u8,
) -> (Vec<u8>, u32, u32) {
    let edited = stack.render(src);
    let filtered = apply_filter(&edited, filter);
    let resized = if max_dim > 0 && (filtered.width > max_dim || filtered.height > max_dim) {
        let (w, h) = fit_dims(filtered.width, filtered.height, max_dim, max_dim, false);
        resize_image(&filtered, w, h, resample)
    } else {
        filtered
    };
    let bytes = format.encode_with_quality(&resized, jpeg_quality);
    // An encoder refusal (e.g. JPEG width > 65535) yields
    // empty bytes; reporting the real dims beside them let
    // callers false-report a successful export.
    if bytes.is_empty() {
        return (bytes, 0, 0);
    }
    (bytes, resized.width, resized.height)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn img(w: u32, h: u32, px: Vec<u32>) -> Image {
        Image::new(w, h, px)
    }
    const BLACK: u32 = 0xff00_0000;
    const WHITE: u32 = 0xffff_ffff;

    #[test]
    fn blur_spreads_impulse_and_preserves_flat() {
        let flat = img(9, 9, vec![0xff80_4020; 81]);
        assert!(apply_filter(&flat, Filter::GaussianBlur { sigma: 2.0 })
            .pixels
            .iter()
            .all(|p| *p == 0xff80_4020));
        let mut px = vec![BLACK; 81];
        px[40] = WHITE;
        let blurred = apply_filter(&img(9, 9, px), Filter::GaussianBlur { sigma: 1.0 });
        let center = blurred.pixel(4, 4) & 0xff;
        let neighbor = blurred.pixel(5, 4) & 0xff;
        let corner = blurred.pixel(0, 0) & 0xff;
        assert!(
            center > neighbor && neighbor > corner,
            "{center} {neighbor} {corner}"
        );
        assert!(center < 255 && corner < 5);
    }

    #[test]
    fn sharpen_increases_edge_contrast() {
        // Vertical step edge: dark left, bright right.
        let mut px = Vec::new();
        for _y in 0..9 {
            for x in 0..9 {
                px.push(if x < 4 { 0xff40_4040 } else { 0xffc0_c0c0 });
            }
        }
        let src = img(9, 9, px);
        let sharp = apply_filter(
            &src,
            Filter::Sharpen {
                amount: 1.5,
                sigma: 1.0,
            },
        );
        // Just left of the edge gets darker, just right gets brighter.
        assert!(sharp.pixel(3, 4) & 0xff < 0x40);
        assert!(sharp.pixel(4, 4) & 0xff > 0xc0);
        // Flat area unchanged.
        assert_eq!(sharp.pixel(0, 4), 0xff40_4040);
    }

    #[test]
    fn edge_detect_and_median_and_posterize() {
        let mut px = Vec::new();
        for _y in 0..9 {
            for x in 0..9 {
                px.push(if x < 4 { BLACK } else { WHITE });
            }
        }
        let edges = apply_filter(&img(9, 9, px), Filter::EdgeDetect);
        assert!(edges.pixel(4, 4) & 0xff > 200, "edge strong");
        assert!(edges.pixel(0, 4) & 0xff < 10, "flat is dark");

        // Median removes a single salt pixel, keeps the field.
        let mut noisy = vec![0xff40_4040; 25];
        noisy[12] = WHITE;
        let med = apply_filter(&img(5, 5, noisy), Filter::Median3);
        assert_eq!(med.pixel(2, 2), 0xff40_4040);

        // Posterize to 2 levels: only 0 or 255 per channel.
        let grad = img(
            4,
            1,
            vec![0xff10_8040, 0xff90_30c0, 0xff00_ff7f, 0xff7e_7e7e],
        );
        let post = apply_filter(&grad, Filter::Posterize { levels: 2 });
        for p in &post.pixels {
            for sh in [16, 8, 0] {
                assert!(matches!((p >> sh) & 0xff, 0 | 255), "{p:#x}");
            }
        }
        assert_eq!(apply_filter(&grad, Filter::Invert).pixel(2, 0), 0xffff_0080);
    }

    #[test]
    fn pixelate_averages_blocks() {
        // 4x4, left half black right half white, block 4 -> one gray.
        let mut px = Vec::new();
        for _y in 0..4 {
            px.extend([BLACK, BLACK, WHITE, WHITE]);
        }
        let out = apply_filter(&img(4, 4, px), Filter::Pixelate { block: 4 });
        assert!(out.pixels.iter().all(|p| (p & 0xff).abs_diff(128) <= 1));
        // Emboss of a flat field is mid-gray.
        let flat = img(5, 5, vec![0xff60_6060; 25]);
        let emb = apply_filter(&flat, Filter::Emboss);
        assert!((emb.pixel(2, 2) & 0xff).abs_diff(128) <= 2);
        assert_eq!(emb.pixel(2, 2) >> 24, 0xff, "alpha preserved");
    }

    #[test]
    fn resize_algorithms_and_fit_dims() {
        assert_eq!(fit_dims(4000, 3000, 2048, 2048, false), (2048, 1536));
        assert_eq!(fit_dims(800, 600, 2048, 2048, false), (800, 600));
        assert_eq!(fit_dims(800, 600, 1600, 1600, true), (1600, 1200));
        assert_eq!(fit_dims(0, 600, 100, 100, false), (0, 0));

        // 2x2 -> 1x1 area average is the mean; nearest picks a corner.
        let src = img(2, 2, vec![BLACK, WHITE, WHITE, BLACK]);
        let avg = resize_image(&src, 1, 1, Resample::AreaAverage);
        assert!((avg.pixel(0, 0) & 0xff).abs_diff(128) <= 1);
        // Same-size is identity for every algorithm.
        for how in [
            Resample::Nearest,
            Resample::Bilinear,
            Resample::Bicubic,
            Resample::AreaAverage,
        ] {
            assert_eq!(resize_image(&src, 2, 2, how).pixels, src.pixels);
        }
        // Bilinear/bicubic upscale of a gradient stays monotonic.
        let grad = img(4, 1, vec![BLACK, 0xff55_5555, 0xffaa_aaaa, WHITE]);
        for how in [Resample::Bilinear, Resample::Bicubic] {
            let up = resize_image(&grad, 16, 1, how);
            let vals: Vec<u32> = up.pixels.iter().map(|p| p & 0xff).collect();
            assert!(
                vals.windows(2).all(|w| w[1] + 2 >= w[0]),
                "{how:?} {vals:?}"
            );
            assert!(vals[0] < 40 && vals[15] > 215);
        }
        // Downscale keeps dimensions exact.
        let big = img(64, 48, vec![0xff30_6090; 64 * 48]);
        let small = resize_image(&big, 16, 12, Resample::AreaAverage);
        assert_eq!((small.width, small.height), (16, 12));
        assert!(small.pixels.iter().all(|p| *p == 0xff30_6090));
    }

    #[test]
    fn export_pipeline_composes_stack_filter_resize() {
        let src = crate::synthetic_photo(1, 200, 100);
        let mut stack = EditStack::default();
        stack.quarter_turns = 1; // now 100x200
        let (bytes, w, h) = render_export(
            &stack,
            &src,
            Filter::Sharpen {
                amount: 0.8,
                sigma: 1.0,
            },
            50,
            Resample::AreaAverage,
            ExportFormat::Ppm,
        );
        assert_eq!((w, h), (25, 50));
        assert!(bytes.starts_with(b"P6"), "PPM magic");
        // Source untouched by the whole pipeline.
        assert_eq!((src.width, src.height), (200, 100));
        // max_dim 0 keeps full edited size.
        let (_b, w2, h2) = render_export(
            &EditStack::default(),
            &src,
            Filter::None,
            0,
            Resample::Bilinear,
            ExportFormat::Bmp,
        );
        assert_eq!((w2, h2), (200, 100));
        // JPEG through the same pipeline at an explicit quality.
        let (jpg, w3, h3) = render_export_with_quality(
            &EditStack::default(),
            &src,
            Filter::None,
            100,
            Resample::Bilinear,
            ExportFormat::Jpeg,
            85,
        );
        assert_eq!((w3, h3), (100, 50));
        assert!(jpg.starts_with(&[0xff, 0xd8]) && jpg.ends_with(&[0xff, 0xd9]));
        let back = render::decode_image(&jpg).unwrap();
        assert_eq!((back.width, back.height), (100, 50));
    }
}
