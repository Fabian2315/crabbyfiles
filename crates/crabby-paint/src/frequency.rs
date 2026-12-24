//! Frequency-domain depth (Paint Leap-10).
//!
//! Every earlier filter works in the spatial domain
//! (convolution kernels, bilateral, morphology, pyramids).
//! The other classic half of image processing — the Fourier
//! domain — was missing entirely: no spectrum view, no
//! ideal/Butterworth frequency filtering, no way to find and
//! notch out periodic interference (screen-door patterns,
//! halftone moiré, scanner stripes). This module adds it
//! with a dependency-free radix-2 FFT:
//!
//! - **FFT core** ([`fft_1d`], [`Spectrum`]): iterative
//!   Cooley-Tukey over `f64`, zero-padded to powers of two,
//!   with magnitude/phase access and exact inverse
//!   reconstruction ([`Spectrum::inverse_field`]).
//! - **Spectrum view** ([`spectrum_canvas`]): log-magnitude,
//!   DC-centred (fftshift) grayscale — the diagnostic image
//!   every frequency tool shows.
//! - **Band filtering** ([`frequency_filter`]): low-pass,
//!   high-pass, band-pass and band-stop with Butterworth
//!   rolloff (order controls ringing), applied per channel
//!   with alpha preserved.
//! - **Periodic-noise removal**: [`detect_spectral_peaks`]
//!   finds the strongest off-centre magnitude peaks and
//!   [`notch_filter`] suppresses discs around them (and
//!   their conjugate mirrors), which removes regular
//!   patterns while leaving the picture largely intact.
//! - **Report** ([`spectrum_report`]): DC fraction, radial
//!   band energies, orientation energies, spectral centroid
//!   and entropy — a read-only summary for agent verbs,
//!   computed on a bounded downsample for large canvases.
//!
//! Honest limits: the FFT treats the image as periodic, so
//! strong edge discontinuities ring under sharp filtering
//! (Butterworth order 1-2 minimises it); sizes pad to the
//! next power of two per axis and are capped, so very large
//! canvases are refused for filtering (the report
//! downsamples instead). Hostile-input rules: inconsistent
//! canvases refused, parameters sanitised, no panics or
//! unwraps on caller data.

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

/// Largest padded FFT side.
pub const MAX_FFT_SIDE: usize = 1024;
/// Largest padded FFT pixel count.
pub const MAX_FFT_PIXELS: usize = 1_048_576;
/// Most spectral peaks reported / notched at once.
pub const MAX_SPECTRAL_PEAKS: usize = 64;

fn sane(v: f32, lo: f32, hi: f32, fallback: f32) -> f32 {
    if v.is_finite() {
        v.clamp(lo, hi)
    } else {
        fallback
    }
}

fn canvas_ok(canvas: &Canvas) -> bool {
    is_consistent_canvas(canvas)
        && canvas.width as usize <= MAX_FFT_SIDE
        && canvas.height as usize <= MAX_FFT_SIDE
        && next_pow2(canvas.width as usize) * next_pow2(canvas.height as usize) <= MAX_FFT_PIXELS
        && next_pow2(canvas.width as usize) <= MAX_FFT_SIDE
        && next_pow2(canvas.height as usize) <= MAX_FFT_SIDE
}

/// Smallest power of two >= `n`. `0` for `n == 0` or
/// `n` past [`MAX_FFT_SIDE`]: a capped answer claimed a
/// 2048-wide field fit a 1024 FFT (proof20).
pub fn next_pow2(n: usize) -> usize {
    if n == 0 || n > MAX_FFT_SIDE {
        return 0;
    }
    let mut p = 1usize;
    while p < n {
        p <<= 1;
    }
    p
}

/// In-place iterative radix-2 FFT over interleaved complex
/// samples `(re, im)`. Length must be a power of two;
/// anything else is left untouched and returns `false`.
/// `inverse` flips the sign and scales by `1/n`, so
/// `fft_1d` then inverse round-trips exactly (to float
/// precision).
pub fn fft_1d(data: &mut [(f64, f64)], inverse: bool) -> bool {
    let n = data.len();
    if n == 0 || !n.is_power_of_two() || n > MAX_FFT_SIDE * MAX_FFT_SIDE {
        return false;
    }
    if data
        .iter()
        .any(|(re, im)| !re.is_finite() || !im.is_finite())
    {
        return false; // refused untouched, not smeared
    }
    if n == 1 {
        return true; // identity (and inverse scale is 1)
    }
    // Compute on a copy and commit only a finite result:
    // huge finite inputs overflowed the butterflies and
    // returned true with inf/NaN bins (proof16).
    let mut work = data.to_vec();
    let original = data;
    let data = &mut work[..];
    // Bit-reversal permutation.
    let bits = n.trailing_zeros();
    for i in 0..n {
        let j = (i as u32).reverse_bits() >> (32 - bits);
        let j = j as usize;
        if j > i {
            data.swap(i, j);
        }
    }
    let sign = if inverse { 1.0 } else { -1.0 };
    let mut len = 2usize;
    while len <= n {
        let angle = sign * std::f64::consts::TAU / len as f64;
        let wlen = (angle.cos(), angle.sin());
        for chunk in data.chunks_exact_mut(len) {
            let half = len / 2;
            let mut w = (1.0f64, 0.0f64);
            for k in 0..half {
                let (ur, ui) = chunk[k];
                let (vr, vi) = chunk[k + half];
                let tr = vr * w.0 - vi * w.1;
                let ti = vr * w.1 + vi * w.0;
                chunk[k] = (ur + tr, ui + ti);
                chunk[k + half] = (ur - tr, ui - ti);
                w = (w.0 * wlen.0 - w.1 * wlen.1, w.0 * wlen.1 + w.1 * wlen.0);
            }
        }
        len <<= 1;
    }
    if inverse {
        let scale = 1.0 / n as f64;
        for sample in data.iter_mut() {
            sample.0 *= scale;
            sample.1 *= scale;
        }
    }
    if data
        .iter()
        .any(|(re, im)| !re.is_finite() || !im.is_finite())
    {
        return false;
    }
    original.copy_from_slice(data);
    true
}

/// A 2D spectrum: complex bins, row-major, DC at `(0, 0)`
/// (unshifted layout, as the FFT produces). `width`/`height`
/// are the padded sizes; `source_width`/`source_height` the
/// original field size for cropping after an inverse.
#[derive(Clone, Debug, PartialEq)]
pub struct Spectrum {
    pub width: usize,
    pub height: usize,
    pub source_width: usize,
    pub source_height: usize,
    pub bins: Vec<(f64, f64)>,
}

impl Spectrum {
    fn consistent(&self) -> bool {
        self.width >= 1
            && self.height >= 1
            && self.width.is_power_of_two()
            && self.height.is_power_of_two()
            && self.width <= MAX_FFT_SIDE
            && self.height <= MAX_FFT_SIDE
            && self.bins.len() == self.width * self.height
            && self.source_width >= 1
            && self.source_height >= 1
            && self.source_width <= self.width
            && self.source_height <= self.height
            && self
                .bins
                .iter()
                .all(|(re, im)| re.is_finite() && im.is_finite())
    }

    /// Magnitude of one bin (0 out of range).
    pub fn magnitude(&self, x: usize, y: usize) -> f64 {
        if x >= self.width || y >= self.height {
            return 0.0;
        }
        let Some(&(re, im)) = y
            .checked_mul(self.width)
            .and_then(|row| row.checked_add(x))
            .and_then(|i| self.bins.get(i))
        else {
            return 0.0;
        };
        if re.is_finite() && im.is_finite() {
            re.hypot(im)
        } else {
            0.0 // forged bin: no magnitude (proof25)
        }
    }

    /// Phase of one bin in radians (0 out of range).
    pub fn phase(&self, x: usize, y: usize) -> f64 {
        if x >= self.width || y >= self.height {
            return 0.0;
        }
        let Some(&(re, im)) = y
            .checked_mul(self.width)
            .and_then(|row| row.checked_add(x))
            .and_then(|i| self.bins.get(i))
        else {
            return 0.0;
        };
        if re.is_finite() && im.is_finite() {
            im.atan2(re)
        } else {
            0.0
        }
    }

    /// Signed frequency of a bin index along an axis, in
    /// cycles per pixel (`-0.5..=0.5`). An index outside
    /// the axis (or a zero size) is NaN, not a frequency
    /// past Nyquist (proof25).
    pub fn bin_frequency(index: usize, size: usize) -> f64 {
        if size == 0 || index >= size {
            return f64::NAN;
        }
        let signed = if index <= size / 2 {
            index as f64
        } else {
            index as f64 - size as f64
        };
        signed / size as f64
    }

    /// Inverse FFT back to a real field cropped to the
    /// source size. Unmodified spectra round-trip.
    pub fn inverse_field(&self) -> Option<Vec<f32>> {
        if !self.consistent() {
            return None;
        }
        let mut data = self.bins.clone();
        fft_2d(&mut data, self.width, self.height, true);
        let mut out = Vec::with_capacity(self.source_width * self.source_height);
        for y in 0..self.source_height {
            for x in 0..self.source_width {
                let v = data[y * self.width + x].0;
                // Past f32 range the cast is inf: refuse
                // rather than report an infinite field.
                if !v.is_finite() || v.abs() > f32::MAX as f64 {
                    return None;
                }
                out.push(v as f32);
            }
        }
        Some(out)
    }
}

fn fft_2d(data: &mut [(f64, f64)], width: usize, height: usize, inverse: bool) {
    // Rows, then columns (separable transform).
    for y in 0..height {
        fft_1d(&mut data[y * width..(y + 1) * width], inverse);
    }
    let mut column = vec![(0.0, 0.0); height];
    for x in 0..width {
        for y in 0..height {
            column[y] = data[y * width + x];
        }
        fft_1d(&mut column, inverse);
        for y in 0..height {
            data[y * width + x] = column[y];
        }
    }
}

/// Forward spectrum of a real field (`width`x`height`,
/// zero-padded to powers of two). Non-finite samples count
/// as 0. `None` on hostile geometry.
pub fn spectrum_of_field(field: &[f32], width: u32, height: u32) -> Option<Spectrum> {
    if width == 0 || height == 0 || field.len() as u64 != width as u64 * height as u64 {
        return None;
    }
    let pw = next_pow2(width as usize);
    let ph = next_pow2(height as usize);
    if pw > MAX_FFT_SIDE || ph > MAX_FFT_SIDE || pw * ph > MAX_FFT_PIXELS {
        return None;
    }
    // next_pow2 caps at MAX_FFT_SIDE; a source wider than
    // that would silently crop, so refuse instead.
    if width as usize > pw || height as usize > ph {
        return None;
    }
    let mut bins = vec![(0.0, 0.0); pw * ph];
    for y in 0..height as usize {
        for x in 0..width as usize {
            let v = field[y * width as usize + x];
            bins[y * pw + x] = (if v.is_finite() { v as f64 } else { 0.0 }, 0.0);
        }
    }
    fft_2d(&mut bins, pw, ph, false);
    Some(Spectrum {
        width: pw,
        height: ph,
        source_width: width as usize,
        source_height: height as usize,
        bins,
    })
}

fn luma(px: u32) -> f32 {
    let a = ((px >> 24) & 0xff) as f32 / 255.0;
    let r = ((px >> 16) & 0xff) as f32;
    let g = ((px >> 8) & 0xff) as f32;
    let b = (px & 0xff) as f32;
    (0.299 * r + 0.587 * g + 0.114 * b) * a / 255.0
}

/// Forward spectrum of a canvas's luma.
pub fn spectrum_of_canvas(canvas: &Canvas) -> Option<Spectrum> {
    if !canvas_ok(canvas) {
        return None;
    }
    let field: Vec<f32> = canvas.pixels.iter().map(|&px| luma(px)).collect();
    spectrum_of_field(&field, canvas.width, canvas.height)
}

/// Log-magnitude spectrum view: DC centred, normalised so
/// the strongest bin is white. The classic diagnostic.
pub fn spectrum_canvas(spectrum: &Spectrum) -> Option<Canvas> {
    if !spectrum.consistent() {
        return None;
    }
    let mut logs = Vec::with_capacity(spectrum.bins.len());
    let mut max_log = 0.0f64;
    for &(re, im) in &spectrum.bins {
        // hypot: re*re overflowed for huge finite bins and
        // the strongest bin rendered black (proof25).
        let v = (1.0 + re.hypot(im)).ln();
        max_log = max_log.max(v);
        logs.push(v);
    }
    let (w, h) = (spectrum.width, spectrum.height);
    let mut pixels = vec![0u32; w * h];
    for y in 0..h {
        for x in 0..w {
            // fftshift: DC moves to the centre.
            let sx = (x + w / 2) % w;
            let sy = (y + h / 2) % h;
            let t = if max_log > 1e-12 {
                logs[sy * w + sx] / max_log
            } else {
                0.0
            };
            let v = (t.clamp(0.0, 1.0) * 255.0).round() as u32;
            pixels[y * w + x] = 0xff00_0000 | (v << 16) | (v << 8) | v;
        }
    }
    Canvas::from_pixels(w as u32, h as u32, pixels)
}

/// Frequency band shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BandKind {
    LowPass,
    HighPass,
    BandPass,
    BandStop,
}

/// Butterworth band-filter parameters. Cutoffs are in units
/// of Nyquist (0.5 cycles/pixel = 1.0). Out-of-range specs
/// refuse (never sanitised into a different filter).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BandSpec {
    pub kind: BandKind,
    /// Low cutoff (HighPass/BandPass/BandStop edge).
    pub low_cutoff: f32,
    /// High cutoff (LowPass/BandPass/BandStop edge).
    pub high_cutoff: f32,
    /// Butterworth order 1..=8 (higher = sharper, more ring).
    pub order: u32,
    /// Keep the DC bin (mean brightness) even for high-pass.
    pub keep_dc: bool,
}

impl BandSpec {
    pub fn low_pass(cutoff: f32) -> Self {
        Self {
            kind: BandKind::LowPass,
            low_cutoff: 0.0,
            high_cutoff: cutoff,
            order: 2,
            keep_dc: true,
        }
    }

    pub fn high_pass(cutoff: f32) -> Self {
        Self {
            kind: BandKind::HighPass,
            low_cutoff: cutoff,
            high_cutoff: 1.0,
            order: 2,
            keep_dc: false,
        }
    }

    fn valid(&self) -> bool {
        if !(1..=8).contains(&self.order)
            || !(0.0..=2.0).contains(&self.low_cutoff)
            || !(0.0..=2.0).contains(&self.high_cutoff)
        {
            return false;
        }
        match self.kind {
            // The unused cutoff is pinned by the
            // constructors; a forged value there is a spec
            // that does not describe its filter (proof25).
            BandKind::LowPass => self.low_cutoff == 0.0 && self.high_cutoff >= 0.001,
            BandKind::HighPass => self.high_cutoff == 1.0 && self.low_cutoff >= 0.001,
            BandKind::BandPass | BandKind::BandStop => {
                self.low_cutoff >= 0.001 && self.low_cutoff < self.high_cutoff
            }
        }
    }

    /// Transfer value `0..1` at normalised radius `r`
    /// (1.0 = Nyquist along an axis). An invalid spec or
    /// radius transfers nothing (0), never the DC value.
    pub fn transfer(&self, r: f32) -> f32 {
        if !self.valid() || !r.is_finite() || r < 0.0 {
            return 0.0;
        }
        let spec = self;
        let butter_low = |cutoff: f32| -> f32 {
            if r <= 1e-9 {
                return 1.0;
            }
            1.0 / (1.0 + (r / cutoff).powi(2 * spec.order as i32))
        };
        let butter_high = |cutoff: f32| -> f32 {
            if r <= 1e-9 {
                return 0.0;
            }
            1.0 / (1.0 + (cutoff / r).powi(2 * spec.order as i32))
        };
        match spec.kind {
            BandKind::LowPass => butter_low(spec.high_cutoff),
            BandKind::HighPass => butter_high(spec.low_cutoff),
            BandKind::BandPass => butter_high(spec.low_cutoff) * butter_low(spec.high_cutoff),
            BandKind::BandStop => 1.0 - butter_high(spec.low_cutoff) * butter_low(spec.high_cutoff),
        }
    }
}

fn filter_field(field: &[f32], width: u32, height: u32, spec: &BandSpec) -> Option<Vec<f32>> {
    if !spec.valid() {
        return None;
    }
    let mut spectrum = spectrum_of_field(field, width, height)?;
    for y in 0..spectrum.height {
        let fy = Spectrum::bin_frequency(y, spectrum.height);
        for x in 0..spectrum.width {
            let fx = Spectrum::bin_frequency(x, spectrum.width);
            let r = ((fx * fx + fy * fy).sqrt() / 0.5) as f32;
            let mut t = spec.transfer(r) as f64;
            if x == 0 && y == 0 && spec.keep_dc {
                t = 1.0;
            }
            let bin = &mut spectrum.bins[y * spectrum.width + x];
            bin.0 *= t;
            bin.1 *= t;
        }
    }
    spectrum.inverse_field()
}

/// Apply a Butterworth band filter to a canvas (per RGB
/// channel; alpha preserved). High-pass without `keep_dc`
/// centres on black, so detail extraction usually sets
/// `keep_dc` or adds the result over a mid-grey.
pub fn frequency_filter(canvas: &Canvas, spec: &BandSpec) -> Option<Canvas> {
    if !canvas_ok(canvas) || !spec.valid() {
        return None;
    }
    let mut channels: [Vec<f32>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for (i, shift) in [16u32, 8, 0].iter().enumerate() {
        // Premultiplied by alpha: alpha-0 stored RGB
        // must not enter the spectrum and tint visible
        // neighbours (proof round 7).
        let field: Vec<f32> = canvas
            .pixels
            .iter()
            .map(|px| ((px >> shift) & 0xff) as f32 / 255.0 * ((px >> 24) as f32 / 255.0))
            .collect();
        channels[i] = filter_field(&field, canvas.width, canvas.height, spec)?;
    }
    let mut pixels = Vec::with_capacity(canvas.pixels.len());
    for i in 0..canvas.pixels.len() {
        // Un-premultiply; alpha-0 outputs canonical.
        let alpha = (canvas.pixels[i] >> 24) as f32 / 255.0;
        if alpha == 0.0 {
            pixels.push(0);
            continue;
        }
        let chan = |c: usize| -> u32 {
            (sane(channels[c][i] / alpha, 0.0, 1.0, 0.0) * 255.0).round() as u32
        };
        pixels.push((canvas.pixels[i] & 0xff00_0000) | (chan(0) << 16) | (chan(1) << 8) | chan(2));
    }
    Canvas::from_pixels(canvas.width, canvas.height, pixels)
}

/// One strong spectral peak (periodic-pattern candidate).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SpectralPeak {
    /// Bin coordinates in the unshifted spectrum.
    pub x: usize,
    pub y: usize,
    /// Signed frequencies, cycles per pixel.
    pub fx: f64,
    pub fy: f64,
    pub magnitude: f64,
    /// Period in pixels along the frequency direction
    /// (`1 / |f|`; infinite at DC, which is never reported).
    pub period_px: f64,
}

/// Find the strongest magnitude peaks away from DC (radius
/// at least `min_radius` bins), suppressing neighbours
/// within `suppress_radius` bins and conjugate mirrors, so
/// each periodic pattern appears once. At most
/// [`MAX_SPECTRAL_PEAKS`], strongest first.
pub fn detect_spectral_peaks(
    spectrum: &Spectrum,
    max_peaks: usize,
    min_radius: f32,
) -> Vec<SpectralPeak> {
    if !spectrum.consistent() {
        return Vec::new();
    }
    // Refuse, never clamp/sanitise (proof16): max_peaks 0
    // returned a peak nobody asked for.
    if max_peaks == 0
        || max_peaks > MAX_SPECTRAL_PEAKS
        || !min_radius.is_finite()
        || !(1.0..=512.0).contains(&min_radius)
    {
        return Vec::new();
    }
    let min_radius = min_radius as f64;
    let (w, h) = (spectrum.width, spectrum.height);
    let mut candidates: Vec<(f64, usize, usize)> = Vec::new();
    for y in 0..h {
        for x in 0..w {
            let fx = Spectrum::bin_frequency(x, w) * w as f64;
            let fy = Spectrum::bin_frequency(y, h) * h as f64;
            if (fx * fx + fy * fy).sqrt() < min_radius {
                continue;
            }
            candidates.push((spectrum.magnitude(x, y), x, y));
        }
    }
    candidates.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    let suppress = 3.0f64;
    let mut peaks: Vec<SpectralPeak> = Vec::new();
    for (magnitude, x, y) in candidates {
        if peaks.len() >= max_peaks {
            break;
        }
        if magnitude <= 1e-12 {
            break;
        }
        let fx = Spectrum::bin_frequency(x, w);
        let fy = Spectrum::bin_frequency(y, h);
        // Suppress near-duplicates and the conjugate mirror
        // (-fx, -fy), which carries the same pattern.
        let duplicate = peaks.iter().any(|p: &SpectralPeak| {
            let d1 = ((p.fx - fx) * w as f64).powi(2) + ((p.fy - fy) * h as f64).powi(2);
            let d2 = ((p.fx + fx) * w as f64).powi(2) + ((p.fy + fy) * h as f64).powi(2);
            d1.sqrt() < suppress || d2.sqrt() < suppress
        });
        if duplicate {
            continue;
        }
        let freq = (fx * fx + fy * fy).sqrt();
        peaks.push(SpectralPeak {
            x,
            y,
            fx,
            fy,
            magnitude,
            period_px: if freq > 1e-12 {
                1.0 / freq
            } else {
                f64::INFINITY
            },
        });
    }
    peaks
}

/// Notch-filter a canvas: suppress discs of `radius` bins
/// around each peak frequency (and its conjugate) in every
/// channel. The periodic-noise removal operation.
pub fn notch_filter(canvas: &Canvas, peaks: &[SpectralPeak], radius: f32) -> Option<Canvas> {
    if !canvas_ok(canvas) {
        return None;
    }
    // Refuse, never sanitise/drop (proof16): a forged
    // non-finite peak notched nothing yet reported a
    // cleaned canvas; peaks past the cap were dropped.
    if !radius.is_finite() || !(0.5..=64.0).contains(&radius) {
        return None;
    }
    if peaks.is_empty() || peaks.len() > MAX_SPECTRAL_PEAKS {
        return None;
    }
    if peaks.iter().any(|p| {
        // Peak metadata must agree with itself (proof25):
        // DC is never reported, magnitude is positive, and
        // period_px is 1/|f| as detect_spectral_peaks emits.
        let freq = p.fx.hypot(p.fy);
        !p.fx.is_finite()
            || !p.fy.is_finite()
            || p.fx.abs() > 0.5
            || p.fy.abs() > 0.5
            || freq <= 1e-12
            || !p.magnitude.is_finite()
            || p.magnitude <= 0.0
            || !p.period_px.is_finite()
            || p.period_px <= 0.0
            || (p.period_px * freq - 1.0).abs() > 0.01
    }) {
        return None;
    }
    let radius = radius as f64;
    let peaks: Vec<&SpectralPeak> = peaks.iter().collect();
    let mut channels: [Vec<f32>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for (i, shift) in [16u32, 8, 0].iter().enumerate() {
        // Premultiplied by alpha: alpha-0 stored RGB
        // must not enter the spectrum and tint visible
        // neighbours (proof round 7).
        let field: Vec<f32> = canvas
            .pixels
            .iter()
            .map(|px| ((px >> shift) & 0xff) as f32 / 255.0 * ((px >> 24) as f32 / 255.0))
            .collect();
        let mut spectrum = spectrum_of_field(&field, canvas.width, canvas.height)?;
        let (w, h) = (spectrum.width, spectrum.height);
        for y in 0..h {
            let fy = Spectrum::bin_frequency(y, h);
            for x in 0..w {
                if x == 0 && y == 0 {
                    continue; // never notch DC
                }
                let fx = Spectrum::bin_frequency(x, w);
                for peak in &peaks {
                    let d1 = (((fx - peak.fx) * w as f64).powi(2)
                        + ((fy - peak.fy) * h as f64).powi(2))
                    .sqrt();
                    let d2 = (((fx + peak.fx) * w as f64).powi(2)
                        + ((fy + peak.fy) * h as f64).powi(2))
                    .sqrt();
                    let d = d1.min(d2);
                    if d < radius {
                        // Smooth (cosine) notch edge.
                        let t = 0.5 - 0.5 * (std::f64::consts::PI * d / radius).cos();
                        let bin = &mut spectrum.bins[y * w + x];
                        bin.0 *= t;
                        bin.1 *= t;
                    }
                }
            }
        }
        channels[i] = spectrum.inverse_field()?;
    }
    let mut pixels = Vec::with_capacity(canvas.pixels.len());
    for i in 0..canvas.pixels.len() {
        // Un-premultiply; alpha-0 outputs canonical.
        let alpha = (canvas.pixels[i] >> 24) as f32 / 255.0;
        if alpha == 0.0 {
            pixels.push(0);
            continue;
        }
        let chan = |c: usize| -> u32 {
            (sane(channels[c][i] / alpha, 0.0, 1.0, 0.0) * 255.0).round() as u32
        };
        pixels.push((canvas.pixels[i] & 0xff00_0000) | (chan(0) << 16) | (chan(1) << 8) | chan(2));
    }
    Canvas::from_pixels(canvas.width, canvas.height, pixels)
}

/// Read-only spectral summary (no pixel disclosure).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SpectrumReport {
    pub width: u32,
    pub height: u32,
    /// Fraction of energy at DC (mean brightness dominance).
    pub dc_fraction: f64,
    /// Energy fractions in radial bands (of Nyquist):
    /// low `< 0.1`, mid `0.1..0.4`, high `> 0.4`.
    pub low_fraction: f64,
    pub mid_fraction: f64,
    pub high_fraction: f64,
    /// Energy-weighted mean normalised radius.
    pub centroid_radius: f64,
    /// Spectral entropy (bits over bins, DC excluded):
    /// low = strongly periodic/structured, high = noise-like.
    pub entropy_bits: f64,
    /// Strongest off-centre peak period in pixels, if any.
    pub dominant_period_px: Option<f64>,
    /// Downsample factor used (1 = full resolution).
    pub downsample: u32,
}

/// Summarise a canvas's spectrum. Large canvases are
/// box-downsampled (factor reported) so the report always
/// succeeds on a consistent canvas.
pub fn spectrum_report(canvas: &Canvas) -> Option<SpectrumReport> {
    if !is_consistent_canvas(canvas) {
        return None;
    }
    // Downsample by powers of two until the FFT fits.
    let mut factor = 1u32;
    while factor < 64 {
        let w = canvas.width.div_ceil(factor);
        let h = canvas.height.div_ceil(factor);
        if next_pow2(w as usize) <= MAX_FFT_SIDE
            && next_pow2(h as usize) <= MAX_FFT_SIDE
            && next_pow2(w as usize) * next_pow2(h as usize) <= MAX_FFT_PIXELS
            && w as usize <= next_pow2(w as usize)
        {
            break;
        }
        factor *= 2;
    }
    let w = canvas.width.div_ceil(factor);
    let h = canvas.height.div_ceil(factor);
    let mut field = vec![0.0f32; (w * h) as usize];
    let mut counts = vec![0u32; (w * h) as usize];
    for y in 0..canvas.height {
        for x in 0..canvas.width {
            let i = ((y / factor) * w + (x / factor)) as usize;
            field[i] += luma(canvas.pixels[(y * canvas.width + x) as usize]);
            counts[i] += 1;
        }
    }
    for i in 0..field.len() {
        if counts[i] > 0 {
            field[i] /= counts[i] as f32;
        }
    }
    let spectrum = spectrum_of_field(&field, w, h)?;
    let (mut total, mut dc, mut low, mut mid, mut high, mut weighted_r) =
        (0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let mut energies: Vec<f64> = Vec::with_capacity(spectrum.bins.len());
    for y in 0..spectrum.height {
        let fy = Spectrum::bin_frequency(y, spectrum.height);
        for x in 0..spectrum.width {
            let fx = Spectrum::bin_frequency(x, spectrum.width);
            let mag = spectrum.magnitude(x, y);
            let energy = mag * mag;
            energies.push(energy);
            total += energy;
            if x == 0 && y == 0 {
                dc = energy;
                continue;
            }
            let r = (fx * fx + fy * fy).sqrt() / 0.5;
            weighted_r += energy * r;
            if r < 0.1 {
                low += energy;
            } else if r < 0.4 {
                mid += energy;
            } else {
                high += energy;
            }
        }
    }
    let non_dc = (total - dc).max(1e-30);
    let mut entropy = 0.0f64;
    for (i, &energy) in energies.iter().enumerate() {
        if i == 0 || energy <= 0.0 {
            continue;
        }
        let p = energy / non_dc;
        entropy -= p * p.log2();
    }
    let peaks = detect_spectral_peaks(&spectrum, 1, 4.0);
    Some(SpectrumReport {
        width: canvas.width,
        height: canvas.height,
        dc_fraction: if total > 0.0 { dc / total } else { 0.0 },
        low_fraction: low / non_dc,
        mid_fraction: mid / non_dc,
        high_fraction: high / non_dc,
        centroid_radius: weighted_r / non_dc,
        entropy_bits: entropy,
        dominant_period_px: peaks.first().map(|p| p.period_px * factor as f64),
        downsample: factor,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sine_canvas(w: u32, h: u32, period: f32) -> Canvas {
        let mut pixels = Vec::new();
        for _y in 0..h {
            for x in 0..w {
                let v = (0.5 + 0.5 * (std::f32::consts::TAU * x as f32 / period).sin()) * 255.0;
                let v = v.round() as u32;
                pixels.push(0xff00_0000 | (v << 16) | (v << 8) | v);
            }
        }
        Canvas::from_pixels(w, h, pixels).unwrap()
    }

    #[test]
    fn fft_round_trip_and_known_transform() {
        // DC signal: all energy in bin 0.
        let mut data = vec![(1.0, 0.0); 8];
        assert!(fft_1d(&mut data, false));
        assert!((data[0].0 - 8.0).abs() < 1e-9);
        assert!(data[1..]
            .iter()
            .all(|(re, im)| re.abs() < 1e-9 && im.abs() < 1e-9));
        assert!(fft_1d(&mut data, true));
        assert!(data.iter().all(|(re, _)| (re - 1.0).abs() < 1e-9));
        // Non-power-of-two refused, untouched.
        let mut bad = vec![(1.0, 0.0); 6];
        assert!(!fft_1d(&mut bad, false));
        assert_eq!(bad[0], (1.0, 0.0));
        assert!(!fft_1d(&mut [], false));
    }

    #[test]
    fn spectrum_round_trip_field() {
        let field: Vec<f32> = (0..35).map(|i| (i as f32 * 0.37).sin()).collect();
        let spectrum = spectrum_of_field(&field, 7, 5).unwrap();
        assert_eq!((spectrum.width, spectrum.height), (8, 8));
        let back = spectrum.inverse_field().unwrap();
        for (a, b) in field.iter().zip(back.iter()) {
            assert!((a - b).abs() < 1e-5, "{a} vs {b}");
        }
    }

    #[test]
    fn sine_peak_detected_at_right_period() {
        let canvas = sine_canvas(128, 64, 8.0);
        let spectrum = spectrum_of_canvas(&canvas).unwrap();
        let peaks = detect_spectral_peaks(&spectrum, 4, 4.0);
        assert!(!peaks.is_empty());
        assert!(
            (peaks[0].period_px - 8.0).abs() < 0.6,
            "period {}",
            peaks[0].period_px
        );
        // Conjugate mirror suppressed: no second peak at the
        // same period with opposite frequency.
        assert!(
            peaks
                .iter()
                .filter(|p| (p.period_px - 8.0).abs() < 0.6)
                .count()
                <= 1
        );
    }

    #[test]
    fn notch_removes_periodic_pattern() {
        // Smooth gradient + strong period-8 stripes.
        let (w, h) = (128u32, 64u32);
        let mut pixels = Vec::new();
        for _y in 0..h {
            for x in 0..w {
                let base = 80.0 + x as f32 * 0.5;
                let stripe = 60.0 * (std::f32::consts::TAU * x as f32 / 8.0).sin();
                let v = (base + stripe).clamp(0.0, 255.0).round() as u32;
                pixels.push(0xff00_0000 | (v << 16) | (v << 8) | v);
            }
        }
        let canvas = Canvas::from_pixels(w, h, pixels).unwrap();
        let spectrum = spectrum_of_canvas(&canvas).unwrap();
        let peaks = detect_spectral_peaks(&spectrum, 2, 4.0);
        let cleaned = notch_filter(&canvas, &peaks, 2.0).unwrap();
        // Stripe amplitude (adjacent-column swing) collapses.
        let swing = |c: &Canvas| -> f32 {
            let row = 32 * w as usize;
            (0..w as usize - 1)
                .map(|x| {
                    let a = (c.pixels[row + x] >> 16) & 0xff;
                    let b = (c.pixels[row + x + 1] >> 16) & 0xff;
                    a.abs_diff(b) as f32
                })
                .sum::<f32>()
                / w as f32
        };
        assert!(swing(&cleaned) < swing(&canvas) * 0.4);
        // Mean brightness roughly preserved (DC untouched).
        let mean = |c: &Canvas| -> f32 {
            c.pixels
                .iter()
                .map(|p| ((p >> 16) & 0xff) as f32)
                .sum::<f32>()
                / c.pixels.len() as f32
        };
        assert!((mean(&cleaned) - mean(&canvas)).abs() < 3.0);
    }

    #[test]
    fn low_pass_smooths_high_pass_extracts_detail() {
        let canvas = sine_canvas(128, 64, 4.0);
        let blurred = frequency_filter(&canvas, &BandSpec::low_pass(0.05)).unwrap();
        let range = |c: &Canvas| -> u32 {
            let vals: Vec<u32> = c.pixels.iter().map(|p| (p >> 16) & 0xff).collect();
            vals.iter().max().unwrap() - vals.iter().min().unwrap()
        };
        assert!(range(&blurred) < range(&canvas) / 4);
        let mut spec = BandSpec::high_pass(0.05);
        spec.keep_dc = true;
        let detail = frequency_filter(&canvas, &spec).unwrap();
        assert!(range(&detail) > 100, "stripes survive high-pass");
        // Transfer function sanity.
        assert!(BandSpec::low_pass(0.2).transfer(0.0) > 0.99);
        assert!(BandSpec::low_pass(0.2).transfer(1.0) < 0.05);
        assert!(BandSpec::high_pass(0.2).transfer(0.0) < 0.01);
        assert!(BandSpec::high_pass(0.2).transfer(1.0) > 0.95);
    }

    #[test]
    fn spectrum_canvas_centres_dc() {
        let canvas = Canvas::new(32, 32, 0xff80_8080);
        let spectrum = spectrum_of_canvas(&canvas).unwrap();
        let view = spectrum_canvas(&spectrum).unwrap();
        let centre = view.pixels[16 * 32 + 16];
        assert_eq!(centre & 0xff, 255, "DC is brightest, centred");
        assert_eq!(view.pixels[0] & 0xff, 0);
    }

    #[test]
    fn report_distinguishes_flat_from_striped() {
        let flat = Canvas::new(64, 64, 0xff80_8080);
        let flat_report = spectrum_report(&flat).unwrap();
        assert!(flat_report.dc_fraction > 0.999);
        let striped = sine_canvas(128, 64, 8.0);
        let report = spectrum_report(&striped).unwrap();
        assert!(report.dc_fraction < 0.9);
        assert!(
            (report.low_fraction + report.mid_fraction + report.high_fraction - 1.0).abs() < 0.01
        );
        let period = report.dominant_period_px.unwrap();
        assert!((period - 8.0).abs() < 0.6);
        assert_eq!(report.downsample, 1);
    }

    #[test]
    fn hostile_inputs_refused() {
        let bad = Canvas {
            width: 8,
            height: 8,
            pixels: vec![0; 3],
        };
        assert!(spectrum_of_canvas(&bad).is_none());
        assert!(spectrum_report(&bad).is_none());
        assert!(frequency_filter(&bad, &BandSpec::low_pass(0.2)).is_none());
        assert!(spectrum_of_field(&[0.0; 3], 2, 2).is_none());
        assert!(spectrum_of_field(&vec![0.0; 2048], 2048, 1).is_none());
        // NaN samples become 0, not NaN spectra.
        let spectrum = spectrum_of_field(&[f32::NAN; 16], 4, 4).unwrap();
        assert!(spectrum
            .bins
            .iter()
            .all(|(re, im)| re.is_finite() && im.is_finite()));
        // Hostile spec sanitises.
        let spec = BandSpec {
            kind: BandKind::BandPass,
            low_cutoff: f32::NAN,
            high_cutoff: -5.0,
            order: 10_000,
            keep_dc: false,
        };
        assert!((0.0..=1.0).contains(&spec.transfer(0.3)));
        assert!((0.0..=1.0).contains(&spec.transfer(f32::NAN)));
    }
}
