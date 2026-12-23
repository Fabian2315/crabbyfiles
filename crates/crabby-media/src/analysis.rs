//! Audio analysis from decoded PCM: waveform buckets, loudness,
//! and a real spectrogram (Hann-windowed radix-2 FFT, log-frequency
//! bands). Input is mono f32 PCM in -1..=1, exactly what the
//! decoders produce after downmix; [`downmix`] handles interleaved
//! stereo. Everything is pure Rust, allocation-bounded by the
//! caller's frame/band counts, and silence-safe (no NaNs, dBFS
//! floors at -inf only where the math says so, reported as a
//! floor value for display).

/// Downmix interleaved PCM to mono. `channels` 0 or 1 = passthrough
/// copy. Trailing partial frames are dropped.
pub fn downmix(interleaved: &[f32], channels: usize) -> Vec<f32> {
    if channels <= 1 {
        // Mono passthrough still sanitizes: downstream
        // waveform/spectrogram code assumes finite PCM.
        return interleaved
            .iter()
            .map(|s| if s.is_finite() { *s } else { 0.0 })
            .collect();
    }
    interleaved
        .chunks_exact(channels)
        .map(|frame| {
            // Non-finite samples read as silence (as in the
            // other analysis entry points); f64 accumulation
            // keeps a wide frame from overflowing f32.
            let sum: f64 = frame
                .iter()
                .map(|s| if s.is_finite() { *s as f64 } else { 0.0 })
                .sum();
            (sum / channels as f64) as f32
        })
        .collect()
}

/// One waveform bucket: min, max and RMS over its span.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct WaveBucket {
    pub min: f32,
    pub max: f32,
    pub rms: f32,
}

/// Reduce PCM to `buckets` waveform columns (for seek-bar and
/// editor-style waveform rendering). Empty input or 0 buckets
/// yields an empty vec; fewer samples than buckets yields one
/// bucket per sample.
pub fn waveform_buckets(pcm: &[f32], buckets: usize) -> Vec<WaveBucket> {
    if pcm.is_empty() || buckets == 0 {
        return Vec::new();
    }
    let buckets = buckets.min(pcm.len());
    let mut out = Vec::with_capacity(buckets);
    for i in 0..buckets {
        // u128 index math: i * len overflows usize for a
        // bucket count near the sample count on huge PCM.
        let start = (i as u128 * pcm.len() as u128 / buckets as u128) as usize;
        let end = (((i as u128 + 1) * pcm.len() as u128 / buckets as u128) as usize)
            .max(start + 1)
            .min(pcm.len());
        let span = &pcm[start..end];
        let mut min = f32::INFINITY;
        let mut max = f32::NEG_INFINITY;
        let mut sum_sq = 0.0f64;
        for &s in span {
            let s = if s.is_finite() { s } else { 0.0 };
            min = min.min(s);
            max = max.max(s);
            sum_sq += (s as f64) * (s as f64);
        }
        out.push(WaveBucket {
            min,
            max,
            rms: (sum_sq / span.len() as f64).sqrt() as f32,
        });
    }
    out
}

/// Loudness summary in dBFS. `peak_db`/`rms_db` floor at -120 dB
/// for silence so UI code never formats -inf.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Loudness {
    pub peak: f32,
    pub peak_db: f32,
    pub rms: f32,
    pub rms_db: f32,
    /// Peak-to-RMS ratio in dB (dynamic range headroom indicator).
    pub crest_db: f32,
    /// Fraction of samples at/above 0.999 (clipping indicator).
    pub clipped_fraction: f32,
}

pub const DB_FLOOR: f32 = -120.0;

fn to_db(linear: f32) -> f32 {
    if linear <= 0.0 || !linear.is_finite() {
        DB_FLOOR
    } else {
        (20.0 * linear.log10()).max(DB_FLOOR)
    }
}

pub fn loudness(pcm: &[f32]) -> Loudness {
    if pcm.is_empty() {
        return Loudness {
            peak: 0.0,
            peak_db: DB_FLOOR,
            rms: 0.0,
            rms_db: DB_FLOOR,
            crest_db: 0.0,
            clipped_fraction: 0.0,
        };
    }
    let mut peak = 0.0f32;
    let mut sum_sq = 0.0f64;
    let mut clipped = 0usize;
    for &s in pcm {
        let s = if s.is_finite() { s } else { 0.0 };
        peak = peak.max(s.abs());
        sum_sq += (s as f64) * (s as f64);
        if s.abs() >= 0.999 {
            clipped += 1;
        }
    }
    let rms = (sum_sq / pcm.len() as f64).sqrt() as f32;
    Loudness {
        peak,
        peak_db: to_db(peak),
        rms,
        rms_db: to_db(rms),
        crest_db: if rms > 0.0 {
            to_db(peak) - to_db(rms)
        } else {
            0.0
        },
        clipped_fraction: clipped as f32 / pcm.len() as f32,
    }
}

/// Zero-crossing rate (crossings per sample, 0..=1): a cheap
/// brightness/noisiness indicator.
pub fn zero_crossing_rate(pcm: &[f32]) -> f32 {
    if pcm.len() < 2 {
        return 0.0;
    }
    let mut crossings = 0usize;
    for pair in pcm.windows(2) {
        let neg = |s: f32| s.is_finite() && s < 0.0;
        if neg(pair[0]) != neg(pair[1]) {
            crossings += 1;
        }
    }
    crossings as f32 / (pcm.len() - 1) as f32
}

/// Iterative radix-2 FFT magnitude spectrum. `input.len()` is
/// rounded down to a power of two (callers pass exact sizes);
/// returns `n/2` magnitudes normalized so a full-scale sine peaks
/// near 1.0 after Hann windowing (coherent-gain corrected).
pub fn fft_magnitudes(input: &[f32]) -> Vec<f32> {
    if input.len() < 2 {
        return Vec::new();
    }
    // Largest power of two <= len (next_power_of_two panics
    // on lengths above 2^63).
    let n = 1usize << (usize::BITS - 1 - input.len().leading_zeros());
    // Scale huge-but-finite samples down before the
    // butterflies so magnitudes stay finite; rescaled below.
    let peak = input[..n]
        .iter()
        .map(|s| if s.is_finite() { s.abs() } else { 0.0 })
        .fold(0.0f32, f32::max);
    let in_scale = if peak > 1.0 { 1.0 / peak } else { 1.0 };
    // Hann window.
    let mut re: Vec<f32> = Vec::with_capacity(n);
    let mut im: Vec<f32> = vec![0.0; n];
    for (i, &s) in input[..n].iter().enumerate() {
        let w = 0.5 - 0.5 * (2.0 * std::f32::consts::PI * i as f32 / (n - 1) as f32).cos();
        re.push(if s.is_finite() { s } else { 0.0 } * in_scale * w);
    }
    // Bit-reversal permutation.
    let bits = n.trailing_zeros();
    for i in 0..n {
        let j = (i as u32).reverse_bits() >> (32 - bits);
        let j = j as usize;
        if j > i {
            re.swap(i, j);
            im.swap(i, j);
        }
    }
    // Danielson-Lanczos butterflies.
    let mut len = 2;
    while len <= n {
        let ang = -2.0 * std::f32::consts::PI / len as f32;
        let (wlen_re, wlen_im) = (ang.cos(), ang.sin());
        for chunk in (0..n).step_by(len) {
            let (mut w_re, mut w_im) = (1.0f32, 0.0f32);
            for k in 0..len / 2 {
                let (u_re, u_im) = (re[chunk + k], im[chunk + k]);
                let (v_re, v_im) = (
                    re[chunk + k + len / 2] * w_re - im[chunk + k + len / 2] * w_im,
                    re[chunk + k + len / 2] * w_im + im[chunk + k + len / 2] * w_re,
                );
                re[chunk + k] = u_re + v_re;
                im[chunk + k] = u_im + v_im;
                re[chunk + k + len / 2] = u_re - v_re;
                im[chunk + k + len / 2] = u_im - v_im;
                let next_re = w_re * wlen_re - w_im * wlen_im;
                w_im = w_re * wlen_im + w_im * wlen_re;
                w_re = next_re;
            }
        }
        len *= 2;
    }
    // Hann coherent gain 0.5; sine amplitude A gives peak A*n/4
    // before normalization (half the energy in the mirror bin).
    let scale = 4.0 / n as f32 / in_scale;
    (0..n / 2)
        .map(|i| {
            let m = (re[i] * re[i] + im[i] * im[i]).sqrt() * scale;
            if m.is_finite() {
                m
            } else {
                f32::MAX
            }
        })
        .collect()
}

/// Frequency (Hz) of FFT bin `bin` for `fft_size` at `sample_rate`.
pub fn bin_frequency(bin: usize, fft_size: usize, sample_rate: u32) -> f32 {
    if fft_size == 0 {
        return 0.0;
    }
    (bin as f64 * sample_rate as f64 / fft_size as f64).min(f32::MAX as f64) as f32
}

/// Spectral centroid (Hz) of one magnitude spectrum: the
/// energy-weighted mean frequency, a timbre brightness measure.
/// Silence returns 0.
pub fn spectral_centroid(mags: &[f32], fft_size: usize, sample_rate: u32) -> f32 {
    let mut weighted = 0.0f64;
    let mut total = 0.0f64;
    for (i, &m) in mags.iter().enumerate() {
        // Magnitudes are non-negative by construction; a
        // forged NaN/inf/negative entry must not poison the
        // centroid into NaN.
        if !m.is_finite() || m <= 0.0 {
            continue;
        }
        weighted += bin_frequency(i, fft_size, sample_rate) as f64 * m as f64;
        total += m as f64;
    }
    if total <= 0.0 || !weighted.is_finite() {
        0.0
    } else {
        (weighted / total).min(f32::MAX as f64) as f32
    }
}

/// Dominant frequency (Hz) of one spectrum, ignoring DC.
pub fn dominant_frequency(mags: &[f32], fft_size: usize, sample_rate: u32) -> f32 {
    let mut best = 0usize;
    let mut best_mag = 0.0f32;
    for (i, &m) in mags.iter().enumerate().skip(1) {
        if m.is_finite() && m > best_mag {
            best_mag = m;
            best = i;
        }
    }
    bin_frequency(best, fft_size, sample_rate)
}

/// A computed spectrogram: `frames[t][band]` magnitudes in dB
/// (floored at [`Spectrogram::floor_db`]), bands log-spaced
/// between `min_hz` and `max_hz`.
#[derive(Clone, Debug, PartialEq)]
pub struct Spectrogram {
    pub frames: Vec<Vec<f32>>,
    pub bands: usize,
    pub min_hz: f32,
    pub max_hz: f32,
    pub floor_db: f32,
    pub fft_size: usize,
    pub hop: usize,
    pub sample_rate: u32,
}

impl Spectrogram {
    /// Center frequency of a band (geometric spacing).
    pub fn band_hz(&self, band: usize) -> f32 {
        // Forged geometry (0/NaN/inf bounds, band past the
        // end) still yields a finite positive frequency.
        let min_hz = if self.min_hz.is_finite() && self.min_hz > 0.0 {
            self.min_hz
        } else {
            30.0
        };
        let max_hz = if self.max_hz.is_finite() && self.max_hz > min_hz {
            self.max_hz
        } else {
            min_hz.max(20_000.0)
        };
        if self.bands <= 1 {
            return min_hz;
        }
        let t = band.min(self.bands - 1) as f32 / (self.bands - 1) as f32;
        (min_hz * (max_hz / min_hz).powf(t)).clamp(min_hz, max_hz)
    }

    /// Normalized 0..=1 intensity for drawing (floor -> 0, 0 dB -> 1).
    pub fn intensity(&self, frame: usize, band: usize) -> f32 {
        let floor_db = if self.floor_db.is_finite() && self.floor_db < 0.0 {
            self.floor_db
        } else {
            -80.0
        };
        let db = self
            .frames
            .get(frame)
            .and_then(|f| f.get(band))
            .copied()
            .filter(|db| db.is_finite())
            .unwrap_or(floor_db);
        ((db - floor_db) / -floor_db).clamp(0.0, 1.0)
    }
}

/// Compute a spectrogram. `fft_size` rounds to a power of two in
/// 256..=8192; `hop` defaults to fft_size/2 when 0. At most
/// `max_frames` frames are produced (hop grows to fit), so a long
/// track cannot allocate unbounded memory.
pub fn spectrogram(
    pcm: &[f32],
    sample_rate: u32,
    fft_size: usize,
    hop: usize,
    bands: usize,
    max_frames: usize,
) -> Spectrogram {
    // Clamp before next_power_of_two: usize::MAX panics there.
    let fft_size = fft_size.clamp(256, 8192).next_power_of_two();
    let bands = bands.clamp(8, 128);
    let max_hz = (sample_rate as f32 / 2.0).min(20_000.0).max(1_000.0);
    let min_hz = 30.0f32;
    let floor_db = -80.0f32;
    // max_frames 0 means the default cap, never unbounded:
    // hop 1 over a long track is an FFT per sample.
    // Absolute cap too: a forged usize::MAX with hop 1
    // allocated a frame per sample despite the bounded
    // contract. 4096 frames x 128 bands is the ceiling.
    let max_frames = if max_frames == 0 {
        1024
    } else {
        max_frames.min(4096)
    };
    let mut hop = if hop == 0 { fft_size / 2 } else { hop };
    if pcm.len() > fft_size {
        let needed = (pcm.len() - fft_size) / max_frames.max(1) + 1;
        hop = hop.max(needed);
    }
    let mut frames = Vec::new();
    if pcm.len() >= fft_size && sample_rate > 0 {
        let mut start = 0usize;
        while start <= pcm.len() - fft_size {
            let mags = fft_magnitudes(&pcm[start..start + fft_size]);
            frames.push(log_bands(
                &mags,
                fft_size,
                sample_rate,
                min_hz,
                max_hz,
                bands,
                floor_db,
            ));
            start = start.saturating_add(hop.max(1));
            if frames.len() >= max_frames {
                break;
            }
        }
    }
    Spectrogram {
        frames,
        bands,
        min_hz,
        max_hz,
        floor_db,
        fft_size,
        hop,
        sample_rate,
    }
}

fn log_bands(
    mags: &[f32],
    fft_size: usize,
    sample_rate: u32,
    min_hz: f32,
    max_hz: f32,
    bands: usize,
    floor_db: f32,
) -> Vec<f32> {
    let mut out = vec![floor_db; bands];
    for band in 0..bands {
        let t0 = band as f32 / bands as f32;
        let t1 = (band + 1) as f32 / bands as f32;
        let f0 = min_hz * (max_hz / min_hz).powf(t0);
        let f1 = min_hz * (max_hz / min_hz).powf(t1);
        let bin = |f: f32| (f * fft_size as f32 / sample_rate as f32).round() as usize;
        let (b0, b1) = (bin(f0).max(1), bin(f1).max(bin(f0) + 1));
        let mut peak = 0.0f32;
        for b in b0..b1.min(mags.len()) {
            peak = peak.max(mags[b]);
        }
        out[band] = to_db(peak).max(floor_db);
    }
    out
}

/// Deterministic synthetic PCM for demo/QA surfaces: a chord arpeggio
/// sweeping upward, so waveform and spectrogram both show real
/// structure. Labeled synthetic wherever it is displayed.
pub fn synthetic_pcm(seconds: f32, sample_rate: u32) -> Vec<f32> {
    // Demo/QA surface (caller asks 12 s): cap total samples
    // so inf/huge seconds or rate cannot force a giant
    // allocation. NaN seconds / 0 rate yield empty.
    const MAX_SYNTHETIC_SAMPLES: usize = 8_388_608;
    if !seconds.is_finite() || seconds <= 0.0 || sample_rate == 0 {
        return Vec::new();
    }
    let total = ((seconds as f64 * sample_rate as f64) as usize).min(MAX_SYNTHETIC_SAMPLES);
    let notes = [
        220.0f32, 261.63, 329.63, 440.0, 523.25, 659.25, 880.0, 659.25,
    ];
    let mut out = Vec::with_capacity(total);
    let mut phase = 0.0f32;
    for i in 0..total {
        let t = i as f32 / sample_rate as f32;
        let note = notes[((t * 2.0) as usize) % notes.len()];
        phase += 2.0 * std::f32::consts::PI * note / sample_rate as f32;
        let env = 0.55 + 0.35 * (2.0 * std::f32::consts::PI * 0.5 * t).sin();
        let s = env
            * (phase.sin() * 0.62
                + (phase * 2.0).sin() * 0.2
                + (phase * 3.0).sin() * 0.1
                + (phase * 5.0).sin() * 0.05
                + (phase * 8.0).sin() * 0.03);
        out.push(s.clamp(-1.0, 1.0));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sine(freq: f32, rate: u32, n: usize, amp: f32) -> Vec<f32> {
        (0..n)
            .map(|i| amp * (2.0 * std::f32::consts::PI * freq * i as f32 / rate as f32).sin())
            .collect()
    }

    #[test]
    fn fft_finds_sine_peak_and_amplitude() {
        let pcm = sine(1000.0, 8000, 1024, 0.8);
        let mags = fft_magnitudes(&pcm);
        assert_eq!(mags.len(), 512);
        let dom = dominant_frequency(&mags, 1024, 8000);
        assert!((dom - 1000.0).abs() < 16.0, "dominant {dom}");
        let peak = mags.iter().cloned().fold(0.0f32, f32::max);
        assert!((peak - 0.8).abs() < 0.08, "peak magnitude {peak}");
        let centroid = spectral_centroid(&mags, 1024, 8000);
        assert!((centroid - 1000.0).abs() < 120.0, "centroid {centroid}");
    }

    #[test]
    fn waveform_and_loudness_of_sine_and_silence() {
        let pcm = sine(440.0, 44100, 44100, 0.5);
        let buckets = waveform_buckets(&pcm, 100);
        assert_eq!(buckets.len(), 100);
        assert!(buckets.iter().all(|b| b.max <= 0.51 && b.min >= -0.51));
        let loud = loudness(&pcm);
        assert!((loud.peak - 0.5).abs() < 0.01);
        assert!((loud.rms - 0.3535).abs() < 0.01);
        assert!((loud.crest_db - 3.01).abs() < 0.2);
        assert_eq!(loud.clipped_fraction, 0.0);

        let silence = vec![0.0f32; 1000];
        let loud = loudness(&silence);
        assert_eq!(loud.peak_db, DB_FLOOR);
        assert!(waveform_buckets(&[], 10).is_empty());
        assert_eq!(zero_crossing_rate(&silence), 0.0);
        // 440 Hz at 44.1k: ~880 crossings/sec -> rate ~0.02.
        let zcr = zero_crossing_rate(&pcm);
        assert!((zcr - 0.02).abs() < 0.004, "zcr {zcr}");
    }

    #[test]
    fn spectrogram_tracks_frequency_and_caps_frames() {
        let rate = 16000;
        let mut pcm = sine(500.0, rate, rate as usize / 2, 0.9);
        pcm.extend(sine(4000.0, rate, rate as usize / 2, 0.9));
        let spec = spectrogram(&pcm, rate, 1024, 512, 48, 200);
        assert_eq!(spec.bands, 48);
        assert!(!spec.frames.is_empty());
        // Early frame: strongest band near 500 Hz; late near 4 kHz.
        let strongest = |frame: &[f32]| {
            frame
                .iter()
                .enumerate()
                .max_by(|a, b| a.1.partial_cmp(b.1).unwrap())
                .map(|(i, _)| i)
                .unwrap()
        };
        let early = strongest(&spec.frames[1]);
        let late = strongest(spec.frames.last().unwrap());
        assert!(
            spec.band_hz(early) < 1000.0,
            "early {}",
            spec.band_hz(early)
        );
        assert!(spec.band_hz(late) > 2500.0, "late {}", spec.band_hz(late));
        assert!(spec.intensity(1, early) > 0.8);
        // Frame cap honored on long input.
        let long = synthetic_pcm(30.0, rate);
        let capped = spectrogram(&long, rate, 1024, 0, 32, 60);
        assert!(capped.frames.len() <= 60);
        // Silence: floor everywhere, no NaN.
        let quiet = spectrogram(&vec![0.0; 8192], rate, 1024, 512, 32, 10);
        assert!(quiet.frames.iter().flatten().all(|db| db.is_finite()));
    }

    #[test]
    fn downmix_and_synthetic() {
        let stereo = vec![1.0, 0.0, 0.5, 0.5, -1.0, 1.0];
        assert_eq!(downmix(&stereo, 2), vec![0.5, 0.5, 0.0]);
        assert_eq!(downmix(&stereo, 1), stereo);
        let synth = synthetic_pcm(2.0, 8000);
        assert_eq!(synth.len(), 16000);
        assert!(synth.iter().all(|s| s.abs() <= 1.0));
        assert!(loudness(&synth).peak > 0.3);
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::*;
    #[test]
    fn proof2_hostile_params_do_not_panic_or_alloc_unbounded() {
        let spec = spectrogram(&[0.0; 512], 48_000, usize::MAX, usize::MAX, 56, 10);
        assert_eq!(spec.fft_size, 8192);
        assert!(spec.frames.len() <= 10);
        let spec = spectrogram(&vec![0.0; 8192], 48_000, 256, usize::MAX, 56, 0);
        assert_eq!(spec.frames.len(), 1);
        assert!(synthetic_pcm(f32::INFINITY, 48_000).len() <= 8_388_608);
        assert!(synthetic_pcm(12.0, u32::MAX).len() <= 8_388_608);
        assert!(synthetic_pcm(f32::NAN, 48_000).is_empty());
        assert!(synthetic_pcm(1.0, 0).is_empty());
    }
    #[test]
    fn proof2_nonfinite_pcm_and_mags_stay_finite() {
        assert_eq!(
            downmix(&[f32::INFINITY, f32::NEG_INFINITY, 1.0, 1.0], 2),
            vec![0.0, 1.0]
        );
        assert!(spectral_centroid(&[f32::NAN, 1.0, f32::INFINITY, -5.0], 1024, 8000).is_finite());
        assert_eq!(spectral_centroid(&[-5.0, f32::NAN], 1024, 8000), 0.0);
        assert!(dominant_frequency(&[0.0, f32::INFINITY, 1.0], 1024, 8000).is_finite());
        assert!(fft_magnitudes(&[1e38; 1024]).iter().all(|m| m.is_finite()));
        let forged = Spectrogram {
            frames: vec![vec![f32::NAN]],
            bands: 8,
            min_hz: 0.0,
            max_hz: f32::INFINITY,
            floor_db: 0.0,
            fft_size: 256,
            hop: 1,
            sample_rate: 8000,
        };
        assert!((0.0..=1.0).contains(&forged.intensity(0, 0)));
        assert!(forged.band_hz(999).is_finite() && forged.band_hz(999) > 0.0);
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_downmix_mono_sanitizes_nonfinite() {
        assert_eq!(
            downmix(&[f32::NAN, 0.5, f32::INFINITY], 1),
            vec![0.0, 0.5, 0.0]
        );
        assert_eq!(downmix(&[f32::NAN, 0.5], 0), vec![0.0, 0.5]);
    }
}

#[cfg(test)]
mod proof30_tests {
    use super::*;
    #[test]
    fn proof30_spectrogram_frame_cap_is_absolute() {
        let spec = spectrogram(&vec![0.0; 20_000], 48_000, 256, 1, 8, usize::MAX);
        assert!(spec.frames.len() <= 4096, "{} frames", spec.frames.len());
    }
}
