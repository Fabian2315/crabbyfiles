//! Playback DSP: 5-band peaking EQ, equal-power crossfade,
//! loudness normalization gain, sleep-timer fade, varispeed.
//! All formulas are the standard published RBJ biquad /
//! equal-power definitions re-derived here; no copied tables.
//! Everything is pure f32 PCM in/out so it is unit-testable
//! without a device and reusable by the engine sink chain.

pub const EQ_BANDS_HZ: [f32; 5] = [60.0, 230.0, 910.0, 3600.0, 14000.0];

/// Live output-chain configuration pushed from settings to
/// the engine: EQ, normalization, varispeed, crossfade /
/// gapless arming, and the sleep-timer fade countdown.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DspConfig {
    pub eq_enabled: bool,
    pub eq_gains_db: [f32; 5],
    pub normalize: crate::settings::NormalizeMode,
    pub normalize_preamp_db: f32,
    /// Varispeed factor (pitch follows speed).
    pub speed: f32,
    pub crossfade_secs: f32,
    pub gapless: bool,
    /// Seconds until the sleep timer pauses playback;
    /// the engine fades over the last
    /// [`SLEEP_FADE_SECS`].
    pub sleep_remaining_secs: Option<f64>,
}

pub const SLEEP_FADE_SECS: f64 = 30.0;
/// Normalization target for track/album modes.
pub const NORMALIZE_TARGET_DBFS: f32 = -14.0;

impl Default for DspConfig {
    fn default() -> Self {
        Self {
            eq_enabled: false,
            eq_gains_db: [0.0; 5],
            normalize: crate::settings::NormalizeMode::Off,
            normalize_preamp_db: 0.0,
            speed: 1.0,
            crossfade_secs: 0.0,
            gapless: true,
            sleep_remaining_secs: None,
        }
    }
}
const EQ_Q: f32 = 1.0;

/// One RBJ peaking biquad (direct form I), per channel state.
#[derive(Clone, Copy, Debug)]
pub struct Biquad {
    b0: f32,
    b1: f32,
    b2: f32,
    a1: f32,
    a2: f32,
    x1: f32,
    x2: f32,
    y1: f32,
    y2: f32,
}
impl Biquad {
    pub fn peaking(sample_rate: f32, freq_hz: f32, gain_db: f32, q: f32) -> Self {
        // Hostile sample rates / gains must not panic the
        // clamp (min > max at sr < ~21) or poison the
        // coefficients with NaN/inf.
        let sr = if sample_rate.is_finite() {
            sample_rate.max(40.0)
        } else {
            48_000.0
        };
        let f = if freq_hz.is_finite() {
            freq_hz.clamp(10.0, sr * 0.49)
        } else {
            1_000.0_f32.clamp(10.0, sr * 0.49)
        };
        let gain_db = if gain_db.is_finite() {
            gain_db.clamp(-24.0, 24.0)
        } else {
            0.0
        };
        let q = if q.is_finite() {
            q.clamp(0.1, 18.0)
        } else {
            1.0
        };
        let a = 10f32.powf(gain_db / 40.0);
        let w = 2.0 * std::f32::consts::PI * f / sr;
        let alpha = w.sin() / (2.0 * q);
        let (cw, a0) = (w.cos(), 1.0 + alpha / a);
        Self {
            b0: (1.0 + alpha * a) / a0,
            b1: -2.0 * cw / a0,
            b2: (1.0 - alpha * a) / a0,
            a1: -2.0 * cw / a0,
            a2: (1.0 - alpha / a) / a0,
            x1: 0.0,
            x2: 0.0,
            y1: 0.0,
            y2: 0.0,
        }
    }
    pub fn process(&mut self, x: f32) -> f32 {
        // Non-finite input is silence, and must not enter the
        // delay line: a stored NaN poisoned the next two
        // outputs even though each returned 0.
        let x = if x.is_finite() { x } else { 0.0 };
        let y = self.b0 * x + self.b1 * self.x1 + self.b2 * self.x2
            - self.a1 * self.y1
            - self.a2 * self.y2;
        self.x2 = self.x1;
        self.x1 = x;
        self.y2 = self.y1;
        self.y1 = y;
        if y.is_finite() {
            y
        } else {
            self.y1 = 0.0;
            self.y2 = 0.0;
            0.0
        }
    }
}

/// 5-band EQ over interleaved PCM. Flat/disabled = identity
/// (bit-exact passthrough, no filter state touched).
#[derive(Clone, Debug)]
pub struct Equalizer {
    bands: Vec<Vec<Biquad>>, // [channel][band]
    pub enabled: bool,
}
impl Equalizer {
    pub fn new(sample_rate: u32, channels: usize, gains_db: [f32; 5], enabled: bool) -> Self {
        // 64 matches the decoder channel cap: clamping to 8
        // aliased channels 8+ onto channels 0.. biquad state.
        let ch = channels.clamp(1, 64);
        Self {
            bands: (0..ch)
                .map(|_| {
                    EQ_BANDS_HZ
                        .iter()
                        .zip(gains_db)
                        .map(|(f, g)| Biquad::peaking(sample_rate as f32, *f, g, EQ_Q))
                        .collect()
                })
                .collect(),
            enabled: enabled && gains_db.iter().any(|g| g.is_finite() && *g != 0.0),
        }
    }
    pub fn process_interleaved(&mut self, pcm: &mut [f32]) {
        if !self.enabled {
            return;
        }
        let ch = self.bands.len();
        for (i, s) in pcm.iter_mut().enumerate() {
            let mut v = *s;
            for b in &mut self.bands[i % ch] {
                v = b.process(v);
            }
            *s = v.clamp(-1.0, 1.0);
        }
    }
}

/// Equal-power crossfade gains at progress t in [0,1]:
/// (outgoing, incoming); out^2 + in^2 == 1.
pub fn crossfade_gains(t: f32) -> (f32, f32) {
    let t = if t.is_finite() {
        t.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let angle = t * std::f32::consts::FRAC_PI_2;
    (angle.cos(), angle.sin())
}

/// Mix `incoming` over `outgoing` in place (equal length
/// slices; extra incoming samples are ignored). `start_t` is
/// the fade progress at the first sample so chunked streaming
/// stays continuous.
pub fn crossfade_mix(
    outgoing: &mut [f32],
    incoming: &[f32],
    start_t: f32,
    total_samples: usize,
    offset_samples: usize,
) {
    if total_samples == 0 {
        return;
    }
    // A non-finite start progress is 0, not a fade pinned
    // at outgoing-only for the whole chunk (crossfade_gains
    // maps NaN to t=0 for every sample).
    let start_t = if start_t.is_finite() { start_t } else { 0.0 };
    for (i, s) in outgoing.iter_mut().enumerate() {
        let t = start_t + offset_samples.saturating_add(i) as f32 / total_samples as f32;
        let (g_out, g_in) = crossfade_gains(t);
        let inc = incoming.get(i).copied().unwrap_or(0.0);
        let inc = if inc.is_finite() { inc } else { 0.0 };
        let cur = if s.is_finite() { *s } else { 0.0 };
        *s = (cur * g_out + inc * g_in).clamp(-1.0, 1.0);
    }
}

/// Normalization gain (linear) bringing RMS to `target_dbfs`,
/// never pushing peak above -1 dBFS, clamped to +/-12 dB.
/// Silent/empty input returns unity.
pub fn normalize_gain(peak: f32, rms: f32, target_dbfs: f32, preamp_db: f32) -> f32 {
    if !peak.is_finite()
        || !rms.is_finite()
        || !target_dbfs.is_finite()
        || !preamp_db.is_finite()
        || rms <= 1e-9
        || peak <= 0.0
    {
        return 1.0;
    }
    let want_db = target_dbfs - 20.0 * rms.log10() + preamp_db;
    // Forged peak < rms: cap against at least rms, or the
    // gain pushes the signal far past the -1 dBFS promise.
    let peak_cap_db = -1.0 - 20.0 * peak.max(rms).log10();
    // The +/-12 dB limit bounds normalization, but the
    // peak cap is a safety promise: it wins over the floor
    // when the signal is already far past full scale.
    let gain_db = want_db.clamp(-12.0, 12.0).min(peak_cap_db);
    10f32.powf(gain_db / 20.0)
}

/// Sleep-timer fade gain: 1.0 until the last `fade_secs`,
/// then linear to 0 at expiry.
pub fn sleep_fade_gain(remaining_secs: f64, fade_secs: f64) -> f32 {
    if remaining_secs == f64::INFINITY {
        return 1.0; // no expiry in sight is not silence
    }
    if !remaining_secs.is_finite() || remaining_secs <= 0.0 {
        return 0.0;
    }
    if !fade_secs.is_finite() || fade_secs <= 0.0 || remaining_secs >= fade_secs {
        return 1.0;
    }
    (remaining_secs / fade_secs).clamp(0.0, 1.0) as f32
}

/// Varispeed resample of interleaved PCM by linear
/// interpolation (pitch follows speed — stated, not
/// time-stretch). Speed 1.0 returns a copy unchanged.
pub fn varispeed(pcm: &[f32], channels: usize, speed: f32) -> Vec<f32> {
    let ch = channels.max(1);
    // Non-finite samples are silence on every path, including
    // the speed-1 copy: interpolating NaN/inf spread it over
    // neighbouring output frames.
    let clean = |s: f32| if s.is_finite() { s } else { 0.0 };
    if !speed.is_finite() || pcm.len() < ch {
        return pcm.iter().map(|s| clean(*s)).collect();
    }
    // Clamp once and use the clamped value everywhere:
    // sizing with the clamp but stepping with the raw speed
    // indexed past the buffer for speed > 3 and silently
    // truncated / amplified for speed <= 0.
    let speed = speed.clamp(0.25, 3.0);
    if (speed - 1.0).abs() < 1e-6 {
        return pcm.iter().map(|s| clean(*s)).collect();
    }
    let frames = pcm.len() / ch;
    let out_frames = ((frames as f32) / speed).floor() as usize;
    let mut out = Vec::with_capacity(out_frames * ch);
    for i in 0..out_frames {
        let pos = i as f32 * speed;
        let (a, frac) = ((pos.floor() as usize).min(frames - 1), pos.fract());
        let b = (a + 1).min(frames - 1);
        for c in 0..ch {
            out.push(clean(pcm[a * ch + c]) * (1.0 - frac) + clean(pcm[b * ch + c]) * frac);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn eq_flat_is_bit_exact_and_bass_boosts_low_sine() {
        let mut pcm: Vec<f32> = (0..4800).map(|i| (i as f32 * 0.01).sin() * 0.5).collect();
        let orig = pcm.clone();
        Equalizer::new(48000, 1, [0.0; 5], true).process_interleaved(&mut pcm);
        assert_eq!(pcm, orig);
        // 60 Hz sine, +12 dB at 60 Hz band: RMS must grow.
        let mut low: Vec<f32> = (0..48000)
            .map(|i| (2.0 * std::f32::consts::PI * 60.0 * i as f32 / 48000.0).sin() * 0.2)
            .collect();
        let rms = |v: &[f32]| (v.iter().map(|x| x * x).sum::<f32>() / v.len() as f32).sqrt();
        let before = rms(&low[24000..]);
        Equalizer::new(48000, 1, [12.0, 0.0, 0.0, 0.0, 0.0], true).process_interleaved(&mut low);
        assert!(rms(&low[24000..]) > before * 1.5);
        assert!(low.iter().all(|s| s.is_finite() && s.abs() <= 1.0));
    }
    #[test]
    fn crossfade_is_equal_power_and_endpoints_exact() {
        for t in [0.0, 0.25, 0.5, 0.75, 1.0] {
            let (o, i) = crossfade_gains(t);
            assert!((o * o + i * i - 1.0).abs() < 1e-6, "t={t}");
        }
        assert_eq!(crossfade_gains(0.0), (1.0, 0.0));
        let (o, i) = crossfade_gains(1.0);
        assert!(o.abs() < 1e-6 && (i - 1.0).abs() < 1e-6);
        let mut out = vec![1.0; 4];
        crossfade_mix(&mut out, &[0.0; 4], 0.0, 4, 0);
        assert!(out[0] > out[3]);
    }
    #[test]
    fn normalize_respects_peak_cap_and_silence() {
        assert_eq!(normalize_gain(0.0, 0.0, -14.0, 0.0), 1.0);
        // Quiet track: gain up, but peak 0.9 caps below unity+ .
        let g = normalize_gain(0.9, 0.01, -14.0, 0.0);
        assert!(0.9 * g <= 0.9, "peak cap: {g}");
        let g2 = normalize_gain(0.1, 0.05, -14.0, 0.0);
        assert!(g2 > 1.0 && g2 <= 4.0);
    }
    #[test]
    fn proof_dsp_hostile_params_never_panic_or_nan() {
        let pcm: Vec<f32> = (0..100).map(|i| i as f32 / 100.0).collect();
        // Speed past the clamp, negative, zero, sub-clamp:
        // consistent clamped resample, finite bounded output.
        for speed in [100.0f32, 3.5, -1.0, 0.0, 0.1, f32::NAN, f32::INFINITY] {
            let out = varispeed(&pcm, 1, speed);
            assert!(
                out.iter().all(|s| s.is_finite() && s.abs() <= 1.0),
                "speed {speed}"
            );
            assert!(out.len() <= 400, "speed {speed} len {}", out.len());
        }
        assert_eq!(
            varispeed(&pcm, 1, 100.0).len(),
            varispeed(&pcm, 1, 3.0).len()
        );
        assert_eq!(varispeed(&pcm, 1, 0.1).len(), 400);
        // Low/zero sample rate and hostile gains: no clamp
        // panic, no NaN coefficients poisoning the chain.
        for sr in [0u32, 1, 10, 20, 8000] {
            let mut p = vec![0.5f32; 64];
            Equalizer::new(sr, 2, [f32::NAN, f32::INFINITY, 1.0e9, -1.0e9, 6.0], true)
                .process_interleaved(&mut p);
            assert!(p.iter().all(|s| s.is_finite()), "sr {sr}");
        }
        // NaN normalize parameters give a finite gain.
        assert!(normalize_gain(0.5, 0.1, f32::NAN, 0.0).is_finite());
        assert!(normalize_gain(0.5, 0.1, -14.0, f32::NAN).is_finite());
        assert!(normalize_gain(0.5, 0.1, f32::INFINITY, f32::INFINITY).is_finite());
        // NaN sleep timing is a finite gain.
        assert!(sleep_fade_gain(f64::NAN, 10.0).is_finite());
        assert!(sleep_fade_gain(5.0, f64::NAN).is_finite());
        // Crossfade offset overflow does not panic.
        let mut out = vec![1.0f32; 4];
        crossfade_mix(&mut out, &[0.0; 4], 0.0, 4, usize::MAX);
        assert!(out.iter().all(|s| s.is_finite()));
    }

    #[test]
    fn sleep_fade_and_varispeed_lengths() {
        assert_eq!(sleep_fade_gain(60.0, 10.0), 1.0);
        assert_eq!(sleep_fade_gain(5.0, 10.0), 0.5);
        assert_eq!(sleep_fade_gain(0.0, 10.0), 0.0);
        let pcm = vec![0.0, 1.0, 0.0, -1.0];
        assert_eq!(varispeed(&pcm, 1, 1.0), pcm);
        assert_eq!(varispeed(&pcm, 1, 2.0).len(), 2);
        assert_eq!(varispeed(&pcm, 2, 0.5).len(), 8);
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_nonfinite_pcm_never_leaves_dsp_chain() {
        let mut pcm = vec![f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.5, -0.5, 0.25];
        Equalizer::new(48000, 1, [12.0, 0.0, 0.0, 0.0, 0.0], true).process_interleaved(&mut pcm);
        assert!(pcm.iter().all(|s| s.is_finite()), "EQ emitted {pcm:?}");
        for speed in [0.5f32, 1.0, 2.0] {
            let out = varispeed(&[f32::NAN, 0.5, f32::INFINITY, -0.5], 1, speed);
            assert!(
                out.iter().all(|s| s.is_finite()),
                "varispeed {speed}: {out:?}"
            );
        }
        // A single biquad recovers immediately after a NaN.
        let mut b = Biquad::peaking(48000.0, 1000.0, 6.0, 1.0);
        assert!(b.process(f32::NAN).is_finite());
        assert!(b.process(0.5).is_finite());
        assert!(b.process(0.5).is_finite());
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_crossfade_nan_start_and_forged_normalize() {
        // NaN start_t must not pin the fade at outgoing-only
        // for the whole chunk; offset/total still progresses.
        let mut out = vec![1.0f32; 4];
        crossfade_mix(&mut out, &[0.0; 4], f32::NAN, 4, 3);
        assert!(out[0] < 0.5, "fade pinned at start: {out:?}");
        // Forged peak < rms: the peak cap must use at least
        // rms, or the gain clips far past the -1 dBFS promise.
        let g = normalize_gain(0.01, 1.0, -14.0, 0.0);
        assert!(g <= 1.0, "gain {g} pushes rms past full scale");
    }
}

#[cfg(test)]
mod proof30_tests {
    use super::*;
    #[test]
    fn proof30_normalize_peak_cap_beats_gain_floor() {
        // Peak/rms far past full scale: the -12 dB gain floor
        // must not defeat the -1 dBFS peak promise.
        let g = normalize_gain(10.0, 10.0, -14.0, 0.0);
        assert!(10.0 * g <= 0.892, "gain {g} leaves peak past -1 dBFS");
        assert_eq!(sleep_fade_gain(f64::INFINITY, 30.0), 1.0);
    }
    #[test]
    fn proof30_eq_channels_above_eight_not_aliased() {
        // Impulse on channel 8 of 16 only: channel 0 must
        // stay silent (no shared biquad state).
        let mut pcm = vec![0.0f32; 16 * 64];
        for frame in 0..64 {
            pcm[frame * 16 + 8] = 0.5;
        }
        Equalizer::new(48_000, 16, [12.0, 0.0, 0.0, 0.0, 0.0], true).process_interleaved(&mut pcm);
        assert!(
            pcm.iter().step_by(16).all(|s| *s == 0.0),
            "ch0 contaminated"
        );
        assert!(pcm.iter().skip(8).step_by(16).any(|s| *s != 0.0));
    }
}
