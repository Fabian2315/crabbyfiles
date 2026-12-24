//! Leap-22 depth (part B): acoustic timing (speed of sound
//! versus temperature, echo and loudspeaker-alignment
//! delays, comb-filter notches, sound-pressure-level sums
//! and `Leq`, Sabine/Eyring/Millington-Sette reverberation
//! times, room constant and critical distance, Schroeder
//! frequency, room modes, pipe/string resonances, sound
//! Doppler, musical pitch/cents, A-weighting, and the Haas
//! precedence zones); radar, lidar, FMCW, and sonar ranging
//! timing (two-way travel time, range resolution from
//! bandwidth, pulse-repetition unambiguous range/velocity,
//! blind range, duty cycle, Doppler shift, the radar range
//! equation, aperture gain, chirp beat frequency, pulse
//! compression gain, the Mackenzie sound-speed equation,
//! Thorp absorption, and active/passive sonar-equation
//! margins); and control-system step-response timing
//! (first-order rise/settling/bandwidth, second-order
//! overshoot/peak/settling with the exact step response for
//! under-, critically, and over-damped cases, poles,
//! log-decrement, delay and gain margins, Ziegler-Nichols
//! tuning, first-order-plus-dead-time response, sampling
//! and aliasing, slew limiting, lead compensation, resonant
//! peak, steady-state error constants, and Bode magnitudes).
//!
//! Earlier leaps covered none of these: Leap-21's embedded
//! section did audio sample-clock drift and buffer latency
//! (not room acoustics or SPL), Leap-17 did MIDI tempo maps
//! (not pitch acoustics), Leap-15 did satellite look angles
//! (not radar/sonar ranging), and Leap-13/15 disciplined
//! clocks with Kalman/PI servos (not general step-response
//! metrics). Part A (`leap22`) covers pharmacokinetics,
//! thermal processes, and batteries.
//!
//! Everything is pure and deterministic: callers pass
//! frequencies, distances, levels, and plant parameters in;
//! hostile inputs (oversized slices, non-finite floats,
//! overflow-sized counts and mode indices) are refused or
//! capped instead of panicking, and every list result is
//! bounded. Honest limits: room-acoustic formulas are the
//! diffuse-field statistical models (Sabine/Eyring assume a
//! well-mixed field and the caller's absorption data);
//! A-weighting is the standard rational approximation;
//! the radar range equation is the free-space form with a
//! caller-supplied lumped loss; Mackenzie/Thorp are the
//! published empirical fits inside their stated validity
//! ranges, outside which they refuse; control metrics are
//! the textbook linear time-invariant results, with the
//! usual `4/(zeta wn)` settling approximation labelled as
//! such where it is used.

/// Speed of light in vacuum, m/s (exact, SI).
pub const SPEED_OF_LIGHT22: f64 = 299_792_458.0;
/// Reference sound pressure for SPL in air, pascals (20 uPa).
pub const SPL_REFERENCE_PA22: f64 = 20.0e-6;
/// Largest slice (levels, surfaces, samples) considered.
pub const MAX_ITEMS22B: usize = 10_000;
/// Largest room-mode index or harmonic number considered.
pub const MAX_MODE22: u32 = 1_000;

fn finite_in22b(value: f64, lo: f64, hi: f64) -> bool {
    value.is_finite() && value >= lo && value <= hi
}

fn positive22b(value: f64, hi: f64) -> bool {
    finite_in22b(value, f64::MIN_POSITIVE, hi)
}

fn nonnegative22b(value: f64, hi: f64) -> bool {
    finite_in22b(value, 0.0, hi)
}

fn ok22b(value: f64) -> Option<f64> {
    if value.is_finite() {
        Some(value)
    } else {
        None
    }
}

/// Product of `numerators` over product of `denominators`,
/// computed on mantissas with a summed binary exponent so
/// intermediates neither underflow to a false 0 nor
/// overflow to a false inf/None when the true quotient is
/// representable (proof 25). `exp_offset` adds a further
/// power of two (for exp(-y) factors decomposed by the
/// caller). A zero numerator yields 0; a zero denominator
/// yields infinity, matching plain division.
fn scaled_prod_div22b(numerators: &[f64], denominators: &[f64]) -> f64 {
    scaled_prod_div_exp22b(numerators, denominators, 0)
}

#[allow(dead_code)]
fn scaled_prod_div_exp22b(numerators: &[f64], denominators: &[f64], exp_offset: i32) -> f64 {
    fn decompose(value: f64) -> (f64, i32) {
        // (mantissa in [1, 2), exponent) for finite nonzero.
        let mut value = value;
        let mut adjust = 0i32;
        if value.abs() < f64::MIN_POSITIVE {
            value *= 1.844_674_407_370_955_2e19; // 2^64, exact
            adjust = -64;
        }
        let bits = value.abs().to_bits();
        let exponent = ((bits >> 52) & 0x7ff) as i32 - 1023 + adjust;
        let mantissa = f64::from_bits((bits & 0x000f_ffff_ffff_ffff) | (1023u64 << 52));
        (mantissa, exponent)
    }
    let mut sign = 1.0f64;
    let mut mantissa = 1.0f64;
    let mut exponent = exp_offset;
    for &value in numerators {
        if value == 0.0 {
            return 0.0;
        }
        if !value.is_finite() {
            return value;
        }
        sign *= value.signum();
        let (m, e) = decompose(value);
        mantissa *= m;
        exponent += e;
        if mantissa >= 2.0 {
            mantissa /= 2.0;
            exponent += 1;
        }
    }
    for &value in denominators {
        if value == 0.0 {
            return sign * f64::INFINITY;
        }
        if !value.is_finite() {
            return 0.0;
        }
        sign *= value.signum();
        let (m, e) = decompose(value);
        mantissa /= m;
        exponent -= e;
        if mantissa < 1.0 {
            mantissa *= 2.0;
            exponent -= 1;
        }
    }
    // Split the power of two so subnormal results round
    // correctly instead of flushing through powi's 0.
    sign * mantissa * 2f64.powi(exponent / 2) * 2f64.powi(exponent - exponent / 2)
}

/// `exp(-y)` decomposed as `(mantissa, exponent)` with
/// value `mantissa * 2^exponent`, for `y >= 0`: the plain
/// exponential underflows to 0 past y ~ 745 although a
/// large prefactor can bring the product back into range.
#[allow(dead_code)]
fn exp_neg_parts22b(y: f64) -> (f64, i32) {
    if y == 0.0 {
        return (1.0, 0);
    }
    if !(y < 1.0e6) {
        // Decay beyond any prefactor's range: exactly 0
        // after scaling, never NaN from an infinite y.
        return (1.0, -2_000_000);
    }
    let q = -y / std::f64::consts::LN_2;
    let exponent = q.floor();
    ((q - exponent).exp2(), exponent as i32)
}

// ---------------------------------------------------------------------
// Acoustic timing and room acoustics.
// ---------------------------------------------------------------------

/// Speed of sound in dry air at `temp_c`:
/// `331.3 sqrt(1 + T/273.15)` m/s (about 343 m/s at 20 C).
pub fn speed_of_sound_air22(temp_c: f64) -> Option<f64> {
    if !finite_in22b(temp_c, -100.0, 200.0) {
        return None;
    }
    ok22b(331.3 * (1.0 + temp_c / 273.15).sqrt())
}

/// Linear approximation to the speed of sound:
/// `331.3 + 0.606 T` m/s, good near room temperature.
pub fn speed_of_sound_linear22(temp_c: f64) -> Option<f64> {
    if !finite_in22b(temp_c, -100.0, 200.0) {
        return None;
    }
    ok22b(331.3 + 0.606 * temp_c)
}

/// Mach number of a speed in air at `temp_c`.
pub fn mach_number22(speed_m_s: f64, temp_c: f64) -> Option<f64> {
    if !nonnegative22b(speed_m_s, 1.0e7) {
        return None;
    }
    ok22b(speed_m_s / speed_of_sound_air22(temp_c)?)
}

/// Wavelength from frequency and propagation speed.
pub fn wavelength_m22(freq_hz: f64, speed_m_s: f64) -> Option<f64> {
    if !positive22b(freq_hz, 1.0e12) || !positive22b(speed_m_s, 1.0e9) {
        return None;
    }
    ok22b(speed_m_s / freq_hz)
}

/// Frequency from wavelength and propagation speed.
pub fn freq_from_wavelength22(wavelength_m: f64, speed_m_s: f64) -> Option<f64> {
    if !positive22b(wavelength_m, 1.0e9) || !positive22b(speed_m_s, 1.0e9) {
        return None;
    }
    ok22b(speed_m_s / wavelength_m)
}

/// Period of a frequency, milliseconds.
pub fn period_ms22(freq_hz: f64) -> Option<f64> {
    if !positive22b(freq_hz, 1.0e12) {
        return None;
    }
    ok22b(1_000.0 / freq_hz)
}

/// Distance from an echo round-trip time: `c t / 2`.
pub fn echo_distance_m22(round_trip_secs: f64, speed_m_s: f64) -> Option<f64> {
    if !nonnegative22b(round_trip_secs, 1.0e7) || !positive22b(speed_m_s, 1.0e9) {
        return None;
    }
    ok22b(speed_m_s * round_trip_secs / 2.0)
}

/// Echo round-trip time for a reflector at `distance_m`.
pub fn echo_time_secs22(distance_m: f64, speed_m_s: f64) -> Option<f64> {
    if !nonnegative22b(distance_m, 1.0e9) || !positive22b(speed_m_s, 1.0e9) {
        return None;
    }
    ok22b(2.0 * distance_m / speed_m_s)
}

/// One-way propagation delay over a distance in air at
/// `temp_c`, milliseconds — the loudspeaker-alignment /
/// delay-tower figure (about 2.91 ms per metre at 20 C).
pub fn delay_ms_for_distance22(distance_m: f64, temp_c: f64) -> Option<f64> {
    if !nonnegative22b(distance_m, 1.0e7) {
        return None;
    }
    ok22b(distance_m / speed_of_sound_air22(temp_c)? * 1_000.0)
}

/// Sample count (exact, fractional) for a delay at a sample
/// rate; callers round to their DSP's integer delay.
pub fn samples_for_delay22(delay_ms: f64, sample_rate_hz: f64) -> Option<f64> {
    if !nonnegative22b(delay_ms, 1.0e7) || !positive22b(sample_rate_hz, 1.0e9) {
        return None;
    }
    ok22b(delay_ms / 1_000.0 * sample_rate_hz)
}

/// Delay of an integer sample count, milliseconds.
pub fn delay_ms_for_samples22(samples: u64, sample_rate_hz: f64) -> Option<f64> {
    if samples > 1_000_000_000 || !positive22b(sample_rate_hz, 1.0e9) {
        return None;
    }
    ok22b(samples as f64 / sample_rate_hz * 1_000.0)
}

/// `n`-th comb-filter notch frequency (starting at `n = 0`)
/// for a delayed copy summed with the original:
/// `(2n + 1) / (2 delay)`. A 1 ms delay notches 500 Hz,
/// 1500 Hz, and so on.
pub fn comb_notch_freq22(delay_secs: f64, n: u32) -> Option<f64> {
    if !positive22b(delay_secs, 1.0e4) || n > MAX_MODE22 {
        return None;
    }
    ok22b((2.0 * n as f64 + 1.0) / (2.0 * delay_secs))
}

/// `n`-th comb-filter peak frequency: `n / delay`.
pub fn comb_peak_freq22(delay_secs: f64, n: u32) -> Option<f64> {
    if !positive22b(delay_secs, 1.0e4) || n > MAX_MODE22 {
        return None;
    }
    ok22b(n as f64 / delay_secs)
}

/// SPL at a new distance from a reference measurement
/// (free-field inverse square): `L - 20 log10(d / d_ref)`.
/// Doubling the distance loses about 6.02 dB.
pub fn spl_at_distance22(spl_ref_db: f64, ref_distance_m: f64, distance_m: f64) -> Option<f64> {
    if !finite_in22b(spl_ref_db, -100.0, 300.0)
        || !positive22b(ref_distance_m, 1.0e7)
        || !positive22b(distance_m, 1.0e9)
    {
        return None;
    }
    ok22b(spl_ref_db - 20.0 * (distance_m / ref_distance_m).log10())
}

/// SPL from an RMS pressure: `20 log10(p / 20 uPa)` dB.
pub fn spl_from_pressure22(pressure_pa: f64) -> Option<f64> {
    if !positive22b(pressure_pa, 1.0e9) {
        return None;
    }
    ok22b(20.0 * (pressure_pa / SPL_REFERENCE_PA22).log10())
}

/// RMS pressure from an SPL in dB.
pub fn pressure_from_spl22(spl_db: f64) -> Option<f64> {
    if !finite_in22b(spl_db, -100.0, 300.0) {
        return None;
    }
    ok22b(SPL_REFERENCE_PA22 * 10f64.powf(spl_db / 20.0))
}

/// Incoherent sum of sound levels:
/// `10 log10(sum 10^(L_i / 10))`. Two equal sources add
/// about 3.01 dB.
pub fn spl_sum22(levels_db: &[f64]) -> Option<f64> {
    if levels_db.is_empty() || levels_db.len() > MAX_ITEMS22B {
        return None;
    }
    let mut power = 0.0;
    for &level in levels_db {
        if !finite_in22b(level, -100.0, 300.0) {
            return None;
        }
        power += 10f64.powf(level / 10.0);
        if !power.is_finite() {
            return None;
        }
    }
    ok22b(10.0 * power.log10())
}

/// Energy-average level (`Leq`) of `(duration_secs, level_db)`
/// samples: `10 log10(sum t_i 10^(L_i/10) / sum t_i)`.
pub fn leq_db22(samples: &[(f64, f64)]) -> Option<f64> {
    if samples.is_empty() || samples.len() > MAX_ITEMS22B {
        return None;
    }
    for &(duration, level) in samples {
        if !positive22b(duration, 1.0e12) || !finite_in22b(level, -100.0, 300.0) {
            return None;
        }
    }
    // Scale durations and powers by their maxima before
    // summing: an unscaled subnormal duration times a
    // quiet power underflowed to zero and reported -inf
    // for a single sample (proof 14). The scale factors
    // cancel in the ratio; the level shift is added back.
    let max_duration = samples.iter().map(|s| s.0).fold(0.0f64, f64::max);
    let max_level = samples.iter().map(|s| s.1).fold(f64::MIN, f64::max);
    let mut weighted = 0.0;
    let mut total_time = 0.0;
    for &(duration, level) in samples {
        weighted += (duration / max_duration) * 10f64.powf((level - max_level) / 10.0);
        total_time += duration / max_duration;
    }
    if !weighted.is_finite() || weighted <= 0.0 || !total_time.is_finite() || total_time <= 0.0 {
        return None;
    }
    ok22b(max_level + 10.0 * (weighted / total_time).log10())
}

/// Sabine reverberation time with an explicit sound speed:
/// `RT60 = 24 ln(10) V / (c A)`, where `A` is total
/// absorption in square-metre sabins.
pub fn sabine_rt60_with_speed22(volume_m3: f64, absorption_m2: f64, speed_m_s: f64) -> Option<f64> {
    if !positive22b(volume_m3, 1.0e12)
        || !positive22b(absorption_m2, 1.0e12)
        || !positive22b(speed_m_s, 1.0e9)
    {
        return None;
    }
    ok22b(24.0 * 10f64.ln() * volume_m3 / (speed_m_s * absorption_m2))
}

/// Sabine RT60 at the conventional 343 m/s (the familiar
/// `0.161 V / A` metric form).
pub fn sabine_rt60_22(volume_m3: f64, absorption_m2: f64) -> Option<f64> {
    sabine_rt60_with_speed22(volume_m3, absorption_m2, 343.0)
}

/// Eyring reverberation time, better than Sabine for
/// absorptive rooms: `24 ln(10) V / (c (-S ln(1 - alpha)))`
/// with total surface `S` and mean absorption `alpha` in
/// `(0, 1)`. Agrees with Sabine for small `alpha`.
pub fn eyring_rt60_22(volume_m3: f64, surface_m2: f64, mean_alpha: f64) -> Option<f64> {
    if !positive22b(volume_m3, 1.0e12)
        || !positive22b(surface_m2, 1.0e12)
        || !finite_in22b(mean_alpha, f64::MIN_POSITIVE, 1.0 - f64::EPSILON)
    {
        return None;
    }
    let denominator = -surface_m2 * (-mean_alpha).ln_1p();
    ok22b(24.0 * 10f64.ln() * volume_m3 / (343.0 * denominator))
}

/// Millington-Sette RT60 from per-surface `(area_m2, alpha)`
/// pairs: the denominator sums `-S_i ln(1 - alpha_i)`, so
/// unevenly distributed absorption is handled surface by
/// surface.
pub fn millington_sette_rt60_22(volume_m3: f64, surfaces: &[(f64, f64)]) -> Option<f64> {
    if !positive22b(volume_m3, 1.0e12) || surfaces.is_empty() || surfaces.len() > MAX_ITEMS22B {
        return None;
    }
    let mut denominator = 0.0;
    for &(area, alpha) in surfaces {
        if !positive22b(area, 1.0e12) || !finite_in22b(alpha, 0.0, 1.0 - f64::EPSILON) {
            return None;
        }
        denominator += -area * (-alpha).ln_1p();
        if !denominator.is_finite() {
            return None;
        }
    }
    if denominator <= 0.0 {
        return None;
    }
    ok22b(24.0 * 10f64.ln() * volume_m3 / (343.0 * denominator))
}

/// Absorption (sabins) needed for a target Sabine RT60.
pub fn absorption_for_rt60_22(volume_m3: f64, target_rt60_secs: f64) -> Option<f64> {
    if !positive22b(volume_m3, 1.0e12) || !positive22b(target_rt60_secs, 1.0e7) {
        return None;
    }
    ok22b(24.0 * 10f64.ln() * volume_m3 / (343.0 * target_rt60_secs))
}

/// Room constant `R = S alpha / (1 - alpha)`, square metres.
pub fn room_constant22(surface_m2: f64, mean_alpha: f64) -> Option<f64> {
    if !positive22b(surface_m2, 1.0e12) || !finite_in22b(mean_alpha, 0.0, 1.0 - f64::EPSILON) {
        return None;
    }
    ok22b(surface_m2 * mean_alpha / (1.0 - mean_alpha))
}

/// Critical (reverberation) distance where direct and
/// reverberant energy are equal:
/// `Dc = sqrt(Q R / (16 pi))` for source directivity `Q`
/// and room constant `R`.
pub fn critical_distance_m22(directivity_q: f64, room_constant_m2: f64) -> Option<f64> {
    if !positive22b(directivity_q, 1.0e6) || !positive22b(room_constant_m2, 1.0e12) {
        return None;
    }
    ok22b((directivity_q * room_constant_m2 / (16.0 * std::f64::consts::PI)).sqrt())
}

/// Schroeder frequency separating modal from statistical
/// behaviour: `2000 sqrt(RT60 / V)` Hz (metric form).
pub fn schroeder_freq22(rt60_secs: f64, volume_m3: f64) -> Option<f64> {
    if !positive22b(rt60_secs, 1.0e7) || !positive22b(volume_m3, 1.0e12) {
        return None;
    }
    ok22b(2_000.0 * (rt60_secs / volume_m3).sqrt())
}

/// Mean free path between reflections in a room: `4 V / S`.
pub fn mean_free_path_m22(volume_m3: f64, surface_m2: f64) -> Option<f64> {
    if !positive22b(volume_m3, 1.0e12) || !positive22b(surface_m2, 1.0e12) {
        return None;
    }
    ok22b(4.0 * volume_m3 / surface_m2)
}

/// Average reflection rate (reflections per second) from
/// the mean free path: `c S / (4 V)` at 343 m/s.
pub fn reflections_per_sec22(volume_m3: f64, surface_m2: f64) -> Option<f64> {
    ok22b(343.0 / mean_free_path_m22(volume_m3, surface_m2)?)
}

/// Rectangular-room mode frequency for indices
/// `(nx, ny, nz)` (not all zero):
/// `(c/2) sqrt((nx/Lx)^2 + (ny/Ly)^2 + (nz/Lz)^2)`.
pub fn room_mode_freq22(
    lx_m: f64,
    ly_m: f64,
    lz_m: f64,
    nx: u32,
    ny: u32,
    nz: u32,
    speed_m_s: f64,
) -> Option<f64> {
    if !positive22b(lx_m, 1.0e6)
        || !positive22b(ly_m, 1.0e6)
        || !positive22b(lz_m, 1.0e6)
        || !positive22b(speed_m_s, 1.0e9)
        || nx > MAX_MODE22
        || ny > MAX_MODE22
        || nz > MAX_MODE22
        || (nx == 0 && ny == 0 && nz == 0)
    {
        return None;
    }
    let term = (nx as f64 / lx_m).powi(2) + (ny as f64 / ly_m).powi(2) + (nz as f64 / lz_m).powi(2);
    ok22b(speed_m_s / 2.0 * term.sqrt())
}

/// First `count` axial-mode frequencies along one room
/// dimension: `n c / (2 L)` for `n = 1..=count`.
pub fn axial_modes22(length_m: f64, speed_m_s: f64, count: usize) -> Option<Vec<f64>> {
    if !positive22b(length_m, 1.0e6)
        || !positive22b(speed_m_s, 1.0e9)
        || count == 0
        || count > MAX_MODE22 as usize
    {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for n in 1..=count {
        let mode = n as f64 * speed_m_s / (2.0 * length_m);
        if !mode.is_finite() {
            return None;
        }
        out.push(mode);
    }
    Some(out)
}

/// Standing-wave node spacing: half a wavelength.
pub fn node_spacing_m22(freq_hz: f64, speed_m_s: f64) -> Option<f64> {
    ok22b(wavelength_m22(freq_hz, speed_m_s)? / 2.0)
}

/// Resonant frequency of an open-open pipe, harmonic `n`
/// (from 1): `n c / (2 L_eff)`, with end correction
/// `L_eff = L + 1.2 r` (0.6 r per open end) when a radius
/// is given.
pub fn open_pipe_freq22(
    length_m: f64,
    radius_m: f64,
    harmonic: u32,
    speed_m_s: f64,
) -> Option<f64> {
    if !positive22b(length_m, 1.0e6)
        || !nonnegative22b(radius_m, 1.0e6)
        || harmonic == 0
        || harmonic > MAX_MODE22
        || !positive22b(speed_m_s, 1.0e9)
    {
        return None;
    }
    let effective = length_m + 1.2 * radius_m;
    ok22b(harmonic as f64 * speed_m_s / (2.0 * effective))
}

/// Resonant frequency of a closed-open pipe, harmonic index
/// `n` from 1 (odd harmonics only): `(2n - 1) c / (4 L_eff)`
/// with one end correction `0.6 r`.
pub fn closed_pipe_freq22(
    length_m: f64,
    radius_m: f64,
    harmonic_index: u32,
    speed_m_s: f64,
) -> Option<f64> {
    if !positive22b(length_m, 1.0e6)
        || !nonnegative22b(radius_m, 1.0e6)
        || harmonic_index == 0
        || harmonic_index > MAX_MODE22
        || !positive22b(speed_m_s, 1.0e9)
    {
        return None;
    }
    let effective = length_m + 0.6 * radius_m;
    ok22b((2.0 * harmonic_index as f64 - 1.0) * speed_m_s / (4.0 * effective))
}

/// Mersenne's law: fundamental of a stretched string
/// `f = (1 / 2L) sqrt(T / mu)`.
pub fn string_freq22(length_m: f64, tension_n: f64, linear_density_kg_m: f64) -> Option<f64> {
    if !positive22b(length_m, 1.0e6)
        || !positive22b(tension_n, 1.0e9)
        || !positive22b(linear_density_kg_m, 1.0e6)
    {
        return None;
    }
    ok22b((tension_n / linear_density_kg_m).sqrt() / (2.0 * length_m))
}

/// String tension needed for a target fundamental:
/// `T = mu (2 L f)^2`.
pub fn string_tension22(length_m: f64, freq_hz: f64, linear_density_kg_m: f64) -> Option<f64> {
    if !positive22b(length_m, 1.0e6)
        || !positive22b(freq_hz, 1.0e9)
        || !positive22b(linear_density_kg_m, 1.0e6)
    {
        return None;
    }
    let wave_speed = 2.0 * length_m * freq_hz;
    ok22b(linear_density_kg_m * wave_speed * wave_speed)
}

/// Doppler-shifted frequency for sound: source speed
/// positive toward the observer, observer speed positive
/// toward the source:
/// `f' = f (c + v_obs) / (c - v_src)`. A source at or above
/// the sound speed refuses (shock regime, not this formula).
pub fn doppler_sound22(
    freq_hz: f64,
    speed_m_s: f64,
    source_speed_m_s: f64,
    observer_speed_m_s: f64,
) -> Option<f64> {
    if !positive22b(freq_hz, 1.0e12)
        || !positive22b(speed_m_s, 1.0e9)
        || !finite_in22b(source_speed_m_s, -1.0e9, 1.0e9)
        || !finite_in22b(observer_speed_m_s, -1.0e9, 1.0e9)
        || source_speed_m_s >= speed_m_s
        || observer_speed_m_s <= -speed_m_s
    {
        return None;
    }
    ok22b(freq_hz * (speed_m_s + observer_speed_m_s) / (speed_m_s - source_speed_m_s))
}

/// Beat frequency between two tones: `|f1 - f2|`.
pub fn beat_freq22(f1_hz: f64, f2_hz: f64) -> Option<f64> {
    if !positive22b(f1_hz, 1.0e12) || !positive22b(f2_hz, 1.0e12) {
        return None;
    }
    ok22b((f1_hz - f2_hz).abs())
}

/// Interval between two frequencies in cents:
/// `1200 log2(f2 / f1)` (100 cents per semitone).
pub fn cents_between22(f1_hz: f64, f2_hz: f64) -> Option<f64> {
    if !positive22b(f1_hz, 1.0e12) || !positive22b(f2_hz, 1.0e12) {
        return None;
    }
    ok22b(1_200.0 * (f2_hz / f1_hz).log2())
}

/// Frequency ratio for an interval in cents.
pub fn ratio_from_cents22(cents: f64) -> Option<f64> {
    if !finite_in22b(cents, -100_000.0, 100_000.0) {
        return None;
    }
    ok22b(2f64.powf(cents / 1_200.0))
}

/// Equal-tempered note frequency from a MIDI note number
/// (69 = A4) and the A4 reference.
pub fn note_freq22(midi_note: i32, a4_hz: f64) -> Option<f64> {
    if !(0..=127).contains(&midi_note) || !positive22b(a4_hz, 1.0e6) {
        return None;
    }
    ok22b(a4_hz * 2f64.powf((midi_note as f64 - 69.0) / 12.0))
}

/// Fractional MIDI note number of a frequency.
pub fn midi_from_freq22(freq_hz: f64, a4_hz: f64) -> Option<f64> {
    if !positive22b(freq_hz, 1.0e12) || !positive22b(a4_hz, 1.0e6) {
        return None;
    }
    ok22b(69.0 + 12.0 * (freq_hz / a4_hz).log2())
}

/// A-weighting correction in dB at a frequency, the standard
/// rational approximation (about 0 dB at 1 kHz, about
/// -19.1 dB at 100 Hz).
pub fn a_weighting_db22(freq_hz: f64) -> Option<f64> {
    if !positive22b(freq_hz, 1.0e9) {
        return None;
    }
    // Log domain: f^4 underflowed to 0 at tiny
    // frequencies and the correction read -inf/None for
    // a finite dB value (proof round 12). f2 itself may
    // underflow harmlessly inside the constant sums.
    let f2 = freq_hz * freq_hz;
    let log_numerator = 2.0 * 12_194.0f64.log10() + 4.0 * freq_hz.log10();
    let log_denominator = (f2 + 20.6f64.powi(2)).log10()
        + 0.5 * ((f2 + 107.7f64.powi(2)).log10() + (f2 + 737.9f64.powi(2)).log10())
        + (f2 + 12_194.0f64.powi(2)).log10();
    ok22b(20.0 * (log_numerator - log_denominator) + 2.00)
}

/// Octave-band edges around a centre frequency:
/// `(centre / sqrt(2), centre * sqrt(2))`.
pub fn octave_band_edges22(centre_hz: f64) -> Option<(f64, f64)> {
    if !positive22b(centre_hz, 1.0e12) {
        return None;
    }
    let root2 = std::f64::consts::SQRT_2;
    Some((centre_hz / root2, centre_hz * root2))
}

/// Third-octave band edges: centre times `2^(+-1/6)`.
pub fn third_octave_band_edges22(centre_hz: f64) -> Option<(f64, f64)> {
    if !positive22b(centre_hz, 1.0e12) {
        return None;
    }
    let factor = 2f64.powf(1.0 / 6.0);
    Some((centre_hz / factor, centre_hz * factor))
}

/// Haas / precedence-effect zone for a delayed second
/// arrival. Boundaries are the conventional approximations
/// for speech-like signals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HaasZone22 {
    /// Under about 1 ms: arrivals sum (comb filtering).
    Summing,
    /// About 1-35 ms: one fused image at the first arrival.
    Precedence,
    /// About 35-50 ms: fusion breaking down.
    Transition,
    /// Over about 50 ms: a distinct echo.
    Echo,
}

/// Classify a delay into its Haas zone.
pub fn haas_zone22(delay_ms: f64) -> Option<HaasZone22> {
    if !nonnegative22b(delay_ms, 1.0e7) {
        return None;
    }
    Some(if delay_ms <= 1.0 {
        HaasZone22::Summing
    } else if delay_ms <= 35.0 {
        HaasZone22::Precedence
    } else if delay_ms <= 50.0 {
        HaasZone22::Transition
    } else {
        HaasZone22::Echo
    })
}

// ---------------------------------------------------------------------
// Radar, lidar, FMCW, and sonar ranging timing. Ranges are
// metres, frequencies hertz, velocities m/s; radial velocity
// is positive when closing (range decreasing), so Doppler
// shifts are positive for an approaching target.
// ---------------------------------------------------------------------

/// Radar/lidar range from two-way travel time: `c t / 2`.
pub fn radar_range_m22(two_way_secs: f64) -> Option<f64> {
    if !nonnegative22b(two_way_secs, 1.0e7) {
        return None;
    }
    ok22b(SPEED_OF_LIGHT22 * two_way_secs / 2.0)
}

/// Two-way travel time for a range, seconds.
pub fn radar_two_way_secs22(range_m: f64) -> Option<f64> {
    if !nonnegative22b(range_m, 1.0e15) {
        return None;
    }
    ok22b(2.0 * range_m / SPEED_OF_LIGHT22)
}

/// Lidar time of flight in nanoseconds for a range
/// (about 6.67 ns per metre of range, round trip).
pub fn lidar_tof_ns22(range_m: f64) -> Option<f64> {
    ok22b(radar_two_way_secs22(range_m)? * 1.0e9)
}

/// Range resolution from signal bandwidth: `c / (2 B)`.
/// 150 MHz of bandwidth resolves 1 m.
pub fn range_resolution_m22(bandwidth_hz: f64) -> Option<f64> {
    if !positive22b(bandwidth_hz, 1.0e15) {
        return None;
    }
    ok22b(SPEED_OF_LIGHT22 / (2.0 * bandwidth_hz))
}

/// Bandwidth needed for a target range resolution.
pub fn bandwidth_for_resolution22(resolution_m: f64) -> Option<f64> {
    if !positive22b(resolution_m, 1.0e12) {
        return None;
    }
    ok22b(SPEED_OF_LIGHT22 / (2.0 * resolution_m))
}

/// Maximum unambiguous range for a pulse repetition
/// frequency: `c / (2 PRF)`.
pub fn max_unambiguous_range_m22(prf_hz: f64) -> Option<f64> {
    if !positive22b(prf_hz, 1.0e12) {
        return None;
    }
    ok22b(SPEED_OF_LIGHT22 / (2.0 * prf_hz))
}

/// Highest PRF that keeps a range unambiguous.
pub fn prf_for_unambiguous_range22(range_m: f64) -> Option<f64> {
    if !positive22b(range_m, 1.0e15) {
        return None;
    }
    ok22b(SPEED_OF_LIGHT22 / (2.0 * range_m))
}

/// Blind (minimum) range set by the transmit pulse width:
/// `c tau / 2`.
pub fn blind_range_m22(pulse_width_secs: f64) -> Option<f64> {
    if !nonnegative22b(pulse_width_secs, 1.0) {
        return None;
    }
    ok22b(SPEED_OF_LIGHT22 * pulse_width_secs / 2.0)
}

/// Transmitter duty cycle `tau * PRF`; refuses above 1,
/// which is not a pulsed radar any more.
pub fn radar_duty_cycle22(pulse_width_secs: f64, prf_hz: f64) -> Option<f64> {
    if !positive22b(pulse_width_secs, 1.0) || !positive22b(prf_hz, 1.0e12) {
        return None;
    }
    let duty = pulse_width_secs * prf_hz;
    if finite_in22b(duty, 0.0, 1.0) {
        Some(duty)
    } else {
        None
    }
}

/// Average transmitted power from peak power and duty cycle.
pub fn radar_avg_power_w22(peak_power_w: f64, duty_cycle: f64) -> Option<f64> {
    if !nonnegative22b(peak_power_w, 1.0e15) || !finite_in22b(duty_cycle, 0.0, 1.0) {
        return None;
    }
    ok22b(peak_power_w * duty_cycle)
}

/// Energy per pulse: `P_peak * tau`, joules.
pub fn pulse_energy_j22(peak_power_w: f64, pulse_width_secs: f64) -> Option<f64> {
    if !nonnegative22b(peak_power_w, 1.0e15) || !positive22b(pulse_width_secs, 1.0) {
        return None;
    }
    ok22b(peak_power_w * pulse_width_secs)
}

/// Radar Doppler shift for a closing radial velocity:
/// `f_d = 2 v / lambda`.
pub fn doppler_shift_hz22(radial_velocity_m_s: f64, wavelength_m: f64) -> Option<f64> {
    if !finite_in22b(radial_velocity_m_s, -1.0e9, 1.0e9) || !positive22b(wavelength_m, 1.0e9) {
        return None;
    }
    ok22b(2.0 * radial_velocity_m_s / wavelength_m)
}

/// Closing radial velocity from a Doppler shift and carrier.
pub fn velocity_from_doppler22(doppler_hz: f64, carrier_hz: f64) -> Option<f64> {
    if !finite_in22b(doppler_hz, -1.0e12, 1.0e12) || !positive22b(carrier_hz, 1.0e15) {
        return None;
    }
    ok22b(doppler_hz * SPEED_OF_LIGHT22 / (2.0 * carrier_hz))
}

/// Maximum unambiguous (Nyquist) radial velocity for a PRF:
/// `PRF * lambda / 4`.
pub fn max_unambiguous_velocity22(prf_hz: f64, wavelength_m: f64) -> Option<f64> {
    if !positive22b(prf_hz, 1.0e12) || !positive22b(wavelength_m, 1.0e9) {
        return None;
    }
    ok22b(prf_hz * wavelength_m / 4.0)
}

/// Pulses integrated in a dwell: `PRF * dwell_time`.
pub fn pulses_in_dwell22(prf_hz: f64, dwell_secs: f64) -> Option<f64> {
    if !positive22b(prf_hz, 1.0e12) || !nonnegative22b(dwell_secs, 1.0e7) {
        return None;
    }
    ok22b(prf_hz * dwell_secs)
}

/// Velocity resolution from a coherent dwell time:
/// `lambda / (2 T)` (Doppler bin width `1 / T`).
pub fn velocity_resolution22(wavelength_m: f64, dwell_secs: f64) -> Option<f64> {
    if !positive22b(wavelength_m, 1.0e9) || !positive22b(dwell_secs, 1.0e7) {
        return None;
    }
    ok22b(wavelength_m / (2.0 * dwell_secs))
}

/// Pulse-compression gain (time-bandwidth product)
/// `B * tau`, linear; the compressed pulse is `1 / B` wide.
pub fn pulse_compression_gain22(bandwidth_hz: f64, pulse_width_secs: f64) -> Option<f64> {
    if !positive22b(bandwidth_hz, 1.0e15) || !positive22b(pulse_width_secs, 1.0) {
        return None;
    }
    ok22b(bandwidth_hz * pulse_width_secs)
}

/// Linear gain from decibels.
pub fn linear_from_db22(db: f64) -> Option<f64> {
    if !finite_in22b(db, -1_000.0, 1_000.0) {
        return None;
    }
    ok22b(10f64.powf(db / 10.0))
}

/// Decibels from a linear power ratio.
pub fn db_from_linear22(ratio: f64) -> Option<f64> {
    if !positive22b(ratio, 1.0e300) {
        return None;
    }
    ok22b(10.0 * ratio.log10())
}

/// Antenna gain from effective aperture:
/// `G = 4 pi A_eff / lambda^2` (linear).
pub fn aperture_gain22(area_m2: f64, efficiency: f64, wavelength_m: f64) -> Option<f64> {
    if !positive22b(area_m2, 1.0e12)
        || !finite_in22b(efficiency, f64::MIN_POSITIVE, 1.0)
        || !positive22b(wavelength_m, 1.0e9)
    {
        return None;
    }
    // Log domain: area*efficiency and lambda^2 both
    // underflowed at tiny scales, reading 0/0.
    ok22b(
        ((4.0 * std::f64::consts::PI).ln() + area_m2.ln() + efficiency.ln()
            - 2.0 * wavelength_m.ln())
        .exp(),
    )
}

/// Approximate beamwidth of an aperture, degrees:
/// `lambda / D` radians converted (order-unity factor
/// depends on illumination; documented approximation).
pub fn beamwidth_deg22(wavelength_m: f64, aperture_m: f64) -> Option<f64> {
    if !positive22b(wavelength_m, 1.0e9) || !positive22b(aperture_m, 1.0e9) {
        return None;
    }
    ok22b((wavelength_m / aperture_m).to_degrees())
}

/// Received power from the free-space radar range equation:
/// `Pr = Pt G^2 lambda^2 sigma / ((4 pi)^3 R^4 L)`, with
/// lumped loss factor `L >= 1` and radar cross-section
/// `sigma` in square metres.
pub fn radar_received_power_w22(
    tx_power_w: f64,
    gain_linear: f64,
    wavelength_m: f64,
    rcs_m2: f64,
    range_m: f64,
    loss_linear: f64,
) -> Option<f64> {
    if !positive22b(tx_power_w, 1.0e15)
        || !positive22b(gain_linear, 1.0e15)
        || !positive22b(wavelength_m, 1.0e9)
        || !positive22b(rcs_m2, 1.0e12)
        || !positive22b(range_m, 1.0e15)
        || !finite_in22b(loss_linear, 1.0, 1.0e12)
    {
        return None;
    }
    // Log domain: formed powers overflow/underflow long
    // before the quotient does.
    ok22b(
        (tx_power_w.ln() + 2.0 * gain_linear.ln() + 2.0 * wavelength_m.ln() + rcs_m2.ln()
            - 3.0 * (4.0 * std::f64::consts::PI).ln()
            - 4.0 * range_m.ln()
            - loss_linear.ln())
        .exp(),
    )
}

/// Maximum range at which received power equals a minimum
/// detectable power (fourth-root form of the range equation).
pub fn radar_max_range_m22(
    tx_power_w: f64,
    gain_linear: f64,
    wavelength_m: f64,
    rcs_m2: f64,
    min_received_w: f64,
    loss_linear: f64,
) -> Option<f64> {
    if !positive22b(tx_power_w, 1.0e15)
        || !positive22b(gain_linear, 1.0e15)
        || !positive22b(wavelength_m, 1.0e9)
        || !positive22b(rcs_m2, 1.0e12)
        || !positive22b(min_received_w, 1.0e15)
        || !finite_in22b(loss_linear, 1.0, 1.0e12)
    {
        return None;
    }
    // Fourth root in log domain: the inside term
    // overflowed to inf before the root (proof round 12).
    ok22b(
        (0.25
            * (tx_power_w.ln() + 2.0 * gain_linear.ln() + 2.0 * wavelength_m.ln() + rcs_m2.ln()
                - 3.0 * (4.0 * std::f64::consts::PI).ln()
                - min_received_w.ln()
                - loss_linear.ln()))
        .exp(),
    )
}

/// FMCW chirp slope: bandwidth over chirp time, Hz/s.
pub fn chirp_slope_hz_s22(bandwidth_hz: f64, chirp_secs: f64) -> Option<f64> {
    if !positive22b(bandwidth_hz, 1.0e15) || !positive22b(chirp_secs, 1.0e4) {
        return None;
    }
    ok22b(bandwidth_hz / chirp_secs)
}

/// FMCW beat frequency for a stationary target:
/// `f_b = 2 R B / (c T_chirp)`.
pub fn fmcw_beat_hz22(range_m: f64, bandwidth_hz: f64, chirp_secs: f64) -> Option<f64> {
    if !nonnegative22b(range_m, 1.0e15)
        || !positive22b(bandwidth_hz, 1.0e15)
        || !positive22b(chirp_secs, 1.0e4)
    {
        return None;
    }
    ok22b(2.0 * range_m * bandwidth_hz / (SPEED_OF_LIGHT22 * chirp_secs))
}

/// Range from an FMCW beat frequency (inverse of
/// [`fmcw_beat_hz22`]).
pub fn fmcw_range_m22(beat_hz: f64, bandwidth_hz: f64, chirp_secs: f64) -> Option<f64> {
    if !nonnegative22b(beat_hz, 1.0e15)
        || !positive22b(bandwidth_hz, 1.0e15)
        || !positive22b(chirp_secs, 1.0e4)
    {
        return None;
    }
    ok22b(beat_hz * SPEED_OF_LIGHT22 * chirp_secs / (2.0 * bandwidth_hz))
}

/// Speed of sound in seawater by the Mackenzie (1981)
/// equation, m/s, from temperature (C), salinity (ppt),
/// and depth (m). Refuses outside the fit's validity range
/// (T 2-30 C, S 25-40 ppt, depth 0-8000 m).
pub fn sonar_speed_mackenzie22(temp_c: f64, salinity_ppt: f64, depth_m: f64) -> Option<f64> {
    if !finite_in22b(temp_c, 2.0, 30.0)
        || !finite_in22b(salinity_ppt, 25.0, 40.0)
        || !finite_in22b(depth_m, 0.0, 8_000.0)
    {
        return None;
    }
    let t = temp_c;
    let s = salinity_ppt;
    let d = depth_m;
    ok22b(
        1448.96 + 4.591 * t - 5.304e-2 * t * t
            + 2.374e-4 * t * t * t
            + 1.340 * (s - 35.0)
            + 1.630e-2 * d
            + 1.675e-7 * d * d
            - 1.025e-2 * t * (s - 35.0)
            - 7.139e-13 * t * d * d * d,
    )
}

/// Sonar range from two-way travel time at a sound speed.
pub fn sonar_range_m22(two_way_secs: f64, speed_m_s: f64) -> Option<f64> {
    echo_distance_m22(two_way_secs, speed_m_s)
}

/// One-way transmission loss, dB: spherical spreading
/// `20 log10(R)` (R in metres, at least 1) plus absorption
/// `alpha * R_km`.
pub fn sonar_transmission_loss_db22(range_m: f64, absorption_db_per_km: f64) -> Option<f64> {
    if !finite_in22b(range_m, 1.0, 1.0e9) || !nonnegative22b(absorption_db_per_km, 1.0e6) {
        return None;
    }
    ok22b(20.0 * range_m.log10() + absorption_db_per_km * range_m / 1_000.0)
}

/// Thorp absorption coefficient in seawater, dB/km, for a
/// frequency in kHz (the classic empirical fit).
pub fn thorp_absorption_db_km22(freq_khz: f64) -> Option<f64> {
    if !positive22b(freq_khz, 1.0e6) {
        return None;
    }
    let f2 = freq_khz * freq_khz;
    ok22b(0.11 * f2 / (1.0 + f2) + 44.0 * f2 / (4_100.0 + f2) + 2.75e-4 * f2 + 0.003)
}

/// Active-sonar equation margin (signal excess), dB:
/// `SL - 2 TL + TS - (NL - DI) - DT`. Positive means
/// detection under the model.
pub fn active_sonar_margin_db22(
    source_level_db: f64,
    transmission_loss_db: f64,
    target_strength_db: f64,
    noise_level_db: f64,
    directivity_index_db: f64,
    detection_threshold_db: f64,
) -> Option<f64> {
    for value in [
        source_level_db,
        transmission_loss_db,
        target_strength_db,
        noise_level_db,
        directivity_index_db,
        detection_threshold_db,
    ] {
        if !finite_in22b(value, -1_000.0, 1_000.0) {
            return None;
        }
    }
    ok22b(
        source_level_db - 2.0 * transmission_loss_db + target_strength_db
            - (noise_level_db - directivity_index_db)
            - detection_threshold_db,
    )
}

/// Passive-sonar equation margin, dB:
/// `SL - TL - (NL - DI) - DT` (one-way loss, no target
/// strength — the target is the source).
pub fn passive_sonar_margin_db22(
    source_level_db: f64,
    transmission_loss_db: f64,
    noise_level_db: f64,
    directivity_index_db: f64,
    detection_threshold_db: f64,
) -> Option<f64> {
    for value in [
        source_level_db,
        transmission_loss_db,
        noise_level_db,
        directivity_index_db,
        detection_threshold_db,
    ] {
        if !finite_in22b(value, -1_000.0, 1_000.0) {
            return None;
        }
    }
    ok22b(
        source_level_db
            - transmission_loss_db
            - (noise_level_db - directivity_index_db)
            - detection_threshold_db,
    )
}

// ---------------------------------------------------------------------
// Control-system step-response timing. `tau` is a time
// constant in seconds, `zeta` the damping ratio, `wn` the
// undamped natural frequency in rad/s.
// ---------------------------------------------------------------------

/// First-order unit-step response: `1 - exp(-t / tau)`.
pub fn first_order_step22(tau_secs: f64, t_secs: f64) -> Option<f64> {
    if !positive22b(tau_secs, 1.0e12) || !nonnegative22b(t_secs, 1.0e12) {
        return None;
    }
    ok22b(-(-t_secs / tau_secs).exp_m1())
}

/// Time for a first-order step to reach a fraction of final
/// value: `-tau ln(1 - f)`. 63.2% takes one time constant.
pub fn first_order_time_to_fraction22(tau_secs: f64, fraction: f64) -> Option<f64> {
    if !positive22b(tau_secs, 1.0e12) || !finite_in22b(fraction, 0.0, 1.0 - f64::EPSILON) {
        return None;
    }
    ok22b(-tau_secs * (-fraction).ln_1p())
}

/// 10-90% rise time of a first-order system: `tau ln 9`.
pub fn first_order_rise_time22(tau_secs: f64) -> Option<f64> {
    if !positive22b(tau_secs, 1.0e12) {
        return None;
    }
    ok22b(tau_secs * 9f64.ln())
}

/// Settling time of a first-order system into a fractional
/// band around the final value: `tau ln(1 / band)`
/// (2% band is about `3.91 tau`).
pub fn first_order_settling_time22(tau_secs: f64, band_fraction: f64) -> Option<f64> {
    if !positive22b(tau_secs, 1.0e12) || !finite_in22b(band_fraction, f64::MIN_POSITIVE, 1.0) {
        return None;
    }
    ok22b(tau_secs * (1.0 / band_fraction).ln())
}

/// -3 dB bandwidth of a first-order low-pass, Hz:
/// `1 / (2 pi tau)`.
pub fn first_order_bandwidth_hz22(tau_secs: f64) -> Option<f64> {
    if !positive22b(tau_secs, 1.0e12) {
        return None;
    }
    ok22b(1.0 / (2.0 * std::f64::consts::PI * tau_secs))
}

/// Time constant from a -3 dB bandwidth in Hz.
pub fn tau_from_bandwidth_hz22(bandwidth_hz: f64) -> Option<f64> {
    if !positive22b(bandwidth_hz, 1.0e15) {
        return None;
    }
    ok22b(1.0 / (2.0 * std::f64::consts::PI * bandwidth_hz))
}

/// Damped natural frequency `wd = wn sqrt(1 - zeta^2)`,
/// defined for under-damped systems (`zeta < 1`).
pub fn damped_freq_rad_s22(zeta: f64, wn_rad_s: f64) -> Option<f64> {
    if !finite_in22b(zeta, 0.0, 1.0 - f64::EPSILON) || !positive22b(wn_rad_s, 1.0e12) {
        return None;
    }
    ok22b(wn_rad_s * (1.0 - zeta * zeta).sqrt())
}

/// Undamped natural frequency from the damped frequency.
pub fn natural_freq_from_damped22(zeta: f64, wd_rad_s: f64) -> Option<f64> {
    if !finite_in22b(zeta, 0.0, 1.0 - f64::EPSILON) || !positive22b(wd_rad_s, 1.0e12) {
        return None;
    }
    ok22b(wd_rad_s / (1.0 - zeta * zeta).sqrt())
}

/// Fractional overshoot of an under-damped second-order
/// step: `exp(-pi zeta / sqrt(1 - zeta^2))`. `zeta = 0.5`
/// overshoots about 16.3%; `zeta >= 1` never overshoots.
pub fn overshoot_fraction22(zeta: f64) -> Option<f64> {
    if !nonnegative22b(zeta, 1.0e6) {
        return None;
    }
    if zeta >= 1.0 {
        return Some(0.0);
    }
    ok22b((-std::f64::consts::PI * zeta / (1.0 - zeta * zeta).sqrt()).exp())
}

/// Damping ratio that yields a given fractional overshoot
/// (in `(0, 1)`): `|ln Po| / sqrt(pi^2 + ln^2 Po)`.
pub fn zeta_from_overshoot22(overshoot: f64) -> Option<f64> {
    if !finite_in22b(overshoot, f64::MIN_POSITIVE, 1.0 - f64::EPSILON) {
        return None;
    }
    let ln_po = overshoot.ln();
    ok22b(ln_po.abs() / (std::f64::consts::PI.powi(2) + ln_po * ln_po).sqrt())
}

/// Time of the first overshoot peak: `pi / wd`.
pub fn peak_time_secs22(zeta: f64, wn_rad_s: f64) -> Option<f64> {
    ok22b(std::f64::consts::PI / damped_freq_rad_s22(zeta, wn_rad_s)?)
}

/// 0-100% rise time of an under-damped second-order step:
/// `(pi - acos(zeta)) / wd`.
pub fn second_order_rise_time22(zeta: f64, wn_rad_s: f64) -> Option<f64> {
    let wd = damped_freq_rad_s22(zeta, wn_rad_s)?;
    ok22b((std::f64::consts::PI - zeta.acos()) / wd)
}

/// Approximate settling time `4 / (zeta wn)` (2% band) or
/// `3 / (zeta wn)` (5% band) — the standard envelope
/// approximation, labelled as such.
pub fn second_order_settling_time22(zeta: f64, wn_rad_s: f64, band_fraction: f64) -> Option<f64> {
    if !positive22b(zeta, 1.0e6) || !positive22b(wn_rad_s, 1.0e12) {
        return None;
    }
    let numerator = if (band_fraction - 0.02).abs() < 1.0e-12 {
        4.0
    } else if (band_fraction - 0.05).abs() < 1.0e-12 {
        3.0
    } else {
        return None;
    };
    if zeta < 1.0 {
        return ok22b(numerator / (zeta * wn_rad_s));
    }
    // Over/critically damped, the envelope formula is not
    // even qualitatively right (settling grows with zeta
    // through the slow pole; at zeta=100 it reported
    // 0.04 s against a true ~782 s). The step response is
    // monotone here, so bisect the exact response.
    let mut lo = 0.0;
    let mut hi = 1.0 / wn_rad_s;
    for _ in 0..200 {
        match second_order_step22(zeta, wn_rad_s, hi) {
            Some(y) if 1.0 - y > band_fraction => hi *= 2.0,
            Some(_) => break,
            None => return None,
        }
        if !hi.is_finite() {
            return None;
        }
    }
    for _ in 0..200 {
        let mid = 0.5 * (lo + hi);
        match second_order_step22(zeta, wn_rad_s, mid) {
            Some(y) if 1.0 - y > band_fraction => lo = mid,
            Some(_) => hi = mid,
            None => return None,
        }
    }
    ok22b(0.5 * (lo + hi))
}

/// Logarithmic decrement: log ratio of successive same-sign
/// peaks, `2 pi zeta / sqrt(1 - zeta^2)`.
pub fn log_decrement22(zeta: f64) -> Option<f64> {
    if !finite_in22b(zeta, 0.0, 1.0 - f64::EPSILON) {
        return None;
    }
    ok22b(2.0 * std::f64::consts::PI * zeta / (1.0 - zeta * zeta).sqrt())
}

/// Damping ratio from a measured log decrement:
/// `delta / sqrt(4 pi^2 + delta^2)`.
pub fn zeta_from_log_decrement22(delta: f64) -> Option<f64> {
    if !nonnegative22b(delta, 1.0e9) {
        return None;
    }
    ok22b(delta / (4.0 * std::f64::consts::PI.powi(2) + delta * delta).sqrt())
}

/// Decay ratio (successive peak ratio): `exp(-delta)`,
/// equivalently overshoot squared.
pub fn decay_ratio22(zeta: f64) -> Option<f64> {
    ok22b((-log_decrement22(zeta)?).exp())
}

/// Exact unit-step response of the standard second-order
/// system `wn^2 / (s^2 + 2 zeta wn s + wn^2)` for under-,
/// critically, and over-damped cases.
pub fn second_order_step22(zeta: f64, wn_rad_s: f64, t_secs: f64) -> Option<f64> {
    if !nonnegative22b(zeta, 1.0e6)
        || !positive22b(wn_rad_s, 1.0e12)
        || !nonnegative22b(t_secs, 1.0e12)
    {
        return None;
    }
    if t_secs == 0.0 {
        return Some(0.0);
    }
    let x = wn_rad_s * t_secs;
    if x <= 1.0 && zeta * x <= 1.0 {
        // Taylor series in x = wn t. Every closed form
        // below cancels to exactly 0 at tiny t (the
        // response is ~x^2/2, far below the f64 grid at
        // 1). Coefficients from y'' + 2 zeta y' + y = 1,
        // y(0) = y'(0) = 0; with x and zeta*x at most 1
        // the terms decay factorially.
        let (mut c_n, mut c_next) = (0.0f64, 0.0f64); // c_0, c_1
        let mut sum = 0.0;
        let mut x_pow = x * x; // x^(n+2) for n = 0
        for n in 0..200usize {
            let nf = n as f64;
            let rhs = if n == 0 { 1.0 } else { 0.0 };
            let c_n2 = (rhs - 2.0 * zeta * (nf + 1.0) * c_next - c_n) / ((nf + 2.0) * (nf + 1.0));
            let term = c_n2 * x_pow;
            sum += term;
            if n > 4 && term.abs() <= 1e-18 * sum.abs() {
                break;
            }
            c_n = c_next;
            c_next = c_n2;
            x_pow *= x;
        }
        return ok22b(sum);
    }
    if zeta < 1.0 {
        let wd = wn_rad_s * (1.0 - zeta * zeta).sqrt();
        let phi = zeta.acos();
        let envelope = (-zeta * wn_rad_s * t_secs).exp() / (1.0 - zeta * zeta).sqrt();
        return ok22b(1.0 - envelope * (wd * t_secs + phi).sin());
    }
    if (zeta - 1.0).abs() <= 1.0e-12 {
        let x = wn_rad_s * t_secs;
        return ok22b(1.0 - (-x).exp() * (1.0 + x));
    }
    // Over-damped: two real poles s1 (slow) and s2 (fast).
    // zeta - root cancels at large zeta; use the product
    // form (zeta - root)(zeta + root) = 1.
    let root = (zeta * zeta - 1.0).sqrt();
    let slow = wn_rad_s / (zeta + root);
    let fast = wn_rad_s * (zeta + root);
    // exp_m1 form of 1 - (fast e^{-slow t} - slow
    // e^{-fast t}) / (fast - slow), accurate when the
    // fast pole has decayed but the slow one has barely
    // moved.
    ok22b(
        (fast * (-(-slow * t_secs).exp_m1()) - slow * (-(-fast * t_secs).exp_m1())) / (fast - slow),
    )
}

/// Poles of the standard second-order system as
/// `(real, imag)` pairs.
pub fn second_order_poles22(zeta: f64, wn_rad_s: f64) -> Option<[(f64, f64); 2]> {
    if !nonnegative22b(zeta, 1.0e6) || !positive22b(wn_rad_s, 1.0e12) {
        return None;
    }
    if zeta < 1.0 {
        let real = -zeta * wn_rad_s;
        let imag = wn_rad_s * (1.0 - zeta * zeta).sqrt();
        return Some([(real, imag), (real, -imag)]);
    }
    let root = (zeta * zeta - 1.0).sqrt();
    Some([
        (-wn_rad_s / (zeta + root), 0.0),
        (-wn_rad_s * (zeta + root), 0.0),
    ])
}

/// Summary metrics of a second-order step response.
/// Overshoot/peak/rise fields are `None` when not
/// under-damped; settling uses the envelope approximation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SecondOrderMetrics22 {
    /// Fractional overshoot (0 when not under-damped).
    pub overshoot: f64,
    /// Time of first peak, seconds, when under-damped.
    pub peak_time_secs: Option<f64>,
    /// 0-100% rise time, seconds, when under-damped.
    pub rise_time_secs: Option<f64>,
    /// Approximate 2% settling time, seconds.
    pub settling_2pct_secs: f64,
    /// Damped frequency, rad/s, when under-damped.
    pub damped_freq_rad_s: Option<f64>,
}

/// Step-response metrics for `(zeta, wn)`.
pub fn second_order_metrics22(zeta: f64, wn_rad_s: f64) -> Option<SecondOrderMetrics22> {
    if !positive22b(zeta, 1.0e6) || !positive22b(wn_rad_s, 1.0e12) {
        return None;
    }
    let metrics = SecondOrderMetrics22 {
        overshoot: overshoot_fraction22(zeta)?,
        peak_time_secs: peak_time_secs22(zeta, wn_rad_s),
        rise_time_secs: second_order_rise_time22(zeta, wn_rad_s),
        settling_2pct_secs: second_order_settling_time22(zeta, wn_rad_s, 0.02)?,
        damped_freq_rad_s: damped_freq_rad_s22(zeta, wn_rad_s),
    };
    // None peak/rise/damped fields are the documented
    // not-under-damped sentinel; an under-damped system
    // whose peak time overflows must refuse whole rather
    // than wear that shape (proof 25).
    if zeta < 1.0
        && (metrics.peak_time_secs.is_none()
            || metrics.rise_time_secs.is_none()
            || metrics.damped_freq_rad_s.is_none())
    {
        return None;
    }
    Some(metrics)
}

/// Resonant peak magnitude (linear) of the standard
/// second-order low-pass, for `zeta < 1/sqrt(2)`:
/// `1 / (2 zeta sqrt(1 - zeta^2))`.
pub fn resonant_peak22(zeta: f64) -> Option<f64> {
    if !finite_in22b(zeta, f64::MIN_POSITIVE, std::f64::consts::FRAC_1_SQRT_2) {
        return None;
    }
    if zeta >= std::f64::consts::FRAC_1_SQRT_2 {
        return None;
    }
    ok22b(1.0 / (2.0 * zeta * (1.0 - zeta * zeta).sqrt()))
}

/// Resonant frequency `wn sqrt(1 - 2 zeta^2)`, defined for
/// `zeta < 1/sqrt(2)`.
pub fn resonant_freq_rad_s22(zeta: f64, wn_rad_s: f64) -> Option<f64> {
    if !nonnegative22b(zeta, std::f64::consts::FRAC_1_SQRT_2)
        || zeta >= std::f64::consts::FRAC_1_SQRT_2
        || !positive22b(wn_rad_s, 1.0e12)
    {
        return None;
    }
    ok22b(wn_rad_s * (1.0 - 2.0 * zeta * zeta).sqrt())
}

/// Approximate closed-loop bandwidth `2 zeta wn` is not
/// used here; this is the exact -3 dB bandwidth of the
/// standard second-order low-pass:
/// `wn sqrt(1 - 2z^2 + sqrt(4z^4 - 4z^2 + 2))`.
pub fn second_order_bandwidth_rad_s22(zeta: f64, wn_rad_s: f64) -> Option<f64> {
    if !nonnegative22b(zeta, 1.0e6) || !positive22b(wn_rad_s, 1.0e12) {
        return None;
    }
    let z2 = zeta * zeta;
    // Rationalised: (sqrt(4z^4-4z^2+2) + 1 - 2z^2) times
    // (sqrt(4z^4-4z^2+2) + 2z^2 - 1) equals 1, so the
    // inner term is the reciprocal of the second factor.
    // The direct form cancels to exactly 0 for large zeta
    // (proof round 7: zeta=1e6 reported zero bandwidth).
    let denom = (4.0 * z2 * z2 - 4.0 * z2 + 2.0).sqrt() + 2.0 * z2 - 1.0;
    if !(denom > 0.0) {
        return None;
    }
    ok22b(wn_rad_s / denom.sqrt())
}

/// Delay margin: extra pure delay a loop tolerates before
/// instability, `phase_margin_rad / crossover_rad_s`,
/// seconds. Phase margin is given in degrees.
pub fn delay_margin_secs22(phase_margin_deg: f64, crossover_rad_s: f64) -> Option<f64> {
    if !finite_in22b(phase_margin_deg, -360.0, 360.0) || !positive22b(crossover_rad_s, 1.0e15) {
        return None;
    }
    ok22b(phase_margin_deg.to_radians() / crossover_rad_s)
}

/// Phase lag a pure delay adds at a frequency, degrees:
/// `360 f delay` (unwrapped; may exceed 360).
pub fn phase_lag_delay_deg22(delay_secs: f64, freq_hz: f64) -> Option<f64> {
    if !nonnegative22b(delay_secs, 1.0e9) || !nonnegative22b(freq_hz, 1.0e15) {
        return None;
    }
    ok22b(360.0 * freq_hz * delay_secs)
}

/// Gain margin in dB from the loop gain magnitude at the
/// phase crossover: `-20 log10(|L|)`.
pub fn gain_margin_db22(gain_at_phase_crossover: f64) -> Option<f64> {
    if !positive22b(gain_at_phase_crossover, 1.0e300) {
        return None;
    }
    ok22b(-20.0 * gain_at_phase_crossover.log10())
}

/// Controller form for Ziegler-Nichols tuning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZnController22 {
    /// Proportional only.
    P,
    /// Proportional-integral.
    Pi,
    /// Proportional-integral-derivative.
    Pid,
}

/// Ziegler-Nichols gains `(Kp, Ti_secs, Td_secs)`; `Ti`/`Td`
/// are `None` for terms the controller form does not have.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PidGains22 {
    /// Proportional gain.
    pub kp: f64,
    /// Integral time, seconds.
    pub ti_secs: Option<f64>,
    /// Derivative time, seconds.
    pub td_secs: Option<f64>,
}

/// Ziegler-Nichols ultimate-gain tuning from the ultimate
/// gain `Ku` and ultimate period `Pu` (seconds).
pub fn ziegler_nichols_ultimate22(
    ku: f64,
    pu_secs: f64,
    form: ZnController22,
) -> Option<PidGains22> {
    if !positive22b(ku, 1.0e12) || !positive22b(pu_secs, 1.0e9) {
        return None;
    }
    Some(match form {
        ZnController22::P => PidGains22 {
            kp: 0.5 * ku,
            ti_secs: None,
            td_secs: None,
        },
        ZnController22::Pi => PidGains22 {
            kp: 0.45 * ku,
            ti_secs: Some(pu_secs / 1.2),
            td_secs: None,
        },
        ZnController22::Pid => PidGains22 {
            kp: 0.6 * ku,
            ti_secs: Some(0.5 * pu_secs),
            td_secs: Some(0.125 * pu_secs),
        },
    })
}

/// Ziegler-Nichols reaction-curve PID tuning for a
/// first-order-plus-dead-time process with gain `k`,
/// dead time `dead_secs`, and time constant `tau_secs`:
/// `Kp = 1.2 tau / (k dead)`, `Ti = 2 dead`, `Td = 0.5 dead`.
pub fn ziegler_nichols_reaction22(
    process_gain: f64,
    dead_secs: f64,
    tau_secs: f64,
) -> Option<PidGains22> {
    if !positive22b(process_gain, 1.0e12)
        || !positive22b(dead_secs, 1.0e9)
        || !positive22b(tau_secs, 1.0e12)
    {
        return None;
    }
    // Scaled quotient: sequential division overflowed in
    // the intermediate although kp is representable
    // (proof 25).
    let kp = scaled_prod_div22b(&[1.2, tau_secs], &[process_gain, dead_secs]);
    let ti = 2.0 * dead_secs;
    let td = 0.5 * dead_secs;
    if kp.is_finite() && ti.is_finite() && td.is_finite() {
        Some(PidGains22 {
            kp,
            ti_secs: Some(ti),
            td_secs: Some(td),
        })
    } else {
        None
    }
}

/// First-order-plus-dead-time step response: zero until the
/// dead time elapses, then `K (1 - exp(-(t - L) / tau))`.
pub fn fopdt_step22(process_gain: f64, dead_secs: f64, tau_secs: f64, t_secs: f64) -> Option<f64> {
    if !finite_in22b(process_gain, -1.0e12, 1.0e12)
        || !nonnegative22b(dead_secs, 1.0e9)
        || !positive22b(tau_secs, 1.0e12)
        || !nonnegative22b(t_secs, 1.0e12)
    {
        return None;
    }
    if t_secs <= dead_secs {
        return Some(0.0);
    }
    // exp_m1 form: 1 - exp(-x) cancels to 0 for tiny x.
    ok22b(process_gain * (-(-(t_secs - dead_secs) / tau_secs).exp_m1()))
}

/// Equivalent delay of a zero-order hold: half the sample
/// period.
pub fn zoh_equivalent_delay_secs22(sample_period_secs: f64) -> Option<f64> {
    if !positive22b(sample_period_secs, 1.0e9) {
        return None;
    }
    ok22b(sample_period_secs / 2.0)
}

/// Samples per time constant at a sample period — a quick
/// discretisation sanity figure (10-20 is a common rule).
pub fn samples_per_time_constant22(tau_secs: f64, sample_period_secs: f64) -> Option<f64> {
    if !positive22b(tau_secs, 1.0e12) || !positive22b(sample_period_secs, 1.0e9) {
        return None;
    }
    ok22b(tau_secs / sample_period_secs)
}

/// Discrete pole from a continuous pole under exact
/// (zero-order-hold) discretisation: `z = exp(s T)`.
pub fn discrete_pole22(continuous_pole: f64, sample_period_secs: f64) -> Option<f64> {
    if !finite_in22b(continuous_pole, -1.0e12, 1.0e12) || !positive22b(sample_period_secs, 1.0e9) {
        return None;
    }
    ok22b((continuous_pole * sample_period_secs).exp())
}

/// Aliased (folded) frequency of a tone sampled at
/// `sample_rate_hz`: `|f - round(f / fs) fs|`, in
/// `[0, fs/2]`.
pub fn alias_freq_hz22(freq_hz: f64, sample_rate_hz: f64) -> Option<f64> {
    if !nonnegative22b(freq_hz, 1.0e15) || !positive22b(sample_rate_hz, 1.0e15) {
        return None;
    }
    // Exact remainder, then fold: the round(f/fs)*fs form
    // returned values far outside [0, fs/2] at tiny fs.
    let remainder = freq_hz % sample_rate_hz;
    ok22b(remainder.min(sample_rate_hz - remainder))
}

/// Time for a slew-rate-limited output to move by `delta`:
/// `|delta| / slew_rate`.
pub fn slew_time_secs22(delta: f64, slew_rate_per_sec: f64) -> Option<f64> {
    if !finite_in22b(delta, -1.0e15, 1.0e15) || !positive22b(slew_rate_per_sec, 1.0e15) {
        return None;
    }
    ok22b(delta.abs() / slew_rate_per_sec)
}

/// Position of a slew-rate-limited ramp toward `target`
/// after `t_secs`, starting from `start`.
pub fn slew_limited_position22(
    start: f64,
    target: f64,
    slew_rate_per_sec: f64,
    t_secs: f64,
) -> Option<f64> {
    if !finite_in22b(start, -1.0e15, 1.0e15)
        || !finite_in22b(target, -1.0e15, 1.0e15)
        || !positive22b(slew_rate_per_sec, 1.0e15)
        || !nonnegative22b(t_secs, 1.0e12)
    {
        return None;
    }
    let max_move = slew_rate_per_sec * t_secs;
    let wanted = target - start;
    ok22b(start + wanted.clamp(-max_move, max_move))
}

/// Time for an integrator with gain `ki` (per second) under
/// constant `error` to wind up to `output_limit`:
/// `limit / (ki * |error|)`. Zero error never winds up.
pub fn integrator_windup_time22(error: f64, ki_per_sec: f64, output_limit: f64) -> Option<f64> {
    if !finite_in22b(error, -1.0e15, 1.0e15)
        || error == 0.0
        || !positive22b(ki_per_sec, 1.0e15)
        || !positive22b(output_limit, 1.0e15)
    {
        return None;
    }
    ok22b(output_limit / (ki_per_sec * error.abs()))
}

/// Maximum phase lead of a lead compensator with ratio
/// `alpha` in `(0, 1)`, degrees:
/// `asin((1 - alpha) / (1 + alpha))`.
pub fn lead_max_phase_deg22(alpha: f64) -> Option<f64> {
    if !finite_in22b(alpha, f64::MIN_POSITIVE, 1.0 - f64::EPSILON) {
        return None;
    }
    ok22b(((1.0 - alpha) / (1.0 + alpha)).asin().to_degrees())
}

/// Frequency of maximum lead for `(1 + T s) / (1 + alpha T s)`:
/// `1 / (T sqrt(alpha))` rad/s.
pub fn lead_centre_freq_rad_s22(alpha: f64, t_secs: f64) -> Option<f64> {
    if !finite_in22b(alpha, f64::MIN_POSITIVE, 1.0 - f64::EPSILON) || !positive22b(t_secs, 1.0e12) {
        return None;
    }
    ok22b(1.0 / (t_secs * alpha.sqrt()))
}

/// Steady-state error to a unit step for a type-0 loop with
/// position constant `kp`: `1 / (1 + kp)`.
pub fn ess_step22(kp: f64) -> Option<f64> {
    if !nonnegative22b(kp, 1.0e15) {
        return None;
    }
    ok22b(1.0 / (1.0 + kp))
}

/// Steady-state error to a unit ramp for a type-1 loop with
/// velocity constant `kv`: `1 / kv`.
pub fn ess_ramp22(kv: f64) -> Option<f64> {
    if !positive22b(kv, 1.0e15) {
        return None;
    }
    ok22b(1.0 / kv)
}

/// Steady-state error to a unit parabola for a type-2 loop
/// with acceleration constant `ka`: `1 / ka`.
pub fn ess_parabola22(ka: f64) -> Option<f64> {
    if !positive22b(ka, 1.0e15) {
        return None;
    }
    ok22b(1.0 / ka)
}

/// Bode magnitude (linear) of a first-order low-pass with
/// DC gain 1 at angular frequency `w`: `1 / sqrt(1 + (w tau)^2)`.
pub fn bode_mag_first_order22(tau_secs: f64, w_rad_s: f64) -> Option<f64> {
    if !positive22b(tau_secs, 1.0e12) || !nonnegative22b(w_rad_s, 1.0e15) {
        return None;
    }
    let x = w_rad_s * tau_secs;
    // hypot, not sqrt(1 + x^2): x can reach 1e27 inside the
    // input caps, where squaring overflowed and reported a
    // false exact 0 instead of ~1e-27.
    ok22b(1.0 / 1.0f64.hypot(x))
}

/// Bode phase (degrees) of a first-order low-pass:
/// `-atan(w tau)`.
pub fn bode_phase_first_order_deg22(tau_secs: f64, w_rad_s: f64) -> Option<f64> {
    if !positive22b(tau_secs, 1.0e12) || !nonnegative22b(w_rad_s, 1.0e15) {
        return None;
    }
    ok22b(-(w_rad_s * tau_secs).atan().to_degrees())
}

/// Bode magnitude (linear) of the standard second-order
/// low-pass at `w`, with `r = w / wn`:
/// `1 / sqrt((1 - r^2)^2 + (2 zeta r)^2)`.
pub fn bode_mag_second_order22(zeta: f64, wn_rad_s: f64, w_rad_s: f64) -> Option<f64> {
    if !nonnegative22b(zeta, 1.0e6)
        || !positive22b(wn_rad_s, 1.0e12)
        || !nonnegative22b(w_rad_s, 1.0e15)
    {
        return None;
    }
    let r = w_rad_s / wn_rad_s;
    if r > 1.0 {
        // Scale by 1/r^2 (as the phase below scales by
        // 1/r): at r = 1e160 (wn = 1e-145, w = 1e15, both
        // inside the caps) r*r overflowed inside hypot's
        // argument and reported a false exact 0, where the
        // true magnitude ~1/r^2 = 1e-320 is a representable
        // subnormal. inv*inv, not 1/(r*r), for the same
        // reason.
        let inv = 1.0 / r;
        return ok22b(inv * inv / (1.0 - inv * inv).hypot(2.0 * zeta * inv));
    }
    let real = 1.0 - r * r;
    let imag = 2.0 * zeta * r;
    // hypot, not sqrt(real^2 + imag^2): squaring overflowed
    // for large r and reported a false exact 0 (proof 14).
    ok22b(1.0 / real.hypot(imag))
}

/// Bode phase (degrees) of the standard second-order
/// low-pass: `-atan2(2 zeta r, 1 - r^2)`, from 0 to -180.
pub fn bode_phase_second_order_deg22(zeta: f64, wn_rad_s: f64, w_rad_s: f64) -> Option<f64> {
    if !nonnegative22b(zeta, 1.0e6)
        || !positive22b(wn_rad_s, 1.0e12)
        || !nonnegative22b(w_rad_s, 1.0e15)
    {
        return None;
    }
    let r = w_rad_s / wn_rad_s;
    if r == 0.0 {
        return Some(0.0);
    }
    // Scale atan2 arguments by 1/r: at huge r both
    // arguments overflowed and atan2(inf, -inf) fabricated
    // -135 degrees instead of approaching -180.
    ok22b(-(2.0 * zeta).atan2(1.0 / r - r).to_degrees())
}

/// Gain-crossover frequency of `K / (tau s + 1)` for
/// `K > 1`: `sqrt(K^2 - 1) / tau` rad/s.
pub fn gain_crossover_first_order22(gain_k: f64, tau_secs: f64) -> Option<f64> {
    if !finite_in22b(gain_k, 1.0 + f64::EPSILON, 1.0e15) || !positive22b(tau_secs, 1.0e12) {
        return None;
    }
    ok22b((gain_k * gain_k - 1.0).sqrt() / tau_secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(actual: f64, expected: f64, tol: f64) {
        assert!(
            (actual - expected).abs() <= tol,
            "expected {expected}, got {actual}"
        );
    }

    #[test]
    fn sound_speed_and_delays() {
        // 343 m/s at 20 C, 331.3 at 0 C.
        close(speed_of_sound_air22(20.0).unwrap(), 343.2, 0.2);
        close(speed_of_sound_air22(0.0).unwrap(), 331.3, 1.0e-9);
        close(speed_of_sound_linear22(20.0).unwrap(), 343.42, 0.01);
        close(mach_number22(343.2, 20.0).unwrap(), 1.0, 0.001);
        // 1 kHz wavelength about 34.3 cm; period 1 ms.
        close(wavelength_m22(1_000.0, 343.0).unwrap(), 0.343, 1.0e-12);
        close(
            freq_from_wavelength22(0.343, 343.0).unwrap(),
            1_000.0,
            1.0e-9,
        );
        close(period_ms22(1_000.0).unwrap(), 1.0, 1.0e-12);
        // Echo from 171.5 m returns in 1 s at 343 m/s.
        close(echo_distance_m22(1.0, 343.0).unwrap(), 171.5, 1.0e-12);
        close(echo_time_secs22(171.5, 343.0).unwrap(), 1.0, 1.0e-12);
        // About 2.91 ms per metre at 20 C; 10 m delay tower
        // needs about 29.1 ms, i.e. ~1400 samples at 48 kHz.
        close(delay_ms_for_distance22(1.0, 20.0).unwrap(), 2.914, 0.002);
        let delay = delay_ms_for_distance22(10.0, 20.0).unwrap();
        close(samples_for_delay22(delay, 48_000.0).unwrap(), 1_398.7, 1.0);
        close(delay_ms_for_samples22(48, 48_000.0).unwrap(), 1.0, 1.0e-12);
        // Comb filter from 1 ms: notches 500/1500, peaks 0/1000.
        close(comb_notch_freq22(0.001, 0).unwrap(), 500.0, 1.0e-9);
        close(comb_notch_freq22(0.001, 1).unwrap(), 1_500.0, 1.0e-9);
        close(comb_peak_freq22(0.001, 1).unwrap(), 1_000.0, 1.0e-9);
    }

    #[test]
    fn spl_sums_and_leq() {
        // 1 Pa is about 94 dB SPL; 20 uPa is 0 dB.
        close(spl_from_pressure22(1.0).unwrap(), 93.979, 0.001);
        close(spl_from_pressure22(20.0e-6).unwrap(), 0.0, 1.0e-12);
        close(pressure_from_spl22(94.0).unwrap(), 1.0024, 0.001);
        // Doubling distance: -6.02 dB.
        close(spl_at_distance22(90.0, 1.0, 2.0).unwrap(), 83.979, 0.001);
        close(spl_at_distance22(90.0, 1.0, 10.0).unwrap(), 70.0, 1.0e-9);
        // Two equal incoherent sources: +3.01 dB; ten: +10.
        close(spl_sum22(&[80.0, 80.0]).unwrap(), 83.010, 0.001);
        close(spl_sum22(&[80.0; 10]).unwrap(), 90.0, 1.0e-9);
        close(spl_sum22(&[80.0]).unwrap(), 80.0, 1.0e-9);
        // Leq: half the time at 90, half at 70 -> about 87.
        let leq = leq_db22(&[(1.0, 90.0), (1.0, 70.0)]).unwrap();
        close(leq, 87.032, 0.001);
        close(leq_db22(&[(60.0, 85.0)]).unwrap(), 85.0, 1.0e-9);
        assert_eq!(spl_sum22(&[]), None);
        assert_eq!(spl_sum22(&vec![80.0; MAX_ITEMS22B + 1]), None);
    }

    #[test]
    fn reverberation_models() {
        // Room 10x6x3 = 180 m^3, A = 30 sabins: RT60 ~0.97 s.
        let rt = sabine_rt60_22(180.0, 30.0).unwrap();
        close(rt, 0.161 * 180.0 / 30.0, 0.002);
        // Inverse recovers the absorption.
        close(absorption_for_rt60_22(180.0, rt).unwrap(), 30.0, 1.0e-9);
        // Eyring with S = 216 m^2 (this room's surface),
        // alpha = 30/216: slightly below Sabine.
        let eyring = eyring_rt60_22(180.0, 216.0, 30.0 / 216.0).unwrap();
        assert!(eyring < rt && eyring > 0.85, "Eyring {eyring}");
        // For tiny alpha Eyring approaches Sabine.
        let small = eyring_rt60_22(180.0, 216.0, 0.001).unwrap();
        close(small, sabine_rt60_22(180.0, 0.216).unwrap(), 0.1);
        // Millington-Sette with uniform alpha equals Eyring.
        let ms = millington_sette_rt60_22(180.0, &[(108.0, 30.0 / 216.0), (108.0, 30.0 / 216.0)])
            .unwrap();
        close(ms, eyring, 1.0e-9);
        assert_eq!(millington_sette_rt60_22(180.0, &[(100.0, 0.0)]), None);
        // Room constant and critical distance.
        let r = room_constant22(216.0, 0.25).unwrap();
        close(r, 72.0, 1.0e-12);
        // Q = 2: Dc = sqrt(144 / (16 pi)) = 1.69 m.
        close(critical_distance_m22(2.0, r).unwrap(), 1.6926, 0.001);
        // Schroeder: 2000 sqrt(1/180) = 149 Hz.
        close(schroeder_freq22(1.0, 180.0).unwrap(), 149.07, 0.01);
        // Mean free path 4*180/216 = 3.33 m; ~103 refl/s.
        close(
            mean_free_path_m22(180.0, 216.0).unwrap(),
            10.0 / 3.0,
            1.0e-12,
        );
        close(reflections_per_sec22(180.0, 216.0).unwrap(), 102.9, 0.1);
    }

    #[test]
    fn modes_pipes_strings() {
        // Axial mode along 10 m: 17.15 Hz fundamental at 343.
        close(
            room_mode_freq22(10.0, 6.0, 3.0, 1, 0, 0, 343.0).unwrap(),
            17.15,
            1.0e-12,
        );
        // Tangential (1,1,0): (343/2) sqrt(0.01 + 1/36).
        let tangential = room_mode_freq22(10.0, 6.0, 3.0, 1, 1, 0, 343.0).unwrap();
        close(tangential, 33.34, 0.01);
        assert_eq!(room_mode_freq22(10.0, 6.0, 3.0, 0, 0, 0, 343.0), None);
        assert_eq!(
            axial_modes22(10.0, 343.0, 3).unwrap(),
            vec![17.15, 34.3, 51.45]
        );
        close(node_spacing_m22(343.0, 343.0).unwrap(), 0.5, 1.0e-12);
        // Open pipe 0.5 m: fundamental 343 Hz; closed pipe of
        // the same length: 171.5 Hz, next 3x that.
        close(open_pipe_freq22(0.5, 0.0, 1, 343.0).unwrap(), 343.0, 1.0e-9);
        close(open_pipe_freq22(0.5, 0.0, 2, 343.0).unwrap(), 686.0, 1.0e-9);
        close(
            closed_pipe_freq22(0.5, 0.0, 1, 343.0).unwrap(),
            171.5,
            1.0e-9,
        );
        close(
            closed_pipe_freq22(0.5, 0.0, 2, 343.0).unwrap(),
            514.5,
            1.0e-9,
        );
        // End correction lowers the pitch.
        assert!(
            open_pipe_freq22(0.5, 0.02, 1, 343.0).unwrap()
                < open_pipe_freq22(0.5, 0.0, 1, 343.0).unwrap()
        );
        // Guitar-ish string: L=0.65, T=70 N, mu=0.005 kg/m.
        let f = string_freq22(0.65, 70.0, 0.005).unwrap();
        close(f, 91.017, 0.01);
        close(string_tension22(0.65, f, 0.005).unwrap(), 70.0, 1.0e-9);
    }

    #[test]
    fn doppler_pitch_and_weighting() {
        // Source approaching at 34.3 m/s (Mach 0.1): f x 1/0.9.
        close(
            doppler_sound22(1_000.0, 343.0, 34.3, 0.0).unwrap(),
            1_111.11,
            0.01,
        );
        // Observer approaching at the same speed: f x 1.1.
        close(
            doppler_sound22(1_000.0, 343.0, 0.0, 34.3).unwrap(),
            1_100.0,
            1.0e-9,
        );
        assert_eq!(doppler_sound22(1_000.0, 343.0, 343.0, 0.0), None);
        close(beat_freq22(440.0, 442.0).unwrap(), 2.0, 1.0e-12);
        // Octave is 1200 cents; semitone 100.
        close(cents_between22(440.0, 880.0).unwrap(), 1_200.0, 1.0e-9);
        close(ratio_from_cents22(100.0).unwrap(), 1.059_463, 1.0e-6);
        // A4 = 440, middle C (60) = 261.63.
        close(note_freq22(69, 440.0).unwrap(), 440.0, 1.0e-12);
        close(note_freq22(60, 440.0).unwrap(), 261.626, 0.001);
        close(midi_from_freq22(261.626, 440.0).unwrap(), 60.0, 0.001);
        assert_eq!(note_freq22(128, 440.0), None);
        // A-weighting landmarks: ~0 dB at 1 kHz, -19.1 at 100.
        close(a_weighting_db22(1_000.0).unwrap(), 0.0, 0.05);
        close(a_weighting_db22(100.0).unwrap(), -19.1, 0.15);
        close(a_weighting_db22(10_000.0).unwrap(), -2.5, 0.3);
        // Octave band around 1 kHz: 707 to 1414 Hz.
        let (lo, hi) = octave_band_edges22(1_000.0).unwrap();
        close(lo, 707.11, 0.01);
        close(hi, 1_414.21, 0.01);
        let (lo3, hi3) = third_octave_band_edges22(1_000.0).unwrap();
        close(hi3 / lo3, 2f64.powf(1.0 / 3.0), 1.0e-12);
        // Haas zones.
        assert_eq!(haas_zone22(0.5), Some(HaasZone22::Summing));
        assert_eq!(haas_zone22(10.0), Some(HaasZone22::Precedence));
        assert_eq!(haas_zone22(40.0), Some(HaasZone22::Transition));
        assert_eq!(haas_zone22(100.0), Some(HaasZone22::Echo));
        assert_eq!(haas_zone22(-1.0), None);
    }

    #[test]
    fn radar_timing_basics() {
        // 1 us two-way is about 149.9 m of range.
        close(radar_range_m22(1.0e-6).unwrap(), 149.896, 0.001);
        close(radar_two_way_secs22(149.896).unwrap(), 1.0e-6, 1.0e-11);
        close(lidar_tof_ns22(150.0).unwrap(), 1_000.69, 0.01);
        // 150 MHz bandwidth -> ~1 m resolution.
        close(range_resolution_m22(150.0e6).unwrap(), 0.9993, 0.001);
        close(bandwidth_for_resolution22(1.0).unwrap(), 149.896e6, 0.001e6);
        // PRF 1 kHz -> 150 km unambiguous; inverse agrees.
        close(max_unambiguous_range_m22(1_000.0).unwrap(), 149_896.0, 1.0);
        close(
            prf_for_unambiguous_range22(149_896.0).unwrap(),
            1_000.0,
            0.01,
        );
        // 1 us pulse blinds the first ~150 m.
        close(blind_range_m22(1.0e-6).unwrap(), 149.896, 0.001);
        // Duty: 1 us at 1 kHz PRF is 0.1%.
        close(radar_duty_cycle22(1.0e-6, 1_000.0).unwrap(), 0.001, 1.0e-12);
        assert_eq!(radar_duty_cycle22(0.01, 1_000.0), None);
        close(radar_avg_power_w22(10_000.0, 0.001).unwrap(), 10.0, 1.0e-12);
        close(pulse_energy_j22(10_000.0, 1.0e-6).unwrap(), 0.01, 1.0e-15);
        close(pulses_in_dwell22(1_000.0, 0.05).unwrap(), 50.0, 1.0e-12);
        // Pulse compression: 10 MHz x 10 us = 100 (20 dB).
        close(
            pulse_compression_gain22(10.0e6, 10.0e-6).unwrap(),
            100.0,
            1.0e-9,
        );
        close(db_from_linear22(100.0).unwrap(), 20.0, 1.0e-12);
        close(linear_from_db22(30.0).unwrap(), 1_000.0, 1.0e-9);
    }

    #[test]
    fn radar_doppler_and_range_equation() {
        // X-band lambda 3 cm: 30 m/s closing -> 2 kHz Doppler.
        close(doppler_shift_hz22(30.0, 0.03).unwrap(), 2_000.0, 1.0e-9);
        close(
            velocity_from_doppler22(2_000.0, SPEED_OF_LIGHT22 / 0.03).unwrap(),
            30.0,
            1.0e-6,
        );
        // PRF 10 kHz at 3 cm: unambiguous to 75 m/s.
        close(
            max_unambiguous_velocity22(10_000.0, 0.03).unwrap(),
            75.0,
            1.0e-12,
        );
        // 50 ms dwell at 3 cm: 0.3 m/s velocity resolution.
        close(velocity_resolution22(0.03, 0.05).unwrap(), 0.3, 1.0e-12);
        // Aperture 1 m^2, 60% eff, 3 cm: gain ~8378 (39.2 dBi).
        let gain = aperture_gain22(1.0, 0.6, 0.03).unwrap();
        close(gain, 8_377.6, 1.0);
        close(db_from_linear22(gain).unwrap(), 39.23, 0.01);
        close(beamwidth_deg22(0.03, 1.0).unwrap(), 1.719, 0.001);
        // Range equation scaling: doubling range costs 16x.
        let near = radar_received_power_w22(10_000.0, gain, 0.03, 1.0, 10_000.0, 1.0).unwrap();
        let far = radar_received_power_w22(10_000.0, gain, 0.03, 1.0, 20_000.0, 1.0).unwrap();
        close(near / far, 16.0, 1.0e-9);
        // Max range at that received power recovers 10 km.
        close(
            radar_max_range_m22(10_000.0, gain, 0.03, 1.0, near, 1.0).unwrap(),
            10_000.0,
            1.0e-6,
        );
        assert_eq!(
            radar_received_power_w22(10_000.0, gain, 0.03, 1.0, 10_000.0, 0.5),
            None
        );
    }

    #[test]
    fn fmcw_and_sonar() {
        // 1 GHz chirp in 100 us: slope 1e13 Hz/s; a target at
        // 150 m beats at 2*150*1e9/(c*1e-4) = 10.007 MHz.
        close(chirp_slope_hz_s22(1.0e9, 100.0e-6).unwrap(), 1.0e13, 1.0);
        let beat = fmcw_beat_hz22(150.0, 1.0e9, 100.0e-6).unwrap();
        close(beat, 10.006_9e6, 0.001e6);
        close(
            fmcw_range_m22(beat, 1.0e9, 100.0e-6).unwrap(),
            150.0,
            1.0e-9,
        );
        // Mackenzie at 10 C, 35 ppt, surface: about 1490 m/s.
        let c = sonar_speed_mackenzie22(10.0, 35.0, 0.0).unwrap();
        close(c, 1_489.8, 0.5);
        // Warmer, saltier, deeper is faster.
        assert!(sonar_speed_mackenzie22(20.0, 35.0, 0.0).unwrap() > c);
        assert!(sonar_speed_mackenzie22(10.0, 38.0, 0.0).unwrap() > c);
        assert!(sonar_speed_mackenzie22(10.0, 35.0, 1_000.0).unwrap() > c);
        // Outside validity refuses.
        assert_eq!(sonar_speed_mackenzie22(40.0, 35.0, 0.0), None);
        assert_eq!(sonar_speed_mackenzie22(10.0, 10.0, 0.0), None);
        // Sonar range: 2 s two-way at 1500 m/s is 1500 m.
        close(sonar_range_m22(2.0, 1_500.0).unwrap(), 1_500.0, 1.0e-12);
        // TL at 1 km with 1 dB/km absorption: 60 + 1 dB.
        close(
            sonar_transmission_loss_db22(1_000.0, 1.0).unwrap(),
            61.0,
            1.0e-12,
        );
        // Thorp at 10 kHz: about 1.19 dB/km; rises with freq.
        close(thorp_absorption_db_km22(10.0).unwrap(), 1.187, 0.01);
        assert!(thorp_absorption_db_km22(100.0).unwrap() > thorp_absorption_db_km22(10.0).unwrap());
        // Sonar equations.
        close(
            active_sonar_margin_db22(220.0, 60.0, 10.0, 70.0, 20.0, 10.0).unwrap(),
            50.0,
            1.0e-12,
        );
        close(
            passive_sonar_margin_db22(150.0, 60.0, 70.0, 20.0, 10.0).unwrap(),
            30.0,
            1.0e-12,
        );
    }

    #[test]
    fn first_order_control() {
        // At t = tau the step reaches 1 - 1/e = 63.2%.
        close(
            first_order_step22(2.0, 2.0).unwrap(),
            1.0 - 1.0 / std::f64::consts::E,
            1.0e-12,
        );
        close(first_order_step22(2.0, 0.0).unwrap(), 0.0, 0.0);
        close(
            first_order_time_to_fraction22(2.0, 1.0 - 1.0 / std::f64::consts::E).unwrap(),
            2.0,
            1.0e-12,
        );
        // Rise time tau ln 9; 2% settling tau ln 50.
        close(first_order_rise_time22(1.0).unwrap(), 2.197_2, 0.001);
        close(
            first_order_settling_time22(1.0, 0.02).unwrap(),
            3.912,
            0.001,
        );
        close(
            first_order_settling_time22(1.0, 0.05).unwrap(),
            2.995_7,
            0.001,
        );
        // Bandwidth of tau = 1/(2 pi) is 1 Hz, and inverse.
        close(
            first_order_bandwidth_hz22(1.0 / (2.0 * std::f64::consts::PI)).unwrap(),
            1.0,
            1.0e-12,
        );
        close(tau_from_bandwidth_hz22(1.0).unwrap(), 0.159_155, 0.000_001);
        // Bode: at w = 1/tau, magnitude 1/sqrt(2), phase -45.
        close(
            bode_mag_first_order22(0.5, 2.0).unwrap(),
            std::f64::consts::FRAC_1_SQRT_2,
            1.0e-12,
        );
        close(
            bode_phase_first_order_deg22(0.5, 2.0).unwrap(),
            -45.0,
            1.0e-12,
        );
        // Gain crossover of K=2, tau=1: sqrt(3) rad/s.
        close(
            gain_crossover_first_order22(2.0, 1.0).unwrap(),
            3f64.sqrt(),
            1.0e-12,
        );
        assert_eq!(gain_crossover_first_order22(0.5, 1.0), None);
    }

    #[test]
    fn second_order_control() {
        // zeta = 0.5: overshoot 16.3%, wd = wn * 0.866.
        close(overshoot_fraction22(0.5).unwrap(), 0.163_03, 0.000_1);
        close(zeta_from_overshoot22(0.163_03).unwrap(), 0.5, 0.001);
        close(overshoot_fraction22(1.0).unwrap(), 0.0, 0.0);
        close(overshoot_fraction22(2.0).unwrap(), 0.0, 0.0);
        close(damped_freq_rad_s22(0.5, 10.0).unwrap(), 8.660_3, 0.001);
        close(
            natural_freq_from_damped22(0.5, 8.660_3).unwrap(),
            10.0,
            0.001,
        );
        // Peak time pi/wd; rise (pi - pi/3)/wd.
        close(peak_time_secs22(0.5, 10.0).unwrap(), 0.362_76, 0.000_1);
        close(
            second_order_rise_time22(0.5, 10.0).unwrap(),
            0.241_84,
            0.000_1,
        );
        // Settling approximations: 4/(0.5*10) and 3/(0.5*10).
        close(
            second_order_settling_time22(0.5, 10.0, 0.02).unwrap(),
            0.8,
            1.0e-12,
        );
        close(
            second_order_settling_time22(0.5, 10.0, 0.05).unwrap(),
            0.6,
            1.0e-12,
        );
        assert_eq!(second_order_settling_time22(0.5, 10.0, 0.01), None);
        // Log decrement and decay ratio = overshoot^2.
        let delta = log_decrement22(0.5).unwrap();
        close(delta, 3.627_6, 0.001);
        close(zeta_from_log_decrement22(delta).unwrap(), 0.5, 1.0e-12);
        close(
            decay_ratio22(0.5).unwrap(),
            overshoot_fraction22(0.5).unwrap().powi(2),
            1.0e-12,
        );
        // Exact step at the peak time is 1 + overshoot.
        let peak = peak_time_secs22(0.5, 10.0).unwrap();
        close(
            second_order_step22(0.5, 10.0, peak).unwrap(),
            1.0 + overshoot_fraction22(0.5).unwrap(),
            1.0e-9,
        );
        // Long-time step settles to 1 in all three regimes.
        for zeta in [0.3, 1.0, 2.0] {
            close(second_order_step22(zeta, 10.0, 5.0).unwrap(), 1.0, 0.001);
            close(second_order_step22(zeta, 10.0, 0.0).unwrap(), 0.0, 0.0);
        }
        // Critically damped at wn t = 1: 1 - 2/e = 0.264.
        close(
            second_order_step22(1.0, 10.0, 0.1).unwrap(),
            1.0 - 2.0 / std::f64::consts::E,
            1.0e-12,
        );
        // Over-damped is slower than critically damped here.
        assert!(
            second_order_step22(2.0, 10.0, 0.1).unwrap()
                < second_order_step22(1.0, 10.0, 0.1).unwrap()
        );
        // Poles: complex pair, then real pair.
        let poles = second_order_poles22(0.5, 10.0).unwrap();
        close(poles[0].0, -5.0, 1.0e-12);
        close(poles[0].1, 8.660_3, 0.001);
        close(poles[1].1, -8.660_3, 0.001);
        let real_poles = second_order_poles22(2.0, 10.0).unwrap();
        close(real_poles[0].0, -2.679_5, 0.001);
        close(real_poles[1].0, -37.320_5, 0.001);
        // Metrics bundle agrees with the pieces.
        let metrics = second_order_metrics22(0.5, 10.0).unwrap();
        close(metrics.overshoot, 0.163_03, 0.000_1);
        close(metrics.settling_2pct_secs, 0.8, 1.0e-12);
        assert!(metrics.peak_time_secs.is_some());
        let overdamped = second_order_metrics22(2.0, 10.0).unwrap();
        assert!(overdamped.peak_time_secs.is_none());
        close(overdamped.overshoot, 0.0, 0.0);
    }

    #[test]
    fn resonance_margins_and_bode() {
        // zeta = 0.1: resonant peak about 5.03 (14 dB).
        close(resonant_peak22(0.1).unwrap(), 5.025_2, 0.001);
        assert_eq!(resonant_peak22(0.8), None);
        close(resonant_freq_rad_s22(0.1, 10.0).unwrap(), 9.899_5, 0.001);
        // Bandwidth at zeta = 1/sqrt(2) equals wn (Butterworth).
        close(
            second_order_bandwidth_rad_s22(std::f64::consts::FRAC_1_SQRT_2, 10.0).unwrap(),
            10.0,
            1.0e-9,
        );
        // Delay margin: 60 degrees at 10 rad/s = 0.1047 s.
        close(delay_margin_secs22(60.0, 10.0).unwrap(), 0.104_72, 0.000_01);
        // 1 ms delay at 1 kHz is 360 degrees of lag.
        close(
            phase_lag_delay_deg22(0.001, 1_000.0).unwrap(),
            360.0,
            1.0e-12,
        );
        close(phase_lag_delay_deg22(0.001, 100.0).unwrap(), 36.0, 1.0e-12);
        // Gain margin: |L| = 0.5 at phase crossover -> +6 dB.
        close(gain_margin_db22(0.5).unwrap(), 6.020_6, 0.001);
        close(gain_margin_db22(2.0).unwrap(), -6.020_6, 0.001);
        // Bode second order: at w = wn magnitude 1/(2 zeta),
        // phase -90 degrees.
        close(
            bode_mag_second_order22(0.25, 10.0, 10.0).unwrap(),
            2.0,
            1.0e-12,
        );
        close(
            bode_phase_second_order_deg22(0.25, 10.0, 10.0).unwrap(),
            -90.0,
            1.0e-12,
        );
        close(
            bode_mag_second_order22(0.25, 10.0, 0.0).unwrap(),
            1.0,
            1.0e-12,
        );
        close(
            bode_phase_second_order_deg22(0.25, 10.0, 0.0).unwrap(),
            0.0,
            1.0e-12,
        );
        // Lead compensator alpha = 0.1: max lead about 54.9 deg.
        close(lead_max_phase_deg22(0.1).unwrap(), 54.90, 0.01);
        close(lead_centre_freq_rad_s22(0.1, 0.01).unwrap(), 316.23, 0.01);
    }

    #[test]
    fn tuning_sampling_and_limits() {
        // Ziegler-Nichols ultimate: Ku=10, Pu=2 s.
        let pid = ziegler_nichols_ultimate22(10.0, 2.0, ZnController22::Pid).unwrap();
        close(pid.kp, 6.0, 1.0e-12);
        close(pid.ti_secs.unwrap(), 1.0, 1.0e-12);
        close(pid.td_secs.unwrap(), 0.25, 1.0e-12);
        let pi = ziegler_nichols_ultimate22(10.0, 2.0, ZnController22::Pi).unwrap();
        close(pi.kp, 4.5, 1.0e-12);
        assert!(pi.td_secs.is_none());
        let p = ziegler_nichols_ultimate22(10.0, 2.0, ZnController22::P).unwrap();
        close(p.kp, 5.0, 1.0e-12);
        assert!(p.ti_secs.is_none());
        // Reaction curve: K=2, L=1, tau=10 -> Kp=6, Ti=2, Td=0.5.
        let reaction = ziegler_nichols_reaction22(2.0, 1.0, 10.0).unwrap();
        close(reaction.kp, 6.0, 1.0e-12);
        close(reaction.ti_secs.unwrap(), 2.0, 1.0e-12);
        close(reaction.td_secs.unwrap(), 0.5, 1.0e-12);
        // FOPDT: nothing until dead time, 63% of K at L + tau.
        close(fopdt_step22(2.0, 1.0, 10.0, 0.5).unwrap(), 0.0, 0.0);
        close(
            fopdt_step22(2.0, 1.0, 10.0, 11.0).unwrap(),
            2.0 * (1.0 - 1.0 / std::f64::consts::E),
            1.0e-12,
        );
        // Sampling helpers.
        close(zoh_equivalent_delay_secs22(0.01).unwrap(), 0.005, 1.0e-15);
        close(
            samples_per_time_constant22(1.0, 0.05).unwrap(),
            20.0,
            1.0e-12,
        );
        close(
            discrete_pole22(-1.0, 0.1).unwrap(),
            (-0.1f64).exp(),
            1.0e-15,
        );
        // Aliasing: 30 kHz sampled at 48 kHz folds to 18 kHz;
        // 60 kHz folds to 12 kHz; 10 kHz passes unchanged.
        close(
            alias_freq_hz22(30_000.0, 48_000.0).unwrap(),
            18_000.0,
            1.0e-9,
        );
        close(
            alias_freq_hz22(60_000.0, 48_000.0).unwrap(),
            12_000.0,
            1.0e-9,
        );
        close(
            alias_freq_hz22(10_000.0, 48_000.0).unwrap(),
            10_000.0,
            1.0e-9,
        );
        close(
            alias_freq_hz22(24_000.0, 48_000.0).unwrap(),
            24_000.0,
            1.0e-9,
        );
        // Slew limiting and integrator windup.
        close(slew_time_secs22(10.0, 2.0).unwrap(), 5.0, 1.0e-12);
        close(
            slew_limited_position22(0.0, 10.0, 2.0, 3.0).unwrap(),
            6.0,
            1.0e-12,
        );
        close(
            slew_limited_position22(0.0, 10.0, 2.0, 9.0).unwrap(),
            10.0,
            1.0e-12,
        );
        close(
            slew_limited_position22(10.0, 0.0, 2.0, 3.0).unwrap(),
            4.0,
            1.0e-12,
        );
        close(
            integrator_windup_time22(2.0, 0.5, 10.0).unwrap(),
            10.0,
            1.0e-12,
        );
        assert_eq!(integrator_windup_time22(0.0, 0.5, 10.0), None);
        // Steady-state error constants.
        close(ess_step22(9.0).unwrap(), 0.1, 1.0e-12);
        close(ess_ramp22(5.0).unwrap(), 0.2, 1.0e-12);
        close(ess_parabola22(4.0).unwrap(), 0.25, 1.0e-12);
    }

    #[test]
    fn hostile_inputs_refused() {
        assert_eq!(speed_of_sound_air22(f64::NAN), None);
        assert_eq!(speed_of_sound_air22(-300.0), None);
        assert_eq!(spl_sum22(&[80.0, f64::INFINITY]), None);
        assert_eq!(leq_db22(&vec![(1.0, 80.0); MAX_ITEMS22B + 1]), None);
        assert_eq!(sabine_rt60_22(180.0, 0.0), None);
        assert_eq!(eyring_rt60_22(180.0, 216.0, 1.0), None);
        assert_eq!(
            room_mode_freq22(10.0, 6.0, 3.0, u32::MAX, 0, 0, 343.0),
            None
        );
        assert_eq!(axial_modes22(10.0, 343.0, usize::MAX), None);
        assert_eq!(comb_notch_freq22(0.001, u32::MAX), None);
        assert_eq!(radar_range_m22(-1.0), None);
        assert_eq!(range_resolution_m22(0.0), None);
        assert_eq!(sonar_speed_mackenzie22(f64::NAN, 35.0, 0.0), None);
        assert_eq!(thorp_absorption_db_km22(-10.0), None);
        assert_eq!(first_order_step22(0.0, 1.0), None);
        assert_eq!(second_order_step22(-0.5, 10.0, 1.0), None);
        assert_eq!(second_order_step22(0.5, f64::INFINITY, 1.0), None);
        assert_eq!(overshoot_fraction22(f64::NAN), None);
        assert_eq!(alias_freq_hz22(1_000.0, 0.0), None);
        assert_eq!(
            ziegler_nichols_ultimate22(0.0, 2.0, ZnController22::Pid),
            None
        );
        assert_eq!(delay_ms_for_samples22(u64::MAX, 48_000.0), None);
    }
}
