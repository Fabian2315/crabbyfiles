//! Leap-18 depth: horology (pendulum period/length with
//! circular error, thermal and gravity rate terms, balance
//! frequency / beat error / lift-angle amplitude, gear-train
//! ratios with continued-fraction approximation, rating-nut
//! correction, amplitude-decay Q, chronometer rate fitting);
//! Aztec calendars (Tonalpohualli 260-day, Xiuhpohualli
//! 365-day with nemontemi, year bearers, the 52-year
//! Calendar Round, correlation-parameterised conversion and
//! next-reading search) and the Balinese/Javanese Pawukon
//! 210-day cycle (wuku, saptawara, pancawara/pasaran, weton
//! with neptu, Galungan/Kuningan/Saraswati/Pagerwesi);
//! exoplanet transit ephemerides (linear and quadratic
//! epoch fits with covariance, O-C residuals, phase,
//! duration/depth geometry, stellar-density a/R*, SNR);
//! uneven-sampling spectral analysis (Lomb-Scargle
//! periodogram with false-alarm estimate, DFT power,
//! phase folding/binning, PDM and string-length period
//! searches, sinusoidal fits, daily-alias window); and
//! scheduling depth (permutation flow-shop makespan,
//! Johnson's rule, NEH and CDS heuristics, lower bounds,
//! machine idle/utilisation, and PERT three-point project
//! analysis with critical path and completion probability).
//! Earlier leaps covered none of these: no mechanical-clock
//! physics, no Mesoamerican or Pawukon calendars (Leap-8
//! did Maya, Leap-17 Chinese), no transit timing, no
//! periodograms (Leap-12/14 did autocorrelation/resampling),
//! and no flow-shop/PERT (Leap-9/12 did single-machine and
//! assignment optimisation, deterministic CPM).
//!
//! Everything is pure and deterministic: callers pass
//! measurements, dates, samples and jobs in; hostile inputs
//! (oversized slices, non-finite floats, forged date structs
//! re-validated through their constructors, instants and
//! counts near the `i64` extremes — `unsigned_abs` bound
//! checks so `i64::MIN` is refused, never wrapped, and
//! `i128` widening where sums/differences of `i64`s are
//! taken) are refused or capped instead of panicking;
//! arithmetic on caller-controlled values is checked or
//! saturating and every list result and search loop is
//! bounded by the caps below. Honest limits: pendulum and
//! balance formulas are the standard small-model physics
//! (no escapement recoil, air buoyancy, or suspension
//! flexure beyond the stated terms); the Aztec default
//! correlation is one published convention (Caso-style,
//! year beginning 12 March) and correlations are disputed
//! by days — every conversion takes the correlation as a
//! parameter so callers can substitute their own; the
//! Pawukon anchor is the attested Galungan of 2024-02-28
//! (Buda Kliwon Dungulan), which also reproduces Jumat
//! Legi on 1945-08-17; transit geometry assumes a circular
//! orbit and a uniform stellar disc (no limb darkening);
//! Lomb-Scargle false-alarm figures use the standard
//! exponential approximation, not a bootstrap; NEH/CDS are
//! heuristics (Johnson's rule is optimal for two machines),
//! and PERT completion probabilities use the normal
//! approximation over the critical path only.

use crate::planner::CivilDate;
use crate::time::{civil_from_days, days_from_civil, is_valid_date};
use std::cmp::Ordering;

/// Most gear pairs in one train evaluation.
pub const MAX_GEAR_PAIRS18: usize = 64;
/// Largest tooth count accepted for one wheel/pinion.
pub const MAX_GEAR_TEETH18: i64 = 1_000_000;
/// Most rate observations in one chronometer fit.
pub const MAX_RATE_OBS18: usize = 4_096;
/// Most transits one window query returns.
pub const MAX_TRANSITS18: usize = 4_096;
/// Most timed transits in one ephemeris fit.
pub const MAX_TIMED_TRANSITS18: usize = 4_096;
/// Most samples in one spectral analysis.
pub const MAX_SPECTRAL_SAMPLES18: usize = 8_192;
/// Most frequencies/periods in one spectral scan.
pub const MAX_SPECTRAL_GRID18: usize = 8_192;
/// Cap on samples x grid points in one spectral scan, so a
/// hostile grid cannot turn into unbounded work.
pub const MAX_SPECTRAL_WORK18: usize = 16_777_216;
/// Most phase bins in one folded profile.
pub const MAX_PHASE_BINS18: usize = 1_024;
/// Most jobs in one flow-shop problem.
pub const MAX_FLOW_JOBS18: usize = 512;
/// Most machines in one flow-shop problem.
pub const MAX_FLOW_MACHINES18: usize = 32;
/// NEH is cubic-ish; it refuses larger job counts.
pub const MAX_NEH_JOBS18: usize = 128;
/// Most tasks in one PERT network.
pub const MAX_PERT_TASKS18: usize = 1_024;
/// Most predecessor edges in one PERT network.
pub const MAX_PERT_EDGES18: usize = 16_384;
/// Calendar Round length in days: lcm(260, 365).
pub const CALENDAR_ROUND_DAYS18: i64 = 18_980;
/// Pawukon cycle length in days: 30 wuku x 7 days.
pub const PAWUKON_DAYS18: i64 = 210;
/// Standard gravity, m/s^2.
pub const STANDARD_GRAVITY18: f64 = 9.806_65;
/// Instants (unix seconds) beyond this magnitude are
/// refused by the transit entry points (about +-31,700
/// years, far inside `i64`/`f64` exact-integer range).
pub const MAX_UNIX_MAGNITUDE18: i64 = 1_000_000_000_000;

fn finite_in18(value: f64, lo: f64, hi: f64) -> bool {
    value.is_finite() && value >= lo && value <= hi
}

fn positive18(value: f64, hi: f64) -> bool {
    value.is_finite() && value > 0.0 && value <= hi
}

/// Re-validate a possibly forged `CivilDate` (its fields are
/// public) through the constructor, returning its day count.
fn checked_days18(date: CivilDate) -> Option<i64> {
    let valid = CivilDate::new(date.year, date.month, date.day)?;
    Some(days_from_civil(valid.year, valid.month, valid.day))
}

fn date_from_days18(days: i64) -> Option<CivilDate> {
    if days.unsigned_abs() > 4_000_000 {
        return None;
    }
    let (y, m, d) = civil_from_days(days);
    CivilDate::new(y, m, d)
}

fn cmp_f64_18(a: f64, b: f64) -> Ordering {
    a.partial_cmp(&b).unwrap_or(Ordering::Equal)
}

// ---------- horology: pendulum ----------

/// Small-amplitude pendulum period `2*pi*sqrt(L/g)` seconds
/// for length `length_m` metres under gravity `g`.
pub fn pendulum_period18(length_m: f64, g: f64) -> Option<f64> {
    if !positive18(length_m, 1_000.0) || !finite_in18(g, 0.1, 100.0) {
        return None;
    }
    Some(2.0 * std::f64::consts::PI * (length_m / g).sqrt())
}

/// Inverse of [`pendulum_period18`]: length for a target
/// period. A seconds pendulum (T = 2 s) is ~0.994 m.
pub fn pendulum_length18(period_s: f64, g: f64) -> Option<f64> {
    if !positive18(period_s, 3_600.0) || !finite_in18(g, 0.1, 100.0) {
        return None;
    }
    let half = period_s / (2.0 * std::f64::consts::PI);
    Some(g * half * half)
}

/// Beats (half-periods) per hour for a pendulum period.
pub fn pendulum_bph18(period_s: f64) -> Option<f64> {
    if !positive18(period_s, 3_600.0) {
        return None;
    }
    // Subnormal periods overflow the reciprocal: refuse
    // instead of reporting Some(inf) (proof round 12).
    let bph = 7_200.0 / period_s;
    bph.is_finite().then_some(bph)
}

/// Circular-error factor: a pendulum swinging with
/// half-amplitude `amplitude_deg` runs slower than the
/// small-angle period by this factor (>= 1), from the
/// series `1 + t^2/16 + 11 t^4/3072 + 173 t^6/737280`
/// with `t` the half-amplitude in radians.
pub fn circular_error_factor18(amplitude_deg: f64) -> Option<f64> {
    if !finite_in18(amplitude_deg, 0.0, 80.0) {
        return None;
    }
    let t = amplitude_deg.to_radians();
    let t2 = t * t;
    Some(1.0 + t2 / 16.0 + 11.0 * t2 * t2 / 3_072.0 + 173.0 * t2 * t2 * t2 / 737_280.0)
}

/// Pendulum period including circular error at the given
/// half-amplitude.
pub fn pendulum_period_amplitude18(length_m: f64, g: f64, amplitude_deg: f64) -> Option<f64> {
    Some(pendulum_period18(length_m, g)? * circular_error_factor18(amplitude_deg)?)
}

/// Clock rate error in seconds per day (positive = gains)
/// when the actual period is `period_ratio` times the
/// period the dial assumes: `86400 * (1/ratio - 1)`.
pub fn rate_secs_per_day18(period_ratio: f64) -> Option<f64> {
    if !positive18(period_ratio, 1e6) {
        return None;
    }
    // (1 - ratio)/ratio: no reciprocal-minus-one
    // cancellation near ratio 1, and a subnormal ratio
    // refuses instead of reporting Some(inf).
    let rate = 86_400.0 * (1.0 - period_ratio) / period_ratio;
    rate.is_finite().then_some(rate)
}

/// Rate change (s/day) from a fractional length change:
/// period scales with `sqrt(1 + frac)`.
pub fn rate_from_length_frac18(frac: f64) -> Option<f64> {
    if !finite_in18(frac, -0.99, 1e6) {
        return None;
    }
    // 86400 * (1/sqrt(1+frac) - 1) via log1p/expm1:
    // 1 + frac cancels for tiny frac, reading a real
    // rate change as exactly zero.
    Some(86_400.0 * (-0.5 * frac.ln_1p()).exp_m1())
}

/// Thermal rate error (s/day) for a pendulum rod with
/// linear expansion coefficient `alpha_per_k` (steel
/// ~1.2e-5, invar ~1e-6, wood along grain ~5e-6) warmed by
/// `delta_k` kelvin. Warming lengthens the rod: the clock
/// loses.
pub fn thermal_rate18(alpha_per_k: f64, delta_k: f64) -> Option<f64> {
    if !finite_in18(alpha_per_k, -1e-3, 1e-3) || !finite_in18(delta_k, -200.0, 200.0) {
        return None;
    }
    rate_from_length_frac18(alpha_per_k * delta_k)
}

/// Gravity (m/s^2) at latitude/altitude, Somigliana-style
/// sea-level term plus the free-air correction. A pendulum
/// regulated at the equator gains at the poles.
pub fn gravity_at18(lat_deg: f64, altitude_m: f64) -> Option<f64> {
    if !finite_in18(lat_deg, -90.0, 90.0) || !finite_in18(altitude_m, -500.0, 20_000.0) {
        return None;
    }
    let s = lat_deg.to_radians().sin();
    let s2 = (2.0 * lat_deg.to_radians()).sin();
    Some(9.780_327 * (1.0 + 0.005_302_4 * s * s - 0.000_005_8 * s2 * s2) - 3.086e-6 * altitude_m)
}

/// Rate change (s/day) moving a pendulum clock from
/// gravity `g_from` to `g_to` without re-regulation.
pub fn gravity_rate18(g_from: f64, g_to: f64) -> Option<f64> {
    if !finite_in18(g_from, 0.1, 100.0) || !finite_in18(g_to, 0.1, 100.0) {
        return None;
    }
    rate_secs_per_day18((g_from / g_to).sqrt())
}

/// Fractional length change needed to correct a rate error
/// of `rate_s_per_day` (positive = gaining, so the pendulum
/// must lengthen): approximately `2 * rate / 86400`, exact
/// form `1/(1 - rate/86400)^2 - 1` for the period ratio.
pub fn length_frac_to_correct18(rate_s_per_day: f64) -> Option<f64> {
    if !finite_in18(rate_s_per_day, -40_000.0, 40_000.0) {
        return None;
    }
    // Displayed rate r means period ratio q with
    // r = 86400(1/q - 1); correcting needs period scaled by
    // 1/q, i.e. length scaled by 1/q^2 = (1 + r/86400)^2.
    // log1p/expm1 keeps tiny rates from cancelling to 0.
    Some((2.0 * (rate_s_per_day / 86_400.0).ln_1p()).exp_m1())
}

/// Rating-nut turns to correct a rate error: positive turns
/// raise the bob (shorten, speed up) by `thread_pitch_mm`
/// per turn on a pendulum of `length_m`. To correct a
/// gaining clock the result is negative (lower the bob).
pub fn rating_nut_turns18(rate_s_per_day: f64, length_m: f64, thread_pitch_mm: f64) -> Option<f64> {
    let frac = length_frac_to_correct18(rate_s_per_day)?;
    if !positive18(length_m, 1_000.0) || !positive18(thread_pitch_mm, 100.0) {
        return None;
    }
    // Length must change by frac*length; raising the bob
    // shortens, so turns = -delta_length / pitch.
    Some(-frac * length_m * 1_000.0 / thread_pitch_mm)
}

/// Quality factor Q from free amplitude decay: amplitude
/// falls from `a_start` to `a_end` over `cycles` full
/// oscillations, `Q = pi * cycles / ln(a_start/a_end)`.
pub fn amplitude_decay_q18(a_start: f64, a_end: f64, cycles: f64) -> Option<f64> {
    if !positive18(a_start, 1e9) || !positive18(a_end, 1e9) || a_end >= a_start {
        return None;
    }
    if !positive18(cycles, 1e9) {
        return None;
    }
    // ln(a_start/a_end) without forming the ratio, which
    // overflows to inf (Q = 0) for extreme decays;
    // log1p form when the ratio is near 1.
    let log_ratio = if a_start <= 2.0 * a_end {
        ((a_start - a_end) / a_end).ln_1p()
    } else {
        a_start.ln() - a_end.ln()
    };
    Some(std::f64::consts::PI * cycles / log_ratio)
}

// ---------- horology: balance & escapement ----------

/// Balance frequency in Hz from beats per hour
/// (28,800 bph = 4 Hz, the common modern rate).
pub fn bph_to_hz18(bph: f64) -> Option<f64> {
    if !positive18(bph, 1e7) {
        return None;
    }
    Some(bph / 7_200.0)
}

/// Inverse of [`bph_to_hz18`].
pub fn hz_to_bph18(hz: f64) -> Option<f64> {
    if !positive18(hz, 1e5) {
        return None;
    }
    Some(hz * 7_200.0)
}

/// Seconds between beats at `bph` (0.125 s at 28,800 bph).
pub fn beat_interval18(bph: f64) -> Option<f64> {
    if !positive18(bph, 1e7) {
        return None;
    }
    let interval = 3_600.0 / bph;
    interval.is_finite().then_some(interval)
}

/// Signed beat error in milliseconds from alternating
/// tick/tock intervals: half their difference. Zero is in
/// beat; watchmakers aim for under ~0.5 ms.
pub fn beat_error_ms18(tick_ms: f64, tock_ms: f64) -> Option<f64> {
    if !positive18(tick_ms, 60_000.0) || !positive18(tock_ms, 60_000.0) {
        return None;
    }
    Some((tick_ms - tock_ms) / 2.0)
}

/// Balance amplitude (degrees, one side) from the lift
/// angle and the measured lift time, as a timing machine
/// computes it: `A = (lift/2) / sin(pi * t_lift / T)` where
/// `T` is the full balance period. `None` when the inputs
/// would imply an amplitude over 360 degrees.
pub fn balance_amplitude18(lift_angle_deg: f64, lift_time_ms: f64, bph: f64) -> Option<f64> {
    if !finite_in18(lift_angle_deg, 1.0, 90.0) || !positive18(lift_time_ms, 60_000.0) {
        return None;
    }
    bph_to_hz18(bph)?;
    // Full balance period in ms: 7200/bph seconds.
    let period_ms = 7_200_000.0 / bph;
    if lift_time_ms >= period_ms / 2.0 {
        return None;
    }
    let s = (std::f64::consts::PI * lift_time_ms / period_ms).sin();
    if s <= 0.0 {
        return None;
    }
    let amp = (lift_angle_deg / 2.0) / s;
    if amp > 360.0 {
        None
    } else {
        Some(amp)
    }
}

/// Escape-wheel revolutions per hour: a club-tooth wheel
/// advances one tooth pitch per beat, so a wheel with
/// `teeth` teeth makes `bph / teeth` revolutions per hour.
pub fn escape_wheel_rph18(bph: f64, teeth: i64) -> Option<f64> {
    if !positive18(bph, 1e7) || !(5..=200).contains(&teeth) {
        return None;
    }
    Some(bph / teeth as f64)
}

/// Power reserve in hours from mainspring barrel turns and
/// the barrel-to-centre-wheel ratio (centre wheel turns
/// once per hour): `turns * ratio`.
pub fn power_reserve_hours18(barrel_turns: f64, barrel_to_centre_ratio: f64) -> Option<f64> {
    if !positive18(barrel_turns, 1_000.0) || !positive18(barrel_to_centre_ratio, 1_000.0) {
        return None;
    }
    Some(barrel_turns * barrel_to_centre_ratio)
}

// ---------- horology: gear trains ----------

/// One wheel/pinion mesh: `driver` teeth driving `driven`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GearPair18 {
    pub driver: i64,
    pub driven: i64,
}

fn valid_pair18(p: &GearPair18) -> bool {
    (1..=MAX_GEAR_TEETH18).contains(&p.driver) && (1..=MAX_GEAR_TEETH18).contains(&p.driven)
}

fn gcd128_18(mut a: i128, mut b: i128) -> i128 {
    a = a.unsigned_abs() as i128;
    b = b.unsigned_abs() as i128;
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Overall ratio of a gear train (output speed / input
/// speed) as a reduced exact fraction `(num, den)`.
/// `None` for empty/oversized trains, invalid tooth counts,
/// or fractions that overflow `i128` before reduction
/// (each step is reduced, so this needs absurd teeth).
pub fn gear_train_ratio18(pairs: &[GearPair18]) -> Option<(i128, i128)> {
    if pairs.is_empty() || pairs.len() > MAX_GEAR_PAIRS18 {
        return None;
    }
    if pairs.iter().any(|p| !valid_pair18(p)) {
        return None;
    }
    // Cancel every driver against every driven before
    // multiplying anything: reducing only the running
    // fraction made the ordering alone overflow i128 for
    // an exact 1:1 train (seven 1e6:1 meshes, then seven
    // 1:1e6). At most 64 pairs, so the pairwise gcd scan
    // is bounded and small.
    let mut drivers: Vec<i128> = pairs.iter().map(|p| p.driver as i128).collect();
    let mut drivens: Vec<i128> = pairs.iter().map(|p| p.driven as i128).collect();
    for driver in &mut drivers {
        for driven in &mut drivens {
            let g = gcd128_18(*driver, *driven).max(1);
            *driver /= g;
            *driven /= g;
        }
    }
    let (mut num, mut den): (i128, i128) = (1, 1);
    for driver in drivers {
        num = num.checked_mul(driver)?;
    }
    for driven in drivens {
        den = den.checked_mul(driven)?;
    }
    Some((num, den))
}

/// Overall gear ratio as a float (see
/// [`gear_train_ratio18`]).
pub fn gear_ratio_f64_18(pairs: &[GearPair18]) -> Option<f64> {
    let (num, den) = gear_train_ratio18(pairs)?;
    Some(num as f64 / den as f64)
}

/// Output revolutions per hour for an input shaft speed.
pub fn gear_output_rph18(input_rph: f64, pairs: &[GearPair18]) -> Option<f64> {
    if !finite_in18(input_rph, -1e9, 1e9) {
        return None;
    }
    Some(input_rph * gear_ratio_f64_18(pairs)?)
}

/// Continued-fraction convergents of `target` with
/// denominator at most `max_den`, as `(num, den)` pairs in
/// order of increasing accuracy. The classic way to find
/// wheel/pinion counts approximating an irrational ratio
/// (e.g. sidereal vs solar gearing).
pub fn ratio_convergents18(target: f64, max_den: i64) -> Option<Vec<(i64, i64)>> {
    if !positive18(target, 1e12) || !(1..=MAX_GEAR_TEETH18).contains(&max_den) {
        return None;
    }
    let mut out = Vec::new();
    let (mut n2, mut n1): (i128, i128) = (0, 1);
    let (mut d2, mut d1): (i128, i128) = (1, 0);
    let mut x = target;
    for _ in 0..64 {
        if !x.is_finite() || x > 1e15 {
            break;
        }
        let a = x.floor() as i128;
        let n = a.checked_mul(n1)?.checked_add(n2)?;
        let d = a.checked_mul(d1)?.checked_add(d2)?;
        if d > max_den as i128 {
            break;
        }
        if d >= 1 && n >= 1 && n <= i64::MAX as i128 {
            out.push((n as i64, d as i64));
        }
        n2 = n1;
        n1 = n;
        d2 = d1;
        d1 = d;
        let frac = x - a as f64;
        if frac < 1e-12 {
            break;
        }
        x = 1.0 / frac;
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Best single wheel/pinion pair approximating `target`
/// ratio with both counts in `min_teeth..=max_teeth`,
/// returned as `(driver, driven, relative_error)`.
/// Exhaustive but capped: the count range may span at most
/// 2,000 values.
pub fn best_gear_pair18(target: f64, min_teeth: i64, max_teeth: i64) -> Option<(i64, i64, f64)> {
    if !positive18(target, 1e9)
        || min_teeth < 1
        || max_teeth > MAX_GEAR_TEETH18
        || max_teeth < min_teeth
        || max_teeth - min_teeth > 2_000
    {
        return None;
    }
    let mut best: Option<(i64, i64, f64)> = None;
    for driver in min_teeth..=max_teeth {
        for driven in min_teeth..=max_teeth {
            let err = ((driver as f64 / driven as f64) - target).abs() / target;
            if best.map_or(true, |(_, _, e)| err < e) {
                best = Some((driver, driven, err));
            }
        }
    }
    best
}

/// Best compound (two-pair) approximation to `target` with
/// all four counts in `min_teeth..=max_teeth` (range span
/// capped at 160). Returns the two pairs and the relative
/// error. Meet-in-the-middle over sorted single ratios.
pub fn best_compound_gears18(
    target: f64,
    min_teeth: i64,
    max_teeth: i64,
) -> Option<([GearPair18; 2], f64)> {
    if !positive18(target, 1e9)
        || min_teeth < 1
        || max_teeth > MAX_GEAR_TEETH18
        || max_teeth < min_teeth
        || max_teeth - min_teeth > 160
    {
        return None;
    }
    let mut ratios: Vec<(f64, i64, i64)> = Vec::new();
    for driver in min_teeth..=max_teeth {
        for driven in min_teeth..=max_teeth {
            ratios.push((driver as f64 / driven as f64, driver, driven));
        }
    }
    ratios.sort_by(|a, b| cmp_f64_18(a.0, b.0));
    let mut best: Option<([GearPair18; 2], f64)> = None;
    for &(r1, d1, n1) in &ratios {
        let want = target / r1;
        // Binary search the sorted ratios for `want`, then
        // check the neighbours.
        let idx = ratios.partition_point(|&(r, _, _)| r < want);
        for cand in [idx.wrapping_sub(1), idx] {
            if let Some(&(r2, d2, n2)) = ratios.get(cand) {
                let err = ((r1 * r2) - target).abs() / target;
                if best.map_or(true, |(_, e)| err < e) {
                    best = Some((
                        [
                            GearPair18 {
                                driver: d1,
                                driven: n1,
                            },
                            GearPair18 {
                                driver: d2,
                                driven: n2,
                            },
                        ],
                        err,
                    ));
                }
            }
        }
    }
    best
}

// ---------- horology: chronometer rate fitting ----------

/// One observation of a clock's error (seconds, positive =
/// fast) at a unix instant.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RateObs18 {
    pub unix: i64,
    pub error_secs: f64,
}

/// Least-squares rate fit over error observations.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RateFit18 {
    /// Fitted rate, seconds per day (positive = gaining).
    pub rate_s_per_day: f64,
    /// Fitted error at the first observation instant.
    pub error_at_first_secs: f64,
    /// RMS residual of the observations, seconds.
    pub rms_residual_secs: f64,
    /// Mean absolute deviation of day-to-day rates from the
    /// mean rate (chronometer "mean variation" style),
    /// `None` with fewer than 3 observations.
    pub mean_variation_s_per_day: Option<f64>,
    pub observations: usize,
}

/// Fit a constant rate to error observations (any order;
/// sorted internally). Needs at least 2 observations at
/// distinct instants.
pub fn fit_rate18(obs: &[RateObs18]) -> Option<RateFit18> {
    if obs.len() < 2 || obs.len() > MAX_RATE_OBS18 {
        return None;
    }
    let mut pts: Vec<(i64, f64)> = Vec::with_capacity(obs.len());
    for o in obs {
        if o.unix.unsigned_abs() > MAX_UNIX_MAGNITUDE18 as u64
            || !finite_in18(o.error_secs, -1e9, 1e9)
        {
            return None;
        }
        pts.push((o.unix, o.error_secs));
    }
    pts.sort_by_key(|&(t, _)| t);
    let t0 = pts[0].0;
    let n = pts.len() as f64;
    let xs: Vec<f64> = pts
        .iter()
        .map(|&(t, _)| (t as i128 - t0 as i128) as f64 / 86_400.0)
        .collect();
    // Centered sums. The uncentered normal equations
    // (n*Sxx - Sx^2, n*Sxy - Sx*Sy) cancel catastrophically
    // when the errors carry a large common offset: a
    // 0.01 s/day slope on a 1e9 s offset was lost in the
    // ~1e9-magnitude cross terms. Shifting y by the first
    // observation and centering both axes on their means
    // keeps every accumulated term at the scale of the
    // variation, not the offset.
    let y0 = pts[0].1;
    let mean_x = xs.iter().sum::<f64>() / n;
    let mean_dy = pts.iter().map(|&(_, y)| y - y0).sum::<f64>() / n;
    let (mut sxx, mut sxy) = (0.0, 0.0);
    for (i, &(_, y)) in pts.iter().enumerate() {
        let dx = xs[i] - mean_x;
        sxx += dx * dx;
        sxy += dx * ((y - y0) - mean_dy);
    }
    if sxx <= 0.0 || !sxx.is_finite() || !sxy.is_finite() {
        return None;
    }
    let slope = sxy / sxx;
    // Fitted error at x = 0 (the first observation).
    let intercept = y0 + (mean_dy - slope * mean_x);
    let mut ss = 0.0;
    for (i, &(_, y)) in pts.iter().enumerate() {
        // Residual in shifted/centered coordinates, so a
        // large common offset does not cancel here either.
        let r = ((y - y0) - mean_dy) - slope * (xs[i] - mean_x);
        ss += r * r;
    }
    if !slope.is_finite() || !intercept.is_finite() || !ss.is_finite() {
        return None;
    }
    let mean_variation = if pts.len() >= 3 {
        let mut daily: Vec<f64> = Vec::new();
        for w in pts.windows(2) {
            let dt_days = (w[1].0 as i128 - w[0].0 as i128) as f64 / 86_400.0;
            if dt_days > 0.0 {
                daily.push((w[1].1 - w[0].1) / dt_days);
            }
        }
        if daily.is_empty() {
            None
        } else {
            // Shift by the first daily rate before averaging,
            // for the same offset-cancellation reason.
            let shift = daily[0];
            let mean_shift = daily.iter().map(|d| d - shift).sum::<f64>() / daily.len() as f64;
            Some(
                daily
                    .iter()
                    .map(|d| ((d - shift) - mean_shift).abs())
                    .sum::<f64>()
                    / daily.len() as f64,
            )
        }
    } else {
        None
    };
    Some(RateFit18 {
        rate_s_per_day: slope,
        error_at_first_secs: intercept,
        rms_residual_secs: (ss / n).sqrt(),
        mean_variation_s_per_day: mean_variation,
        observations: pts.len(),
    })
}

/// Whether a (possibly hand-built) fit could have come
/// from [`fit_rate18`]: field ranges are generous margins
/// over what that function can produce from observations
/// with |error| <= 1e9 s at distinct instants at least a
/// second apart (rate at most ~7.8e15 s/day, intercept at
/// most ~6.5e10 s, RMS residual at most 1e9 s, mean
/// variation at most ~3.5e14 s/day). A forged fit outside
/// them — e.g. a 1e308 s/day rate, which projected to
/// `Some(inf)` — is refused by every reader instead of
/// being extrapolated.
fn valid_rate_fit18(fit: &RateFit18) -> bool {
    (2..=MAX_RATE_OBS18).contains(&fit.observations)
        && finite_in18(fit.rate_s_per_day, -1e16, 1e16)
        && finite_in18(fit.error_at_first_secs, -1e12, 1e12)
        && finite_in18(fit.rms_residual_secs, 0.0, 2e9)
        && match fit.mean_variation_s_per_day {
            None => true,
            Some(variation) => fit.observations >= 3 && finite_in18(variation, 0.0, 1e15),
        }
}

/// Projected clock error (seconds) `days` after the first
/// observation, from a rate fit.
pub fn project_error18(fit: &RateFit18, days: f64) -> Option<f64> {
    if !finite_in18(days, -1e7, 1e7) || !valid_rate_fit18(fit) {
        return None;
    }
    let projected = fit.error_at_first_secs + fit.rate_s_per_day * days;
    if projected.is_finite() {
        Some(projected)
    } else {
        None
    }
}

/// Days from the first observation until the projected
/// error crosses zero (`None` if the rate is zero or the
/// crossing is in the past).
pub fn days_until_zero_error18(fit: &RateFit18) -> Option<f64> {
    if !valid_rate_fit18(fit) || fit.rate_s_per_day == 0.0 {
        return None;
    }
    let d = -fit.error_at_first_secs / fit.rate_s_per_day;
    if d.is_finite() && d >= 0.0 {
        Some(d)
    } else {
        None
    }
}

/// Spread (max - min) of positional rates in s/day, the
/// adjustment figure watchmakers quote across positions.
pub fn positional_spread18(rates_s_per_day: &[f64]) -> Option<f64> {
    if rates_s_per_day.is_empty() || rates_s_per_day.len() > 64 {
        return None;
    }
    let mut lo = f64::INFINITY;
    let mut hi = f64::NEG_INFINITY;
    for &r in rates_s_per_day {
        if !finite_in18(r, -86_400.0, 86_400.0) {
            return None;
        }
        lo = lo.min(r);
        hi = hi.max(r);
    }
    Some(hi - lo)
}

// ---------- Aztec calendars ----------

/// The 20 Tonalpohualli day signs, in order.
pub const TONAL_SIGNS18: [&str; 20] = [
    "Cipactli",
    "Ehecatl",
    "Calli",
    "Cuetzpalin",
    "Coatl",
    "Miquiztli",
    "Mazatl",
    "Tochtli",
    "Atl",
    "Itzcuintli",
    "Ozomahtli",
    "Malinalli",
    "Acatl",
    "Ocelotl",
    "Cuauhtli",
    "Cozcacuauhtli",
    "Ollin",
    "Tecpatl",
    "Quiahuitl",
    "Xochitl",
];

/// The 18 Xiuhpohualli months of 20 days; the 5 nemontemi
/// days follow Izcalli.
pub const XIUH_MONTHS18: [&str; 18] = [
    "Atlcahualo",
    "Tlacaxipehualiztli",
    "Tozoztontli",
    "Huey Tozoztli",
    "Toxcatl",
    "Etzalcualiztli",
    "Tecuilhuitontli",
    "Huey Tecuilhuitl",
    "Tlaxochimaco",
    "Xocotl Huetzin",
    "Ochpaniztli",
    "Teotleco",
    "Tepeilhuitl",
    "Quecholli",
    "Panquetzaliztli",
    "Atemoztli",
    "Tititl",
    "Izcalli",
];

/// Sign indices that can bear a year: Calli, Tochtli,
/// Acatl, Tecpatl (every fifth sign, since 365 mod 20 = 5).
pub const YEAR_BEARER_SIGNS18: [usize; 4] = [2, 7, 12, 17];

/// A correlation anchoring the Aztec counts to Gregorian
/// dates: on `anchor`, the Tonalpohualli reading was
/// (`tonal_number`, `tonal_sign`) and the day was
/// `xiuh_day_of_year` (0..=364) of its Xiuhpohualli year.
/// The year bearer is defined here as the tonal reading of
/// day 0 of the xiuh year, so a consistent correlation
/// must have the anchor's tonal reading, wound back by
/// `xiuh_day_of_year`, land on a bearer sign; inconsistent
/// correlations are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AztecCorrelation18 {
    pub anchor: CivilDate,
    pub tonal_number: u32,
    pub tonal_sign: usize,
    pub xiuh_day_of_year: u32,
}

impl AztecCorrelation18 {
    fn validate(&self) -> Option<i64> {
        let anchor_days = checked_days18(self.anchor)?;
        if !(1..=13).contains(&self.tonal_number)
            || self.tonal_sign >= 20
            || self.xiuh_day_of_year > 364
        {
            return None;
        }
        // Tonal reading on xiuh day 0 of the anchor year.
        let back = self.xiuh_day_of_year as i64;
        let sign0 = (self.tonal_sign as i64 - back).rem_euclid(20) as usize;
        if !YEAR_BEARER_SIGNS18.contains(&sign0) {
            return None;
        }
        Some(anchor_days)
    }
}

/// Default correlation: a Caso-style convention in which
/// the xiuh year 12 Tecpatl began on 2024-03-12 (so that
/// day is tonal 12 Tecpatl, xiuh day 0). Correlations are
/// disputed by days; substitute your own if needed.
pub fn aztec_default_correlation18() -> AztecCorrelation18 {
    AztecCorrelation18 {
        anchor: CivilDate {
            year: 2024,
            month: 3,
            day: 12,
        },
        tonal_number: 12,
        tonal_sign: 17,
        xiuh_day_of_year: 0,
    }
}

/// A full Aztec date reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AztecDate18 {
    /// 1..=13.
    pub tonal_number: u32,
    /// Index into [`TONAL_SIGNS18`].
    pub tonal_sign: usize,
    /// 0..=17 for the months, 18 for the nemontemi.
    pub xiuh_month: usize,
    /// 1..=20 within a month, 1..=5 within nemontemi.
    pub xiuh_day: u32,
    /// 0..=364.
    pub xiuh_day_of_year: u32,
    /// Year-bearer number 1..=13.
    pub bearer_number: u32,
    /// Year-bearer sign index (one of
    /// [`YEAR_BEARER_SIGNS18`]).
    pub bearer_sign: usize,
}

impl AztecDate18 {
    fn validate(&self) -> bool {
        if !(1..=13).contains(&self.tonal_number)
            || self.tonal_sign >= 20
            || !(1..=13).contains(&self.bearer_number)
            || !YEAR_BEARER_SIGNS18.contains(&self.bearer_sign)
            || self.xiuh_day_of_year > 364
        {
            return false;
        }
        let (month, day) = xiuh_month_day18(self.xiuh_day_of_year);
        if month != self.xiuh_month || day != self.xiuh_day {
            return false;
        }
        // Bearer is the tonal reading of xiuh day 0.
        let back = self.xiuh_day_of_year as i64;
        let sign0 = (self.tonal_sign as i64 - back).rem_euclid(20) as usize;
        let num0 = ((self.tonal_number as i64 - 1 - back).rem_euclid(13) + 1) as u32;
        sign0 == self.bearer_sign && num0 == self.bearer_number
    }

    /// e.g. `12 Tecpatl, 1 Atlcahualo (year 12 Tecpatl)`.
    pub fn label(&self) -> Option<String> {
        if !self.validate() {
            return None;
        }
        let month = if self.xiuh_month < 18 {
            XIUH_MONTHS18[self.xiuh_month]
        } else {
            "Nemontemi"
        };
        Some(format!(
            "{} {}, {} {} (year {} {})",
            self.tonal_number,
            TONAL_SIGNS18[self.tonal_sign],
            self.xiuh_day,
            month,
            self.bearer_number,
            TONAL_SIGNS18[self.bearer_sign]
        ))
    }
}

fn xiuh_month_day18(day_of_year: u32) -> (usize, u32) {
    if day_of_year < 360 {
        ((day_of_year / 20) as usize, day_of_year % 20 + 1)
    } else {
        (18, day_of_year - 360 + 1)
    }
}

/// Aztec reading for a Gregorian date under a correlation.
pub fn aztec_from_gregorian18(date: CivilDate, corr: &AztecCorrelation18) -> Option<AztecDate18> {
    let anchor_days = corr.validate()?;
    let days = checked_days18(date)?;
    let delta = days.checked_sub(anchor_days)?;
    let tonal_number = ((corr.tonal_number as i64 - 1 + delta).rem_euclid(13) + 1) as u32;
    let tonal_sign = (corr.tonal_sign as i64 + delta).rem_euclid(20) as usize;
    let doy = (corr.xiuh_day_of_year as i64 + delta).rem_euclid(365) as u32;
    let (xiuh_month, xiuh_day) = xiuh_month_day18(doy);
    let back = doy as i64;
    let bearer_sign = (tonal_sign as i64 - back).rem_euclid(20) as usize;
    let bearer_number = ((tonal_number as i64 - 1 - back).rem_euclid(13) + 1) as u32;
    Some(AztecDate18 {
        tonal_number,
        tonal_sign,
        xiuh_month,
        xiuh_day,
        xiuh_day_of_year: doy,
        bearer_number,
        bearer_sign,
    })
}

/// The year bearer `years` xiuh years after a bearer
/// reading: number advances mod 13, sign steps through
/// Calli -> Tochtli -> Acatl -> Tecpatl.
pub fn aztec_bearer_after18(
    bearer_number: u32,
    bearer_sign: usize,
    years: i64,
) -> Option<(u32, usize)> {
    if !(1..=13).contains(&bearer_number) || years.unsigned_abs() > 1_000_000 {
        return None;
    }
    let pos = YEAR_BEARER_SIGNS18.iter().position(|&s| s == bearer_sign)?;
    let number = ((bearer_number as i64 - 1 + years).rem_euclid(13) + 1) as u32;
    let sign = YEAR_BEARER_SIGNS18[(pos as i64 + years).rem_euclid(4) as usize];
    Some((number, sign))
}

/// Offset in `0..18980` (one Calendar Round) from the
/// correlation anchor to the first day with the given
/// tonal + xiuh reading, if that combination occurs at
/// all (only 18,980 of the 260x365 combinations do).
fn aztec_offset_in_round18(
    tonal_number: u32,
    tonal_sign: usize,
    xiuh_day_of_year: u32,
    corr: &AztecCorrelation18,
) -> Option<i64> {
    corr.validate()?;
    if !(1..=13).contains(&tonal_number) || tonal_sign >= 20 || xiuh_day_of_year > 364 {
        return None;
    }
    // Solve delta mod 260 (tonal) and delta mod 365 (xiuh)
    // by scanning the 73 xiuh-year steps of the tonal cycle:
    // delta = xiuh_delta + 365k for k in 0..52 covers every
    // residue mod 18980 with the right xiuh reading.
    let xiuh_delta = (xiuh_day_of_year as i64 - corr.xiuh_day_of_year as i64).rem_euclid(365);
    for k in 0..52i64 {
        let delta = xiuh_delta + 365 * k;
        let num = ((corr.tonal_number as i64 - 1 + delta).rem_euclid(13) + 1) as u32;
        let sign = (corr.tonal_sign as i64 + delta).rem_euclid(20) as usize;
        if num == tonal_number && sign == tonal_sign {
            return Some(delta);
        }
    }
    None
}

/// Whether a tonal + xiuh combination ever occurs under
/// this correlation (the Calendar Round constraint).
pub fn aztec_combination_occurs18(
    tonal_number: u32,
    tonal_sign: usize,
    xiuh_day_of_year: u32,
    corr: &AztecCorrelation18,
) -> bool {
    aztec_offset_in_round18(tonal_number, tonal_sign, xiuh_day_of_year, corr).is_some()
}

/// First date on or after `from` with the given tonal +
/// xiuh reading; `None` if the combination never occurs.
/// The search is bounded by one Calendar Round.
pub fn next_aztec_reading18(
    from: CivilDate,
    tonal_number: u32,
    tonal_sign: usize,
    xiuh_day_of_year: u32,
    corr: &AztecCorrelation18,
) -> Option<CivilDate> {
    let anchor_days = corr.validate()?;
    let from_days = checked_days18(from)?;
    let offset = aztec_offset_in_round18(tonal_number, tonal_sign, xiuh_day_of_year, corr)?;
    let first = anchor_days.checked_add(offset)?;
    // Advance by whole Calendar Rounds to reach `from`.
    let diff = from_days.checked_sub(first)?;
    // Ceiling division for every sign: `first` may lie after
    // `from` (rounds 0 or negative when a whole round fits
    // before it), and an occurrence exactly at `from` must
    // be chosen, not one round either side (proof round 7:
    // the old `diff <= 0` branch returned a date 52 years
    // before `from` for the day before the anchor).
    let rounds = (diff as i128 + CALENDAR_ROUND_DAYS18 as i128 - 1)
        .div_euclid(CALENDAR_ROUND_DAYS18 as i128);
    let rounds = i64::try_from(rounds).ok()?;
    let target = first.checked_add(rounds.checked_mul(CALENDAR_ROUND_DAYS18)?)?;
    date_from_days18(target)
}

/// Gregorian date for a full Aztec reading, choosing the
/// Calendar Round occurrence nearest to `near`. Forged
/// readings (inconsistent bearer/month fields) are refused.
pub fn gregorian_from_aztec18(
    aztec: &AztecDate18,
    corr: &AztecCorrelation18,
    near: CivilDate,
) -> Option<CivilDate> {
    if !aztec.validate() {
        return None;
    }
    let anchor_days = corr.validate()?;
    let near_days = checked_days18(near)?;
    let offset = aztec_offset_in_round18(
        aztec.tonal_number,
        aztec.tonal_sign,
        aztec.xiuh_day_of_year,
        corr,
    )?;
    let first = anchor_days.checked_add(offset)?;
    let diff = near_days.checked_sub(first)?;
    // Nearest round: round(diff / 18980) with euclid care.
    let rounds = (diff + CALENDAR_ROUND_DAYS18 / 2).div_euclid(CALENDAR_ROUND_DAYS18);
    let target = first.checked_add(rounds.checked_mul(CALENDAR_ROUND_DAYS18)?)?;
    let date = date_from_days18(target)?;
    // Round-trip guard: the bearer must match too.
    let back = aztec_from_gregorian18(date, corr)?;
    if back == *aztec {
        Some(date)
    } else {
        None
    }
}

/// Position of a date within its Calendar Round (0-based
/// day count from the correlation anchor's round start)
/// and whole rounds elapsed since the anchor.
pub fn calendar_round_position18(date: CivilDate, corr: &AztecCorrelation18) -> Option<(i64, i64)> {
    let anchor_days = corr.validate()?;
    let days = checked_days18(date)?;
    let delta = days.checked_sub(anchor_days)?;
    Some((
        delta.div_euclid(CALENDAR_ROUND_DAYS18),
        delta.rem_euclid(CALENDAR_ROUND_DAYS18),
    ))
}

// ---------- Pawukon / weton ----------

/// The 30 wuku (weeks) of the Pawukon cycle, in order.
pub const WUKU18: [&str; 30] = [
    "Sinta",
    "Landep",
    "Ukir",
    "Kulantir",
    "Tolu",
    "Gumbreg",
    "Wariga",
    "Warigadian",
    "Julungwangi",
    "Sungsang",
    "Dungulan",
    "Kuningan",
    "Langkir",
    "Medangsia",
    "Pujut",
    "Pahang",
    "Krulut",
    "Merakih",
    "Tambir",
    "Medangkungan",
    "Matal",
    "Uye",
    "Menail",
    "Prangbakat",
    "Bala",
    "Ugu",
    "Wayang",
    "Kulawu",
    "Dukut",
    "Watugunung",
];

/// Saptawara (7-day week), Sunday first.
pub const SAPTAWARA18: [&str; 7] = [
    "Redite",
    "Soma",
    "Anggara",
    "Buda",
    "Wraspati",
    "Sukra",
    "Saniscara",
];

/// Pancawara (5-day week), Balinese names. Javanese
/// pasaran names for the same cycle are in
/// [`PASARAN18`]; index 0 is Umanis/Legi.
pub const PANCAWARA18: [&str; 5] = ["Umanis", "Paing", "Pon", "Wage", "Kliwon"];

/// Javanese pasaran names, same cycle as [`PANCAWARA18`].
pub const PASARAN18: [&str; 5] = ["Legi", "Pahing", "Pon", "Wage", "Kliwon"];

/// Neptu values of the saptawara, Sunday first.
pub const SAPTA_NEPTU18: [u32; 7] = [5, 4, 3, 7, 8, 6, 9];
/// Neptu values of the pancawara/pasaran.
pub const PANCA_NEPTU18: [u32; 5] = [5, 9, 7, 4, 8];

/// Anchor: Galungan, 2024-02-28, Buda Kliwon Dungulan.
/// Pawukon position 73 (wuku 10 x 7 + Wednesday 3), and
/// pancawara index (position + 1) mod 5 = Kliwon.
const PAWUKON_ANCHOR_POS18: i64 = 73;

fn pawukon_position18(date: CivilDate) -> Option<i64> {
    let days = checked_days18(date)?;
    let anchor = days_from_civil(2024, 2, 28);
    let delta = days.checked_sub(anchor)?;
    Some((PAWUKON_ANCHOR_POS18 + delta).rem_euclid(PAWUKON_DAYS18))
}

/// A Pawukon reading for one day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pawukon18 {
    /// 0..=209 within the 210-day cycle.
    pub position: u32,
    /// Index into [`WUKU18`].
    pub wuku: usize,
    /// Index into [`SAPTAWARA18`], 0 = Sunday.
    pub saptawara: usize,
    /// Index into [`PANCAWARA18`] / [`PASARAN18`].
    pub pancawara: usize,
    /// Weton neptu total (sapta + panca), 7..=18.
    pub neptu: u32,
}

impl Pawukon18 {
    pub fn label(&self) -> Option<String> {
        if self.position > 209
            || self.wuku >= 30
            || self.saptawara >= 7
            || self.pancawara >= 5
            || self.wuku != (self.position / 7) as usize
            || self.saptawara != (self.position % 7) as usize
            || self.pancawara != ((self.position + 1) % 5) as usize
            || self.neptu != SAPTA_NEPTU18[self.saptawara] + PANCA_NEPTU18[self.pancawara]
        {
            return None;
        }
        Some(format!(
            "{} {} {}",
            SAPTAWARA18[self.saptawara], PANCAWARA18[self.pancawara], WUKU18[self.wuku]
        ))
    }
}

/// Pawukon reading for a Gregorian date.
pub fn pawukon_from_gregorian18(date: CivilDate) -> Option<Pawukon18> {
    let pos = pawukon_position18(date)?;
    let saptawara = (pos % 7) as usize;
    let pancawara = ((pos + 1) % 5) as usize;
    Some(Pawukon18 {
        position: pos as u32,
        wuku: (pos / 7) as usize,
        saptawara,
        pancawara,
        neptu: SAPTA_NEPTU18[saptawara] + PANCA_NEPTU18[pancawara],
    })
}

/// Javanese weton label, e.g. `Jumat Legi` for 1945-08-17.
/// Weekday names: Minggu, Senin, Selasa, Rabu, Kamis,
/// Jumat, Sabtu.
pub fn weton_label18(date: CivilDate) -> Option<String> {
    const DAYS: [&str; 7] = [
        "Minggu", "Senin", "Selasa", "Rabu", "Kamis", "Jumat", "Sabtu",
    ];
    let p = pawukon_from_gregorian18(date)?;
    Some(format!("{} {}", DAYS[p.saptawara], PASARAN18[p.pancawara]))
}

/// Days from `date` until the next day (0 = today) with
/// the given wuku/saptawara/pancawara combination, if it
/// occurs in the 210-day cycle. Bounded scan.
pub fn days_until_pawukon18(
    date: CivilDate,
    wuku: usize,
    saptawara: usize,
    pancawara: usize,
) -> Option<i64> {
    if wuku >= 30 || saptawara >= 7 || pancawara >= 5 {
        return None;
    }
    let start = pawukon_position18(date)?;
    for step in 0..PAWUKON_DAYS18 {
        let pos = (start + step).rem_euclid(PAWUKON_DAYS18);
        if (pos / 7) as usize == wuku
            && (pos % 7) as usize == saptawara
            && ((pos + 1) % 5) as usize == pancawara
        {
            return Some(step);
        }
    }
    None
}

fn next_pawukon_festival18(date: CivilDate, position: i64) -> Option<CivilDate> {
    let days = checked_days18(date)?;
    let pos = pawukon_position18(date)?;
    let step = (position - pos).rem_euclid(PAWUKON_DAYS18);
    date_from_days18(days.checked_add(step)?)
}

/// Next Galungan (Buda Kliwon Dungulan, position 73) on or
/// after `date`.
pub fn next_galungan18(date: CivilDate) -> Option<CivilDate> {
    next_pawukon_festival18(date, 73)
}

/// Next Kuningan (Saniscara Kliwon Kuningan, position 83,
/// ten days after Galungan) on or after `date`.
pub fn next_kuningan18(date: CivilDate) -> Option<CivilDate> {
    next_pawukon_festival18(date, 83)
}

/// Next Saraswati (Saniscara Umanis Watugunung, position
/// 209, the last day of the cycle) on or after `date`.
pub fn next_saraswati18(date: CivilDate) -> Option<CivilDate> {
    next_pawukon_festival18(date, 209)
}

/// Next Pagerwesi (Buda Kliwon Sinta, position 3, four
/// days after Saraswati) on or after `date`.
pub fn next_pagerwesi18(date: CivilDate) -> Option<CivilDate> {
    next_pawukon_festival18(date, 3)
}

/// One named Pawukon festival occurrence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PawukonFestival18 {
    pub name: &'static str,
    pub date: CivilDate,
}

/// Galungan/Kuningan/Saraswati/Pagerwesi occurrences in
/// `[start, end]`, sorted by date. Span capped at about
/// 20 years.
pub fn pawukon_festivals_between18(
    start: CivilDate,
    end: CivilDate,
) -> Option<Vec<PawukonFestival18>> {
    let s = checked_days18(start)?;
    let e = checked_days18(end)?;
    if e < s || e - s > 7_500 {
        return None;
    }
    let mut out = Vec::new();
    for (name, pos) in [
        ("Galungan", 73i64),
        ("Kuningan", 83),
        ("Saraswati", 209),
        ("Pagerwesi", 3),
    ] {
        let mut cursor = start;
        loop {
            let next = next_pawukon_festival18(cursor, pos)?;
            let nd = checked_days18(next)?;
            if nd > e {
                break;
            }
            out.push(PawukonFestival18 { name, date: next });
            if nd >= e {
                break;
            }
            cursor = date_from_days18(nd.checked_add(1)?)?;
        }
    }
    out.sort_by_key(|f| checked_days18(f.date).unwrap_or(i64::MAX));
    Some(out)
}

/// Next occurrence of a weton (saptawara + pancawara) on
/// or after `date`; the weton cycle is 35 days.
pub fn next_weton18(date: CivilDate, saptawara: usize, pancawara: usize) -> Option<CivilDate> {
    if saptawara >= 7 || pancawara >= 5 {
        return None;
    }
    let days = checked_days18(date)?;
    for step in 0..35i64 {
        let cand = date_from_days18(days.checked_add(step)?)?;
        let p = pawukon_from_gregorian18(cand)?;
        if p.saptawara == saptawara && p.pancawara == pancawara {
            return Some(cand);
        }
    }
    None
}

/// Whether a Gregorian date is a real calendar date in
/// the supported range (thin re-export for callers
/// validating forged structs).
pub fn valid_gregorian18(year: i64, month: u32, day: u32) -> bool {
    (-9999..=9999).contains(&year) && is_valid_date(year, month, day)
}

// ---------- exoplanet transit ephemerides ----------

/// Linear transit ephemeris: mid-transit times are
/// `t0_unix + period_secs * epoch`. Times are unix seconds
/// as `f64` (sub-second precision is representable for
/// present-day epochs).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TransitEphemeris18 {
    pub t0_unix: f64,
    pub period_secs: f64,
}

impl TransitEphemeris18 {
    fn validate(&self) -> bool {
        finite_in18(
            self.t0_unix,
            -(MAX_UNIX_MAGNITUDE18 as f64),
            MAX_UNIX_MAGNITUDE18 as f64,
        ) && positive18(self.period_secs, 1e12)
    }
}

/// Mid-transit unix time for an epoch number.
pub fn transit_time18(eph: &TransitEphemeris18, epoch: i64) -> Option<f64> {
    if !eph.validate() || epoch.unsigned_abs() > 1_000_000_000 {
        return None;
    }
    let t = eph.t0_unix + eph.period_secs * epoch as f64;
    if t.is_finite() && t.abs() <= 2.0 * MAX_UNIX_MAGNITUDE18 as f64 {
        Some(t)
    } else {
        None
    }
}

/// Epoch number nearest to a unix instant (the transit
/// closest to `unix`).
pub fn nearest_epoch18(eph: &TransitEphemeris18, unix: f64) -> Option<i64> {
    if !eph.validate()
        || !finite_in18(
            unix,
            -(MAX_UNIX_MAGNITUDE18 as f64),
            MAX_UNIX_MAGNITUDE18 as f64,
        )
    {
        return None;
    }
    let e = ((unix - eph.t0_unix) / eph.period_secs).round();
    if e.abs() <= 1e9 {
        Some(e as i64)
    } else {
        None
    }
}

/// First mid-transit strictly after `unix`, as
/// `(epoch, time)`.
pub fn next_transit18(eph: &TransitEphemeris18, unix: f64) -> Option<(i64, f64)> {
    let near = nearest_epoch18(eph, unix)?;
    for epoch in [near - 1, near, near + 1, near + 2] {
        let t = transit_time18(eph, epoch)?;
        if t > unix {
            return Some((epoch, t));
        }
    }
    None
}

/// All mid-transit times in `[start_unix, end_unix]`,
/// capped at [`MAX_TRANSITS18`] entries (a window asking
/// for more is refused, not truncated).
pub fn transits_between18(
    eph: &TransitEphemeris18,
    start_unix: f64,
    end_unix: f64,
) -> Option<Vec<(i64, f64)>> {
    if !eph.validate()
        || !finite_in18(start_unix, -1e12, 1e12)
        || !finite_in18(end_unix, -1e12, 1e12)
        || end_unix < start_unix
    {
        return None;
    }
    let span_epochs = (end_unix - start_unix) / eph.period_secs;
    if span_epochs > MAX_TRANSITS18 as f64 {
        return None;
    }
    let mut epoch = nearest_epoch18(eph, start_unix)?;
    // Step back while the previous transit is still inside.
    // Bounded: with a period below the f64 spacing at t0,
    // transit_time rounds to the same instant for ~1e9
    // epochs and an unbounded scan is amplification.
    let mut stepped = 0usize;
    while let Some(prev) = epoch.checked_sub(1) {
        match transit_time18(eph, prev) {
            Some(t) if t >= start_unix => {
                epoch = prev;
                stepped += 1;
                if stepped > MAX_TRANSITS18 {
                    return None;
                }
            }
            _ => break,
        }
    }
    let mut out = Vec::new();
    loop {
        let t = transit_time18(eph, epoch)?;
        if t > end_unix {
            break;
        }
        if t >= start_unix {
            out.push((epoch, t));
            if out.len() > MAX_TRANSITS18 {
                return None;
            }
        }
        epoch = epoch.checked_add(1)?;
    }
    Some(out)
}

/// Orbital phase at `unix`, in `0..1`, with 0 at
/// mid-transit.
pub fn transit_phase18(eph: &TransitEphemeris18, unix: f64) -> Option<f64> {
    if !eph.validate() || !finite_in18(unix, -1e12, 1e12) {
        return None;
    }
    let p = ((unix - eph.t0_unix) / eph.period_secs).rem_euclid(1.0);
    (p.is_finite() && (0.0..1.0).contains(&p)).then_some(p)
}

/// Signed seconds from `unix` to the nearest mid-transit
/// (positive when the transit is still ahead).
pub fn secs_to_nearest_transit18(eph: &TransitEphemeris18, unix: f64) -> Option<f64> {
    let epoch = nearest_epoch18(eph, unix)?;
    Some(transit_time18(eph, epoch)? - unix)
}

/// One timed transit: epoch number, measured mid-time
/// (unix seconds), and its 1-sigma uncertainty (seconds).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TimedTransit18 {
    pub epoch: i64,
    pub unix: f64,
    pub sigma_secs: f64,
}

/// Weighted linear-ephemeris fit result with covariance.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EphemerisFit18 {
    pub ephemeris: TransitEphemeris18,
    pub t0_sigma_secs: f64,
    pub period_sigma_secs: f64,
    /// Covariance between t0 and period (s^2 per epoch).
    pub covariance: f64,
    pub chi2: f64,
    pub degrees_of_freedom: usize,
}

fn valid_timed18(t: &TimedTransit18) -> bool {
    t.epoch.unsigned_abs() <= 1_000_000_000
        && finite_in18(t.unix, -1e12, 1e12)
        && positive18(t.sigma_secs, 1e9)
}

/// Weighted least-squares fit of `t = t0 + P * epoch` to
/// timed transits. Needs at least 2 distinct epochs.
pub fn fit_ephemeris18(timed: &[TimedTransit18]) -> Option<EphemerisFit18> {
    if timed.len() < 2 || timed.len() > MAX_TIMED_TRANSITS18 {
        return None;
    }
    if timed.iter().any(|t| !valid_timed18(t)) {
        return None;
    }
    // Centre on the first point and scale weights by the
    // smallest sigma: uncentred normal equations cancel
    // to denom 0 at epoch ~1e9, and 1/sigma^2 overflows
    // for tiny sigma. Variances below undo both shifts.
    let x0 = timed[0].epoch as f64;
    let y0 = timed[0].unix;
    let sigma_ref = timed
        .iter()
        .map(|t| t.sigma_secs)
        .fold(f64::INFINITY, f64::min);
    let (mut sw, mut swx, mut swy, mut swxx, mut swxy) = (0.0, 0.0, 0.0, 0.0, 0.0);
    for t in timed {
        let ratio = sigma_ref / t.sigma_secs;
        let w = ratio * ratio;
        let x = t.epoch as f64 - x0;
        let y = t.unix - y0;
        sw += w;
        swx += w * x;
        swy += w * y;
        swxx += w * x * x;
        swxy += w * x * y;
    }
    let denom = sw * swxx - swx * swx;
    if denom <= 0.0 || !denom.is_finite() {
        return None;
    }
    let period = (sw * swxy - swx * swy) / denom;
    let intercept = (swy - period * swx) / sw;
    let t0 = y0 + intercept - period * x0;
    if !positive18(period, 1e12) || !t0.is_finite() {
        return None;
    }
    let ref2 = sigma_ref * sigma_ref;
    let var_p = ref2 * sw / denom;
    let var_intercept = ref2 * swxx / denom;
    let cov_intercept = -ref2 * swx / denom;
    let var_t0 = (var_intercept + x0 * x0 * var_p - 2.0 * x0 * cov_intercept).max(0.0);
    let cov = cov_intercept - x0 * var_p;
    let eph = TransitEphemeris18 {
        t0_unix: t0,
        period_secs: period,
    };
    let mut chi2 = 0.0;
    for t in timed {
        let model = transit_time18(&eph, t.epoch)?;
        let r = (t.unix - model) / t.sigma_secs;
        chi2 += r * r;
    }
    // Absurdly small sigmas overflow chi2 to inf even for
    // an exact fit (rounding-level residuals); saturate
    // chi2 at f64::MAX instead of reporting Some(inf) or
    // refusing a good fit (proof 14; proof 11 pinned the
    // exact-fit case). Non-finite variances still refuse.
    let chi2 = chi2.min(f64::MAX);
    if !var_t0.is_finite() || !var_p.is_finite() || !cov.is_finite() {
        return None;
    }
    Some(EphemerisFit18 {
        ephemeris: eph,
        t0_sigma_secs: var_t0.sqrt(),
        period_sigma_secs: var_p.sqrt(),
        covariance: cov,
        chi2,
        degrees_of_freedom: timed.len() - 2,
    })
}

/// Predicted mid-transit uncertainty (1 sigma, seconds) at
/// a future epoch, propagating the fit covariance:
/// `sqrt(var_t0 + 2 E cov + E^2 var_P)`.
pub fn predicted_transit_sigma18(fit: &EphemerisFit18, epoch: i64) -> Option<f64> {
    if epoch.unsigned_abs() > 1_000_000_000
        || !fit.t0_sigma_secs.is_finite()
        || !fit.period_sigma_secs.is_finite()
        || !fit.covariance.is_finite()
        // Forged fits: sigmas are non-negative and the
        // covariance cannot exceed the sigma product
        // (Cauchy-Schwarz); squaring hid both (proof 14).
        || fit.t0_sigma_secs < 0.0
        || fit.period_sigma_secs < 0.0
        || fit.covariance.abs() > fit.t0_sigma_secs * fit.period_sigma_secs
    {
        return None;
    }
    let e = epoch as f64;
    let var = fit.t0_sigma_secs * fit.t0_sigma_secs
        + 2.0 * e * fit.covariance
        + e * e * fit.period_sigma_secs * fit.period_sigma_secs;
    if var.is_finite() && var >= 0.0 {
        Some(var.sqrt())
    } else {
        None
    }
}

/// O-C residuals (observed minus calculated, seconds) of
/// timed transits against an ephemeris, in input order.
pub fn oc_residuals18(eph: &TransitEphemeris18, timed: &[TimedTransit18]) -> Option<Vec<f64>> {
    if timed.len() > MAX_TIMED_TRANSITS18 || !eph.validate() {
        return None;
    }
    let mut out = Vec::with_capacity(timed.len());
    for t in timed {
        if !valid_timed18(t) {
            return None;
        }
        out.push(t.unix - transit_time18(eph, t.epoch)?);
    }
    Some(out)
}

/// Quadratic ephemeris fit `t = t0 + P E + Q E^2` (period
/// derivative `dP/dE = 2Q`), for decaying/growing periods.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct QuadraticFit18 {
    pub t0_unix: f64,
    pub period_secs: f64,
    /// Quadratic coefficient, seconds per epoch^2.
    pub quad_secs: f64,
    pub chi2: f64,
}

/// Solve a small dense linear system by Gaussian
/// elimination with partial pivoting. `None` if singular.
fn solve_linear18(mut a: Vec<Vec<f64>>, mut b: Vec<f64>) -> Option<Vec<f64>> {
    let n = b.len();
    if n == 0 || n > 8 || a.len() != n || a.iter().any(|row| row.len() != n) {
        return None;
    }
    for col in 0..n {
        let mut pivot = col;
        for row in col + 1..n {
            if a[row][col].abs() > a[pivot][col].abs() {
                pivot = row;
            }
        }
        if a[pivot][col].abs() < 1e-300 || !a[pivot][col].is_finite() {
            return None;
        }
        a.swap(col, pivot);
        b.swap(col, pivot);
        for row in col + 1..n {
            let factor = a[row][col] / a[col][col];
            for k in col..n {
                a[row][k] -= factor * a[col][k];
            }
            b[row] -= factor * b[col];
        }
    }
    let mut x = vec![0.0; n];
    for i in (0..n).rev() {
        let mut sum = b[i];
        for k in i + 1..n {
            sum -= a[i][k] * x[k];
        }
        x[i] = sum / a[i][i];
        if !x[i].is_finite() {
            return None;
        }
    }
    Some(x)
}

/// Weighted quadratic-ephemeris fit; needs at least 3
/// distinct epochs. Epochs are centred internally for
/// numerical stability and the result is converted back.
pub fn fit_quadratic_ephemeris18(timed: &[TimedTransit18]) -> Option<QuadraticFit18> {
    if timed.len() < 3 || timed.len() > MAX_TIMED_TRANSITS18 {
        return None;
    }
    for t in timed {
        if !valid_timed18(t) {
            return None;
        }
    }
    let centre = timed.iter().map(|t| t.epoch as f64).sum::<f64>() / timed.len() as f64;
    // Normal equations for basis [1, u, u^2], u = epoch-centre.
    // Weights are scaled by the smallest sigma: the raw
    // 1/sigma^2 overflows for sigma below ~1e-154 although
    // the fit itself is perfectly tame. A common weight
    // factor does not change the solution.
    let sigma_min = timed
        .iter()
        .map(|t| t.sigma_secs)
        .fold(f64::INFINITY, f64::min);
    let mut ata = vec![vec![0.0; 3]; 3];
    let mut atb = vec![0.0; 3];
    for t in timed {
        let u = t.epoch as f64 - centre;
        let basis = [1.0, u, u * u];
        let ratio = sigma_min / t.sigma_secs;
        let w = ratio * ratio;
        for i in 0..3 {
            for j in 0..3 {
                ata[i][j] += w * basis[i] * basis[j];
            }
            atb[i] += w * basis[i] * t.unix;
        }
    }
    let c = solve_linear18(ata, atb)?;
    // Convert back: t = c0 + c1 (E-c) + c2 (E-c)^2.
    let quad = c[2];
    let period = c[1] - 2.0 * c[2] * centre;
    let t0 = c[0] - c[1] * centre + c[2] * centre * centre;
    if !positive18(period, 1e12) || !t0.is_finite() || !quad.is_finite() {
        return None;
    }
    let mut chi2 = 0.0;
    for t in timed {
        let e = t.epoch as f64;
        let model = t0 + period * e + quad * e * e;
        let r = (t.unix - model) / t.sigma_secs;
        chi2 += r * r;
    }
    // Saturate like the linear fit (see above).
    let chi2 = chi2.min(f64::MAX);
    Some(QuadraticFit18 {
        t0_unix: t0,
        period_secs: period,
        quad_secs: quad,
        chi2,
    })
}

/// Instantaneous period at an epoch under a quadratic
/// ephemeris: `P + 2 Q E`.
pub fn quadratic_period_at18(fit: &QuadraticFit18, epoch: i64) -> Option<f64> {
    // Every field must satisfy the producer's invariants
    // before extrapolating (proof 23): a forged negative
    // period / NaN t0 / negative chi2 previously read as
    // a plausible period at some epochs.
    if epoch.unsigned_abs() > 1_000_000_000
        || !fit.t0_unix.is_finite()
        || fit.t0_unix.abs() > 1.0e12
        || !positive18(fit.period_secs, 1e12)
        || !fit.quad_secs.is_finite()
        || !finite_in18(fit.chi2, 0.0, f64::MAX)
    {
        return None;
    }
    let p = fit.period_secs + 2.0 * fit.quad_secs * epoch as f64;
    if positive18(p, 1e12) {
        Some(p)
    } else {
        None
    }
}

/// Transit depth in parts per million from the radius
/// ratio `k = Rp/R*`: `k^2 * 1e6` (uniform disc).
pub fn transit_depth_ppm18(radius_ratio: f64) -> Option<f64> {
    if !finite_in18(radius_ratio, 0.0, 2.0) {
        return None;
    }
    Some(radius_ratio * radius_ratio * 1e6)
}

/// Inverse of [`transit_depth_ppm18`].
pub fn radius_ratio_from_depth18(depth_ppm: f64) -> Option<f64> {
    if !finite_in18(depth_ppm, 0.0, 4e6) {
        return None;
    }
    Some((depth_ppm / 1e6).sqrt())
}

/// Planet radius in Earth radii from the radius ratio and
/// stellar radius in solar radii (1 R_sun = 109.076 R_earth).
pub fn planet_radius_earth18(radius_ratio: f64, stellar_radius_solar: f64) -> Option<f64> {
    if !finite_in18(radius_ratio, 0.0, 2.0) || !positive18(stellar_radius_solar, 1e4) {
        return None;
    }
    Some(radius_ratio * stellar_radius_solar * 109.076)
}

/// Total transit duration (first to fourth contact, hours)
/// for a circular orbit: `P/pi * asin( sqrt((1+k)^2-b^2) /
/// ((a/R*) sin i) )` with `sin i` from the impact
/// parameter `b`. `None` for a non-transiting geometry
/// (`b >= 1 + k`).
pub fn transit_duration_hours18(
    period_days: f64,
    a_over_rstar: f64,
    impact_param: f64,
    radius_ratio: f64,
) -> Option<f64> {
    if !positive18(period_days, 1e7)
        || !positive18(a_over_rstar, 1e7)
        || !finite_in18(impact_param, 0.0, 10.0)
        || !finite_in18(radius_ratio, 0.0, 2.0)
    {
        return None;
    }
    let k = radius_ratio;
    let b = impact_param;
    if b >= 1.0 + k || b >= a_over_rstar {
        return None;
    }
    let sin_i = (1.0 - (b / a_over_rstar) * (b / a_over_rstar)).sqrt();
    let arg = ((1.0 + k) * (1.0 + k) - b * b).sqrt() / (a_over_rstar * sin_i);
    if arg > 1.0 {
        return None;
    }
    Some(period_days * 24.0 / std::f64::consts::PI * arg.asin())
}

/// Ingress/egress duration (hours), approximated as the
/// total duration scaled by `k / sqrt((1+k)^2 - b^2)`.
pub fn ingress_duration_hours18(
    period_days: f64,
    a_over_rstar: f64,
    impact_param: f64,
    radius_ratio: f64,
) -> Option<f64> {
    let total = transit_duration_hours18(period_days, a_over_rstar, impact_param, radius_ratio)?;
    let denom = ((1.0 + radius_ratio) * (1.0 + radius_ratio) - impact_param * impact_param).sqrt();
    if denom <= 0.0 {
        return None;
    }
    Some(total * radius_ratio / denom)
}

/// `a/R*` from orbital period and mean stellar density
/// (solar units), via Kepler's third law:
/// `(a/R*)^3 = G rho P^2 / (3 pi)`.
pub fn a_over_rstar_from_density18(period_days: f64, density_solar: f64) -> Option<f64> {
    if !positive18(period_days, 1e7) || !positive18(density_solar, 1e6) {
        return None;
    }
    // G * rho_sun = 6.674e-11 * 1408 kg/m^3; P in seconds.
    let p_secs = period_days * 86_400.0;
    let cube = 6.674e-11 * 1_408.0 * density_solar * p_secs * p_secs / (3.0 * std::f64::consts::PI);
    if cube.is_finite() && cube > 0.0 {
        Some(cube.cbrt())
    } else {
        None
    }
}

/// Detection SNR of a transit depth given per-point scatter
/// and the number of in-transit points, all in ppm:
/// `depth / (sigma / sqrt(n))`.
pub fn transit_snr18(depth_ppm: f64, sigma_ppm: f64, in_transit_points: u64) -> Option<f64> {
    if !positive18(depth_ppm, 4e6)
        || !positive18(sigma_ppm, 1e9)
        || in_transit_points == 0
        || in_transit_points > 1_000_000_000
    {
        return None;
    }
    // Subnormal sigma underflows sigma/sqrt(n) to 0 and
    // the quotient to inf; refuse non-finite (proof 23).
    let snr = depth_ppm / (sigma_ppm / (in_transit_points as f64).sqrt());
    snr.is_finite().then_some(snr)
}

/// Number of transits that must be stacked to reach a
/// target SNR, given the single-transit SNR.
pub fn transits_needed18(single_snr: f64, target_snr: f64) -> Option<u64> {
    if !positive18(single_snr, 1e9) || !positive18(target_snr, 1e9) {
        return None;
    }
    let n = (target_snr / single_snr) * (target_snr / single_snr);
    if n <= 1.0 {
        Some(1)
    } else if n <= 1e12 {
        Some(n.ceil() as u64)
    } else {
        None
    }
}

/// Duty cycle: fraction of the orbit spent in transit.
pub fn transit_duty_cycle18(duration_hours: f64, period_days: f64) -> Option<f64> {
    if !positive18(duration_hours, 1e7) || !positive18(period_days, 1e7) {
        return None;
    }
    let f = duration_hours / (period_days * 24.0);
    if f <= 1.0 {
        Some(f)
    } else {
        None
    }
}

// ---------- spectral analysis of uneven samples ----------

/// One time-series sample; `t` in caller-chosen units
/// (days, seconds, ...), frequencies are per unit `t`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TimeSample18 {
    pub t: f64,
    pub y: f64,
}

fn valid_samples18(samples: &[TimeSample18]) -> Option<(f64, f64)> {
    if samples.len() < 4 || samples.len() > MAX_SPECTRAL_SAMPLES18 {
        return None;
    }
    // Mean centred on the first sample: a plain sum at
    // magnitude 1e12 rounds at ulp(offset) and inflates
    // the variance computed around it.
    let shift = samples[0].y;
    let mut mean = 0.0;
    for s in samples {
        if !finite_in18(s.t, -1e12, 1e12) || !finite_in18(s.y, -1e12, 1e12) {
            return None;
        }
        mean += s.y - shift;
    }
    let mean = shift + mean / samples.len() as f64;
    let mut var = 0.0;
    for s in samples {
        var += (s.y - mean) * (s.y - mean);
    }
    var /= samples.len() as f64;
    if var <= 0.0 || !var.is_finite() {
        return None;
    }
    Some((mean, var))
}

/// Lomb-Scargle normalised power at each frequency in
/// `freqs` (cycles per unit t), in the classic Scargle
/// normalisation where noise-only power is exponentially
/// distributed with mean 1 (the convention
/// [`false_alarm_prob18`] assumes) and a strong sinusoid
/// peaks far above 1. Frequencies must be positive; total
/// work `n * freqs` is capped.
pub fn lomb_scargle18(samples: &[TimeSample18], freqs: &[f64]) -> Option<Vec<f64>> {
    let (mean, var) = valid_samples18(samples)?;
    if freqs.is_empty() || freqs.len() > MAX_SPECTRAL_GRID18 {
        return None;
    }
    if samples.len().checked_mul(freqs.len())? > MAX_SPECTRAL_WORK18 {
        return None;
    }
    for &f in freqs {
        if !positive18(f, 1e12) {
            return None;
        }
    }
    let mut out = Vec::with_capacity(freqs.len());
    for &f in freqs {
        let w = 2.0 * std::f64::consts::PI * f;
        // tau makes sine/cosine terms orthogonal.
        let (mut s2, mut c2) = (0.0, 0.0);
        for s in samples {
            let a = 2.0 * w * s.t;
            s2 += a.sin();
            c2 += a.cos();
        }
        let tau = s2.atan2(c2) / (2.0 * w);
        let (mut yc, mut ys, mut cc, mut ss) = (0.0, 0.0, 0.0, 0.0);
        for s in samples {
            let a = w * (s.t - tau);
            let (sin_a, cos_a) = a.sin_cos();
            let dy = s.y - mean;
            yc += dy * cos_a;
            ys += dy * sin_a;
            cc += cos_a * cos_a;
            ss += sin_a * sin_a;
        }
        let mut power = 0.0;
        if cc > 0.0 {
            power += yc * yc / cc;
        }
        if ss > 0.0 {
            power += ys * ys / ss;
        }
        out.push(power / (2.0 * var));
    }
    Some(out)
}

/// Lomb-Scargle power on a uniform frequency grid,
/// returning `(frequency, power)` pairs.
pub fn lomb_scargle_grid18(
    samples: &[TimeSample18],
    f_min: f64,
    f_max: f64,
    n_freq: usize,
) -> Option<Vec<(f64, f64)>> {
    if !positive18(f_min, 1e12) || !positive18(f_max, 1e12) || f_max <= f_min {
        return None;
    }
    if !(2..=MAX_SPECTRAL_GRID18).contains(&n_freq) {
        return None;
    }
    let freqs: Vec<f64> = (0..n_freq)
        .map(|i| f_min + (f_max - f_min) * i as f64 / (n_freq - 1) as f64)
        .collect();
    let powers = lomb_scargle18(samples, &freqs)?;
    Some(freqs.into_iter().zip(powers).collect())
}

/// A spectral peak.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SpectralPeak18 {
    pub frequency: f64,
    pub period: f64,
    pub power: f64,
}

/// Strongest Lomb-Scargle peak on a frequency grid, with
/// parabolic interpolation of the peak location (interior
/// peaks only).
pub fn dominant_period18(
    samples: &[TimeSample18],
    f_min: f64,
    f_max: f64,
    n_freq: usize,
) -> Option<SpectralPeak18> {
    let grid = lomb_scargle_grid18(samples, f_min, f_max, n_freq)?;
    let mut best = 0usize;
    for i in 1..grid.len() {
        if grid[i].1 > grid[best].1 {
            best = i;
        }
    }
    let (mut freq, power) = grid[best];
    if best > 0 && best + 1 < grid.len() {
        let (y0, y1, y2) = (grid[best - 1].1, grid[best].1, grid[best + 1].1);
        let denom = y0 - 2.0 * y1 + y2;
        if denom != 0.0 {
            let shift = 0.5 * (y0 - y2) / denom;
            if shift.abs() <= 1.0 {
                let step = grid[best + 1].0 - grid[best].0;
                freq += shift * step;
            }
        }
    }
    if freq <= 0.0 {
        return None;
    }
    Some(SpectralPeak18 {
        frequency: freq,
        period: 1.0 / freq,
        power,
    })
}

/// Approximate false-alarm probability for a Lomb-Scargle
/// peak of normalised `power` searched over
/// `independent_freqs` independent frequencies:
/// `1 - (1 - exp(-power))^M`.
pub fn false_alarm_prob18(power: f64, independent_freqs: f64) -> Option<f64> {
    if !finite_in18(power, 0.0, 1e9) || !positive18(independent_freqs, 1e12) {
        return None;
    }
    // 1 - (1-p)^M with p = exp(-power). ln(1-p) must not
    // be formed as ln(1 - exp(-power)) directly: for tiny
    // power exp(-power) rounds to 1 and the whole result
    // vanishes (proof round 7). For large power the expm1
    // form rounds the other way, so switch forms.
    let ln_1mp = if power < 0.5 {
        (-(-power).exp_m1()).ln()
    } else {
        (-(-power).exp()).ln_1p()
    };
    let fap = -((independent_freqs * ln_1mp).exp_m1());
    Some(fap.clamp(0.0, 1.0))
}

/// Power needed for a target false-alarm probability
/// (inverse of [`false_alarm_prob18`], bisection).
pub fn power_for_fap18(fap: f64, independent_freqs: f64) -> Option<f64> {
    if !finite_in18(fap, 1e-12, 0.999_999) || !positive18(independent_freqs, 1e12) {
        return None;
    }
    let (mut lo, mut hi) = (0.0f64, 1_000.0f64);
    for _ in 0..200 {
        let mid = (lo + hi) / 2.0;
        if false_alarm_prob18(mid, independent_freqs)? > fap {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Some((lo + hi) / 2.0)
}

/// DFT power spectrum of an evenly sampled series
/// (mean-subtracted): `(frequency, power)` for bins
/// `1..=n/2`, frequency in cycles per sample interval
/// `dt`. Naive O(n^2), capped by the sample cap.
pub fn dft_power18(values: &[f64], dt: f64) -> Option<Vec<(f64, f64)>> {
    if values.len() < 4 || values.len() > 2_048 || !positive18(dt, 1e12) {
        return None;
    }
    let mut mean = 0.0;
    for &v in values {
        if !finite_in18(v, -1e12, 1e12) {
            return None;
        }
        mean += v;
    }
    mean /= values.len() as f64;
    let n = values.len();
    let mut out = Vec::with_capacity(n / 2);
    for bin in 1..=n / 2 {
        let w = 2.0 * std::f64::consts::PI * bin as f64 / n as f64;
        let (mut re, mut im) = (0.0, 0.0);
        for (i, &v) in values.iter().enumerate() {
            let a = w * i as f64;
            re += (v - mean) * a.cos();
            im -= (v - mean) * a.sin();
        }
        let freq = bin as f64 / (n as f64 * dt);
        let power = (re * re + im * im) / n as f64;
        // A minimum-positive dt overflowed every bin
        // frequency to +inf (proof 24).
        if !freq.is_finite() || !power.is_finite() {
            return None;
        }
        out.push((freq, power));
    }
    Some(out)
}

/// Fold samples at a period: `(phase, y)` pairs sorted by
/// phase, phase 0 at `epoch`.
pub fn phase_fold18(samples: &[TimeSample18], period: f64, epoch: f64) -> Option<Vec<(f64, f64)>> {
    valid_samples18(samples)?;
    if !positive18(period, 1e12) || !finite_in18(epoch, -1e12, 1e12) {
        return None;
    }
    // A non-finite quotient (tiny period, distant epoch)
    // has no meaningful phase; refuse rather than emit
    // NaN phases that sort arbitrarily.
    let mut out: Vec<(f64, f64)> = Vec::with_capacity(samples.len());
    for s in samples {
        let quotient = (s.t - epoch) / period;
        if !quotient.is_finite() {
            return None;
        }
        out.push((quotient.rem_euclid(1.0), s.y));
    }
    out.sort_by(|a, b| cmp_f64_18(a.0, b.0));
    Some(out)
}

/// One phase bin of a folded profile.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PhaseBin18 {
    pub phase_centre: f64,
    pub mean: f64,
    pub count: usize,
    /// Standard error of the mean; 0 for empty/single bins.
    pub sem: f64,
}

/// Binned folded profile with `n_bins` equal phase bins.
/// Empty bins report mean 0 and count 0.
pub fn binned_fold18(
    samples: &[TimeSample18],
    period: f64,
    epoch: f64,
    n_bins: usize,
) -> Option<Vec<PhaseBin18>> {
    if !(2..=MAX_PHASE_BINS18).contains(&n_bins) {
        return None;
    }
    let folded = phase_fold18(samples, period, epoch)?;
    let bin_of = |phase: f64| ((phase * n_bins as f64) as usize).min(n_bins - 1);
    // Two-pass, centred on each bin's first sample:
    // E[y^2] - mean^2 cancels to sem 0 for tight bins at
    // a large offset (samples 2^-12 apart at 1e12).
    let mut shifts = vec![0.0; n_bins];
    let mut sums = vec![0.0; n_bins];
    let mut counts = vec![0usize; n_bins];
    for &(phase, y) in &folded {
        let bin = bin_of(phase);
        if counts[bin] == 0 {
            shifts[bin] = y;
        }
        sums[bin] += y - shifts[bin];
        counts[bin] += 1;
    }
    let means: Vec<f64> = (0..n_bins)
        .map(|bin| {
            if counts[bin] == 0 {
                0.0
            } else {
                shifts[bin] + sums[bin] / counts[bin] as f64
            }
        })
        .collect();
    let mut m2 = vec![0.0; n_bins];
    for &(phase, y) in &folded {
        let bin = bin_of(phase);
        let d = y - means[bin];
        m2[bin] += d * d;
    }
    let mut out = Vec::with_capacity(n_bins);
    for bin in 0..n_bins {
        let count = counts[bin];
        let (mean, sem) = if count == 0 {
            (0.0, 0.0)
        } else {
            let sem = if count > 1 {
                ((m2[bin] / count as f64) / count as f64).sqrt()
            } else {
                0.0
            };
            (means[bin], sem)
        };
        out.push(PhaseBin18 {
            phase_centre: (bin as f64 + 0.5) / n_bins as f64,
            mean,
            count,
            sem,
        });
    }
    Some(out)
}

/// Phase-dispersion-minimisation statistic theta at a
/// trial period: pooled within-bin variance over total
/// variance. Near 0 at the true period, near 1 elsewhere.
pub fn pdm_theta18(samples: &[TimeSample18], period: f64, n_bins: usize) -> Option<f64> {
    let (_, total_var) = valid_samples18(samples)?;
    let bins = binned_fold18(samples, period, 0.0, n_bins)?;
    let mut within = 0.0;
    let mut used = 0usize;
    for bin in &bins {
        if bin.count > 1 {
            // sem^2 = var/count, so var*(count-1) pooled:
            within += bin.sem * bin.sem * bin.count as f64 * (bin.count - 1) as f64;
            used += bin.count - 1;
        }
    }
    if used == 0 {
        return None;
    }
    let theta = (within / used as f64) / total_var;
    if theta.is_finite() {
        Some(theta)
    } else {
        None
    }
}

/// Scan trial periods for the PDM minimum, returning
/// `(period, theta)` of the best. Grid is uniform in
/// frequency between `1/max_period` and `1/min_period`.
pub fn pdm_best_period18(
    samples: &[TimeSample18],
    min_period: f64,
    max_period: f64,
    n_trials: usize,
    n_bins: usize,
) -> Option<(f64, f64)> {
    if !positive18(min_period, 1e12)
        || !positive18(max_period, 1e12)
        || max_period <= min_period
        || !(2..=MAX_SPECTRAL_GRID18).contains(&n_trials)
    {
        return None;
    }
    if samples.len().checked_mul(n_trials)? > MAX_SPECTRAL_WORK18 {
        return None;
    }
    let (f_lo, f_hi) = (1.0 / max_period, 1.0 / min_period);
    let mut best: Option<(f64, f64)> = None;
    for i in 0..n_trials {
        let f = f_lo + (f_hi - f_lo) * i as f64 / (n_trials - 1) as f64;
        let period = 1.0 / f;
        if let Some(theta) = pdm_theta18(samples, period, n_bins) {
            if best.map_or(true, |(_, t)| theta < t) {
                best = Some((period, theta));
            }
        }
    }
    best
}

/// Lafler-Kinman string length of the folded curve at a
/// trial period (normalised by the total y range): short
/// at the true period.
pub fn string_length18(samples: &[TimeSample18], period: f64) -> Option<f64> {
    let folded = phase_fold18(samples, period, 0.0)?;
    let mut lo = f64::INFINITY;
    let mut hi = f64::NEG_INFINITY;
    for &(_, y) in &folded {
        lo = lo.min(y);
        hi = hi.max(y);
    }
    if hi <= lo {
        return None;
    }
    let mut total = 0.0;
    for w in folded.windows(2) {
        let dy = (w[1].1 - w[0].1) / (hi - lo);
        total += dy.abs();
    }
    // Close the loop across phase 1 -> 0.
    if let (Some(first), Some(last)) = (folded.first(), folded.last()) {
        total += ((first.1 - last.1) / (hi - lo)).abs();
    }
    Some(total)
}

/// Sinusoidal least-squares fit at a fixed period:
/// `y = mean + amplitude * cos(2 pi (t-epoch)/P - phase)`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SinusoidFit18 {
    pub mean: f64,
    pub amplitude: f64,
    /// Phase of maximum, in cycles from `epoch`, 0..1.
    pub phase_of_max: f64,
    /// Fraction of variance explained, 0..=1.
    pub r_squared: f64,
}

/// Fit a sinusoid of known period by linear least squares.
pub fn fit_sinusoid18(samples: &[TimeSample18], period: f64, epoch: f64) -> Option<SinusoidFit18> {
    let (mean_y, var_y) = valid_samples18(samples)?;
    if !positive18(period, 1e12) || !finite_in18(epoch, -1e12, 1e12) {
        return None;
    }
    // Basis [1, cos, sin] normal equations.
    let mut ata = vec![vec![0.0; 3]; 3];
    let mut atb = vec![0.0; 3];
    for s in samples {
        let a = 2.0 * std::f64::consts::PI * (s.t - epoch) / period;
        let basis = [1.0, a.cos(), a.sin()];
        for i in 0..3 {
            for j in 0..3 {
                ata[i][j] += basis[i] * basis[j];
            }
            atb[i] += basis[i] * s.y;
        }
    }
    let c = solve_linear18(ata, atb)?;
    let amplitude = (c[1] * c[1] + c[2] * c[2]).sqrt();
    let phase_of_max = (c[2].atan2(c[1]) / (2.0 * std::f64::consts::PI)).rem_euclid(1.0);
    let mut ss_res = 0.0;
    for s in samples {
        let a = 2.0 * std::f64::consts::PI * (s.t - epoch) / period;
        let model = c[0] + c[1] * a.cos() + c[2] * a.sin();
        ss_res += (s.y - model) * (s.y - model);
    }
    let ss_tot = var_y * samples.len() as f64;
    let _ = mean_y;
    Some(SinusoidFit18 {
        mean: c[0],
        amplitude,
        phase_of_max,
        r_squared: (1.0 - ss_res / ss_tot).clamp(0.0, 1.0),
    })
}

/// Spectral-window power at a frequency offset for the
/// sampling times: `|sum exp(2 pi i f t)|^2 / n^2`, 1 at
/// zero offset and at exact alias spacings (e.g. 1/day for
/// nightly sampling).
pub fn spectral_window18(times: &[f64], freq: f64) -> Option<f64> {
    if times.is_empty() || times.len() > MAX_SPECTRAL_SAMPLES18 {
        return None;
    }
    if !finite_in18(freq, -1e12, 1e12) {
        return None;
    }
    let (mut re, mut im) = (0.0, 0.0);
    for &t in times {
        if !finite_in18(t, -1e12, 1e12) {
            return None;
        }
        let a = 2.0 * std::f64::consts::PI * freq * t;
        re += a.cos();
        im += a.sin();
    }
    let n = times.len() as f64;
    Some((re * re + im * im) / (n * n))
}

/// Daily-alias frequencies of a true frequency (cycles/day
/// assumed): `f +/- k` for k = 1..=3, positive ones only.
pub fn daily_aliases18(freq_per_day: f64) -> Option<Vec<f64>> {
    if !positive18(freq_per_day, 1e9) {
        return None;
    }
    let mut out = Vec::new();
    for k in 1..=3 {
        out.push(freq_per_day + k as f64);
        if freq_per_day > k as f64 {
            out.push(freq_per_day - k as f64);
        }
    }
    out.sort_by(|a, b| cmp_f64_18(*a, *b));
    Some(out)
}

// ---------- flow-shop scheduling ----------

/// One flow-shop job: processing minutes on each machine,
/// in machine order. All jobs must list the same number of
/// machines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowJob18 {
    pub id: u32,
    pub times: Vec<i64>,
}

fn valid_flow_jobs18(jobs: &[FlowJob18]) -> Option<usize> {
    if jobs.is_empty() || jobs.len() > MAX_FLOW_JOBS18 {
        return None;
    }
    let machines = jobs[0].times.len();
    if machines == 0 || machines > MAX_FLOW_MACHINES18 {
        return None;
    }
    let mut ids: Vec<u32> = jobs.iter().map(|j| j.id).collect();
    ids.sort_unstable();
    if ids.windows(2).any(|w| w[0] == w[1]) {
        return None;
    }
    for job in jobs {
        if job.times.len() != machines {
            return None;
        }
        for &t in &job.times {
            if !(0..=1_000_000_000).contains(&t) {
                return None;
            }
        }
    }
    Some(machines)
}

/// Completion-time matrix for a permutation order (job ids
/// in sequence): `result[i][m]` is when the i-th job
/// finishes on machine m. The order must be a permutation
/// of all job ids. Sums are `i128`-checked via the caps.
pub fn flowshop_completion18(jobs: &[FlowJob18], order: &[u32]) -> Option<Vec<Vec<i64>>> {
    let machines = valid_flow_jobs18(jobs)?;
    if order.len() != jobs.len() {
        return None;
    }
    let mut seen: Vec<u32> = order.to_vec();
    seen.sort_unstable();
    if seen.windows(2).any(|w| w[0] == w[1]) {
        return None;
    }
    let index_map: std::collections::HashMap<u32, usize> =
        jobs.iter().enumerate().map(|(i, j)| (j.id, i)).collect();
    let mut rows: Vec<Vec<i64>> = Vec::with_capacity(order.len());
    for (i, &id) in order.iter().enumerate() {
        let job = &jobs[*index_map.get(&id)?];
        let mut row = vec![0i64; machines];
        for m in 0..machines {
            let prev_job = if i == 0 { 0 } else { rows[i - 1][m] };
            let prev_machine = if m == 0 { 0 } else { row[m - 1] };
            row[m] = prev_job.max(prev_machine).checked_add(job.times[m])?;
        }
        rows.push(row);
    }
    Some(rows)
}

/// Makespan (last completion) of a permutation order.
pub fn flowshop_makespan18(jobs: &[FlowJob18], order: &[u32]) -> Option<i64> {
    let rows = flowshop_completion18(jobs, order)?;
    rows.last().and_then(|r| r.last()).copied()
}

/// Johnson's rule: optimal permutation for a two-machine
/// flow shop. Jobs with machine-1 time <= machine-2 time
/// go first in increasing machine-1 order; the rest follow
/// in decreasing machine-2 order. Ties break by job id.
pub fn johnson_order18(jobs: &[FlowJob18]) -> Option<Vec<u32>> {
    let machines = valid_flow_jobs18(jobs)?;
    if machines != 2 {
        return None;
    }
    let pairs: Vec<(u32, i128, i128)> = jobs
        .iter()
        .map(|j| (j.id, j.times[0] as i128, j.times[1] as i128))
        .collect();
    Some(johnson_order_pairs18(&pairs))
}

/// Johnson's rule on `(id, machine1, machine2)` triples.
/// CDS virtual jobs aggregate several machines, so their
/// times legitimately exceed the per-machine cap
/// `valid_flow_jobs18` enforces on real jobs; revalidating
/// them through `johnson_order18` refused valid inputs
/// (proof round 7).
fn johnson_order_pairs18(pairs: &[(u32, i128, i128)]) -> Vec<u32> {
    let mut front: Vec<&(u32, i128, i128)> = pairs.iter().filter(|p| p.1 <= p.2).collect();
    let mut back: Vec<&(u32, i128, i128)> = pairs.iter().filter(|p| p.1 > p.2).collect();
    front.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
    back.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));
    front.iter().chain(back.iter()).map(|p| p.0).collect()
}

/// NEH heuristic order for a general permutation flow
/// shop: insert jobs in decreasing total-processing-time
/// order, each at the position minimising the partial
/// makespan. Capped at [`MAX_NEH_JOBS18`] jobs.
pub fn neh_order18(jobs: &[FlowJob18]) -> Option<Vec<u32>> {
    valid_flow_jobs18(jobs)?;
    if jobs.len() > MAX_NEH_JOBS18 {
        return None;
    }
    let mut ranked: Vec<&FlowJob18> = jobs.iter().collect();
    ranked.sort_by(|a, b| {
        let ta: i128 = a.times.iter().map(|&t| t as i128).sum();
        let tb: i128 = b.times.iter().map(|&t| t as i128).sum();
        tb.cmp(&ta).then(a.id.cmp(&b.id))
    });
    let mut order: Vec<u32> = Vec::new();
    for job in ranked {
        let mut best_pos = 0usize;
        let mut best_makespan = i64::MAX;
        for pos in 0..=order.len() {
            let mut trial = order.clone();
            trial.insert(pos, job.id);
            // Partial makespan over the jobs placed so far:
            // evaluate on the subset.
            let subset: Vec<FlowJob18> = trial
                .iter()
                .filter_map(|&id| jobs.iter().find(|j| j.id == id).cloned())
                .collect();
            if subset.len() != trial.len() {
                return None;
            }
            let makespan = flowshop_makespan18(&subset, &trial)?;
            if makespan < best_makespan {
                best_makespan = makespan;
                best_pos = pos;
            }
        }
        order.insert(best_pos, job.id);
    }
    Some(order)
}

/// CDS (Campbell-Dudek-Smith) heuristic: for each split
/// k = 1..m-1, aggregate machines 1..=k and k+1..=m into a
/// virtual two-machine problem, apply Johnson's rule, and
/// keep the best true makespan. Returns `(order, makespan)`.
pub fn cds_order18(jobs: &[FlowJob18]) -> Option<(Vec<u32>, i64)> {
    let machines = valid_flow_jobs18(jobs)?;
    if machines < 2 {
        let order: Vec<u32> = jobs.iter().map(|j| j.id).collect();
        let makespan = flowshop_makespan18(jobs, &order)?;
        return Some((order, makespan));
    }
    let mut best: Option<(Vec<u32>, i64)> = None;
    for k in 1..machines {
        let virtual_pairs: Vec<(u32, i128, i128)> = jobs
            .iter()
            .map(|j| {
                (
                    j.id,
                    j.times[..k].iter().map(|&t| t as i128).sum(),
                    j.times[k..].iter().map(|&t| t as i128).sum(),
                )
            })
            .collect();
        let order = johnson_order_pairs18(&virtual_pairs);
        let makespan = flowshop_makespan18(jobs, &order)?;
        if best.as_ref().map_or(true, |(_, m)| makespan < *m) {
            best = Some((order, makespan));
        }
    }
    best
}

/// Machine-based lower bound on the makespan: for each
/// machine, its total load plus the smallest head (work
/// before it) and tail (work after it) over all jobs; the
/// bound is the maximum over machines.
pub fn flowshop_lower_bound18(jobs: &[FlowJob18]) -> Option<i64> {
    let machines = valid_flow_jobs18(jobs)?;
    let mut bound: i128 = 0;
    for m in 0..machines {
        let load: i128 = jobs.iter().map(|j| j.times[m] as i128).sum();
        let head = jobs
            .iter()
            .map(|j| j.times[..m].iter().map(|&t| t as i128).sum::<i128>())
            .min()
            .unwrap_or(0);
        let tail = jobs
            .iter()
            .map(|j| j.times[m + 1..].iter().map(|&t| t as i128).sum::<i128>())
            .min()
            .unwrap_or(0);
        bound = bound.max(load + head + tail);
    }
    i64::try_from(bound).ok()
}

/// Per-machine idle minutes and utilisation (busy /
/// makespan) for an order, as `(idle_minutes, utilisation)`
/// per machine.
pub fn flowshop_utilisation18(jobs: &[FlowJob18], order: &[u32]) -> Option<Vec<(i64, f64)>> {
    let machines = valid_flow_jobs18(jobs)?;
    let makespan = flowshop_makespan18(jobs, order)?;
    if makespan <= 0 {
        return None;
    }
    let mut out = Vec::with_capacity(machines);
    for m in 0..machines {
        let busy: i64 = jobs.iter().map(|j| j.times[m]).sum();
        out.push((makespan - busy, busy as f64 / makespan as f64));
    }
    Some(out)
}

/// Total flow time (sum of last-machine completion times)
/// for an order.
pub fn flowshop_total_flow18(jobs: &[FlowJob18], order: &[u32]) -> Option<i64> {
    let rows = flowshop_completion18(jobs, order)?;
    let mut total: i128 = 0;
    for row in &rows {
        total += *row.last()? as i128;
    }
    i64::try_from(total).ok()
}

// ---------- PERT project analysis ----------

/// One PERT task with three-point duration estimates
/// (same time unit throughout) and predecessor ids.
#[derive(Clone, Debug, PartialEq)]
pub struct PertTask18 {
    pub id: u32,
    pub predecessors: Vec<u32>,
    pub optimistic: f64,
    pub most_likely: f64,
    pub pessimistic: f64,
}

/// PERT expected duration `(a + 4m + b) / 6`.
pub fn pert_expected18(task: &PertTask18) -> Option<f64> {
    if !valid_pert_task18(task) {
        return None;
    }
    Some((task.optimistic + 4.0 * task.most_likely + task.pessimistic) / 6.0)
}

/// PERT duration variance `((b - a) / 6)^2`.
pub fn pert_variance18(task: &PertTask18) -> Option<f64> {
    if !valid_pert_task18(task) {
        return None;
    }
    let s = (task.pessimistic - task.optimistic) / 6.0;
    Some(s * s)
}

fn valid_pert_task18(task: &PertTask18) -> bool {
    finite_in18(task.optimistic, 0.0, 1e9)
        && finite_in18(task.most_likely, 0.0, 1e9)
        && finite_in18(task.pessimistic, 0.0, 1e9)
        && task.optimistic <= task.most_likely
        && task.most_likely <= task.pessimistic
}

/// Per-task PERT schedule figures.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PertSchedule18 {
    pub id: u32,
    pub expected: f64,
    pub variance: f64,
    pub earliest_start: f64,
    pub earliest_finish: f64,
    pub latest_start: f64,
    pub latest_finish: f64,
    pub slack: f64,
    pub critical: bool,
}

/// Whole-network PERT result.
#[derive(Clone, Debug, PartialEq)]
pub struct PertResult18 {
    /// Expected project duration (critical-path length).
    pub expected_duration: f64,
    /// Variance summed over the critical path.
    pub variance: f64,
    pub std_dev: f64,
    /// Critical task ids in execution order.
    pub critical_path: Vec<u32>,
    pub schedule: Vec<PertSchedule18>,
}

/// Analyse a PERT network: topological order (cycles and
/// unknown/duplicate ids refused), forward/backward passes
/// on expected durations, slack, one critical path, and
/// the project variance along it.
pub fn pert_analyse18(tasks: &[PertTask18]) -> Option<PertResult18> {
    if tasks.is_empty() || tasks.len() > MAX_PERT_TASKS18 {
        return None;
    }
    let mut edges = 0usize;
    let mut ids: Vec<u32> = tasks.iter().map(|t| t.id).collect();
    ids.sort_unstable();
    if ids.windows(2).any(|w| w[0] == w[1]) {
        return None;
    }
    for t in tasks {
        if !valid_pert_task18(t) {
            return None;
        }
        edges += t.predecessors.len();
        if edges > MAX_PERT_EDGES18 {
            return None;
        }
        let mut preds = t.predecessors.clone();
        preds.sort_unstable();
        if preds.windows(2).any(|w| w[0] == w[1]) {
            return None;
        }
        for &p in &t.predecessors {
            if p == t.id || ids.binary_search(&p).is_err() {
                return None;
            }
        }
    }
    let n = tasks.len();
    // Id -> index map: a linear position() per edge is
    // quadratic on a hostile network (1024 tasks x 16384
    // edges). Ids are already proven unique above.
    let index_map: std::collections::HashMap<u32, usize> =
        tasks.iter().enumerate().map(|(i, t)| (t.id, i)).collect();
    let index_of = |id: u32| index_map.get(&id).copied();
    // Kahn topological sort.
    let mut indegree: Vec<usize> = tasks.iter().map(|t| t.predecessors.len()).collect();
    let mut successors: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, t) in tasks.iter().enumerate() {
        for &p in &t.predecessors {
            successors[index_of(p)?].push(i);
        }
    }
    let mut ready: Vec<usize> = (0..n).filter(|&i| indegree[i] == 0).collect();
    ready.sort_by_key(|&i| tasks[i].id);
    let mut topo: Vec<usize> = Vec::with_capacity(n);
    while let Some(i) = ready.first().copied() {
        ready.remove(0);
        topo.push(i);
        for &s in &successors[i] {
            indegree[s] -= 1;
            if indegree[s] == 0 {
                ready.push(s);
            }
        }
        ready.sort_by_key(|&i| tasks[i].id);
    }
    if topo.len() != n {
        return None; // cycle
    }
    let expected: Vec<f64> = tasks
        .iter()
        .map(|t| pert_expected18(t))
        .collect::<Option<Vec<_>>>()?;
    let variance: Vec<f64> = tasks
        .iter()
        .map(|t| pert_variance18(t))
        .collect::<Option<Vec<_>>>()?;
    let mut es = vec![0.0; n];
    let mut ef = vec![0.0; n];
    for &i in &topo {
        let start = tasks[i]
            .predecessors
            .iter()
            .filter_map(|&p| index_of(p).map(|pi| ef[pi]))
            .fold(0.0f64, f64::max);
        es[i] = start;
        ef[i] = start + expected[i];
    }
    let duration = ef.iter().copied().fold(0.0f64, f64::max);
    let mut lf = vec![duration; n];
    let mut ls = vec![0.0; n];
    for &i in topo.iter().rev() {
        if !successors[i].is_empty() {
            lf[i] = successors[i]
                .iter()
                .map(|&s| ls[s])
                .fold(f64::INFINITY, f64::min);
        }
        ls[i] = lf[i] - expected[i];
    }
    let eps = 1e-9 * duration.max(1.0);
    let critical: Vec<bool> = (0..n).map(|i| (ls[i] - es[i]).abs() <= eps).collect();
    // Critical path of maximum variance: when several
    // critical paths tie on expected duration, project
    // variance comes from the most variable of them, not
    // whichever the min-id walk happened to take (a
    // deterministic tied path read variance 0 and
    // completion probability 1 at the expected duration,
    // proof 25). DP over the critical DAG in topo order;
    // ties prefer the smaller predecessor/end id so the
    // reported path stays deterministic.
    let mut best_variance = vec![f64::NEG_INFINITY; n];
    let mut best_pred: Vec<Option<usize>> = vec![None; n];
    for &i in &topo {
        if !critical[i] {
            continue;
        }
        let mut best = if es[i].abs() <= eps {
            0.0
        } else {
            f64::NEG_INFINITY
        };
        let mut pred_choice = None;
        for &p in &tasks[i].predecessors {
            let Some(pi) = index_of(p) else { continue };
            if !critical[pi] || (ef[pi] - es[i]).abs() > eps {
                continue;
            }
            let candidate = best_variance[pi];
            if candidate > best
                || (candidate == best
                    && candidate.is_finite()
                    && pred_choice.is_none_or(|c: usize| tasks[pi].id < tasks[c].id))
            {
                best = candidate;
                pred_choice = Some(pi);
            }
        }
        if best.is_finite() {
            best_variance[i] = best + variance[i];
            best_pred[i] = pred_choice;
        }
    }
    let mut end_choice: Option<usize> = None;
    for &i in &topo {
        if !critical[i] || (ef[i] - duration).abs() > eps || !best_variance[i].is_finite() {
            continue;
        }
        if end_choice.is_none_or(|c| {
            best_variance[i] > best_variance[c]
                || (best_variance[i] == best_variance[c] && tasks[i].id < tasks[c].id)
        }) {
            end_choice = Some(i);
        }
    }
    let (path, path_variance) = match end_choice {
        Some(end) => {
            let mut reversed = Vec::new();
            let mut current = Some(end);
            while let Some(i) = current {
                reversed.push(tasks[i].id);
                current = best_pred[i];
                if reversed.len() > n {
                    return None;
                }
            }
            reversed.reverse();
            (reversed, best_variance[end])
        }
        None => (Vec::new(), 0.0),
    };
    let schedule: Vec<PertSchedule18> = tasks
        .iter()
        .enumerate()
        .map(|(i, t)| PertSchedule18 {
            id: t.id,
            expected: expected[i],
            variance: variance[i],
            earliest_start: es[i],
            earliest_finish: ef[i],
            latest_start: ls[i],
            latest_finish: lf[i],
            slack: ls[i] - es[i],
            critical: critical[i],
        })
        .collect();
    Some(PertResult18 {
        expected_duration: duration,
        variance: path_variance,
        std_dev: path_variance.sqrt(),
        critical_path: path,
        schedule,
    })
}

/// Whether a (public-field) PERT result could have come
/// from [`pert_analyse18`]: scalar bounds from the task
/// caps (at most [`MAX_PERT_TASKS18`] tasks of at most
/// 1e9 each), `std_dev` consistent with `variance`, and a
/// schedule / critical path that agree with each other
/// and with the headline duration. A scalar-only result
/// (empty schedule and path, the established proof12
/// fixture shape) is accepted on its scalars alone; a
/// forged fit is refused rather than repaired (proof 24).
fn valid_pert_result18(result: &PertResult18) -> bool {
    let max_duration = MAX_PERT_TASKS18 as f64 * 1e9;
    let max_task_variance = (1e9 / 6.0) * (1e9 / 6.0);
    let max_variance = MAX_PERT_TASKS18 as f64 * max_task_variance;
    if !finite_in18(result.expected_duration, 0.0, max_duration)
        || !finite_in18(result.variance, 0.0, max_variance)
        || !finite_in18(result.std_dev, 0.0, max_variance.sqrt())
        || (result.std_dev * result.std_dev - result.variance).abs()
            > 1e-9 * result.variance.max(1.0)
        || result.schedule.len() > MAX_PERT_TASKS18
        || result.critical_path.len() > MAX_PERT_TASKS18
    {
        return false;
    }
    let mut path_ids: Vec<u32> = result.critical_path.clone();
    path_ids.sort_unstable();
    if path_ids.windows(2).any(|w| w[0] == w[1]) {
        return false;
    }
    if result.schedule.is_empty() {
        return result.critical_path.is_empty();
    }
    if result.critical_path.is_empty() {
        return false;
    }
    let tol = 1e-6 * result.expected_duration.max(1.0);
    let mut schedule_ids: Vec<u32> = result.schedule.iter().map(|s| s.id).collect();
    schedule_ids.sort_unstable();
    if schedule_ids.windows(2).any(|w| w[0] == w[1]) {
        return false;
    }
    let mut max_finish = 0.0f64;
    let mut path_variance = 0.0f64;
    for entry in &result.schedule {
        if !finite_in18(entry.expected, 0.0, 1e9)
            || !finite_in18(entry.variance, 0.0, max_task_variance)
            || !finite_in18(entry.earliest_start, 0.0, max_duration)
            || !finite_in18(entry.earliest_finish, 0.0, max_duration)
            || !finite_in18(entry.latest_start, 0.0, max_duration)
            || !finite_in18(entry.latest_finish, 0.0, max_duration)
            || !finite_in18(entry.slack, -max_duration, max_duration)
            || entry.earliest_finish < entry.earliest_start
            || entry.latest_finish < entry.latest_start
            || (entry.earliest_finish - entry.earliest_start - entry.expected).abs() > tol
            || (entry.latest_finish - entry.latest_start - entry.expected).abs() > tol
            || (entry.slack - (entry.latest_start - entry.earliest_start)).abs() > tol
        {
            return false;
        }
        max_finish = max_finish.max(entry.earliest_finish);
        if result.critical_path.contains(&entry.id) {
            if !entry.critical {
                return false;
            }
            path_variance += entry.variance;
        }
    }
    // Every critical-path id is a scheduled critical task,
    // the headline duration is the latest earliest finish,
    // and the headline variance is the path variance sum.
    result
        .critical_path
        .iter()
        .all(|id| schedule_ids.binary_search(id).is_ok())
        && (max_finish - result.expected_duration).abs() <= tol
        && (path_variance - result.variance).abs() <= 1e-6 * result.variance.max(1.0)
}

/// Standard normal CDF via the Abramowitz-Stegun erf
/// approximation (accurate to ~1e-7).
pub fn normal_cdf18(z: f64) -> Option<f64> {
    if !finite_in18(z, -40.0, 40.0) {
        return None;
    }
    let x = z / std::f64::consts::SQRT_2;
    let sign = if x < 0.0 { -1.0 } else { 1.0 };
    let ax = x.abs();
    let t = 1.0 / (1.0 + 0.327_591_1 * ax);
    let poly = t
        * (0.254_829_592
            + t * (-0.284_496_736
                + t * (1.421_413_741 + t * (-1.453_152_027 + t * 1.061_405_429))));
    let erf = sign * (1.0 - poly * (-ax * ax).exp());
    Some((0.5 * (1.0 + erf)).clamp(0.0, 1.0))
}

/// Probability the project finishes by `deadline` under
/// the PERT normal approximation.
pub fn pert_completion_prob18(result: &PertResult18, deadline: f64) -> Option<f64> {
    if !finite_in18(deadline, -1e12, 1e12) || !valid_pert_result18(result) {
        return None;
    }
    if result.std_dev == 0.0 {
        return Some(if deadline >= result.expected_duration {
            1.0
        } else {
            0.0
        });
    }
    // Saturate far tails: a deadline many sigma out is
    // the easiest case, not a refusal (proof round 12).
    let z = (deadline - result.expected_duration) / result.std_dev;
    if z >= 40.0 {
        return Some(1.0);
    }
    if z <= -40.0 {
        return Some(0.0);
    }
    normal_cdf18(z)
}

/// Deadline achieving a target completion probability
/// (bisection on [`pert_completion_prob18`]).
pub fn pert_deadline_for_prob18(result: &PertResult18, prob: f64) -> Option<f64> {
    if !finite_in18(prob, 1e-9, 1.0 - 1e-9) || !valid_pert_result18(result) {
        return None;
    }
    if result.std_dev == 0.0 {
        // Deterministic project: every probability deadline
        // is the expected duration itself (proof 24).
        return Some(result.expected_duration);
    }
    let mut lo = result.expected_duration - 12.0 * result.std_dev;
    let mut hi = result.expected_duration + 12.0 * result.std_dev;
    for _ in 0..200 {
        let mid = (lo + hi) / 2.0;
        if pert_completion_prob18(result, mid)? < prob {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Some((lo + hi) / 2.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(y: i64, m: u32, d: u32) -> CivilDate {
        CivilDate::new(y, m, d).unwrap()
    }

    fn close(a: f64, b: f64, tol: f64) {
        assert!((a - b).abs() <= tol, "{a} vs {b} (tol {tol})");
    }

    // ----- horology -----

    #[test]
    fn pendulum_seconds_and_inverse() {
        // Seconds pendulum: T = 2 s at L ~ 0.9936 m.
        let l = pendulum_length18(2.0, STANDARD_GRAVITY18).unwrap();
        close(l, 0.9936, 0.001);
        close(pendulum_period18(l, STANDARD_GRAVITY18).unwrap(), 2.0, 1e-9);
        close(pendulum_bph18(2.0).unwrap(), 3_600.0, 1e-9);
        // Grandfather ~1 m, mantel ~0.25 m (T ~ 1 s).
        close(
            pendulum_period18(0.25, STANDARD_GRAVITY18).unwrap(),
            1.003,
            0.002,
        );
    }

    #[test]
    fn circular_error_and_rate() {
        close(circular_error_factor18(0.0).unwrap(), 1.0, 1e-12);
        // 5 degree half-amplitude: ~4.76e-4 slower.
        close(circular_error_factor18(5.0).unwrap(), 1.000_476, 1e-6);
        // That costs about 41 s/day.
        let rate = rate_secs_per_day18(circular_error_factor18(5.0).unwrap()).unwrap();
        close(rate, -41.1, 0.5);
        let t = pendulum_period_amplitude18(0.9936, STANDARD_GRAVITY18, 5.0).unwrap();
        assert!(t > 2.0 && t < 2.002);
    }

    #[test]
    fn thermal_and_gravity_rates() {
        // Steel rod warmed 10 K loses ~5.2 s/day; invar ~0.4.
        close(thermal_rate18(1.2e-5, 10.0).unwrap(), -5.18, 0.05);
        close(thermal_rate18(1e-6, 10.0).unwrap(), -0.43, 0.02);
        close(thermal_rate18(1.2e-5, 0.0).unwrap(), 0.0, 1e-12);
        let g_eq = gravity_at18(0.0, 0.0).unwrap();
        let g_pole = gravity_at18(90.0, 0.0).unwrap();
        close(g_eq, 9.780_3, 0.001);
        close(g_pole, 9.832_2, 0.001);
        // Equator-regulated clock gains ~3.8 min/day at pole.
        close(gravity_rate18(g_eq, g_pole).unwrap(), 229.0, 3.0);
        // Altitude reduces gravity.
        assert!(gravity_at18(45.0, 3_000.0).unwrap() < gravity_at18(45.0, 0.0).unwrap());
    }

    #[test]
    fn rating_correction() {
        // Gaining 10 s/day: lengthen by ~2.3e-4 fraction.
        let frac = length_frac_to_correct18(10.0).unwrap();
        close(frac, 2.315e-4, 1e-6);
        // And applying it cancels the rate.
        close(rate_from_length_frac18(frac).unwrap(), -10.0, 0.01);
        // Rating nut: 1 m pendulum, 0.5 mm pitch: lower bob
        // (negative turns) by ~0.46 turns.
        let turns = rating_nut_turns18(10.0, 1.0, 0.5).unwrap();
        close(turns, -0.463, 0.01);
        assert!(rating_nut_turns18(-10.0, 1.0, 0.5).unwrap() > 0.0);
    }

    #[test]
    fn balance_and_escapement() {
        close(bph_to_hz18(28_800.0).unwrap(), 4.0, 1e-12);
        close(hz_to_bph18(5.0).unwrap(), 36_000.0, 1e-9);
        close(beat_interval18(28_800.0).unwrap(), 0.125, 1e-12);
        close(beat_error_ms18(125.4, 124.6).unwrap(), 0.4, 1e-9);
        // 52 deg lift, 7.68 ms lift time at 28,800 bph is a
        // healthy ~270 deg amplitude.
        let amp = balance_amplitude18(52.0, 7.68, 28_800.0).unwrap();
        close(amp, 270.0, 3.0);
        // Slower lift = lower amplitude.
        assert!(balance_amplitude18(52.0, 12.0, 28_800.0).unwrap() < amp);
        close(escape_wheel_rph18(28_800.0, 20).unwrap(), 1_440.0, 1e-9);
        close(power_reserve_hours18(6.0, 7.0).unwrap(), 42.0, 1e-9);
    }

    #[test]
    fn q_factor() {
        // Amplitude halves in 100 cycles: Q = pi*100/ln2.
        close(amplitude_decay_q18(10.0, 5.0, 100.0).unwrap(), 453.2, 1.0);
        assert!(amplitude_decay_q18(5.0, 10.0, 100.0).is_none());
    }

    #[test]
    fn gear_trains() {
        // Classic going train fragment: 64/8 * 60/8 * 48/6.
        let pairs = [
            GearPair18 {
                driver: 64,
                driven: 8,
            },
            GearPair18 {
                driver: 60,
                driven: 8,
            },
            GearPair18 {
                driver: 48,
                driven: 6,
            },
        ];
        assert_eq!(gear_train_ratio18(&pairs), Some((480, 1)));
        close(gear_ratio_f64_18(&pairs).unwrap(), 480.0, 1e-9);
        close(gear_output_rph18(0.5, &pairs).unwrap(), 240.0, 1e-9);
        // Reduction train.
        let red = [GearPair18 {
            driver: 8,
            driven: 64,
        }];
        assert_eq!(gear_train_ratio18(&red), Some((1, 8)));
    }

    #[test]
    fn ratio_approximation() {
        let conv = ratio_convergents18(std::f64::consts::PI, 100).unwrap();
        assert_eq!(conv, vec![(3, 1), (22, 7)]);
        let conv = ratio_convergents18(std::f64::consts::PI, 1_000).unwrap();
        assert_eq!(*conv.last().unwrap(), (355, 113));
        // Sidereal/solar ratio ~1.0027379: best pair up to
        // 120 teeth should be very close.
        let target = 366.2422 / 365.2422;
        // A single pair with <=120 teeth cannot get closer
        // than 1/1 (the next step, 120/119, overshoots).
        let (driver, driven, err) = best_gear_pair18(target, 8, 120).unwrap();
        assert_eq!(driver, driven);
        close(err, 0.002_73, 1e-5);
        // Compound gears do at least as well.
        let (_, cerr) = best_compound_gears18(target, 8, 60).unwrap();
        assert!(cerr < 1e-5, "compound err {cerr}");
        // Exact ratio found exactly.
        let (_, _, err) = best_gear_pair18(7.5, 8, 120).unwrap();
        close(err, 0.0, 1e-15);
    }

    #[test]
    fn rate_fit_and_projection() {
        // Clock gaining exactly 3 s/day from +10 s.
        let obs: Vec<RateObs18> = (0..=10)
            .map(|d| RateObs18 {
                unix: 1_700_000_000 + d * 86_400,
                error_secs: 10.0 + 3.0 * d as f64,
            })
            .collect();
        let fit = fit_rate18(&obs).unwrap();
        close(fit.rate_s_per_day, 3.0, 1e-9);
        close(fit.error_at_first_secs, 10.0, 1e-9);
        close(fit.rms_residual_secs, 0.0, 1e-9);
        close(fit.mean_variation_s_per_day.unwrap(), 0.0, 1e-9);
        close(project_error18(&fit, 30.0).unwrap(), 100.0, 1e-9);
        assert!(days_until_zero_error18(&fit).is_none());
        // Losing clock crossing zero.
        let obs2 = vec![
            RateObs18 {
                unix: 0,
                error_secs: 20.0,
            },
            RateObs18 {
                unix: 86_400,
                error_secs: 15.0,
            },
            RateObs18 {
                unix: 172_800,
                error_secs: 11.0,
            },
        ];
        let fit2 = fit_rate18(&obs2).unwrap();
        close(fit2.rate_s_per_day, -4.5, 1e-9);
        assert!(days_until_zero_error18(&fit2).unwrap() > 4.0);
        assert!(fit2.mean_variation_s_per_day.unwrap() > 0.0);
        close(
            positional_spread18(&[-2.0, 3.0, 1.0, 5.0]).unwrap(),
            7.0,
            1e-12,
        );
    }

    #[test]
    fn horology_hostile() {
        assert!(pendulum_period18(-1.0, 9.8).is_none());
        assert!(pendulum_period18(f64::NAN, 9.8).is_none());
        assert!(pendulum_period18(1.0, f64::INFINITY).is_none());
        assert!(circular_error_factor18(180.0).is_none());
        assert!(rate_secs_per_day18(0.0).is_none());
        assert!(balance_amplitude18(52.0, 200.0, 28_800.0).is_none());
        assert!(gear_train_ratio18(&[]).is_none());
        assert!(gear_train_ratio18(&[GearPair18 {
            driver: 0,
            driven: 8
        }])
        .is_none());
        assert!(gear_train_ratio18(&[GearPair18 {
            driver: i64::MAX,
            driven: 8
        }])
        .is_none());
        assert!(best_gear_pair18(2.0, 8, 100_000).is_none());
        assert!(best_compound_gears18(2.0, 8, 10_000).is_none());
        assert!(ratio_convergents18(-3.0, 100).is_none());
        assert!(fit_rate18(&[RateObs18 {
            unix: i64::MIN,
            error_secs: 0.0
        }])
        .is_none());
        assert!(fit_rate18(&[
            RateObs18 {
                unix: 5,
                error_secs: 0.0
            },
            RateObs18 {
                unix: 5,
                error_secs: 1.0
            },
        ])
        .is_none());
    }

    // ----- Aztec -----

    #[test]
    fn aztec_anchor_and_progression() {
        let corr = aztec_default_correlation18();
        let a = aztec_from_gregorian18(date(2024, 3, 12), &corr).unwrap();
        assert_eq!((a.tonal_number, a.tonal_sign), (12, 17)); // 12 Tecpatl
        assert_eq!((a.xiuh_month, a.xiuh_day), (0, 1));
        assert_eq!((a.bearer_number, a.bearer_sign), (12, 17));
        assert_eq!(
            a.label().unwrap(),
            "12 Tecpatl, 1 Atlcahualo (year 12 Tecpatl)"
        );
        let next = aztec_from_gregorian18(date(2024, 3, 13), &corr).unwrap();
        assert_eq!((next.tonal_number, next.tonal_sign), (13, 18));
        assert_eq!(next.xiuh_day, 2);
        // One xiuh year later the bearer advances 12 Tecpatl
        // -> 13 Calli, and the tonal day is the bearer.
        let year_later = aztec_from_gregorian18(date(2025, 3, 12), &corr).unwrap();
        assert_eq!((year_later.bearer_number, year_later.bearer_sign), (13, 2));
        assert_eq!((year_later.tonal_number, year_later.tonal_sign), (13, 2));
        // Nemontemi: last five days of the xiuh year.
        let nem = aztec_from_gregorian18(date(2025, 3, 11), &corr).unwrap();
        assert_eq!((nem.xiuh_month, nem.xiuh_day), (18, 5));
    }

    #[test]
    fn aztec_bearer_cycle() {
        assert_eq!(aztec_bearer_after18(12, 17, 1), Some((13, 2)));
        assert_eq!(aztec_bearer_after18(13, 2, 1), Some((1, 7)));
        // 52 years returns to the same bearer.
        assert_eq!(aztec_bearer_after18(12, 17, 52), Some((12, 17)));
        assert_eq!(aztec_bearer_after18(12, 17, -1), Some((11, 12)));
        assert!(aztec_bearer_after18(12, 0, 1).is_none()); // Cipactli never bears
    }

    #[test]
    fn aztec_calendar_round_roundtrip() {
        let corr = aztec_default_correlation18();
        for d in [
            date(2024, 3, 12),
            date(1521, 8, 23),
            date(2000, 1, 1),
            date(1999, 12, 31),
            date(2100, 6, 15),
        ] {
            let a = aztec_from_gregorian18(d, &corr).unwrap();
            assert_eq!(gregorian_from_aztec18(&a, &corr, d), Some(d));
            // Same reading one Calendar Round later.
            let later = d.add_days(CALENDAR_ROUND_DAYS18).unwrap();
            assert_eq!(aztec_from_gregorian18(later, &corr).unwrap(), a);
            let (rounds, pos) = calendar_round_position18(d, &corr).unwrap();
            assert!((0..CALENDAR_ROUND_DAYS18).contains(&pos));
            let _ = rounds;
        }
        let (rounds, pos) = calendar_round_position18(date(2024, 3, 12), &corr).unwrap();
        assert_eq!((rounds, pos), (0, 0));
    }

    #[test]
    fn aztec_next_reading_and_occurrence() {
        let corr = aztec_default_correlation18();
        // 1 Cipactli on xiuh day 0 never occurs under this
        // correlation (day 0 is always a bearer sign).
        assert!(!aztec_combination_occurs18(1, 0, 0, &corr));
        assert!(next_aztec_reading18(date(2024, 1, 1), 1, 0, 0, &corr).is_none());
        // The anchor reading recurs after one round.
        assert!(aztec_combination_occurs18(12, 17, 0, &corr));
        let next = next_aztec_reading18(date(2024, 3, 13), 12, 17, 0, &corr).unwrap();
        assert_eq!(
            next,
            date(2024, 3, 12).add_days(CALENDAR_ROUND_DAYS18).unwrap()
        );
        // On-or-after semantics.
        assert_eq!(
            next_aztec_reading18(date(2024, 3, 12), 12, 17, 0, &corr),
            Some(date(2024, 3, 12))
        );
    }

    #[test]
    fn aztec_hostile() {
        let corr = aztec_default_correlation18();
        let forged = CivilDate {
            year: 2024,
            month: 2,
            day: 30,
        };
        assert!(aztec_from_gregorian18(forged, &corr).is_none());
        // Inconsistent correlation: xiuh day 0 would not be
        // a bearer sign.
        let bad = AztecCorrelation18 {
            anchor: date(2024, 3, 12),
            tonal_number: 1,
            tonal_sign: 0,
            xiuh_day_of_year: 0,
        };
        assert!(aztec_from_gregorian18(date(2024, 3, 12), &bad).is_none());
        // Forged Aztec reading with wrong bearer.
        let mut a = aztec_from_gregorian18(date(2024, 3, 12), &corr).unwrap();
        a.bearer_number = 1;
        assert!(gregorian_from_aztec18(&a, &corr, date(2024, 3, 12)).is_none());
        assert!(a.label().is_none());
        assert!(!valid_gregorian18(2023, 2, 29));
        assert!(valid_gregorian18(2024, 2, 29));
    }

    // ----- Pawukon / weton -----

    #[test]
    fn pawukon_anchors() {
        // Galungan 2024-02-28: Buda Kliwon Dungulan.
        let g = pawukon_from_gregorian18(date(2024, 2, 28)).unwrap();
        assert_eq!(g.label().unwrap(), "Buda Kliwon Dungulan");
        assert_eq!(g.position, 73);
        assert_eq!(g.neptu, 15); // Rabu 7 + Kliwon 8
                                 // Next Galungan 210 days later: 2024-09-25.
        assert_eq!(next_galungan18(date(2024, 2, 29)), Some(date(2024, 9, 25)));
        assert_eq!(next_galungan18(date(2024, 2, 28)), Some(date(2024, 2, 28)));
        // Kuningan ten days after Galungan: 2024-03-09.
        assert_eq!(next_kuningan18(date(2024, 2, 28)), Some(date(2024, 3, 9)));
        let k = pawukon_from_gregorian18(date(2024, 3, 9)).unwrap();
        assert_eq!(k.label().unwrap(), "Saniscara Kliwon Kuningan");
        // Saraswati then Pagerwesi four days later.
        let s = next_saraswati18(date(2024, 2, 28)).unwrap();
        assert_eq!(
            pawukon_from_gregorian18(s).unwrap().label().unwrap(),
            "Saniscara Umanis Watugunung"
        );
        let p = next_pagerwesi18(s).unwrap();
        assert_eq!(p, s.add_days(4).unwrap());
        assert_eq!(
            pawukon_from_gregorian18(p).unwrap().label().unwrap(),
            "Buda Kliwon Sinta"
        );
    }

    #[test]
    fn weton_anchors() {
        // Indonesian independence: Jumat Legi, 1945-08-17.
        assert_eq!(weton_label18(date(1945, 8, 17)).unwrap(), "Jumat Legi");
        // 2000-01-01 was Sabtu Legi.
        assert_eq!(weton_label18(date(2000, 1, 1)).unwrap(), "Sabtu Legi");
        let w = pawukon_from_gregorian18(date(1945, 8, 17)).unwrap();
        assert_eq!(w.neptu, 11); // Jumat 6 + Legi 5
                                 // Weton repeats every 35 days.
        let next = next_weton18(date(1945, 8, 18), 5, 0).unwrap();
        assert_eq!(next, date(1945, 9, 21));
        assert_eq!(weton_label18(next).unwrap(), "Jumat Legi");
    }

    #[test]
    fn pawukon_search_and_festivals() {
        // Dungulan Wednesday Kliwon from 2024-03-01 is the
        // September Galungan.
        let step = days_until_pawukon18(date(2024, 3, 1), 10, 3, 4).unwrap();
        assert_eq!(date(2024, 3, 1).add_days(step).unwrap(), date(2024, 9, 25));
        // Impossible: wuku determines saptawara offset, so
        // Sinta (starts Sunday) has no Saturday at position
        // wuku 0 sapta 6? It does: position 6. But pancawara
        // is then fixed: (6+1)%5 = 2 (Pon), so Kliwon never.
        assert!(days_until_pawukon18(date(2024, 3, 1), 0, 6, 4).is_none());
        assert!(days_until_pawukon18(date(2024, 3, 1), 0, 6, 2).is_some());
        let fests = pawukon_festivals_between18(date(2024, 1, 1), date(2024, 12, 31)).unwrap();
        // Two Galungans in 2024 (Feb, Sep).
        assert_eq!(fests.iter().filter(|f| f.name == "Galungan").count(), 2);
        assert!(fests.windows(2).all(|w| w[0].date <= w[1].date));
        // Hostile.
        assert!(pawukon_from_gregorian18(CivilDate {
            year: 2024,
            month: 13,
            day: 1
        })
        .is_none());
        assert!(pawukon_festivals_between18(date(2024, 1, 1), date(2100, 1, 1)).is_none());
        assert!(next_weton18(date(2024, 1, 1), 7, 0).is_none());
    }

    // ----- transits -----

    fn sample_eph() -> TransitEphemeris18 {
        TransitEphemeris18 {
            t0_unix: 1_700_000_000.0,
            period_secs: 3.5 * 86_400.0,
        }
    }

    #[test]
    fn transit_ephemeris_basics() {
        let eph = sample_eph();
        close(
            transit_time18(&eph, 10).unwrap(),
            1_700_000_000.0 + 3_024_000.0,
            1e-6,
        );
        assert_eq!(nearest_epoch18(&eph, 1_700_000_100.0), Some(0));
        let (epoch, t) = next_transit18(&eph, 1_700_000_100.0).unwrap();
        assert_eq!(epoch, 1);
        close(t, 1_700_302_400.0, 1e-6);
        close(transit_phase18(&eph, 1_700_000_000.0).unwrap(), 0.0, 1e-12);
        close(
            transit_phase18(&eph, 1_700_000_000.0 + 0.25 * 302_400.0).unwrap(),
            0.25,
            1e-9,
        );
        let window = transits_between18(&eph, 1_700_000_000.0, 1_703_024_000.0).unwrap();
        assert_eq!(window.len(), 11);
        assert_eq!(window[0].0, 0);
        assert_eq!(window[10].0, 10);
        close(
            secs_to_nearest_transit18(&eph, 1_700_000_100.0).unwrap(),
            -100.0,
            1e-6,
        );
    }

    #[test]
    fn ephemeris_fit_recovers_truth() {
        let truth = sample_eph();
        let timed: Vec<TimedTransit18> = (-5..=20)
            .map(|e| TimedTransit18 {
                epoch: e,
                unix: transit_time18(&truth, e).unwrap(),
                sigma_secs: 60.0,
            })
            .collect();
        let fit = fit_ephemeris18(&timed).unwrap();
        close(fit.ephemeris.t0_unix, truth.t0_unix, 1e-3);
        close(fit.ephemeris.period_secs, truth.period_secs, 1e-6);
        close(fit.chi2, 0.0, 1e-12);
        assert_eq!(fit.degrees_of_freedom, 24);
        assert!(fit.period_sigma_secs > 0.0 && fit.period_sigma_secs < 10.0);
        // Prediction uncertainty grows away from the data.
        let near = predicted_transit_sigma18(&fit, 7).unwrap();
        let far = predicted_transit_sigma18(&fit, 1_000).unwrap();
        assert!(far > near * 5.0);
        let oc = oc_residuals18(&truth, &timed).unwrap();
        assert!(oc.iter().all(|r| r.abs() < 1e-6));
    }

    #[test]
    fn quadratic_ephemeris_fit() {
        // Period shrinking: Q = -0.5 s/epoch^2.
        let timed: Vec<TimedTransit18> = (0..=40)
            .map(|e| TimedTransit18 {
                epoch: e,
                unix: 1_700_000_000.0 + 302_400.0 * e as f64 - 0.5 * (e * e) as f64,
                sigma_secs: 30.0,
            })
            .collect();
        let fit = fit_quadratic_ephemeris18(&timed).unwrap();
        close(fit.quad_secs, -0.5, 1e-6);
        close(fit.period_secs, 302_400.0, 1e-3);
        close(quadratic_period_at18(&fit, 100).unwrap(), 302_300.0, 1e-6);
        close(fit.chi2, 0.0, 1e-9);
    }

    #[test]
    fn transit_geometry() {
        // Hot Jupiter: k=0.1 -> 10,000 ppm; Rp ~ 1 Rjup.
        close(transit_depth_ppm18(0.1).unwrap(), 10_000.0, 1e-9);
        close(radius_ratio_from_depth18(10_000.0).unwrap(), 0.1, 1e-12);
        close(planet_radius_earth18(0.1, 1.0).unwrap(), 10.9, 0.05);
        // Earth-Sun analogue depth ~84 ppm.
        close(transit_depth_ppm18(0.00916).unwrap(), 83.9, 0.5);
        let dur = transit_duration_hours18(3.5, 8.5, 0.3, 0.1).unwrap();
        close(dur, 3.34, 0.1);
        let ingress = ingress_duration_hours18(3.5, 8.5, 0.3, 0.1).unwrap();
        assert!(ingress > 0.0 && ingress < dur / 5.0);
        // Grazing / non-transiting refused.
        assert!(transit_duration_hours18(3.5, 8.5, 1.2, 0.1).is_none());
        // a/R* from solar density at P=3.5 d is ~9.7.
        close(a_over_rstar_from_density18(3.5, 1.0).unwrap(), 9.7, 0.2);
        // Earth period, solar density: a/R* ~ 215.
        close(
            a_over_rstar_from_density18(365.25, 1.0).unwrap(),
            215.0,
            3.0,
        );
        close(transit_snr18(10_000.0, 1_000.0, 100).unwrap(), 100.0, 1e-9);
        assert_eq!(transits_needed18(2.0, 7.1), Some(13));
        assert_eq!(transits_needed18(10.0, 7.1), Some(1));
        close(transit_duty_cycle18(3.34, 3.5).unwrap(), 0.0398, 0.001);
    }

    #[test]
    fn transit_hostile() {
        let bad = TransitEphemeris18 {
            t0_unix: f64::NAN,
            period_secs: 100.0,
        };
        assert!(transit_time18(&bad, 0).is_none());
        let eph = sample_eph();
        assert!(transit_time18(&eph, i64::MIN).is_none());
        assert!(transits_between18(&eph, 0.0, 1e12).is_none());
        assert!(fit_ephemeris18(&[]).is_none());
        assert!(fit_ephemeris18(&[
            TimedTransit18 {
                epoch: 0,
                unix: 0.0,
                sigma_secs: 0.0
            },
            TimedTransit18 {
                epoch: 1,
                unix: 10.0,
                sigma_secs: 1.0
            },
        ])
        .is_none());
        // Same epoch twice: singular.
        assert!(fit_ephemeris18(&[
            TimedTransit18 {
                epoch: 3,
                unix: 0.0,
                sigma_secs: 1.0
            },
            TimedTransit18 {
                epoch: 3,
                unix: 10.0,
                sigma_secs: 1.0
            },
        ])
        .is_none());
    }

    // ----- spectral -----

    fn synthetic_samples() -> Vec<TimeSample18> {
        // Uneven sampling, period 3.7, amplitude 2, mean 5,
        // deterministic pseudo-noise.
        let mut out = Vec::new();
        let mut t = 0.0;
        let mut seed = 12_345u64;
        for _ in 0..300 {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let jitter = ((seed >> 33) % 1000) as f64 / 1000.0;
            t += 0.31 + 0.23 * jitter;
            let noise = (((seed >> 11) % 1000) as f64 / 1000.0 - 0.5) * 0.2;
            let y = 5.0 + 2.0 * (2.0 * std::f64::consts::PI * t / 3.7).sin() + noise;
            out.push(TimeSample18 { t, y });
        }
        out
    }

    #[test]
    fn lomb_scargle_finds_period() {
        let samples = synthetic_samples();
        let peak = dominant_period18(&samples, 0.05, 1.0, 2_000).unwrap();
        close(peak.period, 3.7, 0.05);
        assert!(peak.power > 50.0, "power {}", peak.power);
        // Power at the true frequency dwarfs an off frequency.
        let powers = lomb_scargle18(&samples, &[1.0 / 3.7, 0.9]).unwrap();
        assert!(powers[0] > powers[1] * 10.0);
        // FAP of such a peak is essentially zero; a power of
        // 10 over 1000 frequencies is not significant.
        assert!(false_alarm_prob18(peak.power, 1_000.0).unwrap() < 1e-9);
        assert!(false_alarm_prob18(10.0, 1_000.0).unwrap() > 0.01);
        let needed = power_for_fap18(0.001, 1_000.0).unwrap();
        close(false_alarm_prob18(needed, 1_000.0).unwrap(), 0.001, 1e-6);
    }

    #[test]
    fn folding_pdm_and_sinusoid() {
        let samples = synthetic_samples();
        let folded = phase_fold18(&samples, 3.7, 0.0).unwrap();
        assert_eq!(folded.len(), samples.len());
        assert!(folded.windows(2).all(|w| w[0].0 <= w[1].0));
        let bins = binned_fold18(&samples, 3.7, 0.0, 10).unwrap();
        assert_eq!(bins.iter().map(|b| b.count).sum::<usize>(), samples.len());
        let spread = bins.iter().map(|b| b.mean).fold(f64::MIN, f64::max)
            - bins.iter().map(|b| b.mean).fold(f64::MAX, f64::min);
        assert!(spread > 3.0, "folded spread {spread}");
        // PDM theta low at true period, high elsewhere.
        let theta_true = pdm_theta18(&samples, 3.7, 10).unwrap();
        let theta_off = pdm_theta18(&samples, 2.9, 10).unwrap();
        assert!(theta_true < 0.2, "theta {theta_true}");
        assert!(theta_off > theta_true + 0.3);
        let (best_period, _) = pdm_best_period18(&samples, 1.0, 10.0, 500, 10).unwrap();
        close(best_period, 3.7, 0.1);
        // String length shorter at true period.
        assert!(string_length18(&samples, 3.7).unwrap() < string_length18(&samples, 2.9).unwrap());
        // Sinusoid fit recovers amplitude/mean.
        let fit = fit_sinusoid18(&samples, 3.7, 0.0).unwrap();
        close(fit.amplitude, 2.0, 0.1);
        close(fit.mean, 5.0, 0.1);
        assert!(fit.r_squared > 0.95);
        // y = 5 + 2 sin(2 pi t / P): maximum at phase 0.25.
        close(fit.phase_of_max, 0.25, 0.02);
    }

    #[test]
    fn dft_and_window() {
        // Even series, period 8 samples.
        let values: Vec<f64> = (0..128)
            .map(|i| (2.0 * std::f64::consts::PI * i as f64 / 8.0).sin())
            .collect();
        let spectrum = dft_power18(&values, 1.0).unwrap();
        let best = spectrum.iter().max_by(|a, b| cmp_f64_18(a.1, b.1)).unwrap();
        close(best.0, 0.125, 1e-12);
        // Nightly sampling: window peaks at 1/day offset.
        let times: Vec<f64> = (0..50).map(|i| i as f64 + 0.02).collect();
        close(spectral_window18(&times, 0.0).unwrap(), 1.0, 1e-9);
        close(spectral_window18(&times, 1.0).unwrap(), 1.0, 1e-9);
        assert!(spectral_window18(&times, 0.5).unwrap() < 0.01);
        let aliases = daily_aliases18(0.27).unwrap();
        assert!(aliases.contains(&1.27));
        assert!(aliases.contains(&2.27));
    }

    #[test]
    fn spectral_hostile() {
        let samples = synthetic_samples();
        assert!(lomb_scargle18(&samples, &[-1.0]).is_none());
        assert!(lomb_scargle18(&samples[..3], &[0.1]).is_none());
        let flat: Vec<TimeSample18> = (0..10)
            .map(|i| TimeSample18 {
                t: i as f64,
                y: 1.0,
            })
            .collect();
        assert!(lomb_scargle18(&flat, &[0.1]).is_none());
        let nan_samples = vec![
            TimeSample18 {
                t: 0.0,
                y: f64::NAN,
            },
            TimeSample18 { t: 1.0, y: 1.0 },
            TimeSample18 { t: 2.0, y: 2.0 },
            TimeSample18 { t: 3.0, y: 1.0 },
        ];
        assert!(lomb_scargle18(&nan_samples, &[0.1]).is_none());
        assert!(dominant_period18(&samples, 1.0, 0.5, 100).is_none());
        assert!(phase_fold18(&samples, -3.7, 0.0).is_none());
        assert!(binned_fold18(&samples, 3.7, 0.0, 1).is_none());
        assert!(false_alarm_prob18(-1.0, 100.0).is_none());
    }

    // ----- flow shop -----

    fn flow_jobs() -> Vec<FlowJob18> {
        vec![
            FlowJob18 {
                id: 1,
                times: vec![5, 9, 4],
            },
            FlowJob18 {
                id: 2,
                times: vec![9, 3, 8],
            },
            FlowJob18 {
                id: 3,
                times: vec![4, 8, 7],
            },
            FlowJob18 {
                id: 4,
                times: vec![7, 4, 6],
            },
            FlowJob18 {
                id: 5,
                times: vec![6, 6, 5],
            },
            FlowJob18 {
                id: 6,
                times: vec![3, 7, 9],
            },
        ]
    }

    fn brute_optimum(jobs: &[FlowJob18]) -> i64 {
        fn permute(ids: &mut Vec<u32>, k: usize, jobs: &[FlowJob18], best: &mut i64) {
            if k == ids.len() {
                let m = flowshop_makespan18(jobs, ids).unwrap();
                *best = (*best).min(m);
                return;
            }
            for i in k..ids.len() {
                ids.swap(k, i);
                permute(ids, k + 1, jobs, best);
                ids.swap(k, i);
            }
        }
        let mut ids: Vec<u32> = jobs.iter().map(|j| j.id).collect();
        let mut best = i64::MAX;
        permute(&mut ids, 0, jobs, &mut best);
        best
    }

    #[test]
    fn flowshop_makespan_hand_checked() {
        let jobs = vec![
            FlowJob18 {
                id: 1,
                times: vec![3, 2],
            },
            FlowJob18 {
                id: 2,
                times: vec![2, 4],
            },
        ];
        // Order 1,2: m1: 3,5; m2: 5,9 -> makespan 9.
        assert_eq!(flowshop_makespan18(&jobs, &[1, 2]), Some(9));
        // Order 2,1: m1: 2,5; m2: 6,8 -> makespan 8.
        assert_eq!(flowshop_makespan18(&jobs, &[2, 1]), Some(8));
        let rows = flowshop_completion18(&jobs, &[2, 1]).unwrap();
        assert_eq!(rows, vec![vec![2, 6], vec![5, 8]]);
        assert_eq!(flowshop_total_flow18(&jobs, &[2, 1]), Some(14));
        let util = flowshop_utilisation18(&jobs, &[2, 1]).unwrap();
        assert_eq!(util[0].0, 3); // machine 1 idle 8-5
        close(util[1].1, 6.0 / 8.0, 1e-12);
    }

    #[test]
    fn johnson_is_optimal_two_machine() {
        let jobs: Vec<FlowJob18> = flow_jobs()
            .into_iter()
            .map(|j| FlowJob18 {
                id: j.id,
                times: j.times[..2].to_vec(),
            })
            .collect();
        let order = johnson_order18(&jobs).unwrap();
        assert_eq!(
            flowshop_makespan18(&jobs, &order).unwrap(),
            brute_optimum(&jobs)
        );
        // Johnson refuses three machines.
        assert!(johnson_order18(&flow_jobs()).is_none());
    }

    #[test]
    fn neh_cds_and_bound() {
        let jobs = flow_jobs();
        let optimum = brute_optimum(&jobs);
        let bound = flowshop_lower_bound18(&jobs).unwrap();
        assert!(bound <= optimum, "bound {bound} > optimum {optimum}");
        let neh = neh_order18(&jobs).unwrap();
        let neh_makespan = flowshop_makespan18(&jobs, &neh).unwrap();
        assert!(neh_makespan >= optimum);
        assert!(
            neh_makespan <= optimum + 6,
            "NEH {neh_makespan} vs {optimum}"
        );
        let (cds, cds_makespan) = cds_order18(&jobs).unwrap();
        assert_eq!(flowshop_makespan18(&jobs, &cds).unwrap(), cds_makespan);
        assert!(cds_makespan >= optimum);
        // Identity order is no better than NEH here.
        let identity: Vec<u32> = jobs.iter().map(|j| j.id).collect();
        assert!(neh_makespan <= flowshop_makespan18(&jobs, &identity).unwrap());
    }

    #[test]
    fn flowshop_hostile() {
        let jobs = flow_jobs();
        assert!(flowshop_makespan18(&jobs, &[1, 2, 3]).is_none());
        assert!(flowshop_makespan18(&jobs, &[1, 1, 2, 3, 4, 5]).is_none());
        assert!(flowshop_makespan18(&jobs, &[1, 2, 3, 4, 5, 99]).is_none());
        let ragged = vec![
            FlowJob18 {
                id: 1,
                times: vec![1, 2],
            },
            FlowJob18 {
                id: 2,
                times: vec![1],
            },
        ];
        assert!(flowshop_makespan18(&ragged, &[1, 2]).is_none());
        let negative = vec![FlowJob18 {
            id: 1,
            times: vec![-5, 2],
        }];
        assert!(neh_order18(&negative).is_none());
        let dup = vec![
            FlowJob18 {
                id: 1,
                times: vec![1, 2],
            },
            FlowJob18 {
                id: 1,
                times: vec![1, 2],
            },
        ];
        assert!(cds_order18(&dup).is_none());
    }

    // ----- PERT -----

    fn pert_network() -> Vec<PertTask18> {
        // A -> B -> D, A -> C -> D; B is the long pole.
        vec![
            PertTask18 {
                id: 1,
                predecessors: vec![],
                optimistic: 2.0,
                most_likely: 3.0,
                pessimistic: 4.0,
            },
            PertTask18 {
                id: 2,
                predecessors: vec![1],
                optimistic: 4.0,
                most_likely: 6.0,
                pessimistic: 14.0,
            },
            PertTask18 {
                id: 3,
                predecessors: vec![1],
                optimistic: 1.0,
                most_likely: 2.0,
                pessimistic: 3.0,
            },
            PertTask18 {
                id: 4,
                predecessors: vec![2, 3],
                optimistic: 1.0,
                most_likely: 1.0,
                pessimistic: 1.0,
            },
        ]
    }

    #[test]
    fn pert_analysis() {
        let tasks = pert_network();
        close(pert_expected18(&tasks[1]).unwrap(), 7.0, 1e-12);
        close(
            pert_variance18(&tasks[1]).unwrap(),
            (10.0 / 6.0) * (10.0 / 6.0),
            1e-12,
        );
        let result = pert_analyse18(&tasks).unwrap();
        // A(3) + B(7) + D(1) = 11.
        close(result.expected_duration, 11.0, 1e-12);
        assert_eq!(result.critical_path, vec![1, 2, 4]);
        // C has slack: ES 3, LS 8 -> slack 5.
        let c = result.schedule.iter().find(|s| s.id == 3).unwrap();
        close(c.slack, 5.0, 1e-12);
        assert!(!c.critical);
        // Variance only from critical tasks A, B, D.
        let expected_var = (2.0 / 6.0) * (2.0 / 6.0) + (10.0 / 6.0) * (10.0 / 6.0);
        close(result.variance, expected_var, 1e-12);
        // Completion probability at the mean is 50%.
        close(pert_completion_prob18(&result, 11.0).unwrap(), 0.5, 1e-6);
        assert!(pert_completion_prob18(&result, 14.0).unwrap() > 0.95);
        let deadline = pert_deadline_for_prob18(&result, 0.9).unwrap();
        close(
            pert_completion_prob18(&result, deadline).unwrap(),
            0.9,
            1e-6,
        );
    }

    #[test]
    fn normal_cdf_values() {
        close(normal_cdf18(0.0).unwrap(), 0.5, 1e-7);
        close(normal_cdf18(1.0).unwrap(), 0.841_345, 1e-6);
        close(normal_cdf18(-1.96).unwrap(), 0.025, 1e-4);
        close(normal_cdf18(3.0).unwrap(), 0.998_650, 1e-6);
        assert!(normal_cdf18(f64::NAN).is_none());
    }

    #[test]
    fn pert_hostile() {
        // Cycle.
        let cyclic = vec![
            PertTask18 {
                id: 1,
                predecessors: vec![2],
                optimistic: 1.0,
                most_likely: 1.0,
                pessimistic: 1.0,
            },
            PertTask18 {
                id: 2,
                predecessors: vec![1],
                optimistic: 1.0,
                most_likely: 1.0,
                pessimistic: 1.0,
            },
        ];
        assert!(pert_analyse18(&cyclic).is_none());
        // Unknown predecessor.
        let unknown = vec![PertTask18 {
            id: 1,
            predecessors: vec![9],
            optimistic: 1.0,
            most_likely: 1.0,
            pessimistic: 1.0,
        }];
        assert!(pert_analyse18(&unknown).is_none());
        // Inverted estimates.
        let inverted = vec![PertTask18 {
            id: 1,
            predecessors: vec![],
            optimistic: 5.0,
            most_likely: 1.0,
            pessimistic: 9.0,
        }];
        assert!(pert_analyse18(&inverted).is_none());
        assert!(pert_expected18(&inverted[0]).is_none());
        assert!(pert_analyse18(&[]).is_none());
    }
}
