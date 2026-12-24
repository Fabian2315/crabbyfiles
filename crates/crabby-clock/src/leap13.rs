//! Leap-13 depth: clock-synchronisation algorithms (NTP
//! four-timestamp offset/delay, the RFC 5905 clock filter,
//! Marzullo intersection with falseticker detection,
//! Cristian and Berkeley averaging, Allan deviation, a
//! two-state Kalman clock model, slew-versus-step steering),
//! discrete-event alarm simulation (speaker contention,
//! coalescing, doze-window deferral and misses, snooze
//! refires, seeded Monte-Carlo snooze behaviour, and
//! rate-monotonic / EDF feasibility for periodic timers),
//! equatorial astronomy (RA/Dec to alt-az and back, rise /
//! set / transit, angular separation, refraction and
//! airmass, IAU-1976 precession, galactic and ecliptic
//! coordinate conversion, a bright-star catalogue with
//! visibility ranking), further calendar systems (French
//! Republican, Discordian, Indian National / Saka, revised
//! Bengali, era years, Mars sol date), and a holiday rule
//! engine (fixed / nth-weekday / Easter-relative rules,
//! observed-shift policies, curated US-federal and
//! England sample sets, calendar merging, bridge days,
//! long weekends, holiday-aware working-day arithmetic).
//!
//! Everything is pure and deterministic: callers pass
//! samples, alarms, coordinates, dates, and rules in;
//! hostile inputs (oversized slices, non-finite floats,
//! invalid dates, overflow-sized counts, instants near the
//! `i64` extremes) are refused or capped instead of
//! panicking, all arithmetic on caller-controlled values is
//! checked or saturating, and every list result is bounded
//! by the caps below. Honest limits: the synchronisation
//! estimators assume the symmetric-delay model they are
//! named for and cannot detect a lying server beyond the
//! intersection test; the alarm simulation is a model of
//! the stated policy (one shared speaker pool, doze windows
//! supplied by the caller), not a measurement of any real
//! device; equatorial figures use mean sidereal time and
//! the stated low-precision precession, good to arcminutes
//! near J2000 and degrading far from it, with no nutation,
//! aberration, or proper-motion terms; the French
//! Republican calendar uses the arithmetic Romme-style leap
//! rule anchored so years III, VII, XI are leap (the
//! historical equinox rule can differ by a day); the
//! Bengali calendar is the revised fixed-month scheme
//! documented on [`bengali_from_gregorian`]; the holiday
//! sets are curated samples of well-known rules, not a
//! jurisdiction database, and one-off holidays (royal
//! events, special proclamations) are not modelled.

use crate::leap6::{orthodox_easter, western_easter};
use crate::leap7::gmst_deg;
use crate::planner::CivilDate;
use crate::time::{days_from_civil, days_in_month, is_leap_year, is_valid_date};
use std::cmp::Reverse;
use std::collections::BinaryHeap;

/// Most NTP samples / peer intervals in one synchronisation run.
pub const MAX_SYNC_PEERS: usize = 256;
/// Most phase samples in one Allan-deviation run.
pub const MAX_ALLAN_SAMPLES: usize = 65_536;
/// Most Kalman measurement updates in one run.
pub const MAX_KALMAN_UPDATES: usize = 4_096;
/// Most alarms in one simulation.
pub const MAX_SIM_ALARMS: usize = 1_024;
/// Most doze windows in one simulation.
pub const MAX_DOZE_WINDOWS: usize = 512;
/// Most timeline entries a simulation records.
pub const MAX_SIM_EVENTS: usize = 8_192;
/// Most simulated days in one Monte-Carlo snooze run.
pub const MAX_MONTE_CARLO_DAYS: usize = 36_500;
/// Most periodic tasks in one feasibility run.
pub const MAX_PERIODIC_TASKS: usize = 256;
/// Most holiday rules in one calendar.
pub const MAX_HOLIDAY_RULES: usize = 256;
/// Most years spanned by one holiday/working-day query.
pub const MAX_HOLIDAY_YEARS: i64 = 200;

fn finite(v: f64) -> bool {
    v.is_finite()
}

fn valid_lat_lon(lat_deg: f64, lon_deg: f64) -> bool {
    finite(lat_deg)
        && finite(lon_deg)
        && (-90.0..=90.0).contains(&lat_deg)
        && lon_deg.abs() <= 540.0
}

fn norm360(deg: f64) -> f64 {
    let d = deg.rem_euclid(360.0);
    if d >= 360.0 {
        0.0
    } else {
        d
    }
}

/// A `CivilDate` built through its public fields can be
/// forged (year `i64::MAX`, month 13, 30 February); every
/// entry point taking one re-validates it before doing
/// year arithmetic on it.
fn valid_civil(date: CivilDate) -> bool {
    CivilDate::new(date.year, date.month, date.day) == Some(date)
}

/// Same for `Equatorial`'s public fields: re-run the
/// constructor (finite, declination in range, RA
/// normalised) or refuse.
fn valid_equatorial(eq: Equatorial) -> Option<Equatorial> {
    Equatorial::new(eq.ra_deg, eq.dec_deg)
}

fn norm180(deg: f64) -> f64 {
    let d = norm360(deg);
    if d > 180.0 {
        d - 360.0
    } else {
        d
    }
}

// ---------- clock synchronisation ----------

/// One NTP four-timestamp exchange, seconds on each clock's
/// own scale: `t1` client send, `t2` server receive, `t3`
/// server send, `t4` client receive.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NtpSample {
    pub t1: f64,
    pub t2: f64,
    pub t3: f64,
    pub t4: f64,
}

/// Offset/delay estimate from one exchange. Positive
/// `offset_secs` means the server clock is ahead of the
/// client clock.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NtpEstimate {
    pub offset_secs: f64,
    pub delay_secs: f64,
    /// Half the round-trip delay: the worst-case offset error
    /// under the symmetric-delay assumption.
    pub max_error_secs: f64,
}

/// RFC 5905 offset/delay: `offset = ((t2-t1)+(t3-t4))/2`,
/// `delay = (t4-t1)-(t3-t2)`. `None` for non-finite stamps,
/// a server that sends before it receives, a client that
/// receives before it sends, or a negative computed delay
/// (physically impossible; a forged or broken sample).
pub fn ntp_estimate(sample: NtpSample) -> Option<NtpEstimate> {
    let NtpSample { t1, t2, t3, t4 } = sample;
    if ![t1, t2, t3, t4]
        .iter()
        .all(|v| finite(*v) && v.abs() <= 1.0e15)
    {
        return None;
    }
    if t3 < t2 || t4 < t1 {
        return None;
    }
    let offset = ((t2 - t1) + (t3 - t4)) / 2.0;
    let delay = (t4 - t1) - (t3 - t2);
    if !finite(offset) || !finite(delay) || delay < 0.0 {
        return None;
    }
    Some(NtpEstimate {
        offset_secs: offset,
        delay_secs: delay,
        max_error_secs: delay / 2.0,
    })
}

/// Cristian's algorithm: a client that reads a server time
/// over a round trip of `rtt_secs` estimates the server time
/// at receipt as the reading plus half the round trip, with
/// error at most half the round trip (minus any known
/// minimum one-way latency, when supplied via
/// `min_one_way_secs`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CristianEstimate {
    pub server_time_at_receipt: f64,
    pub max_error_secs: f64,
}

pub fn cristian_estimate(
    server_reading: f64,
    rtt_secs: f64,
    min_one_way_secs: f64,
) -> Option<CristianEstimate> {
    if !finite(server_reading) || !finite(rtt_secs) || !finite(min_one_way_secs) {
        return None;
    }
    if rtt_secs < 0.0 || min_one_way_secs < 0.0 || 2.0 * min_one_way_secs > rtt_secs {
        return None;
    }
    let estimate = CristianEstimate {
        server_time_at_receipt: server_reading + rtt_secs / 2.0,
        max_error_secs: rtt_secs / 2.0 - min_one_way_secs,
    };
    if finite(estimate.server_time_at_receipt) && finite(estimate.max_error_secs) {
        Some(estimate)
    } else {
        None
    }
}

/// Berkeley algorithm result: the fault-tolerant average of
/// peer clock readings (readings further than the tolerance
/// from the median are excluded as faulty), and the
/// correction each included peer should apply.
#[derive(Clone, Debug, PartialEq)]
pub struct BerkeleyResult {
    pub average: f64,
    /// `(peer index, correction to add)` for included peers.
    pub corrections: Vec<(usize, f64)>,
    /// Peer indices excluded as faulty.
    pub excluded: Vec<usize>,
}

/// Berkeley averaging with median-based fault exclusion.
/// `tolerance_secs` is how far a reading may sit from the
/// median before it is treated as faulty.
pub fn berkeley_average(readings: &[f64], tolerance_secs: f64) -> Option<BerkeleyResult> {
    if readings.is_empty() || readings.len() > MAX_SYNC_PEERS {
        return None;
    }
    if !finite(tolerance_secs) || tolerance_secs < 0.0 {
        return None;
    }
    if readings.iter().any(|v| !finite(*v) || v.abs() > 1.0e15) {
        return None;
    }
    let mut sorted = readings.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let n = sorted.len();
    let median = if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    };
    let mut corrections = Vec::new();
    let mut excluded = Vec::new();
    let mut sum = 0.0;
    let mut included: Vec<usize> = Vec::new();
    for (i, v) in readings.iter().enumerate() {
        if (v - median).abs() <= tolerance_secs {
            included.push(i);
            sum += v;
        } else {
            excluded.push(i);
        }
    }
    if included.is_empty() {
        return None;
    }
    let average = sum / included.len() as f64;
    for i in included {
        corrections.push((i, average - readings[i]));
    }
    Some(BerkeleyResult {
        average,
        corrections,
        excluded,
    })
}

/// One peer's offset interval for Marzullo intersection:
/// the true offset is believed inside
/// `[offset - dispersion, offset + dispersion]`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PeerInterval {
    pub offset_secs: f64,
    pub dispersion_secs: f64,
}

/// Marzullo intersection result.
#[derive(Clone, Debug, PartialEq)]
pub struct MarzulloResult {
    /// Smallest interval agreed by the largest set of peers.
    pub low_secs: f64,
    pub high_secs: f64,
    /// Midpoint of the agreed interval.
    pub estimate_secs: f64,
    /// Peers whose intervals intersect the agreed interval.
    pub agreeing: Vec<usize>,
    /// Peers outside it: falsetickers (or badly dispersed).
    pub falsetickers: Vec<usize>,
}

/// Marzullo's algorithm: sweep interval endpoints to find
/// the region covered by the most peers, then report that
/// region and which peers fall outside it. Ties break
/// toward the narrower region, then the lower one, so the
/// result is deterministic.
pub fn marzullo_intersection(peers: &[PeerInterval]) -> Option<MarzulloResult> {
    if peers.is_empty() || peers.len() > MAX_SYNC_PEERS {
        return None;
    }
    let mut intervals: Vec<(f64, f64)> = Vec::with_capacity(peers.len());
    for p in peers {
        if !finite(p.offset_secs) || !finite(p.dispersion_secs) || p.dispersion_secs < 0.0 {
            return None;
        }
        let lo = p.offset_secs - p.dispersion_secs;
        let hi = p.offset_secs + p.dispersion_secs;
        if !finite(lo) || !finite(hi) {
            return None;
        }
        intervals.push((lo, hi));
    }
    // Candidate regions start at some peer's low endpoint;
    // the max-overlap region can always be slid left until
    // it hits one. For each candidate, the agreed region is
    // [lo, min high among peers covering lo].
    let mut best: Option<(usize, f64, f64)> = None; // (count, lo, hi)
    for &(cand_lo, _) in &intervals {
        let mut count = 0usize;
        let mut hi = f64::INFINITY;
        for &(lo, h) in &intervals {
            if lo <= cand_lo && cand_lo <= h {
                count += 1;
                hi = hi.min(h);
            }
        }
        let better = match best {
            None => true,
            Some((bc, blo, bhi)) => {
                count > bc
                    || (count == bc
                        && (hi - cand_lo < bhi - blo
                            || (hi - cand_lo == bhi - blo && cand_lo < blo)))
            }
        };
        if better {
            best = Some((count, cand_lo, hi));
        }
    }
    let (_, lo, hi) = best?;
    let mut agreeing = Vec::new();
    let mut falsetickers = Vec::new();
    for (i, &(plo, phi)) in intervals.iter().enumerate() {
        if plo <= hi && lo <= phi {
            agreeing.push(i);
        } else {
            falsetickers.push(i);
        }
    }
    Some(MarzulloResult {
        low_secs: lo,
        high_secs: hi,
        estimate_secs: lo / 2.0 + hi / 2.0,
        agreeing,
        falsetickers,
    })
}

/// The RFC 5905 clock filter: an 8-stage shift register of
/// (offset, delay, dispersion) samples. The selected sample
/// is the one with minimum delay; jitter is the RMS offset
/// difference from the selected sample, and dispersion
/// grows with sample age at the maximum frequency error
/// (15 ppm by default in the RFC).
#[derive(Clone, Debug, PartialEq)]
pub struct ClockFilter {
    /// Newest first, at most 8 entries.
    stages: Vec<FilterStage>,
    pub max_freq_error_ppm: f64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct FilterStage {
    offset_secs: f64,
    delay_secs: f64,
    dispersion_secs: f64,
    at_secs: f64,
}

/// Output of [`ClockFilter::select`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FilterSelection {
    pub offset_secs: f64,
    pub delay_secs: f64,
    /// Selected dispersion plus age growth.
    pub dispersion_secs: f64,
    /// RMS offset difference of the register from the
    /// selected sample.
    pub jitter_secs: f64,
    pub samples: usize,
}

impl ClockFilter {
    pub fn new(max_freq_error_ppm: f64) -> Option<Self> {
        if !finite(max_freq_error_ppm) || !(0.0..=10_000.0).contains(&max_freq_error_ppm) {
            return None;
        }
        Some(Self {
            stages: Vec::new(),
            max_freq_error_ppm,
        })
    }

    /// Push one sample; the register keeps the newest 8.
    /// Returns false (and keeps nothing) for invalid values.
    pub fn push(
        &mut self,
        offset_secs: f64,
        delay_secs: f64,
        dispersion_secs: f64,
        at_secs: f64,
    ) -> bool {
        if ![offset_secs, delay_secs, dispersion_secs, at_secs]
            .iter()
            .all(|v| finite(*v) && v.abs() <= 1.0e15)
            || delay_secs < 0.0
            || dispersion_secs < 0.0
        {
            return false;
        }
        self.stages.insert(
            0,
            FilterStage {
                offset_secs,
                delay_secs,
                dispersion_secs,
                at_secs,
            },
        );
        self.stages.truncate(8);
        true
    }

    pub fn len(&self) -> usize {
        self.stages.len()
    }

    pub fn is_empty(&self) -> bool {
        self.stages.is_empty()
    }

    /// Select the minimum-delay sample as of `now_secs`.
    /// Samples from the future relative to `now_secs` age by
    /// zero rather than gaining negative dispersion.
    pub fn select(&self, now_secs: f64) -> Option<FilterSelection> {
        // `max_freq_error_ppm` is a public field: a forged
        // NaN/negative value must not yield a selection.
        if self.stages.is_empty()
            || !finite(now_secs)
            || now_secs.abs() > 1.0e15
            || !finite(self.max_freq_error_ppm)
            || !(0.0..=10_000.0).contains(&self.max_freq_error_ppm)
        {
            return None;
        }
        let mut best = 0usize;
        for i in 1..self.stages.len() {
            if self.stages[i].delay_secs < self.stages[best].delay_secs {
                best = i;
            }
        }
        let sel = self.stages[best];
        let age = (now_secs - sel.at_secs).max(0.0);
        let dispersion = sel.dispersion_secs + age * self.max_freq_error_ppm * 1.0e-6;
        let jitter = if self.stages.len() > 1 {
            let ss: f64 = self
                .stages
                .iter()
                .map(|s| (s.offset_secs - sel.offset_secs).powi(2))
                .sum();
            (ss / (self.stages.len() - 1) as f64).sqrt()
        } else {
            0.0
        };
        if !finite(dispersion) || !finite(jitter) {
            return None;
        }
        Some(FilterSelection {
            offset_secs: sel.offset_secs,
            delay_secs: sel.delay_secs,
            dispersion_secs: dispersion,
            jitter_secs: jitter,
            samples: self.stages.len(),
        })
    }
}

/// Split a positive finite `x` into `(mantissa, exponent)`
/// with `x = mantissa * 2^exponent` and mantissa in
/// `[1, 2)`. Subnormals are first scaled up by `2^64`
/// (exact, and enough to reach the normal range).
fn decompose_pow2(x: f64) -> (f64, i32) {
    debug_assert!(x > 0.0 && x.is_finite());
    let (x, adjust) = if x < f64::MIN_POSITIVE {
        (x * 18_446_744_073_709_551_616.0, -64) // 2^64
    } else {
        (x, 0)
    };
    let bits = x.to_bits();
    let exponent = ((bits >> 52) & 0x7ff) as i32 - 1023;
    let mantissa = f64::from_bits((bits & 0x000f_ffff_ffff_ffff) | (1023u64 << 52));
    (mantissa, exponent + adjust)
}

/// Multiply `v` by `2^exponent` in chunks, so a result
/// that is representable (including as a subnormal) is
/// reached without an overflowing/underflowing
/// intermediate power.
fn scale_pow2(mut v: f64, mut exponent: i32) -> f64 {
    while exponent > 0 {
        let step = exponent.min(512);
        v *= 2.0f64.powi(step);
        exponent -= step;
    }
    while exponent < 0 {
        let step = exponent.max(-512);
        v *= 2.0f64.powi(step);
        exponent -= step;
    }
    v
}

/// One point of an Allan-deviation curve.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AllanPoint {
    /// Averaging time in seconds (`tau0 * m`).
    pub tau_secs: f64,
    /// Overlapping Allan deviation (fractional frequency).
    pub deviation: f64,
}

/// Overlapping Allan deviation of a phase (time-error)
/// series sampled every `tau0_secs`, for averaging factors
/// 1, 2, 4, ... while at least 8 second-difference terms
/// remain. White phase noise falls as `1/tau`, white
/// frequency noise as `1/sqrt(tau)`, random-walk frequency
/// noise rises as `sqrt(tau)` — the slope identifies the
/// noise type dominating a clock.
pub fn allan_deviation(phase_secs: &[f64], tau0_secs: f64) -> Option<Vec<AllanPoint>> {
    if phase_secs.len() < 16 || phase_secs.len() > MAX_ALLAN_SAMPLES {
        return None;
    }
    if !finite(tau0_secs) || tau0_secs <= 0.0 {
        return None;
    }
    if phase_secs.iter().any(|v| !finite(*v)) {
        return None;
    }
    // Scale the whole series by a power of two before any
    // differencing or squaring: second differences of
    // ~1e-200 underflowed when squared, and differences /
    // tau^2 of ~1e200 overflowed to inf/inf. Power-of-two
    // scaling is exact (bar values negligible next to the
    // largest), and the scale is folded back into the
    // deviation through its exponent, never as a squared
    // or divided intermediate.
    let max_phase = phase_secs.iter().map(|v| v.abs()).fold(0.0f64, f64::max);
    let phase_exponent = if max_phase == 0.0 {
        0
    } else {
        decompose_pow2(max_phase).1
    };
    let scaled: Vec<f64> = phase_secs
        .iter()
        .map(|v| scale_pow2(*v, -phase_exponent))
        .collect();
    let n = scaled.len();
    let mut out = Vec::new();
    let mut m = 1usize;
    while n >= 2 * m + 8 {
        let terms = n - 2 * m;
        // Second differences of scaled values lie in
        // [-4, 4]; find the largest, then sum squares of
        // ratios to it so no square can over/underflow.
        let second_diff =
            |i: usize| (scaled[i + 2 * m] - scaled[i + m]) + (scaled[i] - scaled[i + m]);
        let mut max_diff = 0.0f64;
        for i in 0..terms {
            max_diff = max_diff.max(second_diff(i).abs());
        }
        let tau = tau0_secs * m as f64;
        if !finite(tau) {
            return None;
        }
        let deviation = if max_diff == 0.0 {
            0.0
        } else {
            let mut ss = 0.0f64;
            for i in 0..terms {
                let ratio = second_diff(i) / max_diff;
                ss += ratio * ratio;
            }
            // deviation = sqrt(ss / (2*terms)) * max_diff
            //             * 2^phase_exponent / tau, with the
            // division done on mantissas and the powers of
            // two combined as an exponent.
            let (tau_mantissa, tau_exponent) = decompose_pow2(tau);
            let mantissa = (ss / (2.0 * terms as f64)).sqrt() * max_diff / tau_mantissa;
            scale_pow2(mantissa, phase_exponent - tau_exponent)
        };
        if !finite(deviation) {
            return None;
        }
        out.push(AllanPoint {
            tau_secs: tau,
            deviation,
        });
        m = m.checked_mul(2)?;
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Dominant clock noise type inferred from an Allan curve's
/// log-log slope between its first and last points.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockNoise {
    WhitePhase,
    WhiteFrequency,
    FlickerFrequency,
    RandomWalkFrequency,
    Indeterminate,
}

pub fn classify_allan_slope(points: &[AllanPoint]) -> ClockNoise {
    if points.len() < 2 || points.len() > 1024 {
        return ClockNoise::Indeterminate;
    }
    // Every point must be a real curve point, not just
    // the endpoints: a forged middle (NaN, non-monotonic
    // tau, non-positive deviation) classified from the
    // endpoints alone (proof 22).
    let mut prev_tau = 0.0f64;
    for point in points {
        if !finite(point.tau_secs)
            || !finite(point.deviation)
            || point.tau_secs <= prev_tau
            || point.deviation <= 0.0
        {
            return ClockNoise::Indeterminate;
        }
        prev_tau = point.tau_secs;
    }
    let first = points[0];
    let last = points[points.len() - 1];
    // ln(a) - ln(b) cancels catastrophically when a and b
    // are near-equal but huge/tiny: ln(1e308) and
    // ln(1.0000000000000002e308) round to the same f64, so
    // the denominator vanished and the slope was NaN/0-div.
    // Within a factor of two, a - b is exact (Sterbenz)
    // and ln_1p((a - b) / b) keeps the small log ratio;
    // outside that range the plain difference of logs is
    // at least ln 2 in magnitude and cannot cancel away.
    let log_ratio = |a: f64, b: f64| {
        if a >= b * 0.5 && a <= b * 2.0 {
            ((a - b) / b).ln_1p()
        } else {
            a.ln() - b.ln()
        }
    };
    let slope =
        log_ratio(last.deviation, first.deviation) / log_ratio(last.tau_secs, first.tau_secs);
    if slope < -0.75 {
        ClockNoise::WhitePhase
    } else if slope < -0.25 {
        ClockNoise::WhiteFrequency
    } else if slope <= 0.25 {
        ClockNoise::FlickerFrequency
    } else {
        ClockNoise::RandomWalkFrequency
    }
}

/// Two-state (phase offset, frequency drift) Kalman filter
/// for clock steering: the standard model behind NTP's
/// clock discipline, in miniature.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct KalmanClock {
    /// Estimated phase offset, seconds.
    pub offset_secs: f64,
    /// Estimated frequency drift, seconds per second.
    pub drift: f64,
    /// Covariance entries (p00, p01, p11).
    p00: f64,
    p01: f64,
    p11: f64,
    /// Process noise spectral densities.
    pub phase_noise: f64,
    pub freq_noise: f64,
}

impl KalmanClock {
    pub fn new(offset_secs: f64, drift: f64, phase_noise: f64, freq_noise: f64) -> Option<Self> {
        if ![offset_secs, drift, phase_noise, freq_noise]
            .iter()
            .all(|v| finite(*v))
            || phase_noise < 0.0
            || freq_noise < 0.0
        {
            return None;
        }
        Some(Self {
            offset_secs,
            drift,
            p00: 1.0,
            p01: 0.0,
            p11: 1.0e-8,
            phase_noise,
            freq_noise,
        })
    }

    /// Public fields can be forged after construction;
    /// refuse to run on a non-finite or negative-noise
    /// state instead of propagating it.
    fn valid_state(&self) -> bool {
        [
            self.offset_secs,
            self.drift,
            self.phase_noise,
            self.freq_noise,
        ]
        .iter()
        .all(|v| finite(*v))
            && self.phase_noise >= 0.0
            && self.freq_noise >= 0.0
            && finite(self.p00)
            && finite(self.p01)
            && finite(self.p11)
            && self.p00 >= 0.0
            && self.p11 >= 0.0
    }

    /// Standard deviation of the offset estimate; NaN if
    /// the covariance was corrupted.
    pub fn offset_sigma(&self) -> f64 {
        if finite(self.p00) && self.p00 >= 0.0 {
            self.p00.sqrt()
        } else {
            f64::NAN
        }
    }

    /// Predict forward `dt_secs`, then update with a measured
    /// offset whose variance is `meas_var`. Returns the
    /// innovation (measurement minus prediction).
    pub fn update(&mut self, dt_secs: f64, measured_offset: f64, meas_var: f64) -> Option<f64> {
        if !self.valid_state()
            || !finite(dt_secs)
            || dt_secs < 0.0
            || dt_secs > 1.0e9
            || !finite(measured_offset)
            || !finite(meas_var)
            || meas_var <= 0.0
        {
            return None;
        }
        // Predict: x = F x, P = F P F^T + Q. Everything is
        // computed in locals and committed only on success,
        // so a refused update leaves the filter untouched
        // (previously it returned None with offset/drift
        // already overwritten by NaN/inf).
        let predicted_offset = self.offset_secs + self.drift * dt_secs;
        let (p00, p01, p11) = (self.p00, self.p01, self.p11);
        let q00 = self.phase_noise * dt_secs + self.freq_noise * dt_secs.powi(3) / 3.0;
        let q01 = self.freq_noise * dt_secs.powi(2) / 2.0;
        let q11 = self.freq_noise * dt_secs;
        let np00 = p00 + 2.0 * dt_secs * p01 + dt_secs * dt_secs * p11 + q00;
        let np01 = p01 + dt_secs * p11 + q01;
        let np11 = p11 + q11;
        // Update with H = [1, 0].
        let s = np00 + meas_var;
        if !finite(s) || s <= 0.0 {
            return None;
        }
        if !finite(np00) || !finite(np01) || !finite(np11) || np00 < 0.0 || np11 < 0.0 {
            return None;
        }
        let k0 = np00 / s;
        let k1 = np01 / s;
        let innovation = measured_offset - predicted_offset;
        let new_offset = predicted_offset + k0 * innovation;
        let new_drift = self.drift + k1 * innovation;
        // Joseph-form covariance update,
        // P = (I-KH) P (I-KH)^T + K R K^T with H = [1, 0],
        // instead of (1-k0)*np00: when the measurement
        // variance is far below np00, k0 rounds to exactly
        // 1 and the simple form collapses the posterior
        // variance to 0 (true value ~meas_var), after
        // which the filter ignores every later update.
        // `a` is 1-k0 computed as meas_var/s, which keeps
        // its value when k0 itself has rounded to 1.
        let a = meas_var / s;
        let new_p00 = a * a * np00 + k0 * k0 * meas_var;
        let new_p01 = a * a * np01 + k0 * k1 * meas_var;
        let new_p11 = np11 - 2.0 * k1 * np01 + k1 * k1 * s;
        if !finite(innovation)
            || !finite(new_offset)
            || !finite(new_drift)
            || !finite(new_p00)
            || !finite(new_p01)
            || !finite(new_p11)
            || new_p00 < 0.0
            || new_p11 < -1.0e-18
        {
            return None;
        }
        self.offset_secs = new_offset;
        self.drift = new_drift;
        self.p00 = new_p00;
        self.p01 = new_p01;
        self.p11 = new_p11.max(0.0);
        Some(innovation)
    }
}

/// Run a Kalman clock over `(dt, measured offset, variance)`
/// updates, returning the final filter. Bounded by
/// [`MAX_KALMAN_UPDATES`].
pub fn kalman_clock_run(initial: KalmanClock, updates: &[(f64, f64, f64)]) -> Option<KalmanClock> {
    if updates.len() > MAX_KALMAN_UPDATES || !initial.valid_state() {
        return None;
    }
    let mut clock = initial;
    for &(dt, meas, var) in updates {
        clock.update(dt, meas, var)?;
    }
    Some(clock)
}

/// How a clock should absorb a measured offset, following
/// NTP discipline conventions: slew small offsets (bounded
/// by the maximum slew rate, 500 ppm by default), step
/// larger ones, and refuse offsets beyond the panic
/// threshold (1000 s by default) as untrustworthy.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SteeringPlan {
    /// Already within tolerance; do nothing.
    Settled,
    /// Slew at `rate_ppm` for `duration_secs`.
    Slew { rate_ppm: f64, duration_secs: f64 },
    /// Step the clock by the offset immediately.
    Step { offset_secs: f64 },
    /// Offset beyond the panic threshold: do not trust it.
    Panic { offset_secs: f64 },
}

pub fn steering_plan(
    offset_secs: f64,
    max_slew_ppm: f64,
    step_threshold_secs: f64,
    panic_threshold_secs: f64,
) -> Option<SteeringPlan> {
    if ![
        offset_secs,
        max_slew_ppm,
        step_threshold_secs,
        panic_threshold_secs,
    ]
    .iter()
    .all(|v| finite(*v))
        || max_slew_ppm <= 0.0
        || max_slew_ppm > 100_000.0
        || step_threshold_secs <= 0.0
        || panic_threshold_secs < step_threshold_secs
    {
        return None;
    }
    let mag = offset_secs.abs();
    if mag <= 1.0e-9 {
        Some(SteeringPlan::Settled)
    } else if mag > panic_threshold_secs {
        Some(SteeringPlan::Panic { offset_secs })
    } else if mag > step_threshold_secs {
        Some(SteeringPlan::Step { offset_secs })
    } else {
        let duration_secs = mag / (max_slew_ppm * 1.0e-6);
        if finite(duration_secs) {
            Some(SteeringPlan::Slew {
                rate_ppm: max_slew_ppm * offset_secs.signum(),
                duration_secs,
            })
        } else {
            None
        }
    }
}

// ---------- discrete-event alarm simulation ----------

/// One alarm in a simulation. The simulated user snoozes
/// `planned_snoozes` times (capped by `max_snoozes`) before
/// dismissing; `repeat_every_secs` of 0 means one-shot,
/// otherwise the alarm refires up to `max_fires` times.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimAlarm {
    pub id: u32,
    pub fire_unix: i64,
    pub ring_secs: i64,
    pub snooze_secs: i64,
    pub max_snoozes: u32,
    pub planned_snoozes: u32,
    /// Higher rings first when the speaker is contended.
    pub priority: i32,
    pub repeat_every_secs: i64,
    pub max_fires: u32,
}

/// A window where the device is dozing: alarms due inside
/// it are deferred to its end, or missed if that deferral
/// exceeds the policy grace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DozeWindow {
    pub start_unix: i64,
    pub end_unix: i64,
}

/// Simulation policy: how many alarms may ring at once
/// (speaker pool), how close a fire must be to an ongoing
/// ring to coalesce into it instead of ringing separately,
/// and how late a doze-deferred alarm may be before it
/// counts as missed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimPolicy {
    pub max_concurrent_rings: usize,
    pub coalesce_window_secs: i64,
    pub miss_grace_secs: i64,
}

impl Default for SimPolicy {
    fn default() -> Self {
        Self {
            max_concurrent_rings: 1,
            coalesce_window_secs: 0,
            miss_grace_secs: 900,
        }
    }
}

/// What happened to one alarm firing in the simulation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SimEventKind {
    RingStart,
    RingEnd,
    Coalesced,
    Deferred,
    Missed,
    Snoozed,
    Dismissed,
    Queued,
}

/// One timeline entry. `lateness_secs` is how long after
/// its scheduled fire the alarm actually started (or would
/// have started, for a miss); zero where not meaningful.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimEvent {
    pub at_unix: i64,
    pub alarm_id: u32,
    pub kind: SimEventKind,
    pub lateness_secs: i64,
}

/// Simulation outcome: the bounded timeline plus totals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimReport {
    pub events: Vec<SimEvent>,
    pub rings: u64,
    pub coalesced: u64,
    pub deferred: u64,
    pub missed: u64,
    pub snoozes: u64,
    pub dismissals: u64,
    pub max_lateness_secs: i64,
    pub total_lateness_secs: i64,
    /// Seconds with at least one alarm ringing.
    pub speaker_busy_secs: i64,
    /// True when the timeline hit [`MAX_SIM_EVENTS`] or the
    /// processed-event cap and was truncated. Totals then
    /// cover only the processed prefix of the run, not the
    /// whole horizon (proof round 3: the doc claimed
    /// otherwise while the cap broke out mid-run).
    pub truncated: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum QueueKind {
    Fire,
    RingEnd,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct QueueItem {
    at: i64,
    seq: u64,
    kind: QueueKind,
    alarm: usize,
    scheduled_fire: i64,
}

struct AlarmState {
    snoozes_used: u32,
    fires_done: u32,
    /// Scheduled fire time of the firing currently ringing
    /// or queued, for lateness accounting.
    pending_scheduled: i64,
}

/// Simulate alarms contending for a speaker pool under a
/// policy, with doze windows and snooze behaviour, up to
/// `horizon_end_unix`. Deterministic: equal-time events
/// process in insertion order, and queued alarms start by
/// descending priority then earliest scheduled fire.
///
/// Honest limits: this models the stated policy exactly;
/// real devices add per-app quotas, exact-alarm
/// permissions, and user behaviour this cannot know.
pub fn simulate_alarms(
    alarms: &[SimAlarm],
    doze: &[DozeWindow],
    policy: SimPolicy,
    horizon_end_unix: i64,
) -> Option<SimReport> {
    if alarms.len() > MAX_SIM_ALARMS || doze.len() > MAX_DOZE_WINDOWS {
        return None;
    }
    if policy.max_concurrent_rings == 0
        || policy.max_concurrent_rings > 64
        || policy.coalesce_window_secs < 0
        || policy.coalesce_window_secs > 86_400
        || policy.miss_grace_secs < 0
        || policy.miss_grace_secs > 7 * 86_400
    {
        return None;
    }
    // Duplicate ids make timeline entries
    // indistinguishable (proof 22).
    if alarms
        .iter()
        .enumerate()
        .any(|(i, a)| alarms[..i].iter().any(|b| b.id == a.id))
    {
        return None;
    }
    for a in alarms {
        if a.ring_secs <= 0
            || a.ring_secs > 86_400
            || a.snooze_secs < 0
            || a.snooze_secs > 86_400
            || a.max_snoozes > 1_000
            || a.planned_snoozes > 1_000
            || a.repeat_every_secs < 0
            || a.max_fires == 0
            || a.max_fires > 10_000
            || (a.repeat_every_secs == 0 && a.max_fires != 1)
        {
            return None;
        }
    }
    let mut windows: Vec<DozeWindow> = Vec::with_capacity(doze.len());
    for w in doze {
        if w.end_unix <= w.start_unix {
            return None;
        }
        windows.push(*w);
    }
    windows.sort_by_key(|w| w.start_unix);

    let mut report = SimReport {
        events: Vec::new(),
        rings: 0,
        coalesced: 0,
        deferred: 0,
        missed: 0,
        snoozes: 0,
        dismissals: 0,
        max_lateness_secs: 0,
        total_lateness_secs: 0,
        speaker_busy_secs: 0,
        truncated: false,
    };
    let mut record = |report: &mut SimReport, ev: SimEvent| {
        if report.events.len() < MAX_SIM_EVENTS {
            report.events.push(ev);
        } else {
            report.truncated = true;
        }
    };

    let mut states: Vec<AlarmState> = alarms
        .iter()
        .map(|_| AlarmState {
            snoozes_used: 0,
            fires_done: 0,
            pending_scheduled: 0,
        })
        .collect();
    let mut heap: BinaryHeap<Reverse<QueueItem>> = BinaryHeap::new();
    let mut seq: u64 = 0;
    let push = |heap: &mut BinaryHeap<Reverse<QueueItem>>,
                at: i64,
                kind: QueueKind,
                alarm: usize,
                scheduled_fire: i64,
                seq: &mut u64| {
        heap.push(Reverse(QueueItem {
            at,
            seq: *seq,
            kind,
            alarm,
            scheduled_fire,
        }));
        *seq = seq.saturating_add(1);
    };
    for (i, a) in alarms.iter().enumerate() {
        if a.fire_unix <= horizon_end_unix {
            push(
                &mut heap,
                a.fire_unix,
                QueueKind::Fire,
                i,
                a.fire_unix,
                &mut seq,
            );
        }
    }

    let mut ringing: Vec<(usize, i64)> = Vec::new(); // (alarm, ring start)
                                                     // Queued alarms as a max-heap by (priority, earliest
                                                     // scheduled fire, earliest queued): promotion is
                                                     // O(log n), not a scan of every waiter per ring end.
                                                     // A queued alarm's scheduled fire cannot change before
                                                     // it rings, so the snapshot key stays exact.
    let mut waiting: BinaryHeap<(i32, Reverse<i64>, Reverse<u64>, usize)> = BinaryHeap::new();
    let mut wait_seq: u64 = 0;
    // Doze windows are sorted by start and event times are
    // processed in nondecreasing order, so one advancing
    // pointer finds the containing window in amortised
    // O(1) instead of scanning all windows per fire.
    let mut doze_idx: usize = 0;
    let mut busy_since: Option<i64> = None;
    let mut processed: u64 = 0;
    const MAX_PROCESSED: u64 = 2_000_000;

    // Starts a ring for `alarm` at `now`; caller has checked
    // speaker capacity. Returns via closure-free inline code
    // at each site instead (borrow rules), so this is a macro.
    macro_rules! start_ring {
        ($alarm:expr, $now:expr) => {{
            let idx = $alarm;
            let now: i64 = $now;
            let lateness = now.saturating_sub(states[idx].pending_scheduled).max(0);
            report.rings += 1;
            report.max_lateness_secs = report.max_lateness_secs.max(lateness);
            report.total_lateness_secs = report.total_lateness_secs.saturating_add(lateness);
            record(
                &mut report,
                SimEvent {
                    at_unix: now,
                    alarm_id: alarms[idx].id,
                    kind: SimEventKind::RingStart,
                    lateness_secs: lateness,
                },
            );
            if ringing.is_empty() {
                busy_since = Some(now);
            }
            ringing.push((idx, now));
            let end = now.saturating_add(alarms[idx].ring_secs);
            push(
                &mut heap,
                end,
                QueueKind::RingEnd,
                idx,
                states[idx].pending_scheduled,
                &mut seq,
            );
        }};
    }

    while let Some(Reverse(item)) = heap.pop() {
        processed += 1;
        if processed > MAX_PROCESSED {
            report.truncated = true;
            break;
        }
        let now = item.at;
        if now > horizon_end_unix {
            // Nothing past the horizon counts: no ring-end
            // event, dismissal, snooze, or promotion of a
            // queued alarm into a ring past the horizon.
            // Speaker-busy time is clipped at the horizon.
            if item.kind == QueueKind::RingEnd {
                if let Some(since) = busy_since.take() {
                    report.speaker_busy_secs = report
                        .speaker_busy_secs
                        .saturating_add(horizon_end_unix.saturating_sub(since).max(0));
                }
            }
            continue;
        }
        let idx = item.alarm;
        match item.kind {
            QueueKind::Fire => {
                states[idx].pending_scheduled = item.scheduled_fire;
                // Doze deferral / miss. Advance past windows
                // that have ended; the first remaining window
                // is the earliest-started one that could
                // contain `now`, and if it starts later no
                // window contains `now`.
                while doze_idx < windows.len() && windows[doze_idx].end_unix <= now {
                    doze_idx += 1;
                }
                let deferred_to = windows
                    .get(doze_idx)
                    .filter(|w| now >= w.start_unix)
                    .map(|w| w.end_unix);
                if let Some(wake) = deferred_to {
                    let lateness = wake.saturating_sub(item.scheduled_fire);
                    if lateness > policy.miss_grace_secs {
                        report.missed += 1;
                        record(
                            &mut report,
                            SimEvent {
                                at_unix: now,
                                alarm_id: alarms[idx].id,
                                kind: SimEventKind::Missed,
                                lateness_secs: lateness.max(0),
                            },
                        );
                        finish_firing(
                            alarms,
                            &mut states,
                            &mut heap,
                            &mut seq,
                            idx,
                            now,
                            horizon_end_unix,
                            &mut report,
                            &mut record,
                            false,
                        );
                        continue;
                    }
                    report.deferred += 1;
                    record(
                        &mut report,
                        SimEvent {
                            at_unix: now,
                            alarm_id: alarms[idx].id,
                            kind: SimEventKind::Deferred,
                            lateness_secs: lateness.max(0),
                        },
                    );
                    push(
                        &mut heap,
                        wake,
                        QueueKind::Fire,
                        idx,
                        item.scheduled_fire,
                        &mut seq,
                    );
                    continue;
                }
                // Coalesce into an ongoing ring that started
                // within the window.
                if policy.coalesce_window_secs > 0
                    && ringing.iter().any(|&(_, start)| {
                        now.saturating_sub(start) <= policy.coalesce_window_secs && start <= now
                    })
                {
                    report.coalesced += 1;
                    // Coalescing is still starting late when
                    // the fire was deferred/queued past its
                    // scheduled time (proof 14).
                    let lateness = now.saturating_sub(item.scheduled_fire).max(0);
                    report.max_lateness_secs = report.max_lateness_secs.max(lateness);
                    report.total_lateness_secs =
                        report.total_lateness_secs.saturating_add(lateness);
                    record(
                        &mut report,
                        SimEvent {
                            at_unix: now,
                            alarm_id: alarms[idx].id,
                            kind: SimEventKind::Coalesced,
                            lateness_secs: lateness,
                        },
                    );
                    finish_firing(
                        alarms,
                        &mut states,
                        &mut heap,
                        &mut seq,
                        idx,
                        now,
                        horizon_end_unix,
                        &mut report,
                        &mut record,
                        true,
                    );
                    continue;
                }
                if ringing.len() < policy.max_concurrent_rings {
                    start_ring!(idx, now);
                } else {
                    record(
                        &mut report,
                        SimEvent {
                            at_unix: now,
                            alarm_id: alarms[idx].id,
                            kind: SimEventKind::Queued,
                            lateness_secs: 0,
                        },
                    );
                    waiting.push((
                        alarms[idx].priority,
                        Reverse(states[idx].pending_scheduled),
                        Reverse(wait_seq),
                        idx,
                    ));
                    wait_seq = wait_seq.saturating_add(1);
                }
            }
            QueueKind::RingEnd => {
                ringing.retain(|&(a, _)| a != idx);
                record(
                    &mut report,
                    SimEvent {
                        at_unix: now,
                        alarm_id: alarms[idx].id,
                        kind: SimEventKind::RingEnd,
                        lateness_secs: 0,
                    },
                );
                if ringing.is_empty() {
                    if let Some(since) = busy_since.take() {
                        report.speaker_busy_secs = report
                            .speaker_busy_secs
                            .saturating_add(now.saturating_sub(since).max(0));
                    }
                }
                finish_firing(
                    alarms,
                    &mut states,
                    &mut heap,
                    &mut seq,
                    idx,
                    now,
                    horizon_end_unix,
                    &mut report,
                    &mut record,
                    true,
                );
                // Promote queued alarms into free speaker slots.
                while ringing.len() < policy.max_concurrent_rings {
                    let Some((_, _, _, next)) = waiting.pop() else {
                        break;
                    };
                    start_ring!(next, now);
                }
            }
        }
    }
    Some(report)
}

/// After a firing ends (rang, coalesced, or missed): snooze
/// refire if the simulated user snoozes, else dismiss and
/// schedule the next repeat. A missed alarm does not snooze.
#[allow(clippy::too_many_arguments)]
fn finish_firing(
    alarms: &[SimAlarm],
    states: &mut [AlarmState],
    heap: &mut BinaryHeap<Reverse<QueueItem>>,
    seq: &mut u64,
    idx: usize,
    now: i64,
    horizon_end_unix: i64,
    report: &mut SimReport,
    record: &mut dyn FnMut(&mut SimReport, SimEvent),
    may_snooze: bool,
) {
    let a = alarms[idx];
    let snooze_limit = a.planned_snoozes.min(a.max_snoozes);
    if may_snooze && states[idx].snoozes_used < snooze_limit && a.snooze_secs > 0 {
        states[idx].snoozes_used += 1;
        report.snoozes += 1;
        record(
            report,
            SimEvent {
                at_unix: now,
                alarm_id: a.id,
                kind: SimEventKind::Snoozed,
                lateness_secs: 0,
            },
        );
        // Checked, not saturating: a snooze that would
        // refire past i64::MAX must not refire *at*
        // i64::MAX instead.
        if let Some(refire) = now.checked_add(a.snooze_secs) {
            if refire <= horizon_end_unix {
                heap.push(Reverse(QueueItem {
                    at: refire,
                    seq: *seq,
                    kind: QueueKind::Fire,
                    alarm: idx,
                    scheduled_fire: refire,
                }));
                *seq = seq.saturating_add(1);
            }
        }
        return;
    }
    states[idx].snoozes_used = 0;
    states[idx].fires_done += 1;
    report.dismissals += 1;
    record(
        report,
        SimEvent {
            at_unix: now,
            alarm_id: a.id,
            kind: SimEventKind::Dismissed,
            lateness_secs: 0,
        },
    );
    if a.repeat_every_secs > 0 && states[idx].fires_done < a.max_fires {
        // Next repeat is anchored to the original schedule,
        // not to when this firing happened to end. Checked
        // arithmetic throughout: a repeat whose scheduled
        // instant overflows i64 (or which could only fire
        // after i64::MAX) does not exist, and must not be
        // saturated into a fabricated firing at i64::MAX.
        let base = (states[idx].fires_done as i64)
            .checked_mul(a.repeat_every_secs)
            .and_then(|offset| a.fire_unix.checked_add(offset));
        if let (Some(base), Some(after_now)) = (base, now.checked_add(1)) {
            let next = base.max(after_now);
            if next <= horizon_end_unix {
                heap.push(Reverse(QueueItem {
                    at: next,
                    seq: *seq,
                    kind: QueueKind::Fire,
                    alarm: idx,
                    scheduled_fire: base,
                }));
                *seq = seq.saturating_add(1);
            }
        }
    }
}

/// Seeded Monte-Carlo snooze behaviour: each simulated day
/// the user wakes at each ring with probability `p_wake`
/// (geometric snooze count, capped), then oversleeps by an
/// exponential amount with the given mean. Deterministic
/// for a given seed (xorshift64*), so results reproduce.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SnoozeMonteCarlo {
    pub days: usize,
    pub mean_lateness_min: f64,
    pub median_lateness_min: f64,
    pub p90_lateness_min: f64,
    pub p99_lateness_min: f64,
    pub max_lateness_min: f64,
    pub mean_snoozes: f64,
    /// Fraction of days late by more than the threshold.
    pub prob_late: f64,
}

pub fn snooze_monte_carlo(
    seed: u64,
    days: usize,
    snooze_min: f64,
    p_wake: f64,
    max_snoozes: u32,
    mean_oversleep_min: f64,
    late_threshold_min: f64,
) -> Option<SnoozeMonteCarlo> {
    if days == 0 || days > MAX_MONTE_CARLO_DAYS || seed == 0 {
        return None;
    }
    if !finite(snooze_min)
        || !(0.0..=240.0).contains(&snooze_min)
        || !finite(p_wake)
        || !(0.0..=1.0).contains(&p_wake)
        || max_snoozes > 1_000
        || !finite(mean_oversleep_min)
        || !(0.0..=1_440.0).contains(&mean_oversleep_min)
        || !finite(late_threshold_min)
        || late_threshold_min < 0.0
    {
        return None;
    }
    let mut state = seed;
    let mut next_unit = move || {
        // xorshift64*
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let v = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        (v >> 11) as f64 / (1u64 << 53) as f64
    };
    let mut lateness: Vec<f64> = Vec::with_capacity(days);
    let mut total_snoozes: u64 = 0;
    for _ in 0..days {
        let mut snoozes = 0u32;
        while snoozes < max_snoozes && next_unit() >= p_wake {
            snoozes += 1;
        }
        total_snoozes += snoozes as u64;
        let u = next_unit().min(1.0 - 1.0e-12);
        let oversleep = -mean_oversleep_min * (1.0 - u).ln();
        lateness.push(snoozes as f64 * snooze_min + oversleep);
    }
    let mut sorted = lateness.clone();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let pct = |p: f64| {
        let idx = ((sorted.len() as f64 * p) as usize).min(sorted.len() - 1);
        sorted[idx]
    };
    let late = lateness.iter().filter(|&&v| v > late_threshold_min).count();
    Some(SnoozeMonteCarlo {
        days,
        mean_lateness_min: lateness.iter().sum::<f64>() / days as f64,
        median_lateness_min: pct(0.5),
        p90_lateness_min: pct(0.9),
        p99_lateness_min: pct(0.99),
        max_lateness_min: sorted[sorted.len() - 1],
        mean_snoozes: total_snoozes as f64 / days as f64,
        prob_late: late as f64 / days as f64,
    })
}

/// One periodic timer/task for feasibility analysis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeriodicTask {
    pub period_ms: i64,
    pub wcet_ms: i64,
    /// Deadline; use the period for implicit-deadline tasks.
    pub deadline_ms: i64,
}

/// Feasibility verdicts for a periodic task set.
#[derive(Clone, Debug, PartialEq)]
pub struct PeriodicFeasibility {
    pub utilization: f64,
    /// Liu–Layland sufficient bound `n(2^(1/n)-1)`.
    pub rate_monotonic_bound: f64,
    /// Sufficient-only RM test (utilization under the bound).
    pub rm_bound_passes: bool,
    /// Exact RM response-time analysis per task (input
    /// order); `None` where the response time diverges past
    /// the deadline.
    pub response_times_ms: Vec<Option<i64>>,
    /// All tasks meet deadlines under RM priorities.
    pub rm_schedulable: bool,
    /// EDF test: utilization at most 1 with deadlines equal
    /// to periods (the exact implicit-deadline condition).
    pub edf_schedulable: bool,
}

/// Rate-monotonic and EDF feasibility for periodic timers:
/// utilization, the Liu–Layland bound, and exact
/// response-time analysis `R = C + sum ceil(R/T_j) C_j`
/// iterated to a fixed point per task. A task whose
/// cumulative (itself plus higher-priority) utilization
/// exceeds 1 is unschedulable outright; a set whose exact
/// analysis would exceed the aggregate work budget is
/// refused (`None`) instead of running unbounded.
pub fn periodic_feasibility(tasks: &[PeriodicTask]) -> Option<PeriodicFeasibility> {
    if tasks.is_empty() || tasks.len() > MAX_PERIODIC_TASKS {
        return None;
    }
    for t in tasks {
        if t.period_ms <= 0
            || t.period_ms > 1_000_000_000
            || t.wcet_ms <= 0
            || t.wcet_ms > t.period_ms
            || t.deadline_ms <= 0
            || t.deadline_ms > 1_000_000_000
        {
            return None;
        }
    }
    let utilization: f64 = tasks
        .iter()
        .map(|t| t.wcet_ms as f64 / t.period_ms as f64)
        .sum();
    let n = tasks.len() as f64;
    let bound = n * (2.0f64.powf(1.0 / n) - 1.0);
    // RM priority: shorter period first; stable for ties.
    let mut order: Vec<usize> = (0..tasks.len()).collect();
    order.sort_by_key(|&i| tasks[i].period_ms);
    let mut response: Vec<Option<i64>> = vec![None; tasks.len()];
    let mut rm_schedulable = true;
    // Aggregate work budget across every task's analysis,
    // counted in higher-priority interference terms (the
    // i128 divisions). The per-task caps below (q and the
    // fixed-point iteration) multiply by the number of
    // higher-priority tasks, so on their own they allowed
    // ~1e9 divisions for a 256-task set whose busy period
    // grows without bound. A set too hard to analyse
    // within the budget is refused (`None`) rather than
    // burning unbounded time or guessing a verdict.
    const MAX_RTA_TERMS: u64 = 2_000_000;
    let mut rta_terms: u64 = 0;
    // Cumulative utilization of the tasks at this rank and
    // above. Above 1 the level-i busy period never ends
    // and job response times grow without bound, so some
    // job eventually misses any finite deadline: the task
    // is unschedulable outright, with no q-loop to burn
    // through first. (The epsilon keeps a set whose true
    // utilization is exactly 1, summed in floating point,
    // on the exact-analysis path; the work budget still
    // bounds that path.)
    let mut cumulative_utilization = 0.0f64;
    for (rank, &i) in order.iter().enumerate() {
        cumulative_utilization += tasks[i].wcet_ms as f64 / tasks[i].period_ms as f64;
        if cumulative_utilization > 1.0 + 1.0e-12 {
            rm_schedulable = false;
            continue;
        }
        let higher = &order[..rank];
        // Arbitrary-deadline analysis over the level-i busy
        // period: check every job q released before the
        // busy period ends, not just the first. With
        // deadline > period and cumulative utilization over
        // 1, the first job can meet a generous deadline
        // while backlog grows without bound and later jobs
        // miss it — the single-job test called that
        // schedulable.
        let mut worst: i128 = 0;
        let mut ok = true;
        let mut q: i128 = 0;
        loop {
            if q > 100_000 {
                ok = false;
                break;
            }
            let mut w: i128 = (q + 1) * tasks[i].wcet_ms as i128;
            let mut converged = false;
            for _ in 0..10_000 {
                // Charge this fixed-point step (its own work
                // plus one term per higher-priority task)
                // against the aggregate budget before doing
                // it, so the budget bounds the whole call,
                // not just each task in isolation.
                rta_terms += higher.len() as u64 + 1;
                if rta_terms > MAX_RTA_TERMS {
                    return None;
                }
                let mut next: i128 = (q + 1) * tasks[i].wcet_ms as i128;
                for &j in higher {
                    let tj = tasks[j].period_ms as i128;
                    next += ((w + tj - 1) / tj) * tasks[j].wcet_ms as i128;
                }
                if next == w {
                    converged = true;
                    break;
                }
                if next < w {
                    break;
                }
                w = next;
                // Response of job q already past deadline;
                // further growth only worsens it.
                if w - q * tasks[i].period_ms as i128 > tasks[i].deadline_ms as i128 {
                    break;
                }
            }
            if !converged {
                ok = false;
                break;
            }
            let r_q = w - q * tasks[i].period_ms as i128;
            if r_q > tasks[i].deadline_ms as i128 {
                ok = false;
                break;
            }
            worst = worst.max(r_q);
            if w <= (q + 1) * tasks[i].period_ms as i128 {
                break; // busy period ends with job q
            }
            q += 1;
        }
        if ok {
            response[i] = Some(worst as i64);
        } else {
            rm_schedulable = false;
        }
    }
    let edf = utilization <= 1.0 + 1.0e-12 && tasks.iter().all(|t| t.deadline_ms == t.period_ms);
    Some(PeriodicFeasibility {
        utilization,
        rate_monotonic_bound: bound,
        rm_bound_passes: utilization <= bound + 1.0e-12,
        response_times_ms: response,
        rm_schedulable,
        edf_schedulable: edf,
    })
}

// ---------- equatorial astronomy ----------

/// Equatorial coordinates: right ascension and declination
/// in degrees (RA normalized to 0..360, Dec -90..=90).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Equatorial {
    pub ra_deg: f64,
    pub dec_deg: f64,
}

impl Equatorial {
    pub fn new(ra_deg: f64, dec_deg: f64) -> Option<Self> {
        if !finite(ra_deg) || !finite(dec_deg) || !(-90.0..=90.0).contains(&dec_deg) {
            return None;
        }
        Some(Self {
            ra_deg: norm360(ra_deg),
            dec_deg,
        })
    }

    /// From hours/minutes/seconds of RA and signed
    /// degrees/arcminutes/arcseconds of Dec.
    pub fn from_hms_dms(
        ra_h: u32,
        ra_m: u32,
        ra_s: f64,
        dec_deg: i32,
        dec_arcmin: u32,
        dec_arcsec: f64,
    ) -> Option<Self> {
        if ra_h >= 24 || ra_m >= 60 || !finite(ra_s) || !(0.0..60.0).contains(&ra_s) {
            return None;
        }
        if !(-90..=90).contains(&dec_deg)
            || dec_arcmin >= 60
            || !finite(dec_arcsec)
            || !(0.0..60.0).contains(&dec_arcsec)
        {
            return None;
        }
        let ra = (ra_h as f64 + ra_m as f64 / 60.0 + ra_s / 3600.0) * 15.0;
        let sign = if dec_deg < 0 { -1.0 } else { 1.0 };
        let dec = dec_deg as f64 + sign * (dec_arcmin as f64 / 60.0 + dec_arcsec / 3600.0);
        Self::new(ra, dec)
    }
}

/// Horizontal coordinates at an observer.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Horizontal {
    /// Altitude above the horizon, degrees (-90..=90).
    pub altitude_deg: f64,
    /// Azimuth from north, eastward, degrees (0..360).
    pub azimuth_deg: f64,
    /// Hour angle, degrees (-180..180; negative before transit).
    pub hour_angle_deg: f64,
    /// Parallactic angle, degrees: orientation of the
    /// celestial pole relative to the zenith at the object.
    pub parallactic_deg: f64,
}

/// Local sidereal time in degrees at a longitude (east
/// positive), from mean GMST.
pub fn local_sidereal_deg(unix_secs: i64, lon_deg: f64) -> Option<f64> {
    if !finite(lon_deg) || lon_deg.abs() > 540.0 {
        return None;
    }
    Some(norm360(gmst_deg(unix_secs)? + lon_deg))
}

/// Equatorial to horizontal coordinates for an observer at
/// `lat_deg`/`lon_deg` (east positive) at an instant.
/// Geometric altitude: apply [`refraction_arcmin`] for the
/// apparent altitude near the horizon.
pub fn equatorial_to_horizontal(
    eq: Equatorial,
    lat_deg: f64,
    lon_deg: f64,
    unix_secs: i64,
) -> Option<Horizontal> {
    if !valid_lat_lon(lat_deg, lon_deg) {
        return None;
    }
    let eq = valid_equatorial(eq)?;
    let lst = local_sidereal_deg(unix_secs, lon_deg)?;
    Some(horizontal_from_hour_angle(
        eq,
        lat_deg,
        norm180(lst - eq.ra_deg),
    ))
}

fn horizontal_from_hour_angle(eq: Equatorial, lat_deg: f64, ha_deg: f64) -> Horizontal {
    let (lat, dec, ha) = (
        lat_deg.to_radians(),
        eq.dec_deg.to_radians(),
        ha_deg.to_radians(),
    );
    let sin_alt = dec.sin() * lat.sin() + dec.cos() * lat.cos() * ha.cos();
    let alt = sin_alt.clamp(-1.0, 1.0).asin();
    let az = (ha.sin()).atan2(ha.cos() * lat.sin() - dec.tan() * lat.cos());
    // atan2 form gives azimuth from south; rotate to north.
    let azimuth = norm360(az.to_degrees() + 180.0);
    let parallactic = (ha.sin())
        .atan2(lat.tan() * dec.cos() - dec.sin() * ha.cos())
        .to_degrees();
    Horizontal {
        altitude_deg: alt.to_degrees(),
        azimuth_deg: azimuth,
        hour_angle_deg: ha_deg,
        parallactic_deg: parallactic,
    }
}

/// Horizontal back to equatorial at an instant (inverse of
/// [`equatorial_to_horizontal`]).
pub fn horizontal_to_equatorial(
    altitude_deg: f64,
    azimuth_deg: f64,
    lat_deg: f64,
    lon_deg: f64,
    unix_secs: i64,
) -> Option<Equatorial> {
    if !valid_lat_lon(lat_deg, lon_deg)
        || !finite(altitude_deg)
        || !(-90.0..=90.0).contains(&altitude_deg)
        || !finite(azimuth_deg)
    {
        return None;
    }
    let lst = local_sidereal_deg(unix_secs, lon_deg)?;
    let (lat, alt, az) = (
        lat_deg.to_radians(),
        altitude_deg.to_radians(),
        norm360(azimuth_deg).to_radians(),
    );
    let sin_dec = alt.sin() * lat.sin() + alt.cos() * lat.cos() * az.cos();
    let dec = sin_dec.clamp(-1.0, 1.0).asin();
    let ha =
        (-az.sin() * alt.cos()).atan2(alt.sin() * lat.cos() - alt.cos() * lat.sin() * az.cos());
    Equatorial::new(lst - ha.to_degrees(), dec.to_degrees())
}

/// Rise/set/transit classification for a declination at a
/// latitude, for a horizon altitude threshold (use about
/// -0.583 degrees for a star's apparent rise including
/// refraction, 0 for geometric).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum RiseSet {
    /// Crosses the threshold twice a sidereal day.
    RisesAndSets {
        /// Hour angle magnitude at crossing, degrees.
        half_arc_deg: f64,
        /// Hours above the threshold per sidereal day.
        hours_above: f64,
        /// Altitude at upper transit, degrees.
        transit_altitude_deg: f64,
    },
    /// Always above the threshold.
    Circumpolar { min_altitude_deg: f64 },
    /// Never reaches the threshold.
    NeverRises { max_altitude_deg: f64 },
}

pub fn rise_set(dec_deg: f64, lat_deg: f64, threshold_alt_deg: f64) -> Option<RiseSet> {
    if !finite(dec_deg)
        || !(-90.0..=90.0).contains(&dec_deg)
        || !finite(lat_deg)
        || !(-90.0..=90.0).contains(&lat_deg)
        || !finite(threshold_alt_deg)
        || !(-90.0..=90.0).contains(&threshold_alt_deg)
    {
        return None;
    }
    let (lat, dec, thr) = (
        lat_deg.to_radians(),
        dec_deg.to_radians(),
        threshold_alt_deg.to_radians(),
    );
    let transit_alt = 90.0 - (lat_deg - dec_deg).abs();
    let lower_alt = (lat_deg + dec_deg).abs() - 90.0;
    if lower_alt > threshold_alt_deg {
        return Some(RiseSet::Circumpolar {
            min_altitude_deg: lower_alt,
        });
    }
    if transit_alt <= threshold_alt_deg {
        return Some(RiseSet::NeverRises {
            max_altitude_deg: transit_alt,
        });
    }
    // At the poles the hour-angle formula degenerates; the
    // classifications above already cover constant altitude.
    let denom = lat.cos() * dec.cos();
    if denom.abs() < 1.0e-12 {
        return Some(if transit_alt > threshold_alt_deg {
            RiseSet::Circumpolar {
                min_altitude_deg: lower_alt,
            }
        } else {
            RiseSet::NeverRises {
                max_altitude_deg: transit_alt,
            }
        });
    }
    let cos_h = (thr.sin() - lat.sin() * dec.sin()) / denom;
    let half_arc = cos_h.clamp(-1.0, 1.0).acos().to_degrees();
    Some(RiseSet::RisesAndSets {
        half_arc_deg: half_arc,
        hours_above: 2.0 * half_arc / 15.041_068_6,
        transit_altitude_deg: transit_alt,
    })
}

/// Next transit (upper culmination) of an object at or
/// after an instant, and the following rise/set instants
/// when it rises and sets. Times use the sidereal rate, so
/// they are accurate to the mean-GMST model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransitTimes {
    pub transit_unix: i64,
    pub rise_unix: Option<i64>,
    pub set_unix: Option<i64>,
}

pub fn transit_times(
    eq: Equatorial,
    lat_deg: f64,
    lon_deg: f64,
    from_unix: i64,
    threshold_alt_deg: f64,
) -> Option<TransitTimes> {
    if !valid_lat_lon(lat_deg, lon_deg) {
        return None;
    }
    let eq = valid_equatorial(eq)?;
    let lst = local_sidereal_deg(from_unix, lon_deg)?;
    // Sidereal degrees per solar second.
    const RATE: f64 = 360.0 / 86_164.090_5;
    let to_transit_deg = norm360(eq.ra_deg - lst);
    let transit = from_unix.checked_add((to_transit_deg / RATE).round() as i64)?;
    let (rise, set) = match rise_set(eq.dec_deg, lat_deg, threshold_alt_deg)? {
        RiseSet::RisesAndSets { half_arc_deg, .. } => {
            let half_secs = (half_arc_deg / RATE).round() as i64;
            (
                // Already risen at `from_unix`: the rise
                // bracketing this transit is in the past and
                // must not be reported as a following event
                // (proof 14).
                transit
                    .checked_sub(half_secs)
                    .filter(|&rise| rise >= from_unix),
                transit.checked_add(half_secs),
            )
        }
        _ => (None, None),
    };
    Some(TransitTimes {
        transit_unix: transit,
        rise_unix: rise,
        set_unix: set,
    })
}

/// Angular separation between two equatorial positions,
/// degrees, by the Vincenty formula (stable at both small
/// and near-antipodal separations, unlike naive acos).
/// NaN if either position was forged through the public
/// fields (non-finite, declination out of range).
pub fn angular_separation_deg(a: Equatorial, b: Equatorial) -> f64 {
    let (Some(a), Some(b)) = (valid_equatorial(a), valid_equatorial(b)) else {
        return f64::NAN;
    };
    let (d1, d2) = (a.dec_deg.to_radians(), b.dec_deg.to_radians());
    let dra = (b.ra_deg - a.ra_deg).to_radians();
    let num = ((d2.cos() * dra.sin()).powi(2)
        + (d1.cos() * d2.sin() - d1.sin() * d2.cos() * dra.cos()).powi(2))
    .sqrt();
    let den = d1.sin() * d2.sin() + d1.cos() * d2.cos() * dra.cos();
    num.atan2(den).to_degrees()
}

/// Position angle of `b` as seen from `a`, degrees east of
/// north (0 = toward the north celestial pole). NaN for a
/// forged position, as in [`angular_separation_deg`].
pub fn position_angle_deg(a: Equatorial, b: Equatorial) -> f64 {
    let (Some(a), Some(b)) = (valid_equatorial(a), valid_equatorial(b)) else {
        return f64::NAN;
    };
    let (d1, d2) = (a.dec_deg.to_radians(), b.dec_deg.to_radians());
    let dra = (b.ra_deg - a.ra_deg).to_radians();
    norm360(
        (dra.sin())
            .atan2(d1.cos() * d2.tan() - d1.sin() * dra.cos())
            .to_degrees(),
    )
}

/// Bennett's refraction formula: arcminutes to add to a
/// true altitude (degrees) for the apparent altitude, at
/// standard conditions. Valid above about -1 degree;
/// clamped below that.
pub fn refraction_arcmin(true_alt_deg: f64) -> Option<f64> {
    if !finite(true_alt_deg) || !(-90.0..=90.0).contains(&true_alt_deg) {
        return None;
    }
    let h = true_alt_deg.max(-1.0);
    Some(1.0 / ((h + 7.31 / (h + 4.4)).to_radians().tan()))
}

/// Kasten–Young relative airmass at an apparent altitude.
/// `None` at or below the horizon.
pub fn airmass(apparent_alt_deg: f64) -> Option<f64> {
    if !finite(apparent_alt_deg) || apparent_alt_deg <= 0.0 || apparent_alt_deg > 90.0 {
        return None;
    }
    let z = 90.0 - apparent_alt_deg;
    Some(1.0 / (z.to_radians().cos() + 0.50572 * (96.07995 - z).powf(-1.6364)))
}

/// Extinction in magnitudes: airmass times the extinction
/// coefficient (typically 0.1–0.3 mag per airmass).
pub fn extinction_mag(apparent_alt_deg: f64, coeff_per_airmass: f64) -> Option<f64> {
    if !finite(coeff_per_airmass) || !(0.0..=5.0).contains(&coeff_per_airmass) {
        return None;
    }
    Some(airmass(apparent_alt_deg)? * coeff_per_airmass)
}

/// Mean obliquity of the ecliptic at an instant, degrees
/// (IAU series in Julian centuries from J2000).
pub fn mean_obliquity_deg(unix_secs: i64) -> Option<f64> {
    if !(-4_102_444_800..=4_102_444_800).contains(&unix_secs) {
        return None;
    }
    let jd = unix_secs as f64 / 86_400.0 + 2_440_587.5;
    let t = (jd - 2_451_545.0) / 36_525.0;
    Some(23.439_291_1 - 0.013_004_2 * t - 1.64e-7 * t * t + 5.04e-7 * t * t * t)
}

/// Ecliptic longitude/latitude to equatorial, at the
/// obliquity of the given instant.
pub fn ecliptic_to_equatorial(lon_deg: f64, lat_deg: f64, unix_secs: i64) -> Option<Equatorial> {
    if !finite(lon_deg) || !finite(lat_deg) || !(-90.0..=90.0).contains(&lat_deg) {
        return None;
    }
    let eps = mean_obliquity_deg(unix_secs)?.to_radians();
    let (lon, lat) = (norm360(lon_deg).to_radians(), lat_deg.to_radians());
    let ra = (lon.sin() * eps.cos() - lat.tan() * eps.sin()).atan2(lon.cos());
    let dec = (lat.sin() * eps.cos() + lat.cos() * eps.sin() * lon.sin())
        .clamp(-1.0, 1.0)
        .asin();
    Equatorial::new(ra.to_degrees(), dec.to_degrees())
}

/// Equatorial to ecliptic longitude/latitude at an instant.
pub fn equatorial_to_ecliptic(eq: Equatorial, unix_secs: i64) -> Option<(f64, f64)> {
    let eq = valid_equatorial(eq)?;
    let eps = mean_obliquity_deg(unix_secs)?.to_radians();
    let (ra, dec) = (eq.ra_deg.to_radians(), eq.dec_deg.to_radians());
    let lon = (ra.sin() * eps.cos() + dec.tan() * eps.sin()).atan2(ra.cos());
    let lat = (dec.sin() * eps.cos() - dec.cos() * eps.sin() * ra.sin())
        .clamp(-1.0, 1.0)
        .asin();
    Some((norm360(lon.to_degrees()), lat.to_degrees()))
}

/// Galactic coordinates (l, b) in degrees, J2000 system.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Galactic {
    pub l_deg: f64,
    pub b_deg: f64,
}

// J2000 north galactic pole and the position angle of the
// galactic centre direction, standard IAU values.
const NGP_RA: f64 = 192.859_508;
const NGP_DEC: f64 = 27.128_336;
const GAL_L_OMEGA: f64 = 122.932_0;

/// Equatorial (J2000) to galactic coordinates. NaN
/// fields for a forged position, as in
/// [`angular_separation_deg`].
pub fn equatorial_to_galactic(eq: Equatorial) -> Galactic {
    let Some(eq) = valid_equatorial(eq) else {
        return Galactic {
            l_deg: f64::NAN,
            b_deg: f64::NAN,
        };
    };
    let (ra, dec) = (eq.ra_deg.to_radians(), eq.dec_deg.to_radians());
    let (ra_p, dec_p) = (NGP_RA.to_radians(), NGP_DEC.to_radians());
    let sin_b = dec.sin() * dec_p.sin() + dec.cos() * dec_p.cos() * (ra - ra_p).cos();
    let b = sin_b.clamp(-1.0, 1.0).asin();
    let y = dec.cos() * (ra - ra_p).sin();
    let x = dec.sin() * dec_p.cos() - dec.cos() * dec_p.sin() * (ra - ra_p).cos();
    let l = GAL_L_OMEGA - y.atan2(x).to_degrees();
    Galactic {
        l_deg: norm360(l),
        b_deg: b.to_degrees(),
    }
}

/// Galactic to equatorial (J2000), inverse of
/// [`equatorial_to_galactic`].
pub fn galactic_to_equatorial(gal: Galactic) -> Option<Equatorial> {
    if !finite(gal.l_deg) || !finite(gal.b_deg) || !(-90.0..=90.0).contains(&gal.b_deg) {
        return None;
    }
    let (ra_p, dec_p) = (NGP_RA.to_radians(), NGP_DEC.to_radians());
    let b = gal.b_deg.to_radians();
    let l_term = (GAL_L_OMEGA - norm360(gal.l_deg)).to_radians();
    let sin_dec = b.sin() * dec_p.sin() + b.cos() * dec_p.cos() * l_term.cos();
    let dec = sin_dec.clamp(-1.0, 1.0).asin();
    let y = b.cos() * l_term.sin();
    let x = b.sin() * dec_p.cos() - b.cos() * dec_p.sin() * l_term.cos();
    let ra = ra_p.to_degrees() + y.atan2(x).to_degrees();
    Equatorial::new(ra, dec.to_degrees())
}

/// Precess equatorial coordinates from J2000 to the mean
/// equinox of an instant (IAU 1976 angles zeta, z, theta).
/// Arcminute-class near J2000; no nutation term.
pub fn precess_from_j2000(eq: Equatorial, unix_secs: i64) -> Option<Equatorial> {
    let eq = valid_equatorial(eq)?;
    if !(-4_102_444_800..=4_102_444_800).contains(&unix_secs) {
        return None;
    }
    let jd = unix_secs as f64 / 86_400.0 + 2_440_587.5;
    let t = (jd - 2_451_545.0) / 36_525.0;
    // Arcseconds, Lieske et al.
    let zeta = (2_306.2181 * t + 0.30188 * t * t + 0.017_998 * t * t * t) / 3600.0;
    let z = (2_306.2181 * t + 1.094_68 * t * t + 0.018_203 * t * t * t) / 3600.0;
    let theta = (2_004.3109 * t - 0.426_65 * t * t - 0.041_833 * t * t * t) / 3600.0;
    let (ra, dec) = (eq.ra_deg.to_radians(), eq.dec_deg.to_radians());
    let a = dec.cos() * (ra + zeta.to_radians()).sin();
    let b = theta.to_radians().cos() * dec.cos() * (ra + zeta.to_radians()).cos()
        - theta.to_radians().sin() * dec.sin();
    let c = theta.to_radians().sin() * dec.cos() * (ra + zeta.to_radians()).cos()
        + theta.to_radians().cos() * dec.sin();
    let ra_new = a.atan2(b).to_degrees() + z;
    let dec_new = c.clamp(-1.0, 1.0).asin().to_degrees();
    Equatorial::new(ra_new, dec_new)
}

/// A bright star in the bundled catalogue (J2000).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BrightStar {
    pub name: &'static str,
    pub constellation: &'static str,
    pub ra_deg: f64,
    pub dec_deg: f64,
    pub magnitude: f64,
}

/// The 24 brightest stars, J2000 coordinates rounded to
/// about an arcminute — enough for visibility ranking, not
/// telescope pointing.
pub const BRIGHT_STARS: &[BrightStar] = &[
    BrightStar {
        name: "Sirius",
        constellation: "Canis Major",
        ra_deg: 101.287,
        dec_deg: -16.716,
        magnitude: -1.46,
    },
    BrightStar {
        name: "Canopus",
        constellation: "Carina",
        ra_deg: 95.988,
        dec_deg: -52.696,
        magnitude: -0.74,
    },
    BrightStar {
        name: "Arcturus",
        constellation: "Boötes",
        ra_deg: 213.915,
        dec_deg: 19.182,
        magnitude: -0.05,
    },
    BrightStar {
        name: "Vega",
        constellation: "Lyra",
        ra_deg: 279.235,
        dec_deg: 38.784,
        magnitude: 0.03,
    },
    BrightStar {
        name: "Capella",
        constellation: "Auriga",
        ra_deg: 79.172,
        dec_deg: 45.998,
        magnitude: 0.08,
    },
    BrightStar {
        name: "Rigel",
        constellation: "Orion",
        ra_deg: 78.634,
        dec_deg: -8.202,
        magnitude: 0.13,
    },
    BrightStar {
        name: "Procyon",
        constellation: "Canis Minor",
        ra_deg: 114.825,
        dec_deg: 5.225,
        magnitude: 0.34,
    },
    BrightStar {
        name: "Betelgeuse",
        constellation: "Orion",
        ra_deg: 88.793,
        dec_deg: 7.407,
        magnitude: 0.42,
    },
    BrightStar {
        name: "Achernar",
        constellation: "Eridanus",
        ra_deg: 24.429,
        dec_deg: -57.237,
        magnitude: 0.46,
    },
    BrightStar {
        name: "Hadar",
        constellation: "Centaurus",
        ra_deg: 210.956,
        dec_deg: -60.373,
        magnitude: 0.61,
    },
    BrightStar {
        name: "Altair",
        constellation: "Aquila",
        ra_deg: 297.696,
        dec_deg: 8.868,
        magnitude: 0.76,
    },
    BrightStar {
        name: "Aldebaran",
        constellation: "Taurus",
        ra_deg: 68.980,
        dec_deg: 16.509,
        magnitude: 0.86,
    },
    BrightStar {
        name: "Antares",
        constellation: "Scorpius",
        ra_deg: 247.352,
        dec_deg: -26.432,
        magnitude: 0.96,
    },
    BrightStar {
        name: "Spica",
        constellation: "Virgo",
        ra_deg: 201.298,
        dec_deg: -11.161,
        magnitude: 0.97,
    },
    BrightStar {
        name: "Pollux",
        constellation: "Gemini",
        ra_deg: 116.329,
        dec_deg: 28.026,
        magnitude: 1.14,
    },
    BrightStar {
        name: "Fomalhaut",
        constellation: "Piscis Austrinus",
        ra_deg: 344.413,
        dec_deg: -29.622,
        magnitude: 1.16,
    },
    BrightStar {
        name: "Deneb",
        constellation: "Cygnus",
        ra_deg: 310.358,
        dec_deg: 45.280,
        magnitude: 1.25,
    },
    BrightStar {
        name: "Mimosa",
        constellation: "Crux",
        ra_deg: 191.930,
        dec_deg: -59.689,
        magnitude: 1.25,
    },
    BrightStar {
        name: "Regulus",
        constellation: "Leo",
        ra_deg: 152.093,
        dec_deg: 11.967,
        magnitude: 1.35,
    },
    BrightStar {
        name: "Adhara",
        constellation: "Canis Major",
        ra_deg: 104.656,
        dec_deg: -28.972,
        magnitude: 1.50,
    },
    BrightStar {
        name: "Castor",
        constellation: "Gemini",
        ra_deg: 113.650,
        dec_deg: 31.888,
        magnitude: 1.58,
    },
    BrightStar {
        name: "Shaula",
        constellation: "Scorpius",
        ra_deg: 263.402,
        dec_deg: -37.104,
        magnitude: 1.63,
    },
    BrightStar {
        name: "Bellatrix",
        constellation: "Orion",
        ra_deg: 81.283,
        dec_deg: 6.350,
        magnitude: 1.64,
    },
    BrightStar {
        name: "Polaris",
        constellation: "Ursa Minor",
        ra_deg: 37.954,
        dec_deg: 89.264,
        magnitude: 1.98,
    },
];

/// A catalogue star's placement at an instant.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StarVisibility {
    pub star: BrightStar,
    pub altitude_deg: f64,
    pub azimuth_deg: f64,
    /// Apparent magnitude after airmass extinction at the
    /// given coefficient; `None` below the horizon.
    pub apparent_magnitude: Option<f64>,
}

/// Catalogue stars above `min_altitude_deg` at an observer
/// and instant, brightest apparent magnitude first (stars
/// without an extinction estimate sort last). Coordinates
/// are precessed from J2000 to the instant.
pub fn visible_stars(
    lat_deg: f64,
    lon_deg: f64,
    unix_secs: i64,
    min_altitude_deg: f64,
    extinction_coeff: f64,
) -> Option<Vec<StarVisibility>> {
    if !valid_lat_lon(lat_deg, lon_deg)
        || !finite(min_altitude_deg)
        || !(-90.0..=90.0).contains(&min_altitude_deg)
        || !finite(extinction_coeff)
        || !(0.0..=5.0).contains(&extinction_coeff)
    {
        return None;
    }
    // Validate the instant once up front.
    local_sidereal_deg(unix_secs, lon_deg)?;
    let mut out = Vec::new();
    for star in BRIGHT_STARS {
        let j2000 = Equatorial::new(star.ra_deg, star.dec_deg)?;
        let eq = precess_from_j2000(j2000, unix_secs).unwrap_or(j2000);
        let Some(h) = equatorial_to_horizontal(eq, lat_deg, lon_deg, unix_secs) else {
            continue;
        };
        if h.altitude_deg < min_altitude_deg {
            continue;
        }
        let apparent =
            extinction_mag(h.altitude_deg, extinction_coeff).map(|ext| star.magnitude + ext);
        out.push(StarVisibility {
            star: *star,
            altitude_deg: h.altitude_deg,
            azimuth_deg: h.azimuth_deg,
            apparent_magnitude: apparent,
        });
    }
    out.sort_by(|a, b| {
        let ka = a.apparent_magnitude.unwrap_or(f64::INFINITY);
        let kb = b.apparent_magnitude.unwrap_or(f64::INFINITY);
        ka.total_cmp(&kb)
    });
    Some(out)
}

/// Look up a catalogue star by name (case-insensitive).
pub fn bright_star(name: &str) -> Option<BrightStar> {
    if name.len() > 64 {
        return None;
    }
    BRIGHT_STARS
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case(name.trim()))
        .copied()
}

// ---------- further calendar systems ----------

fn gregorian_days(year: i64, month: u32, day: u32) -> Option<i64> {
    if is_valid_date(year, month, day) {
        Some(days_from_civil(year, month, day))
    } else {
        None
    }
}

fn date_from_days(days: i64) -> Option<CivilDate> {
    CivilDate::from_days(days)
}

// ----- French Republican -----

/// French Republican month names (Vendémiaire..Fructidor);
/// month 13 is the complementary days.
pub const FRENCH_REPUBLICAN_MONTHS: [&str; 13] = [
    "Vendémiaire",
    "Brumaire",
    "Frimaire",
    "Nivôse",
    "Pluviôse",
    "Ventôse",
    "Germinal",
    "Floréal",
    "Prairial",
    "Messidor",
    "Thermidor",
    "Fructidor",
    "Sansculottides",
];

/// A French Republican date: 12 months of 30 days (each
/// three 10-day décades) plus 5 complementary days, 6 in a
/// leap year (month 13 here).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrenchRepublicanDate {
    pub year: i64,
    /// 1..=12, or 13 for the complementary days.
    pub month: u32,
    pub day: u32,
}

impl FrenchRepublicanDate {
    /// Whether the fields form a date the calendar has
    /// (same bounds as the Gregorian conversion).
    fn is_valid(self) -> bool {
        if !(1..=10_000).contains(&self.year) {
            return false;
        }
        match self.month {
            1..=12 => (1..=30).contains(&self.day),
            13 => {
                let max = if french_republican_leap(self.year) {
                    6
                } else {
                    5
                };
                (1..=max).contains(&self.day)
            }
            _ => false,
        }
    }

    pub fn month_name(self) -> Option<&'static str> {
        if !self.is_valid() {
            return None;
        }
        FRENCH_REPUBLICAN_MONTHS
            .get(self.month.checked_sub(1)? as usize)
            .copied()
    }
    /// Day within its décade, 1..=10 (complementary days
    /// return their own day number). 0 for a forged date.
    pub fn decade_day(self) -> u32 {
        if !self.is_valid() || self.day == 0 {
            // Forged through the public fields; 0 is
            // outside the 1..=10 range, so it reads as
            // invalid instead of underflowing.
            0
        } else if self.month == 13 {
            self.day
        } else {
            (self.day - 1) % 10 + 1
        }
    }
}

/// Arithmetic leap rule: years III, VII, XI, ... leap,
/// with century corrections in the Romme style. The
/// historical calendar used the autumnal equinox, so this
/// arithmetic form can differ by a day from equinox-based
/// conversions in some years — stated, not hidden.
pub fn french_republican_leap(year: i64) -> bool {
    if year < 1 {
        return false;
    }
    // i128 so `year == i64::MAX` cannot overflow the +1.
    let y = year as i128 + 1;
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn french_days_before_year(year: i64) -> i64 {
    // Leaps in years 1..year: count k with k+1 divisible by
    // 4, minus centuries, plus 400s (see leap rule).
    let n = year; // k+1 ranges over 2..=year
    let leaps = n / 4 - n / 100 + n / 400;
    365 * (year - 1) + leaps
}

/// Gregorian to French Republican. Epoch: 1 Vendémiaire
/// Year I = 1792-09-22. Dates before the epoch are refused.
pub fn french_republican_from_gregorian(date: CivilDate) -> Option<FrenchRepublicanDate> {
    if !valid_civil(date) {
        return None;
    }
    let epoch = gregorian_days(1792, 9, 22)?;
    let days = date.to_days().checked_sub(epoch)?;
    if days < 0 || days > 3_650_000 {
        return None;
    }
    let mut year = days / 366 + 1;
    while french_days_before_year(year + 1) <= days {
        year += 1;
    }
    while french_days_before_year(year) > days {
        year -= 1;
    }
    let doy = days - french_days_before_year(year); // 0-based
    if doy < 360 {
        Some(FrenchRepublicanDate {
            year,
            month: (doy / 30 + 1) as u32,
            day: (doy % 30 + 1) as u32,
        })
    } else {
        Some(FrenchRepublicanDate {
            year,
            month: 13,
            day: (doy - 360 + 1) as u32,
        })
    }
}

/// French Republican back to Gregorian, validating the
/// complementary-day count against the leap rule.
pub fn gregorian_from_french_republican(fr: FrenchRepublicanDate) -> Option<CivilDate> {
    if fr.year < 1 || fr.year > 10_000 {
        return None;
    }
    let doy = if (1..=12).contains(&fr.month) {
        if !(1..=30).contains(&fr.day) {
            return None;
        }
        (fr.month as i64 - 1) * 30 + fr.day as i64 - 1
    } else if fr.month == 13 {
        let max = if french_republican_leap(fr.year) {
            6
        } else {
            5
        };
        if fr.day == 0 || fr.day > max {
            return None;
        }
        360 + fr.day as i64 - 1
    } else {
        return None;
    };
    let epoch = gregorian_days(1792, 9, 22)?;
    date_from_days(epoch + french_days_before_year(fr.year) + doy)
}

// ----- Discordian -----

/// Discordian seasons, 73 days each.
pub const DISCORDIAN_SEASONS: [&str; 5] = [
    "Chaos",
    "Discord",
    "Confusion",
    "Bureaucracy",
    "The Aftermath",
];

/// A Discordian date. 29 February is St. Tib's Day, which
/// belongs to no season (`season`/`day` are then 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscordianDate {
    /// Year of Our Lady of Discord (Gregorian year + 1166).
    pub yold: i64,
    /// 1..=5, or 0 on St. Tib's Day.
    pub season: u32,
    /// 1..=73, or 0 on St. Tib's Day.
    pub day: u32,
    pub is_st_tibs_day: bool,
}

impl DiscordianDate {
    pub fn season_name(self) -> Option<&'static str> {
        // Contradictory forged fields (St. Tib's flag with
        // a season/day, or an impossible day) refuse
        // instead of naming a season (proof 22).
        if self.is_st_tibs_day {
            if self.season != 0 || self.day != 0 {
                return None;
            }
            Some("St. Tib's Day")
        } else if !(1..=73).contains(&self.day) {
            None
        } else {
            DISCORDIAN_SEASONS
                .get(self.season.checked_sub(1)? as usize)
                .copied()
        }
    }
}

pub fn discordian_from_gregorian(date: CivilDate) -> DiscordianDate {
    if !valid_civil(date) {
        // Forged date: season/day 0 without the St. Tib's
        // flag is the invalid sentinel (a real date always
        // has a season, or is St. Tib's Day).
        return DiscordianDate {
            yold: date.year.saturating_add(1166),
            season: 0,
            day: 0,
            is_st_tibs_day: false,
        };
    }
    let yold = date.year + 1166;
    if date.month == 2 && date.day == 29 {
        return DiscordianDate {
            yold,
            season: 0,
            day: 0,
            is_st_tibs_day: true,
        };
    }
    let mut doy: i64 = date.day as i64;
    for m in 1..date.month {
        doy += days_in_month(date.year, m) as i64;
    }
    if is_leap_year(date.year) && date.month > 2 {
        doy -= 1; // St. Tib's Day does not count
    }
    let idx = doy - 1;
    DiscordianDate {
        yold,
        season: (idx / 73 + 1) as u32,
        day: (idx % 73 + 1) as u32,
        is_st_tibs_day: false,
    }
}

pub fn gregorian_from_discordian(dd: DiscordianDate) -> Option<CivilDate> {
    let year = dd.yold.checked_sub(1166)?;
    if !(-9999..=9999).contains(&year) {
        return None;
    }
    if dd.is_st_tibs_day {
        // St. Tib's Day belongs to no season: contradictory
        // season/day fields are forged, not ignored.
        if dd.season != 0 || dd.day != 0 {
            return None;
        }
        return CivilDate::new(year, 2, 29);
    }
    if !(1..=5).contains(&dd.season) || !(1..=73).contains(&dd.day) {
        return None;
    }
    let mut doy = (dd.season as i64 - 1) * 73 + dd.day as i64;
    if is_leap_year(year) && doy >= 60 {
        doy += 1; // skip over St. Tib's Day (day 60 of leap years)
    }
    date_from_days(gregorian_days(year, 1, 1)? + doy - 1)
}

// ----- Indian National (Saka) -----

/// Saka month names, Chaitra..Phalguna.
pub const SAKA_MONTHS: [&str; 12] = [
    "Chaitra",
    "Vaisakha",
    "Jyaistha",
    "Asadha",
    "Sravana",
    "Bhadra",
    "Asvina",
    "Kartika",
    "Agrahayana",
    "Pausa",
    "Magha",
    "Phalguna",
];

/// Month lengths in a common Saka year; Chaitra gains a
/// day when the Gregorian year it starts in is leap.
const SAKA_LENGTHS: [u32; 12] = [30, 31, 31, 31, 31, 31, 30, 30, 30, 30, 30, 30];

/// A date in the Indian National (Saka) calendar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SakaDate {
    pub year: i64,
    pub month: u32,
    pub day: u32,
}

impl SakaDate {
    pub fn month_name(self) -> Option<&'static str> {
        // A forged day/year must not name a month as if
        // the date existed (proof 22); same bounds as
        // the Gregorian conversion.
        if !(1..=12).contains(&self.month) || self.day == 0 {
            return None;
        }
        let gy = self.year.checked_add(78)?;
        if !(-9999..=9999).contains(&gy) {
            return None;
        }
        let len = SAKA_LENGTHS[(self.month - 1) as usize]
            + u32::from(self.month == 1 && is_leap_year(gy));
        if self.day > len {
            return None;
        }
        SAKA_MONTHS
            .get(self.month.checked_sub(1)? as usize)
            .copied()
    }
}

/// Gregorian date on which Saka year `saka_year` begins:
/// Chaitra 1 is 21 March in a Gregorian leap year, else
/// 22 March, of Gregorian year `saka_year + 78`.
fn saka_year_start(saka_year: i64) -> Option<i64> {
    let gy = saka_year.checked_add(78)?;
    let day = if is_leap_year(gy) { 21 } else { 22 };
    gregorian_days(gy, 3, day)
}

pub fn saka_from_gregorian(date: CivilDate) -> Option<SakaDate> {
    if !valid_civil(date) {
        return None;
    }
    let days = date.to_days();
    let mut year = date.year - 78;
    if days < saka_year_start(year)? {
        year -= 1;
    }
    let start = saka_year_start(year)?;
    let mut doy = days - start; // 0-based
    if doy < 0 || doy > 366 {
        return None;
    }
    let leap = is_leap_year(year + 78);
    for (i, &len) in SAKA_LENGTHS.iter().enumerate() {
        let len = if i == 0 && leap { len + 1 } else { len } as i64;
        if doy < len {
            return Some(SakaDate {
                year,
                month: i as u32 + 1,
                day: (doy + 1) as u32,
            });
        }
        doy -= len;
    }
    None
}

pub fn gregorian_from_saka(saka: SakaDate) -> Option<CivilDate> {
    if !(1..=12).contains(&saka.month) || saka.day == 0 {
        return None;
    }
    // Keep the Gregorian year in the supported range so
    // the day-count arithmetic cannot saturate/overflow.
    if !(-9999..=9999).contains(&saka.year.checked_add(78)?) {
        return None;
    }
    let leap = is_leap_year(saka.year.checked_add(78)?);
    let mut offset: i64 = 0;
    for (i, &len) in SAKA_LENGTHS.iter().enumerate() {
        let len = if i == 0 && leap { len + 1 } else { len };
        if i as u32 + 1 == saka.month {
            if saka.day > len {
                return None;
            }
            offset += saka.day as i64 - 1;
            break;
        }
        offset += len as i64;
    }
    date_from_days(saka_year_start(saka.year)? + offset)
}

// ----- Revised Bengali -----

/// Bengali month names, Boishakh..Choitro.
pub const BENGALI_MONTHS: [&str; 12] = [
    "Boishakh",
    "Joishtho",
    "Asharh",
    "Srabon",
    "Bhadro",
    "Ashwin",
    "Kartik",
    "Agrahayan",
    "Poush",
    "Magh",
    "Falgun",
    "Choitro",
];

/// A date in the revised Bengali calendar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BengaliDate {
    pub year: i64,
    pub month: u32,
    pub day: u32,
}

impl BengaliDate {
    pub fn month_name(self) -> Option<&'static str> {
        if !(1..=12).contains(&self.month) || self.day == 0 {
            return None;
        }
        let gy = self.year.checked_add(594)?;
        if !(-9999..=9999).contains(&gy) {
            return None;
        }
        let lengths = bengali_lengths(is_leap_year(gy));
        if self.day > lengths[(self.month - 1) as usize] {
            return None;
        }
        BENGALI_MONTHS
            .get(self.month.checked_sub(1)? as usize)
            .copied()
    }
}

/// Revised (Bangladesh) fixed month lengths: the first six
/// months 31 days, the next four 30, Falgun 29 (30 when
/// the Gregorian year containing it is leap), Choitro 30.
/// The year begins 14 April; Bengali year = Gregorian
/// year - 593 at Boishakh 1.
fn bengali_lengths(falgun_leap: bool) -> [u32; 12] {
    let mut lengths = [31, 31, 31, 31, 31, 31, 30, 30, 30, 30, 29, 30];
    if falgun_leap {
        lengths[10] = 30;
    }
    lengths
}

fn bengali_year_start(bengali_year: i64) -> Option<i64> {
    gregorian_days(bengali_year.checked_add(593)?, 4, 14)
}

pub fn bengali_from_gregorian(date: CivilDate) -> Option<BengaliDate> {
    if !valid_civil(date) {
        return None;
    }
    let days = date.to_days();
    let mut year = date.year - 593;
    if days < bengali_year_start(year)? {
        year -= 1;
    }
    let start = bengali_year_start(year)?;
    let mut doy = days - start;
    if doy < 0 || doy > 366 {
        return None;
    }
    // Falgun falls in Feb-Mar of Gregorian year+594.
    let lengths = bengali_lengths(is_leap_year(year + 594));
    for (i, &len) in lengths.iter().enumerate() {
        if doy < len as i64 {
            return Some(BengaliDate {
                year,
                month: i as u32 + 1,
                day: (doy + 1) as u32,
            });
        }
        doy -= len as i64;
    }
    None
}

pub fn gregorian_from_bengali(bd: BengaliDate) -> Option<CivilDate> {
    if !(1..=12).contains(&bd.month) || bd.day == 0 {
        return None;
    }
    if !(-9999..=9999).contains(&bd.year.checked_add(594)?) {
        return None;
    }
    let lengths = bengali_lengths(is_leap_year(bd.year.checked_add(594)?));
    let mut offset: i64 = 0;
    for (i, &len) in lengths.iter().enumerate() {
        if i as u32 + 1 == bd.month {
            if bd.day > len {
                return None;
            }
            offset += bd.day as i64 - 1;
            break;
        }
        offset += len as i64;
    }
    date_from_days(bengali_year_start(bd.year)? + offset)
}

// ----- era years -----

/// Era-year readings of one Gregorian date. These are
/// year-number conversions with their stated new-year
/// boundaries, not full lunisolar calendars.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EraYears13 {
    /// Thai Buddhist Era (modern: year starts 1 January).
    pub buddhist_era: i64,
    /// Republic of China / Minguo (1912 = year 1).
    pub minguo: i64,
    /// Juche (1912 = year 1).
    pub juche: i64,
    /// Holocene / Human Era (year + 10000).
    pub holocene: i64,
    /// Korean Dangi (2333 BC epoch).
    pub dangi: i64,
    /// Byzantine Anno Mundi (year starts 1 September).
    pub anno_mundi: i64,
    /// Discordian YOLD.
    pub yold: i64,
    /// Saka era year in force on the date.
    pub saka: i64,
    /// Bengali year in force on the date.
    pub bengali: i64,
}

pub fn era_years13(date: CivilDate) -> Option<EraYears13> {
    if !valid_civil(date) {
        return None;
    }
    Some(EraYears13 {
        buddhist_era: date.year + 543,
        minguo: date.year - 1911,
        juche: date.year - 1911,
        holocene: date.year + 10_000,
        dangi: date.year + 2333,
        anno_mundi: date.year + if date.month >= 9 { 5509 } else { 5508 },
        yold: date.year + 1166,
        saka: saka_from_gregorian(date)?.year,
        bengali: bengali_from_gregorian(date)?.year,
    })
}

// ----- Mars -----

/// Length of a mean Martian solar day (sol), seconds.
pub const SOL_SECS: f64 = 88_775.244_147;

/// Mars Sol Date and Coordinated Mars Time for an instant.
/// MSD counts sols since 1873-12-29 (the Airy mean-time
/// epoch convention); MTC is the fractional sol as a
/// 24-hour clock. Uses the standard MSD formula on UTC,
/// ignoring the TT-UTC offset (about a minute), which is
/// stated rather than modelled.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MarsTime {
    pub sol_date: f64,
    /// Whole sols since the MSD epoch.
    pub sol_number: i64,
    pub mtc_hour: u32,
    pub mtc_minute: u32,
    pub mtc_second: f64,
}

pub fn mars_time(unix_secs: i64) -> Option<MarsTime> {
    if !(-4_102_444_800..=4_102_444_800).contains(&unix_secs) {
        return None;
    }
    let jd = unix_secs as f64 / 86_400.0 + 2_440_587.5;
    let msd = ((jd - 2_451_549.5) / 1.027_491_251_7) + 44_796.0 - 0.000_962_6;
    let frac = msd.fract();
    let frac = if frac < 0.0 { frac + 1.0 } else { frac };
    let secs = frac * 86_400.0;
    let hour = (secs / 3600.0).floor();
    let minute = ((secs - hour * 3600.0) / 60.0).floor();
    Some(MarsTime {
        sol_date: msd,
        sol_number: msd.floor() as i64,
        mtc_hour: hour as u32,
        mtc_minute: minute as u32,
        mtc_second: secs - hour * 3600.0 - minute * 60.0,
    })
}

/// Convert a duration between Earth days and sols.
pub fn earth_days_to_sols(days: f64) -> Option<f64> {
    if !finite(days) || days.abs() > 1.0e12 {
        return None;
    }
    Some(days * 86_400.0 / SOL_SECS)
}

pub fn sols_to_earth_days(sols: f64) -> Option<f64> {
    if !finite(sols) || sols.abs() > 1.0e12 {
        return None;
    }
    Some(sols * SOL_SECS / 86_400.0)
}

/// Rata Die number (day 1 = 0001-01-01 Gregorian) and its
/// inverse — the day count behind many calendar systems.
pub fn rata_die(date: CivilDate) -> i64 {
    date.to_days() - days_from_civil(1, 1, 1) + 1
}

/// [`rata_die`] refusing a forged date instead of merging
/// it into the epoch's day count (proof 23, mirroring
/// `CivilDate::to_days_checked`).
pub fn rata_die_checked(date: CivilDate) -> Option<i64> {
    date.is_valid().then(|| rata_die(date))
}

pub fn date_from_rata_die(rd: i64) -> Option<CivilDate> {
    if rd.unsigned_abs() > 3_650_000 {
        return None;
    }
    date_from_days(days_from_civil(1, 1, 1) + rd - 1)
}

/// Lilian date (days since 1582-10-15, the Gregorian
/// reform; that day is Lilian 1).
pub fn lilian_date(date: CivilDate) -> i64 {
    date.to_days() - days_from_civil(1582, 10, 15) + 1
}

/// [`lilian_date`] refusing a forged date (proof 23).
pub fn lilian_date_checked(date: CivilDate) -> Option<i64> {
    date.is_valid().then(|| lilian_date(date))
}

pub fn date_from_lilian(lilian: i64) -> Option<CivilDate> {
    if lilian.unsigned_abs() > 3_650_000 {
        return None;
    }
    date_from_days(days_from_civil(1582, 10, 15) + lilian - 1)
}

// ---------- holiday rule engine ----------

/// How a fixed-date holiday moves when it falls on a
/// weekend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObservedShift {
    /// Observed on the date itself, weekend or not.
    None,
    /// US federal: Saturday to Friday, Sunday to Monday.
    UsFederal,
    /// Mondayised (NZ/UK style): Saturday/Sunday to Monday.
    Mondayised,
    /// Next weekday (Saturday to Monday, Sunday to Monday).
    NextWeekday,
    /// Previous weekday (Saturday to Friday, Sunday to Friday).
    PreviousWeekday,
}

/// Which Easter a movable holiday is anchored to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EasterKind {
    Western,
    Orthodox,
}

/// One holiday rule. Weekdays are 0 = Sunday .. 6 = Saturday.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HolidayRule {
    Fixed {
        month: u32,
        day: u32,
        observed: ObservedShift,
    },
    /// e.g. third Monday of January (`n` 1..=5; a 5th that
    /// does not exist yields no holiday that year).
    NthWeekday {
        month: u32,
        weekday: u32,
        n: u32,
    },
    LastWeekday {
        month: u32,
        weekday: u32,
    },
    /// Days offset from Easter Sunday (Good Friday = -2,
    /// Easter Monday = +1, Ascension = +39).
    EasterOffset {
        kind: EasterKind,
        offset_days: i64,
    },
    /// First `weekday` on or after a fixed date (e.g. the
    /// Monday on or after 1 May variants, Victoria Day is
    /// the Monday on or before 24 May — see the other form).
    WeekdayOnOrAfter {
        month: u32,
        day: u32,
        weekday: u32,
    },
    WeekdayOnOrBefore {
        month: u32,
        day: u32,
        weekday: u32,
    },
}

/// A named holiday rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HolidayDef {
    pub name: &'static str,
    pub rule: HolidayRule,
}

/// One resolved holiday in a year. `date` is the observed
/// date (after any shift); `actual` is the unshifted date.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Holiday {
    pub name: &'static str,
    pub date: CivilDate,
    pub actual: CivilDate,
    pub shifted: bool,
}

/// Longest day a month can have in some year (Feb 29
/// allowed, Feb 30 / Apr 31 structurally impossible).
fn max_month_day(month: u32) -> u32 {
    match month {
        2 => 29,
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => 0,
    }
}

fn valid_rule(rule: &HolidayRule) -> bool {
    match *rule {
        HolidayRule::Fixed { month, day, .. } => {
            (1..=12).contains(&month) && day >= 1 && day <= max_month_day(month)
        }
        // Weekday must be validated here: an unchecked
        // `u32::MAX` weekday overflowed the delta
        // arithmetic in `resolve_holiday`.
        HolidayRule::WeekdayOnOrAfter {
            month,
            day,
            weekday,
        }
        | HolidayRule::WeekdayOnOrBefore {
            month,
            day,
            weekday,
        } => (1..=12).contains(&month) && day >= 1 && day <= max_month_day(month) && weekday <= 6,
        HolidayRule::NthWeekday { month, weekday, n } => {
            (1..=12).contains(&month) && weekday <= 6 && (1..=5).contains(&n)
        }
        HolidayRule::LastWeekday { month, weekday } => (1..=12).contains(&month) && weekday <= 6,
        // unsigned_abs: `i64::MIN.abs()` panics in debug
        // and wraps past the bound in release.
        HolidayRule::EasterOffset { offset_days, .. } => offset_days.unsigned_abs() <= 366,
    }
}

fn apply_observed(date: CivilDate, shift: ObservedShift) -> CivilDate {
    let wd = date.weekday(); // 0 Sun .. 6 Sat
    let delta = match (shift, wd) {
        (ObservedShift::None, _) => 0,
        (ObservedShift::UsFederal, 6) => -1,
        (ObservedShift::UsFederal, 0) => 1,
        (ObservedShift::Mondayised, 6) => 2,
        (ObservedShift::Mondayised, 0) => 1,
        (ObservedShift::NextWeekday, 6) => 2,
        (ObservedShift::NextWeekday, 0) => 1,
        (ObservedShift::PreviousWeekday, 6) => -1,
        (ObservedShift::PreviousWeekday, 0) => -2,
        _ => 0,
    };
    date.add_days(delta).unwrap_or(date)
}

/// Resolve one rule in one year. `None` when the rule has
/// no date that year (29 February in a common year, a 5th
/// weekday that does not occur) or the year is outside the
/// supported range. Note a US-federal observed date can
/// fall in the neighbouring year (1 January on a Saturday
/// is observed 31 December); the holiday still belongs to
/// the requested year's list.
/// A holiday definition a calendar could carry: clean
/// name plus a structurally possible rule (proof 22).
fn valid_def(def: &HolidayDef) -> bool {
    !def.name.is_empty()
        && def.name.trim() == def.name
        && def.name.chars().count() <= 256
        && !def.name.chars().any(|c| c.is_control())
        && valid_rule(&def.rule)
}

pub fn resolve_holiday(def: HolidayDef, year: i64) -> Option<Holiday> {
    if !valid_def(&def) || !(-9999..=9999).contains(&year) {
        return None;
    }
    let (actual, observed) = match def.rule {
        HolidayRule::Fixed {
            month,
            day,
            observed,
        } => {
            let actual = CivilDate::new(year, month, day)?;
            (actual, apply_observed(actual, observed))
        }
        HolidayRule::NthWeekday { month, weekday, n } => {
            let first = CivilDate::new(year, month, 1)?;
            let delta = (weekday + 7 - first.weekday()) % 7;
            let date = first.add_days(delta as i64 + 7 * (n as i64 - 1))?;
            if date.month != month {
                return None;
            }
            (date, date)
        }
        HolidayRule::LastWeekday { month, weekday } => {
            let last_day = days_in_month(year, month);
            let last = CivilDate::new(year, month, last_day)?;
            let delta = (last.weekday() + 7 - weekday) % 7;
            let date = last.add_days(-(delta as i64))?;
            (date, date)
        }
        HolidayRule::EasterOffset { kind, offset_days } => {
            let easter = match kind {
                EasterKind::Western => western_easter(year)?,
                EasterKind::Orthodox => orthodox_easter(year)?,
            };
            let date = easter.add_days(offset_days)?;
            (date, date)
        }
        HolidayRule::WeekdayOnOrAfter {
            month,
            day,
            weekday,
        } => {
            let base = CivilDate::new(year, month, day)?;
            let delta = (weekday + 7 - base.weekday()) % 7;
            let date = base.add_days(delta as i64)?;
            (date, date)
        }
        HolidayRule::WeekdayOnOrBefore {
            month,
            day,
            weekday,
        } => {
            let base = CivilDate::new(year, month, day)?;
            let delta = (base.weekday() + 7 - weekday) % 7;
            let date = base.add_days(-(delta as i64))?;
            (date, date)
        }
    };
    Some(Holiday {
        name: def.name,
        date: observed,
        actual,
        shifted: observed != actual,
    })
}

/// Resolve a whole rule set for a year, sorted by observed
/// date. When two Mondayised holidays collide on the same
/// observed day (Christmas and Boxing Day both shifting
/// onto one Monday), the later one moves to the next
/// weekday not already taken — the UK substitute-day
/// convention. Rules with no date that year are skipped.
pub fn holidays_in_year(defs: &[HolidayDef], year: i64) -> Option<Vec<Holiday>> {
    if defs.len() > MAX_HOLIDAY_RULES {
        return None;
    }
    let mut out: Vec<Holiday> = Vec::new();
    for def in defs {
        if let Some(h) = resolve_holiday(*def, year) {
            out.push(h);
        }
    }
    out.sort_by_key(|h| (h.date.to_days(), h.actual.to_days()));
    // Substitute-day collision resolution for shifted
    // holidays. Unshifted dates are taken up front, so a
    // holiday shifted onto an unshifted one bumps past it
    // (previously only collisions with earlier-processed
    // holidays were seen). A bump also skips other shifted
    // holidays' original dates, which are already spoken
    // for; the first of several shifted onto one day keeps
    // it and the rest bump.
    let unshifted: Vec<i64> = out
        .iter()
        .filter(|h| !h.shifted)
        .map(|h| h.date.to_days())
        .collect();
    let shifted_originals: Vec<i64> = out
        .iter()
        .filter(|h| h.shifted)
        .map(|h| h.date.to_days())
        .collect();
    let mut taken: Vec<i64> = unshifted.clone();
    for h in out.iter_mut() {
        if h.shifted {
            let days0 = h.date.to_days();
            let wd0 = crate::time::weekday_from_days(days0);
            let duplicate = shifted_originals.iter().filter(|&&d| d == days0).count() > 1;
            let collides = unshifted.contains(&days0) || (duplicate && taken.contains(&days0));
            if collides || wd0 == 0 || wd0 == 6 {
                let mut days = days0;
                loop {
                    days += 1;
                    let wd = crate::time::weekday_from_days(days);
                    if wd != 0
                        && wd != 6
                        && !taken.contains(&days)
                        && !shifted_originals.contains(&days)
                    {
                        break;
                    }
                }
                if let Some(d) = CivilDate::from_days(days) {
                    h.date = d;
                }
            }
        }
        taken.push(h.date.to_days());
    }
    out.sort_by_key(|h| h.date.to_days());
    Some(out)
}

/// US federal holidays (the eleven statutory holidays,
/// federal observed-shift rule).
pub const US_FEDERAL_HOLIDAYS: &[HolidayDef] = &[
    HolidayDef {
        name: "New Year's Day",
        rule: HolidayRule::Fixed {
            month: 1,
            day: 1,
            observed: ObservedShift::UsFederal,
        },
    },
    HolidayDef {
        name: "Martin Luther King Jr. Day",
        rule: HolidayRule::NthWeekday {
            month: 1,
            weekday: 1,
            n: 3,
        },
    },
    HolidayDef {
        name: "Washington's Birthday",
        rule: HolidayRule::NthWeekday {
            month: 2,
            weekday: 1,
            n: 3,
        },
    },
    HolidayDef {
        name: "Memorial Day",
        rule: HolidayRule::LastWeekday {
            month: 5,
            weekday: 1,
        },
    },
    HolidayDef {
        name: "Juneteenth",
        rule: HolidayRule::Fixed {
            month: 6,
            day: 19,
            observed: ObservedShift::UsFederal,
        },
    },
    HolidayDef {
        name: "Independence Day",
        rule: HolidayRule::Fixed {
            month: 7,
            day: 4,
            observed: ObservedShift::UsFederal,
        },
    },
    HolidayDef {
        name: "Labor Day",
        rule: HolidayRule::NthWeekday {
            month: 9,
            weekday: 1,
            n: 1,
        },
    },
    HolidayDef {
        name: "Columbus Day",
        rule: HolidayRule::NthWeekday {
            month: 10,
            weekday: 1,
            n: 2,
        },
    },
    HolidayDef {
        name: "Veterans Day",
        rule: HolidayRule::Fixed {
            month: 11,
            day: 11,
            observed: ObservedShift::UsFederal,
        },
    },
    HolidayDef {
        name: "Thanksgiving",
        rule: HolidayRule::NthWeekday {
            month: 11,
            weekday: 4,
            n: 4,
        },
    },
    HolidayDef {
        name: "Christmas Day",
        rule: HolidayRule::Fixed {
            month: 12,
            day: 25,
            observed: ObservedShift::UsFederal,
        },
    },
];

/// England bank holidays (the eight regular ones;
/// one-off royal-event holidays are not modelled).
pub const ENGLAND_HOLIDAYS: &[HolidayDef] = &[
    HolidayDef {
        name: "New Year's Day",
        rule: HolidayRule::Fixed {
            month: 1,
            day: 1,
            observed: ObservedShift::Mondayised,
        },
    },
    HolidayDef {
        name: "Good Friday",
        rule: HolidayRule::EasterOffset {
            kind: EasterKind::Western,
            offset_days: -2,
        },
    },
    HolidayDef {
        name: "Easter Monday",
        rule: HolidayRule::EasterOffset {
            kind: EasterKind::Western,
            offset_days: 1,
        },
    },
    HolidayDef {
        name: "Early May bank holiday",
        rule: HolidayRule::NthWeekday {
            month: 5,
            weekday: 1,
            n: 1,
        },
    },
    HolidayDef {
        name: "Spring bank holiday",
        rule: HolidayRule::LastWeekday {
            month: 5,
            weekday: 1,
        },
    },
    HolidayDef {
        name: "Summer bank holiday",
        rule: HolidayRule::LastWeekday {
            month: 8,
            weekday: 1,
        },
    },
    HolidayDef {
        name: "Christmas Day",
        rule: HolidayRule::Fixed {
            month: 12,
            day: 25,
            observed: ObservedShift::Mondayised,
        },
    },
    HolidayDef {
        name: "Boxing Day",
        rule: HolidayRule::Fixed {
            month: 12,
            day: 26,
            observed: ObservedShift::Mondayised,
        },
    },
];

/// Look up a bundled holiday set by name: "us-federal" or
/// "england" (case-insensitive).
pub fn holiday_set(name: &str) -> Option<&'static [HolidayDef]> {
    if name.len() > 64 {
        return None;
    }
    match name.trim().to_ascii_lowercase().as_str() {
        "us-federal" | "us" | "usa" => Some(US_FEDERAL_HOLIDAYS),
        "england" | "uk" => Some(ENGLAND_HOLIDAYS),
        _ => None,
    }
}

/// Merge two calendars for a year. `union` keeps holidays
/// from either (deduplicated by observed date, first name
/// wins); otherwise keeps only dates both calendars share.
pub fn merge_holiday_calendars(
    a: &[HolidayDef],
    b: &[HolidayDef],
    year: i64,
    union: bool,
) -> Option<Vec<Holiday>> {
    let ha = holidays_in_year(a, year)?;
    let hb = holidays_in_year(b, year)?;
    let mut out: Vec<Holiday> = Vec::new();
    if union {
        for h in ha.iter().chain(hb.iter()) {
            if !out.iter().any(|o: &Holiday| o.date == h.date) {
                out.push(*h);
            }
        }
    } else {
        for h in &ha {
            if hb.iter().any(|o| o.date == h.date) {
                out.push(*h);
            }
        }
    }
    out.sort_by_key(|h| h.date.to_days());
    Some(out)
}

fn holiday_day_set(defs: &[HolidayDef], from_year: i64, to_year: i64) -> Option<Vec<i64>> {
    // Callers pad by a year each side for observed-date
    // spill, so the internal cap allows MAX_HOLIDAY_YEARS
    // of caller span plus that padding; callers enforce
    // their own span. (Previously the padding tripped the
    // cap and 199-200 year spans were refused despite the
    // documented allowance.)
    if to_year < from_year || to_year as i128 - from_year as i128 > MAX_HOLIDAY_YEARS as i128 + 2 {
        return None;
    }
    let mut days = Vec::new();
    for year in from_year..=to_year {
        for h in holidays_in_year(defs, year)? {
            days.push(h.date.to_days());
        }
    }
    days.sort_unstable();
    days.dedup();
    Some(days)
}

/// Is a date a working day (Mon–Fri and not an observed
/// holiday in the set)?
pub fn is_working_day13(date: CivilDate, defs: &[HolidayDef]) -> Option<bool> {
    if !valid_civil(date) {
        return None;
    }
    let wd = date.weekday();
    if wd == 0 || wd == 6 {
        return Some(false);
    }
    // Observed dates can spill across year boundaries.
    let days = holiday_day_set(defs, date.year - 1, date.year + 1)?;
    Some(days.binary_search(&date.to_days()).is_err())
}

/// Working days in `[from, to]` inclusive. Refused for
/// spans over [`MAX_HOLIDAY_YEARS`] years.
pub fn working_days_between13(from: CivilDate, to: CivilDate, defs: &[HolidayDef]) -> Option<i64> {
    if !valid_civil(from) || !valid_civil(to) {
        return None;
    }
    if to < from {
        return working_days_between13(to, from, defs).map(|n| -n);
    }
    if to.year - from.year > MAX_HOLIDAY_YEARS {
        return None;
    }
    let holidays = holiday_day_set(defs, from.year - 1, to.year + 1)?;
    let mut count: i64 = 0;
    let mut day = from.to_days();
    let end = to.to_days();
    while day <= end {
        let wd = crate::time::weekday_from_days(day);
        if wd != 0 && wd != 6 && holidays.binary_search(&day).is_err() {
            count += 1;
        }
        day += 1;
    }
    Some(count)
}

/// Add `n` working days to a date (negative moves back).
/// The start date itself is not counted; landing is always
/// on a working day unless `n` is 0.
pub fn add_working_days13(date: CivilDate, n: i64, defs: &[HolidayDef]) -> Option<CivilDate> {
    if !valid_civil(date) || n.unsigned_abs() > 36_500 {
        return None;
    }
    if n == 0 {
        return Some(date);
    }
    let step: i64 = if n > 0 { 1 } else { -1 };
    let mut remaining = n.unsigned_abs() as i64;
    let mut current = date;
    // Bound the walk: at most ~2 calendar days per working
    // day plus holiday slack.
    let mut guard = remaining.saturating_mul(3).saturating_add(370);
    // Hoist the holiday set out of the walk: one sorted set
    // for a five-year window around the current date,
    // rebuilt only when the walk leaves the window's
    // middle years (the outer years cover observed-date
    // spill). Previously every step rebuilt a three-year
    // set, making a long walk quadratic in rule count.
    let mut win_from = date.year - 2;
    let mut win_to = date.year + 2;
    let mut holidays = holiday_day_set(defs, win_from, win_to)?;
    while remaining > 0 {
        current = current.add_days(step)?;
        guard -= 1;
        if guard < 0 {
            return None;
        }
        if current.year < win_from + 1 || current.year > win_to - 1 {
            win_from = current.year - 2;
            win_to = current.year + 2;
            holidays = holiday_day_set(defs, win_from, win_to)?;
        }
        let wd = current.weekday();
        if wd != 0 && wd != 6 && holidays.binary_search(&current.to_days()).is_err() {
            remaining -= 1;
        }
    }
    Some(current)
}

/// The nth working day of a month (`n` 1-based; negative
/// counts from the month's end, -1 = last working day —
/// the usual payroll date).
pub fn nth_working_day_of_month(
    year: i64,
    month: u32,
    n: i64,
    defs: &[HolidayDef],
) -> Option<CivilDate> {
    if !(1..=12).contains(&month)
        || n == 0
        || n.unsigned_abs() > 31
        || !(-9999..=9999).contains(&year)
    {
        return None;
    }
    // One holiday set for the month, not one per day.
    let holidays = holiday_day_set(defs, year - 1, year + 1)?;
    let mut working: Vec<CivilDate> = Vec::new();
    for day in 1..=days_in_month(year, month) {
        let date = CivilDate::new(year, month, day)?;
        let wd = date.weekday();
        if wd != 0 && wd != 6 && holidays.binary_search(&date.to_days()).is_err() {
            working.push(date);
        }
    }
    if n > 0 {
        working.get((n - 1) as usize).copied()
    } else {
        let idx = working.len() as i64 + n;
        if idx < 0 {
            None
        } else {
            working.get(idx as usize).copied()
        }
    }
}

/// Bridge days in a year: working days sandwiched between
/// a holiday and a weekend (taking one turns the break
/// into a long weekend), each with the total break length
/// it would create.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BridgeDay {
    pub date: CivilDate,
    /// Consecutive non-working days including this one.
    pub break_length: u32,
}

pub fn bridge_days(year: i64, defs: &[HolidayDef]) -> Option<Vec<BridgeDay>> {
    if !(-9999..=9999).contains(&year) {
        return None;
    }
    let holidays = holiday_day_set(defs, year - 2, year + 2)?;
    let is_off = |day: i64| {
        let wd = crate::time::weekday_from_days(day);
        wd == 0 || wd == 6 || holidays.binary_search(&day).is_ok()
    };
    let mut out = Vec::new();
    let start = gregorian_days(year, 1, 1)?;
    let end = gregorian_days(year, 12, 31)?;
    let mut day = start;
    while day <= end {
        if !is_off(day) && is_off(day - 1) && is_off(day + 1) {
            // Count the whole break, not a silently clamped
            // 31: a holiday-dense calendar can sandwich a
            // bridge day in a two-month break. Refuse if the
            // run reaches the edge of the known holiday set.
            let mut length = 1u32;
            let mut d = day - 1;
            while is_off(d) && length < 1_000 {
                length += 1;
                d -= 1;
            }
            let mut d = day + 1;
            while is_off(d) && length < 1_000 {
                length += 1;
                d += 1;
            }
            if length >= 1_000 {
                return None;
            }
            if let Some(date) = CivilDate::from_days(day) {
                out.push(BridgeDay {
                    date,
                    break_length: length,
                });
            }
        }
        day += 1;
    }
    Some(out)
}

/// Long weekends in a year: runs of at least three
/// consecutive non-working days that include a weekday
/// holiday. A run is reported by the year it starts in,
/// at its full length even when it crosses into the next
/// year (proof 14: the 2023-12-30..2024-01-01 break was
/// clipped away by both yearly queries).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LongWeekend {
    pub start: CivilDate,
    pub end: CivilDate,
    pub length_days: u32,
}

pub fn long_weekends(year: i64, defs: &[HolidayDef]) -> Option<Vec<LongWeekend>> {
    if !(-9999..=9999).contains(&year) {
        return None;
    }
    let holidays = holiday_day_set(defs, year - 1, year + 1)?;
    let is_off = |day: i64| {
        let wd = crate::time::weekday_from_days(day);
        wd == 0 || wd == 6 || holidays.binary_search(&day).is_ok()
    };
    let start = gregorian_days(year, 1, 1)?;
    let end = gregorian_days(year, 12, 31)?;
    let mut out = Vec::new();
    let mut day = start;
    while day <= end {
        if is_off(day) {
            let run_start = day;
            // A run continuing from before the year was
            // reported (at full length) by the year it
            // started in; skip it here.
            let continuing = day == start && is_off(day - 1);
            let mut has_weekday_holiday = false;
            // The run may cross into the next year; follow
            // it to its true end, refusing if it outruns
            // the known holiday set rather than reporting
            // a clipped length.
            while is_off(day) {
                if day > end + 366 {
                    return None;
                }
                let wd = crate::time::weekday_from_days(day);
                if wd != 0 && wd != 6 && holidays.binary_search(&day).is_ok() {
                    has_weekday_holiday = true;
                }
                day += 1;
            }
            let length = (day - run_start) as u32;
            if !continuing && length >= 3 && has_weekday_holiday {
                if let (Some(s), Some(e)) = (
                    CivilDate::from_days(run_start),
                    CivilDate::from_days(day - 1),
                ) {
                    out.push(LongWeekend {
                        start: s,
                        end: e,
                        length_days: length,
                    });
                }
            }
        } else {
            day += 1;
        }
    }
    Some(out)
}

/// Next holiday on or after a date, searching occurrences
/// in the given year and the next. Nominal rule years
/// from one before to two after are resolved, because an
/// occurrence can spill across a year boundary in either
/// direction: Easter + 366 days from last year's Easter
/// lands in this year (and was missed when only this and
/// next nominal year were searched, returning the
/// following year's occurrence instead), while Easter
/// − 366 days from the nominal year after next lands in
/// next year. Occurrences are still only accepted
/// through the end of next year, preserving the search
/// horizon for sparse rules (a 29 February rule whose
/// next occurrence is further out still reads `None`).
pub fn next_holiday(from: CivilDate, defs: &[HolidayDef]) -> Option<(Holiday, i64)> {
    if !valid_civil(from) {
        return None;
    }
    let mut best: Option<Holiday> = None;
    for year in from.year - 1..=from.year + 2 {
        for h in holidays_in_year(defs, year)? {
            if h.date >= from && h.date.year <= from.year + 1 {
                if best.map(|b| h.date < b.date).unwrap_or(true) {
                    best = Some(h);
                }
            }
        }
    }
    let h = best?;
    Some((h, from.days_until(h.date)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(y: i64, m: u32, d: u32) -> CivilDate {
        CivilDate::new(y, m, d).unwrap()
    }

    // ----- synchronisation -----

    #[test]
    fn ntp_offset_and_delay() {
        // Server 5 s ahead, 100 ms each way, 10 ms processing.
        let est = ntp_estimate(NtpSample {
            t1: 100.0,
            t2: 105.1,
            t3: 105.11,
            t4: 100.21,
        })
        .unwrap();
        assert!((est.offset_secs - 5.0).abs() < 1e-9);
        assert!((est.delay_secs - 0.2).abs() < 1e-9);
        assert!((est.max_error_secs - 0.1).abs() < 1e-9);
        // Impossible samples refused.
        assert!(ntp_estimate(NtpSample {
            t1: 0.0,
            t2: 1.0,
            t3: 0.5,
            t4: 2.0
        })
        .is_none());
        assert!(ntp_estimate(NtpSample {
            t1: 2.0,
            t2: 1.0,
            t3: 1.0,
            t4: 1.0
        })
        .is_none());
        assert!(ntp_estimate(NtpSample {
            t1: f64::NAN,
            t2: 1.0,
            t3: 1.0,
            t4: 2.0
        })
        .is_none());
        // Negative delay (t4-t1 < t3-t2) refused.
        assert!(ntp_estimate(NtpSample {
            t1: 0.0,
            t2: 0.0,
            t3: 10.0,
            t4: 1.0
        })
        .is_none());
    }

    #[test]
    fn cristian_and_berkeley() {
        let c = cristian_estimate(1000.0, 0.2, 0.02).unwrap();
        assert!((c.server_time_at_receipt - 1000.1).abs() < 1e-9);
        assert!((c.max_error_secs - 0.08).abs() < 1e-9);
        assert!(cristian_estimate(0.0, 0.1, 0.2).is_none());

        let b = berkeley_average(&[100.0, 100.2, 99.8, 500.0], 1.0).unwrap();
        assert_eq!(b.excluded, vec![3]);
        assert!((b.average - 100.0).abs() < 1e-9);
        assert_eq!(b.corrections.len(), 3);
        assert!(berkeley_average(&[], 1.0).is_none());
        assert!(berkeley_average(&[f64::INFINITY], 1.0).is_none());
    }

    #[test]
    fn marzullo_finds_falseticker() {
        let peers = [
            PeerInterval {
                offset_secs: 10.0,
                dispersion_secs: 1.0,
            },
            PeerInterval {
                offset_secs: 11.0,
                dispersion_secs: 1.0,
            },
            PeerInterval {
                offset_secs: 20.0,
                dispersion_secs: 1.0,
            },
        ];
        let r = marzullo_intersection(&peers).unwrap();
        assert_eq!(r.agreeing, vec![0, 1]);
        assert_eq!(r.falsetickers, vec![2]);
        assert!((r.low_secs - 10.0).abs() < 1e-9);
        assert!((r.high_secs - 11.0).abs() < 1e-9);
        assert!((r.estimate_secs - 10.5).abs() < 1e-9);
        assert!(marzullo_intersection(&[]).is_none());
        assert!(marzullo_intersection(&[PeerInterval {
            offset_secs: 0.0,
            dispersion_secs: -1.0
        }])
        .is_none());
    }

    #[test]
    fn clock_filter_selects_min_delay_and_ages() {
        let mut f = ClockFilter::new(15.0).unwrap();
        assert!(f.is_empty());
        assert!(f.select(0.0).is_none());
        assert!(f.push(0.50, 0.20, 0.001, 0.0));
        assert!(f.push(0.51, 0.05, 0.001, 64.0));
        assert!(f.push(0.49, 0.30, 0.001, 128.0));
        assert!(!f.push(f64::NAN, 0.1, 0.0, 0.0));
        let sel = f.select(128.0).unwrap();
        assert!((sel.offset_secs - 0.51).abs() < 1e-9);
        // Dispersion grew by 64 s * 15 ppm.
        assert!((sel.dispersion_secs - (0.001 + 64.0 * 15e-6)).abs() < 1e-12);
        assert!(sel.jitter_secs > 0.0);
        // Register caps at 8.
        for i in 0..20 {
            assert!(f.push(0.5, 0.1, 0.0, 200.0 + i as f64));
        }
        assert_eq!(f.len(), 8);
    }

    #[test]
    fn allan_deviation_white_phase_slope() {
        // Deterministic pseudo-noise phase series.
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut phase = Vec::new();
        for _ in 0..4096 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            phase.push((state % 2000) as f64 / 1.0e6 - 0.001);
        }
        let points = allan_deviation(&phase, 1.0).unwrap();
        assert!(points.len() >= 6);
        assert_eq!(points[0].tau_secs, 1.0);
        // White phase noise: deviation falls with tau.
        assert!(points[points.len() - 1].deviation < points[0].deviation);
        assert_eq!(classify_allan_slope(&points), ClockNoise::WhitePhase);
        assert!(allan_deviation(&[0.0; 8], 1.0).is_none());
        assert!(allan_deviation(&phase, 0.0).is_none());
        assert_eq!(classify_allan_slope(&[]), ClockNoise::Indeterminate);
    }

    #[test]
    fn kalman_clock_tracks_drift() {
        let clock = KalmanClock::new(0.0, 0.0, 1e-12, 1e-16).unwrap();
        // True offset 0.1 s drifting +2 ppm, measured every
        // 64 s with 1 ms noise variance.
        let updates: Vec<(f64, f64, f64)> = (1..=200)
            .map(|i| {
                let t = i as f64 * 64.0;
                (64.0, 0.1 + 2.0e-6 * t, 1.0e-6)
            })
            .collect();
        let done = kalman_clock_run(clock, &updates).unwrap();
        let truth = 0.1 + 2.0e-6 * 200.0 * 64.0;
        assert!(
            (done.offset_secs - truth).abs() < 0.005,
            "{}",
            done.offset_secs
        );
        assert!((done.drift - 2.0e-6).abs() < 1.0e-6, "{}", done.drift);
        assert!(done.offset_sigma() < 0.01);
        assert!(kalman_clock_run(clock, &[(64.0, f64::NAN, 1e-6)]).is_none());
    }

    #[test]
    fn steering_plan_thresholds() {
        assert_eq!(
            steering_plan(0.0, 500.0, 0.128, 1000.0),
            Some(SteeringPlan::Settled)
        );
        match steering_plan(0.05, 500.0, 0.128, 1000.0) {
            Some(SteeringPlan::Slew {
                rate_ppm,
                duration_secs,
            }) => {
                assert_eq!(rate_ppm, 500.0);
                assert!((duration_secs - 100.0).abs() < 1e-9);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            steering_plan(-5.0, 500.0, 0.128, 1000.0),
            Some(SteeringPlan::Step { .. })
        ));
        assert!(matches!(
            steering_plan(5000.0, 500.0, 0.128, 1000.0),
            Some(SteeringPlan::Panic { .. })
        ));
        assert!(steering_plan(f64::NAN, 500.0, 0.128, 1000.0).is_none());
    }

    // ----- alarm simulation -----

    fn sim_alarm(id: u32, fire: i64) -> SimAlarm {
        SimAlarm {
            id,
            fire_unix: fire,
            ring_secs: 60,
            snooze_secs: 300,
            max_snoozes: 3,
            planned_snoozes: 0,
            priority: 0,
            repeat_every_secs: 0,
            max_fires: 1,
        }
    }

    #[test]
    fn simulation_speaker_contention_queues() {
        let alarms = [sim_alarm(1, 1000), sim_alarm(2, 1000)];
        let report = simulate_alarms(&alarms, &[], SimPolicy::default(), 10_000).unwrap();
        assert_eq!(report.rings, 2);
        assert_eq!(report.dismissals, 2);
        // Second alarm waits for the 60 s ring.
        assert_eq!(report.max_lateness_secs, 60);
        assert_eq!(report.speaker_busy_secs, 120);
        // Priority decides who rings first.
        let mut hi = sim_alarm(3, 1000);
        hi.priority = 10;
        let alarms = [sim_alarm(1, 1000), sim_alarm(2, 1030), hi];
        // hi and 1 both at 1000: insertion order, then 2
        // queues behind... 2 fires during first ring.
        let report = simulate_alarms(&alarms, &[], SimPolicy::default(), 10_000).unwrap();
        assert_eq!(report.rings, 3);
    }

    #[test]
    fn simulation_coalesce_and_snooze() {
        let mut a = sim_alarm(1, 1000);
        a.planned_snoozes = 2;
        let b = sim_alarm(2, 1030);
        let policy = SimPolicy {
            max_concurrent_rings: 1,
            coalesce_window_secs: 60,
            miss_grace_secs: 900,
        };
        let report = simulate_alarms(&[a, b], &[], policy, 100_000).unwrap();
        assert_eq!(report.coalesced, 1);
        assert_eq!(report.snoozes, 2);
        // Alarm 1 rings 3 times (initial + 2 snoozes).
        assert_eq!(report.rings, 3);
        assert_eq!(report.dismissals, 2);
    }

    #[test]
    fn simulation_doze_defer_and_miss() {
        let alarms = [sim_alarm(1, 1000), sim_alarm(2, 5000)];
        let doze = [
            DozeWindow {
                start_unix: 900,
                end_unix: 1600,
            },
            DozeWindow {
                start_unix: 4000,
                end_unix: 9000,
            },
        ];
        let report = simulate_alarms(&alarms, &doze, SimPolicy::default(), 100_000).unwrap();
        assert_eq!(report.deferred, 1);
        assert_eq!(report.missed, 1);
        assert_eq!(report.rings, 1);
        assert_eq!(report.max_lateness_secs, 600);
    }

    #[test]
    fn simulation_repeats_and_validation() {
        let mut a = sim_alarm(1, 0);
        a.repeat_every_secs = 3600;
        a.max_fires = 4;
        let report = simulate_alarms(&[a], &[], SimPolicy::default(), 100_000).unwrap();
        assert_eq!(report.rings, 4);
        assert_eq!(report.dismissals, 4);
        let mut bad = sim_alarm(2, 0);
        bad.ring_secs = 0;
        assert!(simulate_alarms(&[bad], &[], SimPolicy::default(), 10).is_none());
        assert!(simulate_alarms(
            &[sim_alarm(1, 0)],
            &[DozeWindow {
                start_unix: 10,
                end_unix: 10
            }],
            SimPolicy::default(),
            100
        )
        .is_none());
    }

    #[test]
    fn monte_carlo_snooze_deterministic() {
        let r1 = snooze_monte_carlo(42, 10_000, 9.0, 0.5, 5, 2.0, 15.0).unwrap();
        let r2 = snooze_monte_carlo(42, 10_000, 9.0, 0.5, 5, 2.0, 15.0).unwrap();
        assert_eq!(r1, r2);
        // Geometric with p=0.5 capped at 5: mean snoozes ~0.97.
        assert!((r1.mean_snoozes - 0.97).abs() < 0.05, "{}", r1.mean_snoozes);
        assert!(r1.p90_lateness_min > r1.median_lateness_min);
        assert!(r1.prob_late > 0.0 && r1.prob_late < 1.0);
        // Always wakes first ring: no snoozes.
        let r = snooze_monte_carlo(7, 1000, 9.0, 1.0, 5, 0.0, 15.0).unwrap();
        assert_eq!(r.mean_snoozes, 0.0);
        assert_eq!(r.max_lateness_min, 0.0);
        assert!(snooze_monte_carlo(0, 100, 9.0, 0.5, 5, 2.0, 15.0).is_none());
        assert!(snooze_monte_carlo(1, 0, 9.0, 0.5, 5, 2.0, 15.0).is_none());
    }

    #[test]
    fn periodic_feasibility_rm_and_edf() {
        let tasks = [
            PeriodicTask {
                period_ms: 10,
                wcet_ms: 3,
                deadline_ms: 10,
            },
            PeriodicTask {
                period_ms: 20,
                wcet_ms: 5,
                deadline_ms: 20,
            },
        ];
        let f = periodic_feasibility(&tasks).unwrap();
        assert!((f.utilization - 0.55).abs() < 1e-9);
        assert!(f.rm_bound_passes);
        assert!(f.rm_schedulable);
        assert!(f.edf_schedulable);
        assert_eq!(f.response_times_ms, vec![Some(3), Some(8)]);
        // Overloaded set fails everything.
        let tasks = [
            PeriodicTask {
                period_ms: 10,
                wcet_ms: 8,
                deadline_ms: 10,
            },
            PeriodicTask {
                period_ms: 10,
                wcet_ms: 8,
                deadline_ms: 10,
            },
        ];
        let f = periodic_feasibility(&tasks).unwrap();
        assert!(!f.rm_schedulable);
        assert!(!f.edf_schedulable);
        assert!(periodic_feasibility(&[]).is_none());
    }

    // ----- equatorial astronomy -----

    #[test]
    fn alt_az_polaris_and_transit() {
        let polaris = bright_star("polaris").unwrap();
        let eq = Equatorial::new(polaris.ra_deg, polaris.dec_deg).unwrap();
        // Polaris altitude stays near the latitude all day.
        for hour in 0..24 {
            let h = equatorial_to_horizontal(eq, 51.5, 0.0, 1_767_225_600 + hour * 3600).unwrap();
            assert!(
                (h.altitude_deg - 51.5).abs() < 1.0,
                "{} {h:?}",
                h.altitude_deg
            );
        }
        // Object with dec == lat transits through the zenith.
        let eq = Equatorial::new(100.0, 40.0).unwrap();
        let h = horizontal_from_hour_angle(eq, 40.0, 0.0);
        assert!((h.altitude_deg - 90.0).abs() < 1e-6);
        // Rising in the east: azimuth near 90 at HA -90, dec 0.
        let eq = Equatorial::new(0.0, 0.0).unwrap();
        let h = horizontal_from_hour_angle(eq, 0.0, -90.0);
        assert!((h.altitude_deg).abs() < 1e-6);
        assert!((h.azimuth_deg - 90.0).abs() < 1e-6);
        let h = horizontal_from_hour_angle(eq, 0.0, 90.0);
        assert!((h.azimuth_deg - 270.0).abs() < 1e-6);
    }

    #[test]
    fn alt_az_round_trip() {
        let eq = Equatorial::from_hms_dms(18, 36, 56.0, 38, 47, 1.0).unwrap();
        assert!((eq.ra_deg - 279.233).abs() < 0.01);
        assert!((eq.dec_deg - 38.784).abs() < 0.01);
        let now = 1_767_225_600;
        let h = equatorial_to_horizontal(eq, 51.5, -0.12, now).unwrap();
        let back =
            horizontal_to_equatorial(h.altitude_deg, h.azimuth_deg, 51.5, -0.12, now).unwrap();
        assert!(angular_separation_deg(eq, back) < 1e-6);
        assert!(Equatorial::new(0.0, 91.0).is_none());
        assert!(equatorial_to_horizontal(eq, 91.0, 0.0, now).is_none());
    }

    #[test]
    fn rise_set_classification() {
        // Dec +80 at lat 51.5: circumpolar.
        assert!(matches!(
            rise_set(80.0, 51.5, -0.583),
            Some(RiseSet::Circumpolar { .. })
        ));
        // Dec -80: never rises.
        assert!(matches!(
            rise_set(-80.0, 51.5, -0.583),
            Some(RiseSet::NeverRises { .. })
        ));
        // Equatorial object: ~12 h above horizon.
        match rise_set(0.0, 51.5, 0.0) {
            Some(RiseSet::RisesAndSets {
                hours_above,
                transit_altitude_deg,
                ..
            }) => {
                assert!((hours_above - 11.97).abs() < 0.05, "{hours_above}");
                assert!((transit_altitude_deg - 38.5).abs() < 1e-9);
            }
            other => panic!("{other:?}"),
        }
        // Southern hemisphere mirror.
        assert!(matches!(
            rise_set(-80.0, -51.5, -0.583),
            Some(RiseSet::Circumpolar { .. })
        ));
    }

    #[test]
    fn transit_times_ordered() {
        // Altair (Vega is circumpolar from London).
        let eq = Equatorial::new(297.696, 8.868).unwrap();
        let t = transit_times(eq, 51.5, 0.0, 1_767_225_600, -0.583).unwrap();
        assert!(t.transit_unix >= 1_767_225_600);
        assert!(t.transit_unix < 1_767_225_600 + 86_400);
        assert!(t.rise_unix.unwrap() < t.transit_unix);
        assert!(t.set_unix.unwrap() > t.transit_unix);
    }

    #[test]
    fn separation_refraction_airmass() {
        let vega = Equatorial::new(279.235, 38.784).unwrap();
        let altair = Equatorial::new(297.696, 8.868).unwrap();
        let sep = angular_separation_deg(vega, altair);
        assert!((sep - 34.2).abs() < 0.5, "{sep}");
        assert!(angular_separation_deg(vega, vega).abs() < 1e-9);
        let antipode = Equatorial::new(99.235, -38.784).unwrap();
        assert!((angular_separation_deg(vega, antipode) - 180.0).abs() < 1e-6);
        // Refraction at horizon ~34 arcmin, tiny at zenith.
        assert!((refraction_arcmin(0.0).unwrap() - 34.0).abs() < 2.0);
        assert!(refraction_arcmin(90.0).unwrap().abs() < 0.1);
        assert!((airmass(90.0).unwrap() - 1.0).abs() < 0.001);
        assert!((airmass(30.0).unwrap() - 2.0).abs() < 0.02);
        assert!(airmass(0.0).is_none());
        assert!(extinction_mag(30.0, 0.2).unwrap() > 0.39);
    }

    #[test]
    fn coordinate_system_conversions() {
        // Galactic centre direction maps near l=0, b=0.
        let gc = Equatorial::new(266.405, -28.936).unwrap();
        let gal = equatorial_to_galactic(gc);
        assert!(gal.l_deg < 1.0 || gal.l_deg > 359.0, "{gal:?}");
        assert!(gal.b_deg.abs() < 1.0, "{gal:?}");
        let back = galactic_to_equatorial(gal).unwrap();
        assert!(angular_separation_deg(gc, back) < 1e-6);
        // Ecliptic: summer solstice point lon 90, lat 0.
        let now = 946_728_000; // J2000
        let eq = ecliptic_to_equatorial(90.0, 0.0, now).unwrap();
        assert!((eq.ra_deg - 90.0).abs() < 0.01);
        assert!((eq.dec_deg - 23.44).abs() < 0.01);
        let (lon, lat) = equatorial_to_ecliptic(eq, now).unwrap();
        assert!((lon - 90.0).abs() < 1e-6);
        assert!(lat.abs() < 1e-6);
        assert!((mean_obliquity_deg(now).unwrap() - 23.4393).abs() < 0.001);
    }

    #[test]
    fn precession_moves_ra_forward() {
        let vega = Equatorial::new(279.235, 38.784).unwrap();
        // 50 years after J2000: RA grows by roughly 0.6 deg.
        let later = precess_from_j2000(vega, 946_728_000 + 50 * 365 * 86_400).unwrap();
        assert!(later.ra_deg > vega.ra_deg + 0.3, "{later:?}");
        assert!(later.ra_deg < vega.ra_deg + 1.0, "{later:?}");
        let at_epoch = precess_from_j2000(vega, 946_728_000).unwrap();
        assert!(angular_separation_deg(vega, at_epoch) < 0.01);
    }

    #[test]
    fn visible_stars_winter_midnight() {
        // 2026-01-01 00:00 UTC, London: Sirius near transit.
        let stars = visible_stars(51.5, 0.0, 1_767_225_600, 0.0, 0.2).unwrap();
        assert!(stars.iter().any(|s| s.star.name == "Sirius"), "{stars:?}");
        assert!(stars.iter().all(|s| s.altitude_deg >= 0.0));
        // Sorted by apparent magnitude.
        for w in stars.windows(2) {
            assert!(
                w[0].apparent_magnitude.unwrap_or(99.0) <= w[1].apparent_magnitude.unwrap_or(99.0)
            );
        }
        assert!(bright_star("Vulcan").is_none());
        assert!(visible_stars(91.0, 0.0, 1_767_225_600, 0.0, 0.2).is_none());
    }

    // ----- calendars -----

    #[test]
    fn french_republican_epoch_and_thermidor() {
        let fr = french_republican_from_gregorian(date(1792, 9, 22)).unwrap();
        assert_eq!((fr.year, fr.month, fr.day), (1, 1, 1));
        assert_eq!(fr.month_name(), Some("Vendémiaire"));
        // 9 Thermidor Year II.
        let fr = french_republican_from_gregorian(date(1794, 7, 27)).unwrap();
        assert_eq!((fr.year, fr.month, fr.day), (2, 11, 9));
        assert_eq!(fr.month_name(), Some("Thermidor"));
        assert!(french_republican_leap(3));
        assert!(!french_republican_leap(4));
        // Round trips, including complementary days.
        for d in [
            date(1792, 9, 22),
            date(1793, 9, 21),
            date(1800, 1, 1),
            date(2026, 12, 18),
            date(2100, 6, 15),
        ] {
            let fr = french_republican_from_gregorian(d).unwrap();
            assert_eq!(
                gregorian_from_french_republican(fr),
                Some(d),
                "{d:?} {fr:?}"
            );
        }
        assert!(french_republican_from_gregorian(date(1792, 9, 21)).is_none());
        // 6th complementary day only in leap years.
        assert!(gregorian_from_french_republican(FrenchRepublicanDate {
            year: 1,
            month: 13,
            day: 6
        })
        .is_none());
        assert!(gregorian_from_french_republican(FrenchRepublicanDate {
            year: 3,
            month: 13,
            day: 6
        })
        .is_some());
    }

    #[test]
    fn discordian_dates() {
        let dd = discordian_from_gregorian(date(2024, 1, 1));
        assert_eq!((dd.yold, dd.season, dd.day), (3190, 1, 1));
        let dd = discordian_from_gregorian(date(2024, 2, 29));
        assert!(dd.is_st_tibs_day);
        let dd = discordian_from_gregorian(date(2024, 3, 1));
        assert_eq!((dd.season, dd.day), (1, 60));
        let dd = discordian_from_gregorian(date(2023, 12, 31));
        assert_eq!((dd.season, dd.day), (5, 73));
        assert_eq!(dd.season_name(), Some("The Aftermath"));
        for d in [
            date(2024, 2, 28),
            date(2024, 2, 29),
            date(2025, 7, 4),
            date(1999, 12, 31),
        ] {
            assert_eq!(
                gregorian_from_discordian(discordian_from_gregorian(d)),
                Some(d)
            );
        }
    }

    #[test]
    fn saka_dates() {
        // Chaitra 1, 1946 Saka = 21 Mar 2024 (leap year).
        let s = saka_from_gregorian(date(2024, 3, 21)).unwrap();
        assert_eq!((s.year, s.month, s.day), (1946, 1, 1));
        // Chaitra 1, 1945 = 22 Mar 2023.
        let s = saka_from_gregorian(date(2023, 3, 22)).unwrap();
        assert_eq!((s.year, s.month, s.day), (1945, 1, 1));
        // 1 Jan 2024 = 11 Pausa 1945.
        let s = saka_from_gregorian(date(2024, 1, 1)).unwrap();
        assert_eq!((s.year, s.month, s.day), (1945, 10, 11));
        assert_eq!(s.month_name(), Some("Pausa"));
        for d in [
            date(2024, 2, 29),
            date(2025, 12, 31),
            date(1950, 1, 26),
            date(2026, 8, 15),
        ] {
            assert_eq!(
                gregorian_from_saka(saka_from_gregorian(d).unwrap()),
                Some(d)
            );
        }
    }

    #[test]
    fn bengali_dates() {
        let b = bengali_from_gregorian(date(2024, 4, 14)).unwrap();
        assert_eq!((b.year, b.month, b.day), (1431, 1, 1));
        assert_eq!(b.month_name(), Some("Boishakh"));
        let b = bengali_from_gregorian(date(2024, 1, 1)).unwrap();
        assert_eq!((b.year, b.month, b.day), (1430, 9, 17));
        for d in [
            date(2024, 2, 29),
            date(2023, 4, 13),
            date(2026, 12, 18),
            date(2000, 4, 14),
        ] {
            assert_eq!(
                gregorian_from_bengali(bengali_from_gregorian(d).unwrap()),
                Some(d),
                "{d:?}"
            );
        }
    }

    #[test]
    fn era_years_and_mars() {
        let e = era_years13(date(2026, 12, 18)).unwrap();
        assert_eq!(e.buddhist_era, 2569);
        assert_eq!(e.minguo, 115);
        assert_eq!(e.holocene, 12026);
        assert_eq!(e.yold, 3192);
        assert_eq!(e.anno_mundi, 7535);
        let e = era_years13(date(2026, 1, 15)).unwrap();
        assert_eq!(e.anno_mundi, 7534);

        // MSD at J2000 (2000-01-01 12:00 UTC) ~ 44791.62.
        let m = mars_time(946_728_000).unwrap();
        assert!((m.sol_date - 44_791.62).abs() < 0.05, "{}", m.sol_date);
        assert!(m.mtc_hour < 24 && m.mtc_minute < 60);
        assert!((earth_days_to_sols(1.0).unwrap() - 0.9732).abs() < 0.001);
        let sols = earth_days_to_sols(687.0).unwrap();
        assert!((sols_to_earth_days(sols).unwrap() - 687.0).abs() < 1e-9);

        assert_eq!(rata_die(date(1, 1, 1)), 1);
        assert_eq!(
            date_from_rata_die(rata_die(date(2026, 12, 18))),
            Some(date(2026, 12, 18))
        );
        assert_eq!(lilian_date(date(1582, 10, 15)), 1);
        assert_eq!(
            date_from_lilian(lilian_date(date(2026, 12, 18))),
            Some(date(2026, 12, 18))
        );
    }

    // ----- holidays -----

    #[test]
    fn us_federal_2026() {
        let holidays = holidays_in_year(US_FEDERAL_HOLIDAYS, 2026).unwrap();
        assert_eq!(holidays.len(), 11);
        let by_name = |name: &str| holidays.iter().find(|h| h.name == name).unwrap().date;
        assert_eq!(by_name("Martin Luther King Jr. Day"), date(2026, 1, 19));
        assert_eq!(by_name("Memorial Day"), date(2026, 5, 25));
        assert_eq!(by_name("Thanksgiving"), date(2026, 11, 26));
        assert_eq!(by_name("Christmas Day"), date(2026, 12, 25));
        // 4 July 2026 is a Saturday: observed Friday 3 July.
        let july4 = holidays
            .iter()
            .find(|h| h.name == "Independence Day")
            .unwrap();
        assert_eq!(july4.date, date(2026, 7, 3));
        assert_eq!(july4.actual, date(2026, 7, 4));
        assert!(july4.shifted);
        // Sorted by observed date.
        for w in holidays.windows(2) {
            assert!(w[0].date <= w[1].date);
        }
    }

    #[test]
    fn england_substitute_days_2021() {
        // Christmas 2021 Sat, Boxing Day Sun: observed
        // Monday 27 and Tuesday 28 December.
        let holidays = holidays_in_year(ENGLAND_HOLIDAYS, 2021).unwrap();
        assert_eq!(holidays.len(), 8);
        let by_name = |name: &str| holidays.iter().find(|h| h.name == name).unwrap().date;
        assert_eq!(by_name("Christmas Day"), date(2021, 12, 27));
        assert_eq!(by_name("Boxing Day"), date(2021, 12, 28));
        // Good Friday 2026 = 3 April (Easter 5 April).
        let holidays = holidays_in_year(ENGLAND_HOLIDAYS, 2026).unwrap();
        let by_name = |name: &str| holidays.iter().find(|h| h.name == name).unwrap().date;
        assert_eq!(by_name("Good Friday"), date(2026, 4, 3));
        assert_eq!(by_name("Easter Monday"), date(2026, 4, 6));
        assert!(holiday_set("england").is_some());
        assert!(holiday_set("US-Federal").is_some());
        assert!(holiday_set("atlantis").is_none());
    }

    #[test]
    fn holiday_merge_and_next() {
        let union =
            merge_holiday_calendars(US_FEDERAL_HOLIDAYS, ENGLAND_HOLIDAYS, 2026, true).unwrap();
        // New Year, Memorial Day/spring bank holiday (both
        // 25 May 2026), and Christmas coincide: 11 + 8 - 3.
        assert_eq!(union.len(), 16);
        let inter =
            merge_holiday_calendars(US_FEDERAL_HOLIDAYS, ENGLAND_HOLIDAYS, 2026, false).unwrap();
        assert_eq!(inter.len(), 3);
        let (next, days) = next_holiday(date(2026, 12, 20), US_FEDERAL_HOLIDAYS).unwrap();
        assert_eq!(next.name, "Christmas Day");
        assert_eq!(days, 5);
    }

    #[test]
    fn working_day_arithmetic() {
        // Mon 21 Dec 2026 .. Fri 25 Dec: Christmas Friday is
        // a holiday, so 4 working days.
        assert_eq!(
            working_days_between13(date(2026, 12, 21), date(2026, 12, 25), US_FEDERAL_HOLIDAYS),
            Some(4)
        );
        assert_eq!(
            is_working_day13(date(2026, 12, 25), US_FEDERAL_HOLIDAYS),
            Some(false)
        );
        assert_eq!(
            is_working_day13(date(2026, 12, 24), US_FEDERAL_HOLIDAYS),
            Some(true)
        );
        assert_eq!(
            is_working_day13(date(2026, 12, 26), US_FEDERAL_HOLIDAYS),
            Some(false)
        );
        // Adding working days skips weekend + holiday.
        assert_eq!(
            add_working_days13(date(2026, 12, 23), 2, US_FEDERAL_HOLIDAYS),
            Some(date(2026, 12, 28))
        );
        assert_eq!(
            add_working_days13(date(2026, 12, 28), -2, US_FEDERAL_HOLIDAYS),
            Some(date(2026, 12, 23))
        );
        // Last working day of Dec 2026 (31st is a Thursday).
        assert_eq!(
            nth_working_day_of_month(2026, 12, -1, US_FEDERAL_HOLIDAYS),
            Some(date(2026, 12, 31))
        );
        assert_eq!(
            nth_working_day_of_month(2026, 12, 1, US_FEDERAL_HOLIDAYS),
            Some(date(2026, 12, 1))
        );
    }

    #[test]
    fn bridge_days_and_long_weekends() {
        // Christmas 2025 is Thursday; Friday 26th is a
        // bridge day in the US set, making a 4-day break.
        let bridges = bridge_days(2025, US_FEDERAL_HOLIDAYS).unwrap();
        let dec26 = bridges.iter().find(|b| b.date == date(2025, 12, 26));
        assert!(dec26.is_some(), "{bridges:?}");
        assert_eq!(dec26.unwrap().break_length, 4);
        // Thanksgiving 2026: Thu holiday + weekend = 4 days
        // (Friday is a working day, so the run is Thu alone
        // plus Sat-Sun; the long run needs the holiday
        // adjacent to the weekend).
        let weekends = long_weekends(2026, US_FEDERAL_HOLIDAYS).unwrap();
        assert!(
            weekends
                .iter()
                .any(|w| w.start == date(2026, 7, 3) && w.length_days == 3),
            "{weekends:?}"
        );
        assert!(
            weekends
                .iter()
                .any(|w| w.start == date(2026, 9, 5) && w.length_days == 3),
            "{weekends:?}"
        );
    }

    // ----- Glint Leap-13 cross-review regressions -----

    #[test]
    fn glint_rule_weekday_and_offset_extremes() {
        // Weekday u32::MAX in the on-or-after/before rules
        // overflowed the delta arithmetic; now refused.
        for rule in [
            HolidayRule::WeekdayOnOrAfter {
                month: 5,
                day: 1,
                weekday: u32::MAX,
            },
            HolidayRule::WeekdayOnOrBefore {
                month: 5,
                day: 24,
                weekday: u32::MAX,
            },
            HolidayRule::WeekdayOnOrAfter {
                month: 5,
                day: 1,
                weekday: 7,
            },
            HolidayRule::EasterOffset {
                kind: EasterKind::Western,
                offset_days: i64::MIN,
            },
        ] {
            let def = HolidayDef { name: "Bad", rule };
            assert!(resolve_holiday(def, 2026).is_none(), "{rule:?}");
            assert_eq!(holidays_in_year(&[def], 2026).unwrap().len(), 0);
        }
        // i64::MIN must be refused, not panic in abs() or
        // wrap past the bound in release.
        assert!(date_from_rata_die(i64::MIN).is_none());
        assert!(date_from_rata_die(i64::MAX).is_none());
        assert!(date_from_lilian(i64::MIN).is_none());
        assert!(date_from_lilian(i64::MAX).is_none());
    }

    #[test]
    fn glint_french_extremes() {
        assert!(french_republican_leap(i64::MAX));
        assert!(!french_republican_leap(i64::MIN));
        let forged = FrenchRepublicanDate {
            year: 1,
            month: 1,
            day: 0,
        };
        assert_eq!(forged.decade_day(), 0);
        let forged = FrenchRepublicanDate {
            year: 1,
            month: 13,
            day: 0,
        };
        assert_eq!(forged.decade_day(), 0);
    }

    #[test]
    fn glint_forged_civil_date_refused() {
        for forged in [
            CivilDate {
                year: i64::MAX,
                month: 1,
                day: 1,
            },
            CivilDate {
                year: i64::MIN,
                month: 1,
                day: 1,
            },
            CivilDate {
                year: 2026,
                month: 13,
                day: 1,
            },
            CivilDate {
                year: 2026,
                month: 2,
                day: 30,
            },
            CivilDate {
                year: 2026,
                month: 1,
                day: 0,
            },
        ] {
            assert!(is_working_day13(forged, US_FEDERAL_HOLIDAYS).is_none());
            assert!(next_holiday(forged, US_FEDERAL_HOLIDAYS).is_none());
            assert!(
                working_days_between13(forged, date(2026, 1, 1), US_FEDERAL_HOLIDAYS).is_none()
            );
            assert!(
                working_days_between13(date(2026, 1, 1), forged, US_FEDERAL_HOLIDAYS).is_none()
            );
            assert!(add_working_days13(forged, 1, US_FEDERAL_HOLIDAYS).is_none());
            assert!(era_years13(forged).is_none());
            assert!(saka_from_gregorian(forged).is_none());
            assert!(bengali_from_gregorian(forged).is_none());
            assert!(french_republican_from_gregorian(forged).is_none());
            let dd = discordian_from_gregorian(forged);
            assert_eq!((dd.season, dd.day, dd.is_st_tibs_day), (0, 0, false));
        }
        assert!(bridge_days(i64::MAX, US_FEDERAL_HOLIDAYS).is_none());
        assert!(bridge_days(i64::MIN, US_FEDERAL_HOLIDAYS).is_none());
        assert!(long_weekends(i64::MAX, US_FEDERAL_HOLIDAYS).is_none());
        assert!(long_weekends(i64::MIN, US_FEDERAL_HOLIDAYS).is_none());
        assert!(nth_working_day_of_month(i64::MAX, 1, 1, US_FEDERAL_HOLIDAYS).is_none());
    }

    #[test]
    fn glint_working_days_full_span_and_long_walk() {
        // 199- and 200-year spans are within the documented
        // allowance; the padded holiday set must not refuse
        // them. 201 years is over.
        assert!(
            working_days_between13(date(2000, 1, 1), date(2199, 12, 31), US_FEDERAL_HOLIDAYS)
                .is_some()
        );
        assert!(
            working_days_between13(date(2000, 1, 1), date(2200, 1, 1), US_FEDERAL_HOLIDAYS)
                .is_some()
        );
        assert!(
            working_days_between13(date(2000, 1, 1), date(2201, 1, 1), US_FEDERAL_HOLIDAYS)
                .is_none()
        );
        // Long walk with the hoisted holiday window:
        // 20,000 working days forward and back round-trips,
        // and the inclusive count between the endpoints is
        // 20,001 (both endpoints are working days).
        let start = date(2026, 1, 5); // Monday
        let landed = add_working_days13(start, 20_000, US_FEDERAL_HOLIDAYS).unwrap();
        assert_eq!(is_working_day13(landed, US_FEDERAL_HOLIDAYS), Some(true));
        assert_eq!(
            working_days_between13(start, landed, US_FEDERAL_HOLIDAYS),
            Some(20_001)
        );
        assert_eq!(
            add_working_days13(landed, -20_000, US_FEDERAL_HOLIDAYS),
            Some(start)
        );
    }

    #[test]
    fn glint_simulation_horizon_and_overlapping_doze() {
        // Ring end and queued promotion past the horizon do
        // not count; busy time clips at the horizon.
        let mut a = sim_alarm(1, 0);
        a.ring_secs = 60;
        let b = sim_alarm(2, 10);
        let report = simulate_alarms(&[a, b], &[], SimPolicy::default(), 30).unwrap();
        assert_eq!(report.rings, 1);
        assert_eq!(report.dismissals, 0);
        assert_eq!(report.speaker_busy_secs, 30);
        assert!(
            report
                .events
                .iter()
                .all(|e| e.at_unix <= 30 && e.kind != SimEventKind::RingEnd),
            "{:?}",
            report.events
        );
        // Overlapping doze windows defer step by step to the
        // last containing window's end.
        let doze = [
            DozeWindow {
                start_unix: 0,
                end_unix: 100,
            },
            DozeWindow {
                start_unix: 50,
                end_unix: 200,
            },
        ];
        let mut policy = SimPolicy::default();
        policy.miss_grace_secs = 7 * 86_400;
        let report = simulate_alarms(&[sim_alarm(1, 10)], &doze, policy, 100_000).unwrap();
        assert_eq!(report.deferred, 2);
        assert_eq!(report.rings, 1);
        assert_eq!(report.max_lateness_secs, 190);
        // Many past windows do not slow or break the fire.
        let doze: Vec<DozeWindow> = (0..512)
            .map(|i| DozeWindow {
                start_unix: i * 10,
                end_unix: i * 10 + 5,
            })
            .collect();
        let report = simulate_alarms(
            &[sim_alarm(1, 100_000)],
            &doze,
            SimPolicy::default(),
            200_000,
        )
        .unwrap();
        assert_eq!(report.rings, 1);
        assert_eq!(report.deferred, 0);
    }

    #[test]
    fn glint_periodic_diverging_rta_unschedulable() {
        // The third task's response time diverges (higher
        // priority utilisation leaves it no slack); hitting
        // the iteration cap must not read as schedulable.
        let tasks = [
            PeriodicTask {
                period_ms: 10,
                wcet_ms: 7,
                deadline_ms: 10,
            },
            PeriodicTask {
                period_ms: 100,
                wcet_ms: 30,
                deadline_ms: 100,
            },
            PeriodicTask {
                period_ms: 1_000_000_000,
                wcet_ms: 1,
                deadline_ms: 1_000_000_000,
            },
        ];
        let f = periodic_feasibility(&tasks).unwrap();
        assert!(!f.rm_schedulable);
        assert_eq!(f.response_times_ms[2], None);
    }

    #[test]
    fn glint_kalman_atomic_and_forged_state() {
        // A refused update leaves the filter untouched.
        let mut k = KalmanClock::new(1.0, 1.0e308, 0.0, 0.0).unwrap();
        let before = k;
        assert!(k.update(1.0e9, 0.0, 1.0).is_none());
        assert_eq!(k, before);
        assert!(finite(k.offset_secs) && finite(k.drift));
        // Forged public fields are refused, not propagated.
        let mut k = KalmanClock::new(0.0, 0.0, 0.0, 0.0).unwrap();
        k.phase_noise = f64::NAN;
        assert!(k.update(1.0, 0.0, 1.0).is_none());
        assert!(kalman_clock_run(k, &[]).is_none());
        let mut k = KalmanClock::new(0.0, 0.0, 0.0, 0.0).unwrap();
        k.offset_secs = f64::NAN;
        assert!(k.update(1.0, 0.0, 1.0).is_none());
        let mut k = KalmanClock::new(0.0, 0.0, 0.0, 0.0).unwrap();
        k.freq_noise = -1.0;
        assert!(k.update(1.0, 0.0, 1.0).is_none());
        // Clock filter: forged ppm refuses selection, huge
        // samples are not stored.
        let mut filter = ClockFilter::new(15.0).unwrap();
        assert!(filter.push(0.1, 0.02, 0.001, 100.0));
        filter.max_freq_error_ppm = f64::NAN;
        assert!(filter.select(200.0).is_none());
        filter.max_freq_error_ppm = -5.0;
        assert!(filter.select(200.0).is_none());
        assert!(!filter.push(1.0e308, 0.02, 0.001, 100.0));
    }

    #[test]
    fn glint_equatorial_forged_refused() {
        for eq in [
            Equatorial {
                ra_deg: f64::NAN,
                dec_deg: 0.0,
            },
            Equatorial {
                ra_deg: 0.0,
                dec_deg: f64::NAN,
            },
            Equatorial {
                ra_deg: 0.0,
                dec_deg: 91.0,
            },
            Equatorial {
                ra_deg: f64::INFINITY,
                dec_deg: 0.0,
            },
        ] {
            assert!(equatorial_to_horizontal(eq, 51.5, 0.0, 1_767_225_600).is_none());
            assert!(transit_times(eq, 51.5, 0.0, 1_767_225_600, 0.0).is_none());
            assert!(equatorial_to_ecliptic(eq, 1_767_225_600).is_none());
            assert!(precess_from_j2000(eq, 1_767_225_600).is_none());
            let good = Equatorial::new(10.0, 20.0).unwrap();
            assert!(angular_separation_deg(eq, good).is_nan());
            assert!(position_angle_deg(eq, good).is_nan());
            let gal = equatorial_to_galactic(eq);
            assert!(gal.l_deg.is_nan() && gal.b_deg.is_nan());
        }
    }

    #[test]
    fn glint_low_nonfinite_outputs_and_collision() {
        // Finite inputs must not yield non-finite outputs.
        assert!(cristian_estimate(1.7e308, 1.0e308, 0.0).is_none());
        let m = marzullo_intersection(&[PeerInterval {
            offset_secs: 1.0e308,
            dispersion_secs: 0.0,
        }])
        .unwrap();
        assert!(finite(m.estimate_secs));
        assert!(steering_plan(1.0e308, 1.0e-300, 1.7e308, 1.7e308).is_none());
        let phase: Vec<f64> = (0..16)
            .map(|i| if i % 2 == 0 { 1.0e308 } else { -1.0e308 })
            .collect();
        assert!(allan_deviation(&phase, 1.0).is_none());
        assert_eq!(
            classify_allan_slope(&[
                AllanPoint {
                    tau_secs: 1.0,
                    deviation: f64::INFINITY,
                },
                AllanPoint {
                    tau_secs: 2.0,
                    deviation: 1.0,
                },
            ]),
            ClockNoise::Indeterminate
        );
        // Shifted onto an unshifted holiday: Christmas 2021
        // (Sat, Mondayised to Mon 27th) collides with an
        // unshifted 27th, so it bumps to Tue 28th.
        let defs = [
            HolidayDef {
                name: "Christmas Day",
                rule: HolidayRule::Fixed {
                    month: 12,
                    day: 25,
                    observed: ObservedShift::Mondayised,
                },
            },
            HolidayDef {
                name: "Fixed 27th",
                rule: HolidayRule::Fixed {
                    month: 12,
                    day: 27,
                    observed: ObservedShift::None,
                },
            },
        ];
        let holidays = holidays_in_year(&defs, 2021).unwrap();
        let by_name = |name: &str| holidays.iter().find(|h| h.name == name).unwrap().date;
        assert_eq!(by_name("Fixed 27th"), date(2021, 12, 27));
        assert_eq!(by_name("Christmas Day"), date(2021, 12, 28));
    }

    #[test]
    fn hostile_inputs_refused() {
        assert!(holidays_in_year(US_FEDERAL_HOLIDAYS, 100_000).is_some());
        let bad = [HolidayDef {
            name: "Bad",
            rule: HolidayRule::NthWeekday {
                month: 13,
                weekday: 1,
                n: 1,
            },
        }];
        assert_eq!(holidays_in_year(&bad, 2026).unwrap().len(), 0);
        assert!(
            working_days_between13(date(2000, 1, 1), date(2300, 1, 1), US_FEDERAL_HOLIDAYS)
                .is_none()
        );
        assert!(add_working_days13(date(2026, 1, 1), 1_000_000, US_FEDERAL_HOLIDAYS).is_none());
        // i64::MIN must be refused, not slip past an abs() bound.
        assert!(add_working_days13(date(2026, 1, 1), i64::MIN, US_FEDERAL_HOLIDAYS).is_none());
        assert!(nth_working_day_of_month(2026, 12, i64::MIN, US_FEDERAL_HOLIDAYS).is_none());
        assert!(mars_time(i64::MAX).is_none());
        assert!(french_republican_from_gregorian(date(9999, 12, 31)).is_some());
        let many: Vec<PeerInterval> = (0..300)
            .map(|_| PeerInterval {
                offset_secs: 0.0,
                dispersion_secs: 1.0,
            })
            .collect();
        assert!(marzullo_intersection(&many).is_none());
    }
}
