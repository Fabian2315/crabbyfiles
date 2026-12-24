//! Leap-15 depth: IEEE 1588 PTP clock discipline (end-to-end
//! and peer-delay measurement, Best Master Clock Algorithm
//! dataset comparison, a PI servo simulation with step/slew
//! policy, and holdover projection); timing metrology
//! (MTIE and TDEV over phase-error series, phase-noise
//! integration to RMS jitter, and wander-mask compliance);
//! satellite tracking from two-line element sets (TLE parsing
//! with checksum validation, two-body Kepler propagation with
//! optional J2 secular rates, look angles, pass prediction,
//! and cylindrical-shadow eclipse checks); systemd
//! `OnCalendar` calendar expressions (weekday/date/time
//! fields with ranges, lists, repetition and `~` month-end
//! days, shortcuts, next-elapse search); further calendars
//! (Bahá'í, Armenian, Egyptian civil, Zoroastrian Fasli and
//! Nanakshahi, plus Buddhist/Holocene/Minguo/Juche era
//! years); and duration depth (Go and systemd time-span
//! parsing, verbose durations, five formatting styles,
//! decomposition/rounding/splitting, and CLDR-plural
//! relative-time phrasing for seven locales).
//!
//! Everything is pure and deterministic. Hostile inputs
//! (oversized slices or text, non-finite floats, invalid
//! dates, instants near the `i64` extremes — `unsigned_abs`
//! bound checks so `i64::MIN` is refused, never wrapped) are
//! refused or capped instead of panicking; arithmetic on
//! caller-controlled values is checked, widened to `i128`,
//! or saturating, and every list result is bounded by the
//! caps below. Honest limits: the PTP servo is a discrete
//! simulation of the stated PI policy, not a wire protocol;
//! satellite propagation is two-body Kepler with secular J2
//! rates only (no drag/SGP4 periodic terms), good to roughly
//! kilometres over days for near-circular orbits, and the
//! Earth model is spherical; the Bahá'í and Fasli years are
//! anchored to a fixed 21 March Naw-Rúz/Farvardin (the
//! arithmetic model — the real Bahá'í new year follows the
//! Tehran equinox); relative-time templates are a small
//! hand-written subset, not full CLDR data.

use crate::leap7::gmst_deg;
use crate::planner::CivilDate;
use crate::time::{civil_from_days, days_from_civil};
use std::cmp::Ordering;

pub const MAX_PTP_PEERS: usize = 256;
pub const MAX_SERVO_STEPS: usize = 100_000;
pub const MAX_HOLDOVER_SAMPLES: usize = 4_096;
pub const MAX_PHASE_SAMPLES: usize = 16_384;
pub const MAX_TAU_POINTS: usize = 256;
pub const MAX_PHASE_NOISE_POINTS: usize = 1_024;
pub const MAX_MASK_POINTS: usize = 256;
pub const MAX_TLE_CHARS: usize = 512;
pub const MAX_PASS_WINDOW_SECS: i64 = 7 * 86_400;
pub const MAX_PASSES: usize = 128;
pub const MAX_ONCALENDAR_CHARS: usize = 256;
pub const MAX_ONCALENDAR_YEARS: usize = 256;
pub const MAX_ONCALENDAR_NEXT: usize = 512;
pub const MAX_DURATION_CHARS: usize = 256;
/// Durations beyond ±200 years of nanoseconds are refused;
/// the value stays well inside `i64` so negation is safe.
pub const MAX_DURATION_NS15: i64 = 6_311_520_000_000_000_000;
/// PTP timestamps are nanoseconds; legs beyond ±1000 s are
/// refused as implausible rather than propagated.
pub const MAX_PTP_LEG_NS: i64 = 1_000_000_000_000;
/// Instants with magnitude beyond this are refused by the
/// satellite entry points (about ±31,700 years).
pub const MAX_UNIX_MAGNITUDE15: i64 = 1_000_000_000_000;

fn bounded_unix15(unix: i64) -> bool {
    unix.unsigned_abs() <= MAX_UNIX_MAGNITUDE15 as u64
}

fn finite_in15(value: f64, lo: f64, hi: f64) -> bool {
    value.is_finite() && value >= lo && value <= hi
}

fn norm360_15(deg: f64) -> f64 {
    let d = deg % 360.0;
    if d < 0.0 {
        d + 360.0
    } else {
        d
    }
}

fn norm180_15(deg: f64) -> f64 {
    let d = norm360_15(deg);
    if d > 180.0 {
        d - 360.0
    } else {
        d
    }
}

// ---------------------------------------------------------------------
// 1. IEEE 1588 PTP: measurement, BMCA, servo, holdover
// ---------------------------------------------------------------------

/// One end-to-end delay-mechanism exchange, nanoseconds.
/// `t1` master Sync send, `t2` slave Sync receive, `t3`
/// slave Delay_Req send, `t4` master Delay_Req receive.
/// Timestamps from two clocks are not directly comparable;
/// only the two one-way legs are used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PtpExchange {
    pub t1_ns: i64,
    pub t2_ns: i64,
    pub t3_ns: i64,
    pub t4_ns: i64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PtpMeasurement {
    /// Slave offset from master (slave − master), ns.
    /// Positive means the slave clock is ahead.
    pub offset_ns: f64,
    /// Mean path delay, ns (never negative in a result).
    pub mean_path_delay_ns: f64,
    /// Round-trip time minus slave turnaround, ns.
    pub round_trip_ns: f64,
}

fn ptp_leg(from_ns: i64, to_ns: i64) -> Option<i128> {
    let leg = to_ns as i128 - from_ns as i128;
    if leg.unsigned_abs() > MAX_PTP_LEG_NS as u128 {
        None
    } else {
        Some(leg)
    }
}

/// Offset and mean path delay from an end-to-end exchange:
/// offset = ((t2−t1) − (t4−t3)) / 2 and delay =
/// ((t2−t1) + (t4−t3)) / 2. `asymmetry_ns` is the known
/// forward-minus-reverse path asymmetry (the 1588
/// delayAsymmetry), subtracted from the offset. A negative
/// computed delay is refused: it means the timestamps do
/// not describe a physical exchange.
pub fn ptp_offset_delay(exchange: PtpExchange, asymmetry_ns: i64) -> Option<PtpMeasurement> {
    if asymmetry_ns.unsigned_abs() > MAX_PTP_LEG_NS as u64 {
        return None;
    }
    let forward = ptp_leg(exchange.t1_ns, exchange.t2_ns)?;
    let reverse = ptp_leg(exchange.t3_ns, exchange.t4_ns)?;
    let delay2 = forward + reverse;
    if delay2 < 0 {
        return None;
    }
    Some(PtpMeasurement {
        offset_ns: (forward - reverse) as f64 / 2.0 - asymmetry_ns as f64 / 2.0,
        mean_path_delay_ns: delay2 as f64 / 2.0,
        round_trip_ns: delay2 as f64,
    })
}

/// One peer-delay (Pdelay) exchange on a single link:
/// `t1` requester send, `t2` responder receive, `t3`
/// responder send, `t4` requester receive. `t2`/`t3` share
/// the responder clock, `t1`/`t4` the requester clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PdelayExchange {
    pub t1_ns: i64,
    pub t2_ns: i64,
    pub t3_ns: i64,
    pub t4_ns: i64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PdelayMeasurement {
    pub mean_link_delay_ns: f64,
    /// Responder turnaround t3−t2, ns.
    pub turnaround_ns: f64,
    /// Requester round trip t4−t1, ns.
    pub round_trip_ns: f64,
}

/// Mean link delay = ((t4−t1) − (t3−t2)) / 2. A negative
/// turnaround or negative link delay is refused.
pub fn ptp_peer_delay(exchange: PdelayExchange) -> Option<PdelayMeasurement> {
    let round_trip = ptp_leg(exchange.t1_ns, exchange.t4_ns)?;
    let turnaround = ptp_leg(exchange.t2_ns, exchange.t3_ns)?;
    if round_trip < 0 || turnaround < 0 {
        return None;
    }
    let delay2 = round_trip - turnaround;
    if delay2 < 0 {
        return None;
    }
    Some(PdelayMeasurement {
        mean_link_delay_ns: delay2 as f64 / 2.0,
        turnaround_ns: turnaround as f64,
        round_trip_ns: round_trip as f64,
    })
}

/// Apply a 1588 correctionField (residence time accumulated
/// in transparent clocks, ns) to a measured offset: the
/// correction is subtracted because the Sync message was
/// already that old when it arrived.
pub fn ptp_apply_correction(offset_ns: f64, correction_ns: i64) -> Option<f64> {
    if !finite_in15(offset_ns, -1.0e12, 1.0e12)
        || correction_ns.unsigned_abs() > MAX_PTP_LEG_NS as u64
    {
        return None;
    }
    Some(offset_ns - correction_ns as f64)
}

/// The announce-message dataset the BMCA compares. Lower is
/// better for every field, in the order compared by
/// [`compare_bmca`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BmcaDataset {
    pub priority1: u8,
    pub clock_class: u8,
    pub clock_accuracy: u8,
    pub offset_scaled_log_variance: u16,
    pub priority2: u8,
    pub clock_identity: [u8; 8],
    pub steps_removed: u16,
    pub sender_identity: [u8; 8],
    pub sender_port: u16,
}

impl BmcaDataset {
    /// A default slave-only dataset (priority 128, class
    /// 248 = slave-only, accuracy 0xFE = unknown).
    pub fn slave_only(clock_identity: [u8; 8]) -> Self {
        Self {
            priority1: 128,
            clock_class: 248,
            clock_accuracy: 0xFE,
            offset_scaled_log_variance: 0xFFFF,
            priority2: 128,
            clock_identity,
            steps_removed: 0,
            sender_identity: clock_identity,
            sender_port: 1,
        }
    }
}

/// IEEE 1588 dataset comparison (the heart of the BMCA):
/// priority1, clockClass, clockAccuracy,
/// offsetScaledLogVariance, priority2, clockIdentity; if
/// the grandmaster identity is the same clock, the shorter
/// path wins (stepsRemoved), then sender identity and port
/// break the tie deterministically. Returns `Less` when
/// `a` is the better master.
pub fn compare_bmca(a: &BmcaDataset, b: &BmcaDataset) -> Ordering {
    a.priority1
        .cmp(&b.priority1)
        .then_with(|| a.clock_class.cmp(&b.clock_class))
        .then_with(|| a.clock_accuracy.cmp(&b.clock_accuracy))
        .then_with(|| {
            a.offset_scaled_log_variance
                .cmp(&b.offset_scaled_log_variance)
        })
        .then_with(|| a.priority2.cmp(&b.priority2))
        .then_with(|| a.clock_identity.cmp(&b.clock_identity))
        .then_with(|| a.steps_removed.cmp(&b.steps_removed))
        .then_with(|| a.sender_identity.cmp(&b.sender_identity))
        .then_with(|| a.sender_port.cmp(&b.sender_port))
}

/// Whether a dataset carries only assigned 1588 values:
/// a clockClass from the assigned set (the ranges
/// [`ptp_clock_class_label`] names), a clockAccuracy of
/// 0x20..=0x30 or 0xFE (unknown), and a sender port of at
/// least 1. Reserved values sort *better* than real ones
/// (class 0, accuracy 0x00), so a forged/reserved dataset
/// must refuse rather than win an election (proof 24).
fn bmca_dataset_valid15(dataset: &BmcaDataset) -> bool {
    let class_ok = matches!(
        dataset.clock_class,
        6 | 7 | 13 | 14 | 52 | 58 | 68 | 70 | 80..=110 | 124 | 150..=180 | 187 | 193 | 248 | 255
    );
    let accuracy_ok =
        (0x20..=0x30).contains(&dataset.clock_accuracy) || dataset.clock_accuracy == 0xFE;
    class_ok && accuracy_ok && dataset.sender_port != 0
}

/// Index of the best master dataset, or `None` for an empty
/// or oversized candidate list, a list carrying a reserved
/// dataset, or a list whose only candidates are class 255
/// ("must not be master" clocks are ineligible, not
/// electable). Ties keep the earliest.
pub fn bmca_best(candidates: &[BmcaDataset]) -> Option<usize> {
    if candidates.is_empty()
        || candidates.len() > MAX_PTP_PEERS
        || candidates.iter().any(|c| !bmca_dataset_valid15(c))
    {
        return None;
    }
    let mut best: Option<usize> = None;
    for (i, cand) in candidates.iter().enumerate() {
        if cand.clock_class == 255 {
            continue;
        }
        if best.is_none_or(|b| compare_bmca(cand, &candidates[b]) == Ordering::Less) {
            best = Some(i);
        }
    }
    best
}

/// Human label for a 1588 clockClass value.
pub fn ptp_clock_class_label(class: u8) -> &'static str {
    match class {
        6 => "primary reference (locked)",
        7 => "primary reference (holdover)",
        13 => "application-specific (locked)",
        14 => "application-specific (holdover)",
        52 => "degraded A (locked)",
        58 => "degraded A (holdover)",
        68 => "degraded B (locked)",
        70 => "degraded B (holdover)",
        80..=110 => "profile-specific",
        124 => "profile-specific (slave)",
        150..=180 => "profile-specific",
        187 => "degraded C (locked)",
        193 => "degraded C (holdover)",
        248 => "slave-only",
        255 => "slave-only (must not be master)",
        _ => "reserved / other",
    }
}

/// Nominal accuracy bound in nanoseconds for a 1588
/// clockAccuracy enumeration, `None` for unknown/reserved.
pub fn ptp_accuracy_bound_ns(accuracy: u8) -> Option<f64> {
    Some(match accuracy {
        0x20 => 25.0,
        0x21 => 100.0,
        0x22 => 250.0,
        0x23 => 1_000.0,
        0x24 => 2_500.0,
        0x25 => 10_000.0,
        0x26 => 25_000.0,
        0x27 => 100_000.0,
        0x28 => 250_000.0,
        0x29 => 1_000_000.0,
        0x2A => 2_500_000.0,
        0x2B => 10_000_000.0,
        0x2C => 25_000_000.0,
        0x2D => 100_000_000.0,
        0x2E => 250_000_000.0,
        0x2F => 1_000_000_000.0,
        0x30 => 10_000_000_000.0,
        _ => return None,
    })
}

/// Announce-receipt timeout in seconds: the announce
/// interval is 2^`log_interval` seconds and the timeout is
/// `multiplier` intervals (1588 default multiplier 3).
/// Refused outside the representable/log-sane range.
pub fn ptp_announce_timeout_secs(log_interval: i32, multiplier: u32) -> Option<f64> {
    if !(-10..=10).contains(&log_interval) || multiplier == 0 || multiplier > 64 {
        return None;
    }
    Some(2f64.powi(log_interval) * multiplier as f64)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PtpPortState15 {
    /// No better master heard (or announce timed out) and
    /// this clock may be master.
    Grandmaster,
    /// A better master is being heard; synchronise to it.
    Slave,
    /// A better master is heard on another port / this
    /// clock would win but must not transmit Sync here
    /// (modelled as: own dataset wins but class is
    /// slave-only is impossible, so this is the tie case
    /// where the same grandmaster is heard via a shorter
    /// path).
    Passive,
    /// Slave-only clock with no master heard: listen.
    Listening,
}

/// Simplified BMCA state recommendation for one port.
/// `best_remote` is the best announce dataset heard;
/// `announce_age_secs` is how long since it was heard and
/// `timeout_secs` the announce-receipt timeout. A timed-out
/// remote is treated as absent.
pub fn ptp_state_recommendation(
    own: &BmcaDataset,
    best_remote: Option<&BmcaDataset>,
    announce_age_secs: f64,
    timeout_secs: f64,
) -> Option<PtpPortState15> {
    if !finite_in15(announce_age_secs, 0.0, 1.0e9)
        || !finite_in15(timeout_secs, 0.0, 1.0e9)
        || timeout_secs == 0.0
    {
        return None;
    }
    if !bmca_dataset_valid15(own) {
        return None;
    }
    // A stale remote is absent whatever it carried; a
    // fresh reserved dataset is corrupt announce data and
    // refuses, and a fresh class-255 clock must not be
    // master so it cannot make this clock a slave
    // (proof 24).
    let remote = best_remote.filter(|_| announce_age_secs <= timeout_secs);
    if let Some(remote) = remote {
        if !bmca_dataset_valid15(remote) {
            return None;
        }
    }
    let remote = remote.filter(|r| r.clock_class != 255);
    let slave_only = own.clock_class >= 248;
    Some(match remote {
        None => {
            if slave_only {
                PtpPortState15::Listening
            } else {
                PtpPortState15::Grandmaster
            }
        }
        Some(remote) => {
            if remote.clock_identity == own.clock_identity
                && remote.steps_removed < own.steps_removed
            {
                // Same grandmaster reached by a shorter path:
                // do not transmit on this port.
                PtpPortState15::Passive
            } else if compare_bmca(remote, own) == Ordering::Less || slave_only {
                PtpPortState15::Slave
            } else {
                PtpPortState15::Grandmaster
            }
        }
    })
}

/// PI servo tuning for [`simulate_ptp_servo`]. The control
/// law per sync interval is
/// `adj_ppb = clamp(-(kp·offset/interval + integral))`
/// with `integral += ki·offset/interval` (offset in ns,
/// interval in s, so offset/interval is ppb), clamped to
/// ±`max_slew_ppm`. A measured offset beyond
/// `step_threshold_ns` (when positive) steps the clock
/// instead of slewing and resets the integral.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PtpServoConfig {
    pub kp: f64,
    pub ki: f64,
    pub max_slew_ppm: f64,
    pub step_threshold_ns: f64,
    pub sync_interval_secs: f64,
}

impl Default for PtpServoConfig {
    fn default() -> Self {
        Self {
            kp: 0.7,
            ki: 0.3,
            max_slew_ppm: 500.0,
            step_threshold_ns: 1_000_000.0,
            sync_interval_secs: 1.0,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct PtpServoReport {
    /// True offset (ns) at the start of each step.
    pub offsets_ns: Vec<f64>,
    pub final_offset_ns: f64,
    /// Frequency adjustment applied on the last step, ppb.
    pub final_adj_ppb: f64,
    pub rms_offset_ns: f64,
    pub max_abs_offset_ns: f64,
    /// How many step corrections were applied.
    pub step_corrections: usize,
    /// First step from which |offset| stays under 1 µs for
    /// the rest of the run (including the final offset;
    /// may equal the step count), if that happens.
    pub converged_at_step: Option<usize>,
}

/// Simulate disciplining a slave clock with a constant
/// frequency error (`freq_error_ppb`, positive = runs fast)
/// and deterministic measurement noise (uniform in
/// ±`noise_ns`, seeded LCG so runs are reproducible).
pub fn simulate_ptp_servo(
    config: PtpServoConfig,
    initial_offset_ns: f64,
    freq_error_ppb: f64,
    noise_ns: f64,
    steps: usize,
    seed: u64,
) -> Option<PtpServoReport> {
    if steps == 0 || steps > MAX_SERVO_STEPS {
        return None;
    }
    if !finite_in15(config.kp, 0.0, 10.0)
        || !finite_in15(config.ki, 0.0, 10.0)
        || !finite_in15(config.max_slew_ppm, 0.0, 100_000.0)
        || config.max_slew_ppm == 0.0
        || !finite_in15(config.step_threshold_ns, 0.0, 1.0e12)
        || !finite_in15(config.sync_interval_secs, 0.001, 3_600.0)
        || !finite_in15(initial_offset_ns, -1.0e12, 1.0e12)
        || !finite_in15(freq_error_ppb, -1.0e7, 1.0e7)
        || !finite_in15(noise_ns, 0.0, 1.0e9)
    {
        return None;
    }
    let max_adj_ppb = config.max_slew_ppm * 1_000.0;
    let mut offset = initial_offset_ns;
    let mut integral_ppb = 0.0f64;
    let mut adj_ppb = 0.0f64;
    let mut step_corrections = 0usize;
    let mut offsets = Vec::with_capacity(steps);
    let mut rng = seed | 1;
    for _ in 0..steps {
        offsets.push(offset);
        // Deterministic uniform noise in [-noise_ns, noise_ns].
        rng = rng
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let unit = (rng >> 11) as f64 / (1u64 << 53) as f64;
        let measured = offset + (unit * 2.0 - 1.0) * noise_ns;
        if config.step_threshold_ns > 0.0 && measured.abs() > config.step_threshold_ns {
            offset = 0.0;
            integral_ppb = 0.0;
            adj_ppb = 0.0;
            step_corrections += 1;
        } else {
            let rate_ppb = measured / config.sync_interval_secs;
            integral_ppb = (integral_ppb + config.ki * rate_ppb).clamp(-max_adj_ppb, max_adj_ppb);
            adj_ppb = (-(config.kp * rate_ppb + integral_ppb)).clamp(-max_adj_ppb, max_adj_ppb);
            // ppb × seconds = nanoseconds of drift.
            offset += (freq_error_ppb + adj_ppb) * config.sync_interval_secs;
        }
        if !offset.is_finite() {
            return None;
        }
    }
    // The final offset is part of the run: ignoring it let
    // a one-step run ending 2 us out report converged with
    // max/RMS of zero.
    let rms = ((offsets.iter().map(|o| o * o).sum::<f64>() + offset * offset) / (steps + 1) as f64)
        .sqrt();
    let max_abs = offsets.iter().fold(offset.abs(), |m, o| m.max(o.abs()));
    let last_exceed = offsets.iter().rposition(|o| o.abs() >= 1_000.0);
    let converged_at_step = if offset.abs() >= 1_000.0 {
        None
    } else {
        match last_exceed {
            None => Some(0),
            Some(i) => Some(i + 1),
        }
    };
    Some(PtpServoReport {
        final_offset_ns: offset,
        offsets_ns: offsets,
        final_adj_ppb: adj_ppb,
        rms_offset_ns: rms,
        max_abs_offset_ns: max_abs,
        step_corrections,
        converged_at_step,
    })
}

/// Free-running (holdover) error model after losing the
/// master: constant frequency offset, linear aging, and a
/// temperature term. All frequency terms are ppb, so
/// ppb × seconds = nanoseconds of accumulated error.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HoldoverModel {
    pub initial_offset_ns: f64,
    pub freq_offset_ppb: f64,
    pub aging_ppb_per_day: f64,
    pub temp_coeff_ppb_per_c: f64,
    pub temp_delta_c: f64,
}

impl HoldoverModel {
    fn valid(&self) -> bool {
        finite_in15(self.initial_offset_ns, -1.0e12, 1.0e12)
            && finite_in15(self.freq_offset_ppb, -1.0e7, 1.0e7)
            && finite_in15(self.aging_ppb_per_day, -1.0e6, 1.0e6)
            && finite_in15(self.temp_coeff_ppb_per_c, -1.0e5, 1.0e5)
            && finite_in15(self.temp_delta_c, -200.0, 200.0)
    }

    /// Predicted time error (ns) `secs` after holdover
    /// starts: offset + f·t + ½·aging·t² (aging converted
    /// to ppb per second).
    pub fn error_at_ns(&self, secs: f64) -> Option<f64> {
        if !self.valid() || !finite_in15(secs, 0.0, 3.16e8) {
            return None;
        }
        let freq = self.freq_offset_ppb + self.temp_coeff_ppb_per_c * self.temp_delta_c;
        // Order matters: aging/86400 underflows for tiny
        // aging before secs^2 can re-amplify it.
        let aging_term = self.aging_ppb_per_day * (secs / 86_400.0) * secs * 0.5;
        Some(self.initial_offset_ns + freq * secs + aging_term)
    }

    /// First time (seconds) the absolute error exceeds
    /// `budget_ns`, searching up to `horizon_secs` (at most
    /// ~10 years) by scan + bisection. `None` if the budget
    /// is never exceeded inside the horizon (or inputs are
    /// invalid — check with [`HoldoverModel::error_at_ns`]).
    pub fn time_to_exceed_secs(&self, budget_ns: f64, horizon_secs: f64) -> Option<f64> {
        if !self.valid()
            || !finite_in15(budget_ns, 0.0, 1.0e15)
            || budget_ns == 0.0
            || !finite_in15(horizon_secs, 1.0, 3.16e8)
        {
            return None;
        }
        if self.error_at_ns(0.0)?.abs() > budget_ns {
            return Some(0.0);
        }
        // Analytic quadratic solve: a scan can step over a
        // narrow exceedance entirely (error peaking between
        // scan points and back under budget at both).
        let freq = self.freq_offset_ppb + self.temp_coeff_ppb_per_c * self.temp_delta_c;
        // Solve in horizon-scaled time x = t/horizon with
        // coefficients normalised by their largest
        // magnitude: the raw quadratic coefficient
        // 0.5*aging/86400 underflows for tiny aging, and
        // the discriminant underflows with it.
        let horizon = horizon_secs;
        let big_a = 0.5 * (self.aging_ppb_per_day * (horizon / 86_400.0) * horizon);
        let big_b = freq * horizon;
        let c = self.initial_offset_ns;
        let mut roots: Vec<f64> = Vec::new();
        for target in [budget_ns, -budget_ns] {
            let big_c = c - target;
            let scale = big_a.abs().max(big_b.abs()).max(big_c.abs());
            if scale == 0.0 {
                continue;
            }
            let (a, b, cc) = (big_a / scale, big_b / scale, big_c / scale);
            if a == 0.0 {
                if b != 0.0 {
                    roots.push(-cc / b * horizon);
                }
            } else {
                let disc = b * b - 4.0 * a * cc;
                if disc > 0.0 {
                    let sqrt_disc = disc.sqrt();
                    // Stable quadratic form.
                    let q = if b >= 0.0 {
                        -0.5 * (b + sqrt_disc)
                    } else {
                        -0.5 * (b - sqrt_disc)
                    };
                    roots.push(q / a * horizon);
                    if q != 0.0 {
                        roots.push(cc / q * horizon);
                    }
                }
            }
        }
        // Root at 0 counts when the error starts exactly on
        // budget and immediately moves outside it.
        roots.retain(|t| t.is_finite() && *t >= 0.0 && *t < horizon_secs);
        roots.sort_by(|x, y| x.partial_cmp(y).unwrap_or(std::cmp::Ordering::Equal));
        roots.dedup_by(|x, y| (*x - *y).abs() < 1e-12);
        for (i, &root) in roots.iter().enumerate() {
            let next = roots.get(i + 1).copied().unwrap_or(horizon_secs);
            let probe = if next > root {
                (root + next) / 2.0
            } else {
                root
            };
            if self.error_at_ns(probe)?.abs() > budget_ns {
                return Some(root);
            }
        }
        // Exceedance that begins before the horizon but
        // whose crossing root is the horizon itself is not
        // an exceedance inside it; a root-free exceedance
        // would have shown at t=0.
        None
    }

    /// `samples` evenly spaced (secs, error_ns) points over
    /// `[0, horizon_secs]`, endpoints included.
    pub fn curve(&self, horizon_secs: f64, samples: usize) -> Option<Vec<(f64, f64)>> {
        if samples < 2 || samples > MAX_HOLDOVER_SAMPLES {
            return None;
        }
        if !finite_in15(horizon_secs, 0.0, 3.16e8) || horizon_secs == 0.0 {
            return None;
        }
        let mut out = Vec::with_capacity(samples);
        for i in 0..samples {
            let t = horizon_secs * i as f64 / (samples - 1) as f64;
            out.push((t, self.error_at_ns(t)?));
        }
        Some(out)
    }
}

// ---------------------------------------------------------------------
// 2. Timing metrology: TIE stats, MTIE, TDEV, phase noise, masks
// ---------------------------------------------------------------------

fn valid_phase_series(phase_ns: &[f64], tau0_secs: f64) -> bool {
    phase_ns.len() >= 4
        && phase_ns.len() <= MAX_PHASE_SAMPLES
        && finite_in15(tau0_secs, 1.0e-6, 86_400.0)
        && phase_ns.iter().all(|v| finite_in15(*v, -1.0e15, 1.0e15))
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TieStats15 {
    pub samples: usize,
    pub mean_ns: f64,
    pub rms_ns: f64,
    pub max_abs_ns: f64,
    pub peak_to_peak_ns: f64,
    /// Least-squares phase slope, ns/s — numerically the
    /// mean fractional frequency offset in ppb.
    pub drift_ppb: f64,
    /// RMS residual after removing the linear drift.
    pub residual_rms_ns: f64,
}

/// Summary statistics of a time-interval-error (phase)
/// series sampled every `tau0_secs`.
pub fn tie_stats15(phase_ns: &[f64], tau0_secs: f64) -> Option<TieStats15> {
    if !valid_phase_series(phase_ns, tau0_secs) {
        return None;
    }
    let n = phase_ns.len() as f64;
    let mean = phase_ns.iter().sum::<f64>() / n;
    let rms = (phase_ns.iter().map(|v| v * v).sum::<f64>() / n).sqrt();
    let max_abs = phase_ns.iter().fold(0.0f64, |m, v| m.max(v.abs()));
    let lo = phase_ns.iter().fold(f64::INFINITY, |m, v| m.min(*v));
    let hi = phase_ns.iter().fold(f64::NEG_INFINITY, |m, v| m.max(*v));
    // Least-squares slope against sample index.
    let x_mean = (n - 1.0) / 2.0;
    let mut sxy = 0.0;
    let mut sxx = 0.0;
    for (i, v) in phase_ns.iter().enumerate() {
        let dx = i as f64 - x_mean;
        sxy += dx * (v - mean);
        sxx += dx * dx;
    }
    let slope_per_sample = if sxx > 0.0 { sxy / sxx } else { 0.0 };
    let intercept = mean - slope_per_sample * x_mean;
    let residual_rms = (phase_ns
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let r = v - (intercept + slope_per_sample * i as f64);
            r * r
        })
        .sum::<f64>()
        / n)
        .sqrt();
    Some(TieStats15 {
        samples: phase_ns.len(),
        mean_ns: mean,
        rms_ns: rms,
        max_abs_ns: max_abs,
        peak_to_peak_ns: hi - lo,
        drift_ppb: slope_per_sample / tau0_secs,
        residual_rms_ns: residual_rms,
    })
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MtiePoint15 {
    pub tau_secs: f64,
    pub tau_samples: usize,
    pub mtie_ns: f64,
}

/// Maximum Time Interval Error for each requested averaging
/// time `tau_samples` (in samples): the largest
/// peak-to-peak phase excursion inside any window of
/// `tau_samples + 1` consecutive samples. Sliding-window
/// min/max deques keep this O(n) per tau. Taus must be
/// ≥ 1 and leave at least one full window.
pub fn mtie_series15(
    phase_ns: &[f64],
    tau0_secs: f64,
    tau_samples: &[usize],
) -> Option<Vec<MtiePoint15>> {
    if !valid_phase_series(phase_ns, tau0_secs)
        || tau_samples.is_empty()
        || tau_samples.len() > MAX_TAU_POINTS
        || tau_samples.iter().any(|t| *t == 0 || *t >= phase_ns.len())
    {
        return None;
    }
    use std::collections::VecDeque;
    let mut out = Vec::with_capacity(tau_samples.len());
    for &tau in tau_samples {
        let window = tau + 1;
        let mut min_q: VecDeque<usize> = VecDeque::new();
        let mut max_q: VecDeque<usize> = VecDeque::new();
        let mut best = 0.0f64;
        for i in 0..phase_ns.len() {
            while min_q.back().is_some_and(|&j| phase_ns[j] >= phase_ns[i]) {
                min_q.pop_back();
            }
            while max_q.back().is_some_and(|&j| phase_ns[j] <= phase_ns[i]) {
                max_q.pop_back();
            }
            min_q.push_back(i);
            max_q.push_back(i);
            if i + 1 >= window {
                let start = i + 1 - window;
                while min_q.front().is_some_and(|&j| j < start) {
                    min_q.pop_front();
                }
                while max_q.front().is_some_and(|&j| j < start) {
                    max_q.pop_front();
                }
                let excursion = phase_ns[*max_q.front()?] - phase_ns[*min_q.front()?];
                if excursion > best {
                    best = excursion;
                }
            }
        }
        out.push(MtiePoint15 {
            tau_secs: tau as f64 * tau0_secs,
            tau_samples: tau,
            mtie_ns: best,
        });
    }
    Some(out)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TdevPoint15 {
    pub tau_secs: f64,
    pub tau_samples: usize,
    pub tdev_ns: f64,
}

/// Time deviation TDEV(τ) for each `tau_samples` n:
/// TDEV² = Σⱼ [Σᵢ₌ⱼ..ⱼ₊ₙ₋₁ (xᵢ₊₂ₙ − 2xᵢ₊ₙ + xᵢ)]² /
/// (6n²(N−3n+1)). The inner sum slides in O(1), so each tau
/// is O(N). Requires N ≥ 3n for every tau.
pub fn tdev_series15(
    phase_ns: &[f64],
    tau0_secs: f64,
    tau_samples: &[usize],
) -> Option<Vec<TdevPoint15>> {
    if !valid_phase_series(phase_ns, tau0_secs)
        || tau_samples.is_empty()
        || tau_samples.len() > MAX_TAU_POINTS
        || tau_samples
            .iter()
            .any(|t| *t == 0 || t.saturating_mul(3) > phase_ns.len())
    {
        return None;
    }
    let n_total = phase_ns.len();
    let mut out = Vec::with_capacity(tau_samples.len());
    for &n in tau_samples {
        let second_diff = |i: usize| phase_ns[i + 2 * n] - 2.0 * phase_ns[i + n] + phase_ns[i];
        let mut inner: f64 = (0..n).map(&second_diff).sum();
        let terms = n_total - 3 * n + 1;
        let mut sum_sq = inner * inner;
        for j in 1..terms {
            inner += second_diff(j + n - 1) - second_diff(j - 1);
            sum_sq += inner * inner;
        }
        let variance = sum_sq / (6.0 * (n as f64).powi(2) * terms as f64);
        out.push(TdevPoint15 {
            tau_secs: n as f64 * tau0_secs,
            tau_samples: n,
            tdev_ns: variance.sqrt(),
        });
    }
    Some(out)
}

/// One single-sideband phase-noise point L(f), dBc/Hz.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PhaseNoisePoint15 {
    pub offset_hz: f64,
    pub dbc_per_hz: f64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PhaseNoiseJitter15 {
    /// Integrated single-sideband noise power, dBc.
    pub integrated_dbc: f64,
    pub rms_phase_rad: f64,
    pub rms_phase_deg: f64,
    /// RMS time jitter at the carrier, seconds.
    pub rms_time_jitter_secs: f64,
    pub from_hz: f64,
    pub to_hz: f64,
}

/// Interpolate L(f) in log-log space (linear in log10 f),
/// clamped to the end points outside the table.
fn phase_noise_at(points: &[PhaseNoisePoint15], freq_hz: f64) -> f64 {
    if freq_hz <= points[0].offset_hz {
        return points[0].dbc_per_hz;
    }
    // Binary search for the bracketing pair (offsets are
    // strictly increasing, checked by the caller): the
    // integrator samples this ~20,000 times over a table
    // of up to 1,024 points, so a linear scan made the
    // total work quadratic in the table size.
    let idx = points.partition_point(|p| p.offset_hz < freq_hz);
    if idx >= points.len() {
        return points[points.len() - 1].dbc_per_hz;
    }
    let (a, b) = (points[idx - 1], points[idx]);
    // Log-ratio via ln_1p: log10 differences cancel
    // for narrow spacing at large offsets.
    let t = ((freq_hz - a.offset_hz) / a.offset_hz).ln_1p()
        / ((b.offset_hz - a.offset_hz) / a.offset_hz).ln_1p();
    a.dbc_per_hz + t * (b.dbc_per_hz - a.dbc_per_hz)
}

/// Integrate phase noise between `from_hz` and `to_hz` and
/// convert to RMS jitter at `carrier_hz`:
/// σφ² = 2·∫10^(L(f)/10) df, σt = σφ/(2π·carrier).
/// Integration is Simpson's rule in log-frequency with a
/// fixed subdivision budget, deterministic for a given
/// table. Points must be strictly increasing in offset.
pub fn phase_noise_jitter15(
    points: &[PhaseNoisePoint15],
    from_hz: f64,
    to_hz: f64,
    carrier_hz: f64,
) -> Option<PhaseNoiseJitter15> {
    if points.len() < 2 || points.len() > MAX_PHASE_NOISE_POINTS {
        return None;
    }
    if !finite_in15(from_hz, 1.0e-3, 1.0e12)
        || !finite_in15(to_hz, 1.0e-3, 1.0e12)
        || to_hz <= from_hz
        || !finite_in15(carrier_hz, 1.0, 1.0e12)
    {
        return None;
    }
    for (i, p) in points.iter().enumerate() {
        if !finite_in15(p.offset_hz, 1.0e-3, 1.0e12)
            || !finite_in15(p.dbc_per_hz, -400.0, 100.0)
            || (i > 0 && p.offset_hz <= points[i - 1].offset_hz)
        {
            return None;
        }
    }
    // Simpson over u = ln f: ∫ g(f) df = ∫ g(e^u) e^u du,
    // split at every table breakpoint inside the band: a
    // single fixed grid over a wide band steps over a
    // narrow spike between breakpoints and reports only
    // the baseline (proof 14). Sub-band widths use ln_1p:
    // ln(to) - ln(from) cancels to 0 for a narrow band at
    // a large offset, reporting zero power and -inf dBc.
    let mut edges: Vec<f64> = vec![from_hz];
    for p in points {
        if p.offset_hz > from_hz && p.offset_hz < to_hz {
            edges.push(p.offset_hz);
        }
    }
    edges.push(to_hz);
    let integrand = |u: f64| {
        let f = u.exp();
        10f64.powf(phase_noise_at(points, f) / 10.0) * f
    };
    // Bounded total work: ~2,000 segments shared across
    // sub-bands, but at least 20 per sub-band so each
    // breakpoint region is actually sampled — with up to
    // 1,023 sub-bands (the point cap) that floor, not the
    // 2,000, is the real bound: ~20,000 segments, each an
    // O(log points) interpolation.
    let sub_bands = edges.len() - 1;
    let segments = (2_000 / sub_bands.max(1)).clamp(20, 2_000) & !1;
    let mut power = 0.0;
    for band in edges.windows(2) {
        let (lo, hi) = (band[0], band[1]);
        let u0 = lo.ln();
        let h = ((hi - lo) / lo).ln_1p() / segments as f64;
        let mut sum = integrand(u0) + integrand(u0 + h * segments as f64);
        for i in 1..segments {
            let weight = if i % 2 == 1 { 4.0 } else { 2.0 };
            sum += weight * integrand(u0 + h * i as f64);
        }
        power += sum * h / 3.0;
    }
    if !power.is_finite() || power <= 0.0 {
        // Zero here is underflow, not silence: refuse
        // rather than report -inf dBc inside Some.
        return None;
    }
    let rms_phase_rad = (2.0 * power).sqrt();
    Some(PhaseNoiseJitter15 {
        integrated_dbc: 10.0 * power.log10(),
        rms_phase_rad,
        rms_phase_deg: rms_phase_rad.to_degrees(),
        rms_time_jitter_secs: rms_phase_rad / (2.0 * std::f64::consts::PI * carrier_hz),
        from_hz,
        to_hz,
    })
}

/// One wander-mask breakpoint: at `tau_secs` the MTIE must
/// not exceed `max_ns`. Between breakpoints the mask is
/// interpolated log-log; outside the table it is clamped.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MaskPoint15 {
    pub tau_secs: f64,
    pub max_ns: f64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MaskCheck15 {
    pub pass: bool,
    pub violations: usize,
    /// Smallest mask/measured ratio (>1 means headroom).
    pub worst_margin_ratio: f64,
    pub worst_tau_secs: f64,
    pub checked: usize,
}

fn mask_at(mask: &[MaskPoint15], tau_secs: f64) -> f64 {
    if tau_secs <= mask[0].tau_secs {
        return mask[0].max_ns;
    }
    for pair in mask.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        if tau_secs <= b.tau_secs {
            let t = ((tau_secs - a.tau_secs) / a.tau_secs).ln_1p()
                / ((b.tau_secs - a.tau_secs) / a.tau_secs).ln_1p();
            return 10f64.powf(a.max_ns.log10() + t * (b.max_ns.log10() - a.max_ns.log10()));
        }
    }
    mask[mask.len() - 1].max_ns
}

/// Check MTIE points against a wander mask (the shape of
/// ITU-T G.8262-style limits, with caller-supplied values).
pub fn timing_mask_check15(mtie: &[MtiePoint15], mask: &[MaskPoint15]) -> Option<MaskCheck15> {
    if mtie.is_empty()
        || mtie.len() > MAX_TAU_POINTS
        || mask.is_empty()
        || mask.len() > MAX_MASK_POINTS
    {
        return None;
    }
    for (i, m) in mask.iter().enumerate() {
        if !finite_in15(m.tau_secs, 1.0e-6, 1.0e9)
            || !finite_in15(m.max_ns, 1.0e-9, 1.0e15)
            || (i > 0 && m.tau_secs <= mask[i - 1].tau_secs)
        {
            return None;
        }
    }
    let mut violations = 0usize;
    let mut worst_margin = f64::INFINITY;
    let mut worst_tau = mtie[0].tau_secs;
    for point in mtie {
        if !finite_in15(point.tau_secs, 1.0e-6, 1.0e9) || !finite_in15(point.mtie_ns, 0.0, 1.0e15) {
            return None;
        }
        let limit = mask_at(mask, point.tau_secs);
        if point.mtie_ns > limit {
            violations += 1;
        }
        let margin = if point.mtie_ns > 0.0 {
            limit / point.mtie_ns
        } else {
            f64::INFINITY
        };
        if margin < worst_margin {
            worst_margin = margin;
            worst_tau = point.tau_secs;
        }
    }
    // An all-zero (or subnormal-against-huge-mask) series
    // has an infinite margin ratio; refuse the non-finite
    // statistic instead of reporting Some(.., inf, ..)
    // (proof 24). A zero point beside a measured point
    // keeps the honest finite worst margin.
    if !worst_margin.is_finite() {
        return None;
    }
    Some(MaskCheck15 {
        pass: violations == 0,
        violations,
        worst_margin_ratio: worst_margin,
        worst_tau_secs: worst_tau,
        checked: mtie.len(),
    })
}

// ---------------------------------------------------------------------
// 3. Satellite TLE parsing, Kepler propagation, passes
// ---------------------------------------------------------------------

/// Gravitational parameter of Earth, km³/s².
pub const EARTH_MU_KM3_S2: f64 = 398_600.441_8;
/// Mean Earth radius used by the spherical model, km.
pub const EARTH_RADIUS_KM15: f64 = 6_371.0;

#[derive(Clone, Debug, PartialEq)]
pub struct Tle15 {
    pub catalog: u32,
    pub classification: char,
    pub epoch_unix_secs: f64,
    pub mean_motion_rev_day: f64,
    pub mean_motion_dot: f64,
    pub bstar: f64,
    pub inclination_deg: f64,
    pub raan_deg: f64,
    pub eccentricity: f64,
    pub arg_perigee_deg: f64,
    pub mean_anomaly_deg: f64,
    pub rev_number: u32,
}

fn tle_field(line: &[u8], start1: usize, end1: usize) -> Option<&str> {
    // 1-based inclusive columns, as in the TLE specification.
    if end1 > line.len() || start1 == 0 || start1 > end1 {
        return None;
    }
    std::str::from_utf8(&line[start1 - 1..end1]).ok()
}

fn tle_f64(line: &[u8], start1: usize, end1: usize) -> Option<f64> {
    let text = tle_field(line, start1, end1)?.trim();
    if text.is_empty() {
        return None;
    }
    let value: f64 = text.parse().ok()?;
    value.is_finite().then_some(value)
}

fn tle_u32(line: &[u8], start1: usize, end1: usize) -> Option<u32> {
    tle_field(line, start1, end1)?.trim().parse().ok()
}

/// Implied-decimal-exponent field such as ` 12345-3` or
/// `-11606-4`: value = ±0.12345 × 10^-3.
fn tle_implied(line: &[u8], start1: usize, end1: usize) -> Option<f64> {
    let text = tle_field(line, start1, end1)?.trim();
    if text.len() < 3 {
        return None;
    }
    let (mantissa, exponent) = text.split_at(text.len() - 2);
    let mantissa: f64 = format!("0.{}", mantissa.trim_start_matches(['+', '-']))
        .parse()
        .ok()?;
    let sign = if text.starts_with('-') { -1.0 } else { 1.0 };
    let exponent: i32 = exponent.parse().ok()?;
    if !(-20..=20).contains(&exponent) {
        return None;
    }
    Some(sign * mantissa * 10f64.powi(exponent))
}

/// TLE checksum: sum of all digits plus 1 per minus sign,
/// modulo 10, over the first 68 columns.
pub fn tle_checksum15(line: &str) -> Option<u32> {
    if line.len() < 68 || !line.is_ascii() {
        return None;
    }
    let sum: u32 = line[..68]
        .chars()
        .map(|c| match c {
            '0'..='9' => c as u32 - '0' as u32,
            '-' => 1,
            _ => 0,
        })
        .sum();
    Some(sum % 10)
}

fn tle_line_ok(line: &str, number: u8) -> bool {
    let bytes = line.as_bytes();
    // Exactly 69 columns: trailing garbage after the
    // checksum is corrupt, not decoration (proof round 3).
    line.len() == 69
        && bytes[0] == number
        && bytes[1] == b' '
        && bytes[68].is_ascii_digit()
        && tle_checksum15(line) == Some((bytes[68] - b'0') as u32)
}

/// Parse and validate a two-line element set. Both lines
/// must carry a correct checksum and agree on the catalog
/// number; orbital elements must be physically sane
/// (0 ≤ e < 0.95, inclination 0..=180, mean motion
/// 0.1..=30 rev/day). Epoch years 57–99 are 19xx, 00–56
/// are 20xx, per the TLE convention.
pub fn tle_parse15(line1: &str, line2: &str) -> Option<Tle15> {
    let line1 = line1.trim_end();
    let line2 = line2.trim_end();
    if !tle_line_ok(line1, b'1') || !tle_line_ok(line2, b'2') {
        return None;
    }
    let (l1, l2) = (line1.as_bytes(), line2.as_bytes());
    let catalog = tle_u32(l1, 3, 7)?;
    if catalog != tle_u32(l2, 3, 7)? {
        return None;
    }
    let classification = tle_field(l1, 8, 8)?.chars().next()?;
    let epoch_year2 = tle_u32(l1, 19, 20)? as i64;
    let epoch_day = tle_f64(l1, 21, 32)?;
    let epoch_year = if epoch_year2 >= 57 {
        1900 + epoch_year2
    } else {
        2000 + epoch_year2
    };
    // Day-of-year must exist in the epoch year: 367 never
    // does, 366.x only in a leap year.
    let max_epoch_day = if crate::time::is_leap_year(epoch_year) {
        367.0
    } else {
        366.0
    };
    if !epoch_day.is_finite() || epoch_day < 1.0 || epoch_day >= max_epoch_day {
        return None;
    }
    let jan1_days = days_from_civil(epoch_year, 1, 1);
    let epoch_unix_secs = jan1_days as f64 * 86_400.0 + (epoch_day - 1.0) * 86_400.0;
    // Corrupt derivative/B* fields are refused, not
    // fabricated as 0.0 (proof round 3).
    let mean_motion_dot = tle_f64(l1, 34, 43)?;
    let bstar = tle_implied(l1, 54, 61)?;
    let inclination_deg = tle_f64(l2, 9, 16)?;
    let raan_deg = tle_f64(l2, 18, 25)?;
    let ecc_text = tle_field(l2, 27, 33)?.trim();
    if ecc_text.is_empty() || !ecc_text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let eccentricity: f64 = format!("0.{ecc_text}").parse().ok()?;
    let arg_perigee_deg = tle_f64(l2, 35, 42)?;
    let mean_anomaly_deg = tle_f64(l2, 44, 51)?;
    let mean_motion_rev_day = tle_f64(l2, 53, 63)?;
    let rev_number = tle_u32(l2, 64, 68)?;
    if !finite_in15(inclination_deg, 0.0, 180.0)
        || !finite_in15(raan_deg, 0.0, 360.0)
        || !finite_in15(eccentricity, 0.0, 0.95)
        || !finite_in15(arg_perigee_deg, 0.0, 360.0)
        || !finite_in15(mean_anomaly_deg, 0.0, 360.0)
        || !finite_in15(mean_motion_rev_day, 0.1, 30.0)
    {
        return None;
    }
    Some(Tle15 {
        catalog,
        classification,
        epoch_unix_secs,
        mean_motion_rev_day,
        mean_motion_dot,
        bstar,
        inclination_deg,
        raan_deg,
        eccentricity,
        arg_perigee_deg,
        mean_anomaly_deg,
        rev_number,
    })
}

impl Tle15 {
    /// Parser-range validity (proof 23): the derived-value
    /// methods below refuse a forged TLE the way
    /// `satellite_state15` already did, instead of
    /// returning inf/negative/NaN as fact.
    fn valid15(&self) -> bool {
        finite_in15(self.mean_motion_rev_day, 0.1, 30.0)
            && finite_in15(self.eccentricity, 0.0, 0.95)
            && self.eccentricity < 0.95
            && finite_in15(self.inclination_deg, 0.0, 180.0)
            && finite_in15(self.raan_deg, 0.0, 360.0)
            && finite_in15(self.arg_perigee_deg, 0.0, 360.0)
            && finite_in15(self.mean_anomaly_deg, 0.0, 360.0)
            && self.epoch_unix_secs.is_finite()
            && self.mean_motion_dot.is_finite()
            && self.bstar.is_finite()
    }

    /// Orbital period in minutes from the mean motion;
    /// 0 for a forged TLE.
    pub fn period_min(&self) -> f64 {
        if !self.valid15() {
            return 0.0;
        }
        1_440.0 / self.mean_motion_rev_day
    }

    /// Semi-major axis, km, from Kepler's third law;
    /// 0 for a forged TLE.
    pub fn semi_major_axis_km(&self) -> f64 {
        if !self.valid15() {
            return 0.0;
        }
        let n = self.mean_motion_rev_day * 2.0 * std::f64::consts::PI / 86_400.0;
        (EARTH_MU_KM3_S2 / (n * n)).cbrt()
    }

    /// (perigee altitude, apogee altitude) in km over the
    /// spherical Earth radius; (0, 0) for a forged TLE.
    pub fn perigee_apogee_km(&self) -> (f64, f64) {
        if !self.valid15() {
            return (0.0, 0.0);
        }
        let a = self.semi_major_axis_km();
        (
            a * (1.0 - self.eccentricity) - EARTH_RADIUS_KM15,
            a * (1.0 + self.eccentricity) - EARTH_RADIUS_KM15,
        )
    }

    /// Ground footprint radius (km) visible above
    /// `min_elevation_deg` at the mean altitude.
    pub fn footprint_radius_km(&self, min_elevation_deg: f64) -> Option<f64> {
        if !self.valid15() || !finite_in15(min_elevation_deg, 0.0, 89.0) {
            return None;
        }
        let r = self.semi_major_axis_km();
        let el = min_elevation_deg.to_radians();
        // Central half-angle of the visible cap.
        let cos_psi = (EARTH_RADIUS_KM15 / r) * el.cos();
        if !(-1.0..=1.0).contains(&cos_psi) {
            return None;
        }
        let psi = cos_psi.acos() - el;
        Some(EARTH_RADIUS_KM15 * psi.max(0.0))
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SatelliteState15 {
    /// Earth-centred inertial position, km.
    pub eci_km: [f64; 3],
    /// Earth-centred inertial velocity, km/s.
    pub eci_km_s: [f64; 3],
    /// Sub-satellite point (spherical Earth).
    pub lat_deg: f64,
    pub lon_deg: f64,
    pub altitude_km: f64,
    pub speed_km_s: f64,
    pub true_anomaly_deg: f64,
}

fn solve_kepler(mean_anomaly_rad: f64, eccentricity: f64) -> f64 {
    let m = mean_anomaly_rad.rem_euclid(2.0 * std::f64::consts::PI);
    let mut e_anom = if eccentricity < 0.8 {
        m
    } else {
        std::f64::consts::PI
    };
    for _ in 0..64 {
        let delta =
            (m - (e_anom - eccentricity * e_anom.sin())) / (1.0 - eccentricity * e_anom.cos());
        e_anom += delta;
        if delta.abs() < 1.0e-12 {
            break;
        }
    }
    e_anom
}

/// Propagate the TLE to `unix_secs` with two-body Kepler
/// motion; with `j2_secular`, the node and perigee also
/// precess at the standard J2 secular rates. Refused more
/// than ±10 years from the TLE epoch, where a mean-element
/// set is meaningless anyway.
pub fn satellite_state15(
    tle: &Tle15,
    unix_secs: i64,
    j2_secular: bool,
) -> Option<SatelliteState15> {
    if !bounded_unix15(unix_secs) {
        return None;
    }
    // A hand-built TLE outside the parser's physical ranges
    // must not propagate into Some(NaN/inf) state.
    if !finite_in15(tle.mean_motion_rev_day, 0.1, 30.0)
        || !finite_in15(tle.eccentricity, 0.0, 0.95)
        || tle.eccentricity >= 0.95
        || !finite_in15(tle.inclination_deg, 0.0, 180.0)
        || !finite_in15(tle.raan_deg, 0.0, 360.0)
        || !finite_in15(tle.arg_perigee_deg, 0.0, 360.0)
        || !finite_in15(tle.mean_anomaly_deg, 0.0, 360.0)
        || !tle.epoch_unix_secs.is_finite()
        || !tle.mean_motion_dot.is_finite()
        || !tle.bstar.is_finite()
    {
        return None;
    }
    let dt = unix_secs as f64 - tle.epoch_unix_secs;
    if !finite_in15(dt, -3.16e8, 3.16e8) {
        return None;
    }
    let a = tle.semi_major_axis_km();
    let e = tle.eccentricity;
    let n = (EARTH_MU_KM3_S2 / a.powi(3)).sqrt();
    let incl = tle.inclination_deg.to_radians();
    let mut raan = tle.raan_deg.to_radians();
    let mut argp = tle.arg_perigee_deg.to_radians();
    if j2_secular {
        const J2: f64 = 1.082_626_68e-3;
        let p = a * (1.0 - e * e);
        let factor = 1.5 * J2 * (EARTH_RADIUS_KM15 / p).powi(2) * n;
        raan += -factor * incl.cos() * dt;
        argp += factor * (2.0 - 2.5 * incl.sin().powi(2)) * dt;
    }
    let mean_anomaly = tle.mean_anomaly_deg.to_radians() + n * dt;
    let e_anom = solve_kepler(mean_anomaly, e);
    let (sin_e, cos_e) = e_anom.sin_cos();
    let r = a * (1.0 - e * cos_e);
    let true_anomaly = (f64::sqrt(1.0 - e * e) * sin_e).atan2(cos_e - e);
    // Perifocal position/velocity.
    let (sin_nu, cos_nu) = true_anomaly.sin_cos();
    let pos_pf = [r * cos_nu, r * sin_nu, 0.0];
    let p = a * (1.0 - e * e);
    let vel_scale = (EARTH_MU_KM3_S2 / p).sqrt();
    let vel_pf = [-vel_scale * sin_nu, vel_scale * (e + cos_nu), 0.0];
    // Rotate perifocal -> ECI: R3(-raan) R1(-incl) R3(-argp).
    let (sin_o, cos_o) = raan.sin_cos();
    let (sin_i, cos_i) = incl.sin_cos();
    let (sin_w, cos_w) = argp.sin_cos();
    let rotate = |v: [f64; 3]| {
        let x1 = cos_w * v[0] - sin_w * v[1];
        let y1 = sin_w * v[0] + cos_w * v[1];
        let z1 = v[2];
        let y2 = cos_i * y1 - sin_i * z1;
        let z2 = sin_i * y1 + cos_i * z1;
        [cos_o * x1 - sin_o * y2, sin_o * x1 + cos_o * y2, z2]
    };
    let eci_km = rotate(pos_pf);
    let eci_km_s = rotate(vel_pf);
    let radius = (eci_km[0].powi(2) + eci_km[1].powi(2) + eci_km[2].powi(2)).sqrt();
    let speed = (eci_km_s[0].powi(2) + eci_km_s[1].powi(2) + eci_km_s[2].powi(2)).sqrt();
    let gmst = gmst_deg(unix_secs)?.to_radians();
    let lon_eci = eci_km[1].atan2(eci_km[0]);
    if !eci_km.iter().chain(&eci_km_s).all(|v| v.is_finite())
        || !radius.is_finite()
        || radius <= 0.0
        || !speed.is_finite()
    {
        return None;
    }
    Some(SatelliteState15 {
        eci_km,
        eci_km_s,
        lat_deg: (eci_km[2] / radius).asin().to_degrees(),
        lon_deg: norm180_15((lon_eci - gmst).to_degrees()),
        altitude_km: radius - EARTH_RADIUS_KM15,
        speed_km_s: speed,
        true_anomaly_deg: norm360_15(true_anomaly.to_degrees()),
    })
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Observer15 {
    pub lat_deg: f64,
    pub lon_deg: f64,
    pub altitude_m: f64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LookAngles15 {
    /// Azimuth clockwise from north, degrees.
    pub azimuth_deg: f64,
    pub elevation_deg: f64,
    pub range_km: f64,
    /// Positive = receding.
    pub range_rate_km_s: f64,
}

fn observer_ecef_km(observer: Observer15) -> Option<[f64; 3]> {
    if !finite_in15(observer.lat_deg, -90.0, 90.0)
        || !finite_in15(observer.lon_deg, -180.0, 180.0)
        || !finite_in15(observer.altitude_m, -500.0, 100_000.0)
    {
        return None;
    }
    let lat = observer.lat_deg.to_radians();
    let lon = observer.lon_deg.to_radians();
    let r = EARTH_RADIUS_KM15 + observer.altitude_m / 1_000.0;
    Some([
        r * lat.cos() * lon.cos(),
        r * lat.cos() * lon.sin(),
        r * lat.sin(),
    ])
}

fn satellite_ecef_km(state: &SatelliteState15, unix_secs: i64) -> Option<[f64; 3]> {
    let gmst = gmst_deg(unix_secs)?.to_radians();
    let (sin_g, cos_g) = gmst.sin_cos();
    Some([
        cos_g * state.eci_km[0] + sin_g * state.eci_km[1],
        -sin_g * state.eci_km[0] + cos_g * state.eci_km[1],
        state.eci_km[2],
    ])
}

/// Topocentric look angles from `observer` to the satellite
/// at `unix_secs` (spherical Earth). Range rate is a
/// centred finite difference over ±1 s.
pub fn satellite_look_angles15(
    tle: &Tle15,
    observer: Observer15,
    unix_secs: i64,
) -> Option<LookAngles15> {
    let obs = observer_ecef_km(observer)?;
    let range_at = |t: i64| -> Option<f64> {
        let state = satellite_state15(tle, t, true)?;
        let sat = satellite_ecef_km(&state, t)?;
        Some(
            ((sat[0] - obs[0]).powi(2) + (sat[1] - obs[1]).powi(2) + (sat[2] - obs[2]).powi(2))
                .sqrt(),
        )
    };
    let state = satellite_state15(tle, unix_secs, true)?;
    let sat = satellite_ecef_km(&state, unix_secs)?;
    let d = [sat[0] - obs[0], sat[1] - obs[1], sat[2] - obs[2]];
    let lat = observer.lat_deg.to_radians();
    let lon = observer.lon_deg.to_radians();
    let east = -lon.sin() * d[0] + lon.cos() * d[1];
    let north = -lat.sin() * lon.cos() * d[0] - lat.sin() * lon.sin() * d[1] + lat.cos() * d[2];
    let up = lat.cos() * lon.cos() * d[0] + lat.cos() * lon.sin() * d[1] + lat.sin() * d[2];
    let range_km = (d[0].powi(2) + d[1].powi(2) + d[2].powi(2)).sqrt();
    // Centred difference where both sides propagate;
    // one-sided at the propagation boundary instead of a
    // fabricated exact 0.0 for a moving satellite
    // (proof 14).
    let range_rate_km_s = match (
        unix_secs.checked_add(1).and_then(range_at),
        unix_secs.checked_sub(1).and_then(range_at),
    ) {
        (Some(after), Some(before)) => (after - before) / 2.0,
        (Some(after), None) => after - range_km,
        (None, Some(before)) => range_km - before,
        (None, None) => return None,
    };
    Some(LookAngles15 {
        azimuth_deg: norm360_15(east.atan2(north).to_degrees()),
        elevation_deg: (up / range_km).asin().to_degrees(),
        range_km,
        range_rate_km_s,
    })
}

/// Whether the satellite is sunlit under a cylindrical
/// Earth-shadow model with a low-precision solar direction.
pub fn satellite_sunlit15(tle: &Tle15, unix_secs: i64) -> Option<bool> {
    let state = satellite_state15(tle, unix_secs, true)?;
    // Low-precision Sun ecliptic longitude (mean + equation
    // of centre), then equatorial direction.
    let days = unix_secs as f64 / 86_400.0 - 10_957.5; // days since J2000.0 approx
    let mean_long = norm360_15(280.460 + 0.985_647_4 * days);
    let anomaly = (357.528 + 0.985_600_3 * days).to_radians();
    let ecliptic_long =
        (mean_long + 1.915 * anomaly.sin() + 0.020 * (2.0 * anomaly).sin()).to_radians();
    let obliquity = 23.439f64.to_radians();
    let sun_dir = [
        ecliptic_long.cos(),
        obliquity.cos() * ecliptic_long.sin(),
        obliquity.sin() * ecliptic_long.sin(),
    ];
    let pos = state.eci_km;
    let along = pos[0] * sun_dir[0] + pos[1] * sun_dir[1] + pos[2] * sun_dir[2];
    if along >= 0.0 {
        return Some(true);
    }
    let perp_sq = pos[0].powi(2) + pos[1].powi(2) + pos[2].powi(2) - along * along;
    Some(perp_sq > EARTH_RADIUS_KM15 * EARTH_RADIUS_KM15)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SatellitePass15 {
    /// Acquisition / loss of signal (elevation crossing
    /// `min_elevation_deg`), unix seconds.
    pub aos_unix: i64,
    pub los_unix: i64,
    pub max_elevation_deg: f64,
    pub max_elevation_unix: i64,
    pub aos_azimuth_deg: f64,
    pub los_azimuth_deg: f64,
}

/// Find passes above `min_elevation_deg` in
/// `[start_unix, start_unix + window_secs]` by scanning at
/// `step_secs` (≥ 5 s, window ≤ 7 days) and bisecting the
/// horizon crossings to the second. A pass already in
/// progress at the window start is reported from the
/// start, and one still in progress at the window end is
/// reported clipped to the end.
pub fn satellite_passes15(
    tle: &Tle15,
    observer: Observer15,
    start_unix: i64,
    window_secs: i64,
    step_secs: i64,
    min_elevation_deg: f64,
) -> Option<Vec<SatellitePass15>> {
    if !bounded_unix15(start_unix)
        || !(60..=MAX_PASS_WINDOW_SECS).contains(&window_secs)
        || !(5..=600).contains(&step_secs)
        || !finite_in15(min_elevation_deg, -5.0, 89.0)
    {
        return None;
    }
    observer_ecef_km(observer)?;
    let elevation =
        |t: i64| -> Option<f64> { Some(satellite_look_angles15(tle, observer, t)?.elevation_deg) };
    let end_unix = start_unix.checked_add(window_secs)?;
    let refine_crossing = |mut lo: i64, mut hi: i64, rising: bool| -> Option<i64> {
        // Invariant: elevation(lo) and elevation(hi) straddle
        // the threshold in the `rising` sense.
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            let above = elevation(mid)? >= min_elevation_deg;
            if above == rising {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        Some(if rising { hi } else { lo })
    };
    let mut passes = Vec::new();
    let mut t = start_unix;
    let mut prev_elev = elevation(t)?;
    let mut aos: Option<i64> = if prev_elev >= min_elevation_deg {
        Some(start_unix)
    } else {
        None
    };
    while t < end_unix {
        let next = (t + step_secs).min(end_unix);
        let elev = elevation(next)?;
        if aos.is_none() && elev >= min_elevation_deg && prev_elev < min_elevation_deg {
            aos = Some(refine_crossing(t, next, true)?);
        } else if let Some(aos_t) = aos {
            if elev < min_elevation_deg && prev_elev >= min_elevation_deg {
                let los_t = refine_crossing(t, next, false)?;
                // Golden-section search for the peak.
                let (mut a, mut b) = (aos_t as f64, los_t as f64);
                let gr = (5.0f64.sqrt() - 1.0) / 2.0;
                let mut c = b - gr * (b - a);
                let mut d = a + gr * (b - a);
                for _ in 0..48 {
                    if elevation(c.round() as i64)? < elevation(d.round() as i64)? {
                        a = c;
                        c = d;
                        d = a + gr * (b - a);
                    } else {
                        b = d;
                        d = c;
                        c = b - gr * (b - a);
                    }
                }
                let max_at = ((a + b) / 2.0).round() as i64;
                passes.push(SatellitePass15 {
                    aos_unix: aos_t,
                    los_unix: los_t,
                    max_elevation_deg: elevation(max_at)?,
                    max_elevation_unix: max_at,
                    aos_azimuth_deg: satellite_look_angles15(tle, observer, aos_t)?.azimuth_deg,
                    los_azimuth_deg: satellite_look_angles15(tle, observer, los_t)?.azimuth_deg,
                });
                if passes.len() >= MAX_PASSES {
                    return Some(passes);
                }
                aos = None;
            }
        }
        prev_elev = elev;
        t = next;
    }
    // A pass still in progress at the window end is
    // reported clipped to the end, symmetric with a pass
    // already in progress at the start (proof 14: it
    // previously vanished, falsely reporting no pass).
    if let Some(aos_t) = aos {
        if passes.len() < MAX_PASSES {
            let los_t = end_unix;
            let (mut a, mut b) = (aos_t as f64, los_t as f64);
            let gr = (5.0f64.sqrt() - 1.0) / 2.0;
            let mut c = b - gr * (b - a);
            let mut d = a + gr * (b - a);
            for _ in 0..48 {
                if elevation(c.round() as i64)? < elevation(d.round() as i64)? {
                    a = c;
                    c = d;
                    d = a + gr * (b - a);
                } else {
                    b = d;
                    d = c;
                    c = b - gr * (b - a);
                }
            }
            let max_at = ((a + b) / 2.0).round() as i64;
            passes.push(SatellitePass15 {
                aos_unix: aos_t,
                los_unix: los_t,
                max_elevation_deg: elevation(max_at)?,
                max_elevation_unix: max_at,
                aos_azimuth_deg: satellite_look_angles15(tle, observer, aos_t)?.azimuth_deg,
                los_azimuth_deg: satellite_look_angles15(tle, observer, los_t)?.azimuth_deg,
            });
        }
    }
    Some(passes)
}

// ---------------------------------------------------------------------
// 4. systemd OnCalendar expressions
// ---------------------------------------------------------------------

/// A parsed systemd `OnCalendar` expression (subset:
/// weekday, date and time fields; no timezone suffix, no
/// fractional seconds). Times of day are precomputed
/// sorted seconds-of-day, at most 86,400 of them.
#[derive(Clone, Debug, PartialEq)]
pub struct OnCalendar15 {
    /// Indexed 0 = Sunday .. 6 = Saturday; `None` = any.
    pub weekdays: Option<[bool; 7]>,
    /// `None` = any year.
    pub years: Option<Vec<i64>>,
    pub months: [bool; 13],
    /// Day-of-month set, 1..=31.
    pub days: [bool; 32],
    /// `~n` days: n-th day from the end of the month
    /// (1 = last day). Combined with `days` by OR.
    pub last_days: [bool; 32],
    pub times_of_day_secs: Vec<u32>,
}

const WEEKDAY_NAMES15: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

fn parse_weekday_token(token: &str) -> Option<usize> {
    WEEKDAY_NAMES15
        .iter()
        .position(|name| name.eq_ignore_ascii_case(token))
}

fn parse_weekday_field(field: &str) -> Option<[bool; 7]> {
    let mut days = [false; 7];
    for part in field.split(',') {
        if part.is_empty() {
            return None;
        }
        if let Some((from, to)) = part.split_once("..") {
            let (from, to) = (parse_weekday_token(from)?, parse_weekday_token(to)?);
            // Ranges may wrap (Fri..Mon) as in systemd.
            let mut d = from;
            loop {
                days[d] = true;
                if d == to {
                    break;
                }
                d = (d + 1) % 7;
            }
        } else {
            days[parse_weekday_token(part)?] = true;
        }
    }
    Some(days)
}

/// Parse one numeric field (`*`, `a`, `a..b`, `a/n`,
/// `*/n`, `a..b/n`, comma lists) into a boolean set
/// indexed by value. Values must lie in `lo..=hi`.
fn parse_numeric_field(field: &str, lo: i64, hi: i64, set: &mut dyn FnMut(i64)) -> Option<()> {
    if field.is_empty() {
        return None;
    }
    for part in field.split(',') {
        if part.is_empty() {
            return None;
        }
        let (range, step) = match part.split_once('/') {
            Some((range, step)) => {
                let step: i64 = step.parse().ok()?;
                if !(1..=100_000).contains(&step) {
                    return None;
                }
                (range, step)
            }
            None => (part, 1),
        };
        let (from, to) = if range == "*" {
            (lo, hi)
        } else if let Some((from, to)) = range.split_once("..") {
            (from.parse::<i64>().ok()?, to.parse::<i64>().ok()?)
        } else {
            let value: i64 = range.parse().ok()?;
            // `a/n` means a..hi step n (systemd semantics);
            // a bare `a` is just itself.
            if part.contains('/') {
                (value, hi)
            } else {
                (value, value)
            }
        };
        if from < lo || to > hi || from > to {
            return None;
        }
        let mut value = from;
        let mut guard = 0usize;
        while value <= to {
            set(value);
            guard += 1;
            if guard > 100_000 {
                return None;
            }
            value = value.checked_add(step)?;
        }
    }
    Some(())
}

fn oncalendar_shortcut(name: &str) -> Option<&'static str> {
    Some(match name {
        "minutely" => "*-*-* *:*:00",
        "hourly" => "*-*-* *:00:00",
        "daily" => "*-*-* 00:00:00",
        "weekly" => "Mon *-*-* 00:00:00",
        "monthly" => "*-*-01 00:00:00",
        "yearly" | "annually" => "*-01-01 00:00:00",
        "quarterly" => "*-01,04,07,10-01 00:00:00",
        "semiannually" => "*-01,07-01 00:00:00",
        _ => return None,
    })
}

/// Parse a systemd calendar expression: an optional weekday
/// field (`Mon`, `Mon..Fri`, `Mon,Wed,Fri`), an optional
/// date field (`2026-12-25`, `*-*-01`, `*-*~01` for the
/// last day of the month, ranges/lists/repetition), and an
/// optional time field (`09:00`, `09:00:00`, `*:0/15:00`).
/// Shortcuts (`daily`, `weekly`, …) are supported. A
/// missing date means every day; a missing time means
/// midnight. Years are restricted to 1970..=9999.
pub fn oncalendar_parse15(text: &str) -> Option<OnCalendar15> {
    let text = text.trim();
    if text.is_empty()
        || text.chars().count() > MAX_ONCALENDAR_CHARS
        || text.chars().any(|c| c.is_control())
    {
        return None;
    }
    if let Some(expanded) = oncalendar_shortcut(&text.to_ascii_lowercase()) {
        return oncalendar_parse15(expanded);
    }
    let mut weekdays = None;
    let mut years: Option<Vec<i64>> = None;
    let mut months = [false; 13];
    let mut days = [false; 32];
    let mut last_days = [false; 32];
    let mut have_date = false;
    let mut times: Option<Vec<u32>> = None;

    for field in text.split_whitespace() {
        if field.contains(':') {
            if times.is_some() {
                return None;
            }
            let parts: Vec<&str> = field.split(':').collect();
            if parts.len() != 2 && parts.len() != 3 {
                return None;
            }
            let mut hours = [false; 24];
            let mut minutes = [false; 60];
            let mut seconds = [false; 60];
            parse_numeric_field(parts[0], 0, 23, &mut |v| hours[v as usize] = true)?;
            parse_numeric_field(parts[1], 0, 59, &mut |v| minutes[v as usize] = true)?;
            if parts.len() == 3 {
                parse_numeric_field(parts[2], 0, 59, &mut |v| seconds[v as usize] = true)?;
            } else {
                seconds[0] = true;
            }
            let mut list = Vec::new();
            for (h, &on) in hours.iter().enumerate() {
                if !on {
                    continue;
                }
                for (m, &on) in minutes.iter().enumerate() {
                    if !on {
                        continue;
                    }
                    for (s, &on) in seconds.iter().enumerate() {
                        if on {
                            list.push((h * 3600 + m * 60 + s) as u32);
                        }
                    }
                }
            }
            if list.is_empty() {
                return None;
            }
            times = Some(list);
        } else if field.contains('-') || field.contains('~') {
            if have_date {
                return None;
            }
            have_date = true;
            // `*-*~01` joins month and ~day; normalise to
            // the three-part `*-*-~01` form.
            let normalized;
            let field = if field.contains('~') && !field.contains("-~") {
                normalized = field.replacen('~', "-~", 1);
                normalized.as_str()
            } else {
                field
            };
            let parts: Vec<&str> = field.split('-').collect();
            if parts.len() != 3 {
                return None;
            }
            if parts[0] != "*" {
                let mut collected = Vec::new();
                parse_numeric_field(parts[0], 1970, 9999, &mut |v| collected.push(v))?;
                if collected.is_empty() || collected.len() > MAX_ONCALENDAR_YEARS {
                    return None;
                }
                collected.sort_unstable();
                collected.dedup();
                years = Some(collected);
            }
            parse_numeric_field(parts[1], 1, 12, &mut |v| months[v as usize] = true)?;
            let day_field = parts[2];
            if let Some(rest) = day_field.strip_prefix('~') {
                // `~01`, `~01..03`, lists thereof: days from
                // the end of the month.
                parse_numeric_field(rest, 1, 31, &mut |v| last_days[v as usize] = true)?;
            } else if day_field.contains('~') {
                return None;
            } else {
                parse_numeric_field(day_field, 1, 31, &mut |v| days[v as usize] = true)?;
            }
        } else {
            if weekdays.is_some() {
                return None;
            }
            weekdays = Some(parse_weekday_field(field)?);
        }
    }
    if !have_date {
        months = [true; 13];
        days = [true; 32];
    }
    if !months[1..].iter().any(|on| *on)
        || (!days[1..].iter().any(|on| *on) && !last_days[1..].iter().any(|on| *on))
    {
        return None;
    }
    Some(OnCalendar15 {
        weekdays,
        years,
        months,
        days,
        last_days,
        times_of_day_secs: times.unwrap_or_else(|| vec![0]),
    })
}

impl OnCalendar15 {
    /// Fields are public, so readers revalidate a possibly
    /// forged expression: times must be a strictly
    /// increasing set of seconds-of-day (the binary search
    /// in `matches`/`next_after` relies on it), the year
    /// list must be within the parser's cap and sorted,
    /// and some month/day must be selected.
    fn valid15(&self) -> bool {
        if self.times_of_day_secs.is_empty()
            || self.times_of_day_secs.len() > 86_400
            || self.times_of_day_secs.iter().any(|t| *t > 86_399)
            || self.times_of_day_secs.windows(2).any(|w| w[1] <= w[0])
        {
            return false;
        }
        if let Some(years) = &self.years {
            if years.is_empty()
                || years.len() > MAX_ONCALENDAR_YEARS
                || years.iter().any(|y| !(1970..=9999).contains(y))
                || years.windows(2).any(|w| w[1] <= w[0])
            {
                return false;
            }
        }
        if let Some(weekdays) = &self.weekdays {
            if !weekdays.iter().any(|on| *on) {
                return false;
            }
        }
        self.months[1..].iter().any(|on| *on)
            && (self.days[1..].iter().any(|on| *on) || self.last_days[1..].iter().any(|on| *on))
    }

    fn date_matches(&self, date: CivilDate) -> bool {
        if let Some(years) = &self.years {
            if !years.contains(&date.year) {
                return false;
            }
        }
        if !self.months[date.month as usize] {
            return false;
        }
        let month_len = crate::time::days_in_month(date.year, date.month);
        let from_end = month_len + 1 - date.day;
        if !self.days[date.day as usize] && !(from_end <= 31 && self.last_days[from_end as usize]) {
            return false;
        }
        if let Some(weekdays) = &self.weekdays {
            if !weekdays[date.weekday() as usize] {
                return false;
            }
        }
        true
    }

    /// Whether the local time at `unix_secs` (fixed offset
    /// `offset_min` minutes east of UTC) matches.
    pub fn matches(&self, unix_secs: i64, offset_min: i32) -> bool {
        if !self.valid15() || !bounded_unix15(unix_secs) || offset_min.unsigned_abs() > 14 * 60 {
            return false;
        }
        let local = unix_secs + offset_min as i64 * 60;
        let day_count = local.div_euclid(86_400);
        let secs_of_day = local.rem_euclid(86_400) as u32;
        let Some(date) = CivilDate::from_days(day_count) else {
            return false;
        };
        self.date_matches(date) && self.times_of_day_secs.binary_search(&secs_of_day).is_ok()
    }

    /// Next elapse strictly after `after_unix` at a fixed
    /// UTC offset, searching at most ~11 years of days.
    /// `None` when nothing matches inside that horizon
    /// (e.g. a year set entirely in the past, or Feb 30).
    pub fn next_after(&self, after_unix: i64, offset_min: i32) -> Option<i64> {
        if !self.valid15() || !bounded_unix15(after_unix) || offset_min.unsigned_abs() > 14 * 60 {
            return None;
        }
        let offset_secs = offset_min as i64 * 60;
        let local = after_unix.checked_add(offset_secs)?;
        let start_day = local.div_euclid(86_400);
        let start_secs = local.rem_euclid(86_400) as u32;
        // Jump straight to the first candidate year when the
        // year set lies wholly in the future.
        let mut day_count = start_day;
        if let Some(years) = &self.years {
            let (current_year, _, _) = civil_from_days(start_day);
            if years.iter().all(|y| *y < current_year) {
                return None;
            }
            // Jump only when the current year itself is not
            // listed; otherwise it may still hold matches
            // (proof round 3: "2026,2028-12-25" skipped 2026).
            if !years.contains(&current_year) {
                if let Some(first) = years.iter().find(|y| **y > current_year) {
                    let jump = days_from_civil(*first, 1, 1);
                    if jump > day_count {
                        day_count = jump;
                    }
                }
            }
        }
        for _ in 0..4_100 {
            let date = CivilDate::from_days(day_count)?;
            if date.year > 9999 {
                return None;
            }
            if let Some(years) = &self.years {
                if years.iter().all(|y| *y < date.year) {
                    return None;
                }
            }
            if self.date_matches(date) {
                let threshold = if day_count == start_day {
                    start_secs
                } else {
                    // Any time today; use a sentinel below 0
                    // by searching for the first entry > -1,
                    // i.e. index 0.
                    u32::MAX
                };
                let idx = if threshold == u32::MAX {
                    0
                } else {
                    match self.times_of_day_secs.binary_search(&threshold) {
                        Ok(i) => i + 1,
                        Err(i) => i,
                    }
                };
                if let Some(secs) = self.times_of_day_secs.get(idx) {
                    let result = day_count
                        .checked_mul(86_400)?
                        .checked_add(*secs as i64)?
                        .checked_sub(offset_secs)?;
                    if result > after_unix {
                        return Some(result);
                    }
                }
            }
            day_count = day_count.checked_add(1)?;
        }
        None
    }

    /// The next `count` elapses after `after_unix`.
    pub fn next_n(&self, after_unix: i64, offset_min: i32, count: usize) -> Option<Vec<i64>> {
        if count == 0 || count > MAX_ONCALENDAR_NEXT {
            return None;
        }
        let mut out = Vec::with_capacity(count);
        let mut cursor = after_unix;
        for _ in 0..count {
            let next = self.next_after(cursor, offset_min)?;
            out.push(next);
            cursor = next;
        }
        Some(out)
    }

    /// Short human description, e.g.
    /// `Mon..Fri *-*-* 09:00:00 (3 times/day)`.
    pub fn describe(&self) -> String {
        // A forged expression its own valid15 rejects must
        // not describe as a plausible schedule (proof 23;
        // leap16 describe_day_rule16 precedent).
        if !self.valid15() {
            return "invalid calendar expression".to_string();
        }
        let mut parts: Vec<String> = Vec::new();
        if let Some(weekdays) = &self.weekdays {
            let names: Vec<&str> = (0..7)
                .filter(|d| weekdays[*d])
                .map(|d| WEEKDAY_NAMES15[d])
                .collect();
            parts.push(names.join(","));
        }
        let years = match &self.years {
            None => "*".to_string(),
            Some(years) if years.len() == 1 => years[0].to_string(),
            Some(years) => format!("{} years", years.len()),
        };
        let month_count = self.months[1..].iter().filter(|on| **on).count();
        let months = if month_count == 12 {
            "*".to_string()
        } else {
            (1..=12)
                .filter(|m| self.months[*m])
                .map(|m| format!("{m:02}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        let day_count = self.days[1..].iter().filter(|on| **on).count();
        let last_count = self.last_days[1..].iter().filter(|on| **on).count();
        let days = if day_count == 31 && last_count == 0 {
            "*".to_string()
        } else if last_count > 0 && day_count == 0 {
            let offsets: Vec<String> = (1..=31)
                .filter(|d| self.last_days[*d])
                .map(|d| format!("~{d:02}"))
                .collect();
            offsets.join(",")
        } else {
            format!("{day_count} days")
        };
        parts.push(format!("{years}-{months}-{days}"));
        let first = self.times_of_day_secs.first().copied().unwrap_or(0);
        parts.push(format!(
            "{:02}:{:02}:{:02}",
            first / 3600,
            (first % 3600) / 60,
            first % 60
        ));
        if self.times_of_day_secs.len() > 1 {
            parts.push(format!("({} times/day)", self.times_of_day_secs.len()));
        }
        parts.join(" ")
    }
}

/// Convenience: parse `text` and find its next elapse.
pub fn oncalendar_next15(text: &str, after_unix: i64, offset_min: i32) -> Option<i64> {
    oncalendar_parse15(text)?.next_after(after_unix, offset_min)
}

// ---------------------------------------------------------------------
// 5. Further calendars: Bahá'í, Armenian, Egyptian, Fasli,
//    Nanakshahi, and era years
// ---------------------------------------------------------------------

fn valid_civil15(date: CivilDate) -> bool {
    CivilDate::new(date.year, date.month, date.day) == Some(date)
}

/// Day count (days since 1970-01-01) of a Julian Day Number.
fn days_from_jdn(jdn: i64) -> i64 {
    jdn - 2_440_588
}

// --- 365-day wandering calendars (Armenian, Egyptian) ---

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WanderingDate15 {
    pub year: i64,
    /// 1..=12 regular months, 13 = epagomenal days.
    pub month: u32,
    pub day: u32,
}

fn wandering_from_gregorian(date: CivilDate, epoch_jdn: i64) -> Option<WanderingDate15> {
    if !valid_civil15(date) {
        return None;
    }
    let elapsed = date.to_days().checked_sub(days_from_jdn(epoch_jdn))?;
    let year = elapsed.div_euclid(365) + 1;
    let day_of_year = elapsed.rem_euclid(365) as u32; // 0-based
    let (month, day) = if day_of_year < 360 {
        (day_of_year / 30 + 1, day_of_year % 30 + 1)
    } else {
        (13, day_of_year - 360 + 1)
    };
    Some(WanderingDate15 { year, month, day })
}

fn gregorian_from_wandering(date: WanderingDate15, epoch_jdn: i64) -> Option<CivilDate> {
    if date.year.unsigned_abs() > 20_000
        || !(1..=13).contains(&date.month)
        || date.day == 0
        || date.day > if date.month == 13 { 5 } else { 30 }
    {
        return None;
    }
    let day_of_year = if date.month == 13 {
        360 + date.day - 1
    } else {
        (date.month - 1) * 30 + date.day - 1
    } as i64;
    let days = days_from_jdn(epoch_jdn)
        .checked_add((date.year - 1).checked_mul(365)?)?
        .checked_add(day_of_year)?;
    CivilDate::from_days(days)
}

pub const ARMENIAN_MONTHS15: [&str; 13] = [
    "Navasard", "Hori", "Sahmi", "Tre", "Kaghots", "Arats", "Mehekani", "Areg", "Ahekani",
    "Mareri", "Margats", "Hrotits", "Avelyats",
];

/// Armenian calendar: 12×30 + 5 epagomenal days, epoch
/// 1 Navasard 1 = 11 July 552 (Julian), JDN 1922868. The
/// wandering year drifts against the seasons; the modern
/// fixed Armenian calendar is a different system.
pub fn armenian_from_gregorian15(date: CivilDate) -> Option<WanderingDate15> {
    wandering_from_gregorian(date, 1_922_868)
}

pub fn gregorian_from_armenian15(date: WanderingDate15) -> Option<CivilDate> {
    gregorian_from_wandering(date, 1_922_868)
}

pub const EGYPTIAN_MONTHS15: [&str; 13] = [
    "Thoth",
    "Phaophi",
    "Athyr",
    "Choiak",
    "Tybi",
    "Mechir",
    "Phamenoth",
    "Pharmuthi",
    "Pachon",
    "Payni",
    "Epiphi",
    "Mesore",
    "Epagomenal",
];

/// Egyptian civil calendar in the Nabonassar era:
/// 12×30 + 5, epoch 1 Thoth year 1 = 26 February 747 BCE
/// (Julian), JDN 1448638.
pub fn egyptian_from_gregorian15(date: CivilDate) -> Option<WanderingDate15> {
    wandering_from_gregorian(date, 1_448_638)
}

pub fn gregorian_from_egyptian15(date: WanderingDate15) -> Option<CivilDate> {
    gregorian_from_wandering(date, 1_448_638)
}

// --- Years anchored to a fixed spring new year ---

/// For a calendar whose year `y` starts on 21 March of
/// Gregorian year `epoch_gregorian_year + y - 1`, return
/// (year, 0-based day of year, year length in days).
fn spring_anchored(date: CivilDate, epoch_gregorian_year: i64) -> Option<(i64, i64, i64)> {
    if !valid_civil15(date) {
        return None;
    }
    let start_this = days_from_civil(date.year, 3, 21);
    let (start, gregorian_start_year) = if date.to_days() >= start_this {
        (start_this, date.year)
    } else {
        (days_from_civil(date.year - 1, 3, 21), date.year - 1)
    };
    let next_start = days_from_civil(gregorian_start_year + 1, 3, 21);
    Some((
        gregorian_start_year - epoch_gregorian_year + 1,
        date.to_days() - start,
        next_start - start,
    ))
}

fn spring_anchored_inverse(
    year: i64,
    day_of_year: i64,
    epoch_gregorian_year: i64,
) -> Option<CivilDate> {
    if year.unsigned_abs() > 20_000 || !(0..366).contains(&day_of_year) {
        return None;
    }
    let start_year = epoch_gregorian_year.checked_add(year - 1)?;
    let start = days_from_civil(start_year, 3, 21);
    let length = days_from_civil(start_year + 1, 3, 21) - start;
    if day_of_year >= length {
        return None;
    }
    CivilDate::from_days(start.checked_add(day_of_year)?)
}

pub const BAHAI_MONTHS15: [&str; 19] = [
    "Bahá",
    "Jalál",
    "Jamál",
    "ʻAzamat",
    "Núr",
    "Rahmat",
    "Kalimát",
    "Kamál",
    "Asmáʼ",
    "ʻIzzat",
    "Mashíyyat",
    "ʻIlm",
    "Qudrat",
    "Qawl",
    "Masáʼil",
    "Sharaf",
    "Sultán",
    "Mulk",
    "ʻAláʼ",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BahaiDate15 {
    /// Bahá'í Era year (1 = 1844–45).
    pub year: i64,
    /// 1..=19, or 0 for Ayyám-i-Há (the intercalary days
    /// between months 18 and 19).
    pub month: u32,
    pub day: u32,
    /// Position in the 19-year Váhid cycle, 1..=19.
    pub year_of_vahid: u32,
    /// Váhid number within the 361-year Kull-i-Shay.
    pub vahid: i64,
    /// Kull-i-Shay number (361-year cycle), 1-based.
    pub kull_i_shay: i64,
}

/// Bahá'í date under the arithmetic model: 19 months of 19
/// days plus 4–5 Ayyám-i-Há, year starting 21 March
/// (fixed Naw-Rúz; the official calendar follows the
/// Tehran equinox, which can shift the new year by a day).
pub fn bahai_from_gregorian15(date: CivilDate) -> Option<BahaiDate15> {
    let (year, day_of_year, year_length) = spring_anchored(date, 1844)?;
    let intercalary = year_length - 361; // 4 or 5
    let (month, day) = if day_of_year < 18 * 19 {
        ((day_of_year / 19 + 1) as u32, (day_of_year % 19 + 1) as u32)
    } else if day_of_year < 18 * 19 + intercalary {
        (0, (day_of_year - 18 * 19 + 1) as u32)
    } else {
        (19, (day_of_year - 18 * 19 - intercalary + 1) as u32)
    };
    let zero_based = year - 1;
    Some(BahaiDate15 {
        year,
        month,
        day,
        year_of_vahid: (zero_based.rem_euclid(19) + 1) as u32,
        vahid: zero_based.rem_euclid(361) / 19 + 1,
        kull_i_shay: zero_based.div_euclid(361) + 1,
    })
}

pub fn gregorian_from_bahai15(date: BahaiDate15) -> Option<CivilDate> {
    // Range-check before any year arithmetic: extreme
    // forged years panicked on `date.year - 1` and
    // `start_year + 1` (proof round 7). The Vahid /
    // Kull-i-Shay fields must agree with the year, as
    // `bahai_from_gregorian15` derives them.
    let zero_based = date.year.checked_sub(1)?;
    if date.year.unsigned_abs() > 20_000
        || date.month > 19
        || date.day == 0
        || date.day > 19
        || date.year_of_vahid != (zero_based.rem_euclid(19) + 1) as u32
        || date.vahid != zero_based.rem_euclid(361) / 19 + 1
        || date.kull_i_shay != zero_based.div_euclid(361) + 1
    {
        return None;
    }
    // Intercalary length depends on the Gregorian span.
    let start_year = 1844i64.checked_add(date.year - 1)?;
    let year_length = days_from_civil(start_year + 1, 3, 21) - days_from_civil(start_year, 3, 21);
    let intercalary = year_length - 361;
    let day_of_year = match date.month {
        0 => {
            if date.day as i64 > intercalary {
                return None;
            }
            18 * 19 + date.day as i64 - 1
        }
        19 => 18 * 19 + intercalary + date.day as i64 - 1,
        m => (m as i64 - 1) * 19 + date.day as i64 - 1,
    };
    spring_anchored_inverse(date.year, day_of_year, 1844)
}

pub const FASLI_MONTHS15: [&str; 13] = [
    "Farvardin",
    "Ordibehesht",
    "Khordad",
    "Tir",
    "Mordad",
    "Shahrivar",
    "Mehr",
    "Aban",
    "Azar",
    "Dey",
    "Bahman",
    "Esfand",
    "Gatha",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FasliDate15 {
    /// Yazdegerdi year (1 = 632–33 CE).
    pub year: i64,
    /// 1..=12, or 13 for the Gatha epagomenal days.
    pub month: u32,
    pub day: u32,
}

/// Zoroastrian Fasli calendar: 12×30 + 5 (6 in leap years)
/// Gatha days, Farvardin 1 fixed to 21 March, so the year
/// tracks the Gregorian leap cycle. (The Qadimi/Shenshai
/// wandering variants are not modelled.)
pub fn fasli_from_gregorian15(date: CivilDate) -> Option<FasliDate15> {
    let (year, day_of_year, _) = spring_anchored(date, 632)?;
    let (month, day) = if day_of_year < 360 {
        ((day_of_year / 30 + 1) as u32, (day_of_year % 30 + 1) as u32)
    } else {
        (13, (day_of_year - 360 + 1) as u32)
    };
    Some(FasliDate15 { year, month, day })
}

pub fn gregorian_from_fasli15(date: FasliDate15) -> Option<CivilDate> {
    if !(1..=13).contains(&date.month) || date.day == 0 || date.day > 30 {
        return None;
    }
    if date.month == 13 && date.day > 6 {
        return None;
    }
    let day_of_year = if date.month == 13 {
        360 + date.day as i64 - 1
    } else {
        (date.month as i64 - 1) * 30 + date.day as i64 - 1
    };
    // The inverse check rejects a 6th Gatha day in a
    // 365-day year (day_of_year 365 >= length).
    spring_anchored_inverse(date.year, day_of_year, 632)
}

// --- Nanakshahi ---

pub const NANAKSHAHI_MONTHS15: [&str; 12] = [
    "Chet", "Vaisakh", "Jeth", "Harh", "Sawan", "Bhadon", "Assu", "Katak", "Maghar", "Poh", "Magh",
    "Phaggan",
];

/// Month lengths; Phaggan gains a day when the February it
/// contains is a Gregorian leap February.
const NANAKSHAHI_LENGTHS15: [u32; 12] = [30, 31, 31, 31, 31, 31, 30, 30, 30, 30, 30, 30];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NanakshahiDate15 {
    /// Nanakshahi year (1 = 1469–70).
    pub year: i64,
    pub month: u32,
    pub day: u32,
}

fn nanakshahi_year_start(gregorian_year: i64) -> i64 {
    days_from_civil(gregorian_year, 3, 14)
}

fn nanakshahi_month_length(start_gregorian_year: i64, month: u32) -> u32 {
    let base = NANAKSHAHI_LENGTHS15[(month - 1) as usize];
    if month == 12 && crate::time::is_leap_year(start_gregorian_year + 1) {
        base + 1
    } else {
        base
    }
}

/// Nanakshahi (Sikh) solar calendar: fixed month lengths,
/// 1 Chet = 14 March, era from 1469.
pub fn nanakshahi_from_gregorian15(date: CivilDate) -> Option<NanakshahiDate15> {
    if !valid_civil15(date) {
        return None;
    }
    let start_year = if date.to_days() >= nanakshahi_year_start(date.year) {
        date.year
    } else {
        date.year - 1
    };
    let mut remaining = date.to_days() - nanakshahi_year_start(start_year);
    for month in 1..=12u32 {
        let length = nanakshahi_month_length(start_year, month) as i64;
        if remaining < length {
            return Some(NanakshahiDate15 {
                year: start_year - 1469 + 1,
                month,
                day: (remaining + 1) as u32,
            });
        }
        remaining -= length;
    }
    None
}

pub fn gregorian_from_nanakshahi15(date: NanakshahiDate15) -> Option<CivilDate> {
    if date.year.unsigned_abs() > 20_000 || !(1..=12).contains(&date.month) || date.day == 0 {
        return None;
    }
    let start_year = 1469i64.checked_add(date.year - 1)?;
    if date.day > nanakshahi_month_length(start_year, date.month) {
        return None;
    }
    let mut offset = date.day as i64 - 1;
    for month in 1..date.month {
        offset += nanakshahi_month_length(start_year, month) as i64;
    }
    CivilDate::from_days(nanakshahi_year_start(start_year).checked_add(offset)?)
}

// --- Era years ---

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EraYears15 {
    /// Thai Buddhist Era (Gregorian + 543, modern 1 Jan
    /// new year).
    pub buddhist: i64,
    /// Holocene Era (Gregorian + 10,000).
    pub holocene: i64,
    /// Republic of China / Minguo (Gregorian − 1911;
    /// ≤ 0 means before the republic).
    pub minguo: i64,
    /// North Korean Juche (Gregorian − 1911).
    pub juche: i64,
    /// Japanese imperial era name and year, for dates from
    /// Meiji (1868) onward; `None` before that.
    pub japanese: Option<(&'static str, i64)>,
}

/// Era-year readings of a Gregorian date. Japanese eras use
/// the actual transition dates (Meiji 1868-09-08, Taishō
/// 1912-07-30, Shōwa 1926-12-25, Heisei 1989-01-08, Reiwa
/// 2019-05-01); the era year increments each 1 January.
pub fn era_years15(date: CivilDate) -> Option<EraYears15> {
    if !valid_civil15(date) {
        return None;
    }
    const ERAS: [(&str, i64, u32, u32); 5] = [
        ("Reiwa", 2019, 5, 1),
        ("Heisei", 1989, 1, 8),
        ("Showa", 1926, 12, 25),
        ("Taisho", 1912, 7, 30),
        ("Meiji", 1868, 9, 8),
    ];
    let japanese = ERAS
        .iter()
        .find(|(_, y, m, d)| date.to_days() >= days_from_civil(*y, *m, *d))
        .map(|(name, start_year, _, _)| (*name, date.year - start_year + 1));
    Some(EraYears15 {
        buddhist: date.year.checked_add(543)?,
        holocene: date.year.checked_add(10_000)?,
        minguo: date.year.checked_sub(1911)?,
        juche: date.year.checked_sub(1911)?,
        japanese,
    })
}

// ---------------------------------------------------------------------
// 6. Duration parsing/formatting depth and relative time
// ---------------------------------------------------------------------

const NS_PER_SEC15: i128 = 1_000_000_000;

fn duration_text_ok(text: &str) -> bool {
    !text.trim().is_empty()
        && text.chars().count() <= MAX_DURATION_CHARS
        && !text.chars().any(|c| c.is_control())
}

fn clamp_duration_ns(value: i128) -> Option<i64> {
    if value.unsigned_abs() > MAX_DURATION_NS15 as u128 {
        None
    } else {
        Some(value as i64)
    }
}

/// Parse a Go `time.Duration` string (`300ms`, `1.5h`,
/// `2h45m`, `-1m30s`, bare `0`) into nanoseconds. Units:
/// ns, us, µs (both micro signs), ms, s, m, h. Fractions
/// are exact to the nanosecond (extra precision is
/// truncated, as in Go).
pub fn parse_go_duration15(text: &str) -> Option<i64> {
    if !duration_text_ok(text) {
        return None;
    }
    let text = text.trim();
    let (sign, mut rest) = match text.strip_prefix('-') {
        Some(rest) => (-1i128, rest),
        None => (1i128, text.strip_prefix('+').unwrap_or(text)),
    };
    if rest == "0" {
        return Some(0);
    }
    if rest.is_empty() {
        return None;
    }
    let mut total: i128 = 0;
    let mut any = false;
    while !rest.is_empty() {
        let num_len = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        if num_len == 0 {
            return None;
        }
        let number = &rest[..num_len];
        if number.matches('.').count() > 1 || number == "." {
            return None;
        }
        rest = &rest[num_len..];
        let unit_len = rest
            .find(|c: char| !(c.is_ascii_alphabetic() || c == 'µ' || c == 'μ'))
            .unwrap_or(rest.len());
        if unit_len == 0 {
            return None;
        }
        let unit = &rest[..unit_len];
        rest = &rest[unit_len..];
        let unit_ns: i128 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => NS_PER_SEC15,
            "m" => 60 * NS_PER_SEC15,
            "h" => 3_600 * NS_PER_SEC15,
            _ => return None,
        };
        // Exact decimal: integer part and fraction digits.
        let (int_part, frac_part) = match number.split_once('.') {
            Some((int, frac)) => (int, frac),
            None => (number, ""),
        };
        if int_part.is_empty() && frac_part.is_empty() {
            return None;
        }
        let int_value: i128 = if int_part.is_empty() {
            0
        } else {
            int_part.parse().ok()?
        };
        let mut contribution = int_value.checked_mul(unit_ns)?;
        if !frac_part.is_empty() {
            if frac_part.len() > 18 {
                return None;
            }
            let frac_value: i128 = frac_part.parse().ok()?;
            let scale = 10i128.checked_pow(frac_part.len() as u32)?;
            contribution = contribution.checked_add(frac_value.checked_mul(unit_ns)? / scale)?;
        }
        total = total.checked_add(contribution)?;
        if total > MAX_DURATION_NS15 as i128 {
            return None;
        }
        any = true;
    }
    if !any {
        return None;
    }
    clamp_duration_ns(sign * total)
}

/// systemd time-span unit lengths in nanoseconds. Months
/// and years use systemd's definitions (30.44 d and
/// 365.25 d).
fn systemd_unit_ns(unit: &str) -> Option<i128> {
    Some(match unit {
        "usec" | "us" | "µs" | "μs" => 1_000,
        "msec" | "ms" => 1_000_000,
        "seconds" | "second" | "sec" | "s" => NS_PER_SEC15,
        "minutes" | "minute" | "min" | "m" => 60 * NS_PER_SEC15,
        "hours" | "hour" | "hr" | "h" => 3_600 * NS_PER_SEC15,
        "days" | "day" | "d" => 86_400 * NS_PER_SEC15,
        "weeks" | "week" | "w" => 604_800 * NS_PER_SEC15,
        "months" | "month" | "M" => 2_629_746 * NS_PER_SEC15,
        "years" | "year" | "y" => 31_557_600 * NS_PER_SEC15,
        _ => return None,
    })
}

/// Parse a systemd time span (`2h 30min`, `1y 12month`,
/// `55s`, `300ms`, bare seconds) into nanoseconds.
/// `infinity` is refused rather than modelled.
pub fn parse_systemd_timespan15(text: &str) -> Option<i64> {
    if !duration_text_ok(text) {
        return None;
    }
    let text = text.trim();
    let (sign, rest) = match text.strip_prefix('-') {
        Some(rest) => (-1i128, rest.trim_start()),
        None => (1i128, text.strip_prefix('+').unwrap_or(text)),
    };
    if rest.eq_ignore_ascii_case("infinity") {
        return None;
    }
    let mut total: i128 = 0;
    let mut any = false;
    let mut rest = rest;
    while !rest.trim().is_empty() {
        rest = rest.trim_start();
        let num_len = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        if num_len == 0 {
            return None;
        }
        let number: f64 = rest[..num_len].parse().ok()?;
        if !number.is_finite() || number < 0.0 {
            return None;
        }
        rest = rest[num_len..].trim_start();
        let unit_len = rest
            .find(|c: char| !(c.is_ascii_alphabetic() || c == 'µ' || c == 'μ'))
            .unwrap_or(rest.len());
        let unit = &rest[..unit_len];
        rest = &rest[unit_len..];
        let unit_ns = if unit.is_empty() {
            NS_PER_SEC15 // bare number = seconds
        } else {
            systemd_unit_ns(unit)?
        };
        let contribution = number * unit_ns as f64;
        if !contribution.is_finite() || contribution > MAX_DURATION_NS15 as f64 {
            return None;
        }
        total += contribution.round() as i128;
        if total > MAX_DURATION_NS15 as i128 {
            return None;
        }
        any = true;
    }
    if !any {
        return None;
    }
    clamp_duration_ns(sign * total)
}

/// Parse a verbose English duration (`1 hour, 30 minutes
/// and 5 seconds`, `2 days`, `a minute` is not supported —
/// digits only) into nanoseconds. Units from milliseconds
/// to years (365.25 d), including fortnights.
pub fn parse_verbose_duration15(text: &str) -> Option<i64> {
    if !duration_text_ok(text) {
        return None;
    }
    let lowered = text.trim().to_ascii_lowercase();
    let (sign, body) = match lowered.strip_prefix('-') {
        Some(rest) => (-1i128, rest.trim_start().to_string()),
        None => (1i128, lowered.clone()),
    };
    let mut total: i128 = 0;
    let mut any = false;
    for chunk in body.split(|c| c == ',' || c == ';') {
        for part in chunk.split(" and ") {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            // A chunk is a sequence of `<number> <unit>`
            // pairs, so the formatter's own space-joined
            // output ("1 hour 30 minutes") parses back
            // (proof 14); commas and "and" remain accepted
            // separators between chunks.
            let words: Vec<&str> = part.split_whitespace().collect();
            if words.is_empty() || words.len() % 2 != 0 {
                return None;
            }
            for pair in words.chunks_exact(2) {
                let number: f64 = pair[0].parse().ok()?;
                let unit = pair[1];
                if !number.is_finite() || number < 0.0 {
                    return None;
                }
                let unit_ns: i128 = match unit {
                    "millisecond" | "milliseconds" | "ms" => 1_000_000,
                    "second" | "seconds" | "sec" | "secs" | "s" => NS_PER_SEC15,
                    "minute" | "minutes" | "min" | "mins" | "m" => 60 * NS_PER_SEC15,
                    "hour" | "hours" | "hr" | "hrs" | "h" => 3_600 * NS_PER_SEC15,
                    "day" | "days" | "d" => 86_400 * NS_PER_SEC15,
                    "week" | "weeks" | "w" => 604_800 * NS_PER_SEC15,
                    "fortnight" | "fortnights" => 1_209_600 * NS_PER_SEC15,
                    "month" | "months" => 2_629_746 * NS_PER_SEC15,
                    "year" | "years" | "y" => 31_557_600 * NS_PER_SEC15,
                    _ => return None,
                };
                let contribution = number * unit_ns as f64;
                if !contribution.is_finite() || contribution > MAX_DURATION_NS15 as f64 {
                    return None;
                }
                total += contribution.round() as i128;
                if total > MAX_DURATION_NS15 as i128 {
                    return None;
                }
                any = true;
            }
        }
    }
    if !any {
        return None;
    }
    clamp_duration_ns(sign * total)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DurationUnit15 {
    Year,
    Month,
    Week,
    Day,
    Hour,
    Minute,
    Second,
    Millisecond,
    Microsecond,
    Nanosecond,
}

impl DurationUnit15 {
    pub fn ns(self) -> i128 {
        match self {
            DurationUnit15::Year => 31_557_600 * NS_PER_SEC15,
            DurationUnit15::Month => 2_629_746 * NS_PER_SEC15,
            DurationUnit15::Week => 604_800 * NS_PER_SEC15,
            DurationUnit15::Day => 86_400 * NS_PER_SEC15,
            DurationUnit15::Hour => 3_600 * NS_PER_SEC15,
            DurationUnit15::Minute => 60 * NS_PER_SEC15,
            DurationUnit15::Second => NS_PER_SEC15,
            DurationUnit15::Millisecond => 1_000_000,
            DurationUnit15::Microsecond => 1_000,
            DurationUnit15::Nanosecond => 1,
        }
    }

    pub fn label(self, value: i64) -> &'static str {
        match (self, value == 1 || value == -1) {
            (DurationUnit15::Year, true) => "year",
            (DurationUnit15::Year, false) => "years",
            (DurationUnit15::Month, true) => "month",
            (DurationUnit15::Month, false) => "months",
            (DurationUnit15::Week, true) => "week",
            (DurationUnit15::Week, false) => "weeks",
            (DurationUnit15::Day, true) => "day",
            (DurationUnit15::Day, false) => "days",
            (DurationUnit15::Hour, true) => "hour",
            (DurationUnit15::Hour, false) => "hours",
            (DurationUnit15::Minute, true) => "minute",
            (DurationUnit15::Minute, false) => "minutes",
            (DurationUnit15::Second, true) => "second",
            (DurationUnit15::Second, false) => "seconds",
            (DurationUnit15::Millisecond, true) => "millisecond",
            (DurationUnit15::Millisecond, false) => "milliseconds",
            (DurationUnit15::Microsecond, true) => "microsecond",
            (DurationUnit15::Microsecond, false) => "microseconds",
            (DurationUnit15::Nanosecond, true) => "nanosecond",
            (DurationUnit15::Nanosecond, false) => "nanoseconds",
        }
    }

    fn short(self) -> &'static str {
        match self {
            DurationUnit15::Year => "y",
            DurationUnit15::Month => "month",
            DurationUnit15::Week => "w",
            DurationUnit15::Day => "d",
            DurationUnit15::Hour => "h",
            DurationUnit15::Minute => "min",
            DurationUnit15::Second => "s",
            DurationUnit15::Millisecond => "ms",
            DurationUnit15::Microsecond => "us",
            DurationUnit15::Nanosecond => "ns",
        }
    }
}

const DURATION_UNITS15: [DurationUnit15; 10] = [
    DurationUnit15::Year,
    DurationUnit15::Month,
    DurationUnit15::Week,
    DurationUnit15::Day,
    DurationUnit15::Hour,
    DurationUnit15::Minute,
    DurationUnit15::Second,
    DurationUnit15::Millisecond,
    DurationUnit15::Microsecond,
    DurationUnit15::Nanosecond,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DurationPart15 {
    pub unit: DurationUnit15,
    pub value: i64,
}

/// Decompose a duration into at most `max_units` largest
/// non-zero parts (systemd year/month lengths). The parts
/// sum exactly to the input when `max_units` is large
/// enough to reach nanoseconds; truncation drops the
/// remainder. Zero decomposes to a single `0 seconds` part
/// when `max_units` ≥ 1. Sign is carried by the first part.
pub fn decompose_duration15(ns: i64, max_units: usize) -> Option<Vec<DurationPart15>> {
    if ns.unsigned_abs() > MAX_DURATION_NS15 as u64
        || max_units == 0
        || max_units > DURATION_UNITS15.len()
    {
        return None;
    }
    if ns == 0 {
        return Some(vec![DurationPart15 {
            unit: DurationUnit15::Second,
            value: 0,
        }]);
    }
    let sign: i128 = if ns < 0 { -1 } else { 1 };
    let mut remaining = (ns as i128).abs();
    let mut parts = Vec::new();
    for unit in DURATION_UNITS15 {
        if parts.len() >= max_units || remaining == 0 {
            break;
        }
        let value = remaining / unit.ns();
        if value > 0 {
            parts.push(DurationPart15 {
                unit,
                value: (sign * value) as i64,
            });
            remaining -= value * unit.ns();
            // Only the first part carries the sign.
            if parts.len() == 1 && sign < 0 {
                // subsequent parts stay positive magnitudes
            }
        }
    }
    Some(parts)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DurationStyle15 {
    /// Go `time.Duration` style: `2h45m0s`, `300ms`, `1.5s`.
    Go,
    /// systemd style, two largest units: `1h 30min`, `2d 4h`.
    Systemd,
    /// Compact: `1h30m`, `45s`.
    Compact,
    /// Verbose English: `1 hour 30 minutes`.
    Verbose,
    /// Clock: `01:30:00`, with `.mmm` when sub-second.
    Clock,
}

/// Format a nanosecond duration in the chosen style.
/// Refused beyond ±200 years (see [`MAX_DURATION_NS15`]).
pub fn format_duration15(ns: i64, style: DurationStyle15) -> Option<String> {
    if ns.unsigned_abs() > MAX_DURATION_NS15 as u64 {
        return None;
    }
    let sign = if ns < 0 { "-" } else { "" };
    let magnitude = (ns as i128).unsigned_abs();
    Some(match style {
        DurationStyle15::Go => {
            if magnitude == 0 {
                return Some("0s".into());
            }
            if magnitude < NS_PER_SEC15 as u128 {
                // Sub-second: largest unit with trimmed fraction.
                let (unit_ns, label) = if magnitude >= 1_000_000 {
                    (1_000_000u128, "ms")
                } else if magnitude >= 1_000 {
                    (1_000u128, "µs")
                } else {
                    (1u128, "ns")
                };
                let whole = magnitude / unit_ns;
                let frac = magnitude % unit_ns;
                if frac == 0 {
                    format!("{sign}{whole}{label}")
                } else {
                    let digits = format!("{frac:0width$}", width = unit_ns.to_string().len() - 1);
                    format!("{sign}{whole}.{}{label}", digits.trim_end_matches('0'))
                }
            } else {
                let total_secs = magnitude / NS_PER_SEC15 as u128;
                let frac_ns = magnitude % NS_PER_SEC15 as u128;
                let hours = total_secs / 3600;
                let minutes = (total_secs % 3600) / 60;
                let seconds = total_secs % 60;
                let mut out = String::from(sign);
                if hours > 0 {
                    out += &format!("{hours}h");
                }
                if minutes > 0 || hours > 0 {
                    out += &format!("{minutes}m");
                }
                out += &format!("{seconds}");
                if frac_ns > 0 {
                    let digits = format!("{frac_ns:09}");
                    out += &format!(".{}", digits.trim_end_matches('0'));
                }
                out += "s";
                out
            }
        }
        DurationStyle15::Systemd => {
            if magnitude == 0 {
                return Some("0s".into());
            }
            let parts = decompose_duration15(ns, 2)?;
            let rendered: Vec<String> = parts
                .iter()
                .map(|p| format!("{}{}", p.value.unsigned_abs(), p.unit.short()))
                .collect();
            format!("{sign}{}", rendered.join(" "))
        }
        DurationStyle15::Compact => {
            if magnitude == 0 {
                return Some("0s".into());
            }
            let parts = decompose_duration15(ns, 4)?;
            let rendered: Vec<String> = parts
                .iter()
                .map(|p| {
                    let label = match p.unit {
                        DurationUnit15::Minute => "m",
                        DurationUnit15::Month => "mo",
                        other => other.short(),
                    };
                    format!("{}{}", p.value.unsigned_abs(), label)
                })
                .collect();
            format!("{sign}{}", rendered.join(""))
        }
        DurationStyle15::Verbose => {
            let parts = decompose_duration15(ns, 3)?;
            let rendered: Vec<String> = parts
                .iter()
                .map(|p| format!("{} {}", p.value.unsigned_abs(), p.unit.label(p.value)))
                .collect();
            format!("{sign}{}", rendered.join(" "))
        }
        DurationStyle15::Clock => {
            let total_ms = magnitude / 1_000_000;
            let ms = total_ms % 1_000;
            let total_secs = total_ms / 1_000;
            let (h, m, s) = (total_secs / 3600, (total_secs % 3600) / 60, total_secs % 60);
            if ms > 0 {
                format!("{sign}{h:02}:{m:02}:{s:02}.{ms:03}")
            } else {
                format!("{sign}{h:02}:{m:02}:{s:02}")
            }
        }
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoundMode15 {
    Floor,
    Ceil,
    Trunc,
    /// Nearest, ties to even multiple.
    NearestEven,
}

/// Round a duration to a multiple of `unit_ns`.
pub fn round_duration15(ns: i64, unit_ns: i64, mode: RoundMode15) -> Option<i64> {
    if ns.unsigned_abs() > MAX_DURATION_NS15 as u64
        || unit_ns <= 0
        || unit_ns.unsigned_abs() > MAX_DURATION_NS15 as u64
    {
        return None;
    }
    let (value, unit) = (ns as i128, unit_ns as i128);
    let quotient = value.div_euclid(unit);
    let remainder = value.rem_euclid(unit);
    let rounded = match mode {
        RoundMode15::Floor => quotient,
        RoundMode15::Ceil => quotient + i128::from(remainder > 0),
        RoundMode15::Trunc => value / unit,
        RoundMode15::NearestEven => {
            if remainder * 2 > unit || (remainder * 2 == unit && quotient % 2 != 0) {
                quotient + 1
            } else {
                quotient
            }
        }
    };
    clamp_duration_ns(rounded.checked_mul(unit)?)
}

/// Split a duration into `parts` shares differing by at
/// most 1 ns (remainder goes to the earliest shares; the
/// sign is preserved per share).
pub fn split_duration15(ns: i64, parts: usize) -> Option<Vec<i64>> {
    if ns.unsigned_abs() > MAX_DURATION_NS15 as u64 || parts == 0 || parts > 10_000 {
        return None;
    }
    let sign: i128 = if ns < 0 { -1 } else { 1 };
    let magnitude = (ns as i128).abs();
    let base = magnitude / parts as i128;
    let extra = (magnitude % parts as i128) as usize;
    Some(
        (0..parts)
            .map(|i| (sign * (base + i128::from(i < extra))) as i64)
            .collect(),
    )
}

/// Checked duration arithmetic: `a + b`, `a − b`, and
/// scaling by a rational `num/den`, all capped at
/// [`MAX_DURATION_NS15`].
pub fn add_duration15(a_ns: i64, b_ns: i64) -> Option<i64> {
    if a_ns.unsigned_abs() > MAX_DURATION_NS15 as u64
        || b_ns.unsigned_abs() > MAX_DURATION_NS15 as u64
    {
        return None;
    }
    clamp_duration_ns(a_ns as i128 + b_ns as i128)
}

pub fn scale_duration15(ns: i64, numerator: i64, denominator: i64) -> Option<i64> {
    if ns.unsigned_abs() > MAX_DURATION_NS15 as u64
        || denominator == 0
        || numerator.unsigned_abs() > 1_000_000
        || denominator.unsigned_abs() > 1_000_000
    {
        return None;
    }
    clamp_duration_ns(ns as i128 * numerator as i128 / denominator as i128)
}

pub fn duration_ratio15(a_ns: i64, b_ns: i64) -> Option<f64> {
    if b_ns == 0
        || a_ns.unsigned_abs() > MAX_DURATION_NS15 as u64
        || b_ns.unsigned_abs() > MAX_DURATION_NS15 as u64
    {
        return None;
    }
    Some(a_ns as f64 / b_ns as f64)
}

// --- CLDR plural categories and relative time ---

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PluralLocale15 {
    En,
    De,
    Fr,
    Ru,
    Pl,
    Ja,
    Ar,
}

impl PluralLocale15 {
    pub fn from_code(code: &str) -> Option<Self> {
        Some(match code.to_ascii_lowercase().as_str() {
            "en" => PluralLocale15::En,
            "de" => PluralLocale15::De,
            "fr" => PluralLocale15::Fr,
            "ru" => PluralLocale15::Ru,
            "pl" => PluralLocale15::Pl,
            "ja" => PluralLocale15::Ja,
            "ar" => PluralLocale15::Ar,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PluralCategory15 {
    Zero,
    One,
    Two,
    Few,
    Many,
    Other,
}

/// CLDR cardinal plural category of an integer for the
/// supported locales (the standard rules: Russian/Polish
/// one/few/many by last digits, Arabic zero/one/two/few/
/// many, French one for 0 and 1, Japanese always other).
pub fn plural_category15(locale: PluralLocale15, n: i64) -> PluralCategory15 {
    use PluralCategory15::*;
    let n = n.unsigned_abs();
    match locale {
        PluralLocale15::Ja => Other,
        PluralLocale15::En | PluralLocale15::De => {
            if n == 1 {
                One
            } else {
                Other
            }
        }
        PluralLocale15::Fr => {
            if n <= 1 {
                One
            } else {
                Other
            }
        }
        PluralLocale15::Ru => {
            let (last, last_two) = (n % 10, n % 100);
            if last == 1 && last_two != 11 {
                One
            } else if (2..=4).contains(&last) && !(12..=14).contains(&last_two) {
                Few
            } else {
                Many
            }
        }
        PluralLocale15::Pl => {
            let (last, last_two) = (n % 10, n % 100);
            if n == 1 {
                One
            } else if (2..=4).contains(&last) && !(12..=14).contains(&last_two) {
                Few
            } else {
                Many
            }
        }
        PluralLocale15::Ar => {
            let last_two = n % 100;
            if n == 0 {
                Zero
            } else if n == 1 {
                One
            } else if n == 2 {
                Two
            } else if (3..=10).contains(&last_two) {
                Few
            } else if (11..=99).contains(&last_two) {
                Many
            } else {
                Other
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RelativeUnit15 {
    Second,
    Minute,
    Hour,
    Day,
    Week,
    Month,
    Year,
}

fn relative_unit_word(
    locale: PluralLocale15,
    unit: RelativeUnit15,
    category: PluralCategory15,
) -> &'static str {
    use PluralCategory15::*;
    use PluralLocale15::*;
    use RelativeUnit15::*;
    match (locale, unit) {
        (En, Second) => {
            if category == One {
                "second"
            } else {
                "seconds"
            }
        }
        (En, Minute) => {
            if category == One {
                "minute"
            } else {
                "minutes"
            }
        }
        (En, Hour) => {
            if category == One {
                "hour"
            } else {
                "hours"
            }
        }
        (En, Day) => {
            if category == One {
                "day"
            } else {
                "days"
            }
        }
        (En, Week) => {
            if category == One {
                "week"
            } else {
                "weeks"
            }
        }
        (En, Month) => {
            if category == One {
                "month"
            } else {
                "months"
            }
        }
        (En, Year) => {
            if category == One {
                "year"
            } else {
                "years"
            }
        }
        (De, Second) => {
            if category == One {
                "Sekunde"
            } else {
                "Sekunden"
            }
        }
        (De, Minute) => {
            if category == One {
                "Minute"
            } else {
                "Minuten"
            }
        }
        (De, Hour) => {
            if category == One {
                "Stunde"
            } else {
                "Stunden"
            }
        }
        (De, Day) => {
            if category == One {
                "Tag"
            } else {
                "Tagen"
            }
        }
        (De, Week) => {
            if category == One {
                "Woche"
            } else {
                "Wochen"
            }
        }
        (De, Month) => {
            if category == One {
                "Monat"
            } else {
                "Monaten"
            }
        }
        (De, Year) => {
            if category == One {
                "Jahr"
            } else {
                "Jahren"
            }
        }
        (Fr, Second) => {
            if category == One {
                "seconde"
            } else {
                "secondes"
            }
        }
        (Fr, Minute) => {
            if category == One {
                "minute"
            } else {
                "minutes"
            }
        }
        (Fr, Hour) => {
            if category == One {
                "heure"
            } else {
                "heures"
            }
        }
        (Fr, Day) => {
            if category == One {
                "jour"
            } else {
                "jours"
            }
        }
        (Fr, Week) => {
            if category == One {
                "semaine"
            } else {
                "semaines"
            }
        }
        (Fr, Month) => "mois",
        (Fr, Year) => {
            if category == One {
                "an"
            } else {
                "ans"
            }
        }
        (Ru, Second) => match category {
            One => "секунду",
            Few => "секунды",
            _ => "секунд",
        },
        (Ru, Minute) => match category {
            One => "минуту",
            Few => "минуты",
            _ => "минут",
        },
        (Ru, Hour) => match category {
            One => "час",
            Few => "часа",
            _ => "часов",
        },
        (Ru, Day) => match category {
            One => "день",
            Few => "дня",
            _ => "дней",
        },
        (Ru, Week) => match category {
            One => "неделю",
            Few => "недели",
            _ => "недель",
        },
        (Ru, Month) => match category {
            One => "месяц",
            Few => "месяца",
            _ => "месяцев",
        },
        (Ru, Year) => match category {
            One => "год",
            Few => "года",
            _ => "лет",
        },
        (Pl, Second) => match category {
            One => "sekundę",
            Few => "sekundy",
            _ => "sekund",
        },
        (Pl, Minute) => match category {
            One => "minutę",
            Few => "minuty",
            _ => "minut",
        },
        (Pl, Hour) => match category {
            One => "godzinę",
            Few => "godziny",
            _ => "godzin",
        },
        (Pl, Day) => match category {
            One => "dzień",
            Few => "dni",
            _ => "dni",
        },
        (Pl, Week) => match category {
            One => "tydzień",
            Few => "tygodnie",
            _ => "tygodni",
        },
        (Pl, Month) => match category {
            One => "miesiąc",
            Few => "miesiące",
            _ => "miesięcy",
        },
        (Pl, Year) => match category {
            One => "rok",
            Few => "lata",
            _ => "lat",
        },
        (Ja, Second) => "秒",
        (Ja, Minute) => "分",
        (Ja, Hour) => "時間",
        (Ja, Day) => "日",
        (Ja, Week) => "週間",
        (Ja, Month) => "か月",
        (Ja, Year) => "年",
        (Ar, Second) => match category {
            One => "ثانية",
            Two => "ثانيتين",
            Few => "ثوانٍ",
            _ => "ثانية",
        },
        (Ar, Minute) => match category {
            One => "دقيقة",
            Two => "دقيقتين",
            Few => "دقائق",
            _ => "دقيقة",
        },
        (Ar, Hour) => match category {
            One => "ساعة",
            Two => "ساعتين",
            Few => "ساعات",
            _ => "ساعة",
        },
        (Ar, Day) => match category {
            One => "يوم",
            Two => "يومين",
            Few => "أيام",
            _ => "يومًا",
        },
        (Ar, Week) => match category {
            One => "أسبوع",
            Two => "أسبوعين",
            Few => "أسابيع",
            _ => "أسبوعًا",
        },
        (Ar, Month) => match category {
            One => "شهر",
            Two => "شهرين",
            Few => "أشهر",
            _ => "شهرًا",
        },
        (Ar, Year) => match category {
            One => "سنة",
            Two => "سنتين",
            Few => "سنوات",
            _ => "سنة",
        },
    }
}

/// Relative-time phrase for a signed delta in seconds
/// (negative = past, positive = future) in one of seven
/// locales, choosing the largest sensible unit and the
/// CLDR plural form. A small hand-written template subset,
/// not full CLDR. Deltas beyond ±200 years are refused
/// (`i64::MIN` included, via `unsigned_abs`).
pub fn relative_time15(delta_secs: i64, locale: PluralLocale15) -> Option<String> {
    const MAX_DELTA_SECS: u64 = 6_311_520_000; // ~200 years
    if delta_secs.unsigned_abs() > MAX_DELTA_SECS {
        return None;
    }
    if delta_secs == 0 {
        return Some(
            match locale {
                PluralLocale15::En => "now",
                PluralLocale15::De => "jetzt",
                PluralLocale15::Fr => "maintenant",
                PluralLocale15::Ru => "сейчас",
                PluralLocale15::Pl => "teraz",
                PluralLocale15::Ja => "今",
                PluralLocale15::Ar => "الآن",
            }
            .into(),
        );
    }
    let magnitude = delta_secs.unsigned_abs() as i64;
    let (value, unit) = if magnitude < 60 {
        (magnitude, RelativeUnit15::Second)
    } else if magnitude < 3_600 {
        (magnitude / 60, RelativeUnit15::Minute)
    } else if magnitude < 86_400 {
        (magnitude / 3_600, RelativeUnit15::Hour)
    } else if magnitude < 7 * 86_400 {
        (magnitude / 86_400, RelativeUnit15::Day)
    } else if magnitude < 30 * 86_400 {
        (magnitude / (7 * 86_400), RelativeUnit15::Week)
    } else if magnitude < 365 * 86_400 {
        (magnitude / (30 * 86_400), RelativeUnit15::Month)
    } else {
        (magnitude / (365 * 86_400), RelativeUnit15::Year)
    };
    let category = plural_category15(locale, value);
    let word = relative_unit_word(locale, unit, category);
    let past = delta_secs < 0;
    Some(match (locale, past) {
        (PluralLocale15::En, true) => format!("{value} {word} ago"),
        (PluralLocale15::En, false) => format!("in {value} {word}"),
        (PluralLocale15::De, true) => format!("vor {value} {word}"),
        (PluralLocale15::De, false) => format!("in {value} {word}"),
        (PluralLocale15::Fr, true) => format!("il y a {value} {word}"),
        (PluralLocale15::Fr, false) => format!("dans {value} {word}"),
        (PluralLocale15::Ru, true) => format!("{value} {word} назад"),
        (PluralLocale15::Ru, false) => format!("через {value} {word}"),
        (PluralLocale15::Pl, true) => format!("{value} {word} temu"),
        (PluralLocale15::Pl, false) => format!("za {value} {word}"),
        (PluralLocale15::Ja, true) => format!("{value}{word}前"),
        (PluralLocale15::Ja, false) => format!("{value}{word}後"),
        (PluralLocale15::Ar, true) => format!("قبل {value} {word}"),
        (PluralLocale15::Ar, false) => format!("بعد {value} {word}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::days_from_civil;

    fn date(year: i64, month: u32, day: u32) -> CivilDate {
        CivilDate::new(year, month, day).unwrap()
    }

    fn unix(year: i64, month: u32, day: u32, secs: i64) -> i64 {
        days_from_civil(year, month, day) * 86_400 + secs
    }

    // --- PTP ---

    #[test]
    fn ptp_offset_and_delay() {
        // Forward leg 1100 ns, reverse 900 ns: the slave is
        // 100 ns ahead on a 1000 ns mean path.
        let m = ptp_offset_delay(
            PtpExchange {
                t1_ns: 0,
                t2_ns: 1_100,
                t3_ns: 2_000,
                t4_ns: 2_900,
            },
            0,
        )
        .unwrap();
        assert_eq!(m.offset_ns, 100.0);
        assert_eq!(m.mean_path_delay_ns, 1_000.0);
        // Known asymmetry of 40 ns removes half from offset.
        let corrected = ptp_offset_delay(
            PtpExchange {
                t1_ns: 0,
                t2_ns: 1_100,
                t3_ns: 2_000,
                t4_ns: 2_900,
            },
            40,
        )
        .unwrap();
        assert_eq!(corrected.offset_ns, 80.0);
        assert_eq!(ptp_apply_correction(100.0, 30), Some(70.0));
    }

    #[test]
    fn ptp_refuses_unphysical_exchanges() {
        // Negative mean delay.
        assert!(ptp_offset_delay(
            PtpExchange {
                t1_ns: 1_000,
                t2_ns: 0,
                t3_ns: 1_000,
                t4_ns: 0
            },
            0
        )
        .is_none());
        // Hostile extremes never wrap.
        assert!(ptp_offset_delay(
            PtpExchange {
                t1_ns: i64::MIN,
                t2_ns: i64::MAX,
                t3_ns: 0,
                t4_ns: 0
            },
            0
        )
        .is_none());
        assert!(ptp_apply_correction(f64::NAN, 0).is_none());
        assert!(ptp_apply_correction(0.0, i64::MIN).is_none());
    }

    #[test]
    fn ptp_peer_delay_measurement() {
        let m = ptp_peer_delay(PdelayExchange {
            t1_ns: 0,
            t2_ns: 1_050,
            t3_ns: 2_050,
            t4_ns: 2_000,
        })
        .unwrap();
        assert_eq!(m.mean_link_delay_ns, 500.0);
        assert_eq!(m.turnaround_ns, 1_000.0);
        // Turnaround longer than the round trip is refused.
        assert!(ptp_peer_delay(PdelayExchange {
            t1_ns: 0,
            t2_ns: 0,
            t3_ns: 5_000,
            t4_ns: 2_000,
        })
        .is_none());
    }

    fn dataset(priority1: u8, class: u8, identity: u8) -> BmcaDataset {
        BmcaDataset {
            priority1,
            clock_class: class,
            clock_accuracy: 0x21,
            offset_scaled_log_variance: 0x4E5D,
            priority2: 128,
            clock_identity: [identity; 8],
            steps_removed: 0,
            sender_identity: [identity; 8],
            sender_port: 1,
        }
    }

    #[test]
    fn bmca_orders_by_dataset_fields() {
        let gps = dataset(128, 6, 9);
        let degraded = dataset(128, 52, 1);
        let preferred = dataset(64, 248, 2);
        // priority1 beats clock class.
        assert_eq!(compare_bmca(&preferred, &gps), Ordering::Less);
        // At equal priority1, the better class wins even
        // with a larger identity.
        assert_eq!(compare_bmca(&gps, &degraded), Ordering::Less);
        let candidates = [degraded, gps, preferred];
        assert_eq!(bmca_best(&candidates), Some(2));
        assert_eq!(bmca_best(&[]), None);
        // Same grandmaster: fewer steps removed wins.
        let mut near = gps;
        near.steps_removed = 1;
        let mut far = gps;
        far.steps_removed = 3;
        assert_eq!(compare_bmca(&near, &far), Ordering::Less);
    }

    #[test]
    fn ptp_labels_and_timeout() {
        assert_eq!(ptp_clock_class_label(6), "primary reference (locked)");
        assert_eq!(ptp_clock_class_label(248), "slave-only");
        assert_eq!(ptp_accuracy_bound_ns(0x20), Some(25.0));
        assert_eq!(ptp_accuracy_bound_ns(0xFE), None);
        assert_eq!(ptp_announce_timeout_secs(1, 3), Some(6.0));
        assert_eq!(ptp_announce_timeout_secs(0, 3), Some(3.0));
        assert_eq!(ptp_announce_timeout_secs(99, 3), None);
        assert_eq!(ptp_announce_timeout_secs(1, 0), None);
    }

    #[test]
    fn ptp_state_recommendation_cases() {
        let own = dataset(128, 248, 1); // slave-only
        let master = dataset(128, 6, 2);
        assert_eq!(
            ptp_state_recommendation(&own, Some(&master), 1.0, 6.0),
            Some(PtpPortState15::Slave)
        );
        // Timed-out master: slave-only clock just listens.
        assert_eq!(
            ptp_state_recommendation(&own, Some(&master), 60.0, 6.0),
            Some(PtpPortState15::Listening)
        );
        let capable = dataset(128, 6, 3);
        assert_eq!(
            ptp_state_recommendation(&capable, None, 0.0, 6.0),
            Some(PtpPortState15::Grandmaster)
        );
        // Same grandmaster via a shorter path: passive.
        let mut via_other = capable;
        via_other.steps_removed = 0;
        let mut own_far = capable;
        own_far.steps_removed = 2;
        assert_eq!(
            ptp_state_recommendation(&own_far, Some(&via_other), 1.0, 6.0),
            Some(PtpPortState15::Passive)
        );
        assert!(ptp_state_recommendation(&own, None, f64::NAN, 6.0).is_none());
    }

    #[test]
    fn ptp_servo_steps_then_converges() {
        // 5 ms initial offset exceeds the 1 ms step
        // threshold: one step, then slew to lock.
        let report = simulate_ptp_servo(
            PtpServoConfig::default(),
            5_000_000.0,
            20_000.0,
            0.0,
            200,
            42,
        )
        .unwrap();
        assert_eq!(report.step_corrections, 1);
        assert!(report.converged_at_step.is_some());
        assert!(report.final_offset_ns.abs() < 1_000.0);
        // The servo learns the 20 ppm frequency error.
        assert!((report.final_adj_ppb + 20_000.0).abs() < 2_000.0);
    }

    #[test]
    fn ptp_servo_slews_without_stepping() {
        let config = PtpServoConfig {
            step_threshold_ns: 0.0, // stepping disabled
            ..PtpServoConfig::default()
        };
        let report = simulate_ptp_servo(config, 500_000.0, -50_000.0, 100.0, 400, 7).unwrap();
        assert_eq!(report.step_corrections, 0);
        assert!(report.converged_at_step.is_some());
        assert!(report.rms_offset_ns < 500_000.0);
        assert_eq!(report.offsets_ns.len(), 400);
        // Deterministic: same seed, same trajectory.
        let again = simulate_ptp_servo(config, 500_000.0, -50_000.0, 100.0, 400, 7).unwrap();
        assert_eq!(report.offsets_ns, again.offsets_ns);
    }

    #[test]
    fn ptp_servo_refuses_hostile_inputs() {
        let config = PtpServoConfig::default();
        assert!(simulate_ptp_servo(config, 0.0, 0.0, 0.0, 0, 1).is_none());
        assert!(simulate_ptp_servo(config, 0.0, 0.0, 0.0, MAX_SERVO_STEPS + 1, 1).is_none());
        assert!(simulate_ptp_servo(config, f64::INFINITY, 0.0, 0.0, 10, 1).is_none());
        let bad = PtpServoConfig { kp: -1.0, ..config };
        assert!(simulate_ptp_servo(bad, 0.0, 0.0, 0.0, 10, 1).is_none());
    }

    #[test]
    fn holdover_projection() {
        // 1 ppm free-run reaches a 1 ms budget in 1000 s.
        let model = HoldoverModel {
            initial_offset_ns: 0.0,
            freq_offset_ppb: 1_000.0,
            aging_ppb_per_day: 0.0,
            temp_coeff_ppb_per_c: 0.0,
            temp_delta_c: 0.0,
        };
        assert_eq!(model.error_at_ns(1_000.0), Some(1_000_000.0));
        let t = model.time_to_exceed_secs(1_000_000.0, 86_400.0).unwrap();
        assert!((t - 1_000.0).abs() < 1.0, "t={t}");
        // A perfect oscillator never exceeds the budget.
        let perfect = HoldoverModel {
            freq_offset_ppb: 0.0,
            ..model
        };
        assert_eq!(perfect.time_to_exceed_secs(1_000.0, 86_400.0), None);
        // Temperature term adds to the frequency offset.
        let hot = HoldoverModel {
            temp_coeff_ppb_per_c: 10.0,
            temp_delta_c: 5.0,
            ..model
        };
        assert_eq!(hot.error_at_ns(1_000.0), Some(1_050_000.0));
        let curve = model.curve(3_600.0, 5).unwrap();
        assert_eq!(curve.len(), 5);
        assert_eq!(curve[0], (0.0, 0.0));
        assert!(model.error_at_ns(-1.0).is_none());
        assert!(model.curve(3_600.0, 1).is_none());
    }

    // --- Metrology ---

    #[test]
    fn tie_stats_on_a_ramp() {
        let phase: Vec<f64> = (0..101).map(|i| i as f64 * 10.0).collect();
        let stats = tie_stats15(&phase, 1.0).unwrap();
        assert_eq!(stats.samples, 101);
        assert_eq!(stats.mean_ns, 500.0);
        assert_eq!(stats.peak_to_peak_ns, 1_000.0);
        assert!((stats.drift_ppb - 10.0).abs() < 1e-9);
        assert!(stats.residual_rms_ns < 1e-9);
        assert!(tie_stats15(&[1.0, 2.0], 1.0).is_none());
        assert!(tie_stats15(&phase, f64::NAN).is_none());
        let mut hostile = phase.clone();
        hostile[3] = f64::INFINITY;
        assert!(tie_stats15(&hostile, 1.0).is_none());
    }

    #[test]
    fn mtie_of_ramp_and_step() {
        let ramp: Vec<f64> = (0..101).map(|i| i as f64 * 10.0).collect();
        let points = mtie_series15(&ramp, 1.0, &[1, 10, 100]).unwrap();
        assert_eq!(points[0].mtie_ns, 10.0);
        assert_eq!(points[1].mtie_ns, 100.0);
        assert_eq!(points[2].mtie_ns, 1_000.0);
        // A single 500 ns step dominates every window that
        // contains it.
        let mut step = vec![0.0; 50];
        step.extend(vec![500.0; 50]);
        let points = mtie_series15(&step, 0.5, &[2, 20]).unwrap();
        assert_eq!(points[0].mtie_ns, 500.0);
        assert_eq!(points[1].mtie_ns, 500.0);
        assert_eq!(points[1].tau_secs, 10.0);
        assert!(mtie_series15(&ramp, 1.0, &[0]).is_none());
        assert!(mtie_series15(&ramp, 1.0, &[101]).is_none());
        assert!(mtie_series15(&ramp, 1.0, &[]).is_none());
    }

    #[test]
    fn tdev_of_constant_and_ramp_is_zero() {
        let constant = vec![42.0; 300];
        let points = tdev_series15(&constant, 1.0, &[1, 10, 50]).unwrap();
        assert!(points.iter().all(|p| p.tdev_ns == 0.0));
        let ramp: Vec<f64> = (0..300).map(|i| i as f64 * 3.0).collect();
        let points = tdev_series15(&ramp, 1.0, &[1, 10]).unwrap();
        assert!(points.iter().all(|p| p.tdev_ns < 1e-9));
        // Alternating phase has real time deviation.
        let alternating: Vec<f64> = (0..300)
            .map(|i| if i % 2 == 0 { 100.0 } else { -100.0 })
            .collect();
        let points = tdev_series15(&alternating, 1.0, &[1]).unwrap();
        assert!(points[0].tdev_ns > 10.0);
        assert!(tdev_series15(&constant, 1.0, &[101]).is_none());
    }

    #[test]
    fn phase_noise_flat_integration() {
        // Flat -100 dBc/Hz from 1 kHz to 10 kHz:
        // power = 1e-10 * 9000 = 9e-7, sigma_phi = sqrt(2*9e-7).
        let points = [
            PhaseNoisePoint15 {
                offset_hz: 1_000.0,
                dbc_per_hz: -100.0,
            },
            PhaseNoisePoint15 {
                offset_hz: 10_000.0,
                dbc_per_hz: -100.0,
            },
        ];
        let jitter = phase_noise_jitter15(&points, 1_000.0, 10_000.0, 10_000_000.0).unwrap();
        assert!((jitter.integrated_dbc - (-60.46)).abs() < 0.05);
        assert!((jitter.rms_phase_rad - 0.001_342).abs() < 0.000_05);
        // ~21 ps at a 10 MHz carrier.
        assert!((jitter.rms_time_jitter_secs - 2.14e-11).abs() < 0.1e-11);
        // Sloped noise integrates between the flat bounds.
        let sloped = [
            PhaseNoisePoint15 {
                offset_hz: 100.0,
                dbc_per_hz: -80.0,
            },
            PhaseNoisePoint15 {
                offset_hz: 100_000.0,
                dbc_per_hz: -140.0,
            },
        ];
        let jitter = phase_noise_jitter15(&sloped, 100.0, 100_000.0, 100_000_000.0).unwrap();
        assert!(jitter.rms_time_jitter_secs > 0.0);
        assert!(jitter.rms_time_jitter_secs < 1e-9);
        // Refusals: unordered points, bad band, NaN.
        let unordered = [points[1], points[0]];
        assert!(phase_noise_jitter15(&unordered, 1_000.0, 10_000.0, 1e7).is_none());
        assert!(phase_noise_jitter15(&points, 10_000.0, 1_000.0, 1e7).is_none());
        assert!(phase_noise_jitter15(&points, 1_000.0, 10_000.0, f64::NAN).is_none());
    }

    #[test]
    fn timing_mask_compliance() {
        let mtie = vec![
            MtiePoint15 {
                tau_secs: 1.0,
                tau_samples: 1,
                mtie_ns: 50.0,
            },
            MtiePoint15 {
                tau_secs: 100.0,
                tau_samples: 100,
                mtie_ns: 800.0,
            },
        ];
        let mask = [
            MaskPoint15 {
                tau_secs: 1.0,
                max_ns: 100.0,
            },
            MaskPoint15 {
                tau_secs: 100.0,
                max_ns: 1_000.0,
            },
        ];
        let check = timing_mask_check15(&mtie, &mask).unwrap();
        assert!(check.pass);
        assert_eq!(check.violations, 0);
        assert!((check.worst_margin_ratio - 1.25).abs() < 1e-9);
        assert_eq!(check.worst_tau_secs, 100.0);
        let failing = vec![MtiePoint15 {
            mtie_ns: 2_000.0,
            ..mtie[1]
        }];
        let check = timing_mask_check15(&failing, &mask).unwrap();
        assert!(!check.pass);
        assert_eq!(check.violations, 1);
        assert!(timing_mask_check15(&[], &mask).is_none());
        assert!(timing_mask_check15(&mtie, &[]).is_none());
    }

    // --- Satellite ---

    const ISS_LINE1: &str = "1 25544U 98067A   08264.51782528 -.00002182  00000-0 -11606-4 0  2927";
    const ISS_LINE2: &str = "2 25544  51.6416 247.4627 0006703  69.9862  25.2906 15.72125391563535";

    #[test]
    fn tle_parses_iss() {
        let tle = tle_parse15(ISS_LINE1, ISS_LINE2).unwrap();
        assert_eq!(tle.catalog, 25544);
        assert_eq!(tle.classification, 'U');
        assert!((tle.inclination_deg - 51.6416).abs() < 1e-9);
        assert!((tle.eccentricity - 0.0006703).abs() < 1e-9);
        assert!((tle.period_min() - 91.6).abs() < 0.2);
        let (perigee, apogee) = tle.perigee_apogee_km();
        assert!(perigee > 300.0 && apogee < 450.0, "{perigee} {apogee}");
        assert!(tle.footprint_radius_km(10.0).unwrap() > 1_000.0);
        assert!(tle.footprint_radius_km(95.0).is_none());
    }

    #[test]
    fn tle_refuses_bad_checksum_and_mismatch() {
        let mut bad = ISS_LINE1.to_string();
        bad.replace_range(68..69, "0");
        if tle_checksum15(ISS_LINE1) == Some(0) {
            bad.replace_range(68..69, "1");
        }
        assert!(tle_parse15(&bad, ISS_LINE2).is_none());
        assert!(tle_parse15(ISS_LINE2, ISS_LINE1).is_none());
        assert!(tle_parse15("garbage", ISS_LINE2).is_none());
        assert!(tle_parse15("", "").is_none());
    }

    #[test]
    fn satellite_state_at_epoch() {
        let tle = tle_parse15(ISS_LINE1, ISS_LINE2).unwrap();
        let at = tle.epoch_unix_secs as i64;
        let state = satellite_state15(&tle, at, true).unwrap();
        assert!(state.lat_deg.abs() <= 51.7);
        assert!((-180.0..=180.0).contains(&state.lon_deg));
        assert!(state.altitude_km > 300.0 && state.altitude_km < 450.0);
        assert!(state.speed_km_s > 7.4 && state.speed_km_s < 7.9);
        // One period later the satellite is back near the
        // same inertial position (J2 off for exactness).
        let period_secs = (tle.period_min() * 60.0).round() as i64;
        let later = satellite_state15(&tle, at + period_secs, false).unwrap();
        let first = satellite_state15(&tle, at, false).unwrap();
        let drift = ((later.eci_km[0] - first.eci_km[0]).powi(2)
            + (later.eci_km[1] - first.eci_km[1]).powi(2)
            + (later.eci_km[2] - first.eci_km[2]).powi(2))
        .sqrt();
        assert!(drift < 50.0, "drift {drift} km");
        assert!(satellite_state15(&tle, i64::MIN, true).is_none());
    }

    #[test]
    fn satellite_passes_over_equator() {
        let tle = tle_parse15(ISS_LINE1, ISS_LINE2).unwrap();
        let observer = Observer15 {
            lat_deg: 0.0,
            lon_deg: 0.0,
            altitude_m: 0.0,
        };
        let start = tle.epoch_unix_secs as i64;
        let passes = satellite_passes15(&tle, observer, start, 86_400, 30, 10.0).unwrap();
        assert!(!passes.is_empty());
        for pass in &passes {
            assert!(pass.los_unix > pass.aos_unix);
            assert!(pass.max_elevation_deg >= 10.0);
            assert!(pass.max_elevation_unix >= pass.aos_unix);
            assert!(pass.max_elevation_unix <= pass.los_unix);
            assert!((0.0..360.0).contains(&pass.aos_azimuth_deg));
        }
        let look = satellite_look_angles15(&tle, observer, passes[0].max_elevation_unix).unwrap();
        assert!(look.elevation_deg >= 10.0);
        assert!(look.range_km > 300.0);
        assert!(satellite_sunlit15(&tle, start).is_some());
        // Hostile windows are refused.
        assert!(satellite_passes15(&tle, observer, start, 999_999, 30, 10.0).is_none());
        assert!(satellite_passes15(&tle, observer, start, 86_400, 1, 10.0).is_none());
        let bad_observer = Observer15 {
            lat_deg: 200.0,
            ..observer
        };
        assert!(satellite_look_angles15(&tle, bad_observer, start).is_none());
    }

    // --- OnCalendar ---

    #[test]
    fn oncalendar_daily_and_shortcuts() {
        let friday_noon = unix(2026, 12, 18, 12 * 3600);
        assert_eq!(
            oncalendar_next15("daily", friday_noon, 0),
            Some(unix(2026, 12, 19, 0))
        );
        assert_eq!(
            oncalendar_next15("*-*-* 09:30:00", friday_noon, 0),
            Some(unix(2026, 12, 19, 9 * 3600 + 30 * 60))
        );
        // Strictly after: exactly midnight rolls to tomorrow.
        assert_eq!(
            oncalendar_next15("daily", unix(2026, 12, 19, 0), 0),
            Some(unix(2026, 12, 20, 0))
        );
        // Offset shifts the local day.
        assert_eq!(
            oncalendar_next15("daily", friday_noon, 120),
            Some(unix(2026, 12, 18, 22 * 3600))
        );
        let hourly = oncalendar_parse15("hourly").unwrap();
        assert_eq!(hourly.times_of_day_secs.len(), 24);
        assert!(hourly.matches(unix(2026, 12, 18, 13 * 3600), 0));
        assert!(!hourly.matches(unix(2026, 12, 18, 13 * 3600 + 60), 0));
    }

    #[test]
    fn oncalendar_weekdays_and_month_end() {
        // 2026-12-18 is a Friday; after 10:00 the next
        // weekday 09:00 is Monday 2026-12-21.
        let friday = unix(2026, 12, 18, 10 * 3600);
        assert_eq!(
            oncalendar_next15("Mon..Fri *-*-* 09:00:00", friday, 0),
            Some(unix(2026, 12, 21, 9 * 3600))
        );
        // Wrapping weekday range Fri..Mon includes Saturday.
        assert_eq!(
            oncalendar_next15("Fri..Mon *-*-* 09:00:00", friday, 0),
            Some(unix(2026, 12, 19, 9 * 3600))
        );
        // Last day of the month, including leap February.
        assert_eq!(
            oncalendar_next15("*-*~01 00:00:00", friday, 0),
            Some(unix(2026, 12, 31, 0))
        );
        assert_eq!(
            oncalendar_next15("*-*~01 00:00:00", unix(2028, 2, 1, 0), 0),
            Some(unix(2028, 2, 29, 0))
        );
        assert_eq!(
            oncalendar_next15("monthly", friday, 0),
            Some(unix(2027, 1, 1, 0))
        );
        assert_eq!(
            oncalendar_next15("quarterly", friday, 0),
            Some(unix(2027, 1, 1, 0))
        );
    }

    #[test]
    fn oncalendar_repetition_lists_and_years() {
        let after = unix(2026, 12, 18, 7 * 60);
        assert_eq!(
            oncalendar_next15("*-*-* *:0/15:00", after, 0),
            Some(unix(2026, 12, 18, 15 * 60))
        );
        let expr = oncalendar_parse15("Mon,Wed,Fri *-*-* 09,17:00:00").unwrap();
        assert_eq!(expr.times_of_day_secs, vec![9 * 3600, 17 * 3600]);
        let next = expr.next_n(unix(2026, 12, 18, 0), 0, 3).unwrap();
        assert_eq!(
            next,
            vec![
                unix(2026, 12, 18, 9 * 3600),
                unix(2026, 12, 18, 17 * 3600),
                unix(2026, 12, 21, 9 * 3600),
            ]
        );
        // A specific future year jumps straight there; a
        // past year never fires again.
        assert_eq!(
            oncalendar_next15("2030-06-15 12:00:00", after, 0),
            Some(unix(2030, 6, 15, 12 * 3600))
        );
        assert_eq!(oncalendar_next15("2020-06-15 12:00:00", after, 0), None);
        assert!(expr.describe().contains("Mon"));
        assert!(expr.next_n(after, 0, 0).is_none());
    }

    #[test]
    fn oncalendar_refuses_garbage() {
        for bad in [
            "",
            "nonsense",
            "Mon.. *-*-* 09:00",
            "*-*-32 09:00",
            "*-*-* 25:00",
            "*-*-* 09:60",
            "2026-13-01",
            "*-*-* 09:00:00 extra",
            "Funday *-*-* 09:00",
        ] {
            assert!(oncalendar_parse15(bad).is_none(), "{bad:?}");
        }
        // Feb 30 parses but never elapses.
        let never = oncalendar_parse15("*-02-30 00:00:00").unwrap();
        assert_eq!(never.next_after(unix(2026, 1, 1, 0), 0), None);
        assert_eq!(oncalendar_next15("daily", i64::MIN, 0), None);
    }

    // --- Calendars ---

    #[test]
    fn bahai_calendar() {
        let new_year = bahai_from_gregorian15(date(2024, 3, 21)).unwrap();
        assert_eq!((new_year.year, new_year.month, new_year.day), (181, 1, 1));
        assert_eq!(new_year.year_of_vahid, 10);
        // Last day of the 365-day year 181 is Ala 19.
        let last = bahai_from_gregorian15(date(2025, 3, 20)).unwrap();
        assert_eq!((last.year, last.month, last.day), (181, 19, 19));
        // Ayyam-i-Ha round-trips and has 4 days that year.
        let intercalary = BahaiDate15 {
            month: 0,
            day: 4,
            ..new_year
        };
        let gregorian = gregorian_from_bahai15(intercalary).unwrap();
        assert_eq!(bahai_from_gregorian15(gregorian).unwrap().month, 0);
        let fifth = BahaiDate15 {
            month: 0,
            day: 5,
            ..new_year
        };
        assert!(gregorian_from_bahai15(fifth).is_none());
        // Year 180 spans Feb 2024, so it has 5 intercalary
        // days.
        let leap_year = bahai_from_gregorian15(date(2023, 3, 21)).unwrap();
        assert_eq!(leap_year.year, 180);
        let fifth = BahaiDate15 {
            month: 0,
            day: 5,
            ..leap_year
        };
        assert!(gregorian_from_bahai15(fifth).is_some());
        // Full round-trip over a sample span.
        for offset in (0..800).step_by(37) {
            let gregorian = date(2024, 1, 1).add_days(offset).unwrap();
            let bahai = bahai_from_gregorian15(gregorian).unwrap();
            assert_eq!(gregorian_from_bahai15(bahai), Some(gregorian));
        }
    }

    #[test]
    fn wandering_calendars_round_trip() {
        let armenian_epoch = WanderingDate15 {
            year: 1,
            month: 1,
            day: 1,
        };
        let gregorian = gregorian_from_armenian15(armenian_epoch).unwrap();
        assert_eq!(armenian_from_gregorian15(gregorian), Some(armenian_epoch));
        // Exactly 365 days later is the same month/day.
        let next_year = gregorian.add_days(365).unwrap();
        assert_eq!(
            armenian_from_gregorian15(next_year),
            Some(WanderingDate15 {
                year: 2,
                month: 1,
                day: 1
            })
        );
        // Epagomenal days exist and are bounded.
        let epagomenal = WanderingDate15 {
            year: 100,
            month: 13,
            day: 5,
        };
        let gregorian = gregorian_from_armenian15(epagomenal).unwrap();
        assert_eq!(armenian_from_gregorian15(gregorian), Some(epagomenal));
        assert!(gregorian_from_armenian15(WanderingDate15 {
            day: 6,
            ..epagomenal
        })
        .is_none());
        for offset in (0..1_500).step_by(53) {
            let gregorian = date(2025, 6, 15).add_days(offset).unwrap();
            let egyptian = egyptian_from_gregorian15(gregorian).unwrap();
            assert_eq!(gregorian_from_egyptian15(egyptian), Some(gregorian));
            let armenian = armenian_from_gregorian15(gregorian).unwrap();
            assert_eq!(gregorian_from_armenian15(armenian), Some(gregorian));
        }
        assert_eq!(ARMENIAN_MONTHS15[0], "Navasard");
        assert_eq!(EGYPTIAN_MONTHS15[0], "Thoth");
    }

    #[test]
    fn fasli_and_nanakshahi() {
        let fasli = fasli_from_gregorian15(date(2024, 3, 21)).unwrap();
        assert_eq!((fasli.year, fasli.month, fasli.day), (1393, 1, 1));
        // 6th Gatha day only in the leap span (year 1392).
        let gatha6 = FasliDate15 {
            year: 1392,
            month: 13,
            day: 6,
        };
        assert!(gregorian_from_fasli15(gatha6).is_some());
        let gatha6 = FasliDate15 {
            year: 1393,
            month: 13,
            day: 6,
        };
        assert!(gregorian_from_fasli15(gatha6).is_none());
        for offset in (0..800).step_by(41) {
            let gregorian = date(2024, 2, 1).add_days(offset).unwrap();
            let fasli = fasli_from_gregorian15(gregorian).unwrap();
            assert_eq!(gregorian_from_fasli15(fasli), Some(gregorian));
        }

        let nanak = nanakshahi_from_gregorian15(date(2024, 3, 14)).unwrap();
        assert_eq!((nanak.year, nanak.month, nanak.day), (556, 1, 1));
        let vaisakh = nanakshahi_from_gregorian15(date(2024, 4, 13)).unwrap();
        assert_eq!((vaisakh.month, vaisakh.day), (2, 1));
        // Phaggan 31 exists only when its February leaps.
        let phaggan31 = NanakshahiDate15 {
            year: 555,
            month: 12,
            day: 31,
        };
        assert!(gregorian_from_nanakshahi15(phaggan31).is_some());
        let phaggan31 = NanakshahiDate15 {
            year: 556,
            month: 12,
            day: 31,
        };
        assert!(gregorian_from_nanakshahi15(phaggan31).is_none());
        for offset in (0..800).step_by(43) {
            let gregorian = date(2024, 1, 15).add_days(offset).unwrap();
            let nanak = nanakshahi_from_gregorian15(gregorian).unwrap();
            assert_eq!(gregorian_from_nanakshahi15(nanak), Some(gregorian));
        }
    }

    #[test]
    fn era_years_readings() {
        let eras = era_years15(date(2026, 12, 18)).unwrap();
        assert_eq!(eras.buddhist, 2569);
        assert_eq!(eras.holocene, 12026);
        assert_eq!(eras.minguo, 115);
        assert_eq!(eras.juche, 115);
        assert_eq!(eras.japanese, Some(("Reiwa", 8)));
        assert_eq!(
            era_years15(date(2019, 4, 30)).unwrap().japanese,
            Some(("Heisei", 31))
        );
        assert_eq!(
            era_years15(date(2019, 5, 1)).unwrap().japanese,
            Some(("Reiwa", 1))
        );
        assert_eq!(era_years15(date(1800, 1, 1)).unwrap().japanese, None);
    }

    // --- Durations ---

    #[test]
    fn go_duration_parse_and_format() {
        assert_eq!(parse_go_duration15("300ms"), Some(300_000_000));
        assert_eq!(parse_go_duration15("1.5h"), Some(5_400_000_000_000));
        assert_eq!(
            parse_go_duration15("2h45m"),
            Some((2 * 3600 + 45 * 60) * 1_000_000_000)
        );
        assert_eq!(parse_go_duration15("-1m30s"), Some(-90_000_000_000));
        assert_eq!(parse_go_duration15("0"), Some(0));
        assert_eq!(parse_go_duration15("1µs"), Some(1_000));
        assert_eq!(parse_go_duration15("1.5s"), Some(1_500_000_000));
        for bad in ["", "5", "1x", "h", "1.2.3s", "999999999999h"] {
            assert_eq!(parse_go_duration15(bad), None, "{bad:?}");
        }
        assert_eq!(
            format_duration15(9_900_000_000_000, DurationStyle15::Go).unwrap(),
            "2h45m0s"
        );
        assert_eq!(
            format_duration15(300_000_000, DurationStyle15::Go).unwrap(),
            "300ms"
        );
        assert_eq!(
            format_duration15(1_500_000_000, DurationStyle15::Go).unwrap(),
            "1.5s"
        );
        assert_eq!(format_duration15(0, DurationStyle15::Go).unwrap(), "0s");
        // Round-trip through Go format.
        for ns in [1i64, 1_500, 250_000_000, 90_000_000_000, -3_661_000_000_000] {
            let text = format_duration15(ns, DurationStyle15::Go).unwrap();
            assert_eq!(parse_go_duration15(&text), Some(ns), "{text}");
        }
    }

    #[test]
    fn systemd_and_verbose_durations() {
        assert_eq!(
            parse_systemd_timespan15("2h 30min"),
            Some(9_000_000_000_000)
        );
        assert_eq!(parse_systemd_timespan15("55s"), Some(55_000_000_000));
        assert_eq!(parse_systemd_timespan15("300ms"), Some(300_000_000));
        assert_eq!(parse_systemd_timespan15("90"), Some(90_000_000_000));
        assert_eq!(parse_systemd_timespan15("1y"), Some(31_557_600_000_000_000));
        assert_eq!(parse_systemd_timespan15("infinity"), None);
        assert_eq!(parse_systemd_timespan15("2fortnights"), None);

        assert_eq!(
            parse_verbose_duration15("1 hour, 30 minutes and 5 seconds"),
            Some(5_405_000_000_000)
        );
        assert_eq!(
            parse_verbose_duration15("2 days"),
            Some(172_800_000_000_000)
        );
        assert_eq!(parse_verbose_duration15("a minute"), None);
        assert_eq!(parse_verbose_duration15(""), None);

        assert_eq!(
            format_duration15(5_400_000_000_000, DurationStyle15::Systemd).unwrap(),
            "1h 30min"
        );
        assert_eq!(
            format_duration15(5_400_000_000_000, DurationStyle15::Compact).unwrap(),
            "1h30min".replace("min", "m")
        );
        assert_eq!(
            format_duration15(5_400_000_000_000, DurationStyle15::Verbose).unwrap(),
            "1 hour 30 minutes"
        );
        assert_eq!(
            format_duration15(5_400_123_000_000, DurationStyle15::Clock).unwrap(),
            "01:30:00.123"
        );
        assert_eq!(
            format_duration15(-90_000_000_000, DurationStyle15::Verbose).unwrap(),
            "-1 minute 30 seconds"
        );
        assert_eq!(format_duration15(i64::MIN, DurationStyle15::Go), None);
    }

    #[test]
    fn duration_arithmetic() {
        let parts = decompose_duration15(90_061_000_000_000, 4).unwrap();
        assert_eq!(
            parts[0],
            DurationPart15 {
                unit: DurationUnit15::Day,
                value: 1
            }
        );
        assert_eq!(parts[1].value, 1); // hour
        assert_eq!(parts[2].value, 1); // minute
        assert_eq!(parts[3].value, 1); // second
        assert_eq!(
            decompose_duration15(0, 3).unwrap(),
            vec![DurationPart15 {
                unit: DurationUnit15::Second,
                value: 0
            }]
        );
        assert!(decompose_duration15(1_000, 0).is_none());
        assert!(decompose_duration15(i64::MIN, 3).is_none());

        assert_eq!(
            round_duration15(89_000_000_000, 60_000_000_000, RoundMode15::Floor),
            Some(60_000_000_000)
        );
        assert_eq!(
            round_duration15(89_000_000_000, 60_000_000_000, RoundMode15::Ceil),
            Some(120_000_000_000)
        );
        // 150s to the nearest minute, ties to even: 2 min.
        assert_eq!(
            round_duration15(150_000_000_000, 60_000_000_000, RoundMode15::NearestEven),
            Some(120_000_000_000)
        );
        assert_eq!(
            round_duration15(210_000_000_000, 60_000_000_000, RoundMode15::NearestEven),
            Some(240_000_000_000)
        );
        assert_eq!(round_duration15(1_000, 0, RoundMode15::Floor), None);

        assert_eq!(split_duration15(10, 3).unwrap(), vec![4, 3, 3]);
        assert_eq!(split_duration15(-10, 3).unwrap(), vec![-4, -3, -3]);
        assert!(split_duration15(10, 0).is_none());
        assert_eq!(add_duration15(5, -9), Some(-4));
        assert_eq!(add_duration15(MAX_DURATION_NS15, 1), None);
        assert_eq!(scale_duration15(90, 1, 3), Some(30));
        assert_eq!(scale_duration15(90, 1, 0), None);
        assert_eq!(duration_ratio15(90, 30), Some(3.0));
        assert_eq!(duration_ratio15(90, 0), None);
    }

    #[test]
    fn plural_categories() {
        use PluralCategory15::*;
        assert_eq!(plural_category15(PluralLocale15::En, 1), One);
        assert_eq!(plural_category15(PluralLocale15::En, 2), Other);
        assert_eq!(plural_category15(PluralLocale15::Fr, 0), One);
        assert_eq!(plural_category15(PluralLocale15::Ja, 1), Other);
        // Russian: 1, 21 one; 2-4 few; 5, 11 many.
        assert_eq!(plural_category15(PluralLocale15::Ru, 21), One);
        assert_eq!(plural_category15(PluralLocale15::Ru, 3), Few);
        assert_eq!(plural_category15(PluralLocale15::Ru, 11), Many);
        assert_eq!(plural_category15(PluralLocale15::Ru, 25), Many);
        // Polish: 1 one; 22 few; 12 many.
        assert_eq!(plural_category15(PluralLocale15::Pl, 22), Few);
        assert_eq!(plural_category15(PluralLocale15::Pl, 12), Many);
        // Arabic: 0 zero, 2 two, 5 few, 20 many, 100 other.
        assert_eq!(plural_category15(PluralLocale15::Ar, 0), Zero);
        assert_eq!(plural_category15(PluralLocale15::Ar, 2), Two);
        assert_eq!(plural_category15(PluralLocale15::Ar, 5), Few);
        assert_eq!(plural_category15(PluralLocale15::Ar, 20), Many);
        assert_eq!(plural_category15(PluralLocale15::Ar, 100), Other);
        assert_eq!(PluralLocale15::from_code("RU"), Some(PluralLocale15::Ru));
        assert_eq!(PluralLocale15::from_code("xx"), None);
    }

    #[test]
    fn relative_time_phrasing() {
        assert_eq!(
            relative_time15(-300, PluralLocale15::En).unwrap(),
            "5 minutes ago"
        );
        assert_eq!(
            relative_time15(3_600, PluralLocale15::En).unwrap(),
            "in 1 hour"
        );
        assert_eq!(relative_time15(0, PluralLocale15::En).unwrap(), "now");
        assert_eq!(
            relative_time15(-21 * 60, PluralLocale15::Ru).unwrap(),
            "21 минуту назад"
        );
        assert_eq!(
            relative_time15(-5 * 60, PluralLocale15::Ru).unwrap(),
            "5 минут назад"
        );
        assert_eq!(
            relative_time15(2 * 86_400, PluralLocale15::De).unwrap(),
            "in 2 Tagen"
        );
        assert_eq!(
            relative_time15(-3 * 3_600, PluralLocale15::Ja).unwrap(),
            "3時間前"
        );
        assert_eq!(relative_time15(i64::MIN, PluralLocale15::En), None);
        assert_eq!(relative_time15(i64::MAX, PluralLocale15::En), None);
    }
}
