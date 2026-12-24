//! Transfer-window enforcement (2026-12-22, AI-assisted,
//! Roshan-directed): the daemon-side half Leap-35 left owed.
//! The recorded policy (`transfer_window`) was assessment
//! only; now a stated-zone daemon tick refuses to start a due
//! job outside its allowed hours (or while a pause policy
//! applies), and `run_backup` paces newly ingested bytes
//! through a token bucket at the recorded throttle.
//!
//! Honest scope, stated plainly:
//! - Hours are local wall-clock, so enforcement lives in the
//!   stated-zone tick (`zone_tick`), never in the UTC tick
//!   where "local" would be a guess. A manual `--run-job`
//!   still runs when the operator asks (throttle pacing
//!   applies; the hours gate does not trap a human who is
//!   standing there), and that asymmetry is deliberate.
//! - Metered/battery state has no host probe yet: callers
//!   pass `EnvState`, and unknown state fails closed for
//!   pause policies and fails slow (metered rate) for the
//!   throttle policy, never silently fast. The zone tick
//!   passes unknown/unknown, so a job whose policy pauses on
//!   metered or battery defers until a host probe exists;
//!   the deferral reason says exactly that.
//! - Pacing charges only bytes actually ingested (new
//!   chunks), not deduped/reused content, and sleeps between
//!   files: one huge file still ingests to completion before
//!   the next wait, matching the cancellation granularity.
//! - A corrupt or job-id-mismatched policy file fails the
//!   job closed (deferred with the reason named, no backoff:
//!   the job did not fail, its policy is unreadable).

use crate::transfer_window::{load_window, MeteredPolicy, TransferWindow, WindowAssessment};
use std::path::Path;
use std::time::{Duration, Instant};

/// Host environment as far as the caller actually knows it.
/// `None` is unknown, not "no".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnvState {
    pub metered: Option<bool>,
    pub on_battery: Option<bool>,
}

impl EnvState {
    pub const UNKNOWN: EnvState = EnvState {
        metered: None,
        on_battery: None,
    };
    pub fn known(metered: bool, on_battery: bool) -> EnvState {
        EnvState {
            metered: Some(metered),
            on_battery: Some(on_battery),
        }
    }
}

impl TransferWindow {
    /// Assessment with possibly-unknown environment. Unknown
    /// metered + pause policy pauses; unknown metered +
    /// throttle policy runs at the metered rate; unknown
    /// battery + pause-on-battery pauses. Every unknown that
    /// changed the answer is named in `notes` (or `reasons`).
    pub fn assess_env(
        &self,
        minute: u32,
        env: EnvState,
        bytes: u64,
    ) -> Result<WindowAssessment, String> {
        // Known-false baseline, then layer the unknowns on:
        // assess() already handles hours and known pauses.
        let mut out = self.assess(
            minute,
            env.metered == Some(true),
            env.on_battery == Some(true),
            bytes,
        )?;
        match (env.metered, self.metered) {
            (None, MeteredPolicy::Pause) => out.reasons.push(
                "metered state unknown and policy is pause (no host probe yet); failing closed"
                    .into(),
            ),
            (None, MeteredPolicy::Throttle) => {
                out.effective_kib_per_sec = self.metered_kib_per_sec;
                out.notes.push(
                    "metered state unknown; pacing at the metered rate until a host probe exists"
                        .into(),
                );
            }
            _ => {}
        }
        if env.on_battery.is_none() && self.pause_on_battery {
            out.reasons.push(
                "battery state unknown and policy is pause (no host probe yet); failing closed"
                    .into(),
            );
        }
        out.allowed = out.reasons.is_empty();
        if !out.allowed {
            out.eta_seconds = None;
        } else if bytes > 0 && out.effective_kib_per_sec > 0 {
            out.eta_seconds = Some(bytes.div_ceil(out.effective_kib_per_sec * 1024));
        }
        Ok(out)
    }
}

/// Load the job's recorded policy and assess it for `minute`
/// (local wall-clock in the caller's stated zone). `Ok(None)`
/// means no policy recorded: no gate, no pacing. A policy
/// recorded for a different job id is a spoof/mix-up and
/// refuses, as does a corrupt file.
pub fn window_gate(
    job_dir: &Path,
    job_id: &str,
    minute: u32,
    env: EnvState,
) -> Result<Option<WindowAssessment>, String> {
    let Some(window) = load_window(job_dir)? else {
        return Ok(None);
    };
    if window.job_id != job_id {
        return Err(format!(
            "transfer window in {} is recorded for job {:?}, not {:?}; refusing",
            job_dir.display(),
            window.job_id,
            job_id
        ));
    }
    window.assess_env(minute, env, 0).map(Some)
}

/// Effective pacing rate for a run, honouring unknown-state
/// rules. `None` = unpaced (no policy or unlimited).
pub fn pacing_rate_kib(job_dir: &Path, job_id: &str, env: EnvState) -> Result<Option<u64>, String> {
    let Some(window) = load_window(job_dir)? else {
        return Ok(None);
    };
    if window.job_id != job_id {
        return Err(format!(
            "transfer window in {} is recorded for job {:?}, not {:?}; refusing",
            job_dir.display(),
            window.job_id,
            job_id
        ));
    }
    // Minute is irrelevant to the rate; assess at an in-window
    // minute so hours never mask the rate answer.
    let minute = window.start_minute;
    let assessed = window.assess_env(minute, env, 0)?;
    Ok(match assessed.effective_kib_per_sec {
        0 => None,
        rate => Some(rate),
    })
}

/// Token bucket over injected millisecond time: deterministic
/// in tests, no sleeping inside. Burst is one second of
/// rate (at least 64 KiB so tiny rates still make progress
/// in whole chunks); debt is carried as a next-available
/// instant, so a long idle never banks more than the burst.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThrottleBucket {
    rate_bytes_per_sec: u64,
    burst_bytes: u64,
    tokens: u64,
    last_ms: u64,
}

impl ThrottleBucket {
    /// `None` for an unlimited (0) rate.
    pub fn new(kib_per_sec: u64, now_ms: u64) -> Option<ThrottleBucket> {
        if kib_per_sec == 0 {
            return None;
        }
        let rate = kib_per_sec.saturating_mul(1024);
        let burst = rate.max(64 * 1024);
        Some(ThrottleBucket {
            rate_bytes_per_sec: rate,
            burst_bytes: burst,
            tokens: burst,
            last_ms: now_ms,
        })
    }

    fn refill(&mut self, now_ms: u64) {
        if now_ms <= self.last_ms {
            return; // clock went backwards: grant nothing
        }
        let elapsed = now_ms - self.last_ms;
        self.last_ms = now_ms;
        let gained = (self.rate_bytes_per_sec as u128 * elapsed as u128 / 1000) as u64;
        self.tokens = self.tokens.saturating_add(gained).min(self.burst_bytes);
    }

    /// Charge `bytes` at `now_ms`; returns how long the
    /// caller must wait before those bytes count as sent.
    /// Bytes larger than the burst are allowed and simply
    /// take proportionally longer (debt via negative tokens
    /// is modelled by pushing `last_ms` into the future).
    pub fn charge(&mut self, bytes: u64, now_ms: u64) -> Duration {
        if bytes == 0 {
            return Duration::ZERO;
        }
        self.refill(now_ms);
        if bytes <= self.tokens {
            self.tokens -= bytes;
            return Duration::ZERO;
        }
        let deficit = bytes - self.tokens;
        self.tokens = 0;
        let wait_ms = (deficit as u128 * 1000).div_ceil(self.rate_bytes_per_sec as u128) as u64;
        // The wait itself refills the bucket: mark the refill
        // horizon so the next charge starts from empty at
        // now+wait, not from a banked surplus.
        self.last_ms = now_ms.saturating_add(wait_ms);
        Duration::from_millis(wait_ms)
    }

    pub fn rate_bytes_per_sec(&self) -> u64 {
        self.rate_bytes_per_sec
    }
}

/// Live pacer for `run_backup`: real clock, real sleep,
/// charged per file after ingest. Constructed only when a
/// recorded policy sets a rate.
pub struct Pacer {
    bucket: ThrottleBucket,
    started: Instant,
    pub total_wait: Duration,
    pub charged_bytes: u64,
}

impl Pacer {
    pub fn new(kib_per_sec: u64) -> Option<Pacer> {
        ThrottleBucket::new(kib_per_sec, 0).map(|bucket| Pacer {
            bucket,
            started: Instant::now(),
            total_wait: Duration::ZERO,
            charged_bytes: 0,
        })
    }

    /// Charge newly ingested bytes and sleep off the wait.
    /// Sleeps are sliced at 250 ms so a stop/cancel signal
    /// path that polls between files is never stuck behind
    /// one long sleep longer than that slice past its check.
    pub fn pace(&mut self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.charged_bytes = self.charged_bytes.saturating_add(bytes);
        let now_ms = self.started.elapsed().as_millis() as u64;
        let mut wait = self.bucket.charge(bytes, now_ms);
        self.total_wait += wait;
        while !wait.is_zero() {
            let slice = wait.min(Duration::from_millis(250));
            std::thread::sleep(slice);
            wait -= slice;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer_window::save_window;
    use std::fs;

    fn window(spec: &str) -> TransferWindow {
        TransferWindow::parse_spec("docs", spec, 1).unwrap()
    }

    #[test]
    fn unknown_env_fails_closed_or_slow_never_fast() {
        // Pause policies + unknown: paused, reason names probe.
        let w = window("metered=pause,battery=pause");
        let a = w.assess_env(720, EnvState::UNKNOWN, 0).unwrap();
        assert!(!a.allowed);
        assert_eq!(a.reasons.len(), 2, "{:?}", a.reasons);
        assert!(a.reasons.iter().all(|r| r.contains("unknown")));
        // Known-good env: allowed.
        assert!(
            w.assess_env(720, EnvState::known(false, false), 0)
                .unwrap()
                .allowed
        );
        // Throttle policy + unknown: allowed at metered rate.
        let w = window("rate=512,metered_rate=64,metered=throttle");
        let a = w.assess_env(720, EnvState::UNKNOWN, 64 * 1024).unwrap();
        assert!(a.allowed);
        assert_eq!(a.effective_kib_per_sec, 64);
        assert_eq!(a.eta_seconds, Some(1));
        assert!(a.notes.iter().any(|n| n.contains("unknown")));
        // Allow/run policies: unknown changes nothing.
        let w = window("rate=512");
        let a = w.assess_env(720, EnvState::UNKNOWN, 0).unwrap();
        assert!(a.allowed && a.effective_kib_per_sec == 512 && a.notes.is_empty());
        // Hours still gate regardless of env knowledge.
        let w = window("start=22:00,end=06:00");
        let a = w.assess_env(720, EnvState::known(false, false), 0).unwrap();
        assert!(!a.allowed);
        assert_eq!(a.next_allowed_minute, Some(22 * 60));
    }

    #[test]
    fn bucket_burst_debt_and_no_banking() {
        // 100 KiB/s: burst 100 KiB free, next 100 KiB = 1 s.
        let mut b = ThrottleBucket::new(100, 0).unwrap();
        assert_eq!(b.charge(100 * 1024, 0), Duration::ZERO);
        assert_eq!(b.charge(100 * 1024, 0), Duration::from_millis(1000));
        // After the wait, bucket is empty, not refilled twice.
        assert_eq!(b.charge(50 * 1024, 1000), Duration::from_millis(500));
        // Long idle banks at most one burst.
        assert_eq!(b.charge(100 * 1024, 1_000_000), Duration::ZERO);
        assert_eq!(b.charge(1, 1_000_000), Duration::from_millis(1));
        // Backwards clock grants nothing.
        let mut b = ThrottleBucket::new(100, 5000).unwrap();
        assert_eq!(b.charge(100 * 1024, 5000), Duration::ZERO);
        assert!(b.charge(100 * 1024, 4000) >= Duration::from_millis(1000));
        // Tiny rate: burst floor 64 KiB, then proportional.
        let mut b = ThrottleBucket::new(1, 0).unwrap();
        assert_eq!(b.charge(64 * 1024, 0), Duration::ZERO);
        assert_eq!(b.charge(1024, 0), Duration::from_millis(1000));
        // Unlimited / zero bytes.
        assert!(ThrottleBucket::new(0, 0).is_none());
        assert_eq!(b.charge(0, 0), Duration::ZERO);
        // Sustained rate check: 10 s of charges at 100 KiB/s
        // never sends more than burst + 10 s of rate.
        let mut b = ThrottleBucket::new(100, 0).unwrap();
        let mut sent = 0u64;
        let mut waited = Duration::ZERO;
        for t in 0..=100u64 {
            waited += b.charge(10 * 1024, t * 100);
            sent += 10 * 1024;
        }
        assert!(sent <= 100 * 1024 + 100 * 1024 * 10 + 10 * 1024);
        assert!(waited <= Duration::from_millis(100));
    }

    #[test]
    fn gate_absent_mismatch_and_corrupt() {
        let dir =
            std::env::temp_dir().join(format!("crabby-backup-enforce-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(
            window_gate(&dir, "docs", 720, EnvState::UNKNOWN).unwrap(),
            None
        );
        assert_eq!(
            pacing_rate_kib(&dir, "docs", EnvState::UNKNOWN).unwrap(),
            None
        );
        save_window(&dir, &window("rate=512,start=22:00,end=06:00")).unwrap();
        let noon = window_gate(&dir, "docs", 720, EnvState::UNKNOWN)
            .unwrap()
            .unwrap();
        assert!(!noon.allowed);
        let night = window_gate(&dir, "docs", 23 * 60, EnvState::UNKNOWN)
            .unwrap()
            .unwrap();
        assert!(night.allowed);
        assert_eq!(
            pacing_rate_kib(&dir, "docs", EnvState::UNKNOWN).unwrap(),
            Some(512)
        );
        // Mismatched job id refuses both surfaces.
        assert!(window_gate(&dir, "other", 720, EnvState::UNKNOWN).is_err());
        assert!(pacing_rate_kib(&dir, "other", EnvState::UNKNOWN).is_err());
        // Corrupt file refuses, never guesses.
        fs::write(dir.join(crate::transfer_window::WINDOW_FILE), "junk\n").unwrap();
        assert!(window_gate(&dir, "docs", 720, EnvState::UNKNOWN).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_backup_paces_new_bytes_and_corrupt_policy_fails_closed() {
        let dir = std::env::temp_dir().join(format!("crabby-backup-pace-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        // 256 KiB of incompressible-ish content at 64 KiB/s:
        // burst 64 KiB free, remaining ~192 KiB waits ~3 s.
        let data: Vec<u8> = (0..256 * 1024u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 24) as u8)
            .collect();
        fs::write(dir.join("src").join("big.bin"), &data).unwrap();
        let mut job = crate::BackupJob::new("paced", vec![dir.join("src")], dir.join("dest"));
        job.id = "paced".into();
        fs::create_dir_all(job.job_dir()).unwrap();
        save_window(
            &job.job_dir(),
            &TransferWindow::parse_spec("paced", "rate=64", 1).unwrap(),
        )
        .unwrap();
        let started = std::time::Instant::now();
        let report = crate::run_backup(&job, 1_800_000_000).unwrap();
        let elapsed = started.elapsed();
        assert!(
            report.new_chunk_bytes >= 200 * 1024,
            "{}",
            report.new_chunk_bytes
        );
        assert!(
            elapsed >= Duration::from_millis(1500),
            "paced run too fast: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(30),
            "paced run too slow: {elapsed:?}"
        );
        // Second run dedupes everything: no new bytes, no pacing wait.
        let started = std::time::Instant::now();
        crate::run_backup(&job, 1_800_000_100).unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "{:?}",
            started.elapsed()
        );
        // Corrupt policy: run refuses before ingest, no snapshot.
        fs::write(
            job.job_dir().join(crate::transfer_window::WINDOW_FILE),
            "junk\n",
        )
        .unwrap();
        let before = crate::list_snapshots(&job).len();
        assert!(crate::run_backup(&job, 1_800_000_200).is_err());
        assert_eq!(crate::list_snapshots(&job).len(), before);
        let _ = fs::remove_dir_all(&dir);
    }
}
