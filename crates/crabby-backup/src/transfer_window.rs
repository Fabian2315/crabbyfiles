//! Bandwidth + schedule windows (Leap-35): the shared
//! model behind the Backup transfer-window dialog, the
//! `--transfer-window` CLI and the
//! `transfer_window_assess` / `set_transfer_window` agent
//! verbs — one shared model.
//!
//! A per-job policy: an upload throttle (KiB/s, 0 =
//! unlimited), allowed local hours (a window may wrap past
//! midnight; equal start/end means always allowed), what
//! happens on a metered connection, and whether battery
//! power pauses transfers. Assessment is pure: given the
//! minute of day, metered/battery state and a byte count
//! it says allowed or paused, the effective rate, an ETA
//! and the next allowed minute. Enforcement lives in
//! `transfer_enforce`: the stated-zone daemon tick gates on
//! the hours/pause policies and `run_backup` paces ingested
//! bytes at the throttle; a manual run is paced but not
//! hours-gated, and metered/battery state is caller-supplied
//! (unknown fails closed/slow) until a host probe exists.
//! Persistence is strict atomic owner-only (0600)
//! in the job directory; symlink / corrupt / oversized
//! files are refused and bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const WINDOW_FILE: &str = "transfer-window.txt";
pub const MAX_WINDOW_BYTES: usize = 64 * 1024;
pub const MAX_KIB_PER_SEC: u64 = 10_000_000;
pub const MINUTES_PER_DAY: u32 = 1_440;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeteredPolicy {
    /// Run normally on metered connections.
    Allow,
    /// Pause entirely while metered.
    Pause,
    /// Run, but at the metered throttle.
    Throttle,
}

impl MeteredPolicy {
    pub fn token(&self) -> &'static str {
        match self {
            MeteredPolicy::Allow => "allow",
            MeteredPolicy::Pause => "pause",
            MeteredPolicy::Throttle => "throttle",
        }
    }
    pub fn parse(text: &str) -> Result<MeteredPolicy, String> {
        match text {
            "allow" => Ok(MeteredPolicy::Allow),
            "pause" => Ok(MeteredPolicy::Pause),
            "throttle" => Ok(MeteredPolicy::Throttle),
            other => Err(format!(
                "unknown metered policy {other:?} (allow|pause|throttle)"
            )),
        }
    }
}

pub fn parse_clock(text: &str) -> Result<u32, String> {
    let (h, m) = text
        .split_once(':')
        .ok_or_else(|| format!("clock {text:?} is not HH:MM"))?;
    // Canonical HH:MM only: `+1:00` is not a clock spelling
    // the writer emits, and a sign must not alias 01:00.
    if h.len() != 2
        || m.len() != 2
        || !h.bytes().all(|b| b.is_ascii_digit())
        || !m.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("clock {text:?} is not canonical HH:MM; refusing"));
    }
    let hour: u32 = h.parse().unwrap();
    let minute: u32 = m.parse().unwrap();
    if hour > 23 || minute > 59 {
        return Err(format!("clock {text:?} is outside 00:00..=23:59; refusing"));
    }
    Ok(hour * 60 + minute)
}

pub fn clock_label(minute: u32) -> String {
    format!("{:02}:{:02}", (minute % MINUTES_PER_DAY) / 60, minute % 60)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferWindow {
    pub job_id: String,
    /// Upload throttle KiB/s; 0 = unlimited.
    pub max_kib_per_sec: u64,
    /// Throttle while metered (policy Throttle); must be
    /// non-zero and no faster than the normal throttle
    /// when both are set.
    pub metered_kib_per_sec: u64,
    pub start_minute: u32,
    pub end_minute: u32,
    pub metered: MeteredPolicy,
    pub pause_on_battery: bool,
    pub updated_unix: u64,
}

impl TransferWindow {
    pub fn new(
        job_id: &str,
        max_kib_per_sec: u64,
        metered_kib_per_sec: u64,
        start_minute: u32,
        end_minute: u32,
        metered: MeteredPolicy,
        pause_on_battery: bool,
        updated_unix: u64,
    ) -> Result<TransferWindow, String> {
        if job_id.trim().is_empty() || job_id.trim() != job_id || job_id.chars().count() > 96 {
            return Err("transfer window job id is empty, padded or over 96 chars".into());
        }
        if job_id.chars().any(|c| c.is_control()) || crate::has_invisible_format(job_id) {
            return Err("transfer window job id holds control/format characters".into());
        }
        if max_kib_per_sec > MAX_KIB_PER_SEC || metered_kib_per_sec > MAX_KIB_PER_SEC {
            return Err(format!(
                "throttle over {MAX_KIB_PER_SEC} KiB/s; refusing rather than clamping"
            ));
        }
        if start_minute >= MINUTES_PER_DAY || end_minute >= MINUTES_PER_DAY {
            return Err("transfer window minutes outside a day; refusing".into());
        }
        if metered == MeteredPolicy::Throttle && metered_kib_per_sec == 0 {
            return Err("metered=throttle needs a non-zero metered throttle".into());
        }
        if max_kib_per_sec > 0 && metered_kib_per_sec > max_kib_per_sec {
            return Err("metered throttle is faster than the normal throttle; refusing".into());
        }
        Ok(TransferWindow {
            job_id: job_id.to_string(),
            max_kib_per_sec,
            metered_kib_per_sec,
            start_minute,
            end_minute,
            metered,
            pause_on_battery,
            updated_unix,
        })
    }

    /// Parse `rate=512,metered_rate=64,start=22:00,end=06:00,
    /// metered=pause,battery=pause` (every key optional;
    /// defaults unlimited / always / allow / run-on-battery).
    /// Unknown or duplicate keys refuse.
    pub fn parse_spec(job_id: &str, spec: &str, now: u64) -> Result<TransferWindow, String> {
        let (mut rate, mut metered_rate) = (0u64, 0u64);
        let (mut start, mut end) = (0u32, 0u32);
        let mut metered = MeteredPolicy::Allow;
        let mut battery = false;
        let mut seen: Vec<&str> = Vec::new();
        // Exact grammar (proof153): padded parts refuse
        // instead of trimming into key=value identity.
        for part in spec.split(',') {
            if part.is_empty() {
                return Err("transfer window spec has an empty part; refusing".into());
            }
            let (key, value) = part
                .split_once('=')
                .ok_or_else(|| format!("transfer window spec part {part:?} is not key=value"))?;
            if seen.contains(&key) {
                return Err(format!("transfer window spec repeats {key:?}; refusing"));
            }
            seen.push(key);
            match key {
                "rate" => {
                    rate = crate::parse_canonical_u64(value)
                        .ok_or_else(|| format!("rate {value:?} is not canonical KiB/s"))?
                }
                "metered_rate" => {
                    metered_rate = crate::parse_canonical_u64(value)
                        .ok_or_else(|| format!("metered_rate {value:?} is not canonical KiB/s"))?
                }
                "start" => start = parse_clock(value)?,
                "end" => end = parse_clock(value)?,
                "metered" => metered = MeteredPolicy::parse(value)?,
                "battery" => {
                    battery = match value {
                        "pause" => true,
                        "run" => false,
                        other => {
                            return Err(format!("unknown battery policy {other:?} (pause|run)"))
                        }
                    }
                }
                other => return Err(format!("unknown transfer window key {other:?}; refusing")),
            }
        }
        TransferWindow::new(
            job_id,
            rate,
            metered_rate,
            start,
            end,
            metered,
            battery,
            now,
        )
    }

    pub fn spec(&self) -> String {
        format!(
            "rate={},metered_rate={},start={},end={},metered={},battery={}",
            self.max_kib_per_sec,
            self.metered_kib_per_sec,
            clock_label(self.start_minute),
            clock_label(self.end_minute),
            self.metered.token(),
            if self.pause_on_battery {
                "pause"
            } else {
                "run"
            }
        )
    }

    pub fn in_window(&self, minute: u32) -> bool {
        let minute = minute % MINUTES_PER_DAY;
        if self.start_minute == self.end_minute {
            true
        } else if self.start_minute < self.end_minute {
            minute >= self.start_minute && minute < self.end_minute
        } else {
            minute >= self.start_minute || minute < self.end_minute
        }
    }

    /// Pure assessment. `bytes` 0 means "no size given":
    /// ETA is then absent, never invented.
    pub fn assess(
        &self,
        minute: u32,
        metered_now: bool,
        on_battery: bool,
        bytes: u64,
    ) -> Result<WindowAssessment, String> {
        if minute >= MINUTES_PER_DAY {
            return Err("assessment minute outside a day; refusing".into());
        }
        let mut reasons: Vec<String> = Vec::new();
        if !self.in_window(minute) {
            reasons.push(format!(
                "outside allowed hours {}-{} (now {})",
                clock_label(self.start_minute),
                clock_label(self.end_minute),
                clock_label(minute)
            ));
        }
        if metered_now && self.metered == MeteredPolicy::Pause {
            reasons.push("metered connection and policy is pause".into());
        }
        if on_battery && self.pause_on_battery {
            reasons.push("on battery and policy is pause".into());
        }
        let allowed = reasons.is_empty();
        let effective = if metered_now && self.metered == MeteredPolicy::Throttle {
            self.metered_kib_per_sec
        } else {
            self.max_kib_per_sec
        };
        let eta_seconds = if allowed && bytes > 0 && effective > 0 {
            Some(bytes.div_ceil(effective * 1024))
        } else {
            None
        };
        // Next minute (within a day) the hours allow a run;
        // metered/battery pauses have no clock answer.
        let next_allowed = if self.in_window(minute) {
            None
        } else {
            (1..=MINUTES_PER_DAY)
                .map(|step| (minute + step) % MINUTES_PER_DAY)
                .find(|m| self.in_window(*m))
        };
        Ok(WindowAssessment {
            allowed,
            effective_kib_per_sec: effective,
            reasons,
            notes: Vec::new(),
            eta_seconds,
            next_allowed_minute: next_allowed,
        })
    }

    pub fn summary(&self) -> String {
        let rate = if self.max_kib_per_sec == 0 {
            "unlimited".to_string()
        } else {
            format!("{} KiB/s", self.max_kib_per_sec)
        };
        let hours = if self.start_minute == self.end_minute {
            "any hour".to_string()
        } else {
            format!(
                "{}-{}",
                clock_label(self.start_minute),
                clock_label(self.end_minute)
            )
        };
        format!(
            "transfer window for job {}: throttle {rate}, allowed {hours}, metered {}, battery {}",
            self.job_id,
            self.metered.token(),
            if self.pause_on_battery {
                "pause"
            } else {
                "run"
            }
        )
    }

    pub fn lines(&self) -> Vec<String> {
        vec![
            self.summary(),
            format!("Spec: {}", self.spec()),
            "Enforced by the stated-zone daemon tick (hours/pause gate) and run pacing (throttle); manual runs are paced, not hours-gated."
                .into(),
        ]
    }

    /// Labelled demo fixture (in-memory only).
    pub fn demo(job_id: &str) -> TransferWindow {
        TransferWindow::parse_spec(
            job_id,
            "rate=512,metered_rate=64,start=22:00,end=06:00,metered=throttle,battery=pause",
            1_700_000_000,
        )
        .expect("demo transfer window is valid")
    }

    pub fn encode(&self) -> String {
        format!(
            "crabby-backup-transfer-window v1\nwindow: {}|{}|{}|{}|{}|{}|{}|{}\n",
            esc(&self.job_id),
            self.max_kib_per_sec,
            self.metered_kib_per_sec,
            self.start_minute,
            self.end_minute,
            self.metered.token(),
            if self.pause_on_battery { 1 } else { 0 },
            self.updated_unix
        )
    }

    pub fn decode(text: &str) -> Result<TransferWindow, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-backup-transfer-window v1") {
            return Err("transfer-window file has an unknown header".into());
        }
        let line = lines.next().ok_or("transfer-window file has no record")?;
        if lines.next().is_some() {
            return Err("transfer-window file has extra records".into());
        }
        let rest = line
            .strip_prefix("window: ")
            .ok_or_else(|| format!("transfer-window file has an unknown record {line:?}"))?;
        let parts: Vec<&str> = rest.split('|').collect();
        if parts.len() != 8 {
            return Err(format!("transfer-window record {line:?} is malformed"));
        }
        let num = |i: usize| -> Result<u64, String> {
            crate::parse_canonical_u64(parts[i])
                .ok_or_else(|| format!("transfer-window record {line:?} has a bad number"))
        };
        // Minutes are u32 in the model: a u64 spelling must not
        // truncate (2^32+60 wrapping to 01:00) into a valid one.
        let minute = |i: usize| -> Result<u32, String> {
            u32::try_from(num(i)?)
                .map_err(|_| format!("transfer-window record {line:?} minute out of range"))
        };
        TransferWindow::new(
            &unesc(parts[0])?,
            num(1)?,
            num(2)?,
            minute(3)?,
            minute(4)?,
            MeteredPolicy::parse(parts[5])?,
            match parts[6] {
                "0" => false,
                "1" => true,
                _ => return Err(format!("transfer-window record {line:?} has a bad flag")),
            },
            num(7)?,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowAssessment {
    pub allowed: bool,
    pub effective_kib_per_sec: u64,
    pub reasons: Vec<String>,
    /// Non-blocking notes (e.g. unknown metered state paced
    /// at the metered rate); empty for a plain assessment.
    pub notes: Vec<String>,
    pub eta_seconds: Option<u64>,
    pub next_allowed_minute: Option<u32>,
}

impl WindowAssessment {
    pub fn summary(&self) -> String {
        if self.allowed {
            let rate = if self.effective_kib_per_sec == 0 {
                "unlimited".to_string()
            } else {
                format!("{} KiB/s", self.effective_kib_per_sec)
            };
            match self.eta_seconds {
                Some(eta) => format!("allowed now at {rate}; estimated {eta}s for the given size"),
                None => format!("allowed now at {rate}"),
            }
        } else {
            let next = self
                .next_allowed_minute
                .map(|m| format!("; hours next allow {}", clock_label(m)))
                .unwrap_or_default();
            format!("paused: {}{next}", self.reasons.join("; "))
        }
    }
    pub fn lines(&self) -> Vec<String> {
        vec![
            self.summary(),
            "Assessment only: nothing was started, throttled or scheduled.".into(),
        ]
    }
}

fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unesc(text: &str) -> Result<String, String> {
    // Strict inverse of esc(): only the canonical codes it
    // emits (%25/%7C/%0A/%0D) decode. Any other %XX (e.g. %2F for a
    // path separator, %00, lowercase spellings) is a forged
    // second spelling of a stored identity/path, refused
    // rather than silently rewritten.
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find('%') {
        out.push_str(&rest[..idx]);
        let code = rest[idx..]
            .get(..3)
            .ok_or_else(|| "bad escape at end of transfer_window file".to_string())?;
        out.push(match code {
            "%25" => '%',
            "%7C" => '|',
            "%0A" => '\n',
            "%0D" => '\r',
            _ => {
                return Err(format!(
                    "non-canonical escape {code:?} in transfer_window file"
                ))
            }
        });
        rest = &rest[idx + 3..];
    }
    out.push_str(rest);
    Ok(out)
}

pub fn window_path(job_dir: &Path) -> PathBuf {
    job_dir.join(WINDOW_FILE)
}

pub fn load_window(job_dir: &Path) -> Result<Option<TransferWindow>, String> {
    let path = window_path(job_dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "transfer window {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = crate::open_regular_no_follow(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_WINDOW_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_WINDOW_BYTES {
        return Err(format!(
            "transfer-window file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("transfer-window file {} is not UTF-8", path.display()))?;
    TransferWindow::decode(&text).map(Some)
}

pub fn save_window(job_dir: &Path, window: &TransferWindow) -> Result<PathBuf, String> {
    fs::create_dir_all(job_dir).map_err(|e| e.to_string())?;
    let path = window_path(job_dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "transfer window {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = job_dir.join(format!(
        ".transfer-window.tmp-{}-{}",
        std::process::id(),
        SAVE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(window.encode().as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(job_dir) {
                let _ = d.sync_all();
            }
            Ok(path)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_round_trip_and_bad_specs_refuse() {
        let w = TransferWindow::demo("home-docs");
        assert_eq!(
            TransferWindow::parse_spec("home-docs", &w.spec(), w.updated_unix).unwrap(),
            w
        );
        assert!(TransferWindow::parse_spec("j", "rate=1,rate=2", 1).is_err());
        assert!(TransferWindow::parse_spec("j", "warp=9", 1).is_err());
        assert!(TransferWindow::parse_spec("j", "start=24:00", 1).is_err());
        assert!(TransferWindow::parse_spec("j", "start=9:00", 1).is_err());
        assert!(TransferWindow::parse_spec("j", "metered=throttle", 1).is_err());
        assert!(
            TransferWindow::parse_spec("j", "rate=10,metered_rate=20,metered=throttle", 1).is_err()
        );
        assert!(TransferWindow::parse_spec("j", "rate=99999999", 1).is_err());
    }

    #[test]
    fn wrap_window_and_assessment() {
        let w = TransferWindow::demo("home-docs");
        assert!(w.in_window(23 * 60));
        assert!(w.in_window(5 * 60));
        assert!(!w.in_window(12 * 60));
        let noon = w.assess(12 * 60, false, false, 0).unwrap();
        assert!(!noon.allowed);
        assert_eq!(noon.next_allowed_minute, Some(22 * 60));
        let night = w.assess(23 * 60, false, false, 512 * 1024 * 10).unwrap();
        assert!(night.allowed);
        assert_eq!(night.eta_seconds, Some(10));
        // Metered throttles; battery pauses.
        let metered = w.assess(23 * 60, true, false, 0).unwrap();
        assert!(metered.allowed);
        assert_eq!(metered.effective_kib_per_sec, 64);
        assert!(!w.assess(23 * 60, false, true, 0).unwrap().allowed);
        assert!(w.assess(1_440, false, false, 0).is_err());
    }

    #[test]
    fn always_window_and_metered_pause() {
        let w = TransferWindow::parse_spec("j", "metered=pause", 1).unwrap();
        assert!(w.in_window(0) && w.in_window(720));
        assert!(w.assess(720, false, false, 100).unwrap().allowed);
        let paused = w.assess(720, true, false, 100).unwrap();
        assert!(!paused.allowed);
        assert_eq!(paused.next_allowed_minute, None);
        assert!(paused.summary().contains("metered"));
    }

    #[test]
    fn encode_decode_and_corrupt_refused() {
        let w = TransferWindow::demo("home-docs");
        assert_eq!(TransferWindow::decode(&w.encode()).unwrap(), w);
        assert!(TransferWindow::decode("nope\n").is_err());
        assert!(TransferWindow::decode(&format!("{}extra\n", w.encode())).is_err());
    }

    #[test]
    fn persistence_strict_0600_and_symlink_refused() {
        let dir = std::env::temp_dir().join(format!("crabby-backup-window-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_window(&dir).unwrap(), None);
        let w = TransferWindow::demo("home-docs");
        save_window(&dir, &w).unwrap();
        assert_eq!(load_window(&dir).unwrap(), Some(w.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(window_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, w.encode()).unwrap();
            fs::remove_file(window_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, window_path(&dir)).unwrap();
            assert!(load_window(&dir).is_err());
            assert!(save_window(&dir, &w).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof54_clock_spec_and_decode_canonical() {
        for bad in ["+1:00", "01:+0", " 01:00", "01:00 ", "1:00"] {
            assert!(parse_clock(bad).is_err(), "{bad:?}");
        }
        assert_eq!(parse_clock("01:00").unwrap(), 60);
        for bad in [
            "rate=+512",
            "rate=0512",
            "rate=512,",
            ",rate=512",
            "rate=512,,start=01:00",
        ] {
            assert!(TransferWindow::parse_spec("j", bad, 1).is_err(), "{bad:?}");
        }
        // u64 minutes must not truncate into a valid minute.
        let text = "crabby-backup-transfer-window v1\nwindow: j|0|0|4294967356|0|allow|0|1\n";
        assert!(TransferWindow::decode(text).is_err());
        let text = "crabby-backup-transfer-window v1\nwindow: j|0512|0|0|0|allow|0|001\n";
        assert!(TransferWindow::decode(text).is_err());
        assert!(
            TransferWindow::new("j\u{200b}", 0, 0, 0, 0, MeteredPolicy::Allow, false, 1).is_err()
        );
    }

    #[test]
    fn proof153_transfer_window_spec_exact_no_trim_repair() {
        for bad in [
            " rate=512",
            "rate=512 ",
            "rate=512, metered=pause",
            "rate= 512",
            "rate =512",
        ] {
            assert!(
                TransferWindow::parse_spec("j", bad, 1).is_err(),
                "spec {bad:?}"
            );
        }
        assert!(TransferWindow::parse_spec("j", "rate=512,metered=pause", 1).is_ok());
    }
}
