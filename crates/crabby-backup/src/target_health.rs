//! Backup target health (Leap-36): the shared model behind
//! the Backup health dialog's target section, the
//! `--target-health` CLI and the `target_health_list` /
//! `target_health_check` agent verbs.
//!
//! Records, per backup target, its kind (local path,
//! removable drive, network destination), capacity/used
//! bytes, last successful backup and last reachability
//! check, and derives honest warnings: stale (no success
//! inside the stated window), capacity pressure (75% / 90%),
//! never checked, unreachable. Reachability checks are real
//! only for local/removable paths (a metadata probe of the
//! stated path); a network target has no probe backend here,
//! so checking one refuses with the plan instead of faking
//! a result — nothing is contacted, mounted or written.
//! Persistence is strict atomic owner-only (0600); symlink /
//! corrupt / oversized files are refused and bounds refuse
//! rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const TARGET_HEALTH_FILE: &str = "target-health.txt";
pub const MAX_TARGET_HEALTH_BYTES: usize = 256 * 1024;
pub const MAX_TARGETS: usize = 200;
pub const MAX_LABEL_CHARS: usize = 160;
pub const DEFAULT_STALE_AFTER_SECS: u64 = 7 * 86_400;
pub const MAX_STALE_AFTER_SECS: u64 = 366 * 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetKind {
    Local,
    Removable,
    Network,
}

impl TargetKind {
    pub fn token(&self) -> &'static str {
        match self {
            TargetKind::Local => "local",
            TargetKind::Removable => "removable",
            TargetKind::Network => "network",
        }
    }
    pub fn parse(text: &str) -> Result<TargetKind, String> {
        match text {
            "local" => Ok(TargetKind::Local),
            "removable" => Ok(TargetKind::Removable),
            "network" => Ok(TargetKind::Network),
            other => Err(format!(
                "unknown target kind {other:?} (local|removable|network)"
            )),
        }
    }
    /// Only filesystem paths can be probed honestly here.
    pub fn probeable(&self) -> bool {
        matches!(self, TargetKind::Local | TargetKind::Removable)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reachability {
    Unknown,
    Reachable,
    Unreachable,
    Degraded,
}

impl Reachability {
    pub fn token(&self) -> &'static str {
        match self {
            Reachability::Unknown => "unknown",
            Reachability::Reachable => "reachable",
            Reachability::Unreachable => "unreachable",
            Reachability::Degraded => "degraded",
        }
    }
    pub fn parse(text: &str) -> Result<Reachability, String> {
        match text {
            "unknown" => Ok(Reachability::Unknown),
            "reachable" => Ok(Reachability::Reachable),
            "unreachable" => Ok(Reachability::Unreachable),
            "degraded" => Ok(Reachability::Degraded),
            other => Err(format!("unknown reachability {other:?}")),
        }
    }
    /// Legal moves: a check can always reclassify, except a
    /// target cannot jump Unknown -> Degraded (degraded means
    /// reachable-but-wrong, which a first probe establishes
    /// as reachable/unreachable first). Recording the same
    /// state again (a fresh check) is always legal.
    pub fn can_move_to(&self, next: Reachability) -> bool {
        if *self == next {
            return true;
        }
        !matches!(
            (self, next),
            (Reachability::Unknown, Reachability::Degraded)
        )
    }
}

fn valid_label(text: &str, what: &str) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("target health {what} is empty or padded"));
    }
    if text.chars().count() > MAX_LABEL_CHARS {
        return Err(format!(
            "target health {what} over {MAX_LABEL_CHARS} chars; refusing"
        ));
    }
    if text.chars().any(|c| c.is_control()) || crate::has_invisible_format(text) {
        return Err(format!("target health {what} holds control characters"));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetHealth {
    pub id: String,
    pub label: String,
    pub kind: TargetKind,
    /// Path or destination label (never credentials).
    pub location: String,
    pub capacity_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub last_success_unix: Option<u64>,
    pub last_check_unix: Option<u64>,
    pub reachability: Reachability,
    pub stale_after_secs: u64,
}

impl TargetHealth {
    pub fn validate(&self) -> Result<(), String> {
        valid_label(&self.id, "target id")?;
        valid_label(&self.label, "label")?;
        valid_label(&self.location, "location")?;
        if self.stale_after_secs == 0 || self.stale_after_secs > MAX_STALE_AFTER_SECS {
            return Err(format!(
                "stale window {}s outside 1..={MAX_STALE_AFTER_SECS}; refusing",
                self.stale_after_secs
            ));
        }
        if let (Some(cap), Some(used)) = (self.capacity_bytes, self.used_bytes) {
            if cap == 0 {
                return Err("target capacity is zero; refusing".into());
            }
            if used > cap {
                return Err(format!(
                    "target used {used} bytes over capacity {cap}; refusing"
                ));
            }
        }
        if self.capacity_bytes == Some(0) {
            return Err("target capacity is zero; refusing".into());
        }
        Ok(())
    }

    pub fn used_percent(&self) -> Option<u64> {
        match (self.capacity_bytes, self.used_bytes) {
            (Some(cap), Some(used)) if cap > 0 => Some(used.saturating_mul(100) / cap),
            _ => None,
        }
    }

    /// Honest warnings at `now_unix`; empty means healthy as
    /// far as the record knows (not a live guarantee).
    pub fn warnings(&self, now_unix: u64) -> Vec<String> {
        let mut out = Vec::new();
        match self.reachability {
            Reachability::Unknown => out.push("never checked".into()),
            Reachability::Unreachable => out.push("unreachable at last check".into()),
            Reachability::Degraded => out.push("degraded at last check".into()),
            Reachability::Reachable => {}
        }
        match self.last_success_unix {
            None => out.push("no success recorded".into()),
            Some(at) if now_unix.saturating_sub(at) > self.stale_after_secs => out.push(format!(
                "stale: last success {}d ago (window {}d)",
                now_unix.saturating_sub(at) / 86_400,
                self.stale_after_secs / 86_400
            )),
            Some(_) => {}
        }
        if let Some(pct) = self.used_percent() {
            if pct >= 90 {
                out.push(format!("capacity critical: {pct}% used"));
            } else if pct >= 75 {
                out.push(format!("capacity pressure: {pct}% used"));
            }
        } else if self.capacity_bytes.is_none() {
            out.push("capacity unknown (not recorded)".into());
        }
        out
    }

    pub fn line(&self, now_unix: u64) -> String {
        let cap = match (self.capacity_bytes, self.used_bytes, self.used_percent()) {
            (Some(_cap), Some(_used), Some(pct)) => {
                format!("{pct}% full")
            }
            (Some(_cap), _, _) => "capacity recorded, used unknown".to_string(),
            _ => "capacity unknown".into(),
        };
        let warnings = self.warnings(now_unix);
        let health = if warnings.is_empty() {
            "healthy as recorded".to_string()
        } else {
            warnings.join("; ")
        };
        format!(
            "{} ({} {} at {}): {}, {}; {}",
            self.id,
            self.kind.token(),
            self.label,
            self.location,
            self.reachability.token(),
            cap,
            health
        )
    }

    /// The reachability-check plan: exact target, exact
    /// probe, honest backend limits. Planning mutates
    /// nothing; applying is `record_check` after the probe.
    pub fn check_plan(&self) -> Vec<String> {
        let probe = if self.kind.probeable() {
            format!(
                "metadata-probe the {} path {:?} (exists, is a directory); writes nothing",
                self.kind.token(),
                self.location
            )
        } else {
            "no network probe backend exists here: nothing will be contacted, and the check refuses rather than faking a result".into()
        };
        vec![
            format!(
                "Check plan: target {} ({}) at {}",
                self.id,
                self.kind.token(),
                self.location
            ),
            format!("Probe: {probe}"),
            format!(
                "Records reachability + check time for {} only; capacity/success fields are unchanged.",
                self.id
            ),
        ]
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TargetHealthBook {
    pub targets: Vec<TargetHealth>,
}

impl TargetHealthBook {
    pub fn get(&self, id: &str) -> Option<&TargetHealth> {
        self.targets.iter().find(|t| t.id == id)
    }

    pub fn record(&mut self, target: TargetHealth) -> Result<String, String> {
        target.validate()?;
        if let Some(existing) = self.targets.iter_mut().find(|t| t.id == target.id) {
            if !existing.reachability.can_move_to(target.reachability) {
                return Err(format!(
                    "target {} cannot move {} -> {}; refusing",
                    target.id,
                    existing.reachability.token(),
                    target.reachability.token()
                ));
            }
            *existing = target;
            return Ok(existing.line(existing.last_check_unix.unwrap_or(0)));
        }
        if self.targets.len() >= MAX_TARGETS {
            return Err(format!(
                "target health already records {MAX_TARGETS} targets; refusing"
            ));
        }
        let line = target.line(target.last_check_unix.unwrap_or(0));
        self.targets.push(target);
        Ok(line)
    }

    /// Probe one target and record the verdict. Local and
    /// removable targets get a real metadata probe of the
    /// stated path; network targets refuse (no backend).
    pub fn record_check(&mut self, id: &str, now_unix: u64) -> Result<Vec<String>, String> {
        let target = self
            .get(id)
            .ok_or_else(|| format!("no target health record for {id:?}"))?
            .clone();
        if !target.kind.probeable() {
            let mut lines = target.check_plan();
            lines.push(format!(
                "Refused: target {id} is network; no probe backend exists, nothing was contacted and nothing recorded."
            ));
            return Err(lines.join("\n"));
        }
        let verdict = match fs::metadata(&target.location) {
            Ok(meta) if meta.is_dir() => Reachability::Reachable,
            Ok(_) => Reachability::Degraded,
            Err(_) => Reachability::Unreachable,
        };
        // A first probe landing Degraded (path exists but is
        // not a directory) records via Reachable-step rule:
        // refuse the illegal jump instead of guessing.
        if !target.reachability.can_move_to(verdict) {
            return Err(format!(
                "target {id} probe found {} but {} -> {} is not a legal first classification; record a reachable/unreachable check first, refusing",
                verdict.token(),
                target.reachability.token(),
                verdict.token()
            ));
        }
        let mut updated = target.clone();
        updated.reachability = verdict;
        updated.last_check_unix = Some(now_unix);
        self.record(updated)?;
        Ok(vec![
            format!(
                "Checked target {} at {}: {}",
                id,
                target.location,
                verdict.token()
            ),
            self.get(id).unwrap().line(now_unix),
        ])
    }

    pub fn summary(&self, now_unix: u64) -> String {
        let warned = self
            .targets
            .iter()
            .filter(|t| !t.warnings(now_unix).is_empty())
            .count();
        format!(
            "target health: {} target(s), {} with warnings, {} healthy as recorded",
            self.targets.len(),
            warned,
            self.targets.len() - warned
        )
    }

    pub fn lines(&self, now_unix: u64, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary(now_unix)];
        if self.targets.is_empty() {
            lines.push("No backup targets recorded yet.".into());
        }
        for target in self.targets.iter().take(max) {
            lines.push(target.line(now_unix));
        }
        if self.targets.len() > max {
            lines.push(format!(
                "... and {} more target(s)",
                self.targets.len() - max
            ));
        }
        lines.push(
            "Local records only: network targets are never contacted; local checks are metadata probes that write nothing."
                .into(),
        );
        lines
    }

    /// Labelled demo fixture (in-memory only).
    pub fn demo(now_unix: u64) -> TargetHealthBook {
        let mut book = TargetHealthBook::default();
        let _ = book.record(TargetHealth {
            id: "nas".into(),
            label: "Home NAS".into(),
            kind: TargetKind::Network,
            location: "nas.local/backups".into(),
            capacity_bytes: Some(4_000_000_000_000),
            used_bytes: Some(3_720_000_000_000),
            last_success_unix: Some(now_unix.saturating_sub(9 * 86_400)),
            last_check_unix: Some(now_unix.saturating_sub(86_400)),
            reachability: Reachability::Reachable,
            stale_after_secs: DEFAULT_STALE_AFTER_SECS,
        });
        let _ = book.record(TargetHealth {
            id: "usb-drive".into(),
            label: "USB drive".into(),
            kind: TargetKind::Removable,
            location: "/media/backup".into(),
            capacity_bytes: Some(1_000_000_000_000),
            used_bytes: Some(410_000_000_000),
            last_success_unix: Some(now_unix.saturating_sub(86_400)),
            last_check_unix: Some(now_unix.saturating_sub(3600)),
            reachability: Reachability::Reachable,
            stale_after_secs: DEFAULT_STALE_AFTER_SECS,
        });
        let _ = book.record(TargetHealth {
            id: "offsite".into(),
            label: "Offsite".into(),
            kind: TargetKind::Network,
            location: "offsite.example/backups".into(),
            capacity_bytes: None,
            used_bytes: None,
            last_success_unix: None,
            last_check_unix: None,
            reachability: Reachability::Unknown,
            stale_after_secs: DEFAULT_STALE_AFTER_SECS,
        });
        book
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-backup-target-health v1\n");
        for t in &self.targets {
            let opt = |v: Option<u64>| v.map(|n| n.to_string()).unwrap_or_else(|| "-".into());
            out.push_str(&format!(
                "target: {}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                esc(&t.id),
                esc(&t.label),
                t.kind.token(),
                esc(&t.location),
                opt(t.capacity_bytes),
                opt(t.used_bytes),
                opt(t.last_success_unix),
                opt(t.last_check_unix),
                t.reachability.token(),
                t.stale_after_secs
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<TargetHealthBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-backup-target-health v1") {
            return Err("target health file has an unknown header".into());
        }
        let mut book = TargetHealthBook::default();
        for line in lines {
            let rest = line
                .strip_prefix("target: ")
                .ok_or_else(|| format!("target health file has an unknown record {line:?}"))?;
            let parts: Vec<&str> = rest.split('|').collect();
            if parts.len() != 10 {
                return Err(format!("target health record {line:?} is malformed"));
            }
            let opt = |s: &str| -> Result<Option<u64>, String> {
                if s == "-" {
                    Ok(None)
                } else {
                    crate::parse_canonical_u64(s)
                        .map(Some)
                        .ok_or_else(|| format!("target health record {line:?} has a bad number"))
                }
            };
            let id = unesc(parts[0])?;
            if book.get(&id).is_some() {
                return Err(format!("target health file repeats {id:?}; refusing"));
            }
            book.record(TargetHealth {
                id,
                label: unesc(parts[1])?,
                kind: TargetKind::parse(parts[2])?,
                location: unesc(parts[3])?,
                capacity_bytes: opt(parts[4])?,
                used_bytes: opt(parts[5])?,
                last_success_unix: opt(parts[6])?,
                last_check_unix: opt(parts[7])?,
                reachability: Reachability::parse(parts[8])?,
                stale_after_secs: crate::parse_canonical(parts[9]).ok_or_else(|| {
                    format!("target health record {line:?} has a bad stale window")
                })?,
            })?;
        }
        Ok(book)
    }
}

/// Parse a CLI/agent spec:
/// `id|label|kind|location|capacity|used|last-success|stale-days`
/// with `-` for unknown numbers.
pub fn parse_target_spec(spec: &str) -> Result<TargetHealth, String> {
    let parts: Vec<&str> = spec.split('|').collect();
    if parts.len() != 8 {
        return Err(
            "target spec wants id|label|kind|location|capacity|used|last-success|stale-days".into(),
        );
    }
    let opt = |s: &str, what: &str| -> Result<Option<u64>, String> {
        if s == "-" {
            Ok(None)
        } else {
            crate::parse_canonical_u64(s)
                .map(Some)
                .ok_or_else(|| format!("target spec {what} {s:?} is not a number"))
        }
    };
    let stale_days: u64 = crate::parse_canonical_u64(parts[7])
        .ok_or_else(|| format!("target spec stale-days {:?} is not a number", parts[7]))?;
    let target = TargetHealth {
        id: parts[0].into(),
        label: parts[1].into(),
        kind: TargetKind::parse(parts[2])?,
        location: parts[3].into(),
        capacity_bytes: opt(parts[4], "capacity")?,
        used_bytes: opt(parts[5], "used")?,
        last_success_unix: opt(parts[6], "last-success")?,
        last_check_unix: None,
        reachability: Reachability::Unknown,
        stale_after_secs: stale_days.saturating_mul(86_400),
    };
    target.validate()?;
    Ok(target)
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
            .ok_or_else(|| "bad escape at end of target_health file".to_string())?;
        out.push(match code {
            "%25" => '%',
            "%7C" => '|',
            "%0A" => '\n',
            "%0D" => '\r',
            _ => {
                return Err(format!(
                    "non-canonical escape {code:?} in target_health file"
                ))
            }
        });
        rest = &rest[idx + 3..];
    }
    out.push_str(rest);
    Ok(out)
}

pub fn target_health_path(dir: &Path) -> PathBuf {
    dir.join(TARGET_HEALTH_FILE)
}

pub fn load_target_health(dir: &Path) -> Result<Option<TargetHealthBook>, String> {
    let path = target_health_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "target health {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = crate::open_regular_no_follow(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_TARGET_HEALTH_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_TARGET_HEALTH_BYTES {
        return Err(format!(
            "target health file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("target health file {} is not UTF-8", path.display()))?;
    TargetHealthBook::decode(&text).map(Some)
}

pub fn save_target_health(dir: &Path, book: &TargetHealthBook) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = target_health_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "target health {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".target-health.tmp-{}-{}",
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
        f.write_all(book.encode().as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(dir) {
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
    fn warnings_stale_capacity_and_unknown() {
        let now = 1_800_000_000;
        let book = TargetHealthBook::demo(now);
        let text = book.lines(now, 10).join("\n");
        assert!(text.contains("capacity critical: 93% used"), "{text}");
        assert!(text.contains("stale: last success 9d ago"), "{text}");
        assert!(text.contains("never checked"), "{text}");
        assert!(text.contains("no success recorded"), "{text}");
        assert!(
            book.summary(now).contains("2 with warnings"),
            "{}",
            book.summary(now)
        );
    }

    #[test]
    fn bounds_and_transitions_refuse() {
        let mut book = TargetHealthBook::default();
        // Used over capacity refuses, never clamps.
        assert!(parse_target_spec("a|A|local|/tmp|100|101|-|7").is_err());
        assert!(parse_target_spec("a|A|local|/tmp|0|-|-|7").is_err());
        assert!(parse_target_spec("a|A|local|/tmp|-|-|-|0").is_err());
        assert!(parse_target_spec("a|A|bogus|/tmp|-|-|-|7").is_err());
        let target = parse_target_spec("a|A|local|/tmp|1000|800|-|7").unwrap();
        assert_eq!(target.used_percent(), Some(80));
        book.record(target).unwrap();
        // Unknown -> Degraded is illegal.
        let mut degraded = book.get("a").unwrap().clone();
        degraded.reachability = Reachability::Degraded;
        assert!(book.record(degraded).is_err());
    }

    #[test]
    fn check_local_real_and_network_refuses() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-backup-target-health-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut book = TargetHealthBook::default();
        book.record(
            parse_target_spec(&format!("here|Here|local|{}|-|-|-|7", dir.display())).unwrap(),
        )
        .unwrap();
        let lines = book.record_check("here", 1_800_000_000).unwrap();
        assert!(lines[0].contains("reachable"), "{lines:?}");
        book.record(parse_target_spec("gone|Gone|local|/no/such/path|-|-|-|7").unwrap())
            .unwrap();
        let lines = book.record_check("gone", 1_800_000_000).unwrap();
        assert!(lines[0].contains("unreachable"), "{lines:?}");
        book.record(parse_target_spec("nas|NAS|network|nas.local/b|-|-|-|7").unwrap())
            .unwrap();
        let err = book.record_check("nas", 1_800_000_000).unwrap_err();
        assert!(err.contains("no probe backend"), "{err}");
        assert_eq!(book.get("nas").unwrap().reachability, Reachability::Unknown);
        assert!(book.record_check("missing", 1).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = TargetHealthBook::demo(1_800_000_000);
        assert_eq!(TargetHealthBook::decode(&book.encode()).unwrap(), book);
        assert!(TargetHealthBook::decode("nope\n").is_err());
        assert!(TargetHealthBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir = std::env::temp_dir().join(format!(
            "crabby-backup-target-health-persist-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_target_health(&dir).unwrap(), None);
        save_target_health(&dir, &book).unwrap();
        assert_eq!(load_target_health(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(target_health_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(target_health_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, target_health_path(&dir)).unwrap();
            assert!(load_target_health(&dir).is_err());
            assert!(save_target_health(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
