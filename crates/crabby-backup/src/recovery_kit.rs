//! Recovery-kit export plan (Leap-34): the plan behind
//! the Backup recovery-kit dialog, the `--recovery-kit`
//! CLI and the `recovery_kit_plan` / `recovery_kit_record`
//! agent verbs — one shared model.
//!
//! A recovery kit is the printable summary a user keeps
//! offline so an encrypted backup can be identified and
//! recovered later: job identity, key *fingerprint* (never
//! key material), escrow choice and recovery steps.
//! Honest scope: this module never reads, stores, logs or
//! prints secret material. A fingerprint is validated as
//! hex groups only; anything that looks like a passphrase
//! or raw key is refused. Recording a kit stores the plan
//! (fingerprint + escrow + time) in the job directory with
//! strict atomic owner-only (0600) persistence; symlink /
//! corrupt / oversized files are refused and bounds refuse
//! rather than clamp. Escrow with a third party is a
//! *choice recorded in the plan* — no escrow service is
//! contacted, because none exists.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const KIT_FILE: &str = "recovery-kit.txt";
pub const MAX_KIT_BYTES: usize = 64 * 1024;
pub const MAX_LABEL_CHARS: usize = 96;

/// Where the user says the printed kit / key copy lives.
/// Recorded as a choice; nothing is transmitted anywhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscrowChoice {
    /// Printed and kept by the user (safe, drawer).
    PrintOnly,
    /// Sealed copy with a trusted person.
    TrustedPerson,
    /// Bank safe-deposit / lawyer.
    Institution,
    /// Split shares among several holders (real threshold
    /// shares via `--recovery-shares-split`; the kit itself
    /// still records only the choice + fingerprint).
    SplitShares,
}

impl EscrowChoice {
    pub fn token(&self) -> &'static str {
        match self {
            EscrowChoice::PrintOnly => "print",
            EscrowChoice::TrustedPerson => "trusted-person",
            EscrowChoice::Institution => "institution",
            EscrowChoice::SplitShares => "split-shares",
        }
    }
    pub fn parse(text: &str) -> Result<EscrowChoice, String> {
        match text {
            "print" => Ok(EscrowChoice::PrintOnly),
            "trusted-person" => Ok(EscrowChoice::TrustedPerson),
            "institution" => Ok(EscrowChoice::Institution),
            "split-shares" => Ok(EscrowChoice::SplitShares),
            other => Err(format!(
                "unknown escrow choice {other:?} (print|trusted-person|institution|split-shares)"
            )),
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            EscrowChoice::PrintOnly => "printed copy kept by you",
            EscrowChoice::TrustedPerson => "sealed copy with a trusted person",
            EscrowChoice::Institution => "bank safe-deposit or lawyer",
            EscrowChoice::SplitShares => {
                "split shares among holders (threshold shares; any t of n reconstruct)"
            }
        }
    }
}

/// Validate a key fingerprint: hex, optionally grouped by
/// spaces/colons/dashes, 16..=64 hex digits. Anything with
/// non-hex words (a passphrase) or over-length material (a
/// raw key dump) refuses — secrets never enter this path.
pub fn validate_fingerprint(text: &str) -> Result<String, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("key fingerprint is empty".into());
    }
    let hex: String = trimmed
        .chars()
        .filter(|c| !matches!(c, ' ' | ':' | '-'))
        .collect();
    if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(
            "key fingerprint must be hex groups only; refusing anything that could be secret material"
                .into(),
        );
    }
    if !(16..=64).contains(&hex.len()) || hex.len() % 2 != 0 {
        return Err(format!(
            "key fingerprint has {} hex digits; 16..=64 (even) required, refusing",
            hex.len()
        ));
    }
    // Canonical grouped form: 4-hex groups, upper-case.
    let upper = hex.to_ascii_uppercase();
    let groups: Vec<&str> = upper
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).expect("hex is ascii"))
        .collect();
    Ok(groups.join(" "))
}

fn valid_label(text: &str, what: &str) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("recovery kit {what} is empty or padded"));
    }
    if text.chars().count() > MAX_LABEL_CHARS {
        return Err(format!(
            "recovery kit {what} over {MAX_LABEL_CHARS} chars; refusing"
        ));
    }
    if text.chars().any(|c| c.is_control()) || crate::has_invisible_format(text) {
        return Err(format!("recovery kit {what} holds control characters"));
    }
    Ok(())
}

/// The recovery-kit plan / printable summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryKitPlan {
    pub job_id: String,
    pub job_label: String,
    pub target_label: String,
    /// Canonical grouped fingerprint. Never secret material.
    pub fingerprint: String,
    pub escrow: EscrowChoice,
    pub snapshot_count: usize,
    pub created_unix: u64,
}

impl RecoveryKitPlan {
    pub fn new(
        job_id: &str,
        job_label: &str,
        target_label: &str,
        fingerprint: &str,
        escrow: EscrowChoice,
        snapshot_count: usize,
        created_unix: u64,
    ) -> Result<RecoveryKitPlan, String> {
        valid_label(job_id, "job id")?;
        valid_label(job_label, "job label")?;
        valid_label(target_label, "target label")?;
        Ok(RecoveryKitPlan {
            job_id: job_id.to_string(),
            job_label: job_label.to_string(),
            target_label: target_label.to_string(),
            fingerprint: validate_fingerprint(fingerprint)?,
            escrow,
            snapshot_count,
            created_unix,
        })
    }

    pub fn summary(&self) -> String {
        format!(
            "recovery kit for job {} ({:?}): fingerprint {}, escrow {}, {} snapshot(s) known",
            self.job_id,
            self.job_label,
            self.fingerprint,
            self.escrow.token(),
            self.snapshot_count
        )
    }

    /// Printable summary lines shared by GUI / CLI / agent.
    /// Contains no secret material by construction.
    pub fn printable_lines(&self) -> Vec<String> {
        vec![
            "Crabby Backup recovery kit (print and keep offline)".into(),
            format!("Job: {} ({})", self.job_label, self.job_id),
            format!("Backup target: {}", self.target_label),
            format!("Key fingerprint: {}", self.fingerprint),
            format!("Escrow: {}", self.escrow.label()),
            format!("Snapshots known when planned: {}", self.snapshot_count),
            "Recovery steps: 1) install Crabby Backup, 2) point it at the target above, 3) enter your passphrase (never printed here), 4) confirm the fingerprint matches before restoring.".into(),
            "This sheet identifies your backup; it cannot decrypt it. The passphrase is never stored in this kit.".into(),
            "Plan only: no escrow service was contacted and nothing was transmitted.".into(),
        ]
    }

    pub fn encode(&self) -> String {
        format!(
            "crabby-backup-recovery-kit v1\nkit: {}|{}|{}|{}|{}|{}|{}\n",
            esc(&self.job_id),
            esc(&self.job_label),
            esc(&self.target_label),
            esc(&self.fingerprint),
            self.escrow.token(),
            self.snapshot_count,
            self.created_unix
        )
    }

    pub fn decode(text: &str) -> Result<RecoveryKitPlan, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-backup-recovery-kit v1") {
            return Err("recovery-kit file has an unknown header".into());
        }
        let line = lines.next().ok_or("recovery-kit file has no kit record")?;
        if lines.next().is_some() {
            return Err("recovery-kit file has extra records".into());
        }
        let rest = line
            .strip_prefix("kit: ")
            .ok_or_else(|| format!("recovery-kit file has an unknown record {line:?}"))?;
        let parts: Vec<&str> = rest.split('|').collect();
        if parts.len() != 7 {
            return Err(format!("recovery-kit record {line:?} is malformed"));
        }
        // Re-validate everything: a hand-edited file cannot
        // smuggle secret-shaped material into the plan.
        RecoveryKitPlan::new(
            &unesc(parts[0])?,
            &unesc(parts[1])?,
            &unesc(parts[2])?,
            &unesc(parts[3])?,
            EscrowChoice::parse(parts[4])?,
            crate::parse_canonical(parts[5])
                .ok_or_else(|| format!("recovery-kit record {line:?} has a bad count"))?,
            crate::parse_canonical(parts[6])
                .ok_or_else(|| format!("recovery-kit record {line:?} has a bad time"))?,
        )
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
            .ok_or_else(|| "bad escape at end of recovery_kit file".to_string())?;
        out.push(match code {
            "%25" => '%',
            "%7C" => '|',
            "%0A" => '\n',
            "%0D" => '\r',
            _ => {
                return Err(format!(
                    "non-canonical escape {code:?} in recovery_kit file"
                ))
            }
        });
        rest = &rest[idx + 3..];
    }
    out.push_str(rest);
    Ok(out)
}

pub fn kit_path(job_dir: &Path) -> PathBuf {
    job_dir.join(KIT_FILE)
}

pub fn load_kit(job_dir: &Path) -> Result<Option<RecoveryKitPlan>, String> {
    let path = kit_path(job_dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "recovery kit {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = crate::open_regular_no_follow(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_KIT_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_KIT_BYTES {
        return Err(format!("recovery-kit file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("recovery-kit file {} is not UTF-8", path.display()))?;
    RecoveryKitPlan::decode(&text).map(Some)
}

pub fn save_kit(job_dir: &Path, plan: &RecoveryKitPlan) -> Result<PathBuf, String> {
    fs::create_dir_all(job_dir).map_err(|e| e.to_string())?;
    let path = kit_path(job_dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "recovery kit {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = job_dir.join(format!(
        ".recovery-kit.tmp-{}-{}",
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
        f.write_all(plan.encode().as_bytes())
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

    fn plan() -> RecoveryKitPlan {
        RecoveryKitPlan::new(
            "home-docs",
            "Home documents",
            "/mnt/backup/home-docs",
            "ab12 cd34:ef56-7890",
            EscrowChoice::PrintOnly,
            7,
            1234,
        )
        .unwrap()
    }

    #[test]
    fn fingerprint_canonical_and_secret_shaped_refused() {
        assert_eq!(
            validate_fingerprint("ab12cd34ef567890").unwrap(),
            "AB12 CD34 EF56 7890"
        );
        // Passphrase-shaped and raw-key-shaped input refuses.
        assert!(validate_fingerprint("correct horse battery staple").is_err());
        assert!(validate_fingerprint(&"ab".repeat(64)).is_err());
        assert!(validate_fingerprint("abc").is_err());
        assert!(validate_fingerprint("").is_err());
        assert!(EscrowChoice::parse("carrier-pigeon").is_err());
    }

    #[test]
    fn printable_summary_has_no_secret_material() {
        let plan = plan();
        let text = plan.printable_lines().join("\n");
        assert!(text.contains("AB12 CD34 EF56 7890"));
        assert!(text.contains("cannot decrypt"));
        assert!(text.contains("no escrow service was contacted"));
        assert_eq!(RecoveryKitPlan::decode(&plan.encode()).unwrap(), plan);
        assert!(RecoveryKitPlan::decode("nope\n").is_err());
        assert!(RecoveryKitPlan::decode(&format!("{}extra\n", plan.encode())).is_err());
    }

    #[test]
    fn persistence_strict_0600_and_symlink_refused() {
        let dir = std::env::temp_dir().join(format!("crabby-backup-kit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_kit(&dir).unwrap(), None);
        save_kit(&dir, &plan()).unwrap();
        assert_eq!(load_kit(&dir).unwrap(), Some(plan()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(kit_path(&dir)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, plan().encode()).unwrap();
            fs::remove_file(kit_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, kit_path(&dir)).unwrap();
            assert!(load_kit(&dir).is_err());
            assert!(save_kit(&dir, &plan()).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
