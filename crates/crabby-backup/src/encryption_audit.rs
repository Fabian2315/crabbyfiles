//! Backup encryption audit (Leap-41): recorded encryption
//! posture per job (algorithm, key size, key age, coverage
//! percent, last verified day, state) with severity
//! findings and a posture score, shared by the health
//! dialog, the `--encryption-audit` CLI and the
//! `encryption_audit_plan` / `encryption_audit_record`
//! agent verbs.
//!
//! Honest scope: recorded facts only. No key material,
//! passphrase or fingerprint is accepted or stored (secret-
//! shaped material refuses), no target is probed and no
//! backup is re-encrypted here; remediation is a labelled
//! plan. Persistence is strict atomic owner-only (0600)
//! beside one job; symlink / corrupt / oversized files are
//! refused and bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const ENCRYPTION_AUDIT_FILE: &str = "encryption-audit.txt";
pub const MAX_ENCRYPTION_AUDIT_BYTES: usize = 256 * 1024;
pub const MAX_ENTRIES: usize = 200;
pub const KEY_AGE_WARN_DAYS: u64 = 365;
pub const KEY_AGE_CRITICAL_DAYS: u64 = 730;
pub const VERIFY_STALE_DAYS: u64 = 90;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("encryption audit {what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!(
            "encryption audit {what} over {max} chars; refusing"
        ));
    }
    if text.chars().any(|c| c.is_control()) || crate::has_invisible_format(text) {
        return Err(format!("encryption audit {what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "encryption audit {what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    None,
    Aes128,
    Aes256,
    ChaCha20Poly1305,
    XChaCha20Poly1305,
    Des,
    TripleDes,
    Rc4,
}

impl Algorithm {
    pub fn parse(text: &str) -> Result<Algorithm, String> {
        // Exact writer grammar (key()): no trim/case repair.
        match text {
            "none" => Ok(Algorithm::None),
            "aes-128" => Ok(Algorithm::Aes128),
            "aes-256" => Ok(Algorithm::Aes256),
            "chacha20-poly1305" => Ok(Algorithm::ChaCha20Poly1305),
            "xchacha20-poly1305" => Ok(Algorithm::XChaCha20Poly1305),
            "des" => Ok(Algorithm::Des),
            "3des" => Ok(Algorithm::TripleDes),
            "rc4" => Ok(Algorithm::Rc4),
            other => Err(format!("encryption algorithm wants none|aes-128|aes-256|chacha20-poly1305|xchacha20-poly1305|des|3des|rc4, got {other:?}")),
        }
    }
    pub fn key(&self) -> &'static str {
        match self {
            Algorithm::None => "none",
            Algorithm::Aes128 => "aes-128",
            Algorithm::Aes256 => "aes-256",
            Algorithm::ChaCha20Poly1305 => "chacha20-poly1305",
            Algorithm::XChaCha20Poly1305 => "xchacha20-poly1305",
            Algorithm::Des => "des",
            Algorithm::TripleDes => "3des",
            Algorithm::Rc4 => "rc4",
        }
    }
    pub fn expected_bits(&self) -> Option<u64> {
        match self {
            Algorithm::None => None,
            Algorithm::Aes128 => Some(128),
            Algorithm::Aes256 => Some(256),
            Algorithm::ChaCha20Poly1305 | Algorithm::XChaCha20Poly1305 => Some(256),
            Algorithm::Des => Some(56),
            Algorithm::TripleDes => Some(168),
            Algorithm::Rc4 => Some(128),
        }
    }
    pub fn is_weak(&self) -> bool {
        matches!(self, Algorithm::Des | Algorithm::TripleDes | Algorithm::Rc4)
    }
    pub fn is_strong(&self) -> bool {
        matches!(
            self,
            Algorithm::Aes256 | Algorithm::ChaCha20Poly1305 | Algorithm::XChaCha20Poly1305
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub job: String,
    pub algorithm: Algorithm,
    pub key_bits: u64,
    pub key_age_days: u64,
    pub coverage_pct: u64,
    pub last_verified_day: u64,
    pub enabled: bool,
}

impl AuditEntry {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.job, "job", 80)?;
        if self.key_bits > 4096 {
            return Err(format!(
                "encryption audit job {:?} key size {} over 4096 bits; refusing",
                self.job, self.key_bits
            ));
        }
        if self.algorithm == Algorithm::None && self.key_bits != 0 {
            return Err(format!("encryption audit job {:?} claims no encryption but {} key bits; refusing inconsistent facts", self.job, self.key_bits));
        }
        if self.algorithm != Algorithm::None && self.key_bits == 0 {
            return Err(format!(
                "encryption audit job {:?} claims {} with 0 key bits; refusing inconsistent facts",
                self.job,
                self.algorithm.key()
            ));
        }
        if let Some(expected) = self.algorithm.expected_bits() {
            if self.key_bits != expected {
                return Err(format!(
                    "encryption audit job {:?} claims {} with {} key bits (expected {expected}); refusing inconsistent facts",
                    self.job,
                    self.algorithm.key(),
                    self.key_bits
                ));
            }
        }
        if self.coverage_pct > 100 {
            return Err(format!(
                "encryption audit job {:?} coverage {}% over 100; refusing, not clamping",
                self.job, self.coverage_pct
            ));
        }
        if self.key_age_days > 36_500 || self.last_verified_day > 10_000_000 {
            return Err(format!(
                "encryption audit job {:?} day facts out of bounds; refusing",
                self.job
            ));
        }
        Ok(())
    }
    /// Spec: `job|algorithm|key_bits|key_age_days|coverage_pct|last_verified_day|enabled(yes|no)`.
    pub fn parse_spec(spec: &str) -> Result<AuditEntry, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 7 {
            return Err(format!("encryption audit spec {spec:?} wants job|algorithm|key_bits|key_age_days|coverage_pct|last_verified_day|enabled"));
        }
        let num = |i: usize, what: &str| {
            crate::parse_canonical_u64(parts[i]).ok_or_else(|| {
                format!("encryption audit {what} wants a number, got {:?}", parts[i])
            })
        };
        let entry = AuditEntry {
            job: parts[0].into(),
            algorithm: Algorithm::parse(parts[1])?,
            key_bits: num(2, "key bits")?,
            key_age_days: num(3, "key age")?,
            coverage_pct: num(4, "coverage")?,
            last_verified_day: num(5, "last verified day")?,
            enabled: match parts[6] {
                "yes" => true,
                "no" => false,
                other => {
                    return Err(format!(
                        "encryption audit enabled wants yes or no, got {other:?}"
                    ))
                }
            },
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn line(&self) -> String {
        format!(
            "{}: {} {}-bit, key {}d old, {}% coverage, verified day {}{}",
            self.job,
            self.algorithm.key(),
            self.key_bits,
            self.key_age_days,
            self.coverage_pct,
            self.last_verified_day,
            if self.enabled { "" } else { " (disabled)" }
        )
    }
    /// Severity findings for one entry as of `today_day`
    /// (0 = age/verification checks skipped, labelled).
    pub fn findings(&self, today_day: u64) -> Vec<String> {
        let mut out = Vec::new();
        if !self.enabled {
            out.push(format!("critical: {} encryption is disabled", self.job));
        }
        if self.algorithm == Algorithm::None {
            out.push(format!("critical: {} has no encryption recorded", self.job));
            return out;
        }
        if self.algorithm.is_weak() {
            out.push(format!(
                "critical: {} uses weak algorithm {}",
                self.job,
                self.algorithm.key()
            ));
        } else if !self.algorithm.is_strong() {
            out.push(format!(
                "warn: {} uses {}; a 256-bit AEAD algorithm is preferred",
                self.job,
                self.algorithm.key()
            ));
        }
        if let Some(expected) = self.algorithm.expected_bits() {
            if self.key_bits != expected {
                out.push(format!(
                    "warn: {} records {} key bits for {} (expected {expected}); facts may be wrong",
                    self.job,
                    self.key_bits,
                    self.algorithm.key()
                ));
            }
        }
        if self.key_age_days > KEY_AGE_CRITICAL_DAYS {
            out.push(format!(
                "critical: {} key is {}d old (over {KEY_AGE_CRITICAL_DAYS}d); rotate it",
                self.job, self.key_age_days
            ));
        } else if self.key_age_days > KEY_AGE_WARN_DAYS {
            out.push(format!(
                "warn: {} key is {}d old (over {KEY_AGE_WARN_DAYS}d); plan rotation",
                self.job, self.key_age_days
            ));
        }
        if self.coverage_pct < 100 {
            out.push(format!(
                "warn: {} encryption covers only {}% of recorded data",
                self.job, self.coverage_pct
            ));
        }
        if today_day > 0 {
            if self.last_verified_day == 0 {
                out.push(format!("warn: {} encryption was never verified", self.job));
            } else if self.last_verified_day > today_day {
                out.push(format!(
                    "critical: {} last verified day {} is in the future (today {today_day}); evidence is not trusted",
                    self.job, self.last_verified_day
                ));
            } else if today_day.saturating_sub(self.last_verified_day) > VERIFY_STALE_DAYS {
                out.push(format!(
                    "warn: {} last verified {}d ago (over {VERIFY_STALE_DAYS}d)",
                    self.job,
                    today_day - self.last_verified_day
                ));
            }
        }
        out
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncryptionAuditBook {
    pub entries: Vec<AuditEntry>,
}

impl EncryptionAuditBook {
    pub fn validate(&self) -> Result<(), String> {
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} audit entries; refusing"));
        }
        let mut seen: Vec<String> = Vec::new();
        for entry in &self.entries {
            entry.validate()?;
            let key = entry.job.to_ascii_lowercase();
            if seen.contains(&key) {
                return Err(format!(
                    "encryption audit job {:?} repeats; refusing a duplicate",
                    entry.job
                ));
            }
            seen.push(key);
        }
        Ok(())
    }

    pub fn parse_spec(entries: &str) -> Result<EncryptionAuditBook, String> {
        let mut book = EncryptionAuditBook::default();
        // Whole-empty spec = empty book; empty entries between
        // separators poison rather than being filtered away.
        if !entries.is_empty() {
            for part in entries.split(';') {
                book.record(AuditEntry::parse_spec(part)?)?;
            }
        }
        book.validate()?;
        Ok(book)
    }

    pub fn record(&mut self, entry: AuditEntry) -> Result<String, String> {
        entry.validate()?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} audit entries; refusing"));
        }
        if self
            .entries
            .iter()
            .any(|e| e.job.eq_ignore_ascii_case(&entry.job))
        {
            return Err(format!(
                "encryption audit job {:?} is already recorded; refusing a duplicate",
                entry.job
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        Ok(line)
    }

    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let entry = AuditEntry::parse_spec(spec)?;
        let line = self.record(entry)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line}."),
            "Recorded facts only: no key material was accepted and nothing was re-encrypted."
                .into(),
        ])
    }

    pub fn all_findings(&self, today_day: u64) -> Vec<String> {
        self.entries
            .iter()
            .flat_map(|e| e.findings(today_day))
            .collect()
    }

    /// Posture score 0..=100: start at 100, -25 per
    /// critical finding, -8 per warning, floor 0.
    pub fn score(&self, today_day: u64) -> u64 {
        let mut score: i64 = 100;
        for finding in self.all_findings(today_day) {
            score -= if finding.starts_with("critical:") {
                25
            } else {
                8
            };
        }
        score.clamp(0, 100) as u64
    }

    /// Remediation plan naming exact jobs. Plan only.
    pub fn remediation_plan(&self, today_day: u64) -> Vec<String> {
        if self.entries.is_empty() {
            return vec![
                "Remediation plan: no encryption posture recorded; nothing is proven strong."
                    .into(),
                "Plan only: nothing was re-encrypted or rotated.".into(),
            ];
        }
        let findings = self.all_findings(today_day);
        if findings.is_empty() {
            return vec![
                "Remediation plan: no findings; keep verifying on schedule.".into(),
                "Plan only: nothing was re-encrypted or rotated.".into(),
            ];
        }
        let mut lines = vec![format!(
            "Remediation plan (score {}/100):",
            self.score(today_day)
        )];
        for finding in findings {
            lines.push(format!("  fix: {finding}"));
        }
        lines.push("Plan only: nothing was re-encrypted, rotated or probed.".into());
        lines
    }

    pub fn summary(&self) -> String {
        format!(
            "encryption audit: {} job(s), {} encrypted, score {}/100 (day checks skipped)",
            self.entries.len(),
            self.entries
                .iter()
                .filter(|e| e.enabled && e.algorithm != Algorithm::None)
                .count(),
            self.score(0)
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        self.lines_as_of(0, max)
    }

    pub fn lines_as_of(&self, today_day: u64, max: usize) -> Vec<String> {
        let mut lines = vec![format!(
            "encryption audit: {} job(s), score {}/100{}",
            self.entries.len(),
            self.score(today_day),
            if today_day == 0 {
                " (day checks skipped)"
            } else {
                ""
            }
        )];
        if self.entries.is_empty() {
            lines.push("No encryption posture recorded yet.".into());
        }
        for entry in self.entries.iter().take(max) {
            lines.push(entry.line());
        }
        let findings = self.all_findings(today_day);
        if findings.is_empty() && !self.entries.is_empty() {
            lines.push("No findings: recorded posture is strong.".into());
        }
        lines.extend(findings.into_iter().take(max));
        lines.push("Recorded facts only: no key material stored, no target probed.".into());
        lines
    }

    pub fn demo() -> EncryptionAuditBook {
        EncryptionAuditBook::parse_spec(
            "documents|aes-256|256|120|100|950|yes;photos|xchacha20-poly1305|256|800|96|700|yes;legacy|des|56|1500|60|0|yes")
            .expect("demo encryption audit book is valid")
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-backup-encryption-audit v1\n");
        for e in &self.entries {
            out.push_str(&format!(
                "entry: {}|{}|{}|{}|{}|{}|{}\n",
                esc(&e.job),
                e.algorithm.key(),
                e.key_bits,
                e.key_age_days,
                e.coverage_pct,
                e.last_verified_day,
                if e.enabled { "yes" } else { "no" }
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<EncryptionAuditBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-backup-encryption-audit v1") {
            return Err("encryption audit file has an unknown header".into());
        }
        let mut book = EncryptionAuditBook::default();
        for line in lines {
            if let Some(rest) = line.strip_prefix("entry: ") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 7 {
                    return Err(format!("encryption audit record {line:?} is malformed"));
                }
                book.record(AuditEntry {
                    job: unesc(parts[0])?,
                    algorithm: Algorithm::parse(parts[1])?,
                    key_bits: crate::parse_canonical(parts[2])
                        .ok_or_else(|| "encryption audit key bits is malformed".to_string())?,
                    key_age_days: crate::parse_canonical(parts[3])
                        .ok_or_else(|| "encryption audit key age is malformed".to_string())?,
                    coverage_pct: crate::parse_canonical(parts[4])
                        .ok_or_else(|| "encryption audit coverage is malformed".to_string())?,
                    last_verified_day: crate::parse_canonical(parts[5])
                        .ok_or_else(|| "encryption audit verified day is malformed".to_string())?,
                    enabled: match parts[6] {
                        "yes" => true,
                        "no" => false,
                        other => {
                            return Err(format!(
                                "encryption audit enabled flag {other:?} is malformed"
                            ))
                        }
                    },
                })?;
            } else {
                return Err(format!(
                    "encryption audit file has an unknown record {line:?}"
                ));
            }
        }
        book.validate()?;
        Ok(book)
    }
}

fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace(',', "%2C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unesc(text: &str) -> Result<String, String> {
    // Strict inverse of esc(): only the canonical codes it
    // emits (%25/%7C/%2C/%0A/%0D) decode. Any other %XX (e.g. %2F for a
    // path separator, %00, lowercase spellings) is a forged
    // second spelling of a stored identity/path, refused
    // rather than silently rewritten.
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find('%') {
        out.push_str(&rest[..idx]);
        let code = rest[idx..]
            .get(..3)
            .ok_or_else(|| "bad escape at end of encryption_audit file".to_string())?;
        out.push(match code {
            "%25" => '%',
            "%7C" => '|',
            "%2C" => ',',
            "%0A" => '\n',
            "%0D" => '\r',
            _ => {
                return Err(format!(
                    "non-canonical escape {code:?} in encryption_audit file"
                ))
            }
        });
        rest = &rest[idx + 3..];
    }
    out.push_str(rest);
    Ok(out)
}

pub fn encryption_audit_path(dir: &Path) -> PathBuf {
    dir.join(ENCRYPTION_AUDIT_FILE)
}

pub fn load_encryption_audit(dir: &Path) -> Result<Option<EncryptionAuditBook>, String> {
    let path = encryption_audit_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "encryption audit {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = crate::open_regular_no_follow(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_ENCRYPTION_AUDIT_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_ENCRYPTION_AUDIT_BYTES {
        return Err(format!(
            "encryption audit file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("encryption audit file {} is not UTF-8", path.display()))?;
    EncryptionAuditBook::decode(&text).map(Some)
}

pub fn save_encryption_audit(dir: &Path, book: &EncryptionAuditBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = encryption_audit_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "encryption audit {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".encryption-audit.tmp-{}-{}",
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
    fn audit_findings_and_score() {
        let book = EncryptionAuditBook::demo();
        let findings = book.all_findings(1000).join("\n");
        assert!(
            findings.contains("critical: legacy uses weak algorithm des"),
            "{findings}"
        );
        assert!(
            findings.contains("critical: photos key is 800d old"),
            "{findings}"
        );
        assert!(
            findings.contains("warn: photos encryption covers only 96%"),
            "{findings}"
        );
        assert!(
            findings.contains("warn: legacy encryption was never verified"),
            "{findings}"
        );
        assert!(
            !findings.contains("documents"),
            "clean job has no findings: {findings}"
        );
        assert!(book.score(1000) < 50);
        let clean = EncryptionAuditBook::parse_spec("a|aes-256|256|10|100|990|yes").unwrap();
        assert_eq!(clean.score(1000), 100);
        assert!(clean
            .remediation_plan(1000)
            .join("\n")
            .contains("no findings"));
    }

    #[test]
    fn inconsistent_and_secret_facts_refuse() {
        assert!(AuditEntry::parse_spec("a|none|256|0|0|0|yes").is_err());
        assert!(AuditEntry::parse_spec("a|aes-256|0|0|100|1|yes").is_err());
        assert!(AuditEntry::parse_spec("a|aes-256|256|0|101|1|yes").is_err());
        assert!(AuditEntry::parse_spec("password=x|aes-256|256|0|100|1|yes").is_err());
        let mut book = EncryptionAuditBook::demo();
        assert!(
            book.apply_record("documents|aes-256|256|1|100|999|yes")
                .is_err(),
            "duplicate"
        );
        book.apply_record("archive|aes-128|128|10|100|999|yes")
            .unwrap();
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = EncryptionAuditBook::demo();
        assert_eq!(EncryptionAuditBook::decode(&book.encode()).unwrap(), book);
        assert!(EncryptionAuditBook::decode("nope\n").is_err());
        assert!(EncryptionAuditBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir = std::env::temp_dir().join(format!(
            "crabby-backup-encryption-audit-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_encryption_audit(&dir).unwrap(), None);
        save_encryption_audit(&dir, &book).unwrap();
        assert_eq!(load_encryption_audit(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(encryption_audit_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(encryption_audit_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, encryption_audit_path(&dir)).unwrap();
            assert!(load_encryption_audit(&dir).is_err());
            assert!(save_encryption_audit(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_empty_book_and_future_verification_are_not_strong() {
        let empty = EncryptionAuditBook::default();
        let plan = empty.remediation_plan(21_000).join("\n");
        assert!(!plan.contains("no findings"), "{plan}");
        let book = EncryptionAuditBook::parse_spec("a|aes-256|256|10|100|99999|yes").unwrap();
        let f = book.all_findings(21_000).join("\n");
        assert!(f.contains("future"), "{f}");
    }
    #[test]
    fn proof23_key_bits_must_match_algorithm() {
        assert!(AuditEntry::parse_spec("a|aes-256|1|10|100|21000|yes").is_err());
        assert!(AuditEntry::parse_spec("a|aes-128|256|10|100|21000|yes").is_err());
        assert!(AuditEntry::parse_spec("a|des|256|10|100|21000|yes").is_err());
    }
    #[test]
    fn proof148_algorithm_and_audit_spec_exact_no_trim_repair() {
        for bad in ["AES-256", " aes-256", "aes-256 "] {
            assert!(Algorithm::parse(bad).is_err(), "algorithm {bad:?}");
        }
        assert!(EncryptionAuditBook::decode(
            "crabby-backup-encryption-audit v1\nentry: a|AES-256|256|10|100|990|yes\n"
        )
        .is_err());
        for bad in [
            " a|aes-256|256|10|100|990|yes",
            "a|aes-256| 256|10|100|990|yes",
            "a|aes-256|256|10|100|990| yes",
        ] {
            assert!(AuditEntry::parse_spec(bad).is_err(), "spec {bad:?}");
        }
        // Doubled/leading separators mint no empty entry.
        assert!(EncryptionAuditBook::parse_spec(
            "a|aes-256|256|10|100|990|yes;;b|aes-256|256|10|100|990|yes"
        )
        .is_err());
        assert!(EncryptionAuditBook::parse_spec(";a|aes-256|256|10|100|990|yes").is_err());
        assert!(AuditEntry::parse_spec("a|aes-256|256|10|100|990|yes").is_ok());
    }
}
