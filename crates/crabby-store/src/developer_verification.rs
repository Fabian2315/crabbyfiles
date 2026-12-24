//! Store developer verification plan (Leap-46): recorded
//! verification checklist (check, evidence label, state,
//! expiry day, reviewer role) with legal transitions,
//! expiry audit and submit-readiness plan, shared by the
//! Store dialog, the `--developer-verification` CLI and
//! the `developer_verification_list` / `_record` verbs.
//! Fresh-audit surface: developer responses existed, no
//! verification checklist model did.
//!
//! Honest scope: local records only. Evidence is a
//! label, never a document, credential or key; nothing
//! is submitted and no store server verifies anyone here.
//! Persistence is strict atomic owner-only (0600);
//! symlink / corrupt / oversized files are refused and
//! bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const MAX_BYTES: usize = 256 * 1024;
pub const MAX_ENTRIES: usize = 500;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("{what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("{what} over {max} chars; refusing"));
    }
    if text
        .chars()
        .any(|c| c.is_control() || crate::is_format_char(c) || c == '|' || c == ';')
    {
        return Err(format!("{what} holds control or separator characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in [
        "password=",
        "password:",
        "token=",
        "secret=",
        "api_key=",
        "apikey=",
        "private key",
        "bearer ",
    ] {
        if lower.contains(marker) {
            return Err(format!(
                "{what} carries credential-shaped material; refusing to store secrets"
            ));
        }
    }
    if let Some(pos) = lower.find("://") {
        let rest = &lower[pos + 3..];
        let authority = rest.split('/').next().unwrap_or("");
        if authority.contains('@') {
            return Err(format!(
                "{what} carries URL credentials; refusing to store secrets"
            ));
        }
    }
    Ok(())
}
fn num(text: &str, what: &str) -> Result<u64, String> {
    crate::parse_canonical_u64(text)
        .ok_or_else(|| format!("{what} wants a canonical number, got {text:?}"))
}
fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}
fn unesc(text: &str) -> Result<String, String> {
    crate::unesc_canonical(text, false)
}
fn one_of(value: &str, allowed: &[&str], what: &str) -> Result<(), String> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(format!(
            "{what} {value:?} wants one of {}; refusing",
            allowed.join("|")
        ))
    }
}
fn bounded(value: u64, max: u64, what: &str) -> Result<(), String> {
    if value > max {
        Err(format!("{what} {value} over {max}; refusing"))
    } else {
        Ok(())
    }
}
fn yes_no(value: &str, what: &str) -> Result<bool, String> {
    match value {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => Err(format!("{what} {value:?} wants yes|no; refusing")),
    }
}

pub const CHECKS: [&str; 6] = ["identity", "tax", "payout", "signing", "support", "privacy"];
pub const STATES: [&str; 5] = ["missing", "submitted", "verified", "rejected", "expired"];
pub const REVIEWERS: [&str; 3] = ["store-ops", "trust-safety", "finance"];
pub const MAX_DAY: u64 = 100_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationCheck {
    pub check: String,
    pub evidence: String,
    pub state: String,
    pub expiry_day: u64,
    pub reviewer: String,
}
impl VerificationCheck {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.evidence, "verification evidence label", 120)?;
        one_of(&self.check, &CHECKS, "verification check")?;
        one_of(&self.state, &STATES, "verification state")?;
        one_of(&self.reviewer, &REVIEWERS, "verification reviewer")?;
        bounded(self.expiry_day, MAX_DAY, "verification expiry day")?;
        if self.state == "missing" && self.evidence != "-" {
            return Err(format!(
                "missing {} check carries evidence {:?}; refusing",
                self.check, self.evidence
            ));
        }
        if self.state != "missing" && self.evidence == "-" {
            return Err(format!(
                "{} check is {} with no evidence label; refusing",
                self.check, self.state
            ));
        }
        if self.check == "signing" && self.state == "verified" && self.expiry_day == 0 {
            return Err("verified signing check needs an expiry day; refusing".into());
        }
        Ok(())
    }
    /// Spec: `check|evidence-label|state|expiry-day|reviewer-role`.
    pub fn parse_spec(spec: &str) -> Result<VerificationCheck, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 5 {
            return Err(format!("developer_verification spec {spec:?} wants check|evidence-label|state|expiry-day|reviewer-role"));
        }
        let entry = VerificationCheck {
            check: parts[0].into(),
            evidence: parts[1].into(),
            state: parts[2].into(),
            expiry_day: num(parts[3], "developer_verification expiry-day")?,
            reviewer: parts[4].into(),
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            self.check, self.evidence, self.state, self.expiry_day, self.reviewer
        )
    }
    pub fn line(&self) -> String {
        format!(
            "{} {} evidence {}, expiry day {}, reviewer {}",
            self.check, self.state, self.evidence, self.expiry_day, self.reviewer
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeveloperVerificationBook {
    pub developer: String,
    pub as_of_day: u64,
    pub entries: Vec<VerificationCheck>,
}
impl Default for DeveloperVerificationBook {
    fn default() -> Self {
        DeveloperVerificationBook {
            developer: "developer".into(),
            as_of_day: 0,
            entries: Vec::new(),
        }
    }
}
impl DeveloperVerificationBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.developer, "developer name", 120)?;
        bounded(self.as_of_day, MAX_DAY, "developer-verification as-of day")?;
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!(
                "already {MAX_ENTRIES} developer_verification entries; refusing"
            ));
        }
        for (i, e) in self.entries.iter().enumerate() {
            e.validate()?;
            if self.entries[..i].iter().any(|x| x.check == e.check) {
                return Err(format!(
                    "verification check {0} is recorded twice; refusing duplicate",
                    e.check
                ));
            }
        }

        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec![self.developer.clone(), self.as_of_day.to_string()]
    }
    fn from_header(parts: Vec<String>) -> Result<DeveloperVerificationBook, String> {
        if parts.len() != 2 {
            return Err("developer_verification book record is malformed".into());
        }
        Ok(DeveloperVerificationBook {
            developer: parts[0].clone(),
            as_of_day: num(&parts[1], "developer-verification as-of day")?,
            entries: Vec::new(),
        })
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let entry = VerificationCheck::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!(
                "already {MAX_ENTRIES} developer_verification entries; refusing"
            ));
        }
        if self.entries.iter().any(|e| e.check == entry.check) {
            return Err(format!(
                "verification check {0} already recorded; refusing duplicate",
                entry.check
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        self.validate()?;
        Ok(line)
    }
    /// Header: developer-verification as-of day.
    pub fn parse_spec(
        owner: &str,
        header: &str,
        entries: &str,
    ) -> Result<DeveloperVerificationBook, String> {
        let mut book = DeveloperVerificationBook {
            developer: owner.into(),
            ..Default::default()
        };
        if !header.is_empty() {
            book.as_of_day = num(header, "developer-verification as-of day")?;
        }
        if !entries.is_empty() {
            for part in entries.split(';') {
                book.record_entry(part)?;
            }
        }
        book.validate()?;
        Ok(book)
    }
    /// Record one entry, or a step: `state:<check>:<state>` with legal transitions.
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        if let Some(rest) = spec.strip_prefix("state:") {
            let (check, value) = rest
                .rsplit_once(':')
                .ok_or_else(|| "verification state step wants state:<check>:<state>".to_string())?;
            let entry = self
                .entries
                .iter_mut()
                .find(|e| e.check == check)
                .ok_or_else(|| format!("no verification check {check} recorded; refusing"))?;
            let next = value;
            let legal = matches!(
                (entry.state.as_str(), next),
                ("missing", "submitted")
                    | ("submitted", "verified")
                    | ("submitted", "rejected")
                    | ("rejected", "submitted")
                    | ("verified", "expired")
                    | ("expired", "submitted")
            );
            if !legal {
                return Err(format!("verification check {check} cannot go {} -> {next}; refusing illegal transition", entry.state));
            }
            let mut candidate = entry.clone();
            candidate.state = next.into();
            if next == "submitted" && candidate.evidence == "-" {
                candidate.evidence = "resubmitted-label".into();
            }
            candidate.validate()?;
            *entry = candidate;
            let line = entry.line();
            self.validate()?;
            return Ok(vec![format!("Updated {line} for developer {:?}.", self.developer), "Recorded developer-verification plan only: nothing was submitted or verified by a server.".into()]);
        }
        let line = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![format!("Recorded {line} in {:?}.", self.developer), "Recorded developer-verification plan only: nothing was submitted or verified by a server.".into()])
    }
    pub fn ordered(&self) -> Vec<&VerificationCheck> {
        let rank = |c: &str| CHECKS.iter().position(|x| *x == c).unwrap_or(99);
        let mut v: Vec<&VerificationCheck> = self.entries.iter().collect();
        v.sort_by_key(|e| rank(&e.check));
        v
    }
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("empty: no verification checks recorded".into());
        }
        for check in CHECKS {
            if !self.entries.iter().any(|e| e.check == check) {
                lines.push(format!("unrecorded: {check} check has no record"));
            }
        }
        for e in self.ordered() {
            match e.state.as_str() {
                "missing" => lines.push(format!("missing: {} evidence not yet supplied", e.check)),
                "rejected" => lines.push(format!(
                    "rejected: {} evidence was rejected by {}",
                    e.check, e.reviewer
                )),
                "expired" => lines.push(format!("expired: {} verification lapsed", e.check)),
                "submitted" => lines.push(format!(
                    "awaiting-review: {} sits with {}",
                    e.check, e.reviewer
                )),
                _ => {}
            }
            if e.state == "verified"
                && e.expiry_day > 0
                && self.as_of_day > 0
                && e.expiry_day < self.as_of_day
            {
                lines.push(format!(
                    "lapsed: {} verified until day {} but as-of is day {}",
                    e.check, e.expiry_day, self.as_of_day
                ));
            } else if e.state == "verified"
                && e.expiry_day > 0
                && self.as_of_day > 0
                && e.expiry_day - self.as_of_day <= 30
            {
                lines.push(format!(
                    "expiring-soon: {} verification ends day {}",
                    e.check, e.expiry_day
                ));
            }
        }
        if lines.is_empty() {
            lines.push(format!(
                "Developer-verification audit clean: {} check(s) verified.",
                self.entries.len()
            ));
        }
        lines
    }
    pub fn plan(&self) -> Vec<String> {
        let verified = self
            .entries
            .iter()
            .filter(|e| e.state == "verified")
            .count();
        let mut lines = vec![format!(
            "Developer-verification plan for {:?}: {verified}/{} checks verified.",
            self.developer,
            CHECKS.len()
        )];
        for e in self.ordered() {
            let next = match e.state.as_str() {
                "missing" => "supply evidence, then submit",
                "submitted" => "await reviewer decision",
                "rejected" => "fix evidence, then resubmit",
                "expired" => "renew evidence, then resubmit",
                _ => "keep current until expiry",
            };
            lines.push(format!("  {}: {}", e.check, next));
        }
        lines.push(if verified == CHECKS.len() {
            "Ready to submit for store review. Plan only: nothing was submitted.".into()
        } else {
            "Not ready to submit. Plan only: nothing was submitted.".into()
        });
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "developer verification: {:?}, {}/{} checks verified",
            self.developer,
            self.entries
                .iter()
                .filter(|e| e.state == "verified")
                .count(),
            CHECKS.len()
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(
            self.ordered()
                .iter()
                .take(max)
                .map(|e| format!("  {}", e.line())),
        );
        lines.extend(self.findings().into_iter().take(max));
        lines.extend(self.plan().into_iter().take(max));
        lines.push("Recorded developer-verification plan only: nothing was submitted or verified by a server.".into());
        lines
    }
    pub fn demo() -> DeveloperVerificationBook {
        DeveloperVerificationBook::parse_spec("Crabby Labs", "21020", "identity|passport-label|verified|22000|trust-safety;tax|w9-label|submitted|0|finance;payout|-|missing|0|finance;signing|cert-label|verified|21040|store-ops;support|support-page-label|rejected|0|store-ops").expect("demo developer_verification book is valid")
    }
}

impl DeveloperVerificationBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-developer-verification v1\n");
        out.push_str(&format!(
            "book: {}\n",
            self.header_fields()
                .iter()
                .map(|f| esc(f))
                .collect::<Vec<_>>()
                .join("|")
        ));
        for entry in &self.entries {
            out.push_str(&format!("entry: {}\n", esc(&entry.spec())));
        }
        out
    }
    pub fn decode(text: &str) -> Result<DeveloperVerificationBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-developer-verification v1") {
            return Err("developer_verification file has an unknown header".into());
        }
        let mut book: Option<DeveloperVerificationBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("developer_verification file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(DeveloperVerificationBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("developer_verification entry before the book record")?;
                book.record_entry(&unesc(rest)?)?;
            } else {
                return Err(format!(
                    "developer_verification file has an unknown record {line:?}"
                ));
            }
        }
        let book = book.ok_or("developer_verification file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const DEVELOPER_VERIFICATION_FILE: &str = "developer-verification.txt";
pub fn developer_verification_path(dir: &Path) -> PathBuf {
    dir.join(DEVELOPER_VERIFICATION_FILE)
}
pub fn load_developer_verification(
    dir: &Path,
) -> Result<Option<DeveloperVerificationBook>, String> {
    let path = developer_verification_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "developer_verification {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BYTES {
        return Err(format!(
            "developer_verification file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf).map_err(|_| {
        format!(
            "developer_verification file {} is not UTF-8",
            path.display()
        )
    })?;
    DeveloperVerificationBook::decode(&text).map(Some)
}
pub fn save_developer_verification(
    dir: &Path,
    book: &DeveloperVerificationBook,
) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = developer_verification_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!("developer_verification {} is not a regular non-symlink file; refusing to overwrite", path.display()));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".developer_verification.tmp-{}-{}",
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
    fn demo_audit_plan_and_steps() {
        let mut book = DeveloperVerificationBook::demo();
        let f = book.findings().join("\n");
        assert!(f.contains("missing: payout"), "{f}");
        assert!(f.contains("rejected: support"), "{f}");
        assert!(f.contains("unrecorded: privacy"), "{f}");
        assert!(f.contains("expiring-soon: signing"), "{f}");
        assert!(book.plan().join("\n").contains("Not ready to submit"));
        assert!(
            book.apply_record("state:payout:verified").is_err(),
            "missing cannot verify"
        );
        book.apply_record("state:payout:submitted").unwrap();
        book.apply_record("state:support:submitted").unwrap();
        assert!(
            book.apply_record("identity|other-label|verified|22000|trust-safety")
                .is_err(),
            "duplicate check"
        );
    }
    #[test]
    fn bounds_refuse() {
        assert!(DeveloperVerificationBook::parse_spec(
            "D",
            "1",
            "signing|cert-label|verified|0|store-ops"
        )
        .is_err());
        assert!(DeveloperVerificationBook::parse_spec(
            "D",
            "1",
            "identity|-|verified|22000|trust-safety"
        )
        .is_err());
        assert!(DeveloperVerificationBook::parse_spec(
            "D",
            "1",
            "identity|password=<redacted>|verified|22000|trust-safety"
        )
        .is_err());
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = DeveloperVerificationBook::demo();
        assert_eq!(
            DeveloperVerificationBook::decode(&book.encode()).unwrap(),
            book
        );
        assert!(DeveloperVerificationBook::decode("nope\n").is_err());
        assert!(DeveloperVerificationBook::decode(&format!("{}junk\n", book.encode())).is_err());
        assert!(DeveloperVerificationBook::parse_spec("password=<redacted>", "", "").is_err());
        let dir = std::env::temp_dir().join(format!(
            "crabby-developer_verification-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_developer_verification(&dir).unwrap(), None);
        save_developer_verification(&dir, &book).unwrap();
        assert_eq!(
            load_developer_verification(&dir).unwrap(),
            Some(book.clone())
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(developer_verification_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(developer_verification_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, developer_verification_path(&dir)).unwrap();
            assert!(load_developer_verification(&dir).is_err());
            assert!(save_developer_verification(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
