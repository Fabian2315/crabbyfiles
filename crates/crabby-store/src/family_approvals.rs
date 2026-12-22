//! Store family purchase approvals depth (Leap-45):
//! recorded approval-request lifecycle with approver
//! roles, expiry and audit, over the existing Leap-39
//! parental gate. Shared by the detail dialog, the
//! `--family-approvals` CLI and the
//! `family_approvals_list` / `_record` agent verbs.
//!
//! Honest scope: recorded model only. No PIN or payment
//! is accepted and nothing is charged or bought.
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
    // URL userinfo (scheme://user:pass@host) is credential-shaped.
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

pub const ROLES: [&str; 3] = ["parent", "guardian", "admin"];
pub const STATES: [&str; 5] = ["pending", "approved", "denied", "expired", "cancelled"];
pub const MAX_DAY: u64 = 1_000_000;
pub const MAX_PRICE_CENTS: u64 = 10_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FamilyApproval {
    pub id: String,
    pub profile: String,
    pub app: String,
    pub role: String,
    pub state: String,
    pub requested_day: u64,
    pub expiry_day: u64,
    pub price_cents: u64,
}
impl FamilyApproval {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.id, "approval id", 80)?;
        valid_text(&self.profile, "approval profile", 80)?;
        valid_text(&self.app, "approval app", 120)?;
        one_of(&self.role, &ROLES, "approval approver role")?;
        one_of(&self.state, &STATES, "approval state")?;
        bounded(self.requested_day, MAX_DAY, "approval requested day")?;
        bounded(self.expiry_day, MAX_DAY, "approval expiry day")?;
        bounded(self.price_cents, MAX_PRICE_CENTS, "approval price cents")?;
        if self.expiry_day < self.requested_day {
            return Err(format!(
                "approval {:?} expires day {} before it was requested day {}; refusing",
                self.id, self.expiry_day, self.requested_day
            ));
        }
        Ok(())
    }
    /// Spec: `id|profile|app|role|state|requested-day|expiry-day|price-cents`.
    pub fn parse_spec(spec: &str) -> Result<FamilyApproval, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 8 {
            return Err(format!("approval spec {spec:?} wants id|profile|app|role|state|requested-day|expiry-day|price-cents"));
        }
        let entry = FamilyApproval {
            id: parts[0].into(),
            profile: parts[1].into(),
            app: parts[2].into(),
            role: parts[3].into(),
            state: parts[4].into(),
            requested_day: num(parts[5], "approval requested-day")?,
            expiry_day: num(parts[6], "approval expiry-day")?,
            price_cents: num(parts[7], "approval price-cents")?,
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            self.id,
            self.profile,
            self.app,
            self.role,
            self.state,
            self.requested_day,
            self.expiry_day,
            self.price_cents
        )
    }
    pub fn line(&self) -> String {
        format!(
            "{} {} wants {} ({} approves) {} requested day {} expires day {} price {}c",
            self.id,
            self.profile,
            self.app,
            self.role,
            self.state,
            self.requested_day,
            self.expiry_day,
            self.price_cents
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FamilyApprovalsBook {
    pub owner: String,
    pub as_of_day: u64,
    pub entries: Vec<FamilyApproval>,
}
impl Default for FamilyApprovalsBook {
    fn default() -> Self {
        FamilyApprovalsBook {
            owner: "family".into(),
            as_of_day: 0,
            entries: Vec::new(),
        }
    }
}
impl FamilyApprovalsBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.owner, "family approvals owner", 120)?;
        bounded(self.as_of_day, MAX_DAY, "family approvals as-of day")?;
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} approvals; refusing"));
        }
        for (i, e) in self.entries.iter().enumerate() {
            e.validate()?;
            if self.entries[..i].iter().any(|x| x.id == e.id) {
                return Err(format!(
                    "approval {:?} is recorded twice; refusing duplicate",
                    e.id
                ));
            }
        }
        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec![self.owner.clone(), self.as_of_day.to_string()]
    }
    fn from_header(parts: Vec<String>) -> Result<FamilyApprovalsBook, String> {
        if parts.len() != 2 {
            return Err("family approvals book record is malformed".into());
        }
        Ok(FamilyApprovalsBook {
            owner: parts[0].clone(),
            as_of_day: num(&parts[1], "family approvals as-of day")?,
            entries: Vec::new(),
        })
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let entry = FamilyApproval::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} approvals; refusing"));
        }
        if self.entries.iter().any(|e| e.id == entry.id) {
            return Err(format!(
                "approval {:?} already recorded; refusing duplicate",
                entry.id
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        Ok(line)
    }
    /// Header: as-of day number.
    pub fn parse_spec(
        owner: &str,
        header: &str,
        entries: &str,
    ) -> Result<FamilyApprovalsBook, String> {
        let mut book = FamilyApprovalsBook {
            owner: owner.into(),
            ..Default::default()
        };
        if !header.is_empty() {
            book.as_of_day = num(header, "family approvals as-of day")?;
        }
        if !entries.is_empty() {
            for part in entries.split(';') {
                book.record_entry(part)?;
            }
        }
        book.validate()?;
        Ok(book)
    }
    /// Record one request, or `decide:<id>:<approved|denied>:<role>`
    /// (role must match the recorded approver, request must
    /// be pending and unexpired), `expire:<id>`, `cancel:<id>`.
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        if let Some(rest) = spec.strip_prefix("decide:") {
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.len() != 3 {
                return Err("approval decide wants decide:<id>:<approved|denied>:<role>".into());
            }
            let (id, decision, role) = (parts[0], parts[1], parts[2]);
            one_of(decision, &["approved", "denied"], "approval decision")?;
            one_of(role, &ROLES, "approval approver role")?;
            let as_of = self.as_of_day;
            let entry = self
                .entries
                .iter_mut()
                .find(|e| e.id == id)
                .ok_or_else(|| format!("no approval {id:?} recorded; refusing"))?;
            if entry.state != "pending" {
                return Err(format!(
                    "approval {id:?} is {} and cannot be decided; refusing illegal transition",
                    entry.state
                ));
            }
            if entry.role != role {
                return Err(format!(
                    "approval {id:?} needs a {} approver, not {role}; refusing",
                    entry.role
                ));
            }
            if as_of > entry.expiry_day {
                return Err(format!(
                    "approval {id:?} expired day {} (as of {as_of}); refusing decision",
                    entry.expiry_day
                ));
            }
            entry.state = decision.into();
            let line = entry.line();
            self.validate()?;
            return Ok(vec![
                format!("Decided {line} for {:?}.", self.owner),
                "Recorded model only: no PIN or payment was taken and nothing was charged.".into(),
            ]);
        }
        for (prefix, target) in [("expire:", "expired"), ("cancel:", "cancelled")] {
            if let Some(id) = spec.strip_prefix(prefix) {
                let as_of = self.as_of_day;
                let entry = self
                    .entries
                    .iter_mut()
                    .find(|e| e.id == id)
                    .ok_or_else(|| format!("no approval {id:?} recorded; refusing"))?;
                if entry.state != "pending" {
                    return Err(format!("approval {id:?} is {} and cannot become {target}; refusing illegal transition", entry.state));
                }
                if target == "expired" && as_of <= entry.expiry_day {
                    return Err(format!(
                        "approval {id:?} expires day {} and is not expired as of {as_of}; refusing",
                        entry.expiry_day
                    ));
                }
                entry.state = target.into();
                let line = entry.line();
                self.validate()?;
                return Ok(vec![
                    format!("Updated {line} for {:?}.", self.owner),
                    "Recorded model only: no PIN or payment was taken and nothing was charged."
                        .into(),
                ]);
            }
        }
        let line = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} for {:?}.", self.owner),
            "Recorded model only: no PIN or payment was taken and nothing was charged.".into(),
        ])
    }
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("empty: no family purchase approvals recorded".into());
        }
        for e in &self.entries {
            if e.state == "pending" && self.as_of_day > e.expiry_day {
                lines.push(format!(
                    "expired-pending: approval {} expired day {} but is still pending",
                    e.id, e.expiry_day
                ));
            }
            if e.state == "pending"
                && e.expiry_day >= self.as_of_day
                && e.expiry_day - self.as_of_day <= 2
            {
                lines.push(format!(
                    "expiring-soon: approval {} expires day {}",
                    e.id, e.expiry_day
                ));
            }
            if e.state == "approved" && self.as_of_day > e.expiry_day {
                lines.push(format!(
                    "approved-past-expiry: approval {} was approved but expired day {}",
                    e.id, e.expiry_day
                ));
            }
            if e.price_cents >= 5000 {
                lines.push(format!(
                    "high-price: approval {} is {}c for {}",
                    e.id, e.price_cents, e.app
                ));
            }
            if e.state == "pending"
                && self
                    .entries
                    .iter()
                    .filter(|x| x.state == "pending" && x.profile == e.profile && x.app == e.app)
                    .count()
                    > 1
                && self.entries.iter().position(|x| x.id == e.id)
                    == self.entries.iter().position(|x| {
                        x.state == "pending" && x.profile == e.profile && x.app == e.app
                    })
            {
                lines.push(format!(
                    "duplicate-pending: {} has more than one pending request for {}",
                    e.profile, e.app
                ));
            }
        }
        if lines.is_empty() {
            lines.push(format!(
                "Family approvals audit clean: {} request(s) as of day {}.",
                self.entries.len(),
                self.as_of_day
            ));
        }
        lines
    }
    pub fn plan(&self) -> Vec<String> {
        let mut pending: Vec<&FamilyApproval> = self
            .entries
            .iter()
            .filter(|e| e.state == "pending")
            .collect();
        pending.sort_by_key(|e| e.expiry_day);
        let mut lines = vec![format!(
            "Approval queue for {:?} as of day {} (expiring first):",
            self.owner, self.as_of_day
        )];
        for e in pending {
            lines.push(format!("  {}", e.line()));
        }
        lines.push("Plan only: no PIN or payment was taken and nothing was charged.".into());
        lines
    }
    pub fn summary(&self) -> String {
        let pending = self.entries.iter().filter(|e| e.state == "pending").count();
        format!(
            "family approvals: {:?}, {} request(s), {pending} pending, as of day {}",
            self.owner,
            self.entries.len(),
            self.as_of_day
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(
            self.entries
                .iter()
                .take(max)
                .map(|e| format!("  {}", e.line())),
        );
        lines.extend(self.findings().into_iter().take(max));
        lines.extend(self.plan().into_iter().take(max));
        lines.push(
            "Recorded model only: no PIN or payment was taken and nothing was charged.".into(),
        );
        lines
    }
    pub fn demo() -> FamilyApprovalsBook {
        FamilyApprovalsBook::parse_spec("family", "21010",
            "req-1|kid|crabby-media|parent|pending|21008|21011|1299;req-2|kid|crabby-paint|guardian|pending|21001|21005|5999;req-3|teen|crabby-office|parent|approved|21002|21020|0")
            .expect("demo family approvals book is valid")
    }
}

impl FamilyApprovalsBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-family-approvals v1\n");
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
    pub fn decode(text: &str) -> Result<FamilyApprovalsBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-family-approvals v1") {
            return Err("family_approvals file has an unknown header".into());
        }
        let mut book: Option<FamilyApprovalsBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("family_approvals file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(FamilyApprovalsBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("family_approvals entry before the book record")?;
                book.record_entry(&unesc(rest)?)?;
            } else {
                return Err(format!(
                    "family_approvals file has an unknown record {line:?}"
                ));
            }
        }
        let book = book.ok_or("family_approvals file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const FAMILY_APPROVALS_FILE: &str = "family-approvals.txt";
pub fn family_approvals_path(dir: &Path) -> PathBuf {
    dir.join(FAMILY_APPROVALS_FILE)
}
pub fn load_family_approvals(dir: &Path) -> Result<Option<FamilyApprovalsBook>, String> {
    let path = family_approvals_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "family_approvals {} is not a regular non-symlink file; refusing",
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
            "family_approvals file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("family_approvals file {} is not UTF-8", path.display()))?;
    FamilyApprovalsBook::decode(&text).map(Some)
}
pub fn save_family_approvals(dir: &Path, book: &FamilyApprovalsBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = family_approvals_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "family_approvals {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".family_approvals.tmp-{}-{}",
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
        let mut book = FamilyApprovalsBook::demo();
        let f = book.findings().join("\n");
        assert!(f.contains("expiring-soon: approval req-1"), "{f}");
        assert!(f.contains("expired-pending: approval req-2"), "{f}");
        assert!(f.contains("high-price: approval req-2"), "{f}");
        assert!(
            book.apply_record("decide:req-1:approved:guardian").is_err(),
            "wrong role"
        );
        assert!(
            book.apply_record("decide:req-2:approved:guardian").is_err(),
            "expired"
        );
        book.apply_record("expire:req-2").unwrap();
        book.apply_record("decide:req-1:approved:parent").unwrap();
        assert!(
            book.apply_record("decide:req-1:denied:parent").is_err(),
            "illegal transition"
        );
        assert!(
            book.apply_record("cancel:req-3").is_err(),
            "approved cannot cancel"
        );
        assert!(
            book.apply_record("req-1|kid|app|parent|pending|21010|21012|100")
                .is_err(),
            "duplicate"
        );
    }
    #[test]
    fn bounds_refuse() {
        assert!(
            FamilyApprovalsBook::parse_spec("F", "1", "r|kid|app|parent|pending|5|4|100").is_err()
        );
        assert!(
            FamilyApprovalsBook::parse_spec("F", "1", "r|kid|app|uncle|pending|1|4|100").is_err()
        );
        assert!(
            FamilyApprovalsBook::parse_spec("F", "1", "r|kid|app|parent|pending|1|4|99999999")
                .is_err()
        );
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = FamilyApprovalsBook::demo();
        assert_eq!(FamilyApprovalsBook::decode(&book.encode()).unwrap(), book);
        assert!(FamilyApprovalsBook::decode("nope\n").is_err());
        assert!(FamilyApprovalsBook::decode(&format!("{}junk\n", book.encode())).is_err());
        assert!(FamilyApprovalsBook::parse_spec("password=<redacted>", "", "").is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-family_approvals-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_family_approvals(&dir).unwrap(), None);
        save_family_approvals(&dir, &book).unwrap();
        assert_eq!(load_family_approvals(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(family_approvals_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(family_approvals_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, family_approvals_path(&dir)).unwrap();
            assert!(load_family_approvals(&dir).is_err());
            assert!(save_family_approvals(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
