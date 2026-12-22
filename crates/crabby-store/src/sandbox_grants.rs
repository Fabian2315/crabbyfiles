//! Store sandbox grants (Leap-41): recorded per-app
//! sandbox permission grants (permission, scope, state,
//! expiry day) with legal-transition enforcement, expiry
//! findings and sensitive-permission flagging, shared by
//! the Store dialog, the `--sandbox-grants` CLI and the
//! `sandbox_grants_list` / `sandbox_grants_record` agent
//! verbs.
//!
//! Honest scope: recorded grant decisions only. No live
//! host bus grant is issued, revoked or probed here and no
//! app is started; enforcement is owed host work and an
//! enforce request refuses honestly in the plan lines.
//! Persistence is strict atomic owner-only (0600); symlink
//! / corrupt / oversized files are refused and bounds
//! refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const SANDBOX_GRANTS_FILE: &str = "sandbox-grants.txt";
pub const MAX_SANDBOX_GRANTS_BYTES: usize = 256 * 1024;
pub const MAX_GRANTS: usize = 500;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("sandbox grants {what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("sandbox grants {what} over {max} chars; refusing"));
    }
    if text
        .chars()
        .any(|c| c.is_control() || crate::is_format_char(c))
    {
        return Err(format!("sandbox grants {what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "sandbox grants {what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permission {
    Filesystem,
    Network,
    Camera,
    Microphone,
    Location,
    Contacts,
    Notifications,
    Clipboard,
    Background,
}

impl Permission {
    pub fn parse(text: &str) -> Result<Permission, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "filesystem" => Ok(Permission::Filesystem),
            "network" => Ok(Permission::Network),
            "camera" => Ok(Permission::Camera),
            "microphone" => Ok(Permission::Microphone),
            "location" => Ok(Permission::Location),
            "contacts" => Ok(Permission::Contacts),
            "notifications" => Ok(Permission::Notifications),
            "clipboard" => Ok(Permission::Clipboard),
            "background" => Ok(Permission::Background),
            other => Err(format!("sandbox permission wants filesystem|network|camera|microphone|location|contacts|notifications|clipboard|background, got {other:?}")),
        }
    }
    pub fn key(&self) -> &'static str {
        match self {
            Permission::Filesystem => "filesystem",
            Permission::Network => "network",
            Permission::Camera => "camera",
            Permission::Microphone => "microphone",
            Permission::Location => "location",
            Permission::Contacts => "contacts",
            Permission::Notifications => "notifications",
            Permission::Clipboard => "clipboard",
            Permission::Background => "background",
        }
    }
    pub fn is_sensitive(&self) -> bool {
        matches!(
            self,
            Permission::Camera
                | Permission::Microphone
                | Permission::Location
                | Permission::Contacts
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantScope {
    None,
    Read,
    Write,
    ReadWrite,
    Full,
}

impl GrantScope {
    pub fn parse(text: &str) -> Result<GrantScope, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(GrantScope::None),
            "read" => Ok(GrantScope::Read),
            "write" => Ok(GrantScope::Write),
            "read-write" => Ok(GrantScope::ReadWrite),
            "full" => Ok(GrantScope::Full),
            other => Err(format!(
                "sandbox scope wants none|read|write|read-write|full, got {other:?}"
            )),
        }
    }
    pub fn key(&self) -> &'static str {
        match self {
            GrantScope::None => "none",
            GrantScope::Read => "read",
            GrantScope::Write => "write",
            GrantScope::ReadWrite => "read-write",
            GrantScope::Full => "full",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantState {
    Granted,
    Denied,
    Pending,
    Revoked,
}

impl GrantState {
    pub fn parse(text: &str) -> Result<GrantState, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "granted" => Ok(GrantState::Granted),
            "denied" => Ok(GrantState::Denied),
            "pending" => Ok(GrantState::Pending),
            "revoked" => Ok(GrantState::Revoked),
            other => Err(format!(
                "sandbox state wants granted|denied|pending|revoked, got {other:?}"
            )),
        }
    }
    pub fn key(&self) -> &'static str {
        match self {
            GrantState::Granted => "granted",
            GrantState::Denied => "denied",
            GrantState::Pending => "pending",
            GrantState::Revoked => "revoked",
        }
    }
    /// Legal transitions. Same-state is a duplicate refusal
    /// upstream; revoked may only be re-requested as
    /// pending, never silently re-granted.
    pub fn can_transition_to(&self, next: GrantState) -> bool {
        match (self, next) {
            (GrantState::Pending, GrantState::Granted | GrantState::Denied) => true,
            (GrantState::Granted, GrantState::Revoked | GrantState::Denied) => true,
            (GrantState::Denied, GrantState::Pending) => true,
            (GrantState::Revoked, GrantState::Pending) => true,
            _ => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxGrant {
    pub app_id: String,
    pub permission: Permission,
    pub scope: GrantScope,
    pub state: GrantState,
    /// 0 = no expiry recorded.
    pub expires_day: u64,
}

impl SandboxGrant {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.app_id, "app id", 120)?;
        if !self
            .app_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(format!(
                "sandbox grants app id {:?} wants letters, digits, '-', '_' or '.'",
                self.app_id
            ));
        }
        if self.state == GrantState::Granted && self.scope == GrantScope::None {
            return Err(format!(
                "sandbox grant {} {} is granted with scope none; refusing inconsistent facts",
                self.app_id,
                self.permission.key()
            ));
        }
        if self.expires_day > 10_000_000 {
            return Err(format!(
                "sandbox grant {} expiry day out of bounds; refusing",
                self.app_id
            ));
        }
        Ok(())
    }
    /// Spec: `app_id|permission|scope|state|expires_day`.
    pub fn parse_spec(spec: &str) -> Result<SandboxGrant, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 5 {
            return Err(format!(
                "sandbox grant spec {spec:?} wants app_id|permission|scope|state|expires_day"
            ));
        }
        let grant = SandboxGrant {
            app_id: parts[0].trim().into(),
            permission: Permission::parse(parts[1])?,
            scope: GrantScope::parse(parts[2])?,
            state: GrantState::parse(parts[3])?,
            expires_day: crate::parse_canonical_u64(parts[4]).ok_or_else(|| {
                format!(
                    "sandbox expiry day wants a canonical number, got {:?}",
                    parts[4]
                )
            })?,
        };
        grant.validate()?;
        Ok(grant)
    }
    pub fn line(&self) -> String {
        format!(
            "{} {} {} {}{}{}",
            self.app_id,
            self.permission.key(),
            self.scope.key(),
            self.state.key(),
            if self.expires_day == 0 {
                String::new()
            } else {
                format!(", expires day {}", self.expires_day)
            },
            if self.permission.is_sensitive() {
                " (sensitive)"
            } else {
                ""
            }
        )
    }
    pub fn is_expired(&self, today_day: u64) -> bool {
        today_day > 0 && self.expires_day > 0 && self.expires_day < today_day
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SandboxGrantsBook {
    pub grants: Vec<SandboxGrant>,
}

impl SandboxGrantsBook {
    pub fn validate(&self) -> Result<(), String> {
        if self.grants.len() > MAX_GRANTS {
            return Err(format!("already {MAX_GRANTS} grants; refusing"));
        }
        let mut seen: Vec<String> = Vec::new();
        for grant in &self.grants {
            grant.validate()?;
            let key = format!(
                "{}|{}",
                grant.app_id.to_ascii_lowercase(),
                grant.permission.key()
            );
            if seen.contains(&key) {
                return Err(format!(
                    "sandbox grant {} {} repeats; refusing a duplicate",
                    grant.app_id,
                    grant.permission.key()
                ));
            }
            seen.push(key);
        }
        Ok(())
    }

    pub fn parse_spec(grants: &str) -> Result<SandboxGrantsBook, String> {
        let mut book = SandboxGrantsBook::default();
        for part in grants.split(';').filter(|p| !p.trim().is_empty()) {
            book.record(SandboxGrant::parse_spec(part.trim())?)?;
        }
        book.validate()?;
        Ok(book)
    }

    pub fn record(&mut self, grant: SandboxGrant) -> Result<String, String> {
        grant.validate()?;
        if self.grants.len() >= MAX_GRANTS {
            return Err(format!("already {MAX_GRANTS} grants; refusing"));
        }
        if self.grants.iter().any(|g| {
            g.app_id.eq_ignore_ascii_case(&grant.app_id) && g.permission == grant.permission
        }) {
            return Err(format!("sandbox grant {} {} is already recorded; refusing a duplicate (use a state transition)",
                grant.app_id, grant.permission.key()));
        }
        let line = grant.line();
        self.grants.push(grant);
        Ok(line)
    }

    /// Record a new grant, or transition an existing one
    /// when the spec names the same app+permission with a
    /// legal next state. Illegal transitions refuse.
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let grant = SandboxGrant::parse_spec(spec)?;
        if let Some(existing) = self.grants.iter_mut().find(|g| {
            g.app_id.eq_ignore_ascii_case(&grant.app_id) && g.permission == grant.permission
        }) {
            if existing.state == grant.state {
                // Same-state is a duplicate refusal, including
                // a wider scope or a later expiry smuggled in
                // under the same state: widening goes through
                // revoke/deny -> pending -> granted.
                return Err(format!(
                    "sandbox grant {} {} is already {}; refusing a duplicate (scope/expiry changes need a fresh request)",
                    grant.app_id,
                    grant.permission.key(),
                    grant.state.key()
                ));
            }
            if !existing.state.can_transition_to(grant.state) {
                return Err(format!(
                    "sandbox grant {} {} cannot move {} -> {}; refusing an illegal transition",
                    grant.app_id,
                    grant.permission.key(),
                    existing.state.key(),
                    grant.state.key()
                ));
            }
            // A decision grants the scope that was requested:
            // pending -> granted/denied must name the recorded
            // scope, and granted -> revoked/denied may only
            // narrow to none. A new scope is a new request
            // (the -> pending transitions).
            if grant.state != GrantState::Pending
                && grant.scope != existing.scope
                && grant.scope != GrantScope::None
            {
                return Err(format!(
                    "sandbox grant {} {} scope {} was not the requested {}; refusing to widen on transition",
                    grant.app_id,
                    grant.permission.key(),
                    grant.scope.key(),
                    existing.scope.key()
                ));
            }
            let from = existing.state.key();
            existing.scope = grant.scope;
            existing.state = grant.state;
            existing.expires_day = grant.expires_day;
            let line = existing.line();
            self.validate()?;
            return Ok(vec![
                format!("Transitioned {line} (was {from})."),
                "Recorded decision only: no live host grant was issued or revoked.".into(),
            ]);
        }
        let line = self.record(grant)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line}."),
            "Recorded decision only: no live host grant was issued or revoked.".into(),
        ])
    }

    pub fn findings(&self, today_day: u64) -> Vec<String> {
        let mut lines = Vec::new();
        for grant in &self.grants {
            if grant.state == GrantState::Granted && grant.is_expired(today_day) {
                lines.push(format!(
                    "expired: {} {} grant expired day {} (today {today_day}); re-request or revoke",
                    grant.app_id,
                    grant.permission.key(),
                    grant.expires_day
                ));
            }
            if grant.state == GrantState::Granted
                && grant.permission.is_sensitive()
                && matches!(grant.scope, GrantScope::Full | GrantScope::ReadWrite)
            {
                lines.push(format!(
                    "sensitive: {} holds {} {} access; review the scope",
                    grant.app_id,
                    grant.scope.key(),
                    grant.permission.key()
                ));
            }
            if grant.state == GrantState::Pending {
                lines.push(format!(
                    "pending: {} {} request awaits a decision",
                    grant.app_id,
                    grant.permission.key()
                ));
            }
        }
        if lines.is_empty() && !self.grants.is_empty() {
            lines.push("No grant findings: nothing expired, over-scoped or pending.".into());
        }
        lines
    }

    pub fn summary(&self) -> String {
        let count = |state: GrantState| self.grants.iter().filter(|g| g.state == state).count();
        format!(
            "sandbox grants: {} grant(s), {} granted, {} pending, {} denied, {} revoked",
            self.grants.len(),
            count(GrantState::Granted),
            count(GrantState::Pending),
            count(GrantState::Denied),
            count(GrantState::Revoked)
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        self.lines_as_of(0, max)
    }

    pub fn lines_as_of(&self, today_day: u64, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.grants.is_empty() {
            lines.push("No sandbox grants recorded yet.".into());
        }
        for grant in self.grants.iter().take(max) {
            lines.push(grant.line());
        }
        lines.extend(self.findings(today_day).into_iter().take(max));
        lines.push(
            "Recorded decisions only: host enforcement is owed; no live grant was issued.".into(),
        );
        lines
    }

    pub fn demo() -> SandboxGrantsBook {
        SandboxGrantsBook::parse_spec(
            "com.example.field-notes|filesystem|read-write|granted|0;com.example.field-notes|network|read|granted|1200;com.example.starforge|camera|full|granted|900;com.example.starforge|location|read|pending|0")
            .expect("demo sandbox grants book is valid")
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-sandbox-grants v1\n");
        for g in &self.grants {
            out.push_str(&format!(
                "grant: {}|{}|{}|{}|{}\n",
                esc(&g.app_id),
                g.permission.key(),
                g.scope.key(),
                g.state.key(),
                g.expires_day
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<SandboxGrantsBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-sandbox-grants v1") {
            return Err("sandbox grants file has an unknown header".into());
        }
        let mut book = SandboxGrantsBook::default();
        for line in lines {
            if let Some(rest) = line.strip_prefix("grant: ") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 5 {
                    return Err(format!("sandbox grants record {line:?} is malformed"));
                }
                book.record(SandboxGrant {
                    app_id: unesc(parts[0])?,
                    permission: Permission::parse(parts[1])?,
                    scope: GrantScope::parse(parts[2])?,
                    state: GrantState::parse(parts[3])?,
                    expires_day: crate::parse_canonical_u64(parts[4])
                        .ok_or_else(|| "sandbox grants expiry day is malformed".to_string())?,
                })?;
            } else {
                return Err(format!(
                    "sandbox grants file has an unknown record {line:?}"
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
    crate::unesc_canonical(text, true)
}

pub fn sandbox_grants_path(dir: &Path) -> PathBuf {
    dir.join(SANDBOX_GRANTS_FILE)
}

pub fn load_sandbox_grants(dir: &Path) -> Result<Option<SandboxGrantsBook>, String> {
    let path = sandbox_grants_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "sandbox grants {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_SANDBOX_GRANTS_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_SANDBOX_GRANTS_BYTES {
        return Err(format!(
            "sandbox grants file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("sandbox grants file {} is not UTF-8", path.display()))?;
    SandboxGrantsBook::decode(&text).map(Some)
}

pub fn save_sandbox_grants(dir: &Path, book: &SandboxGrantsBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = sandbox_grants_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "sandbox grants {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".sandbox-grants.tmp-{}-{}",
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
    fn grant_findings_expiry_sensitive_pending() {
        let book = SandboxGrantsBook::demo();
        let findings = book.findings(1000).join("\n");
        assert!(
            findings.contains("expired: com.example.starforge camera"),
            "{findings}"
        );
        assert!(
            findings.contains("sensitive: com.example.starforge holds full camera"),
            "{findings}"
        );
        assert!(
            findings.contains("pending: com.example.starforge location"),
            "{findings}"
        );
        assert!(
            book.summary().contains("4 grant(s), 3 granted, 1 pending"),
            "{}",
            book.summary()
        );
    }

    #[test]
    fn transitions_legal_and_illegal() {
        let mut book = SandboxGrantsBook::demo();
        // pending -> granted is legal.
        book.apply_record("com.example.starforge|location|read|granted|1500")
            .unwrap();
        // granted -> revoked legal, revoked -> granted illegal.
        book.apply_record("com.example.starforge|location|none|revoked|0")
            .unwrap();
        assert!(book
            .apply_record("com.example.starforge|location|read|granted|1500")
            .is_err());
        book.apply_record("com.example.starforge|location|read|pending|0")
            .unwrap();
        // duplicate same state+scope refuses.
        assert!(book
            .apply_record("com.example.field-notes|filesystem|read-write|granted|0")
            .is_err());
        // granted with scope none refuses; secret app id refuses.
        assert!(book
            .apply_record("com.example.new|camera|none|granted|0")
            .is_err());
        assert!(SandboxGrant::parse_spec("token=x|camera|read|pending|0").is_err());
    }

    #[test]
    fn proof51_same_state_scope_or_expiry_escalation_refuses() {
        let mut book = SandboxGrantsBook::default();
        book.apply_record("com.example.app|camera|read|granted|100")
            .unwrap();
        // Same state, wider scope: not a transition, an
        // escalation that must go through a fresh request.
        assert!(book
            .apply_record("com.example.app|camera|full|granted|100")
            .is_err());
        // Same state and scope, later expiry: likewise.
        assert!(book
            .apply_record("com.example.app|camera|read|granted|9999")
            .is_err());
        assert_eq!(book.grants[0].scope, GrantScope::Read);
        assert_eq!(book.grants[0].expires_day, 100);
        // Granting a wider scope than the pending request
        // asked for refuses; granting the requested scope works.
        let mut book = SandboxGrantsBook::default();
        book.apply_record("com.example.app|camera|read|pending|0")
            .unwrap();
        assert!(book
            .apply_record("com.example.app|camera|full|granted|0")
            .is_err());
        book.apply_record("com.example.app|camera|read|granted|0")
            .unwrap();
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = SandboxGrantsBook::demo();
        assert_eq!(SandboxGrantsBook::decode(&book.encode()).unwrap(), book);
        assert!(SandboxGrantsBook::decode("nope\n").is_err());
        assert!(SandboxGrantsBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir = std::env::temp_dir().join(format!(
            "crabby-store-sandbox-grants-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_sandbox_grants(&dir).unwrap(), None);
        save_sandbox_grants(&dir, &book).unwrap();
        assert_eq!(load_sandbox_grants(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(sandbox_grants_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(sandbox_grants_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, sandbox_grants_path(&dir)).unwrap();
            assert!(load_sandbox_grants(&dir).is_err());
            assert!(save_sandbox_grants(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
