//! Mail Leap-29: ManageSieve client planning layer (RFC 5804)
//! on top of the Leap-4/6 framing and transport session in
//! [`crate::sieve`].
//!
//! What was missing: an AUTHENTICATE *plan* (which mechanism,
//! over which channel, in which order — PLAIN/LOGIN only over
//! TLS or loopback, credentials session-only and never part of
//! any plan value), `HAVESPACE`, literal `{n}` / `{n+}` header
//! parsing, a NO/BYE error taxonomy, active-script tracking
//! with refusal rules (the active script cannot be deleted),
//! and the pure state model behind the Server Scripts dialog.
//!
//! Honest limits: nothing here opens a socket. The transport
//! session in [`crate::sieve`] speaks to a caller-supplied
//! stream; no live ManageSieve server has been contacted by
//! this code, and the dialog says so until a session exists.
//! Passwords are never stored in any struct here, never
//! logged, and never included in a plan or audit string: the
//! LOGIN response builders take the credential at call time
//! and return wire bytes the caller must treat as secret.

use crate::base64_encode;
use crate::sieve::{
    managesieve_checkscript_command, managesieve_deletescript_command,
    managesieve_putscript_command, managesieve_renamescript_command, managesieve_setactive_command,
    parse_sieve, validate_script_name, validate_sieve, ManageSieveCaps, ManageSieveResponse,
    ManageSieveScriptInfo, ManageSieveStatus, SieveSeverity, MAX_SIEVE_SCRIPT_BYTES,
};

/// Largest literal a ManageSieve reply may declare before the
/// client refuses it without reading (script bound + slack).
pub const MAX_MANAGESIEVE_LITERAL_BYTES: usize = MAX_SIEVE_SCRIPT_BYTES + 64 * 1024;
/// Most scripts the inventory/dialog tracks.
pub const MAX_SERVER_SCRIPTS: usize = 256;

// ---------------- AUTHENTICATE planning ----------------

/// How the channel to the server is protected when AUTHENTICATE
/// would run. The planner refuses cleartext mechanisms on
/// anything but TLS or loopback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelSecurity {
    /// Implicit TLS, or STARTTLS already completed.
    Tls,
    /// Plaintext so far, server advertises STARTTLS: upgrade
    /// first, then authenticate.
    StartTlsAvailable,
    /// Plaintext to a loopback address (local test server).
    PlainLoopback,
    /// Plaintext to a remote host: never send a password.
    PlainRemote,
}

impl ChannelSecurity {
    pub fn as_str(self) -> &'static str {
        match self {
            ChannelSecurity::Tls => "tls",
            ChannelSecurity::StartTlsAvailable => "starttls_available",
            ChannelSecurity::PlainLoopback => "plain_loopback",
            ChannelSecurity::PlainRemote => "plain_remote",
        }
    }
}

/// One step of an authentication plan. Deliberately carries no
/// credential material: the caller supplies username/password
/// to the wire builders at send time, session-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthStep {
    /// Send STARTTLS and complete the TLS handshake, then
    /// re-read capabilities (RFC 5804 section 2.2).
    StartTls,
    /// `AUTHENTICATE "PLAIN"` with the initial response.
    AuthenticatePlain,
    /// `AUTHENTICATE "LOGIN"`, then answer the Username: /
    /// Password: challenges (base64, session-only).
    AuthenticateLogin,
    /// Re-issue CAPABILITY after STARTTLS / authentication.
    RefreshCapabilities,
}

impl AuthStep {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthStep::StartTls => "starttls",
            AuthStep::AuthenticatePlain => "authenticate_plain",
            AuthStep::AuthenticateLogin => "authenticate_login",
            AuthStep::RefreshCapabilities => "refresh_capabilities",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthPlan {
    pub mechanism: String,
    pub steps: Vec<AuthStep>,
    /// Human-readable policy notes (never credential material).
    pub notes: Vec<String>,
}

/// Plan AUTHENTICATE against advertised capabilities.
///
/// Policy: PLAIN is preferred, LOGIN is the fallback; both are
/// cleartext-equivalent, so they run only over TLS or loopback.
/// When STARTTLS is available on a plaintext channel the plan
/// upgrades first. A remote plaintext channel, or a server
/// offering neither mechanism, is refused with the reason.
pub fn plan_managesieve_auth(
    caps: &ManageSieveCaps,
    channel: ChannelSecurity,
) -> Result<AuthPlan, String> {
    let has = |mech: &str| caps.sasl.iter().any(|m| m.eq_ignore_ascii_case(mech));
    let (mechanism, step) = if has("PLAIN") {
        ("PLAIN", AuthStep::AuthenticatePlain)
    } else if has("LOGIN") {
        ("LOGIN", AuthStep::AuthenticateLogin)
    } else {
        return Err(format!(
            "server offers no supported SASL mechanism (advertised: {}); Crabby implements PLAIN and LOGIN only",
            if caps.sasl.is_empty() {
                "none".to_string()
            } else {
                caps.sasl.join(" ")
            }
        ));
    };
    let mut notes =
        vec!["credentials are session-only: never stored, logged, or included in this plan".into()];
    let steps = match channel {
        ChannelSecurity::Tls => vec![step, AuthStep::RefreshCapabilities],
        ChannelSecurity::PlainLoopback => {
            notes.push("plaintext loopback channel accepted for a local server only".into());
            vec![step, AuthStep::RefreshCapabilities]
        }
        ChannelSecurity::StartTlsAvailable => {
            if !caps.starttls {
                return Err(
                    "channel is plaintext and the server does not advertise STARTTLS; refusing to send a password"
                        .into(),
                );
            }
            notes.push("STARTTLS upgrade runs before AUTHENTICATE; capabilities are re-read after the handshake".into());
            vec![
                AuthStep::StartTls,
                AuthStep::RefreshCapabilities,
                step,
                AuthStep::RefreshCapabilities,
            ]
        }
        ChannelSecurity::PlainRemote => {
            return Err(
                "refusing PLAIN/LOGIN over a plaintext remote channel; use TLS or STARTTLS".into(),
            )
        }
    };
    Ok(AuthPlan {
        mechanism: mechanism.into(),
        steps,
        notes,
    })
}

/// `AUTHENTICATE "LOGIN"` opener. The username/password are
/// sent only as answers to the server challenges, built by
/// [`managesieve_login_response`] at send time.
pub fn managesieve_authenticate_login_command() -> String {
    "AUTHENTICATE \"LOGIN\"\r\n".into()
}

/// One LOGIN challenge answer (base64 of the raw value).
/// Secret-bearing when the value is the password: never log.
pub fn managesieve_login_response(value: &str) -> String {
    format!("\"{}\"\r\n", base64_encode(value.as_bytes()))
}

/// Is this LOGIN challenge asking for the username (vs the
/// password)? Challenges arrive base64 in a quoted string;
/// decode tolerantly and match case-insensitively.
pub fn login_challenge_is_username(challenge_line: &str) -> Option<bool> {
    let trimmed = challenge_line.trim().trim_matches('"');
    let decoded = crate::base64_decode(trimmed)?;
    let text = String::from_utf8_lossy(&decoded).to_ascii_lowercase();
    if text.contains("user") {
        Some(true)
    } else if text.contains("pass") {
        Some(false)
    } else {
        None
    }
}

// ---------------- HAVESPACE + literals ----------------

/// `HAVESPACE "name" size` (RFC 5804 section 2.5): ask whether
/// a script of `size` bytes would fit before uploading it.
pub fn managesieve_havespace_command(name: &str, size: usize) -> Result<String, String> {
    validate_script_name(name)?;
    if size > MAX_SIEVE_SCRIPT_BYTES {
        return Err(format!(
            "script is {size} bytes, over the {MAX_SIEVE_SCRIPT_BYTES}-byte client bound"
        ));
    }
    Ok(format!(
        "HAVESPACE {} {}\r\n",
        crate::sieve::sieve_quote(name),
        size
    ))
}

/// A parsed literal header at the end of a reply line:
/// `{n}` synchronizing or `{n+}` non-synchronizing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiteralHeader {
    pub bytes: usize,
    pub synchronizing: bool,
}

/// Parse a trailing `{n}` / `{n+}` literal header. Returns
/// `None` when the line does not end with one; oversized
/// literals are reported, not silently accepted, via
/// [`LiteralHeader::within_bounds`].
pub fn parse_literal_header(line: &str) -> Option<LiteralHeader> {
    let line = line.trim_end_matches(['\r', '\n']);
    let open = line.rfind('{')?;
    let tail = &line[open + 1..];
    let (digits, synchronizing) = if let Some(d) = tail.strip_suffix("+}") {
        (d, false)
    } else if let Some(d) = tail.strip_suffix('}') {
        (d, true)
    } else {
        return None;
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let bytes: usize = digits.parse().ok()?;
    Some(LiteralHeader {
        bytes,
        synchronizing,
    })
}

impl LiteralHeader {
    pub fn within_bounds(&self) -> bool {
        self.bytes <= MAX_MANAGESIEVE_LITERAL_BYTES
    }
}

/// Split `data` into the literal content declared by `header`
/// and the remainder. Refuses truncated or oversized literals.
pub fn extract_literal<'a>(
    header: &LiteralHeader,
    data: &'a [u8],
) -> Result<(&'a [u8], &'a [u8]), String> {
    if !header.within_bounds() {
        return Err(format!(
            "literal declares {} bytes, over the {MAX_MANAGESIEVE_LITERAL_BYTES}-byte bound",
            header.bytes
        ));
    }
    if data.len() < header.bytes {
        return Err(format!(
            "literal truncated: {} of {} bytes present",
            data.len(),
            header.bytes
        ));
    }
    Ok(data.split_at(header.bytes))
}

// ---------------- NO / BYE error taxonomy ----------------

/// What a NO/BYE response means, from its response code
/// (RFC 5804 section 2.3). Drives honest UI text and whether
/// retrying the same command could ever succeed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManageSieveErrorKind {
    Quota,
    NonExistent,
    AlreadyExists,
    ActiveScript,
    TryLater,
    AuthFailed,
    Referral,
    Warning,
    Bye,
    Unknown,
}

impl ManageSieveErrorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ManageSieveErrorKind::Quota => "quota",
            ManageSieveErrorKind::NonExistent => "nonexistent",
            ManageSieveErrorKind::AlreadyExists => "already_exists",
            ManageSieveErrorKind::ActiveScript => "active_script",
            ManageSieveErrorKind::TryLater => "try_later",
            ManageSieveErrorKind::AuthFailed => "auth_failed",
            ManageSieveErrorKind::Referral => "referral",
            ManageSieveErrorKind::Warning => "warning",
            ManageSieveErrorKind::Bye => "bye",
            ManageSieveErrorKind::Unknown => "unknown",
        }
    }
    /// Retrying the identical command later could succeed.
    pub fn retryable(self) -> bool {
        matches!(
            self,
            ManageSieveErrorKind::TryLater | ManageSieveErrorKind::Bye
        )
    }
    pub fn user_message(self) -> &'static str {
        match self {
            ManageSieveErrorKind::Quota => "the server quota does not allow this script",
            ManageSieveErrorKind::NonExistent => "the named script does not exist on the server",
            ManageSieveErrorKind::AlreadyExists => "a script with that name already exists",
            ManageSieveErrorKind::ActiveScript => {
                "the active script cannot be deleted or renamed; deactivate it first"
            }
            ManageSieveErrorKind::TryLater => "the server asked to try again later",
            ManageSieveErrorKind::AuthFailed => "authentication failed",
            ManageSieveErrorKind::Referral => "the server referred the client elsewhere",
            ManageSieveErrorKind::Warning => "the server reported a warning",
            ManageSieveErrorKind::Bye => "the server closed the connection",
            ManageSieveErrorKind::Unknown => "the server refused the command",
        }
    }
}

/// Classify a parsed OK/NO/BYE response. `Ok` status classifies
/// as `Warning` only when a WARNING code rides along; callers
/// check status first for the success path.
pub fn classify_managesieve_response(resp: &ManageSieveResponse) -> ManageSieveErrorKind {
    if resp.status == ManageSieveStatus::Bye {
        return ManageSieveErrorKind::Bye;
    }
    let code = resp.code.as_deref().unwrap_or("");
    let head = code.split('/').next().unwrap_or("");
    match head {
        "QUOTA" => ManageSieveErrorKind::Quota,
        "NONEXISTENT" => ManageSieveErrorKind::NonExistent,
        "ALREADYEXISTS" => ManageSieveErrorKind::AlreadyExists,
        "ACTIVE" => ManageSieveErrorKind::ActiveScript,
        "TRYLATER" => ManageSieveErrorKind::TryLater,
        "AUTH" | "SASL" => ManageSieveErrorKind::AuthFailed,
        "REFERRAL" => ManageSieveErrorKind::Referral,
        "WARNING" => ManageSieveErrorKind::Warning,
        _ => ManageSieveErrorKind::Unknown,
    }
}

// ---------------- script inventory / active tracking ----------------

/// The server's script list as last reported by LISTSCRIPTS,
/// with the active script tracked explicitly. Mutations are
/// planned as wire commands; applying them locally happens
/// only from a fresh LISTSCRIPTS reply, never optimistically.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScriptInventory {
    pub scripts: Vec<ManageSieveScriptInfo>,
}

impl ScriptInventory {
    pub fn from_listscripts(scripts: Vec<ManageSieveScriptInfo>) -> ScriptInventory {
        let mut scripts = scripts;
        scripts.truncate(MAX_SERVER_SCRIPTS);
        // A server claiming two active scripts is broken; keep
        // the first ACTIVE and demote the rest so the UI never
        // shows two active badges.
        let mut seen_active = false;
        for script in &mut scripts {
            if script.active {
                if seen_active {
                    script.active = false;
                }
                seen_active = true;
            }
        }
        ScriptInventory { scripts }
    }

    pub fn active_name(&self) -> Option<&str> {
        self.scripts
            .iter()
            .find(|s| s.active)
            .map(|s| s.name.as_str())
    }

    pub fn contains(&self, name: &str) -> bool {
        self.scripts.iter().any(|s| s.name == name)
    }

    /// Plan SETACTIVE (empty name deactivates all). Refuses a
    /// name the inventory does not know.
    pub fn plan_set_active(&self, name: &str) -> Result<String, String> {
        if !name.is_empty() && !self.contains(name) {
            return Err(format!(
                "no server script named {name:?} in the last listing"
            ));
        }
        managesieve_setactive_command(name)
    }

    /// Plan DELETESCRIPT. The active script is refused here,
    /// matching RFC 5804 (servers answer NO (ACTIVE)).
    pub fn plan_delete(&self, name: &str) -> Result<String, String> {
        if self.active_name() == Some(name) {
            return Err("the active script cannot be deleted; deactivate it first".into());
        }
        if !self.contains(name) {
            return Err(format!(
                "no server script named {name:?} in the last listing"
            ));
        }
        managesieve_deletescript_command(name)
    }

    pub fn plan_rename(&self, old: &str, new: &str) -> Result<String, String> {
        validate_script_name(new)?;
        if self.active_name() == Some(old) {
            return Err("the active script cannot be renamed; deactivate it first".into());
        }
        if self.contains(new) {
            return Err(format!("a server script named {new:?} already exists"));
        }
        managesieve_renamescript_command(old, new)
    }

    /// Plan PUTSCRIPT after local validation: name, size, and
    /// a parse+validate pass so obvious errors never upload.
    pub fn plan_put(&self, name: &str, script: &str) -> Result<String, String> {
        validate_script_name(name)?;
        let check = check_script_local(script);
        if let Some(first) = check.errors.first() {
            return Err(format!("script does not validate locally: {first}"));
        }
        managesieve_putscript_command(name, script)
    }

    pub fn plan_check(&self, script: &str) -> Result<String, String> {
        managesieve_checkscript_command(script)
    }
}

/// Local CHECKSCRIPT equivalent: parse + validate without a
/// server. The server remains the authority; this catches the
/// common errors before an upload is even planned.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScriptCheck {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub bytes: usize,
}

impl ScriptCheck {
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }
    pub fn summary(&self) -> String {
        if self.ok() {
            format!(
                "valid locally ({} bytes, {} warning(s)); the server still decides on upload",
                self.bytes,
                self.warnings.len()
            )
        } else {
            format!(
                "{} error(s): {}",
                self.errors.len(),
                self.errors.first().cloned().unwrap_or_default()
            )
        }
    }
}

pub fn check_script_local(script: &str) -> ScriptCheck {
    let mut check = ScriptCheck {
        bytes: script.len(),
        ..ScriptCheck::default()
    };
    if script.len() > MAX_SIEVE_SCRIPT_BYTES {
        check.errors.push(format!(
            "script is {} bytes, over the {MAX_SIEVE_SCRIPT_BYTES}-byte bound",
            script.len()
        ));
        return check;
    }
    match parse_sieve(script) {
        Ok(parsed) => {
            for diag in validate_sieve(&parsed) {
                match diag.severity {
                    SieveSeverity::Error => check.errors.push(diag.message),
                    SieveSeverity::Warning => check.warnings.push(diag.message),
                }
            }
        }
        Err(e) => check.errors.push(e.to_string()),
    }
    check
}

// ---------------- Server Scripts dialog state ----------------

/// Connection honesty for the dialog: scripts shown while not
/// connected are labelled demo/local, never presented as a
/// live server listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerScriptsConnection {
    NotConnected,
    Connected { implementation: String },
    Failed { reason: String },
}

impl ServerScriptsConnection {
    pub fn label(&self) -> String {
        match self {
            ServerScriptsConnection::NotConnected => {
                "Not connected - no server contacted; credentials would be session-only".into()
            }
            ServerScriptsConnection::Connected { implementation } => {
                format!("Connected ({implementation}); credentials are session-only")
            }
            ServerScriptsConnection::Failed { reason } => {
                format!("Connection failed: {reason}")
            }
        }
    }
}

/// Pure state behind the Server Scripts dialog: inventory,
/// selection, editor buffer, two-click delete arming, and the
/// last check result. Wire commands are planned, not sent;
/// the GUI applies them only through a live session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerScriptsState {
    pub connection: ServerScriptsConnection,
    pub inventory: ScriptInventory,
    pub selected: usize,
    pub editor: String,
    pub editor_name: String,
    pub dirty: bool,
    pub confirm_delete: bool,
    pub check: Option<ScriptCheck>,
    pub notice: String,
}

impl ServerScriptsState {
    pub fn new() -> ServerScriptsState {
        ServerScriptsState {
            connection: ServerScriptsConnection::NotConnected,
            inventory: ScriptInventory::default(),
            selected: 0,
            editor: String::new(),
            editor_name: String::new(),
            dirty: false,
            confirm_delete: false,
            check: None,
            notice: String::new(),
        }
    }

    /// Screenshot/demo seed: clearly not-connected, with demo
    /// scripts so the dialog layout is reviewable. Nothing is
    /// contacted and the notice says so.
    pub fn demo() -> ServerScriptsState {
        let mut state = ServerScriptsState::new();
        state.inventory = ScriptInventory::from_listscripts(vec![
            ManageSieveScriptInfo {
                name: "main".into(),
                active: true,
            },
            ManageSieveScriptInfo {
                name: "vacation-2026".into(),
                active: false,
            },
            ManageSieveScriptInfo {
                name: "lists".into(),
                active: false,
            },
        ]);
        state.editor_name = "main".into();
        state.editor = "require [\"fileinto\"];\n\nif header :contains \"List-Id\" \"rust\" {\n    fileinto \"Lists.Rust\";\n    stop;\n}\n\nif header :contains \"subject\" \"invoice\" {\n    fileinto \"Finance\";\n}\n".into();
        state.check = Some(check_script_local(&state.editor.clone()));
        state.notice =
            "Demo scripts shown while not connected. Connect a ManageSieve server to list, edit and activate real scripts; the password is session-only and never stored."
                .into();
        state
    }

    pub fn selected_name(&self) -> Option<&str> {
        self.inventory
            .scripts
            .get(self.selected)
            .map(|s| s.name.as_str())
    }

    pub fn select(&mut self, index: usize, fetched_body: Option<String>) {
        if index >= self.inventory.scripts.len() {
            return;
        }
        self.selected = index;
        self.confirm_delete = false;
        self.editor_name = self.inventory.scripts[index].name.clone();
        if let Some(body) = fetched_body {
            self.editor = body;
            self.dirty = false;
            self.check = Some(check_script_local(&self.editor.clone()));
        }
    }

    pub fn edit(&mut self, text: String) {
        self.editor = text;
        self.dirty = true;
        self.check = None;
    }

    pub fn run_check(&mut self) -> &ScriptCheck {
        self.check = Some(check_script_local(&self.editor.clone()));
        self.check.as_ref().unwrap()
    }

    /// Two-click delete: first call arms, second returns the
    /// planned DELETESCRIPT command (or the refusal). The
    /// inventory is not mutated locally; a fresh LISTSCRIPTS
    /// after the server answers is the source of truth.
    pub fn delete_selected(&mut self) -> Result<Option<String>, String> {
        let Some(name) = self.selected_name().map(str::to_string) else {
            return Err("no script selected".into());
        };
        if !self.confirm_delete {
            self.confirm_delete = true;
            self.notice = format!(
                "Delete server script {name:?}? Click Delete again to confirm. This is planned only until a session sends it."
            );
            return Ok(None);
        }
        self.confirm_delete = false;
        let command = self.inventory.plan_delete(&name)?;
        self.notice = format!("Planned: DELETESCRIPT {name:?} (sent only over a live session)");
        Ok(Some(command))
    }

    pub fn activate_selected(&mut self) -> Result<String, String> {
        let Some(name) = self.selected_name().map(str::to_string) else {
            return Err("no script selected".into());
        };
        let command = self.inventory.plan_set_active(&name)?;
        self.notice = format!("Planned: SETACTIVE {name:?} (sent only over a live session)");
        Ok(command)
    }

    pub fn deactivate_all(&mut self) -> Result<String, String> {
        let command = self.inventory.plan_set_active("")?;
        self.notice = "Planned: SETACTIVE \"\" deactivates all scripts (live session only)".into();
        Ok(command)
    }

    pub fn upload_editor(&mut self) -> Result<String, String> {
        let name = if self.editor_name.trim().is_empty() {
            self.selected_name().unwrap_or_default().to_string()
        } else {
            self.editor_name.trim().to_string()
        };
        let command = self.inventory.plan_put(&name, &self.editor.clone())?;
        self.notice = format!(
            "Planned: PUTSCRIPT {name:?} ({} bytes, live session only; HAVESPACE checked first when connected)",
            self.editor.len()
        );
        Ok(command)
    }
}

impl Default for ServerScriptsState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sieve::parse_managesieve_capabilities;

    fn caps(text: &str) -> ManageSieveCaps {
        parse_managesieve_capabilities(text)
    }

    #[test]
    fn capabilities_include_maxredirects_and_language() {
        let c = caps(
            "\"IMPLEMENTATION\" \"Cyrus timsieved v3\"\r\n\"SASL\" \"PLAIN LOGIN\"\r\n\"SIEVE\" \"fileinto reject\"\r\n\"STARTTLS\"\r\n\"MAXREDIRECTS\" \"5\"\r\n\"NOTIFY\" \"mailto\"\r\n\"LANGUAGE\" \"en de\"\r\n\"OWNER\" \"user@example.com\"\r\n\"VERSION\" \"1.0\"\r\nOK\r\n",
        );
        assert_eq!(c.max_redirects, Some(5));
        assert_eq!(c.language, vec!["en", "de"]);
        assert_eq!(c.owner.as_deref(), Some("user@example.com"));
        assert!(c.starttls);
    }

    #[test]
    fn auth_plan_refuses_remote_plaintext_and_upgrades_starttls() {
        let c = caps("\"SASL\" \"PLAIN LOGIN\"\r\n\"STARTTLS\"\r\nOK\r\n");
        assert!(plan_managesieve_auth(&c, ChannelSecurity::PlainRemote).is_err());
        let plan = plan_managesieve_auth(&c, ChannelSecurity::StartTlsAvailable).unwrap();
        assert_eq!(plan.mechanism, "PLAIN");
        assert_eq!(plan.steps[0], AuthStep::StartTls);
        let tls = plan_managesieve_auth(&c, ChannelSecurity::Tls).unwrap();
        assert_eq!(tls.steps[0], AuthStep::AuthenticatePlain);
        let login_only = caps("\"SASL\" \"LOGIN\"\r\nOK\r\n");
        let plan = plan_managesieve_auth(&login_only, ChannelSecurity::PlainLoopback).unwrap();
        assert_eq!(plan.mechanism, "LOGIN");
        let none = caps("\"SASL\" \"CRAM-MD5\"\r\nOK\r\n");
        assert!(plan_managesieve_auth(&none, ChannelSecurity::Tls).is_err());
    }

    #[test]
    fn login_challenge_classification() {
        let user = format!("\"{}\"", base64_encode(b"Username:"));
        let pass = format!("\"{}\"", base64_encode(b"Password:"));
        assert_eq!(login_challenge_is_username(&user), Some(true));
        assert_eq!(login_challenge_is_username(&pass), Some(false));
        assert_eq!(login_challenge_is_username("\"!!!\""), None);
    }

    #[test]
    fn havespace_and_literal_parsing() {
        assert_eq!(
            managesieve_havespace_command("main", 123).unwrap(),
            "HAVESPACE \"main\" 123\r\n"
        );
        assert!(managesieve_havespace_command("bad/name", 1).is_err());
        let sync = parse_literal_header("{42}").unwrap();
        assert_eq!(sync.bytes, 42);
        assert!(sync.synchronizing);
        let nonsync = parse_literal_header("PUTSCRIPT \"main\" {6+}").unwrap();
        assert!(!nonsync.synchronizing);
        assert!(parse_literal_header("OK done").is_none());
        let (content, rest) = extract_literal(&nonsync, b"keep;\nOK\r\n").unwrap();
        assert_eq!(content, b"keep;\n");
        assert_eq!(rest, b"OK\r\n");
        assert!(extract_literal(&sync, b"short").is_err());
    }

    #[test]
    fn error_taxonomy_maps_codes() {
        let resp = |line: &str| crate::sieve::parse_managesieve_response(line).unwrap();
        assert_eq!(
            classify_managesieve_response(&resp("NO (QUOTA/MAXSIZE) too big")),
            ManageSieveErrorKind::Quota
        );
        assert_eq!(
            classify_managesieve_response(&resp("NO (ACTIVE) cannot delete")),
            ManageSieveErrorKind::ActiveScript
        );
        assert_eq!(
            classify_managesieve_response(&resp("NO (TRYLATER) busy")),
            ManageSieveErrorKind::TryLater
        );
        assert!(ManageSieveErrorKind::TryLater.retryable());
        assert_eq!(
            classify_managesieve_response(&resp("BYE closing")),
            ManageSieveErrorKind::Bye
        );
        assert_eq!(
            classify_managesieve_response(&resp("NO nope")),
            ManageSieveErrorKind::Unknown
        );
    }

    #[test]
    fn inventory_tracks_active_and_refuses_active_delete() {
        let inv = ScriptInventory::from_listscripts(vec![
            ManageSieveScriptInfo {
                name: "a".into(),
                active: true,
            },
            ManageSieveScriptInfo {
                name: "b".into(),
                active: true,
            },
        ]);
        assert_eq!(inv.active_name(), Some("a"));
        assert!(inv.plan_delete("a").is_err());
        assert!(inv.plan_delete("b").is_ok());
        assert!(inv.plan_set_active("missing").is_err());
        assert_eq!(inv.plan_set_active("").unwrap(), "SETACTIVE \"\"\r\n");
        assert!(inv.plan_rename("b", "a").is_err());
    }

    #[test]
    fn dialog_state_two_click_delete_and_check() {
        let mut state = ServerScriptsState::demo();
        assert!(matches!(
            state.connection,
            ServerScriptsConnection::NotConnected
        ));
        assert!(state.run_check().ok());
        state.select(1, Some("keep;\n".into()));
        assert_eq!(state.delete_selected().unwrap(), None);
        let command = state.delete_selected().unwrap().unwrap();
        assert!(command.starts_with("DELETESCRIPT \"vacation-2026\""));
        // Active script delete is refused even after arming.
        state.select(0, None);
        assert_eq!(state.delete_selected().unwrap(), None);
        assert!(state.delete_selected().is_err());
        let bad = check_script_local("if header :contains \"x\" {");
        assert!(!bad.ok());
    }
}
