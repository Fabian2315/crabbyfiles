//! Settings complete-OS depth: Remote — remote desktop and
//! remote assistance model.
//!
//! The classic Remote tab (System Properties, `sysdm.cpl`)
//! toggles Remote Assistance invitations and Remote Desktop
//! connections, names who may connect, and sets session limits.
//! This module is the pure model an editor page drives: the
//! desktop/assistance settings, their validation, an exposure
//! summary, and bounded text serialization. It performs no I/O
//! and never probes the network or opens a listener — applying
//! these settings (firewall, service, accounts) is the settings
//! backend's job, and nothing here claims a connection is live.
//! Defaults are the safe ones: both features off, network-level
//! authentication required, and no user allowed until named.

pub const MAX_ALLOWED_USERS: usize = 64;
pub const MAX_USER_LEN: usize = 64;
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
pub const DEFAULT_PORT: u16 = 3389;
/// Longest session/idle limit the model accepts: one week.
pub const MAX_LIMIT_MINS: u32 = 7 * 24 * 60;
pub const MIN_INVITATION_EXPIRY_HOURS: u32 = 1;
pub const MAX_INVITATION_EXPIRY_HOURS: u32 = 72;

/// What the combined settings expose, derived — never stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteExposure {
    None,
    AssistanceOnly,
    DesktopOnly,
    DesktopAndAssistance,
}

impl RemoteExposure {
    pub fn slug(self) -> &'static str {
        match self {
            RemoteExposure::None => "none",
            RemoteExposure::AssistanceOnly => "assistance-only",
            RemoteExposure::DesktopOnly => "desktop-only",
            RemoteExposure::DesktopAndAssistance => "desktop-and-assistance",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            RemoteExposure::None => "No remote access",
            RemoteExposure::AssistanceOnly => "Remote Assistance only",
            RemoteExposure::DesktopOnly => "Remote Desktop only",
            RemoteExposure::DesktopAndAssistance => "Remote Desktop and Assistance",
        }
    }
    pub fn from_slug(s: &str) -> Option<RemoteExposure> {
        match s {
            "none" => Some(RemoteExposure::None),
            "assistance-only" => Some(RemoteExposure::AssistanceOnly),
            "desktop-only" => Some(RemoteExposure::DesktopOnly),
            "desktop-and-assistance" => Some(RemoteExposure::DesktopAndAssistance),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemoteError {
    InvalidPort(u16),
    InvalidUser(String),
    DuplicateUser(String),
    TooManyUsers,
    DesktopWithoutUsers,
    InvalidLimit { field: &'static str, mins: u32 },
    IdleExceedsSession { idle: u32, session: u32 },
    InvalidExpiryHours(u32),
    AssistanceWithoutPassword,
    TextTooLong(usize),
    DuplicateKey(String),
}

impl std::fmt::Display for RemoteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RemoteError::InvalidPort(p) => write!(f, "invalid remote desktop port: {p}"),
            RemoteError::InvalidUser(u) => write!(f, "invalid allowed user: {u:?}"),
            RemoteError::DuplicateUser(u) => write!(f, "user {u} is already allowed"),
            RemoteError::TooManyUsers => {
                write!(f, "at most {MAX_ALLOWED_USERS} users may be allowed")
            }
            RemoteError::DesktopWithoutUsers => {
                write!(f, "remote desktop needs at least one allowed user")
            }
            RemoteError::InvalidLimit { field, mins } => {
                write!(f, "invalid {field} limit: {mins} minutes")
            }
            RemoteError::IdleExceedsSession { idle, session } => write!(
                f,
                "idle disconnect ({idle} min) exceeds the session limit ({session} min)"
            ),
            RemoteError::InvalidExpiryHours(h) => write!(
                f,
                "invitation expiry must be {MIN_INVITATION_EXPIRY_HOURS}..={MAX_INVITATION_EXPIRY_HOURS} hours, not {h}"
            ),
            RemoteError::AssistanceWithoutPassword => {
                write!(f, "remote assistance invitations must require a password")
            }
            RemoteError::TextTooLong(n) => {
                write!(f, "text is {n} bytes (max {MAX_TEXT_BYTES})")
            }
            RemoteError::DuplicateKey(k) => {
                write!(f, "duplicate remote settings key: {k}")
            }
        }
    }
}
impl std::error::Error for RemoteError {}

fn valid_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= MAX_USER_LEN
        && user
            .chars()
            .all(|c| !c.is_control() && c != '=' && c != ':')
        && !user.starts_with(' ')
        && !user.ends_with(' ')
}

fn valid_limit(field: &'static str, mins: Option<u32>) -> Result<(), RemoteError> {
    match mins {
        Some(m) if m == 0 || m > MAX_LIMIT_MINS => {
            Err(RemoteError::InvalidLimit { field, mins: m })
        }
        _ => Ok(()),
    }
}

/// Remote Desktop half of the Remote tab.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteDesktopSettings {
    pub enabled: bool,
    /// Require Network Level Authentication before a session
    /// is created. On by default; turning it off is a warning,
    /// not a validation error, matching the classic applet.
    pub require_network_level_auth: bool,
    pub port: u16,
    /// Accounts allowed to connect. Empty while disabled is
    /// fine; empty while enabled is refused by validation.
    pub allowed_users: Vec<String>,
    pub clipboard_redirection: bool,
    pub drive_redirection: bool,
    /// Hard cap on one session, `None` for no cap.
    pub session_time_limit_mins: Option<u32>,
    /// Disconnect after this much inactivity, `None` for never.
    pub idle_disconnect_mins: Option<u32>,
}

impl Default for RemoteDesktopSettings {
    fn default() -> Self {
        RemoteDesktopSettings {
            enabled: false,
            require_network_level_auth: true,
            port: DEFAULT_PORT,
            allowed_users: Vec::new(),
            clipboard_redirection: false,
            drive_redirection: false,
            session_time_limit_mins: None,
            idle_disconnect_mins: Some(30),
        }
    }
}

impl RemoteDesktopSettings {
    pub fn add_allowed_user(&mut self, user: &str) -> Result<(), RemoteError> {
        if !valid_user(user) {
            return Err(RemoteError::InvalidUser(user.into()));
        }
        if self
            .allowed_users
            .iter()
            .any(|u| u.eq_ignore_ascii_case(user))
        {
            return Err(RemoteError::DuplicateUser(user.into()));
        }
        if self.allowed_users.len() >= MAX_ALLOWED_USERS {
            return Err(RemoteError::TooManyUsers);
        }
        self.allowed_users.push(user.to_string());
        self.allowed_users.sort();
        Ok(())
    }

    pub fn remove_allowed_user(&mut self, user: &str) -> Result<(), RemoteError> {
        // Removing the last user while enabled would break
        // validate()'s invariant and leave a false-ready
        // exposure (proof18): refuse, state unchanged.
        // Forged duplicates too (proof20): refuse whenever
        // removal would leave an enabled desktop userless.
        if self.enabled
            && self
                .allowed_users
                .iter()
                .any(|u| u.eq_ignore_ascii_case(user))
            && self
                .allowed_users
                .iter()
                .all(|u| u.eq_ignore_ascii_case(user))
        {
            return Err(RemoteError::DesktopWithoutUsers);
        }
        let before = self.allowed_users.len();
        self.allowed_users.retain(|u| !u.eq_ignore_ascii_case(user));
        if self.allowed_users.len() == before {
            return Err(RemoteError::InvalidUser(user.into()));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), RemoteError> {
        // `port` is a u16, so the 1..=65535 range is `!= 0`.
        if self.port == 0 {
            return Err(RemoteError::InvalidPort(self.port));
        }
        if self.allowed_users.len() > MAX_ALLOWED_USERS {
            return Err(RemoteError::TooManyUsers);
        }
        for (i, user) in self.allowed_users.iter().enumerate() {
            if !valid_user(user) {
                return Err(RemoteError::InvalidUser(user.clone()));
            }
            if self.allowed_users[..i]
                .iter()
                .any(|u| u.eq_ignore_ascii_case(user))
            {
                return Err(RemoteError::DuplicateUser(user.clone()));
            }
        }
        valid_limit("session", self.session_time_limit_mins)?;
        valid_limit("idle disconnect", self.idle_disconnect_mins)?;
        if let (Some(idle), Some(session)) =
            (self.idle_disconnect_mins, self.session_time_limit_mins)
        {
            if idle > session {
                return Err(RemoteError::IdleExceedsSession { idle, session });
            }
        }
        if self.enabled && self.allowed_users.is_empty() {
            return Err(RemoteError::DesktopWithoutUsers);
        }
        Ok(())
    }
}

/// Remote Assistance half of the Remote tab: one-off,
/// invitation-based help sessions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteAssistance {
    pub enabled: bool,
    /// How long an invitation stays usable, 1..=72 hours.
    pub invitation_expiry_hours: u32,
    pub require_password: bool,
}

impl Default for RemoteAssistance {
    fn default() -> Self {
        RemoteAssistance {
            enabled: false,
            invitation_expiry_hours: 6,
            require_password: true,
        }
    }
}

impl RemoteAssistance {
    pub fn validate(&self) -> Result<(), RemoteError> {
        if !(MIN_INVITATION_EXPIRY_HOURS..=MAX_INVITATION_EXPIRY_HOURS)
            .contains(&self.invitation_expiry_hours)
        {
            return Err(RemoteError::InvalidExpiryHours(
                self.invitation_expiry_hours,
            ));
        }
        if self.enabled && !self.require_password {
            return Err(RemoteError::AssistanceWithoutPassword);
        }
        Ok(())
    }
}

/// Page preferences rendered as the Remote rows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RemoteSettings {
    pub desktop: RemoteDesktopSettings,
    pub assistance: RemoteAssistance,
}

impl RemoteSettings {
    pub fn validate(&self) -> Result<(), RemoteError> {
        self.desktop.validate()?;
        self.assistance.validate()
    }

    pub fn exposure(&self) -> RemoteExposure {
        // Only a valid enabled half exposes (proof24): an
        // invalid configuration will not be applied, so it
        // must not report exposure either.
        let desktop = self.desktop.enabled && self.desktop.validate().is_ok();
        let assistance = self.assistance.enabled && self.assistance.validate().is_ok();
        match (desktop, assistance) {
            (false, false) => RemoteExposure::None,
            (false, true) => RemoteExposure::AssistanceOnly,
            (true, false) => RemoteExposure::DesktopOnly,
            (true, true) => RemoteExposure::DesktopAndAssistance,
        }
    }

    /// Non-fatal concerns worth surfacing next to the rows.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        // Invalid forged state never reports clean
        // (proof22).
        if self.validate().is_err() {
            out.push("Remote settings are invalid and will not be applied".into());
        }
        if self.desktop.enabled && !self.desktop.require_network_level_auth {
            out.push(
                "Network Level Authentication is off; anyone who can reach the port \
                 gets a sign-in screen"
                    .into(),
            );
        }
        if self.desktop.enabled && self.desktop.drive_redirection {
            out.push("Drive redirection lets a remote session read local drives".into());
        }
        if self.desktop.enabled && self.desktop.idle_disconnect_mins.is_none() {
            out.push("Idle sessions are never disconnected".into());
        }
        out
    }

    pub fn to_text(&self) -> String {
        let d = &self.desktop;
        let mut lines = vec![
            format!("remote.desktop.enabled={}", d.enabled),
            format!(
                "remote.desktop.require_network_level_auth={}",
                d.require_network_level_auth
            ),
            format!("remote.desktop.port={}", d.port),
            format!(
                "remote.desktop.clipboard_redirection={}",
                d.clipboard_redirection
            ),
            format!("remote.desktop.drive_redirection={}", d.drive_redirection),
            format!(
                "remote.desktop.session_time_limit_mins={}",
                opt_mins(d.session_time_limit_mins)
            ),
            format!(
                "remote.desktop.idle_disconnect_mins={}",
                opt_mins(d.idle_disconnect_mins)
            ),
        ];
        for user in &d.allowed_users {
            lines.push(format!("remote.desktop.allowed_user={}", esc(user)));
        }
        lines.push(format!(
            "remote.assistance.enabled={}",
            self.assistance.enabled
        ));
        lines.push(format!(
            "remote.assistance.invitation_expiry_hours={}",
            self.assistance.invitation_expiry_hours
        ));
        lines.push(format!(
            "remote.assistance.require_password={}",
            self.assistance.require_password
        ));
        bounded(lines)
    }

    pub fn from_text(text: &str) -> Result<(RemoteSettings, usize), RemoteError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(RemoteError::TextTooLong(text.len()));
        }
        let mut s = RemoteSettings::default();
        let mut skipped = 0usize;
        // Scalar keys are single-assignment: an appended
        // duplicate must not flip enabled/NLA/password
        // posture last-wins. allowed_user stays repeatable.
        let mut seen_scalars: Vec<&str> = Vec::new();
        for line in text.lines() {
            if let Some((key, _)) = line.trim().split_once('=') {
                if key != "remote.desktop.allowed_user"
                    && key.starts_with("remote.")
                    && seen_scalars.contains(&key)
                {
                    return Err(RemoteError::DuplicateKey(key.to_string()));
                }
                if key != "remote.desktop.allowed_user" {
                    seen_scalars.push(key);
                }
            }
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let ok = (|| {
                let (key, value) = line.split_once('=')?;
                match key {
                    "remote.desktop.enabled" => s.desktop.enabled = parse_bool(value)?,
                    "remote.desktop.require_network_level_auth" => {
                        s.desktop.require_network_level_auth = parse_bool(value)?
                    }
                    "remote.desktop.port" => s.desktop.port = value.parse().ok()?,
                    "remote.desktop.clipboard_redirection" => {
                        s.desktop.clipboard_redirection = parse_bool(value)?
                    }
                    "remote.desktop.drive_redirection" => {
                        s.desktop.drive_redirection = parse_bool(value)?
                    }
                    "remote.desktop.session_time_limit_mins" => {
                        s.desktop.session_time_limit_mins = parse_opt_mins(value)?
                    }
                    "remote.desktop.idle_disconnect_mins" => {
                        s.desktop.idle_disconnect_mins = parse_opt_mins(value)?
                    }
                    "remote.desktop.allowed_user" => {
                        s.desktop.add_allowed_user(&unesc(value)).ok()?
                    }
                    "remote.assistance.enabled" => s.assistance.enabled = parse_bool(value)?,
                    "remote.assistance.invitation_expiry_hours" => {
                        s.assistance.invitation_expiry_hours = value.parse().ok()?
                    }
                    "remote.assistance.require_password" => {
                        s.assistance.require_password = parse_bool(value)?
                    }
                    _ => return None,
                }
                Some(())
            })();
            if ok.is_none() {
                skipped += 1;
            }
        }
        s.validate()?;
        Ok((s, skipped))
    }
}

fn opt_mins(mins: Option<u32>) -> String {
    match mins {
        Some(m) => m.to_string(),
        None => "none".into(),
    }
}

fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn parse_opt_mins(s: &str) -> Option<Option<u32>> {
    if s == "none" {
        Some(None)
    } else {
        s.parse().ok().map(Some)
    }
}

/// Join lines without exceeding `MAX_TEXT_BYTES`; whole lines
/// are dropped rather than cut mid-line.
fn bounded(lines: Vec<String>) -> String {
    let mut out = String::new();
    for line in lines {
        let extra = if out.is_empty() {
            line.len()
        } else {
            line.len() + 1
        };
        if out.len() + extra > MAX_TEXT_BYTES {
            break;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&line);
    }
    out
}

fn esc(s: &str) -> String {
    s.replace('%', "%25")
        .replace(':', "%3A")
        .replace('=', "%3D")
        .replace('\n', "%0A")
}

fn unesc(s: &str) -> String {
    s.replace("%0A", "\n")
        .replace("%3D", "=")
        .replace("%3A", ":")
        .replace("%25", "%")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_safe_and_valid() {
        let s = RemoteSettings::default();
        assert!(!s.desktop.enabled);
        assert!(s.desktop.require_network_level_auth);
        assert_eq!(s.desktop.port, DEFAULT_PORT);
        assert!(s.desktop.allowed_users.is_empty());
        assert!(!s.assistance.enabled);
        assert!(s.assistance.require_password);
        assert_eq!(s.exposure(), RemoteExposure::None);
        assert!(s.validate().is_ok());
        assert!(s.warnings().is_empty());
    }

    #[test]
    fn validation_refusals() {
        let mut s = RemoteSettings::default();
        s.desktop.enabled = true;
        assert_eq!(s.validate(), Err(RemoteError::DesktopWithoutUsers));
        s.desktop.add_allowed_user("roshan").unwrap();
        assert!(s.validate().is_ok());
        assert!(matches!(
            s.desktop.add_allowed_user("roshan"),
            Err(RemoteError::DuplicateUser(_))
        ));
        assert!(s.desktop.add_allowed_user("bad:name").is_err());
        s.desktop.port = 0;
        assert_eq!(s.validate(), Err(RemoteError::InvalidPort(0)));
        s.desktop.port = DEFAULT_PORT;
        s.desktop.session_time_limit_mins = Some(60);
        s.desktop.idle_disconnect_mins = Some(90);
        assert!(matches!(
            s.validate(),
            Err(RemoteError::IdleExceedsSession { .. })
        ));
        s.desktop.idle_disconnect_mins = Some(30);
        s.assistance.enabled = true;
        s.assistance.require_password = false;
        assert_eq!(s.validate(), Err(RemoteError::AssistanceWithoutPassword));
        s.assistance.require_password = true;
        s.assistance.invitation_expiry_hours = MAX_INVITATION_EXPIRY_HOURS + 1;
        assert!(matches!(
            s.validate(),
            Err(RemoteError::InvalidExpiryHours(_))
        ));
    }

    #[test]
    fn text_round_trip_exposure_and_bounds() {
        let mut s = RemoteSettings::default();
        s.desktop.add_allowed_user("roshan").unwrap();
        s.desktop.add_allowed_user("guest helper").unwrap();
        s.desktop.enabled = true;
        s.desktop.clipboard_redirection = true;
        s.desktop.session_time_limit_mins = Some(480);
        s.assistance.enabled = true;
        assert_eq!(s.exposure(), RemoteExposure::DesktopAndAssistance);
        assert_eq!(
            RemoteExposure::from_slug(s.exposure().slug()),
            Some(s.exposure())
        );
        let (parsed, skipped) = RemoteSettings::from_text(&s.to_text()).unwrap();
        assert_eq!(parsed, s);
        assert_eq!(skipped, 0);
        let (_, skipped) = RemoteSettings::from_text("remote.desktop.port=3390\ngarbage").unwrap();
        assert_eq!(skipped, 1);
        assert!(RemoteSettings::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
        assert!(s.to_text().len() <= MAX_TEXT_BYTES);
    }
}

// ------------------------------------------------------------ native rows

impl RemoteSettings {
    /// Native Settings rows. Scalar ids match the serialized
    /// text keys. Remote desktop is off by default and enabling
    /// it with no allowed users is refused by validation — the
    /// rows say so instead of implying a live server.
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_info, row_toggle};
        let d = &self.desktop;
        let a = &self.assistance;
        vec![
            row_toggle(
                "remote.desktop.enabled",
                "Remote desktop",
                "Allow remote connections to this device; off by default, stored preference until a backend serves it",
                d.enabled,
            ),
            row_toggle(
                "remote.desktop.require_network_level_auth",
                "Network Level Authentication",
                "Require authentication before a session is created; turning this off is not recommended",
                d.require_network_level_auth,
            ),
            row_info(
                "remote.desktop.port",
                "Port",
                "Port the remote desktop backend would listen on",
                d.port.to_string(),
            ),
            row_info(
                "remote.desktop.allowed_users",
                "Allowed users",
                "Accounts allowed to connect; enabling remote desktop with none is refused",
                format!("{} accounts", d.allowed_users.len()),
            ),
            row_toggle(
                "remote.desktop.clipboard_redirection",
                "Clipboard redirection",
                "Share the clipboard with the remote session; stored preference",
                d.clipboard_redirection,
            ),
            row_toggle(
                "remote.desktop.drive_redirection",
                "Drive redirection",
                "Share local drives with the remote session; stored preference",
                d.drive_redirection,
            ),
            row_info(
                "remote.desktop.session_time_limit_mins",
                "Session time limit",
                "Hard cap on one session",
                d.session_time_limit_mins
                    .map(|m| format!("{m} minutes"))
                    .unwrap_or_else(|| "No cap".into()),
            ),
            row_info(
                "remote.desktop.idle_disconnect_mins",
                "Idle disconnect",
                "Disconnect after this much inactivity",
                d.idle_disconnect_mins
                    .map(|m| format!("{m} minutes"))
                    .unwrap_or_else(|| "Never".into()),
            ),
            row_toggle(
                "remote.assistance.enabled",
                "Remote assistance",
                "Allow invitation-based assistance sessions; stored preference",
                a.enabled,
            ),
            row_toggle(
                "remote.assistance.require_password",
                "Assistance password",
                "Require a password on assistance invitations",
                a.require_password,
            ),
            row_info(
                "remote.assistance.invitation_expiry_hours",
                "Invitation expiry",
                "How long an assistance invitation stays usable",
                format!("{} hours", a.invitation_expiry_hours),
            ),
        ]
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_keep_text_keys_and_default_off() {
        let rows = RemoteSettings::default().rows();
        for id in [
            "remote.desktop.enabled",
            "remote.desktop.require_network_level_auth",
            "remote.assistance.enabled",
        ] {
            assert!(rows.iter().any(|r| r.id == id), "missing {id}");
        }
        let enabled = rows
            .iter()
            .find(|r| r.id == "remote.desktop.enabled")
            .unwrap();
        assert!(matches!(
            enabled.kind,
            crate::settings::RowKind::Toggle { on: false, .. }
        ));
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_duplicate_security_keys_refused() {
        let text = "remote.desktop.enabled=false\nremote.desktop.enabled=true\nremote.desktop.require_network_level_auth=true\nremote.desktop.require_network_level_auth=false\nremote.desktop.allowed_user=mallory\n";
        assert!(
            RemoteSettings::from_text(text).is_err(),
            "appended duplicates flipped remote security posture"
        );
        let text2 = "remote.assistance.enabled=false\nremote.assistance.enabled=true\n";
        assert!(RemoteSettings::from_text(text2).is_err());
        // Repeatable allowed_user still works.
        let ok = "remote.desktop.allowed_user=alice\nremote.desktop.allowed_user=bob\n";
        assert!(RemoteSettings::from_text(ok).is_ok());
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_remove_last_user_while_enabled_refused() {
        let mut s = RemoteDesktopSettings::default();
        s.add_allowed_user("alice").unwrap();
        s.enabled = true;
        assert!(s.remove_allowed_user("alice").is_err());
        assert_eq!(s.allowed_users, vec!["alice".to_string()]);
        assert!(s.validate().is_ok());
        // Disabled: removal is fine.
        s.enabled = false;
        assert!(s.remove_allowed_user("alice").is_ok());
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_remote_duplicate_users_cannot_empty_enabled_desktop() {
        let mut s = RemoteDesktopSettings::default();
        s.enabled = true;
        s.allowed_users = vec!["alice".into(), "alice".into()];
        assert!(
            s.remove_allowed_user("alice").is_err(),
            "enabled desktop emptied"
        );
        assert_eq!(s.allowed_users.len(), 2, "state mutated on refusal");
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_invalid_remote_state_warns_not_clean() {
        let mut s = RemoteSettings::default();
        s.desktop.enabled = true;
        s.desktop.port = 0;
        s.assistance.enabled = true;
        s.assistance.require_password = false;
        assert!(s.validate().is_err());
        assert!(
            !s.warnings().is_empty(),
            "invalid state reported no concerns"
        );
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_exposure_invalid_and_case_variant_users() {
        let mut s = RemoteSettings::default();
        s.desktop.enabled = true;
        s.desktop.port = 0;
        s.assistance.enabled = true;
        s.assistance.require_password = false;
        assert_eq!(
            s.exposure(),
            RemoteExposure::None,
            "invalid remote claimed exposure"
        );
        let mut d = RemoteDesktopSettings::default();
        d.add_allowed_user("Alice").unwrap();
        assert!(
            d.add_allowed_user("alice").is_err(),
            "case-variant duplicate user"
        );
        d.remove_allowed_user("ALICE").unwrap();
        assert!(
            d.allowed_users.is_empty(),
            "case-variant removal left user allowed"
        );
    }
}
