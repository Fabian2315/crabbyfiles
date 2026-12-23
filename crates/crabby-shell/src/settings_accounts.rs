//! Crabby Settings > Accounts: pure model, no rendering, no new deps.
//!
//! Sections: Your info, Sign-in options, Family & other users,
//! Sync, Email & accounts, and Agent access (actions, permissions,
//! audit). The shell renders [`rows`] generically and routes
//! interactions through [`apply`], like `settings.rs` does.
//!
//! Honesty rules (same as `settings.rs`):
//! - Real readouts say where they came from: the current user and
//!   other human accounts are read from `/etc/passwd`, administrator
//!   membership from `/etc/group`, and the effective uid from
//!   `/proc/self/status`. All read-only.
//! - `/etc/shadow` is never read, and this module has no field that
//!   could hold a password, PIN, token, or biometric template.
//!   The backend executor at the bottom runs `passwd` in a
//!   terminal, fprintd enrollment, Howdy face enrollment, and
//!   profile-picture copy; PIN, account creation/removal, cloud
//!   sync, and email sign-in still refuse explicitly.
//! - Preferences that are only stored (auto-login, require sign-in
//!   on wake) say "stored" until a display manager / logind backend
//!   applies them.
//!
//! Persistence is a plain `key=value` text form ([`AccountsSettings::
//! to_text`] / [`AccountsSettings::parse`]) so this file stays
//! self-contained pure std; the shell may map it onto the foundation
//! Config TOML subset when wiring it in. Unknown keys are ignored
//! and credential-shaped keys (`password`, `token`, ...) are
//! deliberately dropped, never stored.

use std::collections::BTreeSet;
use std::fmt;

// ---------- sections ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Section {
    YourInfo,
    SignInOptions,
    FamilyOtherUsers,
    Sync,
    EmailAccounts,
    AgentAccess,
}

impl Section {
    pub const ALL: [Section; 6] = [
        Section::YourInfo,
        Section::SignInOptions,
        Section::FamilyOtherUsers,
        Section::Sync,
        Section::EmailAccounts,
        Section::AgentAccess,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Section::YourInfo => "Your info",
            Section::SignInOptions => "Sign-in options",
            Section::FamilyOtherUsers => "Family & other users",
            Section::Sync => "Sync",
            Section::EmailAccounts => "Email & accounts",
            Section::AgentAccess => "Agent access",
        }
    }
    pub fn from_name(name: &str) -> Option<Section> {
        Section::ALL
            .iter()
            .copied()
            .find(|s| s.label().eq_ignore_ascii_case(name.trim()))
    }
}

// ---------- validation plumbing ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Severity {
    /// Config must not be applied as-is.
    Error,
    /// Config applies, but part of it is inert or risky.
    Warning,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationIssue {
    pub severity: Severity,
    /// Dotted field path, e.g. `agent.audit.enabled`.
    pub field: &'static str,
    pub message: String,
}

impl ValidationIssue {
    fn error(field: &'static str, message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Error,
            field,
            message: message.into(),
        }
    }
    fn warning(field: &'static str, message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Warning,
            field,
            message: message.into(),
        }
    }
}

/// True when no issue is an [`Severity::Error`] (warnings may remain).
pub fn is_valid(issues: &[ValidationIssue]) -> bool {
    !issues.iter().any(|i| i.severity == Severity::Error)
}

/// An action Crabby honestly cannot perform yet. Returned instead of
/// faking success; `guidance` tells the user the real route today.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StubError {
    pub action: &'static str,
    pub guidance: String,
}

impl fmt::Display for StubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} is not available in Crabby yet. {}",
            self.action, self.guidance
        )
    }
}
impl std::error::Error for StubError {}

fn stub(action: &'static str, guidance: &str) -> StubError {
    StubError {
        action,
        guidance: guidance.to_string(),
    }
}

/// Strip control characters and cap length, for any string that came
/// from a system file or free-text field before it is rendered/logged.
fn sanitize(s: &str, max_chars: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

// ---------- /etc/passwd + /etc/group readout (read-only, safe) ----------

/// One `/etc/passwd` line. Note what is absent: the password field
/// (field 2, normally `x`) is parsed past and never stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswdEntry {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    /// GECOS field, first comma-separated part (full name), sanitized.
    pub full_name: String,
    pub home: String,
    pub shell: String,
}

impl PasswdEntry {
    /// Human login account: regular uid range and a real shell.
    /// Mirrors the filter in `settings.rs::parse_passwd`.
    pub fn is_human(&self) -> bool {
        (1000..60000).contains(&self.uid)
            && !self.shell.ends_with("nologin")
            && !self.shell.ends_with("/false")
            && !self.shell.is_empty()
    }
}

/// Parse `/etc/passwd` text. Malformed lines are skipped, never a
/// panic; at most 4096 entries are kept so a hostile/huge file
/// cannot balloon memory. Sorted by uid, duplicate names keep first.
pub fn parse_passwd(text: &str) -> Vec<PasswdEntry> {
    fn canonical_id(v: &str) -> Option<u32> {
        if v.is_empty()
            || v.len() > 10
            || !v.bytes().all(|b| b.is_ascii_digit())
            || (v.len() > 1 && v.starts_with('0'))
        {
            return None;
        }
        v.parse().ok()
    }
    let mut out: Vec<PasswdEntry> = Vec::new();
    for line in text.lines() {
        if out.len() >= 4096 {
            break;
        }
        // Exactly seven fields, canonical ids, no trimming:
        // an extra colon or a padded/signed spelling is a
        // different (malformed) row, and an over-long shell
        // must not truncate into a human shell.
        let f: Vec<&str> = line.split(':').collect();
        if f.len() != 7 {
            continue;
        }
        let (Some(uid), Some(gid)) = (canonical_id(f[2]), canonical_id(f[3])) else {
            continue;
        };
        let name = f[0];
        if name.is_empty()
            || name.len() > 64
            || name.chars().any(|c| c.is_control() || c.is_whitespace())
            || f[5].len() > 512
            || f[6].len() > 256
            || f[5].chars().any(|c| c.is_control())
            || f[6].chars().any(|c| c.is_control() || c.is_whitespace())
            || out.iter().any(|e| e.name == name)
        {
            continue;
        }
        out.push(PasswdEntry {
            name: name.to_string(),
            uid,
            gid,
            full_name: sanitize(f[4].split(',').next().unwrap_or(""), 128),
            home: f[5].to_string(),
            shell: f[6].to_string(),
        });
    }
    out.sort_by_key(|e| e.uid);
    out
}

/// Members of the administrator groups (`sudo`, `wheel`, `admin`)
/// from `/etc/group` text: `name:passwd:gid:member,member`.
pub fn parse_admin_members(group_text: &str) -> BTreeSet<String> {
    // Exact rows only, and a duplicated admin group is
    // ambiguous: its members are not unioned (fail closed).
    let mut by_group: Vec<(&str, Vec<String>)> = Vec::new();
    let mut poisoned: Vec<&str> = Vec::new();
    for line in group_text.lines().take(65_536) {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() != 4 || !matches!(f[0], "sudo" | "wheel" | "admin") {
            continue;
        }
        if f[2].is_empty()
            || !f[2].bytes().all(|b| b.is_ascii_digit())
            || (f[2].len() > 1 && f[2].starts_with('0'))
        {
            poisoned.push(f[0]);
            continue;
        }
        if by_group.iter().any(|(g, _)| *g == f[0]) {
            poisoned.push(f[0]);
            continue;
        }
        let members: Vec<String> = f[3]
            .split(',')
            .filter(|m| {
                !m.is_empty()
                    && m.len() <= 64
                    && !m.chars().any(|c| c.is_control() || c.is_whitespace())
            })
            .map(|m| m.to_string())
            .collect();
        by_group.push((f[0], members));
    }
    let mut out = BTreeSet::new();
    for (group, members) in by_group {
        if !poisoned.contains(&group) {
            out.extend(members);
        }
    }
    out
}

/// Effective uid from `/proc/self/status` text (`Uid:\treal eff ...`).
/// Pure-std alternative to `getuid(2)`; no libc dependency.
pub fn parse_effective_uid(status_text: &str) -> Option<u32> {
    // Exactly one Uid row with exactly four canonical ids:
    // a duplicate row is ambiguous, never first/last-wins.
    let mut found: Option<u32> = None;
    for line in status_text.lines() {
        let Some(rest) = line.strip_prefix("Uid:") else {
            continue;
        };
        if found.is_some() {
            return None;
        }
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if fields.len() != 4
            || !fields.iter().all(|v| {
                !v.is_empty()
                    && v.bytes().all(|b| b.is_ascii_digit())
                    && !(v.len() > 1 && v.starts_with('0'))
            })
        {
            return None;
        }
        found = fields[1].parse().ok();
        if found.is_none() {
            return None;
        }
    }
    found
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AccountType {
    Administrator,
    Standard,
}

impl AccountType {
    pub fn label(self) -> &'static str {
        match self {
            AccountType::Administrator => "Administrator",
            AccountType::Standard => "Standard user",
        }
    }
}

/// The signed-in user's profile, as read from the system. Display
/// name falls back to the username when GECOS is empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserProfile {
    pub username: String,
    pub display_name: String,
    pub uid: u32,
    pub account_type: AccountType,
    pub home: String,
    pub shell: String,
}

impl UserProfile {
    pub fn from_entry(entry: &PasswdEntry, admins: &BTreeSet<String>) -> Self {
        Self {
            username: entry.name.clone(),
            display_name: if entry.full_name.is_empty() {
                entry.name.clone()
            } else {
                entry.full_name.clone()
            },
            uid: entry.uid,
            account_type: if admins.contains(&entry.name) {
                AccountType::Administrator
            } else {
                AccountType::Standard
            },
            home: entry.home.clone(),
            shell: entry.shell.clone(),
        }
    }

    /// Avatar placeholder initials (no photo support yet): first
    /// letters of the first two display-name words, uppercased.
    pub fn avatar_initials(&self) -> String {
        let mut initials: String = self
            .display_name
            .split_whitespace()
            .take(2)
            .filter_map(|w| w.chars().next())
            .flat_map(|c| c.to_uppercase())
            .collect();
        if initials.is_empty() {
            initials.push('?');
        }
        initials
    }
}

/// Resolve the current user from already-read inputs (pure, so it is
/// unit-testable). Priority: effective uid (authoritative), then
/// `$USER` name match, then `$HOME` match. `None` when nothing
/// matches a human account; the UI then says "unknown" rather than
/// guessing. Root (uid 0) resolves too, flagged Administrator, so a
/// root session is shown honestly instead of as a missing user.
pub fn resolve_current_user(
    entries: &[PasswdEntry],
    admins: &BTreeSet<String>,
    effective_uid: Option<u32>,
    user_env: Option<&str>,
    home_env: Option<&str>,
) -> Option<UserProfile> {
    let by_uid = effective_uid.and_then(|uid| entries.iter().find(|e| e.uid == uid));
    let by_name = user_env
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .and_then(|u| entries.iter().find(|e| e.name == u));
    let by_home = home_env
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .and_then(|h| entries.iter().find(|e| e.home == h));
    let entry = by_uid.or(by_name).or(by_home)?;
    let mut profile = UserProfile::from_entry(entry, admins);
    if entry.uid == 0 {
        profile.account_type = AccountType::Administrator;
    }
    Some(profile)
}

/// Another human account on this machine (Family & other users).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtherUser {
    pub username: String,
    pub display_name: String,
    pub uid: u32,
    pub account_type: AccountType,
    /// True when listed under Family (a stored Crabby preference;
    /// Linux has no family concept, so this is purely organizational).
    pub family_member: bool,
}

pub fn other_users(
    entries: &[PasswdEntry],
    admins: &BTreeSet<String>,
    current_username: Option<&str>,
    family: &BTreeSet<String>,
) -> Vec<OtherUser> {
    entries
        .iter()
        .filter(|e| e.is_human() && Some(e.name.as_str()) != current_username)
        .map(|e| {
            let p = UserProfile::from_entry(e, admins);
            OtherUser {
                family_member: family.contains(&e.name),
                username: p.username,
                display_name: p.display_name,
                uid: p.uid,
                account_type: p.account_type,
            }
        })
        .collect()
}

/// Live snapshot for the Accounts page. `load` performs only
/// read-only file reads; missing files yield empty/`None`, never an
/// error that could block Settings from opening.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountsSnapshot {
    pub current: Option<UserProfile>,
    pub others: Vec<OtherUser>,
}

impl AccountsSnapshot {
    pub fn load(family: &BTreeSet<String>) -> Self {
        let entries = parse_passwd(&std::fs::read_to_string("/etc/passwd").unwrap_or_default());
        let admins =
            parse_admin_members(&std::fs::read_to_string("/etc/group").unwrap_or_default());
        let euid = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|t| parse_effective_uid(&t));
        let user_env = std::env::var("USER").ok();
        let home_env = std::env::var("HOME").ok();
        Self::from_parts(
            &entries,
            &admins,
            euid,
            user_env.as_deref(),
            home_env.as_deref(),
            family,
        )
    }

    pub fn from_parts(
        entries: &[PasswdEntry],
        admins: &BTreeSet<String>,
        effective_uid: Option<u32>,
        user_env: Option<&str>,
        home_env: Option<&str>,
        family: &BTreeSet<String>,
    ) -> Self {
        let current = resolve_current_user(entries, admins, effective_uid, user_env, home_env);
        let others = other_users(
            entries,
            admins,
            current.as_ref().map(|c| c.username.as_str()),
            family,
        );
        Self { current, others }
    }
}

// ---------- username / new-account proposal validation ----------

const RESERVED_USERNAMES: [&str; 8] = [
    "root", "daemon", "bin", "sys", "nobody", "admin", "crabby", "system",
];

/// POSIX-ish username: 1-32 chars, starts with a lowercase letter or
/// `_`, then lowercase letters, digits, `_`, `-`; no trailing `-`.
pub fn validate_username(name: &str) -> Result<(), String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 32 {
        return Err("Username must be 1-32 characters".into());
    }
    if RESERVED_USERNAMES.contains(&name) {
        return Err(format!("'{name}' is reserved"));
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap_or(' ');
    if !(first.is_ascii_lowercase() || first == '_') {
        return Err("Username must start with a lowercase letter or _".into());
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        return Err("Username may only contain a-z, 0-9, _ and -".into());
    }
    if name.ends_with('-') {
        return Err("Username must not end with -".into());
    }
    Ok(())
}

/// A proposed new account, validated before the (stubbed) creation
/// step so the UI can give real feedback today.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewAccountProposal {
    pub username: String,
    pub display_name: String,
    pub account_type: AccountType,
    pub family_member: bool,
}

impl NewAccountProposal {
    pub fn validate(&self, existing: &[PasswdEntry]) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();
        if let Err(msg) = validate_username(&self.username) {
            issues.push(ValidationIssue::error("family.new.username", msg));
        } else if existing.iter().any(|e| e.name == self.username.trim()) {
            issues.push(ValidationIssue::error(
                "family.new.username",
                format!("'{}' already exists on this machine", self.username.trim()),
            ));
        }
        let display = sanitize(&self.display_name, 128);
        if display.is_empty() {
            issues.push(ValidationIssue::error(
                "family.new.display_name",
                "Display name must not be empty",
            ));
        }
        issues
    }

    /// Account creation needs privileged tooling (`useradd` via an
    /// admin prompt) that Crabby does not drive yet. Validates
    /// first, then honestly refuses; never creates anything.
    pub fn create(&self, existing: &[PasswdEntry]) -> Result<(), String> {
        let issues = self.validate(existing);
        if !is_valid(&issues) {
            return Err(issues
                .iter()
                .map(|i| i.message.clone())
                .collect::<Vec<_>>()
                .join("; "));
        }
        Err(stub(
            "Adding an account",
            "Use your distro's user tool (e.g. `sudo useradd -m <name>`) for now; \
             the new account will appear here automatically.",
        )
        .to_string())
    }
}

/// Removing/changing another account is likewise not driven by
/// Crabby yet; these exist so the UI has one honest call site.
pub fn remove_other_user(_username: &str) -> Result<(), StubError> {
    Err(stub(
        "Removing an account",
        "Use your distro's user tool (e.g. `sudo userdel <name>`) for now.",
    ))
}
pub fn change_account_type(_username: &str, _to: AccountType) -> Result<(), StubError> {
    Err(stub(
        "Changing account type",
        "Administrator rights come from the sudo/wheel group; change membership \
         with your distro's user tool (e.g. `sudo usermod -aG sudo <name>`).",
    ))
}

// ---------- sign-in options (model; executor below) ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SignInMethod {
    Password,
    Pin,
    Fingerprint,
    Face,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignInStatus {
    /// Works today, but managed by the OS, not stored by Crabby.
    ManagedBySystem(&'static str),
    /// Not implemented; `reason` is shown verbatim in the UI.
    Unavailable(&'static str),
}

impl SignInMethod {
    pub const ALL: [SignInMethod; 4] = [
        SignInMethod::Password,
        SignInMethod::Pin,
        SignInMethod::Fingerprint,
        SignInMethod::Face,
    ];
    pub fn label(self) -> &'static str {
        match self {
            SignInMethod::Password => "Password",
            SignInMethod::Pin => "PIN",
            SignInMethod::Fingerprint => "Fingerprint",
            SignInMethod::Face => "Face recognition",
        }
    }
    pub fn status(self) -> SignInStatus {
        match self {
            SignInMethod::Password => SignInStatus::ManagedBySystem(
                "Set by your system account (PAM). Crabby never sees or stores it.",
            ),
            SignInMethod::Pin => SignInStatus::Unavailable(
                "PIN sign-in needs display-manager/PAM integration Crabby does not have yet.",
            ),
            SignInMethod::Fingerprint => SignInStatus::ManagedBySystem(
                "Enrolls through fprintd when present; templates stay in fprintd, never in Crabby.",
            ),
            SignInMethod::Face => SignInStatus::ManagedBySystem(
                "Enrolls through Howdy when present (needs admin + camera); models stay in Howdy.",
            ),
        }
    }
    /// Model-only refusal: this entry point has no command
    /// runner, so it cannot enroll anything and says where the
    /// real executor lives (`configure_signin_with`, wired from
    /// the settings registry: passwd terminal, fprintd-enroll,
    /// Howdy). None of these accept or store a secret. PIN has
    /// no backend anywhere and says so.
    pub fn configure(self) -> Result<(), StubError> {
        match self {
            SignInMethod::Password => Err(stub(
                "Changing your password here",
                "Run `passwd` in a terminal; Crabby never handles your password.",
            )),
            SignInMethod::Pin => Err(stub(
                "Setting a PIN",
                "PIN sign-in is not implemented; your password remains the sign-in method.",
            )),
            SignInMethod::Fingerprint => Err(stub(
                "Fingerprint enrollment from this page model",
                "Use the sign-in row action: it enrolls through fprintd when present; templates stay in fprintd, never in Crabby.",
            )),
            SignInMethod::Face => Err(stub(
                "Face enrollment from this page model",
                "Use the sign-in row action: it enrolls through Howdy when present (needs admin + camera); models stay in Howdy.",
            )),
        }
    }
}

/// Stored sign-in preferences. Both are preferences only until a
/// display manager / logind backend applies them (labeled "stored").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInSettings {
    pub auto_login: bool,
    pub require_signin_on_wake: bool,
    /// Preferred PIN length if/when PIN sign-in lands. Stored only;
    /// no PIN exists. Validated to 4..=8.
    pub pin_length_pref: u8,
}

impl Default for SignInSettings {
    fn default() -> Self {
        Self {
            auto_login: false,
            require_signin_on_wake: true,
            pin_length_pref: 6,
        }
    }
}

impl SignInSettings {
    pub fn validate(&self) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();
        if !(4..=8).contains(&self.pin_length_pref) {
            issues.push(ValidationIssue::error(
                "signin.pin_length_pref",
                "Preferred PIN length must be 4-8 digits",
            ));
        }
        if self.auto_login && self.require_signin_on_wake {
            issues.push(ValidationIssue::warning(
                "signin.auto_login",
                "Automatic login signs you in at boot, so requiring sign-in on wake \
                 only protects sleep/resume, not a fresh boot",
            ));
        }
        if self.auto_login {
            issues.push(ValidationIssue::warning(
                "signin.auto_login",
                "Automatic login is stored only; no display manager applies it yet, \
                 and it would let anyone with the machine into this account",
            ));
        }
        issues
    }
}

// ---------- sync (no service exists yet) ----------

/// There is no Crabby account or sync service, so sync cannot be
/// enabled. Sub-preferences may be stored for a future service, but
/// turning the master switch on is a validation error, not a fake
/// "syncing" state. Password sync is locked off permanently in this
/// model: Crabby holds no credentials to sync.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncSettings {
    pub enabled: bool,
    pub sync_theme: bool,
    pub sync_wallpaper: bool,
    pub sync_settings: bool,
}

impl SyncSettings {
    pub fn validate(&self) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();
        if self.enabled {
            issues.push(ValidationIssue::error(
                "sync.enabled",
                "Sync is not available: there is no Crabby account or sync service yet, \
                 so nothing leaves this machine",
            ));
        } else if self.sync_theme || self.sync_wallpaper || self.sync_settings {
            issues.push(ValidationIssue::warning(
                "sync",
                "Sync preferences are stored only and inert until a sync service exists",
            ));
        }
        issues
    }
}

// ---------- email & accounts (placeholders, no credentials) ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EmailProvider {
    GenericImap,
    Gmail,
    Outlook,
    Other,
}

impl EmailProvider {
    pub fn label(self) -> &'static str {
        match self {
            EmailProvider::GenericImap => "IMAP",
            EmailProvider::Gmail => "Gmail",
            EmailProvider::Outlook => "Outlook",
            EmailProvider::Other => "Other",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "imap" | "generic" | "genericimap" => Some(EmailProvider::GenericImap),
            "gmail" => Some(EmailProvider::Gmail),
            "outlook" => Some(EmailProvider::Outlook),
            "other" => Some(EmailProvider::Other),
            _ => None,
        }
    }
}

/// A placeholder for an email account the user intends to connect.
/// By design there is no password/token field: connecting is not
/// implemented, and when it is, credentials must go through the
/// provider's OAuth flow or the system keyring, never this config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmailAccount {
    pub label: String,
    pub address: String,
    pub provider: EmailProvider,
    /// Always `false` today; only a real provider sign-in may set it.
    pub connected: bool,
}

pub const MAX_EMAIL_ACCOUNTS: usize = 10;

/// Basic address shape check (one `@`, dotted domain, no spaces or
/// control chars). Not a deliverability check; nothing is sent.
pub fn validate_email_address(address: &str) -> Result<(), String> {
    let address = address.trim();
    if address.is_empty() || address.chars().count() > 254 {
        return Err("Email address must be 1-254 characters".into());
    }
    if address.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Email address must not contain spaces".into());
    }
    let mut parts = address.split('@');
    let (local, domain) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if parts.next().is_some() || local.is_empty() || domain.is_empty() {
        return Err("Email address must look like name@example.com".into());
    }
    if !domain.contains('.') || domain.starts_with('.') || domain.ends_with('.') {
        return Err("Email domain must contain a dot, e.g. example.com".into());
    }
    Ok(())
}

impl EmailAccount {
    pub fn new(label: &str, address: &str, provider: EmailProvider) -> Result<Self, String> {
        let label = sanitize(label, 64);
        if label.is_empty() {
            return Err("Account label must not be empty".into());
        }
        validate_email_address(address)?;
        Ok(Self {
            label,
            address: address.trim().to_ascii_lowercase(),
            provider,
            connected: false,
        })
    }

    /// Connecting needs provider OAuth / IMAP sign-in that Crabby
    /// does not implement; it never asks for a password here.
    pub fn connect(&self) -> Result<(), StubError> {
        Err(stub(
            "Connecting an email account",
            "Email sign-in is not implemented. Crabby does not collect email \
             passwords; this entry is a placeholder only.",
        ))
    }
}

// ---------- agent actions, permissions, audit ----------

/// Things an on-device agent may ask to do on the user's behalf.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum AgentAction {
    OpenApps,
    ReadFiles,
    WriteFiles,
    DeleteFiles,
    RunCommands,
    NetworkAccess,
    ChangeSettings,
    SendMessages,
    SpendMoney,
}

impl AgentAction {
    pub const ALL: [AgentAction; 9] = [
        AgentAction::OpenApps,
        AgentAction::ReadFiles,
        AgentAction::WriteFiles,
        AgentAction::DeleteFiles,
        AgentAction::RunCommands,
        AgentAction::NetworkAccess,
        AgentAction::ChangeSettings,
        AgentAction::SendMessages,
        AgentAction::SpendMoney,
    ];
    pub fn label(self) -> &'static str {
        match self {
            AgentAction::OpenApps => "Open apps",
            AgentAction::ReadFiles => "Read files",
            AgentAction::WriteFiles => "Write files",
            AgentAction::DeleteFiles => "Delete files",
            AgentAction::RunCommands => "Run commands",
            AgentAction::NetworkAccess => "Network access",
            AgentAction::ChangeSettings => "Change settings",
            AgentAction::SendMessages => "Send messages",
            AgentAction::SpendMoney => "Spend money",
        }
    }
    /// Stable config key, e.g. `run_commands`.
    pub fn key(self) -> &'static str {
        match self {
            AgentAction::OpenApps => "open_apps",
            AgentAction::ReadFiles => "read_files",
            AgentAction::WriteFiles => "write_files",
            AgentAction::DeleteFiles => "delete_files",
            AgentAction::RunCommands => "run_commands",
            AgentAction::NetworkAccess => "network_access",
            AgentAction::ChangeSettings => "change_settings",
            AgentAction::SendMessages => "send_messages",
            AgentAction::SpendMoney => "spend_money",
        }
    }
    pub fn from_key(key: &str) -> Option<Self> {
        AgentAction::ALL
            .iter()
            .copied()
            .find(|a| a.key() == key.trim())
    }
    /// Actions that must always ask first, however the config is
    /// set: irreversible, outward-facing, or spending. Validation
    /// rejects configs that try to pre-allow them, and [`decide`]
    /// enforces it again at decision time (defense in depth).
    pub fn always_confirm(self) -> bool {
        matches!(
            self,
            AgentAction::DeleteFiles
                | AgentAction::RunCommands
                | AgentAction::SendMessages
                | AgentAction::SpendMoney
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PermissionLevel {
    /// Agent may not act at all.
    Off,
    /// Ask the user before every action (default).
    AskEveryTime,
    /// Pre-allowed actions run; anything else asks.
    AllowListed,
}

impl PermissionLevel {
    pub fn label(self) -> &'static str {
        match self {
            PermissionLevel::Off => "Off",
            PermissionLevel::AskEveryTime => "Ask every time",
            PermissionLevel::AllowListed => "Allow listed actions",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            PermissionLevel::Off => "off",
            PermissionLevel::AskEveryTime => "ask",
            PermissionLevel::AllowListed => "allow_listed",
        }
    }
    pub fn from_key(key: &str) -> Option<Self> {
        match key.trim() {
            "off" => Some(PermissionLevel::Off),
            "ask" => Some(PermissionLevel::AskEveryTime),
            "allow_listed" => Some(PermissionLevel::AllowListed),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditSettings {
    pub enabled: bool,
    /// Days to keep audit entries, 1..=365.
    pub retention_days: u32,
    /// Hard cap on stored entries, 100..=100_000.
    pub max_entries: usize,
    /// Also log denied/asked actions, not just performed ones.
    pub log_denied: bool,
}

impl Default for AuditSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            retention_days: 90,
            max_entries: 10_000,
            log_denied: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentSettings {
    pub enabled: bool,
    pub level: PermissionLevel,
    /// Actions pre-allowed under [`PermissionLevel::AllowListed`].
    /// Must never contain an `always_confirm` action.
    pub allowed: BTreeSet<AgentAction>,
    pub audit: AuditSettings,
}

impl Default for AgentSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            level: PermissionLevel::AskEveryTime,
            allowed: BTreeSet::new(),
            audit: AuditSettings::default(),
        }
    }
}

impl AgentSettings {
    pub fn validate(&self) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();
        for action in &self.allowed {
            if action.always_confirm() {
                issues.push(ValidationIssue::error(
                    "agent.allowed",
                    format!(
                        "'{}' can never be pre-allowed; it always needs your confirmation",
                        action.label()
                    ),
                ));
            }
        }
        if self.enabled && self.level == PermissionLevel::Off {
            issues.push(ValidationIssue::error(
                "agent.level",
                "Agent is enabled but permission level is Off; pick Ask or Allow listed, \
                 or disable the agent",
            ));
        }
        if self.enabled && !self.audit.enabled {
            issues.push(ValidationIssue::error(
                "agent.audit.enabled",
                "Audit logging must stay on while the agent is enabled, so every \
                 action it takes is recorded",
            ));
        }
        if !(1..=365).contains(&self.audit.retention_days) {
            issues.push(ValidationIssue::error(
                "agent.audit.retention_days",
                "Audit retention must be 1-365 days",
            ));
        }
        if !(100..=100_000).contains(&self.audit.max_entries) {
            issues.push(ValidationIssue::error(
                "agent.audit.max_entries",
                "Audit log cap must be 100-100000 entries",
            ));
        }
        if !self.enabled && !self.allowed.is_empty() {
            issues.push(ValidationIssue::warning(
                "agent.allowed",
                "Pre-allowed actions are inert while the agent is disabled",
            ));
        }
        if self.level == PermissionLevel::AllowListed && self.allowed.is_empty() {
            issues.push(ValidationIssue::warning(
                "agent.allowed",
                "Allow-listed mode with an empty list behaves like Ask every time",
            ));
        }
        issues
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Decision {
    Allow,
    AskUser,
    Deny,
}

/// Pure permission decision for one requested action. Sensitive
/// actions ask even if a (invalid) config pre-allowed them.
pub fn decide(settings: &AgentSettings, action: AgentAction) -> Decision {
    if !settings.enabled || settings.level == PermissionLevel::Off {
        return Decision::Deny;
    }
    if action.always_confirm() {
        return Decision::AskUser;
    }
    match settings.level {
        PermissionLevel::AskEveryTime => Decision::AskUser,
        PermissionLevel::AllowListed => {
            if settings.allowed.contains(&action) {
                Decision::Allow
            } else {
                Decision::AskUser
            }
        }
        PermissionLevel::Off => Decision::Deny,
    }
}

/// One audit record. `detail` is sanitized and capped on insert;
/// callers must not put secrets in it (there is no redaction magic,
/// only length/control-char hygiene).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub unix_secs: i64,
    pub action: AgentAction,
    pub decision: Decision,
    pub detail: String,
}

/// In-memory audit log model (newest last). Persistence is the
/// shell's job; this type enforces the cap and retention rules so
/// they are testable without touching disk.
#[derive(Clone, Debug)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
    pub max_entries: usize,
}

impl AuditLog {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: Vec::new(),
            max_entries: max_entries.clamp(1, 100_000),
        }
    }

    /// Record a decision. Denied/asked entries are skipped when
    /// `log_denied` is off. Returns whether the entry was stored.
    pub fn record(
        &mut self,
        unix_secs: i64,
        action: AgentAction,
        decision: Decision,
        detail: &str,
        log_denied: bool,
    ) -> bool {
        if decision != Decision::Allow && !log_denied {
            return false;
        }
        self.entries.push(AuditEntry {
            unix_secs,
            action,
            decision,
            detail: sanitize(detail, 200),
        });
        // Cap: drop oldest first.
        if self.entries.len() > self.max_entries {
            let excess = self.entries.len() - self.max_entries;
            self.entries.drain(..excess);
        }
        true
    }

    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    /// Drop entries older than the retention window. Returns count
    /// removed. Future-dated entries are kept (clock skew is not a
    /// reason to destroy the record).
    pub fn prune(&mut self, now_unix: i64, retention_days: u32) -> usize {
        let cutoff = now_unix - i64::from(retention_days) * 86_400;
        let before = self.entries.len();
        self.entries.retain(|e| e.unix_secs >= cutoff);
        before - self.entries.len()
    }

    pub fn count_for(&self, action: AgentAction, decision: Decision) -> usize {
        self.entries
            .iter()
            .filter(|e| e.action == action && e.decision == decision)
            .count()
    }
}

// ---------- aggregate settings + text persistence ----------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountsSettings {
    pub sign_in: SignInSettings,
    pub sync: SyncSettings,
    /// Usernames organized under Family (organizational only).
    pub family: BTreeSet<String>,
    pub email_accounts: Vec<EmailAccount>,
    pub agent: AgentSettings,
}

impl AccountsSettings {
    pub fn validate(&self) -> Vec<ValidationIssue> {
        let mut issues = self.sign_in.validate();
        issues.extend(self.sync.validate());
        issues.extend(self.agent.validate());
        if self.email_accounts.len() > MAX_EMAIL_ACCOUNTS {
            issues.push(ValidationIssue::error(
                "email.accounts",
                format!("At most {MAX_EMAIL_ACCOUNTS} email accounts"),
            ));
        }
        let mut seen = BTreeSet::new();
        for account in &self.email_accounts {
            if let Err(msg) = validate_email_address(&account.address) {
                issues.push(ValidationIssue::error("email.accounts", msg));
            }
            if !seen.insert(account.address.to_ascii_lowercase()) {
                issues.push(ValidationIssue::error(
                    "email.accounts",
                    format!("Duplicate email account '{}'", account.address),
                ));
            }
            if account.connected {
                issues.push(ValidationIssue::error(
                    "email.accounts",
                    format!(
                        "'{}' is marked connected, but email sign-in is not implemented",
                        account.address
                    ),
                ));
            }
        }
        for name in &self.family {
            if validate_username(name).is_err() {
                issues.push(ValidationIssue::error(
                    "family.members",
                    format!("'{name}' is not a valid username"),
                ));
            }
        }
        issues
    }

    /// Add an email placeholder, enforcing cap, duplicates
    /// and the same validity `EmailAccount::new` requires
    /// (proof23: a directly-constructed invalid account must
    /// not enter through the add path).
    pub fn add_email_account(&mut self, account: EmailAccount) -> Result<(), String> {
        validate_email_address(&account.address)?;
        if account.label != sanitize(&account.label, 64)
            || account.label.is_empty()
            || account.label.chars().any(|c| matches!(c, '|' | ';' | '='))
        {
            return Err("Account label must be clean single-line text".into());
        }
        if self.email_accounts.len() >= MAX_EMAIL_ACCOUNTS {
            return Err(format!("At most {MAX_EMAIL_ACCOUNTS} email accounts"));
        }
        if self
            .email_accounts
            .iter()
            .any(|a| a.address.eq_ignore_ascii_case(&account.address))
        {
            return Err(format!("'{}' is already listed", account.address));
        }
        self.email_accounts.push(account);
        Ok(())
    }

    /// Serialize to `key=value` lines. Contains no secrets by
    /// construction: there is no secret field to serialize.
    pub fn to_text(&self) -> String {
        let allowed = self
            .agent
            .allowed
            .iter()
            .map(|a| a.key())
            .collect::<Vec<_>>()
            .join(",");
        // Forged pub fields must not inject store lines
        // (proof23): emit only entries parse would accept —
        // valid usernames, and email accounts with a clean
        // label and valid address, deduped and capped.
        let family = self
            .family
            .iter()
            .filter(|n| validate_username(n).is_ok())
            .take(64)
            .cloned()
            .collect::<Vec<_>>()
            .join(",");
        let mut seen_email: Vec<String> = Vec::new();
        let email = self
            .email_accounts
            .iter()
            .filter(|a| {
                validate_email_address(&a.address).is_ok()
                    && a.label == sanitize(&a.label, 64)
                    && !a.label.is_empty()
                    && !a.label.chars().any(|c| matches!(c, '|' | ';' | '='))
                    && !seen_email.contains(&a.address.to_ascii_lowercase())
                    && {
                        seen_email.push(a.address.to_ascii_lowercase());
                        true
                    }
            })
            .take(MAX_EMAIL_ACCOUNTS)
            .map(|a| format!("{}|{}|{}", a.label, a.address, a.provider.label()))
            .collect::<Vec<_>>()
            .join(";");
        format!(
            "# Crabby Accounts settings (no credentials are stored here)\n\
             signin.auto_login={}\n\
             signin.require_signin_on_wake={}\n\
             signin.pin_length_pref={}\n\
             sync.enabled={}\n\
             sync.theme={}\n\
             sync.wallpaper={}\n\
             sync.settings={}\n\
             family.members={family}\n\
             email.accounts={email}\n\
             agent.enabled={}\n\
             agent.level={}\n\
             agent.allowed={allowed}\n\
             agent.audit.enabled={}\n\
             agent.audit.retention_days={}\n\
             agent.audit.max_entries={}\n\
             agent.audit.log_denied={}\n",
            self.sign_in.auto_login,
            self.sign_in.require_signin_on_wake,
            self.sign_in.pin_length_pref,
            self.sync.enabled,
            self.sync.sync_theme,
            self.sync.sync_wallpaper,
            self.sync.sync_settings,
            self.agent.enabled,
            self.agent.level.key(),
            self.agent.audit.enabled,
            self.agent.audit.retention_days,
            self.agent.audit.max_entries,
            self.agent.audit.log_denied,
        )
    }

    /// Parse the text form. Unknown keys ignored; credential-shaped
    /// keys (`*password*`, `*token*`, `*secret*`, `*pin_value*`) are
    /// dropped on purpose. Invalid values fall back to defaults or
    /// clamp; a corrupt file can never produce an unsafe config
    /// (e.g. `sync.enabled=true` still fails validation, and
    /// pre-allowing `spend_money` is dropped, not honored).
    pub fn parse(text: &str) -> Self {
        let mut s = AccountsSettings::default();
        // First value wins per key: an appended duplicate
        // line must not flip a security toggle.
        let mut seen: Vec<&str> = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let (k, v) = (k.trim(), v.trim());
            let lower = k.to_ascii_lowercase();
            if ["password", "token", "secret", "credential", "pin_value"]
                .iter()
                .any(|bad| lower.contains(bad))
            {
                continue; // never ingest credentials into this config
            }
            let bool_of = |v: &str| match v {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            };
            if seen.contains(&k) {
                continue;
            }
            seen.push(k);
            match k {
                "signin.auto_login" => {
                    if let Some(b) = bool_of(v) {
                        s.sign_in.auto_login = b;
                    }
                }
                "signin.require_signin_on_wake" => {
                    if let Some(b) = bool_of(v) {
                        s.sign_in.require_signin_on_wake = b;
                    }
                }
                "signin.pin_length_pref" => {
                    if let Ok(n) = v.parse::<u8>() {
                        s.sign_in.pin_length_pref = n.clamp(4, 8);
                    }
                }
                "sync.enabled" => {
                    if let Some(b) = bool_of(v) {
                        s.sync.enabled = b;
                    }
                }
                "sync.theme" => {
                    if let Some(b) = bool_of(v) {
                        s.sync.sync_theme = b;
                    }
                }
                "sync.wallpaper" => {
                    if let Some(b) = bool_of(v) {
                        s.sync.sync_wallpaper = b;
                    }
                }
                "sync.settings" => {
                    if let Some(b) = bool_of(v) {
                        s.sync.sync_settings = b;
                    }
                }
                "family.members" => {
                    // Bounded and deduplicated (BTreeSet).
                    s.family = v
                        .split(',')
                        .map(|n| sanitize(n, 32))
                        .filter(|n| validate_username(n).is_ok())
                        .take(64)
                        .collect();
                }
                "email.accounts" => {
                    s.email_accounts = v
                        .split(';')
                        .filter_map(|item| {
                            let mut f = item.split('|');
                            let label = f.next()?;
                            let address = f.next()?;
                            let provider = EmailProvider::from_name(f.next().unwrap_or(""))
                                .unwrap_or(EmailProvider::Other);
                            EmailAccount::new(label, address, provider).ok()
                        })
                        .take(MAX_EMAIL_ACCOUNTS)
                        .collect();
                }
                "agent.enabled" => {
                    if let Some(b) = bool_of(v) {
                        s.agent.enabled = b;
                    }
                }
                "agent.level" => {
                    if let Some(level) = PermissionLevel::from_key(v) {
                        s.agent.level = level;
                    }
                }
                "agent.allowed" => {
                    s.agent.allowed = v
                        .split(',')
                        .filter_map(AgentAction::from_key)
                        // Sensitive actions can never be pre-allowed,
                        // even by hand-editing the config file.
                        .filter(|a| !a.always_confirm())
                        .collect();
                }
                "agent.audit.enabled" => {
                    if let Some(b) = bool_of(v) {
                        s.agent.audit.enabled = b;
                    }
                }
                "agent.audit.retention_days" => {
                    if let Ok(n) = v.parse::<u32>() {
                        s.agent.audit.retention_days = n.clamp(1, 365);
                    }
                }
                "agent.audit.max_entries" => {
                    if let Ok(n) = v.parse::<usize>() {
                        s.agent.audit.max_entries = n.clamp(100, 100_000);
                    }
                }
                "agent.audit.log_denied" => {
                    if let Some(b) = bool_of(v) {
                        s.agent.audit.log_denied = b;
                    }
                }
                _ => {}
            }
        }
        s
    }
}

// ---------- row model the shell renders ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountRowKind {
    Info(String),
    Toggle {
        on: bool,
        locked: bool,
    },
    /// Button-like row; `enabled=false` renders disabled with the
    /// description explaining why (honest stub).
    Action {
        enabled: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountRow {
    pub id: &'static str,
    pub section: Section,
    pub label: String,
    pub desc: String,
    pub kind: AccountRowKind,
}

fn info(id: &'static str, section: Section, label: &str, desc: &str, value: String) -> AccountRow {
    AccountRow {
        id,
        section,
        label: label.into(),
        desc: desc.into(),
        kind: AccountRowKind::Info(value),
    }
}
fn toggle(
    id: &'static str,
    section: Section,
    label: &str,
    desc: &str,
    on: bool,
    locked: bool,
) -> AccountRow {
    AccountRow {
        id,
        section,
        label: label.into(),
        desc: desc.into(),
        kind: AccountRowKind::Toggle { on, locked },
    }
}
fn action(
    id: &'static str,
    section: Section,
    label: &str,
    desc: &str,
    enabled: bool,
) -> AccountRow {
    AccountRow {
        id,
        section,
        label: label.into(),
        desc: desc.into(),
        kind: AccountRowKind::Action { enabled },
    }
}

pub fn rows(settings: &AccountsSettings, snap: &AccountsSnapshot) -> Vec<AccountRow> {
    let mut v = Vec::new();

    // Your info
    match &snap.current {
        Some(me) => {
            v.push(info(
                "accounts.your_info.profile",
                Section::YourInfo,
                &me.display_name,
                &format!(
                    "{} · {} · uid {} (from /etc/passwd)",
                    me.username,
                    me.account_type.label(),
                    me.uid
                ),
                me.avatar_initials(),
            ));
            v.push(info(
                "accounts.your_info.home",
                Section::YourInfo,
                "Home folder",
                "Account home directory",
                me.home.clone(),
            ));
            v.push(info(
                "accounts.your_info.shell",
                Section::YourInfo,
                "Shell",
                "Login shell from /etc/passwd",
                me.shell.clone(),
            ));
        }
        None => v.push(info(
            "accounts.your_info.profile",
            Section::YourInfo,
            "Signed in as",
            "No matching human account in /etc/passwd",
            "Unknown".into(),
        )),
    }
    v.push(action(
        "accounts.your_info.picture",
        Section::YourInfo,
        "Profile picture",
        "Copies a PNG/JPEG you choose to ~/.face (display-manager picture)",
        true,
    ));

    // Sign-in options
    for method in SignInMethod::ALL {
        let (desc, enabled) = match method.status() {
            SignInStatus::ManagedBySystem(d) => (d.to_string(), true),
            SignInStatus::Unavailable(d) => (d.to_string(), false),
        };
        let id = match method {
            SignInMethod::Password => "accounts.signin.password",
            SignInMethod::Pin => "accounts.signin.pin",
            SignInMethod::Fingerprint => "accounts.signin.fingerprint",
            SignInMethod::Face => "accounts.signin.face",
        };
        v.push(action(
            id,
            Section::SignInOptions,
            method.label(),
            &desc,
            enabled,
        ));
    }
    v.push(toggle(
        "accounts.signin.require_on_wake",
        Section::SignInOptions,
        "Require sign-in on wake",
        "Stored; logind/display-manager wiring pending",
        settings.sign_in.require_signin_on_wake,
        false,
    ));
    v.push(toggle(
        "accounts.signin.auto_login",
        Section::SignInOptions,
        "Automatic login",
        "Stored; display-manager wiring pending",
        settings.sign_in.auto_login,
        false,
    ));

    // Family & other users
    let family: Vec<&OtherUser> = snap.others.iter().filter(|u| u.family_member).collect();
    let others: Vec<&OtherUser> = snap.others.iter().filter(|u| !u.family_member).collect();
    let names = |users: &[&OtherUser]| {
        if users.is_empty() {
            "None".to_string()
        } else {
            users
                .iter()
                .map(|u| format!("{} ({})", u.display_name, u.account_type.label()))
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    v.push(info(
        "accounts.family.members",
        Section::FamilyOtherUsers,
        "Family",
        "Organized here only; Linux accounts are unchanged",
        names(&family),
    ));
    v.push(info(
        "accounts.family.others",
        Section::FamilyOtherUsers,
        "Other users",
        "Human accounts in /etc/passwd",
        names(&others),
    ));
    v.push(action(
        "accounts.family.add",
        Section::FamilyOtherUsers,
        "Add account",
        "Not available yet; use your distro's user tool",
        false,
    ));

    // Sync
    v.push(toggle(
        "accounts.sync.enabled",
        Section::Sync,
        "Sync settings",
        "No Crabby account or sync service yet; nothing leaves this machine",
        settings.sync.enabled,
        true,
    ));
    v.push(toggle(
        "accounts.sync.theme",
        Section::Sync,
        "Sync theme",
        "Stored preference; inert until sync exists",
        settings.sync.sync_theme,
        false,
    ));
    v.push(toggle(
        "accounts.sync.wallpaper",
        Section::Sync,
        "Sync wallpaper",
        "Stored preference; inert until sync exists",
        settings.sync.sync_wallpaper,
        false,
    ));
    v.push(toggle(
        "accounts.sync.passwords",
        Section::Sync,
        "Sync passwords",
        "Crabby holds no credentials, so there is nothing to sync",
        false,
        true,
    ));

    // Email & accounts
    if settings.email_accounts.is_empty() {
        v.push(info(
            "accounts.email.list",
            Section::EmailAccounts,
            "Email accounts",
            "No accounts listed",
            "None".into(),
        ));
    } else {
        for account in &settings.email_accounts {
            v.push(info(
                "accounts.email.list",
                Section::EmailAccounts,
                &account.label,
                &format!("{} · placeholder, not connected", account.provider.label()),
                account.address.clone(),
            ));
        }
    }
    v.push(action(
        "accounts.email.add",
        Section::EmailAccounts,
        "Add email account",
        "Placeholder only; Crabby does not collect email passwords",
        true,
    ));

    // Agent access
    v.push(toggle(
        "accounts.agent.enabled",
        Section::AgentAccess,
        "Allow agent to act",
        "Off by default; every action is audit-logged when on",
        settings.agent.enabled,
        false,
    ));
    v.push(info(
        "accounts.agent.level",
        Section::AgentAccess,
        "Permission level",
        "Sensitive actions always ask first",
        settings.agent.level.label().into(),
    ));
    v.push(info(
        "accounts.agent.allowed",
        Section::AgentAccess,
        "Pre-allowed actions",
        "Delete, commands, messages and spending can never be pre-allowed",
        if settings.agent.allowed.is_empty() {
            "None".into()
        } else {
            settings
                .agent
                .allowed
                .iter()
                .map(|a| a.label())
                .collect::<Vec<_>>()
                .join(", ")
        },
    ));
    v.push(toggle(
        "accounts.agent.audit",
        Section::AgentAccess,
        "Audit log",
        "Required while the agent is enabled",
        settings.agent.audit.enabled,
        settings.agent.enabled,
    ));
    v.push(info(
        "accounts.agent.audit_retention",
        Section::AgentAccess,
        "Audit retention",
        "Older entries are pruned",
        format!(
            "{} days, up to {} entries",
            settings.agent.audit.retention_days, settings.agent.audit.max_entries
        ),
    ));
    v
}

/// Apply one toggle/action interaction. Returns a status line for
/// the shell. Locked rows and stubs explain themselves and change
/// nothing; stored preferences say "stored".
pub fn apply(settings: &mut AccountsSettings, id: &str) -> String {
    match id {
        "accounts.signin.require_on_wake" => {
            settings.sign_in.require_signin_on_wake = !settings.sign_in.require_signin_on_wake;
            format!(
                "Require sign-in on wake {} (stored)",
                on_off(settings.sign_in.require_signin_on_wake)
            )
        }
        "accounts.signin.auto_login" => {
            settings.sign_in.auto_login = !settings.sign_in.auto_login;
            format!(
                "Automatic login {} (stored)",
                on_off(settings.sign_in.auto_login)
            )
        }
        "accounts.signin.password" => SignInMethod::Password
            .configure()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default(),
        "accounts.signin.pin" => SignInMethod::Pin
            .configure()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default(),
        "accounts.signin.fingerprint" => SignInMethod::Fingerprint
            .configure()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default(),
        "accounts.signin.face" => SignInMethod::Face
            .configure()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default(),
        "accounts.family.add" => stub(
            "Adding an account",
            "Use your distro's user tool (e.g. `sudo useradd -m <name>`) for now.",
        )
        .to_string(),
        "accounts.sync.enabled" => {
            "Sync is not available: there is no Crabby account or sync service yet".into()
        }
        "accounts.sync.theme" => {
            settings.sync.sync_theme = !settings.sync.sync_theme;
            format!(
                "Sync theme {} (stored, inert)",
                on_off(settings.sync.sync_theme)
            )
        }
        "accounts.sync.wallpaper" => {
            settings.sync.sync_wallpaper = !settings.sync.sync_wallpaper;
            format!(
                "Sync wallpaper {} (stored, inert)",
                on_off(settings.sync.sync_wallpaper)
            )
        }
        "accounts.sync.passwords" => {
            "Crabby holds no credentials, so there is nothing to sync".into()
        }
        "accounts.email.add" => {
            "Email sign-in is not implemented; entries are placeholders and no \
             password is ever collected here"
                .into()
        }
        "accounts.agent.enabled" => {
            settings.agent.enabled = !settings.agent.enabled;
            if settings.agent.enabled {
                // Enabling the agent forces audit on (validation rule).
                settings.agent.audit.enabled = true;
                if settings.agent.level == PermissionLevel::Off {
                    settings.agent.level = PermissionLevel::AskEveryTime;
                }
                "Agent enabled; audit log on, sensitive actions always ask".into()
            } else {
                "Agent disabled".into()
            }
        }
        "accounts.agent.audit" => {
            if settings.agent.enabled {
                "Audit log must stay on while the agent is enabled".into()
            } else {
                settings.agent.audit.enabled = !settings.agent.audit.enabled;
                format!("Audit log {}", on_off(settings.agent.audit.enabled))
            }
        }
        _ => String::new(),
    }
}

fn on_off(b: bool) -> &'static str {
    if b {
        "on"
    } else {
        "off"
    }
}

// ---------------------------------------------------------------------
// Real backend executor. The model entry points above still
// refuse without a runner; this section is the backend:
// password status via `passwd -S` and change via a terminal
// running `passwd` (Crabby never sees the password), fingerprint
// enrollment/status via fprintd, face enrollment via Howdy when
// present (its privilege failure is reported, never sudo'd),
// profile picture copied to ~/.face after magic-byte validation.
// PIN sign-in and account creation refuse honestly: there is no
// PAM PIN module to configure and useradd needs admin.
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecStatus {
    Applied,
    Spawned,
    Unavailable,
    Failed,
    Refused,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecOutcome {
    pub status: ExecStatus,
    pub message: String,
    pub attempted: Vec<Vec<String>>,
}

impl ExecOutcome {
    fn new(status: ExecStatus, message: String, attempted: Vec<Vec<String>>) -> Self {
        Self {
            status,
            message,
            attempted,
        }
    }
    pub fn applied(&self) -> bool {
        matches!(self.status, ExecStatus::Applied | ExecStatus::Spawned)
    }
}

pub const ACCOUNTS_BACKEND_PROGRAMS: &[&str] = &[
    "passwd",
    "fprintd-list",
    "fprintd-enroll",
    "fprintd-delete",
    "howdy",
];

type Runner<'a> = &'a dyn crate::settings_backends::CommandRunner;

fn run_argv(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    argv: &[&str],
) -> Result<crate::settings_backends::CommandOutput, String> {
    debug_assert!(ACCOUNTS_BACKEND_PROGRAMS.contains(&argv[0]));
    let owned: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    attempted.push(owned.clone());
    runner.run(&owned)
}

pub fn valid_username_strict(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

/// Parse `passwd -S <user>`: `user P 01/01/2026 0 99999 7 -1`
/// (P = password set, L = locked, NP = no password).
pub fn parse_passwd_status(stdout: &str) -> Option<&'static str> {
    match stdout.split_whitespace().nth(1)? {
        "P" => Some("password set (PAM)"),
        "L" => Some("password locked"),
        "NP" => Some("no password set"),
        _ => None,
    }
}

/// Parse `fprintd-list <user>` enrolled finger lines.
pub fn parse_fprintd_list(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|l| {
            let t = l.trim().trim_start_matches('-').trim();
            // "- #0: right-index-finger" or a bare finger name.
            let finger = t.rsplit(':').next()?.trim();
            (finger.contains("finger") || finger.contains("thumb")).then(|| finger.to_string())
        })
        .take(10)
        .collect()
}

/// Live sign-in status lines for the Accounts page, probed from
/// the real tools. Absent tools say so.
pub fn probe_signin_with(
    runner: Runner<'_>,
    dirs: &[std::path::PathBuf],
    username: &str,
) -> Vec<(SignInMethod, String)> {
    let mut attempted = Vec::new();
    let mut out = Vec::new();
    let password = if valid_username_strict(username) {
        match run_argv(runner, &mut attempted, &["passwd", "-S", username]) {
            Ok(o) if o.success => parse_passwd_status(&o.stdout)
                .map(|s| s.to_string())
                .unwrap_or_else(|| "managed by PAM (status unreadable)".into()),
            _ => "managed by PAM (passwd status unavailable)".into(),
        }
    } else {
        "managed by PAM".into()
    };
    out.push((SignInMethod::Password, password));
    out.push((
        SignInMethod::Pin,
        "not available: no PAM PIN module to configure".into(),
    ));
    let fingerprint = if !crate::settings_backends::tool_in_dirs("fprintd-list", dirs) {
        "fprintd not installed".to_string()
    } else if valid_username_strict(username) {
        match run_argv(runner, &mut attempted, &["fprintd-list", username]) {
            Ok(o) if o.success => {
                let fingers = parse_fprintd_list(&o.stdout);
                if fingers.is_empty() {
                    "fprintd present; no fingers enrolled".into()
                } else {
                    format!("enrolled: {}", fingers.join(", "))
                }
            }
            Ok(o) => format!(
                "fprintd present; status failed: {}",
                o.stderr.trim().lines().last().unwrap_or("no device?")
            ),
            Err(e) => format!("fprintd unavailable: {e}"),
        }
    } else {
        "fprintd present".into()
    };
    out.push((SignInMethod::Fingerprint, fingerprint));
    out.push((
        SignInMethod::Face,
        if crate::settings_backends::tool_in_dirs("howdy", dirs) {
            "Howdy present; enrollment needs admin".into()
        } else {
            "Howdy not installed".into()
        },
    ));
    out
}

const TERMINALS: &[&str] = &[
    "gnome-terminal",
    "konsole",
    "xfce4-terminal",
    "alacritty",
    "kitty",
    "foot",
    "xterm",
];

/// Configure a sign-in method through the real backend.
/// Password opens a terminal running `passwd` (spawned, pid in
/// the message; Crabby never handles the secret). Fingerprint
/// runs `fprintd-enroll` (caller gives it a generous timeout and
/// the user touches the reader). Face runs `howdy add`, which
/// will honestly fail without admin. PIN refuses.
pub fn configure_signin_with(
    method: SignInMethod,
    runner: Runner<'_>,
    dirs: &[std::path::PathBuf],
    username: &str,
) -> ExecOutcome {
    let mut attempted = Vec::new();
    match method {
        SignInMethod::Pin => ExecOutcome::new(
            ExecStatus::Refused,
            "PIN sign-in has no PAM module to configure here; your password remains the sign-in method".into(),
            attempted,
        ),
        SignInMethod::Password => {
            let Some(term) = TERMINALS
                .iter()
                .find(|t| crate::settings_backends::tool_in_dirs(t, dirs))
            else {
                return ExecOutcome::new(
                    ExecStatus::Unavailable,
                    "no terminal emulator found to run passwd; run `passwd` in a terminal yourself".into(),
                    attempted,
                );
            };
            let argv: Vec<String> = match *term {
                "gnome-terminal" => vec![term.to_string(), "--".into(), "passwd".into()],
                _ => vec![term.to_string(), "-e".into(), "passwd".into()],
            };
            attempted.push(argv.clone());
            match std::process::Command::new(&argv[0])
                .args(&argv[1..])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            {
                Ok(child) => ExecOutcome::new(
                    ExecStatus::Spawned,
                    format!(
                        "Opened {term} running passwd (pid {}); Crabby never sees your password",
                        child.id()
                    ),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("{term} could not start: {e}; run `passwd` yourself"),
                    attempted,
                ),
            }
        }
        SignInMethod::Fingerprint => {
            if !valid_username_strict(username) {
                return ExecOutcome::new(
                    ExecStatus::Refused,
                    "username failed validation; enrollment not started".into(),
                    attempted,
                );
            }
            match run_argv(runner, &mut attempted, &["fprintd-enroll", username]) {
                Ok(o) if o.success && o.stdout.contains("enroll-completed") => {
                    ExecOutcome::new(
                        ExecStatus::Applied,
                        format!("Fingerprint enrolled for {username} (fprintd)"),
                        attempted,
                    )
                }
                Ok(o) if o.success => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!(
                        "fprintd-enroll finished without enroll-completed: {}",
                        o.stdout.trim().lines().last().unwrap_or("no output")
                    ),
                    attempted,
                ),
                Ok(o) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!(
                        "fingerprint enrollment failed: {}",
                        o.stderr
                            .trim()
                            .lines()
                            .last()
                            .filter(|l| !l.is_empty())
                            .or_else(|| o.stdout.trim().lines().last())
                            .unwrap_or("no output")
                    ),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("fprintd-enroll unavailable: {e}; nothing enrolled"),
                    attempted,
                ),
            }
        }
        SignInMethod::Face => match run_argv(runner, &mut attempted, &["howdy", "add"]) {
            Ok(o) if o.success => ExecOutcome::new(
                ExecStatus::Applied,
                "Face model added via Howdy".into(),
                attempted,
            ),
            Ok(o) => ExecOutcome::new(
                ExecStatus::Failed,
                format!(
                    "Howdy enrollment failed (it needs admin and a camera): {}",
                    o.stderr
                        .trim()
                        .lines()
                        .last()
                        .filter(|l| !l.is_empty())
                        .or_else(|| o.stdout.trim().lines().last())
                        .unwrap_or("no output")
                ),
                attempted,
            ),
            Err(e) => ExecOutcome::new(
                ExecStatus::Unavailable,
                format!("Howdy unavailable: {e}; nothing enrolled"),
                attempted,
            ),
        },
    }
}

/// Set the profile picture: validate PNG/JPEG magic + size cap,
/// copy to `~/.face` and `~/.face.icon` (what display managers
/// and AccountsService read), verify the copy.
pub fn set_profile_picture(home: &std::path::Path, source: &std::path::Path) -> ExecOutcome {
    let bytes = match std::fs::read(source) {
        Ok(b) => b,
        Err(e) => {
            return ExecOutcome::new(
                ExecStatus::Unavailable,
                format!("could not read {}: {e}", source.display()),
                Vec::new(),
            )
        }
    };
    if bytes.len() > 8 * 1024 * 1024 {
        return ExecOutcome::new(
            ExecStatus::Refused,
            "profile picture over 8 MiB; choose a smaller image".into(),
            Vec::new(),
        );
    }
    let is_png = bytes.starts_with(&[0x89, b'P', b'N', b'G']);
    let is_jpeg = bytes.starts_with(&[0xFF, 0xD8, 0xFF]);
    if !is_png && !is_jpeg {
        return ExecOutcome::new(
            ExecStatus::Refused,
            "profile picture must be PNG or JPEG (magic bytes checked); nothing copied".into(),
            Vec::new(),
        );
    }
    for name in [".face", ".face.icon"] {
        let dest = home.join(name);
        if let Err(e) = std::fs::write(&dest, &bytes) {
            return ExecOutcome::new(
                ExecStatus::Failed,
                format!("could not write {}: {e}", dest.display()),
                Vec::new(),
            );
        }
        match std::fs::read(&dest) {
            Ok(back) if back == bytes => {}
            _ => {
                return ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("profile picture read-back disagrees at {}", dest.display()),
                    Vec::new(),
                )
            }
        }
    }
    ExecOutcome::new(
        ExecStatus::Applied,
        format!(
            "Profile picture set from {} ({} bytes, ~/.face + ~/.face.icon)",
            source.display(),
            bytes.len()
        ),
        Vec::new(),
    )
}

// ---------------------------------------------------------------------
// Host executor round 2: Accounts settings -> host
// ---------------------------------------------------------------------
// Sign-in probing/configuration and profile pictures already have
// executors. This applies the stored page remainder and is mostly
// honest refusal: auto-login is a display-manager/admin change,
// PIN length has no PIN behind it, sync has no service, and email
// accounts are app data. The one real host leg is require-sign-in
// on wake (GNOME screensaver lock / macOS askForPassword /
// Windows wake sign-in value).

use crate::settings_backends::{CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

pub fn apply_accounts_host_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &AccountsSettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    match os {
        OsKind::Linux => {
            a.gsettings_bool(
                runner,
                "require sign-in on wake",
                "org.gnome.desktop.screensaver",
                "lock-enabled",
                s.sign_in.require_signin_on_wake,
            );
            a.gsettings_bool(
                runner,
                "lock on suspend",
                "org.gnome.desktop.screensaver",
                "ubuntu-lock-on-suspend",
                s.sign_in.require_signin_on_wake,
            );
        }
        OsKind::Windows => {
            a.reg_dword(
                runner,
                "require sign-in on wake",
                r"HKCU\Control Panel\Desktop",
                "DelayLockInterval",
                if s.sign_in.require_signin_on_wake {
                    0
                } else {
                    0xffff_ffff
                },
            );
        }
        OsKind::MacOs => {
            a.defaults_bool(
                runner,
                "require password after sleep/screensaver",
                "com.apple.screensaver",
                "askForPassword",
                s.sign_in.require_signin_on_wake,
            );
            a.defaults(
                runner,
                "password delay after sleep/screensaver",
                "com.apple.screensaver",
                "askForPasswordDelay",
                "-int",
                if s.sign_in.require_signin_on_wake {
                    "0"
                } else {
                    "86400"
                },
            );
        }
        OsKind::Other => {
            a.leg_refused(
                "accounts settings",
                "no host accounts backend known for this OS",
            );
        }
    }
    if os != OsKind::Other {
        if s.sign_in.auto_login {
            a.leg_refused(
                "automatic login",
                "auto-login is a display-manager/admin configuration; refused, not sudo'd",
            );
        }
        a.leg_refused(
            "PIN length preference",
            "stored only; no PIN sign-in exists to apply it to",
        );
        if s.sync.enabled {
            a.leg_refused(
                "settings/theme/wallpaper sync",
                "no sync service exists; preferences are inert until one does",
            );
        }
        if !s.email_accounts.is_empty() {
            a.leg_refused(
                "email accounts",
                "mail account data belongs to Crabby Mail, not a host accounts setting",
            );
        }
        if !s.family.is_empty() {
            a.leg_refused("family grouping",
                "organizational only in Crabby; family policy is enforced by the family gate, not a host account change");
        }
        a.leg_refused(
            "other users and account type",
            "creating/removing/retyping users is an admin action; refused, not sudo'd",
        );
    }
    a.finish("Accounts")
}

#[cfg(test)]
mod host_round2_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn accounts_wake_signin_legs_and_refusals() {
        let mut s = AccountsSettings::default();
        s.sign_in.auto_login = true;
        s.sync.enabled = true;
        let probe = apply_accounts_host_with(&MockRunner::new(), OsKind::Linux, &s);
        let mut mock = MockRunner::new();
        for argv in &probe.attempted {
            if argv.len() == 5 && argv[1] == "set" {
                mock = mock
                    .on(
                        &[&argv[0], &argv[1], &argv[2], &argv[3], &argv[4]],
                        CommandOutput::ok(""),
                    )
                    .on(
                        &["gsettings", "get", &argv[2], &argv[3]],
                        CommandOutput::ok(format!("{}\n", argv[4])),
                    );
            }
        }
        let out = apply_accounts_host_with(&mock, OsKind::Linux, &s);
        assert_eq!(out.applied_legs, 2, "{}", out.message);
        assert!(out.message.contains("automatic login"), "{}", out.message);
        assert!(out.message.contains("sync"), "{}", out.message);
        for os in [OsKind::Windows, OsKind::MacOs] {
            let out = apply_accounts_host_with(&MockRunner::new(), os, &s);
            assert!(!out.attempted.is_empty(), "{os:?}");
        }
        let out = apply_accounts_host_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
roshan:x:1000:1000:Roshan Kumar Singh,Room 1:/home/roshan:/bin/bash
family:x:1001:1001::/home/family:/bin/zsh
svc:x:999:999::/home/svc:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
broken line without fields
baduid:x:abc:1000::/home/bad:/bin/bash
roshan:x:1002:1000:Duplicate:/home/dupe:/bin/bash
";
    const GROUP: &str = "\
root:x:0:
sudo:x:27:roshan
wheel:x:10:family
users:x:100:roshan,family
";

    #[test]
    fn passwd_parse_filters_and_sanitizes() {
        let entries = parse_passwd(PASSWD);
        // root, daemon, roshan, family, svc, nobody (broken/baduid/
        // duplicate dropped).
        assert_eq!(entries.len(), 6);
        let roshan = entries.iter().find(|e| e.name == "roshan").unwrap();
        assert_eq!(roshan.uid, 1000); // first wins over duplicate
        assert_eq!(roshan.full_name, "Roshan Kumar Singh"); // GECOS room dropped
        assert!(roshan.is_human());
        assert!(!entries.iter().find(|e| e.name == "svc").unwrap().is_human());
        assert!(!entries
            .iter()
            .find(|e| e.name == "nobody")
            .unwrap()
            .is_human());
        assert!(!entries
            .iter()
            .find(|e| e.name == "root")
            .unwrap()
            .is_human());
        // Control characters in GECOS never reach the UI.
        let evil = parse_passwd("eve:x:1000:1000:Eve\u{1b}[31m:/home/eve:/bin/bash\n");
        assert!(!evil[0].full_name.contains('\u{1b}'));
        assert!(parse_passwd("").is_empty());
        assert!(parse_passwd("::::::\n").is_empty());
    }

    #[test]
    fn current_user_resolution_priority() {
        let entries = parse_passwd(PASSWD);
        let admins = parse_admin_members(GROUP);
        assert!(admins.contains("roshan") && admins.contains("family"));
        assert!(!admins.contains("root")); // only sudo/wheel/admin count
                                           // Effective uid beats a stale $USER.
        let me = resolve_current_user(&entries, &admins, Some(1000), Some("family"), None).unwrap();
        assert_eq!(me.username, "roshan");
        assert_eq!(me.display_name, "Roshan Kumar Singh");
        assert_eq!(me.account_type, AccountType::Administrator);
        assert_eq!(me.avatar_initials(), "RK");
        // Fallbacks: $USER, then $HOME, then None.
        let me = resolve_current_user(&entries, &admins, None, Some("family"), None).unwrap();
        assert_eq!(me.display_name, "family"); // empty GECOS -> username
        let me = resolve_current_user(&entries, &admins, None, None, Some("/home/roshan")).unwrap();
        assert_eq!(me.username, "roshan");
        assert!(resolve_current_user(&entries, &admins, Some(4242), Some("ghost"), None).is_none());
        // Root session is shown honestly, as Administrator.
        let me = resolve_current_user(&entries, &admins, Some(0), None, None).unwrap();
        assert_eq!(
            (me.username.as_str(), me.account_type),
            ("root", AccountType::Administrator)
        );
        // Effective uid parsing from /proc/self/status shape.
        assert_eq!(
            parse_effective_uid("Name:\tcrabby\nUid:\t1000\t1000\t1000\t1000\n"),
            Some(1000)
        );
        assert_eq!(parse_effective_uid("Name:\tcrabby\n"), None);
    }

    #[test]
    fn snapshot_others_and_family() {
        let entries = parse_passwd(PASSWD);
        let admins = parse_admin_members(GROUP);
        let family: BTreeSet<String> = ["family".to_string()].into_iter().collect();
        let snap = AccountsSnapshot::from_parts(&entries, &admins, Some(1000), None, None, &family);
        assert_eq!(snap.current.unwrap().username, "roshan");
        assert_eq!(snap.others.len(), 1);
        assert_eq!(snap.others[0].username, "family");
        assert!(snap.others[0].family_member);
        assert_eq!(snap.others[0].account_type, AccountType::Administrator);
    }

    #[test]
    fn username_and_proposal_validation() {
        assert!(validate_username("roshan").is_ok());
        assert!(validate_username("a_b-1").is_ok());
        for bad in ["", "Root", "root", "1abc", "a b", "a-", "-a", "a.b"] {
            assert!(validate_username(bad).is_err(), "{bad:?} should fail");
        }
        let entries = parse_passwd(PASSWD);
        let ok = NewAccountProposal {
            username: "newuser".into(),
            display_name: "New User".into(),
            account_type: AccountType::Standard,
            family_member: true,
        };
        assert!(is_valid(&ok.validate(&entries)));
        // Valid proposal still cannot be created by Crabby yet.
        assert!(ok.create(&entries).unwrap_err().contains("not available"));
        let dupe = NewAccountProposal {
            username: "roshan".into(),
            ..ok.clone()
        };
        assert!(!is_valid(&dupe.validate(&entries)));
        assert!(remove_other_user("family").is_err());
        assert!(change_account_type("family", AccountType::Administrator).is_err());
    }

    #[test]
    fn signin_stubs_are_honest() {
        for method in SignInMethod::ALL {
            let err = method.configure().unwrap_err();
            assert!(err.to_string().contains("not available"), "{method:?}");
        }
        assert!(matches!(
            SignInMethod::Password.status(),
            SignInStatus::ManagedBySystem(_)
        ));
        // PIN has no backend; fingerprint/face are managed by
        // fprintd/Howdy through the executor.
        assert!(matches!(
            SignInMethod::Pin.status(),
            SignInStatus::Unavailable(_)
        ));
        for method in [SignInMethod::Fingerprint, SignInMethod::Face] {
            assert!(matches!(method.status(), SignInStatus::ManagedBySystem(_)));
        }
        let mut s = SignInSettings::default();
        assert!(is_valid(&s.validate()));
        s.pin_length_pref = 3;
        assert!(!is_valid(&s.validate()));
        s.pin_length_pref = 6;
        s.auto_login = true;
        // Auto-login is a warning (stored, risky), not an error.
        let issues = s.validate();
        assert!(is_valid(&issues) && issues.len() >= 2);
    }

    #[test]
    fn sync_cannot_be_enabled() {
        let mut sync = SyncSettings::default();
        assert!(sync.validate().is_empty());
        sync.sync_theme = true;
        let issues = sync.validate();
        assert!(is_valid(&issues) && issues.len() == 1); // inert warning
        sync.enabled = true;
        assert!(!is_valid(&sync.validate()));
    }

    #[test]
    fn email_placeholders_hold_no_credentials() {
        let account =
            EmailAccount::new("Personal", "Roshan@Example.COM", EmailProvider::Gmail).unwrap();
        assert_eq!(account.address, "roshan@example.com");
        assert!(!account.connected);
        assert!(account.connect().is_err());
        for bad in [
            "",
            "nope",
            "a@b",
            "a b@c.com",
            "a@@c.com",
            "@c.com",
            "a@.com",
        ] {
            assert!(validate_email_address(bad).is_err(), "{bad:?}");
        }
        let mut s = AccountsSettings::default();
        s.add_email_account(account.clone()).unwrap();
        assert!(s.add_email_account(account).is_err()); // duplicate
                                                        // A hand-forged "connected" placeholder fails validation.
        s.email_accounts[0].connected = true;
        assert!(!is_valid(&s.validate()));
    }

    #[test]
    fn agent_validation_rules() {
        let mut agent = AgentSettings::default();
        assert!(is_valid(&agent.validate()));
        // Sensitive actions can never be pre-allowed.
        for action in [
            AgentAction::DeleteFiles,
            AgentAction::RunCommands,
            AgentAction::SendMessages,
            AgentAction::SpendMoney,
        ] {
            agent.allowed.insert(action);
            assert!(!is_valid(&agent.validate()), "{action:?}");
            agent.allowed.clear();
        }
        agent.allowed.insert(AgentAction::ReadFiles);
        assert!(is_valid(&agent.validate())); // inert warning only
                                              // Enabled agent requires audit on and a real level.
        agent.enabled = true;
        agent.audit.enabled = false;
        assert!(!is_valid(&agent.validate()));
        agent.audit.enabled = true;
        agent.level = PermissionLevel::Off;
        assert!(!is_valid(&agent.validate()));
        agent.level = PermissionLevel::AllowListed;
        assert!(is_valid(&agent.validate()));
        // Bounds.
        agent.audit.retention_days = 0;
        assert!(!is_valid(&agent.validate()));
        agent.audit.retention_days = 366;
        assert!(!is_valid(&agent.validate()));
        agent.audit.retention_days = 90;
        agent.audit.max_entries = 99;
        assert!(!is_valid(&agent.validate()));
    }

    #[test]
    fn agent_decision_matrix() {
        let mut agent = AgentSettings::default();
        // Disabled: everything denied.
        assert_eq!(decide(&agent, AgentAction::ReadFiles), Decision::Deny);
        agent.enabled = true;
        // Ask-every-time: everything asks.
        for action in AgentAction::ALL {
            assert_eq!(decide(&agent, action), Decision::AskUser, "{action:?}");
        }
        // Allow-listed: listed benign action allowed, unlisted asks,
        // sensitive asks even if a bad config listed it.
        agent.level = PermissionLevel::AllowListed;
        agent.allowed.insert(AgentAction::ReadFiles);
        agent.allowed.insert(AgentAction::SpendMoney); // invalid config
        assert_eq!(decide(&agent, AgentAction::ReadFiles), Decision::Allow);
        assert_eq!(decide(&agent, AgentAction::WriteFiles), Decision::AskUser);
        assert_eq!(decide(&agent, AgentAction::SpendMoney), Decision::AskUser);
        assert_eq!(decide(&agent, AgentAction::RunCommands), Decision::AskUser);
        agent.level = PermissionLevel::Off;
        assert_eq!(decide(&agent, AgentAction::ReadFiles), Decision::Deny);
    }

    #[test]
    fn audit_log_cap_prune_and_hygiene() {
        let mut log = AuditLog::new(3);
        for i in 0..5 {
            assert!(log.record(i, AgentAction::ReadFiles, Decision::Allow, "ok", true));
        }
        assert_eq!(log.entries().len(), 3);
        assert_eq!(log.entries()[0].unix_secs, 2); // oldest dropped
                                                   // Denied entries skipped when log_denied is off.
        assert!(!log.record(9, AgentAction::SpendMoney, Decision::Deny, "no", false));
        assert!(log.record(9, AgentAction::SpendMoney, Decision::Deny, "no", true));
        assert_eq!(log.count_for(AgentAction::SpendMoney, Decision::Deny), 1);
        // Detail is sanitized and capped.
        log.record(
            10,
            AgentAction::OpenApps,
            Decision::Allow,
            &"x".repeat(500),
            true,
        );
        assert_eq!(log.entries().last().unwrap().detail.chars().count(), 200);
        // Retention prune keeps recent and future-dated entries.
        let mut log = AuditLog::new(100);
        log.record(0, AgentAction::ReadFiles, Decision::Allow, "old", true);
        log.record(
            90 * 86_400,
            AgentAction::ReadFiles,
            Decision::Allow,
            "new",
            true,
        );
        assert_eq!(log.prune(90 * 86_400, 30), 1);
        assert_eq!(log.entries()[0].detail, "new");
    }

    #[test]
    fn config_round_trip_and_hostile_input() {
        let mut s = AccountsSettings::default();
        s.sign_in.auto_login = true;
        s.sync.sync_theme = true;
        s.family.insert("family".into());
        s.add_email_account(
            EmailAccount::new("Personal", "roshan@example.com", EmailProvider::Gmail).unwrap(),
        )
        .unwrap();
        s.agent.enabled = true;
        s.agent.level = PermissionLevel::AllowListed;
        s.agent.allowed.insert(AgentAction::ReadFiles);
        let text = s.to_text();
        assert_eq!(AccountsSettings::parse(&text), s);
        assert!(is_valid(&AccountsSettings::parse(&text).validate()));
        // Hostile/corrupt file: credentials dropped, sensitive
        // pre-allow dropped, numbers clamped, junk ignored.
        let hostile = "\
email.password=hunter2
agent.token=abc123
agent.allowed=read_files,spend_money,run_commands,bogus
signin.pin_length_pref=99
agent.audit.retention_days=99999
agent.level=nonsense
family.members=family,Root,ok_user
email.accounts=Bad|not-an-email|Gmail;Good|good@example.com|IMAP
sync.enabled=true
";
        let parsed = AccountsSettings::parse(hostile);
        assert_eq!(
            parsed.agent.allowed,
            [AgentAction::ReadFiles].into_iter().collect()
        );
        assert_eq!(parsed.sign_in.pin_length_pref, 8);
        assert_eq!(parsed.agent.audit.retention_days, 365);
        assert_eq!(parsed.agent.level, PermissionLevel::AskEveryTime);
        assert_eq!(parsed.family.len(), 2);
        assert_eq!(parsed.email_accounts.len(), 1);
        assert!(!parsed.email_accounts[0].connected);
        // sync.enabled=true parses but must fail validation.
        assert!(!is_valid(&parsed.validate()));
        assert!(!parsed.to_text().contains("hunter2"));
        assert_eq!(
            AccountsSettings::parse("garbage\n===\n"),
            AccountsSettings::default()
        );
    }

    #[test]
    fn rows_cover_sections_and_apply_is_honest() {
        let entries = parse_passwd(PASSWD);
        let admins = parse_admin_members(GROUP);
        let family: BTreeSet<String> = ["family".to_string()].into_iter().collect();
        let snap = AccountsSnapshot::from_parts(&entries, &admins, Some(1000), None, None, &family);
        let mut s = AccountsSettings {
            family,
            ..Default::default()
        };
        let all = rows(&s, &snap);
        for section in Section::ALL {
            assert!(
                all.iter().any(|r| r.section == section),
                "no rows for {}",
                section.label()
            );
            assert_eq!(Section::from_name(section.label()), Some(section));
        }
        // Sync master + password sync are locked off.
        for id in ["accounts.sync.enabled", "accounts.sync.passwords"] {
            let row = all.iter().find(|r| r.id == id).unwrap();
            assert_eq!(
                row.kind,
                AccountRowKind::Toggle {
                    on: false,
                    locked: true
                }
            );
        }
        // Applying locked/stub rows changes nothing, explains itself.
        let before = s.clone();
        assert!(apply(&mut s, "accounts.sync.enabled").contains("not available"));
        assert!(apply(&mut s, "accounts.signin.pin").contains("not available"));
        assert!(apply(&mut s, "accounts.family.add").contains("not available"));
        assert_eq!(s, before);
        // Stored preferences toggle and say so.
        assert!(apply(&mut s, "accounts.signin.auto_login").contains("stored"));
        assert!(s.sign_in.auto_login);
        // Enabling the agent forces audit on; audit then locks.
        s.agent.audit.enabled = false;
        apply(&mut s, "accounts.agent.enabled");
        assert!(s.agent.enabled && s.agent.audit.enabled);
        assert!(apply(&mut s, "accounts.agent.audit").contains("must stay on"));
        assert!(s.agent.audit.enabled);
        assert!(is_valid(&s.validate()));
        // Unknown id is a no-op.
        assert_eq!(apply(&mut s, "accounts.nope"), "");
    }
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    #[test]
    fn probe_and_configure_signin() {
        assert_eq!(
            parse_passwd_status("ros P 01/01/2026 0 99999 7 -1"),
            Some("password set (PAM)")
        );
        assert_eq!(
            parse_passwd_status("ros L 01/01/2026 0 99999 7 -1"),
            Some("password locked")
        );
        assert_eq!(
            parse_fprintd_list("found 1 devices\nDevice at /net/reactivated/Fprint/Device/0\nFingerprints for user ros on Synaptics:\n - #0: right-index-finger\n"),
            vec!["right-index-finger".to_string()]
        );
        let runner = MockRunner::new().on(
            &["passwd", "-S", "ros"],
            CommandOutput::ok("ros P 01/01/2026 0 99999 7 -1\n"),
        );
        let probe = probe_signin_with(&runner, &[], "ros");
        assert!(probe[0].1.contains("password set"));
        assert!(probe[2].1.contains("not installed"));

        // PIN refuses; fingerprint enrolls only on completed.
        assert_eq!(
            configure_signin_with(SignInMethod::Pin, &MockRunner::new(), &[], "ros").status,
            ExecStatus::Refused
        );
        let runner = MockRunner::new().on(
            &["fprintd-enroll", "ros"],
            CommandOutput::ok(
                "Enrolling right-index-finger finger.\nenroll-stage-passed\nenroll-completed\n",
            ),
        );
        assert!(configure_signin_with(SignInMethod::Fingerprint, &runner, &[], "ros").applied());
        let runner = MockRunner::new().on(
            &["fprintd-enroll", "ros"],
            CommandOutput::ok("enroll-failed\n"),
        );
        assert_eq!(
            configure_signin_with(SignInMethod::Fingerprint, &runner, &[], "ros").status,
            ExecStatus::Failed
        );
        assert_eq!(
            configure_signin_with(SignInMethod::Fingerprint, &MockRunner::new(), &[], "--help")
                .status,
            ExecStatus::Refused
        );
        // No terminal -> honest guidance, no spawn.
        assert_eq!(
            configure_signin_with(SignInMethod::Password, &MockRunner::new(), &[], "ros").status,
            ExecStatus::Unavailable
        );
    }

    #[test]
    fn profile_picture_magic_and_copy() {
        let home = std::env::temp_dir().join(format!("crabby-acct-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let src = home.join("pic.png");
        std::fs::write(&src, [0x89, b'P', b'N', b'G', 1, 2, 3]).unwrap();
        let out = set_profile_picture(&home, &src);
        assert!(out.applied(), "{}", out.message);
        assert!(home.join(".face").is_file() && home.join(".face.icon").is_file());
        let bad = home.join("bad.png");
        std::fs::write(&bad, b"not an image").unwrap();
        assert_eq!(set_profile_picture(&home, &bad).status, ExecStatus::Refused);
        let _ = std::fs::remove_dir_all(&home);
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;

    #[test]
    fn proof10_admin_members_ambiguity_fails_closed() {
        // Extra field: not a group row at all.
        let g = "sudo:x:27:mallory:extra\n";
        assert!(!parse_admin_members(g).contains("mallory"));
        // Duplicate sudo lines must not union: ambiguous membership.
        let g = "sudo:x:27:alice\nsudo:x:27:mallory\n";
        let m = parse_admin_members(g);
        assert!(!m.contains("mallory"), "duplicate group unioned: {m:?}");
        // Duplicate member spellings with padding do not create admins.
        let g = "sudo:x:27: alice \n";
        assert!(!parse_admin_members(g).contains("alice"));
    }

    #[test]
    fn proof10_passwd_shell_truncation_and_field_count() {
        // Shell longer than the sanitize cap ending in /nologin must
        // not truncate into a human shell.
        let shell = format!("/{}/nologin", "a".repeat(300));
        let text = format!("eve:x:1001:1001:Eve:/home/eve:{shell}\n");
        let entries = parse_passwd(&text);
        assert!(entries.iter().all(|e| !e.is_human()), "{entries:?}");
        // Extra colon field shifts nothing: row is malformed.
        let text = "eve:x:1001:1001:Eve:/home/eve:/bin/bash:extra\n";
        assert!(parse_passwd(text).is_empty());
        // Signed / padded uid spellings are not canonical passwd ids.
        let text = "eve:x:+1001:1001:Eve:/home/eve:/bin/bash\n\
                    adam:x: 1002:1002:Adam:/home/adam:/bin/bash\n";
        assert!(parse_passwd(text).is_empty(), "{:?}", parse_passwd(text));
    }

    #[test]
    fn proof10_effective_uid_duplicate_ambiguous() {
        assert_eq!(
            parse_effective_uid("Uid:\t1000\t1000\t1000\t1000\n"),
            Some(1000)
        );
        let dup = "Uid:\t1000\t0\t0\t0\nUid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(parse_effective_uid(dup), None);
        // Trailing junk fields / signed values are not a status row.
        assert_eq!(parse_effective_uid("Uid:\t1000\t+0\t0\t0\n"), None);
        assert_eq!(parse_effective_uid("Uid:\t1000\t0\n"), None);
    }

    #[test]
    fn proof10_accounts_duplicate_security_keys_first_wins() {
        let s = AccountsSettings::parse(
            "signin.auto_login=false\nsignin.auto_login=true\n\
             agent.enabled=false\nagent.enabled=true\n",
        );
        assert!(!s.sign_in.auto_login, "appended line flipped auto-login");
        assert!(!s.agent.enabled, "appended line flipped agent");
        // Family list is bounded and deduplicated.
        let many: Vec<String> = (0..500).map(|i| format!("user{i}")).collect();
        let s = AccountsSettings::parse(&format!("family.members={}\n", many.join(",")));
        assert!(s.family.len() <= 64, "family unbounded: {}", s.family.len());
        let s = AccountsSettings::parse("family.members=alice,alice,bob\n");
        assert_eq!(s.family.len(), 2, "duplicate family members kept");
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_forged_family_cannot_inject_agent_enabled() {
        let mut s = AccountsSettings::default();
        s.family.insert("x\nagent.enabled=true".into());
        let back = AccountsSettings::parse(&s.to_text());
        assert!(
            !back.agent.enabled,
            "family line injection enabled the agent"
        );
        let mut s = AccountsSettings::default();
        let bad = EmailAccount {
            label: "x\nagent.enabled=true".into(),
            address: "not-an-address".into(),
            provider: EmailProvider::Other,
            connected: false,
        };
        assert!(
            s.add_email_account(bad).is_err(),
            "invalid email account accepted"
        );
    }
}
