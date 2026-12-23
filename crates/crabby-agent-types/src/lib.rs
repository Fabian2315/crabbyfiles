//! Shared semantic-agent vocabulary for the Crabby suite.
//!
//! Why a separate crate instead of living in `crabby-agent`: the bus
//! crate depends on `crabby-core` and the app facades, so types the
//! facades themselves use cannot live there without a dependency
//! cycle. This crate has **zero dependencies** and sits below every
//! facade; facades re-export these types under their historical names
//! (`Access`, `Permission`, `AgentPermissions`, ...) so callers do not
//! change. See `docs/AGENT_SECURITY_MODEL.md` for the model and the
//! migration recipe for facades not yet migrated.
//!
//! The vocabulary, deliberately small:
//! - [`PermissionLevel`] — ordered grant strength, including `Deny`
//!   (an explicit carve-out that beats a broader grant).
//! - [`AgentPermissions`] — the boolean facade grant shape
//!   (read / sensitive-read / control / confirmation).
//! - [`ActionInfo`] — one catalog entry describing an action.
//! - [`Plan`] + [`Confirmation`] — dry-run description and the
//!   confirmation gate state.
//! - [`AuditEntry`] / [`AuditOutcome`] — one append-only audit record.
//! - [`AgentError`] — the shared error taxonomy.
//! - [`SessionQuota`] — per-session request/mutation caps + expiry.
//! - [`is_sensitive_file_name`] / [`windows_unsafe_name_reason`] —
//!   name checks every file-touching facade should apply on all
//!   platforms, so a grant made on Linux cannot be used to plant or
//!   read names that are dangerous on Windows.

use std::path::PathBuf;

pub mod security;
pub use security::{
    classify_file_name, constant_time_eq, grant_pattern_matches, is_invisible_format_char,
    is_sensitive_path, redact_secrets, truncate_labelled, validate_action_id, validate_actor_id,
    validate_bounded_text, validate_grant_pattern, ConfirmationRecord, NameClass, QuotaCounter,
    RateWindow, ScopedGrant, TokenError, TokenState,
};

/// Ordered grant strength. `Deny` is an explicit carve-out: a nested
/// `Deny` grant inside a broader read/write grant wins for its subtree
/// (longest-match resolution in the file facade). `Operator`/`Admin`
/// are the system-tool levels (services/devices); for file roots they
/// simply satisfy `ReadWrite`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum PermissionLevel {
    #[default]
    Deny,
    ReadOnly,
    ReadWrite,
    Operator,
    Admin,
}

impl PermissionLevel {
    pub fn label(self) -> &'static str {
        match self {
            PermissionLevel::Deny => "denied",
            PermissionLevel::ReadOnly => "read-only",
            PermissionLevel::ReadWrite => "read-write",
            PermissionLevel::Operator => "operator",
            PermissionLevel::Admin => "administrator",
        }
    }

    /// Does this grant satisfy `needed`? `Deny` satisfies nothing
    /// except an explicit `Deny` requirement (which no action has).
    pub fn allows(self, needed: PermissionLevel) -> bool {
        // `Deny` as a requirement is a carve-out, not a level any
        // grant satisfies: nothing allows it, so a longest-match
        // `Deny` subtree can never be satisfied by a broader grant.
        needed != PermissionLevel::Deny && self >= needed
    }
}

/// The boolean grant shape shared by the per-app facades. Sensitive
/// reads (note bodies, clipboard secrets, credential files) are a
/// separate grant from ordinary reads on purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentPermissions {
    pub can_read: bool,
    /// Bodies/secrets/credential material. Separate from `can_read`;
    /// every sensitive read should be audited.
    pub can_read_sensitive: bool,
    pub can_control: bool,
    /// Control actions additionally need explicit confirmation.
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    /// Read-only by default; control and sensitive reads must be
    /// granted explicitly.
    fn default() -> Self {
        Self {
            can_read: true,
            can_read_sensitive: false,
            can_control: false,
            require_confirmation: true,
        }
    }
}

impl AgentPermissions {
    pub fn read_only() -> Self {
        Self::default()
    }

    pub fn denied() -> Self {
        Self {
            can_read: false,
            can_read_sensitive: false,
            can_control: false,
            require_confirmation: true,
        }
    }

    /// Coarse level this grant amounts to, for catalogs/UIs.
    pub fn level(&self) -> PermissionLevel {
        if self.can_control {
            PermissionLevel::ReadWrite
        } else if self.can_read {
            PermissionLevel::ReadOnly
        } else {
            PermissionLevel::Deny
        }
    }
}

/// One catalog entry: what an action is and whether this caller may
/// run it right now.
#[derive(Clone, PartialEq, Eq)]
pub struct ActionInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub allowed: bool,
    pub requires_confirmation: bool,
    /// Why not allowed / what confirmation is needed; empty if plain.
    pub reason: String,
    pub mutates: bool,
    pub level: PermissionLevel,
}

// Debug must never leak secrets/paths into logs: description,
// reason, detail, undo note and raw paths are omitted/redacted.
impl std::fmt::Debug for ActionInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActionInfo")
            .field("name", &self.name)
            .field("allowed", &self.allowed)
            .field("requires_confirmation", &self.requires_confirmation)
            .field("mutates", &self.mutates)
            .field("level", &self.level)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Plan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Plan")
            .field("action", &self.action)
            .field("mutates", &self.mutates)
            .field("requires_confirmation", &self.requires_confirmation)
            .field("paths", &self.paths.len())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEntry")
            .field("seq", &self.seq)
            .field("at_unix", &self.at_unix)
            .field("action", &self.action)
            .field("paths", &self.paths.len())
            .field("outcome", &self.outcome)
            .field("ok", &self.ok)
            .field("detail", &security::redact_secrets(&self.detail))
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for AgentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AgentError::OutsideRoot { .. } => write!(f, "OutsideRoot {{ path: [redacted] }}"),
            AgentError::NotFound { .. } => write!(f, "NotFound {{ path: [redacted] }}"),
            AgentError::Conflict { .. } => write!(f, "Conflict {{ path: [redacted] }}"),
            AgentError::PermissionDenied { reason } => {
                write!(
                    f,
                    "PermissionDenied {{ reason: {:?} }}",
                    security::redact_secrets(reason)
                )
            }
            AgentError::ConfirmationRequired { action } => {
                write!(f, "ConfirmationRequired {{ action: {action:?} }}")
            }
            AgentError::InvalidInput { reason } => {
                write!(
                    f,
                    "InvalidInput {{ reason: {:?} }}",
                    security::redact_secrets(reason)
                )
            }
            AgentError::LimitExceeded { reason } => {
                write!(
                    f,
                    "LimitExceeded {{ reason: {:?} }}",
                    security::redact_secrets(reason)
                )
            }
            AgentError::QuotaExceeded { reason } => {
                write!(
                    f,
                    "QuotaExceeded {{ reason: {:?} }}",
                    security::redact_secrets(reason)
                )
            }
            AgentError::Expired => write!(f, "Expired"),
            AgentError::NotImplemented { reason } => {
                write!(
                    f,
                    "NotImplemented {{ reason: {:?} }}",
                    security::redact_secrets(reason)
                )
            }
            AgentError::NothingToUndo => write!(f, "NothingToUndo"),
            AgentError::NothingToRedo => write!(f, "NothingToRedo"),
            AgentError::Io { reason } => {
                write!(f, "Io {{ reason: {:?} }}", security::redact_secrets(reason))
            }
        }
    }
}

impl ActionInfo {
    pub fn new(
        name: &'static str,
        description: &'static str,
        allowed: bool,
        requires_confirmation: bool,
        reason: String,
    ) -> Self {
        Self {
            name,
            description,
            allowed,
            requires_confirmation,
            reason,
            mutates: false,
            level: PermissionLevel::ReadOnly,
        }
    }

    pub fn mutating(mut self, level: PermissionLevel) -> Self {
        self.mutates = true;
        self.level = level;
        self
    }

    /// Fail-closed catalog entry: not allowed, reason required.
    pub fn denied(name: &'static str, description: &'static str, reason: String) -> Self {
        Self::new(name, description, false, false, reason)
    }

    /// Structural invariants a catalog must hold; a malformed
    /// entry is treated as denied by hosts rather than trusted.
    pub fn validate(&self) -> Result<(), AgentError> {
        security::validate_action_id(self.name)?;
        if self.description.len() > security::MAX_PLAN_TEXT_BYTES {
            return Err(AgentError::LimitExceeded {
                reason: format!("action {} description too long", self.name),
            });
        }
        if self.mutates && !self.level.allows(PermissionLevel::ReadWrite) {
            // A mutating action catalogued at Deny/ReadOnly would
            // be authorized by a plain read grant if a host
            // trusted the level alone: malformed, fail closed.
            return Err(AgentError::InvalidInput {
                reason: format!(
                    "mutating action {} has level {}",
                    self.name,
                    self.level.label()
                ),
            });
        }
        if self.mutates && self.allowed && !self.requires_confirmation {
            return Err(AgentError::InvalidInput {
                reason: format!(
                    "mutating action {} is allowed without confirmation",
                    self.name
                ),
            });
        }
        if self.allowed && self.level == PermissionLevel::Deny {
            return Err(AgentError::InvalidInput {
                reason: format!("allowed action {} has level denied", self.name),
            });
        }
        if self.description.trim().is_empty() {
            return Err(AgentError::InvalidInput {
                reason: format!("action {} has no description", self.name),
            });
        }
        if !self.allowed && self.requires_confirmation {
            return Err(AgentError::InvalidInput {
                reason: format!("denied action {} is marked confirmation-gated", self.name),
            });
        }
        if !self.allowed && self.reason.is_empty() {
            return Err(AgentError::InvalidInput {
                reason: format!("denied action {} has no reason", self.name),
            });
        }
        if self.reason.len() > security::MAX_PLAN_TEXT_BYTES {
            return Err(AgentError::LimitExceeded {
                reason: format!("action {} reason too long", self.name),
            });
        }
        // Catalog text is rendered in approval/catalog surfaces;
        // control/format characters would forge lines there.
        security::validate_bounded_text(
            "action description",
            self.description,
            security::MAX_PLAN_TEXT_BYTES,
        )?;
        security::validate_bounded_text(
            "action reason",
            &self.reason,
            security::MAX_PLAN_TEXT_BYTES,
        )?;
        Ok(())
    }
}

/// Confirmation gate state for one action invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirmation {
    NotRequired,
    Required,
    Confirmed,
}

impl Confirmation {
    /// Legacy facade shape. WARNING: `confirmed` must come from a
    /// host-owned decision (see `security::ConfirmationRecord`),
    /// never from an agent-supplied argument such as a
    /// `confirmed: true` field in the request. New code should
    /// gate on the record state machine instead of this boolean.
    pub fn for_action(requires_confirmation: bool, confirmed: bool) -> Confirmation {
        match (requires_confirmation, confirmed) {
            (false, _) => Confirmation::NotRequired,
            (true, true) => Confirmation::Confirmed,
            (true, false) => Confirmation::Required,
        }
    }

    /// `Err(ConfirmationRequired)` while the gate is still `Required`.
    pub fn check(self, action: &str) -> Result<(), AgentError> {
        match self {
            Confirmation::Required => Err(AgentError::ConfirmationRequired {
                action: action.to_string(),
            }),
            _ => Ok(()),
        }
    }
}

/// A validated, not-yet-executed action: what *would* happen. Hosts
/// show this in an approval prompt, then execute the same request.
/// `description` is for the human approver; audit trails should record
/// `action` + `paths`, not free-text descriptions that may embed
/// user query text.
#[derive(Clone, PartialEq, Eq)]
pub struct Plan {
    pub action: String,
    pub description: String,
    pub mutates: bool,
    pub requires_confirmation: bool,
    pub paths: Vec<PathBuf>,
}

/// Outcome recorded for every audited attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    Completed,
    Denied,
    Failed,
    DryRun,
}

impl AuditOutcome {
    pub fn label(self) -> &'static str {
        match self {
            AuditOutcome::Completed => "completed",
            AuditOutcome::Denied => "denied",
            AuditOutcome::Failed => "failed",
            AuditOutcome::DryRun => "dry_run",
        }
    }
}

/// One append-only audit record. Superset of the shapes the facades
/// historically defined locally; fields a facade does not use stay at
/// their empty defaults (`seq` 0, no paths, empty actor/target).
#[derive(Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// Monotonic sequence within the owning session, starting at 1
    /// where the facade sequences entries; 0 when it does not.
    pub seq: u64,
    pub at_unix: i64,
    pub actor: String,
    /// Stable machine-readable action/kind name.
    pub action: String,
    /// Target id (service/device/note id) where applicable.
    pub target: String,
    pub paths: Vec<PathBuf>,
    pub outcome: AuditOutcome,
    pub ok: bool,
    pub detail: String,
    /// How a human would undo this, where that applies.
    pub undo_note: String,
    /// Hex hash-chain commitment of the persisted entry, when a
    /// persistent audit file (`foundation::audit`) recorded it;
    /// `None` for in-memory-only entries and for the entry whose
    /// sink write failed.
    pub hash: Option<String>,
}

impl AuditEntry {
    /// The per-app facade shape: time, action, detail, ok, undo note.
    pub fn new(at_unix: i64, action: &str, detail: String, ok: bool, undo_note: &str) -> Self {
        Self {
            seq: 0,
            at_unix,
            actor: String::new(),
            action: action.to_string(),
            target: String::new(),
            paths: Vec::new(),
            outcome: if ok {
                AuditOutcome::Completed
            } else {
                AuditOutcome::Denied
            },
            ok,
            detail,
            undo_note: undo_note.to_string(),
            hash: None,
        }
    }

    /// One JSON object (no trailing newline), for JSON-lines sinks.
    /// Keys keep the file facade's historical spelling
    /// (`unix_time`, `kind`) so existing audit files stay parseable.
    pub fn to_json(&self) -> String {
        // Redacted/bounded even on the historical shape: one
        // hostile entry must not leak a secret or grow a
        // JSON-lines sink without limit. Ordinary entries are
        // byte-identical to before; redaction is idempotent, so
        // hash-chain re-serialization of a stored line matches.
        let bounded = self.redacted();
        let paths: Vec<String> = bounded
            .paths
            .iter()
            .map(|p| format!("\"{}\"", json_escape(&p.to_string_lossy())))
            .collect();
        let hash = match &bounded.hash {
            Some(h) => format!("\"{}\"", json_escape(h)),
            None => "null".to_string(),
        };
        format!(
            "{{\"seq\":{},\"unix_time\":{},\"actor\":\"{}\",\"kind\":\"{}\",\"paths\":[{}],\"outcome\":\"{}\",\"detail\":\"{}\",\"hash\":{}}}",
            bounded.seq,
            bounded.at_unix,
            json_escape(&bounded.actor),
            json_escape(&bounded.action),
            paths.join(","),
            bounded.outcome.label(),
            json_escape(&bounded.detail),
            hash,
        )
    }
}

pub(crate) fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Shared error taxonomy. `PermissionDenied` / `OutsideRoot` /
/// `ConfirmationRequired` / `QuotaExceeded` / `Expired` mean policy
/// said no and nothing was touched; hosts can surface these to the
/// agent so it adjusts instead of retrying blindly.
#[derive(Clone, PartialEq, Eq)]
pub enum AgentError {
    /// Canonical path is not inside any granted root.
    OutsideRoot {
        path: PathBuf,
    },
    PermissionDenied {
        reason: String,
    },
    ConfirmationRequired {
        action: String,
    },
    NotFound {
        path: PathBuf,
    },
    Conflict {
        path: PathBuf,
    },
    InvalidInput {
        reason: String,
    },
    /// A per-request bound (entries/bytes/files) was exceeded.
    LimitExceeded {
        reason: String,
    },
    /// A per-session quota (requests/mutations) is exhausted.
    QuotaExceeded {
        reason: String,
    },
    /// The session grant has expired.
    Expired,
    NotImplemented {
        reason: String,
    },
    NothingToUndo,
    NothingToRedo,
    Io {
        reason: String,
    },
}

impl AgentError {
    /// Policy said no (as opposed to the operation failing).
    pub fn is_denial(&self) -> bool {
        matches!(
            self,
            AgentError::OutsideRoot { .. }
                | AgentError::PermissionDenied { .. }
                | AgentError::ConfirmationRequired { .. }
                | AgentError::QuotaExceeded { .. }
                | AgentError::Expired
        )
    }

    /// Stable machine-readable code for transports (MCP/IPC).
    pub fn code(&self) -> &'static str {
        match self {
            AgentError::OutsideRoot { .. } => "outside_root",
            AgentError::PermissionDenied { .. } => "permission_denied",
            AgentError::ConfirmationRequired { .. } => "confirmation_required",
            AgentError::NotFound { .. } => "not_found",
            AgentError::Conflict { .. } => "conflict",
            AgentError::InvalidInput { .. } => "invalid_input",
            AgentError::LimitExceeded { .. } => "limit_exceeded",
            AgentError::QuotaExceeded { .. } => "quota_exceeded",
            AgentError::Expired => "expired",
            AgentError::NotImplemented { .. } => "not_implemented",
            AgentError::NothingToUndo => "nothing_to_undo",
            AgentError::NothingToRedo => "nothing_to_redo",
            AgentError::Io { .. } => "io",
        }
    }
}

impl std::fmt::Display for AgentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // Display reaches logs and agent-visible errors just
            // like Debug: redact/bound every interpolated value
            // (home paths, secret-shaped reasons) the same way.
            AgentError::OutsideRoot { path } => {
                write!(f, "outside granted roots: {}", shown_path(path))
            }
            AgentError::PermissionDenied { reason } => {
                write!(f, "permission denied: {}", shown_text(reason))
            }
            AgentError::ConfirmationRequired { action } => {
                write!(f, "confirmation required: {}", shown_text(action))
            }
            AgentError::NotFound { path } => write!(f, "not found: {}", shown_path(path)),
            AgentError::Conflict { path } => {
                write!(f, "destination already exists: {}", shown_path(path))
            }
            AgentError::InvalidInput { reason } => {
                write!(f, "invalid input: {}", shown_text(reason))
            }
            AgentError::LimitExceeded { reason } => {
                write!(f, "limit exceeded: {}", shown_text(reason))
            }
            AgentError::QuotaExceeded { reason } => {
                write!(f, "quota exceeded: {}", shown_text(reason))
            }
            AgentError::Expired => write!(f, "agent session grant has expired"),
            AgentError::NotImplemented { reason } => {
                write!(f, "not implemented: {}", shown_text(reason))
            }
            AgentError::NothingToUndo => write!(f, "nothing to undo"),
            AgentError::NothingToRedo => write!(f, "nothing to redo"),
            AgentError::Io { reason } => write!(f, "io error: {}", shown_text(reason)),
        }
    }
}

fn shown_text(text: &str) -> String {
    security::truncate_labelled(&security::redact_secrets(text), 512).0
}

fn shown_path(path: &std::path::Path) -> String {
    shown_text(&path.to_string_lossy())
}

impl std::error::Error for AgentError {}

impl From<std::io::Error> for AgentError {
    fn from(e: std::io::Error) -> AgentError {
        AgentError::Io {
            reason: e.to_string(),
        }
    }
}

/// Per-session caps. Defaults are generous (a long interactive
/// session never notices) but finite, so a runaway or hostile agent
/// cannot loop forever, grow the audit log without bound, or keep a
/// grant alive indefinitely when the host set an expiry.
/// `0` means unlimited for the numeric caps (host opt-out).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionQuota {
    /// Total requests (plans + executions) in the session.
    pub max_requests: u64,
    /// Total mutating executions in the session.
    pub max_mutations: u64,
    /// Unix time after which every request is `Expired`.
    pub expires_at_unix: Option<i64>,
}

impl Default for SessionQuota {
    fn default() -> Self {
        Self {
            max_requests: 100_000,
            max_mutations: 10_000,
            expires_at_unix: None,
        }
    }
}

impl SessionQuota {
    pub fn unlimited() -> Self {
        Self {
            max_requests: 0,
            max_mutations: 0,
            expires_at_unix: None,
        }
    }

    /// Check counters *before* running request number
    /// `requests_done + 1`. `mutating` counts against the mutation cap.
    pub fn check(
        &self,
        requests_done: u64,
        mutations_done: u64,
        mutating: bool,
        now_unix: i64,
    ) -> Result<(), AgentError> {
        if let Some(expiry) = self.expires_at_unix {
            if now_unix >= expiry {
                return Err(AgentError::Expired);
            }
        }
        if self.max_requests > 0 && requests_done >= self.max_requests {
            return Err(AgentError::QuotaExceeded {
                reason: format!("session request cap {} reached", self.max_requests),
            });
        }
        if mutating && self.max_mutations > 0 && mutations_done >= self.max_mutations {
            return Err(AgentError::QuotaExceeded {
                reason: format!("session mutation cap {} reached", self.max_mutations),
            });
        }
        Ok(())
    }

    /// A quota with no unlimited dimensions: `0` caps become the
    /// finite defaults. Hosts that did not explicitly opt out of
    /// limits should use this so a zeroed config cannot silently
    /// mean "unbounded".
    pub fn bounded(self) -> Self {
        let defaults = SessionQuota::default();
        Self {
            max_requests: if self.max_requests == 0 {
                defaults.max_requests
            } else {
                self.max_requests
            },
            max_mutations: if self.max_mutations == 0 {
                defaults.max_mutations
            } else {
                self.max_mutations
            },
            expires_at_unix: self.expires_at_unix,
        }
    }

    pub fn is_expired(&self, now_unix: i64) -> bool {
        self.expires_at_unix.is_some_and(|e| now_unix >= e)
    }
}

/// Credential/secret file names that a plain read grant must not
/// expose. Matched case-insensitively; a non-bare name is judged
/// component by component (both separator spellings), and
/// Windows aliasing (ADS, trailing dot/space) and invisible
/// format characters are normalized before matching. This is
/// a denylist, not a proof: hosts handling real secrets should also
/// use `Deny` roots. Hosts may override per policy
/// (`allow_sensitive_read` in the file facade).
pub fn is_sensitive_file_name(name: &str) -> bool {
    // A non-bare name is judged component by component, with
    // both separator spellings on every platform: a caller that
    // hands this a path fragment (`dir\credentials`) must not
    // get a benign verdict just because the leaf is not at the
    // start of the string.
    if name.contains(['/', '\\']) {
        return name
            .split(['/', '\\'])
            .any(|component| !component.is_empty() && is_sensitive_file_name(component));
    }
    // Alternate data streams: judge every colon segment, so
    // both `.env:stream` and a sensitive stream name hung off a
    // benign file (`notes.txt:.env`) fail closed.
    if name.contains(':') {
        return name
            .split(':')
            .any(|segment| !segment.is_empty() && is_sensitive_file_name(segment));
    }
    // Fullwidth spellings (`credentials．json`, `id＿rsa`,
    // `．env`) render as the ASCII name and some filesystems /
    // sync tools fold them: judge the folded spelling.
    if name.chars().any(|c| ('\u{ff01}'..='\u{ff5e}').contains(&c)) {
        let folded: String = name
            .chars()
            .map(|c| {
                if ('\u{ff01}'..='\u{ff5e}').contains(&c) {
                    char::from_u32(c as u32 - 0xfee0).unwrap_or(c)
                } else {
                    c
                }
            })
            .collect();
        if folded != name {
            return is_sensitive_file_name(&folded);
        }
    }
    // Invisible/format/control characters and Unicode spaces
    // must not split or pad a sensitive name past the lists
    // below (`.e\u{200b}nv`, `.env\u{a0}`): judge the cleaned
    // spelling. Benign names stay benign — cleaning only
    // removes characters that render as nothing (or as a plain
    // space) to a human approver.
    if name.chars().any(|c| {
        c.is_control()
            || security::is_invisible_format_char(c)
            || security::is_combining_mark(c)
            || c.is_whitespace()
    }) {
        let cleaned: String = name
            .chars()
            .filter(|c| {
                !c.is_control()
                    && !security::is_invisible_format_char(*c)
                    && !security::is_combining_mark(*c)
            })
            .map(|c| if c.is_whitespace() { ' ' } else { c })
            .collect();
        if cleaned != name {
            return is_sensitive_file_name(&cleaned);
        }
    }
    // Trailing dots/spaces are stripped by Windows, so `id_rsa.`
    // opens `id_rsa` and must not bypass the check.
    let base = name;
    let base = base.trim_start_matches(' ').trim_end_matches(['.', ' ']);
    // Emacs autosave/lock spellings carry the same secrets:
    // `#.env#`, `.#id_rsa`.
    let base = base
        .strip_prefix(".#")
        .or_else(|| base.strip_prefix('#'))
        .unwrap_or(base);
    let base = base.strip_suffix('#').unwrap_or(base);
    let mut lower = base.to_ascii_lowercase();
    // Backup copies carry the same secrets as the original:
    // `server.pem.bak`, `.npmrc.old`, `.envrc~` must judge as
    // the file they copy, not slip past the suffix/exact lists.
    loop {
        // Archive containers and numbered rotations copy the
        // secret too: `id_rsa.tar.gz`, `server.pem.1`.
        let numbered = lower
            .rsplit_once('.')
            .filter(|(stem, digits)| {
                !stem.is_empty() && !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
            })
            .map(|(stem, _)| stem);
        let stripped = [
            ".bak", ".old", ".orig", ".save", ".swp", ".backup", "~", ".zip", ".tar", ".gz",
            ".tgz", ".bz2", ".xz", ".7z", ".rar", ".zst",
        ]
        .iter()
        .find_map(|suffix| lower.strip_suffix(suffix))
        .or(numbered);
        match stripped {
            Some(stem) if !stem.is_empty() => lower = stem.to_string(),
            _ => break,
        }
    }
    if lower == ".env"
        || lower.starts_with(".env.")
        || lower.starts_with(".env-")
        || lower.starts_with(".env_")
        || matches!(
            lower.as_str(),
            "env.production" | "env.staging" | "env.development" | "env.local" | "env.test"
        )
        || lower.ends_with(".env")
    {
        return true;
    }
    const EXACT: &[&str] = &[
        ".npmrc",
        ".netrc",
        "_netrc",
        ".pypirc",
        ".git-credentials",
        ".dockercfg",
        "credentials",
        "credentials.json",
        "secrets.json",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "id_ecdsa_sk",
        "id_ed25519_sk",
        // Credential directories: callers check every path
        // component, so `notes.txt -> ../.ssh/config` and a
        // tree copy containing `.aws/` are judged by the
        // directory even when the leaf name is benign.
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".docker",
        ".azure",
        ".password-store",
        ".envrc",
        ".pgpass",
        ".my.cnf",
        ".boto",
        ".htpasswd",
        "htpasswd",
        "kubeconfig",
        ".kubeconfig",
        "auth.json",
        "terraform.tfstate",
        "wallet.dat",
        ".keyring",
        "shadow",
        "gshadow",
        ".vault-token",
        ".terraformrc",
        "credentials.toml",
        "secrets.toml",
        "secrets.yaml",
        "secrets.yml",
        ".yarnrc.yml",
        "pip.conf",
        "client_secret.json",
        "client_secrets.json",
        "service_account.json",
        "private_key.json",
        "secret.json",
        "secrets",
        "aws-credentials",
        "token.txt",
        "access_token.txt",
        "refresh_token.json",
        "session.json",
        "cookies.txt",
        "wallet.json",
        "keystore.json",
        "kubeconfig.yaml",
        "logins.json",
        "key4.db",
        "login data",
        "cookies",
        "api_key",
        "secret_key",
        "private_key",
        "access_token",
        "auth_token",
        "session_token",
        "master_key",
        ".git",
        "web data",
        "hosts.yml",
        ".s3cfg",
        ".bash_history",
        ".zsh_history",
        ".mysql_history",
        ".psql_history",
    ];
    if EXACT.contains(&lower.as_str()) {
        return true;
    }
    // Private-key / credential-store extensions and key-file prefixes
    // (id_rsa.pub is the public half and stays readable).
    if lower.ends_with(".pub") {
        let stem = &lower[..lower.len() - 4];
        if [
            "id_rsa",
            "id_dsa",
            "id_ecdsa",
            "id_ed25519",
            "id_ecdsa_sk",
            "id_ed25519_sk",
        ]
        .contains(&stem)
        {
            return false;
        }
        // Any other `.pub` is judged by its stem:
        // `credentials.pub`, `server.pem.pub`, and
        // `secret_key.pub` are not SSH public halves, and a
        // `_key`/`-key` stem alone never proved one either.
        // A benign stem (`my_key.pub`) stays readable.
        if is_sensitive_file_name(stem) {
            return true;
        }
    }
    const PREFIXES: &[&str] = &[
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "credentials",
        "service-account",
        "firebase-adminsdk",
        "terraform.tfstate",
        "api_key",
        "secret_key",
        "private_key",
        "access_token",
        "auth_token",
    ];
    if PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    if let Some((stem, rest)) = lower.split_once('~') {
        if !rest.is_empty()
            && rest.chars().next().is_some_and(|c| c.is_ascii_digit())
            && (EXACT.contains(&stem)
                || PREFIXES
                    .iter()
                    .any(|p| stem.starts_with(p) || p.starts_with(stem) && stem.len() >= 6))
        {
            return true;
        }
    }
    // Segment spellings carry the same secrets as the exact
    // names: `my-credentials.json`, `aws_credentials`,
    // `prod-secret.txt`, `app_password.txt`,
    // `ssh_host_rsa_key`. Whole segments only, so
    // `secretary.txt` / `tokenizer.rs` stay benign.
    let segments: Vec<&str> = lower
        .split(['-', '_', '.'])
        .filter(|s| !s.is_empty())
        .collect();
    if segments.iter().any(|s| {
        matches!(
            *s,
            "credential"
                | "credentials"
                | "secret"
                | "secrets"
                | "password"
                | "passwords"
                | "passwd"
                | "passphrase"
        )
    }) || segments.windows(2).any(|w| {
        matches!(
            w,
            ["private", "key"]
                | ["api", "key"]
                | ["access", "token"]
                | ["bearer", "token"]
                | ["auth", "token"]
                | ["session", "token"]
                | ["refresh", "token"]
                | ["signing", "key"]
                | ["encryption", "key"]
                | ["ssh", "key"]
                | ["master", "key"]
                | ["secret", "key"]
        )
    }) || (segments.first() == Some(&"ssh")
        && segments.contains(&"host")
        && segments.last() == Some(&"key"))
    {
        return true;
    }
    const SUFFIXES: &[&str] = &[
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".keystore",
        ".jks",
        ".kdbx",
        ".ppk",
        ".p8",
        ".asc",
        ".gpg",
        ".ovpn",
        ".tfvars",
        ".jwk",
        ".der",
        ".keytab",
    ];
    SUFFIXES.iter().any(|s| lower.ends_with(s))
}

/// Why a bare file name is unsafe on Windows (alternate data streams,
/// reserved device names, trailing dot/space, illegal characters),
/// or `None` if it is fine. Applied on **all** platforms by the file
/// facade: a name planted or read through a grant on Linux must not
/// become a stream/device alias when the tree is later opened on
/// Windows, and vice versa.
pub fn windows_unsafe_name_reason(name: &str) -> Option<&'static str> {
    if name.is_empty() {
        return Some("empty name");
    }
    if matches!(name, "." | "..") {
        return Some("dot component, not a bare name");
    }
    if name.contains(':') {
        return Some("colon (alternate data stream / drive syntax)");
    }
    if name.contains('/') || name.contains('\\') {
        return Some("path separator in bare name");
    }
    // NTFS limits a component to 255 UTF-16 code units; astral
    // characters count double there, not once.
    if name.encode_utf16().count() > 255 {
        return Some("name longer than 255 UTF-16 code units");
    }
    if name.starts_with(' ') {
        return Some("leading space (trimmed by Windows shells)");
    }
    if name.chars().any(|c| {
        matches!(c, '<' | '>' | '"' | '|' | '?' | '*')
            || c.is_control()
            // The one canonical invisible/format list, not a
            // hand-copied subset that drifts from it.
            || security::is_invisible_format_char(c)
            // Unicode spaces impersonate the ASCII space Windows
            // trims (`CON\u{a0}.txt`, trailing `file.txt\u{2003}`).
            || (c.is_whitespace() && c != ' ')
    }) {
        return Some("character illegal on Windows");
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Some("trailing dot or space (stripped by Windows)");
    }
    // `CON .txt` / `COM1 .log`: Windows trims trailing spaces
    // and dots from the stem too, so judge the trimmed stem.
    let stem = name
        .split('.')
        .next()
        .unwrap_or(name)
        .trim_end_matches([' ', '.']);
    // Windows also treats superscript digits as device-number
    // aliases (COM¹ == COM1) and reserves the $-suffixed device
    // names CONIN$, CONOUT$, and CLOCK$.
    let upper: String = stem
        .chars()
        .map(|c| {
            // Fullwidth `ＣＯＮ` folds to the reserved name.
            if ('\u{ff01}'..='\u{ff5e}').contains(&c) {
                char::from_u32(c as u32 - 0xfee0).unwrap_or(c)
            } else {
                c
            }
        })
        .collect::<String>()
        .to_ascii_uppercase()
        .chars()
        .map(|c| match c {
            '\u{b9}' => '1',
            '\u{b2}' => '2',
            '\u{b3}' => '3',
            c => c,
        })
        .collect();
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$", "COM0", "COM1", "COM2", "COM3",
        "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT0", "LPT1", "LPT2", "LPT3", "LPT4",
        "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if RESERVED.contains(&upper.as_str()) {
        return Some("reserved Windows device name");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_allows_nothing_and_orders_lowest() {
        assert!(PermissionLevel::Deny < PermissionLevel::ReadOnly);
        assert!(!PermissionLevel::Deny.allows(PermissionLevel::ReadOnly));
        assert!(PermissionLevel::ReadWrite.allows(PermissionLevel::ReadOnly));
        assert!(!PermissionLevel::ReadOnly.allows(PermissionLevel::ReadWrite));
        assert!(PermissionLevel::Admin.allows(PermissionLevel::Operator));
        // A Deny carve-out is satisfied by nothing.
        assert!(!PermissionLevel::Admin.allows(PermissionLevel::Deny));
        assert!(!PermissionLevel::Deny.allows(PermissionLevel::Deny));
    }

    #[test]
    fn sensitive_name_aliasing_bypasses_closed() {
        for n in [
            "id_rsa:stream",
            "id_rsa.",
            "id_rsa ",
            ".env ",
            "prod.env",
            ".envrc",
            "auth.json",
            "key.p8",
            "backup.tfvars",
            "service-account-prod.json",
            ".pgpass",
        ] {
            assert!(is_sensitive_file_name(n), "{n}");
        }
        assert!(!is_sensitive_file_name("id_rsa.pub"));
        assert!(!is_sensitive_file_name("environment.txt"));
    }

    #[test]
    fn windows_unsafe_expanded() {
        for n in [
            "a/b",
            "a\\b",
            "CONIN$",
            "conout$.txt",
            "COM0",
            "COM\u{b9}",
            " lead.txt",
            "CON .txt",
            "COM1 .log",
            "a\u{7f}b",
        ] {
            assert!(windows_unsafe_name_reason(n).is_some(), "{n:?}");
        }
        assert!(windows_unsafe_name_reason("").is_some());
        assert!(windows_unsafe_name_reason(&"\u{1f980}".repeat(128)).is_some());
        assert!(windows_unsafe_name_reason(&"x".repeat(256)).is_some());
        assert!(windows_unsafe_name_reason(&"x".repeat(255)).is_none());
    }

    #[test]
    fn sensitive_names() {
        for n in [
            ".env",
            ".env.production",
            "server.pem",
            "id_rsa",
            "id_ed25519.bak",
            "credentials.json",
            "Credentials",
            ".ssh",
            ".aws",
            ".gnupg",
            ".npmrc",
            "key.p12",
        ] {
            assert!(is_sensitive_file_name(n), "{n}");
        }
        for n in [
            "env.txt",
            "id_rsa.pub",
            "notes.md",
            "monkey.txt",
            "keyboard.key.txt",
        ] {
            assert!(!is_sensitive_file_name(n), "{n}");
        }
    }

    #[test]
    fn windows_unsafe_names() {
        for n in [
            "file.txt:stream",
            "CON",
            "con.txt",
            "COM1",
            "lpt9.log",
            "name.",
            "name ",
            "a<b",
            "",
        ] {
            assert!(windows_unsafe_name_reason(n).is_some(), "{n:?}");
        }
        for n in ["console.txt", "com10", "normal file.txt", ".env"] {
            assert!(windows_unsafe_name_reason(n).is_none(), "{n:?}");
        }
    }

    #[test]
    fn quota_and_expiry() {
        let q = SessionQuota {
            max_requests: 2,
            max_mutations: 1,
            expires_at_unix: Some(100),
        };
        assert!(q.check(0, 0, true, 99).is_ok());
        assert!(matches!(
            q.check(2, 0, false, 99),
            Err(AgentError::QuotaExceeded { .. })
        ));
        assert!(matches!(
            q.check(0, 1, true, 99),
            Err(AgentError::QuotaExceeded { .. })
        ));
        assert!(q.check(0, 1, false, 99).is_ok());
        assert!(matches!(
            q.check(0, 0, false, 100),
            Err(AgentError::Expired)
        ));
        assert!(SessionQuota::unlimited()
            .check(u64::MAX, u64::MAX, true, i64::MAX)
            .is_ok());
    }

    #[test]
    fn proof47_sensitive_archive_and_numbered_copies() {
        for n in [
            "credentials.json.zip",
            "id_rsa.tar.gz",
            ".env.7z",
            "server.pem.1",
            "credentials.json.2",
            "#.env#",
            ".#id_rsa",
            ".env#",
        ] {
            assert!(is_sensitive_file_name(n), "{n}");
        }
        assert!(!is_sensitive_file_name("id_rsa.pub.zip"));
        assert!(!is_sensitive_file_name("notes.zip"));
        assert!(!is_sensitive_file_name("report.1"));
    }

    #[test]
    fn proof66_sensitive_windows_alias_pub_invisible_and_non_bare() {
        for n in [
            // Windows trailing dot/space and ADS spellings.
            ".env.",
            ".env ",
            "id_rsa.",
            "server.pem.",
            ".env:stream",
            ".env::$DATA",
            "notes.txt:.env",
            // `.pub` must not launder a sensitive stem; only the
            // documented SSH public halves stay readable.
            "credentials.pub",
            "credentials.json.pub",
            "server.pem.pub",
            "secret_key.pub",
            "private_key.pub",
            ".npmrc.pub",
            "secrets.pub",
            "auth.json.pub",
            // Invisible/format/control characters must not split
            // or pad a sensitive name past the lists.
            ".e\u{200b}nv",
            "id\u{200b}_rsa",
            "credentials\u{feff}",
            "\u{202e}.env",
            "server.pem\u{00ad}",
            ".env\u{00a0}",
            "\t.env",
            "login\u{00a0}data",
            // Non-bare names: judge every component, both
            // separator spellings, on every platform.
            "dir/id_rsa",
            "dir\\credentials",
            "../.ssh/config",
            "notes\\.aws\\credentials",
            "a/b/.env.",
        ] {
            assert!(is_sensitive_file_name(n), "{n:?}");
        }
        for n in [
            "id_rsa.pub",
            "id_ed25519.pub",
            "id_rsa.pub.",
            "id_rsa.pub:stream",
            "notes.md",
            "a/b/notes.txt",
            "dir\\notes.txt",
            "my_key.pub",
            "environment.txt",
        ] {
            assert!(!is_sensitive_file_name(n), "{n:?}");
        }
    }

    #[test]
    fn proof66_windows_reserved_dot_and_format_depth() {
        for n in [
            "CON .txt",
            "CONIN$",
            "CONOUT$.txt",
            "CLOCK$",
            "clock$.txt",
            ".",
            "..",
            "a/b",
            "a\\b",
            // The full canonical invisible/format set, not a
            // drifted subset, plus Unicode space impersonators.
            "a\u{115f}b",
            "a\u{17b4}b",
            "a\u{2800}b",
            "a\u{3164}b",
            "a\u{ffa0}b",
            "a\u{fff9}b",
            "a\u{fffc}b",
            "a\u{1bca0}b",
            "a\u{1d173}b",
            "a\u{202e}b",
            "CON\u{00a0}.txt",
            "file.txt\u{2003}",
        ] {
            assert!(windows_unsafe_name_reason(n).is_some(), "{n:?}");
        }
        for n in ["console.txt", "clock.txt", "normal file.txt", ".env"] {
            assert!(windows_unsafe_name_reason(n).is_none(), "{n:?}");
        }
    }

    #[test]
    fn audit_json_keeps_historical_keys() {
        let mut e = AuditEntry::new(7, "read_text", "ok".into(), true, "");
        e.seq = 3;
        e.actor = "a\"b".into();
        e.paths = vec![PathBuf::from("/x/y.txt")];
        let j = e.to_json();
        assert!(j.contains("\"unix_time\":7"), "{j}");
        assert!(j.contains("\"kind\":\"read_text\""), "{j}");
        assert!(j.contains("a\\\"b"), "{j}");
    }
}

#[cfg(test)]
mod proof86_tests {
    use super::*;

    #[test]
    fn proof86_sensitive_segment_and_fullwidth_names() {
        for n in [
            "my-credentials.json",
            "aws_credentials",
            "prod-secret.txt",
            "client-secret.json",
            "app_password.txt",
            "ssh_host_rsa_key",
            "hosts.yml",
            ".s3cfg",
            "credentials．json",
            "server．pem",
            "id＿rsa",
            "．env",
        ] {
            assert!(is_sensitive_file_name(n), "{n:?}");
        }
        for n in ["secretary.txt", "tokenizer.rs", "notes.md", "monkey.txt"] {
            assert!(!is_sensitive_file_name(n), "{n:?}");
        }
    }

    #[test]
    fn proof86_windows_fullwidth_and_noncharacters() {
        for n in ["ＣＯＮ.txt", "a\u{fffe}b", "a\u{fdd0}b", "a\u{fff0}b"] {
            assert!(windows_unsafe_name_reason(n).is_some(), "{n:?}");
        }
    }

    #[test]
    fn proof86_action_info_coherence_and_error_display() {
        let mut info = ActionInfo::new("files.list", "List", true, false, String::new());
        info.level = PermissionLevel::Deny;
        assert!(info.validate().is_err(), "allowed at Deny level");
        let blank = ActionInfo::new("files.list", "  ", true, false, String::new());
        assert!(blank.validate().is_err(), "blank description");
        let denied = ActionInfo::new("files.list", "List", false, true, "no".into());
        assert!(denied.validate().is_err(), "denied but confirmation-gated");
        let e = AgentError::Io {
            reason: "open /home/alice/x password=hunter2".into(),
        };
        let shown = e.to_string();
        assert!(
            !shown.contains("alice") && !shown.contains("hunter2"),
            "{shown}"
        );
        let e = AgentError::OutsideRoot {
            path: PathBuf::from("/home/alice/.ssh/id_rsa"),
        };
        assert!(!e.to_string().contains("alice"), "{}", e);
    }

    #[test]
    fn proof86_audit_json_escapes_format_chars() {
        let e = AuditEntry::new(
            7,
            "files.copy",
            "a\u{202e}b\u{7f}c\u{2028}d".into(),
            true,
            "",
        );
        let j = e.to_json();
        assert!(
            !j.contains('\u{202e}') && !j.contains('\u{7f}') && !j.contains('\u{2028}'),
            "{j}"
        );
    }
}

#[cfg(test)]
mod proof122_tests {
    use super::*;

    #[test]
    fn proof122_sensitive_token_and_key_segment_names() {
        for n in [
            "bearer_token.txt",
            "auth-token.json",
            "session-token.txt",
            "refresh-token.json",
            "signing_key.txt",
            "encryption-key.txt",
            "ssh_key.txt",
            "master-key.txt",
            "secret-key.txt",
        ] {
            assert!(is_sensitive_file_name(n), "{n}");
        }
        for n in [
            "monkey.txt",
            "keyboard.key.txt",
            "tokenizer.rs",
            "keynote.txt",
            "house_key.txt",
            "notes.md",
        ] {
            assert!(!is_sensitive_file_name(n), "{n}");
        }
    }
}

#[cfg(test)]
mod proof129_tests {
    use super::*;

    #[test]
    fn proof129_sensitive_combining_mark_names() {
        for n in [
            "credentia\u{301}ls.json",
            ".e\u{301}nv",
            "id_rs\u{301}a",
            "app_passwo\u{308}rd.txt",
            "server.pe\u{301}m",
        ] {
            assert!(is_sensitive_file_name(n), "{n:?}");
        }
        for n in ["cafe\u{301}.txt", "re\u{301}sume\u{301}.txt", "notes.md"] {
            assert!(!is_sensitive_file_name(n), "{n:?}");
        }
    }
}
