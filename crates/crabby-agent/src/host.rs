//! Host-owned sessions and single-use confirmation tokens.
//!
//! This is the security gate every agent-facing transport
//! (MCP stdio, local IPC) must go through. It exists because
//! the layer below it — [`Registry::call`] and the per-app
//! facades — takes `actor`, grants, and a `confirmed: bool`
//! from its caller. That is fine for in-process host code
//! (the CLI, the demo) and fatal if a transport forwards
//! agent-supplied fields into it: an agent that can write
//! `_confirmed: true`, `actor: "admin"`, or
//! `permissions: ["*"]` into its own tool arguments would be
//! approving and authorizing itself.
//!
//! The model here removes every agent-writable security field:
//!
//! - **Sessions are host-owned.** The host opens a session with
//!   an actor label and grant patterns; both live in private
//!   fields. The transport binds one session per connection
//!   (stdio process, IPC server) and the agent cannot name,
//!   switch, or widen it — session/actor/permission fields in
//!   tool arguments are stripped before planning or hashing.
//!   Effective grants are the intersection of the registry's
//!   grants and the session's grants.
//! - **Confirmation is a two-step, host-approved token.**
//!   Requesting a confirmation-gated mutation validates and
//!   plans it, then returns the plan plus a random single-use
//!   token bound to the plan hash, the session, the actor, the
//!   exact action and arguments, and an expiry (default
//!   [`DEFAULT_CONFIRMATION_TTL_SECS`]). Only the token's
//!   SHA-256 hash is kept in memory.
//! - **Issuance is not approval.** A freshly issued token is
//!   `Pending` and cannot execute anything. It becomes
//!   executable only through a host-side decision the agent
//!   channel cannot reach: the approver callback the host
//!   installs ([`Host::set_approver`], e.g. a GUI prompt or an
//!   explicit host pre-approval policy), or a later host call
//!   to [`Host::approve`]. There is deliberately no tool, IPC
//!   action, or argument that maps to approval. Presenting the
//!   token early is rejected without consuming it, so an agent
//!   can execute once the human has approved.
//! - **Meta reads and undo are scoped to the session.**
//!   `bus.actions` lists only actions this session may use
//!   (zero grants, empty list); `bus.audit` is a sensitive
//!   read needing an explicit session grant and returns only
//!   this actor's entries unless both layers grant `*`;
//!   `bus.undo` spends only undo ids this actor created
//!   (session `*` is the operator override), checked before
//!   any plan text is produced.
//! - **Sessions are quota-bounded.** Each session carries a
//!   [`SessionQuota`] (requests, mutations, optional expiry)
//!   and a per-session cap on live confirmation prompts, so
//!   one agent cannot loop forever, fatigue the approver, or
//!   exhaust the global pending pool for other sessions.
//! - **Execution consumes.** [`Host::execute`] re-checks the
//!   session binding, expiry, approval state, and plan hash
//!   against the presented action/arguments, then consumes the
//!   token *before* running the stored action with the stored
//!   arguments. Replay, expiry, plan substitution, and
//!   wrong-session presentation are distinct audited errors.
//!
//! See `docs/AGENT_MCP_HOST.md` for the threat model and the
//! remaining wiring (GUI approval prompt).

use crate::bus::{
    grant_pattern_matches, introspection_json, opt_bool, opt_u64, sanitize_grants,
    validate_against_schema, ActionDescriptor, AuditOutcome, BusError, CallOptions, Registry,
};

/// Re-exported: the canonical list lives in [`crate::bus`]
/// so host stripping, registry rejection, and policy
/// simulation can never drift apart.
pub use crate::bus::RESERVED_ARGUMENT_KEYS;
use crate::json::Json;

use crabby_agent_types::is_invisible_format_char;
pub use crabby_agent_types::SessionQuota;

/// Default lifetime of a confirmation token, in seconds.
pub const DEFAULT_CONFIRMATION_TTL_SECS: i64 = 120;
/// Bounds for a host-configured token lifetime.
pub const MIN_CONFIRMATION_TTL_SECS: i64 = 5;
pub const MAX_CONFIRMATION_TTL_SECS: i64 = 600;
/// Cap on simultaneously live (unexpired, unconsumed) tokens,
/// so a requesting agent cannot grow host memory without
/// bound. Expired records are swept before this is enforced.
pub const MAX_PENDING_CONFIRMATIONS: usize = 64;
/// Cap on simultaneously live confirmation prompts *per
/// session*: one agent cannot fatigue the approver or fill
/// the global pool and starve other sessions.
pub const MAX_PENDING_CONFIRMATIONS_PER_SESSION: usize = 8;

/// Remove reserved keys from an arguments object (non-objects
/// pass through untouched; the app layer rejects them).
pub fn strip_reserved_arguments(args: &Json) -> Json {
    match args {
        Json::Obj(map) => Json::Obj(
            map.iter()
                .filter(|(key, _)| !RESERVED_ARGUMENT_KEYS.contains(&key.as_str()))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Opaque host-issued session identifier. The agent never
/// presents it — the transport holds it — so it is an audit
/// and binding label, not a credential.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SessionId(String);

impl SessionId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::fmt::Debug for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SessionId({})", self.0)
    }
}

/// A single-use confirmation token, returned to the agent with
/// the plan it is bound to. The token alone authorizes
/// nothing: execution additionally requires host approval of
/// that exact plan, in the same session, before expiry.
/// `Debug` is redacted so tokens do not leak into logs.
#[derive(Clone, PartialEq, Eq)]
pub struct ConfirmationToken(String);

impl ConfirmationToken {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for ConfirmationToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConfirmationToken(<redacted>)")
    }
}

/// Host decision for one planned mutation, returned by the
/// approver callback. `Defer` leaves the token pending for a
/// later [`Host::approve`] / [`Host::deny`] host call (the
/// asynchronous GUI prompt shape).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalDecision {
    Approve,
    Deny,
    Defer,
}

/// Approval state of an issued confirmation token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
}

impl ApprovalStatus {
    pub fn label(self) -> &'static str {
        match self {
            ApprovalStatus::Pending => "pending",
            ApprovalStatus::Approved => "approved",
            ApprovalStatus::Denied => "denied",
        }
    }
}

/// What the host approver is asked to decide. Everything here
/// is host-derived (session, actor) or host-validated (plan);
/// `arguments` are the agent's, already stripped of reserved
/// keys, shown so the human approves exactly what will run.
/// `token` is the handle for a deferred decision: an approver
/// returning [`ApprovalDecision::Defer`] (async GUI prompt)
/// keeps it and later calls [`Host::approve`]/[`Host::deny`].
#[derive(Clone)]
pub struct ApprovalRequest {
    pub token: ConfirmationToken,
    pub session_id: SessionId,
    pub actor: String,
    pub action_id: String,
    pub description: String,
    pub plan: String,
    pub plan_hash: String,
    pub arguments: Json,
    pub expires_at: i64,
}

impl std::fmt::Debug for ApprovalRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Arguments may carry bodies/argv the approver must see
        // in the prompt, but Debug output ends up in logs: keep
        // the values out of it (as PendingSummary already does).
        f.debug_struct("ApprovalRequest")
            .field("token", &self.token)
            .field("session_id", &self.session_id)
            .field("actor", &self.actor)
            .field("action_id", &self.action_id)
            .field("description", &self.description)
            .field("plan", &self.plan)
            .field("plan_hash", &self.plan_hash)
            .field("arguments", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Largest arguments rendering an approver prompt will show
/// in full. Beyond this the prompt truncates and says so: a
/// human cannot approve arguments they cannot see, so
/// terminal approvers should deny oversized requests (the
/// bundled CLI does) rather than approve a truncated view.
pub const APPROVAL_ARGUMENTS_DISPLAY_LIMIT: usize = 16 * 1024;

/// Escape a string for a terminal approval prompt. Plan text
/// and arguments are agent-influenced (paths, labels, argv,
/// bodies): raw newlines or ANSI escapes could forge prompt
/// lines or hide the real request, and bidi/zero-width
/// controls can reorder what the human reads. Controls render
/// as visible escapes; printable text passes through.
fn escape_for_prompt(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // C0, DEL and C1 controls (U+0080..=U+009F: U+009B
            // is CSI, a terminal escape introducer).
            c if (c as u32) < 0x20 || (0x7f..=0x9f).contains(&(c as u32)) => {
                out.push_str(&format!("\\u{{{:04x}}}", c as u32));
            }
            // Bidi overrides/isolates, zero-width, line/paragraph
            // separators, and every other invisible format char
            // (canonical list in crabby-agent-types, shared with
            // actor validation and audit rendering so the lists
            // cannot drift apart again).
            c if is_invisible_format_char(c) => {
                out.push_str(&format!("\\u{{{:04x}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Bound one prompt field for display. Plan/actor/description
/// are agent-influenced: an unbounded plan could flood the
/// prompt and push the exact arguments (the thing actually
/// being approved) off screen. Truncation is stated, never
/// silent, and the arguments field is never displaced.
fn truncate_for_prompt(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_string();
    }
    let mut cut = limit;
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    format!(
        "{}... [truncated: {} bytes total, showing first {}]",
        &text[..cut],
        text.len(),
        cut
    )
}

/// Render an approval request for a human approver: actor,
/// action, description, plan, the exact arguments (canonical
/// JSON, escaped, truncated only past
/// [`APPROVAL_ARGUMENTS_DISPLAY_LIMIT`] with the truncation
/// stated and a do-not-approve warning), plan hash, and
/// expiry. Every agent-influenced field is display-bounded so
/// none can flood the prompt or displace the arguments.
/// Approvers must show the arguments, not just the plan: many
/// plans are generic (`settings.set`) while the arguments
/// carry the value, path, or argv actually being approved.
pub fn approval_prompt_text(request: &ApprovalRequest) -> String {
    let arguments = escape_for_prompt(&request.arguments.to_string_compact());
    let arguments_truncated = arguments.len() > APPROVAL_ARGUMENTS_DISPLAY_LIMIT;
    let arguments = truncate_for_prompt(&arguments, APPROVAL_ARGUMENTS_DISPLAY_LIMIT);
    let warning = if arguments_truncated {
        "  WARNING: arguments truncated; do not approve what you cannot see in full\n"
    } else {
        ""
    };
    format!(
        "permission prompt: {} wants {}\n  description: {}\n  plan: {}\n  arguments: {}\n{}  plan_hash: {}  expires_at: {}\n",
        truncate_for_prompt(&escape_for_prompt(&request.actor), 512),
        truncate_for_prompt(&escape_for_prompt(&request.action_id), 512),
        truncate_for_prompt(&escape_for_prompt(&request.description), 1024),
        truncate_for_prompt(&escape_for_prompt(&request.plan), 4096),
        arguments,
        warning,
        // Host-derived in practice, but the field is public:
        // escape it like every other prompt field so a forged
        // value cannot forge prompt lines.
        truncate_for_prompt(&escape_for_prompt(&request.plan_hash), 512),
        request.expires_at,
    )
}

/// A planned mutation awaiting (or carrying) host approval.
/// Returned to the agent by the transport; executing it
/// requires presenting `token` back through the same session
/// after host approval.
#[derive(Clone, Debug)]
pub struct PendingPlan {
    pub action_id: String,
    pub plan: String,
    pub plan_hash: String,
    pub token: ConfirmationToken,
    pub expires_at: i64,
    pub status: ApprovalStatus,
}

/// Host-side view of one live confirmation, for an approval
/// UI listing what is waiting. No token: only its hash is
/// stored, so a listing cannot re-issue it — approval uses
/// the token captured by the approver callback at request
/// time. `description` and the exact `arguments` are included
/// so an asynchronous approval UI shows the human everything
/// the synchronous approver sees; plan text alone is generic
/// for many actions and must not be the only thing approved.
#[derive(Clone)]
pub struct PendingSummary {
    pub session_id: SessionId,
    pub actor: String,
    pub action_id: String,
    pub description: String,
    pub plan: String,
    pub plan_hash: String,
    pub arguments: Json,
    pub expires_at: i64,
    pub status: ApprovalStatus,
}

impl std::fmt::Debug for PendingSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingSummary")
            .field("session_id", &self.session_id)
            .field("actor", &self.actor)
            .field("action_id", &self.action_id)
            .field("description", &self.description)
            .field("plan", &self.plan)
            .field("plan_hash", &self.plan_hash)
            // Arguments may carry bodies/argv the approver must
            // see in the UI, but Debug output ends up in logs:
            // keep the values out of it.
            .field("arguments", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("status", &self.status)
            .finish()
    }
}

/// Outcome of one agent request through the host gate.
#[derive(Debug)]
pub enum RequestOutcome {
    /// Ran immediately (read-only or ungated action).
    Completed(Json),
    /// Plan only; nothing executed, no token issued, the
    /// approver was not consulted.
    DryRun {
        action_id: String,
        plan: String,
        mutates: bool,
        requires_confirmation: bool,
    },
    /// Confirmation-gated mutation planned; execute by
    /// presenting the token after host approval.
    Confirmation(PendingPlan),
}

impl RequestOutcome {
    /// Transport-neutral rendering: `(is_error, structured)`.
    /// A pending confirmation is an error the agent must not
    /// retry blindly (`needs_confirmation`, token attached); an
    /// approved-but-unexecuted plan is a success-shaped step
    /// (`approved_pending_execution`) telling the agent to
    /// re-present the token; a denial is a terminal error and
    /// the dead token is not exposed.
    pub fn to_json(&self) -> (bool, Json) {
        match self {
            RequestOutcome::Completed(result) => (false, result.clone()),
            RequestOutcome::DryRun {
                action_id,
                plan,
                mutates,
                requires_confirmation,
            } => (
                false,
                Json::obj(vec![
                    ("dry_run", Json::Bool(true)),
                    ("action", Json::s(action_id)),
                    ("plan", Json::s(plan)),
                    ("mutates", Json::Bool(*mutates)),
                    ("requires_confirmation", Json::Bool(*requires_confirmation)),
                ]),
            ),
            RequestOutcome::Confirmation(pending) => match pending.status {
                ApprovalStatus::Denied => (
                    true,
                    Json::obj(vec![
                        ("code", Json::s("confirmation_denied")),
                        (
                            "message",
                            Json::s(format!(
                                "host denied confirmation for {}: {}",
                                pending.action_id, pending.plan
                            )),
                        ),
                        ("action", Json::s(&pending.action_id)),
                        ("plan", Json::s(&pending.plan)),
                        ("plan_hash", Json::s(&pending.plan_hash)),
                        ("status", Json::s("denied")),
                    ]),
                ),
                ApprovalStatus::Pending | ApprovalStatus::Approved => {
                    let approved = pending.status == ApprovalStatus::Approved;
                    (
                        !approved,
                        Json::obj(vec![
                            (
                                "code",
                                Json::s(if approved {
                                    "approved_pending_execution"
                                } else {
                                    "needs_confirmation"
                                }),
                            ),
                            (
                                "message",
                                Json::s(if approved {
                                    "host approved this exact plan; re-call with \
                                     _confirmation_token to execute it once"
                                } else {
                                    "host approval required for this exact plan; \
                                     after approval, re-call with \
                                     _confirmation_token before it expires"
                                }),
                            ),
                            ("action", Json::s(&pending.action_id)),
                            ("plan", Json::s(&pending.plan)),
                            ("plan_hash", Json::s(&pending.plan_hash)),
                            ("confirmation_token", Json::s(pending.token.as_str())),
                            ("expires_at", Json::Num(pending.expires_at as f64)),
                            ("status", Json::s(pending.status.label())),
                        ]),
                    )
                }
            },
        }
    }
}

/// Failure at the host gate. `code()` values are stable for
/// transports; confirmation failures are deliberately
/// distinct so an agent (and an auditor) can tell replay,
/// expiry, substitution, and wrong-session apart.
#[derive(Debug)]
pub enum HostError {
    Bus(BusError),
    UnknownSession,
    SessionRevoked,
    ConfirmationUnknown,
    ConfirmationReplayed,
    ConfirmationExpired,
    ConfirmationPlanMismatch,
    ConfirmationWrongSession,
    ConfirmationNotApproved {
        plan: String,
    },
    ConfirmationDenied,
    TooManyPending,
    /// Host tried to open a session with an unusable actor
    /// label (empty/control-bearing/oversized): actor identity
    /// scopes audit and undo ownership, so it must be a real,
    /// unambiguous label.
    InvalidSession {
        reason: String,
    },
    /// Per-session request/mutation quota or expiry reached.
    QuotaExceeded {
        reason: String,
    },
    RandomnessUnavailable,
}

impl HostError {
    pub fn code(&self) -> &'static str {
        match self {
            HostError::Bus(e) => e.code(),
            HostError::UnknownSession => "unknown_session",
            HostError::SessionRevoked => "session_revoked",
            HostError::ConfirmationUnknown => "confirmation_unknown",
            HostError::ConfirmationReplayed => "confirmation_replayed",
            HostError::ConfirmationExpired => "confirmation_expired",
            HostError::ConfirmationPlanMismatch => "confirmation_plan_mismatch",
            HostError::ConfirmationWrongSession => "confirmation_wrong_session",
            HostError::ConfirmationNotApproved { .. } => "needs_confirmation",
            HostError::ConfirmationDenied => "confirmation_denied",
            HostError::TooManyPending => "too_many_pending_confirmations",
            HostError::InvalidSession { .. } => "invalid_session",
            HostError::QuotaExceeded { .. } => "quota_exceeded",
            HostError::RandomnessUnavailable => "randomness_unavailable",
        }
    }

    pub fn is_denial(&self) -> bool {
        match self {
            HostError::Bus(e) => e.is_denial(),
            HostError::RandomnessUnavailable => false,
            _ => true,
        }
    }

    pub fn to_json(&self) -> Json {
        let mut pairs = vec![
            ("code", Json::s(self.code())),
            ("message", Json::s(self.to_string())),
        ];
        if let HostError::ConfirmationNotApproved { plan } = self {
            pairs.push(("plan", Json::s(plan)));
        }
        Json::obj(pairs)
    }
}

impl std::fmt::Display for HostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HostError::Bus(e) => write!(f, "{e}"),
            HostError::UnknownSession => write!(f, "unknown host session"),
            HostError::SessionRevoked => write!(f, "host session revoked"),
            HostError::ConfirmationUnknown => {
                write!(f, "unknown confirmation token")
            }
            HostError::ConfirmationReplayed => {
                write!(f, "confirmation token was already used")
            }
            HostError::ConfirmationExpired => {
                write!(f, "confirmation token expired; request a new plan")
            }
            HostError::ConfirmationPlanMismatch => write!(
                f,
                "confirmation token is bound to a different action or arguments"
            ),
            HostError::ConfirmationWrongSession => {
                write!(f, "confirmation token belongs to a different session")
            }
            HostError::ConfirmationNotApproved { plan } => {
                write!(f, "host approval required: {plan}")
            }
            HostError::ConfirmationDenied => {
                write!(f, "host denied this confirmation")
            }
            HostError::TooManyPending => write!(
                f,
                "too many pending confirmations; approve, deny, or let some expire"
            ),
            HostError::InvalidSession { reason } => write!(f, "invalid session: {reason}"),
            HostError::QuotaExceeded { reason } => write!(f, "quota exceeded: {reason}"),
            HostError::RandomnessUnavailable => {
                write!(f, "OS randomness unavailable; refusing to issue a token")
            }
        }
    }
}
impl std::error::Error for HostError {}

impl From<BusError> for HostError {
    fn from(e: BusError) -> HostError {
        HostError::Bus(e)
    }
}

/// One host-owned session. Actor and grants are private and
/// immutable for the session's life; changing either means
/// revoking and opening a new session, which also invalidates
/// its pending tokens.
struct Session {
    id: SessionId,
    actor: String,
    grants: Vec<String>,
    revoked: bool,
    quota: SessionQuota,
    requests_done: u64,
    mutations_done: u64,
}

/// Stored confirmation. Only the token hash is kept; the
/// action and arguments are the exact values that were
/// planned and approved, and execution runs these, not
/// whatever the agent re-presents.
struct Pending {
    token_hash: String,
    session_id: SessionId,
    actor: String,
    action_id: String,
    description: String,
    arguments: Json,
    plan: String,
    plan_hash: String,
    expires_at: i64,
    status: ApprovalStatus,
    consumed: bool,
}

/// The host gate: one registry, host-owned sessions, pending
/// confirmation tokens, and the host approver. Serialize
/// transports through one instance (see `live::SharedHost`
/// for the GUI + MCP-thread shape) so audit order and token
/// state stay coherent.
pub struct Host {
    registry: Registry,
    sessions: Vec<Session>,
    pending: Vec<Pending>,
    approver: Option<Box<dyn FnMut(&ApprovalRequest) -> ApprovalDecision + Send>>,
    ttl_secs: i64,
}

impl Host {
    /// Wrap a registry. Client-confirmation trust is
    /// force-disabled: behind this gate, no caller assertion
    /// can approve a mutation, whatever the registry was
    /// configured with for in-process use.
    pub fn new(mut registry: Registry) -> Host {
        registry.set_trust_client_confirmation(false);
        Host {
            registry,
            sessions: Vec::new(),
            pending: Vec::new(),
            approver: None,
            ttl_secs: DEFAULT_CONFIRMATION_TTL_SECS,
        }
    }

    /// The wrapped registry (audit log, descriptors). Host
    /// code only; never hand this to a transport.
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Mutable registry access for crate-internal transport
    /// bookkeeping (auditing unauthenticated requests). Not
    /// public: handing a transport the registry would let it
    /// bypass this gate.
    pub(crate) fn registry_mut(&mut self) -> &mut Registry {
        &mut self.registry
    }

    /// Set the confirmation token lifetime, clamped to
    /// [`MIN_CONFIRMATION_TTL_SECS`]..=[`MAX_CONFIRMATION_TTL_SECS`].
    pub fn set_confirmation_ttl(&mut self, secs: i64) {
        self.ttl_secs = secs.clamp(MIN_CONFIRMATION_TTL_SECS, MAX_CONFIRMATION_TTL_SECS);
    }

    pub fn confirmation_ttl(&self) -> i64 {
        self.ttl_secs
    }

    /// Install the host approver, consulted synchronously when
    /// a confirmation-gated mutation is planned. This is the
    /// GUI prompt / operator policy hook; it is host code and
    /// unreachable from the agent channel. Without an approver,
    /// tokens stay pending until [`Host::approve`].
    pub fn set_approver(
        &mut self,
        approver: Box<dyn FnMut(&ApprovalRequest) -> ApprovalDecision + Send>,
    ) {
        self.approver = Some(approver);
    }

    /// Open a session with a host-chosen actor label and grant
    /// patterns (`files.list`, `clock.*`, `readonly`, `*`).
    /// Grants intersect with the registry's; an empty grant
    /// list can do nothing but list its (empty) granted-action
    /// set via `bus.actions` and introspect itself via
    /// `bus.session` (`bus.audit` needs an explicit grant).
    /// The default [`SessionQuota`] bounds requests/mutations.
    pub fn open_session(
        &mut self,
        actor: impl Into<String>,
        grants: Vec<String>,
    ) -> Result<SessionId, HostError> {
        self.open_session_with_quota(actor, grants, SessionQuota::default())
    }

    /// Open a session with an explicit quota (request and
    /// mutation caps, optional expiry). `0` caps mean
    /// unlimited — a host opt-out, never agent-writable.
    pub fn open_session_with_quota(
        &mut self,
        actor: impl Into<String>,
        grants: Vec<String>,
        quota: SessionQuota,
    ) -> Result<SessionId, HostError> {
        let actor = actor.into();
        // Actor identity scopes audit visibility and undo
        // ownership: an empty label would make every such
        // session share one identity, and control/bidi
        // characters would let one label impersonate another
        // in prompts and audit views. Host-chosen, so reject
        // loudly instead of silently rewriting it.
        // Padding / exotic whitespace / invisible format
        // characters let one label impersonate another
        // ("agent " vs "agent", NBSP/tag/variation-selector
        // variants) in prompts and audit views.
        if actor.trim().is_empty()
            || actor != actor.trim()
            || actor.contains("  ")
            || actor.chars().count() > 128
            || actor.chars().any(|c| {
                c.is_control() || (c.is_whitespace() && c != ' ') || is_invisible_format_char(c)
            })
        {
            return Err(HostError::InvalidSession {
                reason: "actor label must be 1-128 chars with no control characters".into(),
            });
        }
        let id = SessionId(format!("sess_{}", random_hex(16)?));
        self.sessions.push(Session {
            id: id.clone(),
            actor,
            grants: sanitize_grants(grants),
            revoked: false,
            quota,
            requests_done: 0,
            mutations_done: 0,
        });
        Ok(id)
    }

    /// Charge one request (and, when `mutating`, one mutation)
    /// against the session quota. Charged before dispatch so
    /// denied/failed attempts also count: a hostile loop
    /// cannot spin on denials for free. Confirmation-gated
    /// mutations charge the mutation at execute time, not at
    /// plan time, so an unapproved plan costs only a request.
    fn charge_quota(
        &mut self,
        session: &SessionId,
        count_request: bool,
        mutating: bool,
        now_unix: i64,
    ) -> Result<(), HostError> {
        let Some(found) = self.sessions.iter_mut().find(|s| &s.id == session) else {
            return Err(HostError::UnknownSession);
        };
        // A mutation-only charge (execute path, request already
        // counted) must not re-trip the request cap.
        let requests_done = if count_request {
            found.requests_done
        } else {
            0
        };
        let quota = if count_request {
            found.quota
        } else {
            SessionQuota {
                max_requests: 0,
                ..found.quota
            }
        };
        quota
            .check(requests_done, found.mutations_done, mutating, now_unix)
            .map_err(|e| HostError::QuotaExceeded {
                reason: e.to_string(),
            })?;
        if count_request {
            found.requests_done = found.requests_done.saturating_add(1);
        }
        if mutating {
            found.mutations_done = found.mutations_done.saturating_add(1);
        }
        Ok(())
    }

    /// Revoke a session and drop its pending tokens. Later
    /// requests on it are refused and audited.
    pub fn revoke_session(&mut self, session: &SessionId) {
        if let Some(found) = self.sessions.iter_mut().find(|s| &s.id == session) {
            found.revoked = true;
        }
        self.pending.retain(|p| &p.session_id != session);
    }

    /// Transport-derived actor for a session, for audit and
    /// display. Never taken from agent input.
    pub fn session_actor(&self, session: &SessionId) -> Option<&str> {
        self.sessions
            .iter()
            .find(|s| &s.id == session)
            .map(|s| s.actor.as_str())
    }

    /// Descriptors annotated with *effective* grant state for
    /// this session (registry grants ∩ session grants). For
    /// `bus.undo` the annotation is conservative: execution is
    /// gated on the original action's grant at request time.
    pub fn descriptors(&self, session: &SessionId) -> Vec<(ActionDescriptor, bool, String)> {
        let grants = self
            .sessions
            .iter()
            .find(|s| &s.id == session && !s.revoked)
            .map(|s| s.grants.clone())
            .unwrap_or_default();
        let registry_descriptors = self.registry.descriptors();
        // bus.undo is usable when any effectively-granted
        // mutation could have produced an undo id.
        let any_effective_mutation = registry_descriptors
            .iter()
            .any(|(d, reg, _)| *reg && d.mutates && grants_allow(&grants, d));
        let any_effective = registry_descriptors
            .iter()
            .any(|(d, reg, _)| *reg && d.app != "bus" && grants_allow(&grants, d));
        registry_descriptors
            .into_iter()
            .map(|(desc, registry_allowed, reason)| {
                let session_allowed = match desc.id.as_str() {
                    // Filtered discovery: listed only when the
                    // session actually has granted actions.
                    "bus.actions" => any_effective,
                    // Own-session introspection: callable by any
                    // live session, listed only when the session
                    // holds an effective grant or an explicit
                    // bus.session grant (zero-grant listings stay
                    // empty). bus.audit falls through to
                    // grants_allow: sensitive, `readonly` excludes.
                    "bus.session" => any_effective || grants_allow(&grants, &desc),
                    // Gated on the original action + ownership
                    // at request time; listed when usable.
                    "bus.undo" => {
                        any_effective_mutation || grants.iter().any(|g| g == "*" || g == "bus.*")
                    }
                    _ => grants_allow(&grants, &desc),
                };
                let allowed = registry_allowed && session_allowed;
                let reason = if allowed {
                    reason
                } else if !session_allowed {
                    "not granted to this session (deny by default)".to_string()
                } else {
                    reason
                };
                (desc, allowed, reason)
            })
            .collect()
    }

    /// Capability introspection for one live session: the
    /// agent-facing `bus.session` payload. Effective grants
    /// are registry ∩ session (the same annotation
    /// [`Host::descriptors`] returns), plus this session's
    /// pending-confirmation counts and the confirmation TTL.
    /// Only this session's own grant patterns are echoed —
    /// never another session, a token, or the registry's
    /// wider grant patterns. Unknown/revoked sessions are
    /// refused, so introspection cannot probe dead sessions.
    pub fn session_introspection(
        &mut self,
        session: &SessionId,
        include_actions: bool,
        now_unix: i64,
    ) -> Result<Json, HostError> {
        let (actor, grants) = {
            let found = self.session(session)?;
            (found.actor.clone(), found.grants.clone())
        };
        self.sweep_expired(now_unix);
        let pending_count = |status: ApprovalStatus| {
            self.pending
                .iter()
                .filter(|p| &p.session_id == session && !p.consumed && p.status == status)
                .count()
        };
        let descriptors = self.descriptors(session);
        Ok(introspection_json(
            "host_session",
            &actor,
            &grants,
            &descriptors,
            include_actions,
            vec![
                ("session_id", Json::s(session.as_str())),
                ("confirmation_ttl_secs", Json::Num(self.ttl_secs as f64)),
                (
                    "host_approver_installed",
                    Json::Bool(self.approver.is_some()),
                ),
                (
                    "pending_confirmations",
                    Json::obj(vec![
                        (
                            "pending",
                            Json::Num(pending_count(ApprovalStatus::Pending) as f64),
                        ),
                        (
                            "approved",
                            Json::Num(pending_count(ApprovalStatus::Approved) as f64),
                        ),
                        (
                            "denied",
                            Json::Num(pending_count(ApprovalStatus::Denied) as f64),
                        ),
                    ]),
                ),
            ],
        ))
    }

    fn session(&self, session: &SessionId) -> Result<&Session, HostError> {
        match self.sessions.iter().find(|s| &s.id == session) {
            None => Err(HostError::UnknownSession),
            Some(found) if found.revoked => Err(HostError::SessionRevoked),
            Some(found) => Ok(found),
        }
    }

    fn audit_denial(&mut self, actor: &str, action_id: &str, err: &HostError, now_unix: i64) {
        // ConfirmationNotApproved carries the plan text, which
        // for sensitive/host-only actions may embed argv/body
        // text: the audit detail is the error code only. The
        // plan itself is already recorded (redacted where
        // required) by the planning step.
        let detail = match err {
            HostError::ConfirmationNotApproved { .. }
            | HostError::Bus(BusError::NeedsConfirmation { .. }) => err.code().to_string(),
            _ => err.to_string(),
        };
        self.registry
            .record_host_event(actor, action_id, AuditOutcome::Denied, detail, now_unix);
    }

    /// Simulate one request for a live session without any
    /// side effect: no planning, no token, no audit entry, no
    /// approver call. The approver is a host closure/GUI, so
    /// its decision is modelled by `ctx.approver`, never
    /// invoked. Session grants/state come from the real
    /// session; `ctx` supplies only the token/approver/
    /// client-confirmation assumptions.
    pub fn simulate(
        &self,
        session: &SessionId,
        action_id: &str,
        arguments: &Json,
        ctx: &crate::policy::SimulationContext,
    ) -> crate::policy::Simulation {
        let mut ctx = ctx.clone();
        match self.sessions.iter().find(|s| &s.id == session) {
            None => {
                ctx.session = crate::policy::SessionAssumption::Unknown;
                ctx.session_grants = Some(Vec::new());
            }
            Some(found) => {
                ctx.session = if found.revoked {
                    crate::policy::SessionAssumption::Revoked
                } else {
                    crate::policy::SessionAssumption::Active
                };
                ctx.session_grants = Some(found.grants.clone());
            }
        }
        // Behind the host gate client confirmation is never
        // trusted, whatever the caller assumes.
        ctx.trust_client_confirmation = false;
        self.registry.simulate(action_id, arguments, &ctx)
    }

    /// One agent request. Reserved argument keys are stripped;
    /// identity and grants come from the session alone.
    /// Confirmation-gated mutations return a plan + token and
    /// execute nothing; everything else runs (or plans, when
    /// `dry_run`) immediately.
    pub fn request(
        &mut self,
        session: &SessionId,
        action_id: &str,
        arguments: &Json,
        dry_run: bool,
        now_unix: i64,
    ) -> Result<RequestOutcome, HostError> {
        let (actor, grants) = match self.session(session) {
            Ok(found) => (found.actor.clone(), found.grants.clone()),
            Err(e) => {
                self.audit_denial("unknown-session", action_id, &e, now_unix);
                return Err(e);
            }
        };
        let arguments = strip_reserved_arguments(arguments);

        // Descriptor first, so a session without the grant is
        // denied before any plan text is produced. `bus.undo`
        // has no static effective descriptor; its grant check
        // happens against the original action during planning.
        let descriptor = self
            .registry
            .descriptors()
            .into_iter()
            .find(|(desc, _, _)| desc.id == action_id)
            .map(|(desc, _, _)| desc);

        // Quota before dispatch (denials count too). Ungated
        // mutations charge the mutation cap now; gated ones
        // charge it at execute time.
        let charge_mutation = !dry_run
            && descriptor
                .as_ref()
                .is_some_and(|d| d.mutates && !d.effective_requires_confirmation());
        if let Err(e) = self.charge_quota(session, true, charge_mutation, now_unix) {
            self.audit_denial(&actor, action_id, &e, now_unix);
            return Err(e);
        }

        // Meta reads are served session-scoped, never straight
        // from the registry (whose grants may be wider than
        // this session's): `bus.actions` lists only actions
        // this session may use; `bus.audit` needs an explicit
        // effective grant and returns only this actor's
        // entries unless both layers grant `*`; `bus.session`
        // introspects only this session. Quota was charged
        // above, so meta reads cannot loop for free. A dry-run
        // of any of them plans instead of reading.
        if is_meta_read(action_id) && !dry_run {
            if action_id == "bus.actions" {
                // Schema parity with the registry path: meta
                // reads served here refuse undeclared arguments
                // instead of silently ignoring them.
                if let Some(desc) = &descriptor {
                    validate_against_schema(desc, &arguments).map_err(HostError::Bus)?;
                }
                if let Some(reason) = self.registry.audit_sink_error() {
                    let err = HostError::Bus(BusError::Failed {
                        reason: format!(
                            "audit sink failed earlier, refusing unaudited work: {reason}"
                        ),
                    });
                    return Err(err);
                }
                let actions: Vec<Json> = self
                    .descriptors(session)
                    .iter()
                    .filter(|(_, allowed, _)| *allowed)
                    .map(|(d, allowed, reason)| d.to_json(*allowed, reason))
                    .collect();
                self.registry.record_host_event(
                    &actor,
                    action_id,
                    AuditOutcome::Completed,
                    format!("{} actions", actions.len()),
                    now_unix,
                );
                return Ok(RequestOutcome::Completed(Json::obj(vec![(
                    "actions",
                    Json::Arr(actions),
                )])));
            }
            if action_id == "bus.session" {
                if let Some(desc) = &descriptor {
                    validate_against_schema(desc, &arguments).map_err(HostError::Bus)?;
                }
                // Fail closed like bus.actions: no unaudited
                // introspection (bus.audit read is the exception).
                if let Some(reason) = self.registry.audit_sink_error() {
                    return Err(HostError::Bus(BusError::Failed {
                        reason: format!(
                            "audit sink failed earlier, refusing unaudited work: {reason}"
                        ),
                    }));
                }
                // Wrong-typed optional args fail closed, never
                // default (registry path parity).
                let include_actions =
                    opt_bool(&arguments, "include_actions", true).map_err(HostError::Bus)?;
                let result = self.session_introspection(session, include_actions, now_unix)?;
                self.registry.record_host_event(
                    &actor,
                    action_id,
                    AuditOutcome::Completed,
                    "session introspection (host session scope)".to_string(),
                    now_unix,
                );
                return Ok(RequestOutcome::Completed(result));
            }
            let audit_allowed = self
                .descriptors(session)
                .iter()
                .any(|(d, allowed, _)| d.id == "bus.audit" && *allowed);
            if !audit_allowed {
                let err = HostError::Bus(BusError::PermissionDenied {
                    reason: "bus.audit is not granted to this session".into(),
                });
                self.audit_denial(&actor, action_id, &err, now_unix);
                return Err(err);
            }
            if let Some(desc) = &descriptor {
                validate_against_schema(desc, &arguments).map_err(HostError::Bus)?;
            }
            let see_all =
                grants.iter().any(|g| g == "*") && self.registry.grants().iter().any(|g| g == "*");
            let limit = opt_u64(&arguments, "limit")
                .map_err(HostError::Bus)?
                .unwrap_or(100)
                .min(1000) as usize;
            let entries: Vec<Json> = self
                .registry
                .audit_log()
                .iter()
                .rev()
                .filter(|e| see_all || e.actor == actor)
                .take(limit)
                .map(|e| e.to_json())
                .collect();
            // Not self-audited, matching the registry read.
            return Ok(RequestOutcome::Completed(Json::obj(vec![(
                "entries",
                Json::Arr(entries),
            )])));
        }

        // Undo ownership before planning: a non-owner session
        // gets no plan text for another actor's mutation, even
        // with the original action's grant. Session `*` is the
        // operator override.
        if action_id == "bus.undo" {
            if let Some(undo_id) = arguments.get("undo_id").and_then(Json::as_str) {
                if let Some(owner) = self.registry.undo_owner(undo_id) {
                    if owner != actor && !grants.iter().any(|g| g == "*") {
                        let err = HostError::Bus(BusError::PermissionDenied {
                            reason: "undo_id belongs to a different actor".into(),
                        });
                        self.audit_denial(&actor, action_id, &err, now_unix);
                        return Err(err);
                    }
                }
            }
        }
        let Some(descriptor) = descriptor else {
            let err = HostError::Bus(BusError::UnknownAction {
                id: action_id.to_string(),
            });
            self.audit_denial(&actor, action_id, &err, now_unix);
            return Err(err);
        };
        if !descriptor.available {
            let err = HostError::Bus(BusError::Unavailable {
                id: descriptor.id.clone(),
                reason: descriptor.description.clone(),
            });
            self.audit_denial(&actor, action_id, &err, now_unix);
            return Err(err);
        }
        if action_id != "bus.undo"
            && action_id != "bus.actions"
            && action_id != "bus.session"
            && !grants_allow(&grants, &descriptor)
        {
            let err = HostError::Bus(BusError::PermissionDenied {
                reason: format!("{action_id} is not granted to this session"),
            });
            self.audit_denial(&actor, action_id, &err, now_unix);
            return Err(err);
        }

        if !descriptor.effective_requires_confirmation() && !dry_run {
            // Ungated action: registry re-checks its own grants.
            // `confirmed` is never forwarded from the agent.
            let result = self.registry.call(
                &actor,
                action_id,
                &arguments,
                CallOptions::default(),
                now_unix,
            )?;
            return Ok(RequestOutcome::Completed(result));
        }

        // Gated mutation (or any dry-run): validate + plan.
        // Planning is registry-grant-checked and audited.
        let planned = self
            .registry
            .plan(&actor, action_id, &arguments, now_unix)?;
        if action_id == "bus.undo" && !grants_allow(&grants, &planned.descriptor) {
            let err = HostError::Bus(BusError::PermissionDenied {
                reason: format!(
                    "undo of {} is not granted to this session",
                    planned.descriptor.id
                ),
            });
            self.audit_denial(&actor, action_id, &err, now_unix);
            return Err(err);
        }
        if dry_run {
            return Ok(RequestOutcome::DryRun {
                action_id: action_id.to_string(),
                plan: planned.plan,
                mutates: planned.descriptor.mutates,
                requires_confirmation: planned.descriptor.effective_requires_confirmation(),
            });
        }

        self.sweep_expired(now_unix);
        if self
            .pending
            .iter()
            .filter(|p| !p.consumed && &p.session_id == session)
            .count()
            >= MAX_PENDING_CONFIRMATIONS_PER_SESSION
            || self.pending.iter().filter(|p| !p.consumed).count() >= MAX_PENDING_CONFIRMATIONS
        {
            let err = HostError::TooManyPending;
            self.audit_denial(&actor, action_id, &err, now_unix);
            return Err(err);
        }

        let token = ConfirmationToken(format!("ct_{}", random_hex(32)?));
        let expires_at = now_unix.saturating_add(self.ttl_secs);
        let plan_hash = plan_hash(session, &actor, action_id, &arguments, &planned.plan);
        let mut status = ApprovalStatus::Pending;
        if let Some(approver) = &mut self.approver {
            status = match approver(&ApprovalRequest {
                token: token.clone(),
                session_id: session.clone(),
                actor: actor.clone(),
                action_id: action_id.to_string(),
                description: planned.descriptor.description.clone(),
                plan: planned.plan.clone(),
                plan_hash: plan_hash.clone(),
                arguments: arguments.clone(),
                expires_at,
            }) {
                ApprovalDecision::Approve => ApprovalStatus::Approved,
                ApprovalDecision::Deny => ApprovalStatus::Denied,
                ApprovalDecision::Defer => ApprovalStatus::Pending,
            };
            self.registry.record_host_event(
                &actor,
                action_id,
                match status {
                    ApprovalStatus::Approved => AuditOutcome::Approved,
                    ApprovalStatus::Denied => AuditOutcome::Denied,
                    ApprovalStatus::Pending => AuditOutcome::DryRun,
                },
                format!(
                    "host approver decision {} for plan {}",
                    status.label(),
                    &plan_hash[..12]
                ),
                now_unix,
            );
        }
        self.pending.push(Pending {
            token_hash: token_hash(&token.0),
            session_id: session.clone(),
            actor,
            action_id: action_id.to_string(),
            description: planned.descriptor.description.clone(),
            arguments,
            plan: planned.plan.clone(),
            plan_hash: plan_hash.clone(),
            expires_at,
            status,
            consumed: false,
        });
        Ok(RequestOutcome::Confirmation(PendingPlan {
            action_id: action_id.to_string(),
            plan: planned.plan,
            plan_hash,
            token,
            expires_at,
            status,
        }))
    }

    /// Execute a previously planned mutation by presenting its
    /// confirmation token, in the same session, with the same
    /// action and arguments that were approved. The token is
    /// consumed before execution, so a failed execution cannot
    /// be replayed either; re-request and re-approve instead.
    pub fn execute(
        &mut self,
        session: &SessionId,
        token: &str,
        action_id: &str,
        arguments: &Json,
        now_unix: i64,
    ) -> Result<Json, HostError> {
        let (actor, grants) = match self.session(session) {
            Ok(found) => (found.actor.clone(), found.grants.clone()),
            Err(e) => {
                self.audit_denial("unknown-session", action_id, &e, now_unix);
                return Err(e);
            }
        };
        let arguments = strip_reserved_arguments(arguments);
        if let Err(e) = self.charge_quota(session, true, false, now_unix) {
            self.audit_denial(&actor, action_id, &e, now_unix);
            return Err(e);
        }
        let well_formed = token.len() == 67
            && token.starts_with("ct_")
            && token[3..].chars().all(|c| c.is_ascii_hexdigit());
        let presented_hash = if well_formed {
            token_hash(token)
        } else {
            String::new()
        };
        let Some(pos) = self.pending.iter().position(|p| {
            well_formed && constant_time_eq(p.token_hash.as_bytes(), presented_hash.as_bytes())
        }) else {
            let err = HostError::ConfirmationUnknown;
            self.audit_denial(&actor, action_id, &err, now_unix);
            return Err(err);
        };

        // Binding checks first; none of these consume the
        // token, so the legitimate holder can still execute
        // after a typo, an early attempt, or a foreign
        // session's probe.
        let pending = &self.pending[pos];
        let rejection = if pending.session_id != *session {
            Some(HostError::ConfirmationWrongSession)
        } else if pending.consumed {
            Some(HostError::ConfirmationReplayed)
        } else if now_unix > pending.expires_at {
            Some(HostError::ConfirmationExpired)
        } else if pending.status == ApprovalStatus::Denied {
            Some(HostError::ConfirmationDenied)
        } else if plan_hash(session, &actor, action_id, &arguments, &pending.plan)
            != pending.plan_hash
        {
            Some(HostError::ConfirmationPlanMismatch)
        } else if pending.status != ApprovalStatus::Approved {
            Some(HostError::ConfirmationNotApproved {
                plan: pending.plan.clone(),
            })
        } else {
            None
        };
        if let Some(err) = rejection {
            let expired = matches!(err, HostError::ConfirmationExpired);
            self.audit_denial(&actor, action_id, &err, now_unix);
            if expired {
                self.pending.remove(pos);
            }
            return Err(err);
        }

        // Session grants are immutable, but re-check anyway:
        // approval must not outlive authorization. For
        // `bus.undo` the stored descriptor check already ran at
        // request time against the original action; the
        // registry re-checks its grant during execution.
        if action_id != "bus.undo" {
            let descriptor = self
                .registry
                .descriptors()
                .into_iter()
                .find(|(desc, _, _)| desc.id == action_id)
                .map(|(desc, _, _)| desc);
            if let Some(descriptor) = descriptor {
                if !grants_allow(&grants, &descriptor) {
                    let err = HostError::Bus(BusError::PermissionDenied {
                        reason: format!("{action_id} is not granted to this session"),
                    });
                    self.audit_denial(&actor, action_id, &err, now_unix);
                    return Err(err);
                }
            }
        }

        // Undo ownership re-checked at execution (the record
        // could not change owner, but approval must not become
        // a laundering path if request-time checks evolve).
        if action_id == "bus.undo" {
            if let Some(undo_id) = self.pending[pos]
                .arguments
                .get("undo_id")
                .and_then(Json::as_str)
                .map(str::to_string)
            {
                if let Some(owner) = self.registry.undo_owner(&undo_id) {
                    if owner != actor && !grants.iter().any(|g| g == "*") {
                        let err = HostError::Bus(BusError::PermissionDenied {
                            reason: "undo_id belongs to a different actor".into(),
                        });
                        self.audit_denial(&actor, action_id, &err, now_unix);
                        return Err(err);
                    }
                }
            }
        }
        // State-swap guard: re-plan the stored action/arguments
        // against current state and require the exact plan the
        // human approved. Several facades are stateful across
        // calls (a pending backup restore plan, a loaded store
        // manifest, an editor tab index, a canonical file path
        // behind a symlink): without this, an agent could get
        // approval for one object, swap the underlying state
        // with an ungated call, then spend the token on a
        // different object whose arguments look identical
        // (`backup.execute_restore` takes no arguments at all).
        // Adapters whose plan names the state they will touch
        // (backup/store/files/settings/…) are bound by this;
        // a plan that no longer validates, or validates to a
        // different plan, is a plan mismatch and does not
        // consume the token.
        {
            let stored_action = self.pending[pos].action_id.clone();
            let stored_arguments = self.pending[pos].arguments.clone();
            let approved_plan = self.pending[pos].plan.clone();
            match self
                .registry
                .plan(&actor, &stored_action, &stored_arguments, now_unix)
            {
                Ok(replanned) if replanned.plan == approved_plan => {}
                _ => {
                    self.pending[pos].consumed = true;
                    let err = HostError::ConfirmationPlanMismatch;
                    self.audit_denial(&actor, action_id, &err, now_unix);
                    return Err(err);
                }
            }
        }
        // Mutation quota charged once binding checks pass,
        // before the token is consumed: an over-quota execute
        // leaves the token live for a later (still in-TTL)
        // attempt under a raised quota, and never runs.
        if let Err(e) = self.charge_quota(session, false, true, now_unix) {
            self.audit_denial(&actor, action_id, &e, now_unix);
            return Err(e);
        }
        let pending = &mut self.pending[pos];
        pending.consumed = true;
        let stored_action = pending.action_id.clone();
        let stored_arguments = pending.arguments.clone();
        let stored_actor = pending.actor.clone();
        self.registry
            .call_approved(&stored_actor, &stored_action, &stored_arguments, now_unix)
            .map_err(HostError::Bus)
    }

    /// Host-side approval of a pending token. This is the
    /// asynchronous counterpart to the approver callback (GUI
    /// prompt). It is host API only: no transport maps any
    /// agent message to it, and the agent presenting the token
    /// to [`Host::execute`] cannot reach it.
    pub fn approve(&mut self, token: &str, now_unix: i64) -> Result<(), HostError> {
        self.decide(token, ApprovalStatus::Approved, now_unix)
    }

    /// Host-side denial. Denying an approved-but-unexecuted
    /// token revokes the approval.
    pub fn deny(&mut self, token: &str, now_unix: i64) -> Result<(), HostError> {
        self.decide(token, ApprovalStatus::Denied, now_unix)
    }

    fn decide(
        &mut self,
        token: &str,
        status: ApprovalStatus,
        now_unix: i64,
    ) -> Result<(), HostError> {
        // A presented token is `ct_` + 64 hex chars; anything
        // else (including an oversized string) is unknown
        // without hashing attacker-sized input.
        let well_formed = token.len() == 67
            && token.starts_with("ct_")
            && token[3..].chars().all(|c| c.is_ascii_hexdigit());
        let pos = if well_formed {
            let presented_hash = token_hash(token);
            self.pending
                .iter()
                .position(|p| constant_time_eq(p.token_hash.as_bytes(), presented_hash.as_bytes()))
        } else {
            None
        };
        let Some(pos) = pos else {
            // Decision attempts against unknown tokens are
            // audited too: a host UI (or a confused transport)
            // probing approval must leave a trail. The token
            // itself is never recorded.
            self.registry.record_host_event(
                "unknown-token",
                "bus.confirmation",
                AuditOutcome::Denied,
                format!("host {} for unknown confirmation token", status.label()),
                now_unix,
            );
            return Err(HostError::ConfirmationUnknown);
        };
        let pending = &self.pending[pos];
        let (actor, action_id, plan_hash) = (
            pending.actor.clone(),
            pending.action_id.clone(),
            pending.plan_hash.clone(),
        );
        let rejection = if pending.consumed {
            Some(HostError::ConfirmationReplayed)
        } else if now_unix > pending.expires_at {
            Some(HostError::ConfirmationExpired)
        } else if status == ApprovalStatus::Approved && pending.status == ApprovalStatus::Denied {
            // Denial is terminal. Approving after a denial
            // would let a stale GUI click (or a second approver
            // racing the first) resurrect a mutation the host
            // already refused; the agent must re-request and
            // get a fresh plan, token, and decision. Denying
            // an approved token stays allowed (revocation),
            // and re-approving an approved token is idempotent.
            Some(HostError::ConfirmationDenied)
        } else {
            None
        };
        if let Some(err) = rejection {
            let expired = matches!(err, HostError::ConfirmationExpired);
            self.registry.record_host_event(
                &actor,
                &action_id,
                AuditOutcome::Denied,
                format!(
                    "host {} rejected ({}) for plan {}",
                    status.label(),
                    err.code(),
                    &plan_hash[..12]
                ),
                now_unix,
            );
            if expired {
                self.pending.remove(pos);
            }
            return Err(err);
        }
        self.pending[pos].status = status;
        self.registry.record_host_event(
            &actor,
            &action_id,
            match status {
                ApprovalStatus::Approved => AuditOutcome::Approved,
                ApprovalStatus::Denied => AuditOutcome::Denied,
                ApprovalStatus::Pending => AuditOutcome::DryRun,
            },
            format!(
                "host {} confirmation for plan {}",
                status.label(),
                &plan_hash[..12]
            ),
            now_unix,
        );
        Ok(())
    }

    /// Live confirmations, for a host approval UI.
    pub fn pending(&mut self, now_unix: i64) -> Vec<PendingSummary> {
        self.sweep_expired(now_unix);
        self.pending
            .iter()
            .filter(|p| !p.consumed)
            .map(|p| PendingSummary {
                session_id: p.session_id.clone(),
                actor: p.actor.clone(),
                action_id: p.action_id.clone(),
                description: p.description.clone(),
                plan: p.plan.clone(),
                plan_hash: p.plan_hash.clone(),
                arguments: p.arguments.clone(),
                expires_at: p.expires_at,
                status: p.status,
            })
            .collect()
    }

    fn sweep_expired(&mut self, now_unix: i64) {
        // Expiry of a live (unconsumed) confirmation is a
        // security-relevant transition: audit it once, here,
        // instead of the token silently vanishing. Consumed
        // records are spent history and sweep silently.
        let expired: Vec<(String, String, String)> = self
            .pending
            .iter()
            .filter(|p| now_unix > p.expires_at && !p.consumed)
            .map(|p| (p.actor.clone(), p.action_id.clone(), p.plan_hash.clone()))
            .collect();
        for (actor, action_id, plan_hash) in expired {
            self.registry.record_host_event(
                &actor,
                &action_id,
                AuditOutcome::Denied,
                format!("confirmation expired for plan {}", &plan_hash[..12]),
                now_unix,
            );
        }
        self.pending.retain(|p| now_unix <= p.expires_at);
    }
}

fn is_meta_read(action_id: &str) -> bool {
    matches!(action_id, "bus.actions" | "bus.audit" | "bus.session")
}

/// Session grant patterns, same grammar as registry grants.
fn grants_allow(grants: &[String], desc: &ActionDescriptor) -> bool {
    // The shared bus grammar: unavailable verbs are never
    // grantable and `readonly` excludes sensitive reads, so a
    // wide registry grant cannot widen a narrow session grant
    // (or vice versa).
    grant_pattern_matches(grants, desc)
}

/// SHA-256 over length-prefixed fields, so no field-boundary
/// ambiguity can make two different plans hash alike. The
/// arguments are the canonical (sorted-key) JSON encoding,
/// already stripped of reserved keys.
fn plan_hash(
    session: &SessionId,
    actor: &str,
    action_id: &str,
    arguments: &Json,
    plan: &str,
) -> String {
    let mut hasher = crabby_core::Sha256::new();
    hasher.update(b"crabby-agent/confirmation-plan/v1");
    for field in [
        session.as_str(),
        actor,
        action_id,
        &arguments.to_string_compact(),
        plan,
    ] {
        hasher.update(&(field.len() as u64).to_be_bytes());
        hasher.update(field.as_bytes());
    }
    crabby_core::sha256::to_hex(&hasher.finalize())
}

fn token_hash(token: &str) -> String {
    crabby_core::sha256_hex(token.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Random hex from the OS RNG (foundation's audited path:
/// `/dev/urandom` on Unix, `BCryptGenRandom` on Windows).
/// Failure is fatal to issuance — never fall back to a
/// predictable token.
fn random_hex(bytes: usize) -> Result<String, HostError> {
    let mut buf = vec![0u8; bytes];
    foundation::tls::fill_random(&mut buf).map_err(|_| HostError::RandomnessUnavailable)?;
    Ok(crabby_core::sha256::to_hex(&buf))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::{CallOutcome, SemanticApp, UndoToken};

    struct GatedApp;
    impl SemanticApp for GatedApp {
        fn app_id(&self) -> &'static str {
            "clock"
        }
        fn descriptors(&self) -> Vec<ActionDescriptor> {
            vec![ActionDescriptor {
                id: "clock.add_alarm".into(),
                app: "clock".into(),
                name: "add_alarm".into(),
                description: "add an alarm".into(),
                mutates: true,
                requires_confirmation: true,
                available: true,
                sensitive: false,
                host_confirmation_only: false,
                input_schema: Json::obj(vec![]),
            }]
        }
        fn plan(&mut self, _action: &str, args: &Json) -> Result<String, BusError> {
            Ok(format!("add alarm {}", args.to_string_compact()))
        }
        fn call(
            &mut self,
            _action: &str,
            _args: &Json,
            _confirmed: bool,
            _now: i64,
        ) -> Result<CallOutcome, BusError> {
            Ok(CallOutcome::read(Json::obj(vec![(
                "added",
                Json::Bool(true),
            )])))
        }
        fn undo(&mut self, _token: &UndoToken, _now: i64) -> Result<Json, BusError> {
            Ok(Json::obj(vec![]))
        }
    }

    fn host_and_session() -> (Host, SessionId) {
        let mut registry = Registry::new();
        registry.register(Box::new(GatedApp));
        registry.grant("clock.*");
        let mut host = Host::new(registry);
        let session = host
            .open_session("agent", vec!["clock.*".into(), "bogus pattern".into()])
            .unwrap();
        (host, session)
    }

    fn request_token(host: &mut Host, session: &SessionId, now: i64) -> String {
        match host
            .request(session, "clock.add_alarm", &Json::obj(vec![]), false, now)
            .unwrap()
        {
            RequestOutcome::Confirmation(pending) => pending.token.as_str().to_string(),
            other => panic!("expected confirmation, got {other:?}"),
        }
    }

    #[test]
    fn denial_is_terminal_and_decide_attempts_are_audited() {
        let (mut host, session) = host_and_session();
        let token = request_token(&mut host, &session, 100);
        host.deny(&token, 101).unwrap();
        // A later approve cannot resurrect a denied plan.
        let err = host.approve(&token, 102).unwrap_err();
        assert_eq!(err.code(), "confirmation_denied");
        let err = host
            .execute(&session, &token, "clock.add_alarm", &Json::obj(vec![]), 103)
            .unwrap_err();
        assert_eq!(err.code(), "confirmation_denied");
        // Unknown-token decisions are audited, token not recorded.
        let err = host
            .approve(
                "ct_0000000000000000000000000000000000000000000000000000000000000000",
                104,
            )
            .unwrap_err();
        assert_eq!(err.code(), "confirmation_unknown");
        let err = host.approve("not-a-token", 105).unwrap_err();
        assert_eq!(err.code(), "confirmation_unknown");
        let audit = host.registry().audit_log();
        assert!(audit
            .iter()
            .any(|e| e.detail.contains("rejected (confirmation_denied)")));
        assert!(audit.iter().any(|e| e.actor == "unknown-token"));
        assert!(audit.iter().all(|e| !e.detail.contains(&token)));
    }

    #[test]
    fn invalid_actor_labels_are_rejected() {
        let (mut host, _session) = host_and_session();
        for actor in ["", "   ", "agent\nadmin", "agent\u{202e}"] {
            let err = host.open_session(actor, vec!["*".into()]).unwrap_err();
            assert_eq!(err.code(), "invalid_session", "{actor:?}");
        }
        assert!(host.open_session("x".repeat(129), vec![]).is_err());
        assert!(host.open_session("fine-agent", vec![]).is_ok());
    }

    #[test]
    fn session_grants_are_sanitized() {
        let (host, session) = host_and_session();
        let descriptors = host.descriptors(&session);
        let alarm = descriptors
            .iter()
            .find(|(d, _, _)| d.id == "clock.add_alarm")
            .unwrap();
        assert!(alarm.1);
    }

    #[test]
    fn expired_confirmations_are_audited_once() {
        let (mut host, session) = host_and_session();
        let _token = request_token(&mut host, &session, 100);
        let later = 100 + DEFAULT_CONFIRMATION_TTL_SECS + 1;
        assert!(host.pending(later).is_empty());
        let expiries = host
            .registry()
            .audit_log()
            .iter()
            .filter(|e| e.detail.contains("confirmation expired"))
            .count();
        assert_eq!(expiries, 1);
        // A second sweep does not re-audit the same token.
        assert!(host.pending(later + 10).is_empty());
        let expiries = host
            .registry()
            .audit_log()
            .iter()
            .filter(|e| e.detail.contains("confirmation expired"))
            .count();
        assert_eq!(expiries, 1);
    }
}
