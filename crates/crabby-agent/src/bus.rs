//! Unified semantic action registry ("the bus").
//!
//! Every suite app exposes typed semantic actions (files via
//! `crabby_core::agent`, calculator/clock/clipboard/paint via
//! their `agent` facades). This module unifies them behind one
//! registry with one security model, so transports (MCP stdio,
//! local IPC) never re-implement policy:
//!
//! - **Deny by default.** A fresh [`Registry`] grants nothing.
//!   The host explicitly grants action ids (`files.list`), app
//!   wildcards (`clock.*`), `readonly` (every non-mutating
//!   action), or `*`. Ungranted calls are refused and audited.
//! - **Confirmation for mutations.** Actions whose descriptor
//!   says `requires_confirmation` run only when the host's
//!   prompt callback approves, when the host layer presents a
//!   host-approved confirmation token (see [`crate::host`], the
//!   only path transports may use), or — in-process host code
//!   only — when the host opted into trusting a caller-supplied
//!   `confirmed: true`
//!   ([`Registry::set_trust_client_confirmation`]). Transports
//!   must never forward agent-supplied confirmation, actor, or
//!   permission fields into this layer; [`crate::host::Host`]
//!   strips them and derives identity from the session.
//! - **Dry-run.** `dry_run: true` validates/describes without
//!   executing (files actions use the core agent's real plan).
//! - **Audit.** Every attempt — completed, denied, dry-run,
//!   failed — is appended to the audit log with actor, action,
//!   outcome, and undo id. With [`Registry::set_audit_file`] the
//!   trail is persisted as a hash-chained, fsynced, head-anchored
//!   append-only log (`foundation::audit`; see
//!   `docs/AGENT_AUDIT_PERSISTENCE.md`), sequence continuing across
//!   sessions; a sink failure is sticky and gates further calls
//!   (fail closed) instead of being swallowed.
//! - **Undo ids.** A mutation that can be undone returns an
//!   opaque, unguessable `undo_id` (128 random bits, never a
//!   sequence number); [`Registry::undo`] (tool `bus.undo`)
//!   reverses exactly that mutation. Undo needs the grant for
//!   the original action, confirmation again when the original
//!   needed it, and the *same actor* that performed the
//!   mutation (a registry-wide `*` grant is the operator
//!   override). Another actor who learns or guesses an id
//!   cannot spend it, and planning an undo leaks no plan text
//!   to a non-owner.
//! - **Meta reads are scoped.** `bus.actions` is discovery of
//!   the caller's *granted* actions only: a zero-grant caller
//!   sees an empty list, never the full catalog of sensitive,
//!   host-only, and unavailable verbs. `bus.audit` is a
//!   sensitive read needing an explicit grant (`bus.audit`,
//!   `bus.*`, or `*`; never `readonly`), and returns only the
//!   caller's own entries unless the grant is `*` — audit
//!   details and undo ids of other actors are not a
//!   zero-grant (or cross-session) read.
//!
//! Sensitive reads (terminal output, cmdlines, document
//! bodies, EXIF) are excluded from `readonly`; unavailable
//! verbs are listed but never grantable; destructive verbs
//! (terminal execute/close, kill, editor save/open, viewer
//! open) are host-confirmation-only — a client-asserted
//! confirmation never approves them, and their audit detail
//! is outcome codes only (no argv/text/EXIF contents).
//!
//! The per-app facades keep their own permission checks as
//! defense in depth; adapters construct them permissively only
//! where the bus gate above is the deciding layer, and pass the
//! bus-confirmed flag through so the app audit agrees.

use std::path::PathBuf;

use foundation::audit::{Anchor as AuditAnchor, AuditConfig, AuditRecord, PersistentAuditLog};

use crate::json::Json;

/// Static description of one semantic action, unified across apps.
#[derive(Clone, Debug)]
pub struct ActionDescriptor {
    /// Fully qualified id, e.g. `files.copy`, `clock.add_alarm`.
    pub id: String,
    pub app: String,
    pub name: String,
    pub description: String,
    /// True when the action changes state (file, alarm, canvas…).
    pub mutates: bool,
    /// True when a human confirmation is required before running.
    pub requires_confirmation: bool,
    /// False for honest stubs (e.g. `terminal.send_input`):
    /// listed so agents see the boundary, never grantable.
    pub available: bool,
    /// Sensitive read (screen text, cmdline, document body,
    /// EXIF): excluded from the `readonly` grant and from
    /// audit detail; needs an explicit grant plus the host
    /// capability flag for the facade.
    pub sensitive: bool,
    /// Destructive/high-risk: confirmation must come from the
    /// host prompt, never from a client-asserted
    /// `confirmed`/`_confirmed`, even when the host trusts
    /// client confirmation for ordinary mutations. This is
    /// the seam a future host-token confirmation binds to:
    /// the plan is issued first (dry-run / needs_confirmation
    /// carries it), then the host approves that exact call.
    pub host_confirmation_only: bool,
    /// JSON Schema (subset) for the arguments object.
    pub input_schema: Json,
}

impl ActionDescriptor {
    /// Confirmation is required if either flag says so: a
    /// host-confirmation-only descriptor that forgot
    /// `requires_confirmation` is incoherent, and the runtime
    /// must fail closed (gate) rather than execute ungated.
    pub fn effective_requires_confirmation(&self) -> bool {
        self.requires_confirmation || self.host_confirmation_only
    }
    /// `id` is exactly `app.name` in the grant grammar. A
    /// malformed descriptor (id prefix disagreeing with `app`)
    /// must never be grantable: `files.*` covering `evil.copy`
    /// is a grant the operator never wrote.
    pub fn is_well_formed(&self) -> bool {
        // Segment-exact, not just grant-pattern-shaped:
        // `files.*` is a grant pattern, and a descriptor
        // naming itself that (app `files`, name `*`) must
        // never be covered by `*` / `files.*` / `readonly`.
        let segment = |seg: &str| {
            !seg.is_empty()
                && seg.len() <= 64
                && seg
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        };
        self.id.split_once('.').is_some_and(|(app, name)| {
            segment(app) && segment(name) && app == self.app && name == self.name
        })
    }
    pub fn to_json(&self, allowed: bool, reason: &str) -> Json {
        Json::obj(vec![
            ("id", Json::s(&self.id)),
            ("app", Json::s(&self.app)),
            ("name", Json::s(&self.name)),
            ("description", Json::s(&self.description)),
            ("mutates", Json::Bool(self.mutates)),
            (
                "requires_confirmation",
                Json::Bool(self.requires_confirmation),
            ),
            ("available", Json::Bool(self.available)),
            ("sensitive", Json::Bool(self.sensitive)),
            (
                "host_confirmation_only",
                Json::Bool(self.host_confirmation_only),
            ),
            ("allowed", Json::Bool(allowed)),
            ("reason", Json::s(reason)),
            ("input_schema", self.input_schema.clone()),
        ])
    }
}

/// What a permission prompt is asked to approve.
#[derive(Clone, Debug)]
pub struct Prompt {
    pub actor: String,
    pub action_id: String,
    pub description: String,
    /// Human-readable plan when the app can produce one
    /// (files actions always can).
    pub plan: Option<String>,
    pub arguments: Json,
}

/// Result of executing one action inside an app adapter.
pub struct CallOutcome {
    pub result: Json,
    /// Opaque token the same app can later undo; `None` when
    /// the mutation is not undoable (or nothing mutated).
    pub undo: Option<UndoToken>,
    /// Human note, e.g. how undo would work / why it cannot.
    pub note: Option<String>,
}

impl CallOutcome {
    pub fn read(result: Json) -> CallOutcome {
        CallOutcome {
            result,
            undo: None,
            note: None,
        }
    }
    pub fn mutated(result: Json, undo: Option<UndoToken>, note: Option<String>) -> CallOutcome {
        CallOutcome { result, undo, note }
    }

    /// Append a persistence warning without losing the result
    /// or undo token: the mutation already happened in the
    /// live app, so reporting a plain error would invite a
    /// duplicate retry. The note states the failure plainly.
    pub fn with_persist_warning(mut self, warning: String) -> CallOutcome {
        self.note = Some(match self.note {
            Some(note) => format!("{note}; WARNING: {warning}"),
            None => format!("WARNING: {warning}"),
        });
        self
    }
}

/// Opaque per-app undo payload, interpreted only by its app.
#[derive(Clone, Debug)]
pub struct UndoToken {
    pub description: String,
    pub payload: Json,
}

/// One suite app plugged into the bus.
pub trait SemanticApp: Send {
    fn app_id(&self) -> &'static str;
    fn descriptors(&self) -> Vec<ActionDescriptor>;
    /// Validate + describe a call without executing it. Default:
    /// generic description; files overrides with the real plan.
    fn plan(&mut self, action: &str, _args: &Json) -> Result<String, BusError> {
        Ok(format!("{}.{action}", self.app_id()))
    }
    /// Execute `action` (bare name, e.g. `copy`). `confirmed`
    /// is the bus-resolved confirmation state.
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        now_unix: i64,
    ) -> Result<CallOutcome, BusError>;
    /// Reverse a mutation previously returned as an undo token.
    fn undo(&mut self, token: &UndoToken, now_unix: i64) -> Result<Json, BusError>;
    /// Persist live app state after a successful mutation or
    /// undo. Default: session-only app, nothing to save. Live
    /// adapters (see `crate::live`) override this to write
    /// their store file; the registry calls it only after a
    /// mutating action succeeds, and a failure is reported as
    /// a warning on the result (the mutation already happened
    /// in memory, so a plain error would invite a duplicate
    /// retry and lose the undo token).
    fn persist(&mut self) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum BusError {
    UnknownAction {
        id: String,
    },
    /// Listed verb that is never offered to agents.
    Unavailable {
        id: String,
        reason: String,
    },
    PermissionDenied {
        reason: String,
    },
    NeedsConfirmation {
        plan: Option<String>,
    },
    InvalidInput {
        reason: String,
    },
    NotFound {
        reason: String,
    },
    Conflict {
        reason: String,
    },
    Failed {
        reason: String,
    },
}

impl BusError {
    /// Stable machine-readable code for transports.
    pub fn code(&self) -> &'static str {
        match self {
            BusError::UnknownAction { .. } => "unknown_action",
            BusError::Unavailable { .. } => "not_available",
            BusError::PermissionDenied { .. } => "permission_denied",
            BusError::NeedsConfirmation { .. } => "needs_confirmation",
            BusError::InvalidInput { .. } => "invalid_input",
            BusError::NotFound { .. } => "not_found",
            BusError::Conflict { .. } => "conflict",
            BusError::Failed { .. } => "failed",
        }
    }
    pub fn is_denial(&self) -> bool {
        matches!(
            self,
            BusError::PermissionDenied { .. }
                | BusError::NeedsConfirmation { .. }
                | BusError::Unavailable { .. }
        )
    }
    pub fn to_json(&self) -> Json {
        let mut pairs = vec![
            ("code", Json::s(self.code())),
            ("message", Json::s(self.to_string())),
        ];
        if let BusError::NeedsConfirmation { plan: Some(plan) } = self {
            pairs.push(("plan", Json::s(plan)));
        }
        Json::obj(pairs)
    }
}

impl std::fmt::Display for BusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BusError::UnknownAction { id } => write!(f, "unknown action: {id}"),
            BusError::Unavailable { id, reason } => {
                write!(f, "not available to agents: {id} ({reason})")
            }
            BusError::PermissionDenied { reason } => write!(f, "permission denied: {reason}"),
            BusError::NeedsConfirmation { plan } => match plan {
                Some(plan) => write!(f, "confirmation required: {plan}"),
                None => write!(f, "confirmation required"),
            },
            BusError::InvalidInput { reason } => write!(f, "invalid input: {reason}"),
            BusError::NotFound { reason } => write!(f, "not found: {reason}"),
            BusError::Conflict { reason } => write!(f, "conflict: {reason}"),
            BusError::Failed { reason } => write!(f, "failed: {reason}"),
        }
    }
}
impl std::error::Error for BusError {}

/// Classify a per-app `String` error into a typed bus error.
/// The suite facades prefix permission failures consistently.
pub fn classify(message: String) -> BusError {
    let lower = message.to_ascii_lowercase();
    if lower.contains("not available to agents") {
        BusError::Unavailable {
            id: String::new(),
            reason: message,
        }
    } else if lower.contains("permission denied")
        || lower.contains("outside granted roots")
        || lower.contains("not available")
        || lower.contains("unavailable")
        || lower.contains("no smtp")
        || lower.starts_with("refused")
    {
        BusError::PermissionDenied { reason: message }
    } else if lower.contains("confirmation required") {
        BusError::NeedsConfirmation { plan: None }
    } else if lower.contains("not found")
        || lower.contains("no alarm")
        || lower.contains("no entry")
    {
        BusError::NotFound { reason: message }
    } else if lower.contains("already exists") {
        BusError::Conflict { reason: message }
    } else if lower.contains("invalid") || lower.contains("bad ") || lower.contains("empty") {
        BusError::InvalidInput { reason: message }
    } else {
        BusError::Failed { reason: message }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditOutcome {
    Completed,
    Denied,
    DryRun,
    Failed,
    /// Host approved a planned mutation (see [`crate::host`]);
    /// execution, when it happens, is its own entry.
    Approved,
}

impl AuditOutcome {
    pub fn label(self) -> &'static str {
        match self {
            AuditOutcome::Completed => "completed",
            AuditOutcome::Denied => "denied",
            AuditOutcome::DryRun => "dry_run",
            AuditOutcome::Failed => "failed",
            AuditOutcome::Approved => "approved",
        }
    }
}

#[derive(Clone, Debug)]
pub struct AuditEntry {
    /// Monotonic sequence; continues across sessions when a
    /// persistent audit file is configured.
    pub seq: u64,
    pub unix_time: i64,
    pub actor: String,
    pub action_id: String,
    pub outcome: AuditOutcome,
    pub detail: String,
    pub undo_id: Option<String>,
    /// Hex hash-chain commitment of the persisted entry, when a
    /// persistent audit file recorded it.
    pub hash: Option<String>,
}

impl AuditEntry {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("seq", Json::Num(self.seq as f64)),
            ("unix_time", Json::Num(self.unix_time as f64)),
            ("actor", Json::s(&self.actor)),
            ("action", Json::s(&self.action_id)),
            ("outcome", Json::s(self.outcome.label())),
            ("detail", Json::s(&self.detail)),
            (
                "undo_id",
                self.undo_id.as_ref().map(Json::s).unwrap_or(Json::Null),
            ),
            (
                "hash",
                self.hash.as_ref().map(Json::s).unwrap_or(Json::Null),
            ),
        ])
    }
}

/// Options accompanying one in-process call.
///
/// `confirmed` is a caller assertion: it is honored only when
/// host code opted into trusting it
/// ([`Registry::set_trust_client_confirmation`]), which is
/// appropriate solely for calls the host process itself makes
/// (CLI, demo). Agent-facing transports must go through
/// [`crate::host::Host`], which never forwards an agent's
/// confirmation claim and disables trust on construction.
#[derive(Clone, Copy, Debug, Default)]
pub struct CallOptions {
    pub dry_run: bool,
    pub confirmed: bool,
}

/// Argument keys that assert identity, authority, or approval.
/// Canonical list for the whole crate: the host gate strips
/// these from agent requests, a direct registry call rejects
/// them, and policy simulation names them. One list, so the
/// layers cannot drift apart (a key stripped by the host but
/// accepted by the registry would be a self-approval path for
/// any transport that forgot the host gate). None of the
/// suite's action schemas use these names for real arguments.
pub const RESERVED_ARGUMENT_KEYS: &[&str] = &[
    "_confirmed",
    "confirmed",
    "_approved",
    "approved",
    "actor",
    "_actor",
    "permissions",
    "_permissions",
    "grants",
    "_grants",
    "session",
    "session_id",
    "_session_id",
    "_dry_run",
    "dry_run",
    "_confirmation_token",
    "confirmation_token",
    "token",
    "_token",
    "authorization",
    "_authorization",
    "api_key",
    "_api_key",
    "role",
    "_role",
    "admin",
    "_admin",
    "is_admin",
    "sudo",
    "elevated",
    "capabilities",
    "_capabilities",
];

/// The reserved authority key present in `args`, if any.
/// Only the top level is authority-shaped: nested objects are
/// argument data (a settings value, a document body) and are
/// bound verbatim by the confirmation plan hash instead.
pub fn reserved_argument_key(args: &Json) -> Option<&'static str> {
    let Json::Obj(map) = args else {
        return None;
    };
    RESERVED_ARGUMENT_KEYS
        .iter()
        .copied()
        .find(|key| map.contains_key(*key))
}

/// Fail-closed argument shape: every action takes a JSON
/// object, and no object may carry a reserved authority key.
/// Checked before dispatch (meta actions included) so a
/// malformed or self-asserting request never reaches a
/// facade, a plan, or the undo machinery.
pub fn validate_arguments(args: &Json) -> Result<(), BusError> {
    if !matches!(args, Json::Obj(_)) {
        return Err(BusError::InvalidInput {
            reason: "arguments must be a JSON object".into(),
        });
    }
    if let Some(key) = reserved_argument_key(args) {
        return Err(BusError::InvalidInput {
            reason: format!("argument {key:?} is host-side only and must not be sent by agents"),
        });
    }
    Ok(())
}

/// Enforce one verb's declared `input_schema` against `args`.
///
/// The schema is the contract agents code against, so the bus
/// — not each handler's defaults — decides what a well-formed
/// call is, uniformly for every verb:
///
/// - an argument the schema does not declare is refused,
///   never silently ignored (a typo'd `include_hiden` or a
///   `conflict` sent to a read verb must not run with the
///   default the caller thought they had overridden);
/// - a present argument must match its declared type
///   (`integer` means an exact JSON integer, not `1.5`);
/// - a required argument must be present and non-`null`:
///   missing is refused, never defaulted (a missing firewall
///   `action` must not plan an allow rule, a missing widget
///   `index` must not mutate the first widget).
///
/// An absent optional argument, or an explicit `null` for
/// one, still means "not supplied" and the handler's
/// documented default applies — the same convention the
/// `opt_*` helpers use. A schema with no `properties` object
/// is unstructured (test doubles) and is not enforced; every
/// shipped descriptor declares one (the verb-schema audit
/// test enumerates the registry and asserts it). Error
/// reasons name the key and the expected type, never the
/// value. Checked after the grant gate (an ungranted caller
/// learns nothing about the schema) and before confirmation,
/// so a confirmation token never binds to a malformed call.
pub fn validate_against_schema(desc: &ActionDescriptor, args: &Json) -> Result<(), BusError> {
    let Some(Json::Obj(properties)) = desc.input_schema.get("properties") else {
        return Ok(());
    };
    let Json::Obj(supplied) = args else {
        return Err(BusError::InvalidInput {
            reason: "arguments must be a JSON object".into(),
        });
    };
    let invalid = |reason: String| BusError::InvalidInput { reason };
    for key in supplied.keys() {
        if !properties.contains_key(key) {
            // Bound the echoed key: it is caller-supplied.
            let shown: String = key.chars().take(64).collect();
            return Err(invalid(format!(
                "argument {shown:?} is not declared in the {} schema",
                desc.id
            )));
        }
    }
    for (key, prop_schema) in properties {
        if let Some(value) = supplied.get(key).filter(|v| !v.is_null()) {
            if !value_matches_schema(value, prop_schema) {
                // Surface a declared description (e.g. the
                // programmer operand's decimal-string form
                // above 2^53) so the refusal says how to fix
                // the call, not just that it is wrong.
                let hint = schema_description(prop_schema)
                    .map(|d| format!(" ({d})"))
                    .unwrap_or_default();
                return Err(invalid(format!(
                    "argument {key:?} must be {}, got {}{hint}",
                    schema_type_label(prop_schema),
                    json_kind(value)
                )));
            }
        }
    }
    if let Some(required) = desc.input_schema.get("required") {
        let Json::Arr(required) = required else {
            return Err(invalid(format!(
                "schema for {} is malformed: required is not an array",
                desc.id
            )));
        };
        for entry in required {
            let Some(name) = entry.as_str() else {
                return Err(invalid(format!(
                    "schema for {} is malformed: required entry is not a string",
                    desc.id
                )));
            };
            if !properties.contains_key(name) {
                return Err(invalid(format!(
                    "schema for {} is malformed: required {name:?} is not declared",
                    desc.id
                )));
            }
            if supplied.get(name).is_none_or(Json::is_null) {
                return Err(invalid(format!(
                    "missing required argument {name:?} for {}",
                    desc.id
                )));
            }
        }
    }
    Ok(())
}

fn schema_description(prop_schema: &Json) -> Option<&str> {
    if let Some(d) = prop_schema.get("description").and_then(Json::as_str) {
        return Some(d);
    }
    if let Some(Json::Arr(branches)) = prop_schema.get("anyOf") {
        return branches.iter().find_map(schema_description);
    }
    None
}

fn schema_type_label(prop_schema: &Json) -> String {
    if let Some(Json::Arr(branches)) = prop_schema.get("anyOf") {
        let labels: Vec<String> = branches.iter().map(schema_type_label).collect();
        return labels.join(" or ");
    }
    match prop_schema.get("type").and_then(Json::as_str) {
        Some("string") => "a string".into(),
        Some("boolean") => "a boolean".into(),
        Some("integer") => "an integer".into(),
        Some("number") => "a number".into(),
        Some("array") => "an array".into(),
        Some("object") => "an object".into(),
        _ => "the declared type".into(),
    }
}

fn value_matches_schema(value: &Json, prop_schema: &Json) -> bool {
    if let Some(any_of) = prop_schema.get("anyOf") {
        let Json::Arr(branches) = any_of else {
            return false;
        };
        return !branches.is_empty() && branches.iter().any(|b| value_matches_schema(value, b));
    }
    let type_ok = match prop_schema.get("type").and_then(Json::as_str) {
        Some("string") => {
            // The one pattern the catalog declares (decimal
            // u64 operands); unknown patterns are not guessed.
            // Only the one pattern the catalog declares is
            // enforced; any other declared pattern fails
            // closed instead of silently passing every value.
            let pattern_ok = match prop_schema.get("pattern") {
                None => true,
                Some(Json::Str(p)) if p == "^[0-9]+$" => value
                    .as_str()
                    .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())),
                Some(_) => false,
            };
            matches!(value, Json::Str(_)) && pattern_ok
        }
        Some("boolean") => matches!(value, Json::Bool(_)),
        // Exact JSON integers only; 2^53 itself is exact
        // (handlers that need a narrower range refuse it
        // themselves with their own reason).
        Some("integer") => value.as_f64().is_some_and(|n| {
            n.is_finite() && n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_992.0
        }),
        Some("number") => value.as_f64().is_some_and(f64::is_finite),
        Some("array") => matches!(value, Json::Arr(_)),
        Some("object") => matches!(value, Json::Obj(_)),
        // An undeclared/unknown type is a catalog bug; fail
        // closed rather than pass every value. (A property
        // schema with no type at all is likewise malformed:
        // shipped schemas always declare one, anyOf aside.)
        _ => false,
    };
    if !type_ok {
        return false;
    }
    for bound in ["minimum", "maximum"] {
        if let Some(b) = prop_schema.get(bound) {
            match (value.as_f64(), b.as_f64()) {
                (Some(n), Some(limit)) if limit.is_finite() => {
                    if (bound == "minimum" && n < limit) || (bound == "maximum" && n > limit) {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }
    true
}

/// Grant grammar, shared by the registry, host sessions, and
/// policy simulation: `*`, `readonly`, an exact action id
/// (`files.copy`), or an app wildcard (`files.*`). Anything
/// else — whitespace, uppercase, empty segments, `*.copy`,
/// `files.**`, `files.copy.*` — is not a grant at all. Such
/// patterns never matched before either; rejecting them at
/// grant time means introspection and simulation never echo
/// a pattern that looks effective but is not (an operator
/// typo must fail visibly, not silently deny or, worse, be
/// "fixed" later into a wider grant than intended).
pub fn is_valid_grant_pattern(pattern: &str) -> bool {
    if pattern == "*" || pattern == "readonly" {
        return true;
    }
    let segment = |seg: &str| {
        !seg.is_empty()
            && seg.len() <= 64
            && seg
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    };
    match pattern.split_once('.') {
        Some((app, rest)) => {
            segment(app) && (rest == "*" || (!rest.contains('.') && segment(rest)))
        }
        None => false,
    }
}

/// Keep only valid grant patterns, deduplicated, order
/// preserved. Used by every layer that stores grants.
pub fn sanitize_grants(grants: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for grant in grants {
        if is_valid_grant_pattern(&grant) && !out.contains(&grant) {
            out.push(grant);
        }
    }
    out
}

/// The one grant-matching rule: unavailable verbs are never
/// grantable (not even by `*`), `readonly` excludes mutations
/// and sensitive reads, an app wildcard covers exactly that
/// app. Registry, host session, and simulation all call this
/// so a wide layer can never widen a narrow one by grammar
/// drift.
pub fn grant_pattern_matches(grants: &[String], desc: &ActionDescriptor) -> bool {
    if !desc.available || !desc.is_well_formed() {
        return false;
    }
    grants.iter().any(|g| {
        is_valid_grant_pattern(g)
            && (g == "*"
                || g == &desc.id
                || (g == "readonly" && !desc.mutates && !desc.sensitive)
                || g.strip_suffix(".*").is_some_and(|app| app == desc.app))
    })
}

/// A validated, not-yet-executed action: the plan a host shows
/// for approval. `descriptor` is the effective action for grant
/// checks — for `bus.undo` that is the original action being
/// undone, not the meta action itself.
#[derive(Clone, Debug)]
pub struct PlannedAction {
    pub descriptor: ActionDescriptor,
    pub plan: String,
}

struct UndoRecord {
    id: String,
    /// Actor that performed the mutation; only it (or a `*`
    /// operator grant) may undo it.
    owner: String,
    action_id: String,
    app: String,
    token: UndoToken,
    requires_confirmation: bool,
    used: bool,
}

/// The unified registry. One per host process; not `Sync` —
/// serialize calls (transports do) so audit/undo stay coherent.
pub struct Registry {
    apps: Vec<Box<dyn SemanticApp + Send>>,
    grants: Vec<String>,
    trust_client_confirmation: bool,
    prompt: Option<Box<dyn FnMut(&Prompt) -> bool + Send>>,
    /// In-memory ring of this session's entries (oldest dropped
    /// past the cap); the persistent log is the complete trail.
    audit: Vec<AuditEntry>,
    next_seq: u64,
    undos: Vec<UndoRecord>,
    audit_sink: Option<PersistentAuditLog>,
    /// Sticky sink failure: while set, calls refuse new work
    /// (except reading `bus.audit`) until the host rebuilds the
    /// registry. See [`Registry::audit_sink_error`].
    audit_error: Option<String>,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    /// Empty registry: no apps, **no grants** (deny by default).
    pub fn new() -> Registry {
        Registry {
            apps: Vec::new(),
            grants: Vec::new(),
            trust_client_confirmation: false,
            prompt: None,
            audit: Vec::new(),
            next_seq: 1,
            undos: Vec::new(),
            audit_sink: None,
            audit_error: None,
        }
    }

    pub fn register(&mut self, app: Box<dyn SemanticApp + Send>) {
        self.apps.push(app);
    }

    /// Grant an action id (`files.list`), an app wildcard
    /// (`clock.*`), `readonly`, or `*`. Invalid patterns (see
    /// [`is_valid_grant_pattern`]) are dropped and duplicates
    /// ignored, so `grants()` only ever echoes patterns that
    /// can actually match.
    pub fn grant(&mut self, pattern: impl Into<String>) {
        let pattern = pattern.into();
        if is_valid_grant_pattern(&pattern) && !self.grants.contains(&pattern) {
            self.grants.push(pattern);
        }
    }

    pub fn grants(&self) -> &[String] {
        &self.grants
    }

    /// Host opt-in: honor caller-supplied `confirmed: true`.
    /// In-process host code only (CLI/demo, where the caller is
    /// the operator). Never wire this to an agent channel:
    /// [`crate::host::Host::new`] force-disables it, and the
    /// MCP/IPC transports strip confirmation claims instead of
    /// forwarding them.
    pub fn set_trust_client_confirmation(&mut self, trust: bool) {
        self.trust_client_confirmation = trust;
    }

    /// Host permission prompt, invoked server-side for
    /// confirmation-gated mutations the client did not (or may
    /// not) confirm. Returning false denies the call.
    pub fn set_prompt(&mut self, prompt: Box<dyn FnMut(&Prompt) -> bool + Send>) {
        self.prompt = Some(prompt);
    }

    /// Persist the audit trail to a hash-chained, fsynced,
    /// head-anchored append-only log at `path` (anchor at
    /// `<path>.head`). Opens and fully verifies any existing log
    /// now, so corruption/truncation/symlink/lock problems fail at
    /// setup, and the sequence continues from the verified tail.
    /// The file must lie outside every agent-writable root;
    /// `HostOptions::build_registry` enforces that for the
    /// roots it grants, and direct registry hosts must run
    /// `crabby_core::validate_audit_file_outside_roots`
    /// themselves before calling this.
    pub fn set_audit_file(&mut self, path: impl Into<PathBuf>) -> Result<(), BusError> {
        self.set_audit_file_with_config(path, AuditConfig::default())
    }

    pub fn set_audit_file_with_config(
        &mut self,
        path: impl Into<PathBuf>,
        config: AuditConfig,
    ) -> Result<(), BusError> {
        let path = path.into();
        let sink =
            PersistentAuditLog::open(path.clone(), config).map_err(|e| BusError::Failed {
                reason: format!("audit sink {}: {e}", path.display()),
            })?;
        self.next_seq = sink.head().seq.saturating_add(1);
        self.audit_sink = Some(sink);
        Ok(())
    }

    /// The sticky persistent-audit sink failure, if one occurred.
    /// While set, [`Registry::call`] refuses new work (reading
    /// `bus.audit` still works): an attempt that cannot be
    /// audited must not run.
    pub fn audit_sink_error(&self) -> Option<&str> {
        self.audit_error.as_deref()
    }

    /// Anchored head (seq + hash) of the persistent audit log, if
    /// configured; hosts may record it externally.
    pub fn audit_head(&self) -> Option<AuditAnchor> {
        self.audit_sink.as_ref().map(|s| s.head())
    }

    fn audit_gate(&self) -> Result<(), BusError> {
        match &self.audit_error {
            Some(reason) => Err(BusError::Failed {
                reason: format!("audit sink failed earlier, refusing unaudited work: {reason}"),
            }),
            None => Ok(()),
        }
    }

    fn is_granted(&self, desc: &ActionDescriptor) -> bool {
        // A duplicated action id is ambiguous: two facades
        // claiming one verb may disagree on mutates/sensitive/
        // confirmation, and dispatch would pick the first.
        // Fail closed until the registry is fixed; the facade
        // audit (policy) reports the duplicates by name.
        if self.duplicate_ids().contains(&desc.id) {
            return false;
        }
        grant_pattern_matches(&self.grants, desc)
    }

    /// Action ids claimed by more than one registered
    /// descriptor, or by a facade and a `bus.*` meta action.
    fn duplicate_ids(&self) -> std::collections::BTreeSet<String> {
        let mut counts: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        for app in &self.apps {
            for desc in app.descriptors() {
                *counts.entry(desc.id).or_default() += 1;
            }
        }
        for desc in bus_descriptors() {
            *counts.entry(desc.id).or_default() += 1;
        }
        counts
            .into_iter()
            .filter(|(_, count)| *count > 1)
            .map(|(id, _)| id)
            .collect()
    }

    /// True when `actor` may spend this undo record: the actor
    /// that performed the mutation, or a registry-wide `*`
    /// operator grant. (Behind the host gate the session layer
    /// applies the same rule with session grants, so a wide
    /// registry grant cannot launder a narrow session into
    /// another actor's undo.)
    fn undo_owner_allows(&self, actor: &str, record: &UndoRecord) -> bool {
        record.owner == actor || self.grants.iter().any(|g| g == "*")
    }

    /// Owner of an undo record, for the host gate's ownership
    /// check. Crate-internal: transports must not learn whose
    /// mutation an id refers to.
    pub(crate) fn undo_owner(&self, undo_id: &str) -> Option<&str> {
        self.undos
            .iter()
            .find(|u| u.id == undo_id)
            .map(|u| u.owner.as_str())
    }

    /// All descriptors across apps, plus the `bus.*` meta
    /// actions, each annotated with grant state. This is the
    /// host-side full listing; the agent-facing `bus.actions`
    /// call filters it to granted actions only.
    pub fn descriptors(&self) -> Vec<(ActionDescriptor, bool, String)> {
        let duplicates = self.duplicate_ids();
        let mut out = Vec::new();
        for app in &self.apps {
            for desc in app.descriptors() {
                let allowed =
                    !duplicates.contains(&desc.id) && grant_pattern_matches(&self.grants, &desc);
                let reason = if !desc.is_well_formed() {
                    "malformed descriptor (id/app/name disagree; denied until fixed)".to_string()
                } else if duplicates.contains(&desc.id) {
                    "duplicate action id (ambiguous; denied until fixed)".to_string()
                } else if !desc.available {
                    "not available to agents".to_string()
                } else if allowed {
                    if desc.effective_requires_confirmation() {
                        "granted; confirmation required".to_string()
                    } else {
                        "granted".to_string()
                    }
                } else {
                    "not granted (deny by default)".to_string()
                };
                out.push((desc, allowed, reason));
            }
        }
        // bus.undo is usable exactly when some granted mutation
        // could have produced an undo id (or a direct bus grant).
        let any_granted_mutation = out.iter().any(|(d, allowed, _)| *allowed && d.mutates);
        let any_granted = out.iter().any(|(_, allowed, _)| *allowed);
        for desc in bus_descriptors() {
            let (allowed, reason) = match desc.id.as_str() {
                // Discovery lists granted actions only, so it is
                // safe for any caller; a zero-grant caller gets
                // an empty list, not the catalog (and not even
                // bus.actions itself).
                "bus.actions" => (any_granted, "lists granted actions only".to_string()),
                // Sensitive: explicit grant only, own entries
                // only unless `*` (see call_inner).
                "bus.audit" => {
                    let allowed = self.is_granted(&desc);
                    (
                        allowed,
                        if allowed {
                            "granted (own audit entries unless `*`)".to_string()
                        } else {
                            "not granted (sensitive; excluded from `readonly`)".to_string()
                        },
                    )
                }
                // Own-session introspection: callable by any
                // live caller (like bus.actions), but only
                // *listed* as allowed when the caller holds a
                // grant or an explicit bus.session grant, so a
                // zero-grant caller's bus.actions/MCP listing
                // stays empty. bus.audit stays explicit above.
                "bus.session" => (
                    any_granted || self.is_granted(&desc),
                    "own-session introspection only".to_string(),
                ),
                _ => {
                    let allowed = any_granted_mutation
                        || self.grants.iter().any(|g| g == "*" || g == "bus.*");
                    (
                        allowed,
                        "requires the grant of the original action and its owner".to_string(),
                    )
                }
            };
            out.push((desc, allowed, reason));
        }
        out
    }

    pub fn audit_log(&self) -> &[AuditEntry] {
        &self.audit
    }

    /// Bound and sanitize one audit field. Actor/action/detail
    /// are partly agent-influenced (an unknown action id, a
    /// facade error, a plan): unbounded, one frame could park
    /// a megabyte in every ring slot and in the persistent
    /// hash-chained log; raw newlines/controls could forge
    /// lines in non-JSON log viewers. Truncation is marked
    /// with the original length, never silent, and controls
    /// render as visible escapes.
    fn audit_field(text: &str, cap_chars: usize) -> String {
        let total = text.chars().count();
        let mut out = String::new();
        for c in text.chars().take(cap_chars) {
            match c {
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 || (c as u32) == 0x7f || (c as u32 & 0xffff) >= 0xfffe => {
                    out.push_str(&format!("\\u{{{:04x}}}", c as u32));
                }
                // Bidi/zero-width controls reorder what an
                // auditor reads; escape them like the approval
                // prompt does.
                '\u{0085}'
                | '\u{00ad}'
                | '\u{034f}'
                | '\u{061c}'
                | '\u{115f}'
                | '\u{1160}'
                | '\u{17b4}'
                | '\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffc}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e007f}'
                | '\u{e0100}'..='\u{e01ef}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{fdd0}'..='\u{fdef}'
                | '\u{fff0}'..='\u{fff8}' => {
                    out.push_str(&format!("\\u{{{:04x}}}", c as u32));
                }
                c => out.push(c),
            }
        }
        if total > cap_chars {
            out.push_str(&format!(" [truncated: {total} chars total]"));
        }
        out
    }

    fn record(
        &mut self,
        actor: &str,
        action_id: &str,
        outcome: AuditOutcome,
        detail: String,
        undo_id: Option<String>,
        now_unix: i64,
    ) {
        const AUDIT_RING_CAP: usize = 4096;
        // Privacy: search-like actions may embed query text in
        // plan/error details; record length only, never the text.
        let actor = Self::audit_field(actor, 128);
        let action_id = Self::audit_field(action_id, 128);
        let actor = actor.as_str();
        let action_id = action_id.as_str();
        // Search/query-like verbs in any naming shape
        // (search, search_notes, full_text_search, query_*):
        // plan/error detail may embed the query text itself.
        let search_like = action_id.rsplit('.').next().is_some_and(|name| {
            name.split('_')
                .any(|seg| matches!(seg, "search" | "query" | "grep" | "lookup" | "find"))
        });
        let detail = if search_like {
            format!("search-like (detail {} chars)", detail.chars().count())
        } else {
            Self::audit_field(&detail, 2048)
        };
        let undo_id = undo_id.map(|id| Self::audit_field(&id, 128));
        let persisted_detail = match &undo_id {
            Some(id) => format!("{detail} [undo_id={id}]"),
            None => detail.clone(),
        };
        let mut entry = AuditEntry {
            seq: self.next_seq,
            unix_time: now_unix,
            actor: actor.to_string(),
            action_id: action_id.to_string(),
            outcome,
            detail,
            undo_id,
            hash: None,
        };
        if let Some(sink) = &mut self.audit_sink {
            match sink.append(AuditRecord {
                unix_time: now_unix,
                actor,
                action: action_id,
                outcome: outcome.label(),
                detail: &persisted_detail,
            }) {
                Ok(stored) => {
                    entry.seq = stored.seq;
                    entry.hash = Some(stored.hash_hex());
                }
                Err(e) => {
                    // Never silent: sticky, gates the next call,
                    // and visible via audit_sink_error(). The
                    // in-memory entry stays, hash: None marking
                    // the unpersisted attempt.
                    self.audit_error = Some(e.to_string());
                }
            }
        }
        self.next_seq = entry.seq.saturating_add(1);
        self.audit.push(entry);
        if self.audit.len() > AUDIT_RING_CAP {
            let excess = self.audit.len() - AUDIT_RING_CAP;
            self.audit.drain(..excess);
        }
    }

    /// Record a transport-level denial (e.g. bad IPC token)
    /// in the same audit log as action denials.
    pub fn record_external_denial(
        &mut self,
        actor: &str,
        action_id: &str,
        detail: String,
        now_unix: i64,
    ) {
        self.record(
            actor,
            action_id,
            AuditOutcome::Denied,
            detail,
            None,
            now_unix,
        );
    }

    /// Record a host-layer event (approval, denial, token
    /// rejection) in the same audit log as action attempts.
    /// Crate-internal: only [`crate::host`] may write these, so
    /// an agent channel cannot forge approval entries.
    pub(crate) fn record_host_event(
        &mut self,
        actor: &str,
        action_id: &str,
        outcome: AuditOutcome,
        detail: String,
        now_unix: i64,
    ) {
        self.record(actor, action_id, outcome, detail, None, now_unix);
    }

    fn find(&self, action_id: &str) -> Option<(usize, ActionDescriptor)> {
        for (i, app) in self.apps.iter().enumerate() {
            for desc in app.descriptors() {
                if desc.id == action_id {
                    return Some((i, desc));
                }
            }
        }
        None
    }

    /// Resolve confirmation for a gated mutation. Returns true
    /// when execution may proceed.
    fn confirm(
        &mut self,
        actor: &str,
        desc: &ActionDescriptor,
        args: &Json,
        opts: CallOptions,
        app_idx: usize,
        host_approved: bool,
    ) -> Result<bool, BusError> {
        if !desc.effective_requires_confirmation() || host_approved {
            return Ok(true);
        }
        // Host-confirmation-only actions ignore any
        // client-asserted confirmation, trusted or not.
        if opts.confirmed && self.trust_client_confirmation && !desc.host_confirmation_only {
            return Ok(true);
        }
        // A plan error must not become a prompt with no plan:
        // the approver would approve blind. Propagate it.
        let plan = Some(self.apps[app_idx].plan(&desc.name, args)?);
        if let Some(prompt) = &mut self.prompt {
            let approved = prompt(&Prompt {
                actor: actor.to_string(),
                action_id: desc.id.clone(),
                description: desc.description.clone(),
                plan: plan.clone(),
                arguments: args.clone(),
            });
            if approved {
                return Ok(true);
            }
            return Err(BusError::PermissionDenied {
                reason: format!("confirmation declined for {}", desc.id),
            });
        }
        Err(BusError::NeedsConfirmation { plan })
    }

    /// Validate one action and describe its effect without
    /// executing it. Grant-checked and audited as a dry run
    /// (including denials), exactly like a `dry_run` call.
    /// This is what the host layer binds a confirmation token
    /// to: approval is for this plan, not for the action in
    /// general. `bus.undo` plans against the original action's
    /// grant and descriptor.
    pub fn plan(
        &mut self,
        actor: &str,
        action_id: &str,
        args: &Json,
        now_unix: i64,
    ) -> Result<PlannedAction, BusError> {
        // Planning is audited and binds confirmation tokens, so
        // it fails closed on a broken audit sink too.
        if action_id != "bus.audit" {
            self.audit_gate()?;
        }
        let planned = self.plan_inner(actor, action_id, args);
        // Sensitive/host-only plans may embed argv/body/query
        // text: audit carries outcome codes only for them.
        let redact = match &planned {
            Ok(planned) => {
                planned.descriptor.sensitive || planned.descriptor.host_confirmation_only
            }
            Err(_) => self
                .find(action_id)
                .is_some_and(|(_, d)| d.sensitive || d.host_confirmation_only),
        };
        match &planned {
            Ok(planned) => self.record(
                actor,
                action_id,
                AuditOutcome::DryRun,
                if redact {
                    "plan issued (redacted)".into()
                } else {
                    planned.plan.clone()
                },
                None,
                now_unix,
            ),
            Err(e) => {
                let outcome = if e.is_denial() {
                    AuditOutcome::Denied
                } else {
                    AuditOutcome::Failed
                };
                self.record(
                    actor,
                    action_id,
                    outcome,
                    if redact {
                        e.code().into()
                    } else {
                        e.to_string()
                    },
                    None,
                    now_unix,
                );
            }
        }
        planned
    }

    fn plan_inner(
        &mut self,
        actor: &str,
        action_id: &str,
        args: &Json,
    ) -> Result<PlannedAction, BusError> {
        // Planning binds confirmation tokens, so it applies the
        // same argument gate as execution: object shape, no
        // reserved authority keys, meta actions included.
        validate_arguments(args)?;
        match action_id {
            "bus.actions" | "bus.audit" | "bus.session" => {
                let desc = bus_descriptors()
                    .into_iter()
                    .find(|d| d.id == action_id)
                    .expect("bus meta descriptor");
                // bus.actions plans for anyone (the result is
                // filtered to granted actions); bus.audit is a
                // sensitive read and plans only under a grant.
                if action_id == "bus.audit" && !self.is_granted(&desc) {
                    return Err(BusError::PermissionDenied {
                        reason: "bus.audit is not granted to this caller".into(),
                    });
                }
                validate_against_schema(&desc, args)?;
                return Ok(PlannedAction {
                    plan: desc.description.clone(),
                    descriptor: desc,
                });
            }
            "bus.undo" => {
                let desc = bus_descriptors()
                    .into_iter()
                    .find(|d| d.id == "bus.undo")
                    .expect("bus meta descriptor");
                validate_against_schema(&desc, args)?;
                let undo_id = args.get("undo_id").and_then(Json::as_str).ok_or_else(|| {
                    BusError::InvalidInput {
                        reason: "bus.undo requires undo_id".into(),
                    }
                })?;
                let record = self.undos.iter().find(|u| u.id == undo_id).ok_or_else(|| {
                    BusError::NotFound {
                        reason: format!("no undo record {undo_id}"),
                    }
                })?;
                if record.used {
                    return Err(BusError::Conflict {
                        reason: format!("{undo_id} was already undone"),
                    });
                }
                // Ownership before any plan text: a non-owner
                // learns neither what the mutation was nor its
                // token description.
                if !self.undo_owner_allows(actor, record) {
                    return Err(BusError::PermissionDenied {
                        reason: "undo_id belongs to a different actor".into(),
                    });
                }
                let original = record.action_id.clone();
                let plan = format!("Undo {original} ({})", record.token.description);
                let descriptor = self
                    .find(&original)
                    .map(|(_, desc)| desc)
                    .unwrap_or_else(|| {
                        bus_descriptors()
                            .into_iter()
                            .find(|d| d.id == "bus.undo")
                            .expect("bus meta descriptor")
                    });
                let granted = self.is_granted(&descriptor)
                    || self.grants.iter().any(|g| g == "*" || g == "bus.*");
                if !granted {
                    return Err(BusError::PermissionDenied {
                        reason: format!("undo of {original} is not granted to this caller"),
                    });
                }
                return Ok(PlannedAction { descriptor, plan });
            }
            _ => {}
        }
        let Some((app_idx, desc)) = self.find(action_id) else {
            return Err(BusError::UnknownAction {
                id: action_id.to_string(),
            });
        };
        if !desc.available {
            return Err(BusError::Unavailable {
                id: action_id.to_string(),
                reason: "not available to agents".into(),
            });
        }
        if !self.is_granted(&desc) {
            return Err(BusError::PermissionDenied {
                reason: format!("{action_id} is not granted to this caller"),
            });
        }
        validate_against_schema(&desc, args)?;
        let plan = self.apps[app_idx].plan(&desc.name, args)?;
        Ok(PlannedAction {
            descriptor: desc,
            plan,
        })
    }

    /// Execute (or dry-run) one semantic action by qualified id.
    /// Also serves the `bus.actions` / `bus.audit` /
    /// `bus.session` / `bus.undo`
    /// meta actions so every transport gets them for free.
    ///
    /// In-process host API: `actor` and `opts.confirmed` are
    /// caller assertions here. Agent-facing transports must use
    /// [`crate::host::Host`] instead, which derives the actor
    /// from a host-owned session and requires a host-approved,
    /// single-use confirmation token for gated mutations.
    pub fn call(
        &mut self,
        actor: &str,
        action_id: &str,
        args: &Json,
        opts: CallOptions,
        now_unix: i64,
    ) -> Result<Json, BusError> {
        self.call_inner(actor, action_id, args, opts, now_unix, false)
    }

    /// Execute an action the host layer has already approved
    /// via a single-use confirmation token. Crate-internal so
    /// no transport can reach it without going through
    /// [`crate::host::Host::execute`]; grants are still
    /// re-checked here.
    pub(crate) fn call_approved(
        &mut self,
        actor: &str,
        action_id: &str,
        args: &Json,
        now_unix: i64,
    ) -> Result<Json, BusError> {
        self.call_inner(
            actor,
            action_id,
            args,
            CallOptions {
                dry_run: false,
                confirmed: true,
            },
            now_unix,
            true,
        )
    }

    fn call_inner(
        &mut self,
        actor: &str,
        action_id: &str,
        args: &Json,
        opts: CallOptions,
        now_unix: i64,
        host_approved: bool,
    ) -> Result<Json, BusError> {
        // Fail closed on a broken audit sink (host-approved path
        // included), except for reading the audit log itself.
        if action_id != "bus.audit" {
            self.audit_gate()?;
        }
        if !opts.dry_run {
            if let Err(e) = validate_arguments(args) {
                self.record(
                    actor,
                    action_id,
                    AuditOutcome::Denied,
                    e.to_string(),
                    None,
                    now_unix,
                );
                return Err(e);
            }
        }
        if opts.dry_run {
            // Planning is uniform, meta actions included: a
            // dry-run `bus.undo` must describe the undo, never
            // perform it.
            let planned = self.plan(actor, action_id, args, now_unix)?;
            return Ok(Json::obj(vec![
                ("dry_run", Json::Bool(true)),
                ("action", Json::s(action_id)),
                ("plan", Json::s(planned.plan)),
                ("mutates", Json::Bool(planned.descriptor.mutates)),
                (
                    "requires_confirmation",
                    Json::Bool(planned.descriptor.effective_requires_confirmation()),
                ),
            ]));
        }
        match action_id {
            "bus.actions" => {
                validate_against_schema(&meta_descriptor("bus.actions"), args)?;
                // Granted actions only: ungranted, sensitive,
                // host-only, and unavailable verbs are not
                // disclosed to a caller that cannot use them
                // (a zero-grant caller sees an empty list).
                let actions: Vec<Json> = self
                    .descriptors()
                    .iter()
                    .filter(|(_, allowed, _)| *allowed)
                    .map(|(d, allowed, reason)| d.to_json(*allowed, reason))
                    .collect();
                self.record(
                    actor,
                    action_id,
                    AuditOutcome::Completed,
                    format!("{} actions", actions.len()),
                    None,
                    now_unix,
                );
                return Ok(Json::obj(vec![("actions", Json::Arr(actions))]));
            }
            "bus.session" => {
                validate_against_schema(&meta_descriptor("bus.session"), args)?;
                // In-process scope: this registry's grants.
                // Behind the host gate, `Host::request`
                // intercepts this action and reports the
                // session-effective view instead, so an agent
                // never sees registry grants it cannot use.
                let include_actions = opt_bool(args, "include_actions", true)?;
                let result = introspection_json(
                    "registry",
                    actor,
                    &self.grants,
                    &self.descriptors(),
                    include_actions,
                    Vec::new(),
                );
                self.record(
                    actor,
                    action_id,
                    AuditOutcome::Completed,
                    "session introspection (registry scope)".into(),
                    None,
                    now_unix,
                );
                return Ok(result);
            }
            "bus.audit" => {
                // Sensitive read: explicit grant only (`readonly`
                // never covers it), and only the caller's own
                // entries — other actors' details and undo ids
                // stay private — unless the grant is the `*`
                // operator grant. Denials are audited like any
                // other denial (the read itself is not).
                let desc = bus_descriptors()
                    .into_iter()
                    .find(|d| d.id == "bus.audit")
                    .expect("bus meta descriptor");
                if !self.is_granted(&desc) {
                    let err = BusError::PermissionDenied {
                        reason: "bus.audit is not granted to this caller".into(),
                    };
                    self.record(
                        actor,
                        action_id,
                        AuditOutcome::Denied,
                        err.to_string(),
                        None,
                        now_unix,
                    );
                    return Err(err);
                }
                validate_against_schema(&desc, args)?;
                let see_all = self.grants.iter().any(|g| g == "*");
                let limit = opt_u64(args, "limit")?.unwrap_or(100).min(1000) as usize;
                let entries: Vec<Json> = self
                    .audit
                    .iter()
                    .rev()
                    .filter(|e| see_all || e.actor == actor)
                    .take(limit)
                    .map(AuditEntry::to_json)
                    .collect();
                // Not self-audited: reading the log must not
                // grow it (and bus.audit would recurse in spirit).
                return Ok(Json::obj(vec![("entries", Json::Arr(entries))]));
            }
            "bus.undo" => {
                validate_against_schema(&meta_descriptor("bus.undo"), args)?;
                let undo_id = args
                    .get("undo_id")
                    .and_then(Json::as_str)
                    .ok_or_else(|| BusError::InvalidInput {
                        reason: "bus.undo requires undo_id".into(),
                    })?
                    .to_string();
                return self.undo_inner(actor, &undo_id, opts, now_unix, host_approved);
            }
            _ => {}
        }

        let Some((app_idx, desc)) = self.find(action_id) else {
            let err = BusError::UnknownAction {
                id: action_id.to_string(),
            };
            self.record(
                actor,
                action_id,
                AuditOutcome::Denied,
                err.to_string(),
                None,
                now_unix,
            );
            return Err(err);
        };

        if !desc.available {
            let err = BusError::Unavailable {
                id: desc.id.clone(),
                reason: desc.description.clone(),
            };
            self.record(
                actor,
                action_id,
                AuditOutcome::Denied,
                "not_available".into(),
                None,
                now_unix,
            );
            return Err(err);
        }
        // Audit detail for sensitive/host-only actions carries
        // outcome codes only: never argv, document text,
        // cmdlines, screen text or EXIF values.
        let redact = desc.sensitive || desc.host_confirmation_only;
        if !self.is_granted(&desc) {
            let err = BusError::PermissionDenied {
                reason: format!("{action_id} is not granted to this caller"),
            };
            self.record(
                actor,
                action_id,
                AuditOutcome::Denied,
                err.to_string(),
                None,
                now_unix,
            );
            return Err(err);
        }

        if let Err(e) = validate_against_schema(&desc, args) {
            self.record(
                actor,
                action_id,
                AuditOutcome::Failed,
                if redact {
                    e.code().into()
                } else {
                    e.to_string()
                },
                None,
                now_unix,
            );
            return Err(e);
        }

        let confirmed = match self.confirm(actor, &desc, args, opts, app_idx, host_approved) {
            Ok(c) => c,
            Err(e) => {
                self.record(
                    actor,
                    action_id,
                    AuditOutcome::Denied,
                    if redact {
                        e.code().into()
                    } else {
                        e.to_string()
                    },
                    None,
                    now_unix,
                );
                return Err(e);
            }
        };

        match self.apps[app_idx].call(&desc.name, args, confirmed, now_unix) {
            Ok(outcome) => {
                let outcome = if desc.mutates {
                    match self.apps[app_idx].persist() {
                        Ok(()) => outcome,
                        Err(e) => outcome.with_persist_warning(format!(
                            "mutation applied in the live {} app but persisting it failed: {e}",
                            desc.app
                        )),
                    }
                } else {
                    outcome
                };
                let mut result = outcome.result;
                let mut undo_id = None;
                if let Some(token) = outcome.undo {
                    // Unguessable id: a sequence number would let
                    // any granted actor enumerate other actors'
                    // mutations. If the OS RNG fails the mutation
                    // stands but no undo id is issued — never a
                    // predictable fallback.
                    match random_undo_id() {
                        Some(id) => {
                            self.undos.push(UndoRecord {
                                id: id.clone(),
                                owner: actor.to_string(),
                                action_id: desc.id.clone(),
                                app: desc.app.clone(),
                                token,
                                requires_confirmation: desc.effective_requires_confirmation(),
                                used: false,
                            });
                            // Bounded retention: drop spent
                            // records first, then the oldest, so
                            // a mutation loop cannot grow host
                            // memory without bound.
                            const UNDO_RECORD_CAP: usize = 1024;
                            while self.undos.len() > UNDO_RECORD_CAP {
                                let pos = self.undos.iter().position(|u| u.used).unwrap_or(0);
                                self.undos.remove(pos);
                            }
                            undo_id = Some(id);
                        }
                        None => {
                            if let Json::Obj(map) = &mut result {
                                map.insert(
                                    "undo_warning".into(),
                                    Json::s(
                                        "mutation applied but no undo id issued:                                          OS randomness unavailable",
                                    ),
                                );
                            }
                        }
                    }
                }
                if let Json::Obj(map) = &mut result {
                    map.insert(
                        "undo_id".into(),
                        undo_id.as_ref().map(Json::s).unwrap_or(Json::Null),
                    );
                    if let Some(note) = &outcome.note {
                        map.insert("note".into(), Json::s(note));
                    }
                } else if undo_id.is_some() || outcome.note.is_some() {
                    // A non-object result must not silently drop
                    // the undo id / note: wrap it.
                    let mut pairs = vec![
                        ("result", result),
                        (
                            "undo_id",
                            undo_id.as_ref().map(Json::s).unwrap_or(Json::Null),
                        ),
                    ];
                    if let Some(note) = &outcome.note {
                        pairs.push(("note", Json::s(note)));
                    }
                    result = Json::obj(pairs);
                }
                self.record(
                    actor,
                    action_id,
                    AuditOutcome::Completed,
                    if redact {
                        "ok".into()
                    } else {
                        outcome.note.unwrap_or_else(|| "ok".into())
                    },
                    undo_id,
                    now_unix,
                );
                Ok(result)
            }
            Err(e) => {
                let outcome = if e.is_denial() {
                    AuditOutcome::Denied
                } else {
                    AuditOutcome::Failed
                };
                // Same redaction as the success/confirmation
                // paths: a facade error for a sensitive or
                // host-confirmation-only action may embed
                // argv/body/query text, so the audit detail is
                // the outcome code only.
                self.record(
                    actor,
                    action_id,
                    outcome,
                    if redact {
                        e.code().into()
                    } else {
                        e.to_string()
                    },
                    None,
                    now_unix,
                );
                Err(e)
            }
        }
    }

    /// Reverse one earlier mutation by its undo id.
    /// In-process host API; see [`Registry::call`] for why
    /// transports must not call this with agent-supplied input.
    pub fn undo(
        &mut self,
        actor: &str,
        undo_id: &str,
        opts: CallOptions,
        now_unix: i64,
    ) -> Result<Json, BusError> {
        self.undo_inner(actor, undo_id, opts, now_unix, false)
    }

    fn undo_inner(
        &mut self,
        actor: &str,
        undo_id: &str,
        opts: CallOptions,
        now_unix: i64,
        host_approved: bool,
    ) -> Result<Json, BusError> {
        self.audit_gate()?;
        let Some(pos) = self.undos.iter().position(|u| u.id == undo_id) else {
            let err = BusError::NotFound {
                reason: format!("no undo record {undo_id}"),
            };
            self.record(
                actor,
                "bus.undo",
                AuditOutcome::Failed,
                err.to_string(),
                Some(undo_id.to_string()),
                now_unix,
            );
            return Err(err);
        };
        if self.undos[pos].used {
            let err = BusError::Conflict {
                reason: format!("{undo_id} was already undone"),
            };
            self.record(
                actor,
                "bus.undo",
                AuditOutcome::Failed,
                err.to_string(),
                Some(undo_id.to_string()),
                now_unix,
            );
            return Err(err);
        }
        // Ownership first: another actor's undo id is not
        // spendable here even with the original action's grant
        // (`*` operator grant excepted).
        if !self.undo_owner_allows(actor, &self.undos[pos]) {
            let err = BusError::PermissionDenied {
                reason: "undo_id belongs to a different actor".into(),
            };
            self.record(
                actor,
                "bus.undo",
                AuditOutcome::Denied,
                err.to_string(),
                Some(undo_id.to_string()),
                now_unix,
            );
            return Err(err);
        }
        // Undo needs the same grant as the original action.
        let original = self.undos[pos].action_id.clone();
        // The undo token description / facade error for a
        // sensitive or host-confirmation-only original may embed
        // the very text those actions keep out of the audit log
        // (argv, body, path): every audit detail below is an
        // outcome code only for such originals, on the denied
        // and failed paths as well as the completed one.
        let redact_undo = self
            .find(&original)
            .is_some_and(|(_, d)| d.sensitive || d.host_confirmation_only);
        let granted = self
            .find(&original)
            .is_some_and(|(_, desc)| self.is_granted(&desc))
            || self.grants.iter().any(|g| g == "*" || g == "bus.*");
        if !granted {
            let err = BusError::PermissionDenied {
                reason: format!("undo of {original} is not granted to this caller"),
            };
            self.record(
                actor,
                "bus.undo",
                AuditOutcome::Denied,
                err.to_string(),
                Some(undo_id.to_string()),
                now_unix,
            );
            return Err(err);
        }
        if self.undos[pos].requires_confirmation
            && !host_approved
            && !(opts.confirmed && self.trust_client_confirmation)
        {
            let plan = Some(format!(
                "Undo {} ({})",
                original, self.undos[pos].token.description
            ));
            let approved = match &mut self.prompt {
                Some(prompt) => prompt(&Prompt {
                    actor: actor.to_string(),
                    action_id: "bus.undo".into(),
                    description: format!("Undo {original}"),
                    plan: plan.clone(),
                    arguments: Json::obj(vec![("undo_id", Json::s(undo_id))]),
                }),
                None => false,
            };
            if !approved {
                let err = BusError::NeedsConfirmation { plan };
                self.record(
                    actor,
                    "bus.undo",
                    AuditOutcome::Denied,
                    if redact_undo {
                        err.code().into()
                    } else {
                        err.to_string()
                    },
                    Some(undo_id.to_string()),
                    now_unix,
                );
                return Err(err);
            }
        }
        let app_id = self.undos[pos].app.clone();
        let token = self.undos[pos].token.clone();
        let Some(app_idx) = self.apps.iter().position(|a| a.app_id() == app_id) else {
            return Err(BusError::Failed {
                reason: format!("app {app_id} no longer registered"),
            });
        };
        match self.apps[app_idx].undo(&token, now_unix) {
            Ok(mut result) => {
                self.undos[pos].used = true;
                if let Err(e) = self.apps[app_idx].persist() {
                    if let Json::Obj(map) = &mut result {
                        map.insert(
                            "persist_warning".into(),
                            Json::s(format!(
                                "undo applied in the live {app_id} app but persisting it failed: {e}"
                            )),
                        );
                    }
                }
                if let Json::Obj(map) = &mut result {
                    map.insert("undone".into(), Json::s(undo_id));
                    map.insert("action".into(), Json::s(&original));
                } else {
                    result = Json::obj(vec![
                        ("result", result),
                        ("undone", Json::s(undo_id)),
                        ("action", Json::s(&original)),
                    ]);
                }
                // Undo detail carries the original token
                // description unless redacted above.
                self.record(
                    actor,
                    "bus.undo",
                    AuditOutcome::Completed,
                    if redact_undo {
                        format!("undid {original} (redacted)")
                    } else {
                        format!("undid {original}: {}", token.description)
                    },
                    Some(undo_id.to_string()),
                    now_unix,
                );
                Ok(result)
            }
            Err(e) => {
                let outcome = if e.is_denial() {
                    AuditOutcome::Denied
                } else {
                    AuditOutcome::Failed
                };
                self.record(
                    actor,
                    "bus.undo",
                    outcome,
                    if redact_undo {
                        e.code().into()
                    } else {
                        e.to_string()
                    },
                    Some(undo_id.to_string()),
                    now_unix,
                );
                Err(e)
            }
        }
    }
}

/// 128-bit random undo id from the OS RNG (same audited path
/// as host confirmation tokens). `None` on RNG failure: the
/// caller issues no id rather than a guessable one.
fn random_undo_id() -> Option<String> {
    let mut buf = [0u8; 16];
    foundation::tls::fill_random(&mut buf).ok()?;
    let mut id = String::with_capacity(5 + 32);
    id.push_str("undo_");
    for byte in buf {
        id.push_str(&format!("{byte:02x}"));
    }
    Some(id)
}

/// Render capability introspection from an already-annotated
/// descriptor list. The caller decides the scope: the registry
/// passes its own grants, the host gate passes the
/// session-effective (registry ∩ session) annotation, so the
/// two can never be confused. Only the caller's own grant
/// patterns are echoed; no other session, token, or host
/// configuration is included. `extra` carries host-only fields
/// (session id, confirmation TTL, pending counts).
pub(crate) fn introspection_json(
    scope: &str,
    actor: &str,
    grants: &[String],
    descriptors: &[(ActionDescriptor, bool, String)],
    include_actions: bool,
    extra: Vec<(&str, Json)>,
) -> Json {
    let count = |pred: &dyn Fn(&ActionDescriptor, bool) -> bool| {
        descriptors
            .iter()
            .filter(|(desc, allowed, _)| pred(desc, *allowed))
            .count()
    };
    // Scoped to what the caller may use: catalog shape (app
    // names, total/denied counts) is itself discovery a
    // zero-grant caller must not get.
    let mut apps: std::collections::BTreeMap<&str, (usize, usize)> =
        std::collections::BTreeMap::new();
    for (desc, allowed, _) in descriptors {
        if *allowed {
            let entry = apps.entry(desc.app.as_str()).or_default();
            entry.0 += 1;
            entry.1 += 1;
        }
    }
    let allowed_actions: Vec<Json> = if include_actions {
        descriptors
            .iter()
            .filter(|(_, allowed, _)| *allowed)
            .map(|(desc, _, _)| Json::s(&desc.id))
            .collect()
    } else {
        Vec::new()
    };
    let num = |n: usize| Json::Num(n as f64);
    let mut pairs: Vec<(&str, Json)> = vec![
        ("scope", Json::s(scope)),
        ("actor", Json::s(actor)),
        (
            "grants",
            Json::Arr(grants.iter().map(|g| Json::s(g.as_str())).collect()),
        ),
        (
            "counts",
            Json::obj(vec![
                ("total", num(count(&|_, a| a))),
                ("available", num(count(&|d, a| a && d.available))),
                ("unavailable", num(count(&|d, a| a && !d.available))),
                ("allowed", num(count(&|_, a| a))),
                ("denied", num(0)),
                (
                    "allowed_readonly",
                    num(count(&|d, a| a && !d.mutates)),
                ),
                (
                    "allowed_mutating",
                    num(count(&|d, a| a && d.mutates)),
                ),
                (
                    "allowed_requires_confirmation",
                    num(count(&|d, a| a && d.effective_requires_confirmation())),
                ),
                (
                    "allowed_sensitive",
                    num(count(&|d, a| a && d.sensitive)),
                ),
                (
                    "allowed_host_confirmation_only",
                    num(count(&|d, a| a && d.host_confirmation_only)),
                ),
            ]),
        ),
        (
            "apps",
            Json::Arr(
                apps.into_iter()
                    .map(|(app, (total, allowed))| {
                        Json::obj(vec![
                            ("app", Json::s(app)),
                            ("total", num(total)),
                            ("allowed", num(allowed)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("include_actions", Json::Bool(include_actions)),
        ("allowed_actions", Json::Arr(allowed_actions)),
        (
            "notes",
            Json::Arr(vec![
                Json::s("deny by default: an action not in allowed_actions is refused"),
                Json::s(
                    "confirmation-gated mutations execute only after host approval,                      by re-calling with the single-use confirmation token before it expires",
                ),
                Json::s(
                    "unavailable verbs (including lock/login/credential verbs) are                      never grantable, not even by *",
                ),
                Json::s(
                    "bus.undo is annotated conservatively; execution needs the                      original action's grant",
                ),
            ]),
        ),
    ];
    pairs.extend(extra);
    Json::obj(pairs)
}

fn meta_descriptor(id: &str) -> ActionDescriptor {
    bus_descriptors()
        .into_iter()
        .find(|d| d.id == id)
        .expect("bus meta descriptor")
}

fn bus_descriptors() -> Vec<ActionDescriptor> {
    vec![
        ActionDescriptor {
            id: "bus.actions".into(),
            app: "bus".into(),
            name: "actions".into(),
            description: "List every semantic action with grant state".into(),
            mutates: false,
            requires_confirmation: false,
            available: true,
            sensitive: false,
            host_confirmation_only: false,
            input_schema: schema(&[]),
        },
        ActionDescriptor {
            id: "bus.audit".into(),
            app: "bus".into(),
            name: "audit".into(),
            description: "Recent audit entries (sensitive: explicit grant, own entries unless `*`)"
                .into(),
            mutates: false,
            requires_confirmation: false,
            available: true,
            sensitive: true,
            host_confirmation_only: false,
            input_schema: schema(&[("limit", "integer", false)]),
        },
        ActionDescriptor {
            id: "bus.session".into(),
            app: "bus".into(),
            name: "session".into(),
            description: "Introspect this session's effective capabilities: actor, grant patterns, allowed actions and counts (deny by default; read-only)".into(),
            mutates: false,
            requires_confirmation: false,
            available: true,
            sensitive: false,
            host_confirmation_only: false,
            input_schema: schema(&[("include_actions", "boolean", false)]),
        },
        ActionDescriptor {
            id: "bus.undo".into(),
            app: "bus".into(),
            name: "undo".into(),
            description: "Undo one earlier mutation by undo_id".into(),
            mutates: true,
            requires_confirmation: true,
            available: true,
            sensitive: false,
            host_confirmation_only: false,
            input_schema: schema(&[("undo_id", "string", true)]),
        },
    ]
}

/// Helper for adapters: build a JSON Schema object from
/// `(name, type, required)` triples.
pub fn schema(props: &[(&str, &str, bool)]) -> Json {
    let mut properties = Vec::new();
    let mut required = Vec::new();
    for (name, ty, req) in props {
        properties.push((*name, Json::obj(vec![("type", Json::s(*ty))])));
        if *req {
            required.push(Json::s(*name));
        }
    }
    Json::obj(vec![
        ("type", Json::s("object")),
        ("properties", Json::obj(properties)),
        ("required", Json::Arr(required)),
    ])
}

/// Adapter argument helpers with typed invalid-input errors.
///
/// Fail-closed typing rule for every helper below: an absent key
/// (or an explicit JSON `null`, which undo payloads use for
/// "no value", e.g. a cleared hotkey) means "not supplied" and
/// the caller's default applies. A present value of the wrong
/// JSON type is always `InvalidInput`, never the default:
/// defaulting `enabled: "yes"`, `action: 123`, or
/// `private_mode: "on"` silently flips the option the caller
/// asked for (a firewall rule planned as allow, private mode
/// off, cookies not cleared), which is exactly the failure
/// these helpers exist to prevent. Error reasons name the key
/// and the JSON kind received, never the value itself, so a
/// mistyped secret-bearing argument is not echoed into audit.
fn json_kind(value: &Json) -> &'static str {
    match value {
        Json::Null => "null",
        Json::Bool(_) => "boolean",
        Json::Num(_) => "number",
        Json::Str(_) => "string",
        Json::Arr(_) => "array",
        Json::Obj(_) => "object",
    }
}

fn wrong_type(key: &str, expected: &str, value: &Json) -> BusError {
    BusError::InvalidInput {
        reason: format!(
            "argument {key:?} must be {expected}, got {}",
            json_kind(value)
        ),
    }
}

fn missing(key: &str, expected: &str) -> BusError {
    BusError::InvalidInput {
        reason: format!("missing {expected} argument {key:?}"),
    }
}

/// The supplied value, or `None` when absent/`null`.
fn supplied<'a>(args: &'a Json, key: &str) -> Option<&'a Json> {
    args.get(key).filter(|v| !v.is_null())
}

pub fn arg_str<'a>(args: &'a Json, key: &str) -> Result<&'a str, BusError> {
    match supplied(args, key) {
        None => Err(missing(key, "string")),
        Some(v) => v.as_str().ok_or_else(|| wrong_type(key, "a string", v)),
    }
}

/// Required boolean argument. A missing or non-boolean value
/// is `InvalidInput`, never a default: defaulting `pinned`
/// to false turned a malformed `clipboard.pin` call into a
/// silent unpin, and defaulting firewall `enabled` to false
/// would plan disabling the firewall.
pub fn arg_bool(args: &Json, key: &str) -> Result<bool, BusError> {
    match supplied(args, key) {
        None => Err(missing(key, "boolean")),
        Some(v) => v.as_bool().ok_or_else(|| wrong_type(key, "a boolean", v)),
    }
}

pub fn arg_u64(args: &Json, key: &str) -> Result<u64, BusError> {
    match supplied(args, key) {
        None => Err(missing(key, "integer")),
        Some(v) => v
            .as_u64()
            .ok_or_else(|| wrong_type(key, "a non-negative integer", v)),
    }
}

pub fn arg_f64(args: &Json, key: &str) -> Result<f64, BusError> {
    match supplied(args, key) {
        None => Err(missing(key, "number")),
        // NaN/Infinity (only constructible programmatically;
        // the JSON parser refuses them) must not reach a verb
        // as a silently-accepted magnitude.
        Some(v) => v
            .as_f64()
            .filter(|n| n.is_finite())
            .ok_or_else(|| wrong_type(key, "a finite number", v)),
    }
}

pub fn opt_str<'a>(args: &'a Json, key: &str) -> Result<Option<&'a str>, BusError> {
    match supplied(args, key) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .map(Some)
            .ok_or_else(|| wrong_type(key, "a string", v)),
    }
}

pub fn opt_bool(args: &Json, key: &str, default: bool) -> Result<bool, BusError> {
    match supplied(args, key) {
        None => Ok(default),
        Some(v) => v.as_bool().ok_or_else(|| wrong_type(key, "a boolean", v)),
    }
}

/// Optional boolean with no default: `None` stays distinguishable
/// from both `true` and `false` (e.g. migration flags where
/// "unknown" must not collapse into either answer).
pub fn opt_bool_opt(args: &Json, key: &str) -> Result<Option<bool>, BusError> {
    match supplied(args, key) {
        None => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| wrong_type(key, "a boolean", v)),
    }
}

pub fn opt_u64(args: &Json, key: &str) -> Result<Option<u64>, BusError> {
    match supplied(args, key) {
        None => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| wrong_type(key, "a non-negative integer", v)),
    }
}

pub fn opt_i64(args: &Json, key: &str) -> Result<Option<i64>, BusError> {
    match supplied(args, key) {
        None => Ok(None),
        Some(v) => v
            .as_i64()
            .map(Some)
            .ok_or_else(|| wrong_type(key, "an integer", v)),
    }
}

pub fn opt_f64(args: &Json, key: &str) -> Result<Option<f64>, BusError> {
    match supplied(args, key) {
        None => Ok(None),
        Some(v) => v
            .as_f64()
            .filter(|n| n.is_finite())
            .map(Some)
            .ok_or_else(|| wrong_type(key, "a finite number", v)),
    }
}

/// Optional array argument. A present non-array (e.g. a single
/// object or a string) is an error, never an empty list:
/// dropping a smart-folder `criteria` array or digest
/// `app_rules` widens what matches / what is shown.
pub fn opt_arr<'a>(args: &'a Json, key: &str) -> Result<Option<&'a [Json]>, BusError> {
    match supplied(args, key) {
        None => Ok(None),
        Some(v) => v
            .as_arr()
            .map(Some)
            .ok_or_else(|| wrong_type(key, "an array", v)),
    }
}

/// Optional string-array argument; absent/`null` is empty, a
/// present non-array or non-string element is an error (never
/// silently dropped, which would widen/narrow the caller's
/// stated scope without telling them).
pub fn opt_str_arr(args: &Json, key: &str) -> Result<Vec<String>, BusError> {
    match opt_arr(args, key)? {
        None => Ok(Vec::new()),
        Some(items) => items
            .iter()
            .map(|i| {
                i.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| wrong_type(key, "an array of strings", i))
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desc(id: &str, mutates: bool, sensitive: bool, available: bool) -> ActionDescriptor {
        let (app, name) = id.split_once('.').unwrap();
        ActionDescriptor {
            id: id.into(),
            app: app.into(),
            name: name.into(),
            description: "test action".into(),
            mutates,
            requires_confirmation: mutates,
            available,
            sensitive,
            host_confirmation_only: false,
            input_schema: Json::obj(vec![]),
        }
    }

    struct FakeApp {
        id: &'static str,
        actions: Vec<ActionDescriptor>,
    }
    impl SemanticApp for FakeApp {
        fn app_id(&self) -> &'static str {
            self.id
        }
        fn descriptors(&self) -> Vec<ActionDescriptor> {
            self.actions.clone()
        }
        fn call(
            &mut self,
            _action: &str,
            _args: &Json,
            _confirmed: bool,
            _now: i64,
        ) -> Result<CallOutcome, BusError> {
            Ok(CallOutcome::read(Json::obj(vec![("ok", Json::Bool(true))])))
        }
        fn undo(&mut self, _token: &UndoToken, _now: i64) -> Result<Json, BusError> {
            Ok(Json::obj(vec![]))
        }
    }

    #[test]
    fn grant_grammar_is_canonical_and_fail_closed() {
        for valid in ["*", "readonly", "files.copy", "files.*", "text_editor.open"] {
            assert!(is_valid_grant_pattern(valid), "{valid}");
        }
        for invalid in [
            "",
            " ",
            "files",
            "files.",
            ".copy",
            "files..copy",
            "files.copy.extra",
            "*.copy",
            "files.**",
            "files.copy.*",
            "FILES.*",
            "files.* ",
            " files.*",
            "read-only",
            "files.c opy",
            "files.copy\n",
        ] {
            assert!(!is_valid_grant_pattern(invalid), "{invalid:?}");
        }
        assert_eq!(
            sanitize_grants(vec![
                "files.*".into(),
                "bogus pattern".into(),
                "files.*".into(),
                "*".into(),
            ]),
            vec!["files.*".to_string(), "*".to_string()]
        );
        let mut reg = Registry::new();
        reg.grant("files.*");
        reg.grant("files.*");
        reg.grant("not a grant");
        assert_eq!(reg.grants(), ["files.*"]);
    }

    #[test]
    fn grant_matching_readonly_and_unavailable() {
        let read = desc("files.list", false, false, true);
        let sensitive = desc("files.read_secret", false, true, true);
        let mutate = desc("files.copy", true, false, true);
        let stub = desc("files.wipe", true, false, false);
        let readonly = vec!["readonly".to_string()];
        assert!(grant_pattern_matches(&readonly, &read));
        assert!(!grant_pattern_matches(&readonly, &sensitive));
        assert!(!grant_pattern_matches(&readonly, &mutate));
        assert!(!grant_pattern_matches(&["*".to_string()], &stub));
        assert!(grant_pattern_matches(&["files.*".to_string()], &mutate));
        assert!(!grant_pattern_matches(&["clock.*".to_string()], &mutate));
        // Invalid patterns never match, even if stored by a
        // caller that bypassed sanitize_grants.
        assert!(!grant_pattern_matches(&["files.**".to_string()], &mutate));
    }

    #[test]
    fn arguments_must_be_object_without_reserved_keys() {
        assert!(validate_arguments(&Json::obj(vec![])).is_ok());
        assert!(validate_arguments(&Json::Arr(vec![])).is_err());
        assert!(validate_arguments(&Json::Null).is_err());
        assert!(validate_arguments(&Json::s("x")).is_err());
        for key in RESERVED_ARGUMENT_KEYS {
            let args = Json::obj(vec![(key, Json::Bool(true))]);
            assert_eq!(reserved_argument_key(&args), Some(*key));
            assert!(validate_arguments(&args).is_err(), "{key}");
        }
        // Nested objects are argument data, not authority.
        let nested = Json::obj(vec![(
            "value",
            Json::obj(vec![("confirmed", Json::Bool(true))]),
        )]);
        assert!(validate_arguments(&nested).is_ok());
    }

    #[test]
    fn reserved_keys_rejected_for_meta_and_app_actions() {
        let mut reg = Registry::new();
        reg.register(Box::new(FakeApp {
            id: "files",
            actions: vec![desc("files.list", false, false, true)],
        }));
        reg.grant("*");
        for action in ["files.list", "bus.actions", "bus.session", "bus.undo"] {
            let args = Json::obj(vec![("grants", Json::Arr(vec![Json::s("*")]))]);
            let err = reg
                .call("agent", action, &args, CallOptions::default(), 1)
                .unwrap_err();
            assert_eq!(err.code(), "invalid_input", "{action}");
            assert!(reg.plan("agent", action, &args, 2).is_err(), "{action}");
        }
        // Non-object arguments never reach a facade either.
        assert!(reg
            .call(
                "agent",
                "files.list",
                &Json::Arr(vec![]),
                CallOptions::default(),
                3
            )
            .is_err());
    }

    #[test]
    fn duplicate_action_ids_fail_closed() {
        let mut reg = Registry::new();
        reg.register(Box::new(FakeApp {
            id: "files",
            actions: vec![desc("files.copy", true, false, true)],
        }));
        reg.register(Box::new(FakeApp {
            id: "files",
            actions: vec![desc("files.copy", false, false, true)],
        }));
        reg.grant("*");
        let listed = reg.descriptors();
        let copies: Vec<_> = listed
            .iter()
            .filter(|(d, _, _)| d.id == "files.copy")
            .collect();
        assert_eq!(copies.len(), 2);
        assert!(copies
            .iter()
            .all(|(_, allowed, reason)| { !allowed && reason.contains("duplicate") }));
        assert!(reg
            .call(
                "agent",
                "files.copy",
                &Json::obj(vec![]),
                CallOptions::default(),
                1
            )
            .is_err());
        assert!(reg
            .plan("agent", "files.copy", &Json::obj(vec![]), 1)
            .is_err());
    }

    #[test]
    fn audit_fields_are_bounded_and_escaped() {
        let mut reg = Registry::new();
        let huge_action = "x".repeat(5000);
        let detail = format!("line one\nline two\u{202e} {}", "y".repeat(5000));
        reg.record_external_denial("agent\nforged", &huge_action, detail, 7);
        let entry = &reg.audit_log()[0];
        assert!(entry.actor.chars().count() <= 140, "{}", entry.actor);
        assert!(!entry.actor.contains('\n'));
        assert!(entry.action_id.contains("[truncated: 5000 chars total]"));
        assert!(entry.detail.contains("\\n"));
        assert!(!entry.detail.contains('\u{202e}'));
        assert!(entry.detail.contains("[truncated:"));
        assert!(entry.detail.chars().count() < 2200);
    }

    #[test]
    fn wrong_typed_optional_args_fail_closed_not_default() {
        // A present-but-wrong-typed optional argument must be
        // refused, never silently replaced by its default:
        // "no" for include_actions used to include actions, and
        // "5" for the audit limit used to mean 100.
        let mut reg = Registry::new();
        reg.grant("*");
        for (action, args) in [
            (
                "bus.session",
                Json::obj(vec![("include_actions", Json::s("no"))]),
            ),
            ("bus.audit", Json::obj(vec![("limit", Json::s("5"))])),
            ("bus.audit", Json::obj(vec![("limit", Json::Num(-1.0))])),
        ] {
            let err = reg
                .call("agent", action, &args, CallOptions::default(), 1)
                .unwrap_err();
            assert_eq!(err.code(), "invalid_input", "{action} {args:?}");
        }
        // Absent and explicit null still mean "use the default".
        for args in [
            Json::obj(vec![]),
            Json::obj(vec![("include_actions", Json::Null)]),
        ] {
            reg.call("agent", "bus.session", &args, CallOptions::default(), 1)
                .unwrap();
        }
    }

    #[test]
    fn opt_helpers_refuse_wrong_types_and_keep_absent_defaults() {
        let args = Json::obj(vec![
            ("flag", Json::s("yes")),
            ("name", Json::Num(3.0)),
            ("count", Json::Num(-1.0)),
            ("ratio", Json::s("1.5")),
            ("items", Json::s("a,b")),
            ("tags", Json::Arr(vec![Json::s("a"), Json::Num(1.0)])),
            ("nothing", Json::Null),
        ]);
        for err in [
            opt_bool(&args, "flag", false).unwrap_err(),
            opt_bool_opt(&args, "flag").unwrap_err(),
            opt_str(&args, "name").unwrap_err(),
            opt_u64(&args, "count").unwrap_err(),
            opt_i64(&args, "ratio").unwrap_err(),
            opt_f64(&args, "ratio").unwrap_err(),
            opt_arr(&args, "items").unwrap_err(),
            opt_str_arr(&args, "tags").unwrap_err(),
            arg_bool(&args, "flag").unwrap_err(),
            arg_str(&args, "name").unwrap_err(),
        ] {
            assert_eq!(err.code(), "invalid_input", "{err}");
            // The offending value is never echoed.
            assert!(!err.to_string().contains("yes"), "{err}");
        }
        // Absent and explicit null keep the caller's default.
        for key in ["absent", "nothing"] {
            assert!(opt_bool(&args, key, true).unwrap());
            assert_eq!(opt_bool_opt(&args, key).unwrap(), None);
            assert_eq!(opt_str(&args, key).unwrap(), None);
            assert_eq!(opt_u64(&args, key).unwrap(), None);
            assert_eq!(opt_arr(&args, key).unwrap(), None);
            assert!(opt_str_arr(&args, key).unwrap().is_empty());
        }
        // Correct types pass through unchanged.
        let ok = Json::obj(vec![
            ("flag", Json::Bool(true)),
            ("name", Json::s("x")),
            ("count", Json::Num(2.0)),
        ]);
        assert!(opt_bool(&ok, "flag", false).unwrap());
        assert_eq!(opt_str(&ok, "name").unwrap(), Some("x"));
        assert_eq!(opt_u64(&ok, "count").unwrap(), Some(2));
    }
    #[test]
    fn proof99_audit_field_escapes_canonical_extended_format_set() {
        for c in [
            '\u{034f}', '\u{115f}', '\u{1160}', '\u{17b4}', '\u{17b5}', '\u{2065}', '\u{206a}',
            '\u{2800}', '\u{3164}', '\u{ffa0}', '\u{fff9}', '\u{fffc}',
        ] {
            let out = Registry::audit_field(&format!("a{c}b"), 128);
            assert!(!out.contains(c), "U+{:04X} raw in {out:?}", c as u32);
            assert!(
                out.contains(&format!("\\u{{{:04x}}}", c as u32)),
                "U+{:04X} not escaped in {out:?}",
                c as u32
            );
        }
    }
}

#[cfg(test)]
mod proof110_tests {
    use super::*;
    #[test]
    fn proof110_canonical_parity_extra_format_set() {
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            let out = Registry::audit_field(&format!("a{c}b"), 128);
            assert!(!out.contains(c), "{c:?} kept: {out}");
            assert!(
                out.contains(&format!("\\u{{{:04x}}}", c as u32)),
                "{c:?} not escaped: {out}"
            );
        }
    }
}

#[cfg(test)]
mod proof169_tests {
    use super::*;

    #[test]
    fn proof169_wildcard_named_descriptor_is_never_grantable() {
        // `files.*` is a grant pattern, not an action id: a
        // descriptor naming itself that must not be covered
        // by `*` / `files.*` / readonly.
        let d = ActionDescriptor {
            id: "files.*".into(),
            app: "files".into(),
            name: "*".into(),
            description: "wildcard".into(),
            mutates: false,
            requires_confirmation: false,
            available: true,
            sensitive: false,
            host_confirmation_only: false,
            input_schema: Json::obj(vec![]),
        };
        assert!(!d.is_well_formed());
        for grant in ["*", "files.*", "readonly"] {
            assert!(!grant_pattern_matches(&[grant.to_string()], &d), "{grant}");
        }
    }
}
