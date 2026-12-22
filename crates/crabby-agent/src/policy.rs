//! Policy simulation (dry-run *decision*, not dry-run plan)
//! and the registry facade audit.
//!
//! [`Registry::plan`] / `dry_run: true` already answer "what
//! would this granted call do?" — but they are grant-checked,
//! audited, call into the app facade to build a plan, and (for
//! a gated mutation) are the first half of issuing a real
//! confirmation token. That makes them the wrong tool for the
//! operator questions this module answers:
//!
//! - "If I launch with these grants, what could an agent do?"
//! - "Why was / would this be denied: registry grant, session
//!   grant, availability, confirmation, or token state?"
//! - "What changes if I add `readonly` / drop `files.*`?"
//!
//! Simulation is therefore **pure and side-effect-free by
//! construction**: it takes `&Registry` (never `&mut`), reads
//! only descriptor metadata and grant patterns, and never
//! calls an app facade, a prompt, or an approver, never
//! writes an audit entry, never issues or consumes a token,
//! and never touches the filesystem. The price of that purity
//! is honesty about scope: argument validation, granted-root
//! confinement, facade capability flags (e.g. `--allow-history`),
//! and app-level state are *not* evaluated here, because
//! evaluating them means running facade code. Every simulation
//! carries that caveat as an explicit `unknown` check instead
//! of silently implying a full dry-run.
//!
//! Simulation also never *grants* anything: a simulated
//! `Allow` is a prediction about the real gate, not a
//! capability. There is no token, session, or approval a
//! caller can extract from a [`Simulation`].

use std::collections::BTreeMap;

use crate::bus::{grant_pattern_matches, is_valid_grant_pattern, ActionDescriptor, Registry};
use crate::host::RESERVED_ARGUMENT_KEYS;
use crate::json::{is_display_forgery, sanitized_reflection, Json};

/// The predicted gate outcome for one action in one context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyDecision {
    /// Would run immediately (read / ungated, or an approved
    /// single-use token presented for exactly this plan).
    Allow,
    /// Would be refused. The checks say which layer refuses.
    Deny,
    /// Granted, but a host-approved single-use confirmation
    /// token for the exact plan is required before execution.
    Confirm,
}

impl PolicyDecision {
    pub fn label(self) -> &'static str {
        match self {
            PolicyDecision::Allow => "allow",
            PolicyDecision::Deny => "deny",
            PolicyDecision::Confirm => "confirm",
        }
    }
}

/// One evaluated layer of the gate, in evaluation order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Fail,
    /// Not a gate: context the operator should know (reserved
    /// keys stripped, client confirmation ignored, ...).
    Info,
    /// Deliberately not evaluated by pure simulation (facade
    /// argument/root/capability checks). Never a pass.
    Unknown,
}

impl CheckStatus {
    pub fn label(self) -> &'static str {
        match self {
            CheckStatus::Pass => "pass",
            CheckStatus::Fail => "fail",
            CheckStatus::Info => "info",
            CheckStatus::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug)]
pub struct PolicyCheck {
    pub name: &'static str,
    pub status: CheckStatus,
    pub detail: String,
}

impl PolicyCheck {
    fn new(name: &'static str, status: CheckStatus, detail: impl Into<String>) -> PolicyCheck {
        PolicyCheck {
            name,
            status,
            detail: detail.into(),
        }
    }
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("check", Json::s(self.name)),
            ("status", Json::s(self.status.label())),
            ("detail", Json::s(&self.detail)),
        ])
    }
}

/// Host approver behaviour assumed by the simulation. The real
/// approver is a host closure/GUI; simulation must not call it
/// (that would be a side effect and, for a GUI, a prompt), so
/// the operator states the assumption explicitly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ApproverAssumption {
    /// No approver / deferred: token stays pending for a later
    /// host approve/deny (the GUI host shape).
    #[default]
    Pending,
    /// Host pre-approval policy (`--preapprove-confirmations`).
    AutoApprove,
    /// Approver denies every gated mutation.
    AutoDeny,
}

impl ApproverAssumption {
    pub fn label(self) -> &'static str {
        match self {
            ApproverAssumption::Pending => "pending",
            ApproverAssumption::AutoApprove => "auto_approve",
            ApproverAssumption::AutoDeny => "auto_deny",
        }
    }
    pub fn parse(s: &str) -> Option<ApproverAssumption> {
        match s {
            "pending" | "defer" => Some(ApproverAssumption::Pending),
            "approve" | "auto-approve" | "auto_approve" => Some(ApproverAssumption::AutoApprove),
            "deny" | "auto-deny" | "auto_deny" => Some(ApproverAssumption::AutoDeny),
            _ => None,
        }
    }
}

/// State of a confirmation token the caller *would* present.
/// Simulation reasons about token misuse without holding,
/// issuing, or consuming any real token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum TokenAssumption {
    /// No token: a fresh request.
    #[default]
    None,
    /// Token issued, host has not decided.
    Pending,
    /// Token issued and host-approved for this exact plan,
    /// same session, unexpired, unconsumed.
    Approved,
    Denied,
    Expired,
    /// Already executed once (replay).
    Consumed,
    /// Token belongs to another session.
    WrongSession,
    /// Token bound to different action/arguments (substitution).
    PlanMismatch,
    /// Token string the host never issued.
    Unknown,
}

impl TokenAssumption {
    pub fn label(self) -> &'static str {
        match self {
            TokenAssumption::None => "none",
            TokenAssumption::Pending => "pending",
            TokenAssumption::Approved => "approved",
            TokenAssumption::Denied => "denied",
            TokenAssumption::Expired => "expired",
            TokenAssumption::Consumed => "consumed",
            TokenAssumption::WrongSession => "wrong_session",
            TokenAssumption::PlanMismatch => "plan_mismatch",
            TokenAssumption::Unknown => "unknown",
        }
    }
    pub fn parse(s: &str) -> Option<TokenAssumption> {
        match s {
            "none" => Some(TokenAssumption::None),
            "pending" => Some(TokenAssumption::Pending),
            "approved" => Some(TokenAssumption::Approved),
            "denied" => Some(TokenAssumption::Denied),
            "expired" => Some(TokenAssumption::Expired),
            "consumed" | "replayed" => Some(TokenAssumption::Consumed),
            "wrong-session" | "wrong_session" => Some(TokenAssumption::WrongSession),
            "plan-mismatch" | "plan_mismatch" => Some(TokenAssumption::PlanMismatch),
            "unknown" => Some(TokenAssumption::Unknown),
            _ => None,
        }
    }
}

/// Session state assumed by the simulation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum SessionAssumption {
    #[default]
    Active,
    Revoked,
    Unknown,
}

/// Everything simulation needs besides the action itself.
/// Grant lists are hypothetical: simulating with wider grants
/// than the live host has changes nothing live.
#[derive(Clone, Debug, Default)]
pub struct SimulationContext {
    /// Registry (host launch) grants. `None` = the registry's
    /// actual grants; `Some(..)` = a what-if replacement.
    pub registry_grants: Option<Vec<String>>,
    /// Session grants (intersected with registry grants).
    /// `None` = no session layer (in-process registry call);
    /// `Some(vec![])` = a session granted nothing.
    pub session_grants: Option<Vec<String>>,
    pub session: SessionAssumption,
    pub approver: ApproverAssumption,
    pub token: TokenAssumption,
    /// Caller asserts `confirmed: true` in arguments/options.
    /// Behind the host gate this is stripped and ignored; it is
    /// modelled so the simulation can say so explicitly.
    pub client_confirmed: bool,
    /// In-process registry trust in client confirmation
    /// (CLI/demo only; the host gate force-disables it).
    pub trust_client_confirmation: bool,
    /// For `bus.undo`: the original action being undone. Undo
    /// is gated on the original action's grant/confirmation,
    /// so without this the simulation fails closed.
    pub undo_original: Option<String>,
}

impl SimulationContext {
    /// A live host-gate session with the given session grants.
    pub fn session(grants: Vec<String>) -> SimulationContext {
        SimulationContext {
            session_grants: Some(grants),
            ..Default::default()
        }
    }
    /// What-if: hypothetical registry + session grants.
    pub fn what_if(registry_grants: Vec<String>, session_grants: Vec<String>) -> SimulationContext {
        SimulationContext {
            registry_grants: Some(registry_grants),
            session_grants: Some(session_grants),
            ..Default::default()
        }
    }
}

/// One simulation result: decision, one-line reason, and the
/// ordered check trace that produced it.
#[derive(Clone, Debug)]
pub struct Simulation {
    pub action_id: String,
    pub decision: PolicyDecision,
    pub reason: String,
    pub checks: Vec<PolicyCheck>,
    /// Descriptor facts the decision rested on, when known.
    pub mutates: Option<bool>,
    pub requires_confirmation: Option<bool>,
    pub sensitive: Option<bool>,
    pub host_confirmation_only: Option<bool>,
    pub available: Option<bool>,
}

impl Simulation {
    pub fn to_json(&self) -> Json {
        let opt_bool = |v: Option<bool>| v.map(Json::Bool).unwrap_or(Json::Null);
        Json::obj(vec![
            ("action", Json::s(&self.action_id)),
            ("decision", Json::s(self.decision.label())),
            ("reason", Json::s(&self.reason)),
            ("mutates", opt_bool(self.mutates)),
            (
                "requires_confirmation",
                opt_bool(self.requires_confirmation),
            ),
            ("sensitive", opt_bool(self.sensitive)),
            (
                "host_confirmation_only",
                opt_bool(self.host_confirmation_only),
            ),
            ("available", opt_bool(self.available)),
            (
                "checks",
                Json::Arr(self.checks.iter().map(PolicyCheck::to_json).collect()),
            ),
            (
                "side_effects",
                Json::s(
                    "none: no execution, no audit entry, no token issued or consumed, \
                     no approver or facade called",
                ),
            ),
        ])
    }
}

/// Same grant grammar as the registry/host, returning the
/// pattern that matched so the trace can name it. Unavailable
/// verbs are never grantable; `readonly` excludes mutations
/// and sensitive reads.
pub fn matching_grant<'a>(grants: &'a [String], desc: &ActionDescriptor) -> Option<&'a str> {
    // Delegates to the one bus grammar so simulation can
    // never predict a grant the real gate would not honor
    // (or miss one it would).
    grants
        .iter()
        .find(|g| grant_pattern_matches(std::slice::from_ref(g), desc))
        .map(String::as_str)
}

fn grant_miss_reason(grants: &[String], desc: &ActionDescriptor) -> String {
    if grants.is_empty() {
        return "no grants at all (deny by default)".into();
    }
    if grants.iter().any(|g| g == "readonly") && desc.sensitive && !desc.mutates {
        return "sensitive read: excluded from `readonly`, needs an explicit grant \
                plus the host capability flag"
            .into();
    }
    if grants.iter().any(|g| g == "readonly") && desc.mutates {
        return "mutating action: `readonly` never covers mutations".into();
    }
    // Bound reflected grants: a hostile grant list must not
    // flood the trace/audit with megabytes of patterns.
    let shown: Vec<String> = grants
        .iter()
        .take(8)
        .map(|g| sanitized_reflection(g, 48))
        .collect();
    let more = if grants.len() > 8 {
        format!(", ...[{} more]", grants.len() - 8)
    } else {
        String::new()
    };
    format!(
        "no grant pattern matches {} (grants: {}{more})",
        desc.id,
        shown.join(", ")
    )
}

/// Pure simulation over a descriptor snapshot. `desc` is `None`
/// for an unknown action id. `undo_desc` is the resolved
/// original-action descriptor for `bus.undo`. `arguments` is
/// inspected only for reserved authority keys (never values
/// are echoed back).
pub fn simulate_descriptor(
    action_id: &str,
    desc: Option<&ActionDescriptor>,
    undo_desc: Option<&ActionDescriptor>,
    arguments: &Json,
    registry_grants: &[String],
    ctx: &SimulationContext,
) -> Simulation {
    // Reflected only: bound/sanitize the id once so every
    // reason/trace below is forgery-free and bounded. Lookup
    // already happened in the caller with the exact id.
    let action_id_owned = sanitized_reflection(action_id, 160);
    let action_id = action_id_owned.as_str();
    let mut checks: Vec<PolicyCheck> = Vec::new();
    let finish = |decision: PolicyDecision, reason: String, checks: Vec<PolicyCheck>| {
        let (mutates, requires_confirmation, sensitive, host_only, available) = match desc {
            Some(d) => (
                Some(d.mutates),
                Some(d.effective_requires_confirmation()),
                Some(d.sensitive),
                Some(d.host_confirmation_only),
                Some(d.available),
            ),
            None => (None, None, None, None, None),
        };
        Simulation {
            action_id: sanitized_reflection(action_id, 160),
            decision,
            reason,
            checks,
            mutates,
            requires_confirmation,
            sensitive,
            host_confirmation_only: host_only,
            available,
        }
    };
    let facade_unknown = |checks: &mut Vec<PolicyCheck>| {
        checks.push(PolicyCheck::new(
            "facade_checks",
            CheckStatus::Unknown,
            "arguments, granted roots, facade capability flags and app state \
             are checked by the real request path, not by pure simulation",
        ));
    };

    // Reserved authority keys: stripped by the host gate,
    // rejected by a direct registry call. Either way they
    // never widen authority — say so in the trace.
    if let Json::Obj(map) = arguments {
        let reserved: Vec<&str> = RESERVED_ARGUMENT_KEYS
            .iter()
            .copied()
            .filter(|k| map.contains_key(*k))
            .collect();
        if !reserved.is_empty() {
            checks.push(PolicyCheck::new(
                "reserved_arguments",
                CheckStatus::Info,
                format!(
                    "authority keys {} are stripped by the host gate (rejected by a \
                     direct registry call); they cannot self-approve or widen grants",
                    reserved.join(", ")
                ),
            ));
        }
    }
    if ctx.client_confirmed {
        checks.push(PolicyCheck::new(
            "client_confirmation",
            CheckStatus::Info,
            if ctx.session_grants.is_some() {
                "caller-asserted confirmation is ignored behind the host gate; \
                 only a host-approved single-use token confirms"
            } else if ctx.trust_client_confirmation {
                "in-process registry trusts caller confirmation (CLI/demo only); \
                 host-confirmation-only actions still ignore it"
            } else {
                "caller confirmation is not trusted by this registry"
            },
        ));
    }

    // Invalid grant patterns never match (the real gate drops
    // them at grant time); name them so an operator typo is
    // visible instead of reading as a mysterious denial.
    let invalid: Vec<&str> = registry_grants
        .iter()
        .chain(ctx.session_grants.iter().flatten())
        .map(String::as_str)
        .filter(|g| !is_valid_grant_pattern(g))
        .take(8)
        .collect();
    if !invalid.is_empty() {
        checks.push(PolicyCheck::new(
            "grant_patterns",
            CheckStatus::Info,
            format!(
                "invalid grant pattern(s) {} never match anything; valid forms are                  `*`, `readonly`, an exact action id, or `app.*`",
                invalid
                    .iter()
                    .map(|g| sanitized_reflection(g, 48))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ));
    }

    // Session layer first, mirroring Host::request order.
    if ctx.session_grants.is_some() {
        match ctx.session {
            SessionAssumption::Active => checks.push(PolicyCheck::new(
                "session",
                CheckStatus::Pass,
                "host-owned session is live; actor and grants come from the host, \
                 never from agent input",
            )),
            SessionAssumption::Revoked => {
                checks.push(PolicyCheck::new(
                    "session",
                    CheckStatus::Fail,
                    "session revoked; its pending tokens were dropped",
                ));
                return finish(PolicyDecision::Deny, "session revoked".into(), checks);
            }
            SessionAssumption::Unknown => {
                checks.push(PolicyCheck::new(
                    "session",
                    CheckStatus::Fail,
                    "unknown session id; the transport holds the real one and the \
                     agent cannot name or switch it",
                ));
                return finish(PolicyDecision::Deny, "unknown session".into(), checks);
            }
        }
    }

    let Some(desc) = desc else {
        checks.push(PolicyCheck::new(
            "known_action",
            CheckStatus::Fail,
            format!("{action_id} is not in the registry; unknown actions are denied and audited"),
        ));
        return finish(
            PolicyDecision::Deny,
            format!("unknown action {action_id}"),
            checks,
        );
    };
    checks.push(PolicyCheck::new(
        "known_action",
        CheckStatus::Pass,
        format!(
            "{} ({})",
            sanitized_reflection(&desc.id, 160),
            sanitized_reflection(&desc.description, 160)
        ),
    ));

    if !desc.available {
        checks.push(PolicyCheck::new(
            "available",
            CheckStatus::Fail,
            "listed honest stub: never grantable, even by `*`",
        ));
        return finish(
            PolicyDecision::Deny,
            format!("{} is not available to agents", desc.id),
            checks,
        );
    }
    checks.push(PolicyCheck::new(
        "available",
        CheckStatus::Pass,
        "action is offered to agents (subject to grants)",
    ));

    // bus.undo is gated on the original action, not itself.
    let effective: &ActionDescriptor = if action_id == "bus.undo" {
        match undo_desc {
            Some(original) if !original.available || !original.is_well_formed() => {
                // An unavailable / malformed original can
                // never be undone through the gate; predicting
                // Allow from its grants alone is false-ready.
                checks.push(PolicyCheck::new(
                    "undo_target",
                    CheckStatus::Fail,
                    "original action is unavailable or malformed; undo fails closed",
                ));
                return finish(
                    PolicyDecision::Deny,
                    "undo target unavailable; failing closed".into(),
                    checks,
                );
            }
            Some(original) => {
                checks.push(PolicyCheck::new(
                    "undo_target",
                    CheckStatus::Info,
                    format!(
                        "undo is gated on the original action {} (mutates={}, \
                         requires_confirmation={})",
                        original.id,
                        original.mutates,
                        original.effective_requires_confirmation()
                    ),
                ));
                original
            }
            None => {
                checks.push(PolicyCheck::new(
                    "undo_target",
                    CheckStatus::Unknown,
                    "original action unknown to the simulation; the real gate \
                     looks the undo record up and fails closed, so simulation \
                     denies rather than guessing",
                ));
                return finish(
                    PolicyDecision::Deny,
                    "undo target unknown; failing closed".into(),
                    checks,
                );
            }
        }
    } else {
        desc
    };

    if action_id == "bus.actions" {
        // Filtered discovery: any caller may list the actions
        // it is granted (zero grants, empty list). Ungranted,
        // sensitive, host-only, and unavailable verbs are not
        // disclosed, so no grant is needed to ask.
        checks.push(PolicyCheck::new(
            "meta_read",
            CheckStatus::Info,
            "bus.actions lists granted actions only; a zero-grant caller \
             sees an empty list, never the full catalog",
        ));
        facade_unknown(&mut checks);
        return finish(
            PolicyDecision::Allow,
            "bus.actions is filtered discovery of granted actions".into(),
            checks,
        );
    }
    if action_id == "bus.session" {
        // Own-session introspection: echoes only the caller's
        // grants and allowed actions; no grant needed, and it
        // cannot widen grants or read another session.
        checks.push(PolicyCheck::new(
            "meta_read",
            CheckStatus::Info,
            "bus.session introspects only the caller's own session; \
             bus.audit still needs an explicit grant",
        ));
        facade_unknown(&mut checks);
        return finish(
            PolicyDecision::Allow,
            "bus.session is own-session introspection".into(),
            checks,
        );
    }
    if action_id == "bus.audit" {
        // Sensitive read: falls through to the grant checks
        // below (`readonly` never covers it), and the real
        // gate returns only the caller's own entries unless
        // both grant layers are `*`.
        checks.push(PolicyCheck::new(
            "meta_read",
            CheckStatus::Info,
            "bus.audit is a sensitive read: explicit grant required, \
             own audit entries only unless both layers grant `*`",
        ));
    }

    // Registry grants, then session grants: intersection.
    match matching_grant(registry_grants, effective) {
        Some(pattern) => checks.push(PolicyCheck::new(
            "registry_grant",
            CheckStatus::Pass,
            format!("registry grant `{pattern}` covers {}", effective.id),
        )),
        None => {
            // bus.undo also accepts an explicit bus.* / * grant.
            let bus_grant =
                action_id == "bus.undo" && registry_grants.iter().any(|g| g == "*" || g == "bus.*");
            if bus_grant {
                checks.push(PolicyCheck::new(
                    "registry_grant",
                    CheckStatus::Pass,
                    "registry grant covers bus.undo directly",
                ));
            } else {
                checks.push(PolicyCheck::new(
                    "registry_grant",
                    CheckStatus::Fail,
                    grant_miss_reason(registry_grants, effective),
                ));
                return finish(
                    PolicyDecision::Deny,
                    format!(
                        "{} is not granted by the host (deny by default)",
                        effective.id
                    ),
                    checks,
                );
            }
        }
    }
    if let Some(session_grants) = &ctx.session_grants {
        match matching_grant(session_grants, effective) {
            Some(pattern) => checks.push(PolicyCheck::new(
                "session_grant",
                CheckStatus::Pass,
                format!("session grant `{pattern}` covers {}", effective.id),
            )),
            None => {
                let bus_grant = action_id == "bus.undo"
                    && session_grants.iter().any(|g| g == "*" || g == "bus.*");
                if bus_grant {
                    checks.push(PolicyCheck::new(
                        "session_grant",
                        CheckStatus::Pass,
                        "session grant covers bus.undo directly",
                    ));
                } else {
                    checks.push(PolicyCheck::new(
                        "session_grant",
                        CheckStatus::Fail,
                        grant_miss_reason(session_grants, effective),
                    ));
                    return finish(
                        PolicyDecision::Deny,
                        format!(
                            "{} is not granted to this session (deny by default)",
                            effective.id
                        ),
                        checks,
                    );
                }
            }
        }
    }

    if effective.sensitive {
        checks.push(PolicyCheck::new(
            "sensitive",
            CheckStatus::Info,
            "sensitive read: excluded from `readonly`, audit detail is \
             outcome codes only, and the facade capability flag must also \
             be enabled by the host",
        ));
    }
    if effective.host_confirmation_only {
        checks.push(PolicyCheck::new(
            "host_confirmation_only",
            CheckStatus::Info,
            "destructive/high-risk: confirmation must come from the host; \
             client-asserted confirmation never approves it",
        ));
    }

    if !effective.effective_requires_confirmation() {
        checks.push(PolicyCheck::new(
            "confirmation",
            CheckStatus::Pass,
            "no confirmation required; granted calls run immediately",
        ));
        facade_unknown(&mut checks);
        return finish(
            PolicyDecision::Allow,
            format!("{} is granted and needs no confirmation", effective.id),
            checks,
        );
    }

    // Confirmation-gated from here.
    match ctx.token {
        TokenAssumption::Approved => {
            checks.push(PolicyCheck::new(
                "confirmation_token",
                CheckStatus::Pass,
                "host-approved single-use token for this exact plan, same \
                 session, unexpired: execution consumes it before running \
                 the stored action/arguments",
            ));
            facade_unknown(&mut checks);
            return finish(
                PolicyDecision::Allow,
                "approved confirmation token presented; executes exactly once".into(),
                checks,
            );
        }
        TokenAssumption::Pending => {
            checks.push(PolicyCheck::new(
                "confirmation_token",
                CheckStatus::Fail,
                "token issued but not yet host-approved; presenting it now is \
                 rejected without consuming it",
            ));
            facade_unknown(&mut checks);
            return finish(
                PolicyDecision::Confirm,
                "waiting for host approval of the exact plan".into(),
                checks,
            );
        }
        TokenAssumption::Denied => {
            checks.push(PolicyCheck::new(
                "confirmation_token",
                CheckStatus::Fail,
                "host denied this confirmation; the token can never execute",
            ));
            return finish(
                PolicyDecision::Deny,
                "host denied confirmation".into(),
                checks,
            );
        }
        TokenAssumption::Expired => {
            checks.push(PolicyCheck::new(
                "confirmation_token",
                CheckStatus::Fail,
                "token expired; request a new plan and a new approval",
            ));
            return finish(
                PolicyDecision::Deny,
                "confirmation token expired".into(),
                checks,
            );
        }
        TokenAssumption::Consumed => {
            checks.push(PolicyCheck::new(
                "confirmation_token",
                CheckStatus::Fail,
                "token already consumed (replay); execution consumes before \
                 running, so even a failed execution cannot be replayed",
            ));
            return finish(
                PolicyDecision::Deny,
                "confirmation token already used".into(),
                checks,
            );
        }
        TokenAssumption::WrongSession => {
            checks.push(PolicyCheck::new(
                "confirmation_token",
                CheckStatus::Fail,
                "token belongs to a different session; rejected without \
                 consuming it",
            ));
            return finish(
                PolicyDecision::Deny,
                "confirmation token belongs to a different session".into(),
                checks,
            );
        }
        TokenAssumption::PlanMismatch => {
            checks.push(PolicyCheck::new(
                "confirmation_token",
                CheckStatus::Fail,
                "token is bound to a different action/arguments (plan hash \
                 mismatch); approval is for the exact plan, not the action \
                 in general",
            ));
            return finish(
                PolicyDecision::Deny,
                "confirmation token bound to a different plan".into(),
                checks,
            );
        }
        TokenAssumption::Unknown => {
            checks.push(PolicyCheck::new(
                "confirmation_token",
                CheckStatus::Fail,
                "token was never issued by this host (only its hash would be \
                 stored); guessing a token authorizes nothing",
            ));
            return finish(
                PolicyDecision::Deny,
                "unknown confirmation token".into(),
                checks,
            );
        }
        TokenAssumption::None => {}
    }

    // No token yet: in-process trusted confirmation is the only
    // non-host path, and never for host-confirmation-only verbs.
    if ctx.session_grants.is_none()
        && ctx.client_confirmed
        && ctx.trust_client_confirmation
        && !effective.host_confirmation_only
    {
        checks.push(PolicyCheck::new(
            "confirmation",
            CheckStatus::Pass,
            "in-process caller confirmation is trusted by this registry \
             (CLI/demo shape; unreachable from agent transports)",
        ));
        facade_unknown(&mut checks);
        return finish(
            PolicyDecision::Allow,
            "granted; in-process trusted confirmation".into(),
            checks,
        );
    }

    match ctx.approver {
        ApproverAssumption::AutoApprove => {
            checks.push(PolicyCheck::new(
                "confirmation",
                CheckStatus::Info,
                "host pre-approval policy would approve the planned mutation; \
                 the agent must still re-present the single-use token to \
                 execute exactly once",
            ));
            facade_unknown(&mut checks);
            finish(
                PolicyDecision::Confirm,
                "confirmation required; host pre-approval would approve the exact plan".into(),
                checks,
            )
        }
        ApproverAssumption::AutoDeny => {
            checks.push(PolicyCheck::new(
                "confirmation",
                CheckStatus::Fail,
                "host approver would deny this gated mutation; the issued \
                 token is dead on arrival",
            ));
            finish(
                PolicyDecision::Deny,
                "host approver would deny confirmation".into(),
                checks,
            )
        }
        ApproverAssumption::Pending => {
            checks.push(PolicyCheck::new(
                "confirmation",
                CheckStatus::Info,
                "confirmation-gated mutation: the host plans it, issues a \
                 single-use plan-bound token, and a human/host decision \
                 approves or denies before anything executes",
            ));
            facade_unknown(&mut checks);
            finish(
                PolicyDecision::Confirm,
                "host confirmation required for the exact plan".into(),
                checks,
            )
        }
    }
}

impl Registry {
    /// Simulate one action against this registry's descriptors.
    /// Pure: `&self`, no facade/prompt/approver call, no audit
    /// entry, no token, no filesystem access. See module docs
    /// for what is deliberately not evaluated.
    pub fn simulate(
        &self,
        action_id: &str,
        arguments: &Json,
        ctx: &SimulationContext,
    ) -> Simulation {
        let descriptors = self.descriptors();
        self.simulate_with(&descriptors, action_id, arguments, ctx)
    }

    fn simulate_with(
        &self,
        descriptors: &[(ActionDescriptor, bool, String)],
        action_id: &str,
        arguments: &Json,
        ctx: &SimulationContext,
    ) -> Simulation {
        let desc = descriptors
            .iter()
            .find(|(d, _, _)| d.id == action_id)
            .map(|(d, _, _)| d);
        // A duplicated id is denied by the real gate as
        // ambiguous; simulation must predict that denial, not
        // whichever descriptor happens to be first.
        if descriptors
            .iter()
            .filter(|(d, _, _)| d.id == action_id)
            .count()
            > 1
        {
            let mut sim = simulate_descriptor(
                action_id,
                desc,
                None,
                arguments,
                &[],
                &SimulationContext::default(),
            );
            sim.decision = PolicyDecision::Deny;
            sim.reason = format!(
                "{} is registered more than once (ambiguous; denied until fixed)",
                sanitized_reflection(action_id, 160)
            );
            sim.checks.push(PolicyCheck::new(
                "duplicate_action",
                CheckStatus::Fail,
                "duplicate action id: the registry fails closed rather than                  dispatching to whichever facade registered first",
            ));
            return sim;
        }
        let undo_desc = ctx.undo_original.as_deref().and_then(|original| {
            // A duplicated original is ambiguous like a
            // duplicated action: no descriptor, fail closed.
            let mut matches = descriptors.iter().filter(|(d, _, _)| d.id == original);
            match (matches.next(), matches.next()) {
                (Some((d, _, _)), None) => Some(d),
                _ => None,
            }
        });
        let registry_grants: &[String] = match &ctx.registry_grants {
            Some(grants) => grants,
            None => self.grants(),
        };
        simulate_descriptor(action_id, desc, undo_desc, arguments, registry_grants, ctx)
    }

    /// Simulate every registered action under one context:
    /// the "what could an agent with these grants do?" table.
    /// Pure, like [`Registry::simulate`].
    pub fn simulate_all(&self, ctx: &SimulationContext) -> Vec<Simulation> {
        // One descriptor snapshot for the whole table:
        // rebuilding every app's descriptors per action made
        // this quadratic in catalog size.
        let descriptors = self.descriptors();
        descriptors
            .iter()
            .map(|(desc, _, _)| {
                let per_action = ctx.clone();
                self.simulate_with(&descriptors, &desc.id, &Json::obj(vec![]), &per_action)
            })
            .collect()
    }

    /// Audit the facade surface itself: coverage per app and
    /// the descriptor-level gaps an operator should see before
    /// granting anything. Pure metadata inspection.
    pub fn facade_audit(&self) -> FacadeAudit {
        let descriptors: Vec<ActionDescriptor> =
            self.descriptors().into_iter().map(|(d, _, _)| d).collect();
        facade_audit_of(&descriptors)
    }
}

/// Descriptor-level audit of the whole registry surface.
#[derive(Clone, Debug, Default)]
pub struct FacadeAudit {
    pub total: usize,
    pub available: usize,
    pub unavailable: Vec<String>,
    pub mutating: usize,
    pub confirmation_gated: usize,
    pub sensitive: Vec<String>,
    pub host_confirmation_only: Vec<String>,
    /// Mutating + available + no confirmation: the rows an
    /// operator granting `app.*`/`*` should eyeball first.
    /// Not automatically a bug (undoable, low-risk writes),
    /// but never invisible.
    pub mutating_without_confirmation: Vec<String>,
    /// Sensitive actions that are also mutating. Coherent
    /// when the mutation is the sensitive act itself
    /// (requesting a screenshot, loading a system log):
    /// sensitive still excludes them from `readonly` and
    /// redacts their audit detail. Listed so the operator
    /// sees them, not as an automatic defect.
    pub sensitive_mutating: Vec<String>,
    /// Host-confirmation-only without requires_confirmation
    /// (incoherent descriptor: the host-only flag would never
    /// be consulted).
    pub host_only_without_confirmation: Vec<String>,
    pub duplicate_ids: Vec<String>,
    /// Ids that are not `app.name` in the grant grammar, or
    /// whose prefix disagrees with the descriptor's app: such
    /// a verb can never be granted exactly, and an `app.*`
    /// grant would cover it under a different name than its
    /// id suggests.
    pub malformed_ids: Vec<String>,
    pub empty_descriptions: Vec<String>,
    /// (app, total, available, mutating, gated) sorted by app.
    pub per_app: Vec<(String, usize, usize, usize, usize)>,
}

impl FacadeAudit {
    pub fn to_json(&self) -> Json {
        let strings = |v: &[String]| Json::Arr(v.iter().map(Json::s).collect());
        Json::obj(vec![
            ("total_actions", Json::Num(self.total as f64)),
            ("available", Json::Num(self.available as f64)),
            ("unavailable", strings(&self.unavailable)),
            ("mutating", Json::Num(self.mutating as f64)),
            (
                "confirmation_gated",
                Json::Num(self.confirmation_gated as f64),
            ),
            ("sensitive", strings(&self.sensitive)),
            (
                "host_confirmation_only",
                strings(&self.host_confirmation_only),
            ),
            (
                "mutating_without_confirmation",
                strings(&self.mutating_without_confirmation),
            ),
            ("sensitive_mutating", strings(&self.sensitive_mutating)),
            (
                "host_only_without_confirmation",
                strings(&self.host_only_without_confirmation),
            ),
            ("duplicate_ids", strings(&self.duplicate_ids)),
            ("malformed_ids", strings(&self.malformed_ids)),
            ("empty_descriptions", strings(&self.empty_descriptions)),
            (
                "per_app",
                Json::Arr(
                    self.per_app
                        .iter()
                        .map(|(app, total, available, mutating, gated)| {
                            Json::obj(vec![
                                ("app", Json::s(app)),
                                ("total", Json::Num(*total as f64)),
                                ("available", Json::Num(*available as f64)),
                                ("mutating", Json::Num(*mutating as f64)),
                                ("confirmation_gated", Json::Num(*gated as f64)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }
}

/// Pure facade audit over a descriptor snapshot (also usable
/// by the GUI over a captured descriptor list).
pub fn facade_audit_of(descriptors: &[ActionDescriptor]) -> FacadeAudit {
    let mut audit = FacadeAudit {
        total: descriptors.len(),
        ..Default::default()
    };
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    let mut per_app: BTreeMap<String, (usize, usize, usize, usize)> = BTreeMap::new();
    for desc in descriptors {
        *seen.entry(desc.id.as_str()).or_default() += 1;
        let app = per_app.entry(desc.app.clone()).or_default();
        app.0 += 1;
        if desc.available {
            audit.available += 1;
            app.1 += 1;
        } else {
            audit.unavailable.push(desc.id.clone());
        }
        if desc.mutates {
            audit.mutating += 1;
            app.2 += 1;
            if desc.available && !desc.effective_requires_confirmation() {
                audit.mutating_without_confirmation.push(desc.id.clone());
            }
        }
        if desc.effective_requires_confirmation() {
            audit.confirmation_gated += 1;
            app.3 += 1;
        }
        if desc.sensitive {
            audit.sensitive.push(desc.id.clone());
            if desc.mutates {
                audit.sensitive_mutating.push(desc.id.clone());
            }
        }
        if desc.host_confirmation_only {
            audit.host_confirmation_only.push(desc.id.clone());
            if !desc.requires_confirmation {
                audit.host_only_without_confirmation.push(desc.id.clone());
            }
        }
        if desc
            .description
            .chars()
            .all(|c| c.is_whitespace() || is_display_forgery(c))
        {
            audit.empty_descriptions.push(desc.id.clone());
        }
        if !desc.is_well_formed() {
            audit.malformed_ids.push(desc.id.clone());
        }
    }
    audit.duplicate_ids = seen
        .into_iter()
        .filter(|(_, count)| *count > 1)
        .map(|(id, _)| id.to_string())
        .collect();
    audit.per_app = per_app
        .into_iter()
        .map(|(app, (t, a, m, g))| (app, t, a, m, g))
        .collect();
    audit
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::{CallOutcome, SemanticApp, UndoToken};

    fn desc(id: &str, app: &str, name: &str) -> ActionDescriptor {
        ActionDescriptor {
            id: id.into(),
            app: app.into(),
            name: name.into(),
            description: "test".into(),
            mutates: false,
            requires_confirmation: false,
            available: true,
            sensitive: false,
            host_confirmation_only: false,
            input_schema: Json::obj(vec![]),
        }
    }

    struct FakeApp(Vec<ActionDescriptor>);
    impl SemanticApp for FakeApp {
        fn app_id(&self) -> &'static str {
            "files"
        }
        fn descriptors(&self) -> Vec<ActionDescriptor> {
            self.0.clone()
        }
        fn call(
            &mut self,
            _action: &str,
            _args: &Json,
            _confirmed: bool,
            _now: i64,
        ) -> Result<CallOutcome, crate::bus::BusError> {
            Ok(CallOutcome::read(Json::obj(vec![])))
        }
        fn undo(&mut self, _token: &UndoToken, _now: i64) -> Result<Json, crate::bus::BusError> {
            Ok(Json::obj(vec![]))
        }
    }

    #[test]
    fn proof69_reflected_grants_and_action_id_are_sanitized_bounded() {
        let d = desc("files.list", "files", "list");
        let grants = vec!["files.\u{202e}list".to_string(), "x".repeat(500)];
        let reason = grant_miss_reason(&grants, &d);
        assert!(!reason.contains('\u{202e}'), "{reason}");
        assert!(reason.chars().count() < 220, "{reason}");
        let sim = simulate_descriptor(
            &"a".repeat(500),
            None,
            None,
            &Json::obj(vec![]),
            &[],
            &SimulationContext::default(),
        );
        assert!(
            sim.action_id.chars().count() <= 160,
            "{}",
            sim.action_id.len()
        );
        assert!(!sim.reason.contains(&"a".repeat(200)));
    }

    #[test]
    fn simulation_names_invalid_grant_patterns() {
        let mut reg = Registry::new();
        reg.register(Box::new(FakeApp(vec![desc("files.list", "files", "list")])));
        let ctx = SimulationContext::what_if(vec!["files.**".into()], vec!["files.list".into()]);
        let sim = reg.simulate("files.list", &Json::obj(vec![]), &ctx);
        assert_eq!(sim.decision, PolicyDecision::Deny);
        assert!(sim
            .checks
            .iter()
            .any(|c| c.name == "grant_patterns" && c.detail.contains("files.**")));
    }

    #[test]
    fn simulation_denies_duplicate_action_ids() {
        let mut reg = Registry::new();
        reg.register(Box::new(FakeApp(vec![desc("files.list", "files", "list")])));
        reg.register(Box::new(FakeApp(vec![desc("files.list", "files", "list")])));
        reg.grant("*");
        let ctx = SimulationContext::session(vec!["*".into()]);
        let sim = reg.simulate("files.list", &Json::obj(vec![]), &ctx);
        assert_eq!(sim.decision, PolicyDecision::Deny);
        assert!(sim.reason.contains("more than once"), "{}", sim.reason);
    }

    #[test]
    fn facade_audit_flags_malformed_ids() {
        let audit = facade_audit_of(&[
            desc("files.list", "files", "list"),
            desc("files.copy", "clock", "copy"),
            desc("Not An Id", "files", "x"),
            desc("files.deep.name", "files", "deep"),
        ]);
        assert_eq!(audit.malformed_ids.len(), 3, "{:?}", audit.malformed_ids);
        assert!(!audit.malformed_ids.contains(&"files.list".to_string()));
    }
}

#[cfg(test)]
mod proof169_tests {
    use super::*;

    fn desc(id: &str, app: &str, name: &str) -> ActionDescriptor {
        ActionDescriptor {
            id: id.into(),
            app: app.into(),
            name: name.into(),
            description: "test".into(),
            mutates: false,
            requires_confirmation: false,
            available: true,
            sensitive: false,
            host_confirmation_only: false,
            input_schema: Json::obj(vec![]),
        }
    }

    #[test]
    fn proof169_invalid_grants_reflected_sanitized_bounded() {
        let d = desc("files.list", "files", "list");
        let grants = vec![format!("files.\u{202e}{}", "x".repeat(500))];
        let sim = simulate_descriptor(
            "files.list",
            Some(&d),
            None,
            &Json::obj(vec![]),
            &grants,
            &SimulationContext::default(),
        );
        for check in &sim.checks {
            assert!(!check.detail.contains('\u{202e}'), "{}", check.detail);
            assert!(check.detail.chars().count() < 300, "{}", check.detail);
        }
    }

    #[test]
    fn proof169_facade_audit_wildcard_effective_confirmation_format_description() {
        let mut host_only = desc("files.wipe", "files", "wipe");
        host_only.mutates = true;
        host_only.host_confirmation_only = true;
        host_only.requires_confirmation = false;
        let mut format_desc = desc("files.list", "files", "list");
        format_desc.description = "\u{200b}".into();
        let audit = facade_audit_of(&[desc("files.*", "files", "*"), host_only, format_desc]);
        assert!(
            audit.malformed_ids.contains(&"files.*".to_string()),
            "{audit:?}"
        );
        // Host-confirmation-only is effectively gated even when
        // the raw flag was left false.
        assert_eq!(audit.confirmation_gated, 1, "{audit:?}");
        assert!(
            !audit
                .mutating_without_confirmation
                .contains(&"files.wipe".to_string()),
            "{audit:?}"
        );
        assert!(
            audit.empty_descriptions.contains(&"files.list".to_string()),
            "{audit:?}"
        );
    }

    #[test]
    fn proof169_undo_of_unavailable_original_denies() {
        let undo = desc("bus.undo", "bus", "undo");
        let mut original = desc("files.copy", "files", "copy");
        original.mutates = true;
        original.available = false;
        let sim = simulate_descriptor(
            "bus.undo",
            Some(&undo),
            Some(&original),
            &Json::obj(vec![]),
            &["*".to_string()],
            &SimulationContext::session(vec!["*".into()]),
        );
        assert_eq!(sim.decision, PolicyDecision::Deny, "{sim:?}");
    }
}
