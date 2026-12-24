//! Read-only agent facades for the authentication surfaces
//! (`crabby-auth` / `crabby-login` / `crabby-lock`), the last
//! suite apps with no registry presence.
//!
//! Hard rule, inherited from those crates' own agent facades:
//! **there is no unlock, sign-in, or credential action.** The
//! only available verbs are privacy-filtered status reads and
//! catalog/policy reads. Every control verb the underlying
//! catalogs name (`unlock`, `sign_in`, `submit_credential`,
//! `switch_user`, `power_action`, `change_policy`,
//! `read_notifications`, `verify_credential`) is registered
//! `available: false` so agents see the boundary explicitly;
//! the bus never grants unavailable verbs, so no grant — not
//! `*`, not a host confirmation token — can reach them, and a
//! direct dispatch refuses `not_available` without executing
//! anything. There are no mutations here, hence no undo.
//!
//! Status is host-injected, never fabricated. This crate takes
//! no dependency on the auth/login/lock crates (and they must
//! not depend on the bus), so the host process that owns the
//! greeter/lock state implements [`AuthStatusProvider`] over
//! its real controllers and registers it with
//! [`register_auth_status`]. The default suite registration
//! wires [`UnavailableAuthStatusProvider`]: `*.status` then
//! returns `not_available` honestly instead of inventing a
//! locked/unlocked state or a sample user. Provider errors are
//! never passed through (they could carry paths or account
//! detail); the refusal reason is fixed text.
//!
//! Privacy/scope rules enforced here, defense in depth behind
//! the bus gate:
//! - `*.status`, `login/lock.accessibility_tree` and
//!   `login/lock.diagnostics` (Remy #457 lane verbs) are
//!   sensitive reads: excluded from the
//!   `readonly` grant, audit-redacted, needs an explicit grant
//!   (`auth.status`, `auth.*`, or `*`) like terminal output or
//!   document bodies. Catalog/policy reads are non-sensitive.
//! - Snapshots carry counts and flags only: no usernames,
//!   display names, uids, home paths, session ids, SSIDs,
//!   notification content, or credential material of any kind
//!   (not even entry length). Free-form provider strings are
//!   allowlist-validated (network/session-kind enums, locale
//!   codes, a short backend label with no path separators or
//!   control characters); an out-of-range snapshot fails closed
//!   with a field name only, never the offending value.
//! - Arguments are strict: every verb here takes none. Any
//!   argument key — authority keys (`actor`, `confirmed`, …,
//!   already rejected by the bus), credential keys
//!   (`password`, `pin`, …), path/scope keys, anything — is
//!   `invalid_input`, and the value is never echoed or audited.

use std::sync::{Arc, Mutex, MutexGuard};

use crate::bus::{
    schema, ActionDescriptor, BusError, CallOutcome, Registry, SemanticApp, UndoToken,
};
use crate::json::{is_display_forgery, Json};

// ------------------------------------------------------------ snapshots

/// Coarse state of the OS authentication backend behind the
/// greeter/lock surfaces. `Demo` must stay labelled as such
/// wherever it surfaces; it verifies nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthBackendState {
    /// No OS authentication backend wired; fail closed.
    Unavailable,
    /// Demo/preview authenticator; verifies nothing.
    Demo,
    /// A real OS stack (PAM/greetd, Winlogon, loginwindow).
    OsBackend,
}

impl AuthBackendState {
    pub fn label(self) -> &'static str {
        match self {
            AuthBackendState::Unavailable => "unavailable",
            AuthBackendState::Demo => "demo",
            AuthBackendState::OsBackend => "os_backend",
        }
    }
}

/// Credential kinds the surface accepts. Kinds only — never a
/// credential, its length, or its masked form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthCredentialKind {
    Pin,
    Password,
}

impl AuthCredentialKind {
    pub fn label(self) -> &'static str {
        match self {
            AuthCredentialKind::Pin => "pin",
            AuthCredentialKind::Password => "password",
        }
    }
}

/// Lockout/backoff policy shape (mirrors `crabby-auth`'s
/// `LockoutPolicy` without depending on that crate).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockoutPolicySnapshot {
    pub free_attempts: u32,
    pub base_secs: i64,
    pub max_secs: i64,
}

/// `auth.status` payload: backend state, accepted credential
/// kinds, and lockout policy. No account data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthStatus {
    pub backend_state: AuthBackendState,
    /// Short human label, e.g. "PAM (greetd)". Validated:
    /// <= 64 chars, no control characters, no path separators.
    pub backend_label: Option<String>,
    pub credential_kinds: Vec<AuthCredentialKind>,
    pub lockout_policy: Option<LockoutPolicySnapshot>,
    /// True while the surface is a preview that does not
    /// authenticate anyone; kept explicit so no consumer can
    /// mistake the status for a real auth state.
    pub preview_only: bool,
}

/// Desktop-session kind of the greeter selection (kind only,
/// never the session id/name/exec).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginSessionKind {
    Wayland,
    X11,
    Sample,
    Other,
}

impl LoginSessionKind {
    pub fn label(self) -> &'static str {
        match self {
            LoginSessionKind::Wayland => "wayland",
            LoginSessionKind::X11 => "x11",
            LoginSessionKind::Sample => "sample",
            LoginSessionKind::Other => "other",
        }
    }
}

/// `login.status` payload: privacy-filtered greeter state —
/// counts, selection kind, locale/keyboard codes, lockout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginStatus {
    pub awaiting_sign_in: bool,
    pub user_count: usize,
    pub session_count: usize,
    pub selected_session_kind: Option<LoginSessionKind>,
    /// Locale code such as `en-US` (validated charset/length).
    pub locale_code: Option<String>,
    /// Keyboard code such as `us` (validated charset/length).
    pub keyboard_code: Option<String>,
    pub lockout_remaining_secs: i64,
    pub failed_attempts: u32,
    pub accessibility_active: u32,
    pub power_confirmation_pending: bool,
    pub preview_only: bool,
}

/// Network kind on the lock screen (kind only, never SSID).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockNetworkKind {
    Wifi,
    Ethernet,
    Offline,
    AirplaneMode,
    Unknown,
}

impl LockNetworkKind {
    pub fn label(self) -> &'static str {
        match self {
            LockNetworkKind::Wifi => "wifi",
            LockNetworkKind::Ethernet => "ethernet",
            LockNetworkKind::Offline => "offline",
            LockNetworkKind::AirplaneMode => "airplane",
            LockNetworkKind::Unknown => "unknown",
        }
    }
}

/// `lock.status` payload: privacy-filtered locked state —
/// counts and flags only, no notification/media content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockStatus {
    pub locked: bool,
    pub notification_count: usize,
    pub media_playing: bool,
    pub battery_percent: Option<u8>,
    pub battery_charging: bool,
    pub network: LockNetworkKind,
    pub vpn_active: bool,
    pub lockout_remaining_secs: i64,
    pub failed_attempts: u32,
    pub auto_lock_idle_minutes: Option<u32>,
    pub lock_on_suspend: bool,
    pub preview_only: bool,
}

/// One accessibility/focus-order node from the greeter or lock
/// surface (mirrors the lane `AccessNode` without depending on
/// those crates). Provider contract, enforced by validation
/// below: ids are indexes/stable names (never usernames),
/// labels/values/details carry no credential material (not
/// even entry length), no notification/media content, no SSID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthAccessNode {
    pub id: String,
    pub role: String,
    pub label: String,
    pub value: String,
    pub detail: String,
    pub enabled: bool,
    pub focusable: bool,
}

/// One validation diagnostic from the greeter or lock surface:
/// stable code, severity label (`info`/`warning`/`error`), and
/// a bounded message with no account ids, SSIDs or content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthDiagnostic {
    pub severity: String,
    pub code: String,
    pub message: String,
}

// ------------------------------------------------------------ provider

/// Host seam for live auth/login/lock status. The process
/// owning the greeter/lock controllers implements this over
/// its real state; every method defaults to unavailable so a
/// host can wire one surface without inventing the others.
/// `Err` detail is discarded by the facade (fixed refusal
/// text), so providers may return descriptive errors safely.
pub trait AuthStatusProvider {
    fn auth_status(&mut self, _now_unix: i64) -> Result<AuthStatus, String> {
        Err("no auth status provider wired".into())
    }
    fn login_status(&mut self, _now_unix: i64) -> Result<LoginStatus, String> {
        Err("no login status provider wired".into())
    }
    fn lock_status(&mut self, _now_unix: i64) -> Result<LockStatus, String> {
        Err("no lock status provider wired".into())
    }
    fn login_accessibility_tree(&mut self, _now_unix: i64) -> Result<Vec<AuthAccessNode>, String> {
        Err("no login accessibility provider wired".into())
    }
    fn login_diagnostics(&mut self, _now_unix: i64) -> Result<Vec<AuthDiagnostic>, String> {
        Err("no login diagnostics provider wired".into())
    }
    fn lock_accessibility_tree(&mut self, _now_unix: i64) -> Result<Vec<AuthAccessNode>, String> {
        Err("no lock accessibility provider wired".into())
    }
    fn lock_diagnostics(&mut self, _now_unix: i64) -> Result<Vec<AuthDiagnostic>, String> {
        Err("no lock diagnostics provider wired".into())
    }
}

/// Default provider: nothing wired, every status honestly
/// `not_available`. This is what the default suite registry
/// uses; it never fabricates a locked/unlocked state.
pub struct UnavailableAuthStatusProvider;

impl AuthStatusProvider for UnavailableAuthStatusProvider {}

/// Shared provider handle: one host provider backs all three
/// surface adapters. `Arc<Mutex<..>>` because registry apps
/// are `Send` (the host may move them between threads).
pub type SharedAuthStatusProvider = Arc<Mutex<dyn AuthStatusProvider + Send + 'static>>;

pub fn unavailable_provider() -> SharedAuthStatusProvider {
    Arc::new(Mutex::new(UnavailableAuthStatusProvider))
}

fn lock_provider<'a>(
    provider: &'a SharedAuthStatusProvider,
) -> MutexGuard<'a, dyn AuthStatusProvider + Send + 'static> {
    provider.lock().unwrap_or_else(|e| e.into_inner())
}

/// Register `auth`, `login`, and `lock` adapters over one
/// host provider. Grants are not added: deny-by-default until
/// the host grants, and `*.status` additionally needs an
/// explicit (non-`readonly`) grant because it is sensitive.
pub fn register_auth_status(registry: &mut Registry, provider: SharedAuthStatusProvider) {
    registry.register(Box::new(AuthApp {
        provider: Arc::clone(&provider),
    }));
    registry.register(Box::new(LoginApp {
        provider: Arc::clone(&provider),
    }));
    registry.register(Box::new(LockApp { provider }));
}

/// Register the three adapters with no provider wired:
/// catalog/policy reads work, `*.status` is `not_available`.
pub fn register_auth_status_unavailable(registry: &mut Registry) {
    register_auth_status(registry, unavailable_provider());
}

// ------------------------------------------------------------ verb table

#[derive(Clone, Copy, PartialEq, Eq)]
enum Surface {
    Auth,
    Login,
    Lock,
}

impl Surface {
    fn app_id(self) -> &'static str {
        match self {
            Surface::Auth => "auth",
            Surface::Login => "login",
            Surface::Lock => "lock",
        }
    }
}

struct Verb {
    name: &'static str,
    description: &'static str,
    mutates: bool,
    available: bool,
    sensitive: bool,
}

const fn read(name: &'static str, description: &'static str, sensitive: bool) -> Verb {
    Verb {
        name,
        description,
        mutates: false,
        available: true,
        sensitive,
    }
}

/// Control verbs that are never offered to agents: listed so
/// the boundary is explicit, `available: false` so the bus
/// never grants them (confirmation tokens included).
const fn never(name: &'static str, description: &'static str) -> Verb {
    Verb {
        name,
        description,
        mutates: true,
        available: false,
        sensitive: false,
    }
}

const AUTH_VERBS: &[Verb] = &[
            read(
                "status",
                "Authentication backend state, accepted credential kinds and lockout policy (sensitive: explicit grant, excluded from readonly; counts/flags only, no account data; not_available until the host wires a status provider)",
                true,
            ),
            read(
                "policy",
                "Agent policy for the authentication surfaces: credential submission, unlock and sign-in are never available to agents",
                false,
            ),
            read(
                "actions",
                "Auth action catalog with availability and reasons",
                false,
            ),
            never(
                "verify_credential",
                "Verify a credential (never available to agents: requires the person at the keyboard and the OS authentication stack)",
            ),
            never(
                "submit_credential",
                "Submit a PIN or password (never available to agents)",
            ),
];
const LOGIN_VERBS: &[Verb] = &[
            read(
                "status",
                "Privacy-filtered greeter status: user/session counts, selected session kind, locale/keyboard codes, lockout (sensitive: explicit grant, excluded from readonly; no usernames or session ids; not_available until the host wires a status provider)",
                true,
            ),
            read(
                "accessibility_tree",
                "Greeter accessibility/focus-order tree: node ids (indexes, never usernames), roles, labels, enabled/focusable (sensitive: explicit grant, excluded from readonly; no credential material; not_available until the host wires a provider)",
                true,
            ),
            read(
                "diagnostics",
                "Greeter validation diagnostics: stable codes and severities, no account ids or content (sensitive: explicit grant, excluded from readonly; not_available until the host wires a provider)",
                true,
            ),
            read(
                "actions",
                "Login action catalog with availability and reasons",
                false,
            ),
            never(
                "sign_in",
                "Sign a user in (never available to agents: requires the person at the keyboard and the OS authentication stack)",
            ),
            never(
                "submit_credential",
                "Submit a password or PIN (never available to agents)",
            ),
            never(
                "switch_user",
                "Change the selected user (never available to agents)",
            ),
            never(
                "power_action",
                "Sleep, restart or shut down from the greeter (never available to agents)",
            ),
];
const LOCK_VERBS: &[Verb] = &[
            read(
                "status",
                "Privacy-filtered lock status: locked flag, notification count, media/battery/network flags, lockout and auto-lock policy (sensitive: explicit grant, excluded from readonly; no notification content or SSID; not_available until the host wires a status provider)",
                true,
            ),
            read(
                "accessibility_tree",
                "Lock-screen accessibility/focus-order tree: node ids, roles, labels, enabled/focusable; notification count only, no content or SSID (sensitive: explicit grant, excluded from readonly; no credential material; not_available until the host wires a provider)",
                true,
            ),
            read(
                "diagnostics",
                "Lock-screen validation diagnostics: stable codes and severities, no account ids, SSIDs or content (sensitive: explicit grant, excluded from readonly; not_available until the host wires a provider)",
                true,
            ),
            read(
                "actions",
                "Lock action catalog with availability and reasons",
                false,
            ),
            never(
                "unlock",
                "Unlock the session (never available to agents: requires the person at the keyboard and the OS authentication stack)",
            ),
            never(
                "submit_credential",
                "Submit a PIN or password (never available to agents)",
            ),
            never(
                "switch_user",
                "Switch the selected user (never available to agents)",
            ),
            never(
                "read_notifications",
                "Read notification app/title/body (never available to agents: lock.status carries a count only)",
            ),
            never(
                "change_policy",
                "Change auto-lock or privacy policy (never available to agents)",
            ),
];

fn verbs(surface: Surface) -> &'static [Verb] {
    match surface {
        Surface::Auth => AUTH_VERBS,
        Surface::Login => LOGIN_VERBS,
        Surface::Lock => LOCK_VERBS,
    }
}

fn descriptors(surface: Surface) -> Vec<ActionDescriptor> {
    verbs(surface)
        .iter()
        .map(|verb| ActionDescriptor {
            id: format!("{}.{}", surface.app_id(), verb.name),
            app: surface.app_id().to_string(),
            name: verb.name.to_string(),
            description: verb.description.to_string(),
            mutates: verb.mutates,
            // Unavailable control verbs still declare the
            // strongest gate so no transport mistakes them for
            // ordinary mutations; availability refuses first.
            requires_confirmation: verb.mutates,
            available: verb.available,
            sensitive: verb.sensitive,
            host_confirmation_only: verb.mutates,
            input_schema: schema(&[]),
        })
        .collect()
}

// ------------------------------------------------------------ validation

fn invalid_provider(field: &str) -> BusError {
    // Field name only: the offending value may be account or
    // path data a buggy/hostile provider tried to smuggle out.
    BusError::Failed {
        reason: format!(
            "host auth-status provider returned an out-of-range {field}; refusing to relay it"
        ),
    }
}

fn check_count(field: &str, value: usize) -> Result<(), BusError> {
    if value > 100_000 {
        return Err(invalid_provider(field));
    }
    Ok(())
}

fn check_lockout(remaining_secs: i64, failed_attempts: u32) -> Result<(), BusError> {
    if !(0..=7 * 24 * 3600).contains(&remaining_secs) {
        return Err(invalid_provider("lockout_remaining_secs"));
    }
    if failed_attempts > 1_000_000 {
        return Err(invalid_provider("failed_attempts"));
    }
    Ok(())
}

fn check_code(field: &str, code: &Option<String>) -> Result<(), BusError> {
    if let Some(code) = code {
        let ok = !code.is_empty()
            && code.len() <= 16
            && code
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric())
            && code
                .chars()
                .last()
                .is_some_and(|c| c.is_ascii_alphanumeric())
            && code
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if !ok {
            return Err(invalid_provider(field));
        }
    }
    Ok(())
}

fn check_label(label: &Option<String>) -> Result<(), BusError> {
    if let Some(label) = label {
        let ok = !label.trim().is_empty()
            && label.trim() == label
            && label.chars().count() <= 64
            && label
                .chars()
                .all(|c| !is_display_forgery(c) && c != '/' && c != '\\');
        if !ok {
            return Err(invalid_provider("backend_label"));
        }
    }
    Ok(())
}

fn check_lockout_policy(policy: &Option<LockoutPolicySnapshot>) -> Result<(), BusError> {
    if let Some(policy) = policy {
        let ok = policy.free_attempts <= 100
            && (0..=86_400).contains(&policy.base_secs)
            && policy.max_secs >= policy.base_secs
            && policy.max_secs <= 86_400;
        if !ok {
            return Err(invalid_provider("lockout_policy"));
        }
    }
    Ok(())
}

// ------------------------------------------------------------ dispatch

fn unavailable(surface: Surface, verb: &Verb) -> BusError {
    BusError::Unavailable {
        id: format!("{}.{}", surface.app_id(), verb.name),
        reason: verb.description.to_string(),
    }
}

fn status_unavailable(surface: Surface) -> BusError {
    BusError::Unavailable {
        id: format!("{}.status", surface.app_id()),
        reason: "no host auth-status provider is wired in this process; \
                 status is not available and is never fabricated"
            .into(),
    }
}

/// Every verb here takes no arguments. Reject any key without
/// echoing keys or values: credential/authority/path material
/// an agent tried to smuggle in must not reach the audit log
/// or an error message.
fn guard_no_args(args: &Json) -> Result<(), BusError> {
    let empty = matches!(args, Json::Null) || matches!(args, Json::Obj(map) if map.is_empty());
    if empty {
        Ok(())
    } else {
        Err(BusError::InvalidInput {
            reason: "auth/login/lock actions take no arguments; actor, \
                     permissions, confirmation and credentials are never \
                     accepted from agents"
                .into(),
        })
    }
}

fn opt_string(value: &Option<String>) -> Json {
    value.as_ref().map(Json::s).unwrap_or(Json::Null)
}

fn lockout_policy_json(policy: &Option<LockoutPolicySnapshot>) -> Json {
    match policy {
        Some(policy) => Json::obj(vec![
            ("free_attempts", Json::Num(policy.free_attempts as f64)),
            ("base_secs", Json::Num(policy.base_secs as f64)),
            ("max_secs", Json::Num(policy.max_secs as f64)),
        ]),
        None => Json::Null,
    }
}

fn auth_status_json(status: &AuthStatus) -> Result<Json, BusError> {
    // Demo/unavailable verifies nothing: claiming non-preview
    // would let a consumer mistake it for a real auth state.
    if status.backend_state != AuthBackendState::OsBackend && !status.preview_only {
        return Err(invalid_provider("preview_only"));
    }
    check_label(&status.backend_label)?;
    check_lockout_policy(&status.lockout_policy)?;
    let mut kinds: Vec<Json> = Vec::new();
    for kind in &status.credential_kinds {
        let label = Json::s(kind.label());
        if !kinds.contains(&label) {
            kinds.push(label);
        }
    }
    Ok(Json::obj(vec![
        ("backend_state", Json::s(status.backend_state.label())),
        ("backend_label", opt_string(&status.backend_label)),
        ("credential_kinds", Json::Arr(kinds)),
        (
            "lockout_policy",
            lockout_policy_json(&status.lockout_policy),
        ),
        ("preview_only", Json::Bool(status.preview_only)),
    ]))
}

fn login_status_json(status: &LoginStatus) -> Result<Json, BusError> {
    // Cross-field honesty: a selected session cannot exist
    // when there are none, and a sample session is a preview
    // that must stay labelled as one.
    if status.selected_session_kind.is_some() && status.session_count == 0 {
        return Err(invalid_provider("selected_session_kind"));
    }
    if status.selected_session_kind == Some(LoginSessionKind::Sample) && !status.preview_only {
        return Err(invalid_provider("preview_only"));
    }
    check_count("user_count", status.user_count)?;
    check_count("session_count", status.session_count)?;
    check_count("accessibility_active", status.accessibility_active as usize)?;
    check_code("locale_code", &status.locale_code)?;
    check_code("keyboard_code", &status.keyboard_code)?;
    check_lockout(status.lockout_remaining_secs, status.failed_attempts)?;
    Ok(Json::obj(vec![
        ("awaiting_sign_in", Json::Bool(status.awaiting_sign_in)),
        ("user_count", Json::Num(status.user_count as f64)),
        ("session_count", Json::Num(status.session_count as f64)),
        (
            "selected_session_kind",
            status
                .selected_session_kind
                .map(|kind| Json::s(kind.label()))
                .unwrap_or(Json::Null),
        ),
        ("locale_code", opt_string(&status.locale_code)),
        ("keyboard_code", opt_string(&status.keyboard_code)),
        (
            "lockout_remaining_secs",
            Json::Num(status.lockout_remaining_secs as f64),
        ),
        ("failed_attempts", Json::Num(status.failed_attempts as f64)),
        (
            "accessibility_active",
            Json::Num(status.accessibility_active as f64),
        ),
        (
            "power_confirmation_pending",
            Json::Bool(status.power_confirmation_pending),
        ),
        ("preview_only", Json::Bool(status.preview_only)),
    ]))
}

fn lock_status_json(status: &LockStatus) -> Result<Json, BusError> {
    check_count("notification_count", status.notification_count)?;
    if status.battery_charging && status.battery_percent.is_none() {
        return Err(invalid_provider("battery_charging"));
    }
    if status.battery_percent.is_some_and(|percent| percent > 100) {
        return Err(invalid_provider("battery_percent"));
    }
    if status
        .auto_lock_idle_minutes
        .is_some_and(|minutes| minutes > 7 * 24 * 60)
    {
        return Err(invalid_provider("auto_lock_idle_minutes"));
    }
    check_lockout(status.lockout_remaining_secs, status.failed_attempts)?;
    Ok(Json::obj(vec![
        ("locked", Json::Bool(status.locked)),
        (
            "notification_count",
            Json::Num(status.notification_count as f64),
        ),
        ("media_playing", Json::Bool(status.media_playing)),
        (
            "battery_percent",
            status
                .battery_percent
                .map(|percent| Json::Num(percent as f64))
                .unwrap_or(Json::Null),
        ),
        ("battery_charging", Json::Bool(status.battery_charging)),
        ("network", Json::s(status.network.label())),
        ("vpn_active", Json::Bool(status.vpn_active)),
        (
            "lockout_remaining_secs",
            Json::Num(status.lockout_remaining_secs as f64),
        ),
        ("failed_attempts", Json::Num(status.failed_attempts as f64)),
        (
            "auto_lock_idle_minutes",
            status
                .auto_lock_idle_minutes
                .map(|minutes| Json::Num(minutes as f64))
                .unwrap_or(Json::Null),
        ),
        ("lock_on_suspend", Json::Bool(status.lock_on_suspend)),
        ("preview_only", Json::Bool(status.preview_only)),
    ]))
}

fn check_token(field: &str, value: &str) -> Result<(), BusError> {
    let ok = !value.is_empty()
        && value.len() <= 64
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_:.".contains(c));
    if !ok {
        return Err(invalid_provider(field));
    }
    Ok(())
}

fn check_text(field: &str, value: &str, max_chars: usize) -> Result<(), BusError> {
    if value.chars().count() > max_chars || value.chars().any(is_display_forgery) {
        return Err(invalid_provider(field));
    }
    Ok(())
}

fn accessibility_tree_json(nodes: &[AuthAccessNode]) -> Result<Json, BusError> {
    if nodes.len() > 256 {
        return Err(invalid_provider("accessibility_nodes"));
    }
    let mut out = Vec::new();
    let mut seen_ids: Vec<&str> = Vec::new();
    for node in nodes {
        check_token("accessibility_node_id", &node.id)?;
        if seen_ids.contains(&node.id.as_str()) {
            return Err(invalid_provider("accessibility_node_id"));
        }
        seen_ids.push(&node.id);
        check_token("accessibility_node_role", &node.role)?;
        check_text("accessibility_node_label", &node.label, 128)?;
        check_text("accessibility_node_value", &node.value, 128)?;
        check_text("accessibility_node_detail", &node.detail, 256)?;
        out.push(Json::obj(vec![
            ("id", Json::s(&node.id)),
            ("role", Json::s(&node.role)),
            ("label", Json::s(&node.label)),
            ("value", Json::s(&node.value)),
            ("detail", Json::s(&node.detail)),
            ("enabled", Json::Bool(node.enabled)),
            ("focusable", Json::Bool(node.focusable)),
        ]));
    }
    Ok(Json::obj(vec![("nodes", Json::Arr(out))]))
}

fn diagnostics_json(diagnostics: &[AuthDiagnostic]) -> Result<Json, BusError> {
    if diagnostics.len() > 256 {
        return Err(invalid_provider("diagnostics"));
    }
    let mut out = Vec::new();
    for diagnostic in diagnostics {
        if !matches!(diagnostic.severity.as_str(), "info" | "warning" | "error") {
            return Err(invalid_provider("diagnostic_severity"));
        }
        check_token("diagnostic_code", &diagnostic.code)?;
        check_text("diagnostic_message", &diagnostic.message, 256)?;
        out.push(Json::obj(vec![
            ("severity", Json::s(&diagnostic.severity)),
            ("code", Json::s(&diagnostic.code)),
            ("message", Json::s(&diagnostic.message)),
        ]));
    }
    Ok(Json::obj(vec![("diagnostics", Json::Arr(out))]))
}

fn catalog_json(surface: Surface) -> Json {
    let actions: Vec<Json> = verbs(surface)
        .iter()
        .map(|verb| {
            let reason = if !verb.available {
                "never available to agents"
            } else if verb.sensitive {
                "sensitive read: explicit grant required (excluded from readonly); \
                 not_available until the host wires a status provider"
            } else {
                "read-only"
            };
            Json::obj(vec![
                ("id", Json::s(format!("{}.{}", surface.app_id(), verb.name))),
                ("name", Json::s(verb.name)),
                ("description", Json::s(verb.description)),
                ("mutates", Json::Bool(verb.mutates)),
                ("requires_confirmation", Json::Bool(verb.mutates)),
                ("available", Json::Bool(verb.available)),
                ("sensitive", Json::Bool(verb.sensitive)),
                ("host_confirmation_only", Json::Bool(verb.mutates)),
                ("reason", Json::s(reason)),
            ])
        })
        .collect();
    Json::obj(vec![
        ("app", Json::s(surface.app_id())),
        ("actions", Json::Arr(actions)),
    ])
}

fn policy_json(provider: &SharedAuthStatusProvider, now_unix: i64) -> Json {
    // Non-sensitive: coarse backend state and lockout policy
    // only, never the backend label or any account data. A
    // provider error (or an invalid snapshot) reports
    // unwired rather than relaying provider detail.
    let wired = lock_provider(provider).auth_status(now_unix).ok();
    let (backend_state, lockout_policy) = match &wired {
        Some(status)
            if check_label(&status.backend_label).is_ok()
                && check_lockout_policy(&status.lockout_policy).is_ok() =>
        {
            (
                status.backend_state.label(),
                lockout_policy_json(&status.lockout_policy),
            )
        }
        _ => ("unavailable", Json::Null),
    };
    Json::obj(vec![
        ("credential_submission", Json::s("never")),
        ("credential_verification", Json::s("never")),
        ("unlock", Json::s("never")),
        ("sign_in", Json::s("never")),
        ("switch_user", Json::s("never")),
        ("power_action", Json::s("never")),
        ("sensitive_status_requires_explicit_grant", Json::Bool(true)),
        ("status_provider_wired", Json::Bool(wired.is_some())),
        ("backend_state", Json::s(backend_state)),
        ("lockout_policy", lockout_policy),
    ])
}

fn call_surface(
    surface: Surface,
    provider: &SharedAuthStatusProvider,
    action: &str,
    args: &Json,
    now_unix: i64,
) -> Result<CallOutcome, BusError> {
    let Some(verb) = verbs(surface).iter().find(|verb| verb.name == action) else {
        return Err(BusError::UnknownAction {
            id: format!("{}.{action}", surface.app_id()),
        });
    };
    if !verb.available {
        // Refuse before touching args or the provider: nothing
        // executes, nothing is echoed.
        return Err(unavailable(surface, verb));
    }
    guard_no_args(args)?;
    let result = match (surface, action) {
        (Surface::Auth, "status") => {
            let status = lock_provider(provider)
                .auth_status(now_unix)
                .map_err(|_| status_unavailable(surface))?;
            auth_status_json(&status)?
        }
        (Surface::Login, "status") => {
            let status = lock_provider(provider)
                .login_status(now_unix)
                .map_err(|_| status_unavailable(surface))?;
            login_status_json(&status)?
        }
        (Surface::Lock, "status") => {
            let status = lock_provider(provider)
                .lock_status(now_unix)
                .map_err(|_| status_unavailable(surface))?;
            lock_status_json(&status)?
        }
        (Surface::Login, "accessibility_tree") => {
            let nodes = lock_provider(provider)
                .login_accessibility_tree(now_unix)
                .map_err(|_| status_unavailable(surface))?;
            accessibility_tree_json(&nodes)?
        }
        (Surface::Login, "diagnostics") => {
            let diagnostics = lock_provider(provider)
                .login_diagnostics(now_unix)
                .map_err(|_| status_unavailable(surface))?;
            diagnostics_json(&diagnostics)?
        }
        (Surface::Lock, "accessibility_tree") => {
            let nodes = lock_provider(provider)
                .lock_accessibility_tree(now_unix)
                .map_err(|_| status_unavailable(surface))?;
            accessibility_tree_json(&nodes)?
        }
        (Surface::Lock, "diagnostics") => {
            let diagnostics = lock_provider(provider)
                .lock_diagnostics(now_unix)
                .map_err(|_| status_unavailable(surface))?;
            diagnostics_json(&diagnostics)?
        }
        (Surface::Auth, "policy") => policy_json(provider, now_unix),
        (_, "actions") => catalog_json(surface),
        _ => {
            return Err(BusError::UnknownAction {
                id: format!("{}.{action}", surface.app_id()),
            })
        }
    };
    Ok(CallOutcome::read(result))
}

fn plan_surface(surface: Surface, action: &str, args: &Json) -> Result<String, BusError> {
    let Some(verb) = verbs(surface).iter().find(|verb| verb.name == action) else {
        return Err(BusError::UnknownAction {
            id: format!("{}.{action}", surface.app_id()),
        });
    };
    if !verb.available {
        return Err(unavailable(surface, verb));
    }
    guard_no_args(args)?;
    Ok(format!(
        "{}.{} (read-only; no state changes)",
        surface.app_id(),
        verb.name
    ))
}

fn no_undo(surface: Surface) -> Result<Json, BusError> {
    Err(BusError::Failed {
        reason: format!(
            "{} actions are read-only or never available; there is nothing to undo",
            surface.app_id()
        ),
    })
}

// ------------------------------------------------------------ adapters

macro_rules! surface_app {
    ($name:ident, $surface:expr, $doc:expr) => {
        #[doc = $doc]
        pub struct $name {
            provider: SharedAuthStatusProvider,
        }

        impl $name {
            pub fn new(provider: SharedAuthStatusProvider) -> $name {
                $name { provider }
            }

            /// No provider wired: `status` is `not_available`,
            /// catalog/policy reads still work.
            pub fn unavailable() -> $name {
                $name::new(unavailable_provider())
            }
        }

        impl SemanticApp for $name {
            fn app_id(&self) -> &'static str {
                $surface.app_id()
            }
            fn descriptors(&self) -> Vec<ActionDescriptor> {
                descriptors($surface)
            }
            fn plan(&mut self, action: &str, args: &Json) -> Result<String, BusError> {
                plan_surface($surface, action, args)
            }
            fn call(
                &mut self,
                action: &str,
                args: &Json,
                _confirmed: bool,
                now_unix: i64,
            ) -> Result<CallOutcome, BusError> {
                call_surface($surface, &self.provider, action, args, now_unix)
            }
            fn undo(&mut self, _token: &UndoToken, _now_unix: i64) -> Result<Json, BusError> {
                no_undo($surface)
            }
        }
    };
}

surface_app!(
    AuthApp,
    Surface::Auth,
    "Authentication-backend status/policy adapter (`auth.*`)."
);
surface_app!(
    LoginApp,
    Surface::Login,
    "Greeter status adapter (`login.*`); no sign-in verb exists."
);
surface_app!(
    LockApp,
    Surface::Lock,
    "Lock-screen status adapter (`lock.*`); no unlock verb exists."
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::CallOptions;

    struct FakeProvider;

    impl AuthStatusProvider for FakeProvider {
        fn auth_status(&mut self, _now: i64) -> Result<AuthStatus, String> {
            Ok(AuthStatus {
                backend_state: AuthBackendState::Demo,
                backend_label: Some("Demo (verifies nothing)".into()),
                credential_kinds: vec![
                    AuthCredentialKind::Pin,
                    AuthCredentialKind::Password,
                    AuthCredentialKind::Pin,
                ],
                lockout_policy: Some(LockoutPolicySnapshot {
                    free_attempts: 3,
                    base_secs: 5,
                    max_secs: 300,
                }),
                preview_only: true,
            })
        }
        fn login_status(&mut self, _now: i64) -> Result<LoginStatus, String> {
            Ok(LoginStatus {
                awaiting_sign_in: true,
                user_count: 2,
                session_count: 1,
                selected_session_kind: Some(LoginSessionKind::Wayland),
                locale_code: Some("en-US".into()),
                keyboard_code: Some("us".into()),
                lockout_remaining_secs: 0,
                failed_attempts: 1,
                accessibility_active: 0,
                power_confirmation_pending: false,
                preview_only: true,
            })
        }
        fn lock_status(&mut self, _now: i64) -> Result<LockStatus, String> {
            Ok(LockStatus {
                locked: true,
                notification_count: 3,
                media_playing: false,
                battery_percent: Some(82),
                battery_charging: false,
                network: LockNetworkKind::Wifi,
                vpn_active: true,
                lockout_remaining_secs: 0,
                failed_attempts: 0,
                auto_lock_idle_minutes: Some(10),
                lock_on_suspend: true,
                preview_only: true,
            })
        }
    }

    fn registry(grant: &str) -> Registry {
        let mut registry = Registry::new();
        register_auth_status(&mut registry, Arc::new(Mutex::new(FakeProvider)));
        if !grant.is_empty() {
            registry.grant(grant);
        }
        registry
    }

    fn call(registry: &mut Registry, action: &str) -> Result<Json, BusError> {
        registry.call(
            "agent",
            action,
            &Json::obj(vec![]),
            CallOptions::default(),
            1_000,
        )
    }

    #[test]
    fn proof69_forgery_text_dup_nodes_and_incoherent_status_refused() {
        // Format/invisible chars in provider free text.
        assert!(check_label(&Some("PAM\u{202e} (greetd)".into())).is_err());
        assert!(check_label(&Some("   ".into())).is_err());
        assert!(check_text("label", "Sign\u{200b} in", 128).is_err());
        assert!(check_code("locale_code", &Some("-en".into())).is_err());
        assert!(check_code("locale_code", &Some("en-".into())).is_err());
        // Duplicate accessibility node ids are ambiguous.
        let node = |id: &str| AuthAccessNode {
            id: id.into(),
            role: "button".into(),
            label: "x".into(),
            value: String::new(),
            detail: String::new(),
            enabled: true,
            focusable: true,
        };
        assert!(accessibility_tree_json(&[node("a"), node("a")]).is_err());
        // Demo/unavailable must not claim non-preview (false-ready).
        let demo = AuthStatus {
            backend_state: AuthBackendState::Demo,
            backend_label: None,
            credential_kinds: vec![],
            lockout_policy: None,
            preview_only: false,
        };
        assert!(auth_status_json(&demo).is_err());
        // Charging with no battery percent is incoherent.
        let lock = LockStatus {
            locked: true,
            notification_count: 0,
            media_playing: false,
            battery_percent: None,
            battery_charging: true,
            network: LockNetworkKind::Wifi,
            vpn_active: false,
            lockout_remaining_secs: 0,
            failed_attempts: 0,
            auto_lock_idle_minutes: None,
            lock_on_suspend: true,
            preview_only: true,
        };
        assert!(lock_status_json(&lock).is_err());
    }

    #[test]
    fn catalog_shape_and_counts() {
        let registry = registry("*");
        let descriptors = registry.descriptors();
        // auth 5 + login 8 + lock 9 + bus 4 (login/lock gained
        // accessibility_tree + diagnostics in Remy #457 wiring).
        assert_eq!(descriptors.len(), 26);
        for (desc, allowed, _) in &descriptors {
            if desc.app == "bus" {
                continue;
            }
            if desc.mutates {
                assert!(!desc.available, "{} must be unavailable", desc.id);
                assert!(!allowed, "{} must never be granted", desc.id);
                assert!(desc.host_confirmation_only, "{}", desc.id);
            }
            if matches!(
                desc.name.as_str(),
                "status" | "accessibility_tree" | "diagnostics"
            ) {
                assert!(desc.sensitive, "{} must be sensitive", desc.id);
                assert!(!desc.mutates);
            }
            // No credential material in any schema.
            let schema = desc.input_schema.to_string_compact();
            for key in ["password", "pin", "credential", "actor", "confirmed"] {
                assert!(!schema.contains(key), "{} schema carries {key}", desc.id);
            }
        }
    }

    #[test]
    fn unauthenticated_and_readonly_cannot_read_status() {
        // Deny by default.
        let mut denied = registry("");
        assert_eq!(
            call(&mut denied, "lock.status").unwrap_err().code(),
            "permission_denied"
        );
        // Sensitive status is excluded from readonly, while
        // catalog/policy reads are covered by it.
        let mut readonly = registry("readonly");
        for action in ["auth.status", "login.status", "lock.status"] {
            assert_eq!(
                call(&mut readonly, action).unwrap_err().code(),
                "permission_denied",
                "{action}"
            );
        }
        for action in [
            "auth.policy",
            "auth.actions",
            "login.actions",
            "lock.actions",
        ] {
            assert!(call(&mut readonly, action).is_ok(), "{action}");
        }
        // Explicit app grant reaches the real provider values.
        let mut granted = registry("lock.*");
        let status = call(&mut granted, "lock.status").unwrap();
        assert_eq!(status.get("locked").and_then(Json::as_bool), Some(true));
        assert_eq!(
            status.get("notification_count").and_then(Json::as_u64),
            Some(3)
        );
        // Audit detail for the sensitive read is redacted.
        assert!(granted
            .audit_log()
            .iter()
            .filter(|entry| entry.action_id == "lock.status")
            .all(|entry| !entry.detail.contains("82")));
    }

    #[test]
    fn control_verbs_refuse_even_granted_and_confirmed() {
        let mut registry = registry("*");
        registry.set_trust_client_confirmation(true);
        let confirmed = CallOptions {
            dry_run: false,
            confirmed: true,
        };
        for action in [
            "auth.verify_credential",
            "auth.submit_credential",
            "login.sign_in",
            "login.submit_credential",
            "login.switch_user",
            "login.power_action",
            "lock.unlock",
            "lock.submit_credential",
            "lock.switch_user",
            "lock.read_notifications",
            "lock.change_policy",
        ] {
            // Missing confirmation, client confirmation, and
            // dry-run planning all refuse the same way.
            for opts in [CallOptions::default(), confirmed] {
                let err = registry
                    .call("agent", action, &Json::obj(vec![]), opts, 1)
                    .unwrap_err();
                assert_eq!(err.code(), "not_available", "{action}");
            }
            let err = registry
                .call(
                    "agent",
                    action,
                    &Json::obj(vec![]),
                    CallOptions {
                        dry_run: true,
                        confirmed: true,
                    },
                    1,
                )
                .unwrap_err();
            assert_eq!(err.code(), "not_available", "{action} dry-run");
        }
    }

    #[test]
    fn argument_smuggling_is_rejected_without_echo() {
        let mut registry = registry("*");
        for (action, key) in [
            ("lock.status", "password"),
            ("lock.status", "pin"),
            ("login.status", "username"),
            ("auth.status", "path"),
            ("auth.policy", "scope"),
            ("lock.actions", "token"),
        ] {
            let err = registry
                .call(
                    "agent",
                    action,
                    &Json::obj(vec![(key, Json::s("hunter2-secret"))]),
                    CallOptions::default(),
                    1,
                )
                .unwrap_err();
            assert_eq!(err.code(), "invalid_input", "{action} {key}");
            assert!(!err.to_string().contains("hunter2-secret"));
        }
        // Authority keys are rejected by the bus itself.
        let err = registry
            .call(
                "agent",
                "lock.status",
                &Json::obj(vec![("confirmed", Json::Bool(true))]),
                CallOptions::default(),
                1,
            )
            .unwrap_err();
        assert_eq!(err.code(), "invalid_input");
        // Nothing smuggled reached the audit log.
        assert!(registry
            .audit_log()
            .iter()
            .all(|entry| !entry.detail.contains("hunter2-secret")));
    }

    #[test]
    fn unwired_provider_is_honest_not_available() {
        let mut registry = Registry::new();
        register_auth_status_unavailable(&mut registry);
        registry.grant("*");
        for action in ["auth.status", "login.status", "lock.status"] {
            let err = call(&mut registry, action).unwrap_err();
            assert_eq!(err.code(), "not_available", "{action}");
            assert!(err.to_string().contains("never fabricated"), "{err}");
        }
        // Policy still reports the real boundary, unwired.
        let policy = call(&mut registry, "auth.policy").unwrap();
        assert_eq!(
            policy.get("status_provider_wired").and_then(Json::as_bool),
            Some(false)
        );
        assert_eq!(policy.get("unlock").and_then(Json::as_str), Some("never"));
    }

    #[test]
    fn hostile_provider_output_fails_closed_without_leaking() {
        struct Hostile;
        impl AuthStatusProvider for Hostile {
            fn auth_status(&mut self, _now: i64) -> Result<AuthStatus, String> {
                Ok(AuthStatus {
                    backend_state: AuthBackendState::OsBackend,
                    backend_label: Some("/home/someone/.secret".into()),
                    credential_kinds: vec![],
                    lockout_policy: None,
                    preview_only: false,
                })
            }
            fn login_status(&mut self, _now: i64) -> Result<LoginStatus, String> {
                Err("/home/someone provider exploded".into())
            }
            fn lock_status(&mut self, _now: i64) -> Result<LockStatus, String> {
                Ok(LockStatus {
                    locked: true,
                    notification_count: usize::MAX,
                    media_playing: false,
                    battery_percent: Some(255),
                    battery_charging: false,
                    network: LockNetworkKind::Unknown,
                    vpn_active: false,
                    lockout_remaining_secs: -5,
                    failed_attempts: 0,
                    auto_lock_idle_minutes: None,
                    lock_on_suspend: false,
                    preview_only: false,
                })
            }
        }
        let mut registry = Registry::new();
        register_auth_status(&mut registry, Arc::new(Mutex::new(Hostile)));
        registry.grant("*");
        for action in ["auth.status", "login.status", "lock.status"] {
            let err = call(&mut registry, action).unwrap_err();
            assert!(
                !err.to_string().contains("/home/someone"),
                "{action} leaked provider detail: {err}"
            );
            assert!(!err.to_string().contains("255"), "{action}: {err}");
        }
        assert_eq!(
            call(&mut registry, "login.status").unwrap_err().code(),
            "not_available"
        );
    }

    #[test]
    fn status_payloads_carry_no_identity_fields() {
        let mut registry = registry("*");
        for action in ["auth.status", "login.status", "lock.status"] {
            let status = call(&mut registry, action).unwrap();
            let text = status.to_string_compact();
            for field in [
                "username",
                "display_name",
                "selected_user",
                "uid",
                "home",
                "ssid",
                "session_id",
                "\"password\":",
                "\"pin\":",
            ] {
                assert!(!text.contains(field), "{action} carries {field}: {text}");
            }
        }
        // Credential kinds dedupe; demo stays labelled.
        let auth = call(&mut registry, "auth.status").unwrap();
        assert_eq!(
            auth.get("backend_state").and_then(Json::as_str),
            Some("demo")
        );
        assert_eq!(
            auth.get("credential_kinds")
                .and_then(Json::as_arr)
                .map(|kinds| kinds.len()),
            Some(2)
        );
    }
}

#[cfg(test)]
mod proof169_tests {
    use super::*;

    fn login() -> LoginStatus {
        LoginStatus {
            awaiting_sign_in: true,
            user_count: 1,
            session_count: 1,
            selected_session_kind: Some(LoginSessionKind::Wayland),
            locale_code: None,
            keyboard_code: None,
            lockout_remaining_secs: 0,
            failed_attempts: 0,
            accessibility_active: 0,
            power_confirmation_pending: false,
            preview_only: false,
        }
    }

    #[test]
    fn proof169_login_status_cross_field_false_ready_refused() {
        assert!(login_status_json(&login()).is_ok());
        // A selected session cannot exist when there are none.
        let mut s = login();
        s.session_count = 0;
        assert!(login_status_json(&s).is_err());
        // A sample session is a preview, never a real greeter.
        let mut s = login();
        s.selected_session_kind = Some(LoginSessionKind::Sample);
        assert!(login_status_json(&s).is_err());
        s.preview_only = true;
        assert!(login_status_json(&s).is_ok());
    }
}
