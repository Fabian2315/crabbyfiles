//! Browser Leap-12: per-site permission planner.
//!
//! `permissions` (Leap-9) is the decision store: per-origin
//! Allow/Block/Ask for camera/microphone/location/
//! notifications/clipboard/autoplay, per-kind defaults, expiry
//! and strict persistence. This module is the planning layer
//! above it, mirroring the session snapshot (`restore`) and
//! tab-lifecycle (`memory_saver`) planners: given a capability
//! request it resolves -- purely, with an explanation chain --
//! what should happen, and only an explicit `resolve` consumes
//! a one-time decision and writes the audit entry.
//!
//! Resolution order (first match wins):
//! 1. Invalid origin or unknown capability: Block. Origins
//!    are canonicalized strictly (see [`canonical_origin`]);
//!    a spelling that needs control/bidi characters, embedded
//!    whitespace or backslashes to read as an origin is
//!    refused rather than canonicalized into a grant.
//! 2. Secure-context rule: a powerful capability on an
//!    insecure origin (http off localhost) is Block, whatever
//!    any stored or one-time decision says.
//! 3. One-time decision for the exact (origin, capability):
//!    Allow-once / Block-once, session-scoped, expiring,
//!    consumed by the first `resolve` that uses it. Planning
//!    peeks without consuming.
//! 4. Unexpired per-site decision for the exact origin.
//! 5. Parent-domain inheritance, only when the policy opts
//!    in (off by default): `sub.example.com` may inherit
//!    `example.com`'s decision, never a public suffix
//!    (`co.uk`), a single label, an IP or localhost, and never
//!    across schemes.
//! 6. The per-kind default (store default for stored kinds,
//!    planner default for the rest).
//!
//! Deny-by-default floors: device capabilities (MIDI/USB/
//! serial/Bluetooth) default to Block, not Ask, and their
//! planner default cannot be raised to Allow; an embedded
//! (third-party) request is allowed only when the top-level
//! origin's own resolution also allows; clipboard/autoplay
//! allows can require a user gesture. The prompt plan's
//! default option is always Block-once.
//!
//! Capabilities beyond the six stored kinds (MIDI, USB,
//! serial, Bluetooth, sensors, persistent storage) resolve
//! through the same planner with planner-held defaults and
//! one-time decisions; they have no persistent store yet
//! because the engine exposes no such API (see GAPS.md), so a
//! persistent Allow for them cannot be planted today.
//!
//! Audit entries are bounded (ring with a dropped counter)
//! and carry the canonical origin, capability, outcome and
//! source only -- never a full URL, path or query. No
//! telemetry: the audit trail stays on the device.

use crate::permissions::{
    is_secure_origin, origin_key, Decision, PermissionKind, SitePermissions, MAX_TTL_SECS,
};

/// Longest a one-time decision may live: one hour.
pub const MAX_ONCE_TTL_SECS: u64 = 3_600;
/// Cap on live one-time decisions.
pub const MAX_ONE_TIME_DECISIONS: usize = 256;
/// Audit ring bound for permission resolutions.
pub const MAX_PERMISSION_AUDIT: usize = 1_000;
/// Cap on requests in one batch plan.
pub const MAX_PERMISSION_BATCH: usize = 512;
/// Cap on rows in an expiry sweep plan (counts stay complete).
pub const MAX_EXPIRY_ROWS: usize = 200;

/// A capability a site can request: the six stored kinds plus
/// the device/sensor kinds the planner already resolves
/// deny-by-default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    Camera,
    Microphone,
    Location,
    Notifications,
    Clipboard,
    Autoplay,
    Midi,
    Usb,
    Serial,
    Bluetooth,
    Sensors,
    PersistentStorage,
}

impl Capability {
    pub fn all() -> [Capability; 12] {
        [
            Capability::Camera,
            Capability::Microphone,
            Capability::Location,
            Capability::Notifications,
            Capability::Clipboard,
            Capability::Autoplay,
            Capability::Midi,
            Capability::Usb,
            Capability::Serial,
            Capability::Bluetooth,
            Capability::Sensors,
            Capability::PersistentStorage,
        ]
    }
    pub fn name(self) -> &'static str {
        match self {
            Capability::Camera => "camera",
            Capability::Microphone => "microphone",
            Capability::Location => "location",
            Capability::Notifications => "notifications",
            Capability::Clipboard => "clipboard",
            Capability::Autoplay => "autoplay",
            Capability::Midi => "midi",
            Capability::Usb => "usb",
            Capability::Serial => "serial",
            Capability::Bluetooth => "bluetooth",
            Capability::Sensors => "sensors",
            Capability::PersistentStorage => "persistent_storage",
        }
    }
    /// Strict name lookup, with the two aliases pages and
    /// settings UIs commonly use (`mic`, `geolocation`).
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "mic" => Some(Capability::Microphone),
            "geolocation" => Some(Capability::Location),
            _ => Self::all().into_iter().find(|c| c.name() == name),
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Capability::Camera => "Camera",
            Capability::Microphone => "Microphone",
            Capability::Location => "Location",
            Capability::Notifications => "Notifications",
            Capability::Clipboard => "Clipboard",
            Capability::Autoplay => "Autoplay",
            Capability::Midi => "MIDI devices",
            Capability::Usb => "USB devices",
            Capability::Serial => "Serial devices",
            Capability::Bluetooth => "Bluetooth devices",
            Capability::Sensors => "Motion sensors",
            Capability::PersistentStorage => "Persistent storage",
        }
    }
    /// Powerful features browsers only expose in secure
    /// contexts. Autoplay is the exception.
    pub fn requires_secure_context(self) -> bool {
        !matches!(self, Capability::Autoplay)
    }
    /// Device capabilities: direct hardware access, so the
    /// deny-by-default floor applies (Block, not Ask, and no
    /// Allow default).
    pub fn is_device(self) -> bool {
        matches!(
            self,
            Capability::Midi | Capability::Usb | Capability::Serial | Capability::Bluetooth
        )
    }
    /// Built-in default before the user changes anything.
    pub fn builtin_default(self) -> Decision {
        match self {
            Capability::Autoplay => Decision::Block,
            c if c.is_device() => Decision::Block,
            _ => Decision::Ask,
        }
    }
    /// The persisted store kind, when one exists.
    pub fn store_kind(self) -> Option<PermissionKind> {
        match self {
            Capability::Camera => Some(PermissionKind::Camera),
            Capability::Microphone => Some(PermissionKind::Microphone),
            Capability::Location => Some(PermissionKind::Location),
            Capability::Notifications => Some(PermissionKind::Notifications),
            Capability::Clipboard => Some(PermissionKind::Clipboard),
            Capability::Autoplay => Some(PermissionKind::Autoplay),
            _ => None,
        }
    }
    pub fn from_store_kind(kind: PermissionKind) -> Self {
        match kind {
            PermissionKind::Camera => Capability::Camera,
            PermissionKind::Microphone => Capability::Microphone,
            PermissionKind::Location => Capability::Location,
            PermissionKind::Notifications => Capability::Notifications,
            PermissionKind::Clipboard => Capability::Clipboard,
            PermissionKind::Autoplay => Capability::Autoplay,
        }
    }
}

/// A strictly canonicalized origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalOrigin {
    /// `scheme://host[:port]`, default port stripped.
    pub origin: String,
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub secure_context: bool,
    /// The input carried userinfo (stripped, never stored).
    pub had_credentials: bool,
    /// The input carried a path/query/fragment (stripped).
    pub had_path_or_query: bool,
}

fn is_bidi_format(c: char) -> bool {
    matches!(
        c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    )
}

/// Canonicalize an origin for permission purposes, stricter
/// than the store's `origin_key`: any control/bidi character,
/// whitespace or backslash anywhere in the input refuses it.
/// A grant must never be reachable through a spelling another
/// consumer reads differently. Path/query/fragment and
/// credentials are stripped and flagged, never stored.
pub fn canonical_origin(input: &str) -> Option<CanonicalOrigin> {
    if input.is_empty()
        || input.len() > 2048
        || input
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_bidi_format(c) || c == '\\')
    {
        return None;
    }
    let origin = origin_key(input)?;
    let parsed = crate::url::parse_absolute(&origin)?;
    let rest = input.split_once("://").map(|(_, rest)| rest).unwrap_or("");
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let had_credentials = authority.contains('@');
    let tail = &rest[authority.len()..];
    let had_path_or_query = !(tail.is_empty() || tail == "/");
    Some(CanonicalOrigin {
        secure_context: is_secure_origin(&origin),
        origin,
        scheme: parsed.scheme,
        host: parsed.host,
        port: parsed.port,
        had_credentials,
        had_path_or_query,
    })
}

/// Parent origins a host could inherit from, nearest first:
/// `a.b.example.com` -> `b.example.com`, `example.com`.
/// Empty for IPs, localhost, single labels and public
/// suffixes. Scheme and port are preserved: inheritance never
/// crosses schemes or ports.
pub fn parent_origins(origin: &CanonicalOrigin) -> Vec<String> {
    let host = &origin.host;
    if host.contains(':') // IPv6 literal
        || host.parse::<std::net::IpAddr>().is_ok()
        || host == "localhost"
        || host.ends_with(".localhost")
    {
        return Vec::new();
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 3 || labels.iter().any(|l| l.is_empty()) {
        return Vec::new();
    }
    // Inheritance must stop at the registrable domain: a
    // parent at or above the host's public suffix (co.uk,
    // github.io, a wildcard suffix like example.ck) is
    // shared by unrelated registrants, so a decision
    // planted there must never widen to this host. The
    // curated PSL subset in public_suffix covers exact,
    // private, wildcard and exception rules; comparing
    // label counts against the host's suffix handles all
    // of them (city.kobe.jp stays inheritable, kobe.jp
    // does not). Unlisted suffixes keep the last-two-labels
    // behaviour: parents still end at two labels.
    let suffix_labels = crate::public_suffix::public_suffix(host)
        .map(|s| s.matches('.').count() + 1)
        .unwrap_or(1);
    let mut parents = Vec::new();
    for start in 1..labels.len() - 1 {
        let parent_labels = labels.len() - start;
        if parent_labels <= suffix_labels {
            break;
        }
        let parent = labels[start..].join(".");
        let port = origin.port.map(|p| format!(":{p}")).unwrap_or_default();
        parents.push(format!("{}://{}{}", origin.scheme, parent, port));
    }
    parents
}

/// Planner policy. Defaults are the deny-by-default posture:
/// no parent inheritance, embedded requests need the
/// top-level origin to allow too, clipboard needs a gesture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PermissionPlannerPolicy {
    pub allow_parent_inheritance: bool,
    pub embedded_requires_top_level_allow: bool,
    pub require_gesture_for_clipboard: bool,
    pub require_gesture_for_autoplay: bool,
    /// Default one-time decision lifetime (clamped to
    /// [`MAX_ONCE_TTL_SECS`]).
    pub one_time_ttl_secs: u64,
    /// Audit ring cap (clamped to [`MAX_PERMISSION_AUDIT`]).
    pub audit_cap: usize,
}

impl Default for PermissionPlannerPolicy {
    fn default() -> Self {
        Self {
            allow_parent_inheritance: false,
            embedded_requires_top_level_allow: true,
            require_gesture_for_clipboard: true,
            require_gesture_for_autoplay: false,
            one_time_ttl_secs: MAX_ONCE_TTL_SECS,
            audit_cap: MAX_PERMISSION_AUDIT,
        }
    }
}

impl PermissionPlannerPolicy {
    fn clamped(self) -> Self {
        Self {
            one_time_ttl_secs: self.one_time_ttl_secs.clamp(1, MAX_ONCE_TTL_SECS),
            audit_cap: self.audit_cap.clamp(1, MAX_PERMISSION_AUDIT),
            ..self
        }
    }
}

/// One capability request to resolve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionRequest {
    /// Requesting origin (full URL accepted; canonicalized).
    pub origin: String,
    pub kind: Capability,
    /// Top-level page origin when the requester is embedded;
    /// `None` for a top-level request (or see `embedded`).
    pub top_level_origin: Option<String>,
    /// The requester is embedded but the top-level origin is
    /// unknown: sensitive capabilities block.
    pub embedded: bool,
    pub user_gesture: bool,
    pub now: u64,
}

impl PermissionRequest {
    pub fn new(origin: &str, kind: Capability, now: u64) -> Self {
        Self {
            origin: origin.to_string(),
            kind,
            top_level_origin: None,
            embedded: false,
            user_gesture: false,
            now,
        }
    }
}

/// What a request should do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermissionOutcome {
    Allow,
    Block,
    Prompt,
}

impl PermissionOutcome {
    pub fn name(self) -> &'static str {
        match self {
            PermissionOutcome::Allow => "allow",
            PermissionOutcome::Block => "block",
            PermissionOutcome::Prompt => "prompt",
        }
    }
    fn from_decision(decision: Decision) -> Self {
        match decision {
            Decision::Allow => PermissionOutcome::Allow,
            Decision::Block => PermissionOutcome::Block,
            Decision::Ask => PermissionOutcome::Prompt,
        }
    }
}

/// Which layer produced the outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermissionSource {
    InvalidOrigin,
    UnknownKind,
    InsecureContext,
    OneTime,
    Site,
    ParentDomain,
    Default,
    EmbeddedRestriction,
    GestureRequired,
}

impl PermissionSource {
    pub fn name(self) -> &'static str {
        match self {
            PermissionSource::InvalidOrigin => "invalid_origin",
            PermissionSource::UnknownKind => "unknown_kind",
            PermissionSource::InsecureContext => "insecure_context",
            PermissionSource::OneTime => "one_time",
            PermissionSource::Site => "site",
            PermissionSource::ParentDomain => "parent_domain",
            PermissionSource::Default => "default",
            PermissionSource::EmbeddedRestriction => "embedded_restriction",
            PermissionSource::GestureRequired => "gesture_required",
        }
    }
}

/// One layer of the explanation chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolutionStep {
    pub layer: &'static str,
    pub origin: Option<String>,
    pub decision: Option<Decision>,
    pub note: &'static str,
}

/// A choice offered in a permission prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromptOption {
    AllowOnce,
    AllowAlways,
    BlockOnce,
    BlockAlways,
    Dismiss,
}

impl PromptOption {
    pub fn name(self) -> &'static str {
        match self {
            PromptOption::AllowOnce => "allow_once",
            PromptOption::AllowAlways => "allow_always",
            PromptOption::BlockOnce => "block_once",
            PromptOption::BlockAlways => "block_always",
            PromptOption::Dismiss => "dismiss",
        }
    }
}

/// Everything a prompt needs, built only on a Prompt outcome.
/// `default_option` is always Block-once: pressing Enter or
/// dismissing the prompt never grants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptPlan {
    pub origin: String,
    pub host: String,
    pub kind: Capability,
    pub options: Vec<PromptOption>,
    pub default_option: PromptOption,
}

/// The resolved plan for one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionPlan {
    /// Canonical origin, `None` when the input was refused.
    pub origin: Option<String>,
    /// `None` only for an unknown capability name.
    pub kind: Option<Capability>,
    pub kind_name: String,
    pub outcome: PermissionOutcome,
    pub source: PermissionSource,
    /// Origin whose decision matched (site/parent/one-time).
    pub matched_origin: Option<String>,
    pub expires_unix: Option<u64>,
    /// `resolve` would consume a one-time decision.
    pub would_consume_one_time: bool,
    pub prompt: Option<PromptPlan>,
    pub steps: Vec<ResolutionStep>,
}

/// One bounded audit entry: canonical origin, capability,
/// outcome, source. Never a full URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionAuditEntry {
    pub at_unix: u64,
    pub origin: String,
    pub kind: String,
    pub outcome: &'static str,
    pub source: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OneTimeDecision {
    origin: String,
    kind: Capability,
    decision: Decision, // Allow or Block, never Ask
    set_unix: u64,
    expires_unix: u64,
}

/// Session-scoped planner state: one-time decisions, planner
/// defaults for unstored capabilities, and the audit ring.
/// The persistent store stays in `SitePermissions`.
#[derive(Clone, Debug)]
pub struct SessionPermissionPlanner {
    policy: PermissionPlannerPolicy,
    one_time: Vec<OneTimeDecision>,
    extra_defaults: Vec<(Capability, Decision)>,
    audit: Vec<PermissionAuditEntry>,
    audit_dropped: usize,
}

impl Default for SessionPermissionPlanner {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionPermissionPlanner {
    pub fn new() -> Self {
        Self::with_policy(PermissionPlannerPolicy::default())
    }

    pub fn with_policy(policy: PermissionPlannerPolicy) -> Self {
        Self {
            policy: policy.clamped(),
            one_time: Vec::new(),
            extra_defaults: Vec::new(),
            audit: Vec::new(),
            audit_dropped: 0,
        }
    }

    pub fn policy(&self) -> PermissionPlannerPolicy {
        self.policy
    }

    pub fn audit(&self) -> &[PermissionAuditEntry] {
        &self.audit
    }

    pub fn audit_dropped(&self) -> usize {
        self.audit_dropped
    }

    pub fn one_time_count(&self) -> usize {
        self.one_time.len()
    }

    fn log_audit(&mut self, entry: PermissionAuditEntry) {
        if self.audit.len() >= self.policy.audit_cap {
            self.audit.remove(0);
            self.audit_dropped = self.audit_dropped.saturating_add(1);
        }
        self.audit.push(entry);
    }

    /// Set the planner default for an unstored capability.
    /// Stored kinds belong to `SitePermissions::set_default`.
    /// An Allow default is refused for every unstored kind:
    /// with no persistent store or engine API behind them, a
    /// blanket Allow would be a grant nothing can revoke.
    pub fn set_extra_default(&mut self, kind: Capability, decision: Decision) -> bool {
        if kind.store_kind().is_some() || decision == Decision::Allow {
            return false;
        }
        self.extra_defaults.retain(|(k, _)| *k != kind);
        if decision != kind.builtin_default() {
            self.extra_defaults.push((kind, decision));
        }
        true
    }

    pub fn extra_default(&self, kind: Capability) -> Decision {
        self.extra_defaults
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, d)| *d)
            .unwrap_or_else(|| kind.builtin_default())
    }

    /// Record an Allow-once / Block-once decision. Refused
    /// (storing nothing) for an invalid origin, an Ask
    /// decision, or an Allow of a secure-context capability
    /// on an insecure origin. `ttl_secs` is clamped to
    /// [`MAX_ONCE_TTL_SECS`]; zero is refused.
    pub fn grant_once(
        &mut self,
        origin_input: &str,
        kind: Capability,
        decision: Decision,
        now: u64,
        ttl_secs: Option<u64>,
    ) -> bool {
        let Some(origin) = canonical_origin(origin_input) else {
            return false;
        };
        if decision == Decision::Ask
            || (decision == Decision::Allow
                && kind.requires_secure_context()
                && !origin.secure_context)
        {
            return false;
        }
        let ttl = match ttl_secs {
            None => self.policy.one_time_ttl_secs,
            Some(0) => return false,
            Some(ttl) => ttl.min(MAX_ONCE_TTL_SECS),
        };
        if now.saturating_add(ttl) <= now {
            return false;
        }
        self.one_time
            .retain(|d| !(d.origin == origin.origin && d.kind == kind));
        self.prune_expired(now);
        while self.one_time.len() >= MAX_ONE_TIME_DECISIONS {
            let oldest = self
                .one_time
                .iter()
                .enumerate()
                .min_by_key(|(_, d)| d.set_unix)
                .map(|(i, _)| i)
                .unwrap_or(0);
            self.one_time.remove(oldest);
        }
        self.one_time.push(OneTimeDecision {
            origin: origin.origin.clone(),
            kind,
            decision,
            set_unix: now,
            expires_unix: now.saturating_add(ttl),
        });
        self.log_audit(PermissionAuditEntry {
            at_unix: now,
            origin: origin.origin,
            kind: kind.name().to_string(),
            outcome: if decision == Decision::Allow {
                "grant_once_allow"
            } else {
                "grant_once_block"
            },
            source: "one_time",
        });
        true
    }

    /// Forget a one-time decision before it is consumed.
    pub fn revoke_once(&mut self, origin_input: &str, kind: Capability) -> bool {
        let Some(origin) = canonical_origin(origin_input) else {
            return false;
        };
        let before = self.one_time.len();
        self.one_time
            .retain(|d| !(d.origin == origin.origin && d.kind == kind));
        self.one_time.len() != before
    }

    /// Drop expired one-time decisions; returns how many went.
    pub fn prune_expired(&mut self, now: u64) -> usize {
        let before = self.one_time.len();
        self.one_time.retain(|d| now < d.expires_unix);
        before - self.one_time.len()
    }
}

struct LayerResult {
    decision: Decision,
    source: PermissionSource,
    matched_origin: Option<String>,
    expires_unix: Option<u64>,
    would_consume_one_time: bool,
}

impl SessionPermissionPlanner {
    /// Resolve the decision layers for one canonical origin
    /// (one-time -> site -> parent -> default), recording the
    /// explanation chain. `allow_one_time` is false when
    /// resolving a top-level origin for an embedded check, so
    /// the embedder's one-time decision is never consumed by
    /// somebody else's request.
    fn resolve_layers(
        &self,
        store: &SitePermissions,
        origin: &CanonicalOrigin,
        kind: Capability,
        now: u64,
        allow_one_time: bool,
        steps: &mut Vec<ResolutionStep>,
    ) -> LayerResult {
        if allow_one_time {
            if let Some(one) = self
                .one_time
                .iter()
                .find(|d| d.origin == origin.origin && d.kind == kind && now < d.expires_unix)
            {
                steps.push(ResolutionStep {
                    layer: "one_time",
                    origin: Some(origin.origin.clone()),
                    decision: Some(one.decision),
                    note: "unexpired one-time decision",
                });
                return LayerResult {
                    decision: one.decision,
                    source: PermissionSource::OneTime,
                    matched_origin: Some(origin.origin.clone()),
                    expires_unix: Some(one.expires_unix),
                    would_consume_one_time: true,
                };
            }
            steps.push(ResolutionStep {
                layer: "one_time",
                origin: Some(origin.origin.clone()),
                decision: None,
                note: "no live one-time decision",
            });
        }
        if let Some(store_kind) = kind.store_kind() {
            match store.entry(&origin.origin, store_kind) {
                Some(entry) if !entry.is_expired(now) => {
                    steps.push(ResolutionStep {
                        layer: "site",
                        origin: Some(origin.origin.clone()),
                        decision: Some(entry.decision),
                        note: "stored site decision",
                    });
                    return LayerResult {
                        decision: entry.decision,
                        source: PermissionSource::Site,
                        matched_origin: Some(origin.origin.clone()),
                        expires_unix: entry.expires_unix,
                        would_consume_one_time: false,
                    };
                }
                Some(_) => steps.push(ResolutionStep {
                    layer: "site",
                    origin: Some(origin.origin.clone()),
                    decision: None,
                    note: "stored site decision expired",
                }),
                None => steps.push(ResolutionStep {
                    layer: "site",
                    origin: Some(origin.origin.clone()),
                    decision: None,
                    note: "no stored site decision",
                }),
            }
            if self.policy.allow_parent_inheritance {
                for parent in parent_origins(origin) {
                    if let Some(entry) = store.entry(&parent, store_kind) {
                        if !entry.is_expired(now) {
                            steps.push(ResolutionStep {
                                layer: "parent_domain",
                                origin: Some(parent.clone()),
                                decision: Some(entry.decision),
                                note: "inherited parent-domain decision",
                            });
                            return LayerResult {
                                decision: entry.decision,
                                source: PermissionSource::ParentDomain,
                                matched_origin: Some(parent),
                                expires_unix: entry.expires_unix,
                                would_consume_one_time: false,
                            };
                        }
                    }
                }
                steps.push(ResolutionStep {
                    layer: "parent_domain",
                    origin: None,
                    decision: None,
                    note: "no parent-domain decision",
                });
            }
            let decision = store.default_for(store_kind);
            steps.push(ResolutionStep {
                layer: "default",
                origin: None,
                decision: Some(decision),
                note: "per-kind default",
            });
            LayerResult {
                decision,
                source: PermissionSource::Default,
                matched_origin: None,
                expires_unix: None,
                would_consume_one_time: false,
            }
        } else {
            let decision = self.extra_default(kind);
            steps.push(ResolutionStep {
                layer: "default",
                origin: None,
                decision: Some(decision),
                note: "planner default (no persistent store for this capability)",
            });
            LayerResult {
                decision,
                source: PermissionSource::Default,
                matched_origin: None,
                expires_unix: None,
                would_consume_one_time: false,
            }
        }
    }

    /// Plan one request. Pure: nothing is consumed, stored or
    /// audited. See the module docs for the resolution order.
    pub fn plan(&self, store: &SitePermissions, request: &PermissionRequest) -> PermissionPlan {
        let kind = request.kind;
        let mut steps: Vec<ResolutionStep> = Vec::new();
        let Some(origin) = canonical_origin(&request.origin) else {
            steps.push(ResolutionStep {
                layer: "origin",
                origin: None,
                decision: Some(Decision::Block),
                note: "origin cannot carry site permissions",
            });
            return PermissionPlan {
                origin: None,
                kind: Some(kind),
                kind_name: kind.name().to_string(),
                outcome: PermissionOutcome::Block,
                source: PermissionSource::InvalidOrigin,
                matched_origin: None,
                expires_unix: None,
                would_consume_one_time: false,
                prompt: None,
                steps,
            };
        };
        let layer = self.resolve_layers(store, &origin, kind, request.now, true, &mut steps);
        let mut decision = layer.decision;
        let mut source = layer.source;
        let mut matched_origin = layer.matched_origin;
        let mut expires_unix = layer.expires_unix;
        let mut would_consume = layer.would_consume_one_time;

        // Secure-context floor overrides every layer.
        if decision == Decision::Allow && kind.requires_secure_context() && !origin.secure_context {
            steps.push(ResolutionStep {
                layer: "secure_context",
                origin: Some(origin.origin.clone()),
                decision: Some(Decision::Block),
                note: "powerful capability on an insecure origin",
            });
            decision = Decision::Block;
            source = PermissionSource::InsecureContext;
            matched_origin = None;
            expires_unix = None;
            would_consume = false;
        }

        // Embedded (third-party) restriction: an allow must
        // hold for the top-level origin too.
        // A supplied top level that cannot be canonicalized
        // is an unknown embedder, not a top-level request:
        // fail closed rather than reading it as "not
        // embedded" and letting the requester's Allow stand.
        let top = request
            .top_level_origin
            .as_deref()
            .and_then(canonical_origin);
        let embedded = request.embedded
            || request.top_level_origin.is_some()
                && top.as_ref().is_none_or(|top| top.origin != origin.origin);
        if embedded && self.policy.embedded_requires_top_level_allow {
            let top_decision = top.as_ref().map(|top| {
                let mut top_steps = Vec::new();
                let decision = self
                    .resolve_layers(store, top, kind, request.now, false, &mut top_steps)
                    .decision;
                // An insecure top level cannot supply (or
                // prompt for) a powerful capability, so its
                // Allow/Ask never satisfies the embedded
                // check.
                if kind.requires_secure_context() && !top.secure_context {
                    Decision::Block
                } else {
                    decision
                }
            });
            let restricted = match top_decision {
                Some(Decision::Allow) => false,
                // A top-level Block also turns a requester
                // Prompt into a Block; a top-level Ask keeps
                // the requester outcome unless it was Allow.
                Some(Decision::Ask) => decision == Decision::Allow,
                _ => decision != Decision::Block,
            };
            if restricted {
                steps.push(ResolutionStep {
                    layer: "embedded",
                    origin: top.as_ref().map(|top| top.origin.clone()),
                    decision: Some(Decision::Block),
                    note: "embedded request without a top-level allow",
                });
                decision = Decision::Block;
                source = PermissionSource::EmbeddedRestriction;
                matched_origin = None;
                expires_unix = None;
                would_consume = false;
            }
        }

        // Gesture requirement downgrades an allow to a prompt.
        let gesture_required = (kind == Capability::Clipboard
            && self.policy.require_gesture_for_clipboard)
            || (kind == Capability::Autoplay && self.policy.require_gesture_for_autoplay);
        if decision == Decision::Allow && gesture_required && !request.user_gesture {
            steps.push(ResolutionStep {
                layer: "gesture",
                origin: Some(origin.origin.clone()),
                decision: Some(Decision::Ask),
                note: "allow requires a user gesture",
            });
            decision = Decision::Ask;
            source = PermissionSource::GestureRequired;
            would_consume = false;
        }

        let outcome = PermissionOutcome::from_decision(decision);
        let prompt = (outcome == PermissionOutcome::Prompt).then(|| PromptPlan {
            origin: origin.origin.clone(),
            host: origin.host.clone(),
            kind,
            options: vec![
                PromptOption::AllowOnce,
                PromptOption::AllowAlways,
                PromptOption::BlockOnce,
                PromptOption::BlockAlways,
                PromptOption::Dismiss,
            ],
            default_option: PromptOption::BlockOnce,
        });
        PermissionPlan {
            origin: Some(origin.origin),
            kind: Some(kind),
            kind_name: kind.name().to_string(),
            outcome,
            source,
            matched_origin,
            expires_unix,
            would_consume_one_time: would_consume,
            prompt,
            steps,
        }
    }

    /// Plan by capability name; an unknown name blocks
    /// (deny-by-default) instead of erroring, so a page asking
    /// for a capability this build does not know gets a clean
    /// refusal with an audit-shaped plan.
    pub fn plan_named(
        &self,
        store: &SitePermissions,
        origin: &str,
        kind_name: &str,
        top_level_origin: Option<&str>,
        user_gesture: bool,
        now: u64,
    ) -> PermissionPlan {
        match Capability::from_name(kind_name) {
            Some(kind) => self.plan(
                store,
                &PermissionRequest {
                    origin: origin.to_string(),
                    kind,
                    top_level_origin: top_level_origin.map(str::to_string),
                    embedded: false,
                    user_gesture,
                    now,
                },
            ),
            None => PermissionPlan {
                origin: canonical_origin(origin).map(|o| o.origin),
                kind: None,
                kind_name: crate::library::clean_display_text(kind_name, 64),
                outcome: PermissionOutcome::Block,
                source: PermissionSource::UnknownKind,
                matched_origin: None,
                expires_unix: None,
                would_consume_one_time: false,
                prompt: None,
                steps: vec![ResolutionStep {
                    layer: "kind",
                    origin: None,
                    decision: Some(Decision::Block),
                    note: "unknown capability",
                }],
            },
        }
    }

    /// Resolve one request for real: plan, consume the
    /// one-time decision if the plan used one, and append the
    /// bounded audit entry.
    pub fn resolve(
        &mut self,
        store: &SitePermissions,
        request: &PermissionRequest,
    ) -> PermissionPlan {
        let plan = self.plan(store, request);
        if plan.would_consume_one_time {
            if let Some(origin) = &plan.origin {
                self.one_time
                    .retain(|d| !(d.origin == *origin && d.kind == request.kind));
            }
        }
        self.prune_expired(request.now);
        self.log_audit(PermissionAuditEntry {
            at_unix: request.now,
            origin: plan
                .origin
                .clone()
                .unwrap_or_else(|| "(invalid origin)".to_string()),
            kind: plan.kind_name.clone(),
            outcome: plan.outcome.name(),
            source: plan.source.name(),
        });
        plan
    }

    /// Plan a batch (bounded; extra requests are counted as
    /// truncated, never planned).
    pub fn plan_batch(
        &self,
        store: &SitePermissions,
        requests: &[PermissionRequest],
    ) -> PermissionBatchPlan {
        let mut plans = Vec::new();
        let (mut allow, mut block, mut prompt) = (0usize, 0usize, 0usize);
        for request in requests.iter().take(MAX_PERMISSION_BATCH) {
            let plan = self.plan(store, request);
            match plan.outcome {
                PermissionOutcome::Allow => allow += 1,
                PermissionOutcome::Block => block += 1,
                PermissionOutcome::Prompt => prompt += 1,
            }
            plans.push(plan);
        }
        PermissionBatchPlan {
            truncated: requests.len().saturating_sub(MAX_PERMISSION_BATCH),
            plans,
            allow,
            block,
            prompt,
        }
    }
}

/// Batch plan result with outcome counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionBatchPlan {
    pub plans: Vec<PermissionPlan>,
    pub allow: usize,
    pub block: usize,
    pub prompt: usize,
    pub truncated: usize,
}

/// What forgetting one stored decision would fall back to --
/// the check that keeps a reset from becoming a grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResetPlan {
    pub origin: Option<String>,
    pub kind: Capability,
    pub had_site_decision: bool,
    pub fallback: Decision,
    pub fallback_source: PermissionSource,
    /// True when the reset would expose an Allow.
    pub exposes_allow: bool,
}

/// Plan a reset of one (origin, kind) decision without
/// applying it.
pub fn plan_reset(
    planner: &SessionPermissionPlanner,
    store: &SitePermissions,
    origin_input: &str,
    kind: Capability,
    now: u64,
) -> ResetPlan {
    let Some(origin) = canonical_origin(origin_input) else {
        return ResetPlan {
            origin: None,
            kind,
            had_site_decision: false,
            fallback: Decision::Block,
            fallback_source: PermissionSource::InvalidOrigin,
            exposes_allow: false,
        };
    };
    let had_site_decision = kind
        .store_kind()
        .and_then(|k| store.entry(&origin.origin, k))
        .is_some_and(|e| !e.is_expired(now));
    // Fallback: a live one-time decision first (it is what
    // the next request would actually use, and resetting
    // the stored decision does not consume it), then parent
    // inheritance (when enabled), else the default, with
    // the secure-context floor applied.
    let mut fallback = planner
        .one_time
        .iter()
        .find(|d| d.origin == origin.origin && d.kind == kind && now < d.expires_unix)
        .map(|d| d.decision);
    let mut fallback_source = if fallback.is_some() {
        PermissionSource::OneTime
    } else {
        PermissionSource::Default
    };
    if fallback.is_none() && planner.policy.allow_parent_inheritance {
        if let Some(store_kind) = kind.store_kind() {
            for parent in parent_origins(&origin) {
                if let Some(entry) = store.entry(&parent, store_kind) {
                    if !entry.is_expired(now) {
                        fallback = Some(entry.decision);
                        fallback_source = PermissionSource::ParentDomain;
                        break;
                    }
                }
            }
        }
    }
    let fallback = fallback.unwrap_or_else(|| match kind.store_kind() {
        Some(store_kind) => store.default_for(store_kind),
        None => planner.extra_default(kind),
    });
    let (fallback, fallback_source) = if fallback == Decision::Allow
        && kind.requires_secure_context()
        && !origin.secure_context
    {
        (Decision::Block, PermissionSource::InsecureContext)
    } else {
        (fallback, fallback_source)
    };
    ResetPlan {
        origin: Some(origin.origin),
        kind,
        had_site_decision,
        fallback,
        fallback_source,
        exposes_allow: fallback == Decision::Allow,
    }
}

/// One stored decision in an expiry sweep.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpiryRow {
    pub origin: String,
    pub kind: Capability,
    pub decision: Decision,
    pub expires_unix: u64,
}

/// Expiry sweep plan: what already lapsed and what lapses
/// within the window. Rows are capped; counts are complete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpirySweepPlan {
    pub total_entries: usize,
    pub expired: Vec<ExpiryRow>,
    pub expired_count: usize,
    pub expiring_soon: Vec<ExpiryRow>,
    pub expiring_soon_count: usize,
    pub never_expires: usize,
}

pub fn plan_expiry_sweep(store: &SitePermissions, now: u64, within_secs: u64) -> ExpirySweepPlan {
    let within_secs = within_secs.min(MAX_TTL_SECS);
    let mut plan = ExpirySweepPlan {
        total_entries: store.len(),
        expired: Vec::new(),
        expired_count: 0,
        expiring_soon: Vec::new(),
        expiring_soon_count: 0,
        never_expires: 0,
    };
    let mut rows: Vec<ExpiryRow> = store
        .entries()
        .iter()
        .filter_map(|entry| {
            entry.expires_unix.map(|expires_unix| ExpiryRow {
                origin: entry.origin.clone(),
                kind: Capability::from_store_kind(entry.kind),
                decision: entry.decision,
                expires_unix,
            })
        })
        .collect();
    plan.never_expires = plan.total_entries - rows.len();
    rows.sort_by(|a, b| {
        a.expires_unix
            .cmp(&b.expires_unix)
            .then(a.origin.cmp(&b.origin))
            .then(a.kind.cmp(&b.kind))
    });
    for row in rows {
        if row.expires_unix <= now {
            plan.expired_count += 1;
            if plan.expired.len() < MAX_EXPIRY_ROWS {
                plan.expired.push(row);
            }
        } else if row.expires_unix <= now.saturating_add(within_secs) {
            plan.expiring_soon_count += 1;
            if plan.expiring_soon.len() < MAX_EXPIRY_ROWS {
                plan.expiring_soon.push(row);
            }
        }
    }
    plan
}

/// Apply an expiry sweep: drop the lapsed decisions.
pub fn apply_expiry_sweep(store: &mut SitePermissions, now: u64) -> usize {
    store.prune_expired(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_700_000_000;

    fn req(origin: &str, kind: Capability) -> PermissionRequest {
        PermissionRequest::new(origin, kind, NOW)
    }

    #[test]
    fn canonical_origin_strictness() {
        let origin = canonical_origin("https://User:Pass@Example.COM:443/path?q=1#x").unwrap();
        assert_eq!(origin.origin, "https://example.com");
        assert!(origin.had_credentials);
        assert!(origin.had_path_or_query);
        assert!(origin.secure_context);
        assert_eq!(
            canonical_origin("http://example.com:8080").unwrap().port,
            Some(8080)
        );
        assert!(
            !canonical_origin("http://example.com")
                .unwrap()
                .secure_context
        );
        assert!(
            canonical_origin("http://localhost:3000")
                .unwrap()
                .secure_context
        );
        for bad in [
            "javascript:alert(1)",
            "data:text/html,hi",
            "file:///etc/passwd",
            "example.com",
            "",
            "https://exa mple.com",
            "https://exa\tmple.com",
            "https://exa\u{202e}mple.com",
            "https:\\\\example.com",
            "https://example.com\\@evil.example",
            "https://exam_ple.com",
            "https://example.com:0",
            "https://example.com:99999",
        ] {
            assert_eq!(canonical_origin(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn defaults_are_deny_by_default_for_devices() {
        let planner = SessionPermissionPlanner::new();
        let store = SitePermissions::new();
        for kind in [
            Capability::Midi,
            Capability::Usb,
            Capability::Serial,
            Capability::Bluetooth,
            Capability::Autoplay,
        ] {
            let plan = planner.plan(&store, &req("https://example.com", kind));
            assert_eq!(plan.outcome, PermissionOutcome::Block, "{}", kind.name());
            assert_eq!(plan.source, PermissionSource::Default);
            assert!(plan.prompt.is_none());
        }
        let plan = planner.plan(&store, &req("https://example.com", Capability::Camera));
        assert_eq!(plan.outcome, PermissionOutcome::Prompt);
        let prompt = plan.prompt.unwrap();
        assert_eq!(prompt.default_option, PromptOption::BlockOnce);
        assert_eq!(prompt.host, "example.com");
        // Unknown capability blocks, never prompts.
        let plan = planner.plan_named(&store, "https://example.com", "webcam", None, false, NOW);
        assert_eq!(plan.outcome, PermissionOutcome::Block);
        assert_eq!(plan.source, PermissionSource::UnknownKind);
        assert_eq!(plan.kind, None);
        // Aliases resolve.
        assert_eq!(Capability::from_name("mic"), Some(Capability::Microphone));
        assert_eq!(
            Capability::from_name("geolocation"),
            Some(Capability::Location)
        );
    }

    #[test]
    fn site_decision_expiry_and_insecure_floor() {
        let planner = SessionPermissionPlanner::new();
        let mut store = SitePermissions::new();
        assert!(store.set(
            "https://meet.example",
            PermissionKind::Camera,
            Decision::Allow,
            NOW,
            Some(3600)
        ));
        let plan = planner.plan(
            &store,
            &req("https://meet.example/room", Capability::Camera),
        );
        assert_eq!(plan.outcome, PermissionOutcome::Allow);
        assert_eq!(plan.source, PermissionSource::Site);
        assert_eq!(plan.expires_unix, Some(NOW + 3600));
        // After expiry the default (Ask) applies again.
        let mut later = req("https://meet.example", Capability::Camera);
        later.now = NOW + 3600;
        let plan = planner.plan(&store, &later);
        assert_eq!(plan.outcome, PermissionOutcome::Prompt);
        assert_eq!(plan.source, PermissionSource::Default);
        assert!(plan.steps.iter().any(|s| s.note.contains("expired")));
        // Inherited Allow still blocks on an insecure origin.
        store.set_default(PermissionKind::Location, Decision::Allow);
        let plan = planner.plan(&store, &req("http://example.com", Capability::Location));
        assert_eq!(plan.outcome, PermissionOutcome::Block);
        assert_eq!(plan.source, PermissionSource::InsecureContext);
        // Invalid origin blocks with no matched origin.
        let plan = planner.plan(&store, &req("file:///etc", Capability::Camera));
        assert_eq!(plan.outcome, PermissionOutcome::Block);
        assert_eq!(plan.source, PermissionSource::InvalidOrigin);
        assert_eq!(plan.origin, None);
    }

    #[test]
    fn one_time_decisions_peek_consume_and_expire() {
        let mut planner = SessionPermissionPlanner::new();
        let mut store = SitePermissions::new();
        assert!(store.set(
            "https://example.com",
            PermissionKind::Camera,
            Decision::Block,
            NOW,
            None
        ));
        // Allow-once beats the stored Block for one request.
        assert!(planner.grant_once(
            "https://example.com/page",
            Capability::Camera,
            Decision::Allow,
            NOW,
            Some(600)
        ));
        let plan = planner.plan(&store, &req("https://example.com", Capability::Camera));
        assert_eq!(plan.outcome, PermissionOutcome::Allow);
        assert_eq!(plan.source, PermissionSource::OneTime);
        assert!(plan.would_consume_one_time);
        // Planning did not consume it.
        assert_eq!(planner.one_time_count(), 1);
        let plan = planner.resolve(&store, &req("https://example.com", Capability::Camera));
        assert_eq!(plan.outcome, PermissionOutcome::Allow);
        assert_eq!(planner.one_time_count(), 0);
        // Next request falls back to the stored Block.
        let plan = planner.resolve(&store, &req("https://example.com", Capability::Camera));
        assert_eq!(plan.outcome, PermissionOutcome::Block);
        assert_eq!(plan.source, PermissionSource::Site);
        // Block-once beats a stored Allow.
        assert!(store.set(
            "https://example.com",
            PermissionKind::Microphone,
            Decision::Allow,
            NOW,
            None
        ));
        assert!(planner.grant_once(
            "https://example.com",
            Capability::Microphone,
            Decision::Block,
            NOW,
            None
        ));
        let plan = planner.resolve(&store, &req("https://example.com", Capability::Microphone));
        assert_eq!(plan.outcome, PermissionOutcome::Block);
        assert_eq!(plan.source, PermissionSource::OneTime);
        // Refusals: Ask, zero TTL, insecure Allow, bad origin.
        assert!(!planner.grant_once(
            "https://example.com",
            Capability::Camera,
            Decision::Ask,
            NOW,
            None
        ));
        assert!(!planner.grant_once(
            "https://example.com",
            Capability::Camera,
            Decision::Allow,
            NOW,
            Some(0)
        ));
        assert!(!planner.grant_once(
            "http://example.com",
            Capability::Camera,
            Decision::Allow,
            NOW,
            None
        ));
        assert!(!planner.grant_once(
            "javascript:alert(1)",
            Capability::Camera,
            Decision::Block,
            NOW,
            None
        ));
        // TTL clamps to the one-hour cap and expiry prunes.
        assert!(planner.grant_once(
            "https://example.com",
            Capability::Location,
            Decision::Allow,
            NOW,
            Some(u64::MAX)
        ));
        let mut later = req("https://example.com", Capability::Location);
        later.now = NOW + MAX_ONCE_TTL_SECS;
        let plan = planner.plan(&store, &later);
        assert_eq!(plan.outcome, PermissionOutcome::Prompt); // lapsed to default
        assert_eq!(planner.prune_expired(NOW + MAX_ONCE_TTL_SECS), 1);
        // Revoke before consumption.
        assert!(planner.grant_once(
            "https://example.com",
            Capability::Location,
            Decision::Block,
            NOW,
            None
        ));
        assert!(planner.revoke_once("https://example.com/x", Capability::Location));
        assert!(!planner.revoke_once("https://example.com", Capability::Location));
    }

    #[test]
    fn parent_inheritance_opt_in_and_suffix_guards() {
        let mut store = SitePermissions::new();
        assert!(store.set(
            "https://example.com",
            PermissionKind::Notifications,
            Decision::Allow,
            NOW,
            None
        ));
        // Off by default: subdomain does not inherit.
        let planner = SessionPermissionPlanner::new();
        let plan = planner.plan(
            &store,
            &req("https://app.example.com", Capability::Notifications),
        );
        assert_eq!(plan.outcome, PermissionOutcome::Prompt);
        // Opted in: inherits, with the matched parent named.
        let planner = SessionPermissionPlanner::with_policy(PermissionPlannerPolicy {
            allow_parent_inheritance: true,
            ..PermissionPlannerPolicy::default()
        });
        let plan = planner.plan(
            &store,
            &req("https://app.example.com", Capability::Notifications),
        );
        assert_eq!(plan.outcome, PermissionOutcome::Allow);
        assert_eq!(plan.source, PermissionSource::ParentDomain);
        assert_eq!(plan.matched_origin.as_deref(), Some("https://example.com"));
        // Exact decision beats the parent.
        assert!(store.set(
            "https://app.example.com",
            PermissionKind::Notifications,
            Decision::Block,
            NOW,
            None
        ));
        let plan = planner.plan(
            &store,
            &req("https://app.example.com", Capability::Notifications),
        );
        assert_eq!(plan.outcome, PermissionOutcome::Block);
        assert_eq!(plan.source, PermissionSource::Site);
        // No cross-scheme inheritance.
        let plan = planner.plan(
            &store,
            &req("http://other.example.com", Capability::Notifications),
        );
        assert_ne!(plan.source, PermissionSource::ParentDomain);
        // Parent computation guards.
        let parents = |url: &str| parent_origins(&canonical_origin(url).unwrap());
        assert_eq!(
            parents("https://a.b.example.com"),
            vec!["https://b.example.com", "https://example.com"]
        );
        assert_eq!(
            parents("https://app.example.co.uk"),
            vec!["https://example.co.uk"]
        );
        assert!(parents("https://example.com").is_empty());
        assert!(parents("https://127.0.0.1:8080").is_empty());
        assert!(parents("https://[::1]:8080").is_empty());
        assert!(parents("http://dev.localhost").is_empty());
        assert_eq!(
            parents("https://app.example.com:8443"),
            vec!["https://example.com:8443"]
        );
    }

    #[test]
    fn embedded_and_gesture_restrictions() {
        let planner = SessionPermissionPlanner::new();
        let mut store = SitePermissions::new();
        assert!(store.set(
            "https://embed.example",
            PermissionKind::Camera,
            Decision::Allow,
            NOW,
            None
        ));
        // Embedded in a top-level origin that has not allowed:
        // blocked even though the embedder itself is allowed.
        let mut request = req("https://embed.example", Capability::Camera);
        request.top_level_origin = Some("https://news.example/article".into());
        let plan = planner.plan(&store, &request);
        assert_eq!(plan.outcome, PermissionOutcome::Block);
        assert_eq!(plan.source, PermissionSource::EmbeddedRestriction);
        // Top-level also allows: the allow stands.
        assert!(store.set(
            "https://news.example",
            PermissionKind::Camera,
            Decision::Allow,
            NOW,
            None
        ));
        let plan = planner.plan(&store, &request);
        assert_eq!(plan.outcome, PermissionOutcome::Allow);
        // Same-origin top level is not embedded.
        let mut request = req("https://embed.example", Capability::Camera);
        request.top_level_origin = Some("https://embed.example/page".into());
        assert_eq!(
            planner.plan(&store, &request).outcome,
            PermissionOutcome::Allow
        );
        // Embedded with unknown top level blocks.
        let mut request = req("https://embed.example", Capability::Camera);
        request.embedded = true;
        assert_eq!(
            planner.plan(&store, &request).outcome,
            PermissionOutcome::Block
        );
        // Clipboard allow needs a gesture by default.
        assert!(store.set(
            "https://example.com",
            PermissionKind::Clipboard,
            Decision::Allow,
            NOW,
            None
        ));
        let plan = planner.plan(&store, &req("https://example.com", Capability::Clipboard));
        assert_eq!(plan.outcome, PermissionOutcome::Prompt);
        assert_eq!(plan.source, PermissionSource::GestureRequired);
        let mut request = req("https://example.com", Capability::Clipboard);
        request.user_gesture = true;
        assert_eq!(
            planner.plan(&store, &request).outcome,
            PermissionOutcome::Allow
        );
    }

    #[test]
    fn extra_defaults_cannot_allow() {
        let mut planner = SessionPermissionPlanner::new();
        let store = SitePermissions::new();
        assert!(!planner.set_extra_default(Capability::Usb, Decision::Allow));
        assert!(!planner.set_extra_default(Capability::Camera, Decision::Block));
        assert!(planner.set_extra_default(Capability::Sensors, Decision::Block));
        let plan = planner.plan(&store, &req("https://example.com", Capability::Sensors));
        assert_eq!(plan.outcome, PermissionOutcome::Block);
        assert_eq!(plan.source, PermissionSource::Default);
        // A one-time allow still works for a device kind.
        assert!(planner.grant_once(
            "https://example.com",
            Capability::Usb,
            Decision::Allow,
            NOW,
            None
        ));
        let plan = planner.resolve(&store, &req("https://example.com", Capability::Usb));
        assert_eq!(plan.outcome, PermissionOutcome::Allow);
        assert_eq!(plan.source, PermissionSource::OneTime);
    }

    #[test]
    fn audit_is_bounded_and_origin_only() {
        let mut planner = SessionPermissionPlanner::with_policy(PermissionPlannerPolicy {
            audit_cap: 5,
            ..PermissionPlannerPolicy::default()
        });
        let store = SitePermissions::new();
        for i in 0..12 {
            let mut request = req(
                &format!("https://user:pass@s{i}.example/secret?token=x"),
                Capability::Camera,
            );
            request.now = NOW + i;
            planner.resolve(&store, &request);
        }
        assert_eq!(planner.audit().len(), 5);
        assert_eq!(planner.audit_dropped(), 7);
        assert!(planner
            .audit()
            .iter()
            .all(|e| !e.origin.contains("pass") && !e.origin.contains("secret")));
        // Planning alone writes no audit.
        let before = planner.audit().len();
        planner.plan(&store, &req("https://example.com", Capability::Camera));
        assert_eq!(planner.audit().len(), before);
    }

    #[test]
    fn batch_reset_and_expiry_sweep() {
        let planner = SessionPermissionPlanner::new();
        let mut store = SitePermissions::new();
        assert!(store.set(
            "https://a.example",
            PermissionKind::Camera,
            Decision::Allow,
            NOW,
            Some(100)
        ));
        assert!(store.set(
            "https://b.example",
            PermissionKind::Camera,
            Decision::Block,
            NOW,
            Some(100_000)
        ));
        assert!(store.set(
            "https://c.example",
            PermissionKind::Microphone,
            Decision::Allow,
            NOW,
            None
        ));
        let requests: Vec<PermissionRequest> = (0..600)
            .map(|_| req("https://a.example", Capability::Camera))
            .collect();
        let batch = planner.plan_batch(&store, &requests);
        assert_eq!(batch.plans.len(), MAX_PERMISSION_BATCH);
        assert_eq!(batch.truncated, 600 - MAX_PERMISSION_BATCH);
        assert_eq!(batch.allow, MAX_PERMISSION_BATCH);

        // Reset planning: fallback exposure is explicit.
        store.set_default(PermissionKind::Camera, Decision::Allow);
        let reset = plan_reset(
            &planner,
            &store,
            "https://b.example",
            Capability::Camera,
            NOW,
        );
        assert!(reset.had_site_decision);
        assert_eq!(reset.fallback, Decision::Allow);
        assert!(reset.exposes_allow);
        let reset = plan_reset(&planner, &store, "not a url", Capability::Camera, NOW);
        assert_eq!(reset.origin, None);
        assert!(!reset.exposes_allow);

        // Expiry sweep at NOW+200: a.example lapsed, b.example
        // is within a day, c.example never expires.
        let sweep = plan_expiry_sweep(&store, NOW + 200, 86_400);
        assert_eq!(sweep.total_entries, 3);
        assert_eq!(sweep.expired_count, 1);
        assert_eq!(sweep.expired[0].origin, "https://a.example");
        assert_eq!(sweep.expiring_soon_count, 0);
        let sweep = plan_expiry_sweep(&store, NOW + 200, 200_000);
        assert_eq!(sweep.expiring_soon_count, 1);
        assert_eq!(sweep.never_expires, 1);
        assert_eq!(apply_expiry_sweep(&mut store, NOW + 200), 1);
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn one_time_cap_evicts_oldest() {
        let mut planner = SessionPermissionPlanner::new();
        for i in 0..MAX_ONE_TIME_DECISIONS {
            assert!(planner.grant_once(
                &format!("https://s{i}.example"),
                Capability::Camera,
                Decision::Block,
                NOW + i as u64,
                None
            ));
        }
        assert_eq!(planner.one_time_count(), MAX_ONE_TIME_DECISIONS);
        assert!(planner.grant_once(
            "https://new.example",
            Capability::Camera,
            Decision::Block,
            NOW + 300,
            None
        ));
        assert_eq!(planner.one_time_count(), MAX_ONE_TIME_DECISIONS);
        // The oldest (s0) was evicted; the newest is live.
        let store = SitePermissions::new();
        let mut request = req("https://s0.example", Capability::Camera);
        request.now = NOW + 300;
        assert_eq!(
            planner.plan(&store, &request).source,
            PermissionSource::Default
        );
        let mut request = req("https://new.example", Capability::Camera);
        request.now = NOW + 300;
        assert_eq!(
            planner.plan(&store, &request).source,
            PermissionSource::OneTime
        );
    }

    #[test]
    fn chief0100_parent_inheritance_never_reaches_public_suffix() {
        let parents = |url: &str| parent_origins(&canonical_origin(url).unwrap());
        // Private suffix: alice.github.io is registrable, so
        // nothing above it may be inherited from.
        assert!(parents("https://alice.github.io").is_empty());
        assert_eq!(
            parents("https://www.alice.github.io"),
            vec!["https://alice.github.io"]
        );
        // Wildcard suffix: example.ck is itself a suffix.
        assert!(parents("https://app.example.ck").is_empty());
        assert_eq!(
            parents("https://www.app.example.ck"),
            vec!["https://app.example.ck"]
        );
        // Exception rule: city.kobe.jp is registrable,
        // kobe.jp above it is not an inheritable parent.
        assert_eq!(
            parents("https://www.city.kobe.jp"),
            vec!["https://city.kobe.jp"]
        );
        assert!(parents("https://b.c.kobe.jp").is_empty());
        // A planted Allow on the suffix itself must not widen.
        let mut store = SitePermissions::new();
        assert!(store.set(
            "https://github.io",
            PermissionKind::Camera,
            Decision::Allow,
            NOW,
            None
        ));
        let planner = SessionPermissionPlanner::with_policy(PermissionPlannerPolicy {
            allow_parent_inheritance: true,
            ..PermissionPlannerPolicy::default()
        });
        let plan = planner.plan(&store, &req("https://alice.github.io", Capability::Camera));
        assert_eq!(plan.outcome, PermissionOutcome::Prompt);
        assert_eq!(plan.source, PermissionSource::Default);
    }

    #[test]
    fn chief0100_embedded_invalid_or_insecure_top_fails_closed() {
        let planner = SessionPermissionPlanner::new();
        let mut store = SitePermissions::new();
        assert!(store.set(
            "https://embed.example",
            PermissionKind::Camera,
            Decision::Allow,
            NOW,
            None
        ));
        // A supplied top level that cannot be canonicalized is
        // an unknown embedder, not a top-level request.
        for top in ["javascript:alert(1)", "not a url", "https://exa mple.com"] {
            let mut request = req("https://embed.example", Capability::Camera);
            request.top_level_origin = Some(top.into());
            let plan = planner.plan(&store, &request);
            assert_eq!(plan.outcome, PermissionOutcome::Block, "{top}");
            assert_eq!(plan.source, PermissionSource::EmbeddedRestriction);
        }
        // An insecure top level cannot supply the Allow an
        // embedded powerful capability needs, even when the
        // stored/default decision for it says Allow/Ask.
        store.set_default(PermissionKind::Camera, Decision::Allow);
        let mut request = req("https://embed.example", Capability::Camera);
        request.top_level_origin = Some("http://news.example/article".into());
        let plan = planner.plan(&store, &request);
        assert_eq!(plan.outcome, PermissionOutcome::Block);
        assert_eq!(plan.source, PermissionSource::EmbeddedRestriction);
    }

    #[test]
    fn chief0100_reset_plan_and_grant_once_ceiling() {
        // Reset fallback must account for a live one-time
        // decision: it is what the next request would use.
        let mut planner = SessionPermissionPlanner::new();
        let mut store = SitePermissions::new();
        assert!(store.set(
            "https://example.com",
            PermissionKind::Camera,
            Decision::Block,
            NOW,
            None
        ));
        assert!(planner.grant_once(
            "https://example.com",
            Capability::Camera,
            Decision::Allow,
            NOW,
            Some(600)
        ));
        let reset = plan_reset(
            &planner,
            &store,
            "https://example.com",
            Capability::Camera,
            NOW,
        );
        assert_eq!(reset.fallback, Decision::Allow);
        assert_eq!(reset.fallback_source, PermissionSource::OneTime);
        assert!(reset.exposes_allow);
        // One-time Block likewise hides a default Allow.
        let mut planner = SessionPermissionPlanner::new();
        store.set_default(PermissionKind::Camera, Decision::Allow);
        assert!(planner.grant_once(
            "https://example.com",
            Capability::Camera,
            Decision::Block,
            NOW,
            Some(600)
        ));
        let reset = plan_reset(
            &planner,
            &store,
            "https://example.com",
            Capability::Camera,
            NOW,
        );
        assert_eq!(reset.fallback, Decision::Block);
        assert!(!reset.exposes_allow);
        // Grant at the clock ceiling would already be lapsed.
        let mut planner = SessionPermissionPlanner::new();
        assert!(!planner.grant_once(
            "https://example.com",
            Capability::Camera,
            Decision::Allow,
            u64::MAX,
            Some(60)
        ));
        assert_eq!(planner.one_time_count(), 0);
    }
}
