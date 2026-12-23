//! Reporting API client model: CSP violation reporting,
//! COOP/COEP `report-to`, deprecation/intervention/crash
//! reports, and Network Error Logging (NEL).
//!
//! Before this module a site that deployed reporting got
//! nothing: `web_security` parsed CSP `report-uri` /
//! `report-to` and ignored them, `transport_security` parsed
//! COOP/COEP `report-to` for completeness only, and GAPS.md
//! listed "no reporting client" for both. This module is the
//! deterministic client core the fetch/engine layer drives:
//!
//! * Endpoint-group discovery: the structured
//!   `Reporting-Endpoints` dictionary header and the legacy
//!   JSON `Report-To` header, with bounded hostile-input
//!   refusal (caps on header bytes, groups, endpoints,
//!   duplicate names/URLs, control characters), https-only
//!   endpoint URLs (http only for loopback development),
//!   credentials/fragments refused, `max_age` expiry, and
//!   `include_subdomains` origin scoping.
//! * NEL policy parsing (`NEL` header JSON: `report_to`,
//!   `max_age`, `include_subdomains`, `success_fraction`,
//!   `failure_fraction`) with deterministic sampling.
//! * Report construction for `csp-violation`, `coop`,
//!   `coep`, `deprecation`, `intervention`, `crash`, and
//!   `network-error` bodies, with privacy redaction applied
//!   at construction: credentials and fragments never enter
//!   a report, a cross-origin blocked URI is reduced to its
//!   origin, `data:`/`blob:` reduce to the scheme, and
//!   sample/message/policy fields are capped.
//! * A bounded per-origin queue with dedupe coalescing
//!   (identical reports inside the window fold into a count
//!   instead of flooding the endpoint), per-origin and total
//!   caps with named drops, and report expiry.
//! * Delivery planning: due reports grouped by
//!   (origin, group), endpoint selection by priority then
//!   deterministic weighted choice, batch caps by count and
//!   serialized bytes, `application/reports+json` bodies
//!   with per-report `age`/`expires`, and the legacy CSP
//!   `application/csp-report` shape for `report-uri`.
//! * Delivery outcomes: 2xx completes, 410 removes the
//!   endpoint (and the group when it empties), 429/5xx and
//!   transport failures retry with exponential backoff and
//!   deterministic jitter up to an attempt cap, other 4xx
//!   drop. In-flight reports are never double-planned.
//! * Bounded persistence of groups, NEL policies, queue,
//!   and counters, re-validated whole on load (caps,
//!   duplicate IDs/groups, unknown lines, tampered fields
//!   all refuse; nothing partially loads).
//!
//! Honest limits: this model decides, queues, and plans; it
//! transmits nothing itself. The engine still has to call
//! [`ReportingClient::enqueue`] at each violation site and
//! the fetch layer has to execute [`DeliveryPlan`]s and
//! report outcomes back. Caps, the dedupe window, batch
//! sizes, and backoff constants are labelled subset choices
//! in the spirit of the Reporting API, not a claim of
//! Chrome-exact behaviour. No telemetry: reports go only to
//! endpoints the visited origin itself declared, exactly as
//! the web platform specifies, and clearing an origin's
//! site data should call [`ReportingClient::clear_origin`].

use crate::extensions::{parse_json_capped, Json};
use crate::import_export::json_escape;
use crate::url::{is_local_host, parse_absolute};

/// Hostile-input caps (labelled subset choices).
pub const MAX_REPORTING_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_ENDPOINT_GROUPS_PER_ORIGIN: usize = 16;
pub const MAX_ENDPOINTS_PER_GROUP: usize = 8;
pub const MAX_GROUP_NAME_CHARS: usize = 64;
pub const MAX_ENDPOINT_URL_BYTES: usize = 2048;
pub const MAX_GROUP_MAX_AGE_SECS: u64 = 365 * 24 * 3600;
pub const MAX_QUEUED_REPORTS_TOTAL: usize = 512;
pub const MAX_QUEUED_REPORTS_PER_ORIGIN: usize = 128;
pub const MAX_REPORT_FIELD_CHARS: usize = 1024;
pub const MAX_REPORT_SAMPLE_CHARS: usize = 40;
pub const MAX_POLICY_CHARS: usize = 4096;
pub const REPORT_DEDUPE_WINDOW_MS: u64 = 60_000;
pub const REPORT_MAX_AGE_MS: u64 = 24 * 3600 * 1000;
pub const MAX_DELIVERY_BATCH_REPORTS: usize = 32;
pub const MAX_DELIVERY_BATCH_BYTES: usize = 64 * 1024;
pub const MAX_DELIVERY_ATTEMPTS: u32 = 5;
pub const DELIVERY_BACKOFF_BASE_MS: u64 = 30_000;
pub const DELIVERY_BACKOFF_MAX_MS: u64 = 3600 * 1000;
pub const MAX_REPORTING_STATE_BYTES: usize = 1024 * 1024;
/// Default group lifetime when a header declares none
/// (Reporting-Endpoints groups live for the origin until
/// replaced; the model still bounds them).
pub const DEFAULT_GROUP_MAX_AGE_SECS: u64 = 7 * 24 * 3600;

/// One non-fatal problem found while parsing a header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportingDiagnostic {
    pub message: String,
}

fn diag(message: impl Into<String>) -> ReportingDiagnostic {
    ReportingDiagnostic {
        message: message.into(),
    }
}

/// A single delivery endpoint inside a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportingEndpoint {
    pub url: String,
    /// Lower wins; only the lowest priority tier is used
    /// while any endpoint in it remains.
    pub priority: u32,
    /// Relative share within the priority tier.
    pub weight: u32,
}

/// An endpoint group declared by one origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointGroup {
    /// Serialized origin (`https://example.com`) that
    /// declared the group.
    pub origin: String,
    pub name: String,
    pub endpoints: Vec<ReportingEndpoint>,
    pub include_subdomains: bool,
    pub declared_at_ms: u64,
    pub expires_at_ms: u64,
}

impl EndpointGroup {
    pub fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }
    /// Whether this group may receive reports generated by
    /// `report_origin` (exact origin, or a subdomain of the
    /// declaring host when `include_subdomains` is set and
    /// the scheme matches).
    pub fn applies_to(&self, report_origin: &str) -> bool {
        if self.origin == report_origin {
            return true;
        }
        if !self.include_subdomains {
            return false;
        }
        let (Some(decl), Some(rep)) = (parse_absolute(&self.origin), parse_absolute(report_origin))
        else {
            return false;
        };
        decl.scheme == rep.scheme
            && decl.port == rep.port
            && rep
                .host
                .strip_suffix(&decl.host)
                .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1)
    }
}

/// A parsed `NEL` header policy for one origin.
#[derive(Clone, Debug, PartialEq)]
pub struct NelPolicy {
    pub origin: String,
    pub report_to: String,
    pub include_subdomains: bool,
    pub success_fraction: f64,
    pub failure_fraction: f64,
    pub declared_at_ms: u64,
    pub expires_at_ms: u64,
}

/// The report types this client can queue. Labels are the
/// Reporting API `type` strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReportType {
    CspViolation,
    Coop,
    Coep,
    Deprecation,
    Intervention,
    Crash,
    NetworkError,
}

impl ReportType {
    pub fn label(self) -> &'static str {
        match self {
            ReportType::CspViolation => "csp-violation",
            ReportType::Coop => "coop",
            ReportType::Coep => "coep",
            ReportType::Deprecation => "deprecation",
            ReportType::Intervention => "intervention",
            ReportType::Crash => "crash",
            ReportType::NetworkError => "network-error",
        }
    }
    pub fn from_label(label: &str) -> Option<Self> {
        Some(match label {
            "csp-violation" => ReportType::CspViolation,
            "coop" => ReportType::Coop,
            "coep" => ReportType::Coep,
            "deprecation" => ReportType::Deprecation,
            "intervention" => ReportType::Intervention,
            "crash" => ReportType::Crash,
            "network-error" => ReportType::NetworkError,
            _ => return None,
        })
    }
}

/// Whether the policy that produced a report was enforced
/// or report-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    Enforce,
    Report,
}

impl Disposition {
    pub fn label(self) -> &'static str {
        match self {
            Disposition::Enforce => "enforce",
            Disposition::Report => "report",
        }
    }
}

/// Typed report bodies. Construct through the `ReportBody`
/// constructors (or [`ReportInput`]) so redaction/caps run;
/// fields are public for the engine's convenience but the
/// client re-sanitizes on enqueue regardless.
#[derive(Clone, Debug, PartialEq)]
pub enum ReportBody {
    CspViolation {
        blocked_uri: String,
        disposition: Disposition,
        document_uri: String,
        effective_directive: String,
        original_policy: String,
        referrer: String,
        sample: String,
        source_file: String,
        status_code: u16,
        line_number: u32,
        column_number: u32,
    },
    Coop {
        disposition: Disposition,
        effective_policy: String,
        blocked_url: String,
    },
    Coep {
        disposition: Disposition,
        effective_policy: String,
        blocked_url: String,
        destination: String,
    },
    Deprecation {
        id: String,
        anticipated_removal_ms: Option<u64>,
        message: String,
        source_file: String,
        line_number: u32,
        column_number: u32,
    },
    Intervention {
        id: String,
        message: String,
        source_file: String,
        line_number: u32,
        column_number: u32,
    },
    Crash {
        reason: CrashReason,
    },
    NetworkError {
        elapsed_ms: u64,
        phase: NelPhase,
        error_type: String,
        status_code: Option<u16>,
        protocol: String,
        referrer: String,
        sampling_fraction: f64,
        server_ip: String,
        url: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrashReason {
    Oom,
    Unresponsive,
}

impl CrashReason {
    pub fn label(self) -> &'static str {
        match self {
            CrashReason::Oom => "oom",
            CrashReason::Unresponsive => "unresponsive",
        }
    }
}

/// NEL failure phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NelPhase {
    Dns,
    Connection,
    Application,
    Unknown,
}

impl NelPhase {
    pub fn label(self) -> &'static str {
        match self {
            NelPhase::Dns => "dns",
            NelPhase::Connection => "connection",
            NelPhase::Application => "application",
            NelPhase::Unknown => "unknown",
        }
    }
    fn from_label(label: &str) -> Option<Self> {
        Some(match label {
            "dns" => NelPhase::Dns,
            "connection" => NelPhase::Connection,
            "application" => NelPhase::Application,
            "unknown" => NelPhase::Unknown,
            _ => return None,
        })
    }
}

impl ReportBody {
    pub fn report_type(&self) -> ReportType {
        match self {
            ReportBody::CspViolation { .. } => ReportType::CspViolation,
            ReportBody::Coop { .. } => ReportType::Coop,
            ReportBody::Coep { .. } => ReportType::Coep,
            ReportBody::Deprecation { .. } => ReportType::Deprecation,
            ReportBody::Intervention { .. } => ReportType::Intervention,
            ReportBody::Crash { .. } => ReportType::Crash,
            ReportBody::NetworkError { .. } => ReportType::NetworkError,
        }
    }
}

/// One report handed to [`ReportingClient::enqueue`].
#[derive(Clone, Debug, PartialEq)]
pub struct ReportInput {
    /// Origin of the document/request that generated it.
    pub origin: String,
    /// Endpoint group name it should be delivered to.
    pub group: String,
    /// Document URL the report is about (redacted on queue).
    pub url: String,
    pub user_agent: String,
    pub body: ReportBody,
}

/// A queued report with delivery bookkeeping.
#[derive(Clone, Debug, PartialEq)]
pub struct QueuedReport {
    pub id: u64,
    pub origin: String,
    pub group: String,
    pub url: String,
    pub user_agent: String,
    pub body: ReportBody,
    pub queued_at_ms: u64,
    /// Identical reports coalesced into this one.
    pub coalesced_count: u32,
    pub attempts: u32,
    pub next_attempt_ms: u64,
    pub in_flight: bool,
}

/// Why a report was not queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    UnknownGroup,
    GroupExpired,
    GroupNotApplicable,
    OriginQueueFull,
    TotalQueueFull,
    InvalidOrigin,
    InvalidGroupName,
    ClockRegression,
    SampledOut,
}

impl DropReason {
    pub fn label(self) -> &'static str {
        match self {
            DropReason::UnknownGroup => "unknown endpoint group",
            DropReason::GroupExpired => "endpoint group expired",
            DropReason::GroupNotApplicable => "endpoint group does not apply to this origin",
            DropReason::OriginQueueFull => "per-origin report queue full",
            DropReason::TotalQueueFull => "total report queue full",
            DropReason::InvalidOrigin => "invalid report origin",
            DropReason::InvalidGroupName => "invalid endpoint group name",
            DropReason::ClockRegression => "clock regression refused",
            DropReason::SampledOut => "sampled out by policy fraction",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnqueueOutcome {
    Queued { id: u64 },
    Coalesced { id: u64, count: u32 },
    Dropped { reason: DropReason },
}

/// One planned HTTP delivery for the fetch layer to execute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryPlan {
    pub endpoint_url: String,
    pub origin: String,
    pub group: String,
    pub report_ids: Vec<u64>,
    pub content_type: &'static str,
    pub body_json: String,
}

/// What the fetch layer observed for a planned delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryOutcome {
    HttpStatus(u16),
    TransportFailure,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OutcomeReport {
    pub delivered: usize,
    pub retry_scheduled: usize,
    pub dropped: usize,
    pub endpoints_removed: usize,
    pub groups_removed: usize,
    pub unknown_ids: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngestReport {
    pub groups_registered: usize,
    pub nel_policy_registered: bool,
    pub diagnostics: Vec<ReportingDiagnostic>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReportingStats {
    pub queued: u64,
    pub coalesced: u64,
    pub dropped: u64,
    pub delivered: u64,
    pub retry_scheduled: u64,
    pub expired_reports: u64,
    pub expired_groups: u64,
}

// ------------------------------------------------------------ validation

fn valid_group_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= MAX_GROUP_NAME_CHARS
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
}

fn has_control(text: &str) -> bool {
    text.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f)
}

/// Validate an endpoint URL: absolute https (http only for
/// loopback), no credentials, no fragment, bounded. Returns
/// the normalized URL string.
pub fn validate_endpoint_url(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_ENDPOINT_URL_BYTES || has_control(raw) {
        return None;
    }
    if raw.contains('#') || raw.contains('\\') || raw.chars().any(|c| c.is_whitespace()) {
        return None;
    }
    // Credentials: an '@' in the authority. parse_absolute
    // strips userinfo silently; reporting endpoints must
    // refuse it by name instead of inheriting it.
    let after_scheme = raw.split_once("://")?.1;
    let authority = after_scheme
        .split(['/', '?'])
        .next()
        .unwrap_or(after_scheme);
    if authority.contains('@') {
        return None;
    }
    let parsed = parse_absolute(raw)?;
    match parsed.scheme.as_str() {
        "https" => {}
        "http" if is_local_host(&parsed.host) => {}
        _ => return None,
    }
    if parsed.host.is_empty() {
        return None;
    }
    let mut out = parsed.origin();
    out.push_str(&parsed.path);
    if let Some(query) = &parsed.query {
        out.push('?');
        out.push_str(query);
    }
    Some(out)
}

/// Normalize a document/report origin to its serialized
/// form, or `None` when it is not an http(s) origin.
pub fn normalize_origin(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_ENDPOINT_URL_BYTES || has_control(raw) {
        return None;
    }
    let parsed = parse_absolute(raw)?;
    if parsed.scheme != "https" && parsed.scheme != "http" {
        return None;
    }
    if parsed.host.is_empty() {
        return None;
    }
    Some(parsed.origin())
}

fn cap_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        text.chars().take(max).collect()
    }
}

fn clean_field(text: &str, max: usize) -> String {
    let stripped: String = text
        .chars()
        .filter(|c| (*c as u32) >= 0x20 && *c as u32 != 0x7f)
        .collect();
    cap_chars(stripped.trim(), max)
}

/// Redact a URL for inclusion in a report about a document
/// at `document_origin`: credentials/fragments never appear,
/// same-origin URLs keep path+query, cross-origin URLs
/// reduce to their origin, `data:`/`blob:` reduce to the
/// scheme, and CSP keywords (`inline`, `eval`,
/// `wasm-eval`, `trusted-types-sink`, `trusted-types-policy`)
/// pass through. Anything unparseable becomes empty.
pub fn redact_report_url(raw: &str, document_origin: &str) -> String {
    let raw = raw.trim();
    if matches!(
        raw,
        "inline" | "eval" | "wasm-eval" | "trusted-types-sink" | "trusted-types-policy"
    ) {
        return raw.to_string();
    }
    if has_control(raw) || raw.len() > MAX_ENDPOINT_URL_BYTES {
        return String::new();
    }
    let lower = raw.to_ascii_lowercase();
    for scheme in ["data:", "blob:", "filesystem:"] {
        if lower.starts_with(scheme) {
            return scheme.trim_end_matches(':').to_string();
        }
    }
    let Some(parsed) = parse_absolute(raw) else {
        // Non-hierarchical schemes (javascript:, mailto:)
        // reduce to the scheme name.
        if let Some((scheme, _)) = raw.split_once(':') {
            let scheme = scheme.to_ascii_lowercase();
            if !scheme.is_empty()
                && scheme
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic())
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
            {
                return scheme;
            }
        }
        return String::new();
    };
    if parsed.scheme != "https" && parsed.scheme != "http" {
        return parsed.scheme.clone();
    }
    if parsed.origin() == document_origin {
        let mut out = parsed.origin();
        out.push_str(&parsed.path);
        if let Some(query) = &parsed.query {
            out.push('?');
            out.push_str(query);
        }
        cap_chars(&out, MAX_ENDPOINT_URL_BYTES)
    } else {
        parsed.origin()
    }
}

fn sanitize_body(body: ReportBody, origin: &str) -> ReportBody {
    match body {
        ReportBody::CspViolation {
            blocked_uri,
            disposition,
            document_uri,
            effective_directive,
            original_policy,
            referrer,
            sample,
            source_file,
            status_code,
            line_number,
            column_number,
        } => ReportBody::CspViolation {
            blocked_uri: redact_report_url(&blocked_uri, origin),
            disposition,
            document_uri: redact_report_url(&document_uri, origin),
            effective_directive: clean_field(&effective_directive, 64),
            original_policy: clean_field(&original_policy, MAX_POLICY_CHARS),
            referrer: redact_report_url(&referrer, origin),
            sample: cap_chars(&sample, MAX_REPORT_SAMPLE_CHARS),
            source_file: redact_report_url(&source_file, origin),
            status_code,
            line_number,
            column_number,
        },
        ReportBody::Coop {
            disposition,
            effective_policy,
            blocked_url,
        } => ReportBody::Coop {
            disposition,
            effective_policy: clean_field(&effective_policy, 64),
            blocked_url: redact_report_url(&blocked_url, origin),
        },
        ReportBody::Coep {
            disposition,
            effective_policy,
            blocked_url,
            destination,
        } => ReportBody::Coep {
            disposition,
            effective_policy: clean_field(&effective_policy, 64),
            blocked_url: redact_report_url(&blocked_url, origin),
            destination: clean_field(&destination, 64),
        },
        ReportBody::Deprecation {
            id,
            anticipated_removal_ms,
            message,
            source_file,
            line_number,
            column_number,
        } => ReportBody::Deprecation {
            id: clean_field(&id, 128),
            anticipated_removal_ms,
            message: clean_field(&message, MAX_REPORT_FIELD_CHARS),
            source_file: redact_report_url(&source_file, origin),
            line_number,
            column_number,
        },
        ReportBody::Intervention {
            id,
            message,
            source_file,
            line_number,
            column_number,
        } => ReportBody::Intervention {
            id: clean_field(&id, 128),
            message: clean_field(&message, MAX_REPORT_FIELD_CHARS),
            source_file: redact_report_url(&source_file, origin),
            line_number,
            column_number,
        },
        ReportBody::Crash { reason } => ReportBody::Crash { reason },
        ReportBody::NetworkError {
            elapsed_ms,
            phase,
            error_type,
            status_code,
            protocol,
            referrer,
            sampling_fraction,
            server_ip,
            url,
        } => ReportBody::NetworkError {
            elapsed_ms,
            phase,
            error_type: clean_field(&error_type, 64),
            status_code,
            protocol: clean_field(&protocol, 32),
            referrer: redact_report_url(&referrer, origin),
            sampling_fraction: sanitize_fraction(sampling_fraction),
            server_ip: clean_field(&server_ip, 64),
            url: redact_report_url(&url, origin),
        },
    }
}

fn sanitize_fraction(value: f64) -> f64 {
    if value.is_nan() {
        0.0
    } else {
        value.clamp(0.0, 1.0)
    }
}

/// Deterministic sampling decision for a fraction in
/// `[0, 1]`: the same key always lands the same way, so a
/// retry never re-rolls. Fraction 0 never samples, 1 always.
pub fn should_sample(fraction: f64, key: &str) -> bool {
    let fraction = sanitize_fraction(fraction);
    if fraction <= 0.0 {
        return false;
    }
    if fraction >= 1.0 {
        return true;
    }
    // SplitMix64 finalizer: FNV-1a top bits are too
    // correlated across similar keys to sample with.
    let mut hash = fnv1a(key.as_bytes()).wrapping_add(0x9e37_79b9_7f4a_7c15);
    hash = (hash ^ (hash >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    hash = (hash ^ (hash >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    hash ^= hash >> 31;
    // Top 53 bits as a [0,1) double.
    let unit = ((hash >> 11) as f64) / ((1u64 << 53) as f64);
    unit < fraction
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

// ------------------------------------------------------------ header parsing

fn make_group(
    origin: &str,
    name: &str,
    endpoints: Vec<ReportingEndpoint>,
    include_subdomains: bool,
    max_age_secs: u64,
    now_ms: u64,
) -> EndpointGroup {
    let max_age_secs = max_age_secs.min(MAX_GROUP_MAX_AGE_SECS);
    EndpointGroup {
        origin: origin.to_string(),
        name: name.to_string(),
        endpoints,
        include_subdomains,
        declared_at_ms: now_ms,
        expires_at_ms: now_ms.saturating_add(max_age_secs.saturating_mul(1000)),
    }
}

/// Parse a `Reporting-Endpoints` header value
/// (`name="https://...", other="https://..."`) for a
/// document at `origin`. Invalid members are skipped with
/// diagnostics; the rest still register. Groups get the
/// default lifetime (the header carries no `max_age`).
pub fn parse_reporting_endpoints(
    header: &str,
    origin: &str,
    now_ms: u64,
) -> (Vec<EndpointGroup>, Vec<ReportingDiagnostic>) {
    let mut groups = Vec::new();
    let mut diagnostics = Vec::new();
    let Some(origin) = normalize_origin(origin) else {
        return (groups, vec![diag("invalid declaring origin")]);
    };
    if header.len() > MAX_REPORTING_HEADER_BYTES {
        return (groups, vec![diag("Reporting-Endpoints header over cap")]);
    }
    for member in split_structured_members(header) {
        let member = member.trim();
        if member.is_empty() {
            continue;
        }
        if groups.len() >= MAX_ENDPOINT_GROUPS_PER_ORIGIN {
            diagnostics.push(diag("too many endpoint groups; extra members skipped"));
            break;
        }
        let Some((name, rest)) = member.split_once('=') else {
            diagnostics.push(diag(format!(
                "endpoint member without '=' skipped: {member:.40}"
            )));
            continue;
        };
        let name = name.trim();
        if !valid_group_name(name) {
            diagnostics.push(diag(format!(
                "invalid endpoint group name skipped: {name:.40}"
            )));
            continue;
        }
        if groups.iter().any(|g: &EndpointGroup| g.name == name) {
            diagnostics.push(diag(format!("duplicate endpoint group skipped: {name}")));
            continue;
        }
        let Some(url) = parse_structured_string(rest.trim()) else {
            diagnostics.push(diag(format!(
                "endpoint group {name} value is not a quoted string; skipped"
            )));
            continue;
        };
        let Some(url) = validate_endpoint_url(&url) else {
            diagnostics.push(diag(format!(
                "endpoint group {name} URL refused (https/loopback only, no credentials/fragment)"
            )));
            continue;
        };
        groups.push(make_group(
            &origin,
            name,
            vec![ReportingEndpoint {
                url,
                priority: 1,
                weight: 1,
            }],
            false,
            DEFAULT_GROUP_MAX_AGE_SECS,
            now_ms,
        ));
    }
    (groups, diagnostics)
}

/// Split a structured-field dictionary on top-level commas
/// (commas inside quoted strings do not split).
fn split_structured_members(header: &str) -> Vec<String> {
    let mut members = Vec::new();
    let mut current = String::new();
    let mut in_string = false;
    let mut escaped = false;
    for c in header.chars() {
        if escaped {
            current.push(c);
            escaped = false;
            continue;
        }
        match c {
            '\\' if in_string => {
                current.push(c);
                escaped = true;
            }
            '"' => {
                in_string = !in_string;
                current.push(c);
            }
            ',' if !in_string => {
                members.push(std::mem::take(&mut current));
            }
            _ => current.push(c),
        }
    }
    members.push(current);
    members
}

/// Parse an RFC 8941 string (`"..."` with `\"` / `\\`
/// escapes); trailing parameters (`;...`) are ignored.
fn parse_structured_string(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let mut chars = raw.chars();
    if chars.next()? != '"' {
        return None;
    }
    let mut out = String::new();
    let mut escaped = false;
    for c in chars {
        if escaped {
            if c != '"' && c != '\\' {
                return None;
            }
            out.push(c);
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            '"' => return Some(out),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => return None,
            c => out.push(c),
        }
        if out.len() > MAX_ENDPOINT_URL_BYTES {
            return None;
        }
    }
    None
}

fn json_num(value: Option<&Json>) -> Option<f64> {
    match value {
        Some(Json::Num(raw)) => raw.parse::<f64>().ok().filter(|v| v.is_finite()),
        _ => None,
    }
}

/// Parse a legacy `Report-To` header (JSON array of group
/// objects) for a document at `origin`.
pub fn parse_report_to(
    header: &str,
    origin: &str,
    now_ms: u64,
) -> (Vec<EndpointGroup>, Vec<ReportingDiagnostic>) {
    let mut groups = Vec::new();
    let mut diagnostics = Vec::new();
    let Some(origin) = normalize_origin(origin) else {
        return (groups, vec![diag("invalid declaring origin")]);
    };
    if header.len() > MAX_REPORTING_HEADER_BYTES {
        return (groups, vec![diag("Report-To header over cap")]);
    }
    let (value, json_diags) = match parse_json_capped(header, 4096) {
        Ok(pair) => pair,
        Err(err) => {
            return (
                groups,
                vec![diag(format!("Report-To is not valid JSON: {err}"))],
            )
        }
    };
    if !json_diags.is_empty() {
        diagnostics.push(diag("Report-To JSON had duplicate keys; first value wins"));
    }
    let Some(items) = value.as_arr() else {
        return (groups, vec![diag("Report-To must be a JSON array")]);
    };
    for item in items {
        if groups.len() >= MAX_ENDPOINT_GROUPS_PER_ORIGIN {
            diagnostics.push(diag("too many endpoint groups; extra groups skipped"));
            break;
        }
        let Some(obj) = item.as_obj() else {
            diagnostics.push(diag("Report-To group is not an object; skipped"));
            continue;
        };
        let _ = obj;
        let name = item
            .get("group")
            .and_then(Json::as_str)
            .unwrap_or("default");
        if !valid_group_name(name) {
            diagnostics.push(diag(format!(
                "invalid Report-To group name skipped: {name:.40}"
            )));
            continue;
        }
        if groups.iter().any(|g: &EndpointGroup| g.name == name) {
            diagnostics.push(diag(format!("duplicate Report-To group skipped: {name}")));
            continue;
        }
        let max_age = match json_num(item.get("max_age")) {
            Some(v) if v >= 0.0 => (v as u64).min(MAX_GROUP_MAX_AGE_SECS),
            _ => {
                diagnostics.push(diag(format!(
                    "Report-To group {name} has no valid max_age; skipped"
                )));
                continue;
            }
        };
        if max_age == 0 {
            // max_age 0 removes the group; nothing to register.
            diagnostics.push(diag(format!(
                "Report-To group {name} declared max_age 0 (removal); not registered"
            )));
            continue;
        }
        let include_subdomains = item
            .get("include_subdomains")
            .and_then(Json::as_bool)
            .unwrap_or(false);
        let Some(endpoint_items) = item.get("endpoints").and_then(Json::as_arr) else {
            diagnostics.push(diag(format!(
                "Report-To group {name} has no endpoints array; skipped"
            )));
            continue;
        };
        let mut endpoints: Vec<ReportingEndpoint> = Vec::new();
        for endpoint in endpoint_items {
            if endpoints.len() >= MAX_ENDPOINTS_PER_GROUP {
                diagnostics.push(diag(format!(
                    "Report-To group {name} over endpoint cap; extras skipped"
                )));
                break;
            }
            let Some(raw_url) = endpoint.get("url").and_then(Json::as_str) else {
                diagnostics.push(diag(format!(
                    "Report-To group {name} endpoint without url skipped"
                )));
                continue;
            };
            let Some(url) = validate_endpoint_url(raw_url) else {
                diagnostics.push(diag(format!(
                    "Report-To group {name} endpoint URL refused (https/loopback only)"
                )));
                continue;
            };
            if endpoints.iter().any(|e| e.url == url) {
                diagnostics.push(diag(format!(
                    "Report-To group {name} duplicate endpoint skipped"
                )));
                continue;
            }
            let priority = json_num(endpoint.get("priority"))
                .filter(|v| *v >= 0.0)
                .map(|v| (v as u32).max(1))
                .unwrap_or(1);
            let weight = json_num(endpoint.get("weight"))
                .filter(|v| *v >= 0.0)
                .map(|v| (v as u32).max(1))
                .unwrap_or(1);
            endpoints.push(ReportingEndpoint {
                url,
                priority,
                weight,
            });
        }
        if endpoints.is_empty() {
            diagnostics.push(diag(format!(
                "Report-To group {name} has no usable endpoints; skipped"
            )));
            continue;
        }
        groups.push(make_group(
            &origin,
            name,
            endpoints,
            include_subdomains,
            max_age,
            now_ms,
        ));
    }
    (groups, diagnostics)
}

/// Parse a `NEL` header (JSON object) for `origin`.
pub fn parse_nel(
    header: &str,
    origin: &str,
    now_ms: u64,
) -> (Option<NelPolicy>, Vec<ReportingDiagnostic>) {
    let mut diagnostics = Vec::new();
    let Some(origin) = normalize_origin(origin) else {
        return (None, vec![diag("invalid declaring origin")]);
    };
    if header.len() > MAX_REPORTING_HEADER_BYTES {
        return (None, vec![diag("NEL header over cap")]);
    }
    let (value, _) = match parse_json_capped(header, 1024) {
        Ok(pair) => pair,
        Err(err) => return (None, vec![diag(format!("NEL is not valid JSON: {err}"))]),
    };
    if value.as_obj().is_none() {
        return (None, vec![diag("NEL must be a JSON object")]);
    }
    let Some(report_to) = value.get("report_to").and_then(Json::as_str) else {
        return (None, vec![diag("NEL has no report_to group; ignored")]);
    };
    if !valid_group_name(report_to) {
        return (
            None,
            vec![diag(format!(
                "NEL report_to is not a valid group name: {report_to:.40}"
            ))],
        );
    }
    let max_age = match json_num(value.get("max_age")) {
        Some(v) if v > 0.0 => (v as u64).min(MAX_GROUP_MAX_AGE_SECS),
        _ => {
            return (
                None,
                vec![diag("NEL has no valid positive max_age; ignored")],
            )
        }
    };
    let fraction =
        |key: &str, default: f64, diagnostics: &mut Vec<ReportingDiagnostic>| match json_num(
            value.get(key),
        ) {
            Some(v) if (0.0..=1.0).contains(&v) => v,
            Some(_) => {
                diagnostics.push(diag(format!("NEL {key} out of range; clamped")));
                sanitize_fraction(json_num(value.get(key)).unwrap_or(default))
            }
            None => default,
        };
    let success_fraction = fraction("success_fraction", 0.0, &mut diagnostics);
    let failure_fraction = fraction("failure_fraction", 1.0, &mut diagnostics);
    (
        Some(NelPolicy {
            origin,
            report_to: report_to.to_string(),
            include_subdomains: value
                .get("include_subdomains")
                .and_then(Json::as_bool)
                .unwrap_or(false),
            success_fraction,
            failure_fraction,
            declared_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(max_age.saturating_mul(1000)),
        }),
        diagnostics,
    )
}

/// Reporting directives extracted from one CSP policy value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CspReporting {
    pub report_to_group: Option<String>,
    pub report_uris: Vec<String>,
}

/// Extract `report-to` / `report-uri` from a CSP policy.
/// `report-to` wins for the Reporting API path; legacy
/// `report-uri` values are returned for the legacy shape
/// (browsers use one or the other, never both, for a given
/// policy -- the caller decides).
pub fn extract_csp_reporting(policy: &str) -> CspReporting {
    let mut out = CspReporting::default();
    for directive in policy.split(';') {
        let mut parts = directive.split_whitespace();
        let Some(name) = parts.next() else { continue };
        match name.to_ascii_lowercase().as_str() {
            "report-to" if out.report_to_group.is_none() => {
                if let Some(group) = parts.next() {
                    if valid_group_name(group) {
                        out.report_to_group = Some(group.to_string());
                    }
                }
            }
            "report-uri" => {
                for uri in parts {
                    if out.report_uris.len() < MAX_ENDPOINTS_PER_GROUP
                        && !out.report_uris.iter().any(|u| u == uri)
                    {
                        out.report_uris.push(uri.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Resolve a legacy `report-uri` value against the document
/// URL: absolute https (loopback http allowed) or a
/// same-origin path. Anything else is refused.
pub fn resolve_report_uri(uri: &str, document_url: &str) -> Option<String> {
    let uri = uri.trim();
    if uri.is_empty() || has_control(uri) || uri.contains('\\') {
        return None;
    }
    if let Some(url) = validate_endpoint_url(uri) {
        return Some(url);
    }
    if uri.starts_with('/') && !uri.starts_with("//") {
        let doc = parse_absolute(document_url)?;
        if doc.scheme != "https" && !(doc.scheme == "http" && is_local_host(&doc.host)) {
            return None;
        }
        return validate_endpoint_url(&format!("{}{}", doc.origin(), uri));
    }
    None
}

// ------------------------------------------------------------ JSON rendering

fn json_string(value: &str) -> String {
    format!("\"{}\"", json_escape(value))
}

fn body_json(body: &ReportBody) -> String {
    match body {
        ReportBody::CspViolation {
            blocked_uri,
            disposition,
            document_uri,
            effective_directive,
            original_policy,
            referrer,
            sample,
            source_file,
            status_code,
            line_number,
            column_number,
        } => format!(
            "{{\"blockedURL\":{},\"columnNumber\":{},\"disposition\":{},\"documentURL\":{},\"effectiveDirective\":{},\"lineNumber\":{},\"originalPolicy\":{},\"referrer\":{},\"sample\":{},\"sourceFile\":{},\"statusCode\":{}}}",
            json_string(blocked_uri),
            column_number,
            json_string(disposition.label()),
            json_string(document_uri),
            json_string(effective_directive),
            line_number,
            json_string(original_policy),
            json_string(referrer),
            json_string(sample),
            json_string(source_file),
            status_code,
        ),
        ReportBody::Coop {
            disposition,
            effective_policy,
            blocked_url,
        } => format!(
            "{{\"blockedURL\":{},\"disposition\":{},\"effectivePolicy\":{}}}",
            json_string(blocked_url),
            json_string(disposition.label()),
            json_string(effective_policy),
        ),
        ReportBody::Coep {
            disposition,
            effective_policy,
            blocked_url,
            destination,
        } => format!(
            "{{\"blockedURL\":{},\"destination\":{},\"disposition\":{},\"effectivePolicy\":{}}}",
            json_string(blocked_url),
            json_string(destination),
            json_string(disposition.label()),
            json_string(effective_policy),
        ),
        ReportBody::Deprecation {
            id,
            anticipated_removal_ms,
            message,
            source_file,
            line_number,
            column_number,
        } => {
            let removal = anticipated_removal_ms
                .map(|ms| format!(",\"anticipatedRemoval\":{ms}"))
                .unwrap_or_default();
            format!(
                "{{\"columnNumber\":{},\"id\":{},\"lineNumber\":{},\"message\":{},\"sourceFile\":{}{}}}",
                column_number,
                json_string(id),
                line_number,
                json_string(message),
                json_string(source_file),
                removal,
            )
        }
        ReportBody::Intervention {
            id,
            message,
            source_file,
            line_number,
            column_number,
        } => format!(
            "{{\"columnNumber\":{},\"id\":{},\"lineNumber\":{},\"message\":{},\"sourceFile\":{}}}",
            column_number,
            json_string(id),
            line_number,
            json_string(message),
            json_string(source_file),
        ),
        ReportBody::Crash { reason } => {
            format!("{{\"reason\":{}}}", json_string(reason.label()))
        }
        ReportBody::NetworkError {
            elapsed_ms,
            phase,
            error_type,
            status_code,
            protocol,
            referrer,
            sampling_fraction,
            server_ip,
            url,
        } => format!(
            "{{\"elapsed_time\":{},\"phase\":{},\"protocol\":{},\"referrer\":{},\"sampling_fraction\":{},\"server_ip\":{},\"status_code\":{},\"type\":{},\"url\":{}}}",
            elapsed_ms,
            json_string(phase.label()),
            json_string(protocol),
            json_string(referrer),
            sampling_fraction,
            json_string(server_ip),
            status_code.map(|c| c.to_string()).unwrap_or_else(|| "0".into()),
            json_string(error_type),
            json_string(url),
        ),
    }
}

/// Legacy `application/csp-report` body for one CSP
/// violation (the `report-uri` shape).
pub fn legacy_csp_report_json(body: &ReportBody) -> Option<String> {
    let ReportBody::CspViolation {
        blocked_uri,
        disposition,
        document_uri,
        effective_directive,
        original_policy,
        referrer,
        sample,
        source_file,
        status_code,
        line_number,
        column_number,
    } = body
    else {
        return None;
    };
    Some(format!(
        "{{\"csp-report\":{{\"blocked-uri\":{},\"column-number\":{},\"disposition\":{},\"document-uri\":{},\"effective-directive\":{},\"line-number\":{},\"original-policy\":{},\"referrer\":{},\"script-sample\":{},\"source-file\":{},\"status-code\":{},\"violated-directive\":{}}}}}",
        json_string(blocked_uri),
        column_number,
        json_string(disposition.label()),
        json_string(document_uri),
        json_string(effective_directive),
        line_number,
        json_string(original_policy),
        json_string(referrer),
        json_string(sample),
        json_string(source_file),
        status_code,
        json_string(effective_directive),
    ))
}

fn report_json(report: &QueuedReport, now_ms: u64) -> String {
    let age = now_ms.saturating_sub(report.queued_at_ms);
    let expires = REPORT_MAX_AGE_MS.saturating_sub(age);
    format!(
        "{{\"age\":{},\"body\":{},\"expires\":{},\"type\":{},\"url\":{},\"user_agent\":{}}}",
        age,
        body_json(&report.body),
        expires,
        json_string(report.body.report_type().label()),
        json_string(&report.url),
        json_string(&report.user_agent),
    )
}

// ------------------------------------------------------------ client

/// The reporting client state: endpoint groups, NEL
/// policies, and the bounded report queue. Time is injected
/// (monotonic milliseconds); a regressed clock refuses
/// queue mutations rather than rewinding expiry math.
#[derive(Clone, Debug, Default)]
pub struct ReportingClient {
    groups: Vec<EndpointGroup>,
    nel_policies: Vec<NelPolicy>,
    queue: Vec<QueuedReport>,
    next_id: u64,
    last_now_ms: u64,
    stats: ReportingStats,
}

impl ReportingClient {
    pub fn new() -> Self {
        ReportingClient {
            next_id: 1,
            ..Default::default()
        }
    }

    pub fn stats(&self) -> ReportingStats {
        self.stats
    }
    pub fn queue_len(&self) -> usize {
        self.queue.len()
    }
    pub fn groups(&self) -> &[EndpointGroup] {
        &self.groups
    }
    pub fn nel_policies(&self) -> &[NelPolicy] {
        &self.nel_policies
    }
    pub fn queued_reports(&self) -> &[QueuedReport] {
        &self.queue
    }

    fn tick(&mut self, now_ms: u64) -> bool {
        if now_ms < self.last_now_ms {
            return false;
        }
        self.last_now_ms = now_ms;
        true
    }

    /// Register (or replace) endpoint groups for their
    /// declaring origin. Same origin+name replaces; the
    /// per-origin group cap refuses extras by name in the
    /// returned diagnostics.
    pub fn register_groups(
        &mut self,
        groups: Vec<EndpointGroup>,
        now_ms: u64,
    ) -> Vec<ReportingDiagnostic> {
        let mut diagnostics = Vec::new();
        if !self.tick(now_ms) {
            return vec![diag("clock regression refused")];
        }
        self.purge_expired(now_ms);
        for group in groups {
            if group.is_expired(now_ms) || group.endpoints.is_empty() {
                diagnostics.push(diag(format!(
                    "endpoint group {} already expired or empty; not registered",
                    group.name
                )));
                continue;
            }
            if let Some(existing) = self
                .groups
                .iter_mut()
                .find(|g| g.origin == group.origin && g.name == group.name)
            {
                *existing = group;
                continue;
            }
            let per_origin = self
                .groups
                .iter()
                .filter(|g| g.origin == group.origin)
                .count();
            if per_origin >= MAX_ENDPOINT_GROUPS_PER_ORIGIN {
                diagnostics.push(diag(format!(
                    "endpoint group {} refused: per-origin group cap",
                    group.name
                )));
                continue;
            }
            self.groups.push(group);
        }
        diagnostics
    }

    /// Ingest the reporting headers of one response.
    /// `Reporting-Endpoints` groups take precedence over
    /// same-named legacy `Report-To` groups.
    pub fn ingest_headers(
        &mut self,
        origin: &str,
        reporting_endpoints: Option<&str>,
        report_to: Option<&str>,
        nel: Option<&str>,
        now_ms: u64,
    ) -> IngestReport {
        let mut report = IngestReport::default();
        if !self.tick(now_ms) {
            report.diagnostics.push(diag("clock regression refused"));
            return report;
        }
        let mut modern_names: Vec<String> = Vec::new();
        if let Some(header) = reporting_endpoints {
            let (groups, diags) = parse_reporting_endpoints(header, origin, now_ms);
            report.diagnostics.extend(diags);
            modern_names = groups.iter().map(|g| g.name.clone()).collect();
            report.groups_registered += groups.len();
            report
                .diagnostics
                .extend(self.register_groups(groups, now_ms));
        }
        if let Some(header) = report_to {
            let (groups, diags) = parse_report_to(header, origin, now_ms);
            report.diagnostics.extend(diags);
            let groups: Vec<EndpointGroup> = groups
                .into_iter()
                .filter(|g| {
                    if modern_names.contains(&g.name) {
                        report.diagnostics.push(diag(format!(
                            "legacy Report-To group {} shadowed by Reporting-Endpoints",
                            g.name
                        )));
                        false
                    } else {
                        true
                    }
                })
                .collect();
            report.groups_registered += groups.len();
            report
                .diagnostics
                .extend(self.register_groups(groups, now_ms));
        }
        if let Some(header) = nel {
            let (policy, diags) = parse_nel(header, origin, now_ms);
            report.diagnostics.extend(diags);
            if let Some(policy) = policy {
                self.nel_policies.retain(|p| p.origin != policy.origin);
                self.nel_policies.push(policy);
                report.nel_policy_registered = true;
            }
        }
        report
    }

    fn find_group(&self, origin: &str, name: &str) -> Option<&EndpointGroup> {
        // Exact-origin groups first, then subdomain-applicable.
        self.groups
            .iter()
            .find(|g| g.name == name && g.origin == origin)
            .or_else(|| {
                self.groups
                    .iter()
                    .find(|g| g.name == name && g.applies_to(origin))
            })
    }

    /// Queue one report. Redaction/caps run here even if
    /// the caller built the body by hand.
    pub fn enqueue(&mut self, input: ReportInput, now_ms: u64) -> EnqueueOutcome {
        if !self.tick(now_ms) {
            self.stats.dropped += 1;
            return EnqueueOutcome::Dropped {
                reason: DropReason::ClockRegression,
            };
        }
        self.purge_expired(now_ms);
        let Some(origin) = normalize_origin(&input.origin) else {
            self.stats.dropped += 1;
            return EnqueueOutcome::Dropped {
                reason: DropReason::InvalidOrigin,
            };
        };
        if !valid_group_name(&input.group) {
            self.stats.dropped += 1;
            return EnqueueOutcome::Dropped {
                reason: DropReason::InvalidGroupName,
            };
        }
        match self.find_group(&origin, &input.group) {
            None => {
                // Distinguish expired/not-applicable for the
                // caller's diagnostics where cheaply possible.
                let reason = if self
                    .groups
                    .iter()
                    .any(|g| g.name == input.group && g.is_expired(now_ms))
                {
                    DropReason::GroupExpired
                } else if self.groups.iter().any(|g| g.name == input.group) {
                    DropReason::GroupNotApplicable
                } else {
                    DropReason::UnknownGroup
                };
                self.stats.dropped += 1;
                return EnqueueOutcome::Dropped { reason };
            }
            Some(group) if group.is_expired(now_ms) => {
                self.stats.dropped += 1;
                return EnqueueOutcome::Dropped {
                    reason: DropReason::GroupExpired,
                };
            }
            Some(_) => {}
        }
        let body = sanitize_body(input.body, &origin);
        let url = redact_report_url(&input.url, &origin);
        // Dedupe coalescing inside the window.
        if let Some(existing) = self.queue.iter_mut().find(|r| {
            r.origin == origin
                && r.group == input.group
                && r.url == url
                && r.body == body
                && !r.in_flight
                && now_ms.saturating_sub(r.queued_at_ms) <= REPORT_DEDUPE_WINDOW_MS
        }) {
            existing.coalesced_count = existing.coalesced_count.saturating_add(1);
            self.stats.coalesced += 1;
            return EnqueueOutcome::Coalesced {
                id: existing.id,
                count: existing.coalesced_count,
            };
        }
        if self.queue.len() >= MAX_QUEUED_REPORTS_TOTAL {
            self.stats.dropped += 1;
            return EnqueueOutcome::Dropped {
                reason: DropReason::TotalQueueFull,
            };
        }
        if self.queue.iter().filter(|r| r.origin == origin).count() >= MAX_QUEUED_REPORTS_PER_ORIGIN
        {
            self.stats.dropped += 1;
            return EnqueueOutcome::Dropped {
                reason: DropReason::OriginQueueFull,
            };
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.queue.push(QueuedReport {
            id,
            origin,
            group: input.group,
            url,
            user_agent: clean_field(&input.user_agent, 256),
            body,
            queued_at_ms: now_ms,
            coalesced_count: 1,
            attempts: 0,
            next_attempt_ms: now_ms,
            in_flight: false,
        });
        self.stats.queued += 1;
        EnqueueOutcome::Queued { id }
    }

    /// Queue a NEL network-error report under the origin's
    /// stored policy, applying its sampling fraction
    /// deterministically. `success` selects the fraction.
    pub fn enqueue_network_error(
        &mut self,
        origin: &str,
        success: bool,
        body: ReportBody,
        url: &str,
        user_agent: &str,
        now_ms: u64,
    ) -> EnqueueOutcome {
        let Some(origin_norm) = normalize_origin(origin) else {
            self.stats.dropped += 1;
            return EnqueueOutcome::Dropped {
                reason: DropReason::InvalidOrigin,
            };
        };
        let policy = self
            .nel_policies
            .iter()
            .find(|p| {
                p.origin == origin_norm
                    || (p.include_subdomains
                        && EndpointGroup {
                            origin: p.origin.clone(),
                            name: p.report_to.clone(),
                            endpoints: Vec::new(),
                            include_subdomains: true,
                            declared_at_ms: p.declared_at_ms,
                            expires_at_ms: p.expires_at_ms,
                        }
                        .applies_to(&origin_norm))
            })
            .cloned();
        let Some(policy) = policy else {
            self.stats.dropped += 1;
            return EnqueueOutcome::Dropped {
                reason: DropReason::UnknownGroup,
            };
        };
        if now_ms >= policy.expires_at_ms {
            self.stats.dropped += 1;
            return EnqueueOutcome::Dropped {
                reason: DropReason::GroupExpired,
            };
        }
        let fraction = if success {
            policy.success_fraction
        } else {
            policy.failure_fraction
        };
        let key = format!("{origin_norm}|{url}|{now_ms}|{success}");
        if !should_sample(fraction, &key) {
            self.stats.dropped += 1;
            return EnqueueOutcome::Dropped {
                reason: DropReason::SampledOut,
            };
        }
        let body = match body {
            ReportBody::NetworkError {
                elapsed_ms,
                phase,
                error_type,
                status_code,
                protocol,
                referrer,
                sampling_fraction: _,
                server_ip,
                url: body_url,
            } => ReportBody::NetworkError {
                elapsed_ms,
                phase,
                error_type,
                status_code,
                protocol,
                referrer,
                sampling_fraction: fraction,
                server_ip,
                url: body_url,
            },
            other => other,
        };
        self.enqueue(
            ReportInput {
                origin: origin_norm,
                group: policy.report_to,
                url: url.to_string(),
                user_agent: user_agent.to_string(),
                body,
            },
            now_ms,
        )
    }

    /// Plan deliveries for all due reports. Planned reports
    /// are marked in-flight until [`Self::record_outcome`].
    /// `seed` makes weighted endpoint choice deterministic.
    pub fn plan_deliveries(&mut self, now_ms: u64, seed: u64) -> Vec<DeliveryPlan> {
        if !self.tick(now_ms) {
            return Vec::new();
        }
        self.purge_expired(now_ms);
        // Group keys in first-seen order.
        let mut keys: Vec<(String, String)> = Vec::new();
        for report in &self.queue {
            if report.in_flight || report.next_attempt_ms > now_ms {
                continue;
            }
            let key = (report.origin.clone(), report.group.clone());
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
        let mut plans = Vec::new();
        for (origin, group_name) in keys {
            let Some(group) = self.find_group(&origin, &group_name).cloned() else {
                continue;
            };
            if group.is_expired(now_ms) || group.endpoints.is_empty() {
                continue;
            }
            let endpoint = choose_endpoint(&group, seed, &origin);
            let mut ids: Vec<u64> = Vec::new();
            let mut parts: Vec<String> = Vec::new();
            let mut bytes = 2usize; // "[]"
            for report in &self.queue {
                if report.origin != origin
                    || report.group != group_name
                    || report.in_flight
                    || report.next_attempt_ms > now_ms
                {
                    continue;
                }
                if ids.len() >= MAX_DELIVERY_BATCH_REPORTS {
                    break;
                }
                let rendered = report_json(report, now_ms);
                let extra = rendered.len() + usize::from(!parts.is_empty());
                if !parts.is_empty() && bytes + extra > MAX_DELIVERY_BATCH_BYTES {
                    break;
                }
                bytes += extra;
                ids.push(report.id);
                parts.push(rendered);
            }
            if ids.is_empty() {
                continue;
            }
            for report in &mut self.queue {
                if ids.contains(&report.id) {
                    report.in_flight = true;
                    report.attempts = report.attempts.saturating_add(1);
                }
            }
            plans.push(DeliveryPlan {
                endpoint_url: endpoint,
                origin,
                group: group_name,
                report_ids: ids,
                content_type: "application/reports+json",
                body_json: format!("[{}]", parts.join(",")),
            });
        }
        plans
    }

    /// Plan legacy `report-uri` deliveries for one CSP
    /// violation body (not queued; the legacy mechanism is
    /// fire-and-forget per violation).
    pub fn plan_legacy_csp(
        &self,
        body: &ReportBody,
        report_uris: &[String],
        document_url: &str,
    ) -> Vec<DeliveryPlan> {
        let Some(origin) = normalize_origin(document_url) else {
            return Vec::new();
        };
        let sanitized = sanitize_body(body.clone(), &origin);
        let Some(body_json) = legacy_csp_report_json(&sanitized) else {
            return Vec::new();
        };
        let mut plans = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        for uri in report_uris {
            if plans.len() >= MAX_ENDPOINTS_PER_GROUP {
                break;
            }
            let Some(url) = resolve_report_uri(uri, document_url) else {
                continue;
            };
            if seen.contains(&url) {
                continue;
            }
            seen.push(url.clone());
            plans.push(DeliveryPlan {
                endpoint_url: url,
                origin: origin.clone(),
                group: String::new(),
                report_ids: Vec::new(),
                content_type: "application/csp-report",
                body_json: body_json.clone(),
            });
        }
        plans
    }

    /// Record the outcome of one planned delivery.
    pub fn record_outcome(
        &mut self,
        plan: &DeliveryPlan,
        outcome: DeliveryOutcome,
        now_ms: u64,
    ) -> OutcomeReport {
        let mut report = OutcomeReport::default();
        if !self.tick(now_ms) {
            report.unknown_ids = plan.report_ids.len();
            return report;
        }
        let status = match outcome {
            DeliveryOutcome::HttpStatus(code) => Some(code),
            DeliveryOutcome::TransportFailure => None,
        };
        if status == Some(410) {
            // Endpoint is gone for good: remove it (and the
            // group when it empties). Reports retry against
            // remaining endpoints, or drop with the group.
            for group in &mut self.groups {
                if group.origin == plan.origin && group.name == plan.group {
                    let before = group.endpoints.len();
                    group.endpoints.retain(|e| e.url != plan.endpoint_url);
                    report.endpoints_removed += before - group.endpoints.len();
                }
            }
            let before = self.groups.len();
            self.groups.retain(|g| !g.endpoints.is_empty());
            report.groups_removed = before - self.groups.len();
        }
        let group_gone = self.find_group(&plan.origin, &plan.group).is_none();
        let mut remove_ids: Vec<u64> = Vec::new();
        for id in &plan.report_ids {
            let Some(queued) = self.queue.iter_mut().find(|r| r.id == *id) else {
                report.unknown_ids += 1;
                continue;
            };
            queued.in_flight = false;
            match status {
                Some(200..=299) => {
                    remove_ids.push(*id);
                    report.delivered += 1;
                    self.stats.delivered += 1;
                }
                Some(410) if group_gone => {
                    remove_ids.push(*id);
                    report.dropped += 1;
                    self.stats.dropped += 1;
                }
                Some(429) | Some(500..=599) | None | Some(410) => {
                    if queued.attempts >= MAX_DELIVERY_ATTEMPTS {
                        remove_ids.push(*id);
                        report.dropped += 1;
                        self.stats.dropped += 1;
                    } else {
                        let shift = queued.attempts.saturating_sub(1).min(16);
                        let backoff = DELIVERY_BACKOFF_BASE_MS
                            .saturating_mul(1u64 << shift)
                            .min(DELIVERY_BACKOFF_MAX_MS);
                        let jitter = fnv1a(format!("{}|{}", queued.id, queued.attempts).as_bytes())
                            % (backoff / 4 + 1);
                        queued.next_attempt_ms = now_ms.saturating_add(backoff + jitter);
                        report.retry_scheduled += 1;
                        self.stats.retry_scheduled += 1;
                    }
                }
                Some(_) => {
                    remove_ids.push(*id);
                    report.dropped += 1;
                    self.stats.dropped += 1;
                }
            }
        }
        self.queue.retain(|r| !remove_ids.contains(&r.id));
        report
    }

    /// Drop expired groups, NEL policies, and stale reports.
    pub fn purge_expired(&mut self, now_ms: u64) {
        let before_groups = self.groups.len();
        self.groups.retain(|g| !g.is_expired(now_ms));
        self.stats.expired_groups += (before_groups - self.groups.len()) as u64;
        self.nel_policies.retain(|p| now_ms < p.expires_at_ms);
        let before_queue = self.queue.len();
        self.queue
            .retain(|r| now_ms.saturating_sub(r.queued_at_ms) < REPORT_MAX_AGE_MS);
        self.stats.expired_reports += (before_queue - self.queue.len()) as u64;
    }

    /// Clear everything belonging to one origin (site-data
    /// clearing). Returns (groups, policies, reports) removed.
    pub fn clear_origin(&mut self, origin: &str) -> (usize, usize, usize) {
        let Some(origin) = normalize_origin(origin) else {
            return (0, 0, 0);
        };
        let groups_before = self.groups.len();
        self.groups.retain(|g| g.origin != origin);
        let policies_before = self.nel_policies.len();
        self.nel_policies.retain(|p| p.origin != origin);
        let queue_before = self.queue.len();
        self.queue.retain(|r| r.origin != origin);
        (
            groups_before - self.groups.len(),
            policies_before - self.nel_policies.len(),
            queue_before - self.queue.len(),
        )
    }
}

fn choose_endpoint(group: &EndpointGroup, seed: u64, origin: &str) -> String {
    let min_priority = group
        .endpoints
        .iter()
        .map(|e| e.priority)
        .min()
        .unwrap_or(1);
    let tier: Vec<&ReportingEndpoint> = group
        .endpoints
        .iter()
        .filter(|e| e.priority == min_priority)
        .collect();
    if tier.len() == 1 {
        return tier[0].url.clone();
    }
    let total_weight: u64 = tier.iter().map(|e| u64::from(e.weight.max(1))).sum();
    let mut pick = fnv1a(format!("{seed}|{origin}|{}", group.name).as_bytes()) % total_weight;
    for endpoint in &tier {
        let weight = u64::from(endpoint.weight.max(1));
        if pick < weight {
            return endpoint.url.clone();
        }
        pick -= weight;
    }
    tier[0].url.clone()
}

// ------------------------------------------------------------ persistence

fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '%' => out.push_str("%25"),
            '\t' => out.push_str("%09"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("%{:02X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn unesc(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = text.get(i + 1..i + 3)?;
            let value = u8::from_str_radix(hex, 16).ok()?;
            out.push(value);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn body_fields(body: &ReportBody) -> Vec<String> {
    match body {
        ReportBody::CspViolation {
            blocked_uri,
            disposition,
            document_uri,
            effective_directive,
            original_policy,
            referrer,
            sample,
            source_file,
            status_code,
            line_number,
            column_number,
        } => vec![
            "csp-violation".into(),
            esc(blocked_uri),
            disposition.label().into(),
            esc(document_uri),
            esc(effective_directive),
            esc(original_policy),
            esc(referrer),
            esc(sample),
            esc(source_file),
            status_code.to_string(),
            line_number.to_string(),
            column_number.to_string(),
        ],
        ReportBody::Coop {
            disposition,
            effective_policy,
            blocked_url,
        } => vec![
            "coop".into(),
            disposition.label().into(),
            esc(effective_policy),
            esc(blocked_url),
        ],
        ReportBody::Coep {
            disposition,
            effective_policy,
            blocked_url,
            destination,
        } => vec![
            "coep".into(),
            disposition.label().into(),
            esc(effective_policy),
            esc(blocked_url),
            esc(destination),
        ],
        ReportBody::Deprecation {
            id,
            anticipated_removal_ms,
            message,
            source_file,
            line_number,
            column_number,
        } => vec![
            "deprecation".into(),
            esc(id),
            anticipated_removal_ms
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            esc(message),
            esc(source_file),
            line_number.to_string(),
            column_number.to_string(),
        ],
        ReportBody::Intervention {
            id,
            message,
            source_file,
            line_number,
            column_number,
        } => vec![
            "intervention".into(),
            esc(id),
            esc(message),
            esc(source_file),
            line_number.to_string(),
            column_number.to_string(),
        ],
        ReportBody::Crash { reason } => vec!["crash".into(), reason.label().into()],
        ReportBody::NetworkError {
            elapsed_ms,
            phase,
            error_type,
            status_code,
            protocol,
            referrer,
            sampling_fraction,
            server_ip,
            url,
        } => vec![
            "network-error".into(),
            elapsed_ms.to_string(),
            phase.label().into(),
            esc(error_type),
            status_code
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            esc(protocol),
            esc(referrer),
            sampling_fraction.to_bits().to_string(),
            esc(server_ip),
            esc(url),
        ],
    }
}

fn parse_disposition(raw: &str) -> Option<Disposition> {
    match raw {
        "enforce" => Some(Disposition::Enforce),
        "report" => Some(Disposition::Report),
        _ => None,
    }
}

fn body_from_fields(fields: &[&str]) -> Option<ReportBody> {
    let s = |i: usize| unesc(fields.get(i)?);
    let n = |i: usize| fields.get(i)?.parse::<u64>().ok();
    Some(match *fields.first()? {
        "csp-violation" if fields.len() == 12 => ReportBody::CspViolation {
            blocked_uri: s(1)?,
            disposition: parse_disposition(fields[2])?,
            document_uri: s(3)?,
            effective_directive: s(4)?,
            original_policy: s(5)?,
            referrer: s(6)?,
            sample: s(7)?,
            source_file: s(8)?,
            status_code: u16::try_from(n(9)?).ok()?,
            line_number: u32::try_from(n(10)?).ok()?,
            column_number: u32::try_from(n(11)?).ok()?,
        },
        "coop" if fields.len() == 4 => ReportBody::Coop {
            disposition: parse_disposition(fields[1])?,
            effective_policy: s(2)?,
            blocked_url: s(3)?,
        },
        "coep" if fields.len() == 5 => ReportBody::Coep {
            disposition: parse_disposition(fields[1])?,
            effective_policy: s(2)?,
            blocked_url: s(3)?,
            destination: s(4)?,
        },
        "deprecation" if fields.len() == 7 => ReportBody::Deprecation {
            id: s(1)?,
            anticipated_removal_ms: if fields[2] == "-" { None } else { Some(n(2)?) },
            message: s(3)?,
            source_file: s(4)?,
            line_number: u32::try_from(n(5)?).ok()?,
            column_number: u32::try_from(n(6)?).ok()?,
        },
        "intervention" if fields.len() == 6 => ReportBody::Intervention {
            id: s(1)?,
            message: s(2)?,
            source_file: s(3)?,
            line_number: u32::try_from(n(4)?).ok()?,
            column_number: u32::try_from(n(5)?).ok()?,
        },
        "crash" if fields.len() == 2 => ReportBody::Crash {
            reason: match fields[1] {
                "oom" => CrashReason::Oom,
                "unresponsive" => CrashReason::Unresponsive,
                _ => return None,
            },
        },
        "network-error" if fields.len() == 10 => ReportBody::NetworkError {
            elapsed_ms: n(1)?,
            phase: NelPhase::from_label(fields[2])?,
            error_type: s(3)?,
            status_code: if fields[4] == "-" {
                None
            } else {
                Some(u16::try_from(n(4)?).ok()?)
            },
            protocol: s(5)?,
            referrer: s(6)?,
            sampling_fraction: {
                let value = f64::from_bits(n(7)?);
                if !(0.0..=1.0).contains(&value) {
                    return None;
                }
                value
            },
            server_ip: s(8)?,
            url: s(9)?,
        },
        _ => return None,
    })
}

impl ReportingClient {
    /// Bounded text persistence. In-flight reports persist
    /// as not-in-flight (a restart abandons the delivery;
    /// the attempt already counted).
    pub fn serialize(&self) -> String {
        let mut out = String::from("crabby-reporting-v1\n");
        out.push_str(&format!("next_id\t{}\n", self.next_id));
        out.push_str(&format!("last_now\t{}\n", self.last_now_ms));
        out.push_str(&format!(
            "stats\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            self.stats.queued,
            self.stats.coalesced,
            self.stats.dropped,
            self.stats.delivered,
            self.stats.retry_scheduled,
            self.stats.expired_reports,
            self.stats.expired_groups,
        ));
        for group in &self.groups {
            out.push_str(&format!(
                "group\t{}\t{}\t{}\t{}\t{}",
                esc(&group.origin),
                esc(&group.name),
                u8::from(group.include_subdomains),
                group.declared_at_ms,
                group.expires_at_ms,
            ));
            for endpoint in &group.endpoints {
                out.push_str(&format!(
                    "\t{}\t{}\t{}",
                    esc(&endpoint.url),
                    endpoint.priority,
                    endpoint.weight
                ));
            }
            out.push('\n');
        }
        for policy in &self.nel_policies {
            out.push_str(&format!(
                "nel\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                esc(&policy.origin),
                esc(&policy.report_to),
                u8::from(policy.include_subdomains),
                policy.success_fraction.to_bits(),
                policy.failure_fraction.to_bits(),
                policy.declared_at_ms,
                policy.expires_at_ms,
            ));
        }
        for report in &self.queue {
            out.push_str(&format!(
                "report\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                report.id,
                esc(&report.origin),
                esc(&report.group),
                esc(&report.url),
                esc(&report.user_agent),
                report.queued_at_ms,
                report.coalesced_count,
                report.attempts,
                report.next_attempt_ms,
            ));
            for field in body_fields(&report.body) {
                out.push('\t');
                out.push_str(&field);
            }
            out.push('\n');
        }
        out
    }

    /// Load persisted state, re-validating everything.
    /// Any defect refuses the whole load (`None`); nothing
    /// partially loads.
    pub fn deserialize(text: &str) -> Option<ReportingClient> {
        if text.len() > MAX_REPORTING_STATE_BYTES {
            return None;
        }
        let mut lines = text.lines();
        if lines.next()? != "crabby-reporting-v1" {
            return None;
        }
        let mut client = ReportingClient::new();
        let mut seen_next_id = false;
        let mut seen_last_now = false;
        let mut seen_stats = false;
        for line in lines {
            if line.is_empty() {
                return None;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            match fields[0] {
                "next_id" if fields.len() == 2 && !seen_next_id => {
                    client.next_id = fields[1].parse().ok()?;
                    if client.next_id == 0 {
                        return None;
                    }
                    seen_next_id = true;
                }
                "last_now" if fields.len() == 2 && !seen_last_now => {
                    client.last_now_ms = fields[1].parse().ok()?;
                    seen_last_now = true;
                }
                "stats" if fields.len() == 8 && !seen_stats => {
                    let n = |i: usize| fields[i].parse::<u64>().ok();
                    client.stats = ReportingStats {
                        queued: n(1)?,
                        coalesced: n(2)?,
                        dropped: n(3)?,
                        delivered: n(4)?,
                        retry_scheduled: n(5)?,
                        expired_reports: n(6)?,
                        expired_groups: n(7)?,
                    };
                    seen_stats = true;
                }
                "group" => {
                    if fields.len() < 9 || (fields.len() - 6) % 3 != 0 {
                        return None;
                    }
                    let origin = normalize_origin(&unesc(fields[1])?)?;
                    let name = unesc(fields[2])?;
                    if !valid_group_name(&name) {
                        return None;
                    }
                    if client
                        .groups
                        .iter()
                        .any(|g| g.origin == origin && g.name == name)
                    {
                        return None;
                    }
                    if client.groups.iter().filter(|g| g.origin == origin).count()
                        >= MAX_ENDPOINT_GROUPS_PER_ORIGIN
                    {
                        return None;
                    }
                    let include_subdomains = match fields[3] {
                        "0" => false,
                        "1" => true,
                        _ => return None,
                    };
                    let declared_at_ms: u64 = fields[4].parse().ok()?;
                    let expires_at_ms: u64 = fields[5].parse().ok()?;
                    if expires_at_ms <= declared_at_ms
                        || expires_at_ms - declared_at_ms
                            > MAX_GROUP_MAX_AGE_SECS.saturating_mul(1000)
                    {
                        return None;
                    }
                    let mut endpoints = Vec::new();
                    for chunk in fields[6..].chunks(3) {
                        if endpoints.len() >= MAX_ENDPOINTS_PER_GROUP {
                            return None;
                        }
                        let url = validate_endpoint_url(&unesc(chunk[0])?)?;
                        if endpoints.iter().any(|e: &ReportingEndpoint| e.url == url) {
                            return None;
                        }
                        let priority: u32 = chunk[1].parse().ok()?;
                        let weight: u32 = chunk[2].parse().ok()?;
                        if priority == 0 || weight == 0 {
                            return None;
                        }
                        endpoints.push(ReportingEndpoint {
                            url,
                            priority,
                            weight,
                        });
                    }
                    if endpoints.is_empty() {
                        return None;
                    }
                    client.groups.push(EndpointGroup {
                        origin,
                        name,
                        endpoints,
                        include_subdomains,
                        declared_at_ms,
                        expires_at_ms,
                    });
                }
                "nel" if fields.len() == 8 => {
                    let origin = normalize_origin(&unesc(fields[1])?)?;
                    let report_to = unesc(fields[2])?;
                    if !valid_group_name(&report_to) {
                        return None;
                    }
                    if client.nel_policies.iter().any(|p| p.origin == origin) {
                        return None;
                    }
                    let include_subdomains = match fields[3] {
                        "0" => false,
                        "1" => true,
                        _ => return None,
                    };
                    let success_fraction = f64::from_bits(fields[4].parse().ok()?);
                    let failure_fraction = f64::from_bits(fields[5].parse().ok()?);
                    if !(0.0..=1.0).contains(&success_fraction)
                        || !(0.0..=1.0).contains(&failure_fraction)
                    {
                        return None;
                    }
                    let declared_at_ms: u64 = fields[6].parse().ok()?;
                    let expires_at_ms: u64 = fields[7].parse().ok()?;
                    if expires_at_ms <= declared_at_ms {
                        return None;
                    }
                    client.nel_policies.push(NelPolicy {
                        origin,
                        report_to,
                        include_subdomains,
                        success_fraction,
                        failure_fraction,
                        declared_at_ms,
                        expires_at_ms,
                    });
                }
                "report" => {
                    if fields.len() < 11 {
                        return None;
                    }
                    if client.queue.len() >= MAX_QUEUED_REPORTS_TOTAL {
                        return None;
                    }
                    let id: u64 = fields[1].parse().ok()?;
                    if id == 0 || client.queue.iter().any(|r| r.id == id) {
                        return None;
                    }
                    let origin = normalize_origin(&unesc(fields[2])?)?;
                    if client.queue.iter().filter(|r| r.origin == origin).count()
                        >= MAX_QUEUED_REPORTS_PER_ORIGIN
                    {
                        return None;
                    }
                    let group = unesc(fields[3])?;
                    if !valid_group_name(&group) {
                        return None;
                    }
                    let url = unesc(fields[4])?;
                    let user_agent = unesc(fields[5])?;
                    if url.len() > MAX_ENDPOINT_URL_BYTES || user_agent.len() > 256 {
                        return None;
                    }
                    let queued_at_ms: u64 = fields[6].parse().ok()?;
                    let coalesced_count: u32 = fields[7].parse().ok()?;
                    let attempts: u32 = fields[8].parse().ok()?;
                    let next_attempt_ms: u64 = fields[9].parse().ok()?;
                    if coalesced_count == 0 || attempts > MAX_DELIVERY_ATTEMPTS {
                        return None;
                    }
                    let body = body_from_fields(&fields[10..])?;
                    // Re-sanitize: persisted fields must already
                    // be in sanitized form, else the file was
                    // tampered with.
                    if sanitize_body(body.clone(), &origin) != body
                        || redact_report_url(&url, &origin) != url
                    {
                        return None;
                    }
                    client.queue.push(QueuedReport {
                        id,
                        origin,
                        group,
                        url,
                        user_agent,
                        body,
                        queued_at_ms,
                        coalesced_count,
                        attempts,
                        next_attempt_ms,
                        in_flight: false,
                    });
                }
                _ => return None,
            }
        }
        if !seen_next_id || !seen_last_now || !seen_stats {
            return None;
        }
        if client.queue.iter().any(|r| r.id >= client.next_id) {
            return None;
        }
        Some(client)
    }
}

// ------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    fn csp_body(blocked: &str) -> ReportBody {
        ReportBody::CspViolation {
            blocked_uri: blocked.into(),
            disposition: Disposition::Enforce,
            document_uri: "https://example.com/page?x=1#frag".into(),
            effective_directive: "script-src".into(),
            original_policy: "script-src 'self'; report-to csp".into(),
            referrer: "https://referrer.example/path".into(),
            sample: "alert(1)".into(),
            source_file: "https://example.com/app.js".into(),
            status_code: 200,
            line_number: 3,
            column_number: 7,
        }
    }

    fn client_with_group() -> ReportingClient {
        let mut client = ReportingClient::new();
        let report = client.ingest_headers(
            "https://example.com",
            Some("csp=\"https://example.com/reports\", nel=\"https://example.com/nel\""),
            None,
            Some(
                "{\"report_to\":\"nel\",\"max_age\":86400,\"success_fraction\":0.0,\"failure_fraction\":1.0}",
            ),
            1_000,
        );
        assert_eq!(report.groups_registered, 2);
        assert!(report.nel_policy_registered);
        client
    }

    fn enqueue_csp(client: &mut ReportingClient, blocked: &str, now: u64) -> EnqueueOutcome {
        client.enqueue(
            ReportInput {
                origin: "https://example.com".into(),
                group: "csp".into(),
                url: "https://example.com/page".into(),
                user_agent: "Crabby test".into(),
                body: csp_body(blocked),
            },
            now,
        )
    }

    #[test]
    fn reporting_endpoints_parse_and_refuse_hostile_members() {
        let (groups, diags) = parse_reporting_endpoints(
            "csp=\"https://example.com/r?a=1,b=2\", bad name=\"https://x.example/\", \
             http=\"http://example.com/r\", creds=\"https://user:pw@example.com/r\", \
             frag=\"https://example.com/r#x\", local=\"http://127.0.0.1:8080/r\", \
             csp=\"https://example.com/dup\", unquoted=https://example.com/r",
            "https://example.com",
            0,
        );
        let names: Vec<&str> = groups.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(names, ["csp", "local"]);
        assert_eq!(groups[0].endpoints[0].url, "https://example.com/r?a=1,b=2");
        assert!(diags.len() >= 5, "{diags:?}");
        // Over-cap header and bad origin refuse whole.
        let (none, _) = parse_reporting_endpoints(&"x".repeat(20_000), "https://example.com", 0);
        assert!(none.is_empty());
        let (none, _) = parse_reporting_endpoints("a=\"https://e.example/\"", "not a url", 0);
        assert!(none.is_empty());
    }

    #[test]
    fn report_to_legacy_groups_priorities_and_expiry() {
        let (groups, diags) = parse_report_to(
            "[{\"group\":\"csp\",\"max_age\":3600,\"include_subdomains\":true,\"endpoints\":[\
             {\"url\":\"https://a.example/r\",\"priority\":2,\"weight\":1},\
             {\"url\":\"https://b.example/r\",\"priority\":1,\"weight\":3},\
             {\"url\":\"https://b.example/r\"},\
             {\"url\":\"http://c.example/r\"}]},\
             {\"group\":\"gone\",\"max_age\":0,\"endpoints\":[{\"url\":\"https://a.example/r\"}]},\
             {\"group\":\"noage\",\"endpoints\":[{\"url\":\"https://a.example/r\"}]}]",
            "https://example.com",
            10_000,
        );
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].endpoints.len(), 2);
        assert!(groups[0].include_subdomains);
        assert_eq!(groups[0].expires_at_ms, 10_000 + 3_600_000);
        assert!(diags.len() >= 3);
        assert!(groups[0].applies_to("https://example.com"));
        assert!(groups[0].applies_to("https://sub.example.com"));
        assert!(!groups[0].applies_to("https://example.com.evil.example"));
        assert!(!groups[0].applies_to("http://sub.example.com"));
        // Malformed JSON never panics.
        for hostile in ["", "{", "[1,2", "{\"a\":}", "null", "[{\"group\":1}]"] {
            let (g, d) = parse_report_to(hostile, "https://example.com", 0);
            assert!(g.is_empty() && !d.is_empty(), "{hostile}");
        }
    }

    #[test]
    fn nel_policy_and_sampling() {
        let (policy, _) = parse_nel(
            "{\"report_to\":\"nel\",\"max_age\":60,\"success_fraction\":0.5}",
            "https://example.com",
            0,
        );
        let policy = policy.unwrap();
        assert_eq!(policy.failure_fraction, 1.0);
        assert_eq!(policy.success_fraction, 0.5);
        assert!(!should_sample(0.0, "k"));
        assert!(should_sample(1.0, "k"));
        assert!(!should_sample(f64::NAN, "k"));
        // Deterministic and roughly uniform.
        let sampled = (0..1000)
            .filter(|i| should_sample(0.5, &format!("key-{i}")))
            .count();
        assert!((400..600).contains(&sampled), "{sampled}");
        assert_eq!(should_sample(0.5, "fixed"), should_sample(0.5, "fixed"));
        let (none, diags) = parse_nel("{\"max_age\":60}", "https://example.com", 0);
        assert!(none.is_none() && !diags.is_empty());
    }

    #[test]
    fn redaction_rules() {
        let origin = "https://example.com";
        assert_eq!(
            redact_report_url("https://example.com/a?b=1#frag", origin),
            "https://example.com/a?b=1"
        );
        assert_eq!(
            redact_report_url("https://user:pw@example.com/a", origin),
            "https://example.com/a"
        );
        assert_eq!(
            redact_report_url("https://other.example/a?secret=1", origin),
            "https://other.example"
        );
        assert_eq!(redact_report_url("data:text/html,hi", origin), "data");
        assert_eq!(
            redact_report_url("blob:https://example.com/id", origin),
            "blob"
        );
        assert_eq!(redact_report_url("inline", origin), "inline");
        assert_eq!(
            redact_report_url("javascript:alert(1)", origin),
            "javascript"
        );
        assert_eq!(redact_report_url("not a url", origin), "");
    }

    #[test]
    fn enqueue_plan_deliver_roundtrip() {
        let mut client = client_with_group();
        assert!(matches!(
            enqueue_csp(&mut client, "https://evil.example/x.js?secret=1", 2_000),
            EnqueueOutcome::Queued { .. }
        ));
        let plans = client.plan_deliveries(3_000, 42);
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].endpoint_url, "https://example.com/reports");
        assert_eq!(plans[0].content_type, "application/reports+json");
        assert!(plans[0].body_json.contains("\"type\":\"csp-violation\""));
        assert!(plans[0].body_json.contains("\"age\":1000"));
        // Cross-origin blocked URI reduced to origin; no secret.
        assert!(plans[0].body_json.contains("https://evil.example"));
        assert!(!plans[0].body_json.contains("secret"));
        // In-flight reports are not double-planned.
        assert!(client.plan_deliveries(3_000, 42).is_empty());
        let outcome = client.record_outcome(&plans[0], DeliveryOutcome::HttpStatus(204), 4_000);
        assert_eq!(outcome.delivered, 1);
        assert_eq!(client.queue_len(), 0);
        assert_eq!(client.stats().delivered, 1);
    }

    #[test]
    fn dedupe_coalesces_and_unknown_groups_drop() {
        let mut client = client_with_group();
        let first = enqueue_csp(&mut client, "inline", 2_000);
        let second = enqueue_csp(&mut client, "inline", 3_000);
        assert!(matches!(first, EnqueueOutcome::Queued { .. }));
        assert!(matches!(second, EnqueueOutcome::Coalesced { count: 2, .. }));
        assert_eq!(client.queue_len(), 1);
        let dropped = client.enqueue(
            ReportInput {
                origin: "https://example.com".into(),
                group: "nope".into(),
                url: "https://example.com/".into(),
                user_agent: String::new(),
                body: ReportBody::Crash {
                    reason: CrashReason::Oom,
                },
            },
            4_000,
        );
        assert_eq!(
            dropped,
            EnqueueOutcome::Dropped {
                reason: DropReason::UnknownGroup
            }
        );
        // Clock regression refuses.
        assert_eq!(
            enqueue_csp(&mut client, "eval", 1_000),
            EnqueueOutcome::Dropped {
                reason: DropReason::ClockRegression
            }
        );
    }

    #[test]
    fn retry_backoff_then_drop_at_attempt_cap() {
        let mut client = client_with_group();
        enqueue_csp(&mut client, "inline", 0 + 1_000);
        let mut now = 1_000;
        for attempt in 1..=MAX_DELIVERY_ATTEMPTS {
            let plans = client.plan_deliveries(now, 7);
            assert_eq!(plans.len(), 1, "attempt {attempt}");
            let outcome = client.record_outcome(&plans[0], DeliveryOutcome::HttpStatus(503), now);
            if attempt < MAX_DELIVERY_ATTEMPTS {
                assert_eq!(outcome.retry_scheduled, 1);
                let next = client.queued_reports()[0].next_attempt_ms;
                assert!(next > now);
                // Not due before the backoff elapses.
                assert!(client.plan_deliveries(now + 1, 7).is_empty());
                now = next;
            } else {
                assert_eq!(outcome.dropped, 1);
                assert_eq!(client.queue_len(), 0);
            }
        }
        // Other 4xx drops immediately.
        enqueue_csp(&mut client, "eval", now);
        let plans = client.plan_deliveries(now, 7);
        let outcome = client.record_outcome(&plans[0], DeliveryOutcome::HttpStatus(400), now);
        assert_eq!(outcome.dropped, 1);
    }

    #[test]
    fn gone_endpoint_removed_and_reports_retry_elsewhere() {
        let mut client = ReportingClient::new();
        client.ingest_headers(
            "https://example.com",
            None,
            Some(
                "[{\"group\":\"csp\",\"max_age\":3600,\"endpoints\":[\
                 {\"url\":\"https://a.example/r\",\"priority\":1},\
                 {\"url\":\"https://b.example/r\",\"priority\":2}]}]",
            ),
            None,
            0,
        );
        enqueue_csp(&mut client, "inline", 100);
        let plans = client.plan_deliveries(100, 1);
        assert_eq!(plans[0].endpoint_url, "https://a.example/r");
        let outcome = client.record_outcome(&plans[0], DeliveryOutcome::HttpStatus(410), 200);
        assert_eq!(outcome.endpoints_removed, 1);
        assert_eq!(outcome.groups_removed, 0);
        assert_eq!(outcome.retry_scheduled, 1);
        let next = client.queued_reports()[0].next_attempt_ms;
        let plans = client.plan_deliveries(next, 1);
        assert_eq!(plans[0].endpoint_url, "https://b.example/r");
        // 410 on the last endpoint removes the group and drops.
        let outcome = client.record_outcome(&plans[0], DeliveryOutcome::HttpStatus(410), next);
        assert_eq!(outcome.groups_removed, 1);
        assert_eq!(outcome.dropped, 1);
        assert!(client.groups().is_empty());
    }

    #[test]
    fn weighted_endpoint_choice_is_deterministic() {
        let mut client = ReportingClient::new();
        client.ingest_headers(
            "https://example.com",
            None,
            Some(
                "[{\"group\":\"csp\",\"max_age\":3600,\"endpoints\":[\
                 {\"url\":\"https://a.example/r\",\"weight\":9},\
                 {\"url\":\"https://b.example/r\",\"weight\":1}]}]",
            ),
            None,
            0,
        );
        let mut a_count = 0;
        for seed in 0..200u64 {
            enqueue_csp(&mut client, &format!("https://x{seed}.example/"), seed);
            let plans = client.plan_deliveries(seed, seed);
            if plans[0].endpoint_url == "https://a.example/r" {
                a_count += 1;
            }
            client.record_outcome(&plans[0], DeliveryOutcome::HttpStatus(200), seed);
        }
        assert!(
            a_count > 140,
            "weight 9:1 should favour a, got {a_count}/200"
        );
    }

    #[test]
    fn batch_caps_by_count() {
        let mut client = client_with_group();
        for i in 0..(MAX_DELIVERY_BATCH_REPORTS + 5) {
            enqueue_csp(
                &mut client,
                &format!("https://e{i}.example/x"),
                2_000 + i as u64,
            );
        }
        let plans = client.plan_deliveries(10_000, 3);
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].report_ids.len(), MAX_DELIVERY_BATCH_REPORTS);
        client.record_outcome(&plans[0], DeliveryOutcome::HttpStatus(200), 10_000);
        let plans = client.plan_deliveries(10_000, 3);
        assert_eq!(plans[0].report_ids.len(), 5);
    }

    #[test]
    fn legacy_csp_report_uri_shape() {
        let client = client_with_group();
        let reporting = extract_csp_reporting(
            "default-src 'self'; report-uri /csp-report https://collector.example/r; report-to csp",
        );
        assert_eq!(reporting.report_to_group.as_deref(), Some("csp"));
        assert_eq!(reporting.report_uris.len(), 2);
        let plans = client.plan_legacy_csp(
            &csp_body("https://evil.example/x?secret=1"),
            &reporting.report_uris,
            "https://example.com/page",
        );
        assert_eq!(plans.len(), 2);
        assert_eq!(plans[0].endpoint_url, "https://example.com/csp-report");
        assert_eq!(plans[0].content_type, "application/csp-report");
        assert!(plans[0].body_json.contains("\"csp-report\""));
        assert!(plans[0]
            .body_json
            .contains("\"violated-directive\":\"script-src\""));
        assert!(!plans[0].body_json.contains("secret"));
        // Protocol-relative and http report URIs refused.
        assert!(resolve_report_uri("//evil.example/r", "https://example.com/").is_none());
        assert!(resolve_report_uri("http://example.com/r", "https://example.com/").is_none());
    }

    #[test]
    fn network_error_sampling_and_policy_expiry() {
        let mut client = client_with_group();
        let body = || ReportBody::NetworkError {
            elapsed_ms: 120,
            phase: NelPhase::Connection,
            error_type: "tcp.timed_out".into(),
            status_code: None,
            protocol: "h2".into(),
            referrer: String::new(),
            sampling_fraction: 0.0,
            server_ip: "203.0.113.7".into(),
            url: "https://example.com/asset".into(),
        };
        // failure_fraction 1.0 queues; success_fraction 0.0 drops.
        assert!(matches!(
            client.enqueue_network_error(
                "https://example.com",
                false,
                body(),
                "https://example.com/asset",
                "ua",
                2_000
            ),
            EnqueueOutcome::Queued { .. }
        ));
        assert_eq!(
            client.enqueue_network_error(
                "https://example.com",
                true,
                body(),
                "https://example.com/asset",
                "ua",
                3_000
            ),
            EnqueueOutcome::Dropped {
                reason: DropReason::SampledOut
            }
        );
        let plans = client.plan_deliveries(4_000, 5);
        assert!(plans[0].body_json.contains("\"type\":\"network-error\""));
        assert!(plans[0].body_json.contains("\"sampling_fraction\":1"));
        // Unknown origin has no policy.
        assert_eq!(
            client.enqueue_network_error(
                "https://other.example",
                false,
                body(),
                "https://other.example/",
                "ua",
                5_000
            ),
            EnqueueOutcome::Dropped {
                reason: DropReason::UnknownGroup
            }
        );
    }

    #[test]
    fn group_expiry_and_clear_origin() {
        let mut client = ReportingClient::new();
        client.ingest_headers(
            "https://example.com",
            None,
            Some("[{\"group\":\"csp\",\"max_age\":10,\"endpoints\":[{\"url\":\"https://a.example/r\"}]}]"),
            None,
            0,
        );
        assert!(matches!(
            enqueue_csp(&mut client, "inline", 5_000),
            EnqueueOutcome::Queued { .. }
        ));
        // Past max_age the group is gone and reports drop.
        assert_eq!(
            enqueue_csp(&mut client, "eval", 20_000),
            EnqueueOutcome::Dropped {
                reason: DropReason::UnknownGroup
            }
        );
        let (groups, policies, reports) = client.clear_origin("https://example.com");
        assert_eq!((groups, policies), (0, 0));
        assert_eq!(reports, 1);
    }

    #[test]
    fn persistence_roundtrip_and_tamper_refusal() {
        let mut client = client_with_group();
        enqueue_csp(&mut client, "inline", 2_000);
        client.enqueue(
            ReportInput {
                origin: "https://example.com".into(),
                group: "nel".into(),
                url: "https://example.com/".into(),
                user_agent: "ua\twith%escapes".into(),
                body: ReportBody::Deprecation {
                    id: "OldApi".into(),
                    anticipated_removal_ms: Some(1_800_000_000_000),
                    message: "use NewApi".into(),
                    source_file: "https://example.com/app.js".into(),
                    line_number: 1,
                    column_number: 2,
                },
            },
            2_500,
        );
        let text = client.serialize();
        let loaded = ReportingClient::deserialize(&text).expect("roundtrip");
        assert_eq!(loaded.queue_len(), 2);
        assert_eq!(loaded.groups().len(), 2);
        assert_eq!(loaded.nel_policies().len(), 1);
        assert_eq!(loaded.serialize(), text);
        // Tampering refuses whole.
        for hostile in [
            text.replacen("crabby-reporting-v1", "crabby-reporting-v2", 1),
            text.replacen(
                "https://example.com/reports",
                "http://example.com/reports",
                1,
            ),
            format!("{text}bogus\tline\n"),
            text.replacen("next_id\t3", "next_id\t1", 1),
            text.replacen("inline", "https://evil.example/x?secret=1", 1),
        ] {
            assert!(
                ReportingClient::deserialize(&hostile).is_none(),
                "{hostile:.80}"
            );
        }
        assert!(ReportingClient::deserialize("").is_none());
        assert!(ReportingClient::deserialize(&"x".repeat(MAX_REPORTING_STATE_BYTES + 1)).is_none());
    }

    #[test]
    fn hostile_sweep_never_panics_and_never_leaks() {
        // Seeded sweep over hostile headers/bodies: parsing
        // and queueing must never panic, and no planned body
        // may contain credentials, fragments, or query
        // secrets from cross-origin URLs.
        let mut state: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let fragments = [
            "csp=\"https://example.com/r\"",
            "x=\"http://evil.example/r\"",
            "y=\"https://user:pw@example.com/r\"",
            "z=notquoted",
            "a=\"https://example.com/%22\"",
            "",
            ";;;,,,===",
            "csp=\"https://example.com/dup\"",
        ];
        for round in 0..500u64 {
            let mut client = ReportingClient::new();
            let header = (0..4)
                .map(|_| fragments[(next() % fragments.len() as u64) as usize])
                .collect::<Vec<_>>()
                .join(", ");
            client.ingest_headers("https://example.com", Some(&header), None, None, round);
            let blocked = format!(
                "https://user:pw@evil{}.example/x?secret={}#frag",
                next() % 10,
                next()
            );
            let _ = enqueue_csp(&mut client, &blocked, round + 1);
            for plan in client.plan_deliveries(round + 1, next()) {
                assert!(!plan.body_json.contains("secret"), "{}", plan.body_json);
                assert!(!plan.body_json.contains("pw@"), "{}", plan.body_json);
                assert!(!plan.body_json.contains("#frag"), "{}", plan.body_json);
                assert!(plan.endpoint_url.starts_with("https://"));
            }
            let text = client.serialize();
            assert!(ReportingClient::deserialize(&text).is_some());
        }
    }
}
