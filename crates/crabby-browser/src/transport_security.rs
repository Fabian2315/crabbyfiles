//! Transport/request-metadata security policies that sit next
//! to [`crate::web_security`] (CSP/CORS/SRI/mixed content):
//! HTTP Strict Transport Security, Referrer-Policy, and
//! `X-Content-Type-Options: nosniff` MIME blocking.
//!
//! Before this module none of the three existed: a site that
//! sent `Strict-Transport-Security` was still reachable over
//! plain http on the next typed/linked navigation (sslstrip
//! surface), no `Referer` header was ever sent (sites that
//! gate on it, and CSRF referer checks, saw a header real
//! browsers always send under the default policy), and a
//! `nosniff` script/stylesheet response was executed/applied
//! whatever its `Content-Type` said (the exact MIME-confusion
//! XSS nosniff exists to stop).
//!
//! What is real:
//! * HSTS (RFC 6797): `Strict-Transport-Security` is observed
//!   only on https responses, first header wins, `max-age`
//!   required (quoted or bare, digits only, clamped to two
//!   years), `includeSubDomains`, `max-age=0` removes the
//!   host's own policy, IP-literal/localhost hosts ignored,
//!   entry cap with soonest-expiry eviction, persisted by
//!   [`crate::netstate`] next to the cookie jar. Known-host
//!   http URLs are rewritten to https before any network
//!   traffic (navigations, subresources, `fetch()`, redirect
//!   hops) in the engine fetch choke points.
//! * Referrer-Policy: all eight policies, header parsing
//!   (comma list, last recognized token wins), `<meta
//!   name="referrer">`, per-element `referrerpolicy` /
//!   `rel="noreferrer"` where the loader captures them, and
//!   the fetch() `referrer`/`referrerPolicy` init. Default is
//!   `strict-origin-when-cross-origin`, the modern browser
//!   default. Fragments and userinfo never leave; downgrade
//!   (https page to http target) suppresses or trims exactly
//!   as each policy requires.
//! * nosniff: script/worker loads require a JavaScript MIME
//!   essence and stylesheet loads require `text/css` when the
//!   response carries `X-Content-Type-Options: nosniff`
//!   (Fetch/MIME-sniffing spec lists); a missing or wrong
//!   type blocks the load instead of sniffing.
//!
//! Cross-origin isolation / embedding (2026-12-22):
//! `Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-
//! Policy`, `Cross-Origin-Resource-Policy`,
//! `Permissions-Policy`, and `X-Frame-Options` are parsed
//! from response headers onto the document
//! (`Document::apply_response_security_headers`).
//! `cross_origin_isolated` follows the platform rule
//! (secure context + COOP `same-origin` + COEP
//! `require-corp`/`credentialless`) and is exposed to page
//! script as `window.crossOriginIsolated` next to
//! `window.isSecureContext`. CORP/COEP are enforced before
//! a cross-origin subresource is *used* (stylesheets and
//! `@import`, classic/module scripts, images, webfonts --
//! fonts in CORS mode, so a cross-origin font also needs
//! `Access-Control-Allow-Origin`, as in browsers).
//! Permissions-Policy allowlists evaluate per feature
//! (header value, else the feature's default allowlist for
//! the known-feature subset) and are exposed as
//! `document.permissionsPolicy`. `X-Frame-Options`
//! evaluates against an ancestor chain with CSP
//! `frame-ancestors` taking precedence when present.
//!
//! Honest limits: no HSTS preload list (a first visit to a
//! host that was never seen over https can still start on
//! http if the user/link asks for http, exactly like a
//! browser without the host in its preload list); COOP
//! popup/opener severing and COEP `credentialless`
//! credential omission are not modeled (there is no
//! multi-window opener graph, and third-party cookies are
//! already blocked by default -- a same-site cross-origin
//! credentialless load may still carry cookies);
//! `report-to` parameters on COOP/COEP are parsed and
//! dropped (no reporting-endpoint client, same as CSP
//! reporting); there is no iframe model, so XFO /
//! `frame-ancestors` evaluation has no live embedding to
//! refuse yet; Permissions-Policy gates no powerful-feature
//! API yet because none exists (camera/mic/location have
//! no engine API -- see GAPS.md), so it is evaluation +
//! page-visible state, not a prompt veto; referrer policy
//! of a stylesheet's own `@import` chain uses the document
//! policy (the CSS `referrerpolicy` descriptor is not
//! modeled). CORP/COEP block use after the response
//! arrives; the bytes were already downloaded (browsers
//! can stop at the headers -- the synchronous fetch layer
//! cannot).

use std::collections::HashMap;

use crate::public_suffix::site_of_host;
use crate::url::{is_local_host, parse_absolute, ParsedUrl};

/// Hostile-input caps.
pub const MAX_HSTS_ENTRIES: usize = 1024;
pub const MAX_HSTS_MAX_AGE_SECS: i64 = 2 * 365 * 24 * 60 * 60;
pub const MAX_REFERRER_BYTES: usize = 8192;

// ------------------------------------------------------------------ referrer policy

/// Referrer-Policy values (W3C Referrer Policy). The empty
/// string in markup means "use the document/default policy"
/// and is represented by callers keeping their current value,
/// not by a variant here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ReferrerPolicy {
    NoReferrer,
    NoReferrerWhenDowngrade,
    Origin,
    OriginWhenCrossOrigin,
    SameOrigin,
    StrictOrigin,
    #[default]
    StrictOriginWhenCrossOrigin,
    UnsafeUrl,
}

impl ReferrerPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            ReferrerPolicy::NoReferrer => "no-referrer",
            ReferrerPolicy::NoReferrerWhenDowngrade => "no-referrer-when-downgrade",
            ReferrerPolicy::Origin => "origin",
            ReferrerPolicy::OriginWhenCrossOrigin => "origin-when-cross-origin",
            ReferrerPolicy::SameOrigin => "same-origin",
            ReferrerPolicy::StrictOrigin => "strict-origin",
            ReferrerPolicy::StrictOriginWhenCrossOrigin => "strict-origin-when-cross-origin",
            ReferrerPolicy::UnsafeUrl => "unsafe-url",
        }
    }

    /// Parse one policy token (attribute value). Empty or
    /// unrecognized values return `None` (caller keeps the
    /// inherited policy, per spec).
    pub fn parse_token(value: &str) -> Option<ReferrerPolicy> {
        Some(match value.trim().to_ascii_lowercase().as_str() {
            "no-referrer" => ReferrerPolicy::NoReferrer,
            "no-referrer-when-downgrade" => ReferrerPolicy::NoReferrerWhenDowngrade,
            "origin" => ReferrerPolicy::Origin,
            "origin-when-cross-origin" => ReferrerPolicy::OriginWhenCrossOrigin,
            "same-origin" => ReferrerPolicy::SameOrigin,
            "strict-origin" => ReferrerPolicy::StrictOrigin,
            "strict-origin-when-cross-origin" => ReferrerPolicy::StrictOriginWhenCrossOrigin,
            "unsafe-url" => ReferrerPolicy::UnsafeUrl,
            _ => return None,
        })
    }

    /// Parse a `Referrer-Policy` header / meta content value:
    /// a comma-separated list where the last recognized token
    /// wins (so a site can list a fallback then a newer
    /// policy). `None` when nothing is recognized.
    pub fn parse_header(value: &str) -> Option<ReferrerPolicy> {
        let mut found = None;
        for token in value.split(',').take(16) {
            if let Some(policy) = ReferrerPolicy::parse_token(token) {
                found = Some(policy);
            }
        }
        found
    }

    /// Policy from response headers (last header wins, each
    /// parsed as a token list).
    pub fn from_headers(headers: &[(String, String)]) -> Option<ReferrerPolicy> {
        let mut found = None;
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("referrer-policy") {
                if let Some(policy) = ReferrerPolicy::parse_header(value) {
                    found = Some(policy);
                }
            }
        }
        found
    }
}

fn effective_port(url: &ParsedUrl) -> u16 {
    url.port
        .unwrap_or(if url.scheme == "https" { 443 } else { 80 })
}

fn same_origin(a: &ParsedUrl, b: &ParsedUrl) -> bool {
    a.scheme == b.scheme && a.host == b.host && effective_port(a) == effective_port(b)
}

/// https referrer to a non-trustworthy http target. Loopback
/// http is potentially trustworthy, so it is not a downgrade.
fn is_downgrade(referrer: &ParsedUrl, target: &ParsedUrl) -> bool {
    referrer.scheme == "https" && target.scheme == "http" && !is_local_host(&target.host)
}

/// Full referrer URL with fragment and any userinfo removed.
/// `ParsedUrl` does not model userinfo separately, so an
/// authority containing `@` is rebuilt from the parsed parts
/// (which drops it) rather than echoing the raw string.
fn full_referrer(referrer: &ParsedUrl) -> String {
    let mut out = referrer.origin();
    out.push_str(&referrer.path);
    if let Some(query) = &referrer.query {
        out.push('?');
        out.push_str(query);
    }
    out
}

fn origin_referrer(referrer: &ParsedUrl) -> String {
    format!("{}/", referrer.origin())
}

/// Compute the `Referer` header value for a request from
/// `referrer_url` (the document/worker issuing it) to
/// `target_url` under `policy`. `None` means send no header.
/// Only http/https referrers and targets participate; a
/// `file:`/`data:` document never leaks its URL.
pub fn referrer_header(
    policy: ReferrerPolicy,
    referrer_url: &str,
    target_url: &str,
) -> Option<String> {
    if referrer_url.len() > MAX_REFERRER_BYTES {
        return None;
    }
    let referrer = parse_absolute(referrer_url)?;
    let target = parse_absolute(target_url)?;
    if !matches!(referrer.scheme.as_str(), "http" | "https")
        || !matches!(target.scheme.as_str(), "http" | "https")
    {
        return None;
    }
    let same = same_origin(&referrer, &target);
    let downgrade = is_downgrade(&referrer, &target);
    let value = match policy {
        ReferrerPolicy::NoReferrer => return None,
        ReferrerPolicy::NoReferrerWhenDowngrade => {
            if downgrade {
                return None;
            }
            full_referrer(&referrer)
        }
        ReferrerPolicy::Origin => origin_referrer(&referrer),
        ReferrerPolicy::OriginWhenCrossOrigin => {
            if same {
                full_referrer(&referrer)
            } else {
                origin_referrer(&referrer)
            }
        }
        ReferrerPolicy::SameOrigin => {
            if !same {
                return None;
            }
            full_referrer(&referrer)
        }
        ReferrerPolicy::StrictOrigin => {
            if downgrade {
                return None;
            }
            origin_referrer(&referrer)
        }
        ReferrerPolicy::StrictOriginWhenCrossOrigin => {
            if downgrade {
                return None;
            }
            if same {
                full_referrer(&referrer)
            } else {
                origin_referrer(&referrer)
            }
        }
        ReferrerPolicy::UnsafeUrl => full_referrer(&referrer),
    };
    // Header-splitting guard: a referrer with raw CR/LF/space
    // (hostile authored URL that survived parsing) is dropped
    // whole rather than escaped into a different URL.
    if value.contains(['\r', '\n', '\0', ' ']) || value.len() > MAX_REFERRER_BYTES {
        return None;
    }
    Some(value)
}

// ------------------------------------------------------------------ HSTS

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HstsEntry {
    expiry_unix: i64,
    include_subdomains: bool,
}

/// Known-host HSTS policies (RFC 6797 section 8). Keyed by
/// lowercase host; subdomain coverage comes from an ancestor
/// entry with `includeSubDomains`.
#[derive(Clone, Debug, Default)]
pub struct HstsStore {
    entries: HashMap<String, HstsEntry>,
}

fn is_ip_literal(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
}

/// Hosts HSTS may apply to: real DNS names only. RFC 6797
/// ignores IP literals; localhost is excluded too (it is
/// already potentially trustworthy, and pinning it would
/// break local development servers).
fn hsts_host_ok(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.contains('.')
        && !is_ip_literal(host)
        && !is_local_host(host)
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
        && !host.contains("..")
}

impl HstsStore {
    pub fn new() -> Self {
        HstsStore::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        n
    }

    fn prune_expired(&mut self, now_unix: i64) {
        self.entries.retain(|_, e| e.expiry_unix > now_unix);
    }

    /// Observe a response's `Strict-Transport-Security`
    /// header. Only https responses count (an http response
    /// must not be able to pin or unpin a host), only the
    /// first STS header is processed, and a malformed header
    /// (no `max-age`, duplicate directives, non-digit
    /// max-age) is ignored whole. Returns true when the
    /// store changed (caller persists).
    pub fn observe_response(
        &mut self,
        response_url: &str,
        headers: &[(String, String)],
        now_unix: i64,
    ) -> bool {
        let Some(parsed) = parse_absolute(response_url) else {
            return false;
        };
        if parsed.scheme != "https" || !hsts_host_ok(&parsed.host) {
            return false;
        }
        let Some((_, value)) = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("strict-transport-security"))
        else {
            return false;
        };
        if value.len() > 1024 {
            return false;
        }
        let mut max_age: Option<i64> = None;
        let mut include_subdomains = false;
        let mut seen_include = false;
        for directive in value.split(';') {
            let directive = directive.trim();
            if directive.is_empty() {
                continue;
            }
            let (name, arg) = match directive.split_once('=') {
                Some((name, arg)) => (name.trim(), Some(arg.trim())),
                None => (directive, None),
            };
            match name.to_ascii_lowercase().as_str() {
                "max-age" => {
                    if max_age.is_some() {
                        return false; // duplicate directive: invalid header
                    }
                    let Some(arg) = arg else { return false };
                    let arg = arg
                        .strip_prefix('"')
                        .and_then(|a| a.strip_suffix('"'))
                        .unwrap_or(arg);
                    if arg.is_empty() || !arg.bytes().all(|b| b.is_ascii_digit()) {
                        return false;
                    }
                    // Saturating parse: a 40-digit max-age is
                    // clamped, not an overflow or a rejection.
                    let mut secs: i64 = 0;
                    for digit in arg.bytes() {
                        secs = secs
                            .saturating_mul(10)
                            .saturating_add(i64::from(digit - b'0'));
                        if secs >= MAX_HSTS_MAX_AGE_SECS {
                            secs = MAX_HSTS_MAX_AGE_SECS;
                            break;
                        }
                    }
                    max_age = Some(secs);
                }
                "includesubdomains" => {
                    if seen_include {
                        return false;
                    }
                    seen_include = true;
                    include_subdomains = true;
                }
                // `preload` and unknown directives are ignored
                // (no preload list is shipped; see module docs).
                _ => {}
            }
        }
        let Some(max_age) = max_age else {
            return false;
        };
        self.prune_expired(now_unix);
        if max_age == 0 {
            // Removes this host's own policy. An ancestor's
            // includeSubDomains policy still applies, as in
            // browsers: a subdomain cannot unpin its parent.
            return self.entries.remove(&parsed.host).is_some();
        }
        let entry = HstsEntry {
            expiry_unix: now_unix.saturating_add(max_age),
            include_subdomains,
        };
        let changed = self.entries.get(&parsed.host) != Some(&entry);
        if !self.entries.contains_key(&parsed.host) && self.entries.len() >= MAX_HSTS_ENTRIES {
            // Evict the soonest-expiring entry rather than
            // refusing the new pin outright.
            if let Some(victim) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.expiry_unix)
                .map(|(host, _)| host.clone())
            {
                self.entries.remove(&victim);
            }
        }
        self.entries.insert(parsed.host, entry);
        changed
    }

    /// Is `host` pinned to https at `now_unix` (exact entry,
    /// or an ancestor with `includeSubDomains`)?
    pub fn is_pinned(&mut self, host: &str, now_unix: i64) -> bool {
        self.prune_expired(now_unix);
        let host = host.to_ascii_lowercase();
        if self.entries.contains_key(&host) {
            return true;
        }
        let mut rest = host.as_str();
        while let Some((_, parent)) = rest.split_once('.') {
            if let Some(entry) = self.entries.get(parent) {
                if entry.include_subdomains {
                    return true;
                }
            }
            rest = parent;
        }
        false
    }

    /// Rewrite an http URL to https when its host is pinned.
    /// Port 80 becomes the https default; any other explicit
    /// port is kept (RFC 6797 section 8.3). `None` when no
    /// rewrite applies.
    pub fn upgrade_url(&mut self, url: &str, now_unix: i64) -> Option<String> {
        let parsed = parse_absolute(url)?;
        if parsed.scheme != "http" || !self.is_pinned(&parsed.host, now_unix) {
            return None;
        }
        let mut upgraded = parsed.clone();
        upgraded.scheme = "https".to_string();
        if upgraded.port == Some(80) {
            upgraded.port = None;
        }
        Some(upgraded.display())
    }

    /// Tab-separated `host \t expiry \t include-subdomains`
    /// lines, sorted for stable diffs. Same on-disk shape as
    /// the cookie jar file.
    pub fn serialize(&self, now_unix: i64) -> String {
        let mut rows: Vec<(&String, &HstsEntry)> = self
            .entries
            .iter()
            .filter(|(_, e)| e.expiry_unix > now_unix)
            .collect();
        rows.sort_by(|a, b| a.0.cmp(b.0));
        let mut out = String::new();
        for (host, entry) in rows {
            out.push_str(&format!(
                "{host}\t{}\t{}\n",
                entry.expiry_unix,
                u8::from(entry.include_subdomains)
            ));
        }
        out
    }

    /// Load a serialized store. Hostile/corrupt lines are
    /// skipped, never fatal; expiry is clamped to the same
    /// two-year ceiling as a live header.
    pub fn deserialize(text: &str, now_unix: i64) -> HstsStore {
        let mut store = HstsStore::new();
        for line in text.lines().take(MAX_HSTS_ENTRIES * 2) {
            let mut parts = line.split('\t');
            let (Some(host), Some(expiry), Some(include)) =
                (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let host = host.trim().to_ascii_lowercase();
            let Ok(expiry) = expiry.trim().parse::<i64>() else {
                continue;
            };
            if !hsts_host_ok(&host) || expiry <= now_unix {
                continue;
            }
            if store.entries.len() >= MAX_HSTS_ENTRIES && !store.entries.contains_key(&host) {
                continue;
            }
            store.entries.insert(
                host,
                HstsEntry {
                    expiry_unix: expiry.min(now_unix.saturating_add(MAX_HSTS_MAX_AGE_SECS)),
                    include_subdomains: include.trim() == "1",
                },
            );
        }
        store
    }
}

// ------------------------------------------------------------------ nosniff

/// JavaScript MIME type essences (MIME Sniffing spec).
const JS_MIME_ESSENCES: &[&str] = &[
    "application/ecmascript",
    "application/javascript",
    "application/x-ecmascript",
    "application/x-javascript",
    "text/ecmascript",
    "text/javascript",
    "text/javascript1.0",
    "text/javascript1.1",
    "text/javascript1.2",
    "text/javascript1.3",
    "text/javascript1.4",
    "text/javascript1.5",
    "text/jscript",
    "text/livescript",
    "text/x-ecmascript",
    "text/x-javascript",
];

/// What a nosniff check is guarding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NosniffKind {
    Script,
    Style,
}

impl NosniffKind {
    fn label(self) -> &'static str {
        match self {
            NosniffKind::Script => "script",
            NosniffKind::Style => "stylesheet",
        }
    }
    fn mime_ok(self, essence: &str) -> bool {
        match self {
            NosniffKind::Script => JS_MIME_ESSENCES.contains(&essence),
            NosniffKind::Style => essence == "text/css",
        }
    }
}

pub fn has_nosniff(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("x-content-type-options")
            && value.trim().eq_ignore_ascii_case("nosniff")
    })
}

/// MIME essence of the response `Content-Type` (lowercase,
/// parameters stripped), or empty when absent.
pub fn content_type_essence(headers: &[(String, String)]) -> String {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| {
            value
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .unwrap_or_default()
}

/// `Some(reason)` when `nosniff` blocks this load: the
/// response declared `X-Content-Type-Options: nosniff` and
/// its Content-Type is not a valid essence for the kind
/// (missing type blocks too; sniffing is exactly what the
/// header forbids). Without nosniff this never blocks --
/// the engine's existing content-type gating applies.
pub fn nosniff_block(headers: &[(String, String)], kind: NosniffKind) -> Option<String> {
    if !has_nosniff(headers) {
        return None;
    }
    let essence = content_type_essence(headers);
    if kind.mime_ok(&essence) {
        None
    } else {
        Some(format!(
            "{} blocked by X-Content-Type-Options: nosniff (Content-Type: {})",
            kind.label(),
            if essence.is_empty() {
                "missing"
            } else {
                essence.as_str()
            }
        ))
    }
}

// ------------------------------------------------------------------ cross-origin isolation / embedding

/// Hostile-header caps for the isolation policies.
pub const MAX_ISOLATION_HEADER_BYTES: usize = 1024;
pub const MAX_PERMISSIONS_POLICY_BYTES: usize = 8192;
pub const MAX_PERMISSIONS_FEATURES: usize = 64;
pub const MAX_ALLOWLIST_ORIGINS: usize = 32;

/// `Cross-Origin-Opener-Policy` value (HTML spec). Invalid
/// or repeated headers parse to `UnsafeNone`: a malformed
/// header must never grant isolation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Coop {
    #[default]
    UnsafeNone,
    SameOrigin,
    SameOriginAllowPopups,
}

impl Coop {
    pub fn as_str(self) -> &'static str {
        match self {
            Coop::UnsafeNone => "unsafe-none",
            Coop::SameOrigin => "same-origin",
            Coop::SameOriginAllowPopups => "same-origin-allow-popups",
        }
    }

    pub fn from_headers(headers: &[(String, String)]) -> Coop {
        match sf_token_header(headers, "cross-origin-opener-policy") {
            Some((token, _report_to)) => match token.as_str() {
                "same-origin" => Coop::SameOrigin,
                "same-origin-allow-popups" => Coop::SameOriginAllowPopups,
                _ => Coop::UnsafeNone,
            },
            None => Coop::UnsafeNone,
        }
    }
}

/// `Cross-Origin-Embedder-Policy` value (HTML spec).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Coep {
    #[default]
    UnsafeNone,
    RequireCorp,
    Credentialless,
}

impl Coep {
    pub fn as_str(self) -> &'static str {
        match self {
            Coep::UnsafeNone => "unsafe-none",
            Coep::RequireCorp => "require-corp",
            Coep::Credentialless => "credentialless",
        }
    }

    pub fn from_headers(headers: &[(String, String)]) -> Coep {
        match sf_token_header(headers, "cross-origin-embedder-policy") {
            Some((token, _report_to)) => match token.as_str() {
                "require-corp" => Coep::RequireCorp,
                "credentialless" => Coep::Credentialless,
                _ => Coep::UnsafeNone,
            },
            None => Coep::UnsafeNone,
        }
    }
}

/// `Cross-Origin-Resource-Policy` value (Fetch spec). An
/// absent or invalid header is `None` -- the Fetch parsing
/// algorithm ignores unrecognized values rather than
/// blocking, so protection only exists when the server
/// spells it correctly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Corp {
    SameSite,
    SameOrigin,
    CrossOrigin,
}

impl Corp {
    pub fn as_str(self) -> &'static str {
        match self {
            Corp::SameSite => "same-site",
            Corp::SameOrigin => "same-origin",
            Corp::CrossOrigin => "cross-origin",
        }
    }

    pub fn from_headers(headers: &[(String, String)]) -> Option<Corp> {
        let (token, report_to) = sf_token_header(headers, "cross-origin-resource-policy")?;
        if report_to.is_some() {
            return None; // CORP takes no parameters
        }
        match token.as_str() {
            "same-site" => Some(Corp::SameSite),
            "same-origin" => Some(Corp::SameOrigin),
            "cross-origin" => Some(Corp::CrossOrigin),
            _ => None,
        }
    }
}

/// Parse a structured-field token header (`token` or
/// `token; report-to="endpoint"`). Exactly one header may
/// be present; repeats, oversize values, unknown
/// parameters, and malformed tokens all yield `None`.
/// The `report-to` endpoint is returned for completeness;
/// callers currently drop it (no reporting client yet).
fn sf_token_header(headers: &[(String, String)], name: &str) -> Option<(String, Option<String>)> {
    let mut values = headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str());
    let value = values.next()?;
    if values.next().is_some() || value.len() > MAX_ISOLATION_HEADER_BYTES {
        return None;
    }
    let mut parts = value.split(';');
    let token = parts.next()?.trim().to_ascii_lowercase();
    if token.is_empty()
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'*'))
    {
        return None;
    }
    let mut report_to = None;
    for param in parts {
        let param = param.trim();
        if param.is_empty() {
            continue;
        }
        let (key, raw) = param.split_once('=')?;
        if !key.trim().eq_ignore_ascii_case("report-to") || report_to.is_some() {
            return None;
        }
        let raw = raw.trim();
        let endpoint = raw
            .strip_prefix('"')
            .and_then(|r| r.strip_suffix('"'))
            .unwrap_or(raw);
        if endpoint.is_empty()
            || endpoint.len() > 128
            || !endpoint
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return None;
        }
        report_to = Some(endpoint.to_string());
    }
    Some((token, report_to))
}

/// Secure-context test for a document URL (Secure Contexts
/// spec, subset): https/wss, loopback http/ws (potentially
/// trustworthy), and `file:` are secure; everything else
/// (plain http on a public host, `data:`, internal pages)
/// is not.
pub fn is_secure_context_url(url: &str) -> bool {
    let Some(parsed) = parse_absolute(url) else {
        return false;
    };
    match parsed.scheme.as_str() {
        "https" | "wss" | "file" => true,
        "http" | "ws" => is_local_host(&parsed.host),
        _ => false,
    }
}

/// Schemeful same-site between two URLs: same scheme and
/// same registrable domain (public-suffix site). An http
/// page and an https subresource on one domain are
/// cross-site, matching modern browsers.
pub fn schemeful_same_site(a: &ParsedUrl, b: &ParsedUrl) -> bool {
    matches!(a.scheme.as_str(), "http" | "https")
        && a.scheme == b.scheme
        && site_of_host(&a.host) == site_of_host(&b.host)
}

/// `window.crossOriginIsolated`: secure context + COOP
/// `same-origin` + COEP `require-corp` or `credentialless`.
pub fn cross_origin_isolated(document_url: &str, coop: Coop, coep: Coep) -> bool {
    is_secure_context_url(document_url)
        && coop == Coop::SameOrigin
        && matches!(coep, Coep::RequireCorp | Coep::Credentialless)
}

/// How a subresource load participates in CORS. Element
/// loads (script/style/img without `crossorigin`) are
/// `NoCors`; webfonts are always `Cors` in browsers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmbedMode {
    NoCors,
    Cors,
}

/// `Some(reason)` when a cross-origin subresource response
/// must not be used by `document_url` under its COEP and
/// the response's CORP (Fetch "cross-origin resource
/// policy check" + COEP require-corp rule). Same-origin
/// loads and non-http(s) resources never block here (other
/// layers gate `file:`/`data:`). In `Cors` mode CORP does
/// not apply; the response instead needs a matching
/// `Access-Control-Allow-Origin` (non-credentialed), which
/// is also what satisfies COEP for CORS loads.
pub fn embedding_block(
    document_url: &str,
    coep: Coep,
    resource_url: &str,
    response_headers: &[(String, String)],
    mode: EmbedMode,
) -> Option<String> {
    let resource = parse_absolute(resource_url)?;
    if !matches!(resource.scheme.as_str(), "http" | "https") {
        return None;
    }
    let document = parse_absolute(document_url);
    if let Some(document) = &document {
        if same_origin(document, &resource) {
            return None;
        }
    }
    match mode {
        EmbedMode::Cors => {
            let Some(origin) = crate::web_security::origin_of(document_url) else {
                return Some(format!(
                    "cross-origin load of {resource_url} blocked: document has no origin to approve it"
                ));
            };
            crate::web_security::check_actual_response(response_headers, &origin, false)
                .err()
                .map(|reason| format!("{reason} (cross-origin font/resource load)"))
        }
        EmbedMode::NoCors => match Corp::from_headers(response_headers) {
            Some(Corp::SameOrigin) => Some(format!(
                "cross-origin load of {resource_url} blocked by Cross-Origin-Resource-Policy: same-origin"
            )),
            Some(Corp::SameSite) => {
                let same_site = document
                    .as_ref()
                    .is_some_and(|d| schemeful_same_site(d, &resource));
                if same_site {
                    None
                } else {
                    Some(format!(
                        "cross-site load of {resource_url} blocked by Cross-Origin-Resource-Policy: same-site"
                    ))
                }
            }
            Some(Corp::CrossOrigin) => None,
            None => {
                if coep == Coep::RequireCorp {
                    Some(format!(
                        "cross-origin load of {resource_url} blocked by Cross-Origin-Embedder-Policy: require-corp (response has no Cross-Origin-Resource-Policy)"
                    ))
                } else {
                    None
                }
            }
        },
    }
}

// ------------------------------------------------------------------ Permissions-Policy

#[derive(Clone, Debug, PartialEq, Eq)]
enum AllowItem {
    SelfOrigin,
    Origin(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Allowlist {
    All,
    List(Vec<AllowItem>),
}

/// Known features whose default allowlist is `self`
/// (Permissions Policy spec / feature specs; subset --
/// features not listed here and not in the header are
/// treated as allowed, since gating an unknown feature
/// would break pages for no defined benefit).
const DEFAULT_SELF_FEATURES: &[&str] = &[
    "accelerometer",
    "autoplay",
    "bluetooth",
    "camera",
    "clipboard-read",
    "clipboard-write",
    "display-capture",
    "encrypted-media",
    "fullscreen",
    "geolocation",
    "gyroscope",
    "hid",
    "local-fonts",
    "magnetometer",
    "microphone",
    "midi",
    "payment",
    "publickey-credentials-get",
    "screen-wake-lock",
    "serial",
    "usb",
    "web-share",
    "window-management",
    "xr-spatial-tracking",
];

/// Known features whose default allowlist is `*`.
const DEFAULT_ALL_FEATURES: &[&str] = &[
    "attribution-reporting",
    "browsing-topics",
    "interest-cohort",
    "picture-in-picture",
];

/// Parsed `Permissions-Policy` header (structured-fields
/// dictionary: `camera=(self "https://meet.example"),
/// geolocation=(), payment=*`). Malformed members are
/// skipped (the feature falls back to its default
/// allowlist, which is `self` for the sensitive features
/// -- fail-closed where it matters); caps bound hostile
/// headers. The legacy `Feature-Policy` header is not
/// parsed (removed from browsers).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PermissionsPolicy {
    features: Vec<(String, Allowlist)>,
}

impl PermissionsPolicy {
    pub fn from_headers(headers: &[(String, String)]) -> PermissionsPolicy {
        let mut policy = PermissionsPolicy::default();
        let mut total = 0usize;
        for (name, value) in headers {
            if !name.eq_ignore_ascii_case("permissions-policy") {
                continue;
            }
            total += value.len();
            if total > MAX_PERMISSIONS_POLICY_BYTES {
                break;
            }
            for member in split_sf_members(value) {
                policy.add_member(member.trim());
            }
        }
        policy
    }

    fn add_member(&mut self, member: &str) {
        let Some((name, raw)) = member.split_once('=') else {
            return;
        };
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return;
        }
        let Some(allowlist) = parse_allowlist(raw.trim()) else {
            return;
        };
        // Structured-fields dictionary: a repeated key
        // replaces the earlier value.
        if let Some(slot) = self.features.iter_mut().find(|(f, _)| *f == name) {
            slot.1 = allowlist;
        } else if self.features.len() < MAX_PERMISSIONS_FEATURES {
            self.features.push((name, allowlist));
        }
    }

    pub fn is_empty(&self) -> bool {
        self.features.is_empty()
    }

    pub fn len(&self) -> usize {
        self.features.len()
    }

    /// Feature names named by the header, in header order.
    pub fn named_features(&self) -> Vec<String> {
        self.features.iter().map(|(f, _)| f.clone()).collect()
    }

    /// May `target_url` (the origin asking) use `feature`
    /// in a document at `document_url`? Header allowlist
    /// wins; absent that, the feature's default allowlist
    /// for the known subset; unknown features are allowed.
    pub fn feature_allowed(&self, feature: &str, document_url: &str, target_url: &str) -> bool {
        let feature = feature.trim().to_ascii_lowercase();
        if let Some((_, allowlist)) = self.features.iter().find(|(f, _)| *f == feature) {
            return allowlist_allows(allowlist, document_url, target_url);
        }
        if DEFAULT_SELF_FEATURES.contains(&feature.as_str()) {
            return allowlist_allows(
                &Allowlist::List(vec![AllowItem::SelfOrigin]),
                document_url,
                target_url,
            );
        }
        // DEFAULT_ALL_FEATURES and unknown features alike.
        true
    }

    /// Features usable by the document's own origin (the
    /// `document.permissionsPolicy.allowedFeatures()`
    /// surface): every known feature plus every named one
    /// that the policy allows for self.
    pub fn allowed_features(&self, document_url: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for feature in DEFAULT_SELF_FEATURES
            .iter()
            .chain(DEFAULT_ALL_FEATURES.iter())
            .map(|f| f.to_string())
            .chain(self.named_features())
        {
            if !out.contains(&feature) && self.feature_allowed(&feature, document_url, document_url)
            {
                out.push(feature);
            }
        }
        out
    }
}

fn allowlist_allows(allowlist: &Allowlist, document_url: &str, target_url: &str) -> bool {
    match allowlist {
        Allowlist::All => true,
        Allowlist::List(items) => items.iter().any(|item| match item {
            AllowItem::SelfOrigin => {
                match (parse_absolute(document_url), parse_absolute(target_url)) {
                    (Some(doc), Some(target)) => same_origin(&doc, &target),
                    _ => false,
                }
            }
            AllowItem::Origin(origin) => {
                crate::web_security::origin_of(target_url).as_deref() == Some(origin.as_str())
            }
        }),
    }
}

/// Split a structured-fields dictionary on top-level
/// commas (commas inside quotes or the allowlist
/// parentheses do not split).
fn split_sf_members(value: &str) -> Vec<String> {
    let mut members = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut depth = 0usize;
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if in_quotes => {
                current.push(c);
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            '"' => {
                in_quotes = !in_quotes;
                current.push(c);
            }
            '(' if !in_quotes => {
                depth += 1;
                current.push(c);
            }
            ')' if !in_quotes => {
                depth = depth.saturating_sub(1);
                current.push(c);
            }
            ',' if !in_quotes && depth == 0 => {
                members.push(std::mem::take(&mut current));
            }
            _ => current.push(c),
        }
    }
    if !current.trim().is_empty() {
        members.push(current);
    }
    members
}

fn parse_allowlist(raw: &str) -> Option<Allowlist> {
    if raw == "*" {
        return Some(Allowlist::All);
    }
    // Liberal bare forms some servers send: `feature=self`.
    if raw.eq_ignore_ascii_case("self") {
        return Some(Allowlist::List(vec![AllowItem::SelfOrigin]));
    }
    let inner = raw.strip_prefix('(')?.strip_suffix(')')?;
    let mut items = Vec::new();
    for token in split_allowlist_items(inner) {
        if items.len() >= MAX_ALLOWLIST_ORIGINS {
            return None;
        }
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if token.eq_ignore_ascii_case("self") {
            items.push(AllowItem::SelfOrigin);
        } else if token.eq_ignore_ascii_case("src") {
            // `src` means the iframe src origin; with no
            // iframe model it can only mean self here.
            items.push(AllowItem::SelfOrigin);
        } else if let Some(origin) = token
            .strip_prefix('"')
            .and_then(|t| t.strip_suffix('"'))
            .and_then(crate::web_security::origin_of)
        {
            // origin_of refuses opaque/non-web origins and
            // strips any path the server wrongly included.
            items.push(AllowItem::Origin(origin));
        } else {
            return None;
        }
    }
    Some(Allowlist::List(items))
}

/// Whitespace split that keeps quoted origins together.
fn split_allowlist_items(inner: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for c in inner.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                current.push(c);
            }
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    items.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        items.push(current);
    }
    items
}

// ------------------------------------------------------------------ X-Frame-Options

/// `X-Frame-Options` value. `ALLOW-FROM` is obsolete and
/// ignored (as in modern browsers); when several valid
/// values arrive the most restrictive wins (`DENY` over
/// `SAMEORIGIN`), so a duplicated header cannot weaken
/// framing protection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XFrameOptions {
    Deny,
    SameOrigin,
}

impl XFrameOptions {
    pub fn as_str(self) -> &'static str {
        match self {
            XFrameOptions::Deny => "DENY",
            XFrameOptions::SameOrigin => "SAMEORIGIN",
        }
    }

    pub fn from_headers(headers: &[(String, String)]) -> Option<XFrameOptions> {
        let mut found = None;
        for (name, value) in headers {
            if !name.eq_ignore_ascii_case("x-frame-options") || value.len() > 256 {
                continue;
            }
            for token in value.split(',') {
                match token.trim().to_ascii_uppercase().as_str() {
                    "DENY" => return Some(XFrameOptions::Deny),
                    "SAMEORIGIN" => found = Some(XFrameOptions::SameOrigin),
                    _ => {}
                }
            }
        }
        found
    }

    /// May `document_url` be framed by every ancestor in
    /// `ancestors` (outermost last; empty = top-level,
    /// always allowed)?
    pub fn allows_framing(self, document_url: &str, ancestors: &[&str]) -> bool {
        match self {
            XFrameOptions::Deny => ancestors.is_empty(),
            XFrameOptions::SameOrigin => {
                let Some(document) = parse_absolute(document_url) else {
                    return ancestors.is_empty();
                };
                ancestors.iter().all(|ancestor| {
                    parse_absolute(ancestor).is_some_and(|a| same_origin(&document, &a))
                })
            }
        }
    }
}

/// Framing decision for a document response: CSP
/// `frame-ancestors` wins when any policy carries it
/// (XFO is then ignored, per spec); otherwise
/// `X-Frame-Options` decides. `Some(reason)` blocks the
/// embedding. No iframe model exists yet, so this is the
/// evaluated decision a future embedder must honor --
/// stated plainly rather than claimed as live enforcement.
pub fn framing_block(
    document_url: &str,
    csp: &crate::web_security::CspSet,
    xfo: Option<XFrameOptions>,
    ancestors: &[&str],
) -> Option<String> {
    if ancestors.is_empty() {
        return None;
    }
    if csp.has_frame_ancestors() {
        if ancestors
            .iter()
            .all(|ancestor| csp.allows_framing(document_url, ancestor))
        {
            None
        } else {
            Some(format!(
                "framing of {document_url} blocked by Content-Security-Policy: frame-ancestors"
            ))
        }
    } else if let Some(xfo) = xfo {
        if xfo.allows_framing(document_url, ancestors) {
            None
        } else {
            Some(format!(
                "framing of {document_url} blocked by X-Frame-Options: {}",
                xfo.as_str()
            ))
        }
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn referrer_default_policy_matrix() {
        let p = ReferrerPolicy::default();
        assert_eq!(p, ReferrerPolicy::StrictOriginWhenCrossOrigin);
        // Same-origin: full URL minus fragment.
        assert_eq!(
            referrer_header(
                p,
                "https://example.com/a/b?x=1#frag",
                "https://example.com/c"
            ),
            Some("https://example.com/a/b?x=1".into())
        );
        // Cross-origin: origin only.
        assert_eq!(
            referrer_header(p, "https://example.com/a?x=1", "https://other.example/c"),
            Some("https://example.com/".into())
        );
        // Downgrade: nothing.
        assert_eq!(
            referrer_header(p, "https://example.com/a", "http://example.com/c"),
            None
        );
        // Loopback http is trustworthy, not a downgrade.
        assert_eq!(
            referrer_header(p, "https://example.com/a", "http://127.0.0.1:8080/c"),
            Some("https://example.com/".into())
        );
    }

    #[test]
    fn referrer_each_policy() {
        let from = "https://example.com/secret?token=1";
        let cross = "https://other.example/";
        let down = "http://other.example/";
        let same = "https://example.com/other";
        assert_eq!(
            referrer_header(ReferrerPolicy::NoReferrer, from, same),
            None
        );
        assert_eq!(
            referrer_header(ReferrerPolicy::NoReferrerWhenDowngrade, from, cross),
            Some(from.into())
        );
        assert_eq!(
            referrer_header(ReferrerPolicy::NoReferrerWhenDowngrade, from, down),
            None
        );
        assert_eq!(
            referrer_header(ReferrerPolicy::Origin, from, same),
            Some("https://example.com/".into())
        );
        assert_eq!(
            referrer_header(ReferrerPolicy::OriginWhenCrossOrigin, from, same),
            Some(from.into())
        );
        assert_eq!(
            referrer_header(ReferrerPolicy::OriginWhenCrossOrigin, from, cross),
            Some("https://example.com/".into())
        );
        assert_eq!(
            referrer_header(ReferrerPolicy::SameOrigin, from, cross),
            None
        );
        assert_eq!(
            referrer_header(ReferrerPolicy::StrictOrigin, from, down),
            None
        );
        assert_eq!(
            referrer_header(ReferrerPolicy::UnsafeUrl, from, down),
            Some(from.into())
        );
        // Non-web referrers/targets never participate.
        assert_eq!(
            referrer_header(ReferrerPolicy::UnsafeUrl, "file:///home/u/secret", same),
            None
        );
        assert_eq!(
            referrer_header(ReferrerPolicy::UnsafeUrl, from, "data:text/html,x"),
            None
        );
    }

    #[test]
    fn referrer_policy_parsing() {
        assert_eq!(
            ReferrerPolicy::parse_header("unsafe-url, strict-origin"),
            Some(ReferrerPolicy::StrictOrigin)
        );
        assert_eq!(
            ReferrerPolicy::parse_header("bogus, same-origin, also-bogus"),
            Some(ReferrerPolicy::SameOrigin)
        );
        assert_eq!(ReferrerPolicy::parse_header("bogus"), None);
        assert_eq!(ReferrerPolicy::parse_token(""), None);
        assert_eq!(
            ReferrerPolicy::from_headers(&headers(&[
                ("Referrer-Policy", "no-referrer"),
                ("referrer-policy", "origin"),
            ])),
            Some(ReferrerPolicy::Origin)
        );
    }

    #[test]
    fn hsts_observe_and_upgrade() {
        let mut store = HstsStore::new();
        assert!(store.observe_response(
            "https://example.com/",
            &headers(&[(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains"
            )]),
            NOW
        ));
        assert_eq!(
            store
                .upgrade_url("http://example.com/path?q=1", NOW)
                .as_deref(),
            Some("https://example.com/path?q=1")
        );
        assert_eq!(
            store
                .upgrade_url("http://deep.sub.example.com:80/a", NOW)
                .as_deref(),
            Some("https://deep.sub.example.com/a")
        );
        // Non-80 explicit port is kept.
        assert_eq!(
            store
                .upgrade_url("http://example.com:8080/a", NOW)
                .as_deref(),
            Some("https://example.com:8080/a")
        );
        assert_eq!(store.upgrade_url("http://other.example/", NOW), None);
        assert_eq!(store.upgrade_url("https://example.com/", NOW), None);
        // Expired pin no longer upgrades.
        assert_eq!(
            store.upgrade_url("http://example.com/", NOW + 31_536_001),
            None
        );
    }

    #[test]
    fn hsts_without_include_subdomains_is_host_only() {
        let mut store = HstsStore::new();
        store.observe_response(
            "https://example.com/",
            &headers(&[("strict-transport-security", "max-age=3600")]),
            NOW,
        );
        assert!(store.is_pinned("example.com", NOW));
        assert!(!store.is_pinned("sub.example.com", NOW));
        assert!(!store.is_pinned("badexample.com", NOW));
        assert!(!store.is_pinned("example.com.evil.example", NOW));
    }

    #[test]
    fn hsts_rejects_http_malformed_and_ip() {
        let mut store = HstsStore::new();
        let sts = headers(&[("Strict-Transport-Security", "max-age=3600")]);
        // http response cannot pin.
        assert!(!store.observe_response("http://example.com/", &sts, NOW));
        // IP literal / localhost ignored.
        assert!(!store.observe_response("https://127.0.0.1/", &sts, NOW));
        assert!(!store.observe_response("https://localhost/", &sts, NOW));
        for bad in [
            "includeSubDomains",
            "max-age=",
            "max-age=-5",
            "max-age=12x",
            "max-age=10; max-age=20",
            "max-age=10; includeSubDomains; includeSubDomains",
        ] {
            assert!(
                !store.observe_response(
                    "https://example.com/",
                    &headers(&[("Strict-Transport-Security", bad)]),
                    NOW
                ),
                "{bad}"
            );
        }
        assert!(store.is_empty());
        // Quoted max-age and unknown directives are fine;
        // absurd max-age clamps instead of overflowing.
        assert!(store.observe_response(
            "https://example.com/",
            &headers(&[(
                "Strict-Transport-Security",
                "max-age=\"99999999999999999999999\"; preload; future-thing=1"
            )]),
            NOW
        ));
        assert!(store.is_pinned("example.com", NOW + MAX_HSTS_MAX_AGE_SECS - 1));
        assert!(!store.is_pinned("example.com", NOW + MAX_HSTS_MAX_AGE_SECS + 1));
    }

    #[test]
    fn hsts_max_age_zero_removes_own_policy_only() {
        let mut store = HstsStore::new();
        store.observe_response(
            "https://example.com/",
            &headers(&[(
                "Strict-Transport-Security",
                "max-age=3600; includeSubDomains",
            )]),
            NOW,
        );
        store.observe_response(
            "https://sub.example.com/",
            &headers(&[("Strict-Transport-Security", "max-age=3600")]),
            NOW,
        );
        // Subdomain tries to unpin itself: parent policy stands.
        assert!(store.observe_response(
            "https://sub.example.com/",
            &headers(&[("Strict-Transport-Security", "max-age=0")]),
            NOW
        ));
        assert!(store.is_pinned("sub.example.com", NOW));
        // Parent unpins: everything goes.
        assert!(store.observe_response(
            "https://example.com/",
            &headers(&[("Strict-Transport-Security", "max-age=0")]),
            NOW
        ));
        assert!(!store.is_pinned("example.com", NOW));
        assert!(!store.is_pinned("sub.example.com", NOW));
    }

    #[test]
    fn hsts_first_header_wins_and_serialize_roundtrip() {
        let mut store = HstsStore::new();
        store.observe_response(
            "https://example.com/",
            &headers(&[
                ("Strict-Transport-Security", "max-age=3600"),
                ("Strict-Transport-Security", "max-age=0"),
            ]),
            NOW,
        );
        assert!(store.is_pinned("example.com", NOW));
        store.observe_response(
            "https://other.example/",
            &headers(&[(
                "Strict-Transport-Security",
                "max-age=7200; includeSubDomains",
            )]),
            NOW,
        );
        let text = store.serialize(NOW);
        let mut loaded = HstsStore::deserialize(&text, NOW);
        assert_eq!(loaded.len(), 2);
        assert!(loaded.is_pinned("sub.other.example", NOW));
        // Hostile lines are skipped, expiry clamped.
        let hostile = format!(
            "evil\t{}\t1\nno-tabs-here\nexample.com\t{}\t1\n127.0.0.1\t{}\t1\n",
            NOW + 999_999_999,
            NOW + 999_999_999,
            NOW + 3600
        );
        let mut loaded = HstsStore::deserialize(&hostile, NOW);
        assert_eq!(loaded.len(), 1);
        assert!(!loaded.is_pinned("example.com", NOW + MAX_HSTS_MAX_AGE_SECS + 1));
    }

    #[test]
    fn hsts_entry_cap_evicts_soonest_expiry() {
        let mut store = HstsStore::new();
        for i in 0..MAX_HSTS_ENTRIES {
            store.observe_response(
                &format!("https://h{i}.example/"),
                &headers(&[(
                    "Strict-Transport-Security",
                    &format!("max-age={}", 3600 + i),
                )]),
                NOW,
            );
        }
        assert_eq!(store.len(), MAX_HSTS_ENTRIES);
        store.observe_response(
            "https://new.example/",
            &headers(&[("Strict-Transport-Security", "max-age=99999")]),
            NOW,
        );
        assert_eq!(store.len(), MAX_HSTS_ENTRIES);
        assert!(store.is_pinned("new.example", NOW));
        assert!(!store.is_pinned("h0.example", NOW));
    }

    #[test]
    fn nosniff_script_and_style() {
        let ok_script = headers(&[
            ("X-Content-Type-Options", "nosniff"),
            ("Content-Type", "text/javascript; charset=utf-8"),
        ]);
        assert_eq!(nosniff_block(&ok_script, NosniffKind::Script), None);
        let html_script = headers(&[
            ("x-content-type-options", "NoSniff"),
            ("content-type", "text/html"),
        ]);
        assert!(nosniff_block(&html_script, NosniffKind::Script).is_some());
        let no_type = headers(&[("X-Content-Type-Options", "nosniff")]);
        assert!(nosniff_block(&no_type, NosniffKind::Script).is_some());
        assert!(nosniff_block(&no_type, NosniffKind::Style).is_some());
        let ok_style = headers(&[
            ("X-Content-Type-Options", "nosniff"),
            ("Content-Type", "text/css"),
        ]);
        assert_eq!(nosniff_block(&ok_style, NosniffKind::Style), None);
        // text/plain stylesheet under nosniff blocks; without
        // nosniff nothing here blocks (existing gating applies).
        let plain_style = headers(&[
            ("X-Content-Type-Options", "nosniff"),
            ("Content-Type", "text/plain"),
        ]);
        assert!(nosniff_block(&plain_style, NosniffKind::Style).is_some());
        let no_header = headers(&[("Content-Type", "text/html")]);
        assert_eq!(nosniff_block(&no_header, NosniffKind::Script), None);
    }
    #[test]
    fn coop_coep_parse_and_isolation_rule() {
        let isolated = headers(&[
            ("Cross-Origin-Opener-Policy", "same-origin"),
            (
                "Cross-Origin-Embedder-Policy",
                "require-corp; report-to=\"coep-endpoint\"",
            ),
        ]);
        assert_eq!(Coop::from_headers(&isolated), Coop::SameOrigin);
        assert_eq!(Coep::from_headers(&isolated), Coep::RequireCorp);
        assert!(cross_origin_isolated(
            "https://example.com/",
            Coop::SameOrigin,
            Coep::RequireCorp
        ));
        assert!(cross_origin_isolated(
            "https://example.com/",
            Coop::SameOrigin,
            Coep::Credentialless
        ));
        // Every leg is required.
        assert!(!cross_origin_isolated(
            "https://example.com/",
            Coop::SameOriginAllowPopups,
            Coep::RequireCorp
        ));
        assert!(!cross_origin_isolated(
            "https://example.com/",
            Coop::SameOrigin,
            Coep::UnsafeNone
        ));
        assert!(!cross_origin_isolated(
            "http://example.com/",
            Coop::SameOrigin,
            Coep::RequireCorp
        ));
        // Loopback http is a secure context.
        assert!(cross_origin_isolated(
            "http://127.0.0.1:8080/",
            Coop::SameOrigin,
            Coep::RequireCorp
        ));
        // Malformed / repeated headers never grant isolation.
        for bad in [
            headers(&[("Cross-Origin-Opener-Policy", "same-origin; bogus=1")]),
            headers(&[
                ("Cross-Origin-Opener-Policy", "same-origin"),
                ("Cross-Origin-Opener-Policy", "same-origin"),
            ]),
            headers(&[("Cross-Origin-Opener-Policy", "same origin")]),
            headers(&[("Cross-Origin-Opener-Policy", "")]),
        ] {
            assert_eq!(Coop::from_headers(&bad), Coop::UnsafeNone);
        }
        assert_eq!(
            Coop::from_headers(&headers(&[(
                "cross-origin-opener-policy",
                "Same-Origin-Allow-Popups"
            )])),
            Coop::SameOriginAllowPopups
        );
        assert_eq!(Coep::from_headers(&[]), Coep::UnsafeNone);
    }

    #[test]
    fn secure_context_matrix() {
        for (url, expected) in [
            ("https://example.com/", true),
            ("http://example.com/", false),
            ("http://localhost:3000/", true),
            ("http://127.0.0.1/", true),
            ("http://[::1]/", true),
            ("file:///home/user/page.html", true),
            ("data:text/html,hi", false),
            ("about:blank", false),
            ("not a url", false),
        ] {
            assert_eq!(is_secure_context_url(url), expected, "{url}");
        }
    }

    #[test]
    fn corp_blocks_cross_origin_embedding() {
        let doc = "https://example.com/page";
        let img = "https://cdn.other.example/pic.png";
        let corp = |v: &str| headers(&[("Cross-Origin-Resource-Policy", v)]);
        // No CORP + no COEP: classic embedding still works.
        assert_eq!(
            embedding_block(doc, Coep::UnsafeNone, img, &[], EmbedMode::NoCors),
            None
        );
        // CORP same-origin blocks any cross-origin embedder,
        // even same-site.
        assert!(embedding_block(
            doc,
            Coep::UnsafeNone,
            "https://sub.example.com/pic.png",
            &corp("same-origin"),
            EmbedMode::NoCors
        )
        .is_some());
        // CORP same-site: sibling subdomain ok, other site
        // blocked, scheme downgrade is cross-site.
        assert_eq!(
            embedding_block(
                doc,
                Coep::UnsafeNone,
                "https://sub.example.com/pic.png",
                &corp("same-site"),
                EmbedMode::NoCors
            ),
            None
        );
        assert!(embedding_block(
            doc,
            Coep::UnsafeNone,
            img,
            &corp("same-site"),
            EmbedMode::NoCors
        )
        .is_some());
        assert!(embedding_block(
            doc,
            Coep::UnsafeNone,
            "http://sub.example.com/pic.png",
            &corp("same-site"),
            EmbedMode::NoCors
        )
        .is_some());
        // CORP cross-origin explicitly allows.
        assert_eq!(
            embedding_block(
                doc,
                Coep::RequireCorp,
                img,
                &corp("cross-origin"),
                EmbedMode::NoCors
            ),
            None
        );
        // Same-origin resource never blocks, whatever CORP says.
        assert_eq!(
            embedding_block(
                doc,
                Coep::RequireCorp,
                "https://example.com/pic.png",
                &corp("same-origin"),
                EmbedMode::NoCors
            ),
            None
        );
        // Invalid CORP is ignored by the Fetch parser (no
        // protection), but COEP require-corp still blocks
        // the unapproved cross-origin load.
        assert_eq!(
            embedding_block(
                doc,
                Coep::UnsafeNone,
                img,
                &corp("everyone"),
                EmbedMode::NoCors
            ),
            None
        );
        assert!(embedding_block(doc, Coep::RequireCorp, img, &[], EmbedMode::NoCors).is_some());
        assert!(embedding_block(
            doc,
            Coep::RequireCorp,
            img,
            &corp("everyone"),
            EmbedMode::NoCors
        )
        .is_some());
        // Credentialless allows the load (credentials omitted
        // is the labeled unmodeled half).
        assert_eq!(
            embedding_block(doc, Coep::Credentialless, img, &[], EmbedMode::NoCors),
            None
        );
        // data:/file: resources are other layers' business.
        assert_eq!(
            embedding_block(
                doc,
                Coep::RequireCorp,
                "data:image/png;base64,x",
                &[],
                EmbedMode::NoCors
            ),
            None
        );
    }

    #[test]
    fn cors_mode_embedding_needs_acao_not_corp() {
        let doc = "https://example.com/page";
        let font = "https://fonts.other.example/f.woff";
        // Cross-origin font without ACAO blocks even with
        // CORP cross-origin (fonts are CORS loads).
        assert!(embedding_block(
            doc,
            Coep::UnsafeNone,
            font,
            &headers(&[("Cross-Origin-Resource-Policy", "cross-origin")]),
            EmbedMode::Cors
        )
        .is_some());
        // ACAO * or exact origin approves, and satisfies COEP.
        for acao in ["*", "https://example.com"] {
            assert_eq!(
                embedding_block(
                    doc,
                    Coep::RequireCorp,
                    font,
                    &headers(&[("Access-Control-Allow-Origin", acao)]),
                    EmbedMode::Cors
                ),
                None,
                "{acao}"
            );
        }
        // ACAO for someone else does not approve.
        assert!(embedding_block(
            doc,
            Coep::UnsafeNone,
            font,
            &headers(&[("Access-Control-Allow-Origin", "https://evil.example")]),
            EmbedMode::Cors
        )
        .is_some());
        // Same-origin font needs no ACAO.
        assert_eq!(
            embedding_block(
                doc,
                Coep::RequireCorp,
                "https://example.com/f.woff",
                &[],
                EmbedMode::Cors
            ),
            None
        );
    }

    #[test]
    fn permissions_policy_parse_and_evaluate() {
        let policy = PermissionsPolicy::from_headers(&headers(&[(
            "Permissions-Policy",
            "camera=(self \"https://meet.example\"), geolocation=(), payment=*, microphone=self",
        )]));
        let doc = "https://example.com/app";
        assert_eq!(policy.len(), 4);
        assert!(policy.feature_allowed("camera", doc, doc));
        assert!(policy.feature_allowed("camera", doc, "https://meet.example/room"));
        assert!(!policy.feature_allowed("camera", doc, "https://other.example/"));
        assert!(!policy.feature_allowed("geolocation", doc, doc));
        assert!(policy.feature_allowed("payment", doc, "https://other.example/"));
        assert!(policy.feature_allowed("microphone", doc, doc));
        assert!(!policy.feature_allowed("microphone", doc, "https://sub.example.com/"));
        // Defaults: sensitive features are self-only without
        // a header; picture-in-picture defaults to *;
        // unknown features are allowed.
        let empty = PermissionsPolicy::default();
        assert!(empty.feature_allowed("camera", doc, doc));
        assert!(!empty.feature_allowed("camera", doc, "https://other.example/"));
        assert!(empty.feature_allowed("picture-in-picture", doc, "https://other.example/"));
        assert!(empty.feature_allowed("some-future-feature", doc, "https://other.example/"));
        // allowedFeatures excludes header-disabled features.
        let allowed = policy.allowed_features(doc);
        assert!(allowed.iter().any(|f| f == "camera"));
        assert!(!allowed.iter().any(|f| f == "geolocation"));
    }

    #[test]
    fn permissions_policy_hostile_members_skipped() {
        let policy = PermissionsPolicy::from_headers(&headers(&[(
            "Permissions-Policy",
            "camera=(*), Bad Feature=(self), geolocation=(self https://unquoted.example), \
             microphone=(\"https://ok.example/path\"), usb=(self), usb=()",
        )]));
        let doc = "https://example.com/";
        // `(*)` is malformed: camera falls back to the self
        // default instead of opening to everyone.
        assert!(policy.feature_allowed("camera", doc, doc));
        assert!(!policy.feature_allowed("camera", doc, "https://other.example/"));
        // Unquoted origin member is malformed: geolocation
        // falls back to self default.
        assert!(policy.feature_allowed("geolocation", doc, doc));
        // Path in a quoted origin is stripped to the origin.
        assert!(policy.feature_allowed("microphone", doc, "https://ok.example/"));
        assert!(!policy.feature_allowed("microphone", doc, doc));
        // Repeated feature: last member wins (SF dictionary).
        assert!(!policy.feature_allowed("usb", doc, doc));
        // Oversize header stops being read, never panics.
        let huge = "camera=(), ".repeat(2000);
        let policy = PermissionsPolicy::from_headers(&headers(&[("Permissions-Policy", &huge)]));
        assert!(policy.len() <= MAX_PERMISSIONS_FEATURES);
    }

    #[test]
    fn x_frame_options_and_csp_precedence() {
        let doc = "https://example.com/page";
        let deny = XFrameOptions::from_headers(&headers(&[("X-Frame-Options", "DENY")]));
        assert_eq!(deny, Some(XFrameOptions::Deny));
        assert!(deny.unwrap().allows_framing(doc, &[]));
        assert!(!deny.unwrap().allows_framing(doc, &["https://example.com/"]));
        let same = XFrameOptions::from_headers(&headers(&[("x-frame-options", "sameorigin")]));
        assert!(same
            .unwrap()
            .allows_framing(doc, &["https://example.com/wrap"]));
        assert!(!same
            .unwrap()
            .allows_framing(doc, &["https://sub.example.com/wrap"]));
        // Most restrictive wins across repeated headers;
        // ALLOW-FROM and garbage are ignored.
        assert_eq!(
            XFrameOptions::from_headers(&headers(&[
                ("X-Frame-Options", "SAMEORIGIN"),
                ("X-Frame-Options", "DENY"),
            ])),
            Some(XFrameOptions::Deny)
        );
        assert_eq!(
            XFrameOptions::from_headers(&headers(&[(
                "X-Frame-Options",
                "ALLOW-FROM https://other.example"
            )])),
            None
        );
        // CSP frame-ancestors beats XFO both ways.
        let mut csp = crate::web_security::CspSet::default();
        csp.add_from_headers(&headers(&[(
            "Content-Security-Policy",
            "frame-ancestors https://partner.example",
        )]));
        assert!(csp.has_frame_ancestors());
        assert_eq!(
            framing_block(doc, &csp, deny, &["https://partner.example/"]),
            None
        );
        assert!(framing_block(doc, &csp, None, &["https://other.example/"]).is_some());
        // No CSP framing policy: XFO decides; top-level is
        // never blocked.
        let no_csp = crate::web_security::CspSet::default();
        assert!(framing_block(doc, &no_csp, deny, &["https://example.com/"]).is_some());
        assert_eq!(framing_block(doc, &no_csp, deny, &[]), None);
        assert_eq!(
            framing_block(doc, &no_csp, None, &["https://other.example/"]),
            None
        );
    }
}
