//! Web-platform security policy: Content Security Policy,
//! mixed content, CORS, and Subresource Integrity.
//!
//! Before this module the engine enforced none of these: a
//! page could read any cross-origin `fetch()` response
//! (no CORS), an https page could load http scripts/styles
//! (mixed content), and a site's own CSP header/meta was
//! ignored, so the XSS containment sites deploy CSP for did
//! not exist here. This module is the pure policy core; the
//! engine/JS/shell call it at every load choke point
//! (scripts, stylesheets + `@import`, images, webfonts,
//! `fetch()`, form submission, service-worker registration).
//!
//! What is real:
//! * CSP parsing (header + `<meta>`, multiple policies
//!   intersect, report-only parsed but never enforced,
//!   duplicate directives first-wins, hostile caps on
//!   policy/directive/source counts and lengths).
//! * Directive fallback chains (`script-src-elem` ->
//!   `script-src` -> `default-src`, `worker-src` ->
//!   `child-src` -> `script-src` -> `default-src`,
//!   `frame-src` -> `child-src` -> `default-src`;
//!   `form-action`/`base-uri`/`frame-ancestors` have no
//!   `default-src` fallback, per spec).
//! * Source expressions: `'none'`, `'self'`, scheme sources
//!   (with the http->https upgrade match), host sources
//!   (`*.example.com`, ports incl. `:*`, paths), `*`,
//!   `'nonce-...'`, `'sha256/384/512-...'` inline hashes,
//!   `'unsafe-inline'` (ignored when a nonce/hash source is
//!   present, per CSP3), `'unsafe-hashes'` for attribute
//!   hashes, `'unsafe-eval'`, `'strict-dynamic'` (host/
//!   scheme/self sources ignored for script elements when a
//!   nonce/hash is present), `upgrade-insecure-requests`,
//!   `block-all-mixed-content`, and `sandbox` flags
//!   (`allow-scripts`/`allow-forms` gate execution and
//!   submission).
//! * Mixed content: https document + http subresource is
//!   blocked for active kinds and auto-upgraded to https
//!   for passive images/media (loopback exempt as
//!   potentially trustworthy), matching modern browsers.
//! * CORS: simple vs preflighted request classification,
//!   actual-response and preflight `Access-Control-*`
//!   checks (wildcard never satisfies credentialed reads),
//!   exposed-header filtering for cross-origin reads.
//! * SRI: `integrity` parsing, strongest-algorithm-wins,
//!   sha256/384/512 verification over the fetched bytes.
//!
//! Honest limits: CSP violation reporting has a client
//! model (`crate::reporting`: endpoint groups, queue,
//! delivery planning, legacy `report-uri` shape) but the
//! engine does not enqueue at violation sites or transmit
//! yet, so `report-uri`/`report-to` are still not acted on
//! live; no `'strict-dynamic'` trust
//! propagation to dynamically inserted scripts (the subset
//! does not execute those), `frame-ancestors` is evaluated
//! by [`CspSet::allows_framing`] but there is no iframe
//! model to enforce it in, CORS redirect chains check the
//! final response only (the fetch layer does not retain
//! per-hop headers), and no preflight cache (every
//! non-simple cross-origin fetch preflights; correct, just
//! slower). A service worker's own response CSP is not
//! captured, so worker-realm `fetch()` gets CORS but not
//! the worker script's `connect-src`; `upgrade-insecure-
//! requests` rewrites subresource/form loads, not link-click
//! navigations. There is no `eval`/`Function` global in the
//! JS subset, so `'unsafe-eval'` has nothing to gate yet
//! ([`CspSet::allows_eval`] is ready for it).

use crate::url::{is_local_host, parse_absolute, ParsedUrl};

/// Hostile-policy caps: a page must not make the policy
/// parser/matcher do unbounded work per load.
pub const MAX_CSP_POLICIES: usize = 8;
pub const MAX_CSP_POLICY_BYTES: usize = 16 * 1024;
pub const MAX_CSP_DIRECTIVES: usize = 32;
pub const MAX_CSP_SOURCES: usize = 64;

/// What kind of load a policy decision is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceKind {
    ScriptElem,
    ScriptAttr,
    StyleElem,
    StyleAttr,
    Img,
    Font,
    Connect,
    Media,
    Object,
    Frame,
    Worker,
    Manifest,
    FormAction,
    BaseUri,
}

impl ResourceKind {
    /// Passive mixed content (auto-upgraded) vs active
    /// (blocked) when an https page references http.
    pub fn is_passive_mixed(self) -> bool {
        matches!(self, ResourceKind::Img | ResourceKind::Media)
    }
    fn directive_chain(self) -> &'static [&'static str] {
        match self {
            ResourceKind::ScriptElem => &["script-src-elem", "script-src", "default-src"],
            ResourceKind::ScriptAttr => &["script-src-attr", "script-src", "default-src"],
            ResourceKind::StyleElem => &["style-src-elem", "style-src", "default-src"],
            ResourceKind::StyleAttr => &["style-src-attr", "style-src", "default-src"],
            ResourceKind::Img => &["img-src", "default-src"],
            ResourceKind::Font => &["font-src", "default-src"],
            ResourceKind::Connect => &["connect-src", "default-src"],
            ResourceKind::Media => &["media-src", "default-src"],
            ResourceKind::Object => &["object-src", "default-src"],
            ResourceKind::Frame => &["frame-src", "child-src", "default-src"],
            ResourceKind::Worker => &["worker-src", "child-src", "script-src", "default-src"],
            ResourceKind::Manifest => &["manifest-src", "default-src"],
            ResourceKind::FormAction => &["form-action"],
            ResourceKind::BaseUri => &["base-uri"],
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            ResourceKind::ScriptElem => "script",
            ResourceKind::ScriptAttr => "inline event handler",
            ResourceKind::StyleElem => "stylesheet",
            ResourceKind::StyleAttr => "inline style",
            ResourceKind::Img => "image",
            ResourceKind::Font => "font",
            ResourceKind::Connect => "connection",
            ResourceKind::Media => "media",
            ResourceKind::Object => "object",
            ResourceKind::Frame => "frame",
            ResourceKind::Worker => "worker",
            ResourceKind::Manifest => "manifest",
            ResourceKind::FormAction => "form action",
            ResourceKind::BaseUri => "base URI",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Source {
    None_,
    Self_,
    UnsafeInline,
    UnsafeEval,
    UnsafeHashes,
    StrictDynamic,
    Nonce(String),
    Hash {
        algo: String,
        value: String,
    },
    Scheme(String),
    Host {
        scheme: Option<String>,
        host: String,
        port: Option<Option<u16>>, // outer None = unspecified, Some(None) = :*
        path: Option<String>,
    },
    /// Keywords we recognize but that never match a load by
    /// themselves ('report-sample', unknown quoted keywords).
    Other,
}

fn parse_source(token: &str) -> Source {
    let lower = token.to_ascii_lowercase();
    match lower.as_str() {
        "'none'" => return Source::None_,
        "'self'" => return Source::Self_,
        "'unsafe-inline'" => return Source::UnsafeInline,
        "'unsafe-eval'" => return Source::UnsafeEval,
        "'unsafe-hashes'" => return Source::UnsafeHashes,
        "'strict-dynamic'" => return Source::StrictDynamic,
        _ => {}
    }
    if let Some(rest) = lower.strip_prefix("'nonce-") {
        if let Some(value) = rest.strip_suffix('\'') {
            // Nonce values are case-sensitive base64; keep
            // the original token's value, not the lowered one.
            let original = &token["'nonce-".len()..token.len() - 1];
            let _ = value;
            return Source::Nonce(original.to_string());
        }
    }
    for algo in ["sha256", "sha384", "sha512"] {
        let prefix = format!("'{algo}-");
        if lower.starts_with(&prefix) && lower.ends_with('\'') {
            let original = &token[prefix.len()..token.len() - 1];
            return Source::Hash {
                algo: algo.to_string(),
                value: original.to_string(),
            };
        }
    }
    if token.starts_with('\'') {
        return Source::Other;
    }
    // Scheme source: `https:` / `data:` / `blob:` ...
    if let Some(scheme) = token.strip_suffix(':') {
        if !scheme.is_empty()
            && scheme
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
        {
            return Source::Scheme(scheme.to_ascii_lowercase());
        }
    }
    // Host source: [scheme://]host[:port][/path]
    let (scheme, rest) = match token.split_once("://") {
        Some((s, r)) => (Some(s.to_ascii_lowercase()), r),
        None => (None, token),
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], Some(rest[i..].to_string())),
        None => (rest, None),
    };
    if authority.is_empty() {
        return Source::Other;
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        match stripped.split_once(']') {
            Some((h, tail)) => {
                let port = match tail.strip_prefix(':') {
                    Some("*") => Some(None),
                    Some(p) => p.parse::<u16>().ok().map(Some),
                    None => None,
                };
                (h.to_ascii_lowercase(), port)
            }
            None => return Source::Other,
        }
    } else {
        match authority.rsplit_once(':') {
            Some((h, "*")) => (h.to_ascii_lowercase(), Some(None)),
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                (h.to_ascii_lowercase(), p.parse::<u16>().ok().map(Some))
            }
            _ => (authority.to_ascii_lowercase(), None),
        }
    };
    if host.is_empty() {
        return Source::Other;
    }
    Source::Host {
        scheme,
        host: host.trim_end_matches('.').to_string(),
        port,
        path,
    }
}

/// One parsed CSP policy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CspPolicy {
    directives: Vec<(String, Vec<Source>)>,
    pub upgrade_insecure_requests: bool,
    pub block_all_mixed_content: bool,
    /// `sandbox` directive flags, when present at all.
    pub sandbox: Option<Vec<String>>,
}

impl CspPolicy {
    pub fn parse(text: &str) -> Option<CspPolicy> {
        if text.len() > MAX_CSP_POLICY_BYTES {
            return None;
        }
        let mut policy = CspPolicy::default();
        for part in text.split(';') {
            let mut tokens = part.split_whitespace();
            let Some(name) = tokens.next() else { continue };
            let name = name.to_ascii_lowercase();
            if policy.directives.len() >= MAX_CSP_DIRECTIVES {
                break;
            }
            // Duplicate directives: first wins (spec).
            if policy.directives.iter().any(|(n, _)| *n == name)
                || (name == "sandbox" && policy.sandbox.is_some())
            {
                continue;
            }
            let values: Vec<&str> = tokens.take(MAX_CSP_SOURCES).collect();
            match name.as_str() {
                "upgrade-insecure-requests" => policy.upgrade_insecure_requests = true,
                "block-all-mixed-content" => policy.block_all_mixed_content = true,
                "sandbox" => {
                    policy.sandbox = Some(values.iter().map(|v| v.to_ascii_lowercase()).collect());
                }
                _ => {
                    let sources = values.iter().map(|v| parse_source(v)).collect();
                    policy.directives.push((name, sources));
                }
            }
        }
        Some(policy)
    }

    fn sources_for(&self, kind: ResourceKind) -> Option<&[Source]> {
        for name in kind.directive_chain() {
            if let Some((_, sources)) = self.directives.iter().find(|(n, _)| n == name) {
                return Some(sources);
            }
        }
        None
    }

    fn directive(&self, name: &str) -> Option<&[Source]> {
        self.directives
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, s)| s.as_slice())
    }
}

/// The set of enforced policies on one document. Every
/// policy must allow a load (intersection semantics).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CspSet {
    policies: Vec<CspPolicy>,
    /// Report-only policies seen (never enforced).
    pub report_only_count: usize,
}

fn effective_port(url: &ParsedUrl) -> Option<u16> {
    url.port.or(match url.scheme.as_str() {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "ftp" => Some(21),
        _ => None,
    })
}

pub fn same_origin(a: &ParsedUrl, b: &ParsedUrl) -> bool {
    a.scheme == b.scheme && a.host == b.host && effective_port(a) == effective_port(b)
}

/// Serialized origin (`https://example.com[:port]`), or
/// `None` for opaque origins (data:, file:, about:).
pub fn origin_of(url: &str) -> Option<String> {
    let parsed = parse_absolute(url)?;
    if matches!(parsed.scheme.as_str(), "http" | "https") && !parsed.host.is_empty() {
        Some(parsed.origin())
    } else {
        None
    }
}

pub fn is_cross_origin(document_url: &str, target_url: &str) -> bool {
    match (parse_absolute(document_url), parse_absolute(target_url)) {
        (Some(a), Some(b)) => !same_origin(&a, &b),
        // Opaque document origin (data:/file:) is cross-origin
        // to every http(s) target.
        _ => parse_absolute(target_url)
            .is_some_and(|b| matches!(b.scheme.as_str(), "http" | "https")),
    }
}

fn scheme_matches(source_scheme: &str, url_scheme: &str) -> bool {
    source_scheme == url_scheme
        || (source_scheme == "http" && url_scheme == "https")
        || (source_scheme == "ws" && url_scheme == "wss")
}

fn source_matches_url(
    source: &Source,
    doc: Option<&ParsedUrl>,
    url: &ParsedUrl,
    nonce: Option<&str>,
) -> bool {
    match source {
        Source::Self_ => doc.is_some_and(|d| same_origin(d, url)),
        Source::Nonce(value) => nonce.is_some_and(|n| !n.is_empty() && n == value),
        Source::Scheme(scheme) => scheme_matches(scheme, &url.scheme),
        Source::Host {
            scheme,
            host,
            port,
            path,
        } => {
            if !matches!(url.scheme.as_str(), "http" | "https" | "ws" | "wss") {
                return false;
            }
            match scheme {
                Some(s) => {
                    if !scheme_matches(s, &url.scheme) {
                        return false;
                    }
                }
                None => {
                    // No scheme in the source: the URL scheme
                    // must match the document's (http documents
                    // may still load https).
                    let doc_scheme = doc.map(|d| d.scheme.as_str()).unwrap_or("https");
                    if !scheme_matches(doc_scheme, &url.scheme) {
                        return false;
                    }
                }
            }
            let host_ok = if host == "*" {
                !url.host.is_empty()
            } else if let Some(suffix) = host.strip_prefix("*.") {
                url.host.len() > suffix.len() + 1
                    && url.host.ends_with(suffix)
                    && url.host.as_bytes()[url.host.len() - suffix.len() - 1] == b'.'
            } else {
                url.host == *host
            };
            if !host_ok {
                return false;
            }
            match port {
                // `:*` matches any port; bare `*` too.
                Some(None) => {}
                None if host == "*" => {}
                Some(Some(p)) => {
                    if effective_port(url) != Some(*p) {
                        return false;
                    }
                }
                // Unspecified port: default port only.
                None => {
                    let default = match url.scheme.as_str() {
                        "http" | "ws" => Some(80),
                        "https" | "wss" => Some(443),
                        _ => None,
                    };
                    if effective_port(url) != default {
                        return false;
                    }
                }
            }
            if let Some(path) = path {
                if path.ends_with('/') {
                    if !url.path.starts_with(path.as_str()) {
                        return false;
                    }
                } else if url.path != *path && !url.path.starts_with(&format!("{path}/")) {
                    return false;
                }
            }
            true
        }
        _ => false,
    }
}

impl CspSet {
    pub fn is_empty(&self) -> bool {
        self.policies.is_empty()
    }
    pub fn policy_count(&self) -> usize {
        self.policies.len()
    }
    pub fn upgrade_insecure_requests(&self) -> bool {
        self.policies.iter().any(|p| p.upgrade_insecure_requests)
    }
    pub fn block_all_mixed_content(&self) -> bool {
        self.policies.iter().any(|p| p.block_all_mixed_content)
    }
    /// Scripts may run at all (a `sandbox` directive without
    /// `allow-scripts` disables script execution entirely).
    pub fn scripts_allowed(&self) -> bool {
        self.policies.iter().all(|p| match &p.sandbox {
            None => true,
            Some(flags) => flags.iter().any(|f| f == "allow-scripts"),
        })
    }
    pub fn forms_allowed(&self) -> bool {
        self.policies.iter().all(|p| match &p.sandbox {
            None => true,
            Some(flags) => flags.iter().any(|f| f == "allow-forms"),
        })
    }

    /// Add policies from response headers. Returns how many
    /// enforced policies were added.
    pub fn add_from_headers(&mut self, headers: &[(String, String)]) -> usize {
        let mut added = 0;
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("content-security-policy-report-only") {
                self.report_only_count += 1;
                continue;
            }
            if !name.eq_ignore_ascii_case("content-security-policy") {
                continue;
            }
            if self.policies.len() >= MAX_CSP_POLICIES {
                break;
            }
            if let Some(policy) = CspPolicy::parse(value) {
                self.policies.push(policy);
                added += 1;
            }
        }
        added
    }

    /// Add one `<meta http-equiv="Content-Security-Policy">`
    /// policy. Report-only meta is ignored per spec, and
    /// `frame-ancestors`/`sandbox`/`report-uri` in meta are
    /// ignored by browsers; sandbox is stripped here too.
    pub fn add_from_meta(&mut self, content: &str) -> bool {
        if self.policies.len() >= MAX_CSP_POLICIES {
            return false;
        }
        match CspPolicy::parse(content) {
            Some(mut policy) => {
                policy.sandbox = None;
                policy
                    .directives
                    .retain(|(n, _)| n != "frame-ancestors" && n != "report-uri");
                self.policies.push(policy);
                true
            }
            None => false,
        }
    }

    /// May `url` load as `kind` in a document at
    /// `document_url`? `nonce` is the element's nonce attr.
    pub fn allows_url(
        &self,
        kind: ResourceKind,
        document_url: &str,
        url: &str,
        nonce: Option<&str>,
    ) -> bool {
        if self.policies.is_empty() {
            return true;
        }
        // data:/blob: URLs have no ParsedUrl host form.
        let lower = url.to_ascii_lowercase();
        let doc = parse_absolute(document_url);
        self.policies.iter().all(|policy| {
            let Some(sources) = policy.sources_for(kind) else {
                return true;
            };
            if sources.len() == 1 && sources[0] == Source::None_ {
                return false;
            }
            let strict_dynamic = kind == ResourceKind::ScriptElem
                && sources.contains(&Source::StrictDynamic)
                && sources
                    .iter()
                    .any(|s| matches!(s, Source::Nonce(_) | Source::Hash { .. }));
            sources.iter().any(|source| {
                if strict_dynamic
                    && matches!(
                        source,
                        Source::Self_ | Source::Scheme(_) | Source::Host { .. }
                    )
                {
                    return false;
                }
                if lower.starts_with("data:") || lower.starts_with("blob:") {
                    let scheme = if lower.starts_with("data:") {
                        "data"
                    } else {
                        "blob"
                    };
                    return matches!(source, Source::Scheme(s) if s == scheme)
                        // Same-origin blob: URLs match 'self'.
                        || (scheme == "blob" && matches!(source, Source::Self_))
                        || matches!(source, Source::Nonce(v) if nonce.is_some_and(|n| n == v));
                }
                match parse_absolute(url) {
                    Some(parsed) => source_matches_url(source, doc.as_ref(), &parsed, nonce),
                    None => false,
                }
            })
        })
    }

    /// May inline content run/apply? `kind` is ScriptElem,
    /// ScriptAttr, StyleElem, or StyleAttr.
    pub fn allows_inline(&self, kind: ResourceKind, nonce: Option<&str>, content: &str) -> bool {
        if self.policies.is_empty() {
            return true;
        }
        self.policies.iter().all(|policy| {
            let Some(sources) = policy.sources_for(kind) else {
                return true;
            };
            if sources.len() == 1 && sources[0] == Source::None_ {
                return false;
            }
            let has_nonce_or_hash = sources
                .iter()
                .any(|s| matches!(s, Source::Nonce(_) | Source::Hash { .. }));
            let unsafe_hashes = sources.contains(&Source::UnsafeHashes);
            sources.iter().any(|source| match source {
                Source::Nonce(value) => nonce.is_some_and(|n| !n.is_empty() && n == value),
                Source::Hash { algo, value } => {
                    // Attribute hashes require 'unsafe-hashes'.
                    let attr = matches!(kind, ResourceKind::ScriptAttr | ResourceKind::StyleAttr);
                    (!attr || unsafe_hashes)
                        && hash_b64(algo, content.as_bytes()).as_deref() == Some(value)
                }
                // CSP3: 'unsafe-inline' is ignored when a
                // nonce or hash source is present.
                Source::UnsafeInline => !has_nonce_or_hash,
                _ => false,
            })
        })
    }

    pub fn allows_eval(&self) -> bool {
        self.policies.iter().all(
            |policy| match policy.sources_for(ResourceKind::ScriptElem) {
                None => true,
                Some(sources) => sources.contains(&Source::UnsafeEval),
            },
        )
    }

    /// Does any enforced policy carry `frame-ancestors`?
    /// When it does, `X-Frame-Options` is ignored (CSP
    /// framing policy takes precedence, per spec).
    pub fn has_frame_ancestors(&self) -> bool {
        self.policies
            .iter()
            .any(|policy| policy.directive("frame-ancestors").is_some())
    }

    /// `frame-ancestors` check (no default-src fallback).
    /// Evaluated for completeness; no iframe model enforces
    /// it yet (labeled in module docs).
    pub fn allows_framing(&self, document_url: &str, ancestor_url: &str) -> bool {
        let doc = parse_absolute(document_url);
        let Some(ancestor) = parse_absolute(ancestor_url) else {
            return false;
        };
        self.policies
            .iter()
            .all(|policy| match policy.directive("frame-ancestors") {
                None => true,
                Some(sources) => {
                    if sources.len() == 1 && sources[0] == Source::None_ {
                        return false;
                    }
                    sources
                        .iter()
                        .any(|s| source_matches_url(s, doc.as_ref(), &ancestor, None))
                }
            })
    }

    /// Full subresource decision: CSP + mixed content +
    /// upgrade-insecure-requests. Returns the URL to fetch
    /// (possibly upgraded http->https) or a refusal reason.
    pub fn check_load(
        &self,
        kind: ResourceKind,
        document_url: &str,
        url: &str,
        nonce: Option<&str>,
    ) -> Result<String, String> {
        // Upgrade rewriting happens before the CSP check, as
        // in browsers: `img-src https:` plus an http image on
        // an https page upgrades and loads, it is not blocked
        // for naming http in the markup.
        let verdict = mixed_content_verdict(
            document_url,
            url,
            kind.is_passive_mixed(),
            self.upgrade_insecure_requests(),
            self.block_all_mixed_content(),
        );
        if verdict == MixedVerdict::Block {
            return Err(format!(
                "mixed content blocked: https page may not load http {} {}",
                kind.label(),
                truncate_url(url)
            ));
        }
        let effective = if verdict == MixedVerdict::Upgrade {
            upgrade_http_url(url)
        } else {
            url.to_string()
        };
        if !self.allows_url(kind, document_url, &effective, nonce) {
            return Err(format!(
                "Content Security Policy blocked {} load of {}",
                kind.label(),
                truncate_url(url)
            ));
        }
        Ok(effective)
    }

    /// Form submission decision: `sandbox` without
    /// `allow-forms` and `form-action` gate the target;
    /// `upgrade-insecure-requests` rewrites http actions.
    /// Mixed-content blocking does not apply to form
    /// navigations (browsers warn/upgrade, not block).
    pub fn check_form_action(&self, document_url: &str, url: &str) -> Result<String, String> {
        if !self.forms_allowed() {
            return Err(
                "Content Security Policy sandbox blocked form submission (no allow-forms)".into(),
            );
        }
        let effective = if self.upgrade_insecure_requests() {
            upgrade_http_url(url)
        } else {
            url.to_string()
        };
        if !self.allows_url(ResourceKind::FormAction, document_url, &effective, None) {
            return Err(format!(
                "Content Security Policy blocked form action {}",
                truncate_url(url)
            ));
        }
        Ok(effective)
    }
}

fn truncate_url(url: &str) -> String {
    // Hostile URLs may put a multi-byte char across the cut;
    // never slice off a char boundary (that would panic).
    if url.len() > 120 {
        let mut end = 120;
        while !url.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &url[..end])
    } else {
        url.to_string()
    }
}

pub fn upgrade_http_url(url: &str) -> String {
    if url.len() > 7 && url[..7].eq_ignore_ascii_case("http://") {
        format!("https://{}", &url[7..])
    } else {
        url.to_string()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MixedVerdict {
    Allow,
    Upgrade,
    Block,
}

/// Mixed-content decision for one subresource load.
pub fn mixed_content_verdict(
    document_url: &str,
    url: &str,
    passive: bool,
    upgrade_insecure_requests: bool,
    block_all_mixed_content: bool,
) -> MixedVerdict {
    let Some(target) = parse_absolute(url) else {
        return MixedVerdict::Allow; // data:/blob:/relative handled elsewhere
    };
    if target.scheme != "http" {
        return MixedVerdict::Allow;
    }
    // Loopback is potentially trustworthy: https pages may
    // talk to http://localhost dev services.
    if is_local_host(&target.host) {
        return MixedVerdict::Allow;
    }
    if upgrade_insecure_requests {
        return MixedVerdict::Upgrade;
    }
    let doc_is_https = parse_absolute(document_url).is_some_and(|d| d.scheme == "https");
    if !doc_is_https {
        return MixedVerdict::Allow;
    }
    if passive && !block_all_mixed_content {
        MixedVerdict::Upgrade
    } else {
        MixedVerdict::Block
    }
}

// ---------------------------------------------------------- SRI

fn hash_b64(algo: &str, bytes: &[u8]) -> Option<String> {
    match algo {
        "sha256" => Some(crate::webapi::base64_encode(&foundation::crypto::sha256(
            bytes,
        ))),
        "sha384" => Some(crate::webapi::base64_encode(&foundation::crypto::sha384(
            bytes,
        ))),
        "sha512" => Some(crate::webapi::base64_encode(&foundation::crypto::sha512(
            bytes,
        ))),
        _ => None,
    }
}

/// Verify an `integrity` attribute against fetched bytes.
/// Empty/absent integrity is `Ok`. The strongest algorithm
/// present decides; any token of that algorithm may match.
pub fn verify_integrity(integrity: &str, bytes: &[u8]) -> Result<(), String> {
    let mut best: Option<(u8, &str, Vec<&str>)> = None;
    for token in integrity.split_whitespace() {
        let token = token.split('?').next().unwrap_or(token);
        let Some((algo, value)) = token.split_once('-') else {
            continue;
        };
        let strength = match algo {
            "sha256" => 1,
            "sha384" => 2,
            "sha512" => 3,
            _ => continue,
        };
        match &mut best {
            Some((s, _, values)) if *s == strength => values.push(value),
            Some((s, _, _)) if *s > strength => {}
            _ => best = Some((strength, algo, vec![value])),
        }
    }
    let Some((_, algo, values)) = best else {
        // No recognized algorithm: browsers ignore the
        // attribute (fail open is spec behavior here).
        return Ok(());
    };
    let actual = hash_b64(algo, bytes).unwrap_or_default();
    let normalize = |v: &str| v.trim_end_matches('=').to_string();
    if values.iter().any(|v| normalize(v) == normalize(&actual)) {
        Ok(())
    } else {
        Err(format!(
            "Subresource Integrity check failed ({algo} digest does not match)"
        ))
    }
}

// ---------------------------------------------------------- CORS

fn header_values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .flat_map(|(_, v)| v.split(',').map(|p| p.trim()))
        .filter(|v| !v.is_empty())
        .collect()
}

pub fn is_simple_method(method: &str) -> bool {
    matches!(
        method.to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "POST"
    )
}

/// CORS-safelisted request header (name + value rules).
pub fn is_safelisted_header(name: &str, value: &str) -> bool {
    match name.to_ascii_lowercase().as_str() {
        "accept" | "accept-language" | "content-language" => {
            value.len() <= 128
                && value.bytes().all(|b| {
                    (0x20..=0x7e).contains(&b)
                        && !matches!(
                            b,
                            b'"' | b'('
                                | b')'
                                | b'<'
                                | b'>'
                                | b'?'
                                | b'@'
                                | b'['
                                | b'\\'
                                | b']'
                                | b'{'
                                | b'}'
                                | 0x7f
                        )
                })
        }
        "content-type" => {
            let mime = value
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            matches!(
                mime.as_str(),
                "application/x-www-form-urlencoded" | "multipart/form-data" | "text/plain"
            )
        }
        "range" => {
            // Single range only.
            let v = value.trim();
            v.starts_with("bytes=")
                && !v.contains(',')
                && v[6..].split_once('-').is_some_and(|(a, b)| {
                    (!a.is_empty() || !b.is_empty())
                        && a.bytes().all(|c| c.is_ascii_digit())
                        && b.bytes().all(|c| c.is_ascii_digit())
                })
        }
        _ => false,
    }
}

/// Headers that make a cross-origin request non-simple.
pub fn non_safelisted_headers(
    headers: &[(String, String)],
    content_type: Option<&str>,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if !is_safelisted_header(&lower, value) && !out.contains(&lower) {
            out.push(lower);
        }
    }
    if let Some(ct) = content_type {
        if !is_safelisted_header("content-type", ct) && !out.iter().any(|n| n == "content-type") {
            out.push("content-type".to_string());
        }
    }
    out
}

pub fn needs_preflight(
    method: &str,
    headers: &[(String, String)],
    content_type: Option<&str>,
) -> bool {
    !is_simple_method(method) || !non_safelisted_headers(headers, content_type).is_empty()
}

fn acao_allows(
    headers: &[(String, String)],
    origin: &str,
    credentials_include: bool,
) -> Result<(), String> {
    let values = header_values(headers, "access-control-allow-origin");
    if values.is_empty() {
        return Err("CORS blocked: response has no Access-Control-Allow-Origin header".into());
    }
    // Multiple distinct ACAO values are invalid.
    if values.len() > 1 && values.iter().any(|v| *v != values[0]) {
        return Err("CORS blocked: multiple Access-Control-Allow-Origin values".into());
    }
    let value = values[0];
    if value == "*" {
        if credentials_include {
            return Err(
                "CORS blocked: wildcard Access-Control-Allow-Origin cannot satisfy a credentialed request"
                    .into(),
            );
        }
        return Ok(());
    }
    if value != origin {
        return Err(format!(
            "CORS blocked: Access-Control-Allow-Origin {value} does not match origin {origin}"
        ));
    }
    if credentials_include {
        let creds = header_values(headers, "access-control-allow-credentials");
        if !creds.iter().any(|v| v.eq_ignore_ascii_case("true")) {
            return Err(
                "CORS blocked: credentialed request needs Access-Control-Allow-Credentials: true"
                    .into(),
            );
        }
    }
    Ok(())
}

/// May script read this cross-origin response?
pub fn check_actual_response(
    headers: &[(String, String)],
    origin: &str,
    credentials_include: bool,
) -> Result<(), String> {
    acao_allows(headers, origin, credentials_include)
}

/// May the real request proceed after this preflight?
pub fn check_preflight_response(
    headers: &[(String, String)],
    origin: &str,
    credentials_include: bool,
    method: &str,
    request_headers: &[String],
) -> Result<(), String> {
    acao_allows(headers, origin, credentials_include)?;
    let methods = header_values(headers, "access-control-allow-methods");
    let method_ok = methods
        .iter()
        .any(|m| m.eq_ignore_ascii_case(method) || (*m == "*" && !credentials_include));
    if !method_ok {
        return Err(format!(
            "CORS preflight blocked: method {method} not in Access-Control-Allow-Methods"
        ));
    }
    let allowed = header_values(headers, "access-control-allow-headers");
    for header in request_headers {
        let ok = allowed
            .iter()
            .any(|h| h.eq_ignore_ascii_case(header) || (*h == "*" && !credentials_include));
        if !ok {
            return Err(format!(
                "CORS preflight blocked: header {header} not in Access-Control-Allow-Headers"
            ));
        }
    }
    Ok(())
}

const CORS_SAFELISTED_RESPONSE_HEADERS: &[&str] = &[
    "cache-control",
    "content-language",
    "content-length",
    "content-type",
    "expires",
    "last-modified",
    "pragma",
];

/// Filter a cross-origin response's headers to what script
/// may see: safelisted + `Access-Control-Expose-Headers`.
pub fn filter_exposed_headers(
    headers: Vec<(String, String)>,
    credentials_include: bool,
) -> Vec<(String, String)> {
    let exposed: Vec<String> = header_values(&headers, "access-control-expose-headers")
        .into_iter()
        .map(|v| v.to_string())
        .collect();
    let wildcard = exposed.iter().any(|v| v == "*") && !credentials_include;
    headers
        .into_iter()
        .filter(|(name, _)| {
            let lower = name.to_ascii_lowercase();
            CORS_SAFELISTED_RESPONSE_HEADERS.contains(&lower.as_str())
                || wildcard
                || exposed.iter().any(|e| e.eq_ignore_ascii_case(&lower))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(policy: &str) -> CspSet {
        let mut s = CspSet::default();
        s.add_from_headers(&[("Content-Security-Policy".into(), policy.into())]);
        s
    }

    #[test]
    fn default_src_self_blocks_cross_origin_script_and_inline() {
        let s = set("default-src 'self'");
        assert!(s.allows_url(
            ResourceKind::ScriptElem,
            "https://example.com/page",
            "https://example.com/app.js",
            None
        ));
        assert!(!s.allows_url(
            ResourceKind::ScriptElem,
            "https://example.com/page",
            "https://evil.example/app.js",
            None
        ));
        assert!(!s.allows_inline(ResourceKind::ScriptElem, None, "alert(1)"));
        assert!(!s.allows_inline(ResourceKind::StyleAttr, None, "color:red"));
        // form-action has no default-src fallback.
        assert!(s.allows_url(
            ResourceKind::FormAction,
            "https://example.com/",
            "https://other.example/submit",
            None
        ));
    }

    #[test]
    fn fallback_chains_and_specific_directives() {
        let s = set("default-src 'none'; img-src https: data:; style-src 'unsafe-inline'");
        assert!(s.allows_url(
            ResourceKind::Img,
            "https://example.com/",
            "https://cdn.example/x.png",
            None
        ));
        assert!(s.allows_url(
            ResourceKind::Img,
            "https://example.com/",
            "data:image/png;base64,AAAA",
            None
        ));
        assert!(!s.allows_url(
            ResourceKind::Img,
            "https://example.com/",
            "http://cdn.example/x.png",
            None
        ));
        assert!(s.allows_inline(ResourceKind::StyleElem, None, "p{color:red}"));
        assert!(!s.allows_url(
            ResourceKind::Connect,
            "https://example.com/",
            "https://example.com/api",
            None
        ));
        // worker-src falls back through child/script/default.
        let w = set("script-src https://scripts.example");
        assert!(w.allows_url(
            ResourceKind::Worker,
            "https://example.com/",
            "https://scripts.example/sw.js",
            None
        ));
        assert!(!w.allows_url(
            ResourceKind::Worker,
            "https://example.com/",
            "https://example.com/sw.js",
            None
        ));
    }

    #[test]
    fn host_sources_wildcard_port_path_scheme() {
        let s = set("script-src *.example.com https://cdn.example:8443/lib/ example.org:*");
        let doc = "https://example.com/";
        assert!(s.allows_url(
            ResourceKind::ScriptElem,
            doc,
            "https://a.example.com/x.js",
            None
        ));
        // Wildcard does not match the apex.
        assert!(!s.allows_url(
            ResourceKind::ScriptElem,
            doc,
            "https://example.com/x.js",
            None
        ));
        assert!(s.allows_url(
            ResourceKind::ScriptElem,
            doc,
            "https://cdn.example:8443/lib/x.js",
            None
        ));
        assert!(!s.allows_url(
            ResourceKind::ScriptElem,
            doc,
            "https://cdn.example:8443/other/x.js",
            None
        ));
        assert!(!s.allows_url(
            ResourceKind::ScriptElem,
            doc,
            "https://cdn.example/lib/x.js",
            None
        ));
        assert!(s.allows_url(
            ResourceKind::ScriptElem,
            doc,
            "https://example.org:9000/x.js",
            None
        ));
        // Scheme-less host source on https doc refuses http.
        assert!(!s.allows_url(
            ResourceKind::ScriptElem,
            doc,
            "http://a.example.com/x.js",
            None
        ));
    }

    #[test]
    fn nonce_and_hash_inline_and_unsafe_inline_ignored() {
        let hash = hash_b64("sha256", b"alert(1)").unwrap();
        let s = set(&format!(
            "script-src 'unsafe-inline' 'nonce-abc123' 'sha256-{hash}'"
        ));
        assert!(s.allows_inline(ResourceKind::ScriptElem, Some("abc123"), "anything()"));
        assert!(s.allows_inline(ResourceKind::ScriptElem, None, "alert(1)"));
        // unsafe-inline is dead once nonce/hash present.
        assert!(!s.allows_inline(ResourceKind::ScriptElem, None, "alert(2)"));
        assert!(!s.allows_inline(ResourceKind::ScriptElem, Some("wrong"), "alert(2)"));
        // External script with matching nonce loads anywhere.
        assert!(s.allows_url(
            ResourceKind::ScriptElem,
            "https://example.com/",
            "https://cdn.example/x.js",
            Some("abc123")
        ));
        assert!(!s.allows_url(
            ResourceKind::ScriptElem,
            "https://example.com/",
            "https://cdn.example/x.js",
            None
        ));
    }

    #[test]
    fn strict_dynamic_ignores_host_allowlist() {
        let s = set("script-src 'strict-dynamic' 'nonce-n1' https://cdn.example");
        assert!(!s.allows_url(
            ResourceKind::ScriptElem,
            "https://example.com/",
            "https://cdn.example/x.js",
            None
        ));
        assert!(s.allows_url(
            ResourceKind::ScriptElem,
            "https://example.com/",
            "https://anywhere.example/x.js",
            Some("n1")
        ));
    }

    #[test]
    fn multiple_policies_intersect_and_report_only_ignored() {
        let mut s = CspSet::default();
        s.add_from_headers(&[
            ("content-security-policy".into(), "img-src https:".into()),
            ("content-security-policy".into(), "img-src 'self'".into()),
            (
                "content-security-policy-report-only".into(),
                "img-src 'none'".into(),
            ),
        ]);
        assert_eq!(s.policy_count(), 2);
        assert_eq!(s.report_only_count, 1);
        assert!(s.allows_url(
            ResourceKind::Img,
            "https://example.com/",
            "https://example.com/x.png",
            None
        ));
        assert!(!s.allows_url(
            ResourceKind::Img,
            "https://example.com/",
            "https://cdn.example/x.png",
            None
        ));
    }

    #[test]
    fn meta_policy_and_sandbox_stripped() {
        let mut s = CspSet::default();
        assert!(s.add_from_meta("default-src 'self'; sandbox"));
        assert!(s.scripts_allowed(), "meta sandbox is ignored per spec");
        let header = set("sandbox allow-forms");
        assert!(!header.scripts_allowed());
        assert!(header.forms_allowed());
        let header2 = set("sandbox allow-scripts");
        assert!(header2.scripts_allowed());
        assert!(!header2.forms_allowed());
    }

    #[test]
    fn duplicate_directive_first_wins_and_caps() {
        let s = set("img-src 'none'; img-src https:");
        assert!(!s.allows_url(
            ResourceKind::Img,
            "https://example.com/",
            "https://example.com/x.png",
            None
        ));
        let huge = "img-src ".to_string() + &"https: ".repeat(5000);
        assert!(
            CspPolicy::parse(&huge).is_none(),
            "oversized policy refused"
        );
    }

    #[test]
    fn mixed_content_verdicts() {
        // Active blocked, passive upgraded, loopback allowed.
        assert_eq!(
            mixed_content_verdict(
                "https://example.com/",
                "http://cdn.example/x.js",
                false,
                false,
                false
            ),
            MixedVerdict::Block
        );
        assert_eq!(
            mixed_content_verdict(
                "https://example.com/",
                "http://cdn.example/x.png",
                true,
                false,
                false
            ),
            MixedVerdict::Upgrade
        );
        assert_eq!(
            mixed_content_verdict(
                "https://example.com/",
                "http://cdn.example/x.png",
                true,
                false,
                true
            ),
            MixedVerdict::Block
        );
        assert_eq!(
            mixed_content_verdict(
                "https://example.com/",
                "http://localhost:8080/api",
                false,
                false,
                false
            ),
            MixedVerdict::Allow
        );
        assert_eq!(
            mixed_content_verdict(
                "http://example.com/",
                "http://cdn.example/x.js",
                false,
                true,
                false
            ),
            MixedVerdict::Upgrade
        );
        assert_eq!(
            mixed_content_verdict(
                "http://example.com/",
                "http://cdn.example/x.js",
                false,
                false,
                false
            ),
            MixedVerdict::Allow
        );
    }

    #[test]
    fn check_load_combines_csp_and_mixed() {
        let s = set("img-src https: http:; script-src https:");
        // CSP allows http image but mixed-content upgrades it.
        assert_eq!(
            s.check_load(
                ResourceKind::Img,
                "https://example.com/",
                "http://cdn.example/x.png",
                None
            )
            .unwrap(),
            "https://cdn.example/x.png"
        );
        // Active mixed content blocks before CSP is consulted.
        let err = s
            .check_load(
                ResourceKind::ScriptElem,
                "https://example.com/",
                "http://cdn.example/x.js",
                None,
            )
            .unwrap_err();
        assert!(err.contains("mixed content"), "{err}");
        // Upgrade-then-CSP: https-only img-src still loads an
        // authored http image via the passive upgrade.
        let https_only = set("img-src https:");
        assert_eq!(
            https_only
                .check_load(
                    ResourceKind::Img,
                    "https://example.com/",
                    "http://cdn.example/x.png",
                    None
                )
                .unwrap(),
            "https://cdn.example/x.png"
        );
        let uir = set("upgrade-insecure-requests; script-src https: http:");
        assert_eq!(
            uir.check_load(
                ResourceKind::ScriptElem,
                "https://example.com/",
                "http://cdn.example/x.js",
                None
            )
            .unwrap(),
            "https://cdn.example/x.js"
        );
    }

    #[test]
    fn sri_strongest_algorithm_wins() {
        let good256 = hash_b64("sha256", b"body").unwrap();
        let good512 = hash_b64("sha512", b"body").unwrap();
        let bad512 = hash_b64("sha512", b"other").unwrap();
        assert!(verify_integrity(&format!("sha256-{good256}"), b"body").is_ok());
        assert!(verify_integrity(&format!("sha256-{good256}"), b"tampered").is_err());
        // A matching weak hash cannot rescue a failing strong one.
        assert!(verify_integrity(&format!("sha256-{good256} sha512-{bad512}"), b"body").is_err());
        assert!(verify_integrity(&format!("sha512-{bad512} sha512-{good512}"), b"body").is_ok());
        assert!(verify_integrity("", b"anything").is_ok());
        assert!(verify_integrity("md5-deadbeef", b"anything").is_ok());
        // Options suffix is ignored.
        assert!(verify_integrity(&format!("sha256-{good256}?foo=bar"), b"body").is_ok());
    }

    #[test]
    fn cors_actual_and_preflight_checks() {
        let origin = "https://example.com";
        let star = vec![("access-control-allow-origin".into(), "*".into())];
        assert!(check_actual_response(&star, origin, false).is_ok());
        assert!(check_actual_response(&star, origin, true).is_err());
        assert!(check_actual_response(&[], origin, false).is_err());
        let exact = vec![
            (
                "access-control-allow-origin".into(),
                "https://example.com".into(),
            ),
            ("access-control-allow-credentials".into(), "true".into()),
            ("access-control-allow-methods".into(), "GET, PUT".into()),
            (
                "access-control-allow-headers".into(),
                "x-api-key, content-type".into(),
            ),
        ];
        assert!(check_actual_response(&exact, origin, true).is_ok());
        assert!(check_preflight_response(
            &exact,
            origin,
            true,
            "PUT",
            &["x-api-key".into(), "content-type".into()]
        )
        .is_ok());
        assert!(check_preflight_response(&exact, origin, true, "DELETE", &[]).is_err());
        assert!(
            check_preflight_response(&exact, origin, true, "PUT", &["x-secret".into()]).is_err()
        );
        let wrong = vec![(
            "access-control-allow-origin".into(),
            "https://other.example".into(),
        )];
        assert!(check_actual_response(&wrong, origin, false).is_err());
    }

    #[test]
    fn cors_simple_vs_preflight_classification() {
        assert!(!needs_preflight("GET", &[], None));
        assert!(!needs_preflight(
            "POST",
            &[("accept".into(), "application/json".into())],
            Some("text/plain;charset=UTF-8")
        ));
        assert!(needs_preflight("PUT", &[], None));
        assert!(needs_preflight("POST", &[], Some("application/json")));
        assert!(needs_preflight(
            "GET",
            &[("x-api-key".into(), "k".into())],
            None
        ));
        assert!(is_safelisted_header("range", "bytes=0-99"));
        assert!(!is_safelisted_header("range", "bytes=0-99,200-299"));
    }

    #[test]
    fn cors_exposed_header_filtering() {
        let headers = vec![
            ("content-type".into(), "application/json".into()),
            ("x-total".into(), "42".into()),
            ("x-secret".into(), "no".into()),
            ("access-control-expose-headers".into(), "x-total".into()),
        ];
        let visible = filter_exposed_headers(headers, false);
        let names: Vec<&str> = visible.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"content-type"));
        assert!(names.contains(&"x-total"));
        assert!(!names.contains(&"x-secret"));
    }

    #[test]
    fn frame_ancestors_and_eval() {
        let s = set("frame-ancestors 'self' https://parent.example; script-src 'self'");
        assert!(s.allows_framing("https://example.com/", "https://example.com/frame"));
        assert!(s.allows_framing("https://example.com/", "https://parent.example/"));
        assert!(!s.allows_framing("https://example.com/", "https://evil.example/"));
        assert!(!s.allows_eval());
        assert!(set("script-src 'unsafe-eval'").allows_eval());
        assert!(CspSet::default().allows_eval());
    }

    #[test]
    fn form_action_and_hostile_url_truncation() {
        let s = set("form-action 'self'; upgrade-insecure-requests");
        assert_eq!(
            s.check_form_action("https://example.com/", "http://example.com/submit")
                .unwrap(),
            "https://example.com/submit"
        );
        assert!(s
            .check_form_action("https://example.com/", "https://evil.example/submit")
            .is_err());
        let sandboxed = set("sandbox allow-scripts");
        assert!(sandboxed
            .check_form_action("https://example.com/", "https://example.com/submit")
            .is_err());
        // Multi-byte char straddling the 120-byte cut must not
        // panic the refusal path.
        let hostile = format!("https://evil.example/{}é{}", "a".repeat(97), "b".repeat(40));
        let err = set("img-src 'none'")
            .check_load(ResourceKind::Img, "https://example.com/", &hostile, None)
            .unwrap_err();
        assert!(err.contains("Content Security Policy"), "{err}");
        // Bare * matches any port; blob: matches 'self'.
        let star = set("img-src *");
        assert!(star.allows_url(
            ResourceKind::Img,
            "https://example.com/",
            "https://cdn.example:8443/x.png",
            None
        ));
        assert!(set("img-src 'self'").allows_url(
            ResourceKind::Img,
            "https://example.com/",
            "blob:https://example.com/1234",
            None
        ));
    }

    #[test]
    fn origin_helpers() {
        assert_eq!(
            origin_of("https://example.com:8443/path").as_deref(),
            Some("https://example.com:8443")
        );
        assert_eq!(origin_of("data:text/html,hi"), None);
        assert!(is_cross_origin(
            "https://example.com/",
            "https://api.example.com/"
        ));
        assert!(!is_cross_origin(
            "https://example.com/a",
            "https://example.com:443/b"
        ));
        assert!(is_cross_origin("data:text/html,hi", "https://example.com/"));
    }
}
