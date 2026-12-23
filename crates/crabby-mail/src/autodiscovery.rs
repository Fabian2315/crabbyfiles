//! Mail Leap-25: account-setup autodiscovery.
//!
//! Until now the account dialog asked the user to type IMAP /
//! SMTP hosts by hand (only OAuth provider presets and the
//! JMAP well-known URL were derived). This module implements
//! the two discovery documents real providers publish:
//!
//! * Mozilla autoconfig (`clientConfig` XML) at
//!   `https://autoconfig.<domain>/mail/config-v1.1.xml` and
//!   `https://<domain>/.well-known/autoconfig/mail/config-v1.1.xml`
//! * Microsoft Autodiscover (POX XML) at
//!   `https://autodiscover.<domain>/autodiscover/autodiscover.xml`
//!   and `https://<domain>/autodiscover/autodiscover.xml`
//!
//! Security discipline, matching the rest of the crate:
//! HTTPS only (a plaintext candidate is never even planned),
//! candidate hosts are pinned to the address domain or its
//! `autoconfig.` / `autodiscover.` subdomains, redirects must
//! stay HTTPS and on the domain or a subdomain of it (a
//! cross-provider redirect is refused by name and the next
//! candidate is tried - discovery must not become a way to
//! point a mailbox at an attacker's server), no credential
//! is ever sent (discovery is unauthenticated; the address
//! itself rides in the autoconfig query / Autodiscover body
//! exactly as those protocols specify, and the GUI says so),
//! documents are size/depth/node capped, `<!DOCTYPE` /
//! entity declarations are refused outright (no XXE, no
//! entity expansion), and plaintext (`socketType plain` /
//! `SSL off` without STARTTLS) servers are recorded with a
//! warning but never selected - credentials require TLS.
//! POP3 servers are selectable like IMAP (TLS + usable auth
//! required): account setup applies one as a POP3/SMTP
//! account when no usable IMAP server is offered, and the
//! summary names it either way.
//!
//! Leap-26: RFC 6186 SRV records (`_imaps._tcp` etc.) are
//! queried through the pure-Rust DNS wire client in
//! [`crate::srv`] when the HTTPS documents yield nothing
//! usable. Only the service name is sent (never the address
//! or a credential); answers are unauthenticated DNS (no
//! DNSSEC), so the GUI shows the hosts for confirmation.

use crate::jmap_sync::{parse_https_url, JmapHttpRequest, JmapTransport};
use crate::srv::SrvResolver;
use crate::{is_valid_email, TlsMode};

/// Caps: a hostile or broken discovery document cannot grow
/// memory or the result without limit.
pub const MAX_DISCOVERY_BYTES: usize = 256 * 1024;
pub const MAX_XML_DEPTH: usize = 32;
pub const MAX_XML_NODES: usize = 4096;
pub const MAX_DISCOVERED_SERVERS: usize = 32;
pub const MAX_DISCOVERY_REDIRECTS: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoveredKind {
    Imap,
    Smtp,
    Pop3,
}

impl DiscoveredKind {
    pub fn label(self) -> &'static str {
        match self {
            DiscoveredKind::Imap => "IMAP",
            DiscoveredKind::Smtp => "SMTP",
            DiscoveredKind::Pop3 => "POP3",
        }
    }
}

/// How the provider says to authenticate. Only `Password`
/// (over TLS) and `OAuth2` are usable by this client today;
/// the rest are surfaced as named warnings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoveredAuth {
    Password,
    OAuth2,
    EncryptedPassword,
    GssApi,
    Ntlm,
    ClientCert,
    None,
    Unknown,
}

impl DiscoveredAuth {
    pub fn label(self) -> &'static str {
        match self {
            DiscoveredAuth::Password => "password",
            DiscoveredAuth::OAuth2 => "OAuth2",
            DiscoveredAuth::EncryptedPassword => "encrypted password (CRAM-MD5 style)",
            DiscoveredAuth::GssApi => "GSSAPI/Kerberos",
            DiscoveredAuth::Ntlm => "NTLM",
            DiscoveredAuth::ClientCert => "client certificate",
            DiscoveredAuth::None => "none",
            DiscoveredAuth::Unknown => "unknown",
        }
    }
    pub fn usable(self) -> bool {
        matches!(self, DiscoveredAuth::Password | DiscoveredAuth::OAuth2)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredServer {
    pub kind: DiscoveredKind,
    pub host: String,
    pub port: u16,
    pub tls: TlsMode,
    pub auth: Vec<DiscoveredAuth>,
    /// Username with `%EMAILADDRESS%` etc. already resolved
    /// against the address being set up; empty when the
    /// document gave none (the form then defaults to the
    /// full address, as before).
    pub username: String,
}

impl DiscoveredServer {
    /// Selectable for the account form: right protocol, TLS
    /// required, and at least one usable auth method (or no
    /// auth list at all, which providers use to mean
    /// password-over-TLS).
    pub fn selectable(&self) -> bool {
        self.tls != TlsMode::None && (self.auth.is_empty() || self.auth.iter().any(|a| a.usable()))
    }

    fn score(&self) -> i32 {
        // Prefer the canonical secure ports; implicit TLS for
        // IMAP, STARTTLS submission for SMTP.
        let mut score = 0;
        match (self.kind, self.port, self.tls) {
            (DiscoveredKind::Imap, 993, TlsMode::ImplicitTls) => score += 100,
            (DiscoveredKind::Imap, 143, TlsMode::StartTls) => score += 80,
            (DiscoveredKind::Smtp, 587, TlsMode::StartTls) => score += 100,
            (DiscoveredKind::Smtp, 465, TlsMode::ImplicitTls) => score += 90,
            (DiscoveredKind::Smtp, 25, TlsMode::StartTls) => score += 40,
            (DiscoveredKind::Pop3, 995, TlsMode::ImplicitTls) => score += 100,
            (DiscoveredKind::Pop3, 110, TlsMode::StartTls) => score += 80,
            _ => {}
        }
        if self.tls == TlsMode::ImplicitTls {
            score += 5;
        }
        if self.auth.contains(&DiscoveredAuth::Password) {
            score += 3;
        }
        score
    }

    pub fn summary(&self) -> String {
        format!(
            "{} {}:{} ({})",
            self.kind.label(),
            self.host,
            self.port,
            match self.tls {
                TlsMode::ImplicitTls => "implicit TLS",
                TlsMode::StartTls => "STARTTLS",
                TlsMode::None => "plaintext, refused",
            }
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoverySource {
    Autoconfig,
    Autodiscover,
    /// RFC 6186 SRV records via DNS (Leap-26).
    Srv,
}

impl DiscoverySource {
    pub fn label(self) -> &'static str {
        match self {
            DiscoverySource::Autoconfig => "Mozilla autoconfig",
            DiscoverySource::Autodiscover => "Microsoft Autodiscover",
            DiscoverySource::Srv => "DNS SRV records (RFC 6186)",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryResult {
    pub source: DiscoverySource,
    /// The exact URL the document came from (after any
    /// pinned redirects), for display - never a credential.
    pub source_url: String,
    pub provider_id: String,
    pub provider_name: String,
    pub servers: Vec<DiscoveredServer>,
    pub warnings: Vec<String>,
}

impl DiscoveryResult {
    pub fn best(&self, kind: DiscoveredKind) -> Option<&DiscoveredServer> {
        self.servers
            .iter()
            .filter(|s| s.kind == kind && s.selectable())
            .max_by_key(|s| s.score())
    }

    /// One-line honest summary for the dialog notice.
    pub fn summary(&self) -> String {
        let provider = if self.provider_name.is_empty() {
            self.provider_id.as_str()
        } else {
            self.provider_name.as_str()
        };
        let mut parts = Vec::new();
        if let Some(imap) = self.best(DiscoveredKind::Imap) {
            parts.push(imap.summary());
        } else if let Some(pop3) = self.best(DiscoveredKind::Pop3) {
            parts.push(pop3.summary());
        }
        if let Some(smtp) = self.best(DiscoveredKind::Smtp) {
            parts.push(smtp.summary());
        }
        format!(
            "Found via {} ({}): {}. Check the servers before saving - nothing was contacted with your password.",
            self.source.label(),
            if provider.is_empty() { "provider unnamed" } else { provider },
            if parts.is_empty() {
                "no usable IMAP/SMTP server".to_string()
            } else {
                parts.join(", ")
            }
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryCandidate {
    pub source: DiscoverySource,
    pub method: &'static str,
    pub url: String,
}

/// The ordered, HTTPS-only, host-pinned candidate list for
/// an address, plus the RFC 6186 SRV names queried (via
/// [`crate::srv`]) when the documents yield nothing usable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryPlan {
    pub email: String,
    pub domain: String,
    pub candidates: Vec<DiscoveryCandidate>,
    pub srv_names: Vec<String>,
}

fn discovery_domain(email: &str) -> Result<(String, String), String> {
    let email = email.trim().to_ascii_lowercase();
    if !is_valid_email(&email) {
        return Err("Enter a valid email address before finding settings.".into());
    }
    let (local, domain) = email
        .rsplit_once('@')
        .ok_or_else(|| "Enter a valid email address before finding settings.".to_string())?;
    // Discovery needs a real public domain: dotted labels,
    // no IP literal, no localhost. Anything else would pin
    // candidates to a host the user did not mean.
    let labels: Vec<&str> = domain.split('.').collect();
    let ok = labels.len() >= 2
        && domain.len() <= 253
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
        && !labels
            .last()
            .is_some_and(|tld| tld.chars().all(|c| c.is_ascii_digit()));
    if !ok {
        return Err(format!(
            "Cannot discover settings for domain {domain:?}: it is not a public mail domain."
        ));
    }
    let _ = local;
    let domain = domain.to_string();
    Ok((email, domain))
}

fn percent_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

pub fn plan_discovery(email: &str) -> Result<DiscoveryPlan, String> {
    let (email, domain) = discovery_domain(email)?;
    let encoded = percent_encode(&email);
    let candidates = vec![
        DiscoveryCandidate {
            source: DiscoverySource::Autoconfig,
            method: "GET",
            url: format!(
                "https://autoconfig.{domain}/mail/config-v1.1.xml?emailaddress={encoded}"
            ),
        },
        DiscoveryCandidate {
            source: DiscoverySource::Autoconfig,
            method: "GET",
            url: format!(
                "https://{domain}/.well-known/autoconfig/mail/config-v1.1.xml?emailaddress={encoded}"
            ),
        },
        DiscoveryCandidate {
            source: DiscoverySource::Autodiscover,
            method: "POST",
            url: format!("https://autodiscover.{domain}/autodiscover/autodiscover.xml"),
        },
        DiscoveryCandidate {
            source: DiscoverySource::Autodiscover,
            method: "POST",
            url: format!("https://{domain}/autodiscover/autodiscover.xml"),
        },
    ];
    Ok(DiscoveryPlan {
        email,
        srv_names: vec![
            format!("_imaps._tcp.{domain}"),
            format!("_imap._tcp.{domain}"),
            format!("_submission._tcp.{domain}"),
            format!("_submissions._tcp.{domain}"),
            format!("_pop3s._tcp.{domain}"),
        ],
        domain,
        candidates,
    })
}

/// Microsoft Autodiscover POX request body. Contains the
/// address (as the protocol requires) and nothing else -
/// in particular never a password.
pub fn autodiscover_request_body(email: &str) -> String {
    let escaped = xml_escape(email.trim());
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n\
         <Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006\">\r\n\
         <Request><EMailAddress>{escaped}</EMailAddress>\
         <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>\
         </Request></Autodiscover>"
    )
}

fn xml_escape(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

// ---------- bounded XML tree parser (own, no deps) ----------

#[derive(Clone, Debug, Default)]
struct XmlNode {
    name: String,
    attrs: Vec<(String, String)>,
    children: Vec<XmlNode>,
    text: String,
}

impl XmlNode {
    fn local_name(&self) -> &str {
        self.name.rsplit(':').next().unwrap_or(&self.name)
    }
    fn child(&self, local: &str) -> Option<&XmlNode> {
        self.children
            .iter()
            .find(|c| c.local_name().eq_ignore_ascii_case(local))
    }
    fn children_named<'a>(&'a self, local: &'a str) -> impl Iterator<Item = &'a XmlNode> + 'a {
        self.children
            .iter()
            .filter(move |c| c.local_name().eq_ignore_ascii_case(local))
    }
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn text_trimmed(&self) -> String {
        self.text.trim().to_string()
    }
    fn find_descendant(&self, local: &str) -> Option<&XmlNode> {
        if self.local_name().eq_ignore_ascii_case(local) {
            return Some(self);
        }
        self.children.iter().find_map(|c| c.find_descendant(local))
    }
}

fn decode_entities(raw: &str) -> Result<String, String> {
    if !raw.contains('&') {
        return Ok(raw.to_string());
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(idx) = rest.find('&') {
        out.push_str(&rest[..idx]);
        let tail = &rest[idx + 1..];
        let end = tail
            .find(';')
            .ok_or_else(|| "unterminated XML entity".to_string())?;
        if end > 12 {
            return Err("XML entity too long".into());
        }
        let entity = &tail[..end];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                let code = u32::from_str_radix(&entity[2..], 16)
                    .map_err(|_| "bad numeric XML entity".to_string())?;
                out.push(char::from_u32(code).ok_or_else(|| "bad numeric XML entity".to_string())?);
            }
            _ if entity.starts_with('#') => {
                let code: u32 = entity[1..]
                    .parse()
                    .map_err(|_| "bad numeric XML entity".to_string())?;
                out.push(char::from_u32(code).ok_or_else(|| "bad numeric XML entity".to_string())?);
            }
            // Any other entity would need a DTD to define it;
            // DTDs are refused, so this is never legitimate.
            other => return Err(format!("undefined XML entity &{other}; refused")),
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Parse a bounded XML document into a tree. Refuses
/// DOCTYPE (XXE / entity expansion), processing
/// instructions other than the XML declaration, and
/// anything past the caps.
fn parse_xml(bytes: &[u8]) -> Result<XmlNode, String> {
    if bytes.len() > MAX_DISCOVERY_BYTES {
        return Err(format!(
            "discovery document exceeds the {} KiB cap",
            MAX_DISCOVERY_BYTES / 1024
        ));
    }
    let text = String::from_utf8_lossy(bytes);
    let lower = text.to_ascii_lowercase();
    if lower.contains("<!doctype") || lower.contains("<!entity") {
        return Err("discovery document with DOCTYPE/entities refused".into());
    }
    let mut stack: Vec<XmlNode> = vec![XmlNode {
        name: "#root".into(),
        ..Default::default()
    }];
    let mut nodes = 0usize;
    let mut rest: &str = &text;
    loop {
        let Some(lt) = rest.find('<') else {
            let decoded = decode_entities(rest)?;
            if let Some(top) = stack.last_mut() {
                top.text.push_str(&decoded);
            }
            break;
        };
        if lt > 0 {
            let decoded = decode_entities(&rest[..lt])?;
            if let Some(top) = stack.last_mut() {
                top.text.push_str(&decoded);
            }
        }
        rest = &rest[lt..];
        if let Some(after) = rest.strip_prefix("<!--") {
            let end = after
                .find("-->")
                .ok_or_else(|| "unterminated XML comment".to_string())?;
            rest = &after[end + 3..];
            continue;
        }
        if let Some(after) = rest.strip_prefix("<![CDATA[") {
            let end = after
                .find("]]>")
                .ok_or_else(|| "unterminated XML CDATA".to_string())?;
            if let Some(top) = stack.last_mut() {
                top.text.push_str(&after[..end]);
            }
            rest = &after[end + 3..];
            continue;
        }
        if rest.starts_with("<?") {
            let end = rest
                .find("?>")
                .ok_or_else(|| "unterminated XML processing instruction".to_string())?;
            let pi = &rest[2..end];
            if !pi.trim_start().to_ascii_lowercase().starts_with("xml") {
                return Err("XML processing instruction refused".into());
            }
            rest = &rest[end + 2..];
            continue;
        }
        if rest.starts_with("<!") {
            return Err("XML declaration refused".into());
        }
        let gt = find_tag_end(rest)?;
        let tag = &rest[1..gt];
        rest = &rest[gt + 1..];
        if let Some(name) = tag.strip_prefix('/') {
            let name = name.trim();
            if stack.len() <= 1 {
                return Err(format!("unmatched closing tag </{name}>"));
            }
            let node = stack.pop().expect("stack checked");
            if !node.name.eq_ignore_ascii_case(name) {
                return Err(format!(
                    "mismatched closing tag </{name}> for <{}>",
                    node.name
                ));
            }
            stack.last_mut().expect("root remains").children.push(node);
            continue;
        }
        let self_closing = tag.trim_end().ends_with('/');
        let tag_body = if self_closing {
            tag.trim_end().trim_end_matches('/')
        } else {
            tag
        };
        let (name, attrs) = parse_tag(tag_body)?;
        nodes += 1;
        if nodes > MAX_XML_NODES {
            return Err("discovery document has too many elements".into());
        }
        if stack.len() > MAX_XML_DEPTH {
            return Err("discovery document nested too deeply".into());
        }
        let node = XmlNode {
            name,
            attrs,
            children: Vec::new(),
            text: String::new(),
        };
        if self_closing {
            stack.last_mut().expect("root remains").children.push(node);
        } else {
            stack.push(node);
        }
    }
    if stack.len() != 1 {
        return Err("unterminated XML element".into());
    }
    let root = stack.pop().expect("root");
    root.children
        .into_iter()
        .next()
        .ok_or_else(|| "empty discovery document".to_string())
}

fn find_tag_end(rest: &str) -> Result<usize, String> {
    let mut quote: Option<char> = None;
    for (i, ch) in rest.char_indices().skip(1) {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch == '>' => return Ok(i),
            None if ch == '<' => return Err("malformed XML tag".into()),
            _ => {}
        }
    }
    Err("unterminated XML tag".into())
}

fn parse_tag(tag: &str) -> Result<(String, Vec<(String, String)>), String> {
    let mut parts = tag.splitn(2, char::is_whitespace);
    let name = parts.next().unwrap_or("").trim().to_string();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':' | '.'))
    {
        return Err(format!("bad XML element name {name:?}"));
    }
    let mut attrs = Vec::new();
    let mut rest = parts.next().unwrap_or("").trim();
    while !rest.is_empty() {
        let eq = rest
            .find('=')
            .ok_or_else(|| "malformed XML attribute".to_string())?;
        let attr_name = rest[..eq].trim().to_string();
        let after = rest[eq + 1..].trim_start();
        let quote = after
            .chars()
            .next()
            .filter(|c| *c == '"' || *c == '\'')
            .ok_or_else(|| "XML attribute value must be quoted".to_string())?;
        let value_end = after[1..]
            .find(quote)
            .ok_or_else(|| "unterminated XML attribute value".to_string())?;
        let value = decode_entities(&after[1..1 + value_end])?;
        if attrs.len() >= 32 {
            return Err("too many XML attributes".into());
        }
        attrs.push((attr_name, value));
        rest = after[1 + value_end + 1..].trim();
    }
    Ok((name, attrs))
}

// ---------- shared field helpers ----------

fn resolve_username(template: &str, email: &str, warnings: &mut Vec<String>) -> String {
    let (local, domain) = email.rsplit_once('@').unwrap_or((email, ""));
    let mut out = template.trim().to_string();
    for (placeholder, value) in [
        ("%EMAILADDRESS%", email),
        ("%EMAILLOCALPART%", local),
        ("%EMAILDOMAIN%", domain),
        ("%REALNAME%", ""),
    ] {
        out = out.replace(placeholder, value);
    }
    if out.contains('%') {
        warnings.push(format!(
            "username template {template:?} uses a placeholder Crabby does not know; left blank"
        ));
        return String::new();
    }
    if out.chars().any(|c| c.is_whitespace() || c.is_control()) {
        warnings.push("discovered username contained spaces; left blank".into());
        return String::new();
    }
    out
}

fn valid_server_host(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.');
    !host.is_empty()
        && host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

fn push_server(
    servers: &mut Vec<DiscoveredServer>,
    warnings: &mut Vec<String>,
    server: DiscoveredServer,
) {
    if servers.len() >= MAX_DISCOVERED_SERVERS {
        warnings.push("discovery document listed more servers than the cap; extras ignored".into());
        return;
    }
    if !valid_server_host(&server.host) {
        warnings.push(format!(
            "{} server host {:?} is not a valid hostname; ignored",
            server.kind.label(),
            server.host
        ));
        return;
    }
    if server.tls == TlsMode::None {
        warnings.push(format!(
            "{} server {}:{} offers plaintext only; refused, credentials require TLS",
            server.kind.label(),
            server.host,
            server.port
        ));
    }
    for auth in &server.auth {
        if !auth.usable() && *auth != DiscoveredAuth::None {
            warnings.push(format!(
                "{} server {} offers {} authentication, which Crabby cannot use yet",
                server.kind.label(),
                server.host,
                auth.label()
            ));
        }
    }
    if !servers.contains(&server) {
        servers.push(server);
    }
}

fn autoconfig_auth(value: &str) -> DiscoveredAuth {
    match value.trim().to_ascii_lowercase().as_str() {
        "password-cleartext" | "password" | "plain" => DiscoveredAuth::Password,
        "oauth2" => DiscoveredAuth::OAuth2,
        "password-encrypted" | "cram-md5" => DiscoveredAuth::EncryptedPassword,
        "gssapi" => DiscoveredAuth::GssApi,
        "ntlm" => DiscoveredAuth::Ntlm,
        "tls-client-cert" | "client-cert" => DiscoveredAuth::ClientCert,
        "none" => DiscoveredAuth::None,
        _ => DiscoveredAuth::Unknown,
    }
}

/// Parse a Mozilla autoconfig document for `email`.
pub fn parse_autoconfig(
    xml: &[u8],
    email: &str,
    source_url: &str,
) -> Result<DiscoveryResult, String> {
    let (email, _domain) = discovery_domain(email)?;
    let root = parse_xml(xml)?;
    if !root.local_name().eq_ignore_ascii_case("clientConfig") {
        return Err(format!(
            "autoconfig document root is <{}>, not <clientConfig>",
            root.local_name()
        ));
    }
    let provider = root
        .child("emailProvider")
        .ok_or_else(|| "autoconfig document has no <emailProvider>".to_string())?;
    let mut warnings = Vec::new();
    let mut servers = Vec::new();
    let parse_server = |node: &XmlNode,
                        kind: DiscoveredKind,
                        servers: &mut Vec<DiscoveredServer>,
                        warnings: &mut Vec<String>| {
        let host = node
            .child("hostname")
            .map(|n| n.text_trimmed())
            .unwrap_or_default();
        let port: u16 = node
            .child("port")
            .and_then(|n| n.text_trimmed().parse().ok())
            .unwrap_or(0);
        if port == 0 {
            warnings.push(format!(
                "{} server {host:?} has no valid port; ignored",
                kind.label()
            ));
            return;
        }
        let tls = match node
            .child("socketType")
            .map(|n| n.text_trimmed().to_ascii_uppercase())
            .as_deref()
        {
            Some("SSL") => TlsMode::ImplicitTls,
            Some("STARTTLS") => TlsMode::StartTls,
            Some("PLAIN") => TlsMode::None,
            other => {
                warnings.push(format!(
                    "{} server {host} has unknown socketType {other:?}; treated as plaintext and refused",
                    kind.label()
                ));
                TlsMode::None
            }
        };
        let auth: Vec<DiscoveredAuth> = node
            .children_named("authentication")
            .map(|n| autoconfig_auth(&n.text_trimmed()))
            .collect();
        let username = node
            .child("username")
            .map(|n| resolve_username(&n.text_trimmed(), &email, warnings))
            .unwrap_or_default();
        push_server(
            servers,
            warnings,
            DiscoveredServer {
                kind,
                host: host.trim_end_matches('.').to_ascii_lowercase(),
                port,
                tls,
                auth,
                username,
            },
        );
    };
    for node in provider.children_named("incomingServer") {
        let kind = match node
            .attr("type")
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str()
        {
            "imap" => DiscoveredKind::Imap,
            "pop3" => DiscoveredKind::Pop3,
            other => {
                warnings.push(format!(
                    "incoming server type {other:?} is not IMAP/POP3; ignored"
                ));
                continue;
            }
        };
        parse_server(node, kind, &mut servers, &mut warnings);
    }
    for node in provider.children_named("outgoingServer") {
        if !node
            .attr("type")
            .unwrap_or("smtp")
            .eq_ignore_ascii_case("smtp")
        {
            warnings.push("outgoing server is not SMTP; ignored".into());
            continue;
        }
        parse_server(node, DiscoveredKind::Smtp, &mut servers, &mut warnings);
    }
    if let Some(oauth) = provider.find_descendant("oAuth2") {
        let issuer = oauth
            .child("issuer")
            .map(|n| n.text_trimmed())
            .unwrap_or_default();
        if !issuer.is_empty() {
            warnings.push(format!(
                "provider offers OAuth2 sign-in (issuer {issuer}); use provider sign-in if a password is refused"
            ));
        }
    }
    Ok(DiscoveryResult {
        source: DiscoverySource::Autoconfig,
        source_url: source_url.to_string(),
        provider_id: provider.attr("id").unwrap_or_default().to_string(),
        provider_name: provider
            .child("displayName")
            .map(|n| n.text_trimmed())
            .unwrap_or_default(),
        servers,
        warnings,
    })
}

/// What an Autodiscover document asked for instead of
/// settings: follow a new address or a pinned URL, once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutodiscoverRedirect {
    Address(String),
    Url(String),
}

pub fn parse_autodiscover(
    xml: &[u8],
    email: &str,
    source_url: &str,
) -> Result<Result<DiscoveryResult, AutodiscoverRedirect>, String> {
    let (email, _domain) = discovery_domain(email)?;
    let root = parse_xml(xml)?;
    if !root.local_name().eq_ignore_ascii_case("Autodiscover") {
        return Err(format!(
            "Autodiscover document root is <{}>, not <Autodiscover>",
            root.local_name()
        ));
    }
    let response = root
        .child("Response")
        .ok_or_else(|| "Autodiscover document has no <Response>".to_string())?;
    if let Some(error) = response.child("Error") {
        let code = error
            .child("ErrorCode")
            .map(|n| n.text_trimmed())
            .unwrap_or_default();
        let message = error
            .child("Message")
            .map(|n| n.text_trimmed())
            .unwrap_or_default();
        return Err(format!("Autodiscover server error {code}: {message}"));
    }
    if let Some(account) = response.child("Account") {
        if let Some(action) = account.child("Action").map(|n| n.text_trimmed()) {
            match action.to_ascii_lowercase().as_str() {
                "redirectaddr" => {
                    let addr = account
                        .child("RedirectAddr")
                        .map(|n| n.text_trimmed())
                        .unwrap_or_default();
                    if is_valid_email(&addr) {
                        return Ok(Err(AutodiscoverRedirect::Address(addr)));
                    }
                    return Err("Autodiscover redirectAddr named no valid address".into());
                }
                "redirecturl" => {
                    let url = account
                        .child("RedirectUrl")
                        .map(|n| n.text_trimmed())
                        .unwrap_or_default();
                    return Ok(Err(AutodiscoverRedirect::Url(url)));
                }
                _ => {}
            }
        }
        let mut warnings = Vec::new();
        let mut servers = Vec::new();
        for protocol in account.children_named("Protocol") {
            let kind = match protocol
                .child("Type")
                .map(|n| n.text_trimmed().to_ascii_uppercase())
                .as_deref()
            {
                Some("IMAP") => DiscoveredKind::Imap,
                Some("SMTP") => DiscoveredKind::Smtp,
                Some("POP3") => DiscoveredKind::Pop3,
                // EXCH/EXHTTP/WEB etc. are Exchange endpoints,
                // not mail servers this client can use.
                Some(other) => {
                    warnings.push(format!(
                        "Autodiscover protocol {other} is not IMAP/SMTP/POP3; ignored"
                    ));
                    continue;
                }
                None => continue,
            };
            let host = protocol
                .child("Server")
                .map(|n| n.text_trimmed())
                .unwrap_or_default();
            let ssl = protocol
                .child("SSL")
                .map(|n| n.text_trimmed().to_ascii_lowercase())
                .is_some_and(|v| v == "on" || v == "true" || v == "1");
            let encryption = protocol
                .child("Encryption")
                .map(|n| n.text_trimmed().to_ascii_uppercase())
                .unwrap_or_default();
            let tls = if encryption == "STARTTLS"
                || (encryption == "TLS" && kind == DiscoveredKind::Smtp && !ssl)
            {
                TlsMode::StartTls
            } else if ssl || encryption == "SSL" || encryption == "TLS" {
                // Autodiscover "TLS" on IMAP means implicit in
                // practice (port 993); on SMTP with SSL on it
                // is implicit too. STARTTLS is named as such.
                TlsMode::ImplicitTls
            } else {
                TlsMode::None
            };
            let default_port = match (kind, tls) {
                (DiscoveredKind::Imap, TlsMode::ImplicitTls) => 993,
                (DiscoveredKind::Imap, _) => 143,
                (DiscoveredKind::Smtp, TlsMode::ImplicitTls) => 465,
                (DiscoveredKind::Smtp, _) => 587,
                (DiscoveredKind::Pop3, TlsMode::ImplicitTls) => 995,
                (DiscoveredKind::Pop3, _) => 110,
            };
            let port: u16 = protocol
                .child("Port")
                .and_then(|n| n.text_trimmed().parse().ok())
                .filter(|p| *p != 0)
                .unwrap_or(default_port);
            let username = protocol
                .child("LoginName")
                .map(|n| resolve_username(&n.text_trimmed(), &email, &mut warnings))
                .unwrap_or_default();
            let auth_required = protocol
                .child("AuthRequired")
                .map(|n| n.text_trimmed().to_ascii_lowercase())
                .is_some_and(|v| v == "on" || v == "true" || v == "1");
            push_server(
                &mut servers,
                &mut warnings,
                DiscoveredServer {
                    kind,
                    host: host.trim_end_matches('.').to_ascii_lowercase(),
                    port,
                    tls,
                    auth: if auth_required || kind == DiscoveredKind::Imap {
                        vec![DiscoveredAuth::Password]
                    } else {
                        Vec::new()
                    },
                    username,
                },
            );
        }
        return Ok(Ok(DiscoveryResult {
            source: DiscoverySource::Autodiscover,
            source_url: source_url.to_string(),
            provider_id: String::new(),
            provider_name: account
                .child("DisplayName")
                .map(|n| n.text_trimmed())
                .unwrap_or_default(),
            servers,
            warnings,
        }));
    }
    Err("Autodiscover document has no <Account>".into())
}

// ---------- fetch over the pinned transport seam ----------

fn host_pinned(host: &str, domain: &str) -> bool {
    let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    host == domain || host.ends_with(&format!(".{domain}"))
}

fn resolve_pinned_redirect(current: &str, location: &str, domain: &str) -> Result<String, String> {
    let location = location.trim();
    if location.contains("://") {
        let parsed = parse_https_url(location).map_err(|_| {
            format!(
                "discovery redirect to non-HTTPS URL refused: {}",
                truncate(location)
            )
        })?;
        if !host_pinned(&parsed.host, domain) {
            return Err(format!(
                "discovery redirect to {} refused: not on {domain} or a subdomain (host pinning)",
                parsed.host
            ));
        }
        return Ok(location.to_string());
    }
    let base = parse_https_url(current)?;
    let origin = base.origin();
    if let Some(path) = location.strip_prefix('/') {
        return Ok(format!("{origin}/{path}"));
    }
    let dir = match base.path_and_query.rfind('/') {
        Some(i) => &base.path_and_query[..=i],
        None => "/",
    };
    Ok(format!("{origin}{dir}{location}"))
}

fn truncate(value: &str) -> String {
    value.chars().take(80).collect()
}

fn fetch_candidate(
    transport: &dyn JmapTransport,
    candidate: &DiscoveryCandidate,
    email: &str,
    domain: &str,
) -> Result<(Vec<u8>, String), String> {
    let mut url = candidate.url.clone();
    for hop in 0..=MAX_DISCOVERY_REDIRECTS {
        // Re-pin every hop, including the first: candidates
        // are built pinned, but never trust a built string.
        let parsed = parse_https_url(&url)?;
        if !host_pinned(&parsed.host, domain) {
            return Err(format!(
                "discovery URL host {} is not pinned to {domain}",
                parsed.host
            ));
        }
        let (headers, body) = if candidate.method == "POST" {
            (
                vec![("Content-Type".into(), "text/xml; charset=utf-8".into())],
                autodiscover_request_body(email).into_bytes(),
            )
        } else {
            (Vec::new(), Vec::new())
        };
        // Deliberately no Authorization header, ever.
        let response = transport.send(&JmapHttpRequest {
            method: candidate.method.to_string(),
            url: url.clone(),
            headers,
            body,
        })?;
        match response.status {
            200..=299 => {
                if response.body.len() > MAX_DISCOVERY_BYTES {
                    return Err(format!(
                        "discovery document exceeds the {} KiB cap",
                        MAX_DISCOVERY_BYTES / 1024
                    ));
                }
                return Ok((response.body, url));
            }
            301 | 302 | 303 | 307 | 308 => {
                if hop == MAX_DISCOVERY_REDIRECTS {
                    return Err("discovery redirect chain too long".into());
                }
                let location = response
                    .header("location")
                    .ok_or_else(|| "discovery redirect without Location".to_string())?
                    .to_string();
                url = resolve_pinned_redirect(&url, &location, domain)?;
            }
            status => return Err(format!("{} answered HTTP {status}", truncate(&url))),
        }
    }
    Err("discovery redirect chain too long".into())
}

/// Run discovery for an address over `transport` (production:
/// [`crate::HttpsJmapTransport`], the same HTTPS-only seam
/// JMAP uses; tests use a scripted mock). Candidates are
/// tried in plan order; the first document with at least one
/// selectable IMAP or SMTP server wins. Every failure is
/// named in the error so the dialog can show exactly what
/// was tried. One Autodiscover redirectAddr/redirectUrl hop
/// is followed when it stays host-pinned.
/// HTTPS documents only (no DNS): kept for callers/tests
/// that must not touch the resolver.
pub fn discover_account_settings(
    email: &str,
    transport: &dyn JmapTransport,
) -> Result<DiscoveryResult, String> {
    discover_account_settings_with_srv(email, transport, None)
}

/// Full discovery: autoconfig + Autodiscover over pinned
/// HTTPS first (richer documents), then RFC 6186 SRV via
/// `srv` when supplied and the documents yielded nothing
/// usable. SRV hosts are *not* host-pinned to the mail
/// domain - delegation to a provider host is the point of
/// SRV - but they must be plausible hostnames, the service
/// must be a TLS one (`_imaps`, `_submissions`, `_imap` and
/// `_submission` as STARTTLS; `_pop3s` selectable as POP3),
/// and a `.` target is honoured as "not offered".
pub fn discover_account_settings_with_srv(
    email: &str,
    transport: &dyn JmapTransport,
    srv: Option<&dyn SrvResolver>,
) -> Result<DiscoveryResult, String> {
    let plan = plan_discovery(email)?;
    let mut failures: Vec<String> = Vec::new();
    let mut redirect_followed = false;
    let mut queue: Vec<(DiscoveryCandidate, String, String)> = plan
        .candidates
        .iter()
        .map(|c| (c.clone(), plan.email.clone(), plan.domain.clone()))
        .collect();
    let mut index = 0;
    while index < queue.len() {
        let (candidate, addr, domain) = queue[index].clone();
        index += 1;
        let (body, final_url) = match fetch_candidate(transport, &candidate, &addr, &domain) {
            Ok(pair) => pair,
            Err(e) => {
                failures.push(format!("{}: {e}", candidate.source.label()));
                continue;
            }
        };
        let parsed = match candidate.source {
            DiscoverySource::Autoconfig => parse_autoconfig(&body, &addr, &final_url).map(Ok),
            DiscoverySource::Autodiscover => parse_autodiscover(&body, &addr, &final_url),
            // SRV candidates are never HTTPS documents; the
            // queue only carries autoconfig/Autodiscover.
            DiscoverySource::Srv => Err("SRV is not an HTTPS discovery document".into()),
        };
        match parsed {
            Ok(Ok(result)) => {
                if result.best(DiscoveredKind::Imap).is_some()
                    || result.best(DiscoveredKind::Smtp).is_some()
                {
                    let mut result = result;
                    if !failures.is_empty() {
                        result.warnings.push(format!(
                            "earlier candidates failed: {}",
                            failures.join("; ")
                        ));
                    }
                    return Ok(result);
                }
                failures.push(format!(
                    "{}: document listed no usable IMAP/SMTP server ({})",
                    candidate.source.label(),
                    result.warnings.join("; ")
                ));
            }
            Ok(Err(redirect)) => {
                if redirect_followed {
                    failures.push("Autodiscover asked for a second redirect; refused".into());
                    continue;
                }
                redirect_followed = true;
                match redirect {
                    AutodiscoverRedirect::Address(new_addr) => {
                        match plan_discovery(&new_addr) {
                            Ok(new_plan) => {
                                // Only the Autodiscover
                                // candidates for the new
                                // domain, inserted next.
                                let extra: Vec<_> = new_plan
                                    .candidates
                                    .into_iter()
                                    .filter(|c| c.source == DiscoverySource::Autodiscover)
                                    .map(|c| (c, new_plan.email.clone(), new_plan.domain.clone()))
                                    .collect();
                                for (offset, item) in extra.into_iter().enumerate() {
                                    queue.insert(index + offset, item);
                                }
                            }
                            Err(e) => failures.push(format!("Autodiscover redirect: {e}")),
                        }
                    }
                    AutodiscoverRedirect::Url(url) => {
                        match parse_https_url(&url) {
                            Ok(parsed) if host_pinned(&parsed.host, &domain) => {
                                queue.insert(
                                    index,
                                    (
                                        DiscoveryCandidate {
                                            source: DiscoverySource::Autodiscover,
                                            method: "POST",
                                            url,
                                        },
                                        addr,
                                        domain,
                                    ),
                                );
                            }
                            Ok(parsed) => failures.push(format!(
                                "Autodiscover redirectUrl to {} refused: not on {domain} or a subdomain (host pinning)",
                                parsed.host
                            )),
                            Err(_) => failures.push(
                                "Autodiscover redirectUrl was not HTTPS; refused".into(),
                            ),
                        }
                    }
                }
            }
            Err(e) => failures.push(format!("{}: {e}", candidate.source.label())),
        }
    }
    if let Some(resolver) = srv {
        match discover_via_srv(&plan, resolver) {
            Ok(mut result) => {
                if !failures.is_empty() {
                    result.warnings.push(format!(
                        "HTTPS discovery documents failed first: {}",
                        failures.join("; ")
                    ));
                }
                return Ok(result);
            }
            Err(e) => failures.push(format!("SRV: {e}")),
        }
    }
    Err(format!(
        "No settings found for {} - tried autoconfig and Autodiscover over HTTPS{}. Enter the servers manually.",
        plan.email,
        if srv.is_some() {
            " and RFC 6186 SRV records"
        } else {
            ""
        },
    ) + &format!(" ({})", failures.join("; ")))
}

/// RFC 6186 mapping: service label -> (kind, TLS mode).
fn srv_service(name: &str) -> Option<(DiscoveredKind, TlsMode)> {
    let label = name.split('.').next().unwrap_or("");
    match label {
        "_imaps" => Some((DiscoveredKind::Imap, TlsMode::ImplicitTls)),
        "_imap" => Some((DiscoveredKind::Imap, TlsMode::StartTls)),
        "_submissions" => Some((DiscoveredKind::Smtp, TlsMode::ImplicitTls)),
        "_submission" => Some((DiscoveredKind::Smtp, TlsMode::StartTls)),
        "_pop3s" => Some((DiscoveredKind::Pop3, TlsMode::ImplicitTls)),
        _ => None,
    }
}

fn plausible_srv_host(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

pub fn discover_via_srv(
    plan: &DiscoveryPlan,
    resolver: &dyn SrvResolver,
) -> Result<DiscoveryResult, String> {
    let mut servers = Vec::new();
    let mut warnings = Vec::new();
    let mut failures = Vec::new();
    for name in &plan.srv_names {
        let Some((kind, tls)) = srv_service(name) else {
            continue;
        };
        match resolver.lookup_srv(name) {
            Ok(records) => {
                for record in records {
                    if !record.offered() {
                        warnings.push(format!(
                            "{name}: domain declares this service not offered (target .)"
                        ));
                        continue;
                    }
                    if !plausible_srv_host(&record.target) {
                        warnings.push(format!(
                            "{name}: ignoring implausible target {:?}",
                            record.target
                        ));
                        continue;
                    }
                    if servers.len() >= MAX_DISCOVERED_SERVERS {
                        break;
                    }
                    servers.push(DiscoveredServer {
                        kind,
                        host: record.target,
                        port: record.port,
                        tls,
                        auth: Vec::new(),
                        username: plan.email.clone(),
                    });
                }
            }
            Err(e) => failures.push(format!("{name}: {e}")),
        }
    }
    let result = DiscoveryResult {
        source: DiscoverySource::Srv,
        source_url: format!("dns SRV for {}", plan.domain),
        provider_id: plan.domain.clone(),
        provider_name: String::new(),
        servers,
        warnings,
    };
    if result.best(DiscoveredKind::Imap).is_some() || result.best(DiscoveredKind::Smtp).is_some() {
        Ok(result)
    } else {
        Err(format!(
            "no usable IMAP/SMTP SRV record{}",
            if failures.is_empty() {
                String::new()
            } else {
                format!(" ({})", failures.join("; "))
            }
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jmap_sync::JmapHttpResponse;
    use std::cell::RefCell;

    const AUTOCONFIG: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<clientConfig version="1.1">
  <emailProvider id="example.com">
    <domain>example.com</domain>
    <displayName>Example Mail</displayName>
    <incomingServer type="imap">
      <hostname>imap.example.com</hostname><port>993</port>
      <socketType>SSL</socketType>
      <authentication>password-cleartext</authentication>
      <authentication>OAuth2</authentication>
      <username>%EMAILADDRESS%</username>
    </incomingServer>
    <incomingServer type="imap">
      <hostname>imap.example.com</hostname><port>143</port>
      <socketType>STARTTLS</socketType>
      <authentication>password-cleartext</authentication>
      <username>%EMAILLOCALPART%</username>
    </incomingServer>
    <incomingServer type="pop3">
      <hostname>pop.example.com</hostname><port>995</port>
      <socketType>SSL</socketType>
      <authentication>password-cleartext</authentication>
      <username>%EMAILADDRESS%</username>
    </incomingServer>
    <outgoingServer type="smtp">
      <hostname>smtp.example.com</hostname><port>587</port>
      <socketType>STARTTLS</socketType>
      <authentication>password-cleartext</authentication>
      <username>%EMAILADDRESS%</username>
    </outgoingServer>
    <outgoingServer type="smtp">
      <hostname>smtp.example.com</hostname><port>25</port>
      <socketType>plain</socketType>
      <authentication>none</authentication>
    </outgoingServer>
  </emailProvider>
</clientConfig>"#;

    const AUTODISCOVER: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
 <Response><Account><AccountType>email</AccountType><Action>settings</Action>
  <Protocol><Type>IMAP</Type><Server>imap.example.com</Server><Port>993</Port>
   <SSL>on</SSL><LoginName>user@example.com</LoginName></Protocol>
  <Protocol><Type>SMTP</Type><Server>smtp.example.com</Server><Port>587</Port>
   <Encryption>STARTTLS</Encryption><AuthRequired>on</AuthRequired>
   <LoginName>user@example.com</LoginName></Protocol>
  <Protocol><Type>EXCH</Type><Server>exchange.example.com</Server></Protocol>
 </Account></Response></Autodiscover>"#;

    struct Mock {
        routes: Vec<(String, u16, Vec<(String, String)>, String)>,
        seen: RefCell<Vec<JmapHttpRequest>>,
    }
    impl JmapTransport for Mock {
        fn send(&self, request: &JmapHttpRequest) -> Result<JmapHttpResponse, String> {
            self.seen.borrow_mut().push(request.clone());
            for (needle, status, headers, body) in &self.routes {
                if request.url.contains(needle) {
                    return Ok(JmapHttpResponse {
                        status: *status,
                        headers: headers.clone(),
                        body: body.clone().into_bytes(),
                    });
                }
            }
            Ok(JmapHttpResponse {
                status: 404,
                headers: Vec::new(),
                body: b"not found".to_vec(),
            })
        }
    }
    fn mock(routes: Vec<(&str, u16, &str)>) -> Mock {
        Mock {
            routes: routes
                .into_iter()
                .map(|(n, s, b)| (n.to_string(), s, Vec::new(), b.to_string()))
                .collect(),
            seen: RefCell::new(Vec::new()),
        }
    }

    #[test]
    fn plan_is_https_and_host_pinned() {
        let plan = plan_discovery("User@Example.COM").unwrap();
        assert_eq!(plan.domain, "example.com");
        assert_eq!(plan.candidates.len(), 4);
        for c in &plan.candidates {
            assert!(c.url.starts_with("https://"), "{}", c.url);
            let parsed = parse_https_url(&c.url).unwrap();
            assert!(host_pinned(&parsed.host, "example.com"), "{}", c.url);
        }
        assert!(plan.candidates[0]
            .url
            .contains("emailaddress=user%40example.com"));
        assert_eq!(plan.srv_names.len(), 5);
        assert!(plan_discovery("not-an-address").is_err());
        assert!(plan_discovery("user@localhost").is_err());
        assert!(plan_discovery("user@127.0.0.1").is_err());
    }

    #[test]
    fn autoconfig_parses_and_ranks_secure_servers() {
        let result = parse_autoconfig(
            AUTOCONFIG.as_bytes(),
            "user@example.com",
            "https://autoconfig.example.com/x",
        )
        .unwrap();
        assert_eq!(result.provider_name, "Example Mail");
        let imap = result.best(DiscoveredKind::Imap).unwrap();
        assert_eq!((imap.host.as_str(), imap.port), ("imap.example.com", 993));
        assert_eq!(imap.username, "user@example.com");
        let smtp = result.best(DiscoveredKind::Smtp).unwrap();
        assert_eq!((smtp.port, smtp.tls), (587, TlsMode::StartTls));
        // POP3 over TLS is selectable; plaintext SMTP is
        // recorded with a named warning and never selected.
        let pop3 = result.best(DiscoveredKind::Pop3).unwrap();
        assert_eq!((pop3.host.as_str(), pop3.port), ("pop.example.com", 995));
        assert!(pop3.selectable());
        assert!(result.warnings.iter().any(|w| w.contains("plaintext")));
        assert!(result
            .summary()
            .contains("nothing was contacted with your password"));
    }

    #[test]
    fn autodiscover_parses_and_ignores_exchange() {
        let result = parse_autodiscover(
            AUTODISCOVER.as_bytes(),
            "user@example.com",
            "https://autodiscover.example.com/x",
        )
        .unwrap()
        .unwrap();
        assert_eq!(result.best(DiscoveredKind::Imap).unwrap().port, 993);
        assert_eq!(
            result.best(DiscoveredKind::Smtp).unwrap().tls,
            TlsMode::StartTls
        );
        assert!(result.warnings.iter().any(|w| w.contains("EXCH")));
    }

    #[test]
    fn doctype_and_entities_refused() {
        let xxe =
            "<!DOCTYPE clientConfig [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><clientConfig/>";
        assert!(parse_autoconfig(xxe.as_bytes(), "user@example.com", "u")
            .unwrap_err()
            .contains("DOCTYPE"));
        let entity = "<clientConfig><emailProvider id=\"x\"><displayName>&xxe;</displayName></emailProvider></clientConfig>";
        assert!(parse_autoconfig(entity.as_bytes(), "user@example.com", "u").is_err());
    }

    #[test]
    fn discovery_falls_through_candidates_without_credentials() {
        let transport = mock(vec![("autodiscover.example.com", 200, AUTODISCOVER)]);
        let result = discover_account_settings("user@example.com", &transport).unwrap();
        assert_eq!(result.source, DiscoverySource::Autodiscover);
        for request in transport.seen.borrow().iter() {
            assert!(request.url.starts_with("https://"));
            assert!(
                !request
                    .headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("authorization")),
                "discovery must never send credentials"
            );
        }
        // Autoconfig candidates were tried first.
        assert!(transport.seen.borrow()[0]
            .url
            .contains("autoconfig.example.com"));
    }

    #[test]
    fn cross_host_redirect_refused_by_name() {
        let transport = Mock {
            routes: vec![(
                "autoconfig.example.com".into(),
                302,
                vec![(
                    "Location".into(),
                    "https://evil.example.net/config.xml".into(),
                )],
                String::new(),
            )],
            seen: RefCell::new(Vec::new()),
        };
        let err = discover_account_settings("user@example.com", &transport).unwrap_err();
        assert!(err.contains("host pinning"), "{err}");
        assert!(err.contains("No settings found"), "{err}");
    }

    #[test]
    fn same_domain_redirect_followed() {
        let transport = Mock {
            routes: vec![
                (
                    "autoconfig.example.com".into(),
                    302,
                    vec![(
                        "Location".into(),
                        "https://example.com/mail/config.xml".into(),
                    )],
                    String::new(),
                ),
                (
                    "example.com/mail/config.xml".into(),
                    200,
                    Vec::new(),
                    AUTOCONFIG.into(),
                ),
            ],
            seen: RefCell::new(Vec::new()),
        };
        let result = discover_account_settings("user@example.com", &transport).unwrap();
        assert_eq!(result.source_url, "https://example.com/mail/config.xml");
    }

    #[test]
    fn autodiscover_redirect_addr_followed_once() {
        let redirect = r#"<Autodiscover><Response><Account><Action>redirectAddr</Action>
            <RedirectAddr>user@mail.example.org</RedirectAddr></Account></Response></Autodiscover>"#;
        let transport = mock(vec![
            ("autodiscover.example.com", 200, redirect),
            ("autodiscover.mail.example.org", 200, AUTODISCOVER),
        ]);
        let result = discover_account_settings("user@example.com", &transport).unwrap();
        assert_eq!(
            result.best(DiscoveredKind::Imap).unwrap().host,
            "imap.example.com"
        );
    }

    #[test]
    fn request_body_has_address_and_no_password() {
        let body = autodiscover_request_body("user@example.com");
        assert!(body.contains("user@example.com"));
        assert!(!body.to_ascii_lowercase().contains("password"));
    }

    #[test]
    fn oversized_and_malformed_documents_refused() {
        let big = vec![b'x'; MAX_DISCOVERY_BYTES + 1];
        assert!(parse_autoconfig(&big, "user@example.com", "u").is_err());
        assert!(
            parse_autoconfig(b"<clientConfig><emailProvider>", "user@example.com", "u").is_err()
        );
        assert!(parse_autoconfig(b"<html/>", "user@example.com", "u").is_err());
    }

    #[test]
    fn srv_fallback_maps_services_and_honours_dot() {
        use crate::srv::SrvRecord;
        struct Fake;
        impl SrvResolver for Fake {
            fn lookup_srv(&self, name: &str) -> Result<Vec<SrvRecord>, String> {
                Ok(match name {
                    n if n.starts_with("_imaps.") => vec![SrvRecord {
                        priority: 0,
                        weight: 0,
                        port: 993,
                        target: "imap.provider.example".into(),
                    }],
                    n if n.starts_with("_submission.") => vec![SrvRecord {
                        priority: 0,
                        weight: 0,
                        port: 587,
                        target: "smtp.provider.example".into(),
                    }],
                    n if n.starts_with("_pop3s.") => vec![SrvRecord {
                        priority: 0,
                        weight: 0,
                        port: 0,
                        target: String::new(),
                    }],
                    _ => Vec::new(),
                })
            }
        }
        let plan = plan_discovery("user@example.com").unwrap();
        let result = discover_via_srv(&plan, &Fake).unwrap();
        assert_eq!(result.source, DiscoverySource::Srv);
        assert_eq!(
            result.best(DiscoveredKind::Imap).unwrap().host,
            "imap.provider.example"
        );
        assert_eq!(
            result.best(DiscoveredKind::Smtp).unwrap().tls,
            TlsMode::StartTls
        );
        assert!(result.warnings.iter().any(|w| w.contains("not offered")));
    }
}
