//! Hyperlink / OSC 8 open-policy planning (Leap-11).
//!
//! `links.rs` detects links in output and parses OSC 8, and its
//! `is_openable_uri` answers one question: is the scheme on a
//! short allowlist? That is necessary and nowhere near
//! sufficient. The click that opens a terminal hyperlink is a
//! classic spoofing surface:
//!
//! - **Visible text lies**: OSC 8 lets a program print
//!   `https://bank.example` while linking to
//!   `https://evil.example`. The mismatch is detectable and
//!   must be surfaced before opening.
//! - **Credentials in the authority**: `https://bank.example@
//!   evil.example/` reads as the bank to a skimming user.
//! - **Homograph / mixed-script hosts** and punycode (`xn--`)
//!   that decodes to something other than what it looks like.
//! - **IP-literal hosts**, non-default ports, URL shorteners
//!   are not evil per se but change the confirmation calculus.
//! - **Dangerous schemes** (`javascript:`, `data:`, `vbscript:`,
//!   custom app schemes, `file:` to executables / UNC paths)
//!   must never reach the OS opener from program output.
//! - **Control/bidi/whitespace smuggling** in the URI itself
//!   (`https://exa mple`, embedded tabs/newlines that browsers
//!   strip, bidi overrides that reorder the displayed host).
//!
//! [`plan_link_open`] is the pure decision layer between a
//! click (or an agent asking "would this open?") and the OS
//! opener: it parses the URI into components with bounded,
//! hostile-input-safe parsing (no URL crate, no allocation
//! proportional to an uncapped input), collects [`Risk`] flags,
//! compares visible text against the real host when the text
//! looks like a URL, and returns a verdict — open, confirm
//! first (with the exact reasons to show), or refuse. It never
//! opens anything and never fetches anything; summaries carry
//! verdict + risk codes only, never the URI (URLs carry tokens).

/// Max URI characters considered; longer is refused outright.
pub const MAX_URI_CHARS: usize = 4_096;
/// Max visible-text characters compared.
pub const MAX_VISIBLE_CHARS: usize = 1_024;

/// Schemes a terminal click may ever open.
pub const OPENABLE_SCHEMES: [&str; 4] = ["https", "http", "mailto", "file"];

/// Schemes refused by name (for a precise refusal reason);
/// anything else not on the allowlist is refused generically.
pub const DANGEROUS_SCHEMES: [&str; 10] = [
    "javascript",
    "data",
    "vbscript",
    "blob",
    "about",
    "chrome",
    "ms-msdt",
    "search-ms",
    "shell",
    "jar",
];

/// One risk signal about a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Risk {
    /// Scheme not on the allowlist.
    SchemeNotAllowed,
    /// Named dangerous scheme.
    DangerousScheme,
    /// Plain http (not https).
    CleartextHttp,
    /// `user:pass@` / `user@` in the authority.
    EmbeddedCredentials,
    /// Visible text looks like a URL for a different host.
    VisibleTextHostMismatch,
    /// Host is an IP literal (v4 or v6).
    IpLiteralHost,
    /// Host contains a punycode label.
    PunycodeHost,
    /// Host mixes scripts (e.g. Latin + Cyrillic) — homograph
    /// territory.
    MixedScriptHost,
    /// Host contains non-ASCII that is not punycode-encoded.
    RawUnicodeHost,
    /// Non-default port for the scheme.
    NonDefaultPort,
    /// Whitespace/control/bidi characters inside the URI.
    SmuggledCharacters,
    /// `file:` URI pointing at an executable-ish extension or
    /// a UNC/network path.
    FileExecutableOrNetwork,
    /// mailto with headers (subject/body) prefilled.
    MailtoWithHeaders,
    /// Fragment/query carries what looks like a token
    /// parameter (display/confirm should not echo it).
    TokenLikeParameter,
    /// Host has no dot and is not localhost (intranet-ish).
    DotlessHost,
    /// URI too long / unparseable.
    Malformed,
}

impl Risk {
    pub fn code(self) -> &'static str {
        match self {
            Risk::SchemeNotAllowed => "scheme-not-allowed",
            Risk::DangerousScheme => "dangerous-scheme",
            Risk::CleartextHttp => "cleartext-http",
            Risk::EmbeddedCredentials => "embedded-credentials",
            Risk::VisibleTextHostMismatch => "visible-text-host-mismatch",
            Risk::IpLiteralHost => "ip-literal-host",
            Risk::PunycodeHost => "punycode-host",
            Risk::MixedScriptHost => "mixed-script-host",
            Risk::RawUnicodeHost => "raw-unicode-host",
            Risk::NonDefaultPort => "non-default-port",
            Risk::SmuggledCharacters => "smuggled-characters",
            Risk::FileExecutableOrNetwork => "file-executable-or-network",
            Risk::MailtoWithHeaders => "mailto-with-headers",
            Risk::TokenLikeParameter => "token-like-parameter",
            Risk::DotlessHost => "dotless-host",
            Risk::Malformed => "malformed",
        }
    }

    /// Human sentence for a confirmation dialog.
    pub fn describe(self) -> &'static str {
        match self {
            Risk::SchemeNotAllowed => "the link uses a scheme the terminal does not open",
            Risk::DangerousScheme => {
                "the link uses a scheme that can run code or invoke local handlers"
            }
            Risk::CleartextHttp => "the link is plain http, not https",
            Risk::EmbeddedCredentials => "the link embeds credentials before the real host",
            Risk::VisibleTextHostMismatch => {
                "the visible text names a different host than the link target"
            }
            Risk::IpLiteralHost => "the host is a raw IP address",
            Risk::PunycodeHost => "the host is punycode-encoded and may not read as it appears",
            Risk::MixedScriptHost => "the host mixes alphabets, a homograph-spoofing signal",
            Risk::RawUnicodeHost => "the host contains raw non-ASCII characters",
            Risk::NonDefaultPort => "the link uses a non-default port",
            Risk::SmuggledCharacters => {
                "the link contains whitespace, control or direction-override characters"
            }
            Risk::FileExecutableOrNetwork => {
                "the link points at an executable file or a network path"
            }
            Risk::MailtoWithHeaders => "the mail link pre-fills message headers",
            Risk::TokenLikeParameter => "the link carries a token-like parameter",
            Risk::DotlessHost => "the host has no domain suffix",
            Risk::Malformed => "the link could not be parsed safely",
        }
    }

    /// Risks that refuse outright, no confirmation offered.
    pub fn is_refusing(self) -> bool {
        matches!(
            self,
            Risk::SchemeNotAllowed
                | Risk::DangerousScheme
                | Risk::SmuggledCharacters
                | Risk::Malformed
        )
    }
}

/// Parsed URI components (bounded, lowercased scheme/host).
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedUri {
    pub scheme: String,
    /// Authority host without port/credentials; empty for
    /// mailto. IPv6 literals keep their brackets stripped.
    pub host: String,
    pub port: Option<u16>,
    pub has_credentials: bool,
    pub path: String,
    pub has_query: bool,
    pub has_fragment: bool,
}

/// The decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Open,
    ConfirmFirst,
    Refuse,
}

impl Verdict {
    pub fn name(self) -> &'static str {
        match self {
            Verdict::Open => "open",
            Verdict::ConfirmFirst => "confirm-first",
            Verdict::Refuse => "refuse",
        }
    }
}

/// A link-open plan: verdict, risks, and the display host the
/// confirmation UI should show (the *real* host, sanitised).
#[derive(Clone, PartialEq, Eq)]
pub struct LinkPlan {
    pub verdict: Verdict,
    pub risks: Vec<Risk>,
    pub parsed: Option<ParsedUri>,
    /// Real host for display; empty when none/refused-parse.
    pub display_host: String,
}

// Debug carries lengths/codes only: host and path can
// carry addresses and token-bearing segments (proof 17).
impl std::fmt::Debug for ParsedUri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedUri")
            .field("scheme_len", &self.scheme.len())
            .field("host_len", &self.host.len())
            .field("port", &self.port)
            .field("has_credentials", &self.has_credentials)
            .field("path_len", &self.path.len())
            .field("has_query", &self.has_query)
            .field("has_fragment", &self.has_fragment)
            .finish()
    }
}

impl std::fmt::Debug for LinkPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkPlan")
            .field("verdict", &self.verdict)
            .field("risks", &self.risks.len())
            .field("has_parsed", &self.parsed.is_some())
            .field("display_host_len", &self.display_host.len())
            .finish()
    }
}

impl LinkPlan {
    /// The verdict the risks and parsed scheme actually
    /// imply, recomputed: pub fields let a forged plan
    /// claim Open alongside a refusing risk or a dangerous
    /// scheme (proof 17).
    pub fn effective_verdict(&self) -> Verdict {
        // Examined bound, fail-closed (proof 20): a forged
        // risks vec past any real plan's size is not
        // scanned into an Open.
        if self.risks.len() > 4096 {
            return Verdict::Refuse;
        }
        let risks = self.deduped_risks();
        // No parsed URI, or parsed fields no parser would
        // emit (empty https host, port 0, a display host
        // that is not the real host), is not an Open plan
        // however the stored verdict reads (proof 18).
        let Some(parsed) = &self.parsed else {
            return Verdict::Refuse;
        };
        let scheme = parsed.scheme.as_str();
        let parsed_ok = OPENABLE_SCHEMES.contains(&scheme)
            && parsed.port != Some(0)
            && match scheme {
                "http" | "https" => valid_host(&parsed.host),
                // Parser emits path=before_query, non-empty
                // for file; a forged empty/?-carrying path
                // is not a parser shape (proof23).
                "file" => {
                    (parsed.host.is_empty() || valid_host(&parsed.host))
                        && !parsed.path.is_empty()
                        && !parsed.path.contains(['?', '#'])
                }
                "mailto" => {
                    parsed.host.is_empty()
                        && parsed.port.is_none()
                        && !parsed.path.contains(['?', '#'])
                        && valid_mailto_address(&parsed.path)
                }
                _ => false,
            }
            && self.display_host
                == parsed
                    .host
                    .chars()
                    .filter(|c| {
                        !c.is_control()
                            && !c.is_whitespace()
                            && !crate::proof2::is_hidden_format(*c)
                    })
                    .collect::<String>();
        if !parsed_ok {
            return Verdict::Refuse;
        }
        let scheme_refuses = false;
        if scheme_refuses || risks.iter().any(|r| r.is_refusing()) {
            Verdict::Refuse
        } else if risks.is_empty() && self.verdict == Verdict::Open {
            Verdict::Open
        } else if risks.is_empty() {
            // Stored verdict with no risks: honour a refusal/
            // confirm, never upgrade to Open.
            self.verdict
        } else {
            Verdict::ConfirmFirst
        }
    }

    /// Risks deduplicated, examined bounded (16 variants
    /// exist; a forged vec must not make summaries or
    /// confirm dialogs unbounded).
    fn deduped_risks(&self) -> Vec<Risk> {
        // Scan the whole forged vec (16 variants exist, so
        // the contains check is tiny): taking the first
        // 1024 let a refusing risk hide behind duplicates.
        // Risks derivable from the parsed URI are merged in
        // (proof 20): a forged plan claiming risks=[] with
        // credentials / http / a non-default port / an
        // executable file path must not read as Open.
        let mut out: Vec<Risk> = Vec::new();
        // proof21: examined-bound the scan itself; summary/
        // confirm_reasons called this without the
        // effective_verdict cap and scanned a forged vec
        // whole. Past 4096 the verdict is Refuse regardless
        // (effective_verdict), so nothing is hidden by
        // stopping here.
        for risk in self.risks.iter().take(4096) {
            if !out.contains(risk) {
                out.push(*risk);
                if out.len() >= 16 {
                    break;
                }
            }
        }
        if let Some(parsed) = &self.parsed {
            for risk in derived_risks(parsed) {
                if !out.contains(&risk) {
                    out.push(risk);
                }
            }
        }
        out.sort();
        out
    }

    /// Confirmation-dialog lines (one per risk), empty for Open.
    pub fn confirm_reasons(&self) -> Vec<&'static str> {
        if self.effective_verdict() == Verdict::Open {
            return Vec::new();
        }
        if self.risks.len() > 4096 {
            return vec!["the link plan carries an implausible number of risks"];
        }
        self.deduped_risks().iter().map(|r| r.describe()).collect()
    }
}

/// Risks recomputable from parsed components alone, for
/// forged-plan revalidation (proof 20).
fn derived_risks(parsed: &ParsedUri) -> Vec<Risk> {
    let mut risks = Vec::new();
    let scheme = parsed.scheme.as_str();
    if scheme == "http" {
        risks.push(Risk::CleartextHttp);
    }
    if parsed.has_credentials {
        risks.push(Risk::EmbeddedCredentials);
    }
    let host = parsed.host.as_str();
    if !host.is_empty() {
        if is_ip_literal(host) {
            risks.push(Risk::IpLiteralHost);
        } else {
            if host.split('.').any(|l| l.starts_with("xn--")) {
                risks.push(Risk::PunycodeHost);
            }
            if host.chars().any(|c| !c.is_ascii()) {
                risks.push(Risk::RawUnicodeHost);
                if mixed_script(host) {
                    risks.push(Risk::MixedScriptHost);
                }
            }
            if !host.contains('.') && host != "localhost" {
                risks.push(Risk::DotlessHost);
            }
        }
    }
    if let (Some(port), Some(default)) = (parsed.port, default_port(scheme)) {
        if port != default {
            risks.push(Risk::NonDefaultPort);
        }
    }
    if scheme == "mailto" && parsed.has_query {
        risks.push(Risk::MailtoWithHeaders);
    }
    if scheme == "file" {
        let normalised = percent_decode_once(&parsed.path.to_ascii_lowercase()).replace("\\", "/");
        let last_segment = normalised.rsplit('/').next().unwrap_or("");
        let last_segment = last_segment.trim_end_matches(['.', ' ', '\t']);
        let stem = last_segment.split(':').next().unwrap_or(last_segment);
        let ext = stem.rsplit('.').next().unwrap_or("");
        // Collapse the leading slash run first (proof25):
        // percent-decoding can create a third slash, and
        // stripping exactly "//" left an empty host.
        let unc_path = {
            let slashes = normalised.len() - normalised.trim_start_matches('/').len();
            slashes >= 2 && {
                let net_host = normalised[slashes..].split('/').next().unwrap_or("");
                !net_host.is_empty() && net_host != "localhost"
            }
        };
        if EXECUTABLE_EXTS.contains(&ext)
            || (!host.is_empty() && host != "localhost")
            || unc_path
            || normalised.contains('\0')
        {
            risks.push(Risk::FileExecutableOrNetwork);
        }
    }
    risks
}

fn has_smuggled(uri: &str) -> bool {
    // The full shared hidden-format set (proof round 2), not
    // the narrow private copy that missed U+061C, the
    // deprecated U+206A–206F controls, tag characters, …
    // A URI is ASCII-shaped: any whitespace at all is
    // smuggling, since browsers strip some of it.
    uri.chars()
        .any(|c| c.is_control() || c.is_whitespace() || crate::proof2::is_hidden_format(c))
}

/// Parse `scheme:` — ASCII alphanumerics, `+`, `-`, `.`,
/// starting with a letter. Returns (scheme, rest).
fn split_scheme(uri: &str) -> Option<(String, &str)> {
    let colon = uri.find(':')?;
    if colon == 0 || colon > 32 {
        return None;
    }
    let scheme = &uri[..colon];
    let mut chars = scheme.chars();
    if !chars
        .next()
        .map(|c| c.is_ascii_alphabetic())
        .unwrap_or(false)
    {
        return None;
    }
    if !scheme
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    Some((scheme.to_ascii_lowercase(), &uri[colon + 1..]))
}

/// Parse a URI into components. None = malformed for our
/// purposes (the planner turns that into a refusal).
pub fn parse_uri(uri: &str) -> Option<ParsedUri> {
    // Examined bound (proof 20): counting every char of a
    // hostile mega-URI before refusing was unbounded work.
    if uri.chars().take(MAX_URI_CHARS + 1).count() > MAX_URI_CHARS {
        return None;
    }
    let (scheme, rest) = split_scheme(uri)?;
    let (before_frag, has_fragment) = match rest.split_once('#') {
        Some((a, _)) => (a, true),
        None => (rest, false),
    };
    let (before_query, query) = match before_frag.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (before_frag, None),
    };
    let has_query = query.map(|q| !q.is_empty()).unwrap_or(false);

    if let Some(authority_and_path) = before_query.strip_prefix("//") {
        let (authority, path) = match authority_and_path.find('/') {
            Some(i) => (
                &authority_and_path[..i],
                authority_and_path[i..].to_string(),
            ),
            None => (authority_and_path, String::new()),
        };
        if authority.is_empty() && scheme != "file" {
            return None;
        }
        let (has_credentials, host_port) = match authority.rsplit_once('@') {
            Some((_, hp)) => (true, hp),
            None => (false, authority),
        };
        let (host, port) = parse_host_port(host_port)?;
        if port == Some(0) || !(host.is_empty() && scheme == "file") && !valid_host(&host) {
            return None;
        }
        Some(ParsedUri {
            scheme,
            host: host.to_lowercase(),
            port,
            has_credentials,
            path,
            has_query,
            has_fragment,
        })
    } else {
        // Opaque form: mailto:addr, javascript:..., file:path.
        // http/https have no opaque form — `https:example.com`
        // carries no authority to display or verify, and
        // browsers reinterpret it as one; refuse rather than
        // plan an Open with an empty host. mailto must name
        // an address; file must name a path.
        match scheme.as_str() {
            "http" | "https" => return None,
            "mailto" => {
                // A real address shape (proof 20): a@b and
                // a@b..co planned Open before.
                let ok = valid_mailto_address(before_query);
                if !ok {
                    return None;
                }
            }
            "file" if before_query.is_empty() => return None,
            _ => {}
        }
        Some(ParsedUri {
            scheme,
            host: String::new(),
            port: None,
            has_credentials: false,
            path: before_query.to_string(),
            has_query,
            has_fragment,
        })
    }
}

fn valid_mailto_address(address: &str) -> bool {
    address.split_once('@').is_some_and(|(user, domain)| {
        !user.is_empty()
            && !user.starts_with('.')
            && !user.ends_with('.')
            && !user.contains("..")
            // Local-part charset (proof25): '%' let
            // percent-encoded CRLF/? smuggle mail headers
            // past the MailtoWithHeaders risk, and ':'/'/'
            // are not address characters either.
            && user.chars().all(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(
                        c,
                        '.' | '!'
                            | '#'
                            | '$'
                            | '&'
                            | '\''
                            | '*'
                            | '+'
                            | '-'
                            | '='
                            | '^'
                            | '_'
                            | '`'
                            | '{'
                            | '|'
                            | '}'
                            | '~'
                    )
            })
            && domain.split('.').count() >= 2
            && domain.split('.').all(|label| {
                !label.is_empty()
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label.chars().all(|c| c.is_alphanumeric() || c == '-')
            })
            && domain
                .rsplit('.')
                .next()
                .is_some_and(|tld| tld.len() >= 2 && tld.chars().all(|c| c.is_alphabetic()))
    })
}

/// A real IPv6 literal, optionally with an RFC 6874
/// `%25<zone>` suffix (raw `%zone` is not a valid URI).
fn valid_ipv6_literal(host: &str) -> bool {
    let addr = match host.split_once("%25") {
        Some((addr, zone)) => {
            if zone.is_empty()
                || !zone
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~'))
            {
                return false;
            }
            addr
        }
        None => host,
    };
    addr.parse::<std::net::Ipv6Addr>().is_ok()
}

fn parse_host_port(host_port: &str) -> Option<(String, Option<u16>)> {
    if let Some(rest) = host_port.strip_prefix('[') {
        // IPv6 literal [..] with optional :port. Brackets
        // around a non-IP (`[notanip]`) are malformed, not a
        // hostname in fancy dress.
        let close = rest.find(']')?;
        let host = &rest[..close];
        if !valid_ipv6_literal(host) {
            return None;
        }
        let after = &rest[close + 1..];
        if after.is_empty() {
            return Some((host.to_string(), None));
        }
        let port_raw = after.strip_prefix(':')?;
        if port_raw.len() > 1 && port_raw.starts_with('0') {
            return None;
        }
        let port = crate::proof2::parse_small_decimal(port_raw, 65_535)? as u16;
        return Some((host.to_string(), Some(port)));
    }
    match host_port.rsplit_once(':') {
        Some((host, port_str)) => {
            // A colon in the authority is a port separator or
            // the authority is malformed: folding
            // `example.com:abc` into the host string planned
            // an Open for a host no resolver would accept.
            if port_str.is_empty()
                || !port_str.bytes().all(|b| b.is_ascii_digit())
                || (port_str.len() > 1 && port_str.starts_with('0'))
            {
                return None;
            }
            let port = crate::proof2::parse_small_decimal(port_str, 65_535)?;
            Some((host.to_string(), Some(port as u16)))
        }
        None => Some((host_port.to_string(), None)),
    }
}

/// Host shape the planner may call Open/Confirm: non-empty
/// labels (no leading/trailing dot or hyphen), no colon or
/// other authority punctuation, and IPv4-shaped hosts must
/// actually be IPv4 (`999.999.999.999` is not a hostname a
/// resolver treats as one). Raw non-ASCII labels still parse
/// so the homograph risks can flag them.
fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.contains(':') {
        // Bracket-stripped IPv6 literal must actually be
        // one (proof 19: charset-only checking presented
        // `[:::]`/`[12345::]` as confirmable IP literals).
        return valid_ipv6_literal(host);
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.iter().any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
    }) {
        return false;
    }
    // Four all-numeric labels claim to be an IPv4 address.
    if labels.len() == 4
        && labels
            .iter()
            .all(|label| label.bytes().all(|b| b.is_ascii_digit()))
    {
        return labels
            .iter()
            .all(|label| crate::proof2::parse_small_decimal(label, 255).is_some());
    }
    true
}

fn is_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.chars().all(|c| c.is_ascii_digit())
                && p.parse::<u16>().map(|n| n <= 255).unwrap_or(false)
        })
}

/// One inet_aton number: decimal, octal (leading 0) or hex
/// (0x). Browsers/resolvers accept these spellings, so
/// `127.1` and `0x7f.1` are 127.0.0.1 even though they are
/// not dotted-quad shaped (proof round 6).
fn inet_number(label: &str) -> Option<u32> {
    if label.is_empty() || label.len() > 10 {
        return None;
    }
    if let Some(hex) = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
    {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(hex, 16).ok()
    } else if label.len() > 1 && label.starts_with('0') {
        if !label.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            return None;
        }
        u32::from_str_radix(label, 8).ok()
    } else {
        if !label.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        label.parse::<u32>().ok()
    }
}

/// Host spelled as an inet_aton address: 1-4 numeric labels
/// (each part range-checked the way inet_aton does: all but
/// the last are bytes, the last fills the remaining bytes).
fn is_inet_aton_ip(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    if labels.is_empty() || labels.len() > 4 {
        return false;
    }
    let mut values = Vec::new();
    for label in &labels {
        match inet_number(label) {
            Some(v) => values.push(v),
            None => return false,
        }
    }
    // A single plain decimal label under 256 is as likely a
    // hostname; inet_aton still reads it as 0.0.0.N, and the
    // DotlessHost risk already forces confirmation there.
    let (last, head) = values.split_last().unwrap();
    if head.iter().any(|v| *v > 255) {
        return false;
    }
    let last_max = match labels.len() {
        1 => u32::MAX,
        2 => 0x00FF_FFFF,
        3 => 0x0000_FFFF,
        _ => 255,
    };
    *last <= last_max
}

fn is_ip_literal(host: &str) -> bool {
    is_ipv4(host) || is_inet_aton_ip(host) || host.contains(':') // v6 (brackets stripped)
}

/// Coarse script bucket for homograph detection. Deliberately
/// small: the point is "more than one alphabet in one host",
/// not full Unicode script data.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Script {
    Latin,
    Cyrillic,
    Greek,
    Han,
    Hiragana,
    Katakana,
    Hangul,
    Arabic,
    Hebrew,
    Other,
}

fn script_of(c: char) -> Option<Script> {
    let cp = c as u32;
    Some(match cp {
        0x0041..=0x024F | 0x1E00..=0x1EFF => Script::Latin,
        0x0400..=0x04FF => Script::Cyrillic,
        0x0370..=0x03FF => Script::Greek,
        0x4E00..=0x9FFF => Script::Han,
        0x3040..=0x309F => Script::Hiragana,
        0x30A0..=0x30FF => Script::Katakana,
        0xAC00..=0xD7AF => Script::Hangul,
        0x0600..=0x06FF => Script::Arabic,
        0x0590..=0x05FF => Script::Hebrew,
        _ if c.is_alphabetic() => Script::Other,
        _ => return None,
    })
}

fn mixed_script(host: &str) -> bool {
    let mut seen: Vec<Script> = Vec::new();
    for label in host.split('.') {
        // Per-label: a Japanese host mixing Han+kana is normal;
        // Latin+Cyrillic in one label is the spoof signal. We
        // flag Latin mixed with Cyrillic/Greek specifically,
        // plus any 3+ scripts in one label.
        let mut scripts: Vec<Script> = Vec::new();
        for c in label.chars() {
            if let Some(s) = script_of(c) {
                if !scripts.contains(&s) {
                    scripts.push(s);
                }
            }
        }
        let latin = scripts.contains(&Script::Latin);
        if latin && (scripts.contains(&Script::Cyrillic) || scripts.contains(&Script::Greek)) {
            return true;
        }
        if scripts.len() >= 3 {
            return true;
        }
        for s in scripts {
            if !seen.contains(&s) {
                seen.push(s);
            }
        }
    }
    false
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "https" => Some(443),
        "http" => Some(80),
        _ => None,
    }
}

const EXECUTABLE_EXTS: &[&str] = &[
    "exe",
    "msi",
    "bat",
    "cmd",
    "ps1",
    "sh",
    "com",
    "scr",
    "jar",
    "app",
    "dmg",
    "deb",
    // Shortcuts, script hosts and installer/config payloads
    // an OS opener executes or honours (proof 12).
    "lnk",
    "hta",
    "js",
    "jse",
    "vbs",
    "vbe",
    "wsf",
    "wsh",
    "url",
    "psm1",
    "psc1",
    "msc",
    "cpl",
    "inf",
    "reg",
    "desktop",
    // Installer packages, disk images and active-content
    // documents (proof 17): opening one installs, mounts,
    // or runs script in a local-file context.
    "msix",
    "appx",
    "msixbundle",
    "appxbundle",
    "rpm",
    "pkg",
    "iso",
    "img",
    "pif",
    "scf",
    "jnlp",
    "application",
    "chm",
    "html",
    "htm",
    "xhtml",
    "svg",
    // Executable bundles/scripts other openers run
    // (proof 20).
    "appimage",
    "command",
    "workflow",
    "scpt",
    "run",
    "bin",
    "elf",
];

/// Bounded percent-decoding: `%XX` hex pairs decode,
/// malformed `%` stays literal. Input is already capped
/// by MAX_URI_CHARS at parse time.
fn percent_decode_once(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            let hex = |b: u8| match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                _ => b - b'A' + 10,
            };
            out.push(hex(bytes[i + 1]) * 16 + hex(bytes[i + 2]));
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn token_like(query_or_frag: &str) -> bool {
    let lower = query_or_frag.to_ascii_lowercase();
    [
        "token=",
        "access_token=",
        "api_key=",
        "apikey=",
        "secret=",
        "password=",
        "passwd=",
        "auth=",
        "session=",
        "sig=",
        "signature=",
    ]
    .iter()
    .any(|k| lower.contains(k))
}

/// Host named by visible text, when the text itself looks like
/// a URL or bare host (`https://x.dev/...`, `www.x.dev`,
/// `x.dev/path`). None when the text is prose.
pub fn visible_text_host(text: &str) -> Option<String> {
    // Bound before trimming: a whitespace flood was scanned
    // whole by trim() first (proof 20).
    let bounded: String = text.chars().take(MAX_VISIBLE_CHARS + 64).collect();
    let t: String = bounded.trim().chars().take(MAX_VISIBLE_CHARS).collect();
    if t.is_empty() || t.contains(char::is_whitespace) || has_smuggled(&t) {
        return None;
    }
    if let Some(parsed) = parse_uri(&t) {
        if !parsed.host.is_empty() {
            return Some(parsed.host);
        }
    }
    // Bare host form: labels of [a-z0-9-] with at least one dot,
    // optionally followed by /path. A scheme prefix is
    // stripped first (proof24): https://bank.example./…
    // fails parse_uri on the trailing dot, and splitting
    // the raw text at '/' yielded "https:" — no host named,
    // mismatch check skipped.
    let authority = match t.split_once("://") {
        Some((scheme, rest))
            if !scheme.is_empty()
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) =>
        {
            rest
        }
        _ => t.as_str(),
    };
    let host_part = authority.split('/').next().unwrap_or("");
    let host_part = host_part.split('?').next().unwrap_or("");
    let host = host_part
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(host_part);
    let host = host.split(':').next().unwrap_or("");
    // Trailing dots are the same host (`bank.example.`):
    // refusing to name it hid the mismatch (proof round 6;
    // a double dot hid it again, proof 18). Raw Unicode
    // labels name a host too: ASCII-only bare-host matching
    // let a Cyrillic lookalike visible host pass unnamed.
    let host = host.trim_end_matches('.');
    if host.contains('.')
        && host
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '.'))
        && host
            .split('.')
            .all(|label| !label.is_empty() && !label.starts_with('-') && !label.ends_with('-'))
    {
        return Some(host.to_lowercase());
    }
    None
}

/// Plan opening `uri` whose visible text is `visible` (pass ""
/// when unknown / same as the URI).
pub fn plan_link_open(uri: &str, visible: &str) -> LinkPlan {
    let mut risks: Vec<Risk> = Vec::new();
    let push = |r: Risk, risks: &mut Vec<Risk>| {
        if !risks.contains(&r) {
            risks.push(r);
        }
    };
    if uri.chars().take(MAX_URI_CHARS + 1).count() > MAX_URI_CHARS {
        push(Risk::Malformed, &mut risks);
        return LinkPlan {
            verdict: Verdict::Refuse,
            risks,
            parsed: None,
            display_host: String::new(),
        };
    }
    if has_smuggled(uri) {
        push(Risk::SmuggledCharacters, &mut risks);
    }
    let parsed = parse_uri(uri);
    let Some(parsed) = parsed else {
        push(Risk::Malformed, &mut risks);
        return LinkPlan {
            verdict: Verdict::Refuse,
            risks,
            parsed: None,
            display_host: String::new(),
        };
    };
    let scheme = parsed.scheme.as_str();
    if DANGEROUS_SCHEMES.contains(&scheme) {
        push(Risk::DangerousScheme, &mut risks);
    } else if !OPENABLE_SCHEMES.contains(&scheme) {
        push(Risk::SchemeNotAllowed, &mut risks);
    }
    if scheme == "http" {
        push(Risk::CleartextHttp, &mut risks);
    }
    if parsed.has_credentials {
        push(Risk::EmbeddedCredentials, &mut risks);
    }
    let host = parsed.host.clone();
    if !host.is_empty() {
        if is_ip_literal(&host) {
            push(Risk::IpLiteralHost, &mut risks);
        } else {
            if host.split('.').any(|l| l.starts_with("xn--")) {
                push(Risk::PunycodeHost, &mut risks);
            }
            if host.chars().any(|c| !c.is_ascii()) {
                push(Risk::RawUnicodeHost, &mut risks);
                if mixed_script(&host) {
                    push(Risk::MixedScriptHost, &mut risks);
                }
            }
            if !host.contains('.') && host != "localhost" {
                push(Risk::DotlessHost, &mut risks);
            }
        }
    }
    if let (Some(port), Some(default)) = (parsed.port, default_port(scheme)) {
        if port != default {
            push(Risk::NonDefaultPort, &mut risks);
        }
    }
    if scheme == "file" {
        // Normalise the spellings OS openers normalise:
        // backslashes are separators (`file:\\evil\share`
        // is a UNC path), %2e/%5c decode, Windows strips
        // trailing dots and treats `name.exe:stream` as the
        // .exe (proof round 6).
        // Percent-decode the path once, fully: decoding only
        // %2e/%5c/%20/%09 let `setup.e%78e` plan Open while
        // the opener decodes it to .exe (proof 17).
        // Double-encoded input decodes to a still-encoded
        // name, which is what the opener sees too.
        let normalised = percent_decode_once(&parsed.path.to_ascii_lowercase()).replace("\\", "/");
        let last_segment = normalised.rsplit('/').next().unwrap_or("");
        let last_segment = last_segment.trim_end_matches(['.', ' ', '\t']);
        let stem = last_segment.split(':').next().unwrap_or(last_segment);
        let ext = stem.rsplit('.').next().unwrap_or("");
        let unc_authority = uri.to_ascii_lowercase().starts_with("file://")
            && !host.is_empty()
            && host != "localhost";
        // Collapse the leading slash run first (proof25):
        // percent-decoding can create a third slash, and
        // stripping exactly "//" left an empty host.
        let unc_path = {
            let slashes = normalised.len() - normalised.trim_start_matches('/').len();
            slashes >= 2 && {
                let net_host = normalised[slashes..].split('/').next().unwrap_or("");
                !net_host.is_empty() && net_host != "localhost"
            }
        };
        // A decoded NUL truncates the path for C-string
        // openers: `setup.exe%00.txt` opens the .exe
        // (proof 18).
        if EXECUTABLE_EXTS.contains(&ext) || unc_authority || unc_path || normalised.contains('\0')
        {
            push(Risk::FileExecutableOrNetwork, &mut risks);
        }
    }
    if scheme == "mailto" && parsed.has_query {
        push(Risk::MailtoWithHeaders, &mut risks);
    }
    // Token-like parameters anywhere after the first ? or #.
    if let Some(idx) = uri.find(['?', '#']) {
        // Percent-decoded once: `access_token%3d…` is the
        // same parameter to the receiving server (proof 18).
        if token_like(&percent_decode_once(&uri[idx..])) {
            push(Risk::TokenLikeParameter, &mut risks);
        }
    }
    // Visible-text mismatch: the OSC 8 lie.
    // Bound before trimming (proof21): visible.trim() scanned
    // a whitespace flood whole, and an over-long whitespace
    // visible text read as "no lie" although whatever it
    // hides past the examined bound is unverifiable.
    let bounded_visible: String = visible.chars().take(MAX_VISIBLE_CHARS + 64).collect();
    let visible_trimmed = bounded_visible.trim();
    if visible_trimmed.is_empty() && visible.len() > bounded_visible.len() {
        push(Risk::VisibleTextHostMismatch, &mut risks);
    }
    if !visible_trimmed.is_empty() {
        // Userinfo in the visible URL (bank.example@evil)
        // reduces to the real host and hid the lie, and
        // smuggled characters in a host-shaped label made
        // extraction return None (proof 20). Both are
        // mismatch signals in themselves. proof21: bare-form
        // userinfo (bank.example@evil.example, no scheme)
        // hid the same lie.
        let visible_authority = visible_trimmed
            .split_once("://")
            .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or(""));
        let bare_userinfo = !visible_trimmed.contains("://")
            && visible_trimmed
                .split(['/', '?', '#'])
                .next()
                .is_some_and(|authority| {
                    authority
                        .rsplit_once('@')
                        .is_some_and(|(user, _)| user.contains('.'))
                });
        if visible_authority.is_some_and(|a| a.contains('@')) || bare_userinfo && scheme != "mailto"
        {
            push(Risk::VisibleTextHostMismatch, &mut risks);
        } else if has_smuggled(visible_trimmed) {
            let stripped: String = visible_trimmed
                .chars()
                .filter(|c| {
                    !c.is_control() && !c.is_whitespace() && !crate::proof2::is_hidden_format(*c)
                })
                .collect();
            if visible_text_host(&stripped).is_some() {
                push(Risk::VisibleTextHostMismatch, &mut risks);
            }
        }
        // The host the visible text claims must be the host
        // the target reaches (proof21: file/mailto targets
        // have an empty parsed host, so the check was skipped
        // entirely; mailto compares against the address
        // domain, file against localhost/empty).
        let target_host = if scheme == "mailto" {
            parsed
                .path
                .rsplit_once('@')
                .map(|(_, domain)| domain.to_lowercase())
                .unwrap_or_default()
        } else {
            host.clone()
        };
        if let Some(vhost) = visible_text_host(visible) {
            let strip = |h: &str| h.strip_prefix("www.").unwrap_or(h).to_string();
            if strip(&vhost) != strip(&target_host) {
                push(Risk::VisibleTextHostMismatch, &mut risks);
            }
        }
        // A visible e-mail address naming a different mailbox
        // than a mailto target is the same lie in address form.
        if scheme == "mailto"
            && visible_trimmed.contains('@')
            && !visible_trimmed.contains(char::is_whitespace)
            && !visible_trimmed.eq_ignore_ascii_case(&parsed.path)
        {
            push(Risk::VisibleTextHostMismatch, &mut risks);
        }
    }
    // The display host is shown in a confirmation dialog:
    // never hand back smuggled characters in it, even on a
    // refusal (the dialog may still name what was refused).
    let display_host: String = host
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace() && !crate::proof2::is_hidden_format(*c))
        .collect();
    risks.sort();
    risks.dedup();
    let verdict = if risks.iter().any(|r| r.is_refusing()) {
        Verdict::Refuse
    } else if risks.is_empty() {
        Verdict::Open
    } else {
        Verdict::ConfirmFirst
    };
    LinkPlan {
        verdict,
        risks,
        display_host,
        parsed: Some(parsed),
    }
}

/// Content-free summary: verdict + risk codes, never the URI.
pub fn summary(plan: &LinkPlan) -> String {
    if plan.risks.len() > 4096 {
        return "link policy: verdict=refuse, 1 risk(s) [excessive-forged-risks]".to_string();
    }
    let codes: Vec<&str> = plan.deduped_risks().iter().map(|r| r.code()).collect();
    format!(
        "link policy: verdict={}, {} risk(s) [{}]",
        plan.effective_verdict().name(),
        codes.len(),
        codes.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_https_opens() {
        let plan = plan_link_open("https://example.com/docs", "example.com");
        assert_eq!(plan.verdict, Verdict::Open);
        assert!(plan.risks.is_empty());
        assert_eq!(plan.display_host, "example.com");
        // www equivalence is fine.
        let plan = plan_link_open("https://www.example.com/", "example.com");
        assert_eq!(plan.verdict, Verdict::Open);
    }

    #[test]
    fn visible_text_lie_confirms() {
        let plan = plan_link_open("https://evil.example/login", "https://bank.example/login");
        assert_eq!(plan.verdict, Verdict::ConfirmFirst);
        assert!(plan.risks.contains(&Risk::VisibleTextHostMismatch));
        assert_eq!(plan.display_host, "evil.example");
        assert!(!plan.confirm_reasons().is_empty());
    }

    #[test]
    fn dangerous_and_unknown_schemes_refuse() {
        for uri in [
            "javascript:alert(1)",
            "data:text/html;base64,PHNjcmlwdD4=",
            "vbscript:msgbox",
            "ms-msdt:/id PCWDiagnostic",
            "customapp://open",
            "ssh://host.example/",
        ] {
            let plan = plan_link_open(uri, "");
            assert_eq!(plan.verdict, Verdict::Refuse, "{uri}");
        }
        let plan = plan_link_open("javascript:alert(1)", "");
        assert!(plan.risks.contains(&Risk::DangerousScheme));
    }

    #[test]
    fn credentials_and_smuggling() {
        let plan = plan_link_open("https://bank.example@evil.example/", "");
        assert_eq!(plan.verdict, Verdict::ConfirmFirst);
        assert!(plan.risks.contains(&Risk::EmbeddedCredentials));
        assert_eq!(plan.display_host, "evil.example");
        // Tab/newline smuggling browsers strip: refuse.
        let plan = plan_link_open("https://exa\tmple.com/", "");
        assert_eq!(plan.verdict, Verdict::Refuse);
        assert!(plan.risks.contains(&Risk::SmuggledCharacters));
        let plan = plan_link_open("https://example.com/\u{202e}moc", "");
        assert_eq!(plan.verdict, Verdict::Refuse);
    }

    #[test]
    fn host_signals() {
        let plan = plan_link_open("http://192.168.1.1:8080/admin", "");
        assert!(plan.risks.contains(&Risk::CleartextHttp));
        assert!(plan.risks.contains(&Risk::IpLiteralHost));
        assert!(plan.risks.contains(&Risk::NonDefaultPort));
        let plan = plan_link_open("https://[2001:db8::1]/x", "");
        assert!(plan.risks.contains(&Risk::IpLiteralHost));
        let plan = plan_link_open("https://xn--nxasmq6b.example/", "");
        assert!(plan.risks.contains(&Risk::PunycodeHost));
        // Latin + Cyrillic а in one label.
        let plan = plan_link_open("https://ex\u{0430}mple.com/", "");
        assert!(plan.risks.contains(&Risk::MixedScriptHost));
        assert!(plan.risks.contains(&Risk::RawUnicodeHost));
        let plan = plan_link_open("https://intranet/wiki", "");
        assert!(plan.risks.contains(&Risk::DotlessHost));
        let plan = plan_link_open("https://localhost:3000/", "");
        assert!(plan.risks.contains(&Risk::NonDefaultPort));
        assert!(!plan.risks.contains(&Risk::DotlessHost));
    }

    #[test]
    fn file_and_mailto() {
        let plan = plan_link_open("file:///home/user/notes.txt", "");
        assert_eq!(plan.verdict, Verdict::Open);
        let plan = plan_link_open("file:///tmp/setup.exe", "");
        assert_eq!(plan.verdict, Verdict::ConfirmFirst);
        assert!(plan.risks.contains(&Risk::FileExecutableOrNetwork));
        let plan = plan_link_open("file://server/share/doc.txt", "");
        assert!(plan.risks.contains(&Risk::FileExecutableOrNetwork));
        let plan = plan_link_open("mailto:a@example.com", "");
        assert_eq!(plan.verdict, Verdict::Open);
        let plan = plan_link_open("mailto:a@example.com?subject=hi&body=x", "");
        assert!(plan.risks.contains(&Risk::MailtoWithHeaders));
    }

    #[test]
    fn token_parameters_flagged_not_echoed() {
        let plan = plan_link_open("https://example.com/reset?token=supersecretvalue", "");
        assert!(plan.risks.contains(&Risk::TokenLikeParameter));
        assert!(!summary(&plan).contains("supersecretvalue"));
        assert!(!summary(&plan).contains("example.com"));
    }

    #[test]
    fn malformed_and_hostile() {
        for uri in ["", "://nope", "https://", "1https://x.dev", "no-colon"] {
            assert_eq!(plan_link_open(uri, "").verdict, Verdict::Refuse, "{uri:?}");
        }
        let long = format!("https://example.com/{}", "a".repeat(MAX_URI_CHARS));
        assert_eq!(plan_link_open(&long, "").verdict, Verdict::Refuse);
        // Prose visible text is not a host claim.
        let plan = plan_link_open("https://example.com/", "click here now");
        assert_eq!(plan.verdict, Verdict::Open);
        assert_eq!(
            visible_text_host("www.example.com/path").as_deref(),
            Some("www.example.com")
        );
        assert_eq!(visible_text_host("hello world"), None);
    }
}
