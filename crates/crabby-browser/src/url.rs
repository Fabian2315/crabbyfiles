//! Address-bar parsing and URL normalization.
//!
//! Pure string logic. Unicode hostnames are lowercased and kept
//! as Unicode, and existing ASCII A-labels are accepted as typed.
//! IDNA conversion remains an engine gap. Address-bar rules:
//!
//! * `crabby://history` and friends are internal pages.
//! * Bare domains and non-loopback IPv4 default to HTTPS.
//!   Loopback names and addresses, and bare IPv6 literals, default to HTTP.
//! * Unqualified words and phrases without explicit address syntax are searches.
//! * `javascript:` typed into the bar is refused, not run.
//! * `data:text/html,...` / `data:text/plain,...` typed by the user
//!   are allowed (the engine renders them); page links to `data:`
//!   are refused by the shell, and other data types are refused.
//! * Absolute local paths (`/home/user/page.html`) become file://.

/// Pages the browser shell itself renders. These are real UI, not
/// web content; there is no web engine behind external URLs yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InternalPage {
    Start,
    History,
    Bookmarks,
    ReadingList,
    Downloads,
    Settings,
    Permissions,
    About,
}

impl InternalPage {
    pub fn url(self) -> &'static str {
        match self {
            InternalPage::Start => "crabby://start",
            InternalPage::History => "crabby://history",
            InternalPage::Bookmarks => "crabby://bookmarks",
            InternalPage::ReadingList => "crabby://reading-list",
            InternalPage::Downloads => "crabby://downloads",
            InternalPage::Settings => "crabby://settings",
            InternalPage::Permissions => "crabby://permissions",
            InternalPage::About => "crabby://about",
        }
    }
    pub fn title(self) -> &'static str {
        match self {
            InternalPage::Start => "New Tab",
            InternalPage::History => "History",
            InternalPage::Bookmarks => "Bookmarks",
            InternalPage::ReadingList => "Reading List",
            InternalPage::Downloads => "Downloads",
            InternalPage::Settings => "Settings",
            InternalPage::Permissions => "Site Permissions",
            InternalPage::About => "About Crabby Browser",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "start" | "newtab" | "home" | "" => InternalPage::Start,
            "history" => InternalPage::History,
            "bookmarks" => InternalPage::Bookmarks,
            "reading-list" | "reading" => InternalPage::ReadingList,
            "downloads" => InternalPage::Downloads,
            "settings" | "privacy" => InternalPage::Settings,
            "permissions" | "site-permissions" => InternalPage::Permissions,
            "about" => InternalPage::About,
            _ => return None,
        })
    }
    pub fn all() -> [InternalPage; 8] {
        [
            InternalPage::Start,
            InternalPage::History,
            InternalPage::Bookmarks,
            InternalPage::ReadingList,
            InternalPage::Downloads,
            InternalPage::Settings,
            InternalPage::Permissions,
            InternalPage::About,
        ]
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub path: String,
    pub query: Option<String>,
    pub fragment: Option<String>,
}

impl ParsedUrl {
    pub fn is_secure(&self) -> bool {
        self.scheme == "https"
    }
    pub fn is_local(&self) -> bool {
        is_local_host(&self.host)
    }
    /// `https://example.com` (default ports already stripped).
    /// IPv6 hosts are bracketed (`https://[::1]:8080`); without
    /// brackets the result is not a URL at all and re-parsing it
    /// would split the address at the wrong colon.
    pub fn origin(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match self.port {
            Some(p) => format!("{}://{}:{}", self.scheme, host, p),
            None => format!("{}://{}", self.scheme, host),
        }
    }
    pub fn display(&self) -> String {
        let mut s = self.origin();
        s.push_str(&self.path);
        if let Some(q) = &self.query {
            s.push('?');
            s.push_str(q);
        }
        if let Some(f) = &self.fragment {
            s.push('#');
            s.push_str(f);
        }
        s
    }
    /// Short label for tabs/tiles: host without a leading `www.`.
    pub fn host_label(&self) -> &str {
        self.host.strip_prefix("www.").unwrap_or(&self.host)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    Internal(InternalPage),
    Web(ParsedUrl),
    /// User-typed `data:text/html|text/plain,...` URL.
    Data {
        url: String,
    },
    Search {
        query: String,
        url: ParsedUrl,
    },
    Invalid {
        input: String,
        reason: String,
    },
}

impl Address {
    /// The URL string a tab should record for this address.
    pub fn url_string(&self) -> Option<String> {
        match self {
            Address::Internal(p) => Some(p.url().to_string()),
            Address::Web(u) => Some(u.display()),
            Address::Data { url } => Some(url.clone()),
            Address::Search { url, .. } => Some(url.display()),
            Address::Invalid { .. } => None,
        }
    }
    pub fn suggested_title(&self) -> String {
        match self {
            Address::Internal(p) => p.title().to_string(),
            Address::Web(u) => u.host_label().to_string(),
            Address::Data { .. } => "Data page".to_string(),
            Address::Search { query, .. } => format!("{query} - Search"),
            Address::Invalid { input, .. } => input.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SearchEngine {
    DuckDuckGo,
    Google,
    Bing,
}

impl SearchEngine {
    pub fn label(self) -> &'static str {
        match self {
            SearchEngine::DuckDuckGo => "DuckDuckGo",
            SearchEngine::Google => "Google",
            SearchEngine::Bing => "Bing",
        }
    }
    pub fn template(self) -> &'static str {
        match self {
            SearchEngine::DuckDuckGo => "https://duckduckgo.com/?q={query}",
            SearchEngine::Google => "https://www.google.com/search?q={query}",
            SearchEngine::Bing => "https://www.bing.com/search?q={query}",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name.to_ascii_lowercase().as_str() {
            "duckduckgo" | "ddg" => SearchEngine::DuckDuckGo,
            "google" => SearchEngine::Google,
            "bing" => SearchEngine::Bing,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            SearchEngine::DuckDuckGo => "duckduckgo",
            SearchEngine::Google => "google",
            SearchEngine::Bing => "bing",
        }
    }
    pub fn all() -> [SearchEngine; 3] {
        [
            SearchEngine::DuckDuckGo,
            SearchEngine::Google,
            SearchEngine::Bing,
        ]
    }
    pub fn search_url(self, query: &str) -> ParsedUrl {
        let raw = self.template().replace("{query}", &percent_encode(query));
        parse_absolute(&raw).expect("built-in search template parses")
    }
}

pub fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Decode one host spelling the WHATWG way: percent-decode
/// once (UTF-8), then map ideographic dots (U+3002, U+FF0E,
/// U+FF61) to `.`. `None` on a malformed escape, non-UTF-8,
/// or a decoded character that would conjure authority
/// structure (`/`, `@`, `:`, brackets, space, controls) --
/// decoding must never change which host the authority
/// named. A second layer of encoding stays encoded and is
/// refused later by `host_is_valid`. Bracketed IPv6 hosts
/// never pass through here (a `%` there is a zone id).
fn decode_host_spelling(host: &str) -> Option<String> {
    let bytes = host.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = host.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(out).ok()?;
    if decoded.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                ' ' | '#' | '/' | ':' | '<' | '>' | '?' | '@' | '[' | '\\' | ']' | '^' | '|'
            )
    }) {
        return None;
    }
    Some(
        decoded
            .chars()
            .map(|c| match c {
                '\u{3002}' | '\u{ff0e}' | '\u{ff61}' => '.',
                c => c,
            })
            .collect(),
    )
}

/// Loopback in every spelling a user can type: `localhost`
/// and subdomains, the whole 127.0.0.0/8 block, `0.0.0.0`,
/// IPv6 `::1` expanded or compressed, and the IPv4-mapped
/// forms (`::ffff:127.0.0.1`, `::ffff:7f00:1`). Used for the http (not
/// https) bare-host default and the HTTPS-only exemption, so
/// it must not miss a loopback spelling (that would upgrade a
/// local dev server to https and break it) nor claim a public
/// host is local (that would exempt it from HTTPS-only).
pub fn is_local_host(host: &str) -> bool {
    let host = host.trim();
    // IPv6 literals (bracketed or bare) keep their colons;
    // every other spelling is percent/ideographic-decoded
    // first so `%6cocalhost` and `127%2e0.0.1` classify the
    // same as the host they name.
    let decoded;
    let host = if host.contains(':') {
        host.trim_end_matches('.')
    } else {
        decoded = match decode_host_spelling(host) {
            Some(d) => d.to_ascii_lowercase(),
            None => return false,
        };
        decoded.trim_end_matches('.')
    };
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
            // std does not call ::ffff:127.0.0.1 loopback,
            // but it connects to loopback all the same.
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
            }
        };
    }
    // inet_aton spellings (127.1, 2130706433, 0x7f000001) are
    // resolved by some resolvers; treat loopback forms as local.
    if let Some(v4) = parse_aton_ipv4(host) {
        return v4.is_loopback() || v4.is_unspecified();
    }
    false
}

/// inet_aton-style IPv4 (`127.1`, `0x7f000001`, `0177.0.0.1`).
/// Shared shape with the engine SSRF guard; kept here so URL
/// classification and the guard agree on hostile spellings.
pub(crate) fn parse_aton_ipv4(host: &str) -> Option<std::net::Ipv4Addr> {
    let parse_part = |part: &str| -> Option<u32> {
        if part.is_empty() {
            return None;
        }
        let (digits, radix) =
            if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
                (hex, 16)
            } else if part.len() > 1 && part.starts_with('0') {
                (part, 8)
            } else {
                (part, 10)
            };
        if digits.is_empty() {
            return None;
        }
        u32::from_str_radix(digits, radix).ok()
    };
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() > 4 || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    if !parts.iter().all(|p| {
        p.bytes().all(|b| b.is_ascii_alphanumeric())
            && p.bytes().next().is_some_and(|b| b.is_ascii_digit())
    }) {
        return None;
    }
    let values: Vec<u32> = parts.iter().map(|p| parse_part(p)).collect::<Option<_>>()?;
    let last_bits = 8 * (4 - values.len() as u32 + 1);
    if values[..values.len() - 1].iter().any(|v| *v > 255)
        || (last_bits < 32 && *values.last().unwrap() >= (1u64 << last_bits) as u32)
    {
        return None;
    }
    let mut addr: u32 = 0;
    for (i, v) in values.iter().enumerate() {
        if i + 1 == values.len() {
            addr |= v;
        } else {
            addr |= v << (24 - 8 * i as u32);
        }
    }
    Some(std::net::Ipv4Addr::from(addr))
}

/// WHATWG URL preprocessing: strip leading/trailing C0 controls
/// and spaces, and remove every ASCII tab/LF/CR anywhere. This
/// is what stops `java\tscript:` or a leading control byte from
/// slipping past scheme checks while a downstream consumer that
/// does strip them sees the dangerous scheme.
pub fn preprocess_url_input(input: &str) -> String {
    let trimmed = input.trim_matches(|c: char| (c as u32) <= 0x20);
    trimmed
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect()
}

/// Host validity for an absolute URL authority: no empty or
/// over-long labels, no leading/trailing hyphen label, no
/// percent/underscore/control/space bytes that resolvers and
/// origin comparisons would interpret differently. Non-ASCII
/// (IDNA-pending) labels stay allowed as typed, labeled gap.
/// IPv6 literals (containing `:`) must parse as an address.
fn host_is_valid(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.contains(':') {
        return host.parse::<std::net::Ipv6Addr>().is_ok();
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    // Numeric-only hosts must be a real IPv4/atons form, never a
    // partial like 999.1.1.1 that some resolvers reinterpret.
    let numericish = host.split('.').all(|l| {
        !l.is_empty()
            && l.bytes().all(|b| b.is_ascii_alphanumeric())
            && l.bytes().next().is_some_and(|b| b.is_ascii_digit())
    });
    if numericish && parse_aton_ipv4(host).is_none() {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_alphanumeric() || c == '-')
    })
}

/// Canonical stored form of an IP-literal host, so every
/// spelling of one address is one origin: inet_aton forms
/// (`127.1`, `0x7f000001`, `0177.0.0.1`) become dotted
/// decimal and IPv6 forms (`0:0:0:0:0:0:0:1`,
/// `::ffff:7f00:1`) become the std compressed form
/// (`::1`, `::ffff:127.0.0.1`). Non-IP hosts pass through
/// unchanged; out-of-range numeric hosts also pass through
/// so `host_is_valid` refuses them rather than wrapping.
fn canonicalize_ip_host(host: &str) -> String {
    if host.contains(':') {
        if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
            return v6.to_string();
        }
        return host.to_string();
    }
    match parse_aton_ipv4(host) {
        Some(v4) => v4.to_string(),
        None => host.to_string(),
    }
}

/// Recognize dotted decimal IPv4 intent before validating octet values.
fn looks_like_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Does this bare token look like a host (optionally `host:port`,
/// optionally followed by `/path`, `?query` or `#frag`)?
fn looks_like_host(token: &str) -> bool {
    let authority = token.split(['/', '?', '#']).next().unwrap_or("");
    // Userinfo requires an explicit URL. For a bare host, the parser
    // decides whether a port suffix is empty, valid, or malformed.
    if authority.contains('@') {
        return false;
    }
    // A standalone IPv6 literal has already been handled. If the
    // authority still contains a recognizable IPv6 host, it needs
    // URL validation rather than falling through to search.
    if authority.rsplit_once(':').is_some_and(|(host, _)| {
        authority.parse::<std::net::Ipv6Addr>().is_ok()
            || host.parse::<std::net::Ipv6Addr>().is_ok()
    }) {
        return true;
    }
    let host = authority.split(':').next().unwrap_or("");
    let host = host.trim_end_matches('.');
    if is_local_host(host) || looks_like_ipv4(host) {
        return true;
    }
    // A dotted name has an alphabetic suffix or an ASCII IDNA A-label.
    let mut labels = host.split('.');
    let Some(first) = labels.next() else {
        return false;
    };
    let rest: Vec<&str> = labels.collect();
    if rest.is_empty() || first.is_empty() {
        return false;
    }
    let label_ok = |l: &str| {
        !l.is_empty()
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars().all(|c| c.is_alphanumeric() || c == '-')
    };
    label_ok(first)
        && rest.iter().all(|l| label_ok(l))
        && rest.last().is_some_and(|tld| {
            (tld.len() >= 2 && tld.chars().all(|c| c.is_alphabetic()))
                || (tld.is_ascii() && tld.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("xn--")))
        })
}

/// Percent-encode bytes that must never survive verbatim in a
/// stored/displayed URL component: C0 controls, space, DEL,
/// bidi/format characters (address-bar spoofing) and the
/// HTML-unsafe delimiters. Everything else (including existing
/// percent-escapes and non-ASCII text) is kept as typed.
fn encode_url_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if (c as u32) <= 0x20
            || c == '\u{7f}'
            || matches!(
                c,
                '"' | '<'
                    | '>'
                    | '`'
                    | '\u{ad}'
                    | '\u{61c}'
                    | '\u{180e}'
                    | '\u{200b}'
                    | '\u{200e}'
                    | '\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{feff}'
            )
        {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{b:02X}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// A canonical origin port: decimal digits only, no sign, no
/// leading zeros (`0443`/`+443` are spellings other parsers
/// disagree on, so they are refused rather than repaired).
fn parse_port(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse::<u16>().ok()
}

/// Resolve `.` / `..` segments and guarantee a leading `/`.
fn normalize_path(path: &str) -> String {
    let mut segs: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        // Percent-encoded dot segments (%2e, .%2e, %2e., %2e%2e)
        // are dot segments too (WHATWG); leaving them in lets a
        // link escape the directory it appears to stay under
        // when the server decodes them.
        let decoded = seg.to_ascii_lowercase().replace("%2e", ".");
        match decoded.as_str() {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            _ => segs.push(seg),
        }
    }
    let mut out = String::from("/");
    out.push_str(&segs.join("/"));
    let lower_path = path.to_ascii_lowercase();
    if (path.ends_with('/')
        || lower_path.ends_with("/.")
        || lower_path.ends_with("/..")
        || lower_path.ends_with("/%2e")
        || lower_path.ends_with("/%2e%2e")
        || lower_path.ends_with("/.%2e")
        || lower_path.ends_with("/%2e."))
        && !out.ends_with('/')
    {
        out.push('/');
    }
    encode_url_component(&out)
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "ftp" => Some(21),
        _ => None,
    }
}

/// Parse an absolute `scheme://authority/path?query#frag` URL.
/// Returns None for anything malformed or with an empty host
/// (except `file://`, whose host may be empty).
pub fn parse_absolute(raw: &str) -> Option<ParsedUrl> {
    let cleaned = preprocess_url_input(raw);
    let raw = cleaned.as_str();
    // Special schemes treat backslash as slash (WHATWG): a
    // `https://example.com\@evil.example/` or
    // `https:\\evil.example` must not parse with a host that
    // differs from what a server/resolver sees. The special
    // schemes are ftp/file/http/https/ws/wss; non-special
    // schemes keep backslash as an ordinary character.
    let normalized;
    let raw = {
        let lower = raw.to_ascii_lowercase();
        if lower.starts_with("http:")
            || lower.starts_with("https:")
            || lower.starts_with("file:")
            || lower.starts_with("ws:")
            || lower.starts_with("wss:")
            || lower.starts_with("ftp:")
        {
            normalized = raw.replace('\\', "/");
            &normalized
        } else {
            raw
        }
    };
    let (scheme, rest) = raw.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme.is_empty()
        || !scheme
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    {
        return None;
    }
    let (before_frag, fragment) = match rest.split_once('#') {
        Some((a, f)) => (a, Some(encode_url_component(f))),
        None => (rest, None),
    };
    let (before_query, query) = match before_frag.split_once('?') {
        Some((a, q)) => (a, Some(encode_url_component(q))),
        None => (before_frag, None),
    };
    // Windows file URLs: file://C:\path, file://C:/path and
    // file:///C:/path all mean the local drive path. Normalize
    // backslashes first so authority/path splitting works.
    let file_rest;
    let before_query = if scheme == "file" {
        file_rest = before_query.replace('\\', "/");
        &file_rest
    } else {
        before_query
    };
    let (authority, path) = match before_query.find('/') {
        Some(i) => (&before_query[..i], &before_query[i..]),
        None => (before_query, "/"),
    };
    if scheme == "file" {
        let drive = authority.len() == 2
            && authority.as_bytes()[0].is_ascii_alphabetic()
            && authority.as_bytes()[1] == b':';
        let (host, path) = if drive {
            (String::new(), format!("/{authority}{path}"))
        } else {
            (
                canonicalize_ip_host(
                    decode_host_spelling(authority)?
                        .to_lowercase()
                        .trim_end_matches('.'),
                ),
                path.to_string(),
            )
        };
        if !host.is_empty() && host != "localhost" && !host_is_valid(&host) {
            return None;
        }
        return Some(ParsedUrl {
            scheme,
            host,
            port: None,
            path: normalize_path(&path),
            query: query.filter(|q| !q.is_empty()),
            fragment: fragment.filter(|f| !f.is_empty()),
        });
    }
    // Strip any userinfo; we never store credentials in history.
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        // IPv6 literal [::1]:8080
        let (h, tail) = stripped.split_once(']')?;
        h.parse::<std::net::Ipv6Addr>().ok()?;
        let p = match tail.strip_prefix(':') {
            Some("") => None,
            Some(p) => Some(parse_port(p)?),
            None if tail.is_empty() => None,
            None => return None,
        };
        (h.to_ascii_lowercase(), p)
    } else {
        let (h, p) = authority.rsplit_once(':').unwrap_or((authority, ""));
        if h.contains(':') {
            return None;
        }
        let port = if p.is_empty() {
            None
        } else {
            Some(parse_port(p)?)
        };
        (h.to_string(), port)
    };
    // Bracketed IPv6 is already canonicalized below; other
    // hosts percent/ideographic-decode first so every
    // spelling of one host stores as that host.
    let host = if host.contains(':') {
        host
    } else {
        decode_host_spelling(&host)?
    };
    let host = canonicalize_ip_host(host.trim_end_matches('.').to_lowercase().as_str());
    if host.is_empty() && scheme != "file" {
        return None;
    }
    if !host_is_valid(&host) {
        return None;
    }
    // Port 0 is never a connectable origin port.
    if port == Some(0) {
        return None;
    }
    let port = port.filter(|p| Some(*p) != default_port(&scheme));
    Some(ParsedUrl {
        scheme,
        host,
        port,
        path: normalize_path(path),
        query: query.filter(|q| !q.is_empty()),
        fragment: fragment.filter(|f| !f.is_empty()),
    })
}

/// The one entry point the address bar uses.
pub fn parse_address(input: &str, engine: SearchEngine) -> Address {
    let cleaned = preprocess_url_input(input);
    let input = cleaned.as_str();
    if input.is_empty() {
        return Address::Internal(InternalPage::Start);
    }
    let lower = input.to_ascii_lowercase();
    if lower == "about:blank" || lower == "about:home" {
        return Address::Internal(InternalPage::Start);
    }
    if let Some(rest) = lower.strip_prefix("crabby://") {
        let name = rest.split(['/', '?', '#']).next().unwrap_or("");
        return match InternalPage::from_name(name) {
            Some(page) => Address::Internal(page),
            None => Address::Invalid {
                input: input.to_string(),
                reason: format!("Unknown internal page: crabby://{name}"),
            },
        };
    }
    if let Some(rest) = lower.strip_prefix("about:") {
        return match InternalPage::from_name(rest) {
            Some(page) => Address::Internal(page),
            None => Address::Invalid {
                input: input.to_string(),
                reason: format!("Unknown internal page: about:{rest}"),
            },
        };
    }
    // Refuse script URLs typed or pasted into the bar.
    for bad in ["javascript:", "vbscript:"] {
        if lower.starts_with(bad) {
            return Address::Invalid {
                input: input.to_string(),
                reason: "Script URLs cannot be opened from the address bar".into(),
            };
        }
    }
    if lower.starts_with("data:") {
        // No comma = no body: not a renderable data page.
        // Whitespace in the metadata is likewise refused
        // rather than trimmed into a mime it did not declare.
        let Some(comma) = lower.find(',') else {
            return Address::Invalid {
                input: input.to_string(),
                reason: "data: URL has no body (missing ',')".into(),
            };
        };
        let meta = &lower[5..comma];
        if meta.chars().any(char::is_whitespace) {
            return Address::Invalid {
                input: input.to_string(),
                reason: "data: URL metadata must not contain whitespace".into(),
            };
        }
        let mime = meta.split(';').next().unwrap_or("");
        return if matches!(
            mime,
            "" | "text/html" | "text/plain" | "application/xhtml+xml"
        ) {
            Address::Data {
                url: input.to_string(),
            }
        } else {
            Address::Invalid {
                input: input.to_string(),
                reason: format!("data:{mime} cannot be rendered; only text/html and text/plain"),
            }
        };
    }
    // Windows drive path typed bare (C:\\Users\\page.html).
    let bytes = input.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        let encoded = input.replace('\\', "/").replace(' ', "%20");
        if let Some(url) = parse_absolute(&format!("file:///{encoded}")) {
            return Address::Web(url);
        }
    }
    let invalid_url = || Address::Invalid {
        input: input.to_string(),
        reason: "That does not look like a valid URL".into(),
    };
    // An unbracketed IPv6 address must be a complete literal.
    // A port or path needs an explicitly bracketed host.
    let bracketed = input
        .parse::<std::net::Ipv6Addr>()
        .ok()
        .map(|_| format!("[{input}]"));
    let ipv6_input = bracketed.as_deref().unwrap_or(input);
    if ipv6_input.starts_with('[') {
        return parse_absolute(&format!("http://{ipv6_input}"))
            .map(Address::Web)
            .unwrap_or_else(invalid_url);
    }
    // Absolute local path -> file:// (spaces percent-encoded).
    if input.starts_with('/') {
        let encoded = input.replace(' ', "%20");
        if let Some(url) = parse_absolute(&format!("file://{encoded}")) {
            return Address::Web(url);
        }
    }
    let has_explicit_authority = input.split_once("://").is_some_and(|(prefix, _)| {
        !prefix.contains(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#'))
    });
    if has_explicit_authority {
        return match parse_absolute(input) {
            Some(url) if matches!(url.scheme.as_str(), "http" | "https" | "file") => {
                Address::Web(url)
            }
            Some(url) => Address::Invalid {
                input: input.to_string(),
                reason: format!("Unsupported scheme: {}", url.scheme),
            },
            None => invalid_url(),
        };
    }
    let has_whitespace = input.contains(char::is_whitespace);
    let scheme = lower.split_once(':').map(|(scheme, _)| scheme);
    if !has_whitespace && matches!(scheme, Some("http" | "https" | "file")) {
        return invalid_url();
    }
    if !has_whitespace && looks_like_host(input) {
        let authority = input.split(['/', '?', '#']).next().unwrap_or("");
        let host_part = authority.split(':').next().unwrap_or("");
        let scheme = if is_local_host(host_part) {
            "http"
        } else {
            "https"
        };
        return parse_absolute(&format!("{scheme}://{input}"))
            .map(Address::Web)
            .unwrap_or_else(invalid_url);
    }
    Address::Search {
        query: input.to_string(),
        url: engine.search_url(input),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omnibox_address_classification() {
        let long_query = "rust browser ".repeat(512) + "engine";
        let long_host = format!("{}.example.com", "a".repeat(64));
        // Expectations follow the browser README and the WHATWG URL rules for
        // hosts, components and preprocessing. Crabby decides which inputs are
        // navigation candidates and which schemes and port spellings it accepts.
        let categories = [
            (
                "Bare domains",
                &[
                    (
                        "example.com",
                        "Web",
                        Some("https://example.com/"),
                        "A conventional dotted hostname gets the default HTTPS scheme.",
                    ),
                    (
                        "www.example.com",
                        "Web",
                        Some("https://www.example.com/"),
                        "A www label is part of the hostname.",
                    ),
                    (
                        "subdomain.example.org",
                        "Web",
                        Some("https://subdomain.example.org/"),
                        "Multiple DNS labels are valid.",
                    ),
                    (
                        "EXAMPLE.COM.",
                        "Web",
                        Some("https://example.com/"),
                        "A DNS root dot and ASCII uppercase normalize to the canonical host.",
                    ),
                    (
                        "foo.bar",
                        "Web",
                        Some("https://foo.bar/"),
                        "A plausible dotted token gets navigation without a suffix lookup.",
                    ),
                ] as &[_],
            ),
            (
                "Ports, paths, queries and fragments",
                &[
                    (
                        "example.com:8080",
                        "Web",
                        Some("https://example.com:8080/"),
                        "8080 is a non-default decimal origin port.",
                    ),
                    (
                        "example.com:443",
                        "Web",
                        Some("https://example.com/"),
                        "443 is the default HTTPS port and normalizes away.",
                    ),
                    (
                        "example.com:65535",
                        "Web",
                        Some("https://example.com:65535/"),
                        "The largest nonzero 16-bit port is valid.",
                    ),
                    (
                        "example.com:/a",
                        "Web",
                        Some("https://example.com/a"),
                        "An empty port means the default, as it does with an explicit scheme.",
                    ),
                    (
                        "example.com/path",
                        "Web",
                        Some("https://example.com/path"),
                        "The slash delimits the host and the path.",
                    ),
                    (
                        "example.com?q=test",
                        "Web",
                        Some("https://example.com/?q=test"),
                        "A query can follow an authority without a path.",
                    ),
                    (
                        "example.com/path#section",
                        "Web",
                        Some("https://example.com/path#section"),
                        "A fragment can follow a path directly.",
                    ),
                    (
                        "example.com#section",
                        "Web",
                        Some("https://example.com/#section"),
                        "A fragment can follow an authority without a path.",
                    ),
                    (
                        "example.com/?next=https://example.org/a",
                        "Web",
                        Some("https://example.com/?next=https://example.org/a"),
                        "A scheme marker within a query belongs to the query value.",
                    ),
                    (
                        "example.com/a@b",
                        "Web",
                        Some("https://example.com/a@b"),
                        "An at-sign in a path is ordinary path text.",
                    ),
                ],
            ),
            (
                "Localhost and IP literals",
                &[
                    (
                        "localhost",
                        "Web",
                        Some("http://localhost/"),
                        "The special-use loopback name gets the local HTTP default.",
                    ),
                    (
                        "localhost:8080",
                        "Web",
                        Some("http://localhost:8080/"),
                        "A development port preserves the loopback HTTP default.",
                    ),
                    (
                        "dev.LOCALHOST",
                        "Web",
                        Some("http://dev.localhost/"),
                        "Names under localhost are covered by the same local policy.",
                    ),
                    (
                        "127.0.0.1",
                        "Web",
                        Some("http://127.0.0.1/"),
                        "An IPv4 loopback literal gets HTTP.",
                    ),
                    (
                        "127.1:8000",
                        "Web",
                        Some("http://127.0.0.1:8000/"),
                        "The loopback shorthand gets HTTP and canonicalizes.",
                    ),
                    (
                        "192.168.1.1:8000",
                        "Web",
                        Some("https://192.168.1.1:8000/"),
                        "Private IPv4 addresses still use Crabby's non-loopback HTTPS default.",
                    ),
                    (
                        "[::1]",
                        "Web",
                        Some("http://[::1]/"),
                        "Brackets delimit an IPv6 URL host.",
                    ),
                    (
                        "[::1]:8080",
                        "Web",
                        Some("http://[::1]:8080/"),
                        "The port is outside the IPv6 brackets.",
                    ),
                    (
                        "[2001:db8::1]:8443",
                        "Web",
                        Some("http://[2001:db8::1]:8443/"),
                        "Bracketed IPv6 retains Crabby's existing implicit HTTP scheme.",
                    ),
                    (
                        "https://[2001:db8::1]:8443/",
                        "Web",
                        Some("https://[2001:db8::1]:8443/"),
                        "An explicit HTTPS URL can use a bracketed IPv6 authority and port.",
                    ),
                    (
                        "::1",
                        "Web",
                        Some("http://[::1]/"),
                        "A standalone IPv6 literal can be bracketed for navigation.",
                    ),
                    (
                        "2001:db8::1:8080",
                        "Web",
                        Some("http://[2001:db8::1:8080]/"),
                        "Without brackets, all groups belong to the valid IPv6 literal.",
                    ),
                ],
            ),
            (
                "Explicit schemes",
                &[
                    (
                        "https://example.com",
                        "Web",
                        Some("https://example.com/"),
                        "The explicit HTTPS scheme is retained.",
                    ),
                    (
                        "HTTP://example.org",
                        "Web",
                        Some("http://example.org/"),
                        "Schemes are case-insensitive and explicit HTTP is retained.",
                    ),
                    (
                        "http://intranet",
                        "Web",
                        Some("http://intranet/"),
                        "An explicit HTTP scheme disambiguates a single-label host.",
                    ),
                    (
                        "about:blank",
                        "Internal",
                        Some("crabby://start"),
                        "Crabby maps this built-in page to its start page.",
                    ),
                    (
                        "crabby://history",
                        "Internal",
                        Some("crabby://history"),
                        "Crabby handles its history URL internally.",
                    ),
                    (
                        "about:unknown",
                        "Invalid",
                        None,
                        "Only known internal page aliases are supported.",
                    ),
                    (
                        "file:///tmp/example.txt",
                        "Web",
                        Some("file:///tmp/example.txt"),
                        "An explicit file URL may have an empty authority.",
                    ),
                    (
                        "/tmp/my file.txt",
                        "Web",
                        Some("file:///tmp/my%20file.txt"),
                        "An absolute local path is disambiguated by its initial slash.",
                    ),
                    (
                        "data:text/plain,hello",
                        "Data",
                        Some("data:text/plain,hello"),
                        "User-typed plain-text data pages are supported.",
                    ),
                    (
                        "ftp://example.com/",
                        "Invalid",
                        None,
                        "A well-formed FTP URL uses an unsupported navigation scheme.",
                    ),
                    (
                        "custom://example.com",
                        "Invalid",
                        None,
                        "An explicit unknown scheme is refused.",
                    ),
                    (
                        "data:text/plain",
                        "Invalid",
                        None,
                        "A data URL requires a comma before the payload.",
                    ),
                ],
            ),
            (
                "Search queries",
                &[
                    (
                        "weather",
                        "Search",
                        Some("weather"),
                        "An unqualified word is usually search intent.",
                    ),
                    (
                        "rust programming",
                        "Search",
                        Some("rust programming"),
                        "Space-separated words form a search query.",
                    ),
                    (
                        "best gaming laptops",
                        "Search",
                        Some("best gaming laptops"),
                        "A natural-language product query is search input.",
                    ),
                    (
                        "what is an IP address",
                        "Search",
                        Some("what is an IP address"),
                        "An IP-related question contains no address to navigate to.",
                    ),
                    (
                        "what is https://example.com",
                        "Search",
                        Some("what is https://example.com"),
                        "A URL mentioned after words does not make the entire input a URL.",
                    ),
                ],
            ),
            (
                "Whitespace",
                &[
                    (
                        "  example.com",
                        "Web",
                        Some("https://example.com/"),
                        "Leading ASCII spaces are trimmed.",
                    ),
                    (
                        "example.com  ",
                        "Web",
                        Some("https://example.com/"),
                        "Trailing ASCII spaces are trimmed.",
                    ),
                    (
                        "  rust  programming  ",
                        "Search",
                        Some("rust  programming"),
                        "Edge spaces are trimmed while internal spaces remain.",
                    ),
                    (
                        "\texample.com\t",
                        "Web",
                        Some("https://example.com/"),
                        "Tabs at either edge are stripped.",
                    ),
                    (
                        "exa\tmple.com",
                        "Web",
                        Some("https://example.com/"),
                        "WHATWG preprocessing removes embedded ASCII tabs.",
                    ),
                    (
                        "example.com/path with spaces",
                        "Search",
                        Some("example.com/path with spaces"),
                        "Spaces in a schemeless address leave it a search query.",
                    ),
                    (
                        "https://example.com/path with spaces",
                        "Web",
                        Some("https://example.com/path%20with%20spaces"),
                        "An explicit scheme permits encoding spaces in the path.",
                    ),
                    (
                        "\t \r\n",
                        "Internal",
                        Some("crabby://start"),
                        "Whitespace-only ASCII input becomes empty and opens Start.",
                    ),
                    (
                        "",
                        "Internal",
                        Some("crabby://start"),
                        "Empty input opens Start.",
                    ),
                    (
                        "\u{a0}example.com\u{a0}",
                        "Search",
                        Some("\u{a0}example.com\u{a0}"),
                        "WHATWG URL preprocessing does not trim non-breaking spaces.",
                    ),
                ],
            ),
            (
                "Unicode",
                &[
                    (
                        "MÜNCHEN.de",
                        "Web",
                        Some("https://münchen.de/"),
                        "An umlaut in a domain is accepted and lowercased.",
                    ),
                    (
                        "café.fr",
                        "Web",
                        Some("https://café.fr/"),
                        "An accented Latin letter is permitted in a label.",
                    ),
                    (
                        "例子.中国",
                        "Web",
                        Some("https://例子.中国/"),
                        "Non-Latin alphabetic labels qualify as a dotted hostname.",
                    ),
                    (
                        "例子.example",
                        "Web",
                        Some("https://例子.example/"),
                        "Mixed scripts across labels are not a classification rejection.",
                    ),
                    (
                        "xn--bcher-kva.de",
                        "Web",
                        Some("https://xn--bcher-kva.de/"),
                        "An ASCII IDNA A-label is preserved as written.",
                    ),
                    (
                        "xn--e1afmkfd.xn--p1ai",
                        "Web",
                        Some("https://xn--e1afmkfd.xn--p1ai/"),
                        "An IDNA A-label can also appear in the final DNS label.",
                    ),
                    (
                        "東京 天気",
                        "Search",
                        Some("東京 天気"),
                        "A Japanese weather query is ordinary search text.",
                    ),
                    (
                        "café",
                        "Search",
                        Some("café"),
                        "A single accented word is still unqualified.",
                    ),
                ],
            ),
            (
                "Ambiguous input",
                &[
                    (
                        "a@b",
                        "Search",
                        Some("a@b"),
                        "A bare at-sign does not imply userinfo in a URL.",
                    ),
                    (
                        "user@example.com",
                        "Search",
                        Some("user@example.com"),
                        "An email-looking token should not navigate to its domain.",
                    ),
                    (
                        "example.com:user@example.org",
                        "Search",
                        Some("example.com:user@example.org"),
                        "A colon before an at-sign does not imply a bare URL authority.",
                    ),
                    (
                        "https://user@example.com/",
                        "Web",
                        Some("https://example.com/"),
                        "An explicit URL may contain userinfo, which is discarded.",
                    ),
                    (
                        "example",
                        "Search",
                        Some("example"),
                        "A single-label name needs an explicit scheme unless it is local.",
                    ),
                    (
                        "localhost test",
                        "Search",
                        Some("localhost test"),
                        "A local name in a phrase does not establish navigation intent.",
                    ),
                    (
                        "time:12:30",
                        "Search",
                        Some("time:12:30"),
                        "Colons alone do not establish an address or supported scheme.",
                    ),
                    (
                        "http: troubleshooting",
                        "Search",
                        Some("http: troubleshooting"),
                        "A scheme name followed by space-separated text can be a search topic.",
                    ),
                    (
                        "custom:example.com",
                        "Search",
                        Some("custom:example.com"),
                        "An unknown colon prefix without an authority marker is search text.",
                    ),
                    (
                        "1.2.3",
                        "Search",
                        Some("1.2.3"),
                        "A short non-loopback numeric token is more plausibly a version.",
                    ),
                    (
                        "bad..example.com",
                        "Search",
                        Some("bad..example.com"),
                        "An empty DNS label prevents a bare token from qualifying as a hostname.",
                    ),
                ],
            ),
            (
                "Malformed and unusual input",
                &[
                    (
                        "https://",
                        "Invalid",
                        None,
                        "An explicit HTTPS URL needs a host.",
                    ),
                    (
                        "https:",
                        "Invalid",
                        None,
                        "A recognized web scheme by itself is incomplete.",
                    ),
                    (
                        "http:/example.com",
                        "Invalid",
                        None,
                        "Crabby requires the authority marker for an explicit web URL.",
                    ),
                    (
                        "file:",
                        "Invalid",
                        None,
                        "A file scheme with no path or authority is incomplete.",
                    ),
                    (
                        "https://bad..example.com",
                        "Invalid",
                        None,
                        "An explicit URL with an empty DNS label must be refused.",
                    ),
                    (
                        "https://exa mple.com/",
                        "Invalid",
                        None,
                        "An embedded space is invalid in an explicit URL authority.",
                    ),
                    (
                        "256.0.0.1",
                        "Invalid",
                        None,
                        "Four decimal components signal IPv4 intent but 256 is not an octet.",
                    ),
                    (
                        "http://999.1.1.1/",
                        "Invalid",
                        None,
                        "An explicit IPv4 URL cannot contain an out-of-range octet.",
                    ),
                    (
                        "[::zz]",
                        "Invalid",
                        None,
                        "IPv6 groups cannot contain non-hexadecimal characters.",
                    ),
                    (
                        "[::1:8080",
                        "Invalid",
                        None,
                        "An IPv6 authority requires a closing bracket.",
                    ),
                    (
                        "::1:65536",
                        "Invalid",
                        None,
                        "The last group is too long for IPv6 and too large for a port.",
                    ),
                    (
                        "2001:db8::1/app",
                        "Invalid",
                        None,
                        "An IPv6 literal followed by a path needs brackets around the host.",
                    ),
                    (
                        "[example.com]",
                        "Invalid",
                        None,
                        "Brackets cannot delimit a DNS name in an IP literal.",
                    ),
                    (
                        "https://[example.com]/",
                        "Invalid",
                        None,
                        "Adding a scheme does not make a bracketed DNS name valid.",
                    ),
                    (
                        "https://2001:db8::1:443/",
                        "Invalid",
                        None,
                        "An IPv6 host in an explicit URL authority must be bracketed.",
                    ),
                    (
                        "example.com:65536",
                        "Invalid",
                        None,
                        "A port above 65535 is unrepresentable.",
                    ),
                    (
                        "example.com:0",
                        "Invalid",
                        None,
                        "Crabby refuses port zero for a connectable origin.",
                    ),
                    (
                        "example.com:abc",
                        "Invalid",
                        None,
                        "A domain followed by a non-decimal port is an invalid address.",
                    ),
                    (
                        "localhost:+8080",
                        "Invalid",
                        None,
                        "Crabby refuses signed ports.",
                    ),
                    (
                        "[::1]:08080",
                        "Invalid",
                        None,
                        "Crabby refuses ports with leading zeros.",
                    ),
                    (
                        "https://exam\u{0}ple.com",
                        "Invalid",
                        None,
                        "An embedded NUL cannot be part of a URL host.",
                    ),
                    (
                        "https://example.com/a\u{1b}b",
                        "Web",
                        Some("https://example.com/a%1Bb"),
                        "An embedded control in a path is percent-encoded.",
                    ),
                    (
                        long_query.as_str(),
                        "Search",
                        Some(long_query.as_str()),
                        "A long multi-word query still follows the classifier's search fallback.",
                    ),
                    (
                        long_host.as_str(),
                        "Invalid",
                        None,
                        "A DNS label over 63 octets cannot be an origin host.",
                    ),
                ],
            ),
        ];

        let mut failures = Vec::new();
        for (category, cases) in categories {
            for &(input, expected_kind, expected_value, reason) in cases {
                let address = parse_address(input, SearchEngine::DuckDuckGo);
                let (actual_kind, actual_value) = match &address {
                    Address::Web(url) => ("Web", Some(url.display())),
                    Address::Internal(page) => ("Internal", Some(page.url().to_owned())),
                    Address::Data { url } => ("Data", Some(url.clone())),
                    Address::Search { query, .. } => ("Search", Some(query.clone())),
                    Address::Invalid { .. } => ("Invalid", None),
                };
                if (actual_kind, actual_value.as_deref()) != (expected_kind, expected_value) {
                    failures.push(format!(
                        "{category}, input {input:?}: expected {expected_kind} {expected_value:?}, got {address:?}. {reason}"
                    ));
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    fn web(input: &str) -> ParsedUrl {
        match parse_address(input, SearchEngine::DuckDuckGo) {
            Address::Web(u) => u,
            other => panic!("expected web for {input:?}, got {other:?}"),
        }
    }

    #[test]
    fn bare_domain_gets_https_and_root_path() {
        let u = web("example.com");
        assert_eq!(u.display(), "https://example.com/");
        assert!(u.is_secure());
        assert_eq!(u.host_label(), "example.com");
    }

    #[test]
    fn www_stripped_only_in_label() {
        let u = web("www.CrabbyFiles.com/download");
        assert_eq!(u.host, "www.crabbyfiles.com");
        assert_eq!(u.host_label(), "crabbyfiles.com");
        assert_eq!(u.path, "/download");
    }

    #[test]
    fn localhost_and_ips_use_http_and_keep_port() {
        assert_eq!(
            web("localhost:8080/app").display(),
            "http://localhost:8080/app"
        );
        assert_eq!(web("127.0.0.1:3000").display(), "http://127.0.0.1:3000/");
        assert!(web("localhost").is_local());
    }

    #[test]
    fn default_ports_stripped_custom_kept() {
        assert_eq!(
            web("https://example.com:443/a").display(),
            "https://example.com/a"
        );
        assert_eq!(
            web("http://example.com:80/a").display(),
            "http://example.com/a"
        );
        assert_eq!(web("https://example.com:8443/").port, Some(8443));
    }

    #[test]
    fn dot_segments_resolved() {
        assert_eq!(web("example.com/a/b/../c/./d").path, "/a/c/d");
        assert_eq!(web("example.com/a/..").path, "/");
        assert_eq!(web("example.com/dir/").path, "/dir/");
    }

    #[test]
    fn query_and_fragment_preserved_userinfo_dropped() {
        let u = web("https://user:secret@example.com/p?q=rust+browser#top");
        assert_eq!(u.display(), "https://example.com/p?q=rust+browser#top");
    }

    #[test]
    fn spaces_and_single_words_are_searches() {
        match parse_address("rust browser engine", SearchEngine::DuckDuckGo) {
            Address::Search { query, url } => {
                assert_eq!(query, "rust browser engine");
                assert_eq!(
                    url.display(),
                    "https://duckduckgo.com/?q=rust+browser+engine"
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            parse_address("crabbyfiles", SearchEngine::Google),
            Address::Search { .. }
        ));
        // "file.txt" has a dot but is not a plausible host (txt TLD is
        // alphabetic, so it IS treated as a host — same as mainstream
        // browsers; a version number is not).
        assert!(matches!(
            parse_address("1.2.3", SearchEngine::Bing),
            Address::Search { .. }
        ));
    }

    #[test]
    fn internal_pages() {
        assert_eq!(
            parse_address("crabby://history", SearchEngine::DuckDuckGo),
            Address::Internal(InternalPage::History)
        );
        assert_eq!(
            parse_address("about:blank", SearchEngine::DuckDuckGo),
            Address::Internal(InternalPage::Start)
        );
        assert_eq!(
            parse_address("  ", SearchEngine::DuckDuckGo),
            Address::Internal(InternalPage::Start)
        );
        assert!(matches!(
            parse_address("crabby://nope", SearchEngine::DuckDuckGo),
            Address::Invalid { .. }
        ));
        assert_eq!(
            parse_address("crabby://reading-list", SearchEngine::DuckDuckGo),
            Address::Internal(InternalPage::ReadingList)
        );
        assert_eq!(InternalPage::ReadingList.url(), "crabby://reading-list");
        assert_eq!(InternalPage::all().len(), 8);
        for page in InternalPage::all() {
            assert_eq!(
                parse_address(page.url(), SearchEngine::DuckDuckGo),
                Address::Internal(page),
                "{}",
                page.url()
            );
        }
    }

    #[test]
    fn dangerous_schemes_refused() {
        for bad in [
            "javascript:alert(1)",
            "data:image/png;base64,xx",
            "vbscript:x",
        ] {
            assert!(
                matches!(
                    parse_address(bad, SearchEngine::DuckDuckGo),
                    Address::Invalid { .. }
                ),
                "{bad}"
            );
        }
        assert!(matches!(
            parse_address("chrome://settings", SearchEngine::DuckDuckGo),
            Address::Invalid { .. }
        ));
    }

    #[test]
    fn data_and_file_paths_from_address_bar() {
        assert!(matches!(
            parse_address("data:text/html,<h1>Hi</h1>", SearchEngine::DuckDuckGo),
            Address::Data { .. }
        ));
        assert_eq!(
            web("/home/user/my page.html").display(),
            "file:///home/user/my%20page.html"
        );
    }

    #[test]
    fn windows_file_urls_parse_as_local_drive_paths() {
        for raw in [
            "file://C:\\Users\\test\\page.html",
            "file://C:/Users/test/page.html",
            "file:///C:/Users/test/page.html",
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, "", "{raw}");
            assert_eq!(u.path, "/C:/Users/test/page.html", "{raw}");
        }
        let remote = parse_absolute("file://evil.example/etc/passwd").unwrap();
        assert_eq!(remote.host, "evil.example");
    }

    #[test]
    fn leap2_ipv6_origin_brackets_and_bare_host() {
        let u = parse_absolute("http://[::1]:8080/app").unwrap();
        assert_eq!(u.display(), "http://[::1]:8080/app");
        assert_eq!(u.origin(), "http://[::1]:8080");
        assert!(u.is_local());
        // Display must re-parse to the same origin.
        assert_eq!(parse_absolute(&u.display()).unwrap(), u);
        assert_eq!(web("[::1]:3000/x").display(), "http://[::1]:3000/x");
        assert_eq!(
            parse_absolute("https://[2001:db8::1]/").unwrap().origin(),
            "https://[2001:db8::1]"
        );
    }

    #[test]
    fn leap2_hostile_url_spellings() {
        // Tab/control smuggling cannot hide a script scheme.
        for bad in [
            "java\tscript:alert(1)",
            "\u{1}javascript:alert(1)",
            " javascript:x",
        ] {
            assert!(
                matches!(
                    parse_address(bad, SearchEngine::DuckDuckGo),
                    Address::Invalid { .. }
                ),
                "{bad:?}"
            );
        }
        // Backslash authority confusion resolves to the real host.
        assert_eq!(
            web("https://example.com\\@evil.example/").host,
            "example.com"
        );
        assert_eq!(
            parse_absolute("https:\\\\evil.example/x").unwrap().host,
            "evil.example"
        );
        // Percent-encoded dot segments resolve.
        assert_eq!(web("example.com/a/b/%2e%2e/c").path, "/a/c");
        assert_eq!(web("example.com/a/%2E/b").path, "/a/b");
        // Invalid hosts / ports refused, not searched or fetched.
        for bad in [
            "https://exa mple.com/",
            "https://-bad-.example/",
            "https://a..b.example/",
            "https://example.com:0/",
            "https://999.1.1.1/",
            "1http://example.com/",
        ] {
            assert!(parse_absolute(bad).is_none(), "{bad}");
        }
        // Loopback spellings are local (http, no https upgrade).
        assert_eq!(web("127.1:8080/").display(), "http://127.0.0.1:8080/");
        assert!(is_local_host("foo.localhost"));
        assert!(is_local_host("127.5.0.9"));
        assert!(!is_local_host("example.com"));
        assert!(!is_local_host("192.168.1.1"));
        // Bare Windows drive path.
        assert_eq!(
            web("C:\\Users\\test\\page.html").display(),
            "file:///C:/Users/test/page.html"
        );
    }

    #[test]
    fn special_scheme_backslash_normalization_covers_ws_wss_ftp() {
        // WHATWG special schemes are ftp/file/http/https/ws/wss:
        // backslash is a slash for all of them, so authority
        // confusion spellings must resolve to the real host,
        // exactly as they already do for http/https/file.
        for scheme in ["ws", "wss", "ftp"] {
            assert_eq!(
                parse_absolute(&format!("{scheme}://example.com\\@evil.example/"))
                    .unwrap_or_else(|| panic!("{scheme} authority confusion"))
                    .host,
                "example.com",
                "{scheme}"
            );
            assert_eq!(
                parse_absolute(&format!("{scheme}:\\\\evil.example/x"))
                    .unwrap_or_else(|| panic!("{scheme} backslash authority"))
                    .host,
                "evil.example",
                "{scheme}"
            );
            assert_eq!(
                parse_absolute(&format!("{scheme}://example.com\\pub\\file"))
                    .unwrap_or_else(|| panic!("{scheme} backslash path"))
                    .path,
                "/pub/file",
                "{scheme}"
            );
        }
        // Scheme matching for the gate is case-insensitive.
        assert_eq!(
            parse_absolute("WS:\\\\evil.example/x").unwrap().host,
            "evil.example"
        );
        // Non-special schemes keep backslash as an ordinary
        // character: no authority is conjured out of `:\\`.
        assert!(parse_absolute("custom:\\\\evil.example/x").is_none());
    }

    #[test]
    fn percent_encoding() {
        assert_eq!(percent_encode("a b&c=d"), "a+b%26c%3Dd");
        assert_eq!(percent_encode("café"), "caf%C3%A9");
    }

    #[test]
    fn chief0025_url_canonicalization_hostile() {
        // Control/bidi/space bytes in path/query/fragment must
        // not survive into the stored/displayed URL (profile
        // line injection + address-bar spoofing); the result
        // must re-parse to itself.
        let u = parse_absolute("https://example.com/a\u{1b}b?x=\u{202e}y#z w").unwrap();
        let shown = u.display();
        assert!(
            !shown
                .chars()
                .any(|c| c.is_control() || c == '\u{202e}' || c == ' '),
            "{shown:?}"
        );
        assert_eq!(parse_absolute(&shown).unwrap(), u);
        // Non-canonical ports are refused, not repaired; an
        // empty port is the WHATWG spelling of the default.
        for bad in [
            "https://example.com:+443/",
            "https://example.com:0443/",
            "https://example.com:08080/",
            "http://[::1]:+80/",
            "http://[::1]:080/",
        ] {
            assert!(parse_absolute(bad).is_none(), "{bad}");
        }
        assert_eq!(
            parse_absolute("https://example.com:/a").unwrap().display(),
            "https://example.com/a"
        );
        // A data: URL without the comma has no body: invalid,
        // not a renderable page. With the comma it is fine.
        assert!(matches!(
            parse_address("data:text/html", SearchEngine::DuckDuckGo),
            Address::Invalid { .. }
        ));
        assert!(matches!(
            parse_address("data:text/plain;charset=utf-8", SearchEngine::DuckDuckGo),
            Address::Invalid { .. }
        ));
        assert!(matches!(
            parse_address("data:text/html,hi", SearchEngine::DuckDuckGo),
            Address::Data { .. }
        ));
        // A host-shaped token with an unusable port is an
        // invalid URL, not a search query sent to a search
        // engine (which would leak the typed host).
        for bad in ["example.com:99999", "example.com:0", "example.com:+443"] {
            assert!(
                matches!(
                    parse_address(bad, SearchEngine::DuckDuckGo),
                    Address::Invalid { .. }
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn ip_literal_hosts_canonicalize_and_mapped_loopback_is_local() {
        // inet_aton spellings of one address are one origin:
        // the stored host/display must be dotted decimal, not
        // whichever spelling was typed.
        for raw in [
            "http://127.1/app",
            "http://0x7f000001/app",
            "http://0x7f.1/app",
            "http://0177.0.0.1/app",
            "http://2130706433/app",
            "http://127.0.0.1/app",
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, "127.0.0.1", "{raw}");
            assert_eq!(u.display(), "http://127.0.0.1/app", "{raw}");
            assert!(u.is_local(), "{raw}");
        }
        assert_eq!(
            parse_absolute("http://127.1:8080/").unwrap(),
            parse_absolute("http://127.0.0.1:8080/").unwrap()
        );
        assert_eq!(web("127.1:8080/").display(), "http://127.0.0.1:8080/");
        // Public aton forms canonicalize too, without
        // becoming local.
        let public = parse_absolute("http://0x08080808/").unwrap();
        assert_eq!(public.host, "8.8.8.8");
        assert!(!public.is_local());
        assert_eq!(
            parse_absolute("http://192.168.257/").unwrap().host,
            "192.168.1.1"
        );
        assert_eq!(parse_absolute("http://123/").unwrap().host, "0.0.0.123");
        // Expanded / zero-padded IPv6 compresses to one form.
        let v6 = parse_absolute("http://[0:0:0:0:0:0:0:1]:8080/app").unwrap();
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.display(), "http://[::1]:8080/app");
        assert!(v6.is_local());
        let v6_public =
            parse_absolute("https://[2001:0DB8:0000:0000:0000:0000:0000:0001]/").unwrap();
        assert_eq!(v6_public.host, "2001:db8::1");
        assert!(!v6_public.is_local());
        // IPv4-mapped loopback is loopback in every spelling,
        // and all spellings store as the same host.
        for raw in [
            "http://[::ffff:127.0.0.1]/app",
            "http://[::ffff:7f00:1]/app",
            "http://[0:0:0:0:0:ffff:7f00:0001]/app",
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, "::ffff:127.0.0.1", "{raw}");
            assert_eq!(u.display(), "http://[::ffff:127.0.0.1]/app", "{raw}");
            assert!(u.is_local(), "{raw}");
        }
        assert!(is_local_host("::ffff:127.0.0.1"));
        assert!(is_local_host("[::ffff:7f00:1]"));
        assert!(is_local_host("::ffff:0.0.0.0"));
        assert_eq!(
            web("[::ffff:127.0.0.1]:3000/x").display(),
            "http://[::ffff:127.0.0.1]:3000/x"
        );
        assert!(web("[::ffff:127.0.0.1]:3000/x").is_local());
        // Mapped public addresses stay public.
        let mapped_public = parse_absolute("http://[::ffff:8.8.8.8]/").unwrap();
        assert_eq!(mapped_public.host, "::ffff:8.8.8.8");
        assert!(!mapped_public.is_local());
        assert!(!is_local_host("::ffff:8.8.8.8"));
        // file:// IP hosts canonicalize the same way.
        assert_eq!(
            parse_absolute("file://127.1/share").unwrap().host,
            "127.0.0.1"
        );
        // Out-of-range numeric hosts are still refused, not
        // wrapped into a different address.
        for bad in [
            "http://999.1.1.1/",
            "http://0x100000000/",
            "http://127.16777216/",
            "http://[::ffff:999.1.1.1]/",
        ] {
            assert!(parse_absolute(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn percent_and_ideographic_dot_hosts_canonicalize() {
        // WHATWG host parsing percent-decodes and maps
        // ideographic dots before IDNA/IP parsing (urlpattern
        // already does), so these spellings are the same host
        // as the plain form, not a different origin / refusal.
        for (raw, host, display) in [
            (
                "https://%65xample.com/a",
                "example.com",
                "https://example.com/a",
            ),
            (
                "https://%45XAMPLE.com/a",
                "example.com",
                "https://example.com/a",
            ),
            (
                "https://example%2ecom/a",
                "example.com",
                "https://example.com/a",
            ),
            (
                "https://example\u{3002}com/a",
                "example.com",
                "https://example.com/a",
            ),
            (
                "https://example\u{ff0e}com/a",
                "example.com",
                "https://example.com/a",
            ),
            (
                "https://example\u{ff61}com/a",
                "example.com",
                "https://example.com/a",
            ),
            (
                "https://m%C3%BCnchen.de/a",
                "m\u{fc}nchen.de",
                "https://m\u{fc}nchen.de/a",
            ),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
            assert_eq!(u.display(), display, "{raw}");
            assert!(!u.is_local(), "{raw}");
        }
        // Encoded loopback is loopback, in every spelling, and
        // stores as the canonical address.
        for raw in [
            "http://%31%32%37.0.0.1/app",
            "http://127%2e0%2e0%2e1/app",
            "http://127\u{3002}0\u{3002}0\u{3002}1/app",
            "http://%31%32%37%2e1/app",
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, "127.0.0.1", "{raw}");
            assert_eq!(u.display(), "http://127.0.0.1/app", "{raw}");
            assert!(u.is_local(), "{raw}");
        }
        assert!(is_local_host("%6cocalhost"));
        assert!(is_local_host("dev%2elocalhost"));
        assert!(is_local_host("localhost\u{3002}"));
        assert!(is_local_host("%31%32%37.0.0.1"));
        assert!(!is_local_host("%65xample.com"));
        assert_eq!(
            web("%6cocalhost:8080/app").display(),
            "http://localhost:8080/app"
        );
        // file:// hosts decode the same way.
        assert_eq!(
            parse_absolute("file://127%2e1/share").unwrap().host,
            "127.0.0.1"
        );
        assert_eq!(
            parse_absolute("file://%6cocalhost/share").unwrap().host,
            "localhost"
        );
        assert_eq!(
            parse_absolute("file://localhost\u{3002}/share")
                .unwrap()
                .host,
            "localhost"
        );
        // Decoding happens once and never conjures authority
        // structure: encoded slash/@/colon/brackets/space/NUL,
        // malformed escapes, non-UTF-8, and double-encoding
        // are refused, not reinterpreted.
        for bad in [
            "https://example%2f.com/",
            "https://example%40evil.example/",
            "https://example%3a8080/",
            "https://%5b::1%5d/",
            "https://exa%20mple.com/",
            "https://exa%00mple.com/",
            "https://exa%zzmple.com/",
            "https://example.com%/",
            "https://%ff.com/",
            "https://%2565xample.com/",
            "https://%3a%3a1/",
        ] {
            assert!(parse_absolute(bad).is_none(), "{bad}");
        }
        assert!(!is_local_host("%zzlocalhost"));
        assert!(!is_local_host("%3a%3a1"));
        // Bracketed IPv6 classification is untouched.
        assert!(is_local_host("[::ffff:7f00:1]"));
        assert!(is_local_host("::ffff:127.0.0.1"));
    }
}
