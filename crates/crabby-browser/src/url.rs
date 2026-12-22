//! Address-bar parsing and URL normalization.
//!
//! Pure string logic (no network, no IDNA/punycode yet — non-ASCII
//! hosts are kept as typed, lowercased; that is a labeled gap for
//! the future engine). The rules mirror what people expect from a
//! Windows-familiar browser address bar:
//!
//! * `crabby://history` and friends are internal pages.
//! * `example.com`, `sub.example.co.uk/path`, `localhost:8080`,
//!   `127.0.0.1:3000` are URLs (https, except localhost/IPs: http).
//! * Anything with spaces, or a single word, is a search.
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

/// Loopback in every spelling a user can type: `localhost`
/// and subdomains, the whole 127.0.0.0/8 block, `0.0.0.0`, and
/// IPv6 `::1` expanded or compressed. Used for the http (not
/// https) bare-host default and the HTTPS-only exemption, so
/// it must not miss a loopback spelling (that would upgrade a
/// local dev server to https and break it) nor claim a public
/// host is local (that would exempt it from HTTPS-only).
pub fn is_local_host(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(&host);
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return ip.is_loopback() || ip.is_unspecified();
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

fn is_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u8>().is_ok())
}

/// Does this bare token look like a host (optionally `host:port`,
/// optionally followed by `/path`, `?query` or `#frag`)?
fn looks_like_host(token: &str) -> bool {
    let authority = token.split(['/', '?', '#']).next().unwrap_or("");
    // A numeric-ish port (including signed/leading-zero
    // spellings parse_absolute will refuse) still makes the
    // token host-shaped, so it is judged as a URL, not sent
    // to a search engine.
    let host = match authority.rsplit_once(':') {
        Some((h, p))
            if !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'+' | b'-'))
                && p.bytes().any(|b| b.is_ascii_digit()) =>
        {
            h
        }
        _ => authority,
    };
    let host = host.trim_end_matches('.');
    if is_local_host(host) || is_ipv4(host) {
        return true;
    }
    // domain.tld — labels of letters/digits/hyphens, alpha TLD >= 2.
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
        && rest
            .last()
            .map(|tld| tld.len() >= 2 && tld.chars().all(|c| c.is_alphabetic()))
            .unwrap_or(false)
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
    // differs from what a server/resolver sees.
    let normalized;
    let raw = {
        let lower = raw.to_ascii_lowercase();
        if lower.starts_with("http:") || lower.starts_with("https:") || lower.starts_with("file:") {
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
            (authority.to_ascii_lowercase(), path.to_string())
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
        let p = match tail.strip_prefix(':') {
            Some("") => None,
            Some(p) => Some(parse_port(p)?),
            None if tail.is_empty() => None,
            None => return None,
        };
        (h.to_ascii_lowercase(), p)
    } else {
        match authority.rsplit_once(':') {
            Some((h, "")) => (h.to_string(), None),
            Some((h, p)) => (h.to_string(), Some(parse_port(p)?)),
            None => (authority.to_string(), None),
        }
    };
    let host = host.trim_end_matches('.').to_lowercase();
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
    // Bracketed IPv6 bare host ([::1]:8080/app).
    if input.starts_with('[') {
        if let Some(url) = parse_absolute(&format!("http://{input}")) {
            return Address::Web(url);
        }
        return Address::Invalid {
            input: input.to_string(),
            reason: "That does not look like a valid URL".into(),
        };
    }
    // Absolute local path -> file:// (spaces percent-encoded).
    if input.starts_with('/') {
        let encoded = input.replace(' ', "%20");
        if let Some(url) = parse_absolute(&format!("file://{encoded}")) {
            return Address::Web(url);
        }
    }
    if input.contains("://") {
        return match parse_absolute(input) {
            Some(url) if matches!(url.scheme.as_str(), "http" | "https" | "file") => {
                Address::Web(url)
            }
            Some(url) => Address::Invalid {
                input: input.to_string(),
                reason: format!("Unsupported scheme: {}", url.scheme),
            },
            None => Address::Invalid {
                input: input.to_string(),
                reason: "That does not look like a valid URL".into(),
            },
        };
    }
    if !input.contains(char::is_whitespace) && looks_like_host(input) {
        let authority = input.split(['/', '?', '#']).next().unwrap_or("");
        let host_part = authority.split(':').next().unwrap_or("");
        let scheme = if is_local_host(host_part) {
            "http"
        } else {
            "https"
        };
        return match parse_absolute(&format!("{scheme}://{input}")) {
            Some(url) => Address::Web(url),
            None => Address::Invalid {
                input: input.to_string(),
                reason: "That does not look like a valid URL".into(),
            },
        };
    }
    Address::Search {
        query: input.to_string(),
        url: engine.search_url(input),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(web("127.1:8080/").display(), "http://127.1:8080/");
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
}
