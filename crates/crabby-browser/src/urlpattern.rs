//! URL Pattern API (WHATWG URLPattern), pure Rust.
//!
//! Real here: string patterns (`https://*.example.com/:id`),
//! init dictionaries (per-component patterns), `test`/`exec`
//! with named groups (`:name`, `$`/unicode identifier names),
//! custom-regex groups (`:id(\d+)`, unnamed `(\d+)`), unnamed
//! wildcards (`*`, captured as `"0"`, `"1"`, ... per
//! component), brace groups (`{/edit}?`), and the `?`/`+`/`*`
//! modifiers with spec prefix semantics: an optional or
//! repeated group also makes its preceding pathname `/` (or
//! hostname `.`) optional/repeated, and a repeated capture
//! joins its repetitions with that delimiter (`/p/:id+`
//! captures `a/b/c`). Also: `ignoreCase`, base-URL inheritance
//! (components more specific than the least specific one
//! supplied may inherit from the base; username/password
//! never inherit), relative string patterns and relative
//! `test`/`exec` inputs, default-port and dot-segment
//! canonicalization, percent-encoding canonicalization of
//! literal text, and the component getters returning the
//! canonical pattern text (`*` when unconstrained, `""` for
//! a default port / explicitly empty search or hash).
//!
//! Host canonicalization: complete hostname labels are
//! percent-decoded, Unicode-lowercased and punycode-encoded
//! (`münchen.de` = `xn--mnchen-3ya.de`), ideographic dots
//! map to `.`, WHATWG IPv4 forms canonicalize (`127.1`,
//! `0x7f.1` -> `127.0.0.1`; a numeric-ending host that is
//! not valid IPv4 is rejected), and IPv6 literals
//! canonicalize (`[0:0::1]` -> `[::1]`).
//!
//! Honest limits: IDNA here is lowercase + dot mapping +
//! punycode only — no full UTS #46 mapping/validation
//! (bidi, joiner and disallowed-code-point checks), and a
//! non-ASCII partial label glued to a group (`mün:sub`)
//! percent-encodes instead of punycoding; a component pattern
//! is compiled with the own [`crate::regex`] engine, so a
//! custom group regex outside that subset is a constructor
//! error, not a silent mismatch; a pathname-only string
//! pattern without a base is accepted here where the spec
//! constructor throws; an IPv6 literal in a constructor
//! string is accepted here where the spec requires escaping
//! or the init form. Matching is bounded by the regex
//! engine's step budget: a pathological pattern/input pair
//! that exhausts it reports no match instead of hanging.

use crate::regex::Regex;

/// One URL component's pattern + compiled matcher.
#[derive(Clone, Debug)]
pub struct Component {
    /// Canonical pattern text (`*` = unconstrained).
    pub pattern: String,
    regex: Regex,
    /// Capture names with their capture-group ordinal (named
    /// groups keep their name; wildcards are `"0"`, `"1"`, ...
    /// per component). The ordinal accounts for named groups
    /// nested inside a custom regex.
    names: Vec<(String, usize)>,
}

impl Component {
    fn compile(
        component: &str,
        pattern: &str,
        ignore_case: bool,
    ) -> Result<(Component, bool), String> {
        let mut state = ParseState::default();
        let tokens = parse_tokens(component, pattern, &mut state, 0)?;
        let mut emitter = Emitter::default();
        let mut source = String::new();
        emitter.emit_tokens(component, &tokens, &mut source);
        let flags = if ignore_case { "i" } else { "" };
        let regex = Regex::compile(&format!("^(?:{source})$"), flags)
            .map_err(|e| format!("URLPattern: invalid {component} pattern '{pattern}': {e}"))?;
        Ok((
            Component {
                pattern: pattern.to_string(),
                regex,
                names: emitter.names,
            },
            state.has_regexp,
        ))
    }

    fn exec(&self, input: &str) -> Option<ComponentMatch> {
        // A step-budget error is a bounded no-match, never a hang.
        let m = self.regex.find_from(input, 0).ok()??;
        if m.start != 0 || m.end != input.chars().count() {
            return None;
        }
        let chars: Vec<char> = input.chars().collect();
        let mut groups = Vec::new();
        for (name, ordinal) in &self.names {
            let value = m.groups.get(*ordinal).cloned().flatten().map(|(s, e)| {
                chars[s.min(chars.len())..e.min(chars.len())]
                    .iter()
                    .collect::<String>()
            });
            groups.push((name.clone(), value));
        }
        Some(ComponentMatch {
            input: input.to_string(),
            groups,
        })
    }
}

/// A matched component: the input text plus capture groups
/// (`None` for an optional group that did not participate).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComponentMatch {
    pub input: String,
    pub groups: Vec<(String, Option<String>)>,
}

/// The eight URL components, in spec order.
pub const COMPONENTS: [&str; 8] = [
    "protocol", "username", "password", "hostname", "port", "pathname", "search", "hash",
];

/// Structural components in inheritance order (username and
/// password are never inherited from a base URL).
const STRUCTURAL: [&str; 6] = ["protocol", "hostname", "port", "pathname", "search", "hash"];

/// A compiled URL pattern.
#[derive(Clone, Debug)]
pub struct UrlPattern {
    components: Vec<Component>,
    /// Whether the pattern has a non-wildcard regexp group
    /// (spec `hasRegExpGroups`).
    pub has_regexp_groups: bool,
    pub ignore_case: bool,
}

/// A successful `exec`: one match per component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UrlPatternMatch {
    pub inputs: Vec<String>,
    pub components: Vec<ComponentMatch>,
}

impl UrlPatternMatch {
    pub fn component(&self, name: &str) -> Option<&ComponentMatch> {
        COMPONENTS
            .iter()
            .position(|c| *c == name)
            .and_then(|i| self.components.get(i))
    }
}

/// Init-dictionary form: every field optional (`None` =
/// unconstrained `*`, subject to base-URL inheritance).
#[derive(Clone, Debug, Default)]
pub struct UrlPatternInit {
    pub protocol: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub hostname: Option<String>,
    pub port: Option<String>,
    pub pathname: Option<String>,
    pub search: Option<String>,
    pub hash: Option<String>,
    pub base_url: Option<String>,
    pub ignore_case: bool,
}

impl UrlPatternInit {
    fn get(&self, name: &str) -> Option<&str> {
        match name {
            "protocol" => self.protocol.as_deref(),
            "username" => self.username.as_deref(),
            "password" => self.password.as_deref(),
            "hostname" => self.hostname.as_deref(),
            "port" => self.port.as_deref(),
            "pathname" => self.pathname.as_deref(),
            "search" => self.search.as_deref(),
            "hash" => self.hash.as_deref(),
            _ => None,
        }
    }
    fn set(&mut self, name: &str, value: String) {
        match name {
            "protocol" => self.protocol = Some(value),
            "username" => self.username = Some(value),
            "password" => self.password = Some(value),
            "hostname" => self.hostname = Some(value),
            "port" => self.port = Some(value),
            "pathname" => self.pathname = Some(value),
            "search" => self.search = Some(value),
            "hash" => self.hash = Some(value),
            _ => {}
        }
    }
}

fn component_index(name: &str) -> usize {
    COMPONENTS.iter().position(|c| *c == name).unwrap_or(0)
}

fn default_port(protocol: &str) -> Option<&'static str> {
    match protocol {
        "http" | "ws" => Some("80"),
        "https" | "wss" => Some("443"),
        "ftp" => Some("21"),
        _ => None,
    }
}

fn is_special_scheme(scheme: &str) -> bool {
    matches!(scheme, "http" | "https" | "ws" | "wss" | "ftp" | "file")
}

fn has_scheme(input: &str) -> bool {
    let mut chars = input.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() => {}
        _ => return false,
    }
    for c in chars {
        if c == ':' {
            return true;
        }
        if !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
            return false;
        }
    }
    false
}

/// Percent-encode one concrete component value the way URL
/// parsing would: non-ASCII, space, controls and the
/// component's forbidden delimiters become `%XX` (UTF-8).
fn encode_concrete(value: &str, extra_forbidden: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        if c.is_ascii()
            && !c.is_ascii_control()
            && c != ' '
            && c != '"'
            && c != '<'
            && c != '>'
            && c != '`'
            && !extra_forbidden.contains(c)
        {
            out.push(c);
        } else {
            let mut buf = [0u8; 4];
            for byte in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{byte:02X}"));
            }
        }
    }
    out
}

/// Percent-decode a host string to text (UTF-8), or `None`
/// on a malformed escape / non-UTF-8 result. URL host
/// parsing percent-decodes before IDNA, so `%65xample.com`
/// and `example.com` are the same host.
fn percent_decode_host(value: &str) -> Option<String> {
    if !value.contains('%') {
        return Some(value.to_string());
    }
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = value.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// RFC 3492 punycode encoding of one label (without the
/// `xn--` prefix). Input is already lowercased; the caller
/// only invokes this for labels containing non-ASCII.
fn punycode_encode(label: &str) -> String {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    const INITIAL_BIAS: u32 = 72;
    const INITIAL_N: u32 = 128;
    fn adapt(mut delta: u32, num_points: u32, first: bool) -> u32 {
        delta = if first { delta / DAMP } else { delta / 2 };
        delta += delta / num_points;
        let mut k = 0;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k += BASE;
        }
        k + (((BASE - TMIN + 1) * delta) / (delta + SKEW))
    }
    fn digit(d: u32) -> char {
        if d < 26 {
            (b'a' + d as u8) as char
        } else {
            (b'0' + (d - 26) as u8) as char
        }
    }
    let chars: Vec<char> = label.chars().collect();
    let mut out: String = chars.iter().filter(|c| c.is_ascii()).collect();
    let basic = out.chars().count() as u32;
    if basic > 0 && (basic as usize) < chars.len() {
        out.push('-');
    }
    let mut n = INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = INITIAL_BIAS;
    let mut handled = basic;
    while (handled as usize) < chars.len() {
        let m = chars
            .iter()
            .map(|c| *c as u32)
            .filter(|cp| *cp >= n)
            .min()
            .unwrap_or(n);
        delta = delta.saturating_add((m - n).saturating_mul(handled + 1));
        n = m;
        for c in &chars {
            let cp = *c as u32;
            if cp < n {
                delta = delta.saturating_add(1);
            } else if cp == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    out.push(digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(digit(q));
                bias = adapt(delta, handled + 1, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.saturating_add(1);
        n = n.saturating_add(1);
    }
    out
}

/// Canonicalize one complete host label: percent-decode,
/// Unicode-lowercase, and punycode-encode when non-ASCII
/// (`münchen` -> `xn--mnchen-3ya`). ASCII labels pass
/// through lowercased. `None` on malformed percent escapes.
fn canonical_host_label(label: &str) -> Option<String> {
    let decoded = percent_decode_host(label)?;
    let lowered: String = decoded.chars().flat_map(|c| c.to_lowercase()).collect();
    if lowered.is_ascii() {
        Some(lowered)
    } else {
        Some(format!("xn--{}", punycode_encode(&lowered)))
    }
}

/// WHATWG IPv4 parsing: 1-4 dot-separated parts, each
/// decimal / octal (`0` prefix) / hex (`0x` prefix), the
/// last part spanning the remaining bytes. Returns the
/// canonical dotted-quad, or `None` when the input is not
/// an IPv4 address (including out-of-range parts, which
/// the URL parser rejects outright when the host ends in
/// a number — see `ends_in_number`).
fn parse_ipv4(host: &str) -> Option<String> {
    let mut parts: Vec<&str> = host.split('.').collect();
    if parts.last() == Some(&"") {
        if parts.len() == 1 {
            return None;
        }
        parts.pop();
    }
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut numbers: Vec<u64> = Vec::new();
    for part in &parts {
        if part.is_empty() {
            return None;
        }
        let (radix, digits) =
            if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
                (16, hex)
            } else if part.len() > 1 && part.starts_with('0') {
                (8, &part[1..])
            } else {
                (10, *part)
            };
        if digits.is_empty() {
            numbers.push(0);
            continue;
        }
        numbers.push(u64::from_str_radix(digits, radix).ok()?);
    }
    let last = *numbers.last()?;
    if numbers[..numbers.len() - 1].iter().any(|n| *n > 255) {
        return None;
    }
    let last_max: u64 = 256u64.pow((5 - numbers.len()) as u32);
    if last >= last_max {
        return None;
    }
    let mut ipv4: u64 = last;
    for (i, n) in numbers[..numbers.len() - 1].iter().enumerate() {
        ipv4 += n * 256u64.pow((3 - i) as u32);
    }
    Some(format!(
        "{}.{}.{}.{}",
        (ipv4 >> 24) & 0xff,
        (ipv4 >> 16) & 0xff,
        (ipv4 >> 8) & 0xff,
        ipv4 & 0xff
    ))
}

/// Whether a host's last label looks numeric (WHATWG
/// "ends in a number"): such hosts must parse as IPv4 or
/// the URL is invalid (`999.1.1.1` is not a domain).
fn ends_in_number(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    let last = match labels.last() {
        Some(&"") if labels.len() > 1 => labels[labels.len() - 2],
        Some(l) => l,
        None => return false,
    };
    if last.is_empty() {
        return false;
    }
    if last.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    let hex = last
        .strip_prefix("0x")
        .or_else(|| last.strip_prefix("0X"))
        .unwrap_or(last);
    !hex.is_empty()
        && (last.starts_with("0x") || last.starts_with("0X"))
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Canonicalize a concrete hostname (no brackets): map
/// ideographic dots to `.`, reject forbidden host code
/// points, canonicalize IPv4 forms, and IDNA-encode each
/// label. `None` when the host is invalid.
fn canonicalize_host(host: &str) -> Option<String> {
    if host.is_empty() {
        return Some(String::new());
    }
    let mapped: String = host
        .chars()
        .map(|c| match c {
            '\u{3002}' | '\u{ff0e}' | '\u{ff61}' => '.',
            c => c,
        })
        .collect();
    let decoded = percent_decode_host(&mapped)?;
    if decoded.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                ' ' | '#' | '/' | ':' | '<' | '>' | '?' | '@' | '[' | '\\' | ']' | '^' | '|'
            )
    }) {
        return None;
    }
    if ends_in_number(&decoded) {
        return parse_ipv4(&decoded);
    }
    let mut labels = Vec::new();
    for label in decoded.split('.') {
        labels.push(canonical_host_label(label)?);
    }
    Some(labels.join("."))
}

/// Parse an IPv6 literal body (inside `[...]`) into eight
/// 16-bit pieces, honouring `::` compression and an
/// IPv4 tail. `None` when invalid.
fn parse_ipv6(body: &str) -> Option<[u16; 8]> {
    fn parse_piece(text: &str) -> Option<u16> {
        if text.is_empty() || text.len() > 4 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u16::from_str_radix(text, 16).ok()
    }
    let mut head: Vec<u16> = Vec::new();
    let mut tail: Vec<u16> = Vec::new();
    let mut compressed = false;
    let mut rest = body;
    if let Some(stripped) = rest.strip_prefix("::") {
        compressed = true;
        rest = stripped;
        if rest.is_empty() {
            return Some([0; 8]);
        }
    } else if rest.starts_with(':') {
        return None;
    }
    let segments: Vec<&str> = rest.split(':').collect();
    // A leading `::` means every piece parsed is tail.
    let mut current = if compressed { &mut tail } else { &mut head };
    for (i, segment) in segments.iter().enumerate() {
        if segment.is_empty() {
            // `::` in the middle (split yields an empty piece).
            if compressed || i + 1 == segments.len() {
                return None;
            }
            compressed = true;
            current = &mut tail;
            continue;
        }
        if segment.contains('.') {
            if i + 1 != segments.len() {
                return None;
            }
            let v4 = parse_ipv4(segment)?;
            let octets: Vec<u16> = v4
                .split('.')
                .map(|o| o.parse::<u16>().unwrap_or(0))
                .collect();
            current.push((octets[0] << 8) | octets[1]);
            current.push((octets[2] << 8) | octets[3]);
            continue;
        }
        current.push(parse_piece(segment)?);
    }
    let total = head.len() + tail.len();
    if compressed {
        if total >= 8 {
            return None;
        }
    } else if total != 8 {
        return None;
    }
    let mut pieces = [0u16; 8];
    pieces[..head.len()].copy_from_slice(&head);
    pieces[8 - tail.len()..].copy_from_slice(&tail);
    Some(pieces)
}

/// Serialize IPv6 pieces the WHATWG way: lowercase hex,
/// longest run of two or more zero pieces compressed to
/// `::` (first such run wins ties).
fn serialize_ipv6(pieces: &[u16; 8]) -> String {
    let mut best: Option<(usize, usize)> = None;
    let mut i = 0;
    while i < 8 {
        if pieces[i] == 0 {
            let start = i;
            while i < 8 && pieces[i] == 0 {
                i += 1;
            }
            if i - start >= 2 && best.map(|(_, len)| i - start > len).unwrap_or(true) {
                best = Some((start, i - start));
            }
        } else {
            i += 1;
        }
    }
    let mut out = String::new();
    let mut i = 0;
    while i < 8 {
        if let Some((start, len)) = best {
            if i == start {
                // `::` replaces the run; the following piece
                // (if any) appends directly after it.
                out.push_str("::");
                i += len;
                if i >= 8 && !out.ends_with("::") {
                    out.push(':');
                }
                continue;
            }
        }
        if !out.is_empty() && !out.ends_with(':') {
            out.push(':');
        }
        out.push_str(&format!("{:x}", pieces[i]));
        i += 1;
    }
    if out.is_empty() {
        out.push_str("::");
    }
    out
}

/// Canonical bracketed IPv6 host (`[0:0::1]` -> `[::1]`),
/// or `None` when the literal is invalid.
fn canonicalize_ipv6_host(host: &str) -> Option<String> {
    let body = host.strip_prefix('[')?.strip_suffix(']')?;
    Some(format!("[{}]", serialize_ipv6(&parse_ipv6(body)?)))
}

fn is_dot_segment(seg: &str) -> bool {
    matches!(seg, "." | "%2e" | "%2E")
}
fn is_dot_dot_segment(seg: &str) -> bool {
    matches!(
        seg,
        ".." | ".%2e" | ".%2E" | "%2e." | "%2E." | "%2e%2e" | "%2E%2E"
    )
}

/// RFC 3986 dot-segment removal over `/`-separated segments.
/// Segments containing pattern syntax are left alone (only
/// exact `.`/`..` spellings are special).
fn remove_dot_segments(path: &str) -> String {
    if !path.contains('.') {
        return path.to_string();
    }
    let absolute = path.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    let mut trailing_slash = false;
    for (i, seg) in path.split('/').enumerate() {
        if i == 0 && seg.is_empty() && absolute {
            continue;
        }
        if is_dot_segment(seg) {
            trailing_slash = true;
        } else if is_dot_dot_segment(seg) {
            out.pop();
            trailing_slash = true;
        } else if seg.is_empty() {
            // Interior or trailing empty segment (// or final /).
            if i + 1 == path.split('/').count() {
                trailing_slash = true;
            } else {
                out.push(seg);
                trailing_slash = false;
            }
        } else {
            out.push(seg);
            trailing_slash = false;
        }
    }
    let mut result = String::new();
    if absolute {
        result.push('/');
    }
    result.push_str(&out.join("/"));
    if trailing_slash && !result.ends_with('/') {
        result.push('/');
    }
    if result.is_empty() && absolute {
        result.push('/');
    }
    result
}

/// Escape a concrete value so it can be embedded as fixed
/// pattern text (base-URL inheritance).
/// Dot-segment removal for a pathname *pattern*: a `..`
/// segment is dropped without popping a preceding group
/// segment (`/a/:id/../b` canonicalizes to `/a/:id/b`).
fn remove_dot_segments_pattern(path: &str) -> String {
    if !path.contains('.') {
        return path.to_string();
    }
    let absolute = path.starts_with('/');
    let segments: Vec<&str> = path.split('/').collect();
    let mut out: Vec<&str> = Vec::new();
    let mut trailing_slash = false;
    for (i, seg) in segments.iter().enumerate() {
        if i == 0 && seg.is_empty() && absolute {
            continue;
        }
        if is_dot_segment(seg) {
            trailing_slash = true;
        } else if is_dot_dot_segment(seg) {
            if let Some(last) = out.last() {
                if !last.contains([':', '*', '{', '}', '(', ')']) {
                    out.pop();
                }
            }
            trailing_slash = true;
        } else if seg.is_empty() {
            if i + 1 == segments.len() {
                trailing_slash = true;
            } else {
                out.push(seg);
                trailing_slash = false;
            }
        } else {
            out.push(seg);
            trailing_slash = false;
        }
    }
    let mut result = String::new();
    if absolute {
        result.push('/');
    }
    result.push_str(&out.join("/"));
    if trailing_slash && !result.ends_with('/') {
        result.push('/');
    }
    if result.is_empty() && absolute {
        result.push('/');
    }
    result
}

fn escape_fixed(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        if matches!(
            c,
            ':' | '*' | '{' | '}' | '(' | ')' | '+' | '?' | '|' | '\\'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Split a concrete URL into canonical component strings.
/// With a base, relative references resolve against it.
/// Without a base, a relative reference resolves against an
/// empty authority (spec `test`/`exec` behaviour: `foo`
/// becomes pathname `/foo` with empty protocol/hostname),
/// while `""`, `?query` and `#hash` alone have no match
/// target and return `None`.
pub fn split_url(input: &str, base: Option<&str>) -> Option<Vec<String>> {
    if has_scheme(input) {
        return split_url_absolute(input);
    }
    if let Some(base) = base {
        let resolved = resolve_relative(input, base)?;
        return split_url_absolute(&resolved);
    }
    if input.is_empty() || input.starts_with('?') || input.starts_with('#') {
        return None;
    }
    if let Some(rest) = input.strip_prefix("//") {
        return split_url_absolute(&format!("crabby-relative://{rest}")).map(|mut parts| {
            parts[0] = String::new();
            parts
        });
    }
    let (before_hash, hash) = match input.split_once('#') {
        Some((b, h)) => (b, h),
        None => (input, ""),
    };
    let (path, search) = match before_hash.split_once('?') {
        Some((p, s)) => (p, s),
        None => (before_hash, ""),
    };
    let pathname = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    Some(vec![
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        encode_concrete(&remove_dot_segments(&pathname), "^{}"),
        encode_concrete(search, ""),
        encode_concrete(hash, ""),
    ])
}

/// Split an absolute URL into canonical components, or
/// `None` when it is not a usable absolute URL (bad scheme,
/// whitespace in the host, non-numeric or out-of-range port).
pub fn split_url_absolute(input: &str) -> Option<Vec<String>> {
    if !has_scheme(input) {
        return None;
    }
    let (scheme_raw, rest_raw) = input.split_once(':')?;
    let scheme = scheme_raw.to_ascii_lowercase();
    // Special schemes treat backslash as slash.
    let rest_owned;
    let rest: &str = if is_special_scheme(&scheme) {
        rest_owned = rest_raw.replace('\\', "/");
        &rest_owned
    } else {
        rest_raw
    };
    let (authority, tail): (Option<&str>, &str) = if let Some(after) = rest.strip_prefix("//") {
        match after.find(['/', '?', '#']) {
            Some(at) => (Some(&after[..at]), &after[at..]),
            None => (Some(after), ""),
        }
    } else if is_special_scheme(&scheme) && scheme != "file" {
        // https:example.com/foo parses with an authority.
        let after = rest.trim_start_matches('/');
        match after.find(['/', '?', '#']) {
            Some(at) => (Some(&after[..at]), &after[at..]),
            None => (Some(after), ""),
        }
    } else {
        (None, rest)
    };
    let (username, password, hostname, port) = match authority {
        Some(authority) => {
            let (userinfo, hostport) = match authority.rsplit_once('@') {
                Some((ui, hp)) => (ui, hp),
                None => ("", authority),
            };
            let (username, password) = match userinfo.split_once(':') {
                Some((u, p)) => (u, p),
                None => (userinfo, ""),
            };
            let (hostname, port) = split_pattern_host_port(hostport);
            let hostname = if hostname.starts_with('[') {
                canonicalize_ipv6_host(hostname)?
            } else {
                canonicalize_host(hostname)?
            };
            let port = canonical_concrete_port(port, &scheme)?;
            (
                encode_concrete(username, "/:;=@[\\]^|"),
                encode_concrete(password, "/:;=@[\\]^|"),
                hostname,
                port,
            )
        }
        None => (String::new(), String::new(), String::new(), String::new()),
    };
    let (before_hash, hash) = match tail.split_once('#') {
        Some((b, h)) => (b, h),
        None => (tail, ""),
    };
    let (pathname, search) = match before_hash.split_once('?') {
        Some((p, s)) => (p, s),
        None => (before_hash, ""),
    };
    let pathname = if pathname.is_empty() && authority.is_some() {
        "/".to_string()
    } else if authority.is_some() || scheme == "file" {
        remove_dot_segments(pathname)
    } else {
        pathname.to_string()
    };
    Some(vec![
        scheme,
        username,
        password,
        hostname,
        port,
        encode_concrete(&pathname, "^{}"),
        encode_concrete(search, ""),
        encode_concrete(hash, ""),
    ])
}

fn canonical_concrete_port(port: &str, scheme: &str) -> Option<String> {
    if port.is_empty() {
        return Some(String::new());
    }
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value: u32 = port.trim_start_matches('0').parse().unwrap_or(0);
    if value > 65535 {
        return None;
    }
    let text = value.to_string();
    if default_port(scheme) == Some(text.as_str()) {
        return Some(String::new());
    }
    Some(text)
}

fn split_host_port(hostport: &str) -> (&str, &str) {
    if let Some(rest) = hostport.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = &hostport[..end + 2];
            let port = hostport[end + 2..].strip_prefix(':').unwrap_or("");
            return (host, port);
        }
        return (hostport, "");
    }
    match hostport.rfind(':') {
        Some(at) if at > 0 => (&hostport[..at], &hostport[at + 1..]),
        _ => (hostport, ""),
    }
}

/// Resolve a relative reference against a base URL string
/// (RFC 3986 merge + dot-segment removal for the path).
pub fn resolve_relative(input: &str, base: &str) -> Option<String> {
    if has_scheme(input) {
        return Some(input.to_string());
    }
    let base_parts = split_url_absolute(base)?;
    let protocol = &base_parts[0];
    let userinfo = if base_parts[1].is_empty() && base_parts[2].is_empty() {
        String::new()
    } else if base_parts[2].is_empty() {
        format!("{}@", base_parts[1])
    } else {
        format!("{}:{}@", base_parts[1], base_parts[2])
    };
    let authority = if base_parts[4].is_empty() {
        format!("{userinfo}{}", base_parts[3])
    } else {
        format!("{userinfo}{}:{}", base_parts[3], base_parts[4])
    };
    let has_authority = !base_parts[3].is_empty() || is_special_scheme(protocol);
    let prefix = if has_authority {
        format!("{protocol}://{authority}")
    } else {
        format!("{protocol}:")
    };
    if let Some(rest) = input.strip_prefix("//") {
        return Some(format!("{protocol}://{rest}"));
    }
    if input.starts_with('/') {
        return Some(format!("{prefix}{}", remove_dot_segments(input)));
    }
    if input.is_empty() {
        return Some(base.to_string());
    }
    if input.starts_with('?') {
        return Some(format!("{prefix}{}{input}", base_parts[5]));
    }
    if input.starts_with('#') {
        let search = if base_parts[6].is_empty() {
            String::new()
        } else {
            format!("?{}", base_parts[6])
        };
        return Some(format!("{prefix}{}{search}{input}", base_parts[5]));
    }
    let base_path = &base_parts[5];
    let dir = match base_path.rfind('/') {
        Some(at) => &base_path[..at + 1],
        None => "/",
    };
    let (path_part, suffix) = match input.find(['?', '#']) {
        Some(at) => (&input[..at], &input[at..]),
        None => (input, ""),
    };
    let merged = remove_dot_segments(&format!("{dir}{path_part}"));
    Some(format!("{prefix}{merged}{suffix}"))
}

/// Resolve an init-dictionary `test`/`exec` input to concrete
/// component strings. Missing structural components inherit
/// from `base_url` under the same rule as pattern
/// construction; the rest are empty strings (an omitted
/// pathname stays `""`, it does not become `"/"`).
pub fn split_init_input(init: &UrlPatternInit) -> Option<Vec<String>> {
    let base_parts = match &init.base_url {
        Some(base) => Some(split_url_absolute(base)?),
        None => None,
    };
    let mut parts: Vec<String> = vec![String::new(); 8];
    let first_specified = STRUCTURAL.iter().position(|name| init.get(name).is_some());
    for (pos, name) in STRUCTURAL.iter().enumerate() {
        let index = component_index(name);
        if let Some(value) = init.get(name) {
            parts[index] = value.to_string();
        } else if first_specified.map(|first| pos < first).unwrap_or(true) {
            if let Some(base) = &base_parts {
                parts[index] = base[index].clone();
            }
        }
    }
    parts[1] = init.username.clone().unwrap_or_default();
    parts[2] = init.password.clone().unwrap_or_default();
    // Relative pathname resolves against the base directory.
    if init.pathname.is_some() {
        if let Some(base) = &base_parts {
            let path = parts[5].clone();
            if !path.starts_with('/') && !path.is_empty() {
                let dir = match base[5].rfind('/') {
                    Some(at) => &base[5][..at + 1],
                    None => "/",
                };
                parts[5] = format!("{dir}{path}");
            }
        }
    }
    parts[0] = parts[0].trim_end_matches(':').to_ascii_lowercase();
    parts[3] = if parts[3].starts_with('[') {
        canonicalize_ipv6_host(&parts[3].clone())?
    } else {
        canonicalize_host(&parts[3].clone())?
    };
    parts[4] = canonical_concrete_port(&parts[4].clone(), &parts[0].clone())?;
    parts[5] = encode_concrete(&remove_dot_segments(&parts[5].clone()), "^{}");
    parts[6] = encode_concrete(
        parts[6]
            .strip_prefix('?')
            .unwrap_or(&parts[6])
            .to_string()
            .as_str(),
        "",
    );
    parts[7] = encode_concrete(
        parts[7]
            .strip_prefix('#')
            .unwrap_or(&parts[7])
            .to_string()
            .as_str(),
        "",
    );
    parts[1] = encode_concrete(&parts[1].clone(), "/:;=@[\\]^|");
    parts[2] = encode_concrete(&parts[2].clone(), "/:;=@[\\]^|");
    Some(parts)
}

#[derive(Clone, Debug)]
enum Token {
    /// Fixed text, escapes retained as written.
    Fixed(String),
    Group {
        name: String,
        /// Custom regex source; `None` = component default
        /// (or `.*` for a wildcard, flagged by `wildcard`).
        regex: Option<String>,
        wildcard: bool,
        modifier: Option<char>,
    },
    Brace {
        inner: Vec<Token>,
        modifier: Option<char>,
    },
}

#[derive(Default)]
struct ParseState {
    wildcard: usize,
    names: Vec<String>,
    has_regexp: bool,
}

fn is_name_start(c: char) -> bool {
    c.is_alphabetic() || c == '_' || c == '$'
}
fn is_name_char(c: char) -> bool {
    // Identifier_Continue approximation: alphanumeric, `_`,
    // `$`, ZWNJ/ZWJ, and combining-mark blocks (a decomposed
    // group name like `cafe\u{301}` is one identifier).
    c.is_alphanumeric()
        || matches!(c, '_' | '$' | '\u{200c}' | '\u{200d}')
        || matches!(c as u32, 0x0300..=0x036f | 0x1ab0..=0x1aff | 0x1dc0..=0x1dff | 0x20d0..=0x20ff | 0xfe20..=0xfe2f)
}

/// Parse one component pattern into tokens, validating group
/// names (identifier, no duplicates within the component),
/// modifiers (only directly after a group, never doubled),
/// braces, escapes and custom-regex groups.
fn parse_tokens(
    component: &str,
    pattern: &str,
    state: &mut ParseState,
    depth: usize,
) -> Result<Vec<Token>, String> {
    if depth > 16 {
        return Err("URLPattern: pattern nested too deeply".into());
    }
    if component == "hostname"
        && pattern.starts_with('[')
        && pattern.ends_with(']')
        && pattern.len() > 2
    {
        return Ok(vec![Token::Fixed(pattern.to_string())]);
    }
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens: Vec<Token> = Vec::new();
    let mut fixed = String::new();
    let mut i = 0;
    let flush = |fixed: &mut String, tokens: &mut Vec<Token>| {
        if !fixed.is_empty() {
            tokens.push(Token::Fixed(std::mem::take(fixed)));
        }
    };
    while i < chars.len() {
        match chars[i] {
            '\\' => {
                if i + 1 >= chars.len() {
                    return Err("URLPattern: trailing backslash in pattern".into());
                }
                fixed.push('\\');
                fixed.push(chars[i + 1]);
                i += 2;
            }
            ':' => {
                let start = i + 1;
                if start >= chars.len() || !is_name_start(chars[start]) {
                    return Err(format!(
                        "URLPattern: ':' must be followed by a group name in '{pattern}'"
                    ));
                }
                let mut j = start;
                while j < chars.len() && is_name_char(chars[j]) {
                    j += 1;
                }
                let name: String = chars[start..j].iter().collect();
                if state.names.contains(&name) {
                    return Err(format!(
                        "URLPattern: duplicate group name '{name}' in {component} pattern"
                    ));
                }
                state.names.push(name.clone());
                let (regex, next) = if j < chars.len() && chars[j] == '(' {
                    let (text, after) = read_balanced(&chars, j)?;
                    validate_custom_regex(&text)?;
                    state.has_regexp = true;
                    (Some(text), after)
                } else {
                    (None, j)
                };
                flush(&mut fixed, &mut tokens);
                let (modifier, after) = read_modifier(&chars, next, pattern)?;
                tokens.push(Token::Group {
                    name,
                    regex,
                    wildcard: false,
                    modifier,
                });
                i = after;
            }
            '*' => {
                let name = state.wildcard.to_string();
                state.wildcard += 1;
                flush(&mut fixed, &mut tokens);
                let (modifier, after) = read_modifier(&chars, i + 1, pattern)?;
                tokens.push(Token::Group {
                    name,
                    regex: None,
                    wildcard: true,
                    modifier,
                });
                i = after;
            }
            '(' => {
                let (text, after) = read_balanced(&chars, i)?;
                validate_custom_regex(&text)?;
                state.has_regexp = true;
                let name = state.wildcard.to_string();
                state.wildcard += 1;
                flush(&mut fixed, &mut tokens);
                let (modifier, after) = read_modifier(&chars, after, pattern)?;
                tokens.push(Token::Group {
                    name,
                    regex: Some(text),
                    wildcard: false,
                    modifier,
                });
                i = after;
            }
            '{' => {
                let (inner_text, after) = read_brace_group(&chars, i)?;
                let inner = parse_tokens(component, &inner_text, state, depth + 1)?;
                flush(&mut fixed, &mut tokens);
                let (modifier, after) = read_modifier(&chars, after, pattern)?;
                tokens.push(Token::Brace { inner, modifier });
                i = after;
            }
            '}' => {
                return Err(format!("URLPattern: unmatched '}}' in '{pattern}'"));
            }
            '?' | '+' => {
                return Err(format!(
                    "URLPattern: modifier '{}' must follow a group in '{pattern}'",
                    chars[i]
                ));
            }
            c => {
                fixed.push(c);
                i += 1;
            }
        }
    }
    flush(&mut fixed, &mut tokens);
    Ok(tokens)
}

fn read_modifier(
    chars: &[char],
    at: usize,
    pattern: &str,
) -> Result<(Option<char>, usize), String> {
    if at < chars.len() && matches!(chars[at], '?' | '+' | '*') {
        // `*` after a group is the repeat modifier only when
        // it is not itself starting a wildcard capture with
        // following fixed text glued on; the spec grammar
        // always reads it as the modifier here.
        if at + 1 < chars.len() && matches!(chars[at + 1], '?' | '+') {
            return Err(format!("URLPattern: doubled modifier in '{pattern}'"));
        }
        Ok((Some(chars[at]), at + 1))
    } else {
        Ok((None, at))
    }
}

/// A custom regex group must be non-empty ASCII, contain no
/// unnamed capturing group and no numeric backreference
/// (named groups, non-capturing groups and lookaround are
/// allowed, per spec).
fn validate_custom_regex(text: &str) -> Result<(), String> {
    if text.is_empty() {
        return Err("URLPattern: empty custom regex group".into());
    }
    if !text.is_ascii() {
        return Err("URLPattern: custom regex group must be ASCII".into());
    }
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' => {
                if i + 1 < chars.len() && chars[i + 1].is_ascii_digit() && chars[i + 1] != '0' {
                    return Err("URLPattern: numeric backreference in custom regex group".into());
                }
                i += 2;
            }
            '(' => {
                let ok = i + 1 < chars.len()
                    && chars[i + 1] == '?'
                    && i + 2 < chars.len()
                    && (matches!(chars[i + 2], ':' | '=' | '!')
                        || (chars[i + 2] == '<'
                            && i + 3 < chars.len()
                            && (matches!(chars[i + 3], '=' | '!') || is_name_start(chars[i + 3]))));
                if !ok {
                    return Err("URLPattern: unnamed capturing group in custom regex group".into());
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    Ok(())
}

/// Count named capturing groups inside a custom regex (they
/// occupy capture ordinals in the compiled matcher).
fn inner_capture_count(text: &str) -> usize {
    let chars: Vec<char> = text.chars().collect();
    let mut count = 0;
    let mut i = 0;
    while i + 3 < chars.len() {
        if chars[i] == '\\' {
            i += 2;
            continue;
        }
        if chars[i] == '('
            && chars[i + 1] == '?'
            && chars[i + 2] == '<'
            && is_name_start(chars[i + 3])
        {
            count += 1;
        }
        i += 1;
    }
    count
}

/// Rewrite named groups in a repeated copy of a custom regex
/// to non-capturing groups (the regex engine rejects
/// duplicate names; `\k<name>` still refers to the first).
fn dename_regex(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            out.push(chars[i]);
            out.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if chars[i] == '('
            && i + 3 < chars.len()
            && chars[i + 1] == '?'
            && chars[i + 2] == '<'
            && is_name_start(chars[i + 3])
        {
            let mut j = i + 3;
            while j < chars.len() && chars[j] != '>' {
                j += 1;
            }
            out.push_str("(?:");
            i = j + 1;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn default_group_regex(component: &str) -> &'static str {
    match component {
        "pathname" => "[^/]+?",
        "hostname" => "[^.]+?",
        "protocol" => "[^:]+?",
        "port" => "[0-9]+?",
        _ => ".+?",
    }
}

fn prefix_char(component: &str) -> Option<char> {
    match component {
        "pathname" => Some('/'),
        "hostname" => Some('.'),
        _ => None,
    }
}

fn push_escaped(out: &mut String, c: char) {
    if ".+*?()|[]{}^$#&-~\\".contains(c) {
        out.push('\\');
    }
    out.push(c);
}

/// Emit fixed pattern text as regex source.
fn emit_fixed(text: &str, out: &mut String) {
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                push_escaped(out, next);
            }
        } else {
            push_escaped(out, c);
        }
    }
}

#[derive(Default)]
struct Emitter {
    ordinal: usize,
    names: Vec<(String, usize)>,
}

impl Emitter {
    fn capture_name(&mut self, display: &str, regex: Option<&str>) -> String {
        let synthetic = format!("__crabby_g{}", self.ordinal);
        self.names.push((display.to_string(), self.ordinal));
        self.ordinal += 1 + regex.map(inner_capture_count).unwrap_or(0);
        synthetic
    }

    fn emit_tokens(&mut self, component: &str, tokens: &[Token], out: &mut String) {
        let mut index = 0;
        while index < tokens.len() {
            match &tokens[index] {
                Token::Fixed(text) => {
                    // A following modified group may claim the
                    // trailing prefix character (`/` or `.`).
                    let mut text = text.as_str();
                    let mut prefix = String::new();
                    if let Some(Token::Group {
                        modifier: Some(_), ..
                    }) = tokens.get(index + 1)
                    {
                        if let Some(pc) = prefix_char(component) {
                            if text.ends_with(pc) && !text.ends_with(&format!("\\{pc}")) {
                                prefix = pc.to_string();
                                text = &text[..text.len() - pc.len_utf8()];
                            }
                        }
                    }
                    emit_fixed(text, out);
                    if !prefix.is_empty() {
                        if let Token::Group {
                            name,
                            regex,
                            wildcard,
                            modifier,
                        } = &tokens[index + 1]
                        {
                            self.emit_group(
                                component,
                                name,
                                regex.as_deref(),
                                *wildcard,
                                *modifier,
                                &prefix,
                                out,
                            );
                            index += 2;
                            continue;
                        }
                    }
                    index += 1;
                }
                Token::Group {
                    name,
                    regex,
                    wildcard,
                    modifier,
                } => {
                    self.emit_group(
                        component,
                        name,
                        regex.as_deref(),
                        *wildcard,
                        *modifier,
                        "",
                        out,
                    );
                    index += 1;
                }
                Token::Brace { inner, modifier } => {
                    self.emit_brace(component, inner, *modifier, out);
                    index += 1;
                }
            }
        }
    }

    fn group_value(&self, component: &str, regex: Option<&str>, wildcard: bool) -> String {
        if wildcard {
            ".*".to_string()
        } else if let Some(text) = regex {
            text.to_string()
        } else {
            default_group_regex(component).to_string()
        }
    }

    fn emit_group(
        &mut self,
        component: &str,
        name: &str,
        regex: Option<&str>,
        wildcard: bool,
        modifier: Option<char>,
        prefix: &str,
        out: &mut String,
    ) {
        let value = self.group_value(component, regex, wildcard);
        let synthetic = self.capture_name(name, regex);
        let mut prefix_re = String::new();
        for c in prefix.chars() {
            push_escaped(&mut prefix_re, c);
        }
        match modifier {
            None => {
                out.push_str(&format!("(?<{synthetic}>{value})"));
            }
            Some('?') => {
                if prefix.is_empty() {
                    out.push_str(&format!("(?<{synthetic}>{value})?"));
                } else {
                    out.push_str(&format!("(?:{prefix_re}(?<{synthetic}>{value}))?"));
                }
            }
            Some(modifier @ ('+' | '*')) => {
                // Repeated capture joins repetitions with the
                // prefix delimiter: `:id+` captures `a/b/c`.
                let repeat_value = dename_regex(&value);
                let joined = if prefix.is_empty() {
                    format!("(?:{value})(?:(?:{repeat_value}))*")
                } else {
                    format!("(?:{value})(?:{prefix_re}(?:{repeat_value}))*")
                };
                if modifier == '+' {
                    out.push_str(&format!("{prefix_re}(?<{synthetic}>{joined})"));
                } else if prefix.is_empty() {
                    out.push_str(&format!("(?<{synthetic}>{joined})?"));
                } else {
                    out.push_str(&format!("(?:{prefix_re}(?<{synthetic}>{joined}))?"));
                }
            }
            _ => unreachable!(),
        }
    }

    fn emit_brace(
        &mut self,
        component: &str,
        inner: &[Token],
        modifier: Option<char>,
        out: &mut String,
    ) {
        // A repeated brace holding one group plus fixed
        // prefix/suffix captures the joined repetitions:
        // `{/:id}+` captures `a/b`, `{:sub.}+` captures `a.b`.
        if matches!(modifier, Some('+' | '*')) {
            let mut prefix = String::new();
            let mut suffix = String::new();
            let mut group: Option<(&str, Option<&str>, bool)> = None;
            let mut simple = true;
            for token in inner {
                match token {
                    Token::Fixed(text) => {
                        if group.is_none() {
                            prefix.push_str(text);
                        } else {
                            suffix.push_str(text);
                        }
                    }
                    Token::Group {
                        name,
                        regex,
                        wildcard,
                        modifier: None,
                    } if group.is_none() => {
                        group = Some((name, regex.as_deref(), *wildcard));
                    }
                    _ => simple = false,
                }
            }
            if simple {
                if let Some((name, regex, wildcard)) = group {
                    let value = self.group_value(component, regex, wildcard);
                    let synthetic = self.capture_name(name, regex);
                    let mut prefix_re = String::new();
                    emit_fixed(&prefix, &mut prefix_re);
                    let mut suffix_re = String::new();
                    emit_fixed(&suffix, &mut suffix_re);
                    let repeat_value = dename_regex(&value);
                    let joined =
                        format!("(?:{value})(?:{suffix_re}{prefix_re}(?:{repeat_value}))*");
                    if modifier == Some('+') {
                        out.push_str(&format!("{prefix_re}(?<{synthetic}>{joined}){suffix_re}"));
                    } else {
                        out.push_str(&format!(
                            "(?:{prefix_re}(?<{synthetic}>{joined}){suffix_re})?"
                        ));
                    }
                    return;
                }
            }
        }
        let mut inner_re = String::new();
        self.emit_tokens(component, inner, &mut inner_re);
        match modifier {
            None => out.push_str(&format!("(?:{inner_re})")),
            Some(m) => out.push_str(&format!("(?:{inner_re}){m}")),
        }
    }
}

/// Read `(...)` starting at `at`, honouring escapes and
/// character classes. Returns inner text + index past `)`.
fn read_balanced(chars: &[char], at: usize) -> Result<(String, usize), String> {
    let mut depth = 0i32;
    let mut in_class = false;
    let mut inner = String::new();
    let mut i = at;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            if depth >= 1 {
                inner.push(c);
                inner.push(chars[i + 1]);
            }
            i += 2;
            continue;
        }
        match c {
            '[' => {
                in_class = true;
                if depth >= 1 {
                    inner.push(c);
                }
            }
            ']' => {
                in_class = false;
                if depth >= 1 {
                    inner.push(c);
                }
            }
            '(' if !in_class => {
                depth += 1;
                if depth > 1 {
                    inner.push(c);
                }
            }
            ')' if !in_class => {
                depth -= 1;
                if depth == 0 {
                    return Ok((inner, i + 1));
                }
                inner.push(c);
            }
            _ => {
                if depth >= 1 {
                    inner.push(c);
                }
            }
        }
        i += 1;
    }
    Err("URLPattern: unbalanced '(' in pattern".into())
}

/// Read `{...}` starting at `at`. Braces inside a custom
/// regex group (e.g. `\d{2}`) do not nest.
fn read_brace_group(chars: &[char], at: usize) -> Result<(String, usize), String> {
    let mut depth = 0i32;
    let mut paren_depth = 0i32;
    let mut in_class = false;
    let mut inner = String::new();
    let mut i = at;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            if depth >= 1 {
                inner.push(c);
                inner.push(chars[i + 1]);
            }
            i += 2;
            continue;
        }
        match c {
            '[' if paren_depth > 0 => {
                in_class = true;
                inner.push(c);
            }
            ']' if paren_depth > 0 => {
                in_class = false;
                inner.push(c);
            }
            '(' if !in_class => {
                paren_depth += 1;
                if depth >= 1 {
                    inner.push(c);
                }
            }
            ')' if !in_class && paren_depth > 0 => {
                paren_depth -= 1;
                inner.push(c);
            }
            '{' if paren_depth == 0 => {
                depth += 1;
                if depth > 1 {
                    inner.push(c);
                }
            }
            '}' if paren_depth == 0 => {
                depth -= 1;
                if depth == 0 {
                    return Ok((inner, i + 1));
                }
                inner.push(c);
            }
            _ => {
                if depth >= 1 {
                    inner.push(c);
                }
            }
        }
        i += 1;
    }
    Err("URLPattern: unbalanced '{' in pattern".into())
}

/// Canonical pattern text for one component: strip a leading
/// delimiter the init form tolerates (`https:`, `?q`, `#h`),
/// lowercase protocol/hostname fixed text (group names keep
/// their case), percent-encode literal text the way URL
/// parsing would, remove dot segments from the pathname,
/// and normalize a literal port (default port becomes `""`
/// when the protocol is a literal with that default).
fn canonicalize_pattern(
    component: &str,
    raw: &str,
    literal_protocol: Option<&str>,
) -> Result<String, String> {
    let mut text = raw.to_string();
    match component {
        "protocol" => {
            if let Some(stripped) = text.strip_suffix(':') {
                if !stripped.ends_with('\\') {
                    text = stripped.to_string();
                }
            }
        }
        "search" => {
            if let Some(stripped) = text.strip_prefix('?') {
                text = stripped.to_string();
            }
        }
        "hash" => {
            if let Some(stripped) = text.strip_prefix('#') {
                text = stripped.to_string();
            }
        }
        _ => {}
    }
    if component == "port" && !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        if let Some(protocol) = literal_protocol {
            if default_port(protocol) == Some(text.as_str()) {
                return Ok(String::new());
            }
        }
        let stripped = text.trim_start_matches('0');
        return Ok(if stripped.is_empty() {
            "0".to_string()
        } else {
            stripped.to_string()
        });
    }
    if component == "hostname" && text.starts_with('[') {
        return canonicalize_ipv6_host(&text)
            .ok_or_else(|| format!("URLPattern: invalid IPv6 hostname pattern '{text}'"));
    }
    // Validate + rebuild fixed text canonically. Group,
    // wildcard, brace and modifier syntax is preserved.
    let mut state = ParseState::default();
    let tokens = parse_tokens(component, &text, &mut state, 0)?;
    let mut out = String::new();
    if component == "hostname" {
        write_canonical_hostname(&tokens, &mut out)?;
        // A wholly literal hostname that ends in a number
        // must be a valid IPv4 address and canonicalizes
        // (`127.1` -> `127.0.0.1`, `0x7f.1` likewise).
        if tokens.len() == 1 && matches!(tokens[0], Token::Fixed(_)) && ends_in_number(&out) {
            return parse_ipv4(&out)
                .ok_or_else(|| format!("URLPattern: invalid IPv4 hostname pattern '{text}'"));
        }
    } else {
        write_canonical_tokens(component, &tokens, &mut out);
    }
    if component == "pathname" && !out.contains('(') && !out.contains('{') {
        out = remove_dot_segments_pattern(&out);
    }
    Ok(out)
}

/// Extra percent-encode set for fixed pattern text, per
/// component, mirroring the concrete-value encoding so a
/// literal pattern and a concrete URL canonicalize alike:
/// pathname encodes `^`/`{}` but keeps `|`; search/hash
/// keep `^|{}`; username/password encode the userinfo set.
fn fixed_encode_set(component: &str) -> &'static str {
    match component {
        "pathname" => "^{}",
        "username" | "password" => "/:;=@[\\]^|",
        _ => "",
    }
}

fn write_canonical_tokens(component: &str, tokens: &[Token], out: &mut String) {
    let encode_set = fixed_encode_set(component);
    for token in tokens {
        match token {
            Token::Fixed(text) => {
                let mut chars = text.chars();
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        match chars.next() {
                            Some(next)
                                if matches!(
                                    next,
                                    ':' | '*' | '{' | '}' | '(' | ')' | '+' | '?' | '|' | '\\'
                                ) =>
                            {
                                out.push('\\');
                                out.push(next);
                            }
                            Some(next) => {
                                out.push_str(&encode_concrete(&next.to_string(), encode_set));
                            }
                            None => {}
                        }
                    } else if component == "protocol" {
                        out.push_str(&encode_concrete(
                            &c.to_ascii_lowercase().to_string(),
                            encode_set,
                        ));
                    } else {
                        out.push_str(&encode_concrete(&c.to_string(), encode_set));
                    }
                }
            }
            Token::Group {
                name,
                regex,
                wildcard,
                modifier,
            } => {
                if *wildcard {
                    out.push('*');
                } else if regex.is_some() && name.bytes().all(|b| b.is_ascii_digit()) {
                    out.push_str(&format!("({})", regex.as_deref().unwrap_or("")));
                } else {
                    out.push(':');
                    out.push_str(name);
                    if let Some(regex) = regex {
                        out.push_str(&format!("({regex})"));
                    }
                }
                if let Some(m) = modifier {
                    out.push(*m);
                }
            }
            Token::Brace { inner, modifier } => {
                out.push('{');
                write_canonical_tokens(component, inner, out);
                out.push('}');
                if let Some(m) = modifier {
                    out.push(*m);
                }
            }
        }
    }
}

/// Canonical hostname pattern text: fixed labels that are
/// complete (bounded by dots or the pattern edges, not
/// glued to a group) are percent-decoded, lowercased and
/// IDNA/punycode-encoded, so `münchen.de`, `%6dünchen.de`
/// and `xn--mnchen-3ya.de` are the same pattern. A partial
/// label glued to a group (`mün:sub`) cannot be punycoded
/// without knowing the captured text; it percent-encodes
/// (documented limit). Forbidden host code points in fixed
/// text are a constructor error, never a silent no-match.
fn write_canonical_hostname(tokens: &[Token], out: &mut String) -> Result<(), String> {
    for (index, token) in tokens.iter().enumerate() {
        match token {
            Token::Fixed(text) => {
                let segments: Vec<&str> = text
                    .split(['.', '\u{3002}', '\u{ff0e}', '\u{ff61}'])
                    .collect();
                for (seg_index, segment) in segments.iter().enumerate() {
                    if seg_index > 0 {
                        out.push('.');
                    }
                    if segment.is_empty() {
                        continue;
                    }
                    if segment.contains('\\') {
                        // Escaped syntax in a label: keep the
                        // escape, lowercase/encode the rest.
                        let mut chars = segment.chars();
                        while let Some(c) = chars.next() {
                            if c == '\\' {
                                match chars.next() {
                                    Some(next) => {
                                        out.push('\\');
                                        out.push(next);
                                    }
                                    None => {}
                                }
                            } else {
                                out.push_str(&encode_concrete(
                                    &c.to_ascii_lowercase().to_string(),
                                    "",
                                ));
                            }
                        }
                        continue;
                    }
                    if segment.chars().any(|c| {
                        c.is_control()
                            || matches!(
                                c,
                                ' ' | '#' | '/' | '<' | '>' | '?' | '@' | '[' | ']' | '^' | '|'
                            )
                    }) {
                        return Err(format!(
                            "URLPattern: forbidden character in hostname pattern '{segment}'"
                        ));
                    }
                    let complete_left = seg_index > 0 || index == 0;
                    let complete_right =
                        seg_index + 1 < segments.len() || index + 1 == tokens.len();
                    if complete_left && complete_right {
                        let label = canonical_host_label(segment).ok_or_else(|| {
                            format!("URLPattern: invalid hostname label '{segment}'")
                        })?;
                        out.push_str(&label);
                    } else {
                        let decoded = percent_decode_host(segment).ok_or_else(|| {
                            format!("URLPattern: invalid hostname label '{segment}'")
                        })?;
                        let lowered: String =
                            decoded.chars().flat_map(|c| c.to_lowercase()).collect();
                        out.push_str(&encode_concrete(&lowered, ""));
                    }
                }
            }
            Token::Group {
                name,
                regex,
                wildcard,
                modifier,
            } => {
                if *wildcard {
                    out.push('*');
                } else if regex.is_some() && name.bytes().all(|b| b.is_ascii_digit()) {
                    out.push_str(&format!("({})", regex.as_deref().unwrap_or("")));
                } else {
                    out.push(':');
                    out.push_str(name);
                    if let Some(regex) = regex {
                        out.push_str(&format!("({regex})"));
                    }
                }
                if let Some(m) = modifier {
                    out.push(*m);
                }
            }
            Token::Brace { inner, modifier } => {
                out.push('{');
                write_canonical_hostname(inner, out)?;
                out.push('}');
                if let Some(m) = modifier {
                    out.push(*m);
                }
            }
        }
    }
    Ok(())
}

/// The literal protocol value when the protocol pattern is
/// plain fixed text (for default-port canonicalization).
fn literal_protocol(pattern: &str) -> Option<String> {
    let text = pattern.strip_suffix(':').unwrap_or(pattern);
    if text
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        && !text.is_empty()
    {
        Some(text.to_ascii_lowercase())
    } else {
        None
    }
}

impl UrlPattern {
    /// Compile from an init dictionary. Components left open
    /// inherit from `base_url` when they are more specific
    /// than the least specific component supplied (username
    /// and password never inherit); the rest are `*`. A
    /// relative pathname resolves against the base directory.
    pub fn from_init(init: &UrlPatternInit) -> Result<UrlPattern, String> {
        let mut init = init.clone();
        if let Some(base) = init.base_url.clone() {
            let base_parts = split_url_absolute(&base)
                .ok_or_else(|| format!("URLPattern: invalid base URL '{base}'"))?;
            // Relative pathname resolution (before inheritance
            // bookkeeping: pathname counts as supplied).
            if let Some(path) = init.pathname.clone() {
                if !path.is_empty()
                    && !path.starts_with('/')
                    && !path.starts_with(['*', ':', '{', '('])
                {
                    let dir = match base_parts[5].rfind('/') {
                        Some(at) => &base_parts[5][..at + 1],
                        None => "/",
                    };
                    init.pathname = Some(format!("{dir}{path}"));
                }
            }
            let first_specified = STRUCTURAL.iter().position(|name| init.get(name).is_some());
            for (pos, name) in STRUCTURAL.iter().enumerate() {
                if init.get(name).is_none()
                    && first_specified.map(|first| pos < first).unwrap_or(true)
                {
                    let value = escape_fixed(&base_parts[component_index(name)]);
                    init.set(name, value);
                }
            }
        }
        let protocol_literal = init.protocol.as_deref().and_then(literal_protocol);
        let mut components = Vec::new();
        let mut has_regexp_groups = false;
        for name in COMPONENTS {
            let raw = init.get(name).unwrap_or("*");
            let pattern = canonicalize_pattern(name, raw, protocol_literal.as_deref())?;
            let (component, has_regexp) = Component::compile(name, &pattern, init.ignore_case)?;
            has_regexp_groups |= has_regexp;
            components.push(component);
        }
        Ok(UrlPattern {
            components,
            has_regexp_groups,
            ignore_case: init.ignore_case,
        })
    }

    /// Compile from a pattern string, optionally against a
    /// base URL for relative patterns.
    pub fn from_string(pattern: &str, base: Option<&str>) -> Result<UrlPattern, String> {
        Self::from_string_with_options(pattern, base, false)
    }

    pub fn from_string_with_options(
        pattern: &str,
        base: Option<&str>,
        ignore_case: bool,
    ) -> Result<UrlPattern, String> {
        // Escaped protocol colon: `about\:blank`.
        if let Some(at) = find_escaped_colon(pattern) {
            let (protocol, rest) = (&pattern[..at], &pattern[at + 2..]);
            if !protocol.contains(['/', '?', '#']) {
                return Self::from_opaque(protocol, rest, ignore_case);
            }
        }
        if let Some(colon) = find_protocol_colon(pattern) {
            let protocol = &pattern[..colon];
            let rest = &pattern[colon + 1..];
            if rest.starts_with("//") {
                let parts = split_pattern(pattern)
                    .ok_or_else(|| format!("URLPattern: invalid pattern '{pattern}'"))?;
                return Self::from_parts(parts, ignore_case);
            }
            let plain_special = literal_protocol(protocol)
                .map(|p| is_special_scheme(&p))
                .unwrap_or(false);
            if plain_special && base.is_some() {
                // `https:foo` against a base is a relative
                // pathname pattern, not an absolute one.
                return Self::from_relative(pattern, base.unwrap(), ignore_case);
            }
            if rest.starts_with([':', '{', '*', '(']) && !plain_special {
                return Self::from_opaque(protocol, rest, ignore_case);
            }
            return Err(format!(
                "URLPattern: '{pattern}' is not an absolute URL pattern \
                 (escape the protocol colon, e.g. 'about\\:blank', \
                 or supply a base URL)"
            ));
        }
        if let Some(base) = base {
            return Self::from_relative(pattern, base, ignore_case);
        }
        if pattern.starts_with('/') {
            // Pathname-only pattern: everything else wild.
            // (The spec constructor throws here; accepting is
            // a documented, more permissive divergence.)
            let (pathname, search, hash) = split_tail(pattern);
            return UrlPattern::from_init(&UrlPatternInit {
                pathname: Some(pathname),
                search: Some(search),
                hash: Some(hash),
                ignore_case,
                ..Default::default()
            });
        }
        Err(format!(
            "URLPattern: '{pattern}' is not an absolute URL pattern and no base URL was given"
        ))
    }

    fn from_parts(parts: Vec<String>, ignore_case: bool) -> Result<UrlPattern, String> {
        let mut init = UrlPatternInit {
            ignore_case,
            ..Default::default()
        };
        for (index, name) in COMPONENTS.iter().enumerate() {
            init.set(name, parts[index].clone());
        }
        UrlPattern::from_init(&init)
    }

    fn from_opaque(protocol: &str, rest: &str, ignore_case: bool) -> Result<UrlPattern, String> {
        let (pathname, search, hash) = split_tail(rest);
        Self::from_parts(
            vec![
                protocol.to_string(),
                "*".to_string(),
                "*".to_string(),
                String::new(),
                String::new(),
                pathname,
                search,
                hash,
            ],
            ignore_case,
        )
    }

    /// Relative pattern string against a base URL: `foo`,
    /// `../admin/*`, `/foo`, `//other/foo` (a pathname),
    /// `?q=1`, `#frag`, and `""` (the base directory).
    fn from_relative(pattern: &str, base: &str, ignore_case: bool) -> Result<UrlPattern, String> {
        let base_parts = split_url_absolute(base)
            .ok_or_else(|| format!("URLPattern: invalid base URL '{base}'"))?;
        let mut init = UrlPatternInit {
            base_url: Some(base.to_string()),
            ignore_case,
            ..Default::default()
        };
        if pattern.is_empty() {
            let dir = match base_parts[5].rfind('/') {
                Some(at) => &base_parts[5][..at + 1],
                None => "/",
            };
            init.pathname = Some(escape_fixed(dir));
            return UrlPattern::from_init(&init);
        }
        if let Some(search) = pattern.strip_prefix('?') {
            let (search, hash) = match search.split_once('#') {
                Some((s, h)) => (s.to_string(), Some(h.to_string())),
                None => (search.to_string(), None),
            };
            init.search = Some(search);
            init.hash = hash;
            return UrlPattern::from_init(&init);
        }
        if let Some(hash) = pattern.strip_prefix('#') {
            init.hash = Some(hash.to_string());
            return UrlPattern::from_init(&init);
        }
        let (pathname, search, hash) = split_tail(pattern);
        init.pathname = Some(pathname);
        // In a constructor string an absent `?`/`#` means
        // unconstrained, but a present `#` with no `?` pins
        // the search to empty.
        if search != "*" || hash != "*" {
            init.search = Some(search);
        }
        if hash != "*" {
            init.hash = Some(hash);
        }
        UrlPattern::from_init(&init)
    }

    pub fn component_pattern(&self, name: &str) -> &str {
        COMPONENTS
            .iter()
            .position(|c| *c == name)
            .and_then(|i| self.components.get(i))
            .map(|c| c.pattern.as_str())
            .unwrap_or("*")
    }

    /// `test(input[, base])` for a URL-string input.
    pub fn test_url(&self, input: &str, base: Option<&str>) -> bool {
        self.exec_url(input, base).is_some()
    }

    pub fn exec_url(&self, input: &str, base: Option<&str>) -> Option<UrlPatternMatch> {
        let parts = split_url(input, base)?;
        self.exec_parts(parts, vec![input.to_string()])
    }

    pub fn exec_parts(&self, parts: Vec<String>, inputs: Vec<String>) -> Option<UrlPatternMatch> {
        let mut matched = Vec::new();
        for (component, value) in self.components.iter().zip(parts.iter()) {
            matched.push(component.exec(value)?);
        }
        Some(UrlPatternMatch {
            inputs,
            components: matched,
        })
    }
}

/// Index of the first `\:` that appears before any `/`, `?`
/// or `#` (an escaped protocol colon).
fn find_escaped_colon(pattern: &str) -> Option<usize> {
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        match bytes[i] {
            b'/' | b'?' | b'#' => return None,
            b'\\' if bytes[i + 1] == b':' => return Some(i),
            b'\\' => i += 1,
            _ => {}
        }
        i += 1;
    }
    None
}

/// Index of the protocol colon: the first unescaped `:`
/// before any unescaped `/`, `?` or `#`, outside braces.
/// A leading `:name` group is a protocol group, so its colon
/// (at index 0) is not the separator; the separator is the
/// colon after the group name.
fn find_protocol_colon(pattern: &str) -> Option<usize> {
    let chars: Vec<(usize, char)> = pattern.char_indices().collect();
    let mut brace_depth = 0i32;
    let mut i = 0;
    while i < chars.len() {
        let (at, c) = chars[i];
        match c {
            '\\' => i += 1,
            '{' => brace_depth += 1,
            '}' => brace_depth -= 1,
            // A `?` directly after a brace group is its
            // modifier (`http{s}?://...`), not a delimiter.
            '?' if brace_depth == 0 && i > 0 && chars[i - 1].1 == '}' => {}
            '/' | '?' | '#' if brace_depth == 0 => return None,
            ':' if brace_depth == 0 => {
                if at == 0 {
                    // `:proto://...`: skip the group name.
                    i += 1;
                    while i < chars.len() && is_name_char(chars[i].1) {
                        i += 1;
                    }
                    continue;
                }
                return Some(at);
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Split a pattern tail (path + optional search/hash) into
/// pathname/search/hash pattern text. An absent `?`/`#`
/// yields `*`; a present-but-empty one yields `""`; a `#`
/// with no `?` pins search to `""`. A `?` directly after a
/// group is its modifier, not the search delimiter.
fn split_tail(tail: &str) -> (String, String, String) {
    let (before_hash, hash) = match find_hash_delim(tail) {
        Some(at) => (&tail[..at], tail[at + 1..].to_string()),
        None => (tail, "*".to_string()),
    };
    let (pathname, search) = match find_search_delim(before_hash) {
        Some(at) => (
            before_hash[..at].to_string(),
            before_hash[at + 1..].to_string(),
        ),
        None => {
            let search = if hash == "*" { "*" } else { "" };
            (before_hash.to_string(), search.to_string())
        }
    };
    (pathname, search, hash)
}

fn find_hash_delim(text: &str) -> Option<usize> {
    let mut escaped = false;
    let mut paren_depth = 0i32;
    for (at, c) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            '(' => paren_depth += 1,
            ')' => paren_depth -= 1,
            '#' if paren_depth == 0 => return Some(at),
            _ => {}
        }
    }
    None
}

fn find_search_delim(text: &str) -> Option<usize> {
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let mut paren_depth = 0i32;
    let mut brace_depth = 0i32;
    let mut i = 0;
    while i < chars.len() {
        let (at, c) = chars[i];
        match c {
            '\\' => i += 1,
            '(' => paren_depth += 1,
            ')' => paren_depth -= 1,
            '{' if paren_depth == 0 => brace_depth += 1,
            '}' if paren_depth == 0 => brace_depth -= 1,
            '?' if paren_depth == 0 && brace_depth == 0 => {
                // Modifier when it directly follows a group:
                // `)`, `}`, `*`, or a `:name`.
                if i > 0 {
                    let prev = chars[i - 1].1;
                    if matches!(prev, ')' | '}' | '*') {
                        i += 1;
                        continue;
                    }
                    if is_name_char(prev) {
                        let mut j = i - 1;
                        while j > 0 && is_name_char(chars[j - 1].1) {
                            j -= 1;
                        }
                        if j > 0 && chars[j - 1].1 == ':' {
                            i += 1;
                            continue;
                        }
                    }
                }
                return Some(at);
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Split an absolute pattern string into component pattern
/// text. Absent port with a hostname means the default port
/// (`""`); absent pathname/search/hash mean `*` (with the
/// search pinned to `""` when only a hash is present); the
/// username is the whole userinfo unless an escaped `\:`
/// separates the password.
fn split_pattern_host_port(hostport: &str) -> (&str, &str) {
    if hostport.starts_with('[') {
        return split_host_port(hostport);
    }
    // Port separator: the last colon outside braces/parens
    // (`{:subdomain.}?shop.example` has none;
    // `example.com::port` has port `:port`;
    // `:sub.example.com` is a hostname group, no port).
    let mut colons = Vec::new();
    let mut depth = 0i32;
    let mut escaped = false;
    for (at, c) in hostport.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            '{' | '(' => depth += 1,
            '}' | ')' => depth -= 1,
            ':' if depth == 0 => colons.push(at),
            _ => {}
        }
    }
    match colons.last() {
        None => (hostport, ""),
        Some(&last) if last == 0 => (hostport, ""),
        Some(&last) if hostport[..last].ends_with(':') => {
            (&hostport[..last - 1], &hostport[last..])
        }
        Some(&last) => (&hostport[..last], &hostport[last + 1..]),
    }
}

/// End of the authority in a pattern string: the first
/// `/`, `?` or `#` outside braces/parens, where a `?`
/// directly after a group is its modifier
/// (`{:subdomain.}?shop.example/...`).
fn find_authority_end(rest: &str) -> Option<usize> {
    let chars: Vec<(usize, char)> = rest.char_indices().collect();
    let mut depth = 0i32;
    let mut i = 0;
    while i < chars.len() {
        let (at, c) = chars[i];
        match c {
            '\\' => i += 1,
            '{' | '(' => depth += 1,
            '}' | ')' => depth -= 1,
            '/' | '#' if depth == 0 => return Some(at),
            '?' if depth == 0 => {
                let prev = if i > 0 { chars[i - 1].1 } else { ' ' };
                if !matches!(prev, '}' | ')' | '*') {
                    return Some(at);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_pattern(pattern: &str) -> Option<Vec<String>> {
    let colon = find_protocol_colon(pattern)?;
    let scheme = &pattern[..colon];
    let rest = pattern[colon + 1..].strip_prefix("//")?;
    let (authority, tail) = match find_authority_end(rest) {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, ""),
    };
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((ui, hp)) => (ui, hp),
        None => ("", authority),
    };
    let (username, password) = if userinfo.is_empty() {
        ("*".to_string(), "*".to_string())
    } else if let Some(at) = userinfo.find("\\:") {
        (userinfo[..at].to_string(), userinfo[at + 2..].to_string())
    } else {
        (userinfo.to_string(), "*".to_string())
    };
    let (hostname, port) = split_pattern_host_port(hostport);
    let port = if hostname.is_empty() && port.is_empty() {
        String::new()
    } else {
        port.to_string()
    };
    let (pathname, search, hash) = if tail.is_empty() {
        ("*".to_string(), "*".to_string(), "*".to_string())
    } else {
        let (pathname, search, hash) = split_tail(tail);
        let pathname = if pathname.is_empty() {
            "/".to_string()
        } else {
            pathname
        };
        (pathname, search, hash)
    };
    Some(vec![
        scheme.to_string(),
        username,
        password,
        hostname.to_string(),
        port,
        pathname,
        search,
        hash,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(m: &UrlPatternMatch, component: &str, name: &str) -> Option<String> {
        m.component(component)?
            .groups
            .iter()
            .find(|(n, _)| n == name)
            .and_then(|(_, v)| v.clone())
    }

    fn components(p: &UrlPattern) -> Vec<&str> {
        COMPONENTS.iter().map(|c| p.component_pattern(c)).collect()
    }

    /// Spec-vector table (WHATWG URLPattern standard,
    /// introduction + constructor-string / component-pattern
    /// sections; expected values cross-checked against a
    /// spec-conformant implementation). Each row:
    /// (pattern string, base, input, expected test result).
    #[test]
    fn spec_vectors_string_patterns() {
        let vectors: &[(&str, Option<&str>, &str, bool)] = &[
            // Introduction examples.
            (
                "https://example.com/:category/*",
                None,
                "https://example.com/products/",
                true,
            ),
            (
                "https://example.com/:category/*",
                None,
                "https://example.com/blog/our-greatest-product-ever",
                true,
            ),
            (
                "https://example.com/:category/*",
                None,
                "https://example.com/",
                false,
            ),
            (
                "https://example.com/:category/*",
                None,
                "http://example.com/products/",
                false,
            ),
            (
                "https://example.com/:category/*",
                None,
                "https://example.com:8443/blog/x",
                false,
            ),
            (
                "http{s}?://{:subdomain.}?shop.example/products/:id([0-9]+)#reviews",
                None,
                "https://shop.example/products/74205#reviews",
                true,
            ),
            (
                "http{s}?://{:subdomain.}?shop.example/products/:id([0-9]+)#reviews",
                None,
                "https://kathryn@voyager.shop.example/products/74656#reviews",
                true,
            ),
            (
                "http{s}?://{:subdomain.}?shop.example/products/:id([0-9]+)#reviews",
                None,
                "http://insecure.shop.example/products/1701#reviews",
                true,
            ),
            (
                "http{s}?://{:subdomain.}?shop.example/products/:id([0-9]+)#reviews",
                None,
                "https://shop.example/products/",
                false,
            ),
            (
                "http{s}?://{:subdomain.}?shop.example/products/:id([0-9]+)#reviews",
                None,
                "http://shop.example:8080/products/0#reviews",
                false,
            ),
            (
                "../admin/*",
                Some("https://discussion.example/forum/?page=2"),
                "https://discussion.example/admin/",
                true,
            ),
            (
                "../admin/*",
                Some("https://discussion.example/forum/?page=2"),
                "https://edd:librarian@discussion.example/admin/update?id=1",
                true,
            ),
            // Wildcards and named groups.
            (
                "https://*.example.com/users/:id",
                None,
                "https://api.example.com/users/42",
                true,
            ),
            (
                "https://*.example.com/users/:id",
                None,
                "https://example.com/users/42",
                false,
            ),
            (
                "https://*.example.com/users/:id",
                None,
                "https://a.b.example.com/users/42",
                true,
            ),
            (
                "https://*.example.com/users/:id",
                None,
                "https://api.example.com/users/42/edit",
                false,
            ),
            ("*://example.com/", None, "https://example.com/", true),
            (":proto://example.com/", None, "https://example.com/", true),
            (
                "https://example.com/*",
                None,
                "https://example.com/a/b/c",
                true,
            ),
            ("https://example.com/*", None, "https://example.com/", true),
            // Default port / absent components.
            (
                "https://example.com/",
                None,
                "https://example.com:443/",
                true,
            ),
            (
                "https://example.com:443/",
                None,
                "https://example.com/",
                true,
            ),
            (
                "https://example.com/",
                None,
                "https://example.com:8443/",
                false,
            ),
            (
                "https://example.com:*/*",
                None,
                "https://example.com:8443/x",
                true,
            ),
            (
                "https://example.com",
                None,
                "https://example.com/any/path?q=1#h",
                true,
            ),
            (
                "https://example.com/p",
                None,
                "https://example.com/p?x=1#h",
                true,
            ),
            (
                "https://example.com/p?",
                None,
                "https://example.com/p",
                true,
            ),
            (
                "https://example.com/p?",
                None,
                "https://example.com/p?x=1",
                false,
            ),
            (
                "https://example.com/p#",
                None,
                "https://example.com/p",
                true,
            ),
            (
                "https://example.com/p#",
                None,
                "https://example.com/p?x=1",
                false,
            ),
            (
                "https://example.com/p#frag",
                None,
                "https://example.com/p#frag",
                true,
            ),
            (
                "https://example.com/p#frag",
                None,
                "https://example.com/p?x=1#frag",
                false,
            ),
            (
                "https://example.com:8080/p?q=:q#frag",
                None,
                "https://example.com:8080/p?q=hi#frag",
                true,
            ),
            (
                "https://example.com::port/",
                None,
                "https://example.com:8080/",
                true,
            ),
            (
                "https://example.com::port/",
                None,
                "https://example.com/",
                false,
            ),
            // Canonicalization of input and pattern.
            ("https://EXAMPLE.com/B", None, "https://example.com/B", true),
            (
                "https://example.com/b",
                None,
                "https://EXAMPLE.com:443/a/../b",
                true,
            ),
            (
                "https://example.com/a/../b",
                None,
                "https://example.com/b",
                true,
            ),
            (
                "https://example.com/foo",
                None,
                "https://example.com\\foo",
                true,
            ),
            // Userinfo: plain `:` starts a group, `\:` separates
            // username from password.
            (
                "https://user\\:pass@example.com/",
                None,
                "https://user:pass@example.com/",
                true,
            ),
            (
                "https://user:pass@example.com/",
                None,
                "https://user:pass@example.com/",
                false,
            ),
            (
                "https://:user@example.com/",
                None,
                "https://bob@example.com/",
                true,
            ),
            // Opaque schemes.
            ("about\\:blank", None, "about:blank", true),
            ("mailto::address", None, "mailto:someone@example.com", true),
            // Relative patterns against a base.
            (
                "docs/:page",
                Some("https://example.com/a/b"),
                "https://example.com/a/docs/intro",
                true,
            ),
            (
                "/docs/:page",
                Some("https://example.com/a/b"),
                "https://example.com/docs/intro",
                true,
            ),
            (
                "?q=1",
                Some("https://example.com/a/b"),
                "https://example.com/a/b?q=1",
                true,
            ),
            (
                "#frag",
                Some("https://example.com/a/b?q=1"),
                "https://example.com/a/b?q=1#frag",
                true,
            ),
            (
                "",
                Some("https://example.com/a/b?q=1#h"),
                "https://example.com/a/",
                true,
            ),
            (
                "//other.com/foo",
                Some("https://example.com/a"),
                "https://example.com//other.com/foo",
                true,
            ),
            // Relative test inputs.
            ("https://example.com/docs/:page", None, "/docs/intro", false),
        ];
        assert!(vectors.len() >= 50, "vector count {}", vectors.len());
        for (pattern, base, input, expected) in vectors {
            let compiled = UrlPattern::from_string(pattern, *base)
                .unwrap_or_else(|e| panic!("pattern {pattern:?} base {base:?}: {e}"));
            assert_eq!(
                compiled.test_url(input, None),
                *expected,
                "pattern {pattern:?} base {base:?} input {input:?}"
            );
        }
        // Relative input with an explicit base at test time.
        let p = UrlPattern::from_string("https://example.com/docs/:page", None).unwrap();
        assert!(p.test_url("/docs/intro", Some("https://example.com/")));
    }

    #[test]
    fn spec_vectors_init_patterns_and_groups() {
        // Optional group swallows its preceding slash.
        let p = UrlPattern::from_init(&UrlPatternInit {
            pathname: Some("/p/:id?".into()),
            ..Default::default()
        })
        .unwrap();
        assert!(p.test_url("https://x/p", None));
        assert!(!p.test_url("https://x/p/", None));
        assert!(p.test_url("https://x/p/42", None));
        let m = p.exec_url("https://x/p", None).unwrap();
        assert_eq!(group(&m, "pathname", "id"), None);
        // Braces keep the slash mandatory.
        let p = UrlPattern::from_init(&UrlPatternInit {
            pathname: Some("/p/{:id}?".into()),
            ..Default::default()
        })
        .unwrap();
        assert!(!p.test_url("https://x/p", None));
        assert!(p.test_url("https://x/p/", None));
        // Repeated groups join captures with the delimiter.
        let p = UrlPattern::from_init(&UrlPatternInit {
            pathname: Some("/p/:id+".into()),
            ..Default::default()
        })
        .unwrap();
        assert!(!p.test_url("https://x/p", None));
        let m = p.exec_url("https://x/p/a/b/c", None).unwrap();
        assert_eq!(group(&m, "pathname", "id").as_deref(), Some("a/b/c"));
        let p = UrlPattern::from_init(&UrlPatternInit {
            pathname: Some("/p/:id*".into()),
            ..Default::default()
        })
        .unwrap();
        assert!(p.test_url("https://x/p", None));
        assert!(!p.test_url("https://x/p/", None));
        let m = p.exec_url("https://x/p/a/b", None).unwrap();
        assert_eq!(group(&m, "pathname", "id").as_deref(), Some("a/b"));
        // Repeated brace groups.
        let p = UrlPattern::from_init(&UrlPatternInit {
            pathname: Some("{/:id}+".into()),
            ..Default::default()
        })
        .unwrap();
        let m = p.exec_url("https://x/a/b", None).unwrap();
        assert_eq!(group(&m, "pathname", "id").as_deref(), Some("a/b"));
        let p = UrlPattern::from_init(&UrlPatternInit {
            hostname: Some("{:sub.}+example.com".into()),
            ..Default::default()
        })
        .unwrap();
        let m = p.exec_url("https://a.b.example.com/", None).unwrap();
        assert_eq!(group(&m, "hostname", "sub").as_deref(), Some("a.b"));
        // Hostname group stops at the dot; repeat without a
        // prefix delimiter cannot cross it.
        let p = UrlPattern::from_init(&UrlPatternInit {
            hostname: Some(":sub+.example.com".into()),
            ..Default::default()
        })
        .unwrap();
        assert!(p.test_url("https://a.example.com/", None));
        assert!(!p.test_url("https://a.b.example.com/", None));
        // Custom regex, unnamed groups numbered in order.
        let p = UrlPattern::from_init(&UrlPatternInit {
            pathname: Some("/(\\d+)/:x/*".into()),
            ..Default::default()
        })
        .unwrap();
        assert!(p.has_regexp_groups);
        let m = p.exec_url("https://x/12/a/b/c", None).unwrap();
        assert_eq!(group(&m, "pathname", "0").as_deref(), Some("12"));
        assert_eq!(group(&m, "pathname", "x").as_deref(), Some("a"));
        assert_eq!(group(&m, "pathname", "1").as_deref(), Some("b/c"));
        // Named group nested in a custom regex does not shift
        // the outer capture mapping.
        let p = UrlPattern::from_init(&UrlPatternInit {
            pathname: Some("/:id((?<a>\\d+)-\\d+)/:rest".into()),
            ..Default::default()
        })
        .unwrap();
        let m = p.exec_url("https://x/12-34/tail", None).unwrap();
        assert_eq!(group(&m, "pathname", "id").as_deref(), Some("12-34"));
        assert_eq!(group(&m, "pathname", "rest").as_deref(), Some("tail"));
        // Identifier group names: `$` and unicode allowed.
        let p = UrlPattern::from_init(&UrlPatternInit {
            pathname: Some("/:$id".into()),
            ..Default::default()
        })
        .unwrap();
        let m = p.exec_url("https://x/v", None).unwrap();
        assert_eq!(group(&m, "pathname", "$id").as_deref(), Some("v"));
        // Percent-encoding canonicalization.
        let p = UrlPattern::from_init(&UrlPatternInit {
            pathname: Some("/café".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(p.component_pattern("pathname"), "/caf%C3%A9");
        assert!(p.test_url("https://x/caf%C3%A9", None));
        assert!(p.test_url("https://x/café", None));
        // Init delimiters are stripped, host/protocol lowered.
        let p = UrlPattern::from_init(&UrlPatternInit {
            protocol: Some("HTTPS:".into()),
            hostname: Some("EXAMPLE.com".into()),
            search: Some("?q=1".into()),
            hash: Some("#frag".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            components(&p),
            vec!["https", "*", "*", "example.com", "*", "*", "q=1", "frag"]
        );
        // ignoreCase.
        let p = UrlPattern::from_init(&UrlPatternInit {
            pathname: Some("/Foo".into()),
            ignore_case: true,
            ..Default::default()
        })
        .unwrap();
        assert!(p.test_url("https://x/foo", None));
        assert!(p.test_url("https://x/FOO", None));
    }

    #[test]
    fn base_inheritance_matrix() {
        let base = Some("https://user:pass@example.com:8080/a/b?q=1#h".to_string());
        let with = |init: UrlPatternInit| {
            UrlPattern::from_init(&UrlPatternInit {
                base_url: base.clone(),
                ..init
            })
            .unwrap()
        };
        // Pathname supplied: protocol/hostname/port inherit,
        // username/password/search/hash do not.
        let p = with(UrlPatternInit {
            pathname: Some("/x".into()),
            ..Default::default()
        });
        assert_eq!(
            components(&p),
            vec!["https", "*", "*", "example.com", "8080", "/x", "*", "*"]
        );
        // Hostname supplied: only protocol inherits.
        let p = with(UrlPatternInit {
            hostname: Some("other.com".into()),
            ..Default::default()
        });
        assert_eq!(
            components(&p),
            vec!["https", "*", "*", "other.com", "*", "*", "*", "*"]
        );
        // Search supplied: pathname and origin inherit.
        let p = with(UrlPatternInit {
            search: Some("q=2".into()),
            ..Default::default()
        });
        assert_eq!(
            components(&p),
            vec!["https", "*", "*", "example.com", "8080", "/a/b", "q=2", "*"]
        );
        // Nothing supplied: every structural component
        // inherits; credentials never do.
        let p = with(UrlPatternInit::default());
        assert_eq!(
            components(&p),
            vec!["https", "*", "*", "example.com", "8080", "/a/b", "q=1", "h"]
        );
        // Relative pathname resolves against the base directory.
        let p = with(UrlPatternInit {
            pathname: Some("docs/:page".into()),
            ..Default::default()
        });
        assert_eq!(p.component_pattern("pathname"), "/a/docs/:page");
        // Invalid base is a constructor error.
        assert!(UrlPattern::from_init(&UrlPatternInit {
            pathname: Some("/x".into()),
            base_url: Some("not a url".into()),
            ..Default::default()
        })
        .is_err());
    }

    #[test]
    fn component_getters_canonical() {
        let p = UrlPattern::from_string("https://example.com/:category/*", None).unwrap();
        assert_eq!(
            components(&p),
            vec![
                "https",
                "*",
                "*",
                "example.com",
                "",
                "/:category/*",
                "*",
                "*"
            ]
        );
        assert!(!p.has_regexp_groups);
        let p = UrlPattern::from_string("https://example.com", None).unwrap();
        assert_eq!(p.component_pattern("pathname"), "*");
        let p = UrlPattern::from_string("https://example.com/", None).unwrap();
        assert_eq!(p.component_pattern("pathname"), "/");
        let p = UrlPattern::from_string("https://example.com:0443/", None).unwrap();
        assert_eq!(p.component_pattern("port"), "443");
        let p = UrlPattern::from_string("https://user:pass@example.com/", None).unwrap();
        assert_eq!(p.component_pattern("username"), "user:pass");
        assert_eq!(p.component_pattern("password"), "*");
    }

    #[test]
    fn invalid_patterns_error_never_panic() {
        let invalid_strings = [
            "not a url",
            "about:blank",
            "data:text/plain,hi",
            "https:foo",
            "https://example.com/:",
            "https://example.com/:1abc",
            "https://example.com/:id(\\d+",
            "https://example.com/{/foo",
            "https://example.com/foo}",
            "https://example.com/foo\\",
        ];
        for pattern in invalid_strings {
            assert!(
                UrlPattern::from_string(pattern, None).is_err(),
                "expected error for {pattern:?}"
            );
        }
        let invalid_pathnames = [
            "/:id/:id",     // duplicate group name
            "/:id()",       // empty custom regex
            "/:id((\\d+))", // unnamed capturing group inside
            "/:id(café)",   // non-ASCII custom regex
            "/foo?",        // modifier after fixed text
            "/a+b",         // modifier after fixed text
            "/:id??",       // doubled modifier
            "/{/foo",       // unbalanced brace
            "/foo}",        // stray brace
            "/foo\\",       // trailing backslash
        ];
        for pathname in invalid_pathnames {
            assert!(
                UrlPattern::from_init(&UrlPatternInit {
                    pathname: Some(pathname.into()),
                    ..Default::default()
                })
                .is_err(),
                "expected error for pathname {pathname:?}"
            );
        }
        // Hostile length / group counts are bounded errors.
        let long = format!("/{}", "a".repeat(8192));
        assert!(UrlPattern::from_init(&UrlPatternInit {
            pathname: Some(long),
            ..Default::default()
        })
        .is_err());
        let many_groups = (0..200)
            .map(|i| format!(":g{i}"))
            .collect::<Vec<_>>()
            .join("/");
        assert!(UrlPattern::from_init(&UrlPatternInit {
            pathname: Some(format!("/{many_groups}")),
            ..Default::default()
        })
        .is_err());
    }

    #[test]
    fn pathological_patterns_are_bounded() {
        // The regex engine's step budget (MAX_REGEX_STEPS)
        // bounds backtracking structurally: these complete
        // with a match/no-match answer instead of hanging.
        let p = UrlPattern::from_init(&UrlPatternInit {
            pathname: Some("/*/*/*/*".into()),
            ..Default::default()
        })
        .unwrap();
        let input = format!("https://x/{}", "a/".repeat(200));
        let _ = p.test_url(&input, None);
        let p = UrlPattern::from_init(&UrlPatternInit {
            pathname: Some("/:id((?:a|aa)+)".into()),
            ..Default::default()
        })
        .unwrap();
        let input = format!("https://x/{}b", "a".repeat(60));
        assert!(!p.test_url(&input, None));
    }

    #[test]
    fn host_canonicalization_idn_ipv4_ipv6() {
        // IDN: unicode, punycode and percent-encoded forms
        // of the same host are one pattern / one input.
        let p = UrlPattern::from_string("https://münchen.de/:id", None).unwrap();
        assert_eq!(p.component_pattern("hostname"), "xn--mnchen-3ya.de");
        assert!(p.test_url("https://xn--mnchen-3ya.de/1", None));
        assert!(p.test_url("https://münchen.de/1", None));
        assert!(p.test_url("https://MÜNCHEN.DE/1", None));
        assert!(p.test_url("https://m%C3%BCnchen.de/1", None));
        assert!(!p.test_url("https://munchen.de/1", None));
        let p = UrlPattern::from_string("https://xn--mnchen-3ya.de/", None).unwrap();
        assert!(p.test_url("https://münchen.de/", None));
        // Wildcard + IDN label, ideographic dot separator.
        let p = UrlPattern::from_string("https://*.münchen.de/", None).unwrap();
        assert!(p.test_url("https://api.xn--mnchen-3ya.de/", None));
        let p = UrlPattern::from_string("https://example\u{3002}com/", None).unwrap();
        assert_eq!(p.component_pattern("hostname"), "example.com");
        assert!(p.test_url("https://example.com/", None));
        // Percent-encoded ASCII host decodes.
        let p = UrlPattern::from_string("https://%65xample.com/", None).unwrap();
        assert_eq!(p.component_pattern("hostname"), "example.com");
        assert!(p.test_url("https://example.com/", None));
        let p = UrlPattern::from_string("https://example.com/", None).unwrap();
        assert!(p.test_url("https://%65xample.com/", None));
        // Forbidden host characters are constructor errors /
        // invalid inputs, never silent no-matches.
        assert!(UrlPattern::from_init(&UrlPatternInit {
            hostname: Some("exa mple.com".into()),
            ..Default::default()
        })
        .is_err());
        assert!(!p.test_url("https://exa mple.com/", None));
        // IPv4 canonical forms (WHATWG): short, hex, octal.
        for (pattern, getter) in [
            ("https://127.1/", "127.0.0.1"),
            ("https://0x7f.1/", "127.0.0.1"),
            ("https://0177.0.0.1/", "127.0.0.1"),
            ("https://2130706433/", "127.0.0.1"),
        ] {
            let p = UrlPattern::from_string(pattern, None).unwrap();
            assert_eq!(p.component_pattern("hostname"), getter, "{pattern}");
            assert!(p.test_url("https://127.0.0.1/", None), "{pattern}");
        }
        let p = UrlPattern::from_string("https://127.0.0.1/", None).unwrap();
        assert!(p.test_url("https://127.1/", None));
        assert!(UrlPattern::from_string("https://999.1.1.1/", None).is_err());
        assert!(!p.test_url("https://999.1.1.1/", None));
        // IPv6 canonical forms, including an IPv4 tail.
        let p = UrlPattern::from_string("https://[0:0:0:0:0:0:0:1]/", None).unwrap();
        assert_eq!(p.component_pattern("hostname"), "[::1]");
        assert!(p.test_url("https://[::1]/", None));
        let p = UrlPattern::from_string("https://[::ffff:127.0.0.1]/", None).unwrap();
        assert_eq!(p.component_pattern("hostname"), "[::ffff:7f00:1]");
        assert!(p.test_url("https://[0:0:0:0:0:ffff:7f00:1]/", None));
        assert!(UrlPattern::from_string("https://[::g]/", None).is_err());
        assert!(!p.test_url("https://[::g]/", None));
        assert!(!p.test_url("https://[1:2:3]/", None));
    }

    #[test]
    fn component_percent_encode_sets_align() {
        // Pathname keeps `|`; search/hash keep `^|`; a
        // literal pattern and a concrete URL canonicalize
        // the same way in each component.
        let p = UrlPattern::from_init(&UrlPatternInit {
            pathname: Some("/a|b".into()),
            search: Some("q=a^b|c".into()),
            hash: Some("x|y^z".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(p.component_pattern("pathname"), "/a|b");
        assert_eq!(p.component_pattern("search"), "q=a^b|c");
        assert_eq!(p.component_pattern("hash"), "x|y^z");
        assert!(p.test_url("https://x/a|b?q=a^b|c#x|y^z", None));
        // Username/password fixed text encodes the userinfo
        // set, matching concrete userinfo encoding.
        let p = UrlPattern::from_init(&UrlPatternInit {
            username: Some("a@b".into()),
            password: Some("p;w=d".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(p.component_pattern("username"), "a%40b");
        assert_eq!(p.component_pattern("password"), "p%3Bw%3Dd");
        assert!(p.test_url("https://a%40b:p%3Bw%3Dd@x/", None));
        // Decomposed (combining-mark) group names are one
        // identifier.
        let p = UrlPattern::from_init(&UrlPatternInit {
            pathname: Some("/:cafe\u{301}".into()),
            ..Default::default()
        })
        .unwrap();
        let m = p.exec_url("https://x/v", None).unwrap();
        assert_eq!(group(&m, "pathname", "cafe\u{301}").as_deref(), Some("v"));
    }

    #[test]
    fn relative_and_init_inputs() {
        // Relative string input without a base: empty
        // protocol/hostname, pathname rooted.
        let p = UrlPattern::from_init(&UrlPatternInit {
            pathname: Some("/*".into()),
            ..Default::default()
        })
        .unwrap();
        let m = p.exec_url("foo?x=1#h", None).unwrap();
        assert_eq!(m.component("pathname").unwrap().input, "/foo");
        assert_eq!(m.component("protocol").unwrap().input, "");
        assert_eq!(group(&m, "pathname", "0").as_deref(), Some("foo"));
        assert!(!p.test_url("?x=1", None));
        assert!(!p.test_url("", None));
        // Init-dictionary input: omitted components are empty,
        // baseURL fills structural components.
        let parts = split_init_input(&UrlPatternInit {
            pathname: Some("/42".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(parts[5], "/42");
        assert_eq!(parts[0], "");
        let parts = split_init_input(&UrlPatternInit {
            pathname: Some("1".into()),
            base_url: Some("https://example.com/a/b".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(parts[0], "https");
        assert_eq!(parts[3], "example.com");
        assert_eq!(parts[5], "/a/1");
        assert!(split_init_input(&UrlPatternInit {
            pathname: Some("/x".into()),
            base_url: Some("::".into()),
            ..Default::default()
        })
        .is_none());
    }
}
