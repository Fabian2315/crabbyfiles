//! Link detection in terminal output: URLs, file paths with
//! line/column (compiler errors), and e-mail addresses, plus
//! OSC 8 explicit hyperlinks.
//!
//! Pure scanning over one rendered line (cell columns, like
//! `search.rs`), so it is unit-tested without a PTY. Honest scope:
//! single-line links only — a URL wrapped across rows is detected
//! as its first row's fragment (the grid does not track soft-wrap
//! joins here; OSC 8 links from the program are exact).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkKind {
    Url,
    /// Local path, optionally with :line[:col] (rustc/gcc style).
    FilePath,
    Email,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Link {
    /// Cell column where the link starts.
    pub col: usize,
    /// Length in cells.
    pub len: usize,
    pub kind: LinkKind,
    /// The target: URL as-is, path without the :line:col suffix,
    /// or the e-mail address.
    pub target: String,
    pub line: Option<usize>,
    pub column: Option<usize>,
}

// Debug carries lengths/kind only (proof24): the target
// can carry a userinfo password or token-bearing query,
// like the Osc8/ParsedUri surfaces after proof17.
impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Link")
            .field("col", &self.col)
            .field("len", &self.len)
            .field("kind", &self.kind)
            .field("target_chars", &self.target.chars().count())
            .field("line", &self.line)
            .field("column", &self.column)
            .finish()
    }
}

const URL_SCHEMES: &[&str] = &[
    "https://", "http://", "ftp://", "file://", "ssh://", "git://",
];

/// Characters that can appear inside a URL/path token. Trailing
/// sentence punctuation is trimmed separately.
fn is_token_char(c: char) -> bool {
    c.is_alphanumeric()
        || matches!(
            c,
            '-' | '.'
                | '_'
                | '~'
                | ':'
                | '/'
                | '?'
                | '#'
                | '@'
                | '!'
                | '$'
                | '&'
                | '\''
                | '('
                | ')'
                | '*'
                | '+'
                | ','
                | ';'
                | '='
                | '%'
                | '\\'
                | '['
                | ']'
                | '{'
                | '}'
        )
}

/// Trim trailing punctuation that belongs to the sentence, not the
/// link: `see https://x.dev/a.` / `(https://x.dev/a)` / quoted.
fn trim_token(token: &str) -> &str {
    // Bracket balance is counted once and decremented as
    // closers strip: recounting per stripped bracket made a
    // hostile line of `))))…` quadratic.
    let (mut paren, mut square, mut brace) = (0isize, 0isize, 0isize);
    for c in token.chars() {
        match c {
            '(' => paren += 1,
            ')' => paren -= 1,
            '[' => square += 1,
            ']' => square -= 1,
            '{' => brace += 1,
            '}' => brace -= 1,
            _ => {}
        }
    }
    let mut t = token;
    loop {
        let Some(last) = t.chars().last() else { break };
        let strip = match last {
            '.' | ',' | ';' | ':' | '!' | '?' | '\'' => true,
            // Unbalanced closing bracket belongs to the prose.
            ')' => paren < 0,
            ']' => square < 0,
            '}' => brace < 0,
            _ => false,
        };
        if !strip {
            break;
        }
        match last {
            ')' => paren += 1,
            ']' => square += 1,
            '}' => brace += 1,
            _ => {}
        }
        t = &t[..t.len() - last.len_utf8()];
    }
    t
}

/// Longest token classified as a link, in chars. A longer
/// run is prose/hostile padding, not a link target worth
/// allocating; it is skipped whole rather than classified
/// into an unbounded `target` string.
pub const MAX_LINK_TOKEN_CHARS: usize = 4096;
/// Most chars of one line scanned for links, and most
/// links returned: a hostile megabyte line must not
/// allocate a char vec / link list without bound
/// (proof 13).
pub const MAX_LINK_LINE_CHARS: usize = 65_536;
pub const MAX_LINKS_PER_LINE: usize = 4096;

/// All links in one rendered line, left to right, non-overlapping.
pub fn find_links(line: &str) -> Vec<Link> {
    let truncated_line = line.chars().take(MAX_LINK_LINE_CHARS + 1).count() > MAX_LINK_LINE_CHARS;
    let chars: Vec<char> = line.chars().take(MAX_LINK_LINE_CHARS).collect();
    // Prefix cell widths once: recomputing per link was
    // quadratic on a capped line full of links (proof 20).
    let mut prefix_widths: Vec<usize> = Vec::with_capacity(chars.len() + 1);
    prefix_widths.push(0);
    for c in &chars {
        let w = crate::width::char_width(*c, crate::width::Ambiguous::Narrow);
        prefix_widths.push(prefix_widths.last().unwrap() + w);
    }
    let mut out: Vec<Link> = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        // Token start: previous char is a boundary.
        let boundary = i == 0 || !is_token_char(chars[i - 1]);
        if boundary && is_token_char(chars[i]) {
            let mut j = i;
            while j < chars.len() && is_token_char(chars[j]) {
                j += 1;
            }
            if j - i > MAX_LINK_TOKEN_CHARS {
                i = j;
                continue;
            }
            // A token running into the examined cap may
            // continue past it: classifying its truncated
            // prefix invents a target (proof 20).
            if truncated_line && j == chars.len() {
                break;
            }
            let raw: String = chars[i..j].iter().collect();
            // Leading brackets/quotes belong to the prose:
            // `(https://x.dev)` / `'src/main.rs:1'`.
            // …but a bracketed IPv6 host `[::1]:8080/x` keeps its `[`.
            let lead = if raw.starts_with('[') && raw.contains("]:") {
                0
            } else {
                raw.chars()
                    .take_while(|c| matches!(c, '(' | '[' | '{' | '\'' | '"'))
                    .count()
            };
            let token = trim_token(
                &raw[raw
                    .char_indices()
                    .nth(lead)
                    .map(|(i, _)| i)
                    .unwrap_or(raw.len())..],
            );
            if let Some(mut link) =
                classify(i + lead, token).or_else(|| embedded_link(i + lead, token))
            {
                // classify reports char offsets; the public
                // contract is cell columns, so convert over
                // the line prefix / token span (proof 19:
                // CJK/emoji prefixes offset every link).
                let char_col = link.col;
                let char_len = link.len;
                let start = char_col.min(chars.len());
                let span_end = (char_col + char_len).min(chars.len());
                link.col = prefix_widths[start];
                link.len = prefix_widths[span_end] - prefix_widths[start];
                i = char_col + char_len;
                out.push(link);
                if out.len() >= MAX_LINKS_PER_LINE {
                    break;
                }
                continue;
            }
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

/// A link embedded in prose punctuation that tokenisation kept
/// together, e.g. Markdown `[docs](https://x.dev/a)`: find a
/// scheme / `mailto:` / `www.` start inside the token and classify
/// from there (trailing prose brackets trimmed first).
fn embedded_link(col: usize, token: &str) -> Option<Link> {
    let lower = token.to_ascii_lowercase();
    let mut starts: Vec<usize> = Vec::new();
    for scheme in URL_SCHEMES.iter().chain(&["mailto:", "www."]) {
        let mut from = 0;
        while let Some(pos) = lower[from..].find(scheme) {
            starts.push(from + pos);
            from += pos + scheme.len();
        }
    }
    starts.sort_unstable();
    // Bounded work per token: the first few candidate starts
    // are where a real embedded link lives; a token stuffed
    // with scheme spellings does not get a classify per one.
    for start in starts.into_iter().filter(|&s| s > 0).take(16) {
        // Only when glued to prose punctuation, not mid-word
        // (`xhttps://…` is one word, not a link).
        let prev = token[..start].chars().last()?;
        if prev.is_alphanumeric() {
            continue;
        }
        let suffix = trim_token(&token[start..]);
        if let Some(link) = classify(col + token[..start].chars().count(), suffix) {
            return Some(link);
        }
    }
    None
}

fn valid_email(addr: &str) -> bool {
    let Some((user, domain)) = addr.split_once('@') else {
        return false;
    };
    if addr.matches('@').count() != 1
        || user.is_empty()
        || user.starts_with('.')
        || user.ends_with('.')
        || user.contains("..")
        || !user
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '%'))
    {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_alphanumeric() || c == '-')
        })
        && labels
            .last()
            .is_some_and(|tld| tld.len() >= 2 && tld.chars().all(|c| c.is_alphabetic()))
}

/// Authority (`[userinfo@]host[:port]`) with a real host:
/// non-empty labels, canonical-ish port in 1..=65535,
/// bracketed IPv6. `https://?a`, `https://:8080/`,
/// `https://@/` have no host and are not links/openable
/// (proof15; link_policy already refused them).
fn valid_authority(authority: &str) -> bool {
    let host_port = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };
    if host_port.is_empty() {
        return false;
    }
    if let Some(rest) = host_port.strip_prefix('[') {
        let Some((addr, tail)) = rest.split_once(']') else {
            return false;
        };
        // A real IPv6 literal (std parse, RFC 6874 %25 zone
        // only), as link_policy already required: charset
        // checking presented [::::] as a host (proof 20).
        let literal = match addr.split_once("%25") {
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
            None => addr,
        };
        if literal.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        return tail.is_empty() || tail.strip_prefix(':').is_some_and(|port| valid_port(port));
    }
    let host = match host_port.rsplit_once(':') {
        Some((host, port)) => {
            if !valid_port(port) {
                return false;
            }
            host
        }
        None => host_port,
    };
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
        })
}

fn valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u32>().is_ok_and(|n| (1..=65_535).contains(&n))
}

fn classify(col: usize, token: &str) -> Option<Link> {
    if token.len() < 4 {
        return None;
    }
    let lower = token.to_ascii_lowercase();
    // URL (explicit scheme, or bare www.)
    if URL_SCHEMES.iter().any(|s| lower.starts_with(s)) {
        let after_scheme = token.split("://").nth(1).unwrap_or("");
        if after_scheme.is_empty() || !after_scheme.contains(|c: char| c.is_alphanumeric()) {
            return None;
        }
        // Non-file schemes need a real host in the
        // authority (proof15). file:// may have an empty
        // authority with an absolute path.
        if !lower.starts_with("file://") {
            let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
            if !valid_authority(authority) {
                return None;
            }
        }
        // Bracketed IPv6 host: http://[::1]:8080/path — the bracket
        // must close and hold an address (contains ':'), and what
        // follows is empty, :port, or a path/query/fragment.
        if let Some(rest) = after_scheme.strip_prefix('[') {
            let Some((addr, tail)) = rest.split_once(']') else {
                return None;
            };
            if addr
                .split_once("%25")
                .map(|(a, _)| a)
                .unwrap_or(addr)
                .parse::<std::net::Ipv6Addr>()
                .is_err()
                || !(tail.is_empty()
                    || tail.starts_with(['/', '?', '#'])
                    || (tail.starts_with(':')
                        && tail[1..].split(['/', '?', '#']).next().is_some_and(|port| {
                            !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
                        })))
            {
                return None;
            }
        }
        return Some(Link {
            col,
            len: token.chars().count(),
            kind: LinkKind::Url,
            target: token.to_string(),
            line: None,
            column: None,
        });
    }
    if lower.starts_with("www.")
        && token
            .split(['/', '?', '#'])
            .next()
            .is_some_and(|authority| authority.contains('.') && valid_authority(authority))
    {
        return Some(Link {
            col,
            len: token.chars().count(),
            kind: LinkKind::Url,
            target: format!("https://{token}"),
            line: None,
            column: None,
        });
    }
    // mailto: address (query kept; the opener re-adds `mailto:`).
    if let Some(rest) = lower.strip_prefix("mailto:") {
        let addr = &token[token.len() - rest.len()..];
        let bare = addr.split('?').next().unwrap_or("");
        if valid_email(bare) {
            return Some(Link {
                col,
                len: token.chars().count(),
                kind: LinkKind::Email,
                target: addr.to_string(),
                line: None,
                column: None,
            });
        }
        return None;
    }
    // scp-like git remote: git@github.com:user/repo.git — a URL,
    // not an e-mail and not a local path.
    if let Some((user_host, path)) = token.split_once(':') {
        if let Some((user, host)) = user_host.split_once('@') {
            if !user.is_empty()
                && host.contains('.')
                && !path.is_empty()
                && !path.starts_with('/')
                && path.contains('/')
            {
                return Some(Link {
                    col,
                    len: token.chars().count(),
                    kind: LinkKind::Url,
                    target: format!("ssh://{user}@{host}/{path}"),
                    line: None,
                    column: None,
                });
            }
        }
    }
    // Bare host:port/path (dev servers): localhost:3000/app,
    // 127.0.0.1:8080/x, [::1]:8080/x, example.com:8443/x.
    // A port AND a path are both required, so times (12:30),
    // ratios and plain hostnames stay unlinked.
    if let Some(link) = bare_host_port(col, token) {
        return Some(link);
    }
    // E-mail: one @, dotted domain, no slash.
    if !token.contains('/') && !token.contains('\\') && valid_email(token) {
        return Some(Link {
            col,
            len: token.chars().count(),
            kind: LinkKind::Email,
            target: token.to_string(),
            line: None,
            column: None,
        });
    }
    // File path: absolute, ~/…, ./…, ../…, Windows drive, or a
    // relative path containing a slash and a file extension, each
    // optionally suffixed with :line[:col].
    // MSVC style: C:\src\main.cpp(142,9) / src/main.rs(142)
    if let Some(link) = msvc_path(col, token) {
        return Some(link);
    }
    let (path, line_no, column) = split_line_col(token)?;
    if is_path(path) {
        return Some(Link {
            col,
            len: token.chars().count(),
            kind: LinkKind::FilePath,
            target: path.to_string(),
            line: line_no,
            column,
        });
    }
    None
}

fn bare_host_port(col: usize, token: &str) -> Option<Link> {
    let (host, rest) = if let Some(r) = token.strip_prefix('[') {
        let (addr, tail) = r.split_once(']')?;
        // proof21: a real IPv6 literal, as valid_authority
        // already required; [::::] linked as a URL.
        if addr.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        (format!("[{addr}]"), tail.strip_prefix(':')?)
    } else {
        let (host, rest) = token.split_once(':')?;
        let is_ipv4 = host.split('.').count() == 4
            && host
                .split('.')
                .all(|o| crate::proof2::parse_small_decimal(o, 255).is_some());
        let is_name = host == "localhost"
            || (host.contains('.')
                && host
                    .rsplit('.')
                    .next()
                    .is_some_and(|t| t.len() >= 2 && t.chars().all(|c| c.is_alphabetic()))
                && host
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-')));
        if !is_ipv4 && !is_name {
            return None;
        }
        (host.to_string(), rest)
    };
    let (port, path) = rest.split_once('/')?;
    // Strict bounded parse: an overflowing port spelling is
    // refused, not read as "parse failed, so not over the
    // limit" and linked anyway. Port zero is not a service.
    match crate::proof2::parse_small_decimal(port, 65_535) {
        Some(1..) => {}
        _ => return None,
    }
    // 127.evil.com is a public name, not loopback: only a
    // numeric 127.0.0.0/8 literal is local (proof23).
    let loopback_v4 = host.strip_prefix("127.").is_some_and(|rest| {
        rest.split('.').count() == 3
            && rest
                .split('.')
                .all(|o| crate::proof2::parse_small_decimal(o, 255).is_some())
    });
    let local = host == "localhost" || loopback_v4 || host == "[::1]";
    Some(Link {
        col,
        len: token.chars().count(),
        kind: LinkKind::Url,
        target: format!(
            "{}://{host}:{port}/{path}",
            if local { "http" } else { "https" }
        ),
        line: None,
        column: None,
    })
}

fn msvc_path(col: usize, token: &str) -> Option<Link> {
    let inner = token.strip_suffix(')')?;
    let (path, nums) = inner.rsplit_once('(')?;
    // proof21: an overflowing or zero line/col was consumed
    // into the span but silently dropped to None; refuse the
    // link instead of landing without its location.
    let pos = |s: &str| s.parse::<usize>().ok().filter(|n| *n >= 1);
    let (line_no, column) = match nums.split_once(',') {
        Some((l, c))
            if !l.is_empty()
                && !c.is_empty()
                && l.bytes().all(|b| b.is_ascii_digit())
                && c.bytes().all(|b| b.is_ascii_digit()) =>
        {
            (Some(pos(l)?), Some(pos(c)?))
        }
        None if !nums.is_empty() && nums.bytes().all(|b| b.is_ascii_digit()) => {
            (Some(pos(nums)?), None)
        }
        _ => return None,
    };
    if !is_path(path) {
        return None;
    }
    Some(Link {
        col,
        len: token.chars().count(),
        kind: LinkKind::FilePath,
        target: path.to_string(),
        line: line_no,
        column,
    })
}

/// Split `path:line:col` / `path:line` suffixes. A Windows drive
/// colon (`C:\…`) is not a line suffix.
fn split_line_col(token: &str) -> Option<(&str, Option<usize>, Option<usize>)> {
    let mut parts: Vec<&str> = token.rsplitn(3, ':').collect();
    parts.reverse();
    let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    // proof21: overflowing/zero line:col refuses the link
    // (None) instead of consuming the suffix and dropping it.
    let pos = |s: &str| s.parse::<usize>().ok().filter(|n| *n >= 1);
    match parts.len() {
        3 if numeric(parts[1]) && numeric(parts[2]) && !parts[0].is_empty() => Some((
            // Rejoin: the path itself may contain the first colon
            // only via rsplitn(3) semantics when there were >2.
            &token[..token.len() - parts[1].len() - parts[2].len() - 2],
            Some(pos(parts[1])?),
            Some(pos(parts[2])?),
        )),
        _ => {
            if let Some((path, tail)) = token.rsplit_once(':') {
                if numeric(tail) && !path.is_empty() && path.len() > 1 {
                    return Some((path, Some(pos(tail)?), None));
                }
            }
            Some((token, None, None))
        }
    }
}

fn is_path(path: &str) -> bool {
    if path.len() < 3 {
        return false;
    }
    // Windows drive: C:\… or C:/…
    let b = path.as_bytes();
    if b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
    {
        return true;
    }
    // UNC: \\server\share\file.txt (two leading backslashes,
    // at least server + share components).
    if let Some(rest) = path.strip_prefix("\\\\") {
        let parts: Vec<&str> = rest.split('\\').filter(|p| !p.is_empty()).collect();
        return parts.len() >= 2 && parts.iter().all(|p| p.chars().any(|c| c.is_alphanumeric()));
    }
    // Root-relative Windows: \Users\roshan\notes.md
    if path.starts_with('\\') {
        return path.matches('\\').count() >= 2
            && path.chars().filter(|c| c.is_alphanumeric()).count() >= 2;
    }
    // ~user/path, $HOME/path, %USERPROFILE%\path
    if (path.starts_with('~') && path.contains('/'))
        || (path.starts_with('$') && path.contains('/'))
        || (path.starts_with('%') && path[1..].contains('%'))
    {
        return path.chars().filter(|c| c.is_alphanumeric()).count() >= 3;
    }
    if path.starts_with('/')
        || path.starts_with("~/")
        || path.starts_with("./")
        || path.starts_with("../")
    {
        // Avoid matching lone slashes / flag-like fragments: need
        // at least one more path-ish character beyond the prefix.
        return path.chars().filter(|c| c.is_alphanumeric()).count() >= 2;
    }
    // Relative path with a directory and an extension:
    // src/main.rs or src\\main.rs
    if path.contains('/') || path.contains('\\') {
        let last = path.rsplit(['/', '\\']).next().unwrap_or("");
        if let Some((stem, ext)) = last.rsplit_once('.') {
            return !stem.is_empty()
                && (1..=10).contains(&ext.len())
                && ext.chars().all(|c| c.is_alphanumeric());
        }
    }
    false
}

/// The link under cell column `col`, if any.
pub fn link_at(links: &[Link], col: usize) -> Option<&Link> {
    // Examined bound: find_links never returns more than
    // MAX_LINKS_PER_LINE, so a forged list past that is
    // not scanned whole (proof 20).
    links
        .iter()
        .take(MAX_LINKS_PER_LINE)
        .find(|l| col >= l.col && col < l.col.saturating_add(l.len))
}

// ------------------------------------------------------------------
// OSC 8 explicit hyperlinks: ESC ] 8 ; params ; URI ST … ESC ] 8 ; ; ST
// ------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq)]
pub struct Osc8 {
    pub params: String,
    /// Empty URI closes the current hyperlink.
    pub uri: String,
}

// Debug carries lengths only: URIs can embed credentials
// (proof16 supplement).
impl std::fmt::Debug for Osc8 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Osc8")
            .field("params_len", &self.params.len())
            .field("uri_len", &self.uri.len())
            .finish()
    }
}

impl Osc8 {
    pub fn is_close(&self) -> bool {
        self.uri.is_empty()
    }
    /// `id=` parameter, used by programs to join wrapped links.
    pub fn id(&self) -> Option<&str> {
        self.params.split(':').find_map(|kv| kv.strip_prefix("id="))
    }
}

/// Parse the payload after `ESC ]` (without terminator): returns
/// Some for `8;params;uri`. Other OSC payloads return None.
/// The shared OSC grammar applies (`08;…` is the hyperlink
/// every classifier calls it), and the URI/params are capped
/// at the registry's limits instead of allocating whatever
/// a direct caller hands in.
pub fn parse_osc8(payload: &str) -> Option<Osc8> {
    // Total payload cap before command splitting: a huge
    // leading-zero prefix was scanned whole (proof 20).
    if payload.len() > 1024 + crate::osc8_registry::MAX_URI_BYTES + 16 {
        return None;
    }
    let (command, rest) = crate::proof2::split_osc_command(payload)?;
    if command != 8 {
        return None;
    }
    let (params, uri) = rest.split_once(';')?;
    if params.len() > 1024 || uri.len() > crate::osc8_registry::MAX_URI_BYTES {
        return None;
    }
    Some(Osc8 {
        params: params.to_string(),
        uri: uri.to_string(),
    })
}

/// Whether a URI is safe to hand to the OS opener from a terminal
/// click. Programs can emit OSC 8 with any URI; only web/mail and
/// file schemes are openable — `javascript:`, custom app schemes
/// and friends are refused (same stance as Windows Terminal).
pub fn is_openable_uri(uri: &str) -> bool {
    // Agree with `link_policy` on the basics it refuses
    // outright: smuggled whitespace/control/hidden-format
    // characters, and an empty authority/address behind an
    // allowlisted scheme prefix (`https://` alone opens
    // nothing). The full risk calculus stays in link_policy.
    if uri.len() > crate::osc8_registry::MAX_URI_BYTES
        || uri
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || crate::proof2::is_hidden_format(c))
    {
        return false;
    }
    let lower = uri.to_ascii_lowercase();
    if let Some(rest) = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
    {
        // Authority must name a real host (proof15).
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        // proof21: password-bearing userinfo is not openable
        // without the policy layer's confirmation.
        if let Some((userinfo, _)) = authority.rsplit_once('@') {
            if userinfo.contains(':') {
                return false;
            }
        }
        return valid_authority(authority);
    }
    if let Some(rest) = lower.strip_prefix("file://") {
        if !(rest.starts_with('/') || rest.contains('/')) {
            return false;
        }
        // proof21: executable/network file URIs confirm first
        // in link_policy; this predicate must not green-light
        // them past that layer.
        let plan = crate::link_policy::plan_link_open(uri, "");
        return !plan
            .risks
            .contains(&crate::link_policy::Risk::FileExecutableOrNetwork);
    }
    if let Some(rest) = lower.strip_prefix("mailto:") {
        // proof21: header-bearing mailto confirms first in
        // link_policy (MailtoWithHeaders).
        if rest.contains('?') {
            return false;
        }
        let address = rest.split('?').next().unwrap_or("");
        // Same address shape find_links requires: a@b and
        // a@b..co are not openable mail targets (proof 20).
        return valid_email(address);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_with_sentence_punctuation() {
        let links = find_links("see https://crabbyfiles.com/docs, or (http://x.dev/a_(b)).");
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].target, "https://crabbyfiles.com/docs");
        assert_eq!(links[0].col, 4);
        assert_eq!(links[1].target, "http://x.dev/a_(b)");
        let links = find_links("visit www.example.com today");
        assert_eq!(links[0].target, "https://www.example.com");
        assert!(find_links("no links here, just words.").is_empty());
        assert!(find_links("https:// alone").is_empty());
    }

    #[test]
    fn compiler_paths_with_line_col() {
        let links = find_links("error at crates/app/src/main.rs:142:9: mismatched types");
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].kind, LinkKind::FilePath);
        assert_eq!(links[0].target, "crates/app/src/main.rs");
        assert_eq!(links[0].line, Some(142));
        assert_eq!(links[0].column, Some(9));

        let links = find_links(r"  at C:\Users\roshan\project\main.rs:7");
        assert_eq!(links[0].target, r"C:\Users\roshan\project\main.rs");
        assert_eq!(links[0].line, Some(7));

        let links = find_links("opened /home/roshan/notes.md and ~/todo.txt");
        assert_eq!(links.len(), 2);
        assert_eq!(links[1].target, "~/todo.txt");

        // Not paths: flags, ratios, versions, plain words with dots.
        assert!(find_links("ratio 16/9 version 1.2.3 file.txt").is_empty());
    }

    #[test]
    fn emails_and_link_at() {
        let line = "mail hello@crabbyfiles.com please";
        let links = find_links(line);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].kind, LinkKind::Email);
        assert_eq!(link_at(&links, 6).unwrap().target, "hello@crabbyfiles.com");
        assert!(link_at(&links, 0).is_none());
        assert!(link_at(&links, 40).is_none());
        // git ssh remote is not an e-mail (contains slash after @… actually colon form)
        assert!(find_links("user@localhost").is_empty());
    }

    #[test]
    fn ipv6_mailto_and_embedded_urls() {
        let links = find_links("dev at http://[::1]:8080/app?x=1 and https://[2001:db8::1]/docs.");
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].target, "http://[::1]:8080/app?x=1");
        assert_eq!(links[1].target, "https://[2001:db8::1]/docs");
        // Bracketed non-IPv6 / unclosed hosts are not URLs.
        assert!(find_links("http://[example]/x http://[::1/x").is_empty());
        // Query array brackets stay in the URL; prose brackets don't.
        let links = find_links("[see https://x.dev/?a[]=1]");
        assert_eq!(links[0].target, "https://x.dev/?a[]=1");
        // Markdown-embedded and quoted URLs.
        let links = find_links("read [the docs](https://x.dev/guide) or \"https://y.dev/a\".");
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].target, "https://x.dev/guide");
        assert_eq!(links[0].col, 16);
        assert_eq!(links[1].target, "https://y.dev/a");
        // mailto: is an e-mail link, target without the scheme.
        let links = find_links("write mailto:hello@crabbyfiles.com?subject=Hi today");
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].kind, LinkKind::Email);
        assert_eq!(links[0].target, "hello@crabbyfiles.com?subject=Hi");
        assert!(find_links("mailto:not-an-address").is_empty());
    }

    #[test]
    fn windows_unc_msvc_and_relative_backslash_paths() {
        let links =
            find_links(r"copy \\server\share\docs\report.txt and C:\src\main.cpp(142,9) done");
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].kind, LinkKind::FilePath);
        assert_eq!(links[0].target, r"\\server\share\docs\report.txt");
        assert_eq!(links[1].target, r"C:\src\main.cpp");
        assert_eq!(links[1].line, Some(142));
        assert_eq!(links[1].column, Some(9));
        let links =
            find_links(r"err src\main.rs:10:2 and src/lib.rs(7) and \Users\roshan\notes.md");
        assert_eq!(links.len(), 3);
        assert_eq!(links[0].target, r"src\main.rs");
        assert_eq!(links[0].line, Some(10));
        assert_eq!(links[1].line, Some(7));
        assert_eq!(links[2].target, r"\Users\roshan\notes.md");
        // Windows drive with line:col (both suffixes).
        let links = find_links(r"C:\project\main.rs:142:9: error");
        assert_eq!(links[0].target, r"C:\project\main.rs");
        assert_eq!(links[0].column, Some(9));
        let links = find_links("open ~roshan/notes.md $HOME/todo.txt %USERPROFILE%\\file.txt");
        assert_eq!(links.len(), 3);
    }

    #[test]
    fn bare_host_port_and_scp_remote() {
        let links = find_links("serving localhost:3000/app and 127.0.0.1:8080/x and [::1]:9000/y");
        assert_eq!(links.len(), 3);
        assert_eq!(links[0].target, "http://localhost:3000/app");
        assert_eq!(links[1].target, "http://127.0.0.1:8080/x");
        assert_eq!(links[2].target, "http://[::1]:9000/y");
        let links = find_links("prod example.com:8443/admin");
        assert_eq!(links[0].target, "https://example.com:8443/admin");
        let links = find_links("origin git@github.com:crabbyfiles/crabbyfiles.git (fetch)");
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].kind, LinkKind::Url);
        assert_eq!(
            links[0].target,
            "ssh://git@github.com/crabbyfiles/crabbyfiles.git"
        );
    }

    #[test]
    fn no_false_positives_on_plain_text() {
        for line in [
            "time 12:30:45 ratio 16/9 version 1.2.3 count 1,000.00",
            "array [1, 2, 3] map {key:value} a[b]=c x=1;y=2",
            "localhost:3000 no path, example.com no port or path",
            "bad emails .a@b.com a.@b.com a@b..com a@-b.com a@b.c",
            "call foo(142,9) and bar.rs(abc) plain file.txt",
            "score 3:2 at 10:15, range 1..10, pi=3.14159",
        ] {
            assert!(
                find_links(line).is_empty(),
                "false positive in {line:?}: {:?}",
                find_links(line)
            );
        }
    }

    #[test]
    fn osc8_parse_and_safety() {
        let o = parse_osc8("8;id=42;https://example.com").unwrap();
        assert_eq!(o.uri, "https://example.com");
        assert_eq!(o.id(), Some("42"));
        assert!(!o.is_close());
        let close = parse_osc8("8;;").unwrap();
        assert!(close.is_close());
        assert!(parse_osc8("0;window title").is_none());
        assert!(is_openable_uri("https://example.com"));
        assert!(is_openable_uri("mailto:a@b.dev"));
        assert!(!is_openable_uri("javascript:alert(1)"));
        assert!(!is_openable_uri("ms-msdt:/id"));
    }
}
