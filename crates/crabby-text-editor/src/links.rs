//! Link and reference audit (Leap-11): extract every link-like
//! construct from a Markdown-ish document and check the web of
//! references for rot — undefined reference labels, unused or
//! duplicated definitions, footnotes that never resolve, empty
//! or unsafe targets, images without alt text, and malformed
//! percent-escapes. `heading_ops` owns heading structure and
//! TOCs; this module owns where the document points.
//!
//! Recognised constructs (fenced code blocks and inline code
//! spans are skipped — a link shown as code is not a link):
//! - inline links/images: `[text](target "title")`, `![alt](src)`
//! - full/collapsed references: `[text][label]`, `[text][]`
//!   (shortcut references `[text]` are deliberately *not*
//!   recognised: in prose they are usually just bracketed text,
//!   and flagging them would drown real findings)
//! - reference and footnote definitions: `[label]: target`,
//!   `[^label]: note`
//! - footnote uses: `[^label]`
//! - autolinks: `<https://…>`, `<name@example.com>`
//! - bare URLs (`http://`, `https://`, `ftp://`, `www.`) and
//!   bare email addresses, with trailing sentence punctuation
//!   and unbalanced closing brackets trimmed the way renderers
//!   do it.
//!
//! Honesty notes: this is a lexical scan, not a Markdown
//! parser. Nested brackets inside link text are handled one
//! level deep; link text spanning lines is not recognised.
//! Nothing here fetches or validates that a target exists —
//! "unsafe scheme" means the scheme itself (`javascript:`,
//! `data:`, `vbscript:`, `file:`) is one an editor should
//! refuse to open, not that the destination is malicious.
//!
//! Hostile-input rules: scanned bytes, link/definition counts
//! and stored target/text lengths are capped (totals in the
//! stats stay exact), all scanning is byte-indexed over ASCII
//! delimiters so multibyte text cannot panic it, and label
//! normalisation is bounded.

use std::collections::BTreeMap;

/// Most text one audit scans; beyond it the report is marked
/// truncated and the tail is not examined.
pub const MAX_LINK_SCAN_BYTES: usize = 1024 * 1024;
/// Most links stored in one report (stats still count all).
pub const MAX_LINKS: usize = 2_000;
/// Most reference/footnote definitions stored.
pub const MAX_DEFINITIONS: usize = 1_000;
/// Most diagnostics stored (stats still count all).
pub const MAX_LINK_DIAGNOSTICS: usize = 500;
/// Longest stored link text / label, in bytes (char-boundary
/// truncated).
pub const MAX_LINK_TEXT_BYTES: usize = 512;
/// Longest stored target, in bytes.
pub const MAX_TARGET_BYTES: usize = 2_048;

/// What sort of link construct was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LinkKind {
    Inline,
    Image,
    Reference,
    FootnoteUse,
    Autolink,
    BareUrl,
    Email,
}

impl LinkKind {
    pub fn label(self) -> &'static str {
        match self {
            LinkKind::Inline => "inline",
            LinkKind::Image => "image",
            LinkKind::Reference => "reference",
            LinkKind::FootnoteUse => "footnote",
            LinkKind::Autolink => "autolink",
            LinkKind::BareUrl => "bare-url",
            LinkKind::Email => "email",
        }
    }
}

/// Where a target points, coarsely.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetKind {
    /// `http:`/`https:`/`ftp:` (and bare `www.`).
    Web,
    Email,
    /// `#fragment` within the same document.
    Anchor,
    RelativePath,
    AbsolutePath,
    /// A scheme an editor must not open: `javascript:`,
    /// `data:`, `vbscript:`, `file:`.
    UnsafeScheme,
    /// Some other `scheme:` the editor does not know.
    OtherScheme,
    Empty,
}

/// One extracted link. `start`/`end` are byte offsets of the
/// whole construct; `line`/`col` are 1-based (col in chars).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub kind: LinkKind,
    /// Visible text (alt text for images; the address itself
    /// for autolinks/bare URLs/emails).
    pub text: String,
    /// The destination when written inline; `None` for
    /// reference/footnote uses (resolve via the report).
    pub target: Option<String>,
    /// Normalised reference/footnote label, when applicable.
    pub label: Option<String>,
    pub start: usize,
    pub end: usize,
    pub line: usize,
    pub col: usize,
}

/// A `[label]: target` or `[^label]: note` definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkDefinition {
    /// Normalised label.
    pub label: String,
    /// Target for reference definitions; the note text
    /// (truncated) for footnotes.
    pub target: String,
    pub footnote: bool,
    pub line: usize,
}

/// One audit finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkDiagKind {
    UndefinedReference,
    UnusedDefinition,
    DuplicateDefinition,
    UndefinedFootnote,
    UnusedFootnote,
    DuplicateFootnote,
    EmptyTarget,
    UnsafeScheme,
    MissingAltText,
    InvalidPercentEscape,
    /// Target contains a literal space or control character.
    UnencodedWhitespace,
}

impl LinkDiagKind {
    pub fn label(self) -> &'static str {
        match self {
            LinkDiagKind::UndefinedReference => "undefined-reference",
            LinkDiagKind::UnusedDefinition => "unused-definition",
            LinkDiagKind::DuplicateDefinition => "duplicate-definition",
            LinkDiagKind::UndefinedFootnote => "undefined-footnote",
            LinkDiagKind::UnusedFootnote => "unused-footnote",
            LinkDiagKind::DuplicateFootnote => "duplicate-footnote",
            LinkDiagKind::EmptyTarget => "empty-target",
            LinkDiagKind::UnsafeScheme => "unsafe-scheme",
            LinkDiagKind::MissingAltText => "missing-alt-text",
            LinkDiagKind::InvalidPercentEscape => "invalid-percent-escape",
            LinkDiagKind::UnencodedWhitespace => "unencoded-whitespace",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkDiagnostic {
    pub kind: LinkDiagKind,
    pub line: usize,
    pub message: String,
}

/// Exact totals, even when stored lists are capped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkStats {
    pub links: usize,
    pub inline: usize,
    pub images: usize,
    pub references: usize,
    pub footnote_uses: usize,
    pub autolinks: usize,
    pub bare_urls: usize,
    pub emails: usize,
    pub definitions: usize,
    pub footnote_definitions: usize,
    pub diagnostics: usize,
    pub unsafe_targets: usize,
    pub external_hosts: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkReport {
    pub links: Vec<Link>,
    pub definitions: Vec<LinkDefinition>,
    pub diagnostics: Vec<LinkDiagnostic>,
    pub stats: LinkStats,
    /// True when the scan cap or a storage cap dropped data.
    pub truncated: bool,
}

impl LinkReport {
    /// Resolve a reference/footnote label to its definition
    /// target (first definition wins, as in Markdown).
    pub fn resolve(&self, label: &str) -> Option<&str> {
        // Reference definitions win over footnote definitions
        // sharing a label (proof13).
        self.resolve_kind(label, false)
            .or_else(|| self.resolve_kind(label, true))
    }

    fn resolve_kind(&self, label: &str, footnote: bool) -> Option<&str> {
        let want = normalize_label(label);
        self.definitions
            .iter()
            .find(|d| d.label == want && d.footnote == footnote)
            .map(|d| d.target.as_str())
    }

    /// The effective destination of a link: its inline target,
    /// or the definition its label resolves to.
    pub fn effective_target<'a>(&'a self, link: &'a Link) -> Option<&'a str> {
        if let Some(t) = &link.target {
            return Some(t.as_str());
        }
        // A reference use must not resolve to a footnote
        // definition (or vice versa): the scanner keys
        // definitions by (label, footnote) (proof13).
        link.label
            .as_deref()
            .and_then(|l| self.resolve_kind(l, link.kind == LinkKind::FootnoteUse))
    }

    pub fn diagnostics_of(&self, kind: LinkDiagKind) -> usize {
        self.diagnostics.iter().filter(|d| d.kind == kind).count()
    }

    pub fn is_clean(&self) -> bool {
        // A truncated audit never examined the tail, so it
        // cannot claim the document is clean.
        !self.truncated && self.stats.diagnostics == 0
    }
}

/// Markdown label matching: case-insensitive, internal
/// whitespace collapsed, trimmed.
pub fn normalize_label(label: &str) -> String {
    // Bounded stored form without collisions (proof21):
    // truncating at 256 chars made distinct long labels
    // equal, so a reference resolved to the wrong
    // definition. Keep a 256-char prefix plus an FNV-1a
    // hash and length of the full normalised stream;
    // definitions and uses pass through here alike, so
    // equality is preserved and distinct labels differ.
    let mut out = String::new();
    let mut pending_space = false;
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut total = 0usize;
    let feed = |out: &mut String, hash: &mut u64, total: &mut usize, ch: char| {
        let mut buf = [0u8; 4];
        for &b in ch.encode_utf8(&mut buf).as_bytes() {
            *hash ^= u64::from(b);
            *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        *total += 1;
        if *total <= 256 {
            out.push(ch);
        }
    };
    for ch in label.chars() {
        if ch.is_whitespace() {
            pending_space = total > 0;
        } else {
            if pending_space {
                feed(&mut out, &mut hash, &mut total, ' ');
                pending_space = false;
            }
            for lower in ch.to_lowercase() {
                feed(&mut out, &mut hash, &mut total, lower);
            }
        }
    }
    if total > 256 {
        out.push_str(&format!("#{hash:016x}:{total}"));
    }
    out
}

/// Decode the forms CommonMark decodes in a link
/// destination before it becomes an href: backslash escapes
/// of ASCII punctuation and character references
/// (`javascript&#58;`, `javascript\:`). Classifying the raw
/// spelling reported both as clean relative paths (proof13).
fn decode_destination(target: &str) -> String {
    let mut out = String::with_capacity(target.len());
    let mut chars = target.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.peek() {
                Some(&next) if next.is_ascii_punctuation() => {
                    out.push(next);
                    chars.next();
                }
                _ => out.push('\\'),
            },
            '&' => {
                let rest: String = chars.clone().take(12).collect();
                let decoded = rest.find(';').and_then(|semi| {
                    let body = &rest[..semi];
                    let value = if let Some(hex) =
                        body.strip_prefix("#x").or_else(|| body.strip_prefix("#X"))
                    {
                        u32::from_str_radix(hex, 16).ok()
                    } else if let Some(dec) = body.strip_prefix('#') {
                        dec.parse::<u32>().ok()
                    } else {
                        match body {
                            "colon" => Some(':' as u32),
                            "Tab" => Some('\t' as u32),
                            "NewLine" => Some('\n' as u32),
                            "sol" => Some('/' as u32),
                            "bsol" => Some('\\' as u32),
                            "amp" => Some('&' as u32),
                            "lt" => Some('<' as u32),
                            "gt" => Some('>' as u32),
                            "quot" => Some('"' as u32),
                            "apos" => Some('\'' as u32),
                            _ => None,
                        }
                    }?;
                    char::from_u32(value).map(|ch| (ch, semi + 1))
                });
                match decoded {
                    Some((ch, consumed)) => {
                        out.push(ch);
                        for _ in 0..consumed {
                            chars.next();
                        }
                    }
                    None => out.push('&'),
                }
            }
            _ => out.push(c),
        }
    }
    out
}

/// Classify a link target.
pub fn classify_target(target: &str) -> TargetKind {
    // Browsers strip leading C0/space and remove tab/LF/CR
    // anywhere in a URL before scheme parsing, so
    // `java\tscript:` and `\u{1}javascript:` execute as
    // javascript:. Classify the cleaned form, not the raw.
    let decoded = decode_destination(target);
    let cleaned: String = decoded
        .trim_start_matches(|c: char| (c as u32) <= 0x20)
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let t = cleaned.trim();
    if t.is_empty() {
        return TargetKind::Empty;
    }
    if t.starts_with('#') {
        return TargetKind::Anchor;
    }
    if t.starts_with("//") {
        // Protocol-relative: inherits the page scheme, points
        // at an external host.
        return TargetKind::Web;
    }
    if t.starts_with('/') || t.starts_with("\\\\") {
        return TargetKind::AbsolutePath;
    }
    // Bare `www.` before scheme parsing: the port colon in
    // `www.example.com:8080/x` otherwise made the host a
    // scheme (`OtherScheme`, no host) (proof15 review).
    if t.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("www.")) {
        return TargetKind::Web;
    }
    if let Some(colon) = t.find(':') {
        let scheme = &t[..colon];
        let valid_scheme = !scheme.is_empty()
            && scheme.len() <= 32
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
            && scheme
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic());
        if valid_scheme {
            return match scheme.to_ascii_lowercase().as_str() {
                "http" | "https" | "ftp" => TargetKind::Web,
                "mailto" => TargetKind::Email,
                "javascript" | "data" | "vbscript" | "file" => TargetKind::UnsafeScheme,
                _ => TargetKind::OtherScheme,
            };
        }
    }
    if looks_like_email(t) {
        return TargetKind::Email;
    }
    TargetKind::RelativePath
}

/// Conservative email shape check: one `@`, non-empty local
/// part, dotted domain with an alphabetic final label.
pub fn looks_like_email(s: &str) -> bool {
    let s = s.trim();
    if s.len() < 5 || s.len() > 254 || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let mut parts = s.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if local.is_empty()
        || local.starts_with('.')
        || local.ends_with('.')
        || !local
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '%'))
    {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
        && labels
            .last()
            .is_some_and(|tld| tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()))
}

/// The host of a web target (`https://user@host:port/path` →
/// `host`), lowercased; `None` for non-web targets. Only the
/// schemes [`classify_target`] calls Web (http/https/ftp,
/// protocol-relative, bare `www.`) have a host here: any
/// `scheme://` used to yield one, so `javascript://…` and
/// `file://host/…` polluted the external-host census, IPv6
/// literals returned `"["`, and authorities with spaces or
/// non-numeric ports were reported verbatim (proof15).
pub fn host_of(target: &str) -> Option<String> {
    if classify_target(target) != TargetKind::Web {
        return None;
    }
    let decoded = decode_destination(target);
    let cleaned: String = decoded
        .trim_start_matches(|c: char| (c as u32) <= 0x20)
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let t = cleaned.trim();
    let lower = t.to_ascii_lowercase();
    // The bare-target fallback is `www.`-only (main,
    // proof15 review): a scheme target without `://`
    // (`https:/example.com`, `ftp:/x`) has no authority,
    // and falling through parsed the scheme itself as the
    // host (`https`, empty port). The one exception is
    // the backslash form below (proof25).
    let rest = if let Some(idx) = t.find("://") {
        &t[idx + 3..]
    } else if let Some(rest) = t.strip_prefix("//") {
        rest
    } else if ["https:", "http:", "ftp:"]
        .iter()
        .any(|scheme| lower.starts_with(scheme))
        && t[t.find(':').unwrap_or(0) + 1..].starts_with('\\')
    {
        // Backslash form `https:\\evil.example/x` (proof25):
        // browsers treat backslashes as slashes for special
        // schemes; the authority follows the scheme colon,
        // not the scheme word itself.
        let colon = t.find(':').unwrap_or(0);
        t[colon + 1..].trim_start_matches(['/', '\\'])
    } else if t.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("www.")) {
        t
    } else {
        return None;
    };
    let authority = rest.split(['/', '?', '#', '\\']).next()?;
    let authority = match authority.rsplit_once('@') {
        Some((userinfo, hostport)) => {
            if userinfo.is_empty() {
                return None;
            }
            hostport
        }
        None => authority,
    };
    let valid_port = |port: &str| {
        port.is_empty()
            || (port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u32>().is_ok_and(|n| n <= 65_535))
    };
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, tail) = bracketed.split_once(']')?;
        let port_ok = tail.is_empty() || tail.strip_prefix(':').is_some_and(valid_port);
        let host_ok = !host.is_empty()
            && host.len() <= 45
            && host.contains(':')
            && host
                .chars()
                .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.'));
        return (host_ok && port_ok).then(|| host.to_ascii_lowercase());
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if port.is_some_and(|p| !valid_port(p)) {
        return None;
    }
    let host = host.strip_suffix('.').unwrap_or(host).to_lowercase();
    let labels_ok = !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
        });
    labels_ok.then_some(host)
}

/// Every `%` must be followed by two hex digits.
pub fn valid_percent_escapes(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() || !b[i + 1].is_ascii_hexdigit() || !b[i + 2].is_ascii_hexdigit() {
                return false;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    true
}

fn truncate_bytes(s: &str, cap: usize) -> String {
    if s.len() <= cap {
        return s.to_string();
    }
    let mut end = cap;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Trim sentence punctuation and unbalanced closers from the
/// end of a bare URL, renderer-style.
fn trim_bare_url(url: &str) -> &str {
    // Bracket counts precomputed once and decremented as
    // closers trim: recounting over the whole URL per trimmed
    // char was quadratic on closer-flood URLs.
    let count = |c: char| url.matches(c).count();
    let (mut paren, mut bracket, mut brace) = (
        (count('('), count(')')),
        (count('['), count(']')),
        (count('{'), count('}')),
    );
    let mut end = url.len();
    loop {
        if end == 0 {
            break;
        }
        let last = url[..end].chars().next_back().unwrap();
        let trim = match last {
            '.' | ',' | ';' | ':' | '!' | '?' | '\'' | '"' | '…' => true,
            ')' => paren.1 > paren.0,
            ']' => bracket.1 > bracket.0,
            '}' => brace.1 > brace.0,
            '>' => true,
            _ => false,
        };
        if !trim {
            break;
        }
        match last {
            ')' => paren.1 -= 1,
            ']' => bracket.1 -= 1,
            '}' => brace.1 -= 1,
            _ => {}
        }
        end -= last.len_utf8();
    }
    &url[..end]
}

struct Scanner {
    report: LinkReport,
    /// (label, footnote) → index into definitions (first wins).
    def_index: BTreeMap<(String, bool), usize>,
    used_labels: BTreeMap<(String, bool), usize>,
}

impl Scanner {
    fn diag(&mut self, kind: LinkDiagKind, line: usize, message: String) {
        self.report.stats.diagnostics += 1;
        if self.report.diagnostics.len() < MAX_LINK_DIAGNOSTICS {
            self.report.diagnostics.push(LinkDiagnostic {
                kind,
                line,
                message,
            });
        } else {
            self.report.truncated = true;
        }
    }

    fn push_link(&mut self, link: Link) {
        self.report.stats.links += 1;
        match link.kind {
            LinkKind::Inline => self.report.stats.inline += 1,
            LinkKind::Image => self.report.stats.images += 1,
            LinkKind::Reference => self.report.stats.references += 1,
            LinkKind::FootnoteUse => self.report.stats.footnote_uses += 1,
            LinkKind::Autolink => self.report.stats.autolinks += 1,
            LinkKind::BareUrl => self.report.stats.bare_urls += 1,
            LinkKind::Email => self.report.stats.emails += 1,
        }
        if let Some(label) = &link.label {
            let footnote = link.kind == LinkKind::FootnoteUse;
            *self
                .used_labels
                .entry((label.clone(), footnote))
                .or_insert(0) += 1;
        }
        if let Some(target) = &link.target {
            self.check_target(target, link.line);
        }
        if link.kind == LinkKind::Image && link.text.trim().is_empty() {
            self.diag(
                LinkDiagKind::MissingAltText,
                link.line,
                "image has no alt text".into(),
            );
        }
        if self.report.links.len() < MAX_LINKS {
            self.report.links.push(link);
        } else {
            self.report.truncated = true;
        }
    }

    fn check_target(&mut self, target: &str, line: usize) {
        match classify_target(target) {
            TargetKind::Empty => self.diag(
                LinkDiagKind::EmptyTarget,
                line,
                "link target is empty".into(),
            ),
            TargetKind::UnsafeScheme => {
                self.report.stats.unsafe_targets += 1;
                self.diag(
                    LinkDiagKind::UnsafeScheme,
                    line,
                    format!("unsafe link scheme in {}", truncate_bytes(target, 64)),
                );
            }
            _ => {}
        }
        if target.chars().any(|c| c == ' ' || c.is_control()) {
            self.diag(
                LinkDiagKind::UnencodedWhitespace,
                line,
                format!(
                    "link target contains unencoded whitespace: {}",
                    truncate_bytes(target, 64)
                ),
            );
        }
        if !valid_percent_escapes(target) {
            self.diag(
                LinkDiagKind::InvalidPercentEscape,
                line,
                format!(
                    "link target has a malformed percent-escape: {}",
                    truncate_bytes(target, 64)
                ),
            );
        }
    }

    fn push_definition(&mut self, def: LinkDefinition) {
        if def.footnote {
            self.report.stats.footnote_definitions += 1;
        } else {
            self.report.stats.definitions += 1;
            self.check_target(&def.target.clone(), def.line);
        }
        let key = (def.label.clone(), def.footnote);
        if self.def_index.contains_key(&key) {
            let (kind, what) = if def.footnote {
                (LinkDiagKind::DuplicateFootnote, "footnote")
            } else {
                (LinkDiagKind::DuplicateDefinition, "reference")
            };
            self.diag(
                kind,
                def.line,
                format!("duplicate {what} definition [{}]", def.label),
            );
            return;
        }
        if self.report.definitions.len() < MAX_DEFINITIONS {
            self.def_index.insert(key, self.report.definitions.len());
            self.report.definitions.push(def);
        } else {
            self.report.truncated = true;
        }
    }
}

/// Find the closing `]` for a `[` at `open` within `line`,
/// allowing one level of nested brackets and `\` escapes.
/// Returns the byte index of the `]` within the line.
/// `Err(())` means the search was cut short (window or
/// depth cap), so a construct may exist past it: callers
/// mark the report truncated instead of clean (proof25).
fn closing_bracket(line: &str, open: usize) -> Result<Option<usize>, ()> {
    let b = line.as_bytes();
    let mut depth = 0usize;
    let mut i = open;
    // Bound the search: stored link text/labels are far
    // shorter than this, and an unbounded scan per '[' is
    // quadratic on bracket-flood lines. The depth cap makes
    // a `[` flood fail in O(cap) per bracket instead of
    // rescanning the whole window each time (proof25).
    let limit = (open + 8192).min(b.len());
    while i < limit {
        match b[i] {
            b'\\' => i += 1,
            b'[' => {
                depth += 1;
                if depth > 32 {
                    return Err(());
                }
            }
            b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Ok(Some(i));
                }
            }
            _ => {}
        }
        i += 1;
    }
    if limit < b.len() {
        Err(())
    } else {
        Ok(None)
    }
}

/// Parse `(target "title")` starting at the `(` byte index.
/// Returns (target, index just past `)`).
fn parse_inline_target(line: &str, open: usize) -> Option<(String, usize, bool)> {
    // Bounded window: scanning/allocating to EOL per '[' was
    // quadratic with allocation churn on bracket floods. A
    // target past the stored cap is truncated (flagged, so
    // the audit cannot report clean on a target it only
    // partly checked); a construct past the window is not
    // recognised as a link.
    let limit = (open + MAX_TARGET_BYTES + 4096).min(line.len());
    let b = &line.as_bytes()[..limit];
    let mut i = open + 1;
    while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
        i += 1;
    }
    let target;
    if i < b.len() && b[i] == b'<' {
        // Angle-bracketed target may contain spaces.
        let close = line[i..limit].find('>')? + i;
        target = line[i + 1..close].to_string();
        i = close + 1;
    } else {
        let start = i;
        let mut depth = 0usize;
        while i < b.len() {
            match b[i] {
                b'\\' => i += 1,
                b'(' => depth += 1,
                b')' => {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                }
                b' ' | b'\t' if depth == 0 => break,
                _ => {}
            }
            i += 1;
        }
        if i >= b.len() && limit < line.len() {
            return None;
        }
        let raw = &line[start..i];
        target = if raw.contains('\\') {
            raw.replace("\\(", "(").replace("\\)", ")")
        } else {
            raw.to_string()
        };
    }
    // Optional title, then the closing paren.
    while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
        i += 1;
    }
    if i < b.len() && matches!(b[i], b'"' | b'\'' | b'(') {
        let closer = if b[i] == b'(' { b')' } else { b[i] };
        i += 1;
        while i < b.len() && b[i] != closer {
            if b[i] == b'\\' {
                i += 1;
            }
            i += 1;
        }
        if i >= b.len() {
            return None;
        }
        i += 1;
        while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
            i += 1;
        }
    }
    if i < b.len() && b[i] == b')' {
        let truncated = target.len() > MAX_TARGET_BYTES;
        Some((truncate_bytes(&target, MAX_TARGET_BYTES), i + 1, truncated))
    } else {
        None
    }
}

/// Try to parse a definition line. Returns true when the line
/// was a definition (and should not be scanned for links —
/// footnote note text excepted, which may contain links).
fn parse_definition(sc: &mut Scanner, line: &str, line_no: usize) -> bool {
    let trimmed = line.trim_start();
    let indent = line.len() - trimmed.len();
    if indent > 3 || !trimmed.starts_with('[') {
        return false;
    }
    let close = match closing_bracket(trimmed, 0) {
        Ok(Some(close)) => close,
        Ok(None) => return false,
        Err(()) => {
            sc.report.truncated = true;
            return false;
        }
    };
    let rest = &trimmed[close + 1..];
    if !rest.starts_with(':') {
        return false;
    }
    let raw_label = &trimmed[1..close];
    let after = rest[1..].trim_start();
    if let Some(foot) = raw_label.strip_prefix('^') {
        if foot.trim().is_empty() {
            return false;
        }
        sc.push_definition(LinkDefinition {
            label: normalize_label(foot),
            target: truncate_bytes(after, MAX_LINK_TEXT_BYTES),
            footnote: true,
            line: line_no,
        });
        // Footnote text itself is prose; scan it for links by
        // falling through with the full line, but the `[^x]:`
        // prefix would be seen as a footnote use — so signal
        // "handled" and let the caller scan only the tail.
        return true;
    }
    if raw_label.trim().is_empty() || after.is_empty() {
        return false;
    }
    // Target is the first whitespace-delimited token, or an
    // angle-bracketed span.
    let target = if let Some(stripped) = after.strip_prefix('<') {
        match stripped.find('>') {
            Some(end) => stripped[..end].to_string(),
            None => return false,
        }
    } else {
        after.split_whitespace().next().unwrap_or("").to_string()
    };
    if target.len() > MAX_TARGET_BYTES {
        sc.report.truncated = true;
    }
    sc.push_definition(LinkDefinition {
        label: normalize_label(raw_label),
        target: truncate_bytes(&target, MAX_TARGET_BYTES),
        footnote: false,
        line: line_no,
    });
    true
}

/// Scan one line (outside fenced code) for link constructs.
/// `base` is the byte offset of the line start in the document.
fn scan_line(sc: &mut Scanner, line: &str, base: usize, line_no: usize) {
    let b = line.as_bytes();
    let mut i = 0usize;
    let mut col_cache = (0usize, 0usize); // (byte idx, chars before it)
                                          // Inline code spans, precomputed: a backtick run opens
                                          // a span only when an equal-length run later closes it.
                                          // An unmatched run is literal text (proof25: it put the
                                          // rest of the line in code state and hid unsafe links).
    let code_spans: Vec<(usize, usize)> = {
        let mut runs: Vec<(usize, usize)> = Vec::new();
        let mut j = 0usize;
        while j < b.len() {
            if b[j] == b'`' {
                let start = j;
                while j < b.len() && b[j] == b'`' {
                    j += 1;
                }
                runs.push((start, j));
            } else {
                j += 1;
            }
        }
        // Index runs by length so matching stays linear on
        // a backtick-run flood.
        let mut by_len: std::collections::BTreeMap<usize, Vec<usize>> =
            std::collections::BTreeMap::new();
        for (idx, &(start, end)) in runs.iter().enumerate() {
            by_len.entry(end - start).or_default().push(idx);
        }
        let mut spans = Vec::new();
        let mut r = 0usize;
        while r < runs.len() {
            let (start, end) = runs[r];
            let candidates = &by_len[&(end - start)];
            let next = candidates.partition_point(|&idx| idx <= r);
            match candidates.get(next) {
                Some(&close_idx) => {
                    spans.push((start, runs[close_idx].1));
                    r = close_idx + 1;
                }
                None => r += 1,
            }
        }
        spans
    };
    let mut span_idx = 0usize;
    while i < b.len() {
        while span_idx < code_spans.len() && code_spans[span_idx].1 <= i {
            span_idx += 1;
        }
        if span_idx < code_spans.len() && code_spans[span_idx].0 <= i {
            i = code_spans[span_idx].1;
            continue;
        }
        let c = b[i];
        if c == b'\\' {
            // Skip the escaped character whole (it may be
            // multibyte).
            i += 1;
            if i < b.len() {
                i += line[i..].chars().next().map_or(1, |ch| ch.len_utf8());
            }
            continue;
        }
        if !c.is_ascii() {
            i += line[i..].chars().next().map_or(1, |ch| ch.len_utf8());
            continue;
        }
        // Char column, tracked incrementally: recounting the
        // line prefix per character was quadratic on long
        // (minified/base64) lines. `i` only moves forward.
        col_cache.1 += line[col_cache.0..i].chars().count();
        col_cache.0 = i;
        let col = col_cache.1 + 1;

        // Image or link: ![...](...) / [...](...) / [...][...]
        let is_image = c == b'!' && i + 1 < b.len() && b[i + 1] == b'[';
        if is_image || c == b'[' {
            let open = if is_image { i + 1 } else { i };
            let close = match closing_bracket(line, open) {
                Ok(close) => close,
                Err(()) => {
                    sc.report.truncated = true;
                    None
                }
            };
            if let Some(close) = close {
                let inner = &line[open + 1..close];
                let after = close + 1;
                // Footnote use [^label] (not followed by ':').
                if !is_image {
                    if let Some(foot) = inner.strip_prefix('^') {
                        if !foot.trim().is_empty() && !(after < b.len() && b[after] == b':') {
                            sc.push_link(Link {
                                kind: LinkKind::FootnoteUse,
                                text: truncate_bytes(inner, MAX_LINK_TEXT_BYTES),
                                target: None,
                                label: Some(normalize_label(foot)),
                                start: base + i,
                                end: base + after,
                                line: line_no,
                                col,
                            });
                            i = after;
                            continue;
                        }
                    }
                }
                if after < b.len() && b[after] == b'(' {
                    if let Some((target, end, target_truncated)) = parse_inline_target(line, after)
                    {
                        if target_truncated {
                            sc.report.truncated = true;
                        }
                        sc.push_link(Link {
                            kind: if is_image {
                                LinkKind::Image
                            } else {
                                LinkKind::Inline
                            },
                            text: truncate_bytes(inner, MAX_LINK_TEXT_BYTES),
                            target: Some(target),
                            label: None,
                            start: base + i,
                            end: base + end,
                            line: line_no,
                            col,
                        });
                        i = end;
                        continue;
                    }
                }
                if after < b.len() && b[after] == b'[' {
                    let close2 = match closing_bracket(line, after) {
                        Ok(close2) => close2,
                        Err(()) => {
                            sc.report.truncated = true;
                            None
                        }
                    };
                    if let Some(close2) = close2 {
                        let raw_label = &line[after + 1..close2];
                        let label = if raw_label.trim().is_empty() {
                            inner
                        } else {
                            raw_label
                        };
                        sc.push_link(Link {
                            kind: if is_image {
                                LinkKind::Image
                            } else {
                                LinkKind::Reference
                            },
                            text: truncate_bytes(inner, MAX_LINK_TEXT_BYTES),
                            target: None,
                            label: Some(normalize_label(label)),
                            start: base + i,
                            end: base + close2 + 1,
                            line: line_no,
                            col,
                        });
                        i = close2 + 1;
                        continue;
                    }
                }
            }
            i += 1;
            continue;
        }

        // Autolink <https://…> / <name@example.com>
        if c == b'<' {
            // Bounded: an autolink target longer than the
            // stored cap is not recognised, and searching to
            // EOL per '<' is quadratic on angle-flood lines.
            let window_end = (i + MAX_TARGET_BYTES + 64).min(line.len());
            let window = &line[i..window_end];
            if let Some(rel) = window.find('>') {
                let inner = &line[i + 1..i + rel];
                let lower = inner.to_ascii_lowercase();
                if (lower.starts_with("http://")
                    || lower.starts_with("https://")
                    || lower.starts_with("ftp://"))
                    && !inner.chars().any(|ch| ch.is_whitespace())
                {
                    sc.push_link(Link {
                        kind: LinkKind::Autolink,
                        text: truncate_bytes(inner, MAX_LINK_TEXT_BYTES),
                        target: Some(truncate_bytes(inner, MAX_TARGET_BYTES)),
                        label: None,
                        start: base + i,
                        end: base + i + rel + 1,
                        line: line_no,
                        col,
                    });
                    i += rel + 1;
                    continue;
                }
                if looks_like_email(inner) {
                    sc.push_link(Link {
                        kind: LinkKind::Email,
                        text: inner.to_string(),
                        target: Some(format!("mailto:{inner}")),
                        label: None,
                        start: base + i,
                        end: base + i + rel + 1,
                        line: line_no,
                        col,
                    });
                    i += rel + 1;
                    continue;
                }
            }
            i += 1;
            continue;
        }

        // Bare URL / email at a word boundary.
        let boundary = i == 0 || {
            let prev = line[..i].chars().next_back().unwrap_or(' ');
            prev.is_whitespace() || matches!(prev, '(' | '[' | '{' | '"' | '\'' | '<' | '|')
        };
        if boundary && (c.is_ascii_alphabetic()) {
            let rest = &line[i..];
            let lower_prefix: String = rest
                .chars()
                .take(8)
                .collect::<String>()
                .to_ascii_lowercase();
            let is_url = lower_prefix.starts_with("http://")
                || lower_prefix.starts_with("https://")
                || lower_prefix.starts_with("ftp://")
                || lower_prefix.starts_with("www.");
            if is_url {
                let raw: &str = rest
                    .split(|ch: char| ch.is_whitespace() || ch == '<' || ch == '"')
                    .next()
                    .unwrap_or("");
                let url = trim_bare_url(raw);
                // Require something after the scheme/host dot.
                let meaningful = url.len() > 8 && url.contains('.');
                if meaningful {
                    if url.len() > MAX_TARGET_BYTES {
                        sc.report.truncated = true;
                    }
                    sc.push_link(Link {
                        kind: LinkKind::BareUrl,
                        text: truncate_bytes(url, MAX_LINK_TEXT_BYTES),
                        target: Some(truncate_bytes(url, MAX_TARGET_BYTES)),
                        label: None,
                        start: base + i,
                        end: base + i + url.len(),
                        line: line_no,
                        col,
                    });
                    i += url.len();
                    continue;
                }
            }
            // Bare email: token up to whitespace / delimiters.
            let raw: &str = rest
                .split(|ch: char| {
                    ch.is_whitespace()
                        || matches!(ch, '<' | '>' | '(' | ')' | '[' | ']' | '"' | '\'')
                })
                .next()
                .unwrap_or("");
            let candidate = raw.trim_end_matches(['.', ',', ';', ':', '!', '?']);
            if candidate.contains('@') && looks_like_email(candidate) {
                sc.push_link(Link {
                    kind: LinkKind::Email,
                    text: candidate.to_string(),
                    target: Some(format!("mailto:{candidate}")),
                    label: None,
                    start: base + i,
                    end: base + i + candidate.len(),
                    line: line_no,
                    col,
                });
                i += candidate.len();
                continue;
            }
        }
        i += 1;
    }
}

/// Extract and audit every link in `text`.
pub fn audit_links(text: &str) -> LinkReport {
    let mut sc = Scanner {
        report: LinkReport::default(),
        def_index: BTreeMap::new(),
        used_labels: BTreeMap::new(),
    };
    let scan_len = text.len().min(MAX_LINK_SCAN_BYTES);
    let mut scan_end = scan_len;
    while scan_end > 0 && !text.is_char_boundary(scan_end) {
        scan_end -= 1;
    }
    if scan_end < text.len() {
        sc.report.truncated = true;
    }
    let scanned = &text[..scan_end];

    // (fence byte, run length): a ```` fence is not closed
    // by a ``` line inside it, and a fence indented 4+
    // spaces is indented code, not a fence (proof21;
    // heading_ops/outline already tracked run length).
    let mut in_fence: Option<(u8, usize)> = None;
    let mut base = 0usize;
    for (idx, raw_line) in scanned.split('\n').enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line_no = idx + 1;
        let trimmed = line.trim_start_matches(' ');
        let fence = if line.len() - trimmed.len() <= 3
            && (trimmed.starts_with("```") || trimmed.starts_with("~~~"))
        {
            let byte = trimmed.as_bytes()[0];
            let run = trimmed.bytes().take_while(|&b| b == byte).count();
            Some((byte, run))
        } else {
            None
        };
        match (in_fence, fence) {
            (None, Some(f)) => in_fence = Some(f),
            (Some((f, open_run)), Some((g, run))) if f == g && run >= open_run => in_fence = None,
            (None, None) => {
                if parse_definition(&mut sc, line, line_no) {
                    // Footnote note text may still hold links:
                    // scan the part after the first ':'.
                    if trimmed.starts_with("[^") {
                        if let Some(colon) = line.find(':') {
                            let tail = &line[colon + 1..];
                            scan_line(&mut sc, tail, base + colon + 1, line_no);
                        }
                    }
                } else {
                    scan_line(&mut sc, line, base, line_no);
                }
            }
            _ => {}
        }
        base += raw_line.len() + 1;
    }

    // Cross-check uses against definitions.
    let used: Vec<((String, bool), usize)> = sc
        .used_labels
        .iter()
        .map(|(k, v)| (k.clone(), *v))
        .collect();
    for ((label, footnote), _count) in &used {
        if !sc.def_index.contains_key(&(label.clone(), *footnote)) {
            // Find a representative line from stored links.
            let line = sc
                .report
                .links
                .iter()
                .find(|l| l.label.as_deref() == Some(label.as_str()))
                .map(|l| l.line)
                .unwrap_or(0);
            let (kind, what) = if *footnote {
                (LinkDiagKind::UndefinedFootnote, "footnote")
            } else {
                (LinkDiagKind::UndefinedReference, "reference")
            };
            sc.diag(kind, line, format!("undefined {what} [{label}]"));
        }
    }
    let defs: Vec<LinkDefinition> = sc.report.definitions.clone();
    for def in &defs {
        if !sc
            .used_labels
            .contains_key(&(def.label.clone(), def.footnote))
        {
            let (kind, what) = if def.footnote {
                (LinkDiagKind::UnusedFootnote, "footnote")
            } else {
                (LinkDiagKind::UnusedDefinition, "reference")
            };
            sc.diag(
                kind,
                def.line,
                format!("unused {what} definition [{}]", def.label),
            );
        }
    }

    // External host census over effective targets.
    let mut hosts: BTreeMap<String, usize> = BTreeMap::new();
    let links = sc.report.links.clone();
    for link in &links {
        if let Some(target) = sc.report.effective_target(link) {
            if let Some(host) = host_of(target) {
                *hosts.entry(host).or_insert(0) += 1;
            }
        }
    }
    sc.report.stats.external_hosts = hosts.len();
    sc.report
        .diagnostics
        .sort_by(|a, b| (a.line, a.kind.label()).cmp(&(b.line, b.kind.label())));
    sc.report
}

/// Host → link count for web targets, most-linked first
/// (ties alphabetical). Capped at `limit` entries.
pub fn host_counts(report: &LinkReport, limit: usize) -> Vec<(String, usize)> {
    let mut hosts: BTreeMap<String, usize> = BTreeMap::new();
    for link in &report.links {
        if let Some(target) = report.effective_target(link) {
            if let Some(host) = host_of(target) {
                *hosts.entry(host).or_insert(0) += 1;
            }
        }
    }
    let mut out: Vec<(String, usize)> = hosts.into_iter().collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out.truncate(limit);
    out
}

/// One-line human summary, e.g. for a status bar or audit log
/// (counts only — never target text).
pub fn link_summary(report: &LinkReport) -> String {
    let s = &report.stats;
    format!(
        "{} links ({} inline, {} images, {} references, {} bare), {} definitions, {} diagnostics",
        s.links, s.inline, s.images, s.references, s.bare_urls, s.definitions, s.diagnostics
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_image_and_title() {
        let r = audit_links("See [docs](https://example.com/a \"Guide\") and ![logo](img.png).\n");
        assert_eq!(r.stats.links, 2);
        assert_eq!(r.stats.inline, 1);
        assert_eq!(r.stats.images, 1);
        assert_eq!(r.links[0].text, "docs");
        assert_eq!(r.links[0].target.as_deref(), Some("https://example.com/a"));
        assert!(r.is_clean());
    }

    #[test]
    fn reference_resolution_and_normalisation() {
        let text =
            "[the guide][My  Label] and [shortcut][]\n\n[my label]: /guide\n[shortcut]: /s\n";
        let r = audit_links(text);
        assert_eq!(r.stats.references, 2);
        assert_eq!(r.resolve("MY LABEL"), Some("/guide"));
        assert_eq!(
            r.effective_target(&r.links[1]),
            Some("/s"),
            "collapsed reference uses its text as label"
        );
        assert!(r.is_clean(), "{:?}", r.diagnostics);
    }

    #[test]
    fn undefined_and_unused_and_duplicate() {
        let text = "[a][missing] [b][used]\n\n[used]: /u\n[used]: /u2\n[orphan]: /o\n";
        let r = audit_links(text);
        assert_eq!(r.diagnostics_of(LinkDiagKind::UndefinedReference), 1);
        assert_eq!(r.diagnostics_of(LinkDiagKind::DuplicateDefinition), 1);
        assert_eq!(r.diagnostics_of(LinkDiagKind::UnusedDefinition), 1);
        assert_eq!(r.resolve("used"), Some("/u"), "first definition wins");
    }

    #[test]
    fn footnotes() {
        let text = "Claim.[^a] Other.[^gone]\n\n[^a]: source [link](/x)\n[^unused]: note\n";
        let r = audit_links(text);
        assert_eq!(r.stats.footnote_uses, 2);
        assert_eq!(r.stats.footnote_definitions, 2);
        assert_eq!(r.diagnostics_of(LinkDiagKind::UndefinedFootnote), 1);
        assert_eq!(r.diagnostics_of(LinkDiagKind::UnusedFootnote), 1);
        // The link inside the footnote note is still found.
        assert_eq!(r.stats.inline, 1);
    }

    #[test]
    fn bare_url_trimming_and_email() {
        let text =
            "Visit https://example.com/path_(v2), or www.example.org. Mail ana@example.com!\n";
        let r = audit_links(text);
        assert_eq!(r.stats.bare_urls, 2);
        assert_eq!(
            r.links[0].target.as_deref(),
            Some("https://example.com/path_(v2)"),
            "balanced paren kept, comma trimmed"
        );
        assert_eq!(r.links[1].target.as_deref(), Some("www.example.org"));
        assert_eq!(r.stats.emails, 1);
        assert_eq!(r.links[2].target.as_deref(), Some("mailto:ana@example.com"));
    }

    #[test]
    fn autolinks() {
        let r = audit_links("<https://example.com> <bob@example.org> <not a link>\n");
        assert_eq!(r.stats.autolinks, 1);
        assert_eq!(r.stats.emails, 1);
    }

    #[test]
    fn code_is_not_scanned() {
        let text = "`[x](/no)` and [y](/yes)\n\n```\n[z](/no)\nhttps://example.com\n```\n";
        let r = audit_links(text);
        assert_eq!(r.stats.links, 1);
        assert_eq!(r.links[0].text, "y");
    }

    #[test]
    fn unsafe_empty_alt_and_percent() {
        let text = "[x](javascript:alert) [y]() ![](a.png) [z](/a%zz) [w](<a b.png>)\n";
        let r = audit_links(text);
        assert_eq!(r.diagnostics_of(LinkDiagKind::UnsafeScheme), 1);
        assert_eq!(r.stats.unsafe_targets, 1);
        assert_eq!(r.diagnostics_of(LinkDiagKind::EmptyTarget), 1);
        assert_eq!(r.diagnostics_of(LinkDiagKind::MissingAltText), 1);
        assert_eq!(r.diagnostics_of(LinkDiagKind::InvalidPercentEscape), 1);
        assert_eq!(r.diagnostics_of(LinkDiagKind::UnencodedWhitespace), 1);
    }

    #[test]
    fn classify_and_host() {
        assert_eq!(classify_target("#sec"), TargetKind::Anchor);
        assert_eq!(classify_target("/abs"), TargetKind::AbsolutePath);
        assert_eq!(classify_target("rel/page.md"), TargetKind::RelativePath);
        assert_eq!(
            classify_target("data:text/html,x"),
            TargetKind::UnsafeScheme
        );
        assert_eq!(classify_target("tel:+123"), TargetKind::OtherScheme);
        assert_eq!(classify_target("mailto:a@b.co"), TargetKind::Email);
        assert_eq!(classify_target(""), TargetKind::Empty);
        assert_eq!(
            host_of("https://user@Example.COM:8443/a?b").as_deref(),
            Some("example.com")
        );
        assert_eq!(host_of("/local"), None);
        assert!(valid_percent_escapes("/a%20b"));
        assert!(!valid_percent_escapes("/a%2"));
        assert!(!valid_percent_escapes("/a%"));
    }

    #[test]
    fn email_shape() {
        assert!(looks_like_email("a.b+tag@sub.example.co"));
        assert!(!looks_like_email("a@b"));
        assert!(!looks_like_email("@example.com"));
        assert!(!looks_like_email("a@@example.com"));
        assert!(!looks_like_email("a@example.c"));
        assert!(!looks_like_email("a b@example.com"));
    }

    #[test]
    fn host_counts_sorted() {
        let text = "[a](https://x.com/1) [b](https://x.com/2) [c](https://y.com) [d](/local)\n";
        let r = audit_links(text);
        assert_eq!(r.stats.external_hosts, 2);
        assert_eq!(
            host_counts(&r, 10),
            vec![("x.com".to_string(), 2), ("y.com".to_string(), 1)]
        );
        assert!(link_summary(&r).contains("4 links"));
    }

    #[test]
    fn positions_are_char_columns() {
        let r = audit_links("héllo [x](/y)\n");
        assert_eq!(r.links[0].line, 1);
        assert_eq!(r.links[0].col, 7);
        assert_eq!(
            &"héllo [x](/y)"[r.links[0].start..r.links[0].end],
            "[x](/y)"
        );
    }

    #[test]
    fn hostile_input_never_panics_and_caps() {
        let mut text = String::new();
        for _ in 0..5_000 {
            text.push_str("[x](/y) ");
        }
        text.push_str("\u{1f600}[broken](\u{0} https://\n[^]: \n[]: \n");
        let r = audit_links(&text);
        assert_eq!(r.stats.inline, 5_000);
        assert_eq!(r.links.len(), MAX_LINKS);
        assert!(r.truncated);
        let _ = audit_links(&"[".repeat(100_000));
        let _ = audit_links(&"\\".repeat(10_001));
        let _ = audit_links("");
    }

    #[test]
    fn escaped_brackets_and_nested_text() {
        let r = audit_links("\\[not a link](/x) [a [b] c](/y)\n");
        assert_eq!(r.stats.links, 1);
        assert_eq!(r.links[0].text, "a [b] c");
    }
    #[test]
    fn proof4_truncated_audit_is_not_clean_and_long_line() {
        let mut text = "a".repeat(MAX_LINK_SCAN_BYTES);
        text.push_str("\n[x](javascript:alert(1))");
        let r = audit_links(&text);
        assert!(r.truncated);
        assert!(!r.is_clean(), "unscanned tail must not report clean");
    }

    #[test]
    fn proof10_scheme_spoof_truncation_and_protocol_relative_host() {
        // Browsers strip tab/leading-C0 from URLs: these execute
        // as javascript: but classified RelativePath, clean.
        for target in [
            "java\tscript:alert",
            "\u{1}javascript:alert",
            "java\nscript:alert",
        ] {
            assert_eq!(
                classify_target(target),
                TargetKind::UnsafeScheme,
                "{target:?}"
            );
        }
        let report = audit_links("[x](<java\tscript:alert>)\n");
        assert_eq!(report.stats.unsafe_targets, 1);
        assert!(!report.is_clean());
        // Protocol-relative targets are external; the host
        // census missed them entirely.
        assert_eq!(host_of("//evil.example/x"), Some("evil.example".into()));
        let report = audit_links("[x](//evil.example/x)\n");
        assert_eq!(report.stats.external_hosts, 1);
        // A target truncated at the storage cap was checked
        // only after truncation: a malformed escape past the
        // cut reported clean and not truncated.
        let text = format!("[x](/{}%zz)\n", "a".repeat(3000));
        let report = audit_links(&text);
        assert!(!report.is_clean(), "{report:?}");
    }

    #[test]
    fn proof10_inline_target_and_bare_url_trim_linear() {
        // parse_inline_target scanned/allocated to EOL per '['
        // (quadratic + allocation churn); trim_bare_url
        // recounted brackets over the whole URL per trim.
        let text = "[a](b".repeat(20_000);
        let start = std::time::Instant::now();
        let report = audit_links(&text);
        assert_eq!(report.stats.links, 0);
        let text = format!("https://a.b/{}", ")".repeat(60_000));
        let report = audit_links(&text);
        assert_eq!(report.stats.bare_urls, 1);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "took {:?}",
            start.elapsed()
        );
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_entity_and_escape_javascript_not_clean() {
        for text in [
            "[x](javascript&#58;alert)\n",
            "[x](javascript\\:alert)\n",
            "[x](javascript&#x3a;alert)\n",
        ] {
            let report = audit_links(text);
            assert_eq!(report.stats.unsafe_targets, 1, "{text}");
            assert!(!report.is_clean(), "{text}");
        }
    }
    #[test]
    fn proof13_reference_does_not_resolve_to_footnote() {
        let report = audit_links("[^a]: note text\n[x][a]\n[a]: /url\n");
        let link = report
            .links
            .iter()
            .find(|l| l.kind == LinkKind::Reference)
            .expect("reference link");
        assert_eq!(report.effective_target(link), Some("/url"));
        let report = audit_links("[^a]: note text\n[x][a]\n");
        let link = report
            .links
            .iter()
            .find(|l| l.kind == LinkKind::Reference)
            .expect("reference link");
        assert_eq!(report.effective_target(link), None);
    }
}
