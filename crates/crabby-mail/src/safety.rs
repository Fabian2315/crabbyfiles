//! Mail safety depth: attachment risk, link/phishing heuristics,
//! sender-spoof signals, and read-receipt (MDN) policy.
//!
//! Authentication verdicts (SPF/DKIM/DMARC) already live in
//! [`crate::authentication`]; this module covers what a user is
//! about to *do* with a message: open an attachment, click a
//! link, trust the displayed sender, or answer a read-receipt
//! request. Everything is local, deterministic, and explainable:
//! every verdict carries human-readable reasons, nothing is
//! fetched, executed, scanned by a third party, or sent.
//!
//! Honest limits: this is heuristic triage over metadata and
//! visible text, not antivirus. A `Safe` verdict means "no
//! known-dangerous signal", never "proven clean". Archive
//! contents are not unpacked (nested-archive risk is flagged
//! from the container type only), link targets are never
//! resolved, and homograph detection covers mixed-script hosts
//! plus punycode, not a full confusables table. MDN support is
//! a policy planner plus a draft builder: no receipt is ever
//! sent from here, and the default policy asks first.

use crate::{Attachment, Message};

/// Most links assessed from one message body.
pub const MAX_LINKS_ASSESSED: usize = 256;
/// Most attachments assessed from one message.
pub const MAX_ATTACHMENTS_ASSESSED: usize = 256;
/// Body bytes scanned for links (bounded work per message).
pub const MAX_BODY_SCAN_BYTES: usize = 512 * 1024;
/// Attachment size above which size alone earns a caution.
pub const LARGE_ATTACHMENT_BYTES: u64 = 25 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RiskLevel {
    Safe,
    Caution,
    Dangerous,
}

impl RiskLevel {
    pub fn label(self) -> &'static str {
        match self {
            RiskLevel::Safe => "safe",
            RiskLevel::Caution => "caution",
            RiskLevel::Dangerous => "dangerous",
        }
    }
    /// i18n key for the reading-pane banner, when one is owed.
    pub fn banner_key(self) -> Option<&'static str> {
        match self {
            RiskLevel::Safe => None,
            RiskLevel::Caution => Some("safety_banner_caution"),
            RiskLevel::Dangerous => Some("safety_banner_dangerous"),
        }
    }
    fn raise(&mut self, other: RiskLevel) {
        if other > *self {
            *self = other;
        }
    }
}

// ---------------------------------------------------------------------
// Attachments
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachmentKind {
    Executable,
    Script,
    Shortcut,
    DiskImage,
    MacroDocument,
    Archive,
    HtmlDocument,
    Document,
    Image,
    Media,
    Other,
}

impl AttachmentKind {
    pub fn label(self) -> &'static str {
        match self {
            AttachmentKind::Executable => "executable",
            AttachmentKind::Script => "script",
            AttachmentKind::Shortcut => "shortcut",
            AttachmentKind::DiskImage => "disk image",
            AttachmentKind::MacroDocument => "macro-capable document",
            AttachmentKind::Archive => "archive",
            AttachmentKind::HtmlDocument => "html document",
            AttachmentKind::Document => "document",
            AttachmentKind::Image => "image",
            AttachmentKind::Media => "media",
            AttachmentKind::Other => "other",
        }
    }
}

const EXECUTABLE_EXTS: &[&str] = &[
    "exe",
    "com",
    "scr",
    "msi",
    "msp",
    "dll",
    "sys",
    "cpl",
    "ocx",
    "drv",
    "app",
    "deb",
    "rpm",
    "apk",
    "ipa",
    "elf",
    "bin",
    "run",
    "gadget",
    "application",
    "xbap",
];
const SCRIPT_EXTS: &[&str] = &[
    "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "sh", "bash",
    "zsh", "py", "pyc", "pl", "rb", "php", "jar", "class", "reg", "inf", "scf", "pif",
];
const SHORTCUT_EXTS: &[&str] = &["lnk", "url", "webloc", "desktop", "symlink"];
const DISK_IMAGE_EXTS: &[&str] = &["iso", "img", "dmg", "vhd", "vhdx", "vmdk", "qcow2"];
const MACRO_EXTS: &[&str] = &[
    "docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "ppsm", "sldm", "doc", "xls",
    "ppt",
];
const ARCHIVE_EXTS: &[&str] = &[
    "zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "zst", "cab", "arj", "lzh", "ace",
    "iso9660",
];
const DOCUMENT_EXTS: &[&str] = &[
    "pdf", "docx", "xlsx", "pptx", "odt", "ods", "odp", "rtf", "txt", "md", "csv", "epub",
];
const IMAGE_EXTS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "bmp", "svg", "tif", "tiff",
];
const MEDIA_EXTS: &[&str] = &[
    "mp3", "wav", "ogg", "flac", "mp4", "mkv", "webm", "mov", "avi",
];

fn kind_for_ext(ext: &str) -> AttachmentKind {
    let e = ext.to_ascii_lowercase();
    let e = e.as_str();
    if EXECUTABLE_EXTS.contains(&e) {
        AttachmentKind::Executable
    } else if SCRIPT_EXTS.contains(&e) {
        AttachmentKind::Script
    } else if SHORTCUT_EXTS.contains(&e) {
        AttachmentKind::Shortcut
    } else if DISK_IMAGE_EXTS.contains(&e) {
        AttachmentKind::DiskImage
    } else if MACRO_EXTS.contains(&e) {
        AttachmentKind::MacroDocument
    } else if ARCHIVE_EXTS.contains(&e) {
        AttachmentKind::Archive
    } else if e == "html" || e == "htm" || e == "xhtml" || e == "mhtml" {
        AttachmentKind::HtmlDocument
    } else if DOCUMENT_EXTS.contains(&e) {
        AttachmentKind::Document
    } else if IMAGE_EXTS.contains(&e) {
        AttachmentKind::Image
    } else if MEDIA_EXTS.contains(&e) {
        AttachmentKind::Media
    } else {
        AttachmentKind::Other
    }
}

/// Split `name.tar.gz` into stem + every extension, left to right.
fn extensions_of(filename: &str) -> Vec<String> {
    let base = filename.rsplit(['/', '\\']).next().unwrap_or(filename);
    let mut parts = base.split('.');
    let _stem = parts.next();
    parts
        .filter(|p| !p.is_empty())
        .map(|p| p.to_ascii_lowercase())
        .collect()
}

/// The extension a double-extension disguise hides behind, when
/// the real (last) extension is dangerous and an earlier one
/// looks like a harmless document/image.
fn disguise_ext(exts: &[String]) -> Option<&str> {
    if exts.len() < 2 {
        return None;
    }
    let last = kind_for_ext(exts.last().unwrap());
    if !matches!(
        last,
        AttachmentKind::Executable
            | AttachmentKind::Script
            | AttachmentKind::Shortcut
            | AttachmentKind::DiskImage
    ) {
        return None;
    }
    exts[..exts.len() - 1]
        .iter()
        .find(|e| {
            matches!(
                kind_for_ext(e),
                AttachmentKind::Document | AttachmentKind::Image | AttachmentKind::Media
            )
        })
        .map(|s| s.as_str())
}

/// Content-Type family a MIME type claims, for mismatch checks.
fn mime_family(content_type: &str) -> Option<AttachmentKind> {
    let ct = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let (top, sub) = ct.split_once('/')?;
    Some(match (top, sub) {
        ("image", _) => AttachmentKind::Image,
        ("audio", _) | ("video", _) => AttachmentKind::Media,
        ("text", "html") => AttachmentKind::HtmlDocument,
        ("text", _) => AttachmentKind::Document,
        ("application", "pdf") => AttachmentKind::Document,
        ("application", s)
            if s.contains("zip")
                || s.contains("rar")
                || s.contains("7z")
                || s.contains("tar")
                || s.contains("gzip")
                || s.contains("compressed") =>
        {
            AttachmentKind::Archive
        }
        ("application", s)
            if s.contains("msdownload")
                || s.contains("executable")
                || s.contains("x-msdownload")
                || s.contains("x-sh")
                || s.contains("x-bat") =>
        {
            AttachmentKind::Executable
        }
        ("application", s) if s.contains("macroenabled") => AttachmentKind::MacroDocument,
        ("application", _) => AttachmentKind::Other,
        _ => return None,
    })
}

#[derive(Clone, Debug, PartialEq)]
pub struct AttachmentAssessment {
    pub filename: String,
    pub kind: AttachmentKind,
    pub risk: RiskLevel,
    pub reasons: Vec<String>,
    /// True when the UI should require an explicit confirmation
    /// (with the reasons shown) before opening/saving.
    pub confirm_before_open: bool,
}

/// Assess one attachment from metadata only. Never reads,
/// unpacks, or executes the payload.
pub fn assess_attachment(att: &Attachment) -> AttachmentAssessment {
    let mut risk = RiskLevel::Safe;
    let mut reasons: Vec<String> = Vec::new();
    let exts = extensions_of(&att.filename);
    let kind = exts
        .last()
        .map(|e| kind_for_ext(e))
        .unwrap_or(AttachmentKind::Other);

    // Unicode direction-override / bidi controls can visually
    // reverse the displayed extension (classic RTLO spoof).
    if att.filename.chars().any(|c| {
        matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}')
    }) {
        risk.raise(RiskLevel::Dangerous);
        reasons.push(
            "filename contains bidirectional control characters that can disguise its real type"
                .into(),
        );
    }
    if att.filename.trim_start().starts_with('.') && exts.len() <= 1 {
        risk.raise(RiskLevel::Caution);
        reasons.push("hidden-style filename (leading dot)".into());
    }
    if let Some(fake) = disguise_ext(&exts) {
        risk.raise(RiskLevel::Dangerous);
        reasons.push(format!(
            "double extension: looks like .{fake} but the real type is .{}",
            exts.last().unwrap()
        ));
    }
    match kind {
        AttachmentKind::Executable => {
            risk.raise(RiskLevel::Dangerous);
            reasons.push("executable program; mail is not a safe way to receive software".into());
        }
        AttachmentKind::Script => {
            risk.raise(RiskLevel::Dangerous);
            reasons.push("script file; opening it can run commands".into());
        }
        AttachmentKind::Shortcut => {
            risk.raise(RiskLevel::Dangerous);
            reasons.push("shortcut file; it can launch a program or command".into());
        }
        AttachmentKind::DiskImage => {
            risk.raise(RiskLevel::Caution);
            reasons.push("disk image; contents are not inspected and can carry programs".into());
        }
        AttachmentKind::MacroDocument => {
            risk.raise(RiskLevel::Caution);
            reasons.push("macro-capable document; macros can run code when enabled".into());
        }
        AttachmentKind::Archive => {
            risk.raise(RiskLevel::Caution);
            reasons.push("archive; contents are not inspected before extraction".into());
        }
        AttachmentKind::HtmlDocument => {
            risk.raise(RiskLevel::Caution);
            reasons.push("html file; it can imitate a sign-in page locally".into());
        }
        AttachmentKind::Other if exts.is_empty() => {
            risk.raise(RiskLevel::Caution);
            reasons.push("no file extension; the real type is unclear".into());
        }
        _ => {}
    }
    // Extension vs declared Content-Type mismatch.
    if let Some(claimed) = mime_family(&att.content_type) {
        let dangerous_real = matches!(
            kind,
            AttachmentKind::Executable | AttachmentKind::Script | AttachmentKind::Shortcut
        );
        let harmless_claim = matches!(
            claimed,
            AttachmentKind::Document | AttachmentKind::Image | AttachmentKind::Media
        );
        if dangerous_real && harmless_claim {
            risk.raise(RiskLevel::Dangerous);
            reasons.push(format!(
                "declared content type {} disguises a {} file",
                att.content_type.trim(),
                kind.label()
            ));
        } else if claimed != kind
            && claimed != AttachmentKind::Other
            && kind != AttachmentKind::Other
            && !(claimed == AttachmentKind::Archive && kind == AttachmentKind::DiskImage)
        {
            risk.raise(RiskLevel::Caution);
            reasons.push(format!(
                "extension suggests {} but content type {} suggests {}",
                kind.label(),
                att.content_type.trim(),
                claimed.label()
            ));
        }
    }
    if att.size_bytes == 0 {
        risk.raise(RiskLevel::Caution);
        reasons.push("zero-byte attachment".into());
    } else if att.size_bytes > LARGE_ATTACHMENT_BYTES {
        risk.raise(RiskLevel::Caution);
        reasons.push(format!(
            "very large attachment ({} MiB)",
            att.size_bytes / (1024 * 1024)
        ));
    }
    if reasons.is_empty() {
        reasons.push(format!("no dangerous signal for this {}", kind.label()));
    }
    AttachmentAssessment {
        filename: att.filename.clone(),
        kind,
        risk,
        confirm_before_open: risk == RiskLevel::Dangerous,
        reasons,
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AttachmentReport {
    pub items: Vec<AttachmentAssessment>,
    pub worst: RiskLevel,
    pub dangerous: usize,
    pub caution: usize,
    /// Attachments past [`MAX_ATTACHMENTS_ASSESSED`], not assessed.
    pub unassessed: usize,
}

impl Default for RiskLevel {
    fn default() -> Self {
        RiskLevel::Safe
    }
}

pub fn assess_attachments(atts: &[Attachment]) -> AttachmentReport {
    let mut report = AttachmentReport {
        unassessed: atts.len().saturating_sub(MAX_ATTACHMENTS_ASSESSED),
        ..Default::default()
    };
    for att in atts.iter().take(MAX_ATTACHMENTS_ASSESSED) {
        let a = assess_attachment(att);
        report.worst.raise(a.risk);
        match a.risk {
            RiskLevel::Dangerous => report.dangerous += 1,
            RiskLevel::Caution => report.caution += 1,
            RiskLevel::Safe => {}
        }
        report.items.push(a);
    }
    if report.unassessed > 0 {
        report.worst.raise(RiskLevel::Caution);
    }
    report
}

// ---------------------------------------------------------------------
// Links
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct LinkAssessment {
    pub display: String,
    pub url: String,
    pub host: Option<String>,
    pub risk: RiskLevel,
    pub reasons: Vec<String>,
}

const SHORTENER_HOSTS: &[&str] = &[
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "shorturl.at",
    "rb.gy",
    "tiny.cc",
];
const CREDENTIAL_WORDS: &[&str] = &[
    "login",
    "sign-in",
    "signin",
    "verify",
    "password",
    "secure",
    "account",
    "update-billing",
    "confirm-identity",
];

/// Parse scheme/authority out of a URL without a URL crate.
/// Returns (scheme, userinfo, host, port).
fn split_url(url: &str) -> Option<(String, Option<String>, String, Option<u16>)> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return None;
    }
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u.to_string()), h),
        None => (None, authority),
    };
    let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
        // IPv6 literal.
        let (h, tail) = stripped.split_once(']')?;
        let port = tail.strip_prefix(':').and_then(|p| p.parse().ok());
        (h.to_string(), port)
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
                (h.to_string(), p.parse().ok())
            }
            _ => (hostport.to_string(), None),
        }
    };
    Some((
        scheme.to_ascii_lowercase(),
        userinfo,
        host.to_ascii_lowercase(),
        port,
    ))
}

fn is_ip_literal(host: &str) -> bool {
    if host.contains(':') {
        return true; // IPv6 literal (brackets already stripped)
    }
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.chars().all(|c| c.is_ascii_digit())
                && p.parse::<u32>().map(|n| n <= 255).unwrap_or(false)
        })
}

/// Registrable-ish domain: last two labels (three for common
/// two-part public suffixes). Good enough for mismatch triage.
fn registrable_domain(host: &str) -> String {
    let labels: Vec<&str> = host.trim_end_matches('.').split('.').collect();
    if labels.len() <= 2 {
        return host.trim_end_matches('.').to_string();
    }
    let two_part = [
        "co.uk", "org.uk", "com.au", "co.jp", "com.br", "co.in", "com.cn",
    ];
    let last_two = labels[labels.len() - 2..].join(".");
    if two_part.contains(&last_two.as_str()) && labels.len() >= 3 {
        labels[labels.len() - 3..].join(".")
    } else {
        last_two
    }
}

fn script_of(c: char) -> Option<&'static str> {
    match c {
        'a'..='z' | 'A'..='Z' => Some("latin"),
        '\u{0400}'..='\u{04FF}' => Some("cyrillic"),
        '\u{0370}'..='\u{03FF}' => Some("greek"),
        '\u{4E00}'..='\u{9FFF}' => Some("cjk"),
        '\u{0600}'..='\u{06FF}' => Some("arabic"),
        '\u{0590}'..='\u{05FF}' => Some("hebrew"),
        _ => None,
    }
}

fn mixed_script(host: &str) -> bool {
    // Per label: a pure-IDN label under a Latin TLD
    // (example in Cyrillic + .example) is legitimate; Latin
    // mixed with a lookalike script inside one label is the
    // spoof signal.
    host.split('.').any(|label| {
        let mut seen: Vec<&str> = Vec::new();
        for c in label.chars() {
            if let Some(script) = script_of(c) {
                if !seen.contains(&script) {
                    seen.push(script);
                }
            }
        }
        seen.len() > 1 && seen.contains(&"latin")
    })
}

/// Domain-looking token inside display text, if any
/// (`example.com`, `www.example.com/path`, an email address).
fn display_domain(display: &str) -> Option<String> {
    for raw in display.split_whitespace() {
        let token = raw.trim_matches(|c: char| ".,;:!?()[]<>\"'".contains(c));
        let token = token.split('@').last().unwrap_or(token);
        let token = token.split(['/', '?', '#']).next().unwrap_or(token);
        let token = token.strip_prefix("www.").unwrap_or(token);
        if token.contains('.')
            && token
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
            && token
                .rsplit('.')
                .next()
                .map(|t| t.len() >= 2 && t.chars().all(|c| c.is_ascii_alphabetic()))
                .unwrap_or(false)
        {
            return Some(token.to_ascii_lowercase());
        }
    }
    None
}

/// Assess one link. `display` is the visible text (may equal
/// the URL for plain-text mail). Never resolves the target.
pub fn assess_link(display: &str, url: &str) -> LinkAssessment {
    let mut risk = RiskLevel::Safe;
    let mut reasons: Vec<String> = Vec::new();
    let url_trim = url.trim();
    let lower = url_trim.to_ascii_lowercase();

    if lower.starts_with("javascript:")
        || lower.starts_with("data:text/html")
        || lower.starts_with("vbscript:")
    {
        risk.raise(RiskLevel::Dangerous);
        reasons.push("link uses a script/data scheme, not a web address".into());
        return LinkAssessment {
            display: display.to_string(),
            url: url.to_string(),
            host: None,
            risk,
            reasons,
        };
    }
    let Some((scheme, userinfo, host, port)) = split_url(url_trim) else {
        if lower.starts_with("mailto:") {
            reasons.push("mail link".into());
        } else {
            risk.raise(RiskLevel::Caution);
            reasons.push("link could not be parsed as a web address".into());
        }
        return LinkAssessment {
            display: display.to_string(),
            url: url.to_string(),
            host: None,
            risk,
            reasons,
        };
    };

    if userinfo.is_some() {
        risk.raise(RiskLevel::Dangerous);
        reasons.push(format!(
            "address hides the real host behind userinfo; it goes to {host}"
        ));
    }
    if is_ip_literal(&host) {
        risk.raise(RiskLevel::Caution);
        reasons.push(format!(
            "link goes to a raw IP address ({host}), not a named site"
        ));
    }
    if host.split('.').any(|l| l.starts_with("xn--")) {
        risk.raise(RiskLevel::Caution);
        reasons.push(format!(
            "punycode host ({host}); check the decoded name before trusting it"
        ));
    }
    if mixed_script(&host) {
        risk.raise(RiskLevel::Dangerous);
        reasons.push(format!(
            "host {host} mixes Latin with lookalike-script letters (possible homograph spoof)"
        ));
    }
    if host.contains('%') {
        risk.raise(RiskLevel::Dangerous);
        reasons.push("percent-encoded host name".into());
    }
    let labels = host.split('.').count();
    if labels >= 6 {
        risk.raise(RiskLevel::Caution);
        reasons.push(format!(
            "deeply nested host ({host}); the real domain is {}",
            registrable_domain(&host)
        ));
    }
    if SHORTENER_HOSTS.contains(&registrable_domain(&host).as_str()) {
        risk.raise(RiskLevel::Caution);
        reasons.push("shortened link; the final destination is hidden".into());
    }
    if let Some(p) = port {
        let standard = (scheme == "https" && p == 443) || (scheme == "http" && p == 80);
        if !standard {
            risk.raise(RiskLevel::Caution);
            reasons.push(format!("non-standard port {p}"));
        }
    }
    if scheme == "http" && CREDENTIAL_WORDS.iter().any(|w| lower.contains(w)) {
        risk.raise(RiskLevel::Dangerous);
        reasons.push("unencrypted http link asking for sign-in/verification".into());
    } else if scheme != "https" && scheme != "http" {
        risk.raise(RiskLevel::Caution);
        reasons.push(format!("unusual link scheme {scheme}:"));
    }
    // Display text naming a different domain than the target.
    if let Some(shown) = display_domain(display) {
        let shown_reg = registrable_domain(&shown);
        let real_reg = registrable_domain(&host);
        if shown_reg != real_reg && !host.ends_with(&shown) {
            risk.raise(RiskLevel::Dangerous);
            reasons.push(format!(
                "link text names {shown} but the address goes to {host}"
            ));
        }
    }
    if reasons.is_empty() {
        reasons.push(format!("no dangerous signal; goes to {host}"));
    }
    LinkAssessment {
        display: display.to_string(),
        url: url.to_string(),
        host: Some(host),
        risk,
        reasons,
    }
}

/// Extract (display, url) pairs from plain text: bare URLs and
/// `text <url>` forms. Bounded by [`MAX_LINKS_ASSESSED`].
pub fn extract_links_text(body: &str) -> Vec<(String, String)> {
    let mut end = body.len().min(MAX_BODY_SCAN_BYTES);
    while end > 0 && !body.is_char_boundary(end) {
        end -= 1;
    }
    let scan = &body[..end];
    let mut out: Vec<(String, String)> = Vec::new();
    for token in scan.split_whitespace() {
        if out.len() >= MAX_LINKS_ASSESSED {
            break;
        }
        let t = token.trim_matches(|c: char| "<>()[]{}\"'".contains(c));
        let t = t.trim_end_matches(['.', ',', ';', ':', '!', '?']);
        let lower = t.to_ascii_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            out.push((t.to_string(), t.to_string()));
        }
    }
    out
}

/// Extract (display, url) pairs from HTML anchors. Display text
/// has nested tags stripped; entities are left as-is (the
/// mismatch check only needs domain-looking tokens).
pub fn extract_links_html(html: &str) -> Vec<(String, String)> {
    let mut end = html.len().min(MAX_BODY_SCAN_BYTES);
    while end > 0 && !html.is_char_boundary(end) {
        end -= 1;
    }
    let scan = &html[..end];
    let lower = scan.to_ascii_lowercase();
    let mut out: Vec<(String, String)> = Vec::new();
    let mut pos = 0usize;
    while out.len() < MAX_LINKS_ASSESSED {
        let Some(rel) = lower[pos..]
            .find("<a ")
            .or_else(|| lower[pos..].find("<a>"))
        else {
            break;
        };
        let tag_start = pos + rel;
        let Some(tag_end_rel) = scan[tag_start..].find('>') else {
            break;
        };
        let tag = &scan[tag_start..tag_start + tag_end_rel];
        let tag_lower = tag.to_ascii_lowercase();
        let href = tag_lower.find("href=").and_then(|i| {
            let rest = &tag[i + 5..];
            let rest = rest.trim_start();
            if let Some(q) = rest.chars().next().filter(|c| *c == '"' || *c == '\'') {
                rest[1..].split(q).next().map(|s| s.to_string())
            } else {
                rest.split_whitespace().next().map(|s| s.to_string())
            }
        });
        let text_start = tag_start + tag_end_rel + 1;
        let text_end = lower[text_start..]
            .find("</a>")
            .map(|i| text_start + i)
            .unwrap_or(scan.len());
        if let Some(url) = href {
            let mut display = String::new();
            let mut in_tag = false;
            for c in scan[text_start..text_end].chars() {
                match c {
                    '<' => in_tag = true,
                    '>' => in_tag = false,
                    _ if !in_tag => display.push(c),
                    _ => {}
                }
            }
            let display = display.trim().to_string();
            out.push((
                if display.is_empty() {
                    url.clone()
                } else {
                    display
                },
                url,
            ));
        }
        pos = text_end.max(tag_start + 2);
        if pos >= scan.len() {
            break;
        }
    }
    out
}

// ---------------------------------------------------------------------
// Sender spoof signals
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct SenderAssessment {
    pub risk: RiskLevel,
    pub reasons: Vec<String>,
}

fn domain_of(email: &str) -> Option<String> {
    email
        .rsplit_once('@')
        .map(|(_, d)| d.trim().trim_end_matches('>').to_ascii_lowercase())
        .filter(|d| !d.is_empty())
}

/// Heuristics over the displayed sender. Complements (never
/// replaces) SPF/DKIM/DMARC verdicts in `authentication`.
pub fn assess_sender(
    display_name: Option<&str>,
    email: &str,
    reply_to: Option<&str>,
) -> SenderAssessment {
    let mut risk = RiskLevel::Safe;
    let mut reasons: Vec<String> = Vec::new();
    let email_lower = email.trim().to_ascii_lowercase();
    if let Some(name) = display_name.map(|n| n.trim()).filter(|n| !n.is_empty()) {
        // Display name is itself an email address, but a
        // different one than the real From.
        if name.contains('@') && name.to_ascii_lowercase() != email_lower {
            risk.raise(RiskLevel::Dangerous);
            reasons.push(format!(
                "display name shows {name} but the message is from {email}"
            ));
        } else if let Some(shown) = display_domain(name) {
            if let Some(real) = domain_of(&email_lower) {
                if registrable_domain(&shown) != registrable_domain(&real) {
                    risk.raise(RiskLevel::Caution);
                    reasons.push(format!(
                        "display name mentions {shown} but the sender domain is {real}"
                    ));
                }
            }
        }
        if name.chars().any(|c| matches!(c, '\u{202A}'..='\u{202E}')) {
            risk.raise(RiskLevel::Caution);
            reasons.push("display name contains bidirectional control characters".into());
        }
    }
    if let Some(rt) = reply_to.map(|r| r.trim()).filter(|r| !r.is_empty()) {
        if rt.to_ascii_lowercase() != email_lower {
            match (domain_of(rt), domain_of(&email_lower)) {
                (Some(a), Some(b)) if registrable_domain(&a) != registrable_domain(&b) => {
                    risk.raise(RiskLevel::Caution);
                    reasons.push(format!(
                        "replies go to {rt}, a different domain than the sender"
                    ));
                }
                _ => {
                    reasons.push(format!("replies go to {rt}"));
                }
            }
        }
    }
    if let Some(domain) = domain_of(&email_lower) {
        if domain.split('.').any(|l| l.starts_with("xn--")) {
            risk.raise(RiskLevel::Caution);
            reasons.push(format!("sender domain {domain} is punycode"));
        }
        if mixed_script(&domain) {
            risk.raise(RiskLevel::Dangerous);
            reasons.push(format!(
                "sender domain {domain} mixes Latin with lookalike-script letters"
            ));
        }
    } else {
        risk.raise(RiskLevel::Caution);
        reasons.push("sender address has no domain".into());
    }
    if reasons.is_empty() {
        reasons.push("no sender-spoof signal".into());
    }
    SenderAssessment { risk, reasons }
}

// ---------------------------------------------------------------------
// Read receipts (MDN, RFC 8098) policy
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MdnPolicy {
    /// Never send a receipt (privacy default for many clients).
    Never,
    /// Ask the user each time (Crabby default).
    Ask,
    /// Send only when the requester shares the account domain.
    OwnDomainOnly,
    Always,
}

impl Default for MdnPolicy {
    fn default() -> Self {
        MdnPolicy::Ask
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MdnDecision {
    NotRequested,
    Send,
    AskUser,
    Refuse,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MdnPlan {
    pub decision: MdnDecision,
    /// Address the receipt would go to, when requested.
    pub notify: Option<String>,
    pub reason: String,
}

/// Extract the notification address from a raw
/// `Disposition-Notification-To` (or legacy
/// `Return-Receipt-To`) header value.
pub fn parse_mdn_request(header_value: &str) -> Option<String> {
    let v = header_value.trim();
    if v.is_empty() || v.len() > 512 {
        return None;
    }
    // Prefer the addr-spec inside <...>, else the bare token.
    let candidate = match (v.find('<'), v.find('>')) {
        (Some(a), Some(b)) if b > a => &v[a + 1..b],
        _ => v.split([',', ';']).next().unwrap_or(v),
    };
    let candidate = candidate.trim();
    let (local, domain) = candidate.rsplit_once('@')?;
    if local.is_empty()
        || domain.is_empty()
        || candidate
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    Some(candidate.to_string())
}

/// Decide what to do about a read-receipt request. Auto-submitted
/// and list mail never earns a receipt regardless of policy.
pub fn plan_mdn(
    request_header: Option<&str>,
    policy: MdnPolicy,
    account_email: &str,
    is_list_mail: bool,
    is_auto_submitted: bool,
) -> MdnPlan {
    let Some(notify) = request_header.and_then(parse_mdn_request) else {
        return MdnPlan {
            decision: MdnDecision::NotRequested,
            notify: None,
            reason: "no usable Disposition-Notification-To header".into(),
        };
    };
    if is_list_mail || is_auto_submitted {
        return MdnPlan {
            decision: MdnDecision::Refuse,
            notify: Some(notify),
            reason: "list/auto-submitted mail never receives read receipts".into(),
        };
    }
    let same_domain = match (domain_of(&notify), domain_of(account_email)) {
        (Some(a), Some(b)) => registrable_domain(&a) == registrable_domain(&b),
        _ => false,
    };
    let (decision, reason) = match policy {
        MdnPolicy::Never => (MdnDecision::Refuse, "policy: never send read receipts"),
        MdnPolicy::Ask => (
            MdnDecision::AskUser,
            "policy: ask before sending a read receipt",
        ),
        MdnPolicy::Always => (MdnDecision::Send, "policy: always send read receipts"),
        MdnPolicy::OwnDomainOnly if same_domain => {
            (MdnDecision::Send, "requester shares the account domain")
        }
        MdnPolicy::OwnDomainOnly => (
            MdnDecision::AskUser,
            "requester is outside the account domain; ask first",
        ),
    };
    MdnPlan {
        decision,
        notify: Some(notify),
        reason: reason.into(),
    }
}

/// Build the MDN draft (headers + multipart/report skeleton) a
/// host may queue after the user/policy approves. This never
/// sends anything; `Original-Message-ID` is included only when
/// known, and no reading time beyond `now_unix` is disclosed.
pub fn build_mdn_draft(
    from_email: &str,
    notify: &str,
    original_message_id: Option<&str>,
    original_subject: &str,
    now_unix: i64,
) -> String {
    let boundary = format!("crabby-mdn-{now_unix}");
    let subject: String = original_subject
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect();
    let mut out = String::new();
    out.push_str(&format!("From: {from_email}\r\n"));
    out.push_str(&format!("To: {notify}\r\n"));
    out.push_str(&format!("Subject: Read: {subject}\r\n"));
    out.push_str("Auto-Submitted: auto-replied\r\n");
    out.push_str(&format!(
        "Content-Type: multipart/report; report-type=disposition-notification; boundary=\"{boundary}\"\r\n\r\n"
    ));
    out.push_str(&format!(
        "--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
    ));
    out.push_str("The message was displayed.\r\n");
    out.push_str(&format!(
        "--{boundary}\r\nContent-Type: message/disposition-notification\r\n\r\n"
    ));
    out.push_str(&format!("Final-Recipient: rfc822; {from_email}\r\n"));
    if let Some(id) = original_message_id {
        let id: String = id
            .chars()
            .filter(|c| !c.is_control() && *c != '<' && *c != '>')
            .collect();
        out.push_str(&format!("Original-Message-ID: <{id}>\r\n"));
    }
    out.push_str("Disposition: manual-action/MDN-sent-manually; displayed\r\n");
    out.push_str(&format!("--{boundary}--\r\n"));
    out
}

// ---------------------------------------------------------------------
// Whole message
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct MessageSafety {
    pub worst: RiskLevel,
    pub attachments: AttachmentReport,
    pub links: Vec<LinkAssessment>,
    pub dangerous_links: usize,
    pub caution_links: usize,
    pub sender: SenderAssessment,
    /// One-line summary for a banner / agent audit log.
    pub summary: String,
}

impl MessageSafety {
    pub fn banner_key(&self) -> Option<&'static str> {
        self.worst.banner_key()
    }
}

/// Assess a stored message end to end: attachments, links in
/// the text and HTML bodies, and sender-spoof signals.
pub fn assess_message_safety(message: &Message) -> MessageSafety {
    let attachments = assess_attachments(&message.attachments);
    let mut pairs = extract_links_text(&message.body_text);
    if let Some(html) = &message.body_html {
        for pair in extract_links_html(html) {
            if pairs.len() >= MAX_LINKS_ASSESSED {
                break;
            }
            if !pairs.contains(&pair) {
                pairs.push(pair);
            }
        }
    }
    let links: Vec<LinkAssessment> = pairs.iter().map(|(d, u)| assess_link(d, u)).collect();
    let dangerous_links = links
        .iter()
        .filter(|l| l.risk == RiskLevel::Dangerous)
        .count();
    let caution_links = links
        .iter()
        .filter(|l| l.risk == RiskLevel::Caution)
        .count();
    let sender = assess_sender(message.from.name.as_deref(), &message.from.email, None);
    let mut worst = attachments.worst;
    worst.raise(sender.risk);
    for l in &links {
        worst.raise(l.risk);
    }
    let summary = format!(
        "safety {}: {} attachment(s) ({} dangerous, {} caution), {} link(s) ({} dangerous, {} caution), sender {}",
        worst.label(),
        attachments.items.len(),
        attachments.dangerous,
        attachments.caution,
        links.len(),
        dangerous_links,
        caution_links,
        sender.risk.label(),
    );
    MessageSafety {
        worst,
        attachments,
        links,
        dangerous_links,
        caution_links,
        sender,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Address, Flags};

    fn att(filename: &str, ct: &str, size: u64) -> Attachment {
        Attachment::metadata(filename, ct, size)
    }

    #[test]
    fn executable_and_script_are_dangerous() {
        assert_eq!(
            assess_attachment(&att("setup.exe", "application/octet-stream", 10)).risk,
            RiskLevel::Dangerous
        );
        assert_eq!(
            assess_attachment(&att("run.ps1", "text/plain", 10)).risk,
            RiskLevel::Dangerous
        );
        assert!(
            assess_attachment(&att("setup.exe", "application/octet-stream", 10))
                .confirm_before_open
        );
    }

    #[test]
    fn double_extension_disguise_is_dangerous() {
        let a = assess_attachment(&att("invoice.pdf.exe", "application/pdf", 10));
        assert_eq!(a.risk, RiskLevel::Dangerous);
        assert!(a.reasons.iter().any(|r| r.contains("double extension")));
        // tar.gz is a legitimate double extension.
        let b = assess_attachment(&att("backup.tar.gz", "application/gzip", 10));
        assert_eq!(b.risk, RiskLevel::Caution);
    }

    #[test]
    fn rtlo_filename_is_dangerous() {
        let a = assess_attachment(&att("report\u{202E}fdp.exe", "application/pdf", 10));
        assert_eq!(a.risk, RiskLevel::Dangerous);
    }

    #[test]
    fn mime_mismatch_disguise_is_dangerous() {
        let a = assess_attachment(&att("photo.jpg", "application/x-msdownload", 10));
        // Extension says image, MIME says executable: caution at
        // minimum, and the mismatch is explained.
        assert!(a.risk >= RiskLevel::Caution);
        assert!(a.reasons.iter().any(|r| r.contains("content type")));
        let b = assess_attachment(&att("tool.exe", "image/png", 10));
        assert_eq!(b.risk, RiskLevel::Dangerous);
        assert!(b.reasons.iter().any(|r| r.contains("disguises")));
    }

    #[test]
    fn ordinary_document_and_image_are_safe() {
        assert_eq!(
            assess_attachment(&att("notes.pdf", "application/pdf", 2048)).risk,
            RiskLevel::Safe
        );
        assert_eq!(
            assess_attachment(&att("cat.png", "image/png", 2048)).risk,
            RiskLevel::Safe
        );
    }

    #[test]
    fn archive_macro_and_html_are_caution() {
        assert_eq!(
            assess_attachment(&att("a.zip", "application/zip", 10)).risk,
            RiskLevel::Caution
        );
        assert_eq!(
            assess_attachment(&att(
                "a.xlsm",
                "application/vnd.ms-excel.sheet.macroEnabled.12",
                10
            ))
            .risk,
            RiskLevel::Caution
        );
        assert_eq!(
            assess_attachment(&att("login.html", "text/html", 10)).risk,
            RiskLevel::Caution
        );
        assert_eq!(
            assess_attachment(&att("disk.iso", "application/octet-stream", 10)).risk,
            RiskLevel::Caution
        );
    }

    #[test]
    fn attachment_report_counts_and_bounds() {
        let many: Vec<Attachment> = (0..300)
            .map(|i| att(&format!("f{i}.txt"), "text/plain", 1))
            .collect();
        let r = assess_attachments(&many);
        assert_eq!(r.items.len(), MAX_ATTACHMENTS_ASSESSED);
        assert_eq!(r.unassessed, 44);
        assert_eq!(r.worst, RiskLevel::Caution);
    }

    #[test]
    fn display_domain_mismatch_is_dangerous() {
        let l = assess_link("paypal.com", "https://evil.example.net/login");
        assert_eq!(l.risk, RiskLevel::Dangerous);
        let ok = assess_link("paypal.com", "https://www.paypal.com/signin");
        assert_eq!(ok.risk, RiskLevel::Safe);
    }

    #[test]
    fn userinfo_and_script_links_are_dangerous() {
        assert_eq!(
            assess_link("click", "https://paypal.com@evil.example/").risk,
            RiskLevel::Dangerous
        );
        assert_eq!(
            assess_link("click", "javascript:alert(1)").risk,
            RiskLevel::Dangerous
        );
    }

    #[test]
    fn ip_punycode_shortener_and_port_are_caution() {
        assert_eq!(
            assess_link("x", "https://192.168.1.1/admin").risk,
            RiskLevel::Caution
        );
        assert_eq!(
            assess_link("x", "https://xn--pypal-4ve.example/").risk,
            RiskLevel::Caution
        );
        assert_eq!(
            assess_link("x", "https://bit.ly/abc").risk,
            RiskLevel::Caution
        );
        assert_eq!(
            assess_link("x", "https://example.com:8443/").risk,
            RiskLevel::Caution
        );
        assert_eq!(
            assess_link("x", "https://example.com:443/").risk,
            RiskLevel::Safe
        );
    }

    #[test]
    fn mixed_script_host_is_dangerous_pure_idn_is_not() {
        // Cyrillic 'а' inside a Latin host.
        assert_eq!(
            assess_link("x", "https://p\u{0430}ypal.example/").risk,
            RiskLevel::Dangerous
        );
        assert_eq!(
            assess_link(
                "x",
                "https://\u{043F}\u{0440}\u{0438}\u{043C}\u{0435}\u{0440}.example/"
            )
            .risk,
            RiskLevel::Safe
        );
    }

    #[test]
    fn http_credential_link_is_dangerous() {
        assert_eq!(
            assess_link("verify", "http://example.com/verify-account").risk,
            RiskLevel::Dangerous
        );
        assert_eq!(
            assess_link("read", "http://example.com/news").risk,
            RiskLevel::Safe
        );
    }

    #[test]
    fn extract_links_from_text_and_html() {
        let text = extract_links_text("see https://example.com/a. and (https://example.org/b)");
        assert_eq!(text.len(), 2);
        assert_eq!(text[0].1, "https://example.com/a");
        let html = extract_links_html(
            "<p><a href=\"https://evil.example/x\">paypal.com</a> <a href='https://example.com'>ok</a></p>",
        );
        assert_eq!(html.len(), 2);
        assert_eq!(html[0].0, "paypal.com");
        assert_eq!(
            assess_link(&html[0].0, &html[0].1).risk,
            RiskLevel::Dangerous
        );
    }

    #[test]
    fn sender_display_name_spoofs() {
        let a = assess_sender(Some("support@paypal.com"), "x@evil.example", None);
        assert_eq!(a.risk, RiskLevel::Dangerous);
        let b = assess_sender(Some("PayPal"), "support@paypal.com", None);
        assert_eq!(b.risk, RiskLevel::Safe);
        let c = assess_sender(Some("Team"), "a@example.com", Some("b@other.example"));
        assert_eq!(c.risk, RiskLevel::Caution);
    }

    #[test]
    fn mdn_parse_and_policy() {
        assert_eq!(
            parse_mdn_request("Boss <boss@example.com>").as_deref(),
            Some("boss@example.com")
        );
        assert_eq!(parse_mdn_request("not an address"), None);
        assert_eq!(parse_mdn_request(""), None);
        let ask = plan_mdn(
            Some("boss@example.com"),
            MdnPolicy::Ask,
            "me@example.com",
            false,
            false,
        );
        assert_eq!(ask.decision, MdnDecision::AskUser);
        let own = plan_mdn(
            Some("boss@example.com"),
            MdnPolicy::OwnDomainOnly,
            "me@example.com",
            false,
            false,
        );
        assert_eq!(own.decision, MdnDecision::Send);
        let ext = plan_mdn(
            Some("boss@other.example"),
            MdnPolicy::OwnDomainOnly,
            "me@example.com",
            false,
            false,
        );
        assert_eq!(ext.decision, MdnDecision::AskUser);
        let list = plan_mdn(
            Some("boss@example.com"),
            MdnPolicy::Always,
            "me@example.com",
            true,
            false,
        );
        assert_eq!(list.decision, MdnDecision::Refuse);
        let none = plan_mdn(None, MdnPolicy::Always, "me@example.com", false, false);
        assert_eq!(none.decision, MdnDecision::NotRequested);
    }

    #[test]
    fn mdn_draft_is_honest_and_bounded() {
        let d = build_mdn_draft(
            "me@example.com",
            "boss@example.com",
            Some("abc@x"),
            "Hi\r\nBcc: evil@x",
            42,
        );
        assert!(d.contains("multipart/report"));
        assert!(d.contains("Original-Message-ID: <abc@x>"));
        assert!(!d.contains("\r\nBcc:"));
        assert!(d.contains("Auto-Submitted: auto-replied"));
    }

    fn message(body: &str, atts: Vec<Attachment>) -> Message {
        Message {
            id: "m1".into(),
            account_id: "a1".into(),
            folder_id: "inbox".into(),
            message_id_header: None,
            in_reply_to: None,
            references: Vec::new(),
            from: Address::new(Some("Sender"), "sender@example.com"),
            to: Vec::new(),
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: "hi".into(),
            date_unix: 0,
            body_text: body.into(),
            body_html: None,
            flags: Flags::default(),
            attachments: atts,
            labels: Vec::new(),
            modseq: None,
            list_unsubscribe: None,
            list_unsubscribe_post: false,
            list_id: None,
            auto_submitted: None,
            authentication: None,
            autocrypt: None,
            autocrypt_gossip: Vec::new(),
            arc_headers: Vec::new(),
            report_body: None,
            tnef_summary: None,
            smime_summary: None,
            list_post: None,
            list_help: None,
            list_subscribe: None,
        }
    }

    #[test]
    fn whole_message_aggregates_worst_signal() {
        let clean = assess_message_safety(&message(
            "hello https://example.com",
            vec![att("a.pdf", "application/pdf", 10)],
        ));
        assert_eq!(clean.worst, RiskLevel::Safe);
        assert_eq!(clean.banner_key(), None);
        let bad = assess_message_safety(&message(
            "open this",
            vec![att("invoice.pdf.exe", "application/pdf", 10)],
        ));
        assert_eq!(bad.worst, RiskLevel::Dangerous);
        assert_eq!(bad.banner_key(), Some("safety_banner_dangerous"));
        assert!(bad.summary.contains("1 dangerous"));
    }
}
