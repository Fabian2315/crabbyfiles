//! Leap-8 interchange-format depth: Windows `CF_HTML`
//! (offset-header HTML fragments), RFC 2483
//! `text/uri-list`, GNOME copied-files drops, and
//! container-level image inspection beyond
//! `rich::sniff_image` (PNG chunk CRCs, JPEG segments,
//! GIF extensions, WebP chunks/flags, BMP DIB facts).
//!
//! A fragment or URI that looks sensitive is withheld,
//! URI userinfo passwords are never carried into a
//! report, image text-chunk values are never returned
//! (types/sizes only), building `CF_HTML` from
//! sensitive-looking HTML is refused, and entry helpers
//! refuse effective-sensitive entries.
//!
//! Honest limits: `CF_HTML` offsets are validated, not
//! trusted (producers emit stale ones); image inspection
//! reads container structure only, no pixel decoding.

use crate::bundle::crc32;
use crate::model::{looks_sensitive, Entry};
use crate::rich::{sniff_image, ImageFormat, ImageInfo};

/// Bound on interchange payloads accepted for parsing.
pub const MAX_INTERCHANGE_BYTES: usize = 4 * 1024 * 1024;
/// Bound on URIs in one uri-list / file drop.
pub const MAX_URIS: usize = 4_096;
/// Bound on image container items (chunks/segments) listed.
pub const MAX_CONTAINER_ITEMS: usize = 512;

// ---------------------------------------------------------------------
// CF_HTML
// ---------------------------------------------------------------------

/// A parsed Windows `CF_HTML` payload. `fragment` is the
/// `StartFragment..EndFragment` slice when it could be
/// extracted and does not look sensitive; when the
/// fragment looks sensitive it is withheld
/// (`fragment_withheld`) and only its length is reported.
/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for CfHtml {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CfHtml")
            .field("version", &self.version)
            .field("start_html", &self.start_html)
            .field("end_html", &self.end_html)
            .field("start_fragment", &self.start_fragment)
            .field("end_fragment", &self.end_fragment)
            .field(
                "source_url_bytes",
                &self.source_url.as_ref().map(|u| u.len()),
            )
            .field("source_url_had_userinfo", &self.source_url_had_userinfo)
            .field("fragment_bytes", &self.fragment_bytes)
            .field("fragment_withheld", &self.fragment_withheld)
            .field("diagnostics", &self.diagnostics.len())
            .finish()
    }
}

#[derive(Clone, PartialEq)]
pub struct CfHtml {
    pub version: Option<String>,
    pub start_html: Option<usize>,
    pub end_html: Option<usize>,
    pub start_fragment: Option<usize>,
    pub end_fragment: Option<usize>,
    pub source_url: Option<String>,
    /// True when the source URL carried userinfo; the
    /// userinfo itself is never returned.
    pub source_url_had_userinfo: bool,
    pub fragment: Option<String>,
    pub fragment_bytes: usize,
    pub fragment_withheld: bool,
    /// Inconsistencies found while validating offsets and
    /// markers. Empty means the payload was well-formed.
    pub diagnostics: Vec<String>,
}

impl CfHtml {
    pub fn is_well_formed(&self) -> bool {
        self.diagnostics.is_empty()
    }
}

fn parse_offset_header(payload: &str) -> (Vec<(String, String)>, usize) {
    // Header lines are `Key:Value` until the first line
    // that is not a known key; offsets are byte positions.
    const KEYS: [&str; 6] = [
        "Version",
        "StartHTML",
        "EndHTML",
        "StartFragment",
        "EndFragment",
        "SourceURL",
    ];
    let mut fields = Vec::new();
    let mut consumed = 0usize;
    for line in payload.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let Some((key, value)) = trimmed.split_once(':') else {
            break;
        };
        if !KEYS.contains(&key) {
            break;
        }
        fields.push((key.to_string(), value.trim().to_string()));
        consumed += line.len();
    }
    (fields, consumed)
}

fn offset_value(fields: &[(String, String)], key: &str) -> Option<usize> {
    fields
        .iter()
        .find(|(k, _)| k == key)
        .and_then(|(_, v)| v.parse::<usize>().ok())
}

/// Strip `user:password@` userinfo from a URL for display.
/// Returns the cleaned URL and whether userinfo was present.
fn strip_userinfo(url: &str) -> (String, bool) {
    let Some(scheme_end) = url.find("://") else {
        return (url.to_string(), false);
    };
    let authority_start = scheme_end + 3;
    let authority_end = url[authority_start..]
        .find(['/', '?', '#'])
        .map(|i| authority_start + i)
        .unwrap_or(url.len());
    let authority = &url[authority_start..authority_end];
    match authority.rfind('@') {
        Some(at) => (
            format!(
                "{}://{}",
                &url[..scheme_end],
                &url[authority_start + at + 1..]
            ),
            true,
        ),
        None => (url.to_string(), false),
    }
}

/// Parse a `CF_HTML` payload (as text; the format is
/// defined over bytes but producers emit UTF-8/ASCII in
/// practice, and offsets here are byte offsets into this
/// string). Malformed payloads yield diagnostics, not
/// errors, unless the payload is oversized or empty.
pub fn parse_cf_html(payload: &str) -> Result<CfHtml, String> {
    if payload.len() > MAX_INTERCHANGE_BYTES {
        return Err(format!(
            "payload is {} bytes; the limit is {MAX_INTERCHANGE_BYTES}",
            payload.len()
        ));
    }
    if payload.trim().is_empty() {
        return Err("payload is empty".into());
    }
    let (fields, header_bytes) = parse_offset_header(payload);
    let mut diagnostics: Vec<String> = Vec::new();
    // Duplicate headers are ambiguous (first-wins here,
    // last-wins elsewhere): never well-formed.
    for key in [
        "Version",
        "StartHTML",
        "EndHTML",
        "StartFragment",
        "EndFragment",
        "SourceURL",
    ] {
        if fields.iter().filter(|(k, _)| k == key).count() > 1 {
            diagnostics.push(format!("duplicate {key} header"));
        }
    }
    let version = fields
        .iter()
        .find(|(k, _)| k == "Version")
        .map(|(_, v)| v.clone());
    match version.as_deref() {
        None => diagnostics.push("missing Version header".into()),
        // The defined CF_HTML versions. `Version:banana`
        // (or an unknown future version whose offset
        // semantics we cannot vouch for) is not
        // well-formed, however consistent its offsets are.
        Some("0.9" | "1.0") => {}
        Some(_) => diagnostics.push("unsupported CF_HTML Version".into()),
    }
    let start_html = offset_value(&fields, "StartHTML");
    let end_html = offset_value(&fields, "EndHTML");
    let start_fragment = offset_value(&fields, "StartFragment");
    let end_fragment = offset_value(&fields, "EndFragment");
    for (key, value) in [
        ("StartHTML", start_html),
        ("EndHTML", end_html),
        ("StartFragment", start_fragment),
        ("EndFragment", end_fragment),
    ] {
        if value.is_none() {
            diagnostics.push(format!("missing or unparsable {key} offset"));
        }
    }
    let (source_url, source_url_had_userinfo) = match fields
        .iter()
        .find(|(k, _)| k == "SourceURL")
        .map(|(_, v)| v.clone())
    {
        Some(raw) => {
            let (clean, had) = strip_userinfo(&raw);
            // Userinfo stripping is not enough: a token in
            // the query/fragment is still a credential, so
            // a sensitive-looking source URL is withheld
            // whole, like a sensitive fragment.
            if looks_sensitive(&clean) {
                diagnostics.push("source URL withheld: looks sensitive".into());
                (None, had)
            } else {
                (Some(clean), had)
            }
        }
        None => (None, false),
    };

    let bytes = payload.as_bytes();
    let mut check_range = |name: &str, start: Option<usize>, end: Option<usize>| {
        if let (Some(s), Some(e)) = (start, end) {
            if s > e {
                diagnostics.push(format!("{name} start {s} is after end {e}"));
            }
            if e > bytes.len() {
                diagnostics.push(format!(
                    "{name} end {e} is beyond payload length {}",
                    bytes.len()
                ));
            }
            if s < header_bytes {
                diagnostics.push(format!("{name} start {s} points into the header"));
            }
        }
    };
    check_range("HTML", start_html, end_html);
    check_range("fragment", start_fragment, end_fragment);
    if let (Some(sh), Some(sf), Some(ef), Some(eh)) =
        (start_html, start_fragment, end_fragment, end_html)
    {
        if sf < sh || ef > eh {
            diagnostics.push("fragment range escapes the HTML range".into());
        }
        // Consistent offsets around plain text are not
        // CF_HTML: the HTML range must contain an <html>
        // element and the fragment markers, with the
        // declared fragment between them.
        if let Some(html) = payload.get(sh..eh) {
            let find_ci = |needle: &str| {
                html.as_bytes()
                    .windows(needle.len())
                    .position(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
            };
            let has_html_element = find_ci("<html").is_some_and(|pos| {
                html.as_bytes()
                    .get(pos + 5)
                    .is_none_or(|b| b.is_ascii_whitespace() || matches!(b, b'>' | b'/'))
            });
            if !has_html_element {
                diagnostics.push("HTML range contains no <html> element".into());
            }
            const START_MARKER: &str = "<!--StartFragment-->";
            const END_MARKER: &str = "<!--EndFragment-->";
            match (html.find(START_MARKER), html.find(END_MARKER)) {
                (Some(start_marker), Some(end_marker)) => {
                    if end_marker < start_marker {
                        diagnostics.push("fragment markers are out of order".into());
                    } else if sf < sh + start_marker || ef > sh + end_marker + END_MARKER.len() {
                        diagnostics.push("fragment range escapes the fragment markers".into());
                    }
                }
                _ => diagnostics.push("missing StartFragment/EndFragment markers".into()),
            }
        }
    }

    // Extract the fragment, preferring the declared offsets
    // and falling back to the <!--StartFragment--> markers
    // many producers embed.
    let mut fragment_text: Option<String> = None;
    if let (Some(s), Some(e)) = (start_fragment, end_fragment) {
        // Offsets into the header would return header text
        // (offsets, SourceURL line) as the fragment: the
        // diagnostic above is not enough, withhold it.
        if s >= header_bytes
            && s <= e
            && e <= bytes.len()
            && payload.is_char_boundary(s)
            && payload.is_char_boundary(e)
        {
            fragment_text = Some(payload[s..e].to_string());
        } else if s <= e && e <= bytes.len() {
            diagnostics.push("fragment offsets are not UTF-8 boundaries".into());
        }
    }
    if fragment_text.is_none() {
        if let (Some(s), Some(e)) = (
            payload.find("<!--StartFragment-->"),
            payload.find("<!--EndFragment-->"),
        ) {
            let inner_start = s + "<!--StartFragment-->".len();
            if inner_start <= e {
                diagnostics.push("fragment recovered from comment markers".into());
                fragment_text = Some(payload[inner_start..e].to_string());
            }
        }
    }
    if fragment_text.is_none() && start_fragment.is_some() {
        diagnostics.push("fragment could not be extracted".into());
    }

    let (fragment, fragment_bytes, fragment_withheld) = match fragment_text {
        Some(text) => {
            let len = text.len();
            if looks_sensitive(&text) {
                (None, len, true)
            } else {
                (Some(text), len, false)
            }
        }
        None => (None, 0, false),
    };

    Ok(CfHtml {
        version,
        start_html,
        end_html,
        start_fragment,
        end_fragment,
        source_url,
        source_url_had_userinfo,
        fragment,
        fragment_bytes,
        fragment_withheld,
        diagnostics,
    })
}

/// Build a well-formed `CF_HTML` payload around an HTML
/// fragment, with correct byte offsets and fragment
/// markers. Sensitive-looking fragments are refused, and a
/// `source_url` with userinfo is stripped before embedding.
pub fn build_cf_html(fragment: &str, source_url: Option<&str>) -> Result<String, String> {
    if fragment.len() > MAX_INTERCHANGE_BYTES {
        return Err(format!(
            "fragment is {} bytes; the limit is {MAX_INTERCHANGE_BYTES}",
            fragment.len()
        ));
    }
    if looks_sensitive(fragment) {
        return Err("refused: sensitive-looking HTML is never packaged for the clipboard".into());
    }
    let source_line = match source_url {
        Some(url) => {
            // The URL is interpolated into the offset
            // header, so it must not carry control
            // characters (CRLF would inject duplicate
            // offset headers), must be size-bounded, and
            // must not package a credential (token query)
            // verbatim. Userinfo is stripped as before.
            if url.len() > 16 * 1024 || url.chars().any(|c| c.is_control()) {
                return Err("source URL is oversized or contains control characters".into());
            }
            let (clean, _) = strip_userinfo(url);
            if looks_sensitive(&clean) {
                return Err("refused: sensitive-looking source URL is never packaged".into());
            }
            format!("SourceURL:{clean}\r\n")
        }
        None => String::new(),
    };
    // Offsets are fixed-width (10 digits) so the header
    // length is known before the values are.
    let header_template = format!(
        "Version:0.9\r\nStartHTML:0000000000\r\nEndHTML:0000000000\r\n\
         StartFragment:0000000000\r\nEndFragment:0000000000\r\n{source_line}"
    );
    let html_prefix = "<html><body><!--StartFragment-->";
    let html_suffix = "<!--EndFragment--></body></html>";
    let start_html = header_template.len();
    let start_fragment = start_html + html_prefix.len();
    let end_fragment = start_fragment + fragment.len();
    let end_html = end_fragment + html_suffix.len();
    let header = format!(
        "Version:0.9\r\nStartHTML:{start_html:010}\r\nEndHTML:{end_html:010}\r\n\
         StartFragment:{start_fragment:010}\r\nEndFragment:{end_fragment:010}\r\n{source_line}"
    );
    debug_assert_eq!(header.len(), header_template.len());
    // The built payload must stay inside the parse cap:
    // header, markers and suffix count against it too.
    if end_html > MAX_INTERCHANGE_BYTES {
        return Err(format!(
            "built CF_HTML payload would be {end_html} bytes; the limit is {MAX_INTERCHANGE_BYTES}"
        ));
    }
    Ok(format!("{header}{html_prefix}{fragment}{html_suffix}"))
}

// ---------------------------------------------------------------------
// text/uri-list and GNOME copied files
// ---------------------------------------------------------------------

/// What a dropped/copied URI points at, coarsely.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UriKind {
    LocalFile,
    WebUrl,
    Mailto,
    Other,
}

impl UriKind {
    pub fn label(self) -> &'static str {
        match self {
            UriKind::LocalFile => "local-file",
            UriKind::WebUrl => "web-url",
            UriKind::Mailto => "mailto",
            UriKind::Other => "other",
        }
    }
}

/// One parsed URI. `display` never contains userinfo;
/// `local_path` is the percent-decoded path for `file:`
/// URIs. A URI whose remainder looks sensitive (embedded
/// credentials beyond userinfo, token-shaped query) is
/// withheld whole: `display`/`local_path` are `None`.
#[derive(Clone, Debug, PartialEq)]
pub struct ParsedUri {
    pub kind: UriKind,
    pub scheme: String,
    pub display: Option<String>,
    pub local_path: Option<String>,
    pub had_userinfo: bool,
    pub withheld: bool,
}

/// A parsed `text/uri-list` payload.
#[derive(Clone, Debug, PartialEq)]
pub struct UriList {
    pub uris: Vec<ParsedUri>,
    pub comments: usize,
    pub blank_lines: usize,
    /// Lines beyond [`MAX_URIS`], not parsed.
    pub truncated: usize,
    pub withheld: usize,
}

impl UriList {
    pub fn local_files(&self) -> Vec<&str> {
        self.uris
            .iter()
            .filter_map(|u| u.local_path.as_deref())
            .collect()
    }
    pub fn summary(&self) -> String {
        let files = self
            .uris
            .iter()
            .filter(|u| u.kind == UriKind::LocalFile)
            .count();
        format!(
            "uri-list: {} uri{} ({} local file{}), {} withheld",
            self.uris.len(),
            if self.uris.len() == 1 { "" } else { "s" },
            files,
            if files == 1 { "" } else { "s" },
            self.withheld,
        )
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && (bytes[i + 1] as char).is_ascii_hexdigit()
            && (bytes[i + 2] as char).is_ascii_hexdigit()
        {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("0");
            out.push(u8::from_str_radix(hex, 16).unwrap_or(b'%'));
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for &b in path.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn parse_one_uri(raw: &str) -> ParsedUri {
    // Malformed percent escapes (`%zz`, trailing `%`) and
    // escapes decoding to control characters (`%00`) are
    // withheld whole: a local path must never be invented
    // from a non-canonical encoding.
    {
        let bytes = raw.as_bytes();
        let mut i = 0;
        let mut bad = false;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                if i + 2 >= bytes.len()
                    || !bytes[i + 1].is_ascii_hexdigit()
                    || !bytes[i + 2].is_ascii_hexdigit()
                {
                    bad = true;
                    break;
                }
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("0");
                let decoded = u8::from_str_radix(hex, 16).unwrap_or(0);
                if decoded.is_ascii_control() {
                    bad = true;
                    break;
                }
                i += 3;
            } else {
                i += 1;
            }
        }
        if bad {
            let scheme = raw.split(':').next().unwrap_or("").to_ascii_lowercase();
            let kind = match scheme.as_str() {
                "file" => UriKind::LocalFile,
                "http" | "https" | "ftp" => UriKind::WebUrl,
                "mailto" => UriKind::Mailto,
                _ => UriKind::Other,
            };
            return ParsedUri {
                kind,
                scheme,
                display: None,
                local_path: None,
                had_userinfo: false,
                withheld: true,
            };
        }
    }
    let scheme = raw.split(':').next().unwrap_or("").to_ascii_lowercase();
    let kind = match scheme.as_str() {
        "file" => UriKind::LocalFile,
        "http" | "https" | "ftp" => UriKind::WebUrl,
        "mailto" => UriKind::Mailto,
        _ => UriKind::Other,
    };
    let (clean, had_userinfo) = strip_userinfo(raw);
    // Withhold whole when what remains still looks
    // sensitive (signed-URL tokens, embedded keys). A bare
    // userinfo password was already stripped above; that
    // alone does not withhold the cleaned URI. File URIs
    // are probed percent-decoded: "%20" in a long path is
    // not a credential, and probing the encoded form
    // withholds ordinary paths.
    let probe = if kind == UriKind::LocalFile {
        percent_decode(&clean)
    } else {
        clean.clone()
    };
    if looks_sensitive(&probe) {
        return ParsedUri {
            kind,
            scheme,
            display: None,
            local_path: None,
            had_userinfo,
            withheld: true,
        };
    }
    let local_path = if kind == UriKind::LocalFile {
        // Parse the authority properly (scheme is
        // case-insensitive): only an empty authority or
        // exact `localhost` is a local path. A remote
        // host (`file://evilhost/etc/passwd`,
        // `file://localhost.evil.com/path`) is a network
        // path and must not be reported as a local file.
        let after_scheme = clean.split_once(':').map(|(_, r)| r).unwrap_or(&clean);
        let path = if let Some(rest) = after_scheme.strip_prefix("//") {
            if let Some(path) = rest.strip_prefix('/') {
                // Empty authority: file:///path
                Some(format!("/{path}"))
            } else if let Some(path) = rest
                .strip_prefix("localhost/")
                .or_else(|| rest.strip_prefix("LOCALHOST/"))
            {
                Some(format!("/{path}"))
            } else {
                None
            }
        } else {
            // file:/path or file:path forms.
            Some(after_scheme.to_string())
        };
        path.map(|p| percent_decode(&p))
    } else {
        None
    };
    ParsedUri {
        kind,
        scheme,
        display: Some(clean),
        local_path,
        had_userinfo,
        withheld: false,
    }
}

/// Parse an RFC 2483 `text/uri-list` payload: CRLF (or LF)
/// lines, `#` comment lines, blank lines ignored.
pub fn parse_uri_list(payload: &str) -> Result<UriList, String> {
    if payload.len() > MAX_INTERCHANGE_BYTES {
        return Err(format!(
            "payload is {} bytes; the limit is {MAX_INTERCHANGE_BYTES}",
            payload.len()
        ));
    }
    let mut list = UriList {
        uris: Vec::new(),
        comments: 0,
        blank_lines: 0,
        truncated: 0,
        withheld: 0,
    };
    for line in payload.lines() {
        let line = line.trim_end_matches('\r').trim();
        if line.is_empty() {
            list.blank_lines += 1;
        } else if line.starts_with('#') {
            list.comments += 1;
        } else if list.uris.len() >= MAX_URIS {
            list.truncated += 1;
        } else {
            let parsed = parse_one_uri(line);
            if parsed.withheld {
                list.withheld += 1;
            }
            list.uris.push(parsed);
        }
    }
    Ok(list)
}

/// Build a `text/uri-list` payload from absolute local
/// paths and/or URLs. Paths become percent-encoded
/// `file://` URIs; empty, relative, control-bearing, or
/// sensitive-looking items are refused whole, so the
/// payload always round-trips through `parse_uri_list`.
pub fn build_uri_list(items: &[&str]) -> Result<String, String> {
    if items.is_empty() {
        return Err("refused: no uri-list items".into());
    }
    if items.len() > MAX_URIS {
        return Err(format!("{} items; the limit is {MAX_URIS}", items.len()));
    }
    let mut out = String::new();
    for item in items {
        // Length first: no sensitivity scan/oracle for
        // an item too large to package, and the total
        // output stays inside the interchange cap. The
        // charge is the packaged size: percent-encoding
        // triples escaped bytes and each line carries a
        // `file://` prefix and CRLF, so charging the raw
        // item length built payloads the parser refuses.
        let packaged = if item.contains("://") || item.starts_with("mailto:") {
            item.len()
        } else {
            let escaped = item
                .bytes()
                .filter(|b| {
                    !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/'))
                })
                .count();
            "file://".len() + item.len() + escaped * 2
        } + "\r\n".len();
        if item.len() > MAX_INTERCHANGE_BYTES
            || out.len().saturating_add(packaged) > MAX_INTERCHANGE_BYTES
        {
            return Err(format!(
                "uri-list exceeds the {MAX_INTERCHANGE_BYTES}-byte limit"
            ));
        }
        if looks_sensitive(item) {
            return Err("refused: sensitive-looking item is never packaged as a uri-list".into());
        }
        // Everything built here must round-trip through
        // `parse_uri_list` as what it claims to be. Empty
        // items, control characters (line breaks would
        // inject extra uri-list lines; tab/ESC ride into
        // terminals), and relative paths (which would
        // build a `file://a%20b.txt` whose authority is
        // the filename, not a local path) are refused
        // rather than packaged into a list that parses
        // back as something else.
        if item.is_empty() {
            return Err("refused: empty uri-list item".into());
        }
        if item.chars().any(|c| c.is_control()) {
            return Err("refused: item contains a control character".into());
        }
        let is_url = item.contains("://") || item.starts_with("mailto:");
        if is_url {
            if item.contains(' ') {
                return Err("refused: URL item contains an unescaped space".into());
            }
            // Only schemes the parser round-trips, with a
            // host/address actually present: `https://`
            // and `foo://…` are not packaged payloads.
            let valid_url = if let Some(rest) = item.strip_prefix("mailto:") {
                rest.contains('@')
            } else {
                ["https://", "http://", "file://"].iter().any(|scheme| {
                    item.strip_prefix(scheme).is_some_and(|rest| {
                        !rest.is_empty() && !rest.starts_with(['/', '?', '#'])
                            || item.starts_with("file:///")
                    })
                })
            };
            if !valid_url {
                return Err("refused: URL item has no host or unsupported scheme".into());
            }
        } else if !item.starts_with('/') {
            return Err("refused: local path item is not absolute".into());
        }
        if is_url {
            let (clean, _) = strip_userinfo(item);
            out.push_str(&clean);
        } else {
            out.push_str("file://");
            out.push_str(&percent_encode_path(item));
        }
        out.push_str("\r\n");
    }
    Ok(out)
}

/// GNOME `x-special/gnome-copied-files`: first line is
/// `copy` or `cut`, the rest is a uri-list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileDropAction {
    Copy,
    Cut,
}

#[derive(Clone, Debug, PartialEq)]
pub struct GnomeCopiedFiles {
    pub action: FileDropAction,
    pub uris: UriList,
}

pub fn parse_gnome_copied_files(payload: &str) -> Result<GnomeCopiedFiles, String> {
    // Length first, and the error never echoes the
    // header line (it may be a secret pasted whole).
    if payload.len() > MAX_INTERCHANGE_BYTES {
        return Err(format!(
            "payload is {} bytes; the limit is {MAX_INTERCHANGE_BYTES}",
            payload.len()
        ));
    }
    let mut lines = payload.lines();
    let first = lines.next().unwrap_or("").trim();
    let action = match first {
        "copy" => FileDropAction::Copy,
        "cut" => FileDropAction::Cut,
        _ => return Err("expected copy/cut header".into()),
    };
    let rest: Vec<&str> = lines.collect();
    let uris = parse_uri_list(&rest.join("\n"))?;
    if uris.uris.is_empty() {
        return Err("gnome copied-files payload has no files".into());
    }
    Ok(GnomeCopiedFiles { action, uris })
}

/// Parse a uri-list held in one entry. Effective-sensitive
/// entries are refused before parsing.
pub fn uri_list_for_entry(entry: &Entry) -> Result<UriList, String> {
    if entry.text.len() > MAX_INTERCHANGE_BYTES {
        return Err(format!(
            "payload is {} bytes; the limit is {MAX_INTERCHANGE_BYTES}",
            entry.text.len()
        ));
    }
    if entry.is_sensitive() {
        return Err("refused: sensitive entries are not parsed as uri-lists".into());
    }
    parse_uri_list(&entry.text)
}

// ---------------------------------------------------------------------
// Image container inspection (beyond sniff_image)
// ---------------------------------------------------------------------

/// One container item: a PNG chunk, JPEG segment, GIF
/// block, WebP chunk or BMP header field group. Names and
/// sizes only — payload values (text chunks, comments,
/// EXIF strings) are never carried.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerItem {
    pub name: String,
    pub offset: usize,
    pub size: usize,
    /// CRC-32 validity where the container carries one
    /// (PNG chunks); `None` where it does not.
    pub crc_ok: Option<bool>,
}

/// Container-level facts about an image payload.
#[derive(Clone, Debug, PartialEq)]
pub struct ImageContainer {
    pub info: ImageInfo,
    pub items: Vec<ContainerItem>,
    /// Items beyond [`MAX_CONTAINER_ITEMS`], not listed.
    pub items_truncated: usize,
    /// Format-specific flags, e.g. `progressive`,
    /// `alpha`, `looping`, `top-down`, `has-text-chunk`.
    pub flags: Vec<&'static str>,
    /// Structural problems (truncation, bad CRC, missing
    /// terminator). Empty means structurally clean.
    pub problems: Vec<String>,
}

impl ImageContainer {
    pub fn summary(&self) -> String {
        format!(
            "{} · {} container item{}{}{}",
            self.info.summary(),
            self.items.len() + self.items_truncated,
            if self.items.len() + self.items_truncated == 1 {
                ""
            } else {
                "s"
            },
            if self.flags.is_empty() {
                String::new()
            } else {
                format!(" · {}", self.flags.join(", "))
            },
            if self.problems.is_empty() {
                String::new()
            } else {
                format!(" · {} problem(s)", self.problems.len())
            },
        )
    }
}

struct ItemSink {
    items: Vec<ContainerItem>,
    truncated: usize,
}

impl ItemSink {
    fn new() -> Self {
        Self {
            items: Vec::new(),
            truncated: 0,
        }
    }
    fn push(&mut self, mut item: ContainerItem) {
        // Item names come from raw container bytes: control
        // characters (terminal escapes) never ride into a
        // report, whatever the format walker produced.
        if item.name.chars().any(|c| c.is_control()) {
            item.name = item
                .name
                .chars()
                .map(|c| if c.is_control() { '?' } else { c })
                .collect();
        }
        if self.items.len() < MAX_CONTAINER_ITEMS {
            self.items.push(item);
        } else {
            self.truncated += 1;
        }
    }
}

/// Bounded problem list: a hostile container with
/// millions of bad chunks must not allocate a problem
/// string per chunk. The first problems are kept and the
/// rest counted into one summary line.
struct ProblemSink {
    list: Vec<String>,
    total: usize,
}

impl ProblemSink {
    const MAX_LISTED: usize = 128;
    fn new() -> Self {
        Self {
            list: Vec::new(),
            total: 0,
        }
    }
    fn push(&mut self, problem: String) {
        self.total += 1;
        if self.list.len() < Self::MAX_LISTED {
            // Problem strings embed raw chunk names; strip
            // control characters at the sink so no walker
            // can leak terminal escapes into logs.
            let problem = if problem.chars().any(|c| c.is_control()) {
                problem
                    .chars()
                    .map(|c| if c.is_control() { '?' } else { c })
                    .collect()
            } else {
                problem
            };
            self.list.push(problem);
        }
    }
    fn finish(mut self) -> Vec<String> {
        if self.total > self.list.len() {
            let more = self.total - self.list.len();
            self.list.push(format!("... and {more} more problem(s)"));
        }
        self.list
    }
}

/// Flags are a small closed set; pushing per chunk/frame
/// grew the vec with the input. Dedupe on push.
fn push_flag(flags: &mut Vec<&'static str>, flag: &'static str) {
    if !flags.contains(&flag) {
        flags.push(flag);
    }
}

fn be_u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}
fn le_u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}
fn le_u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn inspect_png(
    bytes: &[u8],
    sink: &mut ItemSink,
    flags: &mut Vec<&'static str>,
    problems: &mut ProblemSink,
) {
    let mut offset = 8usize; // signature
    let mut saw_iend = false;
    while offset + 8 <= bytes.len() {
        let Some(length) = be_u32_at(bytes, offset) else {
            break;
        };
        let length = length as usize;
        let name_bytes = &bytes[offset + 4..offset + 8];
        // Chunk names are raw bytes: keep only the ASCII
        // letters the format allows so control/escape
        // bytes never ride into items or problem strings.
        let name: String = name_bytes
            .iter()
            .map(|b| {
                if b.is_ascii_alphabetic() {
                    *b as char
                } else {
                    '?'
                }
            })
            .collect();
        let data_start = offset + 8;
        let data_end = data_start.saturating_add(length);
        if data_end + 4 > bytes.len() {
            problems.push(format!("PNG chunk {name} at {offset} is truncated"));
            sink.push(ContainerItem {
                name,
                offset,
                size: length,
                crc_ok: None,
            });
            return;
        }
        let stored_crc = be_u32_at(bytes, data_end).unwrap_or(0);
        let computed = crc32(&bytes[offset + 4..data_end]);
        let crc_ok = stored_crc == computed;
        if !crc_ok {
            problems.push(format!("PNG chunk {name} at {offset} has a bad CRC"));
        }
        match name.as_str() {
            "tEXt" | "zTXt" | "iTXt" => push_flag(flags, "has-text-chunk"),
            "tRNS" => push_flag(flags, "alpha"),
            "acTL" => push_flag(flags, "animated"),
            "IEND" => saw_iend = true,
            _ => {}
        }
        sink.push(ContainerItem {
            name: name.clone(),
            offset,
            size: length,
            crc_ok: Some(crc_ok),
        });
        offset = data_end + 4;
        if name == "IEND" {
            break;
        }
    }
    if !saw_iend {
        problems.push("PNG has no IEND chunk".into());
    }
    if offset < bytes.len() && saw_iend {
        push_flag(flags, "trailing-data");
    }
}

fn jpeg_segment_name(marker: u8) -> String {
    match marker {
        0xd8 => "SOI".into(),
        0xd9 => "EOI".into(),
        0xda => "SOS".into(),
        0xdb => "DQT".into(),
        0xc4 => "DHT".into(),
        0xc0 => "SOF0-baseline".into(),
        0xc1 => "SOF1".into(),
        0xc2 => "SOF2-progressive".into(),
        0xc3 => "SOF3-lossless".into(),
        0xdd => "DRI".into(),
        0xe0 => "APP0-JFIF".into(),
        0xe1 => "APP1".into(),
        0xfe => "COM".into(),
        0xe2..=0xef => format!("APP{}", marker - 0xe0),
        other => format!("FF{other:02X}"),
    }
}

fn inspect_jpeg(
    bytes: &[u8],
    sink: &mut ItemSink,
    flags: &mut Vec<&'static str>,
    problems: &mut ProblemSink,
) {
    let mut offset = 0usize;
    let mut saw_eoi = false;
    while offset + 1 < bytes.len() {
        if bytes[offset] != 0xff {
            problems.push(format!("JPEG expected marker at {offset}"));
            return;
        }
        // Skip padding 0xFF bytes.
        let mut marker_at = offset + 1;
        while marker_at < bytes.len() && bytes[marker_at] == 0xff {
            marker_at += 1;
        }
        if marker_at >= bytes.len() {
            break;
        }
        let marker = bytes[marker_at];
        let name = jpeg_segment_name(marker);
        match marker {
            0xd8 | 0xd9 | 0x01 | 0xd0..=0xd7 => {
                sink.push(ContainerItem {
                    name,
                    offset,
                    size: 2,
                    crc_ok: None,
                });
                offset = marker_at + 1;
                if marker == 0xd9 {
                    saw_eoi = true;
                    break;
                }
            }
            0xda => {
                // Start of scan: entropy data follows until
                // EOI; report the header segment and stop
                // walking (scan data is not segment-aligned).
                let size = if marker_at + 3 <= bytes.len() {
                    u16::from_be_bytes([bytes[marker_at + 1], bytes[marker_at + 2]]) as usize
                } else {
                    0
                };
                sink.push(ContainerItem {
                    name,
                    offset,
                    size,
                    crc_ok: None,
                });
                push_flag(flags, "scan-data");
                if bytes.windows(2).any(|w| w == [0xff, 0xd9]) {
                    saw_eoi = true;
                }
                break;
            }
            _ => {
                if marker_at + 3 > bytes.len() {
                    problems.push(format!("JPEG segment {name} at {offset} is truncated"));
                    return;
                }
                let size =
                    u16::from_be_bytes([bytes[marker_at + 1], bytes[marker_at + 2]]) as usize;
                if size < 2 || marker_at + 1 + size > bytes.len() {
                    problems.push(format!("JPEG segment {name} at {offset} overruns input"));
                    sink.push(ContainerItem {
                        name,
                        offset,
                        size,
                        crc_ok: None,
                    });
                    return;
                }
                if marker == 0xc2 {
                    push_flag(flags, "progressive");
                }
                if marker == 0xe1
                    && bytes
                        .get(marker_at + 3..marker_at + 9)
                        .map(|s| s == b"Exif\0\0")
                        .unwrap_or(false)
                {
                    push_flag(flags, "exif");
                }
                sink.push(ContainerItem {
                    name,
                    offset,
                    size,
                    crc_ok: None,
                });
                offset = marker_at + 1 + size;
            }
        }
    }
    if !saw_eoi {
        problems.push("JPEG has no EOI marker".into());
    }
}

fn inspect_gif(
    bytes: &[u8],
    sink: &mut ItemSink,
    flags: &mut Vec<&'static str>,
    problems: &mut ProblemSink,
) {
    // Header (6) + logical screen descriptor (7).
    if bytes.len() < 13 {
        problems.push("GIF header is truncated".into());
        return;
    }
    let packed = bytes[10];
    let gct_flag = packed & 0x80 != 0;
    let gct_size = if gct_flag {
        3usize << ((packed & 0x07) + 1)
    } else {
        0
    };
    sink.push(ContainerItem {
        name: format!("header-{}", String::from_utf8_lossy(&bytes[..6])),
        offset: 0,
        size: 13 + gct_size,
        crc_ok: None,
    });
    let mut offset = 13 + gct_size;
    let mut frames = 0usize;
    let mut saw_trailer = false;
    // Sub-block walker: sequence of size-prefixed blocks
    // ended by a zero size. Bounded by input length.
    let skip_sub_blocks = |mut at: usize| -> Option<usize> {
        loop {
            let size = *bytes.get(at)? as usize;
            at += 1;
            if size == 0 {
                return Some(at);
            }
            at = at.checked_add(size)?;
            if at > bytes.len() {
                return None;
            }
        }
    };
    while offset < bytes.len() {
        match bytes[offset] {
            0x3b => {
                sink.push(ContainerItem {
                    name: "trailer".into(),
                    offset,
                    size: 1,
                    crc_ok: None,
                });
                saw_trailer = true;
                break;
            }
            0x2c => {
                // Image descriptor: 9 bytes + optional LCT,
                // LZW minimum code size, sub-blocks.
                if offset + 10 > bytes.len() {
                    problems.push("GIF image descriptor is truncated".into());
                    return;
                }
                let ipacked = bytes[offset + 9];
                let lct_size = if ipacked & 0x80 != 0 {
                    3usize << ((ipacked & 0x07) + 1)
                } else {
                    0
                };
                if ipacked & 0x40 != 0 {
                    push_flag(flags, "interlaced");
                }
                let data_start = offset + 10 + lct_size + 1;
                match skip_sub_blocks(data_start) {
                    Some(end) => {
                        frames += 1;
                        sink.push(ContainerItem {
                            name: format!("image-{frames}"),
                            offset,
                            size: end - offset,
                            crc_ok: None,
                        });
                        offset = end;
                    }
                    None => {
                        problems.push("GIF image data is truncated".into());
                        return;
                    }
                }
            }
            0x21 => {
                // Extension: label byte + sub-blocks. The
                // graphic control extension is a fixed
                // 4-byte block, which the sub-block walker
                // also handles.
                let Some(&label) = bytes.get(offset + 1) else {
                    problems.push("GIF extension is truncated".into());
                    return;
                };
                let name = match label {
                    0xf9 => "graphic-control",
                    0xfe => "comment",
                    0x01 => "plain-text",
                    0xff => "application",
                    _ => "extension",
                };
                match skip_sub_blocks(offset + 2) {
                    Some(end) => {
                        if label == 0xff
                            && bytes
                                .get(offset + 3..offset + 14)
                                .map(|s| s == b"NETSCAPE2.0")
                                .unwrap_or(false)
                        {
                            push_flag(flags, "looping");
                        }
                        if label == 0xfe {
                            push_flag(flags, "has-comment");
                        }
                        sink.push(ContainerItem {
                            name: name.into(),
                            offset,
                            size: end - offset,
                            crc_ok: None,
                        });
                        offset = end;
                    }
                    None => {
                        problems.push("GIF extension data is truncated".into());
                        return;
                    }
                }
            }
            other => {
                problems.push(format!("GIF unknown block 0x{other:02x} at {offset}"));
                return;
            }
        }
    }
    if frames > 1 {
        push_flag(flags, "animated");
    }
    if frames == 0 {
        // Header + trailer with no image descriptor is
        // not a clean container.
        problems.push("GIF has no image".into());
    }
    if !saw_trailer {
        problems.push("GIF has no trailer".into());
    }
}

fn inspect_webp(
    bytes: &[u8],
    sink: &mut ItemSink,
    flags: &mut Vec<&'static str>,
    problems: &mut ProblemSink,
) {
    // RIFF header (12) then chunks: FourCC + LE size,
    // payload padded to even.
    let mut offset = 12usize;
    while offset + 8 <= bytes.len() {
        // FourCCs are raw bytes: keep only the ASCII
        // alphanumerics/space the format allows (as the
        // PNG walker does for chunk names), so an
        // ESC[31-shaped chunk name cannot ride into items
        // or problem strings.
        let name: String = bytes[offset..offset + 4]
            .iter()
            .map(|b| {
                if b.is_ascii_alphanumeric() || *b == b' ' {
                    *b as char
                } else {
                    '?'
                }
            })
            .collect();
        let Some(size) = le_u32_at(bytes, offset + 4) else {
            break;
        };
        let size = size as usize;
        let data_start = offset + 8;
        if data_start + size > bytes.len() {
            problems.push(format!("WebP chunk {name} at {offset} is truncated"));
            sink.push(ContainerItem {
                name,
                offset,
                size,
                crc_ok: None,
            });
            return;
        }
        match name.as_str() {
            "VP8 " => push_flag(flags, "lossy"),
            "VP8L" => push_flag(flags, "lossless"),
            "VP8X" => {
                if let Some(&feature) = bytes.get(data_start) {
                    if feature & 0x10 != 0 {
                        push_flag(flags, "alpha");
                    }
                    if feature & 0x02 != 0 {
                        push_flag(flags, "animated");
                    }
                    if feature & 0x08 != 0 {
                        push_flag(flags, "exif");
                    }
                    if feature & 0x04 != 0 {
                        push_flag(flags, "xmp");
                    }
                }
            }
            "ANIM" => push_flag(flags, "animated"),
            "ALPH" => push_flag(flags, "alpha"),
            "EXIF" => push_flag(flags, "exif"),
            "XMP " => push_flag(flags, "xmp"),
            _ => {}
        }
        sink.push(ContainerItem {
            name,
            offset,
            size,
            crc_ok: None,
        });
        offset = data_start + size + (size % 2);
    }
    if offset > bytes.len() {
        problems.push("WebP chunk walk overran input".into());
    }
}

fn inspect_bmp(
    bytes: &[u8],
    sink: &mut ItemSink,
    flags: &mut Vec<&'static str>,
    problems: &mut ProblemSink,
) {
    // BITMAPFILEHEADER (14) + DIB header.
    if bytes.len() < 18 {
        problems.push("BMP header is truncated".into());
        return;
    }
    let data_offset = le_u32_at(bytes, 10).unwrap_or(0) as usize;
    let dib_size = le_u32_at(bytes, 14).unwrap_or(0) as usize;
    sink.push(ContainerItem {
        name: "file-header".into(),
        offset: 0,
        size: 14,
        crc_ok: None,
    });
    sink.push(ContainerItem {
        name: format!("dib-header-{dib_size}"),
        offset: 14,
        size: dib_size,
        crc_ok: None,
    });
    if dib_size >= 40 {
        if let Some(height) = le_u32_at(bytes, 22).map(|v| v as i32) {
            if height < 0 {
                push_flag(flags, "top-down");
            }
        }
        if let Some(compression) = le_u32_at(bytes, 30) {
            if compression != 0 {
                push_flag(flags, "compressed");
            }
        }
        if let Some(planes) = le_u16_at(bytes, 26) {
            if planes != 1 {
                problems.push(format!("BMP plane count is {planes}, expected 1"));
            }
        }
    }
    // Declared file size must match the actual input; a
    // header claiming 1000 bytes over a 54-byte payload is
    // truncated, not clean. Zero means "unspecified" in
    // some writers and stays tolerated.
    if let Some(declared) = le_u32_at(bytes, 2) {
        if declared != 0 && declared as usize != bytes.len() {
            problems.push(format!(
                "BMP declared file size {declared} does not match input {}",
                bytes.len()
            ));
        }
    }
    if dib_size >= 40 {
        let width = le_u32_at(bytes, 18).map(|v| v as i32).unwrap_or(0);
        let height = le_u32_at(bytes, 22).map(|v| v as i32).unwrap_or(0);
        let bpp = le_u16_at(bytes, 28).unwrap_or(0) as u64;
        let compression = le_u32_at(bytes, 30).unwrap_or(0);
        if width <= 0 || height == 0 {
            problems.push("BMP has zero or negative dimensions".into());
        } else if compression == 0 && bpp > 0 {
            // Uncompressed pixel data: rows padded to a
            // 4-byte stride. Less data than that is a
            // truncated image, however clean the header.
            let stride = ((width as u64 * bpp + 31) / 32) * 4;
            let needed = stride.saturating_mul(height.unsigned_abs() as u64);
            let available = bytes.len().saturating_sub(data_offset) as u64;
            if available < needed {
                problems.push("BMP pixel data is truncated".into());
            }
        }
    }
    if data_offset > bytes.len() {
        problems.push("BMP pixel data offset is beyond input".into());
    } else if data_offset > 0 {
        sink.push(ContainerItem {
            name: "pixel-data".into(),
            offset: data_offset,
            size: bytes.len() - data_offset,
            crc_ok: None,
        });
    }
}

/// Inspect an image payload's container structure.
/// Returns `None` when `rich::sniff_image` does not
/// recognise the payload at all. ICO payloads report the
/// sniffed facts with no item walk (the directory is
/// already summarised by `sniff_image`'s frame count).
pub fn inspect_image_container(bytes: &[u8]) -> Option<ImageContainer> {
    let info = sniff_image(bytes)?;
    let mut sink = ItemSink::new();
    let mut flags: Vec<&'static str> = Vec::new();
    let mut problems = ProblemSink::new();
    match info.format {
        ImageFormat::Png => inspect_png(bytes, &mut sink, &mut flags, &mut problems),
        ImageFormat::Jpeg => inspect_jpeg(bytes, &mut sink, &mut flags, &mut problems),
        ImageFormat::Gif => inspect_gif(bytes, &mut sink, &mut flags, &mut problems),
        ImageFormat::WebP => inspect_webp(bytes, &mut sink, &mut flags, &mut problems),
        ImageFormat::Bmp => inspect_bmp(bytes, &mut sink, &mut flags, &mut problems),
        ImageFormat::Ico => push_flag(&mut flags, "icon-directory"),
    }
    flags.sort_unstable();
    flags.dedup();
    Some(ImageContainer {
        info,
        items: sink.items,
        items_truncated: sink.truncated,
        flags,
        problems: problems.finish(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{classify, Source};

    #[test]
    fn cf_html_roundtrip() {
        let payload =
            build_cf_html("<p>hello <b>world</b></p>", Some("https://example.com/x")).unwrap();
        let parsed = parse_cf_html(&payload).unwrap();
        assert!(parsed.is_well_formed(), "{:?}", parsed.diagnostics);
        assert_eq!(
            parsed.fragment.as_deref(),
            Some("<p>hello <b>world</b></p>")
        );
        assert_eq!(parsed.source_url.as_deref(), Some("https://example.com/x"));
        assert_eq!(parsed.version.as_deref(), Some("0.9"));
    }

    #[test]
    fn cf_html_offsets_are_byte_offsets() {
        // Multi-byte fragment: offsets must count bytes.
        let payload = build_cf_html("<p>héllo 🦀</p>", None).unwrap();
        let parsed = parse_cf_html(&payload).unwrap();
        assert_eq!(parsed.fragment.as_deref(), Some("<p>héllo 🦀</p>"));
        assert_eq!(
            parsed.end_fragment.unwrap() - parsed.start_fragment.unwrap(),
            "<p>héllo 🦀</p>".len()
        );
    }

    #[test]
    fn cf_html_strips_source_userinfo() {
        let payload = build_cf_html("<p>x</p>", Some("https://user:hunter2@example.com/")).unwrap();
        assert!(!payload.contains("hunter2"));
        let parsed = parse_cf_html(&payload).unwrap();
        assert_eq!(parsed.source_url.as_deref(), Some("https://example.com/"));
    }

    #[test]
    fn cf_html_sensitive_fragment_withheld() {
        // A foreign producer packaged a secret fragment with
        // correct offsets; parsing must withhold it.
        let secret = "ghp_1234567890abcdefghijklmnopqrstuv";
        let header = "Version:0.9\r\nStartHTML:0000000000\r\nEndHTML:0000000000\r\n\
                      StartFragment:0000000000\r\nEndFragment:0000000000\r\n";
        let prefix = "<html><body><!--StartFragment-->";
        let suffix = "<!--EndFragment--></body></html>";
        let start_html = header.len();
        let start_fragment = start_html + prefix.len();
        let end_fragment = start_fragment + secret.len();
        let end_html = end_fragment + suffix.len();
        let payload = format!(
            "Version:0.9\r\nStartHTML:{start_html:010}\r\nEndHTML:{end_html:010}\r\n\
             StartFragment:{start_fragment:010}\r\nEndFragment:{end_fragment:010}\r\n\
             {prefix}{secret}{suffix}"
        );
        let parsed = parse_cf_html(&payload).unwrap();
        assert!(parsed.fragment_withheld);
        assert!(parsed.fragment.is_none());
        assert!(!format!("{parsed:?}").contains("ghp_"));
        assert!(build_cf_html(secret, None).is_err());
    }

    #[test]
    fn cf_html_malformed_reports_diagnostics() {
        let parsed = parse_cf_html("Version:0.9\r\nStartHTML:9999\r\n<html></html>").unwrap();
        assert!(!parsed.is_well_formed());
        assert!(parse_cf_html("").is_err());
        assert!(parse_cf_html(&"x".repeat(MAX_INTERCHANGE_BYTES + 1)).is_err());
    }

    #[test]
    fn cf_html_marker_fallback() {
        let payload = "Version:0.9\r\nStartHTML:0000000100\r\nEndHTML:0000000200\r\n\
                       StartFragment:0000009999\r\nEndFragment:0000009999\r\n\
                       <html><body><!--StartFragment--><p>marked</p><!--EndFragment--></body></html>";
        let parsed = parse_cf_html(payload).unwrap();
        assert_eq!(parsed.fragment.as_deref(), Some("<p>marked</p>"));
    }

    #[test]
    fn uri_list_parses_comments_and_files() {
        let payload = "# comment\r\nfile:///home/user/My%20Docs/a.txt\r\n\r\nhttps://example.com/x\r\nmailto:a@example.com\r\n";
        let list = parse_uri_list(payload).unwrap();
        assert_eq!(list.comments, 1);
        assert_eq!(list.uris.len(), 3);
        assert_eq!(list.local_files(), vec!["/home/user/My Docs/a.txt"]);
        assert_eq!(list.uris[1].kind, UriKind::WebUrl);
        assert_eq!(list.uris[2].kind, UriKind::Mailto);
    }

    #[test]
    fn uri_list_strips_userinfo_and_withholds_signed() {
        let payload = "https://user:hunter2@example.com/page\nhttps://example.com/?token=ghp_1234567890abcdefghijklmnopqrstuv\n";
        let list = parse_uri_list(payload).unwrap();
        assert!(list.uris[0].had_userinfo);
        assert_eq!(
            list.uris[0].display.as_deref(),
            Some("https://example.com/page")
        );
        assert!(list.uris[1].withheld);
        assert!(!format!("{list:?}").contains("hunter2"));
        assert!(!format!("{list:?}").contains("ghp_"));
    }

    #[test]
    fn uri_list_build_roundtrip() {
        let payload = build_uri_list(&["/home/user/a b.txt", "https://example.com/x"]).unwrap();
        let list = parse_uri_list(&payload).unwrap();
        assert_eq!(list.local_files(), vec!["/home/user/a b.txt"]);
        assert_eq!(
            list.uris[1].display.as_deref(),
            Some("https://example.com/x")
        );
        assert!(build_uri_list(&["/tmp/a\nb"]).is_err());
    }

    #[test]
    fn gnome_copied_files_parses_action() {
        let parsed =
            parse_gnome_copied_files("cut\nfile:///tmp/a.txt\nfile:///tmp/b.txt\n").unwrap();
        assert_eq!(parsed.action, FileDropAction::Cut);
        assert_eq!(parsed.uris.local_files().len(), 2);
        assert!(parse_gnome_copied_files("move\nfile:///tmp/a").is_err());
    }

    #[test]
    fn uri_list_for_entry_refuses_sensitive() {
        let secret = "ghp_1234567890abcdefghijklmnopqrstuv";
        let entry = Entry {
            id: 1,
            text: secret.into(),
            kind: classify(secret),
            pinned: false,
            created_unix: 0,
            source: Source::Captured,
            sensitive: false, // cleared flag; re-detection must win
            copy_count: 1,
        };
        assert!(uri_list_for_entry(&entry).is_err());
    }

    fn png_chunk(name: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(data);
        let mut crc_input = name.to_vec();
        crc_input.extend_from_slice(data);
        out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
        out
    }

    fn minimal_png(extra: Vec<u8>) -> Vec<u8> {
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&2u32.to_be_bytes()); // width
        ihdr.extend_from_slice(&3u32.to_be_bytes()); // height
        ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // depth, colour, comp, filter, interlace
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend(png_chunk(b"IHDR", &ihdr));
        png.extend(extra);
        png.extend(png_chunk(b"IEND", &[]));
        png
    }

    #[test]
    fn png_container_inventory_and_crc() {
        let png = minimal_png(png_chunk(b"tEXt", b"Comment\0hello"));
        let container = inspect_image_container(&png).unwrap();
        assert_eq!(container.info.format, ImageFormat::Png);
        assert!(container.problems.is_empty(), "{:?}", container.problems);
        assert!(container.flags.contains(&"has-text-chunk"));
        assert!(container.items.iter().all(|i| i.crc_ok == Some(true)));
        // Text chunk value never carried.
        assert!(!format!("{container:?}").contains("hello"));

        let mut corrupt = minimal_png(Vec::new());
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xff; // break IEND CRC
        let container = inspect_image_container(&corrupt).unwrap();
        assert!(container.problems.iter().any(|p| p.contains("bad CRC")));
    }

    #[test]
    fn jpeg_container_segments_and_progressive() {
        // SOI, APP0, SOF2 (progressive), SOS + scan + EOI.
        let mut jpg = vec![0xff, 0xd8];
        jpg.extend([0xff, 0xe0, 0x00, 0x04, 0x4a, 0x46]); // APP0 len 4
                                                          // SOF2: len 11, precision 8, height 16, width 32, 1 component
        jpg.extend([0xff, 0xc2, 0x00, 0x0b, 8, 0, 16, 0, 32, 1, 1, 0x11, 0]);
        jpg.extend([0xff, 0xda, 0x00, 0x08, 1, 1, 0, 0, 63, 0]); // SOS
        jpg.extend([0x12, 0x34, 0xff, 0xd9]);
        let container = inspect_image_container(&jpg).unwrap();
        assert_eq!(container.info.format, ImageFormat::Jpeg);
        assert!(container.flags.contains(&"progressive"));
        assert!(container.items.iter().any(|i| i.name == "SOF2-progressive"));
        assert!(container.problems.is_empty(), "{:?}", container.problems);
    }

    #[test]
    fn gif_container_looping_and_frames() {
        // GIF89a, 1x1, no GCT; NETSCAPE2.0 app ext; one
        // image; trailer.
        let mut gif = b"GIF89a".to_vec();
        gif.extend([1, 0, 1, 0, 0, 0, 0]); // LSD, no GCT
        gif.push(0x21);
        gif.push(0xff);
        gif.push(11);
        gif.extend(b"NETSCAPE2.0");
        gif.extend([3, 1, 0, 0, 0]); // sub-block + terminator
        gif.push(0x2c);
        gif.extend([0, 0, 0, 0, 1, 0, 1, 0, 0]); // descriptor
        gif.push(2); // LZW min code size
        gif.extend([2, 0x44, 0x01, 0]); // data sub-block
        gif.push(0x3b);
        let container = inspect_image_container(&gif).unwrap();
        assert_eq!(container.info.format, ImageFormat::Gif);
        assert!(container.flags.contains(&"looping"));
        assert!(container.problems.is_empty(), "{:?}", container.problems);
    }

    #[test]
    fn bmp_container_top_down() {
        let mut bmp = vec![0u8; 54];
        bmp[0] = b'B';
        bmp[1] = b'M';
        bmp[10..14].copy_from_slice(&54u32.to_le_bytes()); // data offset
        bmp[14..18].copy_from_slice(&40u32.to_le_bytes()); // DIB size
        bmp[18..22].copy_from_slice(&4i32.to_le_bytes()); // width
        bmp[22..26].copy_from_slice(&(-2i32).to_le_bytes()); // height top-down
        bmp[26..28].copy_from_slice(&1u16.to_le_bytes()); // planes
        bmp[28..30].copy_from_slice(&24u16.to_le_bytes()); // bpp
        bmp.extend_from_slice(&[0u8; 24]); // 4x2 24bpp pixels
        let size = bmp.len() as u32;
        bmp[2..6].copy_from_slice(&size.to_le_bytes());
        let container = inspect_image_container(&bmp).unwrap();
        assert_eq!(container.info.format, ImageFormat::Bmp);
        assert!(container.flags.contains(&"top-down"));
        assert!(container.problems.is_empty(), "{:?}", container.problems);
    }
}
