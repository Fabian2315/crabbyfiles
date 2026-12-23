//! Rich clipboard payloads: HTML sanitisation, RTF
//! plain-text conversion, and image-header metadata.
//!
//! Clipboard managers receive rich formats from arbitrary
//! applications, so every parser here treats its input as
//! hostile: bounded input/output, bounded nesting, no panics
//! on truncated or multibyte input, and no allocation sized
//! by a header field. `sanitize_html` is an allowlist
//! sanitizer (unlike the `StripHtml` transform, which only
//! extracts text and is documented as not a sanitizer): only
//! known-safe tags and attributes survive, URL attributes are
//! scheme-checked after entity decoding and control/space
//! stripping, and script/style-like bodies are dropped whole.
//!
//! Honest limits: the HTML sanitizer is a conservative
//! tokenizer, not a full HTML5 tree builder — it does not
//! implement adoption-agency/foster-parenting fixups, and
//! mis-nested allowed tags are closed in stack order. RTF
//! conversion extracts text only (formatting, pictures and
//! embedded objects are skipped). Image sniffing reads
//! headers only; it does not decode pixels, so a valid header
//! with a corrupt body still reports its declared dimensions.

/// Input cap for rich-format conversion (entries cap at
/// 256 KiB; this bounds direct library callers, matching the
/// transform input cap).
pub const MAX_RICH_INPUT_BYTES: usize = 1024 * 1024;
/// Output cap for sanitised HTML / RTF text / emitted RTF.
pub const MAX_RICH_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
/// Deepest allowed-tag nesting kept by the sanitizer; deeper
/// tags are unwrapped (their text is kept, the tag is not).
pub const MAX_HTML_DEPTH: usize = 64;
/// Deepest RTF group nesting parsed; deeper groups are
/// skipped whole so a hostile `{{{{...` cannot grow the stack.
pub const MAX_RTF_DEPTH: usize = 128;
/// Largest image dimension accepted from a header. Headers
/// claiming more are treated as corrupt, not allocated for.
pub const MAX_IMAGE_DIMENSION: u32 = 100_000;

fn check_input(input: &str) -> Result<(), String> {
    if input.len() > MAX_RICH_INPUT_BYTES {
        return Err(format!(
            "input exceeds {} KiB rich-format cap",
            MAX_RICH_INPUT_BYTES / 1024
        ));
    }
    Ok(())
}

fn check_output(out: &str) -> Result<(), String> {
    if out.len() > MAX_RICH_OUTPUT_BYTES {
        return Err(format!(
            "output exceeds {} MiB rich-format cap",
            MAX_RICH_OUTPUT_BYTES / (1024 * 1024)
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------
// HTML sanitisation
// ---------------------------------------------------------------------

/// Tags that survive sanitisation. Deliberately small: text
/// structure only, no forms, no embedded content, no styling.
#[rustfmt::skip]
const ALLOWED_TAGS: &[&str] = &[
    "a", "abbr", "b", "blockquote", "br", "cite", "code", "dd", "del", "div", "dl", "dt", "em",
    "h1", "h2", "h3", "h4", "h5", "h6", "hr", "i", "ins", "kbd", "li", "mark", "ol", "p", "pre",
    "q", "s", "samp", "small", "span", "strong", "sub", "sup", "table", "tbody", "td", "tfoot",
    "th", "thead", "tr", "u", "ul", "var",
];

/// Tags whose *contents* are dropped with the tag: script and
/// style bodies, embedded documents, form controls, and
/// metadata. Unwrapping these would leak code/CSS into text.
#[rustfmt::skip]
const DROP_CONTENT_TAGS: &[&str] = &[
    "script", "style", "iframe", "object", "embed", "form", "button", "select", "textarea",
    "title", "head", "noscript", "template", "svg", "math", "canvas", "video", "audio", "frame",
    "frameset", "applet", "xmp", "noembed", "noframes", "listing",
];

/// Void allowed tags (never pushed on the open-tag stack).
const VOID_TAGS: &[&str] = &["br", "hr"];

fn escape_html_text(text: &str, out: &mut String) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            // Control characters (ESC, NUL, ...) and bidi/format
            // controls never ride sanitised output into a label,
            // a log, or another app's paste target.
            c if c.is_control() && !matches!(c, '\n' | '\t') => out.push(' '),
            '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{61c}'
            | '\u{feff}' => out.push(' '),
            c => out.push(c),
        }
    }
}

fn escape_html_attr(text: &str, out: &mut String) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            // Bidi/format controls in attributes spoof
            // hosts just as they do in text.
            c if c.is_control()
                || matches!(
                    c,
                    '\u{200e}'
                        | '\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{61c}'
                        | '\u{feff}'
                        | '\u{200b}'..='\u{200d}'
                ) =>
            {
                out.push(' ')
            }
            c => out.push(c),
        }
    }
}

/// Decode entities: numeric (decimal/hex, semicolon
/// optional as browsers accept), the named forms that can
/// hide a URL scheme or a quote, and the common named
/// entities (`&copy;`, `&nbsp;`, Latin-1, punctuation —
/// the `codec` table), so text is normalised to the
/// characters it denotes instead of double-escaping to
/// `&amp;copy;`. Unknown entities are left as-is; the
/// output escaper then renders the `&` inert. Single
/// pass, so `&amp;#106;` decodes once to `&#106;` and is
/// *not* re-decoded into `j`. A semicolon is required
/// for named entities, so `?a=1&copy=2` in a URL is a
/// query parameter, not a copyright sign.
fn decode_url_entities(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = String::with_capacity(value.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'&' {
            // Copy one whole char (multibyte-safe).
            let ch_len = value[i..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&value[i..i + ch_len]);
            i += ch_len;
            continue;
        }
        let rest = &value[i + 1..];
        let decoded: Option<(char, usize)> = if let Some(num) = rest.strip_prefix('#') {
            let (digits, radix, prefix_len) =
                if let Some(hex) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
                    (hex, 16, 2)
                } else {
                    (num, 10, 1)
                };
            let digit_len = digits
                .bytes()
                .take_while(|b| (*b as char).is_digit(radix))
                .count();
            if digit_len == 0 || digit_len > 8 {
                None
            } else {
                let semi = usize::from(digits.as_bytes().get(digit_len) == Some(&b';'));
                u32::from_str_radix(&digits[..digit_len], radix)
                    .ok()
                    .and_then(char::from_u32)
                    .map(|c| (c, 1 + prefix_len + digit_len + semi))
            }
        } else {
            let name_len = rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric())
                .count();
            if name_len == 0 || rest.as_bytes().get(name_len) != Some(&b';') {
                None
            } else {
                let name = &rest[..name_len];
                let decoded = match name {
                    "colon" => Some(':'),
                    "Tab" => Some('\t'),
                    "NewLine" => Some('\n'),
                    "sol" => Some('/'),
                    "bsol" => Some('\\'),
                    _ => crate::codec::NAMED_ENTITIES
                        .iter()
                        .find(|(entity, _)| *entity == name)
                        .map(|(_, ch)| *ch),
                };
                decoded.map(|c| (c, name_len + 2))
            }
        };
        match decoded {
            Some((c, consumed)) => {
                out.push(c);
                i += consumed;
            }
            None => {
                out.push('&');
                i += 1;
            }
        }
    }
    out
}

/// True when `url` (already entity-decoded) is safe to keep in
/// an `href`: http/https/mailto/tel, a fragment, or a relative
/// reference. Everything else — `javascript:`, `data:`,
/// `vbscript:`, `file:`, scheme-relative `//host` is allowed
/// only as https-upgradeable... no: protocol-relative URLs
/// inherit the embedding page's scheme and are a classic
/// open-redirect vector, so they are refused too. Leading
/// whitespace/control characters and embedded tabs/newlines
/// (which browsers strip before scheme parsing) are removed
/// before the check, so `java\tscript:` cannot slip through.
fn url_is_safe(url: &str) -> bool {
    let compact: String = url
        .chars()
        .filter(|c| !c.is_control() && *c != ' ')
        .collect();
    // Protocol-relative in any slash/backslash spelling:
    // browsers treat `/\host`, `\/host` and `\\host`
    // exactly like `//host`.
    let mut lead = compact.chars();
    let protocol_relative = matches!(
        (lead.next(), lead.next()),
        (Some('/' | '\\'), Some('/' | '\\'))
    );
    if compact.is_empty() || protocol_relative {
        return false;
    }
    // A scheme is present when a ':' precedes any '/', '?', '#'.
    let scheme_end = compact.find(':');
    let first_delim = compact.find(['/', '?', '#']);
    match (scheme_end, first_delim) {
        (Some(colon), delim) if delim.is_none_or(|d| colon < d) => {
            let scheme = &compact[..colon];
            !scheme.is_empty()
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
                && matches!(
                    scheme.to_ascii_lowercase().as_str(),
                    "http" | "https" | "mailto" | "tel"
                )
        }
        // No scheme: relative reference or fragment.
        _ => true,
    }
}

/// Parse the attribute list of a tag body (the part after the
/// tag name, without the angle brackets). Returns lowercased
/// (name, entity-decoded value) pairs; valueless attributes
/// get an empty value. Quoted, single-quoted and unquoted
/// values are handled; a `/` before `>` (self-closing marker)
/// is not an attribute.
fn parse_attributes(body: &str) -> Vec<(String, String)> {
    let bytes = body.as_bytes();
    let mut attrs = Vec::new();
    let mut i = 0;
    while i < bytes.len() && attrs.len() < 64 {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'=' | b'/' | b'>')
        {
            i += 1;
        }
        if i == name_start {
            i += 1;
            continue;
        }
        let name = body[name_start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && matches!(bytes[i], b'"' | b'\'') {
                let quote = bytes[i];
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                value = body[start..i].to_string();
                i = (i + 1).min(bytes.len());
            } else {
                let start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                value = body[start..i].to_string();
            }
        }
        attrs.push((name, decode_url_entities(&value)));
    }
    attrs
}

/// Sanitise an HTML clipboard payload to a safe subset:
/// allowlisted structural tags, `href` on links (scheme
/// checked), `title`/`lang`/`dir` text attributes, and
/// `colspan`/`rowspan`/`start`/`value` small integers. Event
/// handlers, `style`, `class`, `id` and every other attribute
/// are dropped. Comments, doctypes, CDATA and processing
/// instructions are removed; script/style-like bodies are
/// dropped whole; text is re-escaped; unclosed allowed tags
/// are closed at the end and stray closers are dropped.
pub fn sanitize_html(input: &str) -> Result<String, String> {
    check_input(input)?;
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len().min(64 * 1024));
    let mut open: Vec<&'static str> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            let next = input[i..].find('<').map(|n| i + n).unwrap_or(bytes.len());
            // Decode entities in text, then re-escape: this
            // normalises `&copy;` to the character and keeps
            // `&lt;script&gt;` as inert text, never a tag.
            let decoded = decode_url_entities(&input[i..next]);
            escape_html_text(&decoded, &mut out);
            i = next;
            continue;
        }
        // Comments, CDATA, doctype, processing instructions.
        let rest = &input[i..];
        if rest.starts_with("<!--") {
            i = match rest[4..].find("-->") {
                Some(end) => i + 4 + end + 3,
                None => bytes.len(),
            };
            continue;
        }
        if rest.starts_with("<![CDATA[") {
            // CDATA content is text in foreign content; emit it
            // escaped rather than dropping user content.
            match rest[9..].find("]]>") {
                Some(end) => {
                    escape_html_text(&rest[9..9 + end], &mut out);
                    i += 9 + end + 3;
                }
                None => {
                    escape_html_text(&rest[9..], &mut out);
                    i = bytes.len();
                }
            }
            continue;
        }
        if rest.starts_with("<!") || rest.starts_with("<?") {
            i = match rest.find('>') {
                Some(end) => i + end + 1,
                None => bytes.len(),
            };
            continue;
        }
        // '<' only opens markup before a letter, '/', '!' or
        // '?'; "1 < 2" and "<3" are text.
        match bytes.get(i + 1) {
            Some(b) if b.is_ascii_alphabetic() || matches!(b, b'/' | b'!' | b'?') => {}
            _ => {
                escape_html_text("<", &mut out);
                i += 1;
                continue;
            }
        }
        // A tag: scan to '>' respecting quoted attributes.
        let tag_start = i;
        let mut j = i + 1;
        let mut quote: Option<u8> = None;
        while j < bytes.len() {
            match (quote, bytes[j]) {
                (Some(q), b) if b == q => quote = None,
                (Some(_), _) => {}
                (None, b'"' | b'\'') => quote = Some(bytes[j]),
                (None, b'>') => break,
                _ => {}
            }
            j += 1;
        }
        if j >= bytes.len() {
            // Unterminated '<' is literal text.
            escape_html_text(&input[i..], &mut out);
            break;
        }
        let body = &input[i + 1..j];
        i = j + 1;
        let body = body.trim_start();
        let (closing, body) = match body.strip_prefix('/') {
            Some(rest) => (true, rest.trim_start()),
            None => (false, body),
        };
        let name_len = body
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-')
            .count();
        if name_len == 0 {
            // `</ >` and friends are text, not tags: emit the
            // '<' and reprocess the rest normally.
            escape_html_text("<", &mut out);
            i = tag_start + 1;
            continue;
        }
        let name = body[..name_len].to_ascii_lowercase();
        let attr_body = &body[name_len..];
        let self_closing = attr_body.trim_end().ends_with('/');

        if DROP_CONTENT_TAGS.contains(&name.as_str()) {
            if !closing {
                // A self-closing marker does not close a
                // non-void HTML element: `<script/>alert`
                // is script body to a browser, so drop to
                // the matching close tag regardless. The
                // close name must be followed by a tag
                // delimiter (`</scriptx>` closes nothing).
                match find_close_tag(&input[i..], &name) {
                    Some(end) => {
                        i += end;
                        i = match input[i..].find('>') {
                            Some(gt) => i + gt + 1,
                            None => bytes.len(),
                        };
                    }
                    None => i = bytes.len(),
                }
            }
            continue;
        }
        let Some(&tag) = ALLOWED_TAGS.iter().find(|t| **t == name) else {
            // Unknown/disallowed tag: unwrap, keep its text.
            continue;
        };
        if closing {
            // Close this tag and anything opened inside it;
            // a closer for a tag that is not open is dropped.
            if let Some(pos) = open.iter().rposition(|t| *t == tag) {
                while open.len() > pos {
                    let t = open.pop().unwrap_or(tag);
                    out.push_str("</");
                    out.push_str(t);
                    out.push('>');
                }
            }
            continue;
        }
        if VOID_TAGS.contains(&tag) {
            out.push('<');
            out.push_str(tag);
            out.push('>');
            continue;
        }
        if open.len() >= MAX_HTML_DEPTH {
            // Too deep: unwrap rather than grow without bound.
            continue;
        }
        out.push('<');
        out.push_str(tag);
        // Duplicate attributes: first wins, as in browsers;
        // emitting both is invalid HTML and lets a second
        // href/title ride along for other parsers.
        let mut seen_attrs: Vec<String> = Vec::new();
        for (attr, value) in parse_attributes(attr_body) {
            if seen_attrs.contains(&attr) {
                continue;
            }
            seen_attrs.push(attr.clone());
            // Browsers strip tab/CR/LF from URLs before
            // scheme parsing; emit the stripped form so the
            // checked URL is the used URL.
            let value = if attr == "href" {
                value.replace(['\t', '\r', '\n'], "")
            } else {
                value
            };
            let keep = match (tag, attr.as_str()) {
                ("a", "href") => url_is_safe(&value),
                (_, "title" | "lang") => value.len() <= 512,
                (_, "dir") => matches!(value.to_ascii_lowercase().as_str(), "ltr" | "rtl" | "auto"),
                ("td" | "th", "colspan" | "rowspan") => {
                    value.parse::<u32>().is_ok_and(|n| (1..=100).contains(&n))
                }
                ("ol", "start") | ("li", "value") => value
                    .parse::<i32>()
                    .is_ok_and(|n| (-10_000..=10_000).contains(&n)),
                _ => false,
            };
            if keep {
                out.push(' ');
                out.push_str(&attr);
                out.push_str("=\"");
                escape_html_attr(value.trim(), &mut out);
                out.push('"');
            }
        }
        out.push('>');
        if self_closing {
            out.push_str("</");
            out.push_str(tag);
            out.push('>');
        } else {
            open.push(tag);
        }
        if out.len() > MAX_RICH_OUTPUT_BYTES {
            return Err("sanitised HTML exceeds output cap".into());
        }
    }
    while let Some(tag) = open.pop() {
        out.push_str("</");
        out.push_str(tag);
        out.push('>');
    }
    check_output(&out)?;
    Ok(out)
}

fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    haystack
        .as_bytes()
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

/// Find `</name` where the name is followed by a tag
/// delimiter (whitespace, `/`, `>` or end of input).
fn find_close_tag(haystack: &str, name: &str) -> Option<usize> {
    let close = format!("</{name}");
    let mut offset = 0;
    loop {
        let at = offset + find_ascii_ci(&haystack[offset..], &close)?;
        match haystack.as_bytes().get(at + close.len()) {
            None => return Some(at),
            Some(b) if b.is_ascii_whitespace() || matches!(b, b'/' | b'>') => return Some(at),
            Some(_) => offset = at + close.len(),
        }
    }
}

/// Links (`href` targets) in an HTML payload, in document
/// order, deduplicated, scheme-checked exactly as the
/// sanitizer checks them — a `javascript:` href is not a link
/// worth surfacing. Bounded count.
pub fn extract_html_links(input: &str) -> Result<Vec<String>, String> {
    check_input(input)?;
    let sanitised = sanitize_html(input)?;
    let mut links: Vec<String> = Vec::new();
    // Tag-scoped scan: `href="…"` in text content is a
    // mention, not a link, and the scheme check applies
    // here too, not only in the sanitizer.
    let bytes = sanitised.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() && links.len() < 256 {
        if bytes[i] == b'<'
            && bytes[i + 1].eq_ignore_ascii_case(&b'a')
            && (bytes[i + 2].is_ascii_whitespace() || bytes[i + 2] == b'>')
        {
            let tag_end = sanitised[i..]
                .find('>')
                .map(|at| i + at)
                .unwrap_or(sanitised.len());
            let tag = &sanitised[i..tag_end];
            if let Some(at) = find_ascii_ci(tag, "href=\"") {
                let value = &tag[at + 6..];
                if let Some(end) = value.find('"') {
                    let link = decode_url_entities(&value[..end]);
                    if url_is_safe(&link) && !links.contains(&link) {
                        links.push(link);
                    }
                }
            }
            i = tag_end + 1;
        } else {
            i += 1;
        }
    }
    Ok(links)
}

// ---------------------------------------------------------------------
// RTF conversion
// ---------------------------------------------------------------------

/// True when the payload starts (after an optional BOM and
/// whitespace) with the RTF signature `{\rtf`.
pub fn looks_like_rtf(input: &str) -> bool {
    let t = input
        .trim_start_matches('\u{feff}')
        .trim_start_matches([' ', '\t', '\r', '\n']);
    t.starts_with("{\\rtf")
}

/// RTF destinations whose contents are not document text.
#[rustfmt::skip]
const RTF_SKIP_DESTINATIONS: &[&str] = &[
    "fonttbl", "colortbl", "stylesheet", "info", "pict", "object", "objdata", "header", "footer",
    "headerl", "headerr", "headerf", "footerl", "footerr", "footerf", "footnote", "annotation",
    "field", "fldinst", "datafield", "generator", "themedata", "colorschememapping",
    "latentstyles", "listtable", "listoverridetable", "rsidtbl", "mmathPr", "wgrffmtfilter",
    "datastore", "xmlnstbl", "filetbl", "revtbl", "bkmkstart", "bkmkend", "nonshppict", "shpinst",
    "shprslt", "do", "background", "keycode", "password", "protusertbl", "shppict", "pgptbl",
    "comment", "atnauthor", "atndate", "atnicn", "atnparent", "atnref", "atntime", "chatn",
];

/// Windows-1252 mapping for the 0x80..=0x9F range (RTF `\'hh`
/// bytes are in the document code page; 1252 is the common
/// default and a superset of Latin-1 elsewhere).
fn cp1252_char(byte: u8) -> char {
    match byte {
        0x80 => '\u{20ac}',
        0x82 => '\u{201a}',
        0x83 => '\u{0192}',
        0x84 => '\u{201e}',
        0x85 => '\u{2026}',
        0x86 => '\u{2020}',
        0x87 => '\u{2021}',
        0x88 => '\u{02c6}',
        0x89 => '\u{2030}',
        0x8a => '\u{0160}',
        0x8b => '\u{2039}',
        0x8c => '\u{0152}',
        0x8e => '\u{017d}',
        0x91 => '\u{2018}',
        0x92 => '\u{2019}',
        0x93 => '\u{201c}',
        0x94 => '\u{201d}',
        0x95 => '\u{2022}',
        0x96 => '\u{2013}',
        0x97 => '\u{2014}',
        0x98 => '\u{02dc}',
        0x99 => '\u{2122}',
        0x9a => '\u{0161}',
        0x9b => '\u{203a}',
        0x9c => '\u{0153}',
        0x9e => '\u{017e}',
        0x9f => '\u{0178}',
        // Undefined slots and the rest map as Latin-1.
        b => b as char,
    }
}

/// Extract plain text from an RTF payload. Handles groups,
/// ignorable (`\*`) and known non-text destinations, `\'hh`
/// hex bytes (Windows-1252), `\uN` Unicode with `\ucN`
/// fallback skipping, `\par`/`\line`/`\tab`/`\cell`/`\row`,
/// escaped braces/backslash, and symbol controls (`\~`, `\-`,
/// `\_`, `\bullet`, `\emdash`, ...). Raw CR/LF in the source
/// are insignificant in RTF and are ignored. Nesting and
/// output are bounded; malformed input yields the text
/// recovered so far rather than an error, except for the
/// size caps and a missing RTF signature.
pub fn rtf_to_plain_text(input: &str) -> Result<String, String> {
    check_input(input)?;
    if !looks_like_rtf(input) {
        return Err("not an RTF payload (missing {\\rtf signature)".into());
    }
    let bytes = input.as_bytes();
    let mut out = String::new();
    // Per-group state: whether this group is skipped, and the
    // \uc fallback width in force. The root group is index 0.
    let mut skip_stack: Vec<bool> = Vec::new();
    let mut uc_stack: Vec<usize> = vec![1];
    // Set when the next control word decides a group's fate
    // (first token in a group may be \* or a destination).
    let mut group_fresh = false;
    let mut i = 0;
    // Count of skipped groups on the stack: rescanning
    // the stack per character is O(depth x input) on
    // deeply nested hostile RTF.
    let mut skip_depth = 0usize;
    while i < bytes.len() {
        // Hostile shapes (a backslash before a multibyte
        // character, an over-long \bin skip) can land the
        // cursor inside a character; never slice there.
        if !input.is_char_boundary(i) {
            i += 1;
            continue;
        }
        match bytes[i] {
            b'{' => {
                if skip_stack.len() >= MAX_RTF_DEPTH {
                    // Skip the whole over-deep group by brace
                    // counting (escapes honoured) instead of
                    // growing the stack.
                    let mut depth = 0usize;
                    while i < bytes.len() {
                        match bytes[i] {
                            b'\\' => i = (i + 2).min(bytes.len()),
                            b'{' => {
                                depth += 1;
                                i += 1;
                            }
                            b'}' => {
                                depth -= 1;
                                i += 1;
                                if depth == 0 {
                                    break;
                                }
                            }
                            _ => i += 1,
                        }
                    }
                    group_fresh = false;
                    continue;
                }
                skip_stack.push(false);
                uc_stack.push(*uc_stack.last().unwrap_or(&1));
                group_fresh = true;
                i += 1;
            }
            b'}' => {
                if skip_stack.pop() == Some(true) {
                    skip_depth = skip_depth.saturating_sub(1);
                }
                if uc_stack.len() > 1 {
                    uc_stack.pop();
                }
                group_fresh = false;
                i += 1;
            }
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    break;
                }
                let c = bytes[i] as char;
                if c == '\'' {
                    // \'hh hex byte.
                    let hex = input.get(i + 1..i + 3).unwrap_or("");
                    if hex.len() == 2 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                        if skip_depth == 0 {
                            let byte = u8::from_str_radix(hex, 16).unwrap_or(b'?');
                            out.push(cp1252_char(byte));
                        }
                        i += 3;
                    } else {
                        i += 1;
                    }
                    group_fresh = false;
                    continue;
                }
                if matches!(c, '{' | '}' | '\\') {
                    if skip_depth == 0 {
                        out.push(c);
                    }
                    i += 1;
                    group_fresh = false;
                    continue;
                }
                if !c.is_ascii_alphabetic() {
                    // Symbol control: \~, \-, \_, \*, \|, \: ...
                    if group_fresh && c == '*' {
                        // Ignorable destination: skip unless a
                        // known text destination follows; the
                        // simple, safe choice is to skip the
                        // group ({\*\bkmkstart ...} etc.).
                        if let Some(top) = skip_stack.last_mut() {
                            if !*top {
                                *top = true;
                                skip_depth += 1;
                            }
                        }
                    } else if skip_depth == 0 {
                        match c {
                            '~' => out.push('\u{00a0}'),
                            '-' => out.push('\u{00ad}'),
                            '_' => out.push('\u{2011}'),
                            _ => {}
                        }
                    }
                    // A symbol control may be a multibyte
                    // character (`\` + BOM/emoji); skip it
                    // whole, not one byte into it.
                    i += input[i..].chars().next().map_or(1, char::len_utf8);
                    group_fresh = false;
                    continue;
                }
                // Control word: letters, optional signed number,
                // optional single-space delimiter.
                let word_start = i;
                while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                    i += 1;
                }
                let word = &input[word_start..i];
                let num_start = i;
                if i < bytes.len() && bytes[i] == b'-' {
                    i += 1;
                }
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                // Saturating parse: an overflowing count
                // (`\bin99999999999999999999`) must clamp,
                // not parse-fail to 0 and emit the binary
                // payload as text.
                let number: Option<i64> = if i > num_start {
                    let raw = &input[num_start..i];
                    let (sign, digits) = match raw.strip_prefix('-') {
                        Some(d) => (-1i64, d),
                        None => (1i64, raw),
                    };
                    if digits.is_empty() {
                        None
                    } else {
                        let mut value: i64 = 0;
                        for b in digits.bytes() {
                            value = value.saturating_mul(10).saturating_add(i64::from(b - b'0'));
                        }
                        Some(value.saturating_mul(sign))
                    }
                } else {
                    None
                };
                if i < bytes.len() && bytes[i] == b' ' {
                    i += 1; // delimiter space is not text
                }
                if group_fresh && RTF_SKIP_DESTINATIONS.contains(&word) {
                    if let Some(top) = skip_stack.last_mut() {
                        if !*top {
                            *top = true;
                            skip_depth += 1;
                        }
                    }
                }
                group_fresh = false;
                if word == "bin" {
                    // \binN: N raw binary bytes follow. They
                    // are not document text and must be
                    // skipped whole — emitting them leaked
                    // embedded payloads into plain text, and
                    // braces inside them would corrupt group
                    // tracking even in skipped destinations.
                    // A malformed count (missing/negative)
                    // must not repair to zero and emit the
                    // binary payload as document text:
                    // skip to the end of the group payload
                    // conservatively (rest of input).
                    let count = match number {
                        Some(n) if n >= 0 => (n as usize).min(bytes.len()),
                        _ => bytes.len(),
                    };
                    i = (i + count).min(bytes.len());
                    while i < bytes.len() && !input.is_char_boundary(i) {
                        i += 1;
                    }
                    continue;
                }
                if skip_depth > 0 {
                    continue;
                }
                match word {
                    "par" | "line" | "row" => out.push('\n'),
                    "tab" | "cell" => out.push('\t'),
                    "bullet" => out.push('\u{2022}'),
                    "emdash" => out.push('\u{2014}'),
                    "endash" => out.push('\u{2013}'),
                    "lquote" => out.push('\u{2018}'),
                    "rquote" => out.push('\u{2019}'),
                    "ldblquote" => out.push('\u{201c}'),
                    "rdblquote" => out.push('\u{201d}'),
                    "uc" => {
                        if let Some(top) = uc_stack.last_mut() {
                            *top = number.unwrap_or(1).clamp(0, 8) as usize;
                        }
                    }
                    "u" => {
                        if let Some(n) = number {
                            // RTF \uN is a signed 16-bit value;
                            // above-BMP characters arrive as a
                            // UTF-16 surrogate pair of \u controls.
                            let code = if n < 0 { n + 65_536 } else { n };
                            let uc = *uc_stack.last().unwrap_or(&1);
                            i = skip_rtf_fallback(input, i, uc);
                            if (0xd800..0xdc00).contains(&code) {
                                // High surrogate: combine with a
                                // following \u low surrogate.
                                if let Some((low, next)) = parse_rtf_unicode_escape(input, i) {
                                    if (0xdc00..0xe000).contains(&low) {
                                        let combined =
                                            0x1_0000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                                        if let Some(ch) =
                                            u32::try_from(combined).ok().and_then(char::from_u32)
                                        {
                                            out.push(ch);
                                        }
                                        i = skip_rtf_fallback(input, next, uc);
                                    }
                                }
                                // Lone high surrogate: dropped,
                                // never emitted as a replacement
                                // that could alias real text.
                            } else if let Some(ch) =
                                u32::try_from(code).ok().and_then(char::from_u32)
                            {
                                out.push(ch);
                            }
                        }
                    }
                    _ => {}
                }
                if out.len() > MAX_RICH_OUTPUT_BYTES {
                    return Err("RTF text exceeds output cap".into());
                }
            }
            b'\r' | b'\n' => {
                i += 1; // insignificant in RTF source
            }
            _ => {
                let len = input[i..].chars().next().map_or(1, char::len_utf8);
                if skip_depth == 0 {
                    out.push_str(&input[i..i + len]);
                }
                group_fresh = false;
                i += len;
            }
        }
    }
    // Plain text must not carry C0 controls (NUL, ESC and
    // friends from \'00 / \u0 escapes) into a paste or a
    // terminal; tab and newline are the only survivors.
    out.retain(|c| !c.is_control() || matches!(c, '\n' | '\t'));
    // A trailing \par leaves a final newline; document text
    // conventionally does not end with one.
    while out.ends_with('\n') {
        out.pop();
    }
    check_output(&out)?;
    Ok(out)
}

/// Skip `count` RTF `\uc` fallback characters at `i` (each a
/// raw character or a `\'hh` escape), stopping at group
/// boundaries. Returns the new index.
fn skip_rtf_fallback(input: &str, mut i: usize, count: usize) -> usize {
    let bytes = input.as_bytes();
    let mut fallback = count;
    while fallback > 0 && i < bytes.len() {
        if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'\'') {
            i = (i + 4).min(bytes.len());
        } else if bytes[i] == b'{' || bytes[i] == b'}' {
            break;
        } else {
            let len = input[i..].chars().next().map_or(1, char::len_utf8);
            i += len;
        }
        fallback -= 1;
    }
    i
}

/// Parse a `\uN` escape at `i` (for surrogate-pair
/// combining): returns the unsigned code unit and the index
/// just past the control word and its delimiter space.
fn parse_rtf_unicode_escape(input: &str, i: usize) -> Option<(i64, usize)> {
    let bytes = input.as_bytes();
    if bytes.get(i) != Some(&b'\\') || bytes.get(i + 1) != Some(&b'u') {
        return None;
    }
    let mut j = i + 2;
    let start = j;
    if bytes.get(j) == Some(&b'-') {
        j += 1;
    }
    while bytes.get(j).is_some_and(|b| b.is_ascii_digit()) {
        j += 1;
    }
    if j == start || (j == start + 1 && bytes[start] == b'-') {
        return None;
    }
    let n: i64 = input[start..j].parse().ok()?;
    if bytes.get(j) == Some(&b' ') {
        j += 1;
    }
    Some((if n < 0 { n + 65_536 } else { n }, j))
}

/// Emit plain text as a minimal RTF document: braces and
/// backslash escaped, newlines as `\par`, tabs as `\tab`,
/// non-ASCII as `\uN?` (with surrogate pairs above the BMP).
pub fn plain_text_to_rtf(text: &str) -> Result<String, String> {
    check_input(text)?;
    let mut out = String::from("{\\rtf1\\ansi\\deff0 {\\fonttbl {\\f0 Arial;}}\\f0\\fs24 ");
    for c in text.chars() {
        match c {
            '{' => out.push_str("\\{"),
            '}' => out.push_str("\\}"),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\par\n"),
            '\r' => {}
            '\t' => out.push_str("\\tab "),
            // Raw ESC/NUL/other C0 controls must not ride
            // into the RTF stream.
            c if c.is_control() => out.push(' '),
            c if (c as u32) < 0x80 => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    // \uN is signed 16-bit.
                    let signed = if *unit >= 0x8000 {
                        *unit as i32 - 65_536
                    } else {
                        *unit as i32
                    };
                    out.push_str(&format!("\\u{signed}?"));
                }
            }
        }
        if out.len() > MAX_RICH_OUTPUT_BYTES {
            return Err("RTF output exceeds cap".into());
        }
    }
    out.push('}');
    check_output(&out)?;
    Ok(out)
}

// ---------------------------------------------------------------------
// Image header metadata
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageFormat {
    Png,
    Jpeg,
    Gif,
    Bmp,
    WebP,
    Ico,
}

impl ImageFormat {
    pub fn label(self) -> &'static str {
        match self {
            ImageFormat::Png => "PNG",
            ImageFormat::Jpeg => "JPEG",
            ImageFormat::Gif => "GIF",
            ImageFormat::Bmp => "BMP",
            ImageFormat::WebP => "WebP",
            ImageFormat::Ico => "ICO",
        }
    }
    pub fn mime(self) -> &'static str {
        match self {
            ImageFormat::Png => "image/png",
            ImageFormat::Jpeg => "image/jpeg",
            ImageFormat::Gif => "image/gif",
            ImageFormat::Bmp => "image/bmp",
            ImageFormat::WebP => "image/webp",
            ImageFormat::Ico => "image/x-icon",
        }
    }
}

/// Header-derived image facts for a clipboard image entry.
/// `frames` is `Some` only where the header/container makes
/// the count cheap and bounded (GIF image descriptors, APNG
/// `acTL`, ICO entries); `animated` follows from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageInfo {
    pub format: ImageFormat,
    pub width: u32,
    pub height: u32,
    pub bit_depth: Option<u32>,
    pub frames: Option<u32>,
    pub animated: bool,
    /// EXIF orientation (1-8) for JPEG, when present.
    pub orientation: Option<u32>,
    pub byte_len: usize,
}

impl ImageInfo {
    /// Display dimensions after EXIF orientation (5-8 swap).
    pub fn display_dimensions(&self) -> (u32, u32) {
        match self.orientation {
            Some(5..=8) => (self.height, self.width),
            _ => (self.width, self.height),
        }
    }
    /// One-line summary for a detail pane, e.g.
    /// `PNG · 800×600 · 24-bit · 12 frames (animated)`.
    pub fn summary(&self) -> String {
        let (w, h) = self.display_dimensions();
        let mut s = format!("{} · {}×{}", self.format.label(), w, h);
        if let Some(depth) = self.bit_depth {
            s.push_str(&format!(" · {depth}-bit"));
        }
        if let Some(frames) = self.frames {
            if frames > 1 {
                s.push_str(&format!(" · {frames} frames"));
            }
        }
        if self.animated {
            s.push_str(" (animated)");
        }
        s
    }
}

fn be_u32(b: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(..4)?.try_into().ok()?))
}
fn be_u16(b: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(..2)?.try_into().ok()?))
}
fn le_u32(b: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(..4)?.try_into().ok()?))
}
fn le_u16(b: &[u8]) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(..2)?.try_into().ok()?))
}

fn sane_dimensions(width: u32, height: u32) -> bool {
    (1..=MAX_IMAGE_DIMENSION).contains(&width) && (1..=MAX_IMAGE_DIMENSION).contains(&height)
}

/// Sniff an image payload's format and dimensions from its
/// header. Returns `None` for anything unrecognised,
/// truncated, or claiming absurd dimensions. Never allocates
/// based on header fields; container walks are bounded by the
/// input length and a chunk/segment count cap.
pub fn sniff_image(bytes: &[u8]) -> Option<ImageInfo> {
    sniff_png(bytes)
        .or_else(|| sniff_jpeg(bytes))
        .or_else(|| sniff_gif(bytes))
        .or_else(|| sniff_bmp(bytes))
        .or_else(|| sniff_webp(bytes))
        .or_else(|| sniff_ico(bytes))
}

fn sniff_png(bytes: &[u8]) -> Option<ImageInfo> {
    const SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
    if !bytes.starts_with(SIGNATURE) {
        return None;
    }
    // First chunk must be a 13-byte IHDR.
    let mut pos = SIGNATURE.len();
    let ihdr_len = be_u32(bytes.get(pos..)?)? as usize;
    if ihdr_len != 13 || bytes.get(pos + 4..pos + 8)? != b"IHDR" {
        return None;
    }
    let ihdr = bytes.get(pos + 8..pos + 8 + 13)?;
    let width = be_u32(ihdr)?;
    let height = be_u32(ihdr.get(4..)?)?;
    if !sane_dimensions(width, height) {
        return None;
    }
    let bit_depth = u32::from(*ihdr.get(8)?);
    let color_type = *ihdr.get(9)?;
    let channels = match color_type {
        0 => 1, // greyscale
        2 => 3, // RGB
        3 => 1, // palette
        4 => 2, // greyscale + alpha
        6 => 4, // RGBA
        _ => return None,
    };
    if !matches!(bit_depth, 1 | 2 | 4 | 8 | 16) {
        return None;
    }
    // Walk chunks (bounded) for an APNG acTL frame count.
    let mut frames = None;
    pos += 8 + 13 + 4; // length + type + data + CRC
    for _ in 0..4096 {
        let Some(len) = be_u32(bytes.get(pos..)?) else {
            break;
        };
        let Some(kind) = bytes.get(pos + 4..pos + 8) else {
            break;
        };
        if kind == b"acTL" && len >= 4 {
            frames = be_u32(bytes.get(pos + 8..)?).filter(|n| *n <= 100_000);
        }
        if kind == b"IEND" || kind == b"IDAT" {
            break;
        }
        // Chunk lengths are attacker-controlled: advance with
        // checked arithmetic and stop past the buffer.
        let advance = 8usize.checked_add(len as usize)?.checked_add(4)?;
        pos = pos.checked_add(advance)?;
        if pos >= bytes.len() {
            break;
        }
    }
    Some(ImageInfo {
        format: ImageFormat::Png,
        width,
        height,
        bit_depth: Some(bit_depth * channels),
        frames,
        animated: frames.is_some_and(|n| n > 1),
        orientation: None,
        byte_len: bytes.len(),
    })
}

fn sniff_jpeg(bytes: &[u8]) -> Option<ImageInfo> {
    if !bytes.starts_with(b"\xff\xd8") {
        return None;
    }
    let mut pos = 2usize;
    let mut orientation = None;
    for _ in 0..4096 {
        // Markers may be preceded by fill 0xFF bytes.
        if bytes.get(pos) != Some(&0xff) {
            return None;
        }
        while bytes.get(pos) == Some(&0xff) {
            pos += 1;
        }
        let marker = *bytes.get(pos)?;
        pos += 1;
        match marker {
            // Standalone markers carry no length.
            0xd8 | 0x01 | 0xd0..=0xd7 => continue,
            // Start of scan / end of image before any SOF:
            // dimensions unknown, treat as unrecognised.
            0xda | 0xd9 => return None,
            _ => {}
        }
        let len = be_u16(bytes.get(pos..)?)? as usize;
        if len < 2 {
            return None;
        }
        let segment = bytes.get(pos + 2..pos + len)?;
        match marker {
            // SOF0/1/2/3/5/6/7/9/10/11/13/14/15 (not DHT/JPG/DAC).
            0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf => {
                let bit_depth = u32::from(*segment.first()?);
                let height = u32::from(be_u16(segment.get(1..)?)?);
                let width = u32::from(be_u16(segment.get(3..)?)?);
                let components = u32::from(*segment.get(5)?);
                if !sane_dimensions(width, height) || components == 0 || components > 4 {
                    return None;
                }
                return Some(ImageInfo {
                    format: ImageFormat::Jpeg,
                    width,
                    height,
                    bit_depth: Some(bit_depth * components),
                    frames: Some(1),
                    animated: false,
                    orientation,
                    byte_len: bytes.len(),
                });
            }
            // APP1 EXIF: look for the orientation tag (0x0112).
            0xe1 if segment.starts_with(b"Exif\0\0") => {
                orientation = exif_orientation(&segment[6..]);
            }
            _ => {}
        }
        pos += len;
        if pos >= bytes.len() {
            return None;
        }
    }
    None
}

/// Minimal TIFF/EXIF walk: IFD0 only, orientation tag only.
/// Every offset is bounds-checked; malformed EXIF yields
/// `None`, never a panic or a huge loop.
fn exif_orientation(tiff: &[u8]) -> Option<u32> {
    let little = match tiff.get(..2)? {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let u16_at = |off: usize| -> Option<u16> {
        let raw = tiff.get(off..off + 2)?;
        Some(if little {
            u16::from_le_bytes(raw.try_into().ok()?)
        } else {
            u16::from_be_bytes(raw.try_into().ok()?)
        })
    };
    let u32_at = |off: usize| -> Option<u32> {
        let raw = tiff.get(off..off + 4)?;
        Some(if little {
            u32::from_le_bytes(raw.try_into().ok()?)
        } else {
            u32::from_be_bytes(raw.try_into().ok()?)
        })
    };
    if u16_at(2)? != 42 {
        return None;
    }
    let ifd = u32_at(4)? as usize;
    let count = u16_at(ifd)? as usize;
    if count > 512 {
        return None;
    }
    for n in 0..count {
        let entry = ifd.checked_add(2 + n * 12)?;
        if u16_at(entry)? == 0x0112 {
            // SHORT value sits in the first two bytes of the
            // 4-byte value field, in file byte order.
            let value = u32::from(u16_at(entry + 8)?);
            return (1..=8).contains(&value).then_some(value);
        }
    }
    None
}

fn sniff_gif(bytes: &[u8]) -> Option<ImageInfo> {
    if !(bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        return None;
    }
    let width = u32::from(le_u16(bytes.get(6..)?)?);
    let height = u32::from(le_u16(bytes.get(8..)?)?);
    if !sane_dimensions(width, height) {
        return None;
    }
    let packed = *bytes.get(10)?;
    let bit_depth = u32::from(packed & 0x07) + 1;
    // Skip the global colour table, then count image
    // descriptors. Sub-block walks are bounded by input size;
    // a malformed stream stops the count rather than failing.
    let mut pos = 13usize;
    if packed & 0x80 != 0 {
        pos += 3 * (1usize << ((packed & 0x07) + 1));
    }
    let mut frames = 0u32;
    let skip_sub_blocks = |mut p: usize| -> Option<usize> {
        loop {
            let size = *bytes.get(p)? as usize;
            p += 1;
            if size == 0 {
                return Some(p);
            }
            p = p.checked_add(size)?;
            if p > bytes.len() {
                return None;
            }
        }
    };
    for _ in 0..100_000 {
        match bytes.get(pos) {
            Some(0x2c) => {
                // Image descriptor: 9 bytes, optional local
                // colour table, LZW minimum code size, data.
                frames += 1;
                let local_packed = *bytes.get(pos + 9)?;
                let mut p = pos + 10;
                if local_packed & 0x80 != 0 {
                    p += 3 * (1usize << ((local_packed & 0x07) + 1));
                }
                p += 1; // LZW minimum code size
                match skip_sub_blocks(p) {
                    Some(next) => pos = next,
                    None => break,
                }
            }
            Some(0x21) => {
                // Extension: label byte, then sub-blocks.
                match skip_sub_blocks(pos + 2) {
                    Some(next) => pos = next,
                    None => break,
                }
            }
            _ => break, // trailer (0x3b) or garbage
        }
    }
    Some(ImageInfo {
        format: ImageFormat::Gif,
        width,
        height,
        bit_depth: Some(bit_depth),
        frames: (frames > 0).then_some(frames),
        animated: frames > 1,
        orientation: None,
        byte_len: bytes.len(),
    })
}

fn sniff_bmp(bytes: &[u8]) -> Option<ImageInfo> {
    if !bytes.starts_with(b"BM") || bytes.len() < 26 {
        return None;
    }
    let dib_size = le_u32(bytes.get(14..)?)?;
    let (width, height, bit_depth) = if dib_size == 12 {
        // BITMAPCOREHEADER: u16 dimensions.
        (
            u32::from(le_u16(bytes.get(18..)?)?),
            u32::from(le_u16(bytes.get(20..)?)?),
            u32::from(le_u16(bytes.get(24..)?)?),
        )
    } else if dib_size >= 40 {
        // BITMAPINFOHEADER+: signed dimensions; negative
        // height means top-down rows.
        let w = le_u32(bytes.get(18..)?)? as i32;
        let h = le_u32(bytes.get(22..)?)? as i32;
        if w <= 0 || h == 0 || h == i32::MIN {
            return None;
        }
        (
            w as u32,
            h.unsigned_abs(),
            u32::from(le_u16(bytes.get(28..)?)?),
        )
    } else {
        return None;
    };
    if !sane_dimensions(width, height) {
        return None;
    }
    Some(ImageInfo {
        format: ImageFormat::Bmp,
        width,
        height,
        bit_depth: (bit_depth > 0 && bit_depth <= 64).then_some(bit_depth),
        frames: Some(1),
        animated: false,
        orientation: None,
        byte_len: bytes.len(),
    })
}

fn sniff_webp(bytes: &[u8]) -> Option<ImageInfo> {
    if bytes.len() < 21 || &bytes[..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return None;
    }
    let (width, height, animated) = match &bytes[12..16] {
        b"VP8 " => {
            // Lossy: 3-byte frame tag, 3-byte magic, then
            // 14-bit dimensions with 2-bit scale each.
            let data = bytes.get(20..)?;
            if data.get(3..6)? != [0x9d, 0x01, 0x2a] {
                return None;
            }
            let w = u32::from(le_u16(data.get(6..)?)?) & 0x3fff;
            let h = u32::from(le_u16(data.get(8..)?)?) & 0x3fff;
            (w, h, false)
        }
        b"VP8L" => {
            // Lossless: signature byte, then 14-bit (dim-1)
            // width and height packed little-endian.
            let data = bytes.get(20..)?;
            if *data.first()? != 0x2f {
                return None;
            }
            let bits = le_u32(data.get(1..)?)?;
            ((bits & 0x3fff) + 1, ((bits >> 14) & 0x3fff) + 1, false)
        }
        b"VP8X" => {
            // Extended: flags byte (animation = 0x02), then
            // 24-bit (dim-1) canvas size.
            let data = bytes.get(20..)?;
            let flags = *data.first()?;
            let w = u32::from(*data.get(4)?)
                | u32::from(*data.get(5)?) << 8
                | u32::from(*data.get(6)?) << 16;
            let h = u32::from(*data.get(7)?)
                | u32::from(*data.get(8)?) << 8
                | u32::from(*data.get(9)?) << 16;
            (w + 1, h + 1, flags & 0x02 != 0)
        }
        _ => return None,
    };
    if !sane_dimensions(width, height) {
        return None;
    }
    Some(ImageInfo {
        format: ImageFormat::WebP,
        width,
        height,
        bit_depth: None,
        frames: None,
        animated,
        orientation: None,
        byte_len: bytes.len(),
    })
}

fn sniff_ico(bytes: &[u8]) -> Option<ImageInfo> {
    // ICONDIR: reserved 0, type 1 (icon) or 2 (cursor), count.
    if bytes.len() < 6 || le_u16(bytes)? != 0 {
        return None;
    }
    let kind = le_u16(bytes.get(2..)?)?;
    if kind != 1 && kind != 2 {
        return None;
    }
    let count = u32::from(le_u16(bytes.get(4..)?)?);
    if count == 0 || count > 256 {
        return None;
    }
    // Report the largest entry; 0 means 256 in the directory.
    let mut best: Option<(u32, u32, u32)> = None;
    for n in 0..count as usize {
        let entry = bytes.get(6 + n * 16..6 + n * 16 + 16)?;
        let dim = |b: u8| if b == 0 { 256 } else { u32::from(b) };
        let (w, h) = (dim(entry[0]), dim(entry[1]));
        let depth = u32::from(le_u16(entry.get(6..)?)?);
        if best.is_none_or(|(bw, bh, _)| w * h > bw * bh) {
            best = Some((w, h, depth));
        }
    }
    let (width, height, bit_depth) = best?;
    Some(ImageInfo {
        format: ImageFormat::Ico,
        width,
        height,
        bit_depth: (bit_depth > 0 && bit_depth <= 64).then_some(bit_depth),
        frames: Some(count),
        animated: false,
        orientation: None,
        byte_len: bytes.len(),
    })
}

/// Content fingerprint for image dedupe: FNV-1a 64 over the
/// payload plus its length. Two copies of the same image
/// bytes dedupe even when the surrounding clipboard formats
/// differ. Not a cryptographic hash — collisions only merge
/// two history entries, they never leak or corrupt.
pub fn image_fingerprint(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash ^ (bytes.len() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

/// Dedupe key for an image entry: format, dimensions and
/// content fingerprint, e.g. `png:800x600:9f3c…`. `None`
/// when the payload is not a recognised image.
pub fn image_dedupe_key(bytes: &[u8]) -> Option<String> {
    let info = sniff_image(bytes)?;
    Some(format!(
        "{}:{}x{}:{:016x}",
        info.format.label().to_ascii_lowercase(),
        info.width,
        info.height,
        image_fingerprint(bytes)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_keeps_structure_drops_danger() {
        let html = "<p onclick=\"evil()\">Hi <b>there</b> \
                    <a href=\"https://example.com/?a=1&b=2\" target=\"_blank\">link</a> \
                    <script>alert(1)</script><style>p{color:red}</style>\
                    <img src=x onerror=alert(1)></p>";
        let out = sanitize_html(html).unwrap();
        assert_eq!(
            out,
            "<p>Hi <b>there</b> <a href=\"https://example.com/?a=1&amp;b=2\">link</a> </p>"
        );
        assert!(!out.contains("script") && !out.contains("onerror"));
    }

    #[test]
    fn sanitize_rejects_dangerous_urls_however_obfuscated() {
        for href in [
            "javascript:alert(1)",
            "JaVaScRiPt:alert(1)",
            "  javascript:alert(1)",
            "java\tscript:alert(1)",
            "java\nscript:alert(1)",
            "&#106;avascript:alert(1)",
            "&#x6a;avascript:alert(1)",
            "&Tab;javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "vbscript:msgbox",
            "file:///etc/passwd",
            "//evil.example/phish",
        ] {
            let out = sanitize_html(&format!("<a href=\"{href}\">x</a>")).unwrap();
            assert_eq!(out, "<a>x</a>", "href {href:?} must be dropped");
        }
        for href in [
            "https://example.com",
            "http://example.com/a:b",
            "mailto:user@example.com",
            "tel:+1-555-0100",
            "/relative/path",
            "page.html#frag",
            "#section",
            "?q=1",
        ] {
            let out = sanitize_html(&format!("<a href=\"{href}\">x</a>")).unwrap();
            assert!(out.contains("href="), "href {href:?} must be kept: {out}");
        }
    }

    #[test]
    fn sanitize_escapes_text_and_balances_tags() {
        assert_eq!(
            sanitize_html("1 < 2 & \"quoted\" <b>bold").unwrap(),
            "1 &lt; 2 &amp; \"quoted\" <b>bold</b>"
        );
        assert_eq!(
            sanitize_html("<b><i>x</b>y</i>").unwrap(),
            "<b><i>x</i></b>y"
        );
        assert_eq!(sanitize_html("stray </p> closer").unwrap(), "stray  closer");
        assert_eq!(
            sanitize_html("a<!-- comment -->b<!DOCTYPE html>c<?php echo 1 ?>d").unwrap(),
            "abcd"
        );
        assert_eq!(
            sanitize_html("<p title=\"a&quot;b\" class=\"x\" style=\"color:red\">t</p>").unwrap(),
            "<p title=\"a&quot;b\">t</p>"
        );
        // Entity text stays inert text.
        assert_eq!(
            sanitize_html("&lt;script&gt;alert(1)&lt;/script&gt;").unwrap(),
            "&lt;script&gt;alert(1)&lt;/script&gt;"
        );
        // Deep nesting is unwrapped past the cap, not grown.
        let deep = "<div>".repeat(500) + "x";
        let out = sanitize_html(&deep).unwrap();
        assert_eq!(out.matches("<div>").count(), MAX_HTML_DEPTH);
        assert!(out.ends_with("x") || out.contains('x'));
        // Multibyte and control characters survive safely.
        let out = sanitize_html("<p>café \u{1b}[31mred\u{202e}evil</p>").unwrap();
        assert!(out.contains("café") && !out.contains('\u{1b}') && !out.contains('\u{202e}'));
    }

    #[test]
    fn extract_links_dedupes_and_scheme_checks() {
        let html = "<a href=\"https://a.example\">1</a> <a href=\"javascript:x\">2</a> \
                    <a href=\"https://a.example\">3</a> <a href=\"/rel\">4</a>";
        assert_eq!(
            extract_html_links(html).unwrap(),
            vec!["https://a.example".to_string(), "/rel".to_string()]
        );
    }

    #[test]
    fn rtf_extracts_text_and_skips_destinations() {
        let rtf = r"{\rtf1\ansi{\fonttbl{\f0 Arial;}}{\colortbl;\red255\green0\blue0;}\f0\fs24 Hello \b bold\b0  world\par Second \'e9t\'e9 \u8212? dash\tab end}";
        assert_eq!(
            rtf_to_plain_text(rtf).unwrap(),
            "Hello bold world\nSecond été — dash\tend"
        );
        assert!(looks_like_rtf("  {\\rtf1 x}"));
        assert!(!looks_like_rtf("{\\notrtf}"));
        assert!(rtf_to_plain_text("plain text").is_err());
        // Ignorable destinations and pictures are skipped whole.
        let rtf = r"{\rtf1 a{\*\bkmkstart x}b{\pict\pngblip 89504e47}c}";
        assert_eq!(rtf_to_plain_text(rtf).unwrap(), "abc");
        // Escaped braces/backslash and symbol controls.
        let rtf = r"{\rtf1 \{x\} \\ a\~b}";
        assert_eq!(rtf_to_plain_text(rtf).unwrap(), "{x} \\ a\u{00a0}b");
        // \uc0 means no fallback character to skip.
        let rtf = r"{\rtf1\uc0 \u233x}";
        assert_eq!(rtf_to_plain_text(rtf).unwrap(), "éx");
        // Hostile nesting does not overflow or hang.
        let hostile = format!("{{\\rtf1 a{}x{}b}}", "{".repeat(10_000), "}".repeat(10_000));
        // Text past the depth cap is skipped whole; text
        // outside the over-deep group survives.
        assert_eq!(rtf_to_plain_text(&hostile).unwrap(), "ab");
        // Truncated input yields recovered text.
        assert_eq!(rtf_to_plain_text(r"{\rtf1 hel").unwrap(), "hel");
    }

    #[test]
    fn rtf_round_trip() {
        let text = "Hello {world} \\ café — naïve\nsecond\tline 😀";
        let rtf = plain_text_to_rtf(text).unwrap();
        assert!(looks_like_rtf(&rtf));
        assert_eq!(rtf_to_plain_text(&rtf).unwrap(), text);
    }

    fn png_bytes(width: u32, height: u32, animated_frames: Option<u32>) -> Vec<u8> {
        let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut chunk = |kind: &[u8; 4], data: &[u8]| {
            v.extend_from_slice(&(data.len() as u32).to_be_bytes());
            v.extend_from_slice(kind);
            v.extend_from_slice(data);
            v.extend_from_slice(&[0, 0, 0, 0]); // CRC (not checked)
        };
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
        chunk(b"IHDR", &ihdr);
        if let Some(frames) = animated_frames {
            let mut actl = Vec::new();
            actl.extend_from_slice(&frames.to_be_bytes());
            actl.extend_from_slice(&0u32.to_be_bytes());
            chunk(b"acTL", &actl);
        }
        chunk(b"IEND", &[]);
        v
    }

    #[test]
    fn sniff_png_and_apng() {
        let info = sniff_image(&png_bytes(800, 600, None)).unwrap();
        assert_eq!(info.format, ImageFormat::Png);
        assert_eq!((info.width, info.height), (800, 600));
        assert_eq!(info.bit_depth, Some(32));
        assert!(!info.animated);
        assert_eq!(info.summary(), "PNG · 800×600 · 32-bit");
        let info = sniff_image(&png_bytes(16, 16, Some(12))).unwrap();
        assert!(info.animated && info.frames == Some(12));
        // Absurd dimensions and truncation are refused.
        assert!(sniff_image(&png_bytes(0, 10, None)).is_none());
        assert!(sniff_image(&png_bytes(999_999, 10, None)).is_none());
        assert!(sniff_image(&png_bytes(10, 10, None)[..20]).is_none());
        assert!(sniff_image(b"not an image at all").is_none());
        assert!(sniff_image(&[]).is_none());
    }

    #[test]
    fn sniff_jpeg_with_exif_orientation() {
        // SOI, APP1 EXIF (little-endian, orientation 6), SOF0.
        let mut v = vec![0xff, 0xd8];
        let mut exif = b"Exif\0\0".to_vec();
        exif.extend_from_slice(b"II*\0\x08\0\0\0"); // TIFF header, IFD at 8
        exif.extend_from_slice(&1u16.to_le_bytes()); // one entry
        exif.extend_from_slice(&0x0112u16.to_le_bytes()); // orientation
        exif.extend_from_slice(&3u16.to_le_bytes()); // SHORT
        exif.extend_from_slice(&1u32.to_le_bytes()); // count
        exif.extend_from_slice(&6u16.to_le_bytes()); // value
        exif.extend_from_slice(&[0, 0]);
        exif.extend_from_slice(&0u32.to_le_bytes()); // next IFD
        v.extend_from_slice(&[0xff, 0xe1]);
        v.extend_from_slice(&((exif.len() + 2) as u16).to_be_bytes());
        v.extend_from_slice(&exif);
        v.extend_from_slice(&[0xff, 0xc0]);
        v.extend_from_slice(&17u16.to_be_bytes());
        v.push(8); // precision
        v.extend_from_slice(&480u16.to_be_bytes()); // height
        v.extend_from_slice(&640u16.to_be_bytes()); // width
        v.push(3); // components
        v.extend_from_slice(&[0; 9]);
        let info = sniff_image(&v).unwrap();
        assert_eq!(info.format, ImageFormat::Jpeg);
        assert_eq!((info.width, info.height), (640, 480));
        assert_eq!(info.orientation, Some(6));
        assert_eq!(info.display_dimensions(), (480, 640));
        assert_eq!(info.bit_depth, Some(24));
        // Truncated / SOS-before-SOF refused, no panic.
        assert!(sniff_image(&v[..10]).is_none());
        assert!(sniff_image(&[0xff, 0xd8, 0xff, 0xda]).is_none());
    }

    #[test]
    fn sniff_gif_bmp_webp_ico() {
        // GIF89a 2x3, two image descriptors.
        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&2u16.to_le_bytes());
        gif.extend_from_slice(&3u16.to_le_bytes());
        gif.extend_from_slice(&[0x70, 0, 0]); // packed, bg, aspect
        for _ in 0..2 {
            gif.push(0x2c);
            gif.extend_from_slice(&[0; 8]); // left/top/w/h
            gif.push(0); // no local table
            gif.push(2); // LZW min code
            gif.extend_from_slice(&[1, 0x44, 0]); // one sub-block + end
        }
        gif.push(0x3b);
        let info = sniff_image(&gif).unwrap();
        assert_eq!(
            (info.format, info.width, info.height),
            (ImageFormat::Gif, 2, 3)
        );
        assert!(info.animated && info.frames == Some(2));

        // BMP top-down (negative height).
        let mut bmp = vec![0u8; 54];
        bmp[0..2].copy_from_slice(b"BM");
        bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
        bmp[18..22].copy_from_slice(&100i32.to_le_bytes());
        bmp[22..26].copy_from_slice(&(-50i32).to_le_bytes());
        bmp[28..30].copy_from_slice(&24u16.to_le_bytes());
        let info = sniff_image(&bmp).unwrap();
        assert_eq!(
            (info.format, info.width, info.height),
            (ImageFormat::Bmp, 100, 50)
        );
        assert_eq!(info.bit_depth, Some(24));

        // WebP lossless 17x9.
        let mut webp = b"RIFF\0\0\0\0WEBPVP8L".to_vec();
        webp.extend_from_slice(&5u32.to_le_bytes());
        webp.push(0x2f);
        let bits: u32 = (17 - 1) | ((9 - 1) << 14);
        webp.extend_from_slice(&bits.to_le_bytes());
        let info = sniff_image(&webp).unwrap();
        assert_eq!(
            (info.format, info.width, info.height),
            (ImageFormat::WebP, 17, 9)
        );

        // ICO with a 256 entry (stored as 0) and a 16 entry.
        let mut ico = Vec::new();
        ico.extend_from_slice(&0u16.to_le_bytes());
        ico.extend_from_slice(&1u16.to_le_bytes());
        ico.extend_from_slice(&2u16.to_le_bytes());
        ico.extend_from_slice(&[0, 0, 0, 0, 1, 0, 32, 0]);
        ico.extend_from_slice(&[0; 8]);
        ico.extend_from_slice(&[16, 16, 0, 0, 1, 0, 24, 0]);
        ico.extend_from_slice(&[0; 8]);
        let info = sniff_image(&ico).unwrap();
        assert_eq!(
            (info.format, info.width, info.height),
            (ImageFormat::Ico, 256, 256)
        );
        assert_eq!(info.frames, Some(2));
    }

    #[test]
    fn image_fingerprint_dedupes_identical_bytes() {
        let a = png_bytes(4, 4, None);
        let mut b = a.clone();
        assert_eq!(image_fingerprint(&a), image_fingerprint(&b));
        assert_eq!(image_dedupe_key(&a), image_dedupe_key(&b));
        assert!(image_dedupe_key(&a).unwrap().starts_with("png:4x4:"));
        b.push(0);
        assert_ne!(image_fingerprint(&a), image_fingerprint(&b));
        assert!(image_dedupe_key(b"plain text").is_none());
    }

    #[test]
    fn rich_inputs_are_bounded() {
        let big = "x".repeat(MAX_RICH_INPUT_BYTES + 1);
        assert!(sanitize_html(&big).is_err());
        assert!(rtf_to_plain_text(&format!("{{\\rtf1 {big}}}")).is_err());
        assert!(plain_text_to_rtf(&big).is_err());
    }
}
