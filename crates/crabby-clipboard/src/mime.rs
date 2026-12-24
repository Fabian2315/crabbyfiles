//! Clipboard format negotiation depth: MIME type
//! canonicalisation and aliasing, `Accept`-style quality
//! value parsing, best-format selection among offered
//! payloads, and extension mapping.
//!
//! This complements `crate::share::negotiate_format`
//! (which picks plain/HTML/RTF/Markdown for a target's
//! capabilities) with the wire-level vocabulary a host
//! needs when talking to platform clipboards and other
//! apps: `text/plain;charset=utf-8`, `UTF8_STRING`,
//! `application/x-rtf`, `image/png`, and friends all
//! canonicalise to one spelling so dedupe and capability
//! checks compare like with like.
//!
//! Honest limits: the alias table is curated, not the
//! full IANA registry; unknown types canonicalise
//! structurally (lowercase, parameter-normalised) and are
//! otherwise passed through. Quality parsing follows
//! RFC 9110 `Accept` semantics for the subset clipboards
//! need (media ranges, `q` weights, parameters other than
//! `q` ignored for matching but preserved in output).

/// Cap on an Accept header / offer list length.
pub const MAX_ACCEPT_BYTES: usize = 8192;
/// Cap on offered/accepted format entries.
pub const MAX_FORMAT_ENTRIES: usize = 64;

/// Canonical MIME type with normalised parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MimeType {
    pub essence: String,
    /// Sorted (name, value) parameters, names lowercased.
    pub params: Vec<(String, String)>,
}

impl MimeType {
    pub fn is_text(&self) -> bool {
        self.essence.starts_with("text/")
            || matches!(
                self.essence.as_str(),
                "application/json" | "application/xml" | "application/rtf" | "application/x-rtf"
            )
    }
    pub fn is_image(&self) -> bool {
        self.essence.starts_with("image/")
    }
    /// `essence; name=value; ...` rendering.
    pub fn render(&self) -> String {
        let mut out = self.essence.clone();
        for (k, v) in &self.params {
            out.push_str("; ");
            out.push_str(k);
            out.push('=');
            // A non-token value renders quoted, so the
            // rendered form re-parses to the same value
            // instead of emitting raw separators.
            if valid_token(v) {
                out.push_str(v);
            } else {
                out.push('"');
                out.push_str(v);
                out.push('"');
            }
        }
        out
    }
}

/// Known aliases -> canonical essence. Platform clipboard
/// format names (X11/Wayland atoms, Windows formats) are
/// included because hosts meet them verbatim.
const ALIASES: &[(&str, &str)] = &[
    ("utf8_string", "text/plain"),
    ("string", "text/plain"),
    ("text", "text/plain"),
    ("plain text", "text/plain"),
    ("cf_text", "text/plain"),
    ("cf_unicodetext", "text/plain"),
    ("text/unicode", "text/plain"),
    ("text/x-plain", "text/plain"),
    ("application/x-rtf", "application/rtf"),
    ("text/rtf", "application/rtf"),
    ("rich text format", "application/rtf"),
    ("cf_rtf", "application/rtf"),
    ("text/html", "text/html"),
    ("html format", "text/html"),
    ("cf_html", "text/html"),
    ("application/xhtml+xml", "text/html"),
    ("text/markdown", "text/markdown"),
    ("text/x-markdown", "text/markdown"),
    ("application/json", "application/json"),
    ("text/json", "application/json"),
    ("application/x-json", "application/json"),
    ("text/csv", "text/csv"),
    ("application/csv", "text/csv"),
    ("text/tab-separated-values", "text/tab-separated-values"),
    ("text/x-uri-list", "text/uri-list"),
    ("text/uri-list", "text/uri-list"),
    ("x-special/gnome-copied-files", "text/uri-list"),
    ("image/png", "image/png"),
    ("image/x-png", "image/png"),
    ("image/jpeg", "image/jpeg"),
    ("image/jpg", "image/jpeg"),
    ("image/gif", "image/gif"),
    ("image/bmp", "image/bmp"),
    ("image/x-ms-bmp", "image/bmp"),
    ("image/webp", "image/webp"),
    ("image/svg+xml", "image/svg+xml"),
    ("image/tiff", "image/tiff"),
    ("application/pdf", "application/pdf"),
    ("application/octet-stream", "application/octet-stream"),
    ("binary/octet-stream", "application/octet-stream"),
];

fn valid_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'
                )
        })
}

/// Canonicalise a MIME type or platform format name:
/// lowercase essence, alias resolution, parameters sorted
/// with `charset` values normalised (`utf8` -> `utf-8`,
/// quotes stripped). Wildcards (`*/*`, `text/*`) are
/// accepted for Accept parsing.
pub fn canonicalize_mime(input: &str) -> Result<MimeType, String> {
    if input.len() > MAX_ACCEPT_BYTES {
        return Err("MIME type too long".into());
    }
    let mut parts = input.split(';');
    let raw_essence = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    if raw_essence.is_empty() {
        return Err("empty MIME type".into());
    }
    let essence = match ALIASES.iter().find(|(alias, _)| *alias == raw_essence) {
        Some((_, canonical)) => canonical.to_string(),
        None => {
            // Structural validation: type/subtype or wildcard.
            let (ty, sub) = raw_essence
                .split_once('/')
                .ok_or_else(|| format!("MIME type {raw_essence:?} has no '/'"))?;
            let ok = (ty == "*" || valid_token(ty)) && (sub == "*" || valid_token(sub));
            if !ok || (ty == "*" && sub != "*") {
                return Err(format!("invalid MIME type {raw_essence:?}"));
            }
            raw_essence
        }
    };
    let mut params: Vec<(String, String)> = Vec::new();
    for part in parts {
        let part = part.trim();
        if part.is_empty() {
            // `text/html;` / `text/html;;charset=…`: an
            // empty parameter is malformed, not a no-op
            // to silently drop.
            return Err("empty MIME parameter".into());
        }
        let (name, value) = part
            .split_once('=')
            .ok_or_else(|| format!("MIME parameter {part:?} has no '='"))?;
        let name = name.trim().to_ascii_lowercase();
        // A quoted value must be quoted as a whole:
        // `charset="utf-8` / `charset=utf-8"` are
        // malformed, not values to trim into shape.
        let raw_value = value.trim();
        let quoted = raw_value.starts_with('"') || raw_value.ends_with('"');
        let mut value = if quoted {
            if raw_value.len() < 2 || !raw_value.starts_with('"') || !raw_value.ends_with('"') {
                return Err(format!(
                    "unbalanced quoted MIME parameter value for {name:?}"
                ));
            }
            let inner = &raw_value[1..raw_value.len() - 1];
            if inner.contains('"') {
                return Err(format!(
                    "unbalanced quoted MIME parameter value for {name:?}"
                ));
            }
            inner.to_string()
        } else {
            raw_value.to_string()
        };
        if name == "charset" {
            value = match value.to_ascii_lowercase().as_str() {
                "utf8" | "utf-8" => "utf-8".into(),
                "latin1" | "iso8859-1" | "iso-8859-1" => "iso-8859-1".into(),
                "ascii" | "us-ascii" => "us-ascii".into(),
                other => other.to_string(),
            };
        }
        if !valid_token(&name) {
            return Err(format!("invalid MIME parameter name {name:?}"));
        }
        // Parameter values are rendered back into headers:
        // control characters (CRLF above all), spaces and
        // separators are injection, not data. An unquoted
        // value must be a token; separators belong in the
        // quoted form, which render() re-quotes.
        if value.is_empty()
            || value
                .chars()
                .any(|c| c.is_control() || matches!(c, ' ' | ';' | ',' | '"' | '\\'))
            || (!quoted && !valid_token(&value))
            || (quoted && !value.is_ascii())
        {
            return Err(format!("invalid MIME parameter value for {name:?}"));
        }
        if params.iter().any(|(n, _)| *n == name) {
            return Err(format!("duplicate MIME parameter {name:?}"));
        }
        params.push((name, value));
    }
    params.sort();
    Ok(MimeType { essence, params })
}

/// True when two format spellings denote the same essence.
pub fn same_format(a: &str, b: &str) -> bool {
    match (canonicalize_mime(a), canonicalize_mime(b)) {
        (Ok(x), Ok(y)) => x.essence == y.essence,
        _ => false,
    }
}

/// File extension for a canonical essence, when one is
/// conventional.
pub fn extension_for(essence: &str) -> Option<&'static str> {
    Some(match essence {
        "text/plain" => "txt",
        "text/html" => "html",
        "text/markdown" => "md",
        "text/csv" => "csv",
        "text/tab-separated-values" => "tsv",
        "application/rtf" => "rtf",
        "application/json" => "json",
        "application/xml" | "text/xml" => "xml",
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "image/bmp" => "bmp",
        "image/webp" => "webp",
        "image/svg+xml" => "svg",
        "image/tiff" => "tiff",
        "application/pdf" => "pdf",
        _ => return None,
    })
}

/// Canonical essence for a file extension (leading dot
/// optional, case-insensitive).
pub fn mime_for_extension(ext: &str) -> Option<&'static str> {
    Some(
        match ext.trim_start_matches('.').to_ascii_lowercase().as_str() {
            "txt" | "text" | "log" => "text/plain",
            "html" | "htm" => "text/html",
            "md" | "markdown" => "text/markdown",
            "csv" => "text/csv",
            "tsv" => "text/tab-separated-values",
            "rtf" => "application/rtf",
            "json" => "application/json",
            "xml" => "application/xml",
            "png" => "image/png",
            "jpg" | "jpeg" => "image/jpeg",
            "gif" => "image/gif",
            "bmp" => "image/bmp",
            "webp" => "image/webp",
            "svg" => "image/svg+xml",
            "tif" | "tiff" => "image/tiff",
            "pdf" => "application/pdf",
            _ => return None,
        },
    )
}

/// One Accept entry: media range + quality (0.0..=1.0).
#[derive(Clone, Debug, PartialEq)]
pub struct AcceptEntry {
    pub range: MimeType,
    pub quality_milli: u32,
}

/// Parse an `Accept`-style header. `q` defaults to 1;
/// malformed entries are errors (a host should notice a
/// broken peer, not silently accept everything).
pub fn parse_accept(header: &str) -> Result<Vec<AcceptEntry>, String> {
    if header.len() > MAX_ACCEPT_BYTES {
        return Err("Accept header too long".into());
    }
    let mut out = Vec::new();
    for part in header.split(',') {
        let part = part.trim();
        if part.is_empty() {
            // `,text/html` / `text/html,,text/plain`: an
            // empty entry is a broken peer, not a no-op.
            return Err("empty Accept entry".into());
        }
        if out.len() >= MAX_FORMAT_ENTRIES {
            return Err(format!("Accept exceeds {MAX_FORMAT_ENTRIES} entries"));
        }
        // Split off q parameter before canonicalising.
        let mut range_part = String::new();
        let mut quality_milli = 1000u32;
        let mut seen_q = false;
        for (i, seg) in part.split(';').enumerate() {
            let seg = seg.trim();
            if i == 0 {
                range_part.push_str(seg);
            } else if seg
                .split_once('=')
                .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("q"))
            {
                // Parameter names are case-insensitive and
                // may carry spaces (`Q=0`, `q =0`): q=0
                // means "not acceptable" and must not be
                // bypassed by spelling. Duplicates refuse.
                if seen_q {
                    return Err("duplicate q parameter".into());
                }
                seen_q = true;
                let q = seg.split_once('=').map(|(_, v)| v).unwrap_or("").trim();
                // Strict RFC 9110 qvalue grammar:
                // `"0" ["." 0*3DIGIT] / "1" ["." 0*3"0"]`.
                // A float parse would also accept `1e-1`,
                // `+0.5`, `NaN`-adjacent spellings and
                // 4+-decimal values that round across the
                // q=0 refusal boundary (`0.0004` -> 0).
                let (whole, frac) = match q.split_once('.') {
                    Some((whole, frac)) => (whole, Some(frac)),
                    None => (q, None),
                };
                let frac_ok = match frac {
                    None => true,
                    Some(frac) => {
                        frac.len() <= 3
                            && frac.bytes().all(|b| b.is_ascii_digit())
                            && (whole != "1" || frac.bytes().all(|b| b == b'0'))
                    }
                };
                if !matches!(whole, "0" | "1") || !frac_ok {
                    return Err(format!("invalid q value {q:?}"));
                }
                let frac_milli: u32 = match frac {
                    None => 0,
                    Some(frac) => {
                        let mut digits = frac.to_string();
                        while digits.len() < 3 {
                            digits.push('0');
                        }
                        digits.parse().unwrap_or(0)
                    }
                };
                quality_milli = if whole == "1" { 1000 } else { frac_milli };
            } else {
                range_part.push(';');
                range_part.push_str(seg);
            }
        }
        out.push(AcceptEntry {
            range: canonicalize_mime(&range_part)?,
            quality_milli,
        });
    }
    if out.is_empty() {
        return Err("empty Accept header".into());
    }
    Ok(out)
}

fn range_matches(range: &MimeType, offered: &MimeType) -> u32 {
    // Specificity: exact 2, type/* 1, */* 0; u32::MAX = no match.
    // A range carrying parameters (`text/plain;charset=
    // utf-8`) only matches an offered format carrying the
    // same parameters; ignoring them negotiates a format
    // the peer never accepted.
    if !range.params.iter().all(|p| offered.params.contains(p)) {
        return u32::MAX;
    }
    if range.essence == "*/*" {
        0
    } else if let Some(ty) = range.essence.strip_suffix("/*") {
        if offered.essence.starts_with(ty)
            && offered.essence.as_bytes().get(ty.len()) == Some(&b'/')
        {
            1
        } else {
            u32::MAX
        }
    } else if range.essence == offered.essence {
        2
    } else {
        u32::MAX
    }
}

/// Result of format negotiation.
#[derive(Clone, Debug, PartialEq)]
pub struct NegotiatedMime {
    /// Index into the offered list.
    pub offered_index: usize,
    pub mime: MimeType,
    pub quality_milli: u32,
    /// Offered formats the peer explicitly refused (q=0).
    pub refused: Vec<String>,
}

/// Pick the best offered format for an Accept header:
/// highest quality, then most specific range, then
/// earliest offered (server preference). `q=0` means
/// "not acceptable" and excludes even via wildcard, per
/// RFC 9110. A wildcard on the offered side (`*/*`,
/// `text/*`) is a range, not a concrete format a peer
/// can send, so it is never chosen. Returns `None` when
/// nothing offered is acceptable.
pub fn negotiate_mime(
    accept_header: &str,
    offered: &[&str],
) -> Result<Option<NegotiatedMime>, String> {
    if offered.len() > MAX_FORMAT_ENTRIES {
        return Err(format!("offered list exceeds {MAX_FORMAT_ENTRIES} entries"));
    }
    let accept = parse_accept(accept_header)?;
    let offered_mimes: Vec<MimeType> = offered
        .iter()
        .map(|o| canonicalize_mime(o))
        .collect::<Result<_, _>>()?;
    let mut best: Option<(u32, u32, usize)> = None; // (quality, specificity, index)
    let mut refused = Vec::new();
    for (idx, mime) in offered_mimes.iter().enumerate() {
        // Wildcard offered formats are ranges, not
        // concrete formats: never negotiated, never
        // reported refused.
        if mime.essence.ends_with("/*") {
            continue;
        }
        // Most specific matching range decides quality.
        let mut chosen: Option<(u32, u32)> = None; // (specificity, quality)
        for entry in &accept {
            let spec = range_matches(&entry.range, mime);
            if spec == u32::MAX {
                continue;
            }
            // Most specific range wins; on a specificity
            // tie the lowest quality wins, so a duplicated
            // range cannot override an explicit q=0
            // refusal (`text/plain;q=0, text/plain;q=1`).
            match chosen {
                None => chosen = Some((spec, entry.quality_milli)),
                Some((s, _)) if spec > s => chosen = Some((spec, entry.quality_milli)),
                Some((s, q)) if spec == s && entry.quality_milli < q => {
                    chosen = Some((spec, entry.quality_milli));
                }
                _ => {}
            }
        }
        match chosen {
            Some((_, 0)) => refused.push(mime.essence.clone()),
            Some((spec, quality)) => {
                let candidate = (quality, spec, idx);
                let better = match best {
                    None => true,
                    Some((bq, bs, _)) => quality > bq || (quality == bq && spec > bs),
                };
                if better {
                    best = Some(candidate);
                }
            }
            None => {}
        }
    }
    Ok(
        best.map(|(quality_milli, _, offered_index)| NegotiatedMime {
            offered_index,
            mime: offered_mimes[offered_index].clone(),
            quality_milli,
            refused,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalisation_and_aliases() {
        assert_eq!(
            canonicalize_mime("UTF8_STRING").unwrap().essence,
            "text/plain"
        );
        assert_eq!(
            canonicalize_mime("Text/Plain; Charset=UTF8")
                .unwrap()
                .render(),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            canonicalize_mime("application/x-rtf").unwrap().essence,
            "application/rtf"
        );
        assert!(same_format("image/jpg", "image/jpeg"));
        assert!(!same_format("text/plain", "text/html"));
        assert!(canonicalize_mime("not-a-mime").is_err());
        assert!(canonicalize_mime("text/").is_err());
        assert!(canonicalize_mime("*/plain").is_err());
        assert!(canonicalize_mime("text/plain; charset").is_err());
        assert!(canonicalize_mime("text/plain; charset=utf-8; charset=ascii").is_err());
        assert!(canonicalize_mime("").is_err());
    }

    #[test]
    fn extensions() {
        assert_eq!(extension_for("image/png"), Some("png"));
        assert_eq!(mime_for_extension(".JPG"), Some("image/jpeg"));
        assert_eq!(mime_for_extension("md"), Some("text/markdown"));
        assert_eq!(mime_for_extension("xyzzy"), None);
        assert_eq!(extension_for("application/x-unknown"), None);
    }

    #[test]
    fn accept_parsing() {
        let entries = parse_accept("text/html, text/plain;q=0.8, */*;q=0.1").unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].quality_milli, 1000);
        assert_eq!(entries[1].quality_milli, 800);
        assert!(parse_accept("text/plain;q=2").is_err());
        assert!(parse_accept("text/plain;q=abc").is_err());
        assert!(parse_accept("").is_err());
    }

    #[test]
    fn negotiation_rules() {
        let offered = ["text/plain", "text/html", "image/png"];
        let best = negotiate_mime("text/html, text/*;q=0.5", &offered)
            .unwrap()
            .unwrap();
        assert_eq!(best.mime.essence, "text/html");
        // q=0 excludes even though wildcard would allow.
        let best = negotiate_mime("*/*;q=0.5, image/png;q=0", &offered)
            .unwrap()
            .unwrap();
        assert_ne!(best.mime.essence, "image/png");
        assert_eq!(best.refused, vec!["image/png".to_string()]);
        // Nothing acceptable.
        assert!(negotiate_mime("application/pdf", &offered)
            .unwrap()
            .is_none());
        // Alias on the offered side.
        let best = negotiate_mime("text/plain", &["UTF8_STRING"])
            .unwrap()
            .unwrap();
        assert_eq!(best.mime.essence, "text/plain");
        // Specificity beats order at equal quality.
        let best = negotiate_mime("text/*, text/html", &["text/plain", "text/html"])
            .unwrap()
            .unwrap();
        assert_eq!(best.mime.essence, "text/html");
    }
}
