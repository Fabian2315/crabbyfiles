//! Leap-14 smart-paste transformations: the cleanups a
//! paste actually wants, as pure text transforms with a
//! counts-only change report.
//!
//! `paste` plans *whether* a paste is safe for a target;
//! this module performs the *rewrites*:
//!
//! * URL tracking-parameter stripping (`utm_*`, click ids,
//!   share tokens) plus redirect unwrapping
//!   (`?url=`/`?u=`/`?redirect=` wrappers, depth-capped,
//!   scheme-checked so a wrapper cannot smuggle
//!   `javascript:` out);
//! * code dedent (common-indent removal, tab-aware) and
//!   reindent (tabs<->spaces, width change) preserving
//!   relative structure and blank lines;
//! * paragraph unwrap (hard-wrapped prose -> one line per
//!   paragraph, list/code fences left alone) and wrap at a
//!   column width on word boundaries;
//! * quote/dash normalisation both ways (smart -> ASCII
//!   for code/terminals, ASCII -> smart for prose);
//! * a small pipeline runner applying named steps in
//!   order, reporting per-step change counts — never the
//!   content — so the audit trail stays clean.
//!
//! Privacy: sensitive inputs/entries refused before any
//! transform; URL userinfo (embedded credentials) is
//! stripped and counted, never echoed. Caps and
//! char-boundary safety throughout; no panics.

use crate::model::{looks_sensitive, secret_key_strength, Entry};

/// Input byte cap.
pub const MAX_SMART_INPUT_BYTES: usize = 512 * 1024;
/// Lines processed.
pub const MAX_SMART_LINES: usize = 20_000;
/// Pipeline steps.
pub const MAX_PIPELINE_STEPS: usize = 16;
/// Redirect-unwrap depth cap. One layer is the norm;
/// a small explicit cap stops nested `?url=` chains from
/// recursing without bound (stack overflow on hostile
/// input) while tolerating double-wrapped share links.
pub const MAX_REDIRECT_DEPTH: usize = 3;
/// Wrap width bounds.
pub const MIN_WRAP_WIDTH: usize = 20;
pub const MAX_WRAP_WIDTH: usize = 200;

fn guard(input: &str) -> Result<(), String> {
    if input.len() > MAX_SMART_INPUT_BYTES {
        return Err("input exceeds smart-paste byte cap".into());
    }
    if looks_sensitive(input) {
        return Err("sensitive content is refused".into());
    }
    Ok(())
}

/// Line-based transforms refuse over-cap line counts
/// outright: silently truncating at the cap would lose
/// every line past it while reporting success.
fn guard_lines(input: &str) -> Result<(), String> {
    // Byte cap already bounds this scan.
    if input.lines().count() > MAX_SMART_LINES {
        return Err("input exceeds smart-paste line cap".into());
    }
    Ok(())
}

// ---------------------------------------------------------------- URLs

/// Query parameters that exist only to track/share.
const TRACKING_PARAMS: &[&str] = &[
    "fbclid",
    "gclid",
    "dclid",
    "gbraid",
    "wbraid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "igshid",
    "igsh",
    "si",
    "feature",
    "ref_src",
    "ref_url",
    "s",
    "spm",
    "scm",
    "_hsenc",
    "_hsmi",
    "hsa_acc",
    "hsa_cam",
    "hsa_grp",
    "hsa_ad",
    "hsa_src",
    "hsa_tgt",
    "hsa_kw",
    "hsa_mt",
    "hsa_net",
    "hsa_ver",
    "yclid",
    "ymclid",
    "rb_clickid",
    "s_cid",
    "vero_id",
    "wickedid",
    "oly_anon_id",
    "oly_enc_id",
    "__s",
    "trk",
    "trkCampaign",
    "trk_msg",
    "trk_module",
    "trk_sid",
    "mkt_tok",
    "assetType",
    "assetId",
    "recipientId",
    "campaignId",
    "sendId",
];

/// Query parameter names that name a secret outright in
/// URL context, beyond what `secret_key_strength` claims
/// for a bare word: `?key=` (API keys ride there),
/// `?sig=`/`?signature=` (signed URLs), `?session=`
/// (session ids), `?pwd=`/`?pass=`, one-time codes and
/// CSRF tokens. A plain value (`huntertwo`) is still the
/// secret, so the name alone refuses the URL, matching
/// the existing `api_key=`/`token=` contract. Ordinary
/// names (`page`, `q`, `id`, `sort`) are untouched.
fn is_secret_param(name: &str) -> bool {
    let normalised: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect();
    matches!(
        normalised.as_str(),
        "key"
            | "sig"
            | "signature"
            | "session"
            | "sessionid"
            | "sessid"
            | "sid"
            | "auth"
            | "pwd"
            | "pass"
            | "passwd"
            | "password"
            | "otp"
            | "pin"
            | "cvv"
            | "cvc"
            | "jwt"
            | "bearer"
            | "cookie"
            | "csrf"
            | "xsrf"
            | "csrftoken"
            | "xsrftoken"
            | "credential"
            | "credentials"
    ) || secret_key_strength(name).is_some()
}

/// Path segments that label the following segment as a
/// secret (`/password/<value>`, `/reset/<token>`): the
/// value need not look secret-shaped on its own.
fn path_carries_secret(path: &str) -> bool {
    let segments: Vec<String> = path
        .split('/')
        .map(|s| percent_decode(s, false).to_ascii_lowercase())
        .collect();
    segments.windows(2).any(|pair| {
        !pair[1].is_empty()
            && matches!(
                pair[0].as_str(),
                "password"
                    | "passwd"
                    | "pwd"
                    | "reset"
                    | "password-reset"
                    | "reset-password"
                    | "token"
                    | "secret"
                    | "otp"
                    | "session"
                    | "key"
                    | "sig"
                    | "signature"
                    | "credential"
                    | "credentials"
                    | "magic"
                    | "invite"
            )
    })
}

/// Split a query string on `&` and `;` (both are
/// parameter separators in the wild), keeping the
/// separator that preceded each pair so kept pairs
/// rebuild with their original spelling.
fn split_query(query: &str) -> Vec<(Option<char>, &str)> {
    let mut pairs = Vec::new();
    let mut sep = None;
    let mut start = 0;
    for (i, c) in query.char_indices() {
        if c == '&' || c == ';' {
            pairs.push((sep, &query[start..i]));
            sep = Some(c);
            start = i + 1;
        }
    }
    pairs.push((sep, &query[start..]));
    pairs
}

fn is_tracking_param(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("utm_")
        || lower.starts_with("pk_")
        || lower.starts_with("mtm_")
        || lower.starts_with("hsa_")
        || TRACKING_PARAMS.iter().any(|p| p.eq_ignore_ascii_case(name))
}

/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for CleanedUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CleanedUrl")
            .field("url_bytes", &self.url.len())
            .field("removed_params", &self.removed_params)
            .field("stripped_userinfo", &self.stripped_userinfo)
            .field("unwrapped_redirect", &self.unwrapped_redirect)
            .finish()
    }
}

#[derive(Clone, PartialEq)]
pub struct CleanedUrl {
    pub url: String,
    pub removed_params: usize,
    pub stripped_userinfo: bool,
    pub unwrapped_redirect: bool,
}

/// Percent-decode one component; invalid sequences pass
/// through. `+` is a space only in query context.
fn percent_decode(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                if let Ok(n) = u8::from_str_radix(hex, 16) {
                    out.push(n);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

/// Clean one URL: strip tracking params and userinfo,
/// unwrap redirect layers up to `MAX_REDIRECT_DEPTH`.
/// Non-URL input is an error;
/// only http/https survive unwrapping.
pub fn clean_url(input: &str) -> Result<CleanedUrl, String> {
    clean_url_depth(input, 0)
}

fn clean_url_depth(input: &str, depth: usize) -> Result<CleanedUrl, String> {
    if input.len() > MAX_SMART_INPUT_BYTES {
        return Err("input exceeds smart-paste byte cap".into());
    }
    let trimmed = input.trim();
    let (scheme, rest) = trimmed.split_once("://").ok_or("not an absolute URL")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err("only http/https URLs are cleaned".into());
    }
    // Split authority / path / query / fragment.
    let (authority_path, fragment) = match rest.split_once('#') {
        Some((a, f)) => (a, Some(f.to_string())),
        None => (rest, None),
    };
    let (authority_path, query) = match authority_path.split_once('?') {
        Some((a, q)) => (a, Some(q.to_string())),
        None => (authority_path, None),
    };
    let (authority, path) = match authority_path.find('/') {
        Some(p) => (&authority_path[..p], &authority_path[p..]),
        None => (authority_path, ""),
    };
    if authority.is_empty() {
        return Err("URL has no host".into());
    }
    let (host, stripped_userinfo) = match authority.rsplit_once('@') {
        Some((_, host)) => (host, true),
        None => (authority, false),
    };
    if host.is_empty() || host.contains(char::is_whitespace) {
        return Err("URL has no valid host".into());
    }

    // Redirect unwrapping: a lone url/u/redirect/target
    // param whose decoded value is itself an http(s) URL.
    // "Lone" is enforced: with other parameters present
    // the URL is a real page that merely carries a
    // redirect-shaped parameter, and unwrapping would
    // silently replace its host with an attacker-chosen
    // one.
    if let Some(q) = &query {
        let pairs: Vec<&str> = split_query(q)
            .into_iter()
            .map(|(_, p)| p)
            .filter(|p| !p.is_empty())
            .collect();
        for pair in pairs.iter().filter(|_| pairs.len() == 1) {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            if matches!(
                name.to_ascii_lowercase().as_str(),
                "url" | "u" | "redirect" | "target" | "dest" | "destination" | "next"
            ) {
                let decoded = percent_decode(value, false);
                let lower = decoded.to_ascii_lowercase();
                if lower.starts_with("http://") || lower.starts_with("https://") {
                    if depth >= MAX_REDIRECT_DEPTH {
                        return Err("redirect nesting exceeds depth cap".into());
                    }
                    let inner = clean_url_depth(&decoded, depth + 1)?;
                    return Ok(CleanedUrl {
                        url: inner.url,
                        removed_params: inner.removed_params + 1,
                        stripped_userinfo: stripped_userinfo || inner.stripped_userinfo,
                        unwrapped_redirect: true,
                    });
                }
            }
        }
    }

    let mut removed = 0usize;
    let mut kept_secret = false;
    let kept_query = query.as_ref().and_then(|q| {
        // `;` separates parameters just as `&` does
        // (`?a=1;utm_source=x`): splitting only on `&`
        // kept the tracking pair glued to its neighbour.
        let mut kept = String::new();
        for (sep, pair) in split_query(q) {
            if pair.is_empty() {
                continue;
            }
            let name = pair.split('=').next().unwrap_or("");
            let decoded_name = percent_decode(name, true);
            if is_tracking_param(&decoded_name) {
                removed += 1;
                continue;
            }
            // A secret riding in a kept parameter must
            // not pass. The value is checked, and a
            // parameter whose (decoded) name itself names
            // a secret (`api_key=hunter2x`, `key=…`,
            // `sig=…`, `session=…`) refuses outright: the
            // value alone reads benign precisely because
            // the name carries the meaning. Checking every
            // pair whole would flag ordinary long values
            // (`url=javascript:…`) as long mixed tokens.
            let value = pair.split_once('=').map(|(_, v)| v).unwrap_or("");
            if looks_sensitive(&percent_decode(value, true)) || is_secret_param(&decoded_name) {
                kept_secret = true;
            }
            if !kept.is_empty() {
                kept.push(sep.unwrap_or('&'));
            }
            kept.push_str(pair);
        }
        if kept.is_empty() {
            None
        } else {
            Some(kept)
        }
    });

    if kept_secret {
        return Err("sensitive content is refused".into());
    }
    // Secrets also ride in the path and fragment
    // (`/reset/<token>`, `#access_token=…`); the query
    // check above never sees them. Checked per component
    // (percent-decoded) for the same reason as query
    // values: the whole-URL detector flags long URLs.
    if looks_sensitive(&percent_decode(path, true))
        || path_carries_secret(path)
        || fragment.as_deref().is_some_and(|f| {
            looks_sensitive(&percent_decode(f, true))
                // Secret-named fragment pairs
                // (`#session=huntertwo`) are query params
                // by another spelling; plain anchors
                // (`#section-2`) carry no `=` and pass.
                || split_query(f).into_iter().any(|(_, pair)| {
                    pair.split_once('=').is_some_and(|(name, value)| {
                        !value.is_empty()
                            && is_secret_param(&percent_decode(name, true))
                    })
                })
        })
    {
        return Err("sensitive content is refused".into());
    }
    let mut url = format!("{scheme}://{host}{path}");
    if let Some(q) = kept_query {
        url.push('?');
        url.push_str(&q);
    }
    if let Some(f) = fragment {
        // Fragments like #:~:text= are share-highlight
        // tracking; drop those, keep real anchors.
        if !f.starts_with(":~:") {
            url.push('#');
            url.push_str(&f);
        } else {
            removed += 1;
        }
    }
    Ok(CleanedUrl {
        url,
        removed_params: removed,
        stripped_userinfo,
        unwrapped_redirect: false,
    })
}

/// Clean every bare URL found in text (whitespace-delimited
/// http/https tokens), leaving prose untouched. Returns
/// the text and how many URLs changed.
pub fn clean_urls_in_text(input: &str) -> Result<(String, usize), String> {
    guard(input)?;
    let mut changed = 0usize;
    let mut out = String::with_capacity(input.len());
    for token in split_keep_whitespace(input) {
        // Wrapped URLs (`[x](https://…)`, `"https://…"`,
        // `<https://…>`) are cleaned too: peel the
        // wrapper prefix, clean, and re-wrap.
        // Scheme matching is case-insensitive: a wrapped
        // `HTTPS://…` URL is cleaned like the lowercase
        // form. ASCII lowercasing preserves byte offsets.
        let lowered = token.to_ascii_lowercase();
        let prefix_len = lowered
            .find("http://")
            .or_else(|| lowered.find("https://"))
            .filter(|at| {
                let prefix = &token[..*at];
                let lower_prefix = prefix.to_ascii_lowercase();
                prefix
                    .chars()
                    .all(|c| matches!(c, '[' | '(' | '<' | '"' | '\'' | '`'))
                    // Markdown link destination: `[label](url)`.
                    || (prefix.starts_with('[') && prefix.ends_with("]("))
                    // Attribute / CSS wrappers:
                    // `href="url"`, `src='url'`, `url(url)`.
                    // The attribute name is a plain word and
                    // the wrapper ends at the quote/paren
                    // that opens the value, so prose glued
                    // to a scheme (`xhttps://…`) stays
                    // untouched.
                    || ((lower_prefix.ends_with("=\"")
                        || lower_prefix.ends_with("='")
                        || lower_prefix.ends_with('='))
                        && lower_prefix
                            .trim_end_matches(['=', '"', '\''])
                            .chars()
                            .all(|c| {
                                c.is_ascii_alphanumeric()
                                    || matches!(c, '-' | '_' | '<' | '/')
                            })
                        && lower_prefix
                            .trim_end_matches(['=', '"', '\''])
                            .chars()
                            .any(|c| c.is_ascii_alphabetic()))
                    || (lower_prefix.ends_with('(')
                        && lower_prefix[..lower_prefix.len() - 1]
                            .chars()
                            .all(|c| {
                                c.is_ascii_alphanumeric()
                                    || matches!(c, '-' | '_')
                            })
                        && lower_prefix.len() > 1)
            })
            .unwrap_or(0);
        let (prefix, token) = token.split_at(prefix_len);
        out.push_str(prefix);
        let trimmed = token.trim_end_matches(['.', ',', ';', ')', ']', '>', '"', '\'']);
        let suffix = &token[trimmed.len()..];
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            match clean_url(trimmed) {
                Ok(cleaned) => {
                    if cleaned.url != trimmed {
                        changed += 1;
                    }
                    out.push_str(&cleaned.url);
                    out.push_str(suffix);
                    continue;
                }
                Err(_) => {
                    // Never pass a refused URL through
                    // verbatim: it may carry userinfo or a
                    // sensitive kept parameter. Redact it.
                    changed += 1;
                    out.push_str("[url-redacted]");
                    out.push_str(suffix);
                    continue;
                }
            }
        }
        out.push_str(token);
    }
    Ok((out, changed))
}

fn split_keep_whitespace(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_ws = input.starts_with(char::is_whitespace);
    for (i, c) in input.char_indices() {
        let ws = c.is_whitespace();
        if ws != in_ws {
            parts.push(&input[start..i]);
            start = i;
            in_ws = ws;
        }
    }
    if start < input.len() {
        parts.push(&input[start..]);
    }
    parts
}

// ---------------------------------------------------------------- indent

fn leading_indent(line: &str) -> &str {
    let end = line
        .char_indices()
        .find(|(_, c)| *c != ' ' && *c != '\t')
        .map(|(i, _)| i)
        .unwrap_or(line.len());
    &line[..end]
}

/// Visual width of an indent string, tab = to next
/// multiple of `tab_width`.
fn indent_width(indent: &str, tab_width: usize) -> usize {
    let mut col = 0usize;
    for c in indent.chars() {
        match c {
            '\t' => col += tab_width - (col % tab_width),
            _ => col += 1,
        }
    }
    col
}

#[derive(Clone, Debug, PartialEq)]
pub struct IndentReport {
    pub lines: usize,
    pub common_indent: usize,
    pub tab_indented: usize,
    pub space_indented: usize,
    pub mixed: bool,
}

pub fn indent_report(input: &str) -> Result<IndentReport, String> {
    guard(input)?;
    guard_lines(input)?;
    let mut report = IndentReport {
        lines: 0,
        common_indent: usize::MAX,
        tab_indented: 0,
        space_indented: 0,
        mixed: false,
    };
    for line in input.lines() {
        if line.trim().is_empty() {
            continue;
        }
        report.lines += 1;
        let indent = leading_indent(line);
        if indent.contains('\t') && indent.contains(' ') {
            report.mixed = true;
        }
        if indent.starts_with('\t') {
            report.tab_indented += 1;
        } else if indent.starts_with(' ') {
            report.space_indented += 1;
        }
        report.common_indent = report.common_indent.min(indent_width(indent, 4));
    }
    if report.lines == 0 {
        report.common_indent = 0;
    }
    Ok(report)
}

/// Remove the common leading indentation from every
/// non-blank line. Returns (text, columns removed).
pub fn dedent(input: &str) -> Result<(String, usize), String> {
    guard(input)?;
    guard_lines(input)?;
    let report = indent_report(input)?;
    let common = report.common_indent;
    if common == 0 {
        return Ok((input.to_string(), 0));
    }
    let mut out = String::with_capacity(input.len());
    for (i, line) in input.lines().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        if line.trim().is_empty() {
            continue; // blank lines become truly empty
        }
        // Strip `common` visual columns of indent.
        let indent = leading_indent(line);
        let mut col = 0usize;
        let mut cut = 0usize;
        for (j, c) in indent.char_indices() {
            if col >= common {
                break;
            }
            let w = if c == '\t' { 4 - (col % 4) } else { 1 };
            col += w;
            cut = j + c.len_utf8();
            if col > common {
                // Overshot via a tab: pad back the excess.
                out.push_str(&" ".repeat(col - common));
                break;
            }
        }
        out.push_str(&line[cut..]);
    }
    if input.ends_with('\n') {
        out.push('\n');
    }
    Ok((out, common))
}

/// Reindent: convert leading indentation to `width`-space
/// units (or tabs when `use_tabs`), assuming source levels
/// are `from_width` columns (auto-detected as the smallest
/// nonzero indent when 0). Relative structure preserved.
pub fn reindent(
    input: &str,
    from_width: usize,
    to_width: usize,
    use_tabs: bool,
) -> Result<String, String> {
    guard(input)?;
    guard_lines(input)?;
    if !(1..=16).contains(&to_width) {
        return Err("target indent width out of range".into());
    }
    let from = if from_width == 0 {
        let mut smallest = usize::MAX;
        for line in input.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let w = indent_width(leading_indent(line), 4);
            if w > 0 {
                smallest = smallest.min(w);
            }
        }
        if smallest == usize::MAX {
            4
        } else {
            smallest
        }
    } else if (1..=16).contains(&from_width) {
        from_width
    } else {
        return Err("source indent width out of range".into());
    };
    let mut out = String::with_capacity(input.len());
    for (i, line) in input.lines().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        if line.trim().is_empty() {
            continue;
        }
        let indent = leading_indent(line);
        let cols = indent_width(indent, from.max(1));
        let levels = cols / from;
        let remainder = cols % from;
        if use_tabs {
            out.push_str(&"\t".repeat(levels));
            out.push_str(&" ".repeat(remainder));
        } else {
            out.push_str(&" ".repeat(levels * to_width + remainder));
        }
        out.push_str(&line[indent.len()..]);
    }
    if input.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

// ---------------------------------------------------------------- wrap / unwrap

fn looks_like_list_or_code(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("- ")
        || t.starts_with("* ")
        || t.starts_with("+ ")
        || t.starts_with("> ")
        || t.starts_with("```")
        || t.starts_with('#')
        || (t.chars().next().is_some_and(|c| c.is_ascii_digit())
            && t.contains(". ")
            && t.split(". ")
                .next()
                .is_some_and(|n| n.chars().all(|c| c.is_ascii_digit())))
        || line.starts_with("    ")
        || line.starts_with('\t')
}

/// Join hard-wrapped prose lines into paragraphs. Blank
/// lines, list items, headings, quotes and indented code
/// break paragraphs and pass through untouched.
pub fn unwrap_paragraphs(input: &str) -> Result<(String, usize), String> {
    guard(input)?;
    guard_lines(input)?;
    let mut out: Vec<String> = Vec::new();
    let mut joins = 0usize;
    let mut in_fence = false;
    for line in input.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            out.push(line.to_string());
            continue;
        }
        if in_fence || line.trim().is_empty() || looks_like_list_or_code(line) {
            out.push(line.to_string());
            continue;
        }
        match out.last_mut() {
            Some(prev)
                if !prev.trim().is_empty()
                    && !looks_like_list_or_code(prev)
                    && !prev.trim_start().starts_with("```") =>
            {
                // Hyphenated wrap: "exam-\nple" rejoins bare.
                if prev.ends_with('-')
                    && prev.chars().nth_back(1).is_some_and(|c| c.is_alphabetic())
                    && line.chars().next().is_some_and(|c| c.is_lowercase())
                {
                    prev.pop();
                    prev.push_str(line.trim());
                } else {
                    prev.push(' ');
                    prev.push_str(line.trim());
                }
                joins += 1;
            }
            _ => out.push(line.trim().to_string()),
        }
    }
    let joined = out.join("\n");
    // Hyphen-joining can assemble a secret the input
    // guard could not see (`ghp_abcdefg-\nhij…`); the
    // output must be re-checked, not just the input.
    if looks_sensitive(&joined) {
        return Err("sensitive content is refused".into());
    }
    Ok((joined, joins))
}

/// Wrap prose lines at `width` columns on word boundaries.
/// Long words are never split; list/code lines pass
/// through. Width is in characters, not bytes.
pub fn wrap_paragraphs(input: &str, width: usize) -> Result<String, String> {
    guard(input)?;
    guard_lines(input)?;
    if !(MIN_WRAP_WIDTH..=MAX_WRAP_WIDTH).contains(&width) {
        return Err("wrap width out of range".into());
    }
    let mut out: Vec<String> = Vec::new();
    for line in input.lines() {
        if line.trim().is_empty() || looks_like_list_or_code(line) {
            out.push(line.to_string());
            continue;
        }
        let mut cur = String::new();
        let mut cur_len = 0usize;
        for word in line.split_whitespace() {
            let wlen = word.chars().count();
            if cur_len == 0 {
                cur.push_str(word);
                cur_len = wlen;
            } else if cur_len + 1 + wlen <= width {
                cur.push(' ');
                cur.push_str(word);
                cur_len += 1 + wlen;
            } else {
                out.push(std::mem::take(&mut cur));
                cur.push_str(word);
                cur_len = wlen;
            }
        }
        out.push(cur);
    }
    Ok(out.join("\n"))
}

// ---------------------------------------------------------------- quotes

/// Smart punctuation -> ASCII (for code/terminals).
/// Returns (text, replacements).
pub fn ascii_punctuation(input: &str) -> Result<(String, usize), String> {
    guard(input)?;
    let mut out = String::with_capacity(input.len());
    let mut n = 0usize;
    for c in input.chars() {
        let rep: Option<&str> = match c {
            '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}' => Some("'"),
            '\u{201c}' | '\u{201d}' | '\u{201e}' => Some("\""),
            '\u{2013}' | '\u{2014}' | '\u{2015}' => Some("-"),
            '\u{2026}' => Some("..."),
            '\u{00a0}' | '\u{2007}' | '\u{202f}' => Some(" "),
            '\u{00ab}' | '\u{00bb}' => Some("\""),
            _ => None,
        };
        match rep {
            Some(r) => {
                out.push_str(r);
                n += 1;
            }
            None => out.push(c),
        }
    }
    Ok((out, n))
}

/// ASCII quotes/dashes -> smart punctuation (for prose).
/// Apostrophes between letters curl; quotes alternate
/// open/close by context. Code fences are left alone.
pub fn smart_punctuation(input: &str) -> Result<(String, usize), String> {
    guard(input)?;
    let mut out = String::with_capacity(input.len());
    let mut n = 0usize;
    let chars: Vec<char> = input.chars().collect();
    let mut in_fence = false;
    let mut line_start = true;
    for (i, &c) in chars.iter().enumerate() {
        if line_start && chars[i..].starts_with(&['`', '`', '`']) {
            in_fence = !in_fence;
        }
        line_start = c == '\n';
        if in_fence {
            out.push(c);
            continue;
        }
        let prev = if i > 0 { Some(chars[i - 1]) } else { None };
        let next = chars.get(i + 1).copied();
        match c {
            '\'' => {
                let between_letters = prev.is_some_and(|p| p.is_alphanumeric())
                    && next.is_some_and(|x| x.is_alphanumeric());
                let opening = prev.is_none_or(|p| p.is_whitespace() || p == '(' || p == '"');
                out.push(if between_letters || !opening {
                    '\u{2019}'
                } else {
                    '\u{2018}'
                });
                n += 1;
            }
            '"' => {
                let opening = prev.is_none_or(|p| p.is_whitespace() || p == '(' || p == '\u{2018}');
                out.push(if opening { '\u{201c}' } else { '\u{201d}' });
                n += 1;
            }
            '-' if next == Some('-') && prev != Some('-') => {
                out.push('\u{2014}');
                n += 1;
            }
            '-' if prev == Some('-') => {
                // Second dash of "--" already emitted as em.
            }
            '.' if next == Some('.') && chars.get(i + 2) == Some(&'.') && prev != Some('.') => {
                out.push('\u{2026}');
                n += 1;
            }
            '.' if prev == Some('.') => {}
            _ => out.push(c),
        }
    }
    Ok((out, n))
}

// ---------------------------------------------------------------- pipeline

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmartStep {
    CleanUrls,
    Dedent,
    ReindentSpaces,
    ReindentTabs,
    Unwrap,
    Wrap72,
    AsciiPunctuation,
    SmartPunctuation,
    TrimTrailingWhitespace,
}

impl SmartStep {
    pub fn token(self) -> &'static str {
        match self {
            SmartStep::CleanUrls => "clean-urls",
            SmartStep::Dedent => "dedent",
            SmartStep::ReindentSpaces => "reindent-spaces",
            SmartStep::ReindentTabs => "reindent-tabs",
            SmartStep::Unwrap => "unwrap",
            SmartStep::Wrap72 => "wrap-72",
            SmartStep::AsciiPunctuation => "ascii-punctuation",
            SmartStep::SmartPunctuation => "smart-punctuation",
            SmartStep::TrimTrailingWhitespace => "trim-trailing",
        }
    }

    pub fn from_token(token: &str) -> Option<SmartStep> {
        [
            SmartStep::CleanUrls,
            SmartStep::Dedent,
            SmartStep::ReindentSpaces,
            SmartStep::ReindentTabs,
            SmartStep::Unwrap,
            SmartStep::Wrap72,
            SmartStep::AsciiPunctuation,
            SmartStep::SmartPunctuation,
            SmartStep::TrimTrailingWhitespace,
        ]
        .into_iter()
        .find(|s| s.token() == token)
    }

    fn apply(self, input: &str) -> Result<(String, usize), String> {
        match self {
            SmartStep::CleanUrls => clean_urls_in_text(input),
            SmartStep::Dedent => dedent(input),
            SmartStep::ReindentSpaces => {
                let out = reindent(input, 0, 4, false)?;
                Ok((out.clone(), usize::from(out != input)))
            }
            SmartStep::ReindentTabs => {
                let out = reindent(input, 0, 4, true)?;
                Ok((out.clone(), usize::from(out != input)))
            }
            SmartStep::Unwrap => unwrap_paragraphs(input),
            SmartStep::Wrap72 => {
                let out = wrap_paragraphs(input, 72)?;
                Ok((out.clone(), usize::from(out != input)))
            }
            SmartStep::AsciiPunctuation => ascii_punctuation(input),
            SmartStep::SmartPunctuation => smart_punctuation(input),
            SmartStep::TrimTrailingWhitespace => {
                guard_lines(input)?;
                let mut changed = 0usize;
                let lines: Vec<&str> = input
                    .lines()
                    .take(MAX_SMART_LINES)
                    .map(|l| {
                        let t = l.trim_end();
                        if t.len() != l.len() {
                            changed += 1;
                        }
                        t
                    })
                    .collect();
                Ok((lines.join("\n"), changed))
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct PipelineReport {
    /// (step token, change count) — never content.
    pub steps: Vec<(&'static str, usize)>,
    pub input_bytes: usize,
    pub output_bytes: usize,
}

pub fn run_pipeline(input: &str, steps: &[SmartStep]) -> Result<(String, PipelineReport), String> {
    guard(input)?;
    if steps.len() > MAX_PIPELINE_STEPS {
        return Err("too many pipeline steps".into());
    }
    let mut text = input.to_string();
    let mut report = PipelineReport {
        steps: Vec::new(),
        input_bytes: input.len(),
        output_bytes: 0,
    };
    for step in steps {
        let (next, changes) = step.apply(&text)?;
        // A step can assemble a secret from fragments the
        // input guard passed; never hand back output that
        // looks sensitive.
        if looks_sensitive(&next) {
            return Err("sensitive content is refused".into());
        }
        report.steps.push((step.token(), changes));
        text = next;
    }
    report.output_bytes = text.len();
    Ok((text, report))
}

/// Entry wrapper: sensitive entries refused (re-detected).
pub fn smart_transform_entry(
    entry: &Entry,
    steps: &[SmartStep],
) -> Result<(String, PipelineReport), String> {
    if entry.is_sensitive() {
        return Err("sensitive entries are refused".into());
    }
    run_pipeline(&entry.text, steps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{classify, Source};

    #[test]
    fn url_tracking_stripped() {
        let c =
            clean_url("https://example.com/page?utm_source=news&id=42&fbclid=abc#section").unwrap();
        assert_eq!(c.url, "https://example.com/page?id=42#section");
        assert_eq!(c.removed_params, 2);
        let c2 = clean_url("https://example.com/?utm_medium=x").unwrap();
        assert_eq!(c2.url, "https://example.com/");
        // Text fragment dropped, real anchor kept.
        let c3 = clean_url("https://example.com/a#:~:text=hello").unwrap();
        assert_eq!(c3.url, "https://example.com/a");
    }

    #[test]
    fn url_userinfo_and_redirect() {
        let c = clean_url("https://user:pass@example.com/x").unwrap();
        assert_eq!(c.url, "https://example.com/x");
        assert!(c.stripped_userinfo);
        let wrapped =
            "https://l.example.com/?url=https%3A%2F%2Freal.example.com%2Fa%3Futm_source%3Dx";
        let c2 = clean_url(wrapped).unwrap();
        assert_eq!(c2.url, "https://real.example.com/a");
        assert!(c2.unwrapped_redirect);
        // javascript: must never unwrap out.
        let evil = "https://l.example.com/?url=javascript%3Aalert(1)";
        let c3 = clean_url(evil).unwrap();
        assert!(!c3.url.starts_with("javascript:"));
        assert!(clean_url("ftp://example.com").is_err());
        assert!(clean_url("not a url").is_err());
    }

    #[test]
    fn urls_in_prose() {
        let (out, n) = clean_urls_in_text(
            "see https://example.com/a?utm_source=x&b=1, and https://example.com/c.",
        )
        .unwrap();
        assert_eq!(n, 1);
        assert!(out.contains("https://example.com/a?b=1,"));
        assert!(out.contains("https://example.com/c."));
    }

    #[test]
    fn dedent_and_reindent() {
        let code = "    fn main() {\n        let x = 1;\n    }\n";
        let (out, removed) = dedent(code).unwrap();
        assert_eq!(removed, 4);
        assert_eq!(out, "fn main() {\n    let x = 1;\n}\n");
        let tabs = "\tif a {\n\t\tb();\n\t}\n";
        let (out2, _) = dedent(tabs).unwrap();
        assert_eq!(out2, "if a {\n\tb();\n}\n");
        let spaces = reindent(tabs, 0, 2, false).unwrap();
        assert_eq!(spaces, "  if a {\n    b();\n  }\n");
        let back = reindent(&spaces, 0, 4, true).unwrap();
        assert_eq!(back, tabs);
        let report = indent_report("  a\n\tb\n").unwrap();
        assert_eq!(report.space_indented, 1);
        assert_eq!(report.tab_indented, 1);
    }

    #[test]
    fn unwrap_and_wrap() {
        let wrapped = "This is a long\nparagraph that was\nhard wrapped.\n\n- a list\n- stays\n";
        let (out, joins) = unwrap_paragraphs(wrapped).unwrap();
        assert_eq!(joins, 2);
        assert!(out.contains("This is a long paragraph that was hard wrapped."));
        assert!(out.contains("- a list\n- stays"));
        let (hyph, _) = unwrap_paragraphs("exam-\nple text").unwrap();
        assert_eq!(hyph, "example text");
        let long = "word ".repeat(30);
        let w = wrap_paragraphs(long.trim(), 40).unwrap();
        assert!(w.lines().all(|l| l.chars().count() <= 40));
        assert!(wrap_paragraphs("x", 5).is_err());
    }

    #[test]
    fn punctuation_both_ways() {
        let (ascii, n) = ascii_punctuation("“hello” — it’s…").unwrap();
        assert_eq!(ascii, "\"hello\" - it's...");
        assert_eq!(n, 5);
        let (smart, _) = smart_punctuation("\"hello\" -- it's fine...").unwrap();
        assert_eq!(smart, "“hello” — it’s fine…");
    }

    #[test]
    fn pipeline_counts_only() {
        let input = "    see https://example.com/?utm_source=x\n    done  \n";
        let (out, report) = run_pipeline(
            input,
            &[
                SmartStep::Dedent,
                SmartStep::CleanUrls,
                SmartStep::TrimTrailingWhitespace,
            ],
        )
        .unwrap();
        assert!(out.contains("https://example.com/"));
        assert_eq!(report.steps.len(), 3);
        assert_eq!(report.steps[1], ("clean-urls", 1));
        assert!(SmartStep::from_token("dedent").is_some());
        assert!(SmartStep::from_token("nope").is_none());
    }

    #[test]
    fn sensitive_and_hostile() {
        let secret = "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----";
        assert!(dedent(secret).is_err());
        assert!(clean_url(&format!("https://example.com/?x={secret}")).is_err());
        let entry = Entry {
            id: 1,
            text: secret.into(),
            kind: classify(secret),
            pinned: false,
            created_unix: 0,
            source: Source::Manual,
            sensitive: false, // cleared flag: re-detection must catch
            copy_count: 0,
        };
        assert!(smart_transform_entry(&entry, &[SmartStep::Dedent]).is_err());
        for s in [
            "https://",
            "https://?a=b",
            "https://example.com/%zz%2",
            "\t\t\t",
            "🎉🎉🎉 wrap me please 🎉🎉🎉 🎉🎉🎉",
            "\"\"\"'''---...",
        ] {
            let _ = clean_url(s);
            let _ = dedent(s);
            let _ = unwrap_paragraphs(s);
            let _ = wrap_paragraphs(s, 20);
            let _ = smart_punctuation(s);
            let _ = run_pipeline(s, &[SmartStep::CleanUrls, SmartStep::Unwrap]);
        }
    }

    #[test]
    fn nested_redirect_depth_capped() {
        // Percent-encode a wrapper layer by layer: without a
        // depth cap this recurses once per layer.
        let encode = |u: &str| {
            u.replace('%', "%25")
                .replace(':', "%3A")
                .replace('/', "%2F")
                .replace('?', "%3F")
                .replace('=', "%3D")
                .replace('&', "%26")
        };
        let mut url = "https://real.example.com/a".to_string();
        for _ in 0..MAX_REDIRECT_DEPTH {
            url = format!("https://l.example.com/?url={}", encode(&url));
        }
        // Exactly at the cap: unwraps fully.
        let c = clean_url(&url).unwrap();
        assert_eq!(c.url, "https://real.example.com/a");
        assert!(c.unwrapped_redirect);
        // Far past the cap: refused, not a stack overflow.
        let mut deep = "https://real.example.com/a".to_string();
        for _ in 0..200 {
            deep = format!("https://l.example.com/?url={}", encode(&deep));
        }
        assert!(clean_url(&deep).is_err());
    }

    #[test]
    fn over_line_cap_refused_not_truncated() {
        let many = "x\n".repeat(MAX_SMART_LINES + 1);
        assert!(dedent(&many).is_err());
        assert!(reindent(&many, 0, 4, false).is_err());
        assert!(unwrap_paragraphs(&many).is_err());
        assert!(wrap_paragraphs(&many, 72).is_err());
        assert!(indent_report(&many).is_err());
        assert!(run_pipeline(&many, &[SmartStep::TrimTrailingWhitespace]).is_err());
        // Exactly at the cap still works and loses nothing.
        let at_cap = "x\n".repeat(MAX_SMART_LINES);
        let (out, _) = unwrap_paragraphs(&at_cap).unwrap();
        assert_eq!(out.lines().count(), 1); // joined, not dropped
        let (out2, _) = dedent(&at_cap).unwrap();
        assert_eq!(out2.lines().count(), MAX_SMART_LINES);
    }

    #[test]
    fn refused_url_in_text_redacted_not_passed_through() {
        // Sensitive kept parameter: clean_url refuses, and
        // the original token must not survive in the text.
        let secret = "ghp_1234567890abcdefghij";
        let text = format!("see https://example.com/?x={secret} end");
        // Whole-input guard may refuse outright; either way
        // the secret never comes back.
        match clean_urls_in_text(&text) {
            Ok((out, n)) => {
                assert!(!out.contains(secret));
                assert!(out.contains("[url-redacted]"));
                assert_eq!(n, 1);
            }
            Err(_) => {}
        }
        // Malformed URL token: redacted, not passed through.
        let (out, n) = clean_urls_in_text("go https://?a=b now").unwrap();
        assert!(!out.contains("?a=b"));
        assert!(out.contains("[url-redacted]"));
        assert_eq!(n, 1);
        // Over-depth nested redirect in prose: redacted.
        let encode = |u: &str| {
            u.replace('%', "%25")
                .replace(':', "%3A")
                .replace('/', "%2F")
                .replace('?', "%3F")
                .replace('=', "%3D")
        };
        let mut deep = "https://real.example.com/a".to_string();
        for _ in 0..10 {
            deep = format!("https://l.example.com/?url={}", encode(&deep));
        }
        let (out2, n2) = clean_urls_in_text(&format!("see {deep} end")).unwrap();
        assert!(out2.contains("[url-redacted]"));
        assert!(!out2.contains("l.example.com"));
        assert_eq!(n2, 1);
    }
}
