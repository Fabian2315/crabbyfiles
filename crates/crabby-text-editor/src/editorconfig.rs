//! `.editorconfig` support (Leap-5): parse, glob-match and
//! resolve EditorConfig files, then apply the resolved
//! settings to text. Pure logic — the caller supplies file
//! contents (nearest directory first), so this module never
//! walks the filesystem itself.
//!
//! Implemented per the EditorConfig spec:
//! - INI-ish format, `;`/`#` comments, `key = value` or
//!   `key : value`, keys/values case-insensitive, `unset`
//!   removes a property, `root = true` in the preamble stops
//!   the upward search.
//! - Section globs: `*` (no `/`), `**` (any), `?`, `[abc]`,
//!   `[!abc]`, `[a-z]`, `{s1,s2}` alternation, `{n1..n2}`
//!   numeric ranges, `\` escapes. A pattern with no `/`
//!   matches the basename at any depth under the config's
//!   directory; a pattern with `/` is anchored there.
//! - Later sections override earlier ones; nearer files
//!   override farther ones.
//!
//! Hostile-input rules: byte/section/property caps, brace
//! expansion capped, glob matching is a bounded DP (no
//! exponential backtracking on `*a*a*a*…` patterns), invalid
//! property values are ignored with a warning, never fatal.

use crate::analysis::convert_line_endings;
use crate::encoding::LineEnding;
use std::collections::BTreeMap;

/// Cap on one `.editorconfig` file's size.
pub const MAX_EDITORCONFIG_BYTES: usize = 256 * 1024;
/// Cap on sections in one file.
pub const MAX_SECTIONS: usize = 512;
/// Cap on properties in one section.
pub const MAX_PROPERTIES_PER_SECTION: usize = 256;
/// Cap on a section glob's length in chars.
pub const MAX_GLOB_CHARS: usize = 512;
/// Cap on brace-expansion alternatives for one glob.
pub const MAX_GLOB_EXPANSIONS: usize = 128;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EditorConfigSection {
    pub glob: String,
    /// Lowercased key → lowercased value, in file order.
    pub properties: Vec<(String, String)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EditorConfig {
    pub root: bool,
    pub sections: Vec<EditorConfigSection>,
    /// Non-fatal problems (malformed lines), for display.
    pub warnings: Vec<String>,
}

fn strip_inline_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    for i in 1..bytes.len() {
        if (bytes[i] == b';' || bytes[i] == b'#')
            && (bytes[i - 1] == b' ' || bytes[i - 1] == b'\t')
            && bytes[i - 1] != b'\\'
        {
            return line[..i].trim_end();
        }
    }
    line
}

/// Parse one `.editorconfig` file's text. Only cap violations
/// are errors; malformed lines become warnings.
pub fn parse_editorconfig(text: &str) -> Result<EditorConfig, String> {
    if text.len() > MAX_EDITORCONFIG_BYTES {
        return Err(format!(
            ".editorconfig exceeds {MAX_EDITORCONFIG_BYTES} bytes"
        ));
    }
    // A UTF-8 BOM is common from Windows editors.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut config = EditorConfig::default();
    let mut current: Option<EditorConfigSection> = None;
    for (idx, raw_line) in text.lines().enumerate() {
        let lineno = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            // The glob may itself contain ']' (character
            // classes), so the section ends at the last ']'.
            let Some(end) = line.rfind(']') else {
                config
                    .warnings
                    .push(format!("line {lineno}: section header has no closing ]"));
                continue;
            };
            if let Some(section) = current.take() {
                config.sections.push(section);
            }
            if config.sections.len() >= MAX_SECTIONS {
                return Err(".editorconfig has too many sections".into());
            }
            let glob = line[1..end].trim().to_string();
            if glob.chars().count() > MAX_GLOB_CHARS {
                config
                    .warnings
                    .push(format!("line {lineno}: glob too long, section ignored"));
                current = Some(EditorConfigSection {
                    glob: String::new(),
                    properties: Vec::new(),
                });
            } else {
                current = Some(EditorConfigSection {
                    glob,
                    properties: Vec::new(),
                });
            }
            continue;
        }
        let line = strip_inline_comment(line);
        let Some(sep) = line.find(['=', ':']) else {
            config
                .warnings
                .push(format!("line {lineno}: expected key = value"));
            continue;
        };
        let key = line[..sep].trim().to_lowercase();
        let value = line[sep + 1..].trim().to_lowercase();
        if key.is_empty() {
            config.warnings.push(format!("line {lineno}: empty key"));
            continue;
        }
        match &mut current {
            None => {
                if key == "root" {
                    config.root = value == "true";
                }
                // Other preamble keys are not part of the spec.
            }
            Some(section) => {
                if section.properties.len() >= MAX_PROPERTIES_PER_SECTION {
                    return Err(".editorconfig section has too many properties".into());
                }
                section.properties.push((key, value));
            }
        }
    }
    if let Some(section) = current.take() {
        config.sections.push(section);
    }
    Ok(config)
}

// --- Glob matching -------------------------------------------------

/// Expand `{a,b}` alternation and `{n1..n2}` ranges.
/// Returns `None` when expansion would exceed the cap (the
/// glob then matches nothing rather than exploding).
fn expand_braces(pattern: &str) -> Option<Vec<String>> {
    let chars: Vec<char> = pattern.chars().collect();
    // Find the first unescaped '{' with a matching '}'.
    let mut open = None;
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' => i += 1,
            '{' => {
                open = Some(i);
                break;
            }
            _ => {}
        }
        i += 1;
    }
    let Some(open) = open else {
        return Some(vec![pattern.to_string()]);
    };
    let mut depth = 0usize;
    let mut close = None;
    for (j, &c) in chars.iter().enumerate().skip(open) {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(j);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(close) = close else {
        return Some(vec![pattern.to_string()]); // literal '{'
    };
    let inner: String = chars[open + 1..close].iter().collect();
    let prefix: String = chars[..open].iter().collect();
    let suffix: String = chars[close + 1..].iter().collect();
    // Split inner on top-level commas.
    let mut alternatives: Vec<String> = Vec::new();
    let mut depth = 0usize;
    let mut part = String::new();
    let mut inner_chars = inner.chars().peekable();
    while let Some(c) = inner_chars.next() {
        match c {
            '\\' => {
                part.push(c);
                if let Some(next) = inner_chars.next() {
                    part.push(next);
                }
            }
            '{' => {
                depth += 1;
                part.push(c);
            }
            '}' => {
                depth = depth.saturating_sub(1);
                part.push(c);
            }
            ',' if depth == 0 => {
                alternatives.push(std::mem::take(&mut part));
            }
            _ => part.push(c),
        }
    }
    alternatives.push(part);
    if alternatives.len() == 1 {
        // Maybe a numeric range {n1..n2}.
        if let Some((lo, hi)) = inner.split_once("..") {
            if let (Ok(lo_n), Ok(hi_n)) = (lo.parse::<i64>(), hi.parse::<i64>()) {
                let (lo_n, hi_n) = if lo_n <= hi_n {
                    (lo_n, hi_n)
                } else {
                    (hi_n, lo_n)
                };
                // Checked: an extreme span (i64::MIN..=i64::MAX)
                // overflows hi-lo — panic in debug, and in
                // release a wrapped negative that slipped past
                // the cap into an unbounded collect.
                match hi_n.checked_sub(lo_n) {
                    Some(span) if span <= 256 => {}
                    _ => return None,
                }
                // Zero-padding follows the wider endpoint.
                let width = lo.len().max(hi.len());
                let pad = lo.starts_with('0') || hi.starts_with('0');
                alternatives = (lo_n..=hi_n)
                    .map(|n| {
                        if pad && n >= 0 {
                            format!("{n:0width$}")
                        } else {
                            n.to_string()
                        }
                    })
                    .collect();
            } else {
                return Some(vec![pattern.to_string()]); // literal
            }
        } else {
            return Some(vec![pattern.to_string()]); // literal {x}
        }
    }
    let mut out = Vec::new();
    for alt in alternatives {
        let combined = format!("{prefix}{alt}{suffix}");
        for expanded in expand_braces(&combined)? {
            out.push(expanded);
            if out.len() > MAX_GLOB_EXPANSIONS {
                return None;
            }
        }
    }
    Some(out)
}

#[derive(Clone, Debug)]
enum Token {
    Lit(char),
    Star,
    StarStar,
    Quest,
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

fn tokenize(pattern: &str) -> Vec<Token> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' if i + 1 < chars.len() => {
                tokens.push(Token::Lit(chars[i + 1]));
                i += 2;
            }
            '*' => {
                if i + 1 < chars.len() && chars[i + 1] == '*' {
                    tokens.push(Token::StarStar);
                    i += 2;
                    // Collapse runs of stars.
                    while i < chars.len() && chars[i] == '*' {
                        i += 1;
                    }
                } else {
                    tokens.push(Token::Star);
                    i += 1;
                }
            }
            '?' => {
                tokens.push(Token::Quest);
                i += 1;
            }
            '[' => {
                // [abc], [!abc], [a-z]; a ']' first is literal.
                let mut j = i + 1;
                let negated = j < chars.len() && chars[j] == '!';
                if negated {
                    j += 1;
                }
                let mut ranges = Vec::new();
                if j < chars.len() && chars[j] == ']' {
                    ranges.push((']', ']'));
                    j += 1;
                }
                let mut closed = false;
                while j < chars.len() {
                    if chars[j] == ']' {
                        closed = true;
                        break;
                    }
                    let lo = if chars[j] == '\\' && j + 1 < chars.len() {
                        j += 1;
                        chars[j]
                    } else {
                        chars[j]
                    };
                    if j + 2 < chars.len() && chars[j + 1] == '-' && chars[j + 2] != ']' {
                        ranges.push((lo, chars[j + 2]));
                        j += 3;
                    } else {
                        ranges.push((lo, lo));
                        j += 1;
                    }
                }
                if closed && !ranges.is_empty() {
                    tokens.push(Token::Class { negated, ranges });
                    i = j + 1;
                } else {
                    tokens.push(Token::Lit('['));
                    i += 1;
                }
            }
            c => {
                tokens.push(Token::Lit(c));
                i += 1;
            }
        }
    }
    tokens
}

fn token_matches(token: &Token, c: char) -> bool {
    match token {
        Token::Lit(l) => *l == c,
        Token::Quest => c != '/',
        Token::Class { negated, ranges } => {
            if c == '/' && !ranges.iter().any(|&(lo, hi)| lo <= '/' && '/' <= hi) {
                return false;
            }
            let inside = ranges.iter().any(|&(lo, hi)| lo <= c && c <= hi);
            inside != *negated
        }
        Token::Star | Token::StarStar => false, // handled by DP
    }
}

/// Bounded DP wildcard match: O(tokens × chars), no
/// backtracking blowup on hostile patterns.
fn wildcard_match(pattern: &str, text: &str, budget: &mut usize) -> bool {
    let tokens = tokenize(pattern);
    let chars: Vec<char> = text.chars().collect();
    if tokens.len() > MAX_GLOB_CHARS + 64 || chars.len() > 4096 {
        return false;
    }
    // Charge DP cells to the caller's aggregate budget: the
    // per-glob caps multiply (sections x brace expansions x
    // path length) into billions of cells without one.
    let cells = (tokens.len() + 1) * (chars.len() + 1);
    if cells > *budget {
        *budget = 0;
        return false;
    }
    *budget -= cells;
    // dp[t][c] = tokens[..t] matches chars[..c]
    let (nt, nc) = (tokens.len(), chars.len());
    let mut dp = vec![false; (nt + 1) * (nc + 1)];
    let at = |t: usize, c: usize| t * (nc + 1) + c;
    dp[at(0, 0)] = true;
    for t in 1..=nt {
        dp[at(t, 0)] = matches!(tokens[t - 1], Token::Star | Token::StarStar) && dp[at(t - 1, 0)];
    }
    for t in 1..=nt {
        for c in 1..=nc {
            dp[at(t, c)] = match &tokens[t - 1] {
                Token::Star => dp[at(t - 1, c)] || (chars[c - 1] != '/' && dp[at(t, c - 1)]),
                Token::StarStar => dp[at(t - 1, c)] || dp[at(t, c - 1)],
                token => dp[at(t - 1, c - 1)] && token_matches(token, chars[c - 1]),
            };
        }
    }
    dp[at(nt, nc)]
}

/// Does an EditorConfig section glob match `rel_path` (the
/// target path relative to the config file's directory,
/// `/`-separated)?
pub fn glob_match(pattern: &str, rel_path: &str) -> bool {
    // One glob: 128 expansions x variants, each DP bounded.
    let mut budget = 2_000_000usize;
    glob_match_budgeted(pattern, rel_path, &mut budget)
}

fn glob_match_budgeted(pattern: &str, rel_path: &str, budget: &mut usize) -> bool {
    let pattern = pattern.trim();
    if pattern.is_empty() || pattern.chars().count() > MAX_GLOB_CHARS {
        return false;
    }
    let rel = rel_path.replace('\\', "/");
    let rel = rel.strip_prefix("./").unwrap_or(&rel);
    let Some(expansions) = expand_braces(pattern) else {
        return false;
    };
    for expanded in &expansions {
        if *budget == 0 {
            return false;
        }
        // `**/` and `/**/` also match zero directories, and a
        // trailing `/**` matches the directory itself.
        let mut variants = vec![expanded.clone()];
        if let Some(stripped) = expanded.strip_prefix("**/") {
            variants.push(stripped.to_string());
        }
        if expanded.contains("/**/") {
            variants.push(expanded.replace("/**/", "/"));
        }
        if let Some(stripped) = expanded.strip_suffix("/**") {
            variants.push(stripped.to_string());
        }
        // Anchoring is decided by the expanded pattern, not
        // the zero-directory variant: `src/**` must not start
        // matching a basename `src` elsewhere just because its
        // stripped variant has no slash.
        let anchored = expanded.contains('/');
        let matched = variants.iter().any(|variant| {
            if anchored {
                let variant = variant.strip_prefix('/').unwrap_or(variant);
                wildcard_match(variant, rel, budget)
            } else {
                let base = rel.rsplit('/').next().unwrap_or(rel);
                wildcard_match(variant, base, budget)
            }
        });
        if matched {
            return true;
        }
    }
    false
}

// --- Resolution ----------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcIndentStyle {
    Space,
    Tab,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ResolvedSettings {
    /// All resolved properties (lowercased), including ones
    /// this editor does not interpret.
    pub properties: BTreeMap<String, String>,
    pub indent_style: Option<EcIndentStyle>,
    pub indent_size: Option<usize>,
    pub tab_width: Option<usize>,
    pub end_of_line: Option<LineEnding>,
    pub charset: Option<String>,
    pub trim_trailing_whitespace: Option<bool>,
    pub insert_final_newline: Option<bool>,
    /// `None` = unset; `Some(None)` = `off`.
    pub max_line_length: Option<Option<usize>>,
    pub warnings: Vec<String>,
}

fn parse_usize(value: &str, key: &str, warnings: &mut Vec<String>) -> Option<usize> {
    match value.parse::<usize>() {
        Ok(n) if (1..=64).contains(&n) => Some(n),
        _ => {
            warnings.push(format!("invalid {key} value {value:?} ignored"));
            None
        }
    }
}

fn parse_bool(value: &str, key: &str, warnings: &mut Vec<String>) -> Option<bool> {
    match value {
        "true" => Some(true),
        "false" => Some(false),
        _ => {
            warnings.push(format!("invalid {key} value {value:?} ignored"));
            None
        }
    }
}

/// Resolve settings for `target_path` from config files given
/// nearest-directory-first as `(directory, file_text)` pairs.
/// Files whose directory does not contain the target are
/// skipped; the search stops after a `root = true` file.
pub fn resolve_editorconfig(
    files_nearest_first: &[(&str, &str)],
    target_path: &str,
) -> Result<ResolvedSettings, String> {
    let target = target_path.replace('\\', "/");
    // Collect applicable (relative path, config), nearest first.
    let mut applicable: Vec<(String, EditorConfig)> = Vec::new();
    for (dir, text) in files_nearest_first {
        let dir = dir.replace('\\', "/");
        let dir = dir.trim_end_matches('/');
        let rel = if dir.is_empty() {
            Some(target.clone())
        } else {
            target
                .strip_prefix(dir)
                .and_then(|rest| rest.strip_prefix('/'))
                .map(|rest| rest.to_string())
        };
        let Some(rel) = rel else { continue };
        let config = parse_editorconfig(text)?;
        let is_root = config.root;
        applicable.push((rel, config));
        if is_root {
            break;
        }
    }
    // Apply farthest first so nearer files/sections win.
    let mut properties: BTreeMap<String, String> = BTreeMap::new();
    let mut warnings: Vec<String> = Vec::new();
    // Aggregate glob-work budget across every file/section/
    // expansion, plus a cache so identical globs match once.
    let mut glob_budget = 8_000_000usize;
    let mut glob_cache: std::collections::HashMap<(String, String), bool> =
        std::collections::HashMap::new();
    let mut budget_warned = false;
    for (rel, config) in applicable.iter().rev() {
        warnings.extend(config.warnings.iter().cloned());
        for section in &config.sections {
            let key = (section.glob.clone(), rel.clone());
            let matched = match glob_cache.get(&key) {
                Some(&m) => m,
                None => {
                    let m = glob_match_budgeted(&section.glob, rel, &mut glob_budget);
                    if glob_budget == 0 && !budget_warned {
                        budget_warned = true;
                        warnings.push(
                            "glob matching budget exhausted; remaining sections treated as non-matching"
                                .to_string(),
                        );
                    }
                    glob_cache.insert(key, m);
                    m
                }
            };
            if !matched {
                continue;
            }
            for (key, value) in &section.properties {
                if value == "unset" {
                    properties.remove(key);
                } else {
                    properties.insert(key.clone(), value.clone());
                }
            }
        }
    }
    let mut settings = ResolvedSettings {
        properties,
        warnings,
        ..Default::default()
    };
    let props = settings.properties.clone();
    if let Some(v) = props.get("indent_style") {
        settings.indent_style = match v.as_str() {
            "space" => Some(EcIndentStyle::Space),
            "tab" => Some(EcIndentStyle::Tab),
            _ => {
                settings
                    .warnings
                    .push(format!("invalid indent_style value {v:?} ignored"));
                None
            }
        };
    }
    if let Some(v) = props.get("tab_width") {
        settings.tab_width = parse_usize(v, "tab_width", &mut settings.warnings);
    }
    if let Some(v) = props.get("indent_size") {
        settings.indent_size = if v == "tab" {
            settings.tab_width
        } else {
            parse_usize(v, "indent_size", &mut settings.warnings)
        };
    }
    if let Some(v) = props.get("end_of_line") {
        settings.end_of_line = match v.as_str() {
            "lf" => Some(LineEnding::Lf),
            "crlf" => Some(LineEnding::CrLf),
            "cr" => Some(LineEnding::Cr),
            _ => {
                settings
                    .warnings
                    .push(format!("invalid end_of_line value {v:?} ignored"));
                None
            }
        };
    }
    settings.charset = props.get("charset").cloned();
    if let Some(v) = props.get("trim_trailing_whitespace") {
        settings.trim_trailing_whitespace =
            parse_bool(v, "trim_trailing_whitespace", &mut settings.warnings);
    }
    if let Some(v) = props.get("insert_final_newline") {
        settings.insert_final_newline =
            parse_bool(v, "insert_final_newline", &mut settings.warnings);
    }
    if let Some(v) = props.get("max_line_length") {
        settings.max_line_length = if v == "off" {
            Some(None)
        } else {
            match v.parse::<usize>() {
                Ok(n) if n >= 1 => Some(Some(n)),
                _ => {
                    settings
                        .warnings
                        .push(format!("invalid max_line_length value {v:?} ignored"));
                    // Ignored means unset, not `off`.
                    None
                }
            }
        };
    }
    Ok(settings)
}

/// 0-based numbers of lines longer than `max` chars (capped
/// list; the count is exact).
pub fn long_lines(text: &str, max: usize) -> (Vec<usize>, usize) {
    const MAX_REPORTED: usize = 500;
    let mut out = Vec::new();
    let mut total = 0usize;
    for (idx, line) in text.lines().enumerate() {
        if line.chars().count() > max {
            total += 1;
            if out.len() < MAX_REPORTED {
                out.push(idx);
            }
        }
    }
    (out, total)
}

/// Apply the mechanical settings to `text`: trailing-
/// whitespace trim, indent-style conversion of leading
/// whitespace, final-newline insert/remove, line-ending
/// conversion. `max_line_length` and `charset` are report /
/// save-time concerns and are not applied here. Indent
/// conversion assumes the existing indent step is
/// `indent_size` (or `tab_width`, default 4): leading tabs
/// become that many spaces, or leading space runs become one
/// tab per full step with the remainder kept as spaces.
pub fn apply_editorconfig(text: &str, settings: &ResolvedSettings) -> String {
    let step = settings
        .indent_size
        .or(settings.tab_width)
        .unwrap_or(4)
        .clamp(1, 64);
    // Split into (content, original terminator) segments,
    // recognising CRLF, LF and lone CR. `str::lines()` plus
    // a "\n" join normalised every ending to LF and deleted
    // a single-newline document outright, so apply with no
    // mechanical settings was not the identity (proof24).
    // Preserving each terminator makes no-settings apply
    // exact, and settings that do not mention line endings
    // no longer rewrite them as a side effect.
    let mut segments: Vec<(&str, &str)> = Vec::new();
    {
        let bytes = text.as_bytes();
        let mut start = 0usize;
        let mut i = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'\r' if bytes.get(i + 1) == Some(&b'\n') => {
                    segments.push((&text[start..i], "\r\n"));
                    i += 2;
                    start = i;
                }
                b'\r' => {
                    segments.push((&text[start..i], "\r"));
                    i += 1;
                    start = i;
                }
                b'\n' => {
                    segments.push((&text[start..i], "\n"));
                    i += 1;
                    start = i;
                }
                _ => i += 1,
            }
        }
        if start < text.len() {
            segments.push((&text[start..], ""));
        }
    }
    let mut lines: Vec<(String, &str)> = segments
        .into_iter()
        .map(|(content, terminator)| {
            let mut line = content.to_string();
            if let Some(style) = settings.indent_style {
                let indent_len = line.len() - line.trim_start_matches([' ', '\t']).len();
                let (indent, rest) = line.split_at(indent_len);
                if !rest.is_empty() {
                    let converted = match style {
                        EcIndentStyle::Space => indent.replace('\t', &" ".repeat(step)),
                        EcIndentStyle::Tab => {
                            // Visual width of the existing indent.
                            let mut width = 0usize;
                            for c in indent.chars() {
                                width += if c == '\t' { step - (width % step) } else { 1 };
                            }
                            format!("{}{}", "\t".repeat(width / step), " ".repeat(width % step))
                        }
                    };
                    line = format!("{converted}{rest}");
                }
            }
            if settings.trim_trailing_whitespace == Some(true) {
                line = line.trim_end_matches([' ', '\t']).to_string();
            }
            (line, terminator)
        })
        .collect();
    match settings.insert_final_newline {
        Some(false) => {
            // Drop trailing empty lines, then the final
            // terminator itself.
            while lines.last().is_some_and(|(l, _)| l.is_empty()) {
                lines.pop();
            }
            if let Some(last) = lines.last_mut() {
                last.1 = "";
            }
        }
        Some(true) => {
            // An already-terminated document (including the
            // single-newline document "\n") is left alone;
            // an unterminated one gains a terminator in the
            // document's own style. Empty stays empty.
            let style = lines
                .iter()
                .rev()
                .map(|(_, t)| *t)
                .find(|t| !t.is_empty())
                .unwrap_or("\n");
            if let Some(last) = lines.last_mut() {
                if last.1.is_empty() {
                    last.1 = style;
                }
            }
        }
        None => {}
    }
    let mut out = String::with_capacity(text.len());
    for (line, terminator) in &lines {
        out.push_str(line);
        out.push_str(terminator);
    }
    if let Some(eol) = settings.end_of_line {
        out = convert_line_endings(&out, eol).0;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_root_sections_comments() {
        let config = parse_editorconfig(
            "# comment\nroot = true\n\n[*]\nindent_style = space\nindent_size = 2 ; two\n\n[*.md]\ntrim_trailing_whitespace = false\n",
        )
        .unwrap();
        assert!(config.root);
        assert_eq!(config.sections.len(), 2);
        assert_eq!(config.sections[0].glob, "*");
        assert!(config.sections[0]
            .properties
            .contains(&("indent_size".into(), "2".into())));
        // Colon separator + case folding + BOM.
        let config =
            parse_editorconfig("\u{feff}ROOT: TRUE\n[*.RS]\nIndent_Style = TAB\n").unwrap();
        assert!(config.root);
        assert_eq!(
            config.sections[0].properties,
            vec![("indent_style".to_string(), "tab".to_string())]
        );
        // Malformed lines warn, not fail.
        let config = parse_editorconfig("[*\nnot a pair\n[*]\nx = y\n").unwrap();
        assert_eq!(config.warnings.len(), 2);
    }

    #[test]
    fn glob_basics() {
        assert!(glob_match("*", "file.txt"));
        assert!(glob_match("*", "deep/nested/file.txt")); // basename
        assert!(!glob_match("*.txt", "file.rs"));
        assert!(glob_match("*.{rs,toml}", "Cargo.toml"));
        assert!(!glob_match("*.{rs,toml}", "Cargo.lock"));
        assert!(glob_match("src/*.rs", "src/main.rs"));
        assert!(!glob_match("src/*.rs", "src/deep/main.rs"));
        assert!(!glob_match("src/*.rs", "other/main.rs"));
        assert!(glob_match("src/**/*.rs", "src/deep/main.rs"));
        assert!(glob_match("src/**/*.rs", "src/main.rs")); // zero dirs
        assert!(glob_match("**/*.rs", "main.rs"));
        assert!(glob_match("/Makefile", "Makefile"));
        assert!(!glob_match("/Makefile", "sub/Makefile"));
        assert!(glob_match("file?.txt", "file1.txt"));
        assert!(!glob_match("file?.txt", "file12.txt"));
        assert!(glob_match("[abc].txt", "b.txt"));
        assert!(!glob_match("[!abc].txt", "b.txt"));
        assert!(glob_match("[a-z].txt", "q.txt"));
        assert!(glob_match("lib/{a,b}/{x,y}.rs", "lib/b/y.rs"));
        assert!(glob_match("file{1..3}.txt", "file2.txt"));
        assert!(!glob_match("file{1..3}.txt", "file4.txt"));
        assert!(glob_match("file{01..03}.txt", "file02.txt"));
        assert!(glob_match("literal\\*.txt", "literal*.txt"));
        assert!(glob_match("src/**", "src/deep/file.rs"));
        assert!(!glob_match("src/**", "other/src"));
        assert!(!glob_match("", "x"));
        // Hostile pattern: DP, not exponential backtracking.
        let hostile = "*a".repeat(40) + "*b";
        assert!(!glob_match(&hostile, &"a".repeat(200)));
        // Expansion bomb refuses.
        let bomb = "{a,b}".repeat(10);
        assert!(!glob_match(&bomb, "aaaaaaaaaa"));
    }

    #[test]
    fn resolve_precedence_root_and_unset() {
        let root_cfg =
            "root = true\n[*]\nindent_style = space\nindent_size = 4\nmax_line_length = 100\n";
        let near_cfg = "[*.rs]\nindent_size = 2\n[*.md]\nmax_line_length = unset\n";
        let far_cfg = "[*]\nindent_size = 8\ncharset = utf-8\n";
        let files = [("/repo/src", near_cfg), ("/repo", root_cfg), ("/", far_cfg)];
        let settings = resolve_editorconfig(&files, "/repo/src/main.rs").unwrap();
        assert_eq!(settings.indent_style, Some(EcIndentStyle::Space));
        assert_eq!(settings.indent_size, Some(2)); // nearer wins
        assert_eq!(settings.max_line_length, Some(Some(100)));
        // root=true stopped the search: far charset not seen.
        assert_eq!(settings.charset, None);
        let md = resolve_editorconfig(&files, "/repo/src/readme.md").unwrap();
        assert_eq!(md.max_line_length, None); // unset
        assert_eq!(md.indent_size, Some(4));
        // A config whose directory does not contain the target
        // is skipped.
        let settings = resolve_editorconfig(&[("/elsewhere", near_cfg)], "/repo/main.rs").unwrap();
        assert!(settings.properties.is_empty());
    }

    #[test]
    fn typed_values_and_warnings() {
        let cfg = "[*]\nindent_size = tab\ntab_width = 8\nend_of_line = crlf\ninsert_final_newline = true\nmax_line_length = off\ntrim_trailing_whitespace = maybe\nbogus_key = kept\n";
        let settings = resolve_editorconfig(&[("/r", cfg)], "/r/f.txt").unwrap();
        assert_eq!(settings.indent_size, Some(8));
        assert_eq!(settings.end_of_line, Some(LineEnding::CrLf));
        assert_eq!(settings.insert_final_newline, Some(true));
        assert_eq!(settings.max_line_length, Some(None));
        assert_eq!(settings.trim_trailing_whitespace, None);
        assert_eq!(
            settings.properties.get("bogus_key").map(|s| s.as_str()),
            Some("kept")
        );
        assert_eq!(settings.warnings.len(), 1);
    }

    #[test]
    fn apply_settings_mechanically() {
        let cfg = "[*]\nindent_style = space\nindent_size = 2\ntrim_trailing_whitespace = true\ninsert_final_newline = true\nend_of_line = lf\n";
        let settings = resolve_editorconfig(&[("/r", cfg)], "/r/f.txt").unwrap();
        assert_eq!(
            apply_editorconfig("\tlet x = 1;   \n\t\tlet y = 2;", &settings),
            "  let x = 1;\n    let y = 2;\n"
        );
        let cfg = "[*]\nindent_style = tab\nindent_size = 4\ninsert_final_newline = false\n";
        let settings = resolve_editorconfig(&[("/r", cfg)], "/r/f.txt").unwrap();
        assert_eq!(
            apply_editorconfig("    a\n        b\n      c\n\n\n", &settings),
            "\ta\n\t\tb\n\t  c"
        );
        // CRLF conversion.
        let cfg = "[*]\nend_of_line = crlf\n";
        let settings = resolve_editorconfig(&[("/r", cfg)], "/r/f.txt").unwrap();
        assert_eq!(apply_editorconfig("a\nb\n", &settings), "a\r\nb\r\n");
        // Empty stays empty even with insert_final_newline.
        let cfg = "[*]\ninsert_final_newline = true\n";
        let settings = resolve_editorconfig(&[("/r", cfg)], "/r/f.txt").unwrap();
        assert_eq!(apply_editorconfig("", &settings), "");
    }

    #[test]
    fn long_lines_report() {
        let (lines, total) = long_lines("short\na very long line here\nok\nanother long one\n", 10);
        assert_eq!(lines, vec![1, 3]);
        assert_eq!(total, 2);
    }

    #[test]
    fn caps_refuse() {
        let big = "x".repeat(MAX_EDITORCONFIG_BYTES + 1);
        assert!(parse_editorconfig(&big).is_err());
        let many = "[*]\n".repeat(MAX_SECTIONS + 2);
        assert!(parse_editorconfig(&many).is_err());
    }
    #[test]
    fn proof3_extreme_numeric_range_refused_not_overflow() {
        // Span exceeds i64::MAX: hi-lo overflowed (panic in debug,
        // wrap-to-negative then unbounded collect in release).
        assert!(!glob_match(
            "x{-9223372036854775808..9223372036854775807}",
            "x0"
        ));
        assert!(!glob_match(
            "x{9223372036854775807..-9223372036854775808}",
            "x0"
        ));
        assert!(!glob_match("x{-9223372036854775808..0}", "x0"));
        // Ordinary ranges still expand.
        assert!(glob_match("x{-2..2}", "x-1"));
        assert!(glob_match("x{01..03}", "x02"));
    }

    #[test]
    fn proof10_resolve_aggregate_glob_budget_and_invalid_max_line_length() {
        // Caps multiplied: 512 sections x 128 brace expansions
        // x a 4090-char rel path ran billions of DP cells with
        // no aggregate budget across sections/expansions.
        let mut cfg = String::new();
        for i in 0..512 {
            cfg.push_str(&format!(
                "[x{i}/{{a,b}}{{a,b}}{{a,b}}{{a,b}}{{a,b}}{{a,b}}{{a,b}}/*.rs]\nindent_size = 2\n"
            ));
        }
        let target = format!("/r/{}/file.rs", "d".repeat(4080));
        let start = std::time::Instant::now();
        let settings = resolve_editorconfig(&[("/r", &cfg)], &target).unwrap();
        assert!(settings.properties.is_empty());
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "resolve took {:?}",
            start.elapsed()
        );
        // An invalid max_line_length was indistinguishable from
        // `off` (Some(None)) despite the "ignored" warning.
        let settings =
            resolve_editorconfig(&[("/r", "[*.rs]\nmax_line_length = banana\n")], "/r/a.rs")
                .unwrap();
        assert_eq!(settings.max_line_length, None);
    }
}
