//! Text transforms for clipboard entries: case conversion,
//! line operations, extraction, and encodings. Pure functions;
//! the GUI applies a transform by adding the result as a new
//! entry, so the original is never destroyed.
//!
//! Privacy: `apply` refuses sensitive entries outright. A
//! transform of a secret is still a secret, and results land
//! in history where they could be persisted; masking is
//! preserved by never producing the transformed secret at all.
//!
//! `apply` re-detects sensitivity from the text instead of
//! trusting the stored flag alone, so a hand-built entry with
//! the flag cleared still cannot be transformed.
//!
//! Honest limits: JSON minify validates with a strict
//! recursive-descent parser (depth-capped) and copies string,
//! number, and literal tokens verbatim; pretty-printing runs
//! the same validation, then structurally re-indents. Hex
//! decode accepts only an unseparated even-length hex string
//! (outer whitespace trimmed); embedded whitespace, `0x`
//! prefixes, and separators are refused as ambiguous. HTML stripping
//! removes tags and decodes the common entities; it is not a
//! sanitizer and must not be used as one.

use crate::model::{looks_sensitive, Entry};
use std::collections::HashSet;

/// Input cap for `apply_text` (entries themselves cap at
/// 256 KiB; this bounds direct library callers).
pub const MAX_TRANSFORM_INPUT_BYTES: usize = 1024 * 1024;
/// Output cap: expanding transforms (HTML escape, base64,
/// quoting) refuse rather than flooding history.
pub const MAX_TRANSFORM_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transform {
    Trim,
    Uppercase,
    Lowercase,
    TitleCase,
    SentenceCase,
    Slugify,
    SnakeCase,
    CamelCase,
    SortLines,
    DedupeLines,
    ReverseLines,
    StripHtml,
    ExtractUrls,
    ExtractEmails,
    ExtractNumbers,
    JsonPretty,
    JsonMinify,
    Base64Encode,
    Base64Decode,
    HexEncode,
    HexDecode,
    UrlEncode,
    UrlDecode,
    QuoteLines,
    MarkdownLink,
    PascalCase,
    ConstantCase,
    HtmlEscape,
    HtmlUnescape,
    Base64UrlEncode,
    Base64UrlDecode,
    RemoveBlankLines,
    TrimLines,
    JoinLines,
    NormalizeLineEndings,
    SortLinesNatural,
    StripAnsiEscapes,
    CollapseWhitespace,
    Rot13,
    LinesToJsonArray,
    JsonArrayToLines,
    ExtractIpAddresses,
    SortLinesByLength,
}

impl Transform {
    pub const ALL: [Transform; 43] = [
        Transform::Trim,
        Transform::Uppercase,
        Transform::Lowercase,
        Transform::TitleCase,
        Transform::SentenceCase,
        Transform::Slugify,
        Transform::SnakeCase,
        Transform::CamelCase,
        Transform::SortLines,
        Transform::DedupeLines,
        Transform::ReverseLines,
        Transform::StripHtml,
        Transform::ExtractUrls,
        Transform::ExtractEmails,
        Transform::ExtractNumbers,
        Transform::JsonPretty,
        Transform::JsonMinify,
        Transform::Base64Encode,
        Transform::Base64Decode,
        Transform::HexEncode,
        Transform::HexDecode,
        Transform::UrlEncode,
        Transform::UrlDecode,
        Transform::QuoteLines,
        Transform::MarkdownLink,
        Transform::PascalCase,
        Transform::ConstantCase,
        Transform::HtmlEscape,
        Transform::HtmlUnescape,
        Transform::Base64UrlEncode,
        Transform::Base64UrlDecode,
        Transform::RemoveBlankLines,
        Transform::TrimLines,
        Transform::JoinLines,
        Transform::NormalizeLineEndings,
        Transform::SortLinesNatural,
        Transform::StripAnsiEscapes,
        Transform::CollapseWhitespace,
        Transform::Rot13,
        Transform::LinesToJsonArray,
        Transform::JsonArrayToLines,
        Transform::ExtractIpAddresses,
        Transform::SortLinesByLength,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Transform::Trim => "Trim whitespace",
            Transform::Uppercase => "UPPERCASE",
            Transform::Lowercase => "lowercase",
            Transform::TitleCase => "Title Case",
            Transform::SentenceCase => "Sentence case",
            Transform::Slugify => "slugify",
            Transform::SnakeCase => "snake_case",
            Transform::CamelCase => "camelCase",
            Transform::SortLines => "Sort lines",
            Transform::DedupeLines => "Remove duplicate lines",
            Transform::ReverseLines => "Reverse lines",
            Transform::StripHtml => "Strip HTML tags",
            Transform::ExtractUrls => "Extract URLs",
            Transform::ExtractEmails => "Extract emails",
            Transform::ExtractNumbers => "Extract numbers",
            Transform::JsonPretty => "Pretty-print JSON",
            Transform::JsonMinify => "Minify JSON",
            Transform::Base64Encode => "Base64 encode",
            Transform::Base64Decode => "Base64 decode",
            Transform::HexEncode => "Hex encode",
            Transform::HexDecode => "Hex decode",
            Transform::UrlEncode => "URL encode",
            Transform::UrlDecode => "URL decode",
            Transform::QuoteLines => "Quote lines",
            Transform::MarkdownLink => "Markdown link",
            Transform::PascalCase => "PascalCase",
            Transform::ConstantCase => "CONSTANT_CASE",
            Transform::HtmlEscape => "HTML escape",
            Transform::HtmlUnescape => "HTML unescape",
            Transform::Base64UrlEncode => "Base64url encode",
            Transform::Base64UrlDecode => "Base64url decode",
            Transform::RemoveBlankLines => "Remove blank lines",
            Transform::TrimLines => "Trim each line",
            Transform::JoinLines => "Join lines",
            Transform::NormalizeLineEndings => "Normalize line endings (LF)",
            Transform::SortLinesNatural => "Sort lines (natural)",
            Transform::StripAnsiEscapes => "Strip ANSI escapes",
            Transform::CollapseWhitespace => "Collapse whitespace",
            Transform::Rot13 => "ROT13",
            Transform::LinesToJsonArray => "Lines to JSON array",
            Transform::JsonArrayToLines => "JSON array to lines",
            Transform::ExtractIpAddresses => "Extract IP addresses",
            Transform::SortLinesByLength => "Sort lines by length",
        }
    }
    /// Stable kebab-case token for pipeline specs and agent
    /// calls. Never rename: saved pipelines must keep parsing.
    pub fn name(self) -> &'static str {
        match self {
            Transform::Trim => "trim",
            Transform::Uppercase => "uppercase",
            Transform::Lowercase => "lowercase",
            Transform::TitleCase => "title-case",
            Transform::SentenceCase => "sentence-case",
            Transform::Slugify => "slugify",
            Transform::SnakeCase => "snake-case",
            Transform::CamelCase => "camel-case",
            Transform::SortLines => "sort-lines",
            Transform::DedupeLines => "dedupe-lines",
            Transform::ReverseLines => "reverse-lines",
            Transform::StripHtml => "strip-html",
            Transform::ExtractUrls => "extract-urls",
            Transform::ExtractEmails => "extract-emails",
            Transform::ExtractNumbers => "extract-numbers",
            Transform::JsonPretty => "json-pretty",
            Transform::JsonMinify => "json-minify",
            Transform::Base64Encode => "base64-encode",
            Transform::Base64Decode => "base64-decode",
            Transform::HexEncode => "hex-encode",
            Transform::HexDecode => "hex-decode",
            Transform::UrlEncode => "url-encode",
            Transform::UrlDecode => "url-decode",
            Transform::QuoteLines => "quote-lines",
            Transform::MarkdownLink => "markdown-link",
            Transform::PascalCase => "pascal-case",
            Transform::ConstantCase => "constant-case",
            Transform::HtmlEscape => "html-escape",
            Transform::HtmlUnescape => "html-unescape",
            Transform::Base64UrlEncode => "base64url-encode",
            Transform::Base64UrlDecode => "base64url-decode",
            Transform::RemoveBlankLines => "remove-blank-lines",
            Transform::TrimLines => "trim-lines",
            Transform::JoinLines => "join-lines",
            Transform::NormalizeLineEndings => "normalize-line-endings",
            Transform::SortLinesNatural => "sort-lines-natural",
            Transform::StripAnsiEscapes => "strip-ansi-escapes",
            Transform::CollapseWhitespace => "collapse-whitespace",
            Transform::Rot13 => "rot13",
            Transform::LinesToJsonArray => "lines-to-json-array",
            Transform::JsonArrayToLines => "json-array-to-lines",
            Transform::ExtractIpAddresses => "extract-ip-addresses",
            Transform::SortLinesByLength => "sort-lines-by-length",
        }
    }

    /// Parse a `name()` token. Case, spaces and underscores
    /// are normalised, so `Sort Lines`, `sort_lines` and
    /// `sort-lines` all name the same transform.
    pub fn from_name(name: &str) -> Option<Transform> {
        let normalised: String = name
            .trim()
            .to_ascii_lowercase()
            .chars()
            .map(|c| if matches!(c, ' ' | '_') { '-' } else { c })
            .collect();
        // A few short aliases people actually type.
        let normalised = match normalised.as_str() {
            "upper" | "upper-case" => "uppercase",
            "lower" | "lower-case" => "lowercase",
            "title" => "title-case",
            "snake" => "snake-case",
            "camel" => "camel-case",
            "pascal" => "pascal-case",
            "constant" => "constant-case",
            "slug" => "slugify",
            "dedupe" => "dedupe-lines",
            "sort" => "sort-lines",
            "reverse" => "reverse-lines",
            other => other,
        };
        Transform::ALL.into_iter().find(|t| t.name() == normalised)
    }
}

/// Pure encoders: input is sensitivity-checked, output is
/// not (an encoded form of ordinary text is a long blob
/// that merely looks key-shaped; encoding a secret never
/// happens because the input check refuses it).
fn is_encoder(transform: Transform) -> bool {
    matches!(
        transform,
        Transform::Base64Encode
            | Transform::Base64UrlEncode
            | Transform::HexEncode
            | Transform::UrlEncode
            | Transform::HtmlEscape
    )
}

/// Decoders/cleaners: the carrier itself may look
/// sensitive (a long base64/hex blob, ANSI gibberish), so
/// the input is not checked; the decoded/cleaned output
/// is, and a secret assignment coming out refuses.
fn is_decoder(transform: Transform) -> bool {
    matches!(
        transform,
        Transform::Base64Decode
            | Transform::Base64UrlDecode
            | Transform::HexDecode
            | Transform::UrlDecode
            | Transform::HtmlUnescape
            | Transform::StripHtml
            | Transform::StripAnsiEscapes
            | Transform::Rot13
    )
}

/// Apply to an entry, refusing sensitive entries (see module
/// docs). Errors name the problem; nothing is mutated.
pub fn apply(entry: &Entry, transform: Transform) -> Result<String, String> {
    // Length first: an over-cap forged entry is refused
    // from its size alone, never sensitivity-scanned
    // (the error must not be a sensitivity oracle).
    if entry.text.len() > MAX_TRANSFORM_INPUT_BYTES {
        return Err(format!(
            "input exceeds {} KiB transform cap",
            MAX_TRANSFORM_INPUT_BYTES / 1024
        ));
    }
    if entry.sensitive || looks_sensitive(&entry.text) {
        return Err("sensitive entries cannot be transformed".into());
    }
    let out = apply_text(&entry.text, transform)?;
    // The output is checked too, exactly as in the pipeline
    // path: an encoded secret (base64/hex/URL/HTML-entity/
    // ROT13/reversed) does not look sensitive on the way
    // in, and a single decode must not launder it into a
    // fresh, persistable entry. The refusal names the
    // transform, never the produced text. Pure encoders
    // are exempt: their input was checked, and an encoded
    // form of ordinary text is a long blob that merely
    // looks key-shaped.
    if !is_encoder(transform) && looks_sensitive(&out) {
        return Err(format!(
            "{} produced sensitive-looking text; refusing",
            transform.name()
        ));
    }
    Ok(out)
}

pub fn apply_text(text: &str, transform: Transform) -> Result<String, String> {
    // Proof round 2: the raw-text entry point carries the
    // same privacy rule as `apply`. It previously decoded
    // base64/hex/ROT13/HTML-entity/URL carriers straight
    // into a secret assignment and returned it, and would
    // slugify/snake-case a secret into a form the detector
    // no longer recognises. Sensitive in, or sensitive
    // out, refuses; the error names only the transform.
    // Decoders/cleaners check only the output (their
    // carrier may itself look key-shaped), encoders only
    // the input (their output blob merely looks key-shaped).
    // Length first, as in `apply`: no sensitivity scan
    // (or oracle) for text too large to transform at all.
    if text.len() > MAX_TRANSFORM_INPUT_BYTES {
        return Err(format!(
            "input exceeds {} KiB transform cap",
            MAX_TRANSFORM_INPUT_BYTES / 1024
        ));
    }
    if !is_decoder(transform) && looks_sensitive(text) {
        return Err(format!(
            "{} refused: sensitive text cannot be transformed",
            transform.name()
        ));
    }
    let out = match transform {
        Transform::Trim => text.trim().to_string(),
        Transform::Uppercase => text.to_uppercase(),
        Transform::Lowercase => text.to_lowercase(),
        Transform::TitleCase => title_case(text),
        Transform::SentenceCase => sentence_case(text),
        Transform::Slugify => slugify(text),
        Transform::SnakeCase => words(text).join("_").to_lowercase(),
        Transform::CamelCase => {
            let w = words(text);
            let mut s = String::new();
            for (i, word) in w.iter().enumerate() {
                let lower = word.to_lowercase();
                if i == 0 {
                    s.push_str(&lower);
                } else {
                    let mut chars = lower.chars();
                    if let Some(first) = chars.next() {
                        s.extend(first.to_uppercase());
                        s.push_str(chars.as_str());
                    }
                }
            }
            s
        }
        Transform::SortLines => {
            let mut lines: Vec<&str> = text.lines().collect();
            lines.sort_by_cached_key(|l| l.to_lowercase());
            lines.join("\n")
        }
        Transform::DedupeLines => {
            let mut seen: HashSet<&str> = HashSet::new();
            let mut kept: Vec<&str> = Vec::new();
            for line in text.lines() {
                if seen.insert(line) {
                    kept.push(line);
                }
            }
            kept.join("\n")
        }
        Transform::ReverseLines => text.lines().rev().collect::<Vec<_>>().join("\n"),
        Transform::StripHtml => strip_html(text),
        Transform::ExtractUrls => extract(text, is_url_token).join("\n"),
        Transform::ExtractEmails => extract(text, is_email_token).join("\n"),
        Transform::ExtractNumbers => extract_numbers(text).join("\n"),
        Transform::JsonPretty => json_pretty(text)?,
        Transform::JsonMinify => json_minify(text)?,
        Transform::Base64Encode => base64_encode(text.as_bytes()),
        Transform::Base64Decode => ensure_text(base64_decode(text.trim())?)?,
        Transform::HexEncode => hex_encode(text.as_bytes()),
        Transform::HexDecode => ensure_text(hex_decode(text)?)?,
        Transform::UrlEncode => url_encode(text),
        Transform::UrlDecode => url_decode(text)?,
        Transform::QuoteLines => text
            .lines()
            .map(|l| format!("\"{}\"", l.replace('\\', "\\\\").replace('"', "\\\"")))
            .collect::<Vec<_>>()
            .join("\n"),
        Transform::MarkdownLink => {
            let t = text.trim();
            if is_url_token(t) {
                let label = t
                    .replace('\\', "\\\\")
                    .replace('[', "\\[")
                    .replace(']', "\\]");
                let dest = t.replace('(', "%28").replace(')', "%29");
                format!("[{label}]({dest})")
            } else {
                return Err("entry is not a single URL".into());
            }
        }
        Transform::PascalCase => words(text)
            .iter()
            .map(|w| {
                let lower = w.to_lowercase();
                let mut chars = lower.chars();
                match chars.next() {
                    Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                    None => String::new(),
                }
            })
            .collect(),
        Transform::ConstantCase => words(text).join("_").to_uppercase(),
        Transform::HtmlEscape => html_escape(text),
        Transform::HtmlUnescape => decode_entities(text, true)?,
        Transform::Base64UrlEncode => base64_encode(text.as_bytes())
            .replace('+', "-")
            .replace('/', "_")
            .trim_end_matches('=')
            .to_string(),
        Transform::Base64UrlDecode => ensure_text(base64url_decode(text.trim())?)?,
        Transform::RemoveBlankLines => text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .collect::<Vec<_>>()
            .join("\n"),
        Transform::TrimLines => text
            .lines()
            .map(|l| l.trim())
            .collect::<Vec<_>>()
            .join("\n"),
        Transform::JoinLines => text
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join(" "),
        Transform::NormalizeLineEndings => text.replace("\r\n", "\n").replace('\r', "\n"),
        Transform::SortLinesNatural => {
            let mut lines: Vec<&str> = text.lines().collect();
            lines.sort_by(|a, b| natural_cmp(a, b));
            lines.join("\n")
        }
        Transform::StripAnsiEscapes => strip_ansi(text),
        Transform::CollapseWhitespace => text.split_whitespace().collect::<Vec<_>>().join(" "),
        Transform::Rot13 => text
            .chars()
            .map(|c| match c {
                'a'..='m' | 'A'..='M' => (c as u8 + 13) as char,
                'n'..='z' | 'N'..='Z' => (c as u8 - 13) as char,
                c => c,
            })
            .collect(),
        Transform::LinesToJsonArray => {
            let mut out = String::from("[");
            for (i, line) in text.lines().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                crate::exchange::push_json_string(&mut out, line);
            }
            out.push(']');
            out
        }
        Transform::JsonArrayToLines => crate::exchange::json_string_array(text)?.join("\n"),
        Transform::ExtractIpAddresses => extract_ips(text).join("\n"),
        Transform::SortLinesByLength => {
            let mut lines: Vec<&str> = text.lines().collect();
            // Character count, not bytes, so multibyte lines
            // sort by what a reader sees; alphabetical
            // tie-break keeps the order deterministic.
            lines.sort_by(|a, b| {
                a.chars()
                    .count()
                    .cmp(&b.chars().count())
                    .then_with(|| a.to_lowercase().cmp(&b.to_lowercase()))
            });
            lines.join("\n")
        }
    };
    if out.len() > MAX_TRANSFORM_OUTPUT_BYTES {
        return Err(format!(
            "result exceeds {} MiB transform cap",
            MAX_TRANSFORM_OUTPUT_BYTES / (1024 * 1024)
        ));
    }
    if out.is_empty() && !text.trim().is_empty() {
        return Err(format!("{} found nothing to keep", transform.label()));
    }
    // Word-case transforms of whitespace-only input kept
    // nothing either; reporting success with an empty
    // result is the same false-ready as `!!!`.
    if out.is_empty()
        && !text.is_empty()
        && matches!(
            transform,
            Transform::Slugify
                | Transform::SnakeCase
                | Transform::CamelCase
                | Transform::PascalCase
                | Transform::ConstantCase
        )
    {
        return Err(format!("{} found nothing to keep", transform.label()));
    }
    if !is_encoder(transform) && looks_sensitive(&out) {
        return Err(format!(
            "{} produced sensitive-looking text; refusing",
            transform.name()
        ));
    }
    Ok(out)
}

/// Most steps in one pipeline. Chaining is for composition,
/// not for building a scripting language inside the clipboard.
pub const MAX_PIPELINE_STEPS: usize = 16;

/// Parse a pipeline spec: transform names separated by `|`
/// (or `>`), e.g. `"trim | dedupe-lines | sort-lines"`.
/// Empty specs, empty steps, unknown names and over-long
/// pipelines are errors naming the offending step.
pub fn parse_pipeline(spec: &str) -> Result<Vec<Transform>, String> {
    if spec.len() > 4096 {
        return Err("pipeline spec exceeds 4096 bytes".into());
    }
    let mut steps = Vec::new();
    for part in spec.split(['|', '>']) {
        let part = part.trim();
        if part.is_empty() {
            return Err("pipeline has an empty step".into());
        }
        let step = Transform::from_name(part)
            .ok_or_else(|| format!("unknown transform '{part}' in pipeline"))?;
        steps.push(step);
        if steps.len() > MAX_PIPELINE_STEPS {
            return Err(format!("pipeline exceeds {MAX_PIPELINE_STEPS} steps"));
        }
    }
    if steps.is_empty() {
        return Err("pipeline is empty".into());
    }
    Ok(steps)
}

/// Canonical spec text for a pipeline (`parse_pipeline`
/// round-trips).
pub fn pipeline_spec(steps: &[Transform]) -> String {
    steps
        .iter()
        .map(|t| t.name())
        .collect::<Vec<_>>()
        .join(" | ")
}

/// One step of a pipeline dry-run: what the step is called,
/// how big its output is, whether it changed anything, and a
/// bounded one-line preview. Previews are only ever built
/// from non-sensitive text (see `preview_pipeline`).
/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for PipelineStepPreview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipelineStepPreview")
            .field("transform", &self.transform)
            .field("label", &self.label)
            .field("input_bytes", &self.input_bytes)
            .field("output_bytes", &self.output_bytes)
            .field("output_chars", &self.output_chars)
            .field("output_lines", &self.output_lines)
            .field("changed", &self.changed)
            .field("preview_bytes", &self.preview.len())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct PipelineStepPreview {
    pub transform: Transform,
    pub label: &'static str,
    pub input_bytes: usize,
    pub output_bytes: usize,
    pub output_chars: usize,
    pub output_lines: usize,
    pub changed: bool,
    /// First line, control/bidi characters neutralised,
    /// truncated to 90 characters with an ellipsis marker.
    pub preview: String,
}

/// Result of a pipeline dry-run: per-step previews plus the
/// final text. Nothing is mutated or stored; the caller
/// decides whether to add `output` as a new entry.
/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for PipelinePreview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipelinePreview")
            .field("steps", &self.steps)
            .field("output_bytes", &self.output.len())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct PipelinePreview {
    pub steps: Vec<PipelineStepPreview>,
    pub output: String,
}

fn step_preview(transform: Transform, input: &str, output: &str) -> PipelineStepPreview {
    let first = output.lines().next().unwrap_or("");
    let mut preview: String = first
        .chars()
        .map(|c| {
            if c.is_control()
                || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{61c}' | '\u{feff}')
            {
                ' '
            } else {
                c
            }
        })
        .take(90)
        .collect();
    if first.chars().count() > 90 || output.contains('\n') {
        preview.push('…');
    }
    PipelineStepPreview {
        transform,
        label: transform.label(),
        input_bytes: input.len(),
        output_bytes: output.len(),
        output_chars: output.chars().count(),
        output_lines: output.lines().count().max(1),
        changed: input != output,
        preview,
    }
}

fn run_pipeline(text: &str, steps: &[Transform]) -> Result<PipelinePreview, String> {
    if steps.is_empty() {
        return Err("pipeline is empty".into());
    }
    if steps.len() > MAX_PIPELINE_STEPS {
        return Err(format!("pipeline exceeds {MAX_PIPELINE_STEPS} steps"));
    }
    let mut current = text.to_string();
    let mut previews = Vec::with_capacity(steps.len());
    for (index, step) in steps.iter().enumerate() {
        // Each step re-checks the input/output caps via
        // apply_text, so an expanding step mid-pipeline
        // cannot flood the next one.
        let next = apply_text(&current, *step)
            .map_err(|e| format!("pipeline step {} ({}): {e}", index + 1, step.name()))?;
        // Every intermediate is checked, not just the final
        // output: a secret that exists only mid-pipeline
        // (base64-decoded, then re-encoded) must not ride a
        // step preview out of the dry-run. Encoder steps
        // are exempt as in apply_text (input was checked;
        // the blob merely looks key-shaped).
        if !is_encoder(*step) && looks_sensitive(&next) {
            return Err(format!(
                "pipeline step {} ({}) produced sensitive-looking text; refusing",
                index + 1,
                step.name()
            ));
        }
        previews.push(step_preview(*step, &current, &next));
        current = next;
    }
    Ok(PipelinePreview {
        steps: previews,
        output: current,
    })
}

/// Dry-run a pipeline over raw text: per-step previews and
/// the final output, mutating nothing. Refuses when any
/// intermediate result looks sensitive — a pipeline must not
/// become a way to launder a secret into a preview, an
/// audit log, or a persisted entry (e.g. base64-decoding an
/// encoded token). The refusal names the step, never text.
pub fn preview_pipeline_text(text: &str, steps: &[Transform]) -> Result<PipelinePreview, String> {
    // A decoder first step may start from a carrier that
    // itself looks key-shaped; its output is checked in
    // run_pipeline, so a decoded secret still refuses at
    // step 1.
    if text.len() > MAX_TRANSFORM_INPUT_BYTES {
        return Err(format!(
            "input exceeds {} KiB transform cap",
            MAX_TRANSFORM_INPUT_BYTES / 1024
        ));
    }
    if !steps.first().is_some_and(|step| is_decoder(*step)) && looks_sensitive(text) {
        return Err("sensitive text cannot be pipelined".into());
    }
    run_pipeline(text, steps)
}

/// Dry-run a pipeline over an entry. Sensitive entries are
/// refused outright, exactly as in `apply` (re-detected from
/// the text, never trusting the stored flag alone).
pub fn preview_pipeline(entry: &Entry, steps: &[Transform]) -> Result<PipelinePreview, String> {
    if entry.text.len() > MAX_TRANSFORM_INPUT_BYTES {
        return Err(format!(
            "input exceeds {} KiB transform cap",
            MAX_TRANSFORM_INPUT_BYTES / 1024
        ));
    }
    if entry.sensitive || looks_sensitive(&entry.text) {
        return Err("sensitive entries cannot be transformed".into());
    }
    preview_pipeline_text(&entry.text, steps)
}

/// Apply a whole pipeline to an entry, returning the final
/// text (the caller adds it as a new entry, preserving the
/// original). Same sensitive refusals as `preview_pipeline`.
pub fn apply_pipeline(entry: &Entry, steps: &[Transform]) -> Result<String, String> {
    Ok(preview_pipeline(entry, steps)?.output)
}

/// Split into alphanumeric words, also breaking camelCase humps.

fn words(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut current = String::new();
    // Tracked, not `current.chars().last()`: that rescans the
    // word per char, quadratic on one very long token.
    let mut prev: Option<char> = None;
    for (i, &c) in chars.iter().enumerate() {
        if c.is_alphanumeric() {
            // camelCase hump, and acronym boundary: "XMLHttp"
            // splits as XML + Http.
            let boundary = match prev {
                Some(p) if (p.is_lowercase() || p.is_ascii_digit()) && c.is_uppercase() => true,
                Some(p) if p.is_uppercase() && c.is_uppercase() => {
                    chars.get(i + 1).map(|n| n.is_lowercase()).unwrap_or(false)
                }
                _ => false,
            };
            if boundary && !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            current.push(c);
            prev = Some(c);
        } else if !current.is_empty() {
            out.push(std::mem::take(&mut current));
            prev = None;
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn title_case(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut word_start = true;
    let mut prev_alpha = false;
    for c in text.chars() {
        if c.is_alphanumeric() {
            if word_start {
                out.extend(c.to_uppercase());
            } else {
                out.extend(c.to_lowercase());
            }
            word_start = false;
            prev_alpha = c.is_alphabetic();
        } else {
            out.push(c);
            // Apostrophe inside a word ("don't") does not start
            // a new word; other punctuation does.
            word_start = !(c == '\'' && prev_alpha);
            prev_alpha = false;
        }
    }
    out
}

fn sentence_case(text: &str) -> String {
    let lower = text.to_lowercase();
    let chars: Vec<char> = lower.chars().collect();
    let mut out = String::with_capacity(lower.len());
    let mut capitalize = true;
    for (i, &c) in chars.iter().enumerate() {
        if capitalize && c.is_alphabetic() {
            out.extend(c.to_uppercase());
            capitalize = false;
        } else {
            out.push(c);
            // Sentence end only when followed by whitespace or
            // end of text, so "3.14 and" and "e.g. this" do
            // not capitalise the next word.
            // A dot after a single letter is an abbreviation
            // or initial ("e.g. this", "J. Smith"), not a
            // sentence end.
            let abbrev_dot = c == '.'
                && i >= 1
                && chars[i - 1].is_alphabetic()
                && (i < 2 || !chars[i - 2].is_alphabetic());
            if matches!(c, '.' | '!' | '?')
                && !abbrev_dot
                && chars.get(i + 1).map(|n| n.is_whitespace()).unwrap_or(true)
            {
                capitalize = true;
            }
        }
    }
    out
}

fn slugify(text: &str) -> String {
    words(text).join("-").to_lowercase()
}

/// Remove terminal escape sequences: CSI (`ESC [ ... final`),
/// OSC (`ESC ] ... BEL` or `ESC \`), other `ESC`-introduced
/// sequences, and the C1 single-byte forms (U+009B CSI,
/// U+009D OSC). An unterminated sequence at end of input is
/// dropped with the rest of the input: it is escape syntax,
/// not text. All other characters, controls included, pass
/// through unchanged.
fn strip_ansi(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < chars.len() {
        match chars[i] {
            '\u{1b}' => {
                match chars.get(i + 1) {
                    Some('[') => i = skip_csi(&chars, i + 2),
                    // OSC/DCS/SOS/PM/APC string sequences.
                    Some(']' | 'P' | 'X' | '^' | '_') => i = skip_osc(&chars, i + 2),
                    // nF sequences: intermediates 0x20..=0x2F
                    // then a final 0x30..=0x7E (e.g. ESC ( B
                    // charset select); Fe/Fs: one byte
                    // 0x30..=0x7E (e.g. ESC c reset).
                    Some(&c) if ('\u{20}'..='\u{2f}').contains(&c) => {
                        let mut j = i + 1;
                        while matches!(chars.get(j), Some(c) if ('\u{20}'..='\u{2f}').contains(c)) {
                            j += 1;
                        }
                        if matches!(chars.get(j), Some(c) if ('\u{30}'..='\u{7e}').contains(c)) {
                            j += 1;
                        }
                        i = j;
                    }
                    Some(&c) if ('\u{30}'..='\u{7e}').contains(&c) => i += 2,
                    // Lone ESC (or ESC before a control): drop
                    // the ESC only, keep what follows.
                    _ => i += 1,
                }
            }
            '\u{9b}' => i = skip_csi(&chars, i + 1),
            '\u{9d}' | '\u{90}' | '\u{98}' | '\u{9e}' | '\u{9f}' => i = skip_osc(&chars, i + 1),
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// Index just past a CSI sequence whose parameter bytes start
/// at `start`: parameters 0x30..=0x3F, intermediates
/// 0x20..=0x2F, one final byte 0x40..=0x7E. Malformed or
/// unterminated sequences consume what was scanned.
fn skip_csi(chars: &[char], start: usize) -> usize {
    let mut j = start;
    while matches!(chars.get(j), Some(c) if ('\u{30}'..='\u{3f}').contains(c)) {
        j += 1;
    }
    while matches!(chars.get(j), Some(c) if ('\u{20}'..='\u{2f}').contains(c)) {
        j += 1;
    }
    if matches!(chars.get(j), Some(c) if ('\u{40}'..='\u{7e}').contains(c)) {
        j += 1;
    }
    j
}

/// Index just past an OSC sequence whose body starts at
/// `start`: terminated by BEL, `ESC \` (ST) or U+009C.
/// Unterminated OSC consumes the rest of the input.
fn skip_osc(chars: &[char], start: usize) -> usize {
    let mut j = start;
    while j < chars.len() {
        match chars[j] {
            '\u{7}' | '\u{9c}' => return j + 1,
            '\u{1b}' if chars.get(j + 1) == Some(&'\\') => return j + 2,
            _ => j += 1,
        }
    }
    j
}

/// Strict IPv4: four decimal octets, no leading zeros (the
/// `010.0.0.1` octal reading must not be guessed at).
fn is_ipv4(token: &str) -> bool {
    let mut parts = token.split('.');
    for _ in 0..4 {
        let Some(part) = parts.next() else {
            return false;
        };
        if part.is_empty()
            || part.len() > 3
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
            || part.parse::<u16>().map(|v| v > 255).unwrap_or(true)
        {
            return false;
        }
    }
    parts.next().is_none()
}

fn extract_ips(text: &str) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for raw in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                ',' | ';' | '(' | ')' | '[' | ']' | '<' | '>' | '"' | '\''
            )
    }) {
        let token = raw.trim_matches(|c| matches!(c, '.' | '!' | '?'));
        if token.is_empty() {
            continue;
        }
        // `host:port` form: only strip a numeric port when
        // what remains is a strict IPv4 address.
        let candidate = if is_ipv4(token) {
            Some(token.to_string())
        } else if let Some((host, port)) = token.rsplit_once(':') {
            if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && is_ipv4(host) {
                Some(host.to_string())
            } else if token.contains(':') && token.parse::<std::net::Ipv6Addr>().is_ok() {
                // Canonical form, so `0:0::1` and `::1`
                // dedupe to one result.
                token
                    .parse::<std::net::Ipv6Addr>()
                    .ok()
                    .map(|addr| addr.to_string())
            } else {
                None
            }
        } else {
            None
        };
        if let Some(ip) = candidate {
            if seen.insert(ip.clone()) {
                out.push(ip);
            }
        }
    }
    out
}

/// ASCII-case-insensitive search on raw bytes. Tag syntax is
/// ASCII, so this avoids lowercasing the whole text (whose byte
/// length can change, e.g. 'İ' grows and 'K' shrinks when
/// lowercased, misaligning offsets into the original text and
/// potentially slicing on a non-char-boundary).
fn find_ci(haystack: &[u8], needle: &str) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

fn strip_html(text: &str) -> String {
    let mut raw = String::with_capacity(text.len());
    let mut i = 0usize;
    let bytes = text.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if text[i..].starts_with("<!--") {
                match find_ci(&bytes[i + 4..], "-->") {
                    Some(end) => {
                        i += 4 + end + 3;
                        continue;
                    }
                    None => break,
                }
            }
            // Tag: scan to '>' respecting quoted attributes.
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
                raw.push_str(&text[i..]);
                break;
            }
            // i + 1 and j sit on ASCII '<' / '>' boundaries;
            // ASCII-lowercasing preserves byte length.
            let tag = text[i + 1..j].trim_start().to_ascii_lowercase();
            i = j + 1;
            // Drop script/style bodies entirely. Tag-name
            // boundaries include CR and form feed (HTML tag
            // whitespace), and a fake close (`</scriptx>`)
            // inside the body does not end the drop.
            for name in ["script", "style"] {
                let is_drop_tag = tag == name
                    || tag.strip_prefix(name).is_some_and(|rest| {
                        rest.starts_with([' ', '\t', '\n', '\r', '\u{c}', '/'])
                    });
                if is_drop_tag {
                    let close = format!("</{name}");
                    let mut search = i;
                    i = bytes.len();
                    while let Some(end) = find_ci(&bytes[search..], &close) {
                        let at = search + end;
                        let after = bytes.get(at + close.len());
                        if after.is_none_or(|b| {
                            matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c | b'/' | b'>')
                        }) {
                            i = match bytes[at..].iter().position(|&b| b == b'>') {
                                Some(gt) => at + gt + 1,
                                None => bytes.len(),
                            };
                            break;
                        }
                        search = at + close.len();
                    }
                }
            }
        } else {
            let next = text[i..].find('<').map(|n| i + n).unwrap_or(bytes.len());
            raw.push_str(&text[i..next]);
            i = next;
        }
    }
    // Single-pass entity decode: "&amp;lt;" stays "&lt;",
    // it must not double-decode to "<".
    decode_entities(&raw, false).unwrap_or(raw)
}

fn html_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn named_entity(name: &str) -> Option<&'static str> {
    Some(match name {
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "quot" => "\"",
        "apos" => "'",
        "nbsp" => "\u{00a0}",
        "copy" => "\u{00a9}",
        "reg" => "\u{00ae}",
        "trade" => "\u{2122}",
        "hellip" => "\u{2026}",
        "mdash" => "\u{2014}",
        "ndash" => "\u{2013}",
        "lsquo" => "\u{2018}",
        "rsquo" => "\u{2019}",
        "ldquo" => "\u{201c}",
        "rdquo" => "\u{201d}",
        "laquo" => "\u{00ab}",
        "raquo" => "\u{00bb}",
        "deg" => "\u{00b0}",
        "plusmn" => "\u{00b1}",
        "times" => "\u{00d7}",
        "divide" => "\u{00f7}",
        "euro" => "\u{20ac}",
        "pound" => "\u{00a3}",
        "yen" => "\u{00a5}",
        "cent" => "\u{00a2}",
        "sect" => "\u{00a7}",
        "para" => "\u{00b6}",
        "middot" => "\u{00b7}",
        "bull" => "\u{2022}",
        "dagger" => "\u{2020}",
        "permil" => "\u{2030}",
        "prime" => "\u{2032}",
        "Prime" => "\u{2033}",
        "minus" => "\u{2212}",
        "infin" => "\u{221e}",
        "ne" => "\u{2260}",
        "le" => "\u{2264}",
        "ge" => "\u{2265}",
        "alpha" => "\u{03b1}",
        "beta" => "\u{03b2}",
        "pi" => "\u{03c0}",
        "Omega" => "\u{03a9}",
        "check" => "\u{2713}",
        "cross" => "\u{2717}",
        "star" => "\u{2605}",
        "heart" => "\u{2665}",
        _ => return None,
    })
}

/// Decode HTML entities in one pass. Numeric references
/// (decimal/hex) must name a valid non-control scalar;
/// in strict mode a malformed numeric reference is an
/// error, otherwise (and for unknown names) the source
/// text is left literal. A semicolon is required.
fn decode_entities(text: &str, strict: bool) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        // A valid body is at most 10 chars, so the ';' must
        // sit within the first 12 bytes. Searching the whole
        // tail per '&' is quadratic on "&aaaa...;aaaa...".
        // Floor the window end to a char boundary: byte 12
        // can split a multibyte char after '&' (e.g. six
        // 'é'), and slicing there would panic.
        let mut end = tail.len().min(12);
        while !tail.is_char_boundary(end) {
            end -= 1;
        }
        let window = &tail[..end];
        let Some(semi) = window.find(';') else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let body = &tail[1..semi];
        if body.is_empty()
            || body.len() > 10
            || !body.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'#')
        {
            out.push('&');
            rest = &tail[1..];
            continue;
        }
        if let Some(num) = body.strip_prefix('#') {
            let parsed = if let Some(hex) = num.strip_prefix(['x', 'X']) {
                u32::from_str_radix(hex, 16)
            } else {
                num.parse::<u32>()
            };
            let decoded = parsed
                .ok()
                .and_then(char::from_u32)
                .filter(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'));
            match decoded {
                Some(c) => out.push(c),
                None if strict => {
                    return Err(format!("invalid numeric character reference &{body};"))
                }
                None => out.push_str(&tail[..=semi]),
            }
        } else if let Some(named) = named_entity(body) {
            out.push_str(named);
        } else {
            // Unknown name: leave literal, never guess.
            out.push_str(&tail[..=semi]);
        }
        rest = &tail[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Natural ordering: digit runs compare numerically
/// ("file2" < "file10"), other text case-insensitively.
fn natural_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        if a[i].is_ascii_digit() && b[j].is_ascii_digit() {
            let (mut x, mut y) = (i, j);
            while x < a.len() && a[x].is_ascii_digit() {
                x += 1;
            }
            while y < b.len() && b[y].is_ascii_digit() {
                y += 1;
            }
            let na = &a[i..x];
            let nb = &b[j..y];
            let ta = na.iter().take_while(|d| **d == b'0').count();
            let tb = nb.iter().take_while(|d| **d == b'0').count();
            let (sa, sb) = (&na[ta..], &nb[tb..]);
            let ord = sa.len().cmp(&sb.len()).then_with(|| sa.cmp(sb));
            if ord != Ordering::Equal {
                return ord;
            }
            i = x;
            j = y;
        } else {
            // Compare one char each, case-folded. Byte-wise
            // fallback keeps ordering total on UTF-8.
            if a[i].is_ascii() && b[j].is_ascii() {
                let ord = a[i].to_ascii_lowercase().cmp(&b[j].to_ascii_lowercase());
                if ord != Ordering::Equal {
                    return ord;
                }
                i += 1;
                j += 1;
                continue;
            }
            let ca = std::str::from_utf8(&a[i..])
                .ok()
                .and_then(|s| s.chars().next());
            let cb = std::str::from_utf8(&b[j..])
                .ok()
                .and_then(|s| s.chars().next());
            match (ca, cb) {
                (Some(ca), Some(cb)) => {
                    let ord = ca
                        .to_lowercase()
                        .collect::<String>()
                        .cmp(&cb.to_lowercase().collect::<String>());
                    if ord != Ordering::Equal {
                        return ord;
                    }
                    i += ca.len_utf8();
                    j += cb.len_utf8();
                }
                _ => return a[i].cmp(&b[j]),
            }
        }
    }
    (a.len() - i).cmp(&(b.len() - j))
}

fn tokens(text: &str) -> Vec<&str> {
    text.split(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '(' | ')'))
        .map(|t| t.trim_matches(|c| matches!(c, ',' | ';' | '.' | '!' | '?')))
        .filter(|t| !t.is_empty())
        .collect()
}

fn is_url_token(t: &str) -> bool {
    (t.starts_with("https://") || t.starts_with("http://")) && t.len() > 10 && t.contains('.')
}

fn is_email_token(t: &str) -> bool {
    match t.split_once('@') {
        Some((local, domain)) => {
            !local.is_empty()
                && domain.contains('.')
                && domain
                    .rsplit('.')
                    .next()
                    .map(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
                    .unwrap_or(false)
        }
        None => false,
    }
}

fn extract(text: &str, keep: fn(&str) -> bool) -> Vec<String> {
    // HashSet dedupe: a linear `contains` scan is quadratic
    // on a hostile paste of many distinct URLs/emails.
    let mut seen: HashSet<&str> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for tok in tokens(text) {
        if keep(tok) && seen.insert(tok) {
            out.push(tok.to_string());
        }
    }
    out
}

fn extract_numbers(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let start = i;
        let negative = chars[i] == '-'
            && i + 1 < chars.len()
            && (chars[i + 1].is_ascii_digit()
                || (chars[i + 1] == '.'
                    && chars
                        .get(i + 2)
                        .map(|c| c.is_ascii_digit())
                        .unwrap_or(false)))
            && (i == 0 || !(chars[i - 1].is_alphanumeric() || chars[i - 1] == '.'));
        if negative {
            i += 1;
        }
        let int_start = i;
        while i < chars.len()
            && (chars[i].is_ascii_digit()
                || (chars[i] == ','
                    && chars
                        .get(i + 1)
                        .map(|c| c.is_ascii_digit())
                        .unwrap_or(false)
                    && i > int_start))
        {
            i += 1;
        }
        let has_int = i > int_start;
        let mut has_frac = false;
        if i < chars.len()
            && chars[i] == '.'
            && chars
                .get(i + 1)
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
        {
            has_frac = true;
            i += 1;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
        }
        if !has_int && !has_frac {
            i = start + 1;
            continue;
        }
        // Exponent, only when well-formed ("1e5", "2.5e-3");
        // a bare "1e" keeps just "1".
        if i < chars.len() && matches!(chars[i], 'e' | 'E') {
            let mut j = i + 1;
            if j < chars.len() && matches!(chars[j], '+' | '-') {
                j += 1;
            }
            if j < chars.len() && chars[j].is_ascii_digit() {
                while j < chars.len() && chars[j].is_ascii_digit() {
                    j += 1;
                }
                i = j;
            }
        }
        out.push(chars[start..i].iter().collect());
    }
    out
}

/// Structural JSON re-indent (2 spaces). Validates bracket
/// balance and string termination; rejects trailing content
/// after the top-level value. Not a full parser (see docs).
pub fn json_pretty(text: &str) -> Result<String, String> {
    // Strict validation first (numbers, keywords, bracket
    // matching); the re-indent below is purely structural.
    json_minify(text)?;
    let t = text.trim();
    if t.is_empty() {
        return Err("empty input".into());
    }
    let mut out = String::new();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut chars = t.chars().peekable();
    let mut top_done = false;
    while let Some(c) = chars.next() {
        // Enforce the output cap while generating, not after:
        // deep nesting plus many elements expands indent
        // ~100x, so a post-check would allocate far past the
        // cap before refusing.
        if out.len() > MAX_TRANSFORM_OUTPUT_BYTES {
            return Err(format!(
                "result exceeds {} MiB transform cap",
                MAX_TRANSFORM_OUTPUT_BYTES / (1024 * 1024)
            ));
        }
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                out.push(c);
            }
            '{' | '[' => {
                depth += 1;
                out.push(c);
                if chars
                    .peek()
                    .map(|n| matches!(n, '}' | ']'))
                    .unwrap_or(false)
                {
                    // Empty container stays on one line.
                } else {
                    out.push('\n');
                    out.push_str(&"  ".repeat(depth));
                }
            }
            '}' | ']' => {
                if depth == 0 {
                    return Err("unbalanced closing bracket".into());
                }
                depth -= 1;
                if out.ends_with(['{', '[']) {
                    out.push(c);
                } else {
                    out.push('\n');
                    out.push_str(&"  ".repeat(depth));
                    out.push(c);
                }
                if depth == 0 {
                    top_done = true;
                }
            }
            ',' => {
                out.push_str(",\n");
                out.push_str(&"  ".repeat(depth));
            }
            ':' => out.push_str(": "),
            c if c.is_whitespace() => {}
            c => {
                if top_done {
                    return Err("trailing content after JSON value".into());
                }
                out.push(c);
            }
        }
    }
    if in_string {
        return Err("unterminated string".into());
    }
    if depth != 0 {
        return Err("unbalanced brackets".into());
    }
    Ok(out)
}

/// Maximum JSON nesting depth accepted by `json_minify`;
/// deeper input is refused instead of recursing unboundedly.
const JSON_MAX_DEPTH: usize = 128;

/// Validate JSON strictly and return it minified: whitespace
/// outside strings is removed, while string contents (including
/// escapes), number spellings, and literals are copied verbatim.
/// Invalid input is refused with the reason; nothing is
/// partially emitted. Duplicate object keys are preserved.
pub fn json_minify(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    let mut out = String::with_capacity(text.len());
    json_skip_ws(bytes, &mut pos);
    if pos >= bytes.len() {
        return Err("empty input".into());
    }
    json_value(bytes, &mut pos, 0, &mut out)?;
    json_skip_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return Err("trailing content after JSON value".into());
    }
    Ok(out)
}

fn json_skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\n' | b'\r') {
        *pos += 1;
    }
}

fn json_peek(bytes: &[u8], pos: usize) -> Result<u8, String> {
    bytes
        .get(pos)
        .copied()
        .ok_or_else(|| "unexpected end of JSON input".to_string())
}

/// Decode a raw JSON string token (including quotes) for
/// duplicate-key comparison. Invalid escapes were already
/// refused by `json_string`; undecodable units compare as
/// their raw spelling.
fn decode_json_key(raw: &str) -> String {
    let inner = raw
        .strip_prefix('"')
        .and_then(|r| r.strip_suffix('"'))
        .unwrap_or(raw);
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('/') => out.push('/'),
            Some('b') => out.push('\u{8}'),
            Some('f') => out.push('\u{c}'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                let unit = u32::from_str_radix(&hex, 16).unwrap_or(0xfffd);
                if (0xd800..0xdc00).contains(&unit) {
                    // High surrogate: try to pair.
                    let rest: String = chars.by_ref().take(6).collect();
                    if let Some(low_hex) = rest.strip_prefix("\\u") {
                        let low = u32::from_str_radix(low_hex, 16).unwrap_or(0);
                        if (0xdc00..0xe000).contains(&low) {
                            let cp = 0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00);
                            out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                            continue;
                        }
                    }
                    out.push('\u{fffd}');
                    out.push_str(&rest);
                } else {
                    out.push(char::from_u32(unit).unwrap_or('\u{fffd}'));
                }
            }
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

fn json_value(bytes: &[u8], pos: &mut usize, depth: usize, out: &mut String) -> Result<(), String> {
    if depth > JSON_MAX_DEPTH {
        return Err(format!("JSON nested deeper than {JSON_MAX_DEPTH} levels"));
    }
    match json_peek(bytes, *pos)? {
        b'{' => {
            *pos += 1;
            out.push('{');
            json_skip_ws(bytes, pos);
            if json_peek(bytes, *pos)? == b'}' {
                *pos += 1;
                out.push('}');
                return Ok(());
            }
            let mut seen_keys: std::collections::HashSet<String> = std::collections::HashSet::new();
            loop {
                json_skip_ws(bytes, pos);
                if json_peek(bytes, *pos)? != b'"' {
                    return Err("object key must be a string".into());
                }
                // Duplicate keys are refused: pretty/minify
                // have no duplicate-count signal, so keeping
                // both (or either) would silently preserve
                // an ambiguous document. Keys compare
                // decoded (`"a"` vs `"\u0061"`).
                let key_start = out.len();
                json_string(bytes, pos, out)?;
                let raw_key = out[key_start..].to_string();
                if !seen_keys.insert(decode_json_key(&raw_key)) {
                    return Err("duplicate object key in JSON".into());
                }
                json_skip_ws(bytes, pos);
                if json_peek(bytes, *pos)? != b':' {
                    return Err("expected ':' after object key".into());
                }
                *pos += 1;
                out.push(':');
                json_skip_ws(bytes, pos);
                json_value(bytes, pos, depth + 1, out)?;
                json_skip_ws(bytes, pos);
                match json_peek(bytes, *pos)? {
                    b',' => {
                        *pos += 1;
                        out.push(',');
                    }
                    b'}' => {
                        *pos += 1;
                        out.push('}');
                        return Ok(());
                    }
                    _ => return Err("expected ',' or '}' in object".into()),
                }
            }
        }
        b'[' => {
            *pos += 1;
            out.push('[');
            json_skip_ws(bytes, pos);
            if json_peek(bytes, *pos)? == b']' {
                *pos += 1;
                out.push(']');
                return Ok(());
            }
            loop {
                json_skip_ws(bytes, pos);
                json_value(bytes, pos, depth + 1, out)?;
                json_skip_ws(bytes, pos);
                match json_peek(bytes, *pos)? {
                    b',' => {
                        *pos += 1;
                        out.push(',');
                    }
                    b']' => {
                        *pos += 1;
                        out.push(']');
                        return Ok(());
                    }
                    _ => return Err("expected ',' or ']' in array".into()),
                }
            }
        }
        b'"' => json_string(bytes, pos, out),
        b't' => json_literal(bytes, pos, "true", out),
        b'f' => json_literal(bytes, pos, "false", out),
        b'n' => json_literal(bytes, pos, "null", out),
        b'-' | b'0'..=b'9' => json_number(bytes, pos, out),
        other => Err(format!("unexpected character {:?} in JSON", other as char)),
    }
}

fn json_literal(
    bytes: &[u8],
    pos: &mut usize,
    literal: &str,
    out: &mut String,
) -> Result<(), String> {
    if bytes[*pos..].starts_with(literal.as_bytes()) {
        *pos += literal.len();
        out.push_str(literal);
        Ok(())
    } else {
        Err(format!("invalid JSON literal, expected {literal}"))
    }
}

/// Validate a string token and copy it verbatim, escapes and
/// all, so minifying never changes string contents.
fn json_string(bytes: &[u8], pos: &mut usize, out: &mut String) -> Result<(), String> {
    let start = *pos;
    *pos += 1; // opening quote, checked by caller
    loop {
        let b = json_peek(bytes, *pos).map_err(|_| "unterminated string".to_string())?;
        match b {
            b'"' => {
                *pos += 1;
                // The slice is a substring of a &str cut only at
                // ASCII quote boundaries, so it is valid UTF-8.
                out.push_str(std::str::from_utf8(&bytes[start..*pos]).unwrap_or_default());
                return Ok(());
            }
            b'\\' => {
                *pos += 1;
                match json_peek(bytes, *pos).map_err(|_| "unterminated string".to_string())? {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => *pos += 1,
                    b'u' => {
                        *pos += 1;
                        let unit = json_hex4(bytes, pos)?;
                        if (0xD800..0xDC00).contains(&unit) {
                            // High surrogate must pair with a low one.
                            if bytes.get(*pos) == Some(&b'\\') && bytes.get(*pos + 1) == Some(&b'u')
                            {
                                *pos += 2;
                                let low = json_hex4(bytes, pos)?;
                                if !(0xDC00..0xE000).contains(&low) {
                                    return Err("unpaired surrogate in \\u escape".into());
                                }
                            } else {
                                return Err("unpaired surrogate in \\u escape".into());
                            }
                        } else if (0xDC00..0xE000).contains(&unit) {
                            return Err("unpaired surrogate in \\u escape".into());
                        }
                    }
                    _ => return Err("invalid escape in string".into()),
                }
            }
            0x00..=0x1F => return Err("unescaped control character in string".into()),
            _ => *pos += 1,
        }
    }
}

fn json_hex4(bytes: &[u8], pos: &mut usize) -> Result<u32, String> {
    let mut value = 0u32;
    for _ in 0..4 {
        let b = json_peek(bytes, *pos).map_err(|_| "truncated \\u escape".to_string())?;
        let digit = (b as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex digit in \\u escape".to_string())?;
        value = value * 16 + digit;
        *pos += 1;
    }
    Ok(value)
}

fn json_number(bytes: &[u8], pos: &mut usize, out: &mut String) -> Result<(), String> {
    let start = *pos;
    if json_peek(bytes, *pos)? == b'-' {
        *pos += 1;
    }
    match json_peek(bytes, *pos)? {
        b'0' => *pos += 1,
        b'1'..=b'9' => {
            while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
                *pos += 1;
            }
        }
        _ => return Err("invalid JSON number".into()),
    }
    if bytes.get(*pos) == Some(&b'.') {
        *pos += 1;
        if !matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
            return Err("invalid JSON number: fraction needs a digit".into());
        }
        while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
            *pos += 1;
        }
    }
    if matches!(bytes.get(*pos), Some(b'e' | b'E')) {
        *pos += 1;
        if matches!(bytes.get(*pos), Some(b'+' | b'-')) {
            *pos += 1;
        }
        if !matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
            return Err("invalid JSON number: exponent needs a digit".into());
        }
        while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
            *pos += 1;
        }
    }
    out.push_str(std::str::from_utf8(&bytes[start..*pos]).unwrap_or_default());
    Ok(())
}

const HEX: &[u8; 16] = b"0123456789abcdef";

pub fn hex_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for b in data {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Decode an unseparated hex string. Outer whitespace is
/// trimmed; embedded whitespace, separators, and `0x` prefixes
/// are refused as ambiguous rather than guessed at.
pub fn hex_decode(text: &str) -> Result<Vec<u8>, String> {
    if text.len() > MAX_TRANSFORM_INPUT_BYTES {
        return Err("hex input exceeds the transform cap".into());
    }
    let t = text.trim();
    if t.is_empty() {
        return Err("empty hex input".into());
    }
    if t.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err("hex input contains whitespace; remove separators first".into());
    }
    if t.len() % 2 != 0 {
        return Err("hex length must be even".into());
    }
    let bytes = t.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex character {:?}", pair[0] as char))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex character {:?}", pair[1] as char))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Decoded bytes must be usable clipboard text: UTF-8 and
/// free of control characters other than tab/newline/CR,
/// so a decode cannot smuggle NULs or escape sequences
/// into history.
fn ensure_text(bytes: Vec<u8>) -> Result<String, String> {
    let text =
        String::from_utf8(bytes).map_err(|_| "decoded bytes are not UTF-8 text".to_string())?;
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
    {
        return Err("decoded text contains control characters".into());
    }
    Ok(text)
}

fn b64_val(b: u8, url_safe: bool) -> Result<u32, String> {
    match b {
        b'A'..=b'Z' => Ok((b - b'A') as u32),
        b'a'..=b'z' => Ok((b - b'a' + 26) as u32),
        b'0'..=b'9' => Ok((b - b'0' + 52) as u32),
        b'+' if !url_safe => Ok(62),
        b'/' if !url_safe => Ok(63),
        b'-' if url_safe => Ok(62),
        b'_' if url_safe => Ok(63),
        _ => Err(format!("invalid base64 character {:?}", b as char)),
    }
}

/// Strict decode: padding only as a 1-2 char suffix of the
/// final group, and the unused pad bits must be zero
/// (canonical encoding), so "Zg=a", "=Zg=" and "Zh==" are
/// refused instead of silently reinterpreted.
fn base64_decode_inner(text: &str, url_safe: bool) -> Result<Vec<u8>, String> {
    if text.len() > MAX_TRANSFORM_INPUT_BYTES {
        return Err("base64 input exceeds the transform cap".into());
    }
    // Strict: embedded whitespace is refused, not
    // filtered (hex_decode refuses "12 34" the same way);
    // callers trim outer whitespace before decoding.
    if text.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err("base64 input contains whitespace".into());
    }
    let clean: Vec<u8> = text.bytes().collect();
    if clean.is_empty() {
        // Empty input is an error, not an empty success
        // (hex_decode already refuses it; agree with it).
        return Err("empty base64 input".into());
    }
    let pad = clean.iter().rev().take_while(|b| **b == b'=').count();
    if pad > 2 {
        return Err("too much base64 padding".into());
    }
    if clean[..clean.len() - pad].contains(&b'=') {
        return Err("base64 padding only allowed at the end".into());
    }
    if url_safe && pad == 0 {
        // Unpadded base64url: a lone trailing char (length
        // % 4 == 1) cannot encode a whole byte.
        if clean.len() % 4 == 1 {
            return Err("invalid base64url length".into());
        }
    } else if clean.len() % 4 != 0 {
        return Err("base64 length must be a multiple of 4".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3 + 3);
    let mut chunks = clean.chunks(4).peekable();
    while let Some(chunk) = chunks.next() {
        let last = chunks.peek().is_none();
        let chunk_pad = if last { pad } else { 0 };
        let mut vals = [0u32; 4];
        for (i, b) in chunk.iter().enumerate() {
            if *b != b'=' {
                vals[i] = b64_val(*b, url_safe)?;
            }
        }
        if chunk_pad == 2 && vals[1] & 0x0f != 0 {
            return Err("non-canonical base64 pad bits".into());
        }
        if chunk_pad == 1 && vals[2] & 0x03 != 0 {
            return Err("non-canonical base64 pad bits".into());
        }
        // Unpadded final group of 2-3 chars (base64url):
        // the missing chars act as padding, pad bits in
        // the last present char must still be zero.
        if url_safe && pad == 0 && last && chunk.len() < 4 {
            if chunk.len() == 2 && vals[1] & 0x0f != 0 {
                return Err("non-canonical base64 pad bits".into());
            }
            if chunk.len() == 3 && vals[2] & 0x03 != 0 {
                return Err("non-canonical base64 pad bits".into());
            }
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push((n >> 16) as u8);
        if chunk.len() > 2 && chunk_pad < 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 && chunk_pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

pub fn base64_decode(text: &str) -> Result<Vec<u8>, String> {
    base64_decode_inner(text, false)
}

pub fn base64url_decode(text: &str) -> Result<Vec<u8>, String> {
    base64_decode_inner(text, true)
}

fn url_encode(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn url_decode(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err("truncated % escape".into());
                }
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .map_err(|_| "invalid % escape".to_string())?;
                out.push(
                    u8::from_str_radix(hex, 16).map_err(|_| format!("invalid % escape %{hex}"))?,
                );
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    ensure_text(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{History, Source};

    #[test]
    fn case_and_word_transforms() {
        assert_eq!(
            apply_text("hello brave world", Transform::TitleCase).unwrap(),
            "Hello Brave World"
        );
        assert_eq!(
            apply_text("HELLO WORLD. HOW ARE YOU?", Transform::SentenceCase).unwrap(),
            "Hello world. How are you?"
        );
        assert_eq!(
            apply_text("Hello, Brave World!", Transform::Slugify).unwrap(),
            "hello-brave-world"
        );
        assert_eq!(
            apply_text("camelCase already", Transform::SnakeCase).unwrap(),
            "camel_case_already"
        );
        assert_eq!(
            apply_text("snake_case words", Transform::CamelCase).unwrap(),
            "snakeCaseWords"
        );
    }

    #[test]
    fn line_and_extract_transforms() {
        assert_eq!(
            apply_text("banana\nApple\ncherry", Transform::SortLines).unwrap(),
            "Apple\nbanana\ncherry"
        );
        assert_eq!(
            apply_text("a\nb\na\nc\nb", Transform::DedupeLines).unwrap(),
            "a\nb\nc"
        );
        let text = "see https://example.com/x, mail hello@crabbyfiles.com or https://example.com/x";
        assert_eq!(
            apply_text(text, Transform::ExtractUrls).unwrap(),
            "https://example.com/x"
        );
        assert_eq!(
            apply_text(text, Transform::ExtractEmails).unwrap(),
            "hello@crabbyfiles.com"
        );
        assert_eq!(
            apply_text("paid 12.50 for 3 items, -4 due", Transform::ExtractNumbers).unwrap(),
            "12.50\n3\n-4"
        );
        assert_eq!(
            apply_text("<p>Hello <b>world</b> &amp; crab</p>", Transform::StripHtml).unwrap(),
            "Hello world & crab"
        );
        assert!(apply_text("no links here", Transform::ExtractUrls).is_err());
    }

    #[test]
    fn encodings_roundtrip() {
        // RFC 4648 test vectors.
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_decode("Zm9vYmFy").unwrap(), b"foobar");
        assert!(base64_decode("Zm9").is_err());
        assert!(base64_decode("Zm$v").is_err());
        let enc = apply_text("a b&c=d", Transform::UrlEncode).unwrap();
        assert_eq!(enc, "a%20b%26c%3Dd");
        assert_eq!(apply_text(&enc, Transform::UrlDecode).unwrap(), "a b&c=d");
        assert!(apply_text("%zz", Transform::UrlDecode).is_err());
    }

    #[test]
    fn json_pretty_and_errors() {
        let pretty = json_pretty(r#"{"a":1,"b":[true,null],"c":{}}"#).unwrap();
        assert!(pretty.contains("\"a\": 1"), "{pretty}");
        assert!(pretty.contains("\"c\": {}"), "{pretty}");
        assert!(json_pretty("{").is_err());
        assert!(json_pretty(r#"{"a":"x}"#).is_err());
        assert!(json_pretty("{} extra").is_err());
    }

    #[test]
    fn hex_roundtrip_and_refusals() {
        assert_eq!(hex_encode(b"foo"), "666f6f");
        assert_eq!(hex_encode(b""), "");
        assert_eq!(
            apply_text("héllo", Transform::HexEncode).unwrap(),
            "68c3a96c6c6f"
        );
        assert_eq!(hex_decode("666F6f").unwrap(), b"foo");
        assert_eq!(
            apply_text(" 68656c6c6f\n", Transform::HexDecode).unwrap(),
            "hello"
        );
        // Odd length, non-hex, embedded whitespace/separators,
        // 0x prefix, and empty input are refused, never guessed.
        for bad in [
            "666", "66zz", "66 6f", "66\n6f", "66:6f", "0x666f", "", "  ",
        ] {
            assert!(hex_decode(bad).is_err(), "{bad:?} must be refused");
        }
        // Valid hex that is not UTF-8 text is refused as text.
        assert!(apply_text("fffe", Transform::HexDecode).is_err());
    }

    #[test]
    fn json_minify_preserves_tokens_and_refuses_invalid() {
        assert_eq!(
            json_minify(r#"{ "a" : [ 1 , 2.50e+3 , true , null ] , "b" : { } }"#).unwrap(),
            r#"{"a":[1,2.50e+3,true,null],"b":{}}"#
        );
        // String contents are copied exactly: spaces, escapes,
        // and \u sequences survive untouched.
        assert_eq!(
            json_minify(r#"{ "s" : "a b \"q\" \u0041\n" }"#).unwrap(),
            r#"{"s":"a b \"q\" \u0041\n"}"#
        );
        assert_eq!(json_minify(" [ ] ").unwrap(), "[]");
        assert_eq!(json_minify("-0.5E-2").unwrap(), "-0.5E-2");
        assert_eq!(
            apply_text(r#"{ "a" : 1 }"#, Transform::JsonMinify).unwrap(),
            r#"{"a":1}"#
        );
        for bad in [
            "",
            "{",
            r#"{"a":1,}"#,
            "{'a':1}",
            "{a:1}",
            "[1,]",
            "01",
            "+1",
            ".5",
            "1.",
            "1e",
            "NaN",
            "tru",
            "{} extra",
            "1 2",
            "{[}]",
            r#"{"a":"x}"#,
            r#"{"a":"\x"}"#,
            r#"{"a":"\ud800"}"#,
            r#"{"a":"\udc00"}"#,
            "[1 2]",
            r#"{"a" 1}"#,
        ] {
            assert!(json_minify(bad).is_err(), "{bad:?} must be refused");
        }
        // Unescaped control character inside a string.
        assert!(json_minify("{\"a\":\"x\ty\"}").is_err());
        // Deep nesting is refused, not a stack overflow.
        let deep = "[".repeat(JSON_MAX_DEPTH + 10);
        assert!(json_minify(&deep).is_err());
        // Pretty-printing shares the strict validation now.
        assert!(json_pretty("{[}]").is_err());
        assert!(json_pretty(r#"{"a":01}"#).is_err());
    }

    #[test]
    fn new_case_and_line_transforms() {
        assert_eq!(
            apply_text("hello brave_world", Transform::PascalCase).unwrap(),
            "HelloBraveWorld"
        );
        assert_eq!(
            apply_text("maxRetryCount", Transform::ConstantCase).unwrap(),
            "MAX_RETRY_COUNT"
        );
        // Acronym boundary: XMLHttp -> XML + Http.
        assert_eq!(
            apply_text("XMLHttpRequest", Transform::SnakeCase).unwrap(),
            "xml_http_request"
        );
        assert_eq!(
            apply_text("hello-world don't", Transform::TitleCase).unwrap(),
            "Hello-World Don't"
        );
        assert_eq!(
            apply_text(
                "pi is 3.14 and e.g. done. next one",
                Transform::SentenceCase
            )
            .unwrap(),
            "Pi is 3.14 and e.g. done. Next one"
        );
        assert_eq!(
            apply_text("a\n\n  \nb\n", Transform::RemoveBlankLines).unwrap(),
            "a\nb"
        );
        assert_eq!(
            apply_text("  a  \n b\t", Transform::TrimLines).unwrap(),
            "a\nb"
        );
        assert_eq!(
            apply_text("one\n  two \n\nthree", Transform::JoinLines).unwrap(),
            "one two three"
        );
        assert_eq!(
            apply_text("a\r\nb\rc\n", Transform::NormalizeLineEndings).unwrap(),
            "a\nb\nc\n"
        );
        assert_eq!(
            apply_text("file10\nfile2\nFile1", Transform::SortLinesNatural).unwrap(),
            "File1\nfile2\nfile10"
        );
        assert_eq!(
            apply_text("say \"hi\" \\ ok", Transform::QuoteLines).unwrap(),
            "\"say \\\"hi\\\" \\\\ ok\""
        );
    }

    #[test]
    fn html_escape_unescape_and_strip() {
        let esc = apply_text("<a href=\"x\">&'</a>", Transform::HtmlEscape).unwrap();
        assert_eq!(esc, "&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;");
        assert_eq!(
            apply_text(&esc, Transform::HtmlUnescape).unwrap(),
            "<a href=\"x\">&'</a>"
        );
        assert_eq!(
            apply_text(
                "caf&#233; &#x263A; &copy; &unknown;",
                Transform::HtmlUnescape
            )
            .unwrap(),
            "caf\u{e9} \u{263a} \u{a9} &unknown;"
        );
        // Single pass: no double decode.
        assert_eq!(
            apply_text("&amp;lt;", Transform::HtmlUnescape).unwrap(),
            "&lt;"
        );
        assert!(apply_text("&#0;", Transform::HtmlUnescape).is_err());
        assert!(apply_text("&#xD800;", Transform::HtmlUnescape).is_err());
        assert!(apply_text("&#99999999;", Transform::HtmlUnescape).is_err());
        // Strip: script/style bodies and comments dropped,
        // quoted '>' in attributes respected, entities once.
        assert_eq!(
            apply_text(
                "<p title=\"a>b\">Hi</p><script>var x = '<b>';</script><!-- gone -->&amp;lt;",
                Transform::StripHtml
            )
            .unwrap(),
            "Hi&lt;"
        );
        // Regression: non-ASCII text whose lowercase form
        // changes byte length ('İ' U+0130 grows 2->3 bytes,
        // 'K' U+212A shrinks 3->1) before a tag must not
        // misalign tag scanning or panic on a slice boundary.
        assert_eq!(
            apply_text(
                "\u{130}stanbul \u{212a} <b>bold</b><SCRIPT>evil()</SCRIPT> done",
                Transform::StripHtml
            )
            .unwrap(),
            "\u{130}stanbul \u{212a} bold done"
        );
        assert_eq!(
            apply_text(
                "\u{212a}<STYLE type=\"text/css\">p{}</STYLE>\u{130}<!-- gone -->ok",
                Transform::StripHtml
            )
            .unwrap(),
            "\u{212a}\u{130}ok"
        );
    }

    #[test]
    fn base64_strict_and_url_safe() {
        // Padding placement and pad bits are strict.
        for bad in ["Zg=a", "=Zg=", "Zh==", "Zm9=", "Z===", "Zm9v===="] {
            assert!(base64_decode(bad).is_err(), "{bad} must be refused");
        }
        assert_eq!(base64_decode("Zg==").unwrap(), b"f");
        assert_eq!(base64_decode("Zm8=").unwrap(), b"fo");
        // URL-safe alphabet, unpadded, roundtrip.
        let enc = apply_text("subjects?d", Transform::Base64UrlEncode).unwrap();
        assert!(!enc.contains(['+', '/', '=']), "{enc}");
        assert_eq!(
            apply_text(&enc, Transform::Base64UrlDecode).unwrap(),
            "subjects?d"
        );
        assert_eq!(base64url_decode("Zg").unwrap(), b"f");
        assert_eq!(base64url_decode("Zg==").unwrap(), b"f");
        assert!(base64url_decode("Z").is_err());
        assert!(base64url_decode("Zh").is_err(), "pad bits");
        assert!(
            base64url_decode("Zm9v+").is_err(),
            "standard alphabet refused"
        );
        // Decoded control characters are refused.
        assert!(apply_text("AAE=", Transform::Base64Decode).is_err());
        assert!(apply_text("%00abc", Transform::UrlDecode).is_err());
    }

    #[test]
    fn extract_numbers_depth() {
        assert_eq!(
            apply_text(
                "paid 1,500.25, rate 2.5e-3, count .5, temp -4, ver 1.2.3 end",
                Transform::ExtractNumbers
            )
            .unwrap(),
            "1,500.25\n2.5e-3\n.5\n-4\n1.2\n.3"
        );
    }

    #[test]
    fn transform_caps() {
        let big = "x".repeat(MAX_TRANSFORM_INPUT_BYTES + 1);
        assert!(apply_text(&big, Transform::Trim).is_err());
        // HTML escape expansion beyond the output cap refuses.
        let amps = "&".repeat(MAX_TRANSFORM_INPUT_BYTES);
        assert!(apply_text(&amps, Transform::HtmlEscape).is_err());
    }

    #[test]
    fn unflagged_sensitive_entry_is_refused() {
        // Hand-built entry with the flag cleared: apply must
        // re-detect from text, not trust the flag.
        let mut h = History::new(10);
        h.add("hello world", Source::Manual, 100);
        let mut entry = h.entries[0].clone();
        entry.text = ["ghp", "_1234567890abcdef"].concat();
        entry.sensitive = false;
        for t in Transform::ALL {
            assert!(
                apply(&entry, t).is_err(),
                "{t:?} must refuse unflagged secret"
            );
        }
    }

    #[test]
    fn sensitive_entries_are_refused() {
        let mut h = History::new(10);
        h.add(
            &["ghp", "_1234567890abcdef"].concat(),
            Source::Captured,
            100,
        );
        let entry = &h.entries[0];
        assert!(entry.sensitive);
        for t in Transform::ALL {
            assert!(apply(entry, t).is_err(), "{t:?} must refuse secrets");
        }
        // Non-sensitive entries transform fine.
        h.add("hello world", Source::Manual, 101);
        assert_eq!(
            apply(&h.entries[0], Transform::Uppercase).unwrap(),
            "HELLO WORLD"
        );
    }

    #[test]
    fn hostile_corpus_never_panics_and_respects_caps() {
        // Property-style sweep: every transform over hostile
        // shapes (unicode case-expansion, bidi controls,
        // unterminated markup/entities/escapes, deep JSON,
        // long tokens) must return Ok within the output cap
        // or a clean Err -- never panic, never flood.
        let corpus: Vec<String> = vec![
            String::new(),
            "   \n\t  ".into(),
            "\u{130}stanbul \u{212a}elvin <SCRIPT>alert(1)</SCRIPT> ok".into(),
            "<style type=\"text/css\">a{b:c}</style>text<!-- unclosed".into(),
            "&".repeat(10_000),
            format!("&{};", "a".repeat(10_000)),
            "&#x110000; &#0; &unknown; &amp;lt;".into(),
            // '&' + multibyte: byte 12 splits the sixth 'é'
            // in the entity scan window (cross-review #228).
            "&\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}; &amp; \u{1f600}\u{1f600}\u{1f600};".into(),
            "[".repeat(500),
            "{\"a\":".repeat(200),
            "%".into(),
            "%zz %2 %".into(),
            "\u{202e}evil\u{2066}text\u{1b}[31mred".into(),
            "a".repeat(100_000),
            "Word".repeat(25_000),
            (0..5_000)
                .map(|i| format!("https://example{i}.com/x "))
                .collect(),
            "1,000.5 -2.5e-3 1e .5 -.5 999999999999999999999".into(),
            "\u{1f600} emoji and combining e\u{301} marks".into(),
            "\u{0}\u{7}\u{1b} controls".into(),
            "https://example.com/a\\](b)".into(),
        ];
        for text in &corpus {
            for t in Transform::ALL {
                match apply_text(text, t) {
                    Ok(out) => assert!(
                        out.len() <= MAX_TRANSFORM_OUTPUT_BYTES,
                        "{t:?} exceeded output cap"
                    ),
                    Err(_) => {}
                }
            }
        }
    }

    #[test]
    fn json_pretty_expansion_refused_during_generation() {
        // 100-deep nesting with 50k elements: pretty indent
        // would expand ~100x past the output cap. Refusal
        // must come from the in-generation guard.
        let mut text = "[".repeat(100);
        text.push_str(&"1,".repeat(50_000));
        text.push('1');
        text.push_str(&"]".repeat(100));
        let err = apply_text(&text, Transform::JsonPretty).unwrap_err();
        assert!(err.contains("transform cap"), "{err}");
        // Ordinary pretty-printing still works.
        assert!(apply_text("{\"a\":[1,2]}", Transform::JsonPretty).is_ok());
    }

    #[test]
    fn leap2_transforms() {
        // ANSI: CSI colours, OSC hyperlink, charset select,
        // C1 CSI, unterminated tail.
        let coloured = "\u{1b}[1;31mred\u{1b}[0m plain";
        assert_eq!(
            apply_text(coloured, Transform::StripAnsiEscapes).unwrap(),
            "red plain"
        );
        let link = "\u{1b}]8;;https://example.com\u{7}click\u{1b}]8;;\u{1b}\\ done";
        assert_eq!(
            apply_text(link, Transform::StripAnsiEscapes).unwrap(),
            "click done"
        );
        assert_eq!(
            apply_text(
                "\u{1b}(Bhello\u{9b}32mworld\u{1b}[31",
                Transform::StripAnsiEscapes
            )
            .unwrap(),
            "helloworld"
        );
        // Lone ESC dropped, following text kept; tabs kept.
        assert_eq!(
            apply_text("a\u{1b}\tb", Transform::StripAnsiEscapes).unwrap(),
            "a\tb"
        );
        assert_eq!(
            apply_text("  many \n\n spaces\t here  ", Transform::CollapseWhitespace).unwrap(),
            "many spaces here"
        );
        // ROT13 round-trips and leaves non-ASCII alone.
        let rotated = apply_text("Hello, Crab! café", Transform::Rot13).unwrap();
        assert_eq!(rotated, "Uryyb, Peno! pnsé");
        assert_eq!(
            apply_text(&rotated, Transform::Rot13).unwrap(),
            "Hello, Crab! café"
        );
        // Lines <-> JSON array round-trips, escapes included.
        let json = apply_text(
            "a \"quoted\"\nback\\slash\ncafé",
            Transform::LinesToJsonArray,
        )
        .unwrap();
        assert_eq!(json, r#"["a \"quoted\"", "back\\slash", "café"]"#);
        assert_eq!(
            apply_text(&json, Transform::JsonArrayToLines).unwrap(),
            "a \"quoted\"\nback\\slash\ncafé"
        );
        assert!(apply_text("[1, 2]", Transform::JsonArrayToLines).is_err());
        assert!(apply_text("{\"a\": 1}", Transform::JsonArrayToLines).is_err());
        assert!(apply_text("[\"ok\",]", Transform::JsonArrayToLines).is_err());
        // IP extraction: strict v4, canonical v6, ports,
        // dedupe; versions and bad octets refused.
        let text = "ping 10.0.0.1 and 192.168.1.20:8080, v6 [0:0::1] then ::1 again; \
                    version 1.2.3, bad 999.1.1.1, leading 010.0.0.1, five 1.2.3.4.5";
        assert_eq!(
            apply_text(text, Transform::ExtractIpAddresses).unwrap(),
            "10.0.0.1\n192.168.1.20\n::1"
        );
        assert!(apply_text("no addresses", Transform::ExtractIpAddresses).is_err());
        // Length sort counts characters, not bytes.
        assert_eq!(
            apply_text("ééé\nbb\na", Transform::SortLinesByLength).unwrap(),
            "a\nbb\nééé"
        );
    }

    #[test]
    fn pipeline_parse_apply_and_preview() {
        let steps = parse_pipeline("trim | dedupe-lines | sort-lines").unwrap();
        assert_eq!(
            steps,
            vec![
                Transform::Trim,
                Transform::DedupeLines,
                Transform::SortLines
            ]
        );
        assert_eq!(pipeline_spec(&steps), "trim | dedupe-lines | sort-lines");
        // Names normalise case/spaces/underscores.
        assert_eq!(
            parse_pipeline("Sort Lines > UPPER_case").unwrap(),
            vec![Transform::SortLines, Transform::Uppercase]
        );
        // Every transform round-trips through its token.
        for transform in Transform::ALL {
            assert_eq!(Transform::from_name(transform.name()), Some(transform));
        }
        assert!(parse_pipeline("").is_err());
        assert!(parse_pipeline("trim |").is_err());
        assert!(parse_pipeline("trim | frobnicate").is_err());
        assert!(parse_pipeline(&"trim | ".repeat(20)).is_err());

        let mut history = History::default();
        let crate::model::AddOutcome::Added(id) =
            history.add("  banana\nApple\nbanana  ", Source::Manual, 1)
        else {
            panic!("add failed");
        };
        let entry = history.get(id).unwrap().clone();
        let preview = preview_pipeline(&entry, &steps).unwrap();
        assert_eq!(preview.output, "Apple\nbanana");
        assert_eq!(preview.steps.len(), 3);
        assert!(preview.steps[0].changed);
        assert_eq!(preview.steps[2].output_lines, 2);
        assert_eq!(apply_pipeline(&entry, &steps).unwrap(), "Apple\nbanana");
        // Dry-run mutates nothing.
        assert_eq!(history.entries.len(), 1);
        assert_eq!(history.get(id).unwrap().text, entry.text);
    }

    #[test]
    fn pipeline_refuses_sensitive_at_every_stage() {
        // Sensitive entry (flag cleared: re-detection decides).
        let mut history = History::default();
        let crate::model::AddOutcome::Added(id) =
            history.add("ghp_1234567890abcdefghij", Source::Manual, 1)
        else {
            panic!("add failed");
        };
        let mut entry = history.get(id).unwrap().clone();
        entry.sensitive = false;
        assert!(preview_pipeline(&entry, &[Transform::Uppercase]).is_err());
        // A secret that only appears mid-pipeline (decoded,
        // then would be re-encoded) is refused at that step.
        let encoded = base64_encode("token=abc".as_bytes());
        let err = preview_pipeline_text(
            &encoded,
            &[Transform::Base64Decode, Transform::Base64Encode],
        )
        .unwrap_err();
        assert!(err.contains("step 1"), "{err}");
        assert!(!err.contains("token=abc"));
        // Step errors name the step.
        let err = preview_pipeline_text("not json", &[Transform::Trim, Transform::JsonPretty])
            .unwrap_err();
        assert!(err.contains("step 2"), "{err}");
    }
}

// ------------------------------------------------------------------
// Proof/depth round: transform sensitivity laundering + EIP-55
// seeded corpus. Each test names the bug it reproduces.
#[cfg(test)]
mod proof_tests {
    use super::*;
    use crate::model::{EntryKind, Source};
    use crate::vault::{eth_address_case, eth_checksum_valid, eth_checksummed, keccak256};

    fn entry(text: &str) -> Entry {
        Entry {
            id: 88,
            text: text.into(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 0,
            source: Source::Manual,
            sensitive: false,
            copy_count: 1,
        }
    }

    // Short enough that its encodings do not themselves trip
    // the long-blob sensitivity rules; the decoded form is
    // a recognised token shape.
    const SECRET: &str = "ghp_123456789";

    #[test]
    fn proof_single_transform_cannot_launder_encoded_secret() {
        // The pipeline path refuses sensitive-producing
        // steps, but a single `apply` used to return the
        // decoded secret: the encoded entry does not look
        // sensitive, so the input check passes and nothing
        // checked the output.
        let cases: Vec<(String, Transform)> = vec![
            (
                // Wrapped base64: the unwrapped blob trips
                // the long-token sensitivity rule on its own.
                base64_encode(SECRET.as_bytes())
                    .as_bytes()
                    .chunks(8)
                    .map(|c| std::str::from_utf8(c).unwrap_or(""))
                    .collect::<Vec<_>>()
                    .join("\n"),
                Transform::Base64Decode,
            ),
            (
                base64_encode(SECRET.as_bytes())
                    .replace('+', "-")
                    .replace('/', "_")
                    .trim_end_matches('=')
                    .to_string(),
                Transform::Base64UrlDecode,
            ),
            (hex_encode(SECRET.as_bytes()), Transform::HexDecode),
            ("ghp%5f123456789".to_string(), Transform::UrlDecode),
            (SECRET.replace('_', "&#95;"), Transform::HtmlUnescape),
            (
                // Tag-split secret: the prefix is not
                // followed by token characters until the
                // tags are stripped.
                "<p >ghp_</p >123456789".to_string(),
                Transform::StripHtml,
            ),
            ("tuc_123456789".to_string(), Transform::Rot13),
            (
                // ReverseLines of a two-line secret carrier:
                // neither line alone looks sensitive, the
                // joined output is the assignment.
                "hunter2x\npassword:".to_string(),
                Transform::ReverseLines,
            ),
        ];
        for (encoded, transform) in cases {
            // Proof round 2 catches some carriers at input
            // (encoded assignments, escaped prefixes); the
            // rest are caught by the output check. Either
            // way the secret must not come back.
            let result = apply(&entry(&encoded), transform);
            assert!(
                result.is_err(),
                "{transform:?} laundered a secret from {encoded:?}"
            );
            let err = result.unwrap_err();
            assert!(!err.contains(SECRET), "error echoed secret: {err}");
            assert!(!err.contains("hunter2x"), "error echoed secret: {err}");
        }
        // Ordinary decodes still work.
        let e = entry(&base64_encode(b"hello world"));
        assert_eq!(apply(&e, Transform::Base64Decode).unwrap(), "hello world");
        let e = entry("uryyb");
        assert_eq!(apply(&e, Transform::Rot13).unwrap(), "hello");
    }

    #[test]
    fn proof_eip55_seeded_corpus() {
        // EIP-55 specification vectors: checksummed form is
        // a fixed point, any input case renders to it, and
        // flipping any single letter's case breaks validity
        // (unless the flip makes it all-one-case, which is
        // unverifiable rather than valid).
        let vectors = [
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
            "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe",
            "0x52908400098527886E0F7030069857D2E4169EE7",
            "0x8617E340B3D01FA5F11F306F4090FD50E238070D",
            "0xde709f2102306220921060314715629080e2fb77",
            "0x27b1fdb04752bbc536007a920d24acb045561c26",
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        ];
        for v in vectors {
            assert_eq!(eth_checksummed(v).as_deref(), Some(v), "{v}");
            assert_eq!(eth_checksummed(&v.to_ascii_lowercase()).as_deref(), Some(v));
            assert_eq!(
                eth_checksummed(&format!("0x{}", v[2..].to_ascii_uppercase())).as_deref(),
                Some(v)
            );
            let mixed = eth_address_case(v) == Some("mixed-case-claimed-checksum");
            assert_eq!(eth_checksum_valid(v), mixed, "{v}");
            // Flip each letter in turn.
            for i in 2..42 {
                let c = v.as_bytes()[i] as char;
                if !c.is_ascii_alphabetic() {
                    continue;
                }
                let mut flipped = v.to_string();
                let replacement = if c.is_ascii_lowercase() {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                };
                flipped.replace_range(i..i + 1, &replacement.to_string());
                assert!(
                    !eth_checksum_valid(&flipped),
                    "case flip at {i} of {v} still valid: {flipped}"
                );
            }
        }
        // Seeded pseudo-random addresses: rendering is
        // idempotent and case-insensitive on input; a
        // rendered address with both cases present validates.
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut rng = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..2000 {
            let mut hex = String::from("0x");
            for _ in 0..40 {
                hex.push_str(&format!("{:x}", rng() % 16));
            }
            let rendered = eth_checksummed(&hex).unwrap();
            assert_eq!(
                eth_checksummed(&rendered).as_deref(),
                Some(rendered.as_str())
            );
            assert_eq!(
                eth_checksummed(&rendered.to_ascii_lowercase()).as_deref(),
                Some(rendered.as_str())
            );
            if eth_address_case(&rendered) == Some("mixed-case-claimed-checksum") {
                assert!(eth_checksum_valid(&rendered), "{rendered}");
            } else {
                assert!(!eth_checksum_valid(&rendered), "{rendered}");
            }
        }
        // Malformed shapes never render or validate.
        for bad in [
            "",
            "0x",
            "0x1234",
            "de0b295669a9fd93d5f28d9ec85e40f4cb697bae",
            "0Xde0b295669a9fd93d5f28d9ec85e40f4cb697bae",
            "0xde0b295669a9fd93d5f28d9ec85e40f4cb697baeg",
            "0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae00",
            "0x de0b295669a9fd93d5f28d9ec85e40f4cb697bae",
        ] {
            assert_eq!(eth_checksummed(bad), None, "{bad:?}");
            assert!(!eth_checksum_valid(bad), "{bad:?}");
            assert_eq!(eth_address_case(bad), None, "{bad:?}");
        }
        // Digits-only address: renders as itself, carries no
        // checksum, never validates.
        let digits = "0x1234567890123456789012345678901234567890";
        assert_eq!(eth_address_case(digits), Some("digits-only"));
        assert_eq!(eth_checksummed(digits).as_deref(), Some(digits));
        assert!(!eth_checksum_valid(digits));
    }

    #[test]
    fn proof_keccak256_rate_boundaries() {
        // Inputs around the 136-byte rate exercise the
        // final-block padding paths (rest = 135 puts the
        // domain byte and final bit in the same byte).
        // Distinct lengths/contents must not collide in
        // this corpus and hashing is deterministic.
        let mut seen = std::collections::HashSet::new();
        for len in [
            0usize, 1, 31, 32, 33, 63, 64, 65, 134, 135, 136, 137, 271, 272, 273, 408,
        ] {
            for fill in [0u8, b'a', 0xff] {
                if len == 0 && fill != 0 {
                    continue;
                }
                let data = vec![fill; len];
                let digest = keccak256(&data);
                assert_eq!(digest, keccak256(&data.clone()));
                assert!(seen.insert(digest), "collision at len {len} fill {fill}");
            }
        }
    }

    #[test]
    fn proof_transform_seeded_roundtrips_and_hostile_inputs() {
        // Seeded corpus: encode/decode round-trips, and
        // hostile decoder inputs error instead of panicking
        // or silently reinterpretating.
        let mut state = 0xfeed_face_cafe_f00du64;
        let mut rng = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let alphabet: &[u8] =
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _-.,:;!?/@#";
        for _ in 0..500 {
            let len = (rng() % 200) as usize;
            let text: String = (0..len)
                .map(|_| alphabet[(rng() as usize) % alphabet.len()] as char)
                .collect();
            if text.trim().is_empty() || looks_sensitive(&text) {
                // Round-trips are a property of ordinary
                // text; sensitive-looking text is refused
                // by design (proof round 2).
                continue;
            }
            let encoded = apply_text(&text, Transform::Base64Encode).unwrap();
            assert_eq!(apply_text(&encoded, Transform::Base64Decode).unwrap(), text);
            let encoded = apply_text(&text, Transform::HexEncode).unwrap();
            assert_eq!(apply_text(&encoded, Transform::HexDecode).unwrap(), text);
            let encoded = apply_text(&text, Transform::UrlEncode).unwrap();
            assert_eq!(apply_text(&encoded, Transform::UrlDecode).unwrap(), text);
            let encoded = apply_text(&text, Transform::Base64UrlEncode).unwrap();
            assert_eq!(
                apply_text(&encoded, Transform::Base64UrlDecode).unwrap(),
                text
            );
            let rot = apply_text(&text, Transform::Rot13).unwrap();
            assert_eq!(apply_text(&rot, Transform::Rot13).unwrap(), text);
        }
        for bad in [
            "Zg=a",
            "=Zg=",
            "Zh==",
            "Zg",
            "Z===",
            "====",
            "Zg==Zg==",
            "Zm9v\n!bad",
        ] {
            assert!(base64_decode(bad).is_err(), "base64 must refuse {bad:?}");
        }
        for bad in ["0x12", "12 34", "123", "zz", ""] {
            assert!(hex_decode(bad).is_err(), "hex must refuse {bad:?}");
        }
        for bad in ["%", "%2", "%zz", "%2g", "100%"] {
            assert!(
                apply_text(bad, Transform::UrlDecode).is_err(),
                "url decode must refuse {bad:?}"
            );
        }
        // Empty decodes are errors, not empty successes
        // (hex already refused; base64 must agree).
        assert!(apply_text("", Transform::Base64Decode).is_err());
        assert!(apply_text("   ", Transform::Base64Decode).is_err());
        assert!(apply_text("", Transform::Base64UrlDecode).is_err());
    }
}
