//! Terminfo entry model and negotiation (Leap-10).
//!
//! `capabilities.rs` models what the terminal *claims* (env,
//! DA responses) and what a feature *needs*, but nothing modelled
//! the database every Unix program actually consults: the
//! terminfo entry named by `TERM`. When `TERM=xterm-kitty` reaches
//! a host without that entry, programs degrade unpredictably;
//! when an entry is hand-written or synced from another machine,
//! its capability strings are untrusted input that ends up written
//! to the terminal verbatim.
//!
//! This module is the pure data layer for that:
//!
//! - [`parse_entry`]: terminfo *source* form (as `infocmp` prints
//!   it) — header names/description, boolean / numeric / string
//!   capabilities, cancelled capabilities (`cap@`), `use=`
//!   inheritance recorded, escape decoding (`\E`, `\n`, `\^X`,
//!   octal), padding specs (`$<5>`) stripped and reported.
//! - [`resolve_use`]: fold `use=` inheritance against a
//!   caller-supplied database with cycle and depth limits;
//!   explicit capabilities win, cancelled ones delete inherited.
//! - [`fallback_chain`] / [`choose_entry`]: the degradation path
//!   for a `TERM` value (`xterm-kitty` → `xterm-256color` →
//!   `xterm` → `vt100` …) and picking the first entry a host
//!   actually has, so a session can advertise something real.
//! - [`negotiate`]: map an entry onto this crate's
//!   [`crate::capabilities::Feature`] set with per-feature
//!   evidence (which cap proved it), so "undercurl missing"
//!   is explainable instead of guessed.
//! - [`expand`]: a bounded `tparm` subset (`%p1%d`, `%i`, `%c`,
//!   arithmetic, conditionals refused) for cursor-addressing
//!   style strings, with output caps and no panics on hostile
//!   format strings.
//!
//! Nothing reads `/usr/share/terminfo`, the environment, or the
//! filesystem: entries and databases are injected values.

use std::collections::BTreeMap;

use crate::capabilities::Feature;

/// Whole-source cap. Real entries are a few KiB.
pub const MAX_SOURCE_BYTES: usize = 256 * 1024;
/// Capabilities retained from one entry.
pub const MAX_CAPS: usize = 1024;
/// Names (aliases) in one header.
pub const MAX_NAMES: usize = 16;
/// Characters in one capability name.
pub const MAX_CAP_NAME_CHARS: usize = 32;
/// Bytes in one decoded string capability.
pub const MAX_CAP_VALUE_BYTES: usize = 4096;
/// `use=` inheritance depth.
pub const MAX_USE_DEPTH: usize = 8;
/// Total `use=` resolution work (targets visited + caps
/// examined). Depth alone does not bound a diamond/forged
/// `use=` graph: 8 targets per entry at depth 8 re-clones
/// caps exponentially without a budget (proof round 10).
pub const MAX_USE_WORK: usize = 32_768;
/// Entries in a fallback chain.
pub const MAX_FALLBACK: usize = 12;
/// Expanded `tparm` output cap.
pub const MAX_EXPANDED_BYTES: usize = 4096;
/// Parameters accepted by [`expand`].
pub const MAX_PARAMS: usize = 9;

/// One capability value. `Cancelled` is the `cap@` form: it
/// deletes an inherited capability rather than merely omitting it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CapValue {
    Bool,
    Num(i64),
    Str(Vec<u8>),
    Cancelled,
}

impl CapValue {
    pub fn kind(&self) -> &'static str {
        match self {
            CapValue::Bool => "boolean",
            CapValue::Num(_) => "numeric",
            CapValue::Str(_) => "string",
            CapValue::Cancelled => "cancelled",
        }
    }
}

/// A parsed terminfo entry (source form).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    /// Primary name first, then aliases.
    pub names: Vec<String>,
    pub description: String,
    pub caps: BTreeMap<String, CapValue>,
    /// `use=` targets, in order.
    pub uses: Vec<String>,
}

impl Entry {
    pub fn primary_name(&self) -> &str {
        self.names.first().map(String::as_str).unwrap_or("")
    }
    pub fn bool_cap(&self, name: &str) -> bool {
        matches!(self.caps.get(name), Some(CapValue::Bool))
    }
    pub fn num_cap(&self, name: &str) -> Option<i64> {
        match self.caps.get(name) {
            Some(CapValue::Num(n)) => Some(*n),
            _ => None,
        }
    }
    pub fn str_cap(&self, name: &str) -> Option<&[u8]> {
        match self.caps.get(name) {
            Some(CapValue::Str(bytes)) => Some(bytes),
            _ => None,
        }
    }
    /// Colour count from `colors#`, clamped to a sane range;
    /// absent/invalid reads as 0 (monochrome), never negative.
    pub fn colors(&self) -> u32 {
        match self.num_cap("colors") {
            Some(n) if n > 0 => n.min(1 << 24) as u32,
            _ => 0,
        }
    }
    pub fn columns(&self) -> Option<u32> {
        self.num_cap("cols")
            .filter(|n| *n > 0)
            .map(|n| n.min(100_000) as u32)
    }
    pub fn lines(&self) -> Option<u32> {
        self.num_cap("lines")
            .filter(|n| *n > 0)
            .map(|n| n.min(100_000) as u32)
    }
}

/// Parse outcome: entry plus non-fatal findings. Hostile or
/// sloppy entries still parse what is unambiguous; everything
/// dropped is counted in `issues`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParseReport {
    pub entry: Entry,
    pub issues: Vec<String>,
    /// Padding specs (`$<…>`) stripped from string caps.
    pub padding_stripped: usize,
}

/// Known boolean capability names (terminfo(5) subset this crate
/// or a profile importer plausibly checks). Used only to warn on
/// type mismatches; unknown caps are kept, not refused.
const BOOL_CAPS: &[&str] = &[
    "am", "bce", "bw", "ccc", "chts", "da", "db", "eo", "eslok", "gn", "hc", "hls", "hs", "hz",
    "in", "km", "mc5i", "mir", "msgr", "npc", "nrrmc", "nxon", "os", "ul", "xenl", "xon", "OTbs",
    "Tc", "RGB",
];
const NUM_CAPS: &[&str] = &[
    "cols", "colors", "it", "lh", "lines", "lm", "lw", "ma", "ncv", "nlab", "pairs", "pb", "vt",
    "wsl", "xmc",
];

/// Issues are capped and length-bounded (proof22):
/// duplicate-cap issues accumulated unbounded (40k from
/// one entry) and bad fields were echoed whole.
fn push_issue(issues: &mut Vec<String>, message: String) {
    const MAX_ISSUES: usize = 64;
    if issues.len() > MAX_ISSUES {
        return;
    }
    if issues.len() == MAX_ISSUES {
        issues.push("further issues truncated".to_string());
        return;
    }
    let mut message = message;
    if message.len() > 256 {
        let mut end = 253;
        while end > 0 && !message.is_char_boundary(end) {
            end -= 1;
        }
        message.truncate(end);
        message.push_str("...");
    }
    issues.push(message);
}

fn cap_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= MAX_CAP_NAME_CHARS
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
}

/// Decode terminfo string escapes into bytes. Returns the bytes
/// and how many padding specs were stripped. Unknown escapes are
/// kept literally (the backslash included) rather than guessed.
fn decode_string(raw: &str, issues: &mut Vec<String>, cap: &str) -> (Vec<u8>, usize) {
    let bytes = raw.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    let mut padding = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if out.len() >= MAX_CAP_VALUE_BYTES {
            push_issue(issues, format!("cap {cap}: value truncated at cap"));
            break;
        }
        match bytes[i] {
            b'\\' if i + 1 < bytes.len() => {
                let c = bytes[i + 1];
                let decoded = match c {
                    b'E' | b'e' => Some(0x1b),
                    b'n' => Some(b'\n'),
                    b'r' => Some(b'\r'),
                    b't' => Some(b'\t'),
                    b'b' => Some(b'\x08'),
                    b'f' => Some(b'\x0c'),
                    b's' => Some(b' '),
                    b'\\' => Some(b'\\'),
                    b'^' => Some(b'^'),
                    b',' => Some(b','),
                    b'0'..=b'7' => {
                        // Up to three octal digits.
                        let mut value: u32 = 0;
                        let mut digits = 0;
                        while digits < 3
                            && i + 1 + digits < bytes.len()
                            && (b'0'..=b'7').contains(&bytes[i + 1 + digits])
                        {
                            value = value * 8 + u32::from(bytes[i + 1 + digits] - b'0');
                            digits += 1;
                        }
                        if value > 0o377 {
                            // \400 / \777 wrapped to NUL /
                            // 0xFF silently (proof24): record
                            // an issue and keep the escape
                            // literal, like unknown escapes.
                            push_issue(
                                issues,
                                format!("cap {cap}: octal escape out of byte range"),
                            );
                            out.push(b'\\');
                            out.extend_from_slice(&bytes[i + 1..i + 1 + digits]);
                        } else {
                            out.push(value as u8);
                        }
                        i += 1 + digits;
                        continue;
                    }
                    _ => None,
                };
                match decoded {
                    Some(byte) => out.push(byte),
                    None => {
                        out.push(b'\\');
                        out.push(c);
                    }
                }
                i += 2;
            }
            b'^' if i + 1 < bytes.len() && bytes[i + 1].is_ascii() => {
                // ^X control notation; ^? is DEL.
                let c = bytes[i + 1];
                out.push(if c == b'?' { 0x7f } else { c & 0x1f });
                i += 2;
            }
            b'$' if i + 1 < bytes.len() && bytes[i + 1] == b'<' => {
                // Padding $<...>: strip through '>' (bounded).
                padding += 1;
                let mut j = i + 2;
                while j < bytes.len() && bytes[j] != b'>' && j - i <= 16 {
                    j += 1;
                }
                i = if j < bytes.len() && bytes[j] == b'>' {
                    j + 1
                } else {
                    j
                };
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    (out, padding)
}

/// Parse terminfo source text. The first non-comment line is the
/// header (`name|alias|description,`); the rest is a
/// comma-separated capability list, possibly across lines.
/// Comment lines start with `#` at column 0 (a `#` inside the
/// capability list is the numeric separator, not a comment).
pub fn parse_entry(source: &str) -> Result<ParseReport, String> {
    if source.len() > MAX_SOURCE_BYTES {
        return Err(format!("terminfo source exceeds {MAX_SOURCE_BYTES} bytes"));
    }
    let mut report = ParseReport::default();
    let mut lines = source.lines().filter(|line| !line.starts_with('#'));
    let header = lines
        .next()
        .ok_or_else(|| "empty terminfo source".to_string())?
        .trim()
        .trim_end_matches(',');
    if header.is_empty() {
        return Err("terminfo header is empty".to_string());
    }
    let mut parts: Vec<&str> = header.split('|').collect();
    // Last field is the long description when there are 2+ fields
    // and it contains a space or is not a plausible TERM name.
    if parts.len() >= 2 {
        let last = parts[parts.len() - 1].trim();
        if last.contains(char::is_whitespace) || !crate::capabilities::is_sane_term(last) {
            report.entry.description = crate::capabilities::sanitize_terminal_text(last);
            parts.pop();
        }
    }
    for name in parts {
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        if report.entry.names.len() >= MAX_NAMES {
            push_issue(
                &mut report.issues,
                "too many header names; extras dropped".into(),
            );
            break;
        }
        if !crate::capabilities::is_sane_term(name) {
            push_issue(
                &mut report.issues,
                "implausible terminal name dropped".to_string(),
            );
            continue;
        }
        report.entry.names.push(name.to_string());
    }
    if report.entry.names.is_empty() {
        return Err("terminfo header has no usable name".to_string());
    }

    let body: String = lines.collect::<Vec<_>>().join("\n");
    for field in split_caps(&body) {
        let field = field.trim();
        if field.is_empty() {
            continue;
        }
        if report.entry.caps.len() >= MAX_CAPS {
            push_issue(
                &mut report.issues,
                "capability cap reached; rest dropped".into(),
            );
            break;
        }
        parse_cap(field, &mut report);
    }
    Ok(report)
}

/// Split on commas that are not escaped (`\,` inside a string cap
/// is data). Terminfo has no quoting, so this is the whole rule.
fn split_caps(body: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                current.push(c);
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            ',' => fields.push(std::mem::take(&mut current)),
            _ => current.push(c),
        }
    }
    if !current.trim().is_empty() {
        fields.push(current);
    }
    fields
}

fn parse_cap(field: &str, report: &mut ParseReport) {
    // Cancelled: name@
    if let Some(name) = field.strip_suffix('@') {
        let name = name.trim();
        if cap_name_ok(name) {
            insert_cap(report, name, CapValue::Cancelled);
        } else {
            push_issue(&mut report.issues, "bad cancelled cap".to_string());
        }
        return;
    }
    if let Some((name, value)) = field.split_once('=') {
        let name = name.trim();
        if !cap_name_ok(name) {
            push_issue(&mut report.issues, "bad capability name".to_string());
            return;
        }
        if name == "use" {
            let target = value.trim();
            if crate::capabilities::is_sane_term(target) {
                if report.entry.uses.len() < MAX_USE_DEPTH {
                    report.entry.uses.push(target.to_string());
                } else {
                    push_issue(&mut report.issues, "too many use= targets".into());
                }
            } else {
                push_issue(&mut report.issues, "implausible use= target".to_string());
            }
            return;
        }
        let (bytes, padding) = decode_string(value, &mut report.issues, name);
        report.padding_stripped += padding;
        if BOOL_CAPS.contains(&name) || NUM_CAPS.contains(&name) {
            push_issue(
                &mut report.issues,
                format!("cap {name} is not a string capability"),
            );
        }
        insert_cap(report, name, CapValue::Str(bytes));
        return;
    }
    if let Some((name, value)) = field.split_once('#') {
        let name = name.trim();
        if !cap_name_ok(name) {
            push_issue(&mut report.issues, "bad capability name".to_string());
            return;
        }
        // Only the spelling infocmp emits: optional `-`, then
        // canonical decimal. `+80`, `080`, ` 80`, `-0` are
        // hand-edited garbage, counted and skipped.
        let canonical = {
            let digits = value.strip_prefix('-').unwrap_or(value);
            !digits.is_empty()
                && digits.bytes().all(|b| b.is_ascii_digit())
                && !(digits.len() > 1 && digits.starts_with('0'))
                && value != "-0"
        };
        match canonical.then(|| value.parse::<i64>()).and_then(|r| r.ok()) {
            Some(n) => {
                if BOOL_CAPS.contains(&name) {
                    push_issue(
                        &mut report.issues,
                        format!("cap {name} is not a numeric capability"),
                    );
                }
                insert_cap(report, name, CapValue::Num(n));
            }
            None => push_issue(&mut report.issues, format!("cap {name}: bad number")),
        }
        return;
    }
    // Bare name: boolean.
    if cap_name_ok(field) {
        if NUM_CAPS.contains(&field) {
            push_issue(
                &mut report.issues,
                format!("cap {field} is not a boolean capability"),
            );
        }
        insert_cap(report, field, CapValue::Bool);
    } else {
        push_issue(&mut report.issues, "unparseable capability".to_string());
    }
}

fn insert_cap(report: &mut ParseReport, name: &str, value: CapValue) {
    if report.entry.caps.contains_key(name) {
        push_issue(
            &mut report.issues,
            format!("duplicate cap {name}; last wins"),
        );
    }
    report.entry.caps.insert(name.to_string(), value);
}

/// Fold `use=` inheritance: start from the entry's own caps,
/// fill gaps from each used entry (recursively), honour
/// cancellations. `db` maps terminal name → entry. Missing
/// targets and cycles are reported, never fatal: a partial
/// entry with known gaps beats refusing to start.
pub fn resolve_use(entry: &Entry, db: &BTreeMap<String, Entry>) -> (Entry, Vec<String>) {
    let mut issues = Vec::new();
    let mut resolved = entry.clone();
    let mut visiting: Vec<String> = vec![entry.primary_name().to_string()];
    let mut work = 0usize;
    resolve_into(
        &mut resolved,
        entry,
        db,
        0,
        &mut visiting,
        &mut issues,
        &mut work,
    );
    // Cancelled caps have done their work; drop them so callers
    // see plain absence.
    resolved.caps.retain(|_, v| *v != CapValue::Cancelled);
    resolved.uses.clear();
    (resolved, issues)
}

fn resolve_into(
    out: &mut Entry,
    from: &Entry,
    db: &BTreeMap<String, Entry>,
    depth: usize,
    visiting: &mut Vec<String>,
    issues: &mut Vec<String>,
    work: &mut usize,
) {
    if depth >= MAX_USE_DEPTH {
        push_issue(issues, "use= chain too deep; truncated".into());
        return;
    }
    for target in &from.uses {
        *work = work.saturating_add(1);
        if *work > MAX_USE_WORK {
            if !issues.iter().any(|i| i.contains("budget")) {
                push_issue(
                    issues,
                    "use= resolution work budget exceeded; truncated".into(),
                );
            }
            return;
        }
        if visiting.iter().any(|name| name == target) {
            push_issue(
                issues,
                format!(
                    "use= cycle through {}; skipped",
                    crate::capabilities::sanitize_terminal_text(target)
                ),
            );
            continue;
        }
        let Some(base) = db.get(target) else {
            push_issue(
                issues,
                format!(
                    "use={} not in database; skipped",
                    crate::capabilities::sanitize_terminal_text(target)
                ),
            );
            continue;
        };
        for (name, value) in &base.caps {
            *work = work.saturating_add(1);
            if *work > MAX_USE_WORK {
                if !issues.iter().any(|i| i.contains("budget")) {
                    push_issue(
                        issues,
                        "use= resolution work budget exceeded; truncated".into(),
                    );
                }
                return;
            }
            // Own caps (including cancellations) always win.
            out.caps
                .entry(name.clone())
                .or_insert_with(|| value.clone());
        }
        visiting.push(target.clone());
        resolve_into(out, base, db, depth + 1, visiting, issues, work);
        visiting.pop();
    }
}

/// Degradation chain for a `TERM` value: the value itself, then
/// progressively more generic names a remote host is likelier to
/// have. Deterministic and bounded; the last resort is `vt100`,
/// then `dumb` only when the input already was dumb-ish (we never
/// *recommend* dumb for a real terminal).
pub fn fallback_chain(term: &str) -> Vec<String> {
    let term = term.trim().to_ascii_lowercase();
    if term.is_empty() || !crate::capabilities::is_sane_term(&term) {
        return vec!["xterm-256color".into(), "xterm".into(), "vt100".into()];
    }
    let mut chain: Vec<String> = Vec::new();
    let push = |chain: &mut Vec<String>, name: &str| {
        if chain.len() < MAX_FALLBACK && !chain.iter().any(|n| n == name) {
            chain.push(name.to_string());
        }
    };
    push(&mut chain, &term);
    // Strip vendor/feature suffixes one at a time:
    // xterm-kitty-256color -> xterm-kitty -> xterm.
    let mut stem = term.clone();
    while let Some((head, _)) = stem.rsplit_once('-') {
        if head.is_empty() {
            break;
        }
        stem = head.to_string();
        push(&mut chain, &stem);
    }
    // Family defaults.
    let family = term.split('-').next().unwrap_or("");
    match family {
        "xterm" | "kitty" | "wezterm" | "alacritty" | "ghostty" | "foot" | "contour" => {
            push(&mut chain, "xterm-256color");
            push(&mut chain, "xterm");
        }
        "screen" | "tmux" => {
            push(&mut chain, "screen-256color");
            push(&mut chain, "screen");
            push(&mut chain, "xterm-256color");
        }
        "linux" => push(&mut chain, "linux"),
        "vt100" | "vt220" | "ansi" => {}
        "dumb" | "unknown" => {
            push(&mut chain, "vt100");
            return chain;
        }
        _ => push(&mut chain, "xterm-256color"),
    }
    push(&mut chain, "vt100");
    chain
}

/// Pick the first fallback-chain name present in `available`.
/// Returns the chosen name and how many steps down the chain it
/// was (0 = exact match).
pub fn choose_entry<'a>(term: &str, available: &[&'a str]) -> Option<(&'a str, usize)> {
    for (step, candidate) in fallback_chain(term).iter().enumerate() {
        if let Some(found) = available.iter().find(|name| *name == candidate) {
            return Some((found, step));
        }
    }
    None
}

/// One feature verdict from negotiation, with its evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeatureVerdict {
    pub feature: Feature,
    pub supported: bool,
    /// Capability that proved it (or whose absence denied it).
    pub evidence: &'static str,
}

/// Map an entry onto crate features. Only claims the entry can
/// actually prove are marked supported: `colors#256` proves the
/// palette, `Tc`/`RGB` proves truecolour, `sitm` italic, and so
/// on. Features terminfo cannot express (kitty keyboard, OSC 8)
/// are reported unsupported with evidence `"not in terminfo"` —
/// callers must use `capabilities.rs` query responses for those,
/// which is exactly the honesty split that module describes.
pub fn negotiate(entry: &Entry) -> Vec<FeatureVerdict> {
    let colors = entry.colors();
    let has_str = |name: &str| entry.str_cap(name).is_some_and(|b| !b.is_empty());
    let verdict = |feature, supported, evidence| FeatureVerdict {
        feature,
        supported,
        evidence,
    };
    vec![
        verdict(
            Feature::TrueColor,
            entry.bool_cap("Tc") || entry.bool_cap("RGB"),
            if entry.bool_cap("Tc") { "Tc" } else { "RGB" },
        ),
        verdict(Feature::Palette256, colors >= 256, "colors#"),
        verdict(Feature::Italic, has_str("sitm"), "sitm"),
        verdict(Feature::Strikethrough, has_str("smxx"), "smxx"),
        verdict(Feature::Undercurl, has_str("Smulx"), "Smulx"),
        verdict(Feature::Dim, has_str("dim"), "dim"),
        verdict(Feature::Hyperlinks, false, "not in terminfo"),
        verdict(Feature::ClipboardOsc52, has_str("Ms"), "Ms"),
        verdict(
            Feature::BracketedPaste,
            has_str("BE") && has_str("BD"),
            "BE/BD",
        ),
        verdict(
            Feature::FocusReporting,
            has_str("fe") && has_str("fd"),
            "fe/fd",
        ),
        verdict(Feature::MouseSgr, has_str("XM"), "XM"),
        verdict(Feature::AlternateScreen, has_str("smcup"), "smcup"),
        verdict(Feature::SynchronizedOutput, has_str("Sync"), "Sync"),
        verdict(Feature::KittyKeyboard, false, "not in terminfo"),
        // Neither `kbs` (backspace) nor `kind` (insert key)
        // proves modifyOtherKeys; terminfo cannot express it.
        verdict(Feature::ModifyOtherKeys, false, "not in terminfo"),
        verdict(Feature::KittyGraphics, false, "not in terminfo"),
        verdict(Feature::Sixel, false, "not in terminfo"),
        verdict(Feature::InlineImages, false, "not in terminfo"),
        verdict(Feature::ShellIntegration, false, "not in terminfo"),
        verdict(Feature::Notifications, false, "not in terminfo"),
        verdict(Feature::CursorShape, has_str("Ss"), "Ss"),
        verdict(Feature::GraphemeClustering, false, "not in terminfo"),
        verdict(Feature::InBandResize, false, "not in terminfo"),
        verdict(Feature::ColorSchemeReporting, false, "not in terminfo"),
    ]
}

/// Expand a terminfo parameterized string (bounded `tparm`
/// subset): `%p1`..`%p9` push, `%i` increment first two params,
/// `%d`/`%2d`/`%02d`/`%x`/`%c`/`%s` output, `%{n}` constant,
/// `%'c'` char constant, `%+ %- %* %/ %m` arithmetic, `%%`
/// literal. Conditionals (`%?`), variables (`%P`/`%g`) and
/// anything else are refused with the offset — a half-expanded
/// cursor sequence is worse than none.
pub fn expand(format: &[u8], params: &[i64]) -> Result<Vec<u8>, String> {
    if format.len() > MAX_CAP_VALUE_BYTES {
        return Err("format string too long".into());
    }
    if params.len() > MAX_PARAMS {
        return Err(format!("at most {MAX_PARAMS} parameters"));
    }
    let mut params: Vec<i64> = params.to_vec();
    params.resize(MAX_PARAMS, 0);
    let mut stack: Vec<i64> = Vec::new();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0usize;
    let push_out = |out: &mut Vec<u8>, bytes: &[u8]| -> Result<(), String> {
        if out.len() + bytes.len() > MAX_EXPANDED_BYTES {
            return Err("expanded output exceeds cap".into());
        }
        out.extend_from_slice(bytes);
        Ok(())
    };
    while i < format.len() {
        if format[i] != b'%' {
            push_out(&mut out, &format[i..i + 1])?;
            i += 1;
            continue;
        }
        let rest = &format[i + 1..];
        if rest.is_empty() {
            return Err(format!("dangling % at offset {i}"));
        }
        match rest[0] {
            b'%' => {
                push_out(&mut out, b"%")?;
                i += 2;
            }
            b'i' => {
                params[0] = params[0]
                    .checked_add(1)
                    .ok_or("arithmetic overflow in tparm")?;
                params[1] = params[1]
                    .checked_add(1)
                    .ok_or("arithmetic overflow in tparm")?;
                i += 2;
            }
            b'p' => {
                let digit = rest.get(1).copied().unwrap_or(0);
                if !(b'1'..=b'9').contains(&digit) {
                    return Err(format!("bad parameter reference at offset {i}"));
                }
                if stack.len() >= 64 {
                    return Err("parameter stack overflow".into());
                }
                stack.push(params[usize::from(digit - b'1')]);
                i += 3;
            }
            b'{' => {
                let end = rest
                    .iter()
                    .position(|b| *b == b'}')
                    .ok_or_else(|| format!("unterminated %{{ at offset {i}"))?;
                let text = std::str::from_utf8(&rest[1..end])
                    .map_err(|_| format!("bad constant at offset {i}"))?;
                // Canonical decimal only (`+5`/`05` refused).
                let digits = text.strip_prefix('-').unwrap_or(text);
                if digits.is_empty()
                    || !digits.bytes().all(|b| b.is_ascii_digit())
                    || (digits.len() > 1 && digits.starts_with('0'))
                {
                    return Err(format!("bad constant at offset {i}"));
                }
                let value: i64 = text
                    .parse()
                    .map_err(|_| format!("bad constant at offset {i}"))?;
                stack.push(value);
                i += 1 + end + 1;
            }
            b'\'' => {
                if rest.len() < 3 || rest[2] != b'\'' {
                    return Err(format!("bad char constant at offset {i}"));
                }
                stack.push(i64::from(rest[1]));
                i += 4;
            }
            b'+' | b'-' | b'*' | b'/' | b'm' => {
                let b = stack.pop().ok_or("stack underflow in arithmetic")?;
                let a = stack.pop().ok_or("stack underflow in arithmetic")?;
                // Checked (proof22): saturating arithmetic
                // reported a wrong value as success.
                let value = match rest[0] {
                    b'+' => a.checked_add(b).ok_or("arithmetic overflow in tparm")?,
                    b'-' => a.checked_sub(b).ok_or("arithmetic overflow in tparm")?,
                    b'*' => a.checked_mul(b).ok_or("arithmetic overflow in tparm")?,
                    // checked: i64::MIN / -1 overflows in
                    // debug and release (proof round 4).
                    b'/' => a.checked_div(b).ok_or("division overflow in tparm")?,
                    _ => a.checked_rem(b).ok_or("modulo overflow in tparm")?,
                };
                stack.push(value);
                i += 2;
            }
            b'd' | b'x' | b'X' | b'o' | b'c' => {
                let value = stack.pop().ok_or("stack underflow in output")?;
                let text = match rest[0] {
                    b'd' => value.to_string(),
                    b'x' => format!("{value:x}"),
                    b'X' => format!("{value:X}"),
                    b'o' => format!("{value:o}"),
                    _ => {
                        let byte = u8::try_from(value).map_err(|_| "char out of range")?;
                        push_out(&mut out, &[byte])?;
                        i += 2;
                        continue;
                    }
                };
                push_out(&mut out, text.as_bytes())?;
                i += 2;
            }
            b'0'..=b'9' | b':' | b' ' | b'#' => {
                // printf-style width/precision before d/x/o:
                // %02d, %3d, %-3d, %:3d (colon = terminfo's
                // "next char is literal format" marker, skipped).
                let mut j = 0usize;
                let mut zero_pad = false;
                let mut left = false;
                let mut width: usize = 0;
                if rest[j] == b':' {
                    j += 1;
                }
                while j < rest.len() && matches!(rest[j], b'-' | b' ' | b'#') {
                    if rest[j] == b'-' {
                        left = true;
                    }
                    j += 1;
                }
                if j < rest.len() && rest[j] == b'0' {
                    zero_pad = true;
                    j += 1;
                }
                while j < rest.len() && rest[j].is_ascii_digit() {
                    width = width * 10 + usize::from(rest[j] - b'0');
                    if width > 64 {
                        return Err(format!("field width too large at offset {i}"));
                    }
                    j += 1;
                }
                // Precision (.N) accepted and ignored for integers
                // beyond zero-padding to N, handled as width.
                if j < rest.len() && rest[j] == b'.' {
                    j += 1;
                    let mut precision: usize = 0;
                    while j < rest.len() && rest[j].is_ascii_digit() {
                        precision = precision * 10 + usize::from(rest[j] - b'0');
                        if precision > 64 {
                            return Err(format!("precision too large at offset {i}"));
                        }
                        j += 1;
                    }
                    zero_pad = true;
                    width = width.max(precision);
                }
                let conv = rest.get(j).copied().unwrap_or(0);
                if !matches!(conv, b'd' | b'x' | b'X' | b'o') {
                    return Err(format!("unsupported conversion at offset {i}"));
                }
                let value = stack.pop().ok_or("stack underflow in output")?;
                let body = match conv {
                    b'd' => value.to_string(),
                    b'x' => format!("{value:x}"),
                    b'X' => format!("{value:X}"),
                    _ => format!("{value:o}"),
                };
                let padded = if body.len() >= width {
                    body
                } else if left {
                    format!("{body:<width$}")
                } else if zero_pad && !body.starts_with('-') {
                    format!("{body:0>width$}")
                } else {
                    format!("{body:>width$}")
                };
                push_out(&mut out, padded.as_bytes())?;
                i += 1 + j + 1;
            }
            other => {
                return Err(format!(
                    "unsupported tparm construct %{} at offset {i}",
                    other as char
                ));
            }
        }
    }
    Ok(out)
}

/// Content-light one-line summary (names and counts; capability
/// strings never echoed — they are escape sequences).
pub fn summary(report: &ParseReport, term: &str) -> String {
    let entry = &report.entry;
    let verdicts = negotiate(entry);
    let supported = verdicts.iter().filter(|v| v.supported).count();
    let chain = fallback_chain(term);
    format!(
        "terminfo {}: {} cap(s), {} colour(s), {}/{} feature(s) provable, {} issue(s), fallback {}",
        // A forged entry's primary name is untrusted text.
        crate::capabilities::sanitize_terminal_text(entry.primary_name()),
        entry.caps.len(),
        entry.colors(),
        supported,
        verdicts.len(),
        report.issues.len(),
        chain.join(" > ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const XTERM: &str = "\
# comment
xterm-256color|xterm with 256 colors,
\tam, bce, ccc, km, mir, msgr, xenl,
\tcols#80, lines#24, colors#256, pairs#65536,
\tbel=^G, clear=\\E[H\\E[2J, cup=\\E[%i%p1%d;%p2%dH,
\tsitm=\\E[3m, smxx=\\E[9m, dim=\\E[2m, Ms=\\E]52;%p1%s;%p2%s\\007,
\tsmcup=\\E[?1049h, rmcup=\\E[?1049l, BE=\\E[?2004h, BD=\\E[?2004l,
\tuse=xterm-basic,
";

    #[test]
    fn parses_header_and_caps() {
        let report = parse_entry(XTERM).expect("parse");
        assert_eq!(report.entry.names, vec!["xterm-256color"]);
        assert_eq!(report.entry.description, "xterm with 256 colors");
        assert!(report.entry.bool_cap("am"));
        assert_eq!(report.entry.colors(), 256);
        assert_eq!(report.entry.columns(), Some(80));
        assert_eq!(report.entry.str_cap("bel"), Some(&[7u8][..]));
        assert_eq!(report.entry.uses, vec!["xterm-basic"]);
        assert!(report.issues.is_empty(), "{:?}", report.issues);
    }

    #[test]
    fn aliases_and_escapes() {
        let src = "vt100|vt100-am|DEC VT100,\n am, cols#80, cr=\\r, tab=^I, weird=\\E[?1h$<5>, comma=a\\,b,\n";
        let report = parse_entry(src).expect("parse");
        assert_eq!(report.entry.names, vec!["vt100", "vt100-am"]);
        assert_eq!(report.entry.str_cap("tab"), Some(&[9u8][..]));
        assert_eq!(report.padding_stripped, 1);
        assert_eq!(report.entry.str_cap("comma"), Some(&b"a,b"[..]));
    }

    #[test]
    fn cancelled_and_duplicate_and_type_warnings() {
        let src = "x|x term,\n am, am, sitm@, cols=wide, colors#many, bogus cap!,\n";
        let report = parse_entry(src).expect("parse");
        assert_eq!(report.entry.caps.get("sitm"), Some(&CapValue::Cancelled));
        assert!(report.issues.iter().any(|i| i.contains("duplicate")));
        assert!(report.issues.iter().any(|i| i.contains("not a string")));
        assert!(report.issues.iter().any(|i| i.contains("bad number")));
    }

    #[test]
    fn resolve_use_inherits_and_cancels() {
        let base = parse_entry("base|base term,\n am, sitm=\\E[3m, cols#80,\n")
            .expect("base")
            .entry;
        let child = parse_entry("child|child term,\n sitm@, lines#24, use=base,\n")
            .expect("child")
            .entry;
        let mut db = BTreeMap::new();
        db.insert("base".to_string(), base);
        let (resolved, issues) = resolve_use(&child, &db);
        assert!(issues.is_empty(), "{issues:?}");
        assert!(resolved.bool_cap("am"));
        assert_eq!(resolved.columns(), Some(80));
        assert!(resolved.str_cap("sitm").is_none(), "cancelled cap deleted");
        assert!(resolved.uses.is_empty());
    }

    #[test]
    fn resolve_use_cycle_and_missing() {
        let a = parse_entry("a|a term,\n use=b, use=ghost,\n")
            .expect("a")
            .entry;
        let b = parse_entry("b|b term,\n use=a,\n").expect("b").entry;
        let mut db = BTreeMap::new();
        db.insert("a".to_string(), a.clone());
        db.insert("b".to_string(), b);
        let (_resolved, issues) = resolve_use(&a, &db);
        assert!(issues.iter().any(|i| i.contains("cycle")), "{issues:?}");
        assert!(issues.iter().any(|i| i.contains("ghost")), "{issues:?}");
    }

    #[test]
    fn fallback_chains() {
        assert_eq!(
            fallback_chain("xterm-kitty"),
            vec!["xterm-kitty", "xterm", "xterm-256color", "vt100"]
        );
        assert_eq!(fallback_chain("tmux-256color")[0], "tmux-256color");
        assert!(fallback_chain("tmux-256color").contains(&"screen".to_string()));
        assert_eq!(fallback_chain(""), vec!["xterm-256color", "xterm", "vt100"]);
        assert_eq!(fallback_chain("dumb"), vec!["dumb", "vt100"]);
        // Hostile TERM never propagates into the chain.
        let chain = fallback_chain("x;rm -rf");
        assert!(!chain.iter().any(|n| n.contains(';')));
    }

    #[test]
    fn choose_entry_steps() {
        let available = ["vt100", "xterm-256color", "linux"];
        assert_eq!(
            choose_entry("xterm-kitty", &available),
            Some(("xterm-256color", 2))
        );
        assert_eq!(choose_entry("linux", &available), Some(("linux", 0)));
        assert_eq!(choose_entry("amiga", &["vt100"]), Some(("vt100", 2)));
        assert_eq!(choose_entry("amiga", &["linux"]), None);
    }

    #[test]
    fn negotiate_maps_features() {
        let report = parse_entry(XTERM).expect("parse");
        let verdicts = negotiate(&report.entry);
        let get = |f: Feature| verdicts.iter().find(|v| v.feature == f).expect("verdict");
        assert!(get(Feature::Palette256).supported);
        assert!(get(Feature::Italic).supported);
        assert!(get(Feature::BracketedPaste).supported);
        assert!(!get(Feature::TrueColor).supported);
        assert_eq!(get(Feature::KittyGraphics).evidence, "not in terminfo");
        let tc = parse_entry("x|x,\n Tc, colors#16777216,\n")
            .expect("tc")
            .entry;
        assert!(
            negotiate(&tc)
                .iter()
                .find(|v| v.feature == Feature::TrueColor)
                .expect("v")
                .supported
        );
    }

    #[test]
    fn expand_cup_and_arithmetic() {
        assert_eq!(
            expand(b"\x1b[%i%p1%d;%p2%dH", &[0, 4]).expect("cup"),
            b"\x1b[1;5H".to_vec()
        );
        assert_eq!(expand(b"%p1%{8}%+%d", &[10]).expect("add"), b"18".to_vec());
        assert_eq!(expand(b"%p1%02d", &[7]).expect("pad"), b"07".to_vec());
        assert_eq!(expand(b"100%%", &[]).expect("pct"), b"100%".to_vec());
        assert_eq!(expand(b"%'A'%c", &[]).expect("char"), b"A".to_vec());
    }

    #[test]
    fn expand_refuses_hostile() {
        assert!(expand(b"%?%p1%tyes%e", &[1]).is_err());
        assert!(expand(b"%p1%{0}%/", &[1]).is_err());
        assert!(expand(b"%d", &[]).is_err());
        assert!(expand(b"%p9%d", &[1; 10]).is_err());
        assert!(expand(b"dangling%", &[]).is_err());
    }

    #[test]
    fn oversize_and_empty_refused() {
        assert!(parse_entry("").is_err());
        assert!(parse_entry(&"x".repeat(MAX_SOURCE_BYTES + 1)).is_err());
        assert!(parse_entry("|no name,\n am,\n").is_err());
    }

    #[test]
    fn summary_is_content_light() {
        let report = parse_entry(XTERM).expect("parse");
        let text = summary(&report, "xterm-kitty");
        assert!(text.contains("xterm-256color"));
        assert!(!text.contains('\x1b'));
    }
}
