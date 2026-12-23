//! Prompt theme engine: format-string parsing, module
//! rendering, PS1 interop and width budgeting (Leap-9).
//!
//! Every terminal eventually grows a prompt customiser, and
//! every prompt customiser re-learns the same lessons:
//! format strings are a small language (modules, styled
//! groups, conditionals), visible width is not string
//! length (ANSI escapes and `\[…\]` markers are zero-width,
//! CJK is double), a directory segment must shrink before
//! it eats the command line, and a theme pasted from the
//! internet must not be able to smuggle control sequences
//! into the shell. This module is that engine as a pure
//! model:
//!
//! - A starship-flavoured format grammar: `$module`,
//!   `${module}`, `[content](style)` styled groups and
//!   `(content)` conditional groups (rendered only when a
//!   module inside produced text). Escapes for the literal
//!   characters. Nesting and total size are bounded.
//! - Modules rendered from a caller-supplied context
//!   (user/host/directory/git/status/duration/jobs/time/…).
//!   Nothing is probed: no environment, no filesystem, no
//!   `git` subprocess — the session layer gathers facts,
//!   this layer formats them. Context strings are sanitised
//!   of control characters before rendering, so a branch
//!   name or directory cannot inject escapes.
//! - Styles (`bold fg:bright-red bg:#1a2b3c`) parsed to a
//!   typed value, rendered to SGR, and contrast-checked
//!   when both colours are known.
//! - Bash PS1 decoding (`\u@\h:\w\$`) into the same context
//!   rendering, and PS1 encoding that wraps escape runs in
//!   `\[…\]` so readline computes width correctly.
//! - Left/right prompt layout against a cell budget with a
//!   defined overflow strategy (drop right, then truncate
//!   left with an ellipsis), measured with `width.rs`.
//!
//! Honest limits: no powerline glyph *font* handling (the
//! separators are just text), time/date arrive preformatted
//! from the caller, and module set is the common core, not
//! starship's hundred.

use crate::width::{str_width, Ambiguous};
use std::collections::BTreeMap;

/// Longest format string accepted.
pub const MAX_FORMAT_CHARS: usize = 4096;
/// Deepest group nesting.
pub const MAX_DEPTH: usize = 8;
/// Most modules referenced by one format.
pub const MAX_MODULES: usize = 128;
/// Longest context string rendered per field.
pub const MAX_FIELD_CHARS: usize = 512;

/// Git facts, gathered by the caller.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct GitStatus {
    pub branch: String,
    pub ahead: u32,
    pub behind: u32,
    pub staged: u32,
    pub unstaged: u32,
    pub untracked: u32,
    pub conflicted: u32,
    pub stashed: u32,
}

/// Everything a prompt render may reference. All supplied,
/// nothing probed.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PromptContext {
    pub user: String,
    pub host: String,
    pub cwd: String,
    pub home: String,
    pub shell: String,
    pub is_root: bool,
    pub over_ssh: bool,
    /// Exit status of the last command; `None` before any.
    pub exit_status: Option<i32>,
    pub duration_ms: u64,
    pub jobs: u32,
    pub git: Option<GitStatus>,
    pub venv: String,
    /// Preformatted by the caller (locale is theirs).
    pub time: String,
    pub date: String,
    pub battery_percent: Option<u8>,
    pub os: String,
    /// `$custom:name` values.
    pub custom: BTreeMap<String, String>,
}

// Debug carries lengths/counts only: branch, user, host,
// cwd, custom values and rendered text are user content;
// Segment is recursive, so its Debug must not recurse on
// a forged tree either (proof 17).
impl std::fmt::Debug for GitStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitStatus")
            .field("branch_len", &self.branch.len())
            .field("ahead", &self.ahead)
            .field("behind", &self.behind)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for PromptContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PromptContext")
            .field("user_len", &self.user.len())
            .field("host_len", &self.host.len())
            .field("cwd_len", &self.cwd.len())
            .field("home_len", &self.home.len())
            .field("is_root", &self.is_root)
            .field("over_ssh", &self.over_ssh)
            .field("exit_status", &self.exit_status)
            .field("has_git", &self.git.is_some())
            .field("custom", &self.custom.len())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Segment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Segment::Text(text) => f.debug_struct("Text").field("len", &text.len()).finish(),
            Segment::Module(name) => f.debug_struct("Module").field("len", &name.len()).finish(),
            Segment::Styled { children, style } => f
                .debug_struct("Styled")
                .field("children", &children.len())
                .field("style", style)
                .finish(),
            Segment::Conditional(children) => f
                .debug_struct("Conditional")
                .field("children", &children.len())
                .finish(),
        }
    }
}

impl std::fmt::Debug for Rendered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rendered")
            .field("plain_len", &self.plain.len())
            .field("ansi_len", &self.ansi.len())
            .field("width", &self.width)
            .field("warnings", &self.warnings.len())
            .finish()
    }
}

impl std::fmt::Debug for Theme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Theme")
            .field("name_len", &self.name.len())
            .field("format_len", &self.format.len())
            .field("right_format_len", &self.right_format.len())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenderOptions {
    /// Keep at most this many trailing directory components
    /// (0 = unlimited).
    pub dir_truncation_length: usize,
    /// Fish-style: abbreviate all but the last component to
    /// its first character.
    pub dir_fish: bool,
    /// Only show `$duration` at/above this many ms.
    pub duration_threshold_ms: u64,
    pub ambiguous: Ambiguous,
}

impl Default for RenderOptions {
    fn default() -> Self {
        Self {
            dir_truncation_length: 3,
            dir_fish: false,
            duration_threshold_ms: 2000,
            ambiguous: Ambiguous::Narrow,
        }
    }
}

/// A parsed style: attributes plus optional colours.
/// Colours are palette indexes (0-255) or 24-bit RGB.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Style {
    pub bold: bool,
    pub dimmed: bool,
    pub italic: bool,
    pub underline: bool,
    pub strikethrough: bool,
    pub inverted: bool,
    pub fg: Option<Colour>,
    pub bg: Option<Colour>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Colour {
    Palette(u8),
    Rgb(u8, u8, u8),
}

const COLOUR_NAMES: &[(&str, u8)] = &[
    ("black", 0),
    ("red", 1),
    ("green", 2),
    ("yellow", 3),
    ("blue", 4),
    ("purple", 5),
    ("magenta", 5),
    ("cyan", 6),
    ("white", 7),
    ("bright-black", 8),
    ("bright-red", 9),
    ("bright-green", 10),
    ("bright-yellow", 11),
    ("bright-blue", 12),
    ("bright-purple", 13),
    ("bright-magenta", 13),
    ("bright-cyan", 14),
    ("bright-white", 15),
];

fn parse_colour(text: &str) -> Option<Colour> {
    if let Some((_, idx)) = COLOUR_NAMES.iter().find(|(name, _)| *name == text) {
        return Some(Colour::Palette(*idx));
    }
    if let Some(hex) = text.strip_prefix('#') {
        if hex.len() == 6 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
            let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
            let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
            let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
            return Some(Colour::Rgb(r, g, b));
        }
        return None;
    }
    // Canonical decimal only (`+5`/`05` refused, proof 13).
    if text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    text.parse::<u8>().ok().map(Colour::Palette)
}

/// Parse a style spec (`bold fg:red bg:#202020`). Unknown
/// tokens are errors, not silently dropped: a theme author
/// typo should be visible in the preview.
pub fn parse_style(spec: &str) -> Result<Style, String> {
    // Strict (proof 13): duplicate attributes/colours are
    // errors, not last-wins; `none` only stands alone;
    // errors never echo the hostile token.
    let mut style = Style::default();
    let mut seen: Vec<&'static str> = Vec::new();
    let mark = |seen: &mut Vec<&'static str>, name: &'static str| -> Result<(), String> {
        if seen.contains(&name) {
            return Err(format!("duplicate style token '{name}'"));
        }
        seen.push(name);
        Ok(())
    };
    for token in spec.split_whitespace() {
        match token {
            "bold" => {
                mark(&mut seen, "bold")?;
                style.bold = true;
            }
            "dimmed" | "dim" => {
                mark(&mut seen, "dimmed")?;
                style.dimmed = true;
            }
            "italic" => {
                mark(&mut seen, "italic")?;
                style.italic = true;
            }
            "underline" | "underlined" => {
                mark(&mut seen, "underline")?;
                style.underline = true;
            }
            "strikethrough" => {
                mark(&mut seen, "strikethrough")?;
                style.strikethrough = true;
            }
            "inverted" | "reverse" => {
                mark(&mut seen, "inverted")?;
                style.inverted = true;
            }
            "none" => {
                mark(&mut seen, "none")?;
            }
            _ => {
                if let Some(colour) = token.strip_prefix("fg:") {
                    mark(&mut seen, "fg")?;
                    style.fg = Some(
                        parse_colour(colour)
                            .ok_or_else(|| "unknown foreground colour".to_string())?,
                    );
                } else if let Some(colour) = token.strip_prefix("bg:") {
                    mark(&mut seen, "bg")?;
                    style.bg = Some(
                        parse_colour(colour)
                            .ok_or_else(|| "unknown background colour".to_string())?,
                    );
                } else if let Some(colour) = parse_colour(token) {
                    mark(&mut seen, "fg")?;
                    style.fg = Some(colour);
                } else {
                    return Err("unknown style token".to_string());
                }
            }
        }
    }
    if seen.contains(&"none") && seen.len() > 1 {
        return Err("'none' cannot combine with other style tokens".to_string());
    }
    Ok(style)
}

impl Style {
    pub fn is_empty(&self) -> bool {
        *self == Style::default()
    }

    /// SGR parameter list (`1;38;5;9`), empty when plain.
    pub fn sgr_params(&self) -> String {
        let mut params: Vec<String> = Vec::new();
        if self.bold {
            params.push("1".into());
        }
        if self.dimmed {
            params.push("2".into());
        }
        if self.italic {
            params.push("3".into());
        }
        if self.underline {
            params.push("4".into());
        }
        if self.inverted {
            params.push("7".into());
        }
        if self.strikethrough {
            params.push("9".into());
        }
        if let Some(colour) = self.fg {
            params.push(colour_params(colour, true));
        }
        if let Some(colour) = self.bg {
            params.push(colour_params(colour, false));
        }
        params.join(";")
    }

    fn rgb_of(colour: Colour) -> (u8, u8, u8) {
        match colour {
            Colour::Rgb(r, g, b) => (r, g, b),
            Colour::Palette(idx) => palette_rgb(idx),
        }
    }

    /// WCAG contrast ratio when both colours are set.
    /// `None` when either inherits the terminal default
    /// (unknowable here, and pretending otherwise would be
    /// a false pass).
    pub fn contrast_ratio(&self) -> Option<f32> {
        let (fg, bg) = (self.fg?, self.bg?);
        let lum = |c: Colour| {
            let (r, g, b) = Self::rgb_of(c);
            let channel = |v: u8| {
                let v = v as f32 / 255.0;
                if v <= 0.03928 {
                    v / 12.92
                } else {
                    ((v + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)
        };
        let (l1, l2) = (lum(fg), lum(bg));
        let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
        Some((hi + 0.05) / (lo + 0.05))
    }
}

fn colour_params(colour: Colour, foreground: bool) -> String {
    match colour {
        Colour::Palette(idx) if idx < 8 => {
            format!("{}", (if foreground { 30 } else { 40 }) + idx)
        }
        Colour::Palette(idx) if idx < 16 => {
            format!("{}", (if foreground { 90 } else { 100 }) + (idx - 8))
        }
        Colour::Palette(idx) => {
            format!("{};5;{idx}", if foreground { 38 } else { 48 })
        }
        Colour::Rgb(r, g, b) => {
            format!("{};2;{r};{g};{b}", if foreground { 38 } else { 48 })
        }
    }
}

/// xterm 256-palette RGB approximation for contrast checks.
fn palette_rgb(idx: u8) -> (u8, u8, u8) {
    const BASE: [(u8, u8, u8); 16] = [
        (0, 0, 0),
        (205, 0, 0),
        (0, 205, 0),
        (205, 205, 0),
        (0, 0, 238),
        (205, 0, 205),
        (0, 205, 205),
        (229, 229, 229),
        (127, 127, 127),
        (255, 0, 0),
        (0, 255, 0),
        (255, 255, 0),
        (92, 92, 255),
        (255, 0, 255),
        (0, 255, 255),
        (255, 255, 255),
    ];
    match idx {
        0..=15 => BASE[idx as usize],
        16..=231 => {
            let n = idx - 16;
            let level = |v: u8| if v == 0 { 0 } else { 55 + v * 40 };
            (level(n / 36), level((n / 6) % 6), level(n % 6))
        }
        _ => {
            let v = 8 + (idx - 232) * 10;
            (v, v, v)
        }
    }
}

/// One node of a parsed format string.
#[derive(Clone, PartialEq, Eq)]
pub enum Segment {
    Text(String),
    Module(String),
    Styled {
        children: Vec<Segment>,
        style: Style,
    },
    /// `(…)` — rendered only if some module inside is
    /// non-empty (starship conditional group).
    Conditional(Vec<Segment>),
}

/// Modules this engine can render.
pub const KNOWN_MODULES: &[&str] = &[
    "username",
    "hostname",
    "directory",
    "git_branch",
    "git_status",
    "status",
    "cmd_duration",
    "jobs",
    "shell",
    "time",
    "date",
    "virtualenv",
    "battery",
    "character",
    "os",
    "line_break",
    "space",
    "all",
];

struct FormatParser {
    chars: Vec<char>,
    pos: usize,
    modules: usize,
}

impl FormatParser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    /// Parse segments until `end` (consumed by caller) or EOF.
    fn segments(&mut self, end: Option<char>, depth: usize) -> Result<Vec<Segment>, String> {
        if depth > MAX_DEPTH {
            return Err(format!("format nesting deeper than {MAX_DEPTH}"));
        }
        let mut out: Vec<Segment> = Vec::new();
        let mut text = String::new();
        let flush = |out: &mut Vec<Segment>, text: &mut String| {
            if !text.is_empty() {
                out.push(Segment::Text(std::mem::take(text)));
            }
        };
        while let Some(c) = self.peek() {
            if Some(c) == end {
                break;
            }
            match c {
                '\\' => {
                    self.pos += 1;
                    match self.peek() {
                        Some(escaped) => {
                            text.push(escaped);
                            self.pos += 1;
                        }
                        None => return Err("trailing backslash in format".into()),
                    }
                }
                '$' => {
                    flush(&mut out, &mut text);
                    self.pos += 1;
                    let name = if self.peek() == Some('{') {
                        self.pos += 1;
                        let start = self.pos;
                        while let Some(c) = self.peek() {
                            if c == '}' {
                                break;
                            }
                            self.pos += 1;
                        }
                        if self.peek() != Some('}') {
                            return Err("unterminated ${module}".into());
                        }
                        let name: String = self.chars[start..self.pos].iter().collect();
                        self.pos += 1;
                        name
                    } else {
                        let start = self.pos;
                        while let Some(c) = self.peek() {
                            if c.is_ascii_alphanumeric() || c == '_' || c == ':' || c == '-' {
                                self.pos += 1;
                            } else {
                                break;
                            }
                        }
                        self.chars[start..self.pos].iter().collect()
                    };
                    if name.is_empty() {
                        return Err("'$' with no module name".into());
                    }
                    self.modules += 1;
                    if self.modules > MAX_MODULES {
                        return Err(format!("more than {MAX_MODULES} modules"));
                    }
                    out.push(Segment::Module(name));
                }
                '[' => {
                    flush(&mut out, &mut text);
                    self.pos += 1;
                    let children = self.segments(Some(']'), depth + 1)?;
                    if self.peek() != Some(']') {
                        return Err("unterminated [group]".into());
                    }
                    self.pos += 1;
                    if self.peek() != Some('(') {
                        // Unstyled group: plain grouping,
                        // no style applied.
                        out.push(Segment::Styled {
                            children,
                            style: Style::default(),
                        });
                        continue;
                    }
                    self.pos += 1;
                    let start = self.pos;
                    while let Some(c) = self.peek() {
                        if c == ')' {
                            break;
                        }
                        self.pos += 1;
                    }
                    if self.peek() != Some(')') {
                        return Err("unterminated (style)".into());
                    }
                    let spec: String = self.chars[start..self.pos].iter().collect();
                    self.pos += 1;
                    out.push(Segment::Styled {
                        children,
                        style: parse_style(&spec)?,
                    });
                }
                '(' => {
                    flush(&mut out, &mut text);
                    self.pos += 1;
                    let children = self.segments(Some(')'), depth + 1)?;
                    if self.peek() != Some(')') {
                        return Err("unterminated (conditional)".into());
                    }
                    self.pos += 1;
                    out.push(Segment::Conditional(children));
                }
                ']' | ')' => {
                    return Err(format!("unmatched '{c}' in format"));
                }
                _ => {
                    text.push(c);
                    self.pos += 1;
                }
            }
        }
        flush(&mut out, &mut text);
        Ok(out)
    }
}

/// Parse a format string into segments.
pub fn parse_format(format: &str) -> Result<Vec<Segment>, String> {
    if format.chars().count() > MAX_FORMAT_CHARS {
        return Err(format!("format over {MAX_FORMAT_CHARS} chars"));
    }
    // Control characters in a theme are an injection attempt
    // or a paste accident; either way they do not render.
    if format
        .chars()
        .any(|c| (c.is_control() && c != '\n') || crate::proof3::is_spoof_format(c))
    {
        return Err("format contains control characters".into());
    }
    let mut parser = FormatParser {
        chars: format.chars().collect(),
        pos: 0,
        modules: 0,
    };
    parser.segments(None, 0)
}

/// Strip control characters and bound length: context fields
/// (branch names, directories) are untrusted text.
fn sanitize(field: &str) -> String {
    field
        .chars()
        .take(8192)
        .filter(|c| !c.is_control() && !crate::proof3::is_spoof_format(*c))
        .take(MAX_FIELD_CHARS)
        .collect()
}

/// Shorten a directory for display: `~` for home, optional
/// component truncation and fish abbreviation.
pub fn shorten_dir(cwd: &str, home: &str, options: &RenderOptions) -> String {
    let cwd = sanitize(cwd);
    // Normalise trailing slashes on both sides (root keeps
    // its single slash). Home must be absolute and free of
    // control/spoof characters to claim `~`: a relative or
    // spoof-carrying home, and root home rewriting every
    // absolute path as home-relative, were spoofing shapes
    // (proof 20).
    let norm = |s: &str| {
        let trimmed = s.trim_end_matches('/');
        if trimmed.is_empty() && s.starts_with('/') {
            "/".to_string()
        } else {
            trimmed.to_string()
        }
    };
    let cwd_norm = norm(&cwd);
    let home_ok = home.starts_with('/')
        && !home
            .chars()
            .any(|c| c.is_control() || crate::proof3::is_spoof_format(c));
    let home_norm = if home_ok { norm(home) } else { String::new() };
    let mut path = cwd.clone();
    if !home_norm.is_empty() && cwd_norm.starts_with('/') {
        if cwd_norm == home_norm {
            return "~".into();
        }
        // Root home: only "/" itself is ~ (handled above);
        // everything else keeps its absolute spelling.
        if home_norm != "/" {
            if let Some(rest) = cwd_norm.strip_prefix(&format!("{home_norm}/")) {
                path = format!("~/{rest}");
            }
        }
    } else if cwd == "~" || cwd.starts_with("~/") {
        // A literal ~ path is not home; mark it relative so
        // the display cannot claim otherwise (proof 20).
        path = format!("./{cwd}");
    }
    let (prefix, body) = if let Some(rest) = path.strip_prefix("~/") {
        ("~/", rest.to_string())
    } else if let Some(rest) = path.strip_prefix('/') {
        ("/", rest.to_string())
    } else {
        ("", path.clone())
    };
    let mut parts: Vec<String> = body
        .split('/')
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect();
    if options.dir_truncation_length > 0 && parts.len() > options.dir_truncation_length {
        let keep = parts.split_off(parts.len() - options.dir_truncation_length);
        parts = std::iter::once("…".to_string()).chain(keep).collect();
    }
    if options.dir_fish && parts.len() > 1 {
        let last = parts.len() - 1;
        for part in parts.iter_mut().take(last) {
            if part != "…" {
                *part = part.chars().take(1).collect();
            }
        }
    }
    if parts.is_empty() {
        return match prefix {
            "/" => "/".into(),
            "~/" => "~".into(),
            _ => path,
        };
    }
    format!("{prefix}{}", parts.join("/"))
}

/// Human duration: `850ms`, `1.2s`, `2m05s`, `1h02m`.
pub fn format_duration(ms: u64) -> String {
    match ms {
        0..=999 => format!("{ms}ms"),
        1000..=59_999 => format!("{}.{}s", ms / 1000, (ms % 1000) / 100),
        60_000..=3_599_999 => format!("{}m{:02}s", ms / 60_000, (ms % 60_000) / 1000),
        _ => format!("{}h{:02}m", ms / 3_600_000, (ms % 3_600_000) / 60_000),
    }
}

fn git_status_text(git: &GitStatus) -> String {
    let mut parts: Vec<String> = Vec::new();
    if git.conflicted > 0 {
        parts.push(format!("={}", git.conflicted));
    }
    if git.staged > 0 {
        parts.push(format!("+{}", git.staged));
    }
    if git.unstaged > 0 {
        parts.push(format!("!{}", git.unstaged));
    }
    if git.untracked > 0 {
        parts.push(format!("?{}", git.untracked));
    }
    if git.stashed > 0 {
        parts.push(format!("${}", git.stashed));
    }
    if git.ahead > 0 && git.behind > 0 {
        parts.push(format!("⇕⇡{}⇣{}", git.ahead, git.behind));
    } else if git.ahead > 0 {
        parts.push(format!("⇡{}", git.ahead));
    } else if git.behind > 0 {
        parts.push(format!("⇣{}", git.behind));
    }
    parts.join(" ")
}

/// Render one module to plain text (empty = not applicable
/// right now, which is what conditionals key on).
pub fn render_module(
    name: &str,
    ctx: &PromptContext,
    options: &RenderOptions,
) -> Result<String, String> {
    let text = match name {
        "username" => sanitize(&ctx.user),
        "hostname" => {
            let host = sanitize(&ctx.host);
            // Short host unless it is an IP-ish literal.
            match host.split_once('.') {
                Some((short, _)) if !short.chars().all(|c| c.is_ascii_digit()) => short.to_string(),
                _ => host,
            }
        }
        "directory" => shorten_dir(&ctx.cwd, &ctx.home, options),
        "git_branch" => ctx
            .git
            .as_ref()
            .map(|g| sanitize(&g.branch))
            .unwrap_or_default(),
        "git_status" => ctx.git.as_ref().map(git_status_text).unwrap_or_default(),
        "status" => match ctx.exit_status {
            Some(0) | None => String::new(),
            Some(code) => format!("✘ {code}"),
        },
        "cmd_duration" => {
            if ctx.duration_ms >= options.duration_threshold_ms && ctx.duration_ms > 0 {
                format_duration(ctx.duration_ms)
            } else {
                String::new()
            }
        }
        "jobs" => {
            if ctx.jobs > 0 {
                format!("✦{}", ctx.jobs)
            } else {
                String::new()
            }
        }
        "shell" => sanitize(&ctx.shell),
        "time" => sanitize(&ctx.time),
        "date" => sanitize(&ctx.date),
        "virtualenv" => sanitize(&ctx.venv),
        "battery" => match ctx.battery_percent {
            Some(p) if p <= 100 => format!("{p}%"),
            _ => String::new(),
        },
        "character" => {
            if ctx.is_root {
                "#".into()
            } else {
                "❯".into()
            }
        }
        "os" => sanitize(&ctx.os),
        "line_break" => "\n".into(),
        "space" => " ".into(),
        "all" => {
            // Starship's $all: every applicable module in a
            // fixed order, space-joined.
            let mut parts = Vec::new();
            for module in [
                "username",
                "hostname",
                "directory",
                "git_branch",
                "git_status",
                "status",
                "cmd_duration",
                "jobs",
                "virtualenv",
            ] {
                let rendered = render_module(module, ctx, options)?;
                if !rendered.is_empty() {
                    parts.push(rendered);
                }
            }
            parts.join(" ")
        }
        _ => {
            if let Some(key) = name.strip_prefix("custom:") {
                ctx.custom.get(key).map(|v| sanitize(v)).unwrap_or_default()
            } else {
                // Bounded sanitised echo only (proof23):
                // the name is hostile input, not a message.
                let shown: String = sanitize(name).chars().take(32).collect();
                return Err(format!("unknown module '${shown}'"));
            }
        }
    };
    Ok(text)
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Rendered {
    pub plain: String,
    pub ansi: String,
    /// Visible cell width of the last line.
    pub width: usize,
    pub warnings: Vec<String>,
}

fn render_segments(
    segments: &[Segment],
    ctx: &PromptContext,
    options: &RenderOptions,
    plain: &mut String,
    ansi: &mut String,
    warnings: &mut Vec<String>,
) -> bool {
    // Returns whether any module inside produced text.
    let mut any_module_text = false;
    for segment in segments {
        match segment {
            Segment::Text(text) => {
                plain.push_str(text);
                ansi.push_str(text);
            }
            Segment::Module(name) => match render_module(name, ctx, options) {
                Ok(text) => {
                    if !text.is_empty() {
                        any_module_text = true;
                    }
                    plain.push_str(&text);
                    ansi.push_str(&text);
                }
                Err(e) => warnings.push(e),
            },
            Segment::Styled { children, style } => {
                let mut inner_plain = String::new();
                let mut inner_ansi = String::new();
                if render_segments(
                    children,
                    ctx,
                    options,
                    &mut inner_plain,
                    &mut inner_ansi,
                    warnings,
                ) {
                    any_module_text = true;
                }
                plain.push_str(&inner_plain);
                if style.is_empty() || inner_plain.is_empty() {
                    ansi.push_str(&inner_ansi);
                } else {
                    // Re-apply the outer style after an
                    // inner group's reset, or the rest of
                    // the outer group renders unstyled
                    // (proof 19).
                    let params = style.sgr_params();
                    let inner_ansi =
                        inner_ansi.replace("\x1b[0m", &format!("\x1b[0m\x1b[{params}m"));
                    ansi.push_str(&format!("\x1b[{params}m{inner_ansi}\x1b[0m"));
                }
            }
            Segment::Conditional(children) => {
                let mut inner_plain = String::new();
                let mut inner_ansi = String::new();
                let produced = render_segments(
                    children,
                    ctx,
                    options,
                    &mut inner_plain,
                    &mut inner_ansi,
                    warnings,
                );
                if produced {
                    any_module_text = true;
                    plain.push_str(&inner_plain);
                    ansi.push_str(&inner_ansi);
                }
            }
        }
    }
    any_module_text
}

/// Render a format string against a context.
pub fn render(
    format: &str,
    ctx: &PromptContext,
    options: &RenderOptions,
) -> Result<Rendered, String> {
    let segments = parse_format(format)?;
    let mut rendered = Rendered::default();
    render_segments(
        &segments,
        ctx,
        options,
        &mut rendered.plain,
        &mut rendered.ansi,
        &mut rendered.warnings,
    );
    let last_line = rendered.plain.rsplit('\n').next().unwrap_or("");
    rendered.width = str_width(last_line, options.ambiguous);
    Ok(rendered)
}

/// Validate a theme format without a context: parse errors,
/// unknown modules, and low-contrast styled groups.
pub fn validate_format(format: &str) -> Vec<String> {
    let segments = match parse_format(format) {
        Ok(s) => s,
        Err(e) => return vec![e],
    };
    let mut issues = Vec::new();
    // Inherited fg/bg (proof22): [[x](fg:black)](bg:black)
    // is black-on-black, but each group alone looked
    // unknowable and passed.
    fn walk(
        segments: &[Segment],
        issues: &mut Vec<String>,
        inherited: (Option<Colour>, Option<Colour>),
    ) {
        for segment in segments {
            match segment {
                Segment::Module(name) => {
                    if !KNOWN_MODULES.contains(&name.as_str()) && !name.starts_with("custom:") {
                        issues.push(format!("unknown module '${name}'"));
                    }
                }
                Segment::Styled { children, style } => {
                    let effective = Style {
                        fg: style.fg.or(inherited.0),
                        bg: style.bg.or(inherited.1),
                        ..*style
                    };
                    if let Some(ratio) = effective.contrast_ratio() {
                        if ratio < 4.5 {
                            issues.push(format!(
                                "styled group contrast {ratio:.2}:1 is below WCAG AA 4.5:1"
                            ));
                        }
                    }
                    walk(children, issues, (effective.fg, effective.bg));
                }
                Segment::Conditional(children) => {
                    // A conditional renders only when a
                    // module inside produced text; with no
                    // module descendant it can never render
                    // and vanished silently (proof 19).
                    fn has_module(segments: &[Segment]) -> bool {
                        segments.iter().any(|s| match s {
                            Segment::Module(_) => true,
                            Segment::Styled { children, .. } => has_module(children),
                            Segment::Conditional(children) => has_module(children),
                            Segment::Text(_) => false,
                        })
                    }
                    if !has_module(children) {
                        issues.push(
                            "conditional group has no module and can never render".to_string(),
                        );
                    }
                    walk(children, issues, inherited);
                }
                Segment::Text(_) => {}
            }
        }
    }
    walk(&segments, &mut issues, (None, None));
    issues
}

/// A named theme: left format plus optional right format.
#[derive(Clone, PartialEq, Eq)]
pub struct Theme {
    pub name: &'static str,
    pub format: &'static str,
    pub right_format: &'static str,
}

/// Built-in themes, all validated by tests.
pub const BUILTIN_THEMES: &[Theme] = &[
    Theme {
        name: "classic",
        format: "[$username@$hostname](bold fg:green):[$directory](bold fg:blue)$character ",
        right_format: "",
    },
    Theme {
        name: "minimal",
        format: "[$directory](fg:cyan) $character ",
        right_format: "[$cmd_duration](fg:yellow)",
    },
    Theme {
        name: "starship-like",
        format: "[$username](bold fg:red)(@[$hostname](bold fg:yellow)) [$directory](bold fg:cyan)( [$git_branch](bold fg:purple))( [$git_status](bold fg:red))( [$status](bold fg:red))$line_break$character ",
        right_format: "[$cmd_duration](fg:yellow)( [$time](fg:white))",
    },
    Theme {
        name: "powerline",
        format: "[ $username@$hostname ](bold fg:white bg:blue)[ $directory ](bold fg:black bg:cyan)([ $git_branch ](fg:black bg:green)) $character ",
        right_format: "[ $time ](fg:black bg:white)",
    },
];

pub fn builtin_theme(name: &str) -> Option<&'static Theme> {
    BUILTIN_THEMES.iter().find(|t| t.name == name)
}

/// Lay out left + right prompts in `cols` cells. Overflow
/// strategy, in order: shrink the gap to one space, drop
/// the right prompt, truncate the left with `…`. Returns
/// the plain-text line (ANSI callers re-render; width math
/// is the point here).
pub fn layout_prompt(left: &str, right: &str, cols: usize, ambiguous: Ambiguous) -> String {
    if cols == 0 {
        return String::new();
    }
    // A hostile geometry value must not become an unbounded
    // gap allocation (proof round 7, same cap as width.rs).
    let cols = cols.min(crate::width::MAX_LINE_CHARS);
    // Plain-text line: controls/spoof chars are stripped
    // and examined input bounded, with zero-width runs
    // capped — 100k ZWJ measured 0 cells and the "fits"
    // path cloned them whole (proof 19).
    fn clean(text: &str, ambiguous: Ambiguous) -> String {
        let mut out = String::new();
        let mut zero_run = 0usize;
        for c in text.chars().take(8192) {
            if c.is_control() || crate::proof3::is_spoof_format(c) {
                continue;
            }
            if crate::width::char_width(c, ambiguous) == 0 {
                zero_run += 1;
                if zero_run > 4 {
                    continue;
                }
            } else {
                zero_run = 0;
            }
            out.push(c);
        }
        out
    }
    let left = &clean(left, ambiguous);
    let right = &clean(right, ambiguous);
    let left_width = str_width(left, ambiguous);
    let right_width = str_width(right, ambiguous);
    if !right.is_empty() && left_width + 1 + right_width <= cols {
        let gap = cols - left_width - right_width;
        return format!("{left}{}{right}", " ".repeat(gap));
    }
    if left_width <= cols {
        return left.to_string();
    }
    // Truncate by cells, cluster-safe enough via chars and
    // width.rs measurement per char.
    let mut out = String::new();
    let mut used = 0usize;
    for c in left.chars() {
        let w = crate::width::char_width(c, ambiguous);
        if used + w + 1 > cols {
            break;
        }
        out.push(c);
        used += w;
    }
    out.push('…');
    out
}

/// Decode a bash PS1 string against a context: `\u \h \H
/// \w \W \$ \n \t \j \s \\`, `\[…\]` zero-width markers
/// stripped (contents kept, they are usually escapes the
/// caller already vetted), `\e`/`\a` passed through as the
/// control characters they denote. Unknown escapes stay
/// literal and are reported.
pub fn decode_ps1(
    ps1: &str,
    ctx: &PromptContext,
    options: &RenderOptions,
) -> (String, Vec<String>) {
    // Bounded input, output and notes (proof 18: all three
    // grew with a hostile PS1, and a note echoed the
    // unknown escape char raw, ESC included).
    const MAX_PS1_CHARS: usize = 4096;
    const MAX_NOTES: usize = 16;
    // Output cap too (proof22): `\u` repeated at the
    // input cap amplified a 512-char user into a megabyte
    // silently. Chief-call: 8192 bytes, noted.
    const MAX_OUTPUT_BYTES: usize = 8192;
    let mut out = String::new();
    let mut notes = Vec::new();
    let mut chars = ps1.chars().take(MAX_PS1_CHARS).peekable();
    let truncated_input = ps1.chars().take(MAX_PS1_CHARS + 1).count() > MAX_PS1_CHARS;
    if truncated_input {
        notes.push("PS1 truncated at the examined bound".to_string());
    }
    while let Some(c) = chars.next() {
        if out.len() >= MAX_OUTPUT_BYTES {
            notes.push("PS1 output truncated at the output bound".to_string());
            break;
        }
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('u') => out.push_str(&sanitize(&ctx.user)),
            Some('h') => out.push_str(&render_module("hostname", ctx, options).unwrap_or_default()),
            Some('H') => out.push_str(&sanitize(&ctx.host)),
            Some('w') => out.push_str(&shorten_dir(&ctx.cwd, &ctx.home, options)),
            Some('W') => {
                let dir = shorten_dir(&ctx.cwd, &ctx.home, options);
                out.push_str(dir.rsplit('/').next().unwrap_or(&dir));
            }
            Some('$') => out.push(if ctx.is_root { '#' } else { '$' }),
            Some('n') => out.push('\n'),
            Some('t') => out.push_str(&sanitize(&ctx.time)),
            Some('d') => out.push_str(&sanitize(&ctx.date)),
            Some('j') => out.push_str(&ctx.jobs.to_string()),
            Some('s') => out.push_str(&sanitize(&ctx.shell)),
            Some('e') => out.push('\x1b'),
            Some('a') => out.push('\x07'),
            Some('\\') => out.push('\\'),
            Some('[') | Some(']') => {}
            Some(other) => {
                if notes.len() < MAX_NOTES
                    && !other.is_control()
                    && !crate::proof3::is_spoof_format(other)
                {
                    notes.push(format!("unknown PS1 escape \\{other} left literal"));
                } else if notes.len() < MAX_NOTES {
                    notes.push("unknown PS1 escape left literal".to_string());
                }
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
        if out.len() > MAX_OUTPUT_BYTES {
            let mut end = MAX_OUTPUT_BYTES;
            while end > 0 && !out.is_char_boundary(end) {
                end -= 1;
            }
            out.truncate(end);
            notes.push("PS1 output truncated at the output bound".to_string());
            break;
        }
    }
    (out, notes)
}

/// Encode an ANSI prompt as PS1, wrapping each escape run
/// in `\\[…\\]` so bash/readline exclude it from width math.
/// Literal backslashes, `$` and backticks in the text are
/// escaped (both are expansion in PS1). Whole escape
/// families are wrapped (CSI, OSC/DCS/APC string sequences,
/// charset escapes); an unterminated sequence is dropped
/// rather than half-wrapped, other controls are dropped,
/// and examined input/output are bounded (proof 19:
/// previously only the bare ESC of an OSC was wrapped, the
/// payload became literal text, backticks executed, and
/// input was unbounded).
pub fn encode_ps1(ansi: &str) -> String {
    const MAX_INPUT_CHARS: usize = 4096;
    const MAX_OUTPUT_BYTES: usize = 8192;
    let chars: Vec<char> = ansi.chars().take(MAX_INPUT_CHARS).collect();
    let mut out = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        if out.len() >= MAX_OUTPUT_BYTES {
            break;
        }
        let c = chars[i];
        match c {
            // C1 introducers (proof22): stripping only the
            // introducer left the payload as literal text
            // (`31m`, `52;c;…`). Consume the whole C1
            // sequence; chief-call: drop, don't wrap.
            '\u{9b}' => {
                let mut j = i + 1;
                while j < chars.len() && ('\x20'..='\x3f').contains(&chars[j]) {
                    j += 1;
                }
                if j < chars.len() && ('\x40'..='\x7e').contains(&chars[j]) {
                    i = j + 1;
                } else {
                    break;
                }
            }
            '\u{9d}' | '\u{90}' | '\u{98}' | '\u{9e}' | '\u{9f}' => {
                let mut j = i + 1;
                let mut end = None;
                while j < chars.len() {
                    if chars[j] == '\x07' || chars[j] == '\u{9c}' {
                        end = Some(j + 1);
                        break;
                    }
                    if chars[j] == '\x1b' && chars.get(j + 1) == Some(&'\\') {
                        end = Some(j + 2);
                        break;
                    }
                    j += 1;
                }
                match end {
                    Some(end) => i = end,
                    None => break,
                }
            }
            '\x1b' => {
                // Find the end (exclusive) of the sequence.
                let mut end = None;
                match chars.get(i + 1) {
                    Some('[') => {
                        // CSI: params/intermediates then final.
                        let mut j = i + 2;
                        while j < chars.len() && ('\x20'..='\x3f').contains(&chars[j]) {
                            j += 1;
                        }
                        if j < chars.len() && ('\x40'..='\x7e').contains(&chars[j]) {
                            end = Some(j + 1);
                        }
                    }
                    Some(']') | Some('P') | Some('X') | Some('^') | Some('_') => {
                        // String sequence: BEL or ST terminated.
                        let mut j = i + 2;
                        while j < chars.len() {
                            if chars[j] == '\x07' {
                                end = Some(j + 1);
                                break;
                            }
                            if chars[j] == '\x1b' && chars.get(j + 1) == Some(&'\\') {
                                end = Some(j + 2);
                                break;
                            }
                            j += 1;
                        }
                    }
                    Some(_) => {
                        // nF escape: intermediates then final.
                        let mut j = i + 1;
                        while j < chars.len() && ('\x20'..='\x2f').contains(&chars[j]) {
                            j += 1;
                        }
                        if j < chars.len() && ('\x30'..='\x7e').contains(&chars[j]) {
                            end = Some(j + 1);
                        }
                    }
                    None => {}
                }
                match end {
                    Some(end) => {
                        let seq: String = chars[i..end].iter().collect();
                        if out.len() + seq.len() + 4 <= MAX_OUTPUT_BYTES {
                            out.push_str("\\[");
                            out.push_str(&seq);
                            out.push_str("\\]");
                        }
                        i = end;
                    }
                    // Unterminated: drop the partial sequence
                    // (and the rest, which is its payload).
                    None => break,
                }
            }
            '\\' => {
                out.push_str("\\\\");
                i += 1;
            }
            '$' => {
                out.push_str("\\$");
                i += 1;
            }
            '`' => {
                out.push_str("\\`");
                i += 1;
            }
            '\n' | '\t' => {
                out.push(c);
                i += 1;
            }
            c if c.is_control() || crate::proof3::is_spoof_format(c) => {
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// Content-light summary for agent/UI: width and warnings,
/// never the rendered text (it contains paths/usernames).
pub fn summary(rendered: &Rendered) -> String {
    format!(
        "prompt {} cell(s) wide, {} line(s), {} warning(s)",
        rendered.width,
        rendered.plain.matches('\n').count() + 1,
        rendered.warnings.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> PromptContext {
        PromptContext {
            user: "remy".into(),
            host: "laptop.example.com".into(),
            cwd: "/home/remy/projects/crabbyfiles/crates".into(),
            home: "/home/remy".into(),
            shell: "bash".into(),
            exit_status: Some(0),
            duration_ms: 3400,
            jobs: 1,
            git: Some(GitStatus {
                branch: "remy/terminal-leap9".into(),
                ahead: 2,
                staged: 3,
                untracked: 1,
                ..Default::default()
            }),
            time: "20:44:11".into(),
            ..Default::default()
        }
    }

    #[test]
    fn renders_modules_and_styles() {
        let r = render(
            "[$username@$hostname](bold fg:green) [$directory](fg:blue) $character ",
            &ctx(),
            &RenderOptions::default(),
        )
        .unwrap();
        assert_eq!(r.plain, "remy@laptop ~/projects/crabbyfiles/crates ❯ ");
        assert!(r.ansi.contains("\x1b[1;32mremy@laptop\x1b[0m"));
        assert_eq!(r.width, str_width(&r.plain, Ambiguous::Narrow));
        assert!(r.warnings.is_empty());
    }

    #[test]
    fn conditionals_hide_empty_modules() {
        let mut c = ctx();
        c.git = None;
        c.exit_status = Some(0);
        let r = render(
            "$directory( [$git_branch])( [$status]) $character",
            &c,
            &RenderOptions::default(),
        )
        .unwrap();
        assert!(!r.plain.contains('['));
        assert!(r.plain.ends_with('❯'));
        c.exit_status = Some(127);
        let r = render("$directory( [$status])", &c, &RenderOptions::default()).unwrap();
        assert!(r.plain.contains("✘ 127"));
    }

    #[test]
    fn directory_shortening_modes() {
        let c = ctx();
        assert_eq!(
            shorten_dir(&c.cwd, &c.home, &RenderOptions::default()),
            "~/projects/crabbyfiles/crates"
        );
        let trunc = RenderOptions {
            dir_truncation_length: 2,
            ..Default::default()
        };
        assert_eq!(
            shorten_dir(&c.cwd, &c.home, &trunc),
            "~/…/crabbyfiles/crates"
        );
        let fish = RenderOptions {
            dir_fish: true,
            dir_truncation_length: 0,
            ..Default::default()
        };
        assert_eq!(shorten_dir(&c.cwd, &c.home, &fish), "~/p/c/crates");
        assert_eq!(shorten_dir("/home/remy", "/home/remy", &trunc), "~");
        assert_eq!(shorten_dir("/", "/home/remy", &trunc), "/");
    }

    #[test]
    fn git_status_and_duration_formatting() {
        let c = ctx();
        assert_eq!(
            render_module("git_status", &c, &RenderOptions::default()).unwrap(),
            "+3 ?1 ⇡2"
        );
        assert_eq!(format_duration(850), "850ms");
        assert_eq!(format_duration(3400), "3.4s");
        assert_eq!(format_duration(125_000), "2m05s");
        assert_eq!(format_duration(3_720_000), "1h02m");
        // Below threshold: hidden.
        let mut c = ctx();
        c.duration_ms = 500;
        assert_eq!(
            render_module("cmd_duration", &c, &RenderOptions::default()).unwrap(),
            ""
        );
    }

    #[test]
    fn format_parse_errors_are_honest() {
        assert!(parse_format("[$directory").is_err());
        assert!(parse_format("$").is_err());
        assert!(parse_format("[x](fg:nope)").is_err());
        assert!(parse_format("a)b").is_err());
        assert!(parse_format(&"x".repeat(MAX_FORMAT_CHARS + 1)).is_err());
        assert!(parse_format("bad\x07bell").is_err());
        // Escaped literals work.
        let r = render("\\$directory \\[x\\]", &ctx(), &RenderOptions::default()).unwrap();
        assert_eq!(r.plain, "$directory [x]");
    }

    #[test]
    fn unknown_module_warns_not_panics() {
        let r = render(
            "$nosuchmodule $character",
            &ctx(),
            &RenderOptions::default(),
        )
        .unwrap();
        assert_eq!(r.warnings.len(), 1);
        assert!(validate_format("$nosuchmodule")
            .iter()
            .any(|i| i.contains("unknown module")));
    }

    #[test]
    fn style_contrast_validation() {
        let good = parse_style("bold fg:white bg:black").unwrap();
        assert!(good.contrast_ratio().unwrap() > 10.0);
        let bad = parse_style("fg:#777777 bg:#888888").unwrap();
        assert!(bad.contrast_ratio().unwrap() < 4.5);
        assert!(validate_format("[x](fg:#777777 bg:#888888)")
            .iter()
            .any(|i| i.contains("contrast")));
        // Inherited colour: no verdict claimed.
        assert!(parse_style("fg:red").unwrap().contrast_ratio().is_none());
    }

    #[test]
    fn builtin_themes_validate_and_render() {
        for theme in BUILTIN_THEMES {
            assert!(
                validate_format(theme.format).is_empty(),
                "{}: {:?}",
                theme.name,
                validate_format(theme.format)
            );
            let left = render(theme.format, &ctx(), &RenderOptions::default()).unwrap();
            assert!(!left.plain.is_empty(), "{}", theme.name);
            if !theme.right_format.is_empty() {
                render(theme.right_format, &ctx(), &RenderOptions::default()).unwrap();
            }
        }
        assert!(builtin_theme("classic").is_some());
        assert!(builtin_theme("nope").is_none());
    }

    #[test]
    fn layout_prompt_overflow_strategy() {
        assert_eq!(
            layout_prompt("left", "right", 20, Ambiguous::Narrow),
            "left           right"
        );
        assert_eq!(layout_prompt("left", "right", 8, Ambiguous::Narrow), "left");
        let truncated = layout_prompt("a-very-long-prompt", "", 8, Ambiguous::Narrow);
        assert_eq!(str_width(&truncated, Ambiguous::Narrow), 8);
        assert!(truncated.ends_with('…'));
        assert_eq!(layout_prompt("x", "y", 0, Ambiguous::Narrow), "");
    }

    #[test]
    fn ps1_decode_and_encode_round_trip() {
        let (decoded, notes) = decode_ps1(
            "\\[\\e[32m\\]\\u@\\h:\\w\\$ ",
            &ctx(),
            &RenderOptions::default(),
        );
        assert!(notes.is_empty());
        assert_eq!(
            decoded,
            "\x1b[32mremy@laptop:~/projects/crabbyfiles/crates$ "
        );
        let encoded = encode_ps1("\x1b[32mremy\x1b[0m $HOME \\");
        assert_eq!(encoded, "\\[\x1b[32m\\]remy\\[\x1b[0m\\] \\$HOME \\\\");
        let (_, notes) = decode_ps1("\\q", &ctx(), &RenderOptions::default());
        assert_eq!(notes.len(), 1);
    }

    #[test]
    fn context_injection_is_sanitised() {
        let mut c = ctx();
        c.git.as_mut().unwrap().branch = "evil\x1b[31mbranch\x07".into();
        c.cwd = "/tmp/\x1b]8;;http://evil\x07link".into();
        let r = render("$git_branch $directory", &c, &RenderOptions::default()).unwrap();
        assert!(!r.plain.contains('\x1b'));
        assert!(!r.plain.contains('\x07'));
        assert!(!r.ansi.contains('\x1b')); // leftover text is inert without ESC
    }

    #[test]
    fn root_character_and_custom_module() {
        let mut c = ctx();
        c.is_root = true;
        c.custom.insert("kube".into(), "prod".into());
        let r = render("[$custom:kube] $character", &c, &RenderOptions::default()).unwrap();
        assert_eq!(r.plain, "prod #");
        // Missing custom key renders empty, not an error.
        let r = render("($custom:missing)$character", &c, &RenderOptions::default()).unwrap();
        assert_eq!(r.plain, "#");
    }
}
