//! Clipboard history model: entries with kind detection
//! (URL/email/path/colour/number/code/text), sensitive-entry
//! detection with masking, pinning, dedupe, search and a size
//! cap.
//!
//! Privacy stance, labelled in the UI: entries that look like
//! secrets are masked in lists, excluded from the on-disk
//! store, and only revealed on explicit user action. Detection
//! is heuristic and cannot catch everything; the store file is
//! plain text, so `--store` should point somewhere private.
//!
//! Honest limit: capture is on-demand or poll-while-open via
//! the platform clipboard request. There is no background
//! clipboard watcher service yet, so copies made while Crabby
//! Clipboard is closed are not recorded.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Url,
    Email,
    Path,
    Color,
    Number,
    Code,
    Text,
}

impl EntryKind {
    pub fn label(self) -> &'static str {
        match self {
            EntryKind::Url => "URL",
            EntryKind::Email => "Email",
            EntryKind::Path => "Path",
            EntryKind::Color => "Colour",
            EntryKind::Number => "Number",
            EntryKind::Code => "Code",
            EntryKind::Text => "Text",
        }
    }
    pub const ALL: [EntryKind; 7] = [
        EntryKind::Url,
        EntryKind::Email,
        EntryKind::Path,
        EntryKind::Color,
        EntryKind::Number,
        EntryKind::Code,
        EntryKind::Text,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Captured,
    Manual,
    Agent,
    Demo,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Source::Captured => "Captured",
            Source::Manual => "Manual",
            Source::Agent => "Agent",
            Source::Demo => "Demo",
        }
    }
    /// Stable lowercase token for the on-disk store (v2+).
    /// Never localise or rename these: old stores must load.
    pub fn token(self) -> &'static str {
        match self {
            Source::Captured => "captured",
            Source::Manual => "manual",
            Source::Agent => "agent",
            Source::Demo => "demo",
        }
    }
    pub fn from_token(token: &str) -> Option<Source> {
        match token {
            "captured" => Some(Source::Captured),
            "manual" => Some(Source::Manual),
            "agent" => Some(Source::Agent),
            "demo" => Some(Source::Demo),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct Entry {
    pub id: u64,
    pub text: String,
    pub kind: EntryKind,
    pub pinned: bool,
    pub created_unix: i64,
    pub source: Source,
    pub sensitive: bool,
    pub copy_count: u32,
}

/// Hand-written `Debug`: entry text is clipboard content
/// and must never ride a `{:?}` into a log line, panic
/// message or test failure. Metadata only; the text is
/// represented by its byte length.
impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry")
            .field("id", &self.id)
            .field("text_bytes", &self.text.len())
            .field("kind", &self.kind)
            .field("pinned", &self.pinned)
            .field("created_unix", &self.created_unix)
            .field("source", &self.source)
            .field("sensitive", &self.sensitive)
            .field("copy_count", &self.copy_count)
            .finish()
    }
}

impl Entry {
    /// Effective sensitivity: the stored flag OR re-detection
    /// from the text. Fields are public, so a hand-built or
    /// hand-edited entry can carry a cleared flag; nothing in
    /// the model may trust the flag alone.
    pub fn is_sensitive(&self) -> bool {
        self.sensitive || looks_sensitive(&self.text)
    }

    /// One-line preview; sensitive entries are masked.
    pub fn preview(&self) -> String {
        if self.is_sensitive() {
            return masked_preview(&self.text);
        }
        let first = self.text.lines().next().unwrap_or("").trim();
        // Control characters (ESC above all) must not ride a
        // preview into a label or accessibility name.
        let mut out: String = first
            .chars()
            .map(|c| {
                // Bidi/format controls can visually reorder a
                // preview or accessible name (Trojan-source
                // style spoofing); they never render as-is.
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
        if first.chars().count() > 90 || self.text.contains('\n') {
            out.push('…');
        }
        out
    }
    pub fn char_count(&self) -> usize {
        self.text.chars().count()
    }
    pub fn line_count(&self) -> usize {
        self.text.lines().count().max(1)
    }
    /// Kind-specific facts for the detail pane (host for a URL,
    /// domain for an email, parent folder for a path, RGB for a
    /// colour, shape for code/text). Sensitive entries report
    /// only that they are masked: facts must never leak the
    /// secret they describe.
    pub fn detail_facts(&self) -> Vec<(&'static str, String)> {
        if self.is_sensitive() {
            return vec![
                ("Visibility", "Masked; reveal to inspect".into()),
                ("Storage", "Never written to disk".into()),
                ("Length", format!("{} chars", self.char_count())),
            ];
        }
        let t = self.text.trim();
        let mut facts = Vec::new();
        // Re-derive the kind from the text: fields are
        // public, and a forged kind must not turn
        // ordinary text into a "Host" fact (or a URL
        // into an email domain).
        match classify(t) {
            EntryKind::Url => {
                let rest = t.split("://").nth(1).unwrap_or(t);
                let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
                // Userinfo never rides the Host fact.
                let host = authority
                    .rsplit_once('@')
                    .map(|(_, host)| host)
                    .unwrap_or(authority);
                facts.push(("Host", host.to_string()));
                facts.push(("Scheme", t.split("://").next().unwrap_or("").to_string()));
            }
            EntryKind::Email => {
                if let Some((_, domain)) = t.rsplit_once('@') {
                    facts.push(("Domain", domain.to_string()));
                }
            }
            EntryKind::Path => {
                // Split on either separator: Windows paths use
                // `\`, and canonicalized ones arrive verbatim
                // (`\\?\C:\...`), so `/` alone finds no parent.
                let parent = t.rsplit_once(['/', '\\']).map(|(p, _)| p).unwrap_or("");
                facts.push((
                    "Folder",
                    if parent.is_empty() {
                        "/".into()
                    } else {
                        parent.to_string()
                    },
                ));
                if let Some((_, ext)) = t.rsplit_once('.') {
                    if !ext.contains(['/', '\\']) && ext.len() <= 8 {
                        facts.push(("Extension", format!(".{ext}")));
                    }
                }
            }
            EntryKind::Color => {
                if let Some(hex) = t.strip_prefix('#') {
                    if hex.len() == 6 {
                        let v = u32::from_str_radix(hex, 16).unwrap_or(0);
                        facts.push((
                            "RGB",
                            format!("{} · {} · {}", v >> 16 & 0xff, v >> 8 & 0xff, v & 0xff),
                        ));
                    }
                }
                facts.push(("Hex", t.to_ascii_uppercase()));
            }
            EntryKind::Number => {
                facts.push((
                    "Digits",
                    t.chars().filter(|c| c.is_ascii_digit()).count().to_string(),
                ));
            }
            EntryKind::Code | EntryKind::Text => {
                facts.push(("Words", t.split_whitespace().count().to_string()));
                facts.push(("Lines", self.line_count().to_string()));
            }
        }
        facts.push((
            "Pinned",
            if self.pinned {
                "Yes; survives Clear and the cap".into()
            } else {
                "No".into()
            },
        ));
        facts
    }
}

pub fn masked_preview(text: &str) -> String {
    format!("•••••••• ({} chars, hidden)", text.chars().count())
}

/// Classify clipboard text. Order matters: a hex colour is
/// also a number-ish token; a path may contain `@`.
pub fn classify(text: &str) -> EntryKind {
    let t = text.trim();
    if t.is_empty() {
        return EntryKind::Text;
    }
    if is_color(t) {
        return EntryKind::Color;
    }
    if is_url(t) {
        return EntryKind::Url;
    }
    if is_email(t) {
        return EntryKind::Email;
    }
    if is_path(t) {
        return EntryKind::Path;
    }
    if t.parse::<f64>().is_ok()
        && t.chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '.' | '-' | '+' | ','))
    {
        return EntryKind::Number;
    }
    if looks_like_code(t) {
        return EntryKind::Code;
    }
    EntryKind::Text
}

fn is_color(t: &str) -> bool {
    if let Some(hex) = t.strip_prefix('#') {
        return matches!(hex.len(), 3 | 6 | 8) && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    let lower = t.to_ascii_lowercase();
    (lower.starts_with("rgb(") || lower.starts_with("rgba(") || lower.starts_with("hsl("))
        && lower.ends_with(')')
}

fn is_url(t: &str) -> bool {
    if contains_whitespace(t, None) {
        return false;
    }
    for scheme in ["https://", "http://", "ftp://", "file://"] {
        if let Some(rest) = t.strip_prefix(scheme) {
            return rest.contains('.') || rest.starts_with("localhost");
        }
    }
    // Bare domain with a path or known TLD shape: example.com/x
    if let Some((host, _)) = t.split_once('/') {
        return host.contains('.')
            && host
                .rsplit('.')
                .next()
                .map(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
                .unwrap_or(false);
    }
    false
}

fn is_email(t: &str) -> bool {
    if contains_whitespace(t, None) {
        return false;
    }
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

fn is_path(t: &str) -> bool {
    if t.contains('\n') {
        return false;
    }
    if t.starts_with('/')
        || t.starts_with("~/")
        || t.starts_with("./")
        || t.starts_with("../")
        || t.starts_with("~\\")
        || t.starts_with(".\\")
        || t.starts_with("..\\")
    {
        return t.len() > 1;
    }
    // Windows verbatim/device and UNC paths. Canonicalized
    // paths on Windows arrive as `\\?\C:\...` (or
    // `\\?\UNC\server\share\...`), which starts with neither a
    // drive letter nor `/`; plain UNC is `\\server\share\...`.
    // Require a non-empty component after the prefix so a bare
    // `\\` in prose is not a path.
    for prefix in ["\\\\?\\", "\\\\.\\", "\\\\"] {
        if let Some(rest) = t.strip_prefix(prefix) {
            return !rest.is_empty()
                && !rest.starts_with('\\')
                && (rest.contains('\\') || rest.contains(':'));
        }
    }
    // Windows drive path: C:\... or C:/...
    let bytes = t.as_bytes();
    if bytes.len() > 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return true;
    }
    // Relative path with a file extension: src/main.rs or
    // src\main.rs
    if !contains_whitespace(t, None) && (t.contains('/') || t.contains('\\')) {
        if let Some((_, ext)) = t.rsplit_once('.') {
            return (1..=8).contains(&ext.len()) && ext.bytes().all(|b| b.is_ascii_alphanumeric());
        }
    }
    false
}

fn looks_like_code(t: &str) -> bool {
    let markers = [
        "fn ",
        "let ",
        "const ",
        "import ",
        "def ",
        "class ",
        "public ",
        "return ",
        "=>",
        "();",
        "{\n",
        "};",
        "#include",
        "SELECT ",
        "INSERT ",
        "function ",
        "var ",
        "impl ",
        "#!/bin/",
        "#!/usr/bin/env",
        "package main",
        "func ",
        "<?php",
        "require '",
        "require \"",
        "puts ",
    ];
    if markers.iter().any(|m| t.contains(m)) {
        return true;
    }
    // Lowercase SQL and Dockerfile shapes classify as
    // code too (DLP reclassification relies on this).
    let lower = t.to_ascii_lowercase();
    if (lower.starts_with("select ") && lower.contains(" from "))
        || lower.starts_with("insert into ")
        || lower.starts_with("update ")
        || lower.starts_with("delete from ")
    {
        return true;
    }
    if t.lines().any(|l| l.starts_with("FROM "))
        && t.lines()
            .any(|l| l.starts_with("RUN ") || l.starts_with("COPY ") || l.starts_with("CMD "))
    {
        return true;
    }
    // Multi-line with indentation and braces/semicolons.
    t.lines().count() >= 3
        && (t.contains('{') || t.contains('}') || t.contains(';'))
        && t.lines()
            .any(|l| l.starts_with("    ") || l.starts_with('\t'))
}

/// Heuristic secret detection, proof round 2: the core
/// detector plus anti-laundering passes. A secret does not
/// stop being a secret because its key was spelled with
/// zero-width characters, fullwidth or homoglyph letters,
/// HTML entities, `\uXXXX` / `%XX` / RTF `\'hh` escapes, a
/// camelCase/snake_case key name the fixed name list did
/// not enumerate (`secretKey`, `accessKey`, `dbPass`), a
/// cookie header, an XML element, a password form field, a
/// table column headed `password`, or a whole-text
/// base64/hex/ROT13/reversed encoding of a secret
/// assignment. Each pass is bounded and only ever adds
/// masking; placeholders (`${TOKEN}`, `<redacted>`, empty
/// values, schema objects) stay visible.
pub fn looks_sensitive(text: &str) -> bool {
    // One shared scan context for large texts: the
    // detector phases each gate on dozens of marker
    // substrings, and re-scanning the whole text per
    // marker is what made store-sized entries take
    // seconds in debug builds. The context only ever
    // proves a marker absent; survivors get the exact
    // check, so detection is unchanged.
    let ctx = (text.len() > 4096).then(|| ScanContext::new(text));
    // A whole-text base64 token that decodes to plain
    // alphabetic prose ("hello brave new world") is an
    // encoding of a note, not a key, even though the core
    // long-mixed-token rule would mask it. Anything with
    // digits/punctuation in the decoded form, or a decoded
    // secret assignment, still masks.
    if encoded_benign_prose(text.trim(), ctx.as_ref()) {
        return false;
    }
    // An open-network Wi-Fi QR payload (`WIFI:T:nopass;...`
    // with no non-empty `P:` field) is a long mixed token
    // to the core rule but carries no credential. Only a
    // well-formed payload (single-letter fields) earns the
    // exemption, so a secret smuggled in a free-form field
    // still goes through the full detector.
    {
        let t = text.trim();
        if t.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("wifi:"))
            && t.ends_with(";;")
            && t[5..].split(';').all(|field| {
                let field = field.trim();
                field.is_empty()
                    || (field.len() >= 2
                        && field.as_bytes()[0].is_ascii_alphabetic()
                        && field.as_bytes()[1] == b':'
                        && !(field.as_bytes()[0].eq_ignore_ascii_case(&b'P')
                            && !field[2..].trim().is_empty())
                        // No secret-naming content smuggled in
                        // a field value (`X:password=...`);
                        // the `T:` security type (`nopass`)
                        // is exempt from the marker check.
                        && (field.as_bytes()[0].eq_ignore_ascii_case(&b'T')
                            || !has_secret_marker(&field[2..])))
            })
        {
            return false;
        }
    }
    // A semicolon key=value config with no secret-named
    // key and only plain short values
    // (`AccountName=acct;EndpointSuffix=core.windows.net`)
    // is a long mixed token to the core rule but carries
    // no credential. Any secret-named key or
    // credential-shaped value goes through the full
    // detector.
    {
        let t = text.trim();
        if t.contains(';') && !contains_whitespace(t, ctx.as_ref()) {
            let fields: Vec<&str> = t.split(';').filter(|f| !f.is_empty()).collect();
            if fields.len() >= 2
                && fields.iter().all(|field| {
                    field.split_once('=').is_some_and(|(key, value)| {
                        !key.is_empty()
                            && key.bytes().all(|b| b.is_ascii_alphabetic())
                            && secret_key_strength(key).is_none()
                            && !has_secret_marker(key)
                            && (1..=32).contains(&value.len())
                            && value
                                .bytes()
                                .next()
                                .is_some_and(|b| b.is_ascii_alphabetic())
                            && value.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')
                            })
                    })
                })
            {
                return false;
            }
        }
    }
    if looks_sensitive_core(text, ctx.as_ref()) {
        return true;
    }
    // Normalise repeatedly (bounded): double-encoded forms
    // (`password%253D...`, `&amp;#112;assword...`) only
    // reveal the assignment after the second pass.
    let mut normalized = normalize_for_detection(text).into_owned();
    for _ in 0..2 {
        let next = normalize_for_detection(&normalized);
        if next.as_ref() == normalized {
            break;
        }
        normalized = next.into_owned();
    }
    if normalized != text {
        let normalized_ctx = (normalized.len() > 4096).then(|| ScanContext::new(&normalized));
        if looks_sensitive_core(&normalized, normalized_ctx.as_ref()) {
            return true;
        }
    }
    // Key-naming / structural shapes the fixed name list in
    // the core detector does not enumerate. Run on the
    // normalized text so escaped/homoglyph keys count too,
    // and on the original when normalisation changed
    // anything: a decode pass must never destroy an
    // assignment that was plainly there (`secretKey=5e…`
    // quoted-printable-decodes its own operator away).
    let structural = |t: &str, t_ctx: Option<&ScanContext>| {
        has_secret_key_assignment(t, t_ctx)
            || has_secret_phrase_or_cli(t, t_ctx)
            || has_secret_table_column(t, t_ctx)
            || has_secret_xml_element(t, t_ctx)
            || has_password_form_field(t, t_ctx)
            || has_secret_name_value_pair(t, t_ctx)
            || has_credential_combo_line(t)
            || has_secret_setter_call(t)
            || has_secret_named_material(t)
    };
    // The context describes `text`; it applies to the
    // normalized form only when normalisation was a
    // no-op, and to the original-text pass otherwise.
    let normalized_ctx = (normalized == text).then_some(ctx.as_ref()).flatten();
    if structural(&normalized, normalized_ctx)
        || (normalized != text && structural(text, ctx.as_ref()))
    {
        return true;
    }
    encoded_form_looks_sensitive(text.trim(), ctx.as_ref())
}

/// Split an identifier into lowercase word parts at
/// snake/kebab/dot boundaries and camelCase humps
/// (including acronym boundaries: `HTTPAuth` -> http, auth;
/// `APIKey` -> api, key). Component-wise matching is what
/// keeps `author`, `tokenizer`, `monkey`, `keyboard` and
/// `passport` from counting as secret keys.
pub(crate) fn secret_key_parts(key: &str) -> Vec<String> {
    let mut parts = Vec::new();
    for run in key.split(|c: char| !c.is_ascii_alphanumeric()) {
        if run.is_empty() {
            continue;
        }
        let chars: Vec<char> = run.chars().collect();
        let mut start = 0;
        for i in 1..chars.len() {
            let (prev, cur) = (chars[i - 1], chars[i]);
            let boundary = (prev.is_ascii_lowercase() && cur.is_ascii_uppercase())
                || (prev.is_ascii_uppercase()
                    && cur.is_ascii_uppercase()
                    && chars.get(i + 1).is_some_and(|c| c.is_ascii_lowercase()))
                || (prev.is_ascii_alphabetic() && cur.is_ascii_digit())
                || (prev.is_ascii_digit() && cur.is_ascii_alphabetic());
            if boundary {
                parts.push(
                    chars[start..i]
                        .iter()
                        .collect::<String>()
                        .to_ascii_lowercase(),
                );
                start = i;
            }
        }
        parts.push(
            chars[start..]
                .iter()
                .collect::<String>()
                .to_ascii_lowercase(),
        );
    }
    parts
}

/// How strongly an identifier names a secret, if at all.
/// Strong parts mask with any non-placeholder value;
/// medium parts (`pass`, `pwd`, `auth`) are also ordinary
/// words, so they need a value that is not a short prose
/// word; `cookie` needs a `name=value` value or a long
/// token; a trailing `key` counts only after a credential
/// qualifier (`accessKey`, `session_key`, `masterKey`),
/// never alone (`keyboard`, `keynote`, `sortKey`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SecretKeyStrength {
    Strong,
    Medium,
    Cookie,
    /// Short numeric codes (`otp`, `pin`, `cvv`): only a
    /// 3-8 digit value counts, so `pin: the note` and
    /// `otp: enabled` stay visible.
    Code,
}

/// Whitespace presence without the
/// per-char closure-pattern scan that dominates debug
/// builds on large texts: ASCII text only needs the
/// six ASCII whitespace bytes (memchr each), and a
/// scan context with no whitespace byte proves
/// absence for the trimmed text too.
fn contains_whitespace(t: &str, ctx: Option<&ScanContext>) -> bool {
    if let Some(c) = ctx {
        if c.is_ascii && !c.present_any(|b| b.is_ascii_whitespace()) {
            return false;
        }
    }
    if t.is_ascii() {
        t.contains(' ')
            || t.contains('\t')
            || t.contains('\n')
            || t.contains('\r')
            || t.contains('\u{b}')
            || t.contains('\u{c}')
    } else {
        t.contains(char::is_whitespace)
    }
}

/// Allocation-free ASCII case-insensitive substring check,
/// used to gate the allocating passes below so ordinary
/// identifiers/text stay cheap to scan.
fn contains_ci(haystack: &str, needle: &str) -> bool {
    let (h, n) = (haystack.as_bytes(), needle.as_bytes());
    if n.is_empty() || h.len() < n.len() {
        return false;
    }
    if haystack.len() > 4096 {
        // The window scan is O(n * needle) with a high
        // debug-build constant; on store-sized texts
        // (256 KiB entries scanned per save) that is
        // minutes. Lowercasing once lets `str::contains`
        // use std's precompiled memchr search.
        return haystack.to_ascii_lowercase().contains(needle);
    }
    if haystack.len() <= 4096 && !n.iter().any(|b| b.is_ascii_uppercase()) {
        // Stack-lowercase once and let `str::contains` do
        // the search: the window iterator below is the
        // hot loop when this gates every identifier in a
        // large text. Folding ASCII bytes in place keeps
        // UTF-8 valid, and a lowercase ASCII needle can
        // only match ASCII bytes.
        let mut buf = [0u8; 4096];
        for (dst, src) in buf.iter_mut().zip(h) {
            *dst = src.to_ascii_lowercase();
        }
        return std::str::from_utf8(&buf[..h.len()])
            .unwrap_or("")
            .contains(needle);
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

/// Byte-bigram presence set over a lowercased text: a
/// needle can only occur if every one of its bigrams
/// occurs, so one linear pass lets each gate skip the
/// per-needle full-text `contains` scans (over a hundred
/// of them across the detector phases) for needles the
/// text cannot contain. Exact necessary condition only;
/// survivors still get the real substring check, so
/// detection is unchanged.
struct ScanContext {
    lower: String,
    bigrams: [u64; 1024],
    /// Bytes present in the lowercased text.
    present: [u64; 4],
    /// Bytes present in the original text.
    present_orig: [u64; 4],
    digit_pair: bool,
    letter_digit: bool,
    digit_count: usize,
    is_ascii: bool,
}

impl ScanContext {
    fn new(text: &str) -> ScanContext {
        let lower = text.to_ascii_lowercase();
        let mut bigrams = [0u64; 1024];
        let mut present = [0u64; 4];
        let mut present_orig = [0u64; 4];
        let mut digit_pair = false;
        let mut letter_digit = false;
        let mut digit_count = 0usize;
        let mut prev: Option<u8> = None;
        for &b in text.as_bytes() {
            present_orig[(b >> 6) as usize] |= 1u64 << (b & 63);
            let folded = b.to_ascii_lowercase();
            if folded.is_ascii_digit() {
                digit_count += 1;
            }
            if let Some(p) = prev {
                let idx = ((p as usize) << 8) | folded as usize;
                bigrams[idx >> 6] |= 1u64 << (idx & 63);
                digit_pair |= p.is_ascii_digit() && folded.is_ascii_digit();
                letter_digit |= p.is_ascii_alphabetic() && folded.is_ascii_digit();
            }
            prev = Some(folded);
        }
        // Lowercased presence is the fold of original
        // presence; derive it over 256 values instead of
        // per byte.
        for b in 0..=255u8 {
            if present_has(&present_orig, b) {
                let folded = b.to_ascii_lowercase();
                present[(folded >> 6) as usize] |= 1u64 << (folded & 63);
            }
        }
        ScanContext {
            lower,
            bigrams,
            present,
            present_orig,
            digit_pair,
            letter_digit,
            digit_count,
            is_ascii: text.is_ascii(),
        }
    }

    fn has_byte(&self, b: u8) -> bool {
        present_has(&self.present, b)
    }

    fn has_digit(&self) -> bool {
        (b'0'..=b'9').any(|b| self.has_byte(b))
    }

    /// Every byte of the original text satisfies
    /// `allowed`. A superset gate for the trimmed text
    /// the core detector scans: true here proves the
    /// trimmed text too; false falls back to the exact
    /// scan (the offending byte may be margin-only).
    fn present_all(&self, allowed: impl Fn(u8) -> bool) -> bool {
        (0..=255u8).all(|b| !present_has(&self.present_orig, b) || allowed(b))
    }

    /// Some byte of the original text satisfies `pred`.
    /// Exact for letter/digit classes against the
    /// trimmed text too (margins are whitespace).
    fn present_any(&self, pred: impl Fn(u8) -> bool) -> bool {
        (0..=255u8).any(|b| present_has(&self.present_orig, b) && pred(b))
    }

    /// Could `needle` occur case-insensitively? Every
    /// bigram of the folded needle must be present.
    fn may_contain_ci(&self, needle: &str) -> bool {
        bigrams_may_contain(&self.bigrams, &self.present, needle)
    }

    /// Exact any-of check against the context text, with
    /// the bigram filter skipping impossible needles.
    /// Needles are the detector's lowercase markers, as
    /// with the large-text path of `contains_any_ci`.
    fn contains_any(&self, needles: &[&str]) -> bool {
        needles
            .iter()
            .any(|n| self.may_contain_ci(n) && self.lower.contains(n))
    }

    fn may_contain_any(&self, needles: &[&str]) -> bool {
        needles.iter().any(|n| self.may_contain_ci(n))
    }

    fn contains(&self, needle: &str) -> bool {
        self.may_contain_ci(needle) && self.lower.contains(needle)
    }
}

fn present_has(present: &[u64; 4], b: u8) -> bool {
    present[(b >> 6) as usize] & (1u64 << (b & 63)) != 0
}

fn bigrams_may_contain(bigrams: &[u64; 1024], present: &[u64; 4], needle: &str) -> bool {
    let bytes = needle.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if bytes.len() == 1 {
        return present_has(present, bytes[0].to_ascii_lowercase());
    }
    bytes.windows(2).all(|pair| {
        let idx =
            ((pair[0].to_ascii_lowercase() as usize) << 8) | pair[1].to_ascii_lowercase() as usize;
        bigrams[idx >> 6] & (1u64 << (idx & 63)) != 0
    })
}

/// Any-of variant sharing one lowercasing on large texts.
fn contains_any_ci(haystack: &str, needles: &[&str]) -> bool {
    if haystack.len() > 4096 {
        return ScanContext::new(haystack).contains_any(needles);
    }
    if haystack.len() <= 4096
        && needles
            .iter()
            .all(|n| !n.bytes().any(|b| b.is_ascii_uppercase()))
    {
        // One stack lowercasing for the whole needle set
        // (the per-identifier marker gate).
        let h = haystack.as_bytes();
        let mut buf = [0u8; 4096];
        for (dst, src) in buf.iter_mut().zip(h) {
            *dst = src.to_ascii_lowercase();
        }
        let lower = std::str::from_utf8(&buf[..h.len()]).unwrap_or("");
        return needles.iter().any(|n| lower.contains(n));
    }
    needles.iter().any(|n| contains_ci(haystack, n))
}

const SECRET_MARKERS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "credential",
    "authorization",
    "cookie",
    "pass",
    "pwd",
    "auth",
    "key",
    "otp",
    "pin",
    "cvv",
    "cvc",
    "sessid",
    "session",
    "signature",
    "bearer",
    "sid",
    "jwt",
    "psk",
    // Reversed spellings (`drowssap=…`): the key
    // written backwards still names the secret.
    "drowssap",
    "terces",
    "nekot",
    // Non-English password words (the accent-folded
    // spellings; `contraseña` folds to `contrasena`).
    "passwort",
    "contrasena",
    "passe",
    "senha",
    "wachtwoord",
    "haslo",
    "parola",
    "salasana",
    "heslo",
    "lozinka",
    "jelszo",
    "sandi",
];

fn has_secret_marker(text: &str) -> bool {
    contains_any_ci(text, SECRET_MARKERS)
}

/// Separator-split spellings (`p_a_s_s_w_o_r_d`,
/// `p.a.s.s.w.o.r.d`) contain no contiguous marker;
/// check the alphanumeric squash (bounded, stack buffer).
fn squashed_has_secret_marker(key: &str) -> bool {
    if !key.contains(['_', '-', '.']) {
        return false;
    }
    let mut buf = [0u8; 40];
    let mut len = 0usize;
    for b in key.bytes() {
        if b.is_ascii_alphanumeric() {
            if len >= buf.len() {
                return false;
            }
            buf[len] = b.to_ascii_lowercase();
            len += 1;
        }
    }
    has_secret_marker(std::str::from_utf8(&buf[..len]).unwrap_or(""))
}

/// Fold one confusable character to the ASCII letter it
/// impersonates, or `None` for combining marks that vanish
/// (`passwo\u{301}rd`). Covers accented Latin, mathematical
/// alphanumeric blocks, circled/parenthesised letters and
/// small caps: a secret key does not stop naming a secret
/// because it was spelled `pássword`, `𝐩𝐚𝐬𝐬𝐰𝐨𝐫𝐝` or
/// `ⓟⓐⓢⓢⓦⓞⓡⓓ`. Detection-only; never mutates stored
/// text.
fn fold_confusable_char(c: char) -> Option<char> {
    let cp = c as u32;
    // Combining diacritical marks vanish.
    if matches!(
        cp,
        0x0300..=0x036f
            | 0x1ab0..=0x1aff
            | 0x1dc0..=0x1dff
            | 0x20d0..=0x20ff
            | 0xfe20..=0xfe2f
            // Invisible format characters that split a key
            // without changing how it reads: variation
            // selectors, tag characters, Mongolian vowel
            // separator, Khmer inherent vowels, Hangul
            // fillers, braille blank, object replacement,
            // halfwidth filler.
            | 0xfe00..=0xfe0f
            | 0xe0000..=0xe007f
            | 0xe0100..=0xe01ef
            | 0x180e
            | 0x17b4
            | 0x17b5
            | 0x115f
            | 0x1160
            | 0x3164
            | 0x2800
            | 0xfffc
            | 0xffa0
    ) {
        return None;
    }
    // Mathematical alphanumeric blocks: (block start,
    // first letter of the block). Reserved codepoints in
    // the script/fraktur/double-struck blocks are simply
    // absent from the text; the arithmetic still lands on
    // the right letter for the assigned ones.
    const MATH_BLOCKS: &[(u32, char)] = &[
        (0x1d400, 'A'),
        (0x1d41a, 'a'),
        (0x1d434, 'A'),
        (0x1d44e, 'a'),
        (0x1d468, 'A'),
        (0x1d482, 'a'),
        (0x1d49c, 'A'),
        (0x1d4b6, 'a'),
        (0x1d4d0, 'A'),
        (0x1d4ea, 'a'),
        (0x1d504, 'A'),
        (0x1d51e, 'a'),
        (0x1d538, 'A'),
        (0x1d552, 'a'),
        (0x1d56c, 'A'),
        (0x1d586, 'a'),
        (0x1d5a0, 'A'),
        (0x1d5ba, 'a'),
        (0x1d5d4, 'A'),
        (0x1d5ee, 'a'),
        (0x1d608, 'A'),
        (0x1d622, 'a'),
        (0x1d63c, 'A'),
        (0x1d656, 'a'),
        (0x1d670, 'A'),
        (0x1d68a, 'a'),
    ];
    for &(start, base) in MATH_BLOCKS {
        if (start..start + 26).contains(&cp) {
            return char::from_u32(base as u32 + (cp - start));
        }
    }
    // Mathematical digits, five blocks of ten.
    for start in [0x1d7ce, 0x1d7d8, 0x1d7e2, 0x1d7ec, 0x1d7f6] {
        if (start..start + 10).contains(&cp) {
            return char::from_u32('0' as u32 + (cp - start));
        }
    }
    // Enclosed alphanumeric supplement (proof21):
    // parenthesised / squared / negative-circled /
    // negative-squared capitals and regional indicators
    // spell the same label as plain capitals.
    for start in [0x1f110, 0x1f130, 0x1f150, 0x1f170, 0x1f1e6] {
        if (start..start + 26).contains(&cp) {
            return char::from_u32('A' as u32 + (cp - start));
        }
    }
    // Circled and parenthesised letters.
    if (0x24b6..=0x24cf).contains(&cp) {
        return char::from_u32('A' as u32 + (cp - 0x24b6));
    }
    if (0x24d0..=0x24e9).contains(&cp) {
        return char::from_u32('a' as u32 + (cp - 0x24d0));
    }
    if (0x249c..=0x24b5).contains(&cp) {
        return char::from_u32('a' as u32 + (cp - 0x249c));
    }
    Some(match c {
        // Accented Latin folds to its base letter.
        'À'..='Å' | 'Ā' | 'Ă' | 'Ą' | 'Æ' => 'A',
        'à'..='å' | 'ā' | 'ă' | 'ą' | 'æ' => 'a',
        'Ç' | 'Ć' | 'Ĉ' | 'Ċ' | 'Č' => 'C',
        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => 'c',
        'Ď' | 'Đ' | 'Ð' => 'D',
        'ď' | 'đ' | 'ð' => 'd',
        'È'..='Ë' | 'Ē' | 'Ĕ' | 'Ė' | 'Ę' | 'Ě' => 'E',
        'è'..='ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => 'e',
        'Ĝ' | 'Ğ' | 'Ġ' | 'Ģ' => 'G',
        'ĝ' | 'ğ' | 'ġ' | 'ģ' => 'g',
        'Ĥ' | 'Ħ' => 'H',
        'ĥ' | 'ħ' => 'h',
        'Ì'..='Ï' | 'Ĩ' | 'Ī' | 'Ĭ' | 'Į' | 'İ' => 'I',
        'ì'..='ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => 'i',
        'Ĵ' => 'J',
        'ĵ' => 'j',
        'Ķ' => 'K',
        'ķ' => 'k',
        'Ĺ' | 'Ļ' | 'Ľ' | 'Ŀ' | 'Ł' => 'L',
        'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => 'l',
        'Ñ' | 'Ń' | 'Ņ' | 'Ň' | 'Ŋ' => 'N',
        'ñ' | 'ń' | 'ņ' | 'ň' | 'ŋ' => 'n',
        'Ò'..='Ö' | 'Ø' | 'Ō' | 'Ŏ' | 'Ő' | 'Œ' => 'O',
        'ò'..='ö' | 'ø' | 'ō' | 'ŏ' | 'ő' | 'œ' => 'o',
        'Ŕ' | 'Ŗ' | 'Ř' => 'R',
        'ŕ' | 'ŗ' | 'ř' => 'r',
        'Ś' | 'Ŝ' | 'Ş' | 'Š' => 'S',
        'ś' | 'ŝ' | 'ş' | 'š' | 'ß' | 'ſ' => 's',
        'Ţ' | 'Ť' | 'Ŧ' => 'T',
        'ţ' | 'ť' | 'ŧ' => 't',
        'Ù'..='Ü' | 'Ũ' | 'Ū' | 'Ŭ' | 'Ů' | 'Ű' | 'Ų' => 'U',
        'ù'..='ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => 'u',
        'Ý' | 'Ŷ' | 'Ÿ' => 'Y',
        'ý' | 'ÿ' | 'ŷ' => 'y',
        'Ŵ' => 'W',
        'ŵ' => 'w',
        'Ź' | 'Ż' | 'Ž' => 'Z',
        'ź' | 'ż' | 'ž' => 'z',
        // Small caps.
        'ᴀ' => 'a',
        'ʙ' => 'b',
        'ᴄ' => 'c',
        'ᴅ' => 'd',
        'ᴇ' => 'e',
        'ꜰ' => 'f',
        'ɢ' => 'g',
        'ʜ' => 'h',
        'ɪ' => 'i',
        'ᴊ' => 'j',
        'ᴋ' => 'k',
        'ʟ' => 'l',
        'ᴍ' => 'm',
        'ɴ' => 'n',
        'ᴏ' => 'o',
        'ᴘ' => 'p',
        'ʀ' => 'r',
        'ꜱ' => 's',
        'ᴛ' => 't',
        'ᴜ' => 'u',
        'ᴠ' => 'v',
        'ᴡ' => 'w',
        'ʏ' => 'y',
        'ᴢ' => 'z',
        // Modifier / superscript letters (`pᵃssword`).
        'ᵃ' => 'a',
        'ᵇ' => 'b',
        'ᶜ' => 'c',
        'ᵈ' => 'd',
        'ᵉ' => 'e',
        'ᶠ' => 'f',
        'ᵍ' => 'g',
        'ʰ' => 'h',
        'ⁱ' => 'i',
        'ʲ' => 'j',
        'ᵏ' => 'k',
        'ˡ' => 'l',
        'ᵐ' => 'm',
        'ⁿ' => 'n',
        'ᵒ' => 'o',
        'ᵖ' => 'p',
        'ʳ' => 'r',
        'ˢ' => 's',
        'ᵗ' => 't',
        'ᵘ' => 'u',
        'ᵛ' => 'v',
        'ʷ' => 'w',
        'ˣ' => 'x',
        'ʸ' => 'y',
        'ᶻ' => 'z',
        _ => homoglyph_fold(c),
    })
}

pub(crate) fn secret_key_strength(key: &str) -> Option<SecretKeyStrength> {
    // Real key names are short; a store-sized identifier
    // (a 256 KiB run of one letter) is prose/data, and
    // marker-scanning it per assignment candidate is
    // quadratic on save/load paths.
    if key.len() > 128 {
        return None;
    }
    // Confusable spellings fold first, so direct callers
    // (table headers, XML tags, name/value carriers) get
    // the same answer as the normalised-text scan.
    let folded_key;
    let key = if key.is_ascii() {
        key
    } else {
        folded_key = key
            .chars()
            .filter_map(fold_confusable_char)
            .collect::<String>();
        &folded_key
    };
    // Leet spellings (`p4ssw0rd`, `s3cret`, `api_k3y`,
    // `p@ssword`) name the same secret. Fold a leet
    // character only when letters flank it, so trailing
    // digits (`auth0`, `token2024`) keep their parts.
    // Keys without leet characters skip the fold (and its
    // allocation) entirely: this runs per identifier on
    // save/load scan paths.
    if !key
        .bytes()
        .any(|b| matches!(b, b'0' | b'1' | b'3' | b'4' | b'5' | b'7' | b'@' | b'$'))
    {
        if !has_secret_marker(key) && !squashed_has_secret_marker(key) {
            return None;
        }
        return secret_key_strength_parts(secret_key_parts(key));
    }
    let key_chars: Vec<char> = key.chars().collect();
    let folded: String = key_chars
        .iter()
        .enumerate()
        .map(|(idx, &c)| {
            // Flanked by alphanumerics (or another leet
            // symbol): multi-symbol spellings (`p@55w0rd`,
            // `pa$$word`, `p455w0rd`) fold whole, while a
            // trailing digit (`auth0`) still does not.
            let flanked = idx > 0
                && (key_chars[idx - 1].is_ascii_alphanumeric()
                    || matches!(key_chars[idx - 1], '@' | '$'))
                && key_chars
                    .get(idx + 1)
                    .is_some_and(|n| n.is_ascii_alphanumeric() || matches!(n, '@' | '$'));
            if flanked {
                match c {
                    '0' => 'o',
                    '1' => 'i',
                    '3' => 'e',
                    '4' | '@' => 'a',
                    '5' | '$' => 's',
                    '7' => 't',
                    _ => c,
                }
            } else {
                c
            }
        })
        .collect();
    // The unfolded spelling counts too: leet folding
    // rewrites the digit suffix of `pwd123`/`pin1234`
    // (`pwdi23`), destroying the very part that names the
    // secret. Either reading naming a secret is enough.
    if has_secret_marker(key) || squashed_has_secret_marker(key) {
        if let Some(strength) = secret_key_strength_parts(secret_key_parts(key)) {
            return Some(strength);
        }
    }
    if !has_secret_marker(&folded) && !squashed_has_secret_marker(&folded) {
        return None;
    }
    secret_key_strength_parts(secret_key_parts(&folded))
}

fn secret_key_strength_parts(parts: Vec<String>) -> Option<SecretKeyStrength> {
    if parts.is_empty() {
        return None;
    }
    // Plural spellings name the same secret (`passwords:`,
    // `api_keys:`, `tokens:`); singularise the known
    // secret/metadata words so every check below sees one
    // form. Only exact known plurals fold, so `pass`
    // (already singular) and ordinary s-final words are
    // untouched.
    let parts: Vec<String> = parts
        .into_iter()
        .map(|p| {
            match p.as_str() {
                "passwords" => "password",
                "passphrases" => "passphrase",
                "passwds" => "passwd",
                "secrets" => "secret",
                "tokens" => "token",
                "apikeys" => "apikey",
                "keys" => "key",
                "cookies" => "cookie",
                "otps" => "otp",
                "sessions" => "session",
                "hints" => "hint",
                "questions" => "question",
                "fields" => "field",
                "labels" => "label",
                "types" => "type",
                "kinds" => "kind",
                "formats" => "format",
                "policies" => "policy",
                "counts" => "count",
                "lengths" => "length",
                "targets" => "target",
                _ => return p,
            }
            .to_string()
        })
        .collect();
    // Metadata about a secret is not the secret:
    // `password_hint`, `token_type: bearer`,
    // `secret_question`, `token_count` stay visible.
    if parts.len() > 1
        && matches!(
            parts.last().map(|p| p.as_str()),
            Some(
                "hint"
                    | "question"
                    | "field"
                    | "label"
                    | "type"
                    | "kind"
                    | "format"
                    | "policy"
                    | "count"
                    | "total"
                    | "age"
                    | "version"
                    | "algorithm"
                    | "issuer"
                    | "provider"
                    | "method"
                    | "required"
                    | "length"
                    | "rotation"
                    | "file"
                    | "path"
                    | "target"
            )
        )
    {
        return None;
    }
    let joined = parts.concat();
    if matches!(
        joined.as_str(),
        "apikey"
            | "secretkey"
            | "privatekey"
            | "accesskey"
            | "sessionkey"
            | "masterkey"
            | "encryptionkey"
            | "signingkey"
            | "sharedkey"
            | "licensekey"
            | "sshkey"
            | "gpgkey"
            | "consumerkey"
            | "clientkey"
            | "authkey"
            | "appkey"
            | "networkkey"
            | "wpakey"
            | "wepkey"
            | "hmackey"
            | "wifikey"
            | "presharedkey"
            | "decryptionkey"
            | "accountkey"
            | "authenticationkey"
            // WordPress wp-config key constants.
            | "loggedinkey"
            | "noncekey"
            | "secureauthkey"
            | "authkey"
            // OpenLDAP / snmpd credential directives.
            | "rootpw"
            | "bindpw"
            | "rocommunity"
            | "rwcommunity"
            // Separator-split spellings squash to the
            // bare secret word (`p_a_s_s_w_o_r_d`).
            | "password"
            | "passwd"
            | "passphrase"
            | "secret"
            | "token"
            | "credential"
            | "credentials"
            | "psk"
            // Reversed secret names.
            | "drowssap"
            | "dwssap"
            | "esarhpssap"
            | "terces"
            | "nekot"
            | "yekipa"
            | "sharedaccesssignature"
            | "clientsecret"
            | "appsecret"
            | "apisecret"
            // Non-English password words, glued or spaced
            // (`mot de passe`, `kata sandi`).
            | "passwort"
            | "contrasena"
            | "motdepasse"
            | "senha"
            | "wachtwoord"
            | "haslo"
            | "parola"
            | "salasana"
            | "heslo"
            | "lozinka"
            | "jelszo"
            | "katasandi"
    ) {
        return Some(SecretKeyStrength::Strong);
    }
    if parts.iter().any(|p| {
        matches!(
            p.as_str(),
            "password"
                | "passwd"
                | "passphrase"
                | "secret"
                | "token"
                | "apikey"
                | "credential"
                | "credentials"
                | "authorization"
                | "bearer"
                | "psk"
                | "passwort"
                | "contrasena"
                | "senha"
                | "wachtwoord"
                | "haslo"
                | "parola"
                | "salasana"
                | "heslo"
                | "lozinka"
                | "jelszo"
        )
    }) {
        return Some(SecretKeyStrength::Strong);
    }
    // `<qualifier> key` pairs: access/session/master/... key.
    if parts.windows(2).any(|pair| {
        pair[1] == "key"
            && matches!(
                pair[0].as_str(),
                "access"
                    | "session"
                    | "master"
                    | "encryption"
                    | "signing"
                    | "shared"
                    | "license"
                    | "ssh"
                    | "gpg"
                    | "consumer"
                    | "client"
                    | "api"
                    | "secret"
                    | "private"
                    | "auth"
                    | "bearer"
                    | "refresh"
                    | "host"
                    | "public"
                    | "app"
                    | "network"
                    | "wpa"
                    | "wep"
                    | "hmac"
                    | "wifi"
                    | "preshared"
                    | "decryption"
                    | "account"
                    | "authentication"
                    // Azure APIM `Ocp-Apim-Subscription-Key`.
                    | "subscription"
            )
    }) {
        // A public key is not a secret.
        if parts
            .windows(2)
            .any(|pair| pair[0] == "public" && pair[1] == "key")
            && !parts.iter().any(|p| p == "private")
        {
            return None;
        }
        return Some(SecretKeyStrength::Strong);
    }
    // `<qualifier>-session` header labels (`X-Session:`)
    // name a session credential; a bare `session:` label
    // (agenda prose) does not.
    if parts.len() > 1 && parts.last().is_some_and(|p| p == "session") {
        return Some(SecretKeyStrength::Strong);
    }
    if parts.iter().any(|p| {
        matches!(
            p.as_str(),
            "otp" | "totp" | "pin" | "cvv" | "cvc" | "passcode"
        )
    }) || matches!(
        joined.as_str(),
        "authcode" | "verificationcode" | "securitycode" | "onetimecode"
    ) || parts.windows(2).any(|pair| {
        pair[1] == "code"
            && matches!(
                pair[0].as_str(),
                "verification" | "security" | "authentication" | "auth" | "one" | "time"
            )
    }) {
        return Some(SecretKeyStrength::Code);
    }
    // Glued names whose secret word is a suffix:
    // `PGPASSWORD`, `dbpassword`, `mytoken`, `PHPSESSID`,
    // `JSESSIONID`. The prefix must be non-empty so the
    // bare word keeps its existing handling, and metadata
    // suffixes were already excluded above.
    if [
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "apikey",
        "sessionid",
        "sessid",
    ]
    .iter()
    .any(|suffix| joined.len() > suffix.len() && joined.ends_with(suffix))
        || parts
            .windows(2)
            .any(|pair| pair[0] == "session" && pair[1] == "id")
        // `<secret>value` (`tokenvalue`, `secretvalue`):
        // the value carrier glued onto the secret word.
        || joined.strip_suffix("value").is_some_and(|head| {
            ["password", "passwd", "secret", "token", "apikey"]
                .iter()
                .any(|w| head == *w || (head.len() > w.len() && head.ends_with(w)))
        })
        // Known glued `pass` names (`SSHPASS`, `dbpass`,
        // `userpass`); a bare `pass` suffix is not enough
        // (`compass`, `bypass`, `surpass` stay visible).
        || joined.strip_suffix("pass").is_some_and(|prefix| {
            matches!(
                prefix,
                "ssh" | "db" | "user" | "admin" | "root" | "login" | "ftp" | "smtp" | "mail"
                    | "http" | "proxy" | "sys" | "system" | "app" | "web" | "api" | "store"
                    | "key" | "keystore" | "truststore"
            )
        })
    {
        return Some(SecretKeyStrength::Strong);
    }
    if parts.iter().any(|p| p == "cookie") {
        return Some(SecretKeyStrength::Cookie);
    }
    if parts.iter().any(|p| {
        matches!(
            p.as_str(),
            "pass" | "pwd" | "auth" | "signature" | "session" | "sid" | "jwt"
        )
    }) {
        return Some(SecretKeyStrength::Medium);
    }
    None
}

/// Is `value` a placeholder/reference rather than a secret?
fn is_placeholder_value(value: &str) -> bool {
    let v = value.trim().trim_matches(['"', '\'', '`']);
    v.is_empty()
        || matches!(
            v.to_ascii_lowercase().as_str(),
            "null"
                | "none"
                | "nil"
                | "true"
                | "false"
                | "<redacted>"
                | "redacted"
                | "***"
                | "****"
                | "changeme"
                | "example"
                | "placeholder"
                | "your-password"
                | "your_password"
                | "enabled"
                | "disabled"
                | "required"
                | "expired"
                | "incorrect"
                | "missing"
                | "optional"
                | "tomorrow"
                | "today"
                | "yesterday"
        )
        // A placeholder must be the whole value: a
        // reference prefix with secret material glued on
        // (`${HUNTER}2secret`, `{{hunter2secret}}`) is a
        // value, not a reference.
        || placeholder_reference(v)
        // Angle-bracket placeholder as the whole value
        // (`<token>`, `<your-token-here>`): the bracketed
        // words must name a placeholder and carry no digit,
        // so a bracketed real value (`<hunter2xyz>`) still
        // counts as a value. Glued material after the
        // bracket is a value, not a placeholder.
        || (v.len() >= 3
            && v.len() <= 34
            && v.starts_with('<')
            && v.ends_with('>')
            && {
                let inner = v[1..v.len() - 1].to_ascii_lowercase();
                !inner.bytes().any(|b| b.is_ascii_digit())
                    && inner
                        .chars()
                        .all(|c| c.is_ascii_alphabetic() || matches!(c, '-' | '_' | ' '))
                    && [
                        "token",
                        "password",
                        "passwd",
                        "secret",
                        "key",
                        "your",
                        "example",
                        "placeholder",
                        "redacted",
                        "insert",
                        "replace",
                        "credential",
                        "auth",
                    ]
                    .iter()
                    .any(|w| inner.contains(w))
            })
        || v.starts_with("{\"")
        || v.starts_with("{'")
        || v == "{}"
        || v == "[]"
        || v.chars().all(|c| c == '*')
}

fn placeholder_reference(v: &str) -> bool {
    let ident = |s: &str| {
        !s.is_empty()
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !s.chars().next().is_some_and(|c| c.is_ascii_digit())
    };
    // Suffix after the reference must be empty or a
    // comment/separator, never glued secret material.
    let suffix_ok = |rest: &str| {
        let rest = rest.trim();
        rest.is_empty() || rest.starts_with(['#', ';', ','])
    };
    // GitHub Actions references: `${{ secrets.NAME }}`,
    // `${{ vars.NAME }}` — a reference, not the secret.
    if let Some(rest) = v.strip_prefix("${{") {
        if let Some(close) = rest.find("}}") {
            let inner = rest[..close].trim();
            if let Some((ns, name)) = inner.split_once('.') {
                return matches!(ns, "secrets" | "vars")
                    && ident(name)
                    && suffix_ok(&rest[close + 2..]);
            }
        }
        return false;
    }
    if let Some(rest) = v.strip_prefix("${") {
        if let Some(close) = rest.find('}') {
            let inner = &rest[..close];
            // `${DB_PASSWORD}`, `${vault:token}`.
            return !inner.is_empty()
                && inner.chars().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '.' | '-' | '/')
                })
                && suffix_ok(&rest[close + 1..]);
        }
    }
    if let Some(rest) = v.strip_prefix("$(") {
        if let Some(close) = rest.rfind(')') {
            // Command substitution reference:
            // `$(cat /run/secrets/key)`.
            return close > 0 && suffix_ok(&rest[close + 1..]);
        }
    }
    if let Some(rest) = v.strip_prefix("{{") {
        if let Some(close) = rest.find("}}") {
            let inner = rest[..close].trim();
            return ident(inner)
                && (inner.contains('_') || inner.chars().all(|c| !c.is_ascii_lowercase()))
                && suffix_ok(&rest[close + 2..]);
        }
    }
    false
}

/// Does the text right after a secret-naming identifier
/// (at byte `after`) carry an assignment of a real value?
/// Handles `=`, `:`, `:=`, `=>`, `->`, a closing quote,
/// and bracket notation (`config["password"] = ...`).
/// A cookie header carrying only well-known preference
/// cookies (`theme=dark; lang=en`) holds no credential;
/// any other name (session, auth, or unknown) is not
/// preference-only. `first_name` covers the label scan
/// absorbing the first cookie name (`Cookie theme=dark`),
/// leaving its value as the first bare segment.
fn preference_cookie_pairs(bare: &str, first_name: Option<&str>) -> bool {
    let pairs: Vec<&str> = bare
        .split(';')
        .map(|pair| pair.trim().trim_matches(['"', '\'', '`', ',']))
        .filter(|pair| !pair.is_empty())
        .collect();
    !pairs.is_empty()
        && pairs.iter().enumerate().all(|(index, pair)| {
            let (name, val) = match pair.split_once('=') {
                Some((name, val)) => (name, val),
                None if index == 0 => match first_name {
                    Some(name) => (name, *pair),
                    None => return false,
                },
                None => return false,
            };
            matches!(
                name.trim().to_ascii_lowercase().as_str(),
                "theme"
                    | "lang"
                    | "language"
                    | "locale"
                    | "timezone"
                    | "tz"
                    | "currency"
                    | "consent"
                    | "cookieconsent"
                    | "cookie_consent"
                    | "gdpr"
                    | "darkmode"
                    | "dark_mode"
                    | "color_scheme"
                    | "fontsize"
                    | "font_size"
            ) && val.len() <= 32
                && !val.bytes().any(|b| b.is_ascii_digit())
        })
}

/// The value text after an assignment operator following
/// a label ending at `after`, plus whether the operator
/// was a comparison. `None` when no operator follows:
/// the label names nothing, whatever its strength, so
/// callers check this before paying for strength
/// classification of every identifier in a large text.
fn assignment_operator_value(text: &str, after: usize) -> Option<(&str, bool)> {
    // Manual byte trim: this runs per identifier in
    // large texts, where the pattern-trim machinery
    // dominates in debug builds. All trimmed bytes are
    // ASCII, so slicing stays on char boundaries.
    let bytes = text.as_bytes();
    // Markdown emphasis/code wrapping around the label
    // (`**password**: …`, `` `api_key`: … ``) does not
    // detach the value.
    let mut at = after;
    while at < bytes.len() && matches!(bytes[at], b'"' | b'\'' | b' ' | b'\t' | b'*' | b'`') {
        at += 1;
    }
    let mut rest = &text[at..];
    // Comments between the key and its operator do not
    // detach the value: `password /* note */ = …`,
    // `password // note\n= …`, `password # note\n= …`,
    // `password <!-- x --> = …`. Bounded comment bodies so
    // an unterminated comment flood stays linear.
    for _ in 0..4 {
        let trimmed = rest.trim_start_matches([' ', '\t']);
        // Only `/`, `<` and `#` can open a comment.
        if !matches!(trimmed.as_bytes().first(), Some(b'/' | b'<' | b'#')) {
            rest = trimmed;
            break;
        }
        let after_comment = if let Some(tail) = trimmed.strip_prefix("/*") {
            tail.get(..1024.min(tail.len()))
                .and_then(|window| window.find("*/"))
                .map(|at| &tail[at + 2..])
        } else if let Some(tail) = trimmed.strip_prefix("<!--") {
            tail.get(..1024.min(tail.len()))
                .and_then(|window| window.find("-->"))
                .map(|at| &tail[at + 3..])
        } else if trimmed.starts_with("//") || trimmed.starts_with('#') {
            trimmed.split_once('\n').map(|(_, tail)| tail)
        } else {
            None
        };
        match after_comment {
            Some(tail) => rest = tail.trim_start_matches([' ', '\t']),
            None => {
                rest = trimmed;
                break;
            }
        }
    }
    let rest = rest;
    // Bracket notation: the identifier was a quoted
    // subscript; the assignment follows the `]`.
    let rest = match rest.strip_prefix(']') {
        Some(tail) => tail.trim_start_matches([' ', '\t']),
        None => rest,
    };
    // Pretty-printed JSON/YAML can put the operator on the
    // next line (`"secretKey"\n  : "…"`). Only whitespace
    // may intervene, and the next non-whitespace must be
    // the operator itself, so a bare label followed by the
    // next field never counts.
    let rest = if rest.starts_with(['\n', '\r']) {
        let candidate = rest.trim_start();
        if candidate.starts_with(['=', ':', '+', '?', '|', '&', '^', '%', '!']) {
            candidate
        } else {
            return None;
        }
    } else {
        rest
    };
    // `==`/`===` comparisons and R-style `<-` also carry
    // the literal secret (`password == "hunter2"`).
    // Table-row pipe delimiter (`| password | hunter |`,
    // `password | hunter`): the value must run to the
    // end of the line or the next pipe, so a shell pipe
    // (`password | grep x`) stays visible.
    let pipe_value = rest.strip_prefix('|').and_then(|tail| {
        let tail = tail.trim_start_matches([' ', '\t']);
        let token_end = tail
            .find(|c: char| c.is_whitespace() || c == '|')
            .unwrap_or(tail.len());
        let after = tail[token_end..].trim_start_matches([' ', '\t']);
        if token_end > 0 && (after.is_empty() || after.starts_with('|')) {
            Some(tail)
        } else {
            None
        }
    });
    // Compound assignment still writes the literal
    // secret (`password += …`, Make `?=`, Ruby `||=`).
    // Dispatch on the first byte instead of trying every
    // operator prefix per identifier; longest operator
    // first within each byte, as before.
    let (value, comparison) = match pipe_value {
        Some(value) => (value, false),
        None => match rest.as_bytes().first() {
            Some(b':') => (rest.strip_prefix(":=").unwrap_or(&rest[1..]), false),
            Some(b'=') => {
                if let Some(v) = rest.strip_prefix("=>") {
                    (v, false)
                } else if let Some(v) = rest.strip_prefix("===") {
                    (v, true)
                } else if let Some(v) = rest.strip_prefix("==") {
                    (v, true)
                } else {
                    (&rest[1..], false)
                }
            }
            Some(b'-') => (rest.strip_prefix("->")?, false),
            Some(b'<') => (rest.strip_prefix("<-")?, false),
            Some(b'!') => (rest.strip_prefix("!=")?, true),
            Some(b'+') => (rest.strip_prefix("+=")?, false),
            Some(b'?') => (rest.strip_prefix("?=")?, false),
            Some(b'|') => (
                rest.strip_prefix("||=")
                    .or_else(|| rest.strip_prefix("|="))?,
                false,
            ),
            Some(b'&') => (rest.strip_prefix("&=")?, false),
            Some(b'^') => (rest.strip_prefix("^=")?, false),
            Some(b'%') => (rest.strip_prefix("%=")?, false),
            _ => return None,
        },
    };
    Some((value.trim_start_matches([' ', '\t']), comparison))
}

fn assignment_value_counts(
    text: &str,
    start: usize,
    after: usize,
    strength: SecretKeyStrength,
    spaced_label: bool,
    value: &str,
    comparison: bool,
) -> bool {
    let bytes = text.as_bytes();
    // The value on this line, unquoted. When the operator
    // line is otherwise empty, the value may sit on the
    // following line (YAML nested scalar, JSON
    // pretty-printing) for generic keys too, not only the
    // fixed core names: `secretKey:\n  abcdef…`. A
    // following `key:`/`key=` line is the next field, not
    // a value, so a bare label stays visible.
    let (same_line, following) = match value.split_once('\n') {
        Some((line, rest)) => (line, Some(rest)),
        None => (value, None),
    };
    let mut line = same_line;
    if line.trim().is_empty() {
        if let Some(following) = following {
            for candidate in following.lines() {
                if candidate.trim().is_empty() {
                    continue;
                }
                let trimmed = candidate.trim().trim_start_matches("- ");
                let bare_candidate = trimmed.trim_start_matches(['"', '\'', '`']);
                let head: String = bare_candidate
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                    .collect();
                let key_like = !head.is_empty()
                    && bare_candidate[head.len()..]
                        .trim_start_matches(['"', '\'', ' ', '\t'])
                        .starts_with([':', '=']);
                if !key_like {
                    line = trimmed;
                }
                break;
            }
        }
    }
    let quoted_value = line
        .trim_start_matches([' ', '\t'])
        .starts_with(['"', '\'', '`']);
    let bare = line.trim().trim_start_matches(['"', '\'', '`']);
    if is_placeholder_value(bare) {
        return false;
    }
    let token: String = bare
        .chars()
        .take_while(|c| !c.is_whitespace() && !matches!(c, ',' | ';' | '}' | ']' | ')'))
        .collect();
    let token = token.trim_end_matches(['"', '\'', '`']);
    if token.is_empty() || is_placeholder_value(token) {
        return false;
    }
    // Scheme-only / scheme-plus-placeholder values
    // (`Authorization: Bearer <redacted> are explained…`)
    // carry no credential; a real token after the scheme,
    // or a credential-shaped token later on the line,
    // still counts.
    // Digest auth carries its credential in the
    // `response=` parameter; a parameter list without
    // one (`Digest username="bob"`) names no secret.
    if token.eq_ignore_ascii_case("digest")
        && bare
            .split_whitespace()
            .nth(1)
            .is_some_and(|second| second.contains('='))
        && !bare.to_ascii_lowercase().contains("response=")
    {
        return false;
    }
    if matches!(
        token.to_ascii_lowercase().as_str(),
        "bearer" | "basic" | "token" | "apikey" | "api-key" | "digest"
    ) {
        let mut parts = bare.split_whitespace();
        let _scheme = parts.next();
        match parts.next() {
            None => return false,
            Some(second) => {
                let second = second.trim_matches(['"', '\'', '`', ',', ';']);
                let second_placeholder = is_placeholder_value(second)
                    || matches!(
                        second.to_ascii_lowercase().as_str(),
                        "your-token" | "your_token"
                    );
                if second_placeholder
                    && !parts.any(|later| {
                        let later = later.trim_matches(['"', '\'', '`', ',', ';', '}', ']']);
                        later.len() >= 20
                            || (later.len() >= 12
                                && later.bytes().any(|b| {
                                    b.is_ascii_digit()
                                        || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/')
                                }))
                    })
                {
                    return false;
                }
            }
        }
    }
    // A comparison against a bare prose word
    // (`password == required`) is a check, not a leak;
    // a quoted or credential-shaped comparand is.
    if comparison
        && !quoted_value
        && token.len() < 12
        && !token.bytes().any(|b| b.is_ascii_digit())
        && !token.bytes().any(|b| !b.is_ascii_alphanumeric())
        && !(token.bytes().any(|b| b.is_ascii_lowercase())
            && token.bytes().any(|b| b.is_ascii_uppercase()))
    {
        return false;
    }
    // A GraphQL variable type annotation
    // (`$credential_value: String`) names a type, not
    // a value.
    if start > 0
        && bytes[start - 1] == b'$'
        && matches!(token, "String" | "Int" | "Float" | "Boolean" | "ID")
    {
        return false;
    }
    match strength {
        SecretKeyStrength::Strong => {
            // Placeholder/schema forms were refused
            // above; a remaining `$`/`{`/`[`-led token
            // (`${HUNTER}2secret`, `{{hunter2secret}}`)
            // carries real material.
            let shaped = token.chars().next().is_some_and(|c| {
                c.is_alphanumeric()
                    || matches!(
                        c,
                        '<' | '*' | '_' | '-' | '|' | '>' | '&' | '!' | '[' | '{' | '$'
                    )
            });
            if !spaced_label {
                return shaped;
            }
            // A spaced label (`master key: ...`) is also
            // ordinary prose (`master key: the one for the
            // front door` stays visible): the value must be
            // credential-shaped, or the whole rest of the
            // line (a lone value, not a sentence).
            let credential_shaped = token.len() >= 12
                || token.bytes().any(|b| b.is_ascii_digit())
                || token.bytes().any(|b| !b.is_ascii_alphanumeric())
                || (token.bytes().any(|b| b.is_ascii_lowercase())
                    && token.bytes().any(|b| b.is_ascii_uppercase()));
            let lone_value = bare[token.len()..]
                .trim()
                .trim_matches(['"', '\'', '`', ';', ','])
                .is_empty();
            shaped && (credential_shaped || lone_value)
        }
        SecretKeyStrength::Medium => {
            // A spaced medium label is prose/config shape
            // (`proxy_pass https://backend` — the colon
            // belongs to the URL, not an assignment).
            if spaced_label {
                return false;
            }
            // Session/signature-style medium keys: a URL
            // query parameter (`?session=…` inside a link
            // other tools strip) and a plain-alpha value
            // followed by more prose (`session: morning
            // keynote`) are not assignments of a secret;
            // the bare/lone and credential-shaped forms
            // (`session=huntertwo`, `Session: abc123…`)
            // still count.
            {
                let label = text[start..after].to_ascii_lowercase();
                if ["session", "signature", "sid", "jwt"].iter().any(|w| {
                    label
                        .split(|c: char| !c.is_ascii_alphanumeric())
                        .any(|part| part == *w)
                }) {
                    // The query-parameter exemption does
                    // not cover a long pure-alpha token
                    // under a session-style name: that is
                    // the credential, scheme or no scheme.
                    // (Digit+letter query values embedded
                    // in prose keep the exemption: link
                    // redactors strip them rather than
                    // refusing the whole text, and a bare
                    // URL carrying one is already sensitive
                    // via the core rules.)
                    if start > 0
                        && matches!(bytes[start - 1], b'?' | b'&')
                        && !pure_alpha_long_url_value(token)
                    {
                        return false;
                    }
                    let lone = bare[token.len()..]
                        .trim()
                        .trim_matches(['"', '\'', '`', ';', ','])
                        .is_empty();
                    if !lone && token.len() < 12 && token.bytes().all(|b| b.is_ascii_alphabetic()) {
                        return false;
                    }
                }
            }
            // `pass: the salt`, `auth: Alice` are prose;
            // a credential value is longer or digit-mixed.
            // A home/relative path value (`pwd =
            // /home/bob/project`) is a working directory,
            // not a credential; a bare slash-led token
            // (`pass = /hunter2xyz`) still counts.
            !token.starts_with("/home/")
                && !token.starts_with("/Users/")
                && !token.starts_with("~/")
                && !token.starts_with("./")
                && !token.starts_with("../")
                && (token.len() >= 6
                    || (token.len() >= 4 && token.bytes().any(|b| b.is_ascii_digit())))
        }
        SecretKeyStrength::Code => {
            (3..=8).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_digit())
        }
        SecretKeyStrength::Cookie => {
            // `Cookie: session=abc...` / `cookie: <long>`.
            // A header carrying only well-known preference
            // cookies (`theme=dark; lang=en`) holds no
            // credential; any other name (session, auth, or
            // unknown) keeps the cookie rule.
            let label_last = text[start..after]
                .split_whitespace()
                .last()
                .unwrap_or("")
                .to_ascii_lowercase();
            let preference_only = preference_cookie_pairs(bare, Some(&label_last));
            !preference_only
                && ((token.contains('=')
                    && token
                        .split_once('=')
                        .is_some_and(|(name, val)| !name.is_empty() && val.len() >= 4))
                    || token.len() >= 12)
        }
    }
}

/// Generic secret-key assignment scan: an identifier whose
/// parts name a secret, followed by an assignment and a
/// non-placeholder value. Covers `secretKey: ...`,
/// `db_pass = ...`, `"accessKey": "..."`, `Cookie: a=b`,
/// bracket notation, and spaced compound labels whose
/// secret word is the second word (`API key: ...`,
/// `secret key: ...`, `session id: ...`,
/// `one time code: 123456`) — the spaced forms name the
/// same credential as their glued spellings, and the
/// assignment must follow the full label, so
/// `api key policy: rotate` stays visible.
/// Credential-combo lines (`alice@example.com:huntertwo`,
/// `alice:huntertwo`): the canonical combo-list shape has
/// no secret-naming label at all. A whole line must be
/// exactly `identifier:password` with no spaces; label
/// prose (`note: remember…`, `chapter 3: intro`), ratios
/// and times (all-digit right side) stay visible.
fn has_credential_combo_line(text: &str) -> bool {
    const LABELS: &[&str] = &[
        "note",
        "chapter",
        "ratio",
        "title",
        "subject",
        "name",
        "user",
        "username",
        "email",
        "time",
        "date",
        "warning",
        "error",
        "info",
        "todo",
        "example",
        "http",
        "https",
        "key",
        "value",
        "type",
        "status",
        "version",
        "id",
        "url",
        "path",
        "file",
        "line",
        "page",
        "step",
        "part",
        "section",
        "figure",
        "table",
        "appendix",
        "volume",
        "issue",
        // URI schemes and query-field labels are not
        // usernames (`geo:52.52,13.40`, `javascript:…`,
        // `source:manual`).
        "geo",
        "javascript",
        "data",
        "mailto",
        "tel",
        "sms",
        "urn",
        "blob",
        "about",
        "file",
        "ftp",
        "ws",
        "wss",
        "bitcoin",
        "magnet",
        "kind",
        "source",
        "minbytes",
        "maxbytes",
        "minlines",
        "mincopies",
        "after",
        "before",
        "pinned",
    ];
    for line in text.lines().take(512) {
        let line = line.trim().trim_start_matches("- ").trim();
        if line.len() < 10 || line.len() > 256 || line.contains(char::is_whitespace) {
            continue;
        }
        let Some((left, right)) = line.split_once(':') else {
            continue;
        };
        if left.len() < 3
            || left.len() > 64
            || !left
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'@'))
            || !left.bytes().any(|b| b.is_ascii_alphabetic())
            || LABELS.contains(&left.to_ascii_lowercase().as_str())
            // An uppercase-bearing bare left side is a
            // label, not a username (`DTSTART:20260102…`,
            // `TRIGGER:-PT15M`, `Content-Type:…`); combo
            // usernames are lowercase-shaped, and an
            // email-shaped left side is unambiguous.
            || (!left.contains('@') && left.bytes().any(|b| b.is_ascii_uppercase()))
        {
            continue;
        }
        // An email-shaped left side is unambiguous; a bare
        // username needs a longer password side.
        let min_right = if left.contains('@') { 4 } else { 6 };
        if right.len() >= min_right
            && right.bytes().any(|b| b.is_ascii_alphabetic())
            && right.bytes().all(|b| {
                b.is_ascii_graphic()
                    && !matches!(
                        b,
                        b':' | b'/'
                            | b'='
                            | b'&'
                            | b'?'
                            | b','
                            | b';'
                            | b'('
                            | b')'
                            | b'['
                            | b']'
                            | b'{'
                            | b'}'
                            | b'<'
                            | b'>'
                    )
            })
            && !is_placeholder_value(right)
        {
            return true;
        }
    }
    false
}

/// The secret named as a quoted first argument / block
/// label, with the value carried separately:
/// `config.set("password", "huntertwo")`,
/// `variable "db_password" { default = "huntertwo" }`.
/// Placeholder values stay exempt.
fn has_secret_setter_call(text: &str) -> bool {
    if !has_secret_marker(text) {
        return false;
    }
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !matches!(bytes[i], b'"' | b'\'') {
            i += 1;
            continue;
        }
        let quote = bytes[i];
        let quote_at = i;
        let Some(end) = text[i + 1..].find(quote as char).map(|at| i + 1 + at) else {
            break;
        };
        let name = &text[i + 1..end];
        i = end + 1;
        if name.len() > 64 || secret_key_strength(name).is_none() {
            continue;
        }
        let rest = text[end + 1..].trim_start_matches([' ', '\t']);
        // Two-argument setter: `("password", "value")`.
        // The quoted name must sit in argument position
        // (after `(` or `,`): a JSON value that merely
        // names a secret type (`"type": "apiKey",
        // "name": …`) is metadata, not a setter call.
        let arg_position = text[..quote_at]
            .trim_end_matches([' ', '\t'])
            .ends_with(['(', ',']);
        if arg_position {
            if let Some(after_comma) = rest.strip_prefix(',') {
                let after_comma = after_comma.trim_start_matches([' ', '\t']);
                if let Some(q) = after_comma
                    .chars()
                    .next()
                    .filter(|c| matches!(c, '"' | '\''))
                {
                    if let Some(close) = after_comma[1..].find(q) {
                        let value = &after_comma[1..1 + close];
                        if value.len() >= 4 && !is_placeholder_value(value) {
                            return true;
                        }
                    }
                }
            }
        }
        // Terraform-style block: `variable "db_password"
        // { default = "value" }` within a short window.
        if rest.starts_with('{') {
            let window = &rest[..rest.len().min(256)];
            if let Some(at) = window.find("default") {
                let tail = window[at + "default".len()..]
                    .trim_start_matches([' ', '\t'])
                    .strip_prefix('=')
                    .map(|t| t.trim_start_matches([' ', '\t']));
                if let Some(tail) = tail {
                    if let Some(q) = tail.chars().next().filter(|c| matches!(c, '"' | '\'')) {
                        if let Some(close) = tail[1..].find(q) {
                            let value = &tail[1..1 + close];
                            if value.len() >= 4 && !is_placeholder_value(value) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

fn has_secret_key_assignment(text: &str, ctx: Option<&ScanContext>) -> bool {
    // Every assignment operator contains one of these;
    // prose without any cannot carry an assignment.
    if let Some(ctx) = ctx {
        if !ctx.has_byte(b'=')
            && !ctx.has_byte(b':')
            && !ctx.has_byte(b'<')
            && !ctx.has_byte(b'>')
            && !ctx.has_byte(b'|')
        {
            return false;
        }
    }
    let bytes = text.as_bytes();
    // Strength is a pure function of the label, and
    // large texts repeat labels (`alpha=1 beta=2 ...`
    // config dumps): classify each distinct label once.
    let mut strength_cache: std::collections::HashMap<&str, Option<SecretKeyStrength>> =
        std::collections::HashMap::new();
    let mut i = 0;
    while i < bytes.len() {
        if !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            i += 1;
            continue;
        }
        let start = i;
        // Collect up to three space-separated identifiers
        // forming one label, with each identifier's end.
        let mut label_ends = [0usize; 3];
        let mut label_count = 0usize;
        let mut cursor = i;
        loop {
            // Tight alphanumeric run first; the joining
            // characters below are comparatively rare.
            while cursor < bytes.len() && bytes[cursor].is_ascii_alphanumeric() {
                cursor += 1;
            }
            if cursor < bytes.len() && matches!(bytes[cursor], b'_' | b'-') {
                cursor += 1;
                continue;
            }
            // Separator/leet spellings stay one label:
            // `p.a.s.s.w.o.r.d`, `p@55w0rd`, `pa$$word`,
            // and the slash/pipe/hash/backslash/tilde
            // splits (`pass/word`, `pass|word`,
            // `pass#word`, `pass\word`) (only when
            // flanked). The guard below keeps ordinary
            // slash compounds (`pass/fail`, `auth/login`)
            // visible.
            if cursor < bytes.len()
                && matches!(
                    bytes[cursor],
                    b'.' | b'@' | b'$' | b'/' | b'|' | b'#' | b'\\' | b'~'
                )
                && cursor > start
                && bytes
                    .get(cursor + 1)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'$'))
            {
                cursor += 1;
                continue;
            }
            label_ends[label_count] = cursor;
            label_count += 1;
            if label_count >= 3 {
                break;
            }
            // A following label word: spaces/tabs only (a
            // newline starts a new field), then an
            // identifier start.
            let mut next = cursor;
            while next < bytes.len() && matches!(bytes[next], b' ' | b'\t') {
                next += 1;
            }
            if next == cursor
                || next >= bytes.len()
                || !(bytes[next].is_ascii_alphabetic() || bytes[next] == b'_')
            {
                break;
            }
            cursor = next;
        }
        i = label_ends[0];
        for &end in &label_ends[..label_count] {
            // Operator first: a label with no assignment
            // operator after it names nothing, and
            // classifying every identifier in a large
            // prose text was the detector's hot loop.
            let Some((value, comparison)) = assignment_operator_value(text, end) else {
                continue;
            };
            let label = &text[start..end];
            // Slash/pipe/hash/backslash/tilde compounds are
            // also ordinary prose (`pass/fail = grading`,
            // `auth/login = enabled`): they count only when
            // the parts are all secret vocabulary, the
            // squash is a known secret name, or the final
            // part is itself a strong secret word
            // (`username/password = …`).
            if label.contains(['/', '|', '#', '\\', '~']) {
                let parts = secret_key_parts(label);
                let squashed = parts.concat();
                let all_vocab = !parts.is_empty()
                    && parts.iter().all(|p| {
                        matches!(
                            p.as_str(),
                            "pass"
                                | "word"
                                | "passwd"
                                | "password"
                                | "passphrase"
                                | "phrase"
                                | "secret"
                                | "token"
                                | "api"
                                | "key"
                                | "auth"
                                | "access"
                                | "session"
                                | "id"
                                | "client"
                                | "credential"
                                | "credentials"
                                | "private"
                                | "master"
                                | "refresh"
                                | "bearer"
                                | "code"
                                | "pin"
                                | "otp"
                                | "pwd"
                                | "cookie"
                                | "psk"
                        )
                    });
                let last_strong = parts.last().is_some_and(|p| {
                    matches!(
                        p.as_str(),
                        "password"
                            | "passwd"
                            | "passphrase"
                            | "secret"
                            | "token"
                            | "apikey"
                            | "credential"
                            | "credentials"
                    )
                });
                let known_squash = matches!(
                    squashed.as_str(),
                    "password"
                        | "passwd"
                        | "passphrase"
                        | "secret"
                        | "token"
                        | "apikey"
                        | "secretkey"
                        | "accesstoken"
                        | "authtoken"
                        | "sessionid"
                        | "clientsecret"
                        | "privatekey"
                        | "masterkey"
                        | "accesskey"
                );
                if !all_vocab && !last_strong && !known_squash {
                    continue;
                }
            }
            let strength = match strength_cache.get(label) {
                Some(cached) => *cached,
                None => {
                    let computed = secret_key_strength(label);
                    if strength_cache.len() < 4_096 {
                        strength_cache.insert(label, computed);
                    }
                    computed
                }
            };
            if let Some(strength) = strength {
                let spaced_label = label.contains([' ', '\t']);
                if assignment_value_counts(
                    text,
                    start,
                    end,
                    strength,
                    spaced_label,
                    value,
                    comparison,
                ) {
                    return true;
                }
            }
        }
    }
    false
}

/// Name/value pair shapes: the secret is named by a
/// `name`/`key`/`id` carrier and carried by a neighbouring
/// `value`/`content` field — .NET/XML config
/// (`<add key="api_key" value="..."/>`), Kubernetes env
/// entries (`- name: DB_PASSWORD` / `value: ...`), JSON
/// pair objects, and CSRF meta tags
/// (`<meta name="csrf-token" content="..."/>`). Neither
/// field alone is a secret assignment. The value must
/// follow within a short window with no intervening
/// carrier or tag end, so an empty value cannot borrow
/// the next pair's.
fn has_secret_name_value_pair(text: &str, ctx: Option<&ScanContext>) -> bool {
    let gated = match ctx {
        Some(ctx) => ctx.contains_any(SECRET_MARKERS) || ctx.contains("\"kty\""),
        None => has_secret_marker(text) || contains_ci(text, "\"kty\""),
    };
    if !gated {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    // Parse `ident`, optional quote/space, `=`/`:`/`: =`,
    // then the value token (quoted or bare) starting at
    // or after byte `at`. Returns (value, end_index).
    let parse_assignment = |at: usize| -> Option<(String, usize)> {
        let mut j = at;
        while j < bytes.len()
            && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'-'))
        {
            j += 1;
        }
        let rest = lower[j..].trim_start_matches(['"', '\'', ' ', '\t']);
        let value = rest
            .strip_prefix(":=")
            .or_else(|| rest.strip_prefix("=>"))
            .or_else(|| rest.strip_prefix('='))
            .or_else(|| rest.strip_prefix(':'))?;
        let value_at = lower.len() - value.len();
        let value = value.trim_start_matches([' ', '\t']);
        let value_at = value_at + (lower[value_at..].len() - value.len());
        let (token, consumed) =
            if let Some(quote) = value.chars().next().filter(|c| matches!(c, '"' | '\'')) {
                let inner = &value[quote.len_utf8()..];
                let end = inner.find(quote)?;
                (
                    inner[..end].to_string(),
                    quote.len_utf8() + end + quote.len_utf8(),
                )
            } else {
                let token: String = value
                    .chars()
                    .take_while(|c| {
                        !c.is_whitespace() && !matches!(c, ',' | ';' | '}' | ']' | ')' | '>')
                    })
                    .collect();
                let consumed = token.len();
                (token, consumed)
            };
        Some((token, value_at + consumed))
    };
    // `define('DB_PASSWORD', '…')` (wp-config): the
    // quoted constant name is the carrier, the second
    // quoted argument the value. A non-secret constant
    // name (`DB_HOST`) stays visible.
    for (pos, _) in lower.match_indices("define(") {
        let rest = text[pos + "define(".len()..].trim_start();
        let Some(quote) = rest.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
            continue;
        };
        let inner = &rest[quote.len_utf8()..];
        let Some(close) = inner.find(quote) else {
            continue;
        };
        let name = &inner[..close];
        if secret_key_strength(name).is_none() {
            continue;
        }
        let after = inner[close + quote.len_utf8()..].trim_start();
        let Some(after) = after.strip_prefix(',') else {
            continue;
        };
        let after = after.trim_start();
        let Some(vquote) = after.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
            continue;
        };
        let value = &after[vquote.len_utf8()..];
        if let Some(vclose) = value.find(vquote) {
            let value = &value[..vclose];
            if !value.is_empty() && !is_placeholder_value(value) {
                return true;
            }
        }
    }
    // JWK private/symmetric member: a `kty` object with a
    // `d` (private exponent) or `k` (symmetric key)
    // member. The public members (`x`/`y`/`n`/`e`) alone
    // stay visible.
    if lower.contains("\"kty\"") {
        for member in ["\"d\"", "\"k\""] {
            for (pos, _) in lower.match_indices(member) {
                let rest = lower[pos + member.len()..].trim_start();
                if let Some(value) = rest.strip_prefix(':') {
                    let value = value.trim_start().trim_start_matches('"');
                    let token: String = value
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                        .collect();
                    if token.len() >= 8 && !is_placeholder_value(&token) {
                        return true;
                    }
                }
            }
        }
    }
    let mut i = 0;
    while i < bytes.len() {
        if !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-'))
        {
            i += 1;
        }
        let ident = &lower[start..i];
        // Both orders occur: `key="password" value="..."`
        // and `value="..." key="password"` (likewise
        // meta content/name, JSON/YAML value/name). The
        // carrier pair must be neighbours in one window
        // with no tag end, blank line, or intervening
        // carrier of the same kind.
        let named_first = matches!(ident, "name" | "key" | "id");
        if !named_first && !matches!(ident, "value" | "content") {
            continue;
        }
        let Some((first, after_first)) = parse_assignment(start) else {
            continue;
        };
        if named_first && secret_key_strength(&first).is_none() {
            continue;
        }
        if !named_first && (first.is_empty() || is_placeholder_value(&first)) {
            continue;
        }
        // The window end must not slice inside a multibyte
        // character straddling it.
        let mut window_end = (after_first + 512).min(lower.len());
        while window_end > after_first && !lower.is_char_boundary(window_end) {
            window_end -= 1;
        }
        let window = &lower[after_first..window_end];
        let mut search = 0;
        while search < window.len() {
            let Some(rel) = window[search..].find(|c: char| c.is_ascii_alphabetic() || c == '_')
            else {
                break;
            };
            let at = search + rel;
            if window[..at].contains('>') || window[..at].contains("\n\n") {
                break;
            }
            let mut end = at;
            while end < window.len()
                && (window.as_bytes()[end].is_ascii_alphanumeric()
                    || matches!(window.as_bytes()[end], b'_' | b'-'))
            {
                end += 1;
            }
            let word = &window[at..end];
            if named_first {
                if matches!(word, "name" | "key" | "id") {
                    break;
                }
                if matches!(word, "value" | "content") {
                    if let Some((carried, _)) = parse_assignment(after_first + at) {
                        if !carried.is_empty() && !is_placeholder_value(&carried) {
                            return true;
                        }
                    }
                    break;
                }
            } else {
                if matches!(word, "value" | "content") {
                    break;
                }
                if matches!(word, "name" | "key" | "id") {
                    if let Some((named, _)) = parse_assignment(after_first + at) {
                        if secret_key_strength(&named).is_some() {
                            return true;
                        }
                    }
                    break;
                }
            }
            search = end;
        }
    }
    false
}

/// Credential shapes that are not `key = value`
/// assignments: wallet seed/mnemonic/recovery phrases,
/// one-time codes in prose, and CLI password flags
/// (`sshpass -p …`, `mysql -p…`, `curl -u user:pass`,
/// `docker login -p …`, `--password=…`). Placeholder and
/// `$VAR` reference values stay visible, as do the
/// prompt/stdin forms (`mysql -p`, `--password-stdin`)
/// and `docker -p` port publishing outside `login`.
/// A prose password value (`password is …`): credential
///-shaped, or a plain alphabetic word long enough to be a
/// password and not a status/adjective word (`required`,
/// `weak`, `expired`, `on`, …).
fn prose_password_value(value: &str) -> bool {
    if value.len() < 6 {
        return false;
    }
    let credential_shaped = value.bytes().any(|b| b.is_ascii_digit())
        || value.bytes().any(|b| !b.is_ascii_alphanumeric())
        || (value.bytes().any(|b| b.is_ascii_lowercase())
            && value.bytes().any(|b| b.is_ascii_uppercase()))
        || value.len() >= 16;
    if credential_shaped {
        return true;
    }
    // Plain-alpha password (proof20). Status/adjective
    // prose words are not values.
    value.len() >= 7
        && value.bytes().all(|b| b.is_ascii_alphabetic())
        && !matches!(
            value.to_ascii_lowercase().as_str(),
            "required"
                | "incorrect"
                | "expired"
                | "enabled"
                | "disabled"
                | "missing"
                | "optional"
                | "weak"
                | "strong"
                | "valid"
                | "invalid"
                | "wrong"
                | "correct"
                | "changed"
                | "protected"
                | "visible"
                | "hidden"
                | "known"
                | "unknown"
                | "present"
                | "absent"
                | "mandatory"
                | "temporary"
                | "permanent"
                | "personal"
                | "private"
                | "public"
                | "shared"
                | "unique"
                | "common"
                | "simple"
                | "complex"
                | "secure"
                | "insecure"
                | "default"
                | "custom"
                | "random"
                | "generated"
                | "manual"
                | "automatic"
                | "forgotten"
                | "remembered"
                | "stored"
                | "written"
                | "printed"
                | "available"
                | "unavailable"
                // Account/identifier status words
                // (proof24: `bank account is overdrawn`
                // is prose, not a plain-alpha value).
                | "overdrawn"
                | "frozen"
                | "closed"
                | "active"
                | "inactive"
                | "suspended"
                | "pending"
                | "approved"
                | "declined"
                | "locked"
                | "unlocked"
                | "verified"
                | "registered"
                | "overdue"
                | "current"
                | "savings"
                | "checking"
                | "joint"
                | "business"
                | "corporate"
                | "commercial"
                // Document/identifier lifecycle words
                // (proof2 guard: `passport: renewal due
                // in June` stays visible).
                | "renewal"
                | "expiring"
                | "issued"
                | "applied"
                | "processing"
                | "submitted"
                | "received"
                | "mailed"
                | "shipped"
                | "delivered"
                | "returned"
                | "lost"
                | "stolen"
                | "damaged"
                | "replaced"
                | "updated"
                // Cookie attribute prose (`the sessionid
                // cookie is HttpOnly`, proof11 guard).
                | "httponly"
        )
}

fn has_secret_phrase_or_cli(text: &str, ctx: Option<&ScanContext>) -> bool {
    const GATE: &[&str] = &[
        "sshpass",
        "mysql",
        "mariadb",
        "docker",
        "curl",
        "wget",
        "password",
        "mnemonic",
        "storepass",
        "keypass",
        "puk",
        "licence",
        "supabase",
        "wrangler",
        "seed",
        "recovery",
        "passcode",
        "code",
        "wifi",
        "machine",
        "secret",
        "token",
        "api_key",
        "apikey",
        "passphrase",
        "pin",
        "otp",
        "pwd",
        "mypasswordis",
        // Letter-spaced labels contain no contiguous
        // marker (`p a s s w o r d = …`).
        "p a s s",
        "s e c r e t",
        "t o k e n",
        // CLI/SQL credential shapes and strong-label
        // space-separated values.
        "chpasswd",
        "htpasswd",
        "useradd",
        "usermod",
        "redis-cli",
        "gpg",
        "zip",
        "7z",
        "rar",
        "unzip",
        "identified",
        "smbpasswd",
        "vncpasswd",
        "passwd",
        "backup",
        "credential",
        "authorization",
        "cookie",
        "psk",
        "private_key",
        "session_id",
        "access_key",
        // Numbered mnemonic lists (`1) abandon 2) …`).
        "1)",
        "1.",
        // Round-9 CLI/protocol credential shapes.
        "dscl",
        "ldapsearch",
        "ldapmodify",
        "ldapadd",
        "ldapdelete",
        "smbclient",
        "etcdctl",
        "rabbitmqctl",
        "jenkins",
        "veracrypt",
        "influx",
        "lftp",
        "nickserv",
        "requirepass",
        "addauth",
        "net user",
        // Round-10 CLI credential shapes.
        "helm",
        "cqlsh",
        "sqlcmd",
        "osql",
        "isql",
        "psexec",
        "ktpass",
        "ipmitool",
        "snmpget",
        "snmpwalk",
        "snmpset",
        "mosquitto_pub",
        "mosquitto_sub",
        "x11vnc",
        "nuget",
        "cargo",
        "beeline",
        "valkey-cli",
        "wpa_passphrase",
        "key content",
        "plink",
        "pscp",
        "ssh-keygen",
        "security",
        "sqlplus",
        "openssl",
        "keyvault",
        "secretsmanager",
        "community",
        "tacacs",
        "radius-server",
        "api key",
        "secret key",
        "access token",
        "--api-key",
        "--access-token",
        "--secret",
        "--token",
        "define(",
        "kty",
        ".auth(",
        "rocommunity",
        "rootpw",
        "bindpw",
        "rocommunity",
        "-auth",
        "-password",
        "login",
        "identify",
        "auth",
        "pass",
        // Round-11 CLI/config credential shapes.
        "unrar",
        "mosquitto_passwd",
        "isakmp",
        "key-string",
        "securestring",
        "sort code",
        "tailscale",
        "unseal",
        "consul",
        "chap",
        "net use",
        "bw ",
        "pulumi",
        "netlify",
        "ansible-vault",
        "register_new_matrix_user",
        "ejabberdctl",
        "surreal",
        "arangosh",
        "meilisearch",
        "nats",
        "kinit",
        "oper ",
        "transcrypt",
        "master-key",
        "--pass",
        // chap-secrets line (`bob * <secret> *`).
        " * ",
        // Round-12 CLI/config credential shapes.
        "certutil",
        "signtool",
        "ncftp",
        "nmcli",
        "masterauth",
        "ospf",
        "standby",
        // Round-13 CLI credential shapes.
        "schtasks",
        "dsadd",
        "dsmod",
        "mkpasswd",
        "pdftk",
        "twine",
        // Round-14 CLI credential shapes + labels.
        "qpdf",
        "podman",
        "buildah",
        "skopeo",
        "zipcloak",
        "poetry",
        "kubectl",
        "vault",
        "rclone",
        "bearer",
        "session",
        "signature",
        // Round-16 CLI shapes / labels.
        "hydra",
        "medusa",
        "crackmapexec",
        "netexec",
        "nxc",
        "evil-winrm",
        "xfreerdp",
        "rdesktop",
        "impacket",
        "psexec.py",
        "secretsdump.py",
        "mongo",
        "vercel",
        "npm",
        "yarn",
        "gem",
        "license",
        // Round-17 CLI shapes / labels.
        "glab",
        "travis",
        "aria2c",
        "wmic",
        "combination",
        "maiden",
        "date of birth",
        "dob",
        "national insurance",
        "ni number",
        "product key",
        "activation",
        "serial",
        // Round-20 labels / shapes.
        "authenticator",
        "ansible_vault",
        "g-",
        // Round-15 labels / CLI shapes.
        "cvv",
        "cvc",
        "ein",
        "routing",
        "passport",
        "account number",
        "encryption key",
        "signing key",
        "pre-shared",
        "git",
        "sin",
        // Round-19 CLI shapes / labels.
        "fly",
        "heroku",
        "infisical",
        "railway",
        "aadhaar",
        "pan:",
        "nhs",
        "tax id",
        // Round-21 prose labels / shapes (proof21 union).
        "master key",
        "wi-fi",
        "access key",
        "network key",
        "wpa",
        "decryption",
        "gift card",
        "sign-in",
        "unlock",
        "pairing",
        "keypad",
        "passwort",
        "contrasena",
        "senha",
        "wachtwoord",
        "mot de passe",
        "credentials",
        // Round-22 prose labels / shapes (proof22 union).
        "private key",
        "ssh key",
        "pgp",
        "confirmation code",
        "two-factor",
        "two factor",
        "emergency code",
        "lock code",
        "padlock",
        "safe code",
        "vault code",
        "suitcase",
        "luggage",
        "bike lock",
        "client_secret",
        "access_token",
        "auth_token",
        "login details",
        "sign-in details",
        "p4ss",
        "p@ss",
        "passw0rd",
        "s3cret",
        "t0ken",
        "heslo",
        "parola",
        "salasana",
        "haslo",
        "lozinka",
        "kata sandi",
        "credit card",
        "driver license",
        "license number",
        "licence number",
        "member number",
        "customer number",
        "policy number",
        "card number",
        "begin private",
        "begin rsa",
        "begin openssh",
        "begin ec",
        "seed words",
        // Round-23 prose labels / shapes.
        "preshared",
        "registration key",
        "cd key",
        "bitlocker",
        "filevault",
        "shared secret",
        "application secret",
        "jwt",
        "session secret",
        "cookie secret",
        "session cookie",
        "auth cookie",
        "private seed",
        "secret seed",
        "wallet seed",
        "recovery words",
        "creds",
        "keystore",
        "bank account",
        "insurance number",
        "medical record",
        "student id",
        "employee id",
        "badge number",
        "keycard",
        "client id",
        "lock combination",
        "verification:",
        "password hint",
        "x-api-key",
        "x-auth-token",
        "guest wifi",
        "p.a.s.s",
        "pass_word",
        "pass.word",
        "pass/word",
        "password-is",
        "network:",
        "key:",
        // Round-24 labels / shapes.
        "key is",
        "key are",
        "hint",
        "pw is",
        "pw:",
        "ssn",
        "iban",
        "vin is",
        "vin:",
        "imei",
        "imsi",
        "social security",
        "membership number",
        "visa number",
        "permit number",
        "registration number",
        "pet name",
        "safe word",
        "duress",
        "panic word",
        "challenge answer",
        "bank details",
        "payment details",
        "card details",
        "account details",
        "private phrase",
        "phrase is",
        "seed is",
        "emergency phrase",
        "emergency seed",
        "birth city",
        "city of birth",
        "codeword",
        "code word",
        "key value",
        "u:",
        // Round-25 labels / shapes.
        "medicare",
        "medicaid",
        "claim number",
        "case number",
        "inmate",
        "prisoner",
        "patient id",
        "beneficiary",
        "voter",
        "taxpayer",
        "employer id",
        "itin",
        "student number",
        "employee number",
        "staff number",
        "loyalty",
        "frequent flyer",
        "booking reference",
        "confirmation number",
        "ticket number",
        "security number",
        "memorable",
        "bic is",
        "card expiry",
        "pass-phrase",
        "passw",
        "birth date",
        "place of birth",
        "birthplace",
        "iccid",
        "esn is",
        "meid",
        "device id",
        "device serial",
        "cipher",
        "backup words",
        "seed phrase words",
        "member id",
        "log in",
        "sign in",
        "get in",
    ];
    let gated = match ctx {
        Some(ctx) => ctx.contains_any(GATE),
        None => contains_any_ci(text, GATE),
    };
    if !gated {
        return false;
    }
    let tokens: Vec<&str> = text
        .split_whitespace()
        .map(|t| {
            // Parenthesised/bracketed prose (proof23:
            // `(password is ...)`): strip the framing,
            // but keep a numbered-list marker (`1)`)
            // intact -- it is itself a mnemonic shape.
            let t = t.trim_matches(['"', '\'', '`', ',', ';']);
            let t = t.trim_start_matches(['(', '[', '{']);
            if t.bytes().any(|b| b.is_ascii_alphabetic()) {
                t.trim_end_matches([')', ']', '}'])
            } else {
                t
            }
        })
        .filter(|t| !t.is_empty())
        .collect();
    let lower: Vec<std::borrow::Cow<'_, str>> = tokens
        .iter()
        .map(|t| {
            if t.bytes().any(|b| b.is_ascii_uppercase()) {
                std::borrow::Cow::Owned(t.to_ascii_lowercase())
            } else {
                std::borrow::Cow::Borrowed(*t)
            }
        })
        .collect();
    let word = |i: usize| -> &str { lower.get(i).map(|t| t.trim_end_matches(':')).unwrap_or("") };
    let real_value =
        |v: &str| -> bool { !v.is_empty() && !v.starts_with('$') && !is_placeholder_value(v) };
    // A crypt hash (`$6$salt$hash`, `$y$…`, `$2b$…`) is a
    // credential even though it starts with `$`; a bare
    // `$VAR` reference is not.
    let real_or_hash = |v: &str| -> bool {
        real_value(v)
            || (v.len() >= 12
                && v.starts_with('$')
                && v[1..].contains('$')
                && v.bytes().filter(|b| *b == b'$').count() >= 2)
    };
    // SQL credential shapes: `IDENTIFIED BY '…'`,
    // `IDENTIFIED WITH plugin BY '…'`, `PASSWORD('…')`,
    // `WITH PASSWORD '…'`. The value must be quoted (so
    // `identified by the committee` stays visible) or
    // credential-shaped.
    {
        let lower_text = text.to_ascii_lowercase();
        for marker in ["identified", "password(", "with password"] {
            for (pos, _) in lower_text.match_indices(marker) {
                let window_end = (pos + 160).min(text.len());
                let mut end = window_end;
                while end > pos && !text.is_char_boundary(end) {
                    end -= 1;
                }
                let window = &text[pos..end];
                let lower_window = &lower_text[pos..end];
                let value_at = if marker == "identified" {
                    lower_window.find(" by ").map(|at| at + 4)
                } else if marker == "password(" {
                    Some("password(".len())
                } else {
                    Some("with password".len())
                };
                let Some(value_at) = value_at else { continue };
                let rest = window[value_at..].trim_start_matches([' ', '\t', '=']);
                if let Some(quote) = rest.chars().next().filter(|c| matches!(c, '\'' | '"')) {
                    let inner = &rest[quote.len_utf8()..];
                    if let Some(close) = inner.find(quote) {
                        let value = &inner[..close];
                        if value.len() >= 4 && real_or_hash(value) {
                            return true;
                        }
                    }
                } else {
                    let value: String = rest
                        .chars()
                        .take_while(|c| !c.is_whitespace() && !matches!(c, ';' | ',' | ')' | '\''))
                        .collect();
                    let credential_shaped = value.len() >= 6
                        && (value.bytes().any(|b| b.is_ascii_digit())
                            || value.bytes().any(|b| !b.is_ascii_alphanumeric())
                            || (value.bytes().any(|b| b.is_ascii_lowercase())
                                && value.bytes().any(|b| b.is_ascii_uppercase())));
                    if credential_shaped && real_or_hash(&value) {
                        return true;
                    }
                }
            }
        }
    }
    // Wi-Fi QR payload: `WIFI:T:WPA;S:net;P:secret;;`.
    // The `P:` field is the passphrase; an open network
    // (`T:nopass`, no `P:`) and an empty `P:` stay visible.
    if let Some(wifi_at) = text.to_ascii_lowercase().find("wifi:") {
        for field in text[wifi_at..].split(';') {
            let field = field.trim();
            if field.len() > 2
                && field.as_bytes()[0].eq_ignore_ascii_case(&b'P')
                && field.as_bytes()[1] == b':'
                && real_value(field[2..].trim())
            {
                return true;
            }
        }
    }
    // Bare PEM private-key header (proof22): the dashed
    // armour is handled in the core detector; a copied
    // header line without dashes (`BEGIN RSA PRIVATE
    // KEY`) still names key material. Uppercase only, so
    // lowercase prose about private-key rotation and
    // public-key headers stay visible.
    if [
        "BEGIN PRIVATE KEY",
        "BEGIN RSA PRIVATE KEY",
        "BEGIN EC PRIVATE KEY",
        "BEGIN DSA PRIVATE KEY",
        "BEGIN OPENSSH PRIVATE KEY",
        "BEGIN ENCRYPTED PRIVATE KEY",
        "BEGIN PGP PRIVATE KEY",
    ]
    .iter()
    .any(|header| text.contains(header))
    {
        return true;
    }
    for i in 0..tokens.len() {
        let tok = &*lower[i];
        // netrc: `machine host login user password secret`
        // (space-separated, no assignment punctuation).
        if tok == "machine" || tok == "default" {
            // `default password policy ...` is prose; a
            // netrc `default` entry names a login/account
            // before its password.
            let mut saw_login = tok == "machine";
            for j in i + 1..(i + 10).min(tokens.len()) {
                if matches!(word(j), "login" | "account") {
                    saw_login = true;
                }
                if saw_login
                    && word(j) == "password"
                    && tokens.get(j + 1).is_some_and(|v| real_value(v))
                {
                    return true;
                }
                if word(j) == "machine" {
                    break;
                }
            }
        }
        // Prose: `the password is hunter2secret`, and the
        // plain-alpha form `wifi password is huntertwo`
        // (proof20): a plain alphabetic value counts too,
        // unless it is a prose adjective/status word, so
        // `the password is required/incorrect/weak/on the
        // router` stays visible.
        if matches!(word(i), "password" | "passphrase") && word(i + 1) == "is" {
            if let Some(value) = tokens.get(i + 2) {
                let value = value.trim_end_matches(['.', ',', ';']);
                if prose_password_value(value) && real_value(value) {
                    return true;
                }
            }
        }
        // Contraction / question / verb / value-first
        // prose (proof22): `password's huntertwo`,
        // `password? huntertwo`, `change password to
        // huntertwo`, `huntertwo is the password`. The
        // value must be a prose password word and the
        // shape must not continue as ordinary prose
        // (`password's strength is weak`, `change
        // password to continue`, `security is the
        // password to success` stay visible).
        {
            let value_ok = |at: usize| -> bool {
                tokens.get(at).is_some_and(|raw| {
                    let value = raw.trim_end_matches(['.', ',', ';']);
                    prose_password_value(value)
                        && real_value(value)
                        && !matches!(
                            value.to_ascii_lowercase().as_str(),
                            "continue"
                                | "proceed"
                                | "settings"
                                | "account"
                                | "login"
                                | "stronger"
                                | "another"
                                | "emailed"
                                | "shown"
                                | "sent"
                                | "held"
                                | "unchanged"
                                | "example"
                                | "rotation"
                                | "policy"
                        )
                })
            };
            if matches!(
                word(i),
                "password's" | "passphrase's" | "password\u{2019}s" | "password?" | "passphrase?"
            ) && value_ok(i + 1)
                && !matches!(word(i + 2), "is" | "are" | "was")
            {
                return true;
            }
            if matches!(word(i), "change" | "reset" | "set")
                && matches!(word(i + 1), "password" | "passphrase")
                && word(i + 2) == "to"
                && value_ok(i + 3)
            {
                return true;
            }
            if matches!(word(i), "password" | "passphrase")
                && matches!(word(i + 1), "changed" | "reset")
                && word(i + 2) == "to"
                && value_ok(i + 3)
            {
                return true;
            }
            // Round-23 verb forms: `use/enter X as (the)
            // password`, `X is password` (no article),
            // `password equals / will be / remains /
            // stays / became X`.
            if matches!(word(i), "use" | "enter")
                && value_ok(i + 1)
                && word(i + 2) == "as"
                && ((matches!(word(i + 3), "password" | "passphrase") && i + 4 == tokens.len())
                    || (matches!(word(i + 3), "the" | "my")
                        && matches!(word(i + 4), "password" | "passphrase")
                        && i + 5 == tokens.len()))
            {
                return true;
            }
            if word(i + 1) == "is"
                && matches!(word(i + 2), "password" | "passphrase")
                && i + 3 == tokens.len()
                && value_ok(i)
            {
                return true;
            }
            if matches!(word(i), "password" | "passphrase")
                && ((word(i + 1) == "equals" && value_ok(i + 2))
                    || (word(i + 1) == "will" && word(i + 2) == "be" && value_ok(i + 3))
                    || (matches!(word(i + 1), "remains" | "stays" | "became") && value_ok(i + 2)))
            {
                return true;
            }
            // Round-25 verb forms: `use X for the
            // password`, `password you need is X`, `enter
            // X as your password`, `type X when asked for
            // the password`, `when prompted for a password
            // enter X`, `log/sign in with X`, `unlock (it)
            // with X`, `code to get in is X`, `to get in
            // use X`. Same value guard, so `log in with
            // your account`, `sign in with google` and
            // `unlock with your fingerprint` stay visible.
            if word(i) == "use"
                && value_ok(i + 1)
                && word(i + 2) == "for"
                && matches!(word(i + 3), "the" | "your" | "my")
                && matches!(word(i + 4), "password" | "passphrase")
                && i + 5 == tokens.len()
            {
                return true;
            }
            if matches!(word(i), "password" | "passphrase")
                && word(i + 1) == "you"
                && word(i + 2) == "need"
                && word(i + 3) == "is"
                && value_ok(i + 4)
            {
                return true;
            }
            if matches!(word(i), "use" | "enter" | "type")
                && value_ok(i + 1)
                && word(i + 2) == "as"
                && word(i + 3) == "your"
                && matches!(word(i + 4), "password" | "passphrase")
                && i + 5 == tokens.len()
            {
                return true;
            }
            if matches!(word(i), "type" | "enter" | "use")
                && value_ok(i + 1)
                && word(i + 2) == "when"
                && word(i + 3) == "asked"
                && word(i + 4) == "for"
                && matches!(word(i + 5), "the" | "a" | "your")
                && matches!(word(i + 6), "password" | "passphrase")
            {
                return true;
            }
            if word(i) == "when"
                && word(i + 1) == "prompted"
                && word(i + 2) == "for"
                && matches!(word(i + 3), "a" | "the" | "your")
                && matches!(word(i + 4), "password" | "passphrase")
                && matches!(word(i + 5), "enter" | "type" | "use")
                && value_ok(i + 6)
            {
                return true;
            }
            if (matches!(word(i), "log" | "sign")
                && word(i + 1) == "in"
                && word(i + 2) == "with"
                && value_ok(i + 3)
                && i + 4 == tokens.len())
                || (word(i) == "unlock"
                    && ((word(i + 1) == "with" && value_ok(i + 2) && i + 3 == tokens.len())
                        || (word(i + 1) == "it"
                            && word(i + 2) == "with"
                            && value_ok(i + 3)
                            && i + 4 == tokens.len())))
            {
                return true;
            }
            if word(i) == "code"
                && word(i + 1) == "to"
                && word(i + 2) == "get"
                && word(i + 3) == "in"
                && word(i + 4) == "is"
                && value_ok(i + 5)
            {
                return true;
            }
            if word(i) == "to"
                && word(i + 1) == "get"
                && word(i + 2) == "in"
                && matches!(word(i + 3), "use" | "enter" | "type")
                && value_ok(i + 4)
            {
                return true;
            }
            // Round-24 verb forms: `password was/has been
            // changed|set to X`, `password set/updated to
            // X`, `changed/set/update (the|your) password
            // to X`. Same value guard, so `... to
            // continue` / `... to a stronger one` stay
            // visible.
            if matches!(word(i), "password" | "passphrase")
                && ((word(i + 1) == "was"
                    && matches!(word(i + 2), "changed" | "set" | "reset" | "updated")
                    && word(i + 3) == "to"
                    && value_ok(i + 4))
                    || (word(i + 1) == "has"
                        && word(i + 2) == "been"
                        && matches!(word(i + 3), "changed" | "set" | "reset" | "updated")
                        && word(i + 4) == "to"
                        && value_ok(i + 5))
                    || (matches!(word(i + 1), "set" | "updated")
                        && word(i + 2) == "to"
                        && value_ok(i + 3)))
            {
                return true;
            }
            if matches!(word(i), "changed" | "set" | "update" | "change" | "reset")
                && matches!(word(i + 1), "the" | "your" | "my")
                && matches!(word(i + 2), "password" | "passphrase")
                && word(i + 3) == "to"
                && value_ok(i + 4)
            {
                return true;
            }
            // Pin/code/combination verb forms with a digit
            // value: `pin changed to 4829`, `changed the
            // pin to 4829`, `combination changed to
            // 12-34-56`. A spelled count (`pin changed to
            // four digits`) is not a digit group.
            {
                let digit_group = |at: usize| -> bool {
                    tokens.get(at).is_some_and(|raw| {
                        let v = raw.trim_end_matches(['.', ',', ';']);
                        let digits = v.bytes().filter(|b| b.is_ascii_digit()).count();
                        (3..=8).contains(&digits)
                            && v.bytes().all(|b| b.is_ascii_digit() || b == b'-')
                            && !v.starts_with('-')
                            && !v.ends_with('-')
                    })
                };
                if matches!(word(i), "pin" | "code" | "combination" | "passcode")
                    && matches!(word(i + 1), "changed" | "set" | "reset" | "updated")
                    && word(i + 2) == "to"
                    && digit_group(i + 3)
                {
                    return true;
                }
                if matches!(word(i), "changed" | "set" | "update" | "change" | "reset")
                    && matches!(word(i + 1), "the" | "your" | "my")
                    && matches!(word(i + 2), "pin" | "code" | "combination" | "passcode")
                    && word(i + 3) == "to"
                    && digit_group(i + 4)
                {
                    return true;
                }
            }
            // `answer to (the) security/secret question is
            // X`: the qualifier sits between the label and
            // the copula.
            if word(i) == "answer"
                && word(i + 1) == "to"
                && ((matches!(word(i + 2), "security" | "secret")
                    && word(i + 3) == "question"
                    && word(i + 4) == "is"
                    && value_ok(i + 5))
                    || (word(i + 2) == "the"
                        && matches!(word(i + 3), "security" | "secret")
                        && word(i + 4) == "question"
                        && word(i + 5) == "is"
                        && value_ok(i + 6)))
            {
                return true;
            }
            // Short user/pass pair (`u: X p: Y`, glued or
            // spaced, `id: X pw: Y`): neither half alone is
            // a label, the pair is. Short compass-style
            // values (`u: north p: south`) stay visible via
            // the prose value guard.
            if i == 0 {
                let marker_value = |tok: &str, names: &[&str]| -> Option<Option<String>> {
                    for name in names {
                        if let Some(rest) = tok.strip_prefix(name) {
                            if let Some(v) = rest.strip_prefix(':') {
                                return Some(if v.is_empty() {
                                    None
                                } else {
                                    Some(v.trim_end_matches(['.', ',', ';']).to_string())
                                });
                            }
                        }
                    }
                    None
                };
                let mut saw_user = false;
                for j in 0..tokens.len() {
                    if marker_value(&lower[j], &["u", "id", "user", "username"]).is_some() {
                        saw_user = true;
                    }
                    if saw_user {
                        if let Some(glued) = marker_value(&lower[j], &["p", "pw", "pass"]) {
                            let value = match glued {
                                Some(v) => Some(v),
                                None => tokens
                                    .get(j + 1)
                                    .map(|v| v.trim_end_matches(['.', ',', ';']).to_string()),
                            };
                            if value.is_some_and(|v| prose_password_value(&v) && real_value(&v)) {
                                return true;
                            }
                        }
                    }
                }
            }
            // Header / wifi / network-key labels (proof23):
            // `X-Api-Key huntertwo`, `wifi: huntertwo`,
            // `guest wifi: huntertwo`, `network: home
            // key: huntertwo`. Status values stay visible.
            if matches!(word(i), "x-api-key" | "x-auth-token" | "x-api-token") && value_ok(i + 1) {
                return true;
            }
            if (word(i) == "wifi" && lower[i].ends_with(':')
                || (word(i) == "guest"
                    && word(i + 1) == "wifi"
                    && lower.get(i + 1).is_some_and(|t| t.ends_with(':'))))
                && tokens
                    .get(if word(i) == "guest" { i + 2 } else { i + 1 })
                    .is_some_and(|raw| {
                        let v = raw.trim_end_matches(['.', ',', ';']);
                        prose_password_value(v)
                            && real_value(v)
                            && !matches!(
                                v.to_ascii_lowercase().as_str(),
                                "connected" | "disconnected" | "available" | "unavailable"
                            )
                    })
            {
                return true;
            }
            if matches!(word(i), "network" | "wifi" | "ssid") {
                for j in i + 1..(i + 5).min(tokens.len()) {
                    if word(j) == "key" && lower[j].ends_with(':') && value_ok(j + 1) {
                        return true;
                    }
                }
            }
            // Bare whole-text label+value (proof23):
            // `api key huntertwo`, `huntertwo password`.
            // Whole-text only, and rotation/policy/example
            // values stay visible via `value_ok`.
            if tokens.len() == 3
                && i == 0
                && matches!(
                    (word(0), word(1)),
                    ("api", "key")
                        | ("private", "key")
                        | ("secret", "key")
                        | ("access", "key")
                        | ("seed", "phrase")
                )
                && value_ok(2)
            {
                return true;
            }
            if tokens.len() == 2
                && i == 0
                && matches!(word(1), "password" | "passphrase")
                && value_ok(0)
            {
                return true;
            }
            // Value first, password last: nothing after
            // `password` but punctuation.
            if word(i + 1) == "is"
                && matches!(word(i + 2), "the" | "my")
                && ((matches!(word(i + 3), "password" | "passphrase") && i + 4 == tokens.len())
                    || (matches!(word(i + 3), "wifi" | "wi-fi" | "network")
                        && word(i + 4).trim_end_matches('.') == "password"
                        && i + 5 == tokens.len()))
                && value_ok(i)
            {
                return true;
            }
            // Pipe/semicolon-glued label (`password|…`,
            // `password;…`): one token, no whitespace.
            for sep in ['|', ';', '/'] {
                if let Some((label, value)) = tok.split_once(sep) {
                    if matches!(
                        label,
                        "password"
                            | "passphrase"
                            | "passwd"
                            | "pwd"
                            | "api_key"
                            | "client_secret"
                            | "access_token"
                            | "secret"
                            | "token"
                    ) && prose_password_value(value.trim_end_matches(['.', ',', ';']))
                        && real_value(value)
                        && !matches!(
                            value.to_ascii_lowercase().as_str(),
                            "password" | "passphrase" | "secret" | "token" | "required"
                        )
                    {
                        return true;
                    }
                }
            }
        }
        // Secret-named prose with a copula (proof21):
        // `api key is huntertwo`, `client secret is …`,
        // `door code is purplemonkey`, `combination is
        // 12-34-56`, `sort code is …`, `passport number
        // is …`. The label handlers below mostly require
        // the value immediately after the label, so the
        // `is` form of the same credential slipped past.
        // A separator (`is`/`are`/`-`/`=`/`:`) is required
        // so label-only prose (`api key rotation`,
        // `door code policy`) stays visible, and the
        // value must be credential-shaped, a plain-alpha
        // password word that is not a status word, a
        // short digit code, or the identifier shape the
        // label names.
        {
            // 0 = prose/digit-code value, 1 = combination
            // digit groups, 2 = sort code, 3 = account
            // digits, 4 = routing digits, 5 = passport /
            // licence identifier, 6 = NI number,
            // 7 = dashed tax identifier, 8 = card digits.
            let labelled: Option<(usize, u8)> = match (word(i), word(i + 1), word(i + 2)) {
                ("access", "key", "id")
                | ("service", "account", "key")
                | ("security", "question", "answer")
                | ("two", "factor", "secret")
                | ("refresh", "token", "value")
                | ("date", "of", "birth")
                | ("city", "of", "birth")
                | ("seed", "phrase", "words")
                | ("place", "of", "birth")
                | ("gift", "card", "code")
                | ("sign", "in", "code")
                | ("two", "factor", "code")
                | ("bike", "lock", "combination") => Some((3, 0)),
                ("credit", "card", "number") => Some((3, 8)),
                ("gift", "card", "number") => Some((3, 3)),
                ("health", "insurance", "number") => Some((3, 3)),
                ("medical", "record", "number") => Some((3, 3)),
                ("bank", "account", "number") => Some((3, 3)),
                ("national", "insurance", "number") => Some((3, 6)),
                ("social", "security", "number") => Some((3, 7)),
                ("driving", "licence", "number") | ("driving", "license", "number") => Some((3, 5)),
                ("court", "case", "number")
                | ("frequent", "flyer", "number")
                | ("insurance", "member", "id") => Some((3, 3)),
                ("mot", "de", "passe") => Some((3, 0)),
                _ if matches!(
                    (word(i), word(i + 1)),
                    ("api", "key")
                        | ("secret", "key")
                        | ("access", "key")
                        | ("wifi", "key")
                        | ("wi-fi", "key")
                        | ("network", "key")
                        | ("wpa", "key")
                        | ("wep", "key")
                        | ("master", "key")
                        | ("encryption", "key")
                        | ("decryption", "key")
                        | ("signing", "key")
                        | ("recovery", "key")
                        | ("backup", "key")
                        | ("license", "key")
                        | ("product", "key")
                        | ("serial", "key")
                        | ("private", "key")
                        | ("shared", "key")
                        | ("auth", "token")
                        | ("session", "token")
                        | ("refresh", "token")
                        | ("access", "token")
                        | ("bearer", "token")
                        | ("client", "secret")
                        | ("consumer", "secret")
                        | ("signing", "secret")
                        | ("webhook", "secret")
                        | ("app", "secret")
                        | ("access", "code")
                        | ("entry", "code")
                        | ("alarm", "code")
                        | ("door", "code")
                        | ("gate", "code")
                        | ("garage", "code")
                        | ("locker", "code")
                        | ("keypad", "code")
                        | ("pairing", "code")
                        | ("unlock", "code")
                        | ("activation", "code")
                        | ("sign-in", "code")
                        | ("login", "code")
                        | ("security", "code")
                        | ("verification", "code")
                        | ("one-time", "code")
                        | ("auth", "code")
                        | ("2fa", "code")
                        | ("mfa", "code")
                        | ("otp", "code")
                        | ("totp", "code")
                        | ("authenticator", "code")
                        | ("pin", "code")
                        | ("puk", "code")
                        | ("cvc", "code")
                        | ("cvv", "code")
                        | ("your", "code")
                        | ("pass", "word")
                        // Round-22 labels.
                        | ("seed", "phrase")
                        | ("mnemonic", "phrase")
                        | ("recovery", "phrase")
                        | ("secret", "phrase")
                        | ("pass", "phrase")
                        | ("seed", "words")
                        | ("ssh", "key")
                        | ("pgp", "key")
                        | ("gpg", "key")
                        | ("backup", "code")
                        | ("confirmation", "code")
                        | ("two-factor", "code")
                        | ("recovery", "code")
                        | ("emergency", "code")
                        | ("lock", "code")
                        | ("padlock", "code")
                        | ("safe", "code")
                        | ("vault", "code")
                        | ("luggage", "code")
                        | ("suitcase", "combination")
                        | ("login", "details")
                        | ("sign-in", "details")
                        | ("kata", "sandi")
                        // Round-23 labels.
                        | ("preshared", "key")
                        | ("pre-shared", "key")
                        | ("activation", "key")
                        | ("registration", "key")
                        | ("cd", "key")
                        | ("bitlocker", "key")
                        | ("filevault", "key")
                        | ("shared", "secret")
                        | ("application", "secret")
                        | ("jwt", "secret")
                        | ("session", "secret")
                        | ("cookie", "secret")
                        | ("session", "cookie")
                        | ("auth", "cookie")
                        | ("private", "seed")
                        | ("secret", "seed")
                        | ("wallet", "seed")
                        | ("recovery", "words")
                        | ("password", "hint")
                        | ("lock", "combination")
                        // Round-24 labels.
                        | ("api", "secret")
                        | ("consumer", "key")
                        | ("emergency", "key")
                        | ("unlock", "key")
                        | ("vpn", "key")
                        | ("wireguard", "key")
                        | ("client", "key")
                        | ("server", "key")
                        | ("deploy", "key")
                        | ("age", "key")
                        | ("identity", "key")
                        | ("session", "key")
                        | ("app", "key")
                        | ("application", "key")
                        | ("service", "key")
                        | ("account", "key")
                        | ("admin", "key")
                        | ("root", "key")
                        | ("host", "key")
                        | ("device", "key")
                        | ("machine", "key")
                        | ("tacacs", "key")
                        | ("group", "key")
                        | ("hotspot", "key")
                        | ("seed", "key")
                        | ("vault", "key")
                        | ("cluster", "secret")
                        | ("database", "secret")
                        | ("db", "secret")
                        | ("oauth", "secret")
                        | ("saml", "secret")
                        | ("radius", "secret")
                        | ("network", "secret")
                        | ("wifi", "secret")
                        | ("vault", "secret")
                        | ("ldap", "secret")
                        | ("pre-shared", "secret")
                        | ("preshared", "secret")
                        | ("2fa", "secret")
                        | ("mfa", "secret")
                        | ("totp", "secret")
                        | ("otp", "secret")
                        | ("authenticator", "secret")
                        | ("api", "token")
                        | ("oauth", "token")
                        | ("jwt", "token")
                        | ("private", "token")
                        | ("id", "token")
                        | ("snmp", "community")
                        | ("community", "string")
                        | ("master", "seed")
                        | ("root", "seed")
                        | ("hd", "seed")
                        | ("recovery", "seed")
                        | ("backup", "seed")
                        | ("emergency", "seed")
                        | ("private", "phrase")
                        | ("backup", "phrase")
                        | ("emergency", "phrase")
                        | ("password", "value")
                        | ("secret", "value")
                        | ("token", "value")
                        | ("key", "value")
                        | ("cookie", "value")
                        | ("bearer", "value")
                        | ("auth", "header")
                        | ("pin", "number")
                        | ("bank", "details")
                        | ("payment", "details")
                        | ("card", "details")
                        | ("account", "details")
                        | ("secret", "answer")
                        | ("challenge", "answer")
                        | ("secret", "question")
                        | ("pet", "name")
                        | ("birth", "city")
                        | ("safe", "word")
                        | ("code", "word")
                        | ("duress", "word")
                        | ("panic", "word")
                        // Round-25 labels.
                        | ("backup", "words")
                        | ("memorable", "word")
                        | ("memorable", "information")
                        | ("access", "pass")
                        | ("guest", "pass")
                        | ("day", "pass")
                        | ("sim", "puk")
                        | ("session", "id")
                        | ("birth", "date")
                ) =>
                {
                    Some((2, 0))
                }
                // Qualified combinations keep the
                // combination value shape (kind 1).
                _ if matches!(
                    (word(i), word(i + 1)),
                    ("safe", "combination")
                        | ("vault", "combination")
                        | ("locker", "combination")
                        | ("padlock", "combination")
                        | ("dial", "combination")
                        | ("gate", "combination")
                        | ("door", "combination")
                        | ("storage", "combination")
                ) =>
                {
                    Some((2, 1))
                }
                ("sort", "code", _) => Some((2, 2)),
                ("account", "number", _) => Some((2, 3)),
                ("routing", "number", _) => Some((2, 4)),
                ("passport", "number", _) => Some((2, 5)),
                ("driver", "license", _) | ("license", "number", _) | ("licence", "number", _) => {
                    Some((2, 5))
                }
                ("member", "number", _) | ("customer", "number", _) | ("policy", "number", _) => {
                    Some((2, 3))
                }
                ("card", "number", _) => Some((2, 8)),
                ("bank", "account", _)
                | ("insurance", "number", _)
                | ("student", "id", _)
                | ("employee", "id", _)
                | ("badge", "number", _)
                | ("keycard", "number", _)
                // Round-24 identifier labels.
                | ("visa", "number", _)
                | ("permit", "number", _)
                | ("registration", "number", _)
                | ("serial", "number", _)
                | ("membership", "number", _)
                // Round-25 identifier labels.
                | ("nhs", "number", _)
                | ("medicare", "number", _)
                | ("medicaid", "number", _)
                | ("claim", "number", _)
                | ("case", "number", _)
                | ("inmate", "number", _)
                | ("prisoner", "number", _)
                | ("beneficiary", "number", _)
                | ("student", "number", _)
                | ("employee", "number", _)
                | ("staff", "number", _)
                | ("loyalty", "number", _)
                | ("confirmation", "number", _)
                | ("ticket", "number", _)
                | ("security", "number", _)
                | ("patient", "id", _)
                | ("voter", "id", _)
                | ("taxpayer", "id", _)
                | ("employer", "id", _)
                | ("booking", "reference", _)
                | ("device", "id", _)
                | ("device", "serial", _) => Some((2, 3)),
                ("imei", "number", _) | ("card", "expiry", _) => Some((2, 5)),
                ("social", "security", _) => Some((2, 7)),
                ("client", "id", _) => Some((2, 0)),
                ("tax", "id", _) => Some((2, 7)),
                _ if matches!(
                    word(i),
                    "passcode"
                        | "credentials"
                        | "otp"
                        | "totp"
                        | "pin"
                        | "passwort"
                        | "contrasena"
                        | "senha"
                        | "wachtwoord"
                        | "pass-word"
                        // Round-22 single labels, incl.
                        // snake_case and leetspeak spellings.
                        | "password"
                        | "password\u{2026}"
                        | "passphrase"
                        | "pwd"
                        | "passwd"
                        | "code"
                        | "heslo"
                        | "parola"
                        | "salasana"
                        | "haslo"
                        | "lozinka"
                        | "p4ssw0rd"
                        | "p@ssword"
                        | "passw0rd"
                        | "s3cret"
                        | "t0ken"
                        | "api_key"
                        | "client_secret"
                        | "access_token"
                        | "auth_token"
                        | "session_id"
                        // Round-23 single labels, incl.
                        // dotted/slashed password spellings
                        // and the nonbreaking-hyphen copula
                        // glued to the label.
                        | "mnemonic"
                        | "creds"
                        | "keystore"
                        | "p.a.s.s.w.o.r.d"
                        | "pass_word"
                        | "pass.word"
                        | "pass/word"
                        | "password-is"
                        | "passphrase-is"
                        // Round-24 single labels: bare
                        // secret/token/key copula prose and
                        // short forms.
                        | "secret"
                        | "token"
                        | "key"
                        | "credential"
                        | "hint"
                        | "pw"
                        | "codeword"
                        | "dob"
                        | "psk"
                        // Round-25 single labels.
                        | "cvv"
                        | "cvc"
                        | "cookie"
                        | "bearer"
                        | "authorization"
                        | "pass-phrase"
                        | "passw"
                        | "puk"
                        | "birthplace"
                        | "cipher"
                ) =>
                {
                    Some((1, 0))
                }
                _ if word(i) == "verification" => Some((1, 9)),
                _ if word(i) == "combination" => Some((1, 1)),
                _ if matches!(word(i), "ein" | "ssn" | "itin") => Some((1, 7)),
                // Round-24 bare identifier labels: the
                // value shape (alphanumeric identifier or
                // plain-alpha word) decides, status words
                // stay visible.
                _ if matches!(
                    word(i),
                    "passport"
                        | "license"
                        | "licence"
                        | "vin"
                        | "imei"
                        | "imsi"
                        | "iban"
                        | "bic"
                        | "iccid"
                        | "esn"
                        | "meid"
                ) =>
                {
                    Some((1, 5))
                }
                _ => None,
            };
            // `public key is ...` names public material
            // (proof22 benign guard): the bare `key` label
            // (proof24) must not fire after `public`.
            let labelled = if word(i) == "key" && i > 0 && word(i - 1) == "public" {
                None
            } else {
                labelled
            };
            if let Some((len, kind)) = labelled {
                // `security code on the back is 123`: the
                // qualifier sits between label and copula.
                let mut at = i + len;
                if word(i) == "security"
                    && word(i + 1) == "code"
                    && word(at) == "on"
                    && word(at + 1) == "the"
                    && word(at + 2) == "back"
                {
                    at += 3;
                }
                // Glued separator on the label itself
                // (`password: …`, `password… …`).
                let colon = lower.get(at - 1).is_some_and(|t| {
                    t.ends_with(':') || t.ends_with('\u{2026}') || t.ends_with('\u{2014}')
                });
                // `pwd = /home/bob/project` is an
                // environment assignment, not a password
                // (proof9): the `pwd` label counts only
                // with a copula, never `=`/`:`.
                let value_at = if word(i) == "pwd" && (colon || matches!(word(at), "=" | ":")) {
                    None
                } else if word(i) == "key" && len == 1 && word(at) == "=" {
                    // Bare `key = ...` is a generic config
                    // key (terraform backend `key =
                    // "app.tfstate"`, dict entries), not a
                    // secret label; the copula/colon prose
                    // forms (`key is ...`, `key: ...`)
                    // still count (proof24).
                    None
                } else if matches!(word(i), "cookie" | "authorization" | "bearer")
                    && (colon || !matches!(word(at), "is" | "are" | "was"))
                {
                    // Bare cookie/authorization/bearer count
                    // only as copula prose (proof25): the
                    // header/colon forms are settled visible
                    // shapes (`Cookie: theme=dark`,
                    // `cookie: chocolate chip`,
                    // `Authorization: Bearer <token>`,
                    // proof2/8/9/11 guards) unless a real
                    // credential value follows, which other
                    // handlers catch.
                    None
                } else if colon {
                    Some(at)
                } else if (word(i) == "salasana" && word(at) == "on")
                    || (word(i) == "haslo" && word(at) == "to")
                {
                    // Finnish/Polish copulas that are also
                    // English function words: only after
                    // their own label, so `password to
                    // continue` stays prose.
                    Some(at + 1)
                } else if matches!(
                    word(at),
                    "is"
                        | "are"
                        | "was"
                        | "-"
                        | "="
                        | ":"
                        | "ist"
                        | "est"
                        | "es"
                        | "e"
                        // Round-22: more copulas and dash /
                        // ellipsis separators.
                        | "je"
                        | "este"
                        | "adalah"
                        | "\u{2014}"
                        | "\u{2013}"
                        | "\u{2026}"
                ) {
                    Some(at + 1)
                } else {
                    None
                };
                if let Some(value_at) = value_at {
                    if let Some(raw) = tokens.get(value_at) {
                        let value = raw.trim_end_matches(['.', ',', ';']);
                        let digits = value.bytes().filter(|b| b.is_ascii_digit()).count();
                        let prose_ok = prose_password_value(value)
                            && !value.ends_with(':')
                            && !matches!(
                                value.to_ascii_lowercase().as_str(),
                                "emailed"
                                    | "displayed"
                                    | "provided"
                                    | "listed"
                                    | "noted"
                                    | "attached"
                                    | "enclosed"
                                    | "following"
                                    | "shown"
                                    | "sent"
                                    | "held"
                                    // Mixed-case cookie
                                    // attribute, not a value
                                    // (proof11 guard).
                                    | "httponly"
                            )
                            && real_value(value);
                        // Split-digit code (`482 913`,
                        // `482-913`, `4 8 2 9 1 3`): digit
                        // groups totalling 4-8 digits.
                        let split_digits = {
                            let mut total = 0usize;
                            let mut groups = 0usize;
                            for next in &tokens[value_at..(value_at + 8).min(tokens.len())] {
                                let next = next.trim_end_matches(['.', ',', ';']);
                                if !next.is_empty()
                                    && next.bytes().all(|b| b.is_ascii_digit() || b == b'-')
                                    && next.bytes().any(|b| b.is_ascii_digit())
                                    && !next.starts_with('-')
                                    && !next.ends_with('-')
                                {
                                    total += next.bytes().filter(|b| b.is_ascii_digit()).count();
                                    groups += next.split('-').count();
                                    if total > 8 {
                                        break;
                                    }
                                } else {
                                    break;
                                }
                            }
                            groups >= 2 && (4..=8).contains(&total)
                        };
                        // Multiword passphrase value
                        // (proof22): `password is hunter
                        // two`, `seed phrase is purple
                        // monkey`. Every remaining word must
                        // be a plain word of 3+ letters and
                        // none may be a function/status word,
                        // so `password is on the router` and
                        // `seed phrase is written down
                        // offline` stay visible. Bounded by
                        // the token count already in hand.
                        let multiword = {
                            let rest = &tokens[value_at..];
                            (2..=6).contains(&rest.len())
                                // A leading digit word is a
                                // spelled count (`code is four
                                // letters long`), not a
                                // passphrase word.
                                && !matches!(
                                    rest[0].to_ascii_lowercase().as_str(),
                                    "zero"
                                        | "one"
                                        | "two"
                                        | "three"
                                        | "four"
                                        | "five"
                                        | "six"
                                        | "seven"
                                        | "eight"
                                        | "nine"
                                        | "ten"
                                )
                                && rest.iter().map(|w| w.len()).sum::<usize>() >= 9
                                && rest.iter().all(|w| {
                                    let w = w.trim_end_matches(['.', ',', ';']);
                                    w.len() >= 3
                                        && w.bytes().all(|b| b.is_ascii_alphabetic())
                                        && !matches!(
                                            w.to_ascii_lowercase().as_str(),
                                            "the"
                                                | "and"
                                                | "for"
                                                | "with"
                                                | "from"
                                                | "very"
                                                | "not"
                                                | "required"
                                                | "incorrect"
                                                | "expired"
                                                | "enabled"
                                                | "disabled"
                                                | "missing"
                                                | "optional"
                                                | "strong"
                                                | "weak"
                                                | "valid"
                                                | "invalid"
                                                | "wrong"
                                                | "correct"
                                                | "changed"
                                                | "visible"
                                                | "hidden"
                                                | "known"
                                                | "unknown"
                                                | "present"
                                                | "absent"
                                                | "temporary"
                                                | "permanent"
                                                | "personal"
                                                | "private"
                                                | "public"
                                                | "shared"
                                                | "unique"
                                                | "common"
                                                | "simple"
                                                | "complex"
                                                | "secure"
                                                | "insecure"
                                                | "default"
                                                | "custom"
                                                | "random"
                                                | "generated"
                                                | "manual"
                                                | "automatic"
                                                | "forgotten"
                                                | "remembered"
                                                | "stored"
                                                | "written"
                                                | "printed"
                                                | "available"
                                                | "unavailable"
                                                | "emailed"
                                                | "displayed"
                                                | "provided"
                                                | "listed"
                                                | "noted"
                                                | "attached"
                                                | "enclosed"
                                                | "following"
                                                | "shown"
                                                | "sent"
                                                | "held"
                                                | "down"
                                                | "offline"
                                                | "online"
                                                | "here"
                                                | "there"
                                                | "now"
                                                | "today"
                                        )
                                })
                        };
                        // Spelled-digit code (proof22):
                        // `pin is four eight two nine`.
                        let spelled_digits = {
                            let mut count = 0usize;
                            for next in &tokens[value_at..(value_at + 8).min(tokens.len())] {
                                let next =
                                    next.trim_end_matches(['.', ',', ';']).to_ascii_lowercase();
                                if matches!(
                                    next.as_str(),
                                    "zero"
                                        | "one"
                                        | "two"
                                        | "three"
                                        | "four"
                                        | "five"
                                        | "six"
                                        | "seven"
                                        | "eight"
                                        | "nine"
                                        | "oh"
                                ) {
                                    count += 1;
                                } else {
                                    break;
                                }
                            }
                            (3..=8).contains(&count)
                        };
                        let shaped = match kind {
                            0 => {
                                prose_ok
                                    || ((3..=8).contains(&value.len())
                                        && value.bytes().all(|b| b.is_ascii_digit()))
                                    || split_digits
                                    || multiword
                                    || spelled_digits
                            }
                            8 => {
                                ((13..=19).contains(&value.len())
                                    && value.bytes().all(|b| b.is_ascii_digit()))
                                    // Plain-alpha card value
                                    // (proof24); status words
                                    // stay visible via
                                    // `prose_password_value`.
                                    || prose_password_value(value)
                            }
                            1 => {
                                // Combination: at least two
                                // digit groups, dashed or
                                // spaced; a lone year-shaped
                                // number is prose.
                                let mut total = 0usize;
                                let mut groups = 0usize;
                                for next in &tokens[value_at..(value_at + 6).min(tokens.len())] {
                                    let next = next.trim_end_matches(['.', ',', ';']);
                                    if !next.is_empty()
                                        && next.bytes().all(|b| b.is_ascii_digit() || b == b'-')
                                        && next.bytes().any(|b| b.is_ascii_digit())
                                        && !next.starts_with('-')
                                        && !next.ends_with('-')
                                    {
                                        total +=
                                            next.bytes().filter(|b| b.is_ascii_digit()).count();
                                        groups += next.split('-').count();
                                    } else {
                                        break;
                                    }
                                }
                                // A single group counts too
                                // (proof23: `combination is
                                // 1234`), except a year-shaped
                                // 19xx/20xx number.
                                // A word combination
                                // (`safe combination is
                                // purplemonkey`, proof25)
                                // counts like other prose
                                // values; status words stay
                                // visible via `prose_ok`.
                                prose_ok
                                    || (groups >= 2 && total >= 4)
                                    || (groups == 1
                                        && (3..=8).contains(&total)
                                        && !(total == 4
                                            && value
                                                .parse::<u32>()
                                                .is_ok_and(|n| (1900..=2099).contains(&n))))
                            }
                            2 => {
                                (value.len() == 8
                                    && value.as_bytes()[2] == b'-'
                                    && value.as_bytes()[5] == b'-'
                                    && digits == 6)
                                    || (value.len() == 6 && digits == 6)
                            }
                            // Identifier kinds also accept a
                            // plain-alpha value (proof24:
                            // `employee id is huntertwo`,
                            // `iban`-style words after the
                            // label); status words stay
                            // visible via
                            // `prose_password_value`, matching
                            // the passport shape (kind 5).
                            3 => {
                                ((6..=17).contains(&value.len()) && digits == value.len())
                                    || prose_password_value(value)
                            }
                            4 => (value.len() == 9 && digits == 9) || prose_password_value(value),
                            5 => {
                                ((5..=17).contains(&value.len())
                                    && value.bytes().all(|b| b.is_ascii_alphanumeric())
                                    && value.bytes().any(|b| b.is_ascii_digit())
                                    && value.bytes().any(|b| b.is_ascii_alphabetic()))
                                    // Plain-alpha identifier
                                    // (proof23: `passport
                                    // number is huntertwo`);
                                    // status words stay visible
                                    // via `prose_password_value`.
                                    || prose_password_value(value)
                            }
                            6 => {
                                let b = value.as_bytes();
                                (value.len() == 9
                                    && b[..2].iter().all(|c| c.is_ascii_alphabetic())
                                    && b[2..8].iter().all(|c| c.is_ascii_digit())
                                    && b[8].is_ascii_alphabetic())
                                    || prose_password_value(value)
                            }
                            9 => {
                                // `verification: 482913` only:
                                // a digit code, never prose
                                // (`verification: passed`).
                                (4..=8).contains(&value.len())
                                    && value.bytes().all(|b| b.is_ascii_digit())
                            }
                            _ => {
                                (value.len() == 10
                                    && value.as_bytes()[2] == b'-'
                                    && digits == 9)
                                    // Plain-digit tax id
                                    // (proof23), plain-alpha
                                    // value (proof24).
                                    || ((8..=9).contains(&value.len())
                                        && digits == value.len())
                                    || prose_password_value(value)
                            }
                        };
                        if shaped && real_value(value) {
                            return true;
                        }
                    }
                }
            }
        }
        // `wifi password - huntertwo`: dash-separated
        // prose password, same value rules as the copula
        // form so `password - required` stays visible.
        if matches!(word(i), "password" | "passphrase") && word(i + 1) == "-" {
            if let Some(value) = tokens.get(i + 2) {
                let value = value.trim_end_matches(['.', ',', ';']);
                if prose_password_value(value) && real_value(value) {
                    return true;
                }
            }
        }
        // Ansible Vault header: the ciphertext body is
        // hex, but the header alone names encrypted
        // secret material.
        if tok.starts_with("$ansible_vault;") {
            return true;
        }
        // Google verification code `G-482913`: bare, or
        // named as a code; a gate/room label with the
        // same shape and no code context stays visible.
        if tok.len() == 8
            && tok.starts_with("g-")
            && tok[2..].bytes().all(|b| b.is_ascii_digit())
            && (tokens.len() == 1
                || lower.iter().any(|w| {
                    matches!(
                        w.trim_end_matches(':'),
                        "code" | "verification" | "google" | "otp" | "authenticator"
                    )
                }))
        {
            return true;
        }
        // Prose code shapes: `PIN is 1234`, `otp is
        // 123456`, `pwd is hunter2x`. The value must be
        // digits (codes) or credential-shaped (pwd), so
        // `the pin is on the map` and `otp is sent by
        // text` stay visible.
        if matches!(word(i), "pin" | "otp" | "totp" | "passcode") && word(i + 1) == "is" {
            if let Some(value) = tokens.get(i + 2) {
                let value = value.trim_end_matches(['.', ',', ';']);
                if (4..=8).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit()) {
                    return true;
                }
            }
        }
        // `otp code is 482913`, `authenticator code:
        // 482913` (proof20): code label, optional `is`,
        // then a short digit code. Prose (`otp code is
        // sent by text`) has no digit value.
        if matches!(
            word(i),
            "otp" | "totp" | "authenticator" | "verification" | "one-time" | "2fa" | "mfa"
        ) && word(i + 1) == "code"
        {
            let value_at = if word(i + 2) == "is" { i + 3 } else { i + 2 };
            if let Some(value) = tokens.get(value_at) {
                let value = value.trim_end_matches(['.', ',', ';']);
                if (4..=8).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit()) {
                    return true;
                }
            }
        }
        // Value-first code prose: `482913 is your
        // verification code` (proof20). An order number
        // with the same shape stays visible.
        if (4..=8).contains(&tok.len())
            && tok.bytes().all(|b| b.is_ascii_digit())
            && word(i + 1) == "is"
            && word(i + 2) == "your"
            && ((matches!(
                word(i + 3),
                "verification" | "one-time" | "otp" | "authenticator" | "login" | "security"
            ) && word(i + 4) == "code")
                || word(i + 3) == "code")
        {
            return true;
        }
        if word(i) == "pwd" && word(i + 1) == "is" {
            if let Some(value) = tokens.get(i + 2) {
                let value = value.trim_end_matches(['.', ',', ';']);
                let credential_shaped = value.len() >= 6
                    && !value.starts_with(['/', '.', '$', '<'])
                    && (value.bytes().any(|b| b.is_ascii_digit())
                        || value.bytes().any(|b| !b.is_ascii_alphanumeric())
                        || (value.bytes().any(|b| b.is_ascii_lowercase())
                            && value.bytes().any(|b| b.is_ascii_uppercase())));
                if credential_shaped && real_value(value) {
                    return true;
                }
            }
        }
        // `password for the wifi is hunter2x`: a short
        // qualifier between the label and `is`. The value
        // rules match the plain `password is …` shape, so
        // `password for the wifi is in the vault` (value
        // `in`) stays visible.
        if matches!(word(i), "password" | "passphrase" | "passcode") && word(i + 1) == "for" {
            for j in i + 2..(i + 6).min(tokens.len()) {
                if word(j) == "is" {
                    if let Some(value) = tokens.get(j + 1) {
                        let value = value.trim_end_matches(['.', ',', ';']);
                        // Plain-alpha values count too
                        // (proof21), with the same status
                        // guard as `password is …`.
                        if prose_password_value(value) && real_value(value) {
                            return true;
                        }
                    }
                    break;
                }
            }
        }
        // Camel-glued prose label: `myPasswordIs hunter2x`.
        if matches!(
            tok,
            "mypasswordis" | "passwordis" | "mypassphraseis" | "passphraseis"
        ) {
            if let Some(value) = tokens.get(i + 1) {
                let value = value.trim_end_matches(['.', ',', ';']);
                if value.len() >= 6 && real_value(value) {
                    return true;
                }
            }
        }
        // Value-first prose: `hunter2x is my password`.
        if word(i + 1) == "is"
            && word(i + 2) == "my"
            && matches!(word(i + 3), "password" | "passphrase" | "pin" | "passcode")
        {
            let value = tokens[i].trim_end_matches(['.', ',', ';']);
            let credential_shaped = value.len() >= 6
                && (value.bytes().any(|b| b.is_ascii_digit())
                    || value.bytes().any(|b| !b.is_ascii_alphanumeric())
                    || (value.bytes().any(|b| b.is_ascii_lowercase())
                        && value.bytes().any(|b| b.is_ascii_uppercase())));
            if credential_shaped && real_value(value) {
                return true;
            }
        }
        // Letter-spaced label: `p a s s w o r d = hunter2x`,
        // and (proof21) the colon glued to the last letter
        // (`p a s s w o r d: huntertwo`) or a copula
        // (`p a s s w o r d is huntertwo`).
        if tok.len() == 1 && tok.bytes().all(|b| b.is_ascii_lowercase()) {
            let mut spelled = String::new();
            let mut j = i;
            let mut colon_glued = false;
            while j < tokens.len() && spelled.len() < 12 {
                let t = lower[j].trim_end_matches(':');
                if t.len() == 1 && t.bytes().all(|b| b.is_ascii_lowercase()) {
                    colon_glued = lower[j].ends_with(':');
                    spelled.push_str(t);
                    j += 1;
                    if colon_glued {
                        break;
                    }
                } else {
                    break;
                }
            }
            if matches!(
                spelled.as_str(),
                "password" | "passwd" | "passphrase" | "secret" | "token" | "apikey"
            ) && ((colon_glued && tokens.get(j).is_some_and(|v| real_value(v)))
                || (matches!(tokens.get(j).copied(), Some("=" | ":" | "is"))
                    && tokens.get(j + 1).is_some_and(|v| {
                        real_value(v.trim_end_matches(['.', ',', ';']))
                            && !matches!(
                                v.trim_end_matches(['.', ',', ';'])
                                    .to_ascii_lowercase()
                                    .as_str(),
                                "required" | "expired" | "enabled" | "disabled"
                            )
                    })))
            {
                return true;
            }
        }
        // Recovery / backup codes: `recovery codes:
        // abcd-efgh-1234 …`, `backup code: abc123…`. The
        // following token must be code-shaped (digit-bearing
        // or dash-grouped), so `recovery codes are in the
        // vault` stays visible.
        if matches!(word(i), "recovery" | "backup") && matches!(word(i + 1), "code" | "codes") {
            for next in &tokens[i + 2..(i + 6).min(tokens.len())] {
                let value = next.trim_end_matches(['.', ',', ';']);
                // Digit-bearing codes, and (proof20)
                // all-alpha dash-grouped codes
                // (`ABCD-EFGH-IJKL`, `aaaa-bbbb`): at
                // least two groups of 3+ alphanumerics.
                let dash_groups = value.split('-').collect::<Vec<_>>();
                let alpha_grouped = dash_groups.len() >= 2
                    && dash_groups
                        .iter()
                        .all(|g| g.len() >= 3 && g.bytes().all(|b| b.is_ascii_alphanumeric()));
                let code_shaped = value.len() >= 6
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && ((value.bytes().any(|b| b.is_ascii_digit())
                        && (value.contains('-')
                            || value.bytes().any(|b| b.is_ascii_alphabetic())))
                        || alpha_grouped);
                if code_shaped && real_value(value) {
                    return true;
                }
            }
        }
        // Numbered mnemonic: `1) abandon 2) ability …`
        // through at least 12 sequential numbered plain
        // words. A short numbered list stays visible.
        if matches!(tok, "1)" | "1.") {
            let mut count = 0usize;
            let mut j = i;
            while j + 1 < tokens.len() {
                let number = format!("{})", count + 1);
                let dotted = format!("{}.", count + 1);
                if lower[j] != number && lower[j] != dotted {
                    break;
                }
                let w = lower[j + 1].trim_end_matches(['.', ',', ';']);
                if !(3..=8).contains(&w.len()) || !w.bytes().all(|b| b.is_ascii_lowercase()) {
                    break;
                }
                count += 1;
                j += 2;
            }
            if count >= 12 {
                return true;
            }
        }
        // Space-separated strong label with no operator at
        // all (`password hunter2secret`, `api_key abc123…`,
        // DRF-style `Token abc123…`, `aws configure set
        // aws_secret_access_key wJalr…`): any identifier
        // whose parts name a strong secret (or `pwd`), with
        // a credential-shaped value, so `secret santa`,
        // `token count` and `password required` stay
        // visible.
        if matches!(
            word(i),
            "password"
                | "passphrase"
                | "passwd"
                | "api_key"
                | "apikey"
                | "api-key"
                | "secret"
                | "token"
                | "access_token"
                | "secret_key"
                | "client_secret"
                | "credential"
                | "credentials"
                | "authorization"
                | "cookie"
                | "psk"
                | "sessionid"
                | "sessid"
                | "pwd"
                | "rootpw"
                | "bindpw"
                | "rocommunity"
                | "rwcommunity"
        ) || ((word(i).contains('_') || word(i).contains('-'))
            // The label token must be a bare identifier:
            // `Environment=API_TOKEN=${…}`,
            // `<password_hint>first`, and
            // `--password-stdin` merely contain a secret
            // name inside another shape.
            && word(i)
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && word(i)
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            && secret_key_strength(word(i)) == Some(SecretKeyStrength::Strong))
        {
            if let Some(value) = tokens.get(i + 1) {
                let value = value.trim_end_matches(['.', ',', ';']);
                // `Cookie: theme=dark; lang=en` is a
                // preference header, not a credential.
                if word(i) == "cookie" && preference_cookie_pairs(&tokens[i + 1..].join(" "), None)
                {
                    // Not sensitive via this shape; other
                    // shapes still get their say below.
                } else {
                    let credential_shaped = value.len() >= 8
                    && (value.bytes().any(|b| b.is_ascii_digit())
                        || value.bytes().any(|b| !b.is_ascii_alphanumeric())
                        || (value.bytes().any(|b| b.is_ascii_lowercase())
                            && value.bytes().any(|b| b.is_ascii_uppercase()))
                        || value.len() >= 16
                        // Plain-alpha password as the lone
                        // trailing value (`password
                        // huntertwo`): proof13 fixed this
                        // for table rows; the label form is
                        // the same credential. Prose values
                        // are shorter or placeholder words
                        // (`secret santa`, `password
                        // required`).
                        || (i + 2 == tokens.len()
                            && value.bytes().all(|b| b.is_ascii_alphabetic())))
                    // A URL value is a destination, not the
                    // credential (`proxy_pass
                    // https://backend;`); credential-
                    // bearing URLs are caught by the core
                    // userinfo/token rules.
                    && !value.contains("://");
                    // A home/relative path value is a file
                    // location, not key material
                    // (`private_key: /home/bob/.ssh/id_ed25519`).
                    let path_shaped = value.starts_with("/home/")
                        || value.starts_with("/Users/")
                        || value.starts_with("~/")
                        || value.starts_with("./")
                        || value.starts_with("../");
                    if credential_shaped
                        && !path_shaped
                        && !value.starts_with(['$', '-', '<'])
                        && real_value(value)
                    {
                        return true;
                    }
                }
            }
        }
        // `git remote add/set-url <name> https://<token>@host/…`:
        // a userinfo component in a git remote URL is the
        // credential (token-as-username); a bare remote URL
        // with no userinfo stays visible.
        if word(i) == "git" && word(i + 1) == "remote" {
            for candidate in &tokens[i + 2..(i + 10).min(tokens.len())] {
                if let Some((_, rest)) = candidate.split_once("://") {
                    let authority = rest.split('/').next().unwrap_or(rest);
                    if let Some((userinfo, _)) = authority.rsplit_once('@') {
                        if userinfo.len() >= 4 && real_value(userinfo) {
                            return true;
                        }
                    }
                }
            }
        }
        // Label phrases whose value is the credential even
        // when plain-alpha / short numeric: `cvv 123`,
        // `seed phrase <value>`, `encryption key <value>`,
        // `signing key <value>`, `pre-shared key <value>`.
        // Prose continuations (`cvv field`, `seed phrase
        // policy`, `encryption key rotation`) stay visible.
        {
            let phrase_len = match (word(i), word(i + 1)) {
                ("seed", "phrase")
                | ("encryption", "key")
                | ("signing", "key")
                | ("pre-shared", "key")
                | ("preshared", "key") => Some(2),
                _ => None,
            };
            if let Some(len) = phrase_len {
                if let Some(value) = tokens.get(i + len) {
                    let value = value.trim_end_matches(['.', ',', ';', ':']);
                    let prose = matches!(
                        value.to_ascii_lowercase().as_str(),
                        "policy"
                            | "rotation"
                            | "fingerprint"
                            | "management"
                            | "is"
                            | "are"
                            | "the"
                            | "a"
                            | "an"
                            | "required"
                            | "documented"
                            | "published"
                            | "field"
                            | "format"
                            | "length"
                    );
                    if !prose
                        && value.len() >= 4
                        && !value.starts_with(['$', '-', '<'])
                        && real_value(value)
                        // A lone trailing value, or a
                        // credential-shaped one mid-text.
                        && (i + len + 1 == tokens.len()
                            || value.bytes().any(|b| b.is_ascii_digit())
                            || value.bytes().any(|b| !b.is_ascii_alphanumeric())
                            || value.len() >= 8)
                    {
                        return true;
                    }
                }
            }
            if matches!(word(i), "cvv" | "cvc") {
                for next in &tokens[i + 1..(i + 3).min(tokens.len())] {
                    let digits = next.trim_matches(|c: char| !c.is_ascii_alphanumeric());
                    if (3..=4).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
                    {
                        return true;
                    }
                }
            }
            // `pin 1234` / `pin code 1234` / `otp 123456`:
            // the label plus a short digit run. Prose
            // (`pin code policy`, `otp field`) carries no
            // digits and stays visible.
            {
                let label_len = match (word(i), word(i + 1)) {
                    ("pin", "code") | ("otp", "code") | ("puk", "code") | ("sim", "puk") => Some(2),
                    _ if matches!(word(i), "pin" | "otp" | "puk") => Some(1),
                    _ => None,
                };
                if let Some(len) = label_len {
                    if let Some(next) = tokens.get(i + len) {
                        let digits = next.trim_matches(|c: char| !c.is_ascii_alphanumeric());
                        if (4..=8).contains(&digits.len())
                            && digits.bytes().all(|b| b.is_ascii_digit())
                        {
                            return true;
                        }
                    }
                }
            }
            // Safe combination: label plus a digit-group
            // value (`safe combination 12-34-56`). Prose
            // (`the combination of colours`) has no digits.
            if word(i) == "combination" {
                if let Some(next) = tokens.get(i + 1) {
                    let v = next.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
                    let digits = v.bytes().filter(|b| b.is_ascii_digit()).count();
                    if digits >= 3
                        && v.bytes().all(|b| b.is_ascii_digit() || b == b'-')
                        && !v.starts_with('-')
                        && !v.ends_with('-')
                    {
                        return true;
                    }
                }
            }
            // Driving licence / license number: label plus
            // an alphanumeric value carrying a digit. Label
            // prose (`license number field is required`)
            // has no digit in the next token.
            {
                let label_len = match (word(i), word(i + 1), word(i + 2)) {
                    ("driver's", "license", "number")
                    | ("drivers", "license", "number")
                    | ("driver", "license", "number")
                    | ("driving", "licence", "number")
                    | ("driving", "license", "number") => Some(3),
                    ("license", "number", _) | ("licence", "number", _) => Some(2),
                    _ => None,
                };
                if let Some(len) = label_len {
                    if let Some(value) = tokens.get(i + len) {
                        let v = value.trim_end_matches(['.', ',', ';']);
                        if v.len() >= 5
                            && v.bytes().all(|b| b.is_ascii_alphanumeric())
                            && v.bytes().any(|b| b.is_ascii_digit())
                            && real_value(v)
                        {
                            return true;
                        }
                    }
                }
            }
            // Recovery key with letter groups (`recovery
            // key: ABCD-EFGH-IJKL-MNOP`, FileVault shape);
            // digit groups already count via the grouped
            // key rules. Prose carries no grouped value.
            if word(i) == "recovery" && word(i + 1) == "key" {
                if let Some(value) = tokens.get(i + 2) {
                    let v = value.trim_end_matches(['.', ',', ';']);
                    let groups: Vec<&str> = v.split('-').collect();
                    if groups.len() >= 3
                        && groups.iter().all(|g| {
                            (3..=6).contains(&g.len())
                                && g.bytes().all(|b| b.is_ascii_alphanumeric())
                        })
                        && v.bytes().any(|b| b.is_ascii_alphabetic())
                    {
                        return true;
                    }
                }
            }
            // Security answer / maiden name: label plus a
            // separator (`:`/`is`/`=`) plus the answer.
            // Label-only prose (`security answer policy`,
            // `maiden name field is optional`) has no
            // separator directly after the label.
            {
                let label_len = match (word(i), word(i + 1), word(i + 2)) {
                    ("security", "question", "answer") => Some(3),
                    ("security", "answer", _) | ("maiden", "name", _) => Some(2),
                    ("mother's", "maiden", "name") | ("mothers", "maiden", "name") => Some(3),
                    _ => None,
                };
                if let Some(len) = label_len {
                    let colon = lower.get(i + len - 1).is_some_and(|t| t.ends_with(':'));
                    let value = if colon {
                        tokens.get(i + len)
                    } else if matches!(word(i + len), "is" | "=") {
                        tokens.get(i + len + 1)
                    } else {
                        None
                    };
                    if let Some(value) = value {
                        let value = value.trim_end_matches(['.', ',', ';']);
                        let prose = matches!(
                            value.to_ascii_lowercase().as_str(),
                            "policy"
                                | "field"
                                | "optional"
                                | "required"
                                | "wrong"
                                | "documented"
                                | "the"
                                | "a"
                                | "an"
                        );
                        if !prose && value.len() >= 3 && real_value(value) {
                            return true;
                        }
                    }
                }
            }
            // Date of birth / national insurance number:
            // label plus a date- or NI-shaped value.
            {
                let dob_len = match (word(i), word(i + 1), word(i + 2)) {
                    ("date", "of", "birth") => Some(3),
                    _ if word(i) == "dob" => Some(1),
                    _ => None,
                };
                if let Some(len) = dob_len {
                    for next in &tokens[i + len..(i + len + 2).min(tokens.len())] {
                        let v = next.trim_end_matches(['.', ',', ';']);
                        let digits = v.bytes().filter(|b| b.is_ascii_digit()).count();
                        if (8..=10).contains(&v.len())
                            && digits >= 6
                            && v.bytes()
                                .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b'/'))
                        {
                            return true;
                        }
                    }
                }
                let ni_len = match (word(i), word(i + 1), word(i + 2)) {
                    ("national", "insurance", "number") => Some(3),
                    ("ni", "number", _) => Some(2),
                    _ => None,
                };
                if let Some(len) = ni_len {
                    if let Some(value) = tokens.get(i + len) {
                        let v = value.trim_end_matches(['.', ',', ';']);
                        let b = v.as_bytes();
                        if v.len() == 9
                            && b[..2].iter().all(|c| c.is_ascii_alphabetic())
                            && b[2..8].iter().all(|c| c.is_ascii_digit())
                            && b[8].is_ascii_alphabetic()
                        {
                            return true;
                        }
                    }
                }
            }
            // Backup/recovery codes: label plus digit
            // groups (`backup codes 12345678 87654321`).
            // Prose (`backup codes are stored safely`)
            // carries no digit groups.
            if matches!(
                (word(i), word(i + 1)),
                ("backup", "codes") | ("recovery", "codes")
            ) {
                let groups = tokens[i + 2..(i + 6).min(tokens.len())]
                    .iter()
                    .take_while(|next| {
                        let digits = next.trim_matches(|c: char| !c.is_ascii_alphanumeric());
                        (4..=8).contains(&digits.len())
                            && digits.bytes().all(|b| b.is_ascii_digit())
                    })
                    .count();
                if groups >= 2 {
                    return true;
                }
            }
            // Product/license/activation/serial key: label
            // plus a grouped uppercase key
            // (`license key ABCDE-FGHIJ-…` or space-grouped).
            // Label-only prose (`license key policy`) has
            // no grouped key after it.
            if matches!(
                (word(i), word(i + 1)),
                ("license", "key") | ("product", "key") | ("activation", "key") | ("serial", "key")
            ) {
                if let Some(next) = tokens.get(i + 2) {
                    if is_grouped_product_key(next) {
                        return true;
                    }
                    // Space-grouped form: 4-5 groups of five
                    // uppercase alphanumerics.
                    let groups = tokens[i + 2..(i + 7).min(tokens.len())]
                        .iter()
                        .take_while(|g| {
                            g.len() == 5
                                && g.bytes()
                                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                        })
                        .count();
                    if groups >= 4 {
                        return true;
                    }
                }
            }
        }
        // Labelled financial/government identifiers: the
        // label plus an identifier-shaped value (`ein
        // 12-3456789`, `routing number 021000021`, `account
        // number 123456789012`, `sin 046-454-286`,
        // `passport number XUK1234567`). Label-only prose
        // (`routing guide`, `passport office`) stays visible.
        {
            let label_len = match (word(i), word(i + 1)) {
                ("routing", "number")
                | ("account", "number")
                | ("passport", "number")
                | ("nhs", "number")
                | ("tax", "id") => Some(2),
                _ if matches!(word(i), "ein" | "sin" | "aadhaar" | "pan") => Some(1),
                _ => None,
            };
            if let Some(len) = label_len {
                if let Some(value) = tokens.get(i + len) {
                    let value = value.trim_end_matches(['.', ',', ';']);
                    let digits = value.bytes().filter(|b| b.is_ascii_digit()).count();
                    let shaped = match word(i) {
                        "ein" => value.len() == 10 && value.as_bytes()[2] == b'-' && digits == 9,
                        "sin" => {
                            value.len() == 11
                                && value.as_bytes()[3] == b'-'
                                && value.as_bytes()[7] == b'-'
                                && digits == 9
                        }
                        "routing" => value.len() == 9 && digits == 9,
                        "account" => (6..=17).contains(&value.len()) && digits == value.len(),
                        "passport" => {
                            (6..=12).contains(&value.len())
                                && value.bytes().all(|b| b.is_ascii_alphanumeric())
                                && value.bytes().any(|b| b.is_ascii_digit())
                                && value.bytes().any(|b| b.is_ascii_alphabetic())
                        }
                        // Indian PAN: ABCDE1234F shape.
                        "pan" => {
                            value.len() == 10
                                && value.as_bytes()[..5].iter().all(|b| b.is_ascii_uppercase())
                                && value.as_bytes()[5..9].iter().all(|b| b.is_ascii_digit())
                                && value.as_bytes()[9].is_ascii_uppercase()
                        }
                        // Tax ID in EIN shape.
                        "tax" => value.len() == 10 && value.as_bytes()[2] == b'-' && digits == 9,
                        // Aadhaar (12 digits) and NHS number
                        // (10 digits), grouped or compact:
                        // sum the following digit groups.
                        "aadhaar" | "nhs" => {
                            let want = if word(i) == "aadhaar" { 12 } else { 10 };
                            let mut total = 0usize;
                            for next in &tokens[i + len..(i + len + 4).min(tokens.len())] {
                                let next = next.trim_end_matches(['.', ',', ';']);
                                if !next.is_empty() && next.bytes().all(|b| b.is_ascii_digit()) {
                                    total += next.len();
                                } else {
                                    break;
                                }
                            }
                            total == want
                        }
                        _ => false,
                    };
                    if shaped && real_value(value) {
                        return true;
                    }
                }
            }
        }
        // Seed / mnemonic / recovery phrase: label plus a
        // BIP39-shaped run of at least 12 plain words.
        let label_len = match (word(i), word(i + 1)) {
            ("seed", "phrase") | ("recovery", "phrase") | ("mnemonic", "phrase") => Some(2),
            ("mnemonic", _) if lower[i].ends_with(':') || word(i + 1) == "=" => Some(1),
            _ => None,
        };
        if let Some(label_len) = label_len {
            let words = lower[i + label_len..]
                .iter()
                .take_while(|t| {
                    let t = t.trim_end_matches([':', '=']);
                    t.len() >= 3 && t.bytes().all(|b| b.is_ascii_lowercase())
                })
                .count();
            if words >= 12 {
                return true;
            }
        }
        // One-time / verification / security code in prose,
        // with the digits within the next few tokens.
        let code_label = matches!(
            (word(i), word(i + 1)),
            ("one-time", "code")
                | ("verification", "code")
                | ("security", "code")
                | ("authentication", "code")
                | ("auth", "code")
                | ("door", "code")
                | ("gate", "code")
                | ("alarm", "code")
                | ("access", "code")
                | ("login", "code")
                | ("locker", "code")
                | ("garage", "code")
                | ("keypad", "code")
                | ("entry", "code")
                | ("intercom", "code")
                | ("mailbox", "code")
                | ("building", "code")
                | ("pairing", "code")
                | ("2fa", "code")
                | ("mfa", "code")
        ) || word(i) == "passcode"
            || (word(i) == "one" && word(i + 1) == "time" && word(i + 2) == "code");
        if code_label {
            for next in &tokens[i + 1..(i + 5).min(tokens.len())] {
                let digits = next.trim_matches(|c: char| !c.is_ascii_alphanumeric());
                if (4..=8).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()) {
                    return true;
                }
            }
        }
        // Protocol transcripts: IMAP `a001 LOGIN user
        // pass`, POP3 `USER u` / `PASS p`, IRC NickServ
        // `IDENTIFY p`, Redis `AUTH [user] p` /
        // `CONFIG SET requirepass p`, ZooKeeper
        // `addauth digest user:pass`. The value must be
        // credential-shaped so prose (`login page is
        // down`, `auth is required`, `pass the salt`)
        // stays visible.
        {
            let bare = tok.trim_start_matches(':');
            // A plain dictionary word in a position where
            // only a password can appear, as the final
            // token (`requirepass huntertwo`, `PASS
            // huntertwo`): prose continuations and prose
            // values (`auth is required …`) stay visible.
            let plain_final = |idx: usize| -> bool {
                idx + 1 == tokens.len()
                    && tokens.get(idx).is_some_and(|value| {
                        let value = value.trim_end_matches(['.', ',', ';']);
                        value.len() >= 6
                            && value.bytes().all(|b| b.is_ascii_alphabetic())
                            && !matches!(
                                value.to_ascii_lowercase().as_str(),
                                "required"
                                    | "directive"
                                    | "enabled"
                                    | "disabled"
                                    | "optional"
                                    | "missing"
                                    | "invalid"
                                    | "please"
                                    | "endpoint"
                            )
                            && real_value(value)
                    })
            };
            let credential_shaped = |v: &str| {
                // A `key=value` field or an email address
                // after `login` is a log line, not the
                // password positional.
                !v.contains(['=', '@'])
                    && v.len() >= 6
                    && (v.bytes().any(|b| b.is_ascii_digit())
                        || v.bytes().any(|b| !b.is_ascii_alphanumeric())
                        || (v.bytes().any(|b| b.is_ascii_lowercase())
                            && v.bytes().any(|b| b.is_ascii_uppercase())))
            };
            if bare == "login" {
                if let (Some(_user), Some(value)) = (tokens.get(i + 1), tokens.get(i + 2)) {
                    let value = value.trim_end_matches(['.', ',', ';']);
                    if (credential_shaped(value) && real_value(value)) || plain_final(i + 2) {
                        return true;
                    }
                }
            }
            if bare == "pass"
                && (i == 0
                    || (i >= 2 && word(i - 2) == "user")
                    // Protocol prompt: `ftp> PASS …`.
                    || (i >= 1 && lower[i - 1].ends_with('>')))
            {
                if let Some(value) = tokens.get(i + 1) {
                    let value = value.trim_end_matches(['.', ',', ';']);
                    if (value.len() >= 4 && credential_shaped(value) && real_value(value))
                        || plain_final(i + 1)
                    {
                        return true;
                    }
                }
            }
            if bare == "identify"
                && i > 0
                && lower[i - 1].contains("nickserv")
                && tokens.get(i + 1).is_some_and(|v| real_value(v))
            {
                return true;
            }
            // `requirepass <v>` / `masterauth <v>` (Redis
            // config): the value must be credential-shaped
            // so prose (`requirepass is a directive`)
            // stays visible.
            if matches!(bare, "requirepass" | "masterauth") {
                if let Some(value) = tokens.get(i + 1) {
                    let value = value.trim_end_matches(['.', ',', ';']);
                    if (credential_shaped(value) && real_value(value)) || plain_final(i + 1) {
                        return true;
                    }
                }
            }
            if bare == "auth" {
                // `AUTH user pass` and Redis `AUTH pass`.
                let two = tokens
                    .get(i + 2)
                    .map(|v| v.trim_end_matches(['.', ',', ';']));
                let one = tokens
                    .get(i + 1)
                    .map(|v| v.trim_end_matches(['.', ',', ';']));
                if two.is_some_and(|v| credential_shaped(v) && real_value(v))
                    || one.is_some_and(|v| credential_shaped(v) && real_value(v))
                    || (word(i + 1) != "is" && (plain_final(i + 2) || plain_final(i + 1)))
                {
                    return true;
                }
            }
            if bare == "addauth" && word(i + 1) == "digest" {
                if let Some(candidate) = tokens.get(i + 2) {
                    if let Some((user, pass)) = candidate.split_once(':') {
                        if !user.is_empty() && pass.len() >= 4 && real_or_hash(pass) {
                            return true;
                        }
                    }
                }
            }
            // Generic single-dash credential flags (influx
            // `-password`, jenkins-cli `-auth user:token`).
            if matches!(bare, "-password" | "-passphrase")
                && tokens
                    .get(i + 1)
                    .is_some_and(|v| !v.starts_with('-') && real_value(v))
            {
                return true;
            }
            if matches!(bare, "-auth" | "--auth") {
                if let Some(candidate) = tokens.get(i + 1) {
                    if let Some((user, pass)) = candidate.split_once(':') {
                        if !user.is_empty() && pass.len() >= 4 && real_or_hash(pass) {
                            return true;
                        }
                    }
                }
            }
        }
        // Spaced two-word secret label with no operator
        // (`api key hunter2xyzabc`): the value must be
        // credential-shaped, so `api key rotation is on
        // friday` stays visible.
        if matches!(
            (word(i), word(i + 1)),
            ("api", "key")
                | ("secret", "key")
                | ("access", "token")
                | ("private", "key")
                | ("session", "id")
        ) {
            if let Some(value) = tokens.get(i + 2) {
                let value = value.trim_end_matches(['.', ',', ';']);
                // A trailing colon makes it another label
                // (`secret key rotation: enabled`), not a
                // carried value.
                let credential_shaped = !value.ends_with(':')
                    && value.len() >= 8
                    && !value.contains("://")
                    && (value.bytes().any(|b| b.is_ascii_digit())
                        || value.bytes().any(|b| !b.is_ascii_alphanumeric())
                        || (value.bytes().any(|b| b.is_ascii_lowercase())
                            && value.bytes().any(|b| b.is_ascii_uppercase())));
                if credential_shaped && !value.starts_with(['$', '-', '<']) && real_value(value) {
                    return true;
                }
            }
        }
        // SNMP community directives: `rocommunity <v>`,
        // `snmp-server community <v> RO`.
        if matches!(word(i), "rocommunity" | "rwcommunity" | "community") {
            if let Some(value) = tokens.get(i + 1) {
                let credential_shaped = value.len() >= 6
                    && (value.bytes().any(|b| b.is_ascii_digit())
                        || value.bytes().any(|b| !b.is_ascii_alphanumeric())
                        || (value.bytes().any(|b| b.is_ascii_lowercase())
                            && value.bytes().any(|b| b.is_ascii_uppercase())));
                if credential_shaped && real_value(value) {
                    return true;
                }
            }
        }
        // Cisco typed secrets: `secret 5 $1$…`,
        // `password 7 0822455D0A16` — a type digit
        // between the label and the hash.
        if matches!(word(i), "secret" | "password")
            && tokens
                .get(i + 1)
                .is_some_and(|t| t.len() == 1 && t.bytes().all(|b| b.is_ascii_digit()))
        {
            if let Some(value) = tokens.get(i + 2) {
                if value.len() >= 8 && real_or_hash(value) {
                    return true;
                }
            }
        }
        // AAA key directives: `tacacs-server [host <ip>]
        // key <v>`, `radius-server host <ip> auth-port
        // <n> key <v>` — the key field may follow host
        // and port fields.
        if matches!(word(i), "tacacs-server" | "radius-server") {
            for j in i + 1..(i + 8).min(tokens.len()) {
                if word(j) == "key"
                    && tokens
                        .get(j + 1)
                        .is_some_and(|v| v.len() >= 4 && real_value(v))
                {
                    return true;
                }
            }
        }
        // OSPF/HSRP authentication: `ip ospf
        // message-digest-key <id> md5 <v>`, `standby <n>
        // authentication <v>` (a bare priority line
        // stays visible).
        if word(i) == "message-digest-key" {
            for j in i + 1..(i + 5).min(tokens.len()) {
                if word(j) == "md5"
                    && tokens
                        .get(j + 1)
                        .is_some_and(|v| v.len() >= 4 && real_value(v))
                {
                    return true;
                }
            }
        }
        if word(i) == "standby" {
            for j in i + 1..(i + 5).min(tokens.len()) {
                if word(j) == "authentication"
                    && tokens
                        .get(j + 1)
                        .is_some_and(|v| v.len() >= 4 && real_value(v))
                {
                    return true;
                }
            }
        }
        // Round-11 config/protocol shapes.
        // Cisco IPsec: `crypto isakmp key <v> address …`,
        // key-chain `key-string <v>`, `pre-shared-key <v>`.
        if (word(i) == "crypto" && word(i + 1) == "isakmp" && word(i + 2) == "key")
            || matches!(word(i), "key-string" | "pre-shared-key" | "preshared-key")
        {
            let at = if word(i) == "crypto" { i + 3 } else { i + 1 };
            if tokens
                .get(at)
                .is_some_and(|v| v.len() >= 4 && real_value(v))
            {
                return true;
            }
        }
        // Vault unseal/recovery key lines:
        // `Unseal Key 1: <base64>`.
        if matches!(word(i), "unseal" | "recovery") && word(i + 1) == "key" {
            for candidate in &tokens[i + 2..(i + 5).min(tokens.len())] {
                let value = candidate.trim_end_matches(['.', ',', ';']);
                if value.len() >= 12
                    && value.bytes().any(|b| b.is_ascii_digit())
                    && real_value(value)
                {
                    return true;
                }
            }
        }
        // UK bank details together: `sort code 20-00-00
        // account number 12345678`. Either alone is a
        // branch identifier / bare number; the pair is the
        // credential.
        if word(i) == "sort" && word(i + 1) == "code" {
            let sort_shaped = tokens.get(i + 2).is_some_and(|v| {
                let parts: Vec<&str> = v.split('-').collect();
                parts.len() == 3
                    && parts
                        .iter()
                        .all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_digit()))
            });
            let account_nearby = tokens[i + 3..(i + 9).min(tokens.len())].iter().any(|v| {
                v.eq_ignore_ascii_case("account")
                    || (v.len() == 8 && v.bytes().all(|b| b.is_ascii_digit()))
            });
            if sort_shaped && account_nearby {
                return true;
            }
        }
        // chap-secrets line: `<user> * <secret> *`.
        if tokens.get(i + 1).copied() == Some("*")
            && tokens.get(i + 3).copied() == Some("*")
            && !tokens[i].is_empty()
            && tokens[i]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'@'))
        {
            if let Some(value) = tokens.get(i + 2) {
                let credential_shaped = value.len() >= 6
                    && (value.bytes().any(|b| b.is_ascii_digit())
                        || value.bytes().any(|b| !b.is_ascii_alphanumeric())
                        || (value.bytes().any(|b| b.is_ascii_lowercase())
                            && value.bytes().any(|b| b.is_ascii_uppercase())));
                if credential_shaped && real_value(value) {
                    return true;
                }
            }
        }
        // `echo <pw> | kinit <principal>`: the password is
        // piped in; bare `kinit bob@EXAMPLE.COM` prompts.
        if tok == "kinit" {
            if let Some(pipe) = tokens[..i].iter().rposition(|t| *t == "|") {
                if pipe >= 2 && word(pipe - 2) == "echo" {
                    let value = tokens[pipe - 1];
                    if value.len() >= 4 && real_value(value) {
                        return true;
                    }
                }
            }
        }
        // IRC operator login transcript: `OPER <user> <pw>`
        // (uppercase command, as clients send it).
        if tokens[i] == "OPER" {
            if let Some(value) = tokens.get(i + 2) {
                let credential_shaped = value.len() >= 6
                    && (value.bytes().any(|b| b.is_ascii_digit())
                        || value.bytes().any(|b| !b.is_ascii_alphanumeric())
                        || (value.bytes().any(|b| b.is_ascii_lowercase())
                            && value.bytes().any(|b| b.is_ascii_uppercase())));
                if credential_shaped && real_value(value) {
                    return true;
                }
            }
        }
        // Code-call credential pair: `db.auth("bob",
        // "hunter2xyz")` — an auth/login/authenticate
        // call with two string arguments.
        if tok.contains(".auth(")
            || tok.contains(".login(")
            || tok.contains(".authenticate(")
            || matches!(tok, "auth(" | "login(" | "authenticate(")
        {
            // Two quoted strings after the call open, in
            // the raw text (tokens have quotes trimmed).
            let lower_text = text.to_ascii_lowercase();
            for marker in [".auth(", ".login(", ".authenticate(", "auth(", "login("] {
                if let Some(pos) = lower_text.find(marker) {
                    let rest = &text[pos + marker.len()..];
                    let quoted: Vec<&str> = rest.split('"').collect();
                    if quoted.len() >= 5
                        && !quoted[1].is_empty()
                        && quoted[3].len() >= 4
                        && real_value(quoted[3])
                    {
                        return true;
                    }
                }
            }
        }
        // Windows Wi-Fi profile dump: `Key Content : <pw>`
        // (the label netsh prints for the stored key).
        // Prose mentioning key content has no colon value.
        if word(i) == "key" && word(i + 1) == "content" {
            let value = if tokens.get(i + 2).copied() == Some(":") {
                tokens.get(i + 3)
            } else if lower.get(i + 1).is_some_and(|t| t.ends_with(':')) {
                tokens.get(i + 2)
            } else {
                None
            };
            if value.is_some_and(|v| v.len() >= 4 && real_value(v)) {
                return true;
            }
        }
        // Impacket-style target: `impacket-psexec
        // [domain/]user:pass@host`, `secretsdump.py
        // user:pass@host`. The password is inline in the
        // target spec; prose about the tools stays visible.
        if tok.starts_with("impacket")
            || matches!(
                tok,
                "psexec.py"
                    | "secretsdump.py"
                    | "wmiexec.py"
                    | "smbexec.py"
                    | "atexec.py"
                    | "dcomexec.py"
            )
        {
            for candidate in &tokens[i + 1..(i + 6).min(tokens.len())] {
                if let Some((creds, host)) = candidate.rsplit_once('@') {
                    if !host.is_empty() {
                        if let Some((user, pass)) = creds.rsplit_once(':') {
                            let user = user.rsplit('/').next().unwrap_or(user);
                            if !user.is_empty()
                                && user.bytes().all(|b| {
                                    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
                                })
                                && pass.len() >= 4
                                && real_value(pass)
                            {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        // CLI password flags.
        match tok {
            "sshpass" => {
                for j in i + 1..(i + 5).min(tokens.len()) {
                    if tokens[j] == "-p" {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                    } else if let Some(v) = tokens[j].strip_prefix("-p") {
                        if real_value(v) {
                            return true;
                        }
                    }
                }
            }
            "mysql" | "mariadb" | "mysqldump" | "mariadb-dump" => {
                for next in &tokens[i + 1..(i + 16).min(tokens.len())] {
                    if next.starts_with("--password=") {
                        if real_value(&next["--password=".len()..]) {
                            return true;
                        }
                    } else if next.starts_with("-p") && next.len() > 2 {
                        if real_value(&next[2..]) {
                            return true;
                        }
                    }
                }
                // Spaced `-p <pw> <db>`: a value followed by
                // another positional is the password; a
                // trailing `-p <db>` is the prompt form.
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if tokens[j] == "-p"
                        && tokens.get(j + 2).is_some()
                        && tokens.get(j + 1).is_some_and(|v| real_value(v))
                    {
                        return true;
                    }
                }
            }
            "docker" | "podman" | "buildah" | "skopeo" | "oras" | "nerdctl"
                if word(i + 1) == "login" =>
            {
                // `--password-stdin` with the password
                // carried inline (`<<< <pw>`, `echo <pw> |`)
                // is a leak; the bare prompting form stays
                // visible.
                if tokens[i + 2..(i + 16).min(tokens.len())]
                    .iter()
                    .any(|t| *t == "--password-stdin")
                {
                    for j in i + 2..(i + 16).min(tokens.len()) {
                        if tokens[j] == "<<<"
                            && tokens
                                .get(j + 1)
                                .is_some_and(|v| v.len() >= 4 && real_value(v))
                        {
                            return true;
                        }
                    }
                    if let Some(pipe) = tokens[..i].iter().rposition(|t| *t == "|") {
                        if pipe >= 2 && word(pipe - 2) == "echo" {
                            let value = tokens[pipe - 1];
                            if value.len() >= 4 && real_value(value) {
                                return true;
                            }
                        }
                    }
                }
                let mut j = i + 2;
                while j < (i + 16).min(tokens.len()) {
                    let flag = &*lower[j];
                    if flag == "-p" || flag == "--password" {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                        j += 1;
                    } else if let Some(v) = flag.strip_prefix("--password=") {
                        if real_value(v) {
                            return true;
                        }
                    } else if flag.starts_with("-p") && flag.len() > 2 {
                        if real_value(&tokens[j][2..]) {
                            return true;
                        }
                    }
                    j += 1;
                }
            }
            // `useradd -p <hash> bob`, `usermod -p …`:
            // the -p value is the (hashed) password.
            // Locked/empty values (`-p '!'`, `-p ''`) and
            // prompt forms stay visible.
            "useradd" | "usermod" => {
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if tokens[j] == "-p" {
                        if tokens
                            .get(j + 1)
                            .is_some_and(|v| v.len() >= 4 && real_or_hash(v))
                        {
                            return true;
                        }
                    } else if let Some(v) = tokens[j].strip_prefix("-p") {
                        if v.len() >= 4 && real_or_hash(v) {
                            return true;
                        }
                    }
                }
            }
            // `redis-cli -a <password>`, `--pass …`.
            // `-n <db>` and bare `ping` stay visible; a
            // `$VAR` reference is not the secret.
            "redis-cli" => {
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if matches!(&*lower[j], "-a" | "--pass") {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                    } else if let Some(v) = lower[j].strip_prefix("--pass=") {
                        if real_value(v) {
                            return true;
                        }
                    }
                }
            }
            // Archive passwords: `zip -P <pw> …`,
            // `unzip -P <pw> …`, glued `7z a -p<pw> …`,
            // `rar a -p<pw> …`. Bare `-r`/`a` archive
            // commands and the prompting bare `-p` of
            // 7z/rar stay visible.
            "zip" | "unzip" => {
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if tokens[j] == "-P" {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                    } else if let Some(v) = tokens[j].strip_prefix("-P") {
                        if v.len() >= 4 && real_value(v) {
                            return true;
                        }
                    }
                }
            }
            "7z" | "rar" | "unrar" => {
                for next in &tokens[i + 1..(i + 16).min(tokens.len())] {
                    if let Some(v) = next.strip_prefix("-p") {
                        if v.len() >= 4 && real_value(v) {
                            return true;
                        }
                    }
                }
            }
            // `echo user:pass | chpasswd` (also
            // `chpasswd <<< user:pass`, encrypted
            // `user:$6$…` with `-e`): a user:password
            // token anywhere in the command.
            "chpasswd" => {
                for candidate in tokens.iter() {
                    if let Some((user, pass)) = candidate.split_once(':') {
                        if !user.is_empty()
                            && !matches!(user, "http" | "https" | "ftp")
                            && !pass.starts_with("//")
                            && user.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
                            })
                            && pass.len() >= 4
                            && real_or_hash(pass.trim_end_matches([';', '|']))
                        {
                            return true;
                        }
                    }
                }
            }
            // `htpasswd -nb user pass`: the -b flag puts
            // the password on the command line. The
            // prompting `-c file user` form stays visible.
            "htpasswd" => {
                let batch = tokens[i + 1..(i + 16).min(tokens.len())]
                    .iter()
                    .any(|t| t.starts_with('-') && !t.starts_with("--") && t[1..].contains('b'));
                let positional: Vec<&&str> = tokens[i + 1..(i + 16).min(tokens.len())]
                    .iter()
                    .filter(|t| !t.starts_with('-'))
                    .collect();
                if batch
                    && positional.len() >= 2
                    && positional
                        .last()
                        .is_some_and(|v| v.len() >= 4 && real_or_hash(v))
                {
                    return true;
                }
            }
            // `smbpasswd -a bob <pw>`, `vncpasswd <pw>`:
            // an extra credential-shaped positional is
            // the password; the prompting forms
            // (`smbpasswd -a bob`, `vncpasswd ~/.vnc/passwd`
            // a path) stay visible.
            "smbpasswd" | "vncpasswd" => {
                let positional: Vec<&&str> = tokens[i + 1..(i + 16).min(tokens.len())]
                    .iter()
                    .filter(|t| !t.starts_with('-'))
                    .collect();
                let needed = if tok == "smbpasswd" { 2 } else { 1 };
                if positional.len() >= needed {
                    if let Some(v) = positional.last() {
                        let credential_shaped = v.len() >= 6
                            && !v.contains(['/', '.'])
                            && (v.bytes().any(|b| b.is_ascii_digit())
                                || v.bytes().any(|b| !b.is_ascii_alphanumeric())
                                || (v.bytes().any(|b| b.is_ascii_lowercase())
                                    && v.bytes().any(|b| b.is_ascii_uppercase())));
                        if credential_shaped && real_value(v) {
                            return true;
                        }
                    }
                }
            }
            // `echo <pw> | passwd --stdin bob`.
            "passwd" => {
                if tokens[i + 1..(i + 6).min(tokens.len())]
                    .iter()
                    .any(|t| *t == "--stdin")
                    && tokens[..i].iter().any(|t| {
                        t.len() >= 6
                            && real_value(t)
                            && (t.bytes().any(|b| b.is_ascii_digit())
                                || t.bytes().any(|b| !b.is_ascii_alphanumeric()))
                    })
                {
                    return true;
                }
            }
            "curl" | "wget" => {
                let mut j = i + 1;
                while j < (i + 16).min(tokens.len()) {
                    let flag = &*lower[j];
                    if flag == "--oauth2-bearer"
                        && tokens
                            .get(j + 1)
                            .is_some_and(|v| !v.starts_with('-') && real_value(v))
                    {
                        return true;
                    }
                    if let Some(v) = flag.strip_prefix("--oauth2-bearer=") {
                        if real_value(v) {
                            return true;
                        }
                    }
                    let value = if flag == "-u" || flag == "--user" || flag == "--proxy-user" {
                        tokens.get(j + 1).copied()
                    } else if let Some(v) = flag.strip_prefix("--user=") {
                        Some(&tokens[j][tokens[j].len() - v.len()..])
                    } else if flag.starts_with("-u") && flag.len() > 2 {
                        Some(&tokens[j][2..])
                    } else {
                        None
                    };
                    if let Some(value) = value {
                        if let Some((_, pass)) = value.split_once(':') {
                            if real_value(pass) {
                                return true;
                            }
                        }
                    }
                    j += 1;
                }
            }
            // `net user bob <pw> /add` (Windows): the
            // positional after the user name is the new
            // password; flag-only forms (`net user bob
            // /domain`, bare `net user`) stay visible.
            "net" if word(i + 1) == "user" => {
                if let Some(value) = tokens.get(i + 3) {
                    if !value.starts_with('/') && value.len() >= 4 && real_value(value) {
                        return true;
                    }
                }
            }
            // `dscl . -passwd /Users/bob <pw>`: two
            // positionals after -passwd; the one-positional
            // prompting form stays visible.
            "dscl" => {
                for j in i + 1..(i + 8).min(tokens.len()) {
                    if lower[j] == "-passwd" {
                        if let (Some(_path), Some(value)) = (tokens.get(j + 1), tokens.get(j + 2)) {
                            if real_value(value) {
                                return true;
                            }
                        }
                    }
                }
            }
            // `ldapsearch -w <pw>` (simple bind password);
            // `-W` prompts and `-y file` carries no secret.
            "ldapsearch" | "ldapmodify" | "ldapadd" | "ldapdelete" => {
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if tokens[j] == "-w" {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                    } else if let Some(v) = tokens[j].strip_prefix("-w") {
                        if v.len() >= 4 && real_value(v) {
                            return true;
                        }
                    }
                }
            }
            // `smbclient //host/share -U user%pass`, and
            // the positional form `smbclient //host/share
            // <pw> -U user`.
            "smbclient" => {
                if let Some(share) = tokens.get(i + 1) {
                    if share.starts_with("//") {
                        if let Some(value) = tokens.get(i + 2) {
                            if !value.starts_with('-') && value.len() >= 4 && real_value(value) {
                                return true;
                            }
                        }
                    }
                }
                for j in i + 1..(i + 16).min(tokens.len()) {
                    let candidate = if matches!(&*lower[j], "-u" | "--user") {
                        tokens.get(j + 1).copied()
                    } else if let Some(v) = lower[j].strip_prefix("--user=") {
                        Some(&tokens[j][tokens[j].len() - v.len()..])
                    } else if lower[j].starts_with("-u") && lower[j].len() > 2 {
                        Some(&tokens[j][2..])
                    } else {
                        None
                    };
                    if let Some(candidate) = candidate {
                        if let Some((user, pass)) = candidate.split_once('%') {
                            if !user.is_empty() && pass.len() >= 4 && real_value(pass) {
                                return true;
                            }
                        }
                    }
                }
            }
            // `etcdctl user add root:pass`,
            // `etcdctl --user root:pass …`.
            "etcdctl" => {
                for j in i + 1..(i + 12).min(tokens.len()) {
                    // `etcdctl put /config/password <value>`.
                    if word(j) == "put" {
                        if let (Some(key), Some(value)) = (tokens.get(j + 1), tokens.get(j + 2)) {
                            let leaf = key.rsplit('/').next().unwrap_or(key);
                            if (secret_key_strength(leaf).is_some()
                                || secret_key_strength(key).is_some())
                                && value.len() >= 4
                                && real_value(value)
                            {
                                return true;
                            }
                        }
                    }
                    let candidate = if word(j) == "user" && word(j + 1) == "add" {
                        tokens.get(j + 2).copied()
                    } else if matches!(&*lower[j], "--user" | "-u") {
                        tokens.get(j + 1).copied()
                    } else if let Some(v) = lower[j].strip_prefix("--user=") {
                        Some(&tokens[j][tokens[j].len() - v.len()..])
                    } else {
                        None
                    };
                    if let Some(candidate) = candidate {
                        if let Some((user, pass)) = candidate.split_once(':') {
                            if !user.is_empty() && pass.len() >= 4 && real_value(pass) {
                                return true;
                            }
                        }
                    }
                }
            }
            // `rabbitmqctl add_user bob <pw>` /
            // `change_password bob <pw>`.
            "rabbitmqctl" => {
                if matches!(word(i + 1), "add_user" | "change_password") {
                    if let (Some(_user), Some(value)) = (tokens.get(i + 2), tokens.get(i + 3)) {
                        if value.len() >= 4 && real_value(value) {
                            return true;
                        }
                    }
                }
            }
            // `veracrypt --mount vol /mnt -p <pw>` (glued
            // `-p<pw>` too); bare `--list` stays visible.
            "veracrypt" => {
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if tokens[j] == "-p" {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                    } else if let Some(v) = tokens[j].strip_prefix("-p") {
                        if v.len() >= 4 && real_value(v) {
                            return true;
                        }
                    }
                }
            }
            // `lftp -u user,pass host`.
            "lftp" => {
                for j in i + 1..(i + 12).min(tokens.len()) {
                    let candidate = if lower[j] == "-u" {
                        tokens.get(j + 1).copied()
                    } else if lower[j].starts_with("-u") && lower[j].len() > 2 {
                        Some(&tokens[j][2..])
                    } else {
                        None
                    };
                    if let Some(candidate) = candidate {
                        if let Some((user, pass)) = candidate.split_once(',') {
                            if !user.is_empty() && pass.len() >= 4 && real_value(pass) {
                                return true;
                            }
                        }
                    }
                }
            }
            // Round-10 tool-specific password flags. Each
            // arm requires the tool name, so a bare `-p` in
            // prose or another tool's port flag stays
            // visible; prompt forms (flag with no value,
            // `$VAR` references) stay visible via
            // `real_value`.
            "helm" | "oc" => {
                // `helm registry login <reg> -p <pw>`,
                // `oc login <url> -u bob -p <pw>`: only the
                // login subcommand takes a password `-p`
                // (`helm list -n prod` stays visible).
                if tokens[i + 1..(i + 6).min(tokens.len())]
                    .iter()
                    .any(|t| t.eq_ignore_ascii_case("login"))
                {
                    for j in i + 1..(i + 16).min(tokens.len()) {
                        if matches!(&*lower[j], "-p" | "--password") {
                            if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                                return true;
                            }
                        } else if let Some(v) = lower[j].strip_prefix("--password=") {
                            if real_value(v) {
                                return true;
                            }
                        } else if let Some(v) = tokens[j].strip_prefix("-p") {
                            if v.len() >= 4 && real_value(v) {
                                return true;
                            }
                        }
                    }
                }
            }
            "cqlsh" | "beeline" | "psexec" => {
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if tokens[j] == "-p" {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                    } else if let Some(v) = tokens[j].strip_prefix("-p") {
                        if v.len() >= 4 && real_value(v) {
                            return true;
                        }
                    }
                }
            }
            "sqlcmd" | "osql" | "isql" | "bcp" | "ipmitool" | "mosquitto_pub" | "mosquitto_sub" => {
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if tokens[j] == "-P" {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                    } else if let Some(v) = tokens[j].strip_prefix("-P") {
                        if v.len() >= 4 && real_value(v) {
                            return true;
                        }
                    }
                }
            }
            "ktpass" => {
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if lower[j] == "-pass" {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                    }
                }
            }
            "snmpget" | "snmpwalk" | "snmpset" => {
                // `-c <community>` (v1/v2c), `-A <auth pass>`
                // and `-X <priv pass>` (v3) are credentials.
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if matches!(tokens[j], "-c" | "-A" | "-X") {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                    }
                }
            }
            "x11vnc" => {
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if lower[j] == "-passwd" {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                    }
                }
            }
            "nuget" | "dotnet" => {
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if matches!(&*lower[j], "-apikey" | "--api-key") {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                    } else if let Some(v) = lower[j].strip_prefix("--api-key=") {
                        if real_value(v) {
                            return true;
                        }
                    }
                }
            }
            "cargo" => {
                // `cargo login <token>`: the positional is
                // the registry token; bare `cargo login`
                // prompts and stays visible.
                if word(i + 1) == "login" {
                    for candidate in &tokens[i + 2..(i + 8).min(tokens.len())] {
                        if candidate.len() >= 4
                            && !candidate.starts_with('-')
                            && real_value(candidate)
                        {
                            return true;
                        }
                    }
                }
                // `cargo publish --token <token>`; a bare
                // `cargo publish` reads the stored credential.
                if tokens[i + 1..(i + 6).min(tokens.len())]
                    .iter()
                    .any(|t| t.eq_ignore_ascii_case("publish"))
                {
                    for j in i + 1..(i + 16).min(tokens.len()) {
                        if lower[j] == "--token" {
                            if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                                return true;
                            }
                        } else if let Some(v) = lower[j].strip_prefix("--token=") {
                            if real_value(v) {
                                return true;
                            }
                        }
                    }
                }
            }
            "valkey-cli" => {
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if matches!(&*lower[j], "-a" | "--pass") {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                    } else if let Some(v) = lower[j].strip_prefix("--pass=") {
                        if real_value(v) {
                            return true;
                        }
                    }
                }
            }
            // PuTTY family: `plink -pw <pw>`, `pscp -pw …`.
            "plink" | "pscp" => {
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if lower[j] == "-pw" {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                    }
                }
            }
            // `ssh-keygen -N <new passphrase>`,
            // `-P <old passphrase>`; the empty `-N ""`
            // form (tokens trimmed of quotes) stays
            // visible because no value follows.
            "ssh-keygen" => {
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if matches!(tokens[j], "-N" | "-P") {
                        if tokens
                            .get(j + 1)
                            .is_some_and(|v| !v.starts_with('-') && v.len() >= 4 && real_value(v))
                        {
                            return true;
                        }
                    }
                }
            }
            // macOS keychain: `security
            // add-generic-password … -w <pw>`,
            // `security unlock-keychain -p <pw>`. The
            // find/read forms carry no value.
            "security" => {
                let writes = tokens[i + 1..(i + 6).min(tokens.len())].iter().any(|t| {
                    matches!(
                        t.to_ascii_lowercase().as_str(),
                        "add-generic-password"
                            | "add-internet-password"
                            | "unlock-keychain"
                            | "set-keychain-password"
                    )
                });
                if writes {
                    for j in i + 1..(i + 16).min(tokens.len()) {
                        if matches!(tokens[j], "-w" | "-p") {
                            if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                                return true;
                            }
                        }
                    }
                }
            }
            // Oracle `sqlplus user/pass@db` (expdp/impdp/
            // rman share the shape); `user@db` prompts.
            "sqlplus" | "expdp" | "impdp" | "rman" => {
                for candidate in &tokens[i + 1..(i + 8).min(tokens.len())] {
                    if let Some((user_pass, _db)) = candidate.split_once('@') {
                        if let Some((user, pass)) = user_pass.split_once('/') {
                            if !user.is_empty() && pass.len() >= 4 && real_value(pass) {
                                return true;
                            }
                        }
                    }
                }
            }
            // `openssl passwd -6 <pw>` (positional after
            // the algorithm flag; `-salt <v>` is not the
            // password) and `openssl enc … -k <pw>`.
            "openssl" => {
                if word(i + 1) == "passwd" {
                    let mut j = i + 2;
                    while j < (i + 10).min(tokens.len()) {
                        if matches!(&*lower[j], "-salt" | "-in") {
                            j += 2;
                            continue;
                        }
                        if !tokens[j].starts_with('-')
                            && tokens[j].len() >= 4
                            && real_value(tokens[j])
                        {
                            return true;
                        }
                        j += 1;
                    }
                }
                if word(i + 1) == "enc" {
                    for j in i + 1..(i + 16).min(tokens.len()) {
                        if tokens[j] == "-k" {
                            if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                                return true;
                            }
                        } else if matches!(&*lower[j], "-pass" | "-passin" | "-passout") {
                            // `-pass pass:<pw>` carries the
                            // password inline; `env:`/`file:`
                            // references do not.
                            if tokens.get(j + 1).is_some_and(|v| {
                                v.to_ascii_lowercase()
                                    .strip_prefix("pass:")
                                    .is_some_and(|pw| pw.len() >= 4 && real_value(pw))
                            }) {
                                return true;
                            }
                        }
                    }
                }
            }
            // Cloud secret-set CLIs: the secret is named
            // by `--name` and carried by `--value` /
            // `--secret-string`; show/get forms and
            // non-secret names stay visible.
            "az" | "aws" | "gcloud" => {
                // `az login --service-principal -u <id>
                // -p <secret> --tenant …`; the interactive
                // login form carries no `-p` value.
                if tok == "az"
                    && tokens[i + 1..(i + 6).min(tokens.len())]
                        .iter()
                        .any(|t| t.eq_ignore_ascii_case("login"))
                {
                    for j in i + 1..(i + 16).min(tokens.len()) {
                        if matches!(&*lower[j], "-p" | "--password") {
                            if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                                return true;
                            }
                        } else if let Some(v) = lower[j].strip_prefix("--password=") {
                            if real_value(v) {
                                return true;
                            }
                        }
                    }
                }
                let mut secret_named = false;
                let mut carried: Option<&str> = None;
                // The subcommand itself declares a secret
                // (`az keyvault secret set --value …`,
                // `aws secretsmanager create-secret
                // --secret-string …`) whatever the secret is
                // named; show/describe forms carry no value.
                {
                    let window: Vec<&str> = lower[i + 1..(i + 20).min(tokens.len())]
                        .iter()
                        .map(|t| &**t)
                        .collect();
                    if (window.contains(&"keyvault")
                        && window.contains(&"secret")
                        && window.contains(&"set"))
                        || (window.contains(&"secretsmanager")
                            && (window.contains(&"create-secret")
                                || window.contains(&"put-secret-value")
                                || window.contains(&"update-secret")))
                    {
                        secret_named = true;
                    }
                }
                // `aws ssm put-parameter --type SecureString
                // --value …`: the type declares the value
                // secret whatever the parameter name is.
                if tokens[i + 1..(i + 20).min(tokens.len())]
                    .iter()
                    .any(|t| t.eq_ignore_ascii_case("securestring"))
                {
                    secret_named = true;
                }
                for j in i + 1..(i + 20).min(tokens.len()) {
                    if matches!(&*lower[j], "--name" | "--secret-id") {
                        if let Some(name) = tokens.get(j + 1) {
                            secret_named = secret_named
                                || secret_key_strength(name).is_some()
                                || name.to_ascii_lowercase().contains("password")
                                || name.to_ascii_lowercase().contains("secret")
                                || name.to_ascii_lowercase().contains("token")
                                || name.to_ascii_lowercase().contains("key");
                        }
                    }
                    if matches!(&*lower[j], "--value" | "--secret-string" | "--secret-value") {
                        carried = tokens.get(j + 1).copied();
                    } else if let Some((flag, _)) = lower[j].split_once('=') {
                        if matches!(flag, "--value" | "--secret-string" | "--secret-value") {
                            carried = tokens[j].split_once('=').map(|(_, v)| v);
                        }
                    }
                }
                if secret_named && carried.is_some_and(|v| real_value(v)) {
                    return true;
                }
            }
            // Round-12 tool credential flags. Each arm
            // requires the tool name; prompt forms and
            // `$VAR` references stay visible via
            // `real_value`.
            "certutil" | "ncftp" => {
                // `certutil -p <pw> -importpfx …`,
                // `ncftp -u bob -p <pw> host`.
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if tokens[j] == "-p" {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                    } else if let Some(v) = tokens[j].strip_prefix("-p") {
                        if v.len() >= 4 && real_value(v) {
                            return true;
                        }
                    }
                }
            }
            "signtool" => {
                // `signtool sign /f cert.pfx /p <pw> app`.
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if lower[j] == "/p" {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                    }
                }
            }
            "nmcli" => {
                // `nmcli … wifi-sec.psk <pw>`, `nmcli device
                // wifi connect <ssid> password <pw>`.
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if matches!(
                        word(j),
                        "wifi-sec.psk" | "802-11-wireless-security.psk" | "password"
                    ) && tokens
                        .get(j + 1)
                        .is_some_and(|v| v.len() >= 4 && real_value(v))
                    {
                        return true;
                    }
                }
            }
            // Round-11 tool/config credential shapes.
            "mosquitto_passwd" => {
                // `mosquitto_passwd -b <file> <user> <pw>`:
                // batch mode puts the password last; the
                // prompting `-c <file> <user>` form stays
                // visible.
                let batch = tokens[i + 1..(i + 8).min(tokens.len())]
                    .iter()
                    .any(|t| t.starts_with('-') && !t.starts_with("--") && t[1..].contains('b'));
                let positional: Vec<&&str> = tokens[i + 1..(i + 8).min(tokens.len())]
                    .iter()
                    .filter(|t| !t.starts_with('-'))
                    .collect();
                if batch
                    && positional.len() >= 3
                    && positional
                        .last()
                        .is_some_and(|v| v.len() >= 4 && real_value(v))
                {
                    return true;
                }
            }
            "bw" => {
                // Bitwarden CLI: `bw unlock <pw>`,
                // `bw login <email> <pw>`; the prompting
                // bare forms stay visible.
                if word(i + 1) == "unlock" {
                    if tokens
                        .get(i + 2)
                        .is_some_and(|v| !v.starts_with('-') && v.len() >= 4 && real_value(v))
                    {
                        return true;
                    }
                }
                if word(i + 1) == "login" {
                    if let (Some(user), Some(value)) = (tokens.get(i + 2), tokens.get(i + 3)) {
                        if user.contains('@')
                            && !value.starts_with('-')
                            && value.len() >= 4
                            && real_value(value)
                        {
                            return true;
                        }
                    }
                }
            }
            "pulumi" => {
                // `pulumi config set --secret <name> <value>`
                // (either flag order); a non-secret config
                // set stays visible.
                if word(i + 1) == "config" && word(i + 2) == "set" {
                    let window = &tokens[i + 3..(i + 10).min(tokens.len())];
                    if window.iter().any(|t| *t == "--secret") {
                        let positional: Vec<&&str> =
                            window.iter().filter(|t| !t.starts_with('-')).collect();
                        if positional.len() >= 2
                            && positional
                                .last()
                                .is_some_and(|v| v.len() >= 4 && real_value(v))
                        {
                            return true;
                        }
                    }
                }
            }
            "netlify" => {
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if lower[j] == "--auth" && tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                        return true;
                    }
                    if let Some(v) = lower[j].strip_prefix("--auth=") {
                        if real_value(v) {
                            return true;
                        }
                    }
                }
                // `netlify env:set <NAME> <value>`: the value
                // is positional; only secret-named variables
                // count (`NODE_ENV production` stays visible).
                if matches!(word(i + 1), "env:set" | "env") {
                    let name_at = if word(i + 1) == "env" && word(i + 2) == "set" {
                        i + 3
                    } else {
                        i + 2
                    };
                    if let (Some(name), Some(value)) =
                        (tokens.get(name_at), tokens.get(name_at + 1))
                    {
                        if secret_key_strength(name).is_some()
                            && value.len() >= 4
                            && real_value(value)
                        {
                            return true;
                        }
                    }
                }
            }
            "consul" => {
                // `consul agent -encrypt=<gossip key>`,
                // `consul kv put config/password <value>`
                // (secret-named key path; a region value
                // stays visible).
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if let Some(v) = lower[j].strip_prefix("-encrypt=") {
                        if v.len() >= 8 && real_value(&tokens[j][tokens[j].len() - v.len()..]) {
                            return true;
                        }
                    } else if lower[j] == "-encrypt" {
                        if tokens
                            .get(j + 1)
                            .is_some_and(|v| v.len() >= 8 && real_value(v))
                        {
                            return true;
                        }
                    }
                }
                if word(i + 1) == "kv" && word(i + 2) == "put" {
                    if let (Some(key), Some(value)) = (tokens.get(i + 3), tokens.get(i + 4)) {
                        let leaf = key.rsplit('/').next().unwrap_or(key);
                        if (secret_key_strength(leaf).is_some()
                            || secret_key_strength(key).is_some())
                            && value.len() >= 4
                            && real_value(value)
                        {
                            return true;
                        }
                    }
                }
            }
            "ansible-vault" => {
                // `ansible-vault encrypt_string <value>
                // --name <name>`: the plaintext is the first
                // positional. A greeting value with a
                // non-secret name stays visible only when it
                // is short/plain; encrypt_string exists to
                // encrypt secrets, so a credential-shaped
                // positional counts.
                if word(i + 1) == "encrypt_string" {
                    for candidate in &tokens[i + 2..(i + 8).min(tokens.len())] {
                        if candidate.starts_with('-') {
                            break;
                        }
                        // Plain-alpha values count too: the
                        // positional is the plaintext being
                        // encrypted (`encrypt_string
                        // huntertwo`); the `--name greeting
                        // hello` form never reaches here
                        // because the flag breaks the scan.
                        let credential_shaped = candidate.len() >= 8;
                        if credential_shaped && real_value(candidate) {
                            return true;
                        }
                        break;
                    }
                }
            }
            "register_new_matrix_user" | "transcrypt" => {
                // `register_new_matrix_user -u bob -p <pw>`,
                // `transcrypt -p <pw> -c aes-256-cbc`.
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if tokens[j] == "-p" {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                    } else if let Some(v) = tokens[j].strip_prefix("-p") {
                        if v.len() >= 4 && real_value(v) {
                            return true;
                        }
                    }
                }
            }
            "ejabberdctl" => {
                // `ejabberdctl register <user> <host> <pw>`.
                if word(i + 1) == "register" {
                    if let Some(value) = tokens.get(i + 4) {
                        if value.len() >= 4 && real_value(value) {
                            return true;
                        }
                    }
                }
            }
            "surreal" | "nats-server" | "nats" => {
                // `surreal start --user root --pass <pw>`,
                // `nats-server --user bob --pass <pw>`.
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if matches!(&*lower[j], "--pass" | "--password") {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                    } else if let Some(v) = lower[j].strip_prefix("--pass=") {
                        if real_value(&tokens[j][tokens[j].len() - v.len()..]) {
                            return true;
                        }
                    }
                }
            }
            "arangosh" => {
                // `arangosh --server.password <pw>` (and
                // `--server.password=<pw>`).
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if lower[j] == "--server.password" {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                    } else if let Some(v) = lower[j].strip_prefix("--server.password=") {
                        if real_value(&tokens[j][tokens[j].len() - v.len()..]) {
                            return true;
                        }
                    }
                }
            }
            "net" if word(i + 1) == "use" => {
                // `net use Z: \\server\share <pw>
                // /user:bob` (password positional before or
                // after /user:); the prompting form with no
                // positional password stays visible.
                let window = &tokens[i + 2..(i + 10).min(tokens.len())];
                let has_user = window
                    .iter()
                    .any(|t| t.to_ascii_lowercase().starts_with("/user"));
                if has_user {
                    for candidate in window {
                        if candidate.starts_with('/')
                            || candidate.contains("\\")
                            || candidate.ends_with(':')
                        {
                            continue;
                        }
                        if candidate.len() >= 4 && real_value(candidate) {
                            return true;
                        }
                    }
                }
            }
            "wpa_passphrase" => {
                // `wpa_passphrase <ssid> <passphrase>`; the
                // one-positional form prompts for the
                // passphrase and stays visible.
                if let (Some(_ssid), Some(value)) = (tokens.get(i + 1), tokens.get(i + 2)) {
                    if !value.starts_with('-') && value.len() >= 4 && real_value(value) {
                        return true;
                    }
                }
            }
            "schtasks" => {
                // `schtasks /create /ru bob /rp <pw> …`:
                // /rp is the run-as password. Query/create
                // forms without /rp stay visible.
                for j in i + 1..(i + 20).min(tokens.len()) {
                    if lower[j] == "/rp" {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                    } else if let Some(v) = lower[j].strip_prefix("/rp:") {
                        if real_value(&tokens[j][tokens[j].len() - v.len()..]) {
                            return true;
                        }
                    }
                }
            }
            "dsadd" | "dsmod" => {
                // `dsadd user <dn> -pwd <pw>` sets the
                // account password inline.
                for j in i + 1..(i + 20).min(tokens.len()) {
                    if lower[j] == "-pwd" {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                    }
                }
            }
            "mkpasswd" => {
                // `mkpasswd [-m method] [-S salt] <password>`
                // hashes the positional password; the
                // prompting form has no positional.
                let mut j = i + 1;
                while j < (i + 12).min(tokens.len()) {
                    if matches!(
                        &*lower[j],
                        "-m" | "--method" | "-s" | "--salt" | "-r" | "--rounds" | "-p"
                    ) {
                        j += 2;
                        continue;
                    }
                    if !tokens[j].starts_with('-') && tokens[j].len() >= 4 && real_value(tokens[j])
                    {
                        return true;
                    }
                    j += 1;
                }
            }
            "pdftk" => {
                // `pdftk in.pdf output out.pdf user_pw <pw>
                // owner_pw <pw>` sets PDF passwords inline.
                for j in i + 1..(i + 20).min(tokens.len()) {
                    if matches!(&*lower[j], "user_pw" | "owner_pw" | "input_pw") {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                    }
                }
            }
            "twine" => {
                // `twine upload -u bob -p <pw> dist/*`.
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if matches!(&*lower[j], "-p" | "--password") {
                        if tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                            return true;
                        }
                    } else if let Some(v) = lower[j].strip_prefix("--password=") {
                        if real_value(&tokens[j][tokens[j].len() - v.len()..]) {
                            return true;
                        }
                    }
                }
            }
            "qpdf" => {
                // `qpdf --encrypt <user> <owner> <bits> -- …`
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if lower[j] == "--encrypt" && tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                        return true;
                    }
                }
            }
            "zipcloak" => {
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if tokens[j] == "-P" && tokens.get(j + 1).is_some_and(|v| real_value(v)) {
                        return true;
                    }
                }
            }
            "poetry" => {
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if matches!(&*lower[j], "-p" | "--password")
                        && tokens.get(j + 1).is_some_and(|v| real_value(v))
                    {
                        return true;
                    }
                }
            }
            "kubectl" => {
                // `kubectl create secret generic app
                // --from-literal=key=<value>`
                for j in i + 1..(i + 20).min(tokens.len()) {
                    if let Some(rest) = lower[j].strip_prefix("--from-literal=") {
                        if let Some((key, v)) = rest.split_once('=') {
                            // Identity literals in a secret
                            // object (`username=bob`) name
                            // the account, not a credential.
                            if !matches!(
                                key,
                                "username"
                                    | "user"
                                    | "name"
                                    | "host"
                                    | "hostname"
                                    | "database"
                                    | "db"
                                    | "email"
                                    | "url"
                                    | "endpoint"
                            ) && real_value(v)
                            {
                                return true;
                            }
                        }
                    }
                }
            }
            "vault" => {
                // `vault write secret/app value=<v>` and
                // `vault kv put secret/app value=<v>`: the
                // field name does not matter, the value is
                // the stored secret.
                if word(i + 1) == "write" {
                    for j in i + 2..(i + 20).min(tokens.len()) {
                        if let Some((key, v)) = tokens[j].split_once('=') {
                            if !matches!(key, "ttl" | "max_ttl" | "cas" | "version")
                                && real_value(v)
                            {
                                return true;
                            }
                        }
                    }
                }
                if word(i + 1) == "kv" && word(i + 2) == "put" {
                    for j in i + 3..(i + 20).min(tokens.len()) {
                        if let Some((_, v)) = tokens[j].split_once('=') {
                            if real_value(v) {
                                return true;
                            }
                        }
                    }
                }
            }
            "rclone" => {
                if word(i + 1) == "obscure" && tokens.get(i + 2).is_some_and(|v| real_value(v)) {
                    return true;
                }
            }
            // `mongo -p <pw>` / `mongosh -p <pw>` (the
            // --password forms are caught generically; a
            // bare `-p` prompt or `mongodb://` target
            // stays visible).
            "mongo" | "mongosh" => {
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if tokens[j] == "-p" {
                        if tokens
                            .get(j + 1)
                            .is_some_and(|v| !v.starts_with('-') && real_value(v))
                        {
                            return true;
                        }
                    } else if let Some(v) = tokens[j].strip_prefix("-p") {
                        if v.len() >= 4 && real_value(v) {
                            return true;
                        }
                    }
                }
            }
            // Pentest/remote-access CLIs declare the
            // password with -p (xfreerdp: /p:<pw>): the
            // flag value is the credential whatever it
            // looks like. Bare tool mentions and target-
            // only forms stay visible.
            "hydra" | "medusa" | "crackmapexec" | "nxc" | "netexec" | "evil-winrm" | "rdesktop" => {
                for j in i + 1..(i + 20).min(tokens.len()) {
                    if tokens[j] == "-p" {
                        if tokens
                            .get(j + 1)
                            .is_some_and(|v| !v.starts_with('-') && real_value(v))
                        {
                            return true;
                        }
                    } else if let Some(v) = tokens[j].strip_prefix("-p") {
                        if v.len() >= 4 && real_value(v) {
                            return true;
                        }
                    }
                }
            }
            "xfreerdp" | "wlfreerdp" => {
                for j in i + 1..(i + 20).min(tokens.len()) {
                    if let Some(v) = lower[j].strip_prefix("/p:") {
                        if real_value(v) {
                            return true;
                        }
                    }
                }
            }
            // `vercel env add <NAME> <environment> <value>`:
            // a secret-named variable with a carried value
            // (the prompting two-positional form and
            // `vercel env ls` stay visible).
            // Secret-manager setters declare the secret by
            // subcommand whatever it is named: `supabase
            // secrets set NAME=<v>`, and wrangler's secret
            // value arrives on stdin (`echo <v> | wrangler
            // secret put NAME`).
            "supabase" => {
                if word(i + 1) == "secrets" && word(i + 2) == "set" {
                    for j in i + 3..(i + 10).min(tokens.len()) {
                        if let Some((_, v)) = tokens[j].split_once('=') {
                            if real_value(v) {
                                return true;
                            }
                        }
                    }
                }
            }
            "wrangler" => {
                if word(i + 1) == "secret"
                    && word(i + 2) == "put"
                    && tokens.get(i + 3).is_some()
                    && tokens[..i].iter().any(|t| *t == "|")
                {
                    return true;
                }
            }
            // More secret-manager setters declaring the
            // secret by subcommand (proof19): fly/heroku/
            // infisical/railway `NAME=<v>` forms. List/get
            // forms carry no assignment and stay visible.
            "fly" | "flyctl" => {
                if word(i + 1) == "secrets" && word(i + 2) == "set" {
                    for j in i + 3..(i + 10).min(tokens.len()) {
                        if let Some((_, v)) = tokens[j].split_once('=') {
                            if real_value(v) {
                                return true;
                            }
                        }
                    }
                }
            }
            "heroku" => {
                if word(i + 1) == "config:set" {
                    for j in i + 2..(i + 9).min(tokens.len()) {
                        if let Some((_, v)) = tokens[j].split_once('=') {
                            if real_value(v) {
                                return true;
                            }
                        }
                    }
                }
            }
            "infisical" => {
                if word(i + 1) == "secrets" && word(i + 2) == "set" {
                    for j in i + 3..(i + 10).min(tokens.len()) {
                        if let Some((_, v)) = tokens[j].split_once('=') {
                            if real_value(v) {
                                return true;
                            }
                        }
                    }
                }
            }
            "railway" => {
                if (word(i + 1) == "variables" || word(i + 1) == "variable")
                    && (word(i + 2) == "set" || word(i + 2) == "--set")
                {
                    for j in i + 3..(i + 10).min(tokens.len()) {
                        if let Some((_, v)) = tokens[j].split_once('=') {
                            if real_value(v) {
                                return true;
                            }
                        }
                    }
                }
            }
            "vercel" => {
                if word(i + 1) == "env" && word(i + 2) == "add" {
                    if let (Some(name), Some(_env), Some(value)) =
                        (tokens.get(i + 3), tokens.get(i + 4), tokens.get(i + 5))
                    {
                        if secret_key_strength(name).is_some()
                            && !value.starts_with('-')
                            && value.len() >= 4
                            && real_value(value)
                        {
                            return true;
                        }
                    }
                }
            }
            // Registry token set: `npm config set
            // //host/:_authToken <v>`, `yarn config set
            // npmAuthToken <v>`, `gem push --key <v>`.
            // Reads (`config get`, bare `gem push pkg`)
            // stay visible.
            "npm" | "yarn" => {
                if word(i + 1) == "config" && word(i + 2) == "set" {
                    for j in i + 3..(i + 8).min(tokens.len()) {
                        let key = &*lower[j];
                        if (key.contains("authtoken")
                            || key.contains("npm_auth_token")
                            || key.ends_with("_auth"))
                            && tokens
                                .get(j + 1)
                                .is_some_and(|v| !v.starts_with('-') && real_value(v))
                        {
                            return true;
                        }
                    }
                }
            }
            "gem" => {
                if word(i + 1) == "push" {
                    for j in i + 2..(i + 12).min(tokens.len()) {
                        if lower[j] == "--key" {
                            if tokens
                                .get(j + 1)
                                .is_some_and(|v| !v.starts_with('-') && real_value(v))
                            {
                                return true;
                            }
                        } else if let Some(v) = lower[j].strip_prefix("--key=") {
                            if real_value(v) {
                                return true;
                            }
                        }
                    }
                }
            }
            // CI secret setters with space-separated
            // values: `gh secret set NAME --body <v>`,
            // `glab variable set NAME <v>`, `travis env
            // set NAME <v>`. List/prompt forms stay visible.
            "gh" => {
                if word(i + 1) == "secret" && word(i + 2) == "set" {
                    for j in i + 3..(i + 12).min(tokens.len()) {
                        if matches!(&*lower[j], "--body" | "-b") {
                            if tokens
                                .get(j + 1)
                                .is_some_and(|v| !v.starts_with('-') && real_value(v))
                            {
                                return true;
                            }
                        } else if let Some(v) = lower[j].strip_prefix("--body=") {
                            if real_value(v) {
                                return true;
                            }
                        }
                    }
                }
            }
            "glab" => {
                if (word(i + 1) == "variable" || word(i + 1) == "ci")
                    && tokens.get(i + 4).is_some()
                    && (word(i + 2) == "set" || word(i + 3) == "set")
                {
                    let value_at = if word(i + 2) == "set" { i + 4 } else { i + 5 };
                    if tokens
                        .get(value_at)
                        .is_some_and(|v| !v.starts_with('-') && real_value(v))
                    {
                        return true;
                    }
                }
            }
            "travis" => {
                if word(i + 1) == "env" && word(i + 2) == "set" {
                    if tokens
                        .get(i + 4)
                        .is_some_and(|v| !v.starts_with('-') && real_value(v))
                    {
                        return true;
                    }
                }
            }
            // aria2 declares the password with a -passwd
            // flag (`--http-passwd=<v>` / `--ftp-passwd
            // <v>`), which the generic --password scan
            // does not see.
            "aria2c" => {
                for j in i + 1..(i + 16).min(tokens.len()) {
                    let flag = &*lower[j];
                    if matches!(flag, "--http-passwd" | "--ftp-passwd" | "--passwd") {
                        if tokens
                            .get(j + 1)
                            .is_some_and(|v| !v.starts_with('-') && real_value(v))
                        {
                            return true;
                        }
                    } else if let Some((name, v)) = flag.split_once('=') {
                        if matches!(name, "--http-passwd" | "--ftp-passwd" | "--passwd")
                            && real_value(v)
                        {
                            return true;
                        }
                    }
                }
            }
            // WMIC carries `/password:<v>` inline.
            "wmic" => {
                for j in i + 1..(i + 16).min(tokens.len()) {
                    if let Some(v) = lower[j].strip_prefix("/password:") {
                        if real_value(v) {
                            return true;
                        }
                    }
                }
            }
            _ => {}
        }
        // Generic `--password=…` / `--http-password …`
        // long flags (any tool), excluding the stdin/file
        // forms that carry no secret themselves.
        // Java keytool/keystore flags: `-storepass X`,
        // `-keypass X`, `-truststorepass X` (or `=X`).
        if matches!(
            tok,
            "-storepass"
                | "-keypass"
                | "-truststorepass"
                | "--storepass"
                | "--keypass"
                | "-srcstorepass"
                | "-deststorepass"
                | "-srckeypass"
                | "-destkeypass"
        ) && tokens.get(i + 1).is_some_and(|v| real_value(v))
        {
            return true;
        }
        if let Some((flag, value)) = tok.split_once('=') {
            if matches!(
                flag,
                "-storepass"
                    | "-keypass"
                    | "-truststorepass"
                    | "--storepass"
                    | "--keypass"
                    | "-srcstorepass"
                    | "-deststorepass"
                    | "-srckeypass"
                    | "-destkeypass"
            ) && real_value(value)
            {
                return true;
            }
        }
        // Generic dashed secret flags, any tool:
        // `--api-key <v>`, `--access-token <v>`,
        // `--secret <v>`, `--token <v>` (and `=v` forms).
        // The file/stdin/fd forms carry no secret.
        {
            let (flag, inline) = match tok.split_once('=') {
                Some((flag, value)) => (flag, Some(value)),
                None => (tok, None),
            };
            if matches!(
                flag,
                "--api-key"
                    | "--apikey"
                    | "--access-token"
                    | "--auth-token"
                    | "--secret"
                    | "--token"
                    | "--client-secret"
                    | "--master-key"
                    | "--authkey"
                    | "--auth-key"
                    | "-api-key"
                    | "-access-token"
                    | "-secret"
                    | "-token"
            ) {
                let value_ok = match inline {
                    Some(value) => real_value(value),
                    None => tokens
                        .get(i + 1)
                        .is_some_and(|v| !v.starts_with('-') && real_value(v)),
                };
                if value_ok {
                    return true;
                }
            }
        }
        if tok.starts_with("--") && (tok.contains("password") || tok.contains("passphrase")) {
            if let Some((flag, value)) = tok.split_once('=') {
                if !flag.ends_with("-stdin")
                    && !flag.ends_with("-file")
                    && !flag.ends_with("-fd")
                    && real_value(value)
                {
                    return true;
                }
            } else if (tok == "--password"
                || tok.ends_with("-password")
                || tok == "--passphrase"
                || tok.ends_with("-passphrase"))
                && tokens
                    .get(i + 1)
                    .is_some_and(|v| !v.starts_with('-') && real_value(v))
            {
                return true;
            }
        }
    }
    false
}

/// Is `name` a spaced secret phrase (`api key`,
/// `access token`, `mot de passe`): qualifier words plus
/// a secret noun, nothing else.
fn is_spaced_secret_label(name: &str) -> bool {
    let parts = secret_key_parts(name);
    if parts.len() < 2 || parts.len() > 3 {
        return false;
    }
    let (qualifiers, noun) = parts.split_at(parts.len() - 1);
    matches!(
        noun[0].as_str(),
        "key"
            | "token"
            | "secret"
            | "password"
            | "passphrase"
            | "id"
            | "code"
            | "passe"
            | "sandi"
            | "credential"
    ) && qualifiers.iter().all(|p| {
        matches!(
            p.as_str(),
            "api"
                | "secret"
                | "access"
                | "refresh"
                | "session"
                | "master"
                | "private"
                | "client"
                | "app"
                | "auth"
                | "bearer"
                | "encryption"
                | "signing"
                | "shared"
                | "license"
                | "ssh"
                | "gpg"
                | "consumer"
                | "host"
                | "network"
                | "wpa"
                | "wep"
                | "hmac"
                | "wifi"
                | "one"
                | "time"
                | "mot"
                | "de"
                | "kata"
        )
    })
}

/// A table (CSV/TSV/pipe/Markdown) whose header names a
/// secret column and whose data row fills that column:
/// `user,password` / `alice,hunter2` is a credential dump
/// even though neither line alone is an assignment.
/// Key-material names the strength table does not carry
/// (`*_SALT`, `*_SEED`, `iv`, remember-me cookies), a
/// Kubernetes `kind: Secret` manifest (every data value is
/// a secret whatever its key), and Solana byte-array
/// keypairs. Values must be token-shaped so prose
/// (`seed: tomato`, `SALT_ROUNDS=12`,
/// `remember_me=true`) and the same manifest as a
/// ConfigMap stay visible (proof19).
fn has_secret_named_material(text: &str) -> bool {
    if !contains_any_ci(
        text,
        &[
            "salt",
            "seed",
            "remember",
            "persistent_login",
            "trusted_device",
            "device_trust",
            "kind:",
            "keypair",
            "\"iv\"",
            " iv",
            "<iv>",
        ],
    ) {
        return false;
    }
    let token_like = |value: &str| -> bool {
        let value = value.trim().trim_matches(['"', '\'', '`', ',']);
        value.len() >= 8
            && !is_placeholder_value(value)
            && value.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/' | b'=' | b'.')
            })
            && value.bytes().any(|b| b.is_ascii_digit())
            && value.bytes().any(|b| b.is_ascii_alphabetic())
    };
    // Assignments: identifier, optional quote, `=`/`:`/`,`
    // (define() argument), token-like value.
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-'))
        {
            i += 1;
        }
        let ident = &text[start..i];
        let parts = secret_key_parts(ident);
        let joined = parts.concat();
        let material = (parts.iter().any(|p| p == "salt" || p == "seed")
            && !matches!(
                parts.last().map(|p| p.as_str()),
                Some("rounds" | "length" | "count" | "type" | "algorithm" | "size")
            ))
            || joined == "iv"
            || matches!(
                joined.as_str(),
                "rememberme" | "persistentlogin" | "trusteddevice" | "devicetrust"
            );
        if !material {
            continue;
        }
        let rest = text[i..].trim_start_matches(['"', '\'', ' ', '\t']);
        let Some(value) = rest
            .strip_prefix('=')
            .or_else(|| rest.strip_prefix(':'))
            .or_else(|| rest.strip_prefix(','))
        else {
            continue;
        };
        let value = value.trim_start_matches([' ', '\t', '"', '\'']);
        let token: String = value
            .chars()
            .take_while(|c| !c.is_whitespace() && !matches!(c, ',' | ';' | '}' | ']' | ')' | '<'))
            .collect();
        if token_like(&token) {
            return true;
        }
    }
    // XML elements naming key material.
    {
        let lower = text.to_ascii_lowercase();
        for name in ["seed", "salt", "iv"] {
            let open = format!("<{name}>");
            let close = format!("</{name}>");
            if let Some(at) = lower.find(&open) {
                let content_start = at + open.len();
                if let Some(end) = lower[content_start..].find(&close) {
                    if token_like(&text[content_start..content_start + end]) {
                        return true;
                    }
                }
            }
        }
    }
    // Kubernetes Secret manifest: the kind declares every
    // data/stringData value a secret. The identical
    // ConfigMap stays visible.
    {
        let mut is_secret = false;
        let mut in_data = false;
        let mut data_indent = 0usize;
        for line in text.lines() {
            let trimmed = line.trim();
            let indent = line.len() - line.trim_start().len();
            if let Some(value) = trimmed.strip_prefix("kind:") {
                if value.trim() == "Secret" {
                    is_secret = true;
                }
            }
            if trimmed == "data:" || trimmed == "stringData:" {
                in_data = true;
                data_indent = indent;
                continue;
            }
            if in_data && !trimmed.is_empty() && indent <= data_indent {
                in_data = false;
            }
            if in_data && is_secret {
                if let Some((_, value)) = trimmed.split_once(':') {
                    let value = value.trim();
                    if !value.is_empty() && !is_placeholder_value(value) {
                        return true;
                    }
                }
            }
        }
        // kind: may follow the data block in YAML order;
        // second pass with the kind known.
        if is_secret {
            let mut in_data = false;
            let mut data_indent = 0usize;
            for line in text.lines() {
                let trimmed = line.trim();
                let indent = line.len() - line.trim_start().len();
                if trimmed == "data:" || trimmed == "stringData:" {
                    in_data = true;
                    data_indent = indent;
                    continue;
                }
                if in_data && !trimmed.is_empty() && indent <= data_indent {
                    in_data = false;
                }
                if in_data {
                    if let Some((_, value)) = trimmed.split_once(':') {
                        let value = value.trim();
                        if !value.is_empty() && !is_placeholder_value(value) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    // Solana keypair: a labelled (or whole-text) array of
    // 64 byte values is the full secret key. Short arrays
    // stay visible.
    {
        let lower = text.to_ascii_lowercase();
        let labelled = lower.contains("keypair");
        if let (Some(open), Some(close)) = (text.find('['), text.rfind(']')) {
            if close > open {
                let inner = &text[open + 1..close];
                let values: Vec<&str> = inner.split(',').map(|v| v.trim()).collect();
                if values.len() >= 32
                    && values.iter().all(|v| {
                        !v.is_empty()
                            && v.bytes().all(|b| b.is_ascii_digit())
                            && v.parse::<u32>().is_ok_and(|n| n <= 255)
                    })
                    && (labelled || values.len() == 64)
                {
                    return true;
                }
            }
        }
    }
    false
}

fn has_secret_table_column(text: &str, ctx: Option<&ScanContext>) -> bool {
    let marker = match ctx {
        Some(ctx) => ctx.has_byte(b'\n') && ctx.contains_any(SECRET_MARKERS),
        None => text.contains('\n') && has_secret_marker(text),
    };
    if !marker {
        return false;
    }
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    for pair in lines.windows(2) {
        let (header_line, row_line) = (pair[0], pair[1]);
        for delim in [',', '\t', '|', ';'] {
            if !header_line.contains(delim) || !row_line.contains(delim) {
                continue;
            }
            let header: Vec<&str> = header_line.split(delim).collect();
            let row: Vec<&str> = row_line.split(delim).collect();
            // A table header and its data row have the same
            // shape. Without this, any two `;`-separated
            // header/config lines (`spf=pass; ...` above a
            // DKIM line, `proxy_pass https://...;` above the
            // next nginx directive) read as a credential
            // table.
            if header.len() < 2 || header.len() != row.len() {
                continue;
            }
            // Markdown separator rows are not data.
            if row
                .iter()
                .all(|c| c.trim().trim_matches(':').chars().all(|c| c == '-') && c.contains('-'))
            {
                continue;
            }
            for (index, cell) in header.iter().enumerate() {
                let name = cell.trim().trim_matches(['"', '\'', '`', ' ']);
                // The header cell must be a bare column name,
                // not a whole `key=value` / directive fragment
                // that merely contains a secret-shaped word.
                if name.is_empty()
                    || !name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ' '))
                    || secret_key_strength(name).is_none()
                    // A spaced header cell must be a secret
                    // phrase (`api key`), not a directive
                    // with a value (`server_tokens off`
                    // above the next config line is not a
                    // credential table).
                    || (name.contains(' ') && !is_spaced_secret_label(name))
                {
                    continue;
                }
                if let Some(value) = row.get(index) {
                    let value = value.trim().trim_matches(['"', '\'', '`', ' ']);
                    if !value.is_empty() && !is_placeholder_value(value) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// `<password>hunter2</password>` and friends: an XML/HTML
/// element whose tag names a secret, with real content.
fn has_secret_xml_element(text: &str, ctx: Option<&ScanContext>) -> bool {
    let marker = match ctx {
        Some(ctx) => ctx.has_byte(b'<') && ctx.contains_any(SECRET_MARKERS),
        None => text.contains('<') && has_secret_marker(text),
    };
    if !marker {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    // Names already proven to have no close tag after an
    // earlier position: re-searching per occurrence was
    // quadratic on unclosed-tag repeats (proof19).
    let mut no_close: Vec<String> = Vec::new();
    let mut search = 0;
    while let Some(open) = lower[search..].find('<') {
        let at = search + open + 1;
        let name_len = lower[at..]
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            .count();
        if name_len == 0 {
            search = at;
            continue;
        }
        let name = &lower[at..at + name_len];
        search = at + name_len;
        if secret_key_strength(name).is_none() || no_close.iter().any(|n| n == name) {
            continue;
        }
        let Some(close_bracket) = lower[search..].find('>') else {
            return false;
        };
        let content_start = search + close_bracket + 1;
        let close_tag = format!("</{name}");
        match lower[content_start..].find(&close_tag) {
            Some(end) => {
                let content = text[content_start..content_start + end].trim();
                if !content.is_empty() && !is_placeholder_value(content) {
                    return true;
                }
            }
            None => no_close.push(name.to_string()),
        }
    }
    false
}

/// `<input type="password" value="hunter2">`: a filled
/// password form field in copied HTML.
fn has_password_form_field(text: &str, ctx: Option<&ScanContext>) -> bool {
    let marker = match ctx {
        Some(ctx) => ctx.has_byte(b'<') && ctx.contains("password"),
        None => text.contains('<') && contains_ci(text, "password"),
    };
    if !marker {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    // Precomputed bracket positions: per-hit rfind/find
    // scans were quadratic on bracket-free repeats
    // (proof19).
    let open_positions: Vec<usize> = lower.match_indices('<').map(|(p, _)| p).collect();
    let close_positions: Vec<usize> = lower.match_indices('>').map(|(p, _)| p).collect();
    let mut search = 0;
    while let Some(pos) = lower[search..].find("type") {
        let at = search + pos;
        search = at + 4;
        let rest = lower[at + 4..].trim_start_matches([' ', '\t']);
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start_matches([' ', '\t', '"', '\'']);
        if !rest.starts_with("password") {
            continue;
        }
        // The same tag must carry a non-empty value=.
        let tag_start = match open_positions.partition_point(|&p| p < at) {
            0 => 0,
            n => open_positions[n - 1],
        };
        let tag_end = close_positions
            .get(close_positions.partition_point(|&p| p < at))
            .copied()
            .unwrap_or(lower.len());
        let tag = &text[tag_start..tag_end];
        let tag_lower = tag.to_ascii_lowercase();
        if let Some(vpos) = tag_lower.find("value") {
            let after = tag[vpos + 5..].trim_start_matches([' ', '\t']);
            if let Some(after) = after.strip_prefix('=') {
                let after = after.trim_start_matches([' ', '\t']);
                let value = after.trim_start_matches(['"', '\'']);
                let value: String = value
                    .chars()
                    .take_while(|c| !matches!(c, '"' | '\'' | ' ' | '\t' | '>' | '/'))
                    .collect();
                if !value.is_empty() && !is_placeholder_value(&value) {
                    return true;
                }
            }
        }
    }
    false
}

/// Normalise text for detection only: strip zero-width and
/// format characters, fold fullwidth and common homoglyph
/// letters to ASCII, fold exotic spaces, and decode HTML
/// entities, `\uXXXX`, `%XX` and RTF `\'hh` escapes. The
/// original text is never mutated; this only feeds the
/// detector, so over-decoding can mask but never leak.
fn normalize_for_detection(text: &str) -> std::borrow::Cow<'_, str> {
    // Fast path: plain ASCII without escape introducers
    // needs no work (the common clipboard case).
    if text.is_ascii()
        && !text.contains(['&', '\\', '%'])
        // Comment/emphasis-split keywords (`pass/**/word=`,
        // `pass<!--x-->word=`, `pass**word**=`, proof20)
        // need the joining pass below.
        && !text.contains("/*")
        && !text.contains("<!--")
        && !text.contains("**")
        // Quoted-string concatenation can split a key
        // (`"pass" + "word" = ...`); that needs the
        // joining pass below.
        && !(text.contains('+') && (text.contains('"') || text.contains('\'')))
    {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        // Comment-split keyword (proof20): drop a
        // `/*...*/` or `<!--...-->` span whole so the
        // halves join (`pass/**/word=` -> `password=`).
        // An unterminated comment drops the rest, which
        // can only remove material, never invent an
        // assignment that was not split by the comment.
        if c == '/' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }
        if c == '<'
            && chars.get(i + 1) == Some(&'!')
            && chars.get(i + 2) == Some(&'-')
            && chars.get(i + 3) == Some(&'-')
        {
            i += 4;
            while i + 2 < chars.len()
                && !(chars[i] == '-' && chars[i + 1] == '-' && chars[i + 2] == '>')
            {
                i += 1;
            }
            i = (i + 3).min(chars.len());
            continue;
        }
        // Markdown emphasis-split keyword
        // (`pass**word**=`): drop `**` markers.
        if c == '*' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            continue;
        }
        // HTML entities: &#58; &#x3a; &colon; &Tab; ...
        if c == '&' {
            if let Some((decoded, consumed)) = decode_html_entity(&chars[i..]) {
                out.push(decoded);
                i += consumed;
                continue;
            }
        }
        // \uXXXX (JSON/YAML/TOML string escapes).
        if c == '\\' && chars.get(i + 1) == Some(&'u') {
            let hex: String = chars[i + 2..].iter().take(4).collect();
            if hex.len() == 4 {
                if let Ok(value) = u32::from_str_radix(&hex, 16) {
                    if let Some(decoded) = char::from_u32(value) {
                        out.push(decoded);
                        i += 6;
                        continue;
                    }
                }
            }
        }
        // \xHH (C/Python/YAML), \UXXXXXXXX (Python) and
        // \u{...} (Rust) escapes naming key letters.
        if c == '\\' && matches!(chars.get(i + 1), Some('x' | 'X')) {
            let hex: String = chars[i + 2..].iter().take(2).collect();
            if hex.len() == 2 {
                if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                    if byte.is_ascii() && !byte.is_ascii_control() {
                        out.push(byte as char);
                        i += 4;
                        continue;
                    }
                }
            }
        }
        if c == '\\' && chars.get(i + 1) == Some(&'U') {
            let hex: String = chars[i + 2..].iter().take(8).collect();
            if hex.len() == 8 {
                if let Ok(value) = u32::from_str_radix(&hex, 16) {
                    if let Some(decoded) = char::from_u32(value) {
                        out.push(decoded);
                        i += 10;
                        continue;
                    }
                }
            }
        }
        if c == '\\' && chars.get(i + 1) == Some(&'u') && chars.get(i + 2) == Some(&'{') {
            let hex: String = chars[i + 3..]
                .iter()
                .take_while(|c| c.is_ascii_hexdigit())
                .take(6)
                .collect();
            let close = i + 3 + hex.len();
            if !hex.is_empty() && chars.get(close) == Some(&'}') {
                if let Ok(value) = u32::from_str_radix(&hex, 16) {
                    if let Some(decoded) = char::from_u32(value) {
                        out.push(decoded);
                        i = close + 1;
                        continue;
                    }
                }
            }
        }
        // Octal escapes (`\160\141…` = `pa…`, C/printf
        // form): three octal digits naming a printable
        // ASCII byte.
        if c == '\\'
            && chars.get(i + 1).is_some_and(|n| ('0'..='3').contains(n))
            && chars.get(i + 2).is_some_and(|n| ('0'..='7').contains(n))
            && chars.get(i + 3).is_some_and(|n| ('0'..='7').contains(n))
        {
            let octal: String = chars[i + 1..i + 4].iter().collect();
            if let Ok(byte) = u8::from_str_radix(&octal, 8) {
                if byte.is_ascii() && !byte.is_ascii_control() {
                    out.push(byte as char);
                    i += 4;
                    continue;
                }
            }
        }
        // RTF \'hh hex byte.
        if c == '\\' && chars.get(i + 1) == Some(&'\'') {
            let hex: String = chars[i + 2..].iter().take(2).collect();
            if hex.len() == 2 {
                if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                    out.push(byte as char);
                    i += 4;
                    continue;
                }
            }
        }
        // Properties-file escapes: `password\=…`,
        // `password\:\ …` — the backslash quotes the
        // operator (or a space) itself.
        if c == '\\'
            && chars
                .get(i + 1)
                .is_some_and(|n| matches!(n, '=' | ':' | '#' | '!' | ' '))
        {
            out.push(chars[i + 1]);
            i += 2;
            continue;
        }
        // Literal `\n` / `\t` / `\r` escapes (JSON string
        // bodies copied raw): `secretKey\n: …` is the same
        // assignment with the operator on the next line.
        if c == '\\' && matches!(chars.get(i + 1), Some('n' | 't' | 'r')) {
            out.push(match chars[i + 1] {
                'n' => '\n',
                't' => '\t',
                _ => '\r',
            });
            i += 2;
            continue;
        }
        // Quoted-printable `=XX` escapes:
        // `password=3Dhunter2…` hides the operator itself.
        if c == '=' {
            let hex: String = chars[i + 1..].iter().take(2).collect();
            if hex.len() == 2 {
                if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                    if byte.is_ascii() && !byte.is_ascii_control() {
                        out.push(byte as char);
                        i += 3;
                        continue;
                    }
                }
            }
        }
        // %XX URL escapes.
        if c == '%' {
            let hex: String = chars[i + 1..].iter().take(2).collect();
            if hex.len() == 2 {
                if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                    if byte.is_ascii() && !byte.is_ascii_control() {
                        out.push(byte as char);
                        i += 3;
                        continue;
                    }
                }
            }
        }
        match c {
            // Zero-width / format / bidi controls vanish.
            '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
            | '\u{00ad}'
            | '\u{061c}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{e0000}'..='\u{e007f}'
            | '\u{e0100}'..='\u{e01ef}'
            | '\u{180e}'
            | '\u{17b4}'
            | '\u{17b5}'
            | '\u{115f}'
            | '\u{1160}'
            | '\u{3164}'
            | '\u{2800}'
            | '\u{fffc}'
            | '\u{ffa0}' => {}
            // Exotic spaces fold to a plain space.
            '\u{00a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}' => out.push(' '),
            // Unicode hyphens/minus fold to ASCII '-'
            // (proof23: `password\u{2011}is …`).
            '\u{2010}' | '\u{2011}' | '\u{2212}' => out.push('-'),
            // Fullwidth ASCII folds to ASCII.
            '\u{ff01}'..='\u{ff5e}' => {
                out.push(char::from_u32(c as u32 - 0xfee0).unwrap_or(c));
            }
            // Cyrillic/Greek homoglyphs, accented Latin,
            // mathematical/circled letters fold to ASCII;
            // combining marks vanish.
            _ => {
                if let Some(folded) = fold_confusable_char(c) {
                    out.push(folded);
                }
            }
        }
        i += 1;
    }
    std::borrow::Cow::Owned(join_quoted_concat(out))
}

/// Collapse `"pass" + "word"` / `'pass'+'word'` joins so a
/// key split across string literals reads whole. Only the
/// quote-plus-quote seam is removed; other text is intact.
fn join_quoted_concat(text: String) -> String {
    if !text.contains('+') {
        return text;
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        if matches!(chars[i], '"' | '\'') {
            let quote = chars[i];
            let mut j = i + 1;
            while j < chars.len() && matches!(chars[j], ' ' | '\t') {
                j += 1;
            }
            if j < chars.len() && chars[j] == '+' {
                let mut k = j + 1;
                while k < chars.len() && matches!(chars[k], ' ' | '\t') {
                    k += 1;
                }
                if k < chars.len() && chars[k] == quote {
                    i = k + 1;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn homoglyph_fold(c: char) -> char {
    match c {
        'а' | 'α' => 'a',
        'е' | 'ε' => 'e',
        'о' | 'ο' => 'o',
        'р' | 'ρ' => 'p',
        'с' => 'c',
        'х' | 'χ' => 'x',
        'у' => 'y',
        'і' | 'ι' => 'i',
        'ѕ' => 's',
        'һ' => 'h',
        'ј' => 'j',
        'к' | 'κ' => 'k',
        'м' => 'm',
        'н' => 'n',
        'т' | 'τ' => 't',
        'в' => 'b',
        'А' | 'Α' => 'A',
        'В' | 'Β' => 'B',
        'Е' | 'Ε' => 'E',
        'К' | 'Κ' => 'K',
        'М' | 'Μ' => 'M',
        'Н' | 'Η' => 'H',
        'О' | 'Ο' => 'O',
        'Р' | 'Ρ' => 'P',
        'С' => 'C',
        'Т' | 'Τ' => 'T',
        'Х' | 'Χ' => 'X',
        'І' | 'Ι' => 'I',
        'Ѕ' => 'S',
        'Ј' => 'J',
        _ => c,
    }
}

fn decode_html_entity(chars: &[char]) -> Option<(char, usize)> {
    // Numeric references decode without the semicolon in
    // HTML parsers (`&#112assword`, `pass&#x77ord`): the
    // digit/hex run ends at the first non-digit, and the
    // letter after it is ordinary text.
    if chars.get(1) == Some(&'#') {
        let hex = matches!(chars.get(2), Some('x' | 'X'));
        let start = if hex { 3 } else { 2 };
        let mut end = start;
        while end < chars.len()
            && end - start < 8
            && if hex {
                chars[end].is_ascii_hexdigit()
            } else {
                chars[end].is_ascii_digit()
            }
        {
            end += 1;
        }
        if end > start && chars.get(end) != Some(&';') {
            let body: String = chars[start..end].iter().collect();
            let value = u32::from_str_radix(&body, if hex { 16 } else { 10 }).ok()?;
            if let Some(decoded) = char::from_u32(value) {
                return Some((decoded, end));
            }
            return None;
        }
    }
    // Bounded scan for the terminating ';'.
    let semi = chars.iter().take(12).position(|c| *c == ';')?;
    if semi < 2 {
        return None;
    }
    let body: String = chars[1..semi].iter().collect();
    let decoded = if let Some(num) = body.strip_prefix('#') {
        let value = if let Some(hex) = num.strip_prefix(['x', 'X']) {
            u32::from_str_radix(hex, 16).ok()?
        } else {
            num.parse::<u32>().ok()?
        };
        char::from_u32(value)?
    } else {
        match body.as_str() {
            "colon" => ':',
            "equals" => '=',
            "Tab" => '\t',
            "NewLine" => '\n',
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            "sol" => '/',
            "bsol" => '\\',
            "percnt" => '%',
            "num" => '#',
            "commat" => '@',
            "lowbar" => '_',
            "hyphen" | "dash" => '-',
            "period" => '.',
            "semi" => ';',
            "lpar" => '(',
            "rpar" => ')',
            "lsqb" => '[',
            "rsqb" => ']',
            "lcub" => '{',
            "rcub" => '}',
            "vert" => '|',
            "excl" => '!',
            "quest" => '?',
            "ast" => '*',
            "plus" => '+',
            "dollar" => '$',
            "grave" => '`',
            "Hat" => '^',
            "tilde" => '~',
            "nbsp" => ' ',
            _ => return None,
        }
    };
    Some((decoded, semi + 1))
}

/// Whole-text standard base64 that decodes to plain
/// alphabetic prose (words and spaces only). Such a token
/// is an encoded note, not a credential; any digit or
/// punctuation in the decoded form keeps it masked by the
/// core long-token rule. A decoded label phrase or CLI
/// form (`seed phrase <value>`) is a secret with no
/// assignment operator and no core shape, so the
/// phrase/CLI detector is consulted too.
fn encoded_benign_prose(t: &str, ctx: Option<&ScanContext>) -> bool {
    if t.len() < 20 || t.len() > 65_536 || t.len() % 4 != 0 {
        return false;
    }
    let charset_ok = ctx.is_some_and(|c| {
        c.present_all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'+' | b'/' | b'=' | b' ' | b'\t' | b'\n' | b'\r')
        })
    }) || t
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
    if !charset_ok {
        return false;
    }
    // Base64 or base32: either encoding of plain prose is
    // a note, not a credential. A base32 token is also
    // base64-shaped, so both decodings are tried.
    for decoded in [decode_base64_token(t), decode_base32_token(t)]
        .into_iter()
        .flatten()
    {
        if let Ok(text) = std::str::from_utf8(&decoded) {
            if text.contains(' ')
                && text.chars().all(|c| c.is_ascii_alphabetic() || c == ' ')
                && !has_secret_key_assignment(text, None)
                && !has_secret_phrase_or_cli(text, None)
                && !looks_sensitive_core(text, None)
            {
                return true;
            }
        }
    }
    false
}

/// Whole-text encodings of a secret assignment: base64 /
/// base64url, hex, ROT13 and reversed text. Only a
/// single-token (or, for ROT13/reversed, short) text is
/// decoded, the decoded form must itself look sensitive,
/// and sizes are bounded so this stays cheap on every
/// entry scan.
fn encoded_form_looks_sensitive(t: &str, ctx: Option<&ScanContext>) -> bool {
    if t.len() < 12 || t.len() > 65_536 {
        return false;
    }
    let single_token = !contains_whitespace(t, None);
    if single_token {
        if let Some(decoded) = decode_hex_token(t) {
            if decoded_looks_sensitive(&decoded) {
                return true;
            }
        }
        if let Some(decoded) = decode_base64_token(t) {
            if decoded_looks_sensitive(&decoded) {
                return true;
            }
        }
        if let Some(decoded) = decode_base32_token(t) {
            if decoded_looks_sensitive(&decoded) {
                return true;
            }
        }
    } else {
        // Embedded or line-wrapped encodings: a base64/hex
        // token inside prose (`note: <b64 of password=...>`)
        // or wrapped across lines is the same secret with
        // framing. Each candidate token is decoded once;
        // total work is linear in the (bounded) text, and
        // the decoded form must itself look sensitive, so
        // encoded benign prose stays visible.
        let mut wrapped = String::new();
        let mut all_lines_encoded = true;
        for line in t.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if line.len() >= 8
                && !line.contains(' ')
                && !line.contains('\t')
                && line.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
                })
            {
                wrapped.push_str(line);
            } else {
                all_lines_encoded = false;
                break;
            }
        }
        if all_lines_encoded && wrapped.len() >= 16 {
            if let Some(decoded) = decode_base64_token(&wrapped) {
                if decoded_looks_sensitive(&decoded) {
                    return true;
                }
            }
            if let Some(decoded) = decode_hex_token(&wrapped) {
                if decoded_looks_sensitive(&decoded) {
                    return true;
                }
            }
            if let Some(decoded) = decode_base32_token(&wrapped) {
                if decoded_looks_sensitive(&decoded) {
                    return true;
                }
            }
        }
        // Byte-separated hex (`70 61 73 …`, `70:61:73:…`):
        // the whole text is two-hex-digit groups, optionally
        // `0x`-prefixed. A MAC address is too short, and
        // the decoded form must itself look sensitive.
        {
            // Streamed with early bail: collecting every
            // group of a large prose text before checking
            // any of them was pure overhead.
            let mut groups: Vec<&str> = Vec::new();
            let mut all_hex_groups = true;
            for g in t
                .split(|c: char| c.is_whitespace() || matches!(c, ':' | '-' | ','))
                .filter(|g| !g.is_empty())
            {
                let bare = g
                    .strip_prefix("0x")
                    .or_else(|| g.strip_prefix("0X"))
                    .unwrap_or(g);
                if bare.len() != 2 || !bare.bytes().all(|b| b.is_ascii_hexdigit()) {
                    all_hex_groups = false;
                    break;
                }
                groups.push(g);
            }
            if all_hex_groups && groups.len() >= 8 {
                let joined: String = groups
                    .iter()
                    .map(|g| {
                        g.strip_prefix("0x")
                            .or_else(|| g.strip_prefix("0X"))
                            .unwrap_or(g)
                    })
                    .collect();
                if let Some(decoded) = decode_hex_token(&joined) {
                    if decoded_looks_sensitive(&decoded) {
                        return true;
                    }
                }
            }
        }
        // The split below walks every char with a
        // closure; only pay it when a token long enough
        // to decode exists (byte-run pre-scan).
        let mut run = 0usize;
        let mut has_long_token = false;
        for &b in t.as_bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_') {
                run += 1;
                if run >= 16 {
                    has_long_token = true;
                    break;
                }
            } else {
                run = 0;
            }
        }
        for token in t
            .split(|c: char| {
                !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_'))
            })
            .filter(|_| has_long_token)
        {
            if token.len() < 16 {
                continue;
            }
            if token.len() % 2 == 0 {
                if let Some(decoded) = decode_hex_token(token) {
                    if decoded_looks_sensitive(&decoded) {
                        return true;
                    }
                }
            }
            if let Some(decoded) = decode_base64_token(token) {
                if decoded_looks_sensitive(&decoded) {
                    return true;
                }
            }
            if let Some(decoded) = decode_base32_token(token) {
                if decoded_looks_sensitive(&decoded) {
                    return true;
                }
            }
        }
    }
    // Caesar / Atbash prose: ROT13 is only one shift. Any
    // shift (or the reversed alphabet) that turns a token
    // into a secret word, with an assignment shape in the
    // transformed text, is the same laundering. Token
    // comparison keeps this linear: only a token whose
    // length matches a secret word can trigger a transform.
    if (t.contains(':') || t.contains('=')) && caesar_or_atbash_looks_sensitive(t) {
        return true;
    }
    // ROT13 / reversed prose: only when the transformed
    // text contains a secret assignment shape, which
    // ordinary prose does not produce by accident. Gate on
    // an assignment punctuation plus a ROT13/reversed
    // secret-key marker so ordinary large text does not
    // pay for two whole-text transforms on every scan.
    const TRANSFORMED_MARKERS: &[&str] = &[
        // ROT13 spellings
        "cnffjbeq",
        "cnff",
        "cjq",
        "frperg",
        "gbxra",
        "nhgu",
        "pbbxvr",
        "perqragvny",
        "ncvxrl",
        "npprff",
        "frffvba",
        "znfgre",
        "rapelcgvba",
        "fvtavat",
        "funerq",
        "yvprafr",
        // Reversed spellings
        "drowssap",
        "ssap",
        "dwp",
        "terces",
        "nekot",
        "htua",
        "eikooc",
        "laitnederc",
        "yekipa",
        "ssecca",
        "noisses",
        "retsam",
    ];
    // The context describes the untrimmed text; its
    // bigram filter is a superset gate for the trimmed
    // text, and survivors get the exact check on `t`.
    let marker_present = match ctx {
        Some(ctx) => {
            ctx.may_contain_any(TRANSFORMED_MARKERS) && contains_any_ci(t, TRANSFORMED_MARKERS)
        }
        None => contains_any_ci(t, TRANSFORMED_MARKERS),
    };
    if !(t.contains(':') || t.contains('=')) || !marker_present {
        return false;
    }
    let rot13: String = t
        .chars()
        .map(|c| match c {
            'a'..='m' | 'A'..='M' => (c as u8 + 13) as char,
            'n'..='z' | 'N'..='Z' => (c as u8 - 13) as char,
            _ => c,
        })
        .collect();
    if has_secret_key_assignment(&rot13, None) {
        return true;
    }
    let reversed: String = t.chars().rev().collect();
    has_secret_key_assignment(&reversed, None)
}

fn decoded_looks_sensitive(bytes: &[u8]) -> bool {
    match std::str::from_utf8(bytes) {
        Ok(text) => {
            looks_sensitive_core(text, None)
                || has_secret_key_assignment(&normalize_for_detection(text), None)
                || (contains_any_ci(
                    text,
                    &[
                        "password",
                        "passphrase",
                        "otp",
                        "code",
                        "authenticator",
                        "ansible_vault",
                        "g-",
                        // Secret-named prose labels
                        // (proof21): an encoded carrier of
                        // `api key is ...` is the same secret.
                        "api key",
                        "secret",
                        "token",
                        "key is",
                        "credentials",
                        "passcode",
                        "combination",
                        "sort code",
                        "account number",
                        "passport",
                        "licence",
                        "license",
                        "gift card",
                        "passwort",
                        "contrasena",
                        "senha",
                        "wachtwoord",
                        "mot de passe",
                        // Round-22 prose labels.
                        "seed phrase",
                        "mnemonic",
                        "private key",
                        "backup code",
                        "confirmation code",
                        "lock code",
                        "login details",
                        "heslo",
                        "parola",
                        "salasana",
                        "lozinka",
                        "kata sandi",
                    ],
                ) && has_secret_phrase_or_cli(&normalize_for_detection(text), None))
        }
        Err(_) => false,
    }
}

fn decode_hex_token(t: &str) -> Option<Vec<u8>> {
    if t.len() % 2 != 0 {
        return None;
    }
    // A bare long hex key is already caught by the core
    // detector; here we only care about encoded text.
    // Table lookup with validation folded into the
    // decode pass: a separate charset scan plus
    // iterator chunks was seconds on store-sized tokens
    // in debug builds.
    const TABLE: [i8; 256] = {
        let mut table = [-1i8; 256];
        let mut i = 0usize;
        while i < 10 {
            table[b'0' as usize + i] = i as i8;
            i += 1;
        }
        let mut i = 0usize;
        while i < 6 {
            table[b'a' as usize + i] = 10 + i as i8;
            table[b'A' as usize + i] = 10 + i as i8;
            i += 1;
        }
        table
    };
    let bytes = t.as_bytes();
    let mut out = Vec::with_capacity(t.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = TABLE[bytes[i] as usize];
        let lo = TABLE[bytes[i + 1] as usize];
        if hi < 0 || lo < 0 {
            return None;
        }
        out.push(((hi as u8) << 4) | lo as u8);
        i += 2;
    }
    Some(out)
}

fn decode_base64_token(t: &str) -> Option<Vec<u8>> {
    let body = t.trim_end_matches('=');
    if body.len() < 12 {
        return None;
    }
    const TABLE: [i8; 256] = {
        let mut table = [-1i8; 256];
        let mut i = 0usize;
        while i < 26 {
            table[b'A' as usize + i] = i as i8;
            table[b'a' as usize + i] = 26 + i as i8;
            i += 1;
        }
        let mut i = 0usize;
        while i < 10 {
            table[b'0' as usize + i] = 52 + i as i8;
            i += 1;
        }
        table[b'+' as usize] = 62;
        table[b'-' as usize] = 62;
        table[b'/' as usize] = 63;
        table[b'_' as usize] = 63;
        table
    };
    let bytes = body.as_bytes();
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    let mut i = 0;
    while i < bytes.len() {
        let chunk_len = (bytes.len() - i).min(4);
        if chunk_len == 1 {
            return None;
        }
        let mut acc: u32 = 0;
        for index in 0..chunk_len {
            let value = TABLE[bytes[i + index] as usize];
            if value < 0 {
                return None;
            }
            acc |= (value as u32) << (18 - 6 * index);
        }
        out.push((acc >> 16) as u8);
        if chunk_len > 2 {
            out.push((acc >> 8) as u8);
        }
        if chunk_len > 3 {
            out.push(acc as u8);
        }
        i += chunk_len;
    }
    Some(out)
}

/// RFC 4648 base32 (either case, padding optional). The
/// decoded form must itself look sensitive, so ordinary
/// uppercase words that happen to be base32-shaped stay
/// visible.
fn decode_base32_token(t: &str) -> Option<Vec<u8>> {
    let body = t.trim_end_matches('=');
    if body.len() < 16 {
        return None;
    }
    const TABLE: [i8; 256] = {
        let mut table = [-1i8; 256];
        let mut i = 0usize;
        while i < 26 {
            table[b'A' as usize + i] = i as i8;
            table[b'a' as usize + i] = i as i8;
            i += 1;
        }
        let mut i = 0usize;
        while i < 6 {
            table[b'2' as usize + i] = 26 + i as i8;
            i += 1;
        }
        table
    };
    let mut out = Vec::with_capacity(body.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &b in body.as_bytes() {
        let value = TABLE[b as usize];
        if value < 0 {
            return None;
        }
        acc = (acc << 5) | value as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Caesar-shifted or Atbash text carrying a secret
/// assignment. A token must transform exactly into a
/// secret word before the whole text is transformed and
/// re-checked, so ordinary prose pays only a token scan.
fn caesar_or_atbash_looks_sensitive(t: &str) -> bool {
    const SECRET_WORDS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "apikey",
        "credential",
        "credentials",
        "authorization",
        "cookie",
        "passcode",
        "auth",
        "pass",
        "pwd",
        "otp",
        "pin",
        "cvv",
        "psk",
    ];
    let shift_char = |c: char, shift: u8| -> char {
        match c {
            'a'..='z' => (b'a' + (c as u8 - b'a' + shift) % 26) as char,
            'A'..='Z' => (b'A' + (c as u8 - b'A' + shift) % 26) as char,
            _ => c,
        }
    };
    let atbash_char = |c: char| -> char {
        match c {
            'a'..='z' => (b'z' - (c as u8 - b'a')) as char,
            'A'..='Z' => (b'Z' - (c as u8 - b'A')) as char,
            _ => c,
        }
    };
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    // Each shift/atbash transform of the whole text is
    // tried at most once: repeated trigger tokens made
    // this quadratic (proof19).
    let mut tried_shifts = [false; 26];
    let mut tried_atbash = false;
    for token in t.split(|c: char| !c.is_ascii_alphabetic()) {
        if token.len() < 3 || token.len() > 13 || !seen.insert(token) {
            continue;
        }
        let lower = token.to_ascii_lowercase();
        for word in SECRET_WORDS {
            if word.len() != lower.len() {
                continue;
            }
            // The shift that would turn this token into
            // the secret word, if one exists.
            let shift = (word.as_bytes()[0] + 26 - lower.as_bytes()[0]) % 26;
            if shift != 0
                && !tried_shifts[shift as usize]
                && lower
                    .chars()
                    .zip(word.chars())
                    .all(|(c, w)| shift_char(c, shift) == w)
            {
                tried_shifts[shift as usize] = true;
                let transformed: String = t.chars().map(|c| shift_char(c, shift)).collect();
                if has_secret_key_assignment(&transformed, None) {
                    return true;
                }
            }
            if !tried_atbash
                && lower
                    .chars()
                    .zip(word.chars())
                    .all(|(c, w)| atbash_char(c) == w)
            {
                tried_atbash = true;
                let transformed: String = t.chars().map(atbash_char).collect();
                if has_secret_key_assignment(&transformed, None) {
                    return true;
                }
            }
        }
    }
    false
}

/// A long pure-alpha token in a credential URL position
/// (`/reset/huntertwohunter`, `?session=huntertwohunter`):
/// 15+ alphabetic chars. Length separates it from benign
/// slugs and word-pair invite codes (`/invite/friends`,
/// `/unsubscribe/preferences`, `?invite=springpicnic`),
/// which stay visible / strip-not-refuse.
fn pure_alpha_long_url_value(value: &str) -> bool {
    let value = value
        .split(['&', '#', ';'])
        .next()
        .unwrap_or(value)
        .trim_end_matches(['.', ',', ';']);
    value.len() >= 15 && value.bytes().all(|b| b.is_ascii_alphabetic())
}

/// A credential-shaped value in a credential URL position
/// (secret-named path segment, credential query/fragment
/// parameter): digit+letter at 8+ chars, or a long
/// pure-alpha token. The digit requirement alone let the
/// alpha-only form read as a plain slug.
fn credential_shaped_url_value(value: &str) -> bool {
    let value = value
        .split(['&', '#', ';'])
        .next()
        .unwrap_or(value)
        .trim_end_matches(['.', ',', ';']);
    (value.len() >= 8
        && value.bytes().any(|b| b.is_ascii_alphabetic())
        && value.bytes().any(|b| b.is_ascii_digit()))
        || pure_alpha_long_url_value(value)
}

/// A plain lowercase URL with only short slug segments and
/// short query values (`https://example.com/docs?page=2`)
/// is a link, not a long mixed token. Anything that could
/// carry a credential keeps the long-token rule: uppercase
/// (mixed-case token bodies), a segment of 24+ characters
/// (reset/signed-link tokens), or a query value over 20
/// characters (signatures). Embedded userinfo passwords
/// and secret-named query parameters are caught by their
/// own rules before this exemption is consulted.
fn plain_url_slug(t: &str) -> bool {
    // A Markdown link wrapping a plain URL (`[docs](HTTPS://…)`)
    // is the same plain link; the uppercase scheme alone
    // made it a long mixed token. The label must be short
    // and carry no secret marker, and the destination
    // must pass the same slug rules.
    if let Some(inner) = t.strip_prefix('[').and_then(|t| t.strip_suffix(')')) {
        if let Some((label, url)) = inner.split_once("](") {
            return label.len() <= 64
                && !label.contains(['[', ']'])
                && !has_secret_marker(label)
                && plain_url_slug(url);
        }
    }
    let rest = match t.split_once("://") {
        Some((scheme, rest))
            // Schemes are case-insensitive (`FILE://…`
            // is the same plain link); the rest must
            // still be lowercase slug shape below.
            if !scheme.is_empty()
                && scheme.bytes().all(|b| b.is_ascii_alphabetic())
                && scheme.len() <= 12 =>
        {
            rest
        }
        _ => match t.strip_prefix("//") {
            Some(rest) => rest,
            None => return false,
        },
    };
    // An IP-literal host (`http://192.168.1.1/admin`)
    // keeps the long-token rule: internal admin URLs
    // are not plain public links.
    let host = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host = host.rsplit('@').next().unwrap_or(host);
    let host = host.split(':').next().unwrap_or(host);
    let ip_shaped = host.split('.').count() == 4
        && host
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    // Empty host is the `file:///path` form; the
    // lowercase-slug checks on the rest still apply.
    if ip_shaped || (!host.is_empty() && !host.bytes().any(|b| b.is_ascii_lowercase())) {
        return false;
    }
    if rest.is_empty()
        || !rest.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(
                    b,
                    b'-' | b'.'
                        | b'_'
                        | b'~'
                        | b':'
                        | b'/'
                        | b'?'
                        | b'#'
                        | b'['
                        | b']'
                        | b'@'
                        | b'!'
                        | b'$'
                        | b'&'
                        | b'\''
                        | b'('
                        | b')'
                        | b'*'
                        | b'+'
                        | b','
                        | b';'
                        | b'='
                        | b'%'
                )
        })
    {
        return false;
    }
    // No long segment: split on every non-alphanumeric.
    if rest
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|segment| segment.len() >= 24)
    {
        return false;
    }
    // Secret-named path segment carrying a credential
    // (`/reset/<token>`, `/password/<value>`) and
    // credential parameters in the fragment
    // (`#session=<token>`) are not plain slugs.
    {
        let path = rest.split(['?', '#']).next().unwrap_or(rest);
        let segments: Vec<&str> = path.split('/').collect();
        for pair in segments.windows(2) {
            if matches!(
                pair[0],
                "reset"
                    | "password"
                    | "token"
                    | "secret"
                    | "session"
                    | "auth"
                    | "invite"
                    | "verify"
                    | "magic"
                    | "confirm"
                    | "unsubscribe"
                    | "activate"
                    | "claim"
                    // Share/download links are bearer
                    // links too (proof22).
                    | "share"
                    | "download"
            ) && credential_shaped_url_value(pair[1])
            {
                return false;
            }
        }
        if let Some((_, fragment)) = rest.split_once('#') {
            for pair in fragment.split(['&', ';']) {
                if let Some((key, value)) = pair.split_once('=') {
                    if matches!(
                        key,
                        "session"
                            | "sid"
                            | "jwt"
                            | "token"
                            | "auth"
                            | "key"
                            | "sig"
                            | "signature"
                            | "code"
                            | "password"
                            | "secret"
                    ) && credential_shaped_url_value(value)
                    {
                        return false;
                    }
                }
            }
        }
    }
    // Query values stay short (`?page=2`, `?q=rust`).
    if let Some((_, query)) = rest.split_once('?') {
        for pair in query.split(['&', ';']) {
            if let Some((key, value)) = pair.split_once('=') {
                if value.len() > 20 {
                    return false;
                }
                // A credential-named parameter with a
                // credential-shaped value is not a plain
                // slug, however short (`?key=abc123def456`,
                // `?sig=…`); ordinary short values under
                // those names (`?key=home`) stay links.
                if matches!(
                    key,
                    "key"
                        | "sig"
                        | "signature"
                        | "code"
                        | "otp"
                        | "invite"
                        | "state"
                        | "nonce"
                        | "ticket"
                        | "session"
                        | "sid"
                        | "jwt"
                        | "auth"
                        | "token"
                        | "password"
                        | "secret"
                        | "apikey"
                        | "api_key"
                        | "access_token"
                ) && credential_shaped_url_value(value)
                {
                    return false;
                }
                // Plain-alpha code on an auth path
                // (proof21) is not a plain slug either.
                if matches!(key, "code" | "key")
                    && value.len() >= 9
                    && value.bytes().all(|b| b.is_ascii_alphabetic())
                    && rest
                        .split(['?', '#'])
                        .next()
                        .unwrap_or(rest)
                        .split('/')
                        .any(|seg| {
                            matches!(
                                seg,
                                "magic"
                                    | "reset"
                                    | "auth"
                                    | "verify"
                                    | "confirm"
                                    | "activate"
                                    | "login"
                                    | "invite"
                                    | "magic-link"
                                    | "password-reset"
                                    | "reset-password"
                            )
                        })
                {
                    return false;
                }
            }
        }
    }
    true
}

/// Heuristic secret detection. Conservative on purpose:
/// false positives only mask a preview; false negatives are
/// the risk, so known token shapes are covered explicitly.
fn looks_sensitive_core(text: &str, ctx: Option<&ScanContext>) -> bool {
    let t = text.trim();
    let lower_early = t.to_ascii_lowercase();
    // Bigram gate for the pattern scans below: a
    // pattern whose bigrams are absent cannot occur,
    // so its full-text scan is skipped. No context
    // (small/decoded text) means every scan runs.
    let may = |needle: &str| ctx.is_none_or(|c| c.may_contain_ci(needle));
    let has_digit = ctx.map_or_else(|| t.bytes().any(|b| b.is_ascii_digit()), |c| c.has_digit());
    // Whole-text byte-class checks answered from the
    // context's present-set when it proves them, exact
    // scan otherwise (debug iterator scans of a
    // store-sized token are milliseconds each).
    let all_bytes = |allowed: fn(u8) -> bool| {
        ctx.is_some_and(|c| c.present_all(allowed)) || t.bytes().all(allowed)
    };
    let any_byte = |pred: fn(u8) -> bool| match ctx {
        Some(c) => c.present_any(pred),
        None => t.bytes().any(pred),
    };
    // PEM armour, any case: a lowercased or title-cased
    // header (`-----begin private key-----`) is the same
    // key. The dashes are required so prose about private
    // key rotation stays visible, and public-key /
    // certificate armour is not a secret.
    if may("-----begin")
        && lower_early.contains("-----begin")
        && (lower_early.contains("private key")
            || lower_early.contains("pgp message")
            || lower_early.contains("age encrypted file")
            || lower_early.contains("openvpn static key"))
    {
        return true;
    }
    // PuTTY private-key file header (`PuTTY-User-Key-File-2:
    // ssh-rsa` followed by the key body): no PEM armour, but
    // the header alone names a private key file.
    if may("putty-user-key-file") && lower_early.contains("putty-user-key-file") {
        return true;
    }
    // minisign secret-key file header (the public-key
    // header stays visible).
    if may("minisign") && lower_early.contains("minisign encrypted secret key") {
        return true;
    }
    // Databricks personal access tokens (`dapi` + 32
    // hex) at a token boundary; the bare prefix in prose
    // stays visible.
    if may("dapi") {
        for (pos, _) in t.match_indices("dapi") {
            let boundary = pos == 0 || !t.as_bytes()[pos - 1].is_ascii_alphanumeric();
            let rest = &t[pos + 4..];
            let hex = rest
                .bytes()
                .take_while(|b| b.is_ascii_hexdigit())
                .take(32)
                .count();
            if boundary && hex >= 32 {
                return true;
            }
        }
    }
    // `0x` + exactly 64 hex digits: an Ethereum-style
    // private key (a 40-hex address stays visible; a
    // longer hex run is a different shape, handled by
    // the long-hex rule when it is the whole text).
    if may("0x") {
        for prefix in ["0x", "0X"] {
            for (pos, _) in t.match_indices(prefix) {
                let boundary = pos == 0 || !t.as_bytes()[pos - 1].is_ascii_alphanumeric();
                let rest = &t[pos + 2..];
                let hex = rest
                    .bytes()
                    .take_while(|b| b.is_ascii_hexdigit())
                    .take(65)
                    .count();
                if boundary && hex == 64 {
                    return true;
                }
            }
        }
    }
    // Grouped app password as the whole text (WordPress
    // `abcd efgh ijkl mnop qrst uvwx`): six groups of
    // four lowercase letters. Ordinary prose does not
    // have this exact shape.
    {
        // Six groups of four plus five spaces is
        // exactly 29 bytes; anything else skips the
        // split/collect over a large text.
        let groups: Vec<&str> = if t.len() == 29 {
            t.split(' ').collect()
        } else {
            Vec::new()
        };
        if groups.len() == 6
            && groups
                .iter()
                .all(|g| g.len() == 4 && g.bytes().all(|b| b.is_ascii_lowercase()))
        {
            return true;
        }
    }
    // Bare grouped product/license key anywhere
    // (`ABCDE-FGHIJ-KLMNO-PQRST-UVWXY`): the shape alone
    // is the credential, labelled or not.
    if t.split_whitespace().any(is_grouped_product_key) {
        return true;
    }
    // Bare BIP39-style mnemonic as the whole text: exactly
    // 12/15/18/21/24 (or 25, Monero/Electrum) plain words
    // and no prose function words (the wordlist contains
    // none of the stopwords below, so a sentence of the
    // same length stays visible). Labelled and numbered
    // forms are handled in has_secret_phrase_or_cli.
    {
        let words: Vec<&str> = t.split_whitespace().collect();
        const STOPWORDS: &[&str] = &[
            "the", "and", "that", "with", "this", "from", "they", "have", "been", "were", "will",
            "would", "there", "their", "what", "when", "your", "said", "each", "which", "then",
            "them", "these", "some", "than", "into", "under", "after", "before", "between",
            "through", "during", "because", "should", "could", "being", "where", "while", "those",
            "until", "against",
        ];
        // NATO phonetic transcriptions have the same shape
        // but none of their words are in the BIP39 list.
        const NATO: &[&str] = &[
            "alfa", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india",
            "juliett", "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo",
            "sierra", "tango", "uniform", "victor", "whiskey", "xray", "yankee", "zulu",
        ];
        // Surface variants: capitalised first word, a
        // trailing full stop, one trailing word after a
        // 12-word phrase, comma-separated words, or an
        // all-uppercase copy are the same mnemonic.
        let cleaned: Vec<&str> = words
            .iter()
            .enumerate()
            .map(|(idx, w)| {
                let w = w.strip_suffix(',').unwrap_or(w);
                if idx + 1 == words.len() {
                    w.strip_suffix('.').unwrap_or(w)
                } else {
                    w
                }
            })
            .collect();
        let plain_word = |w: &str, first: bool| {
            (3..=8).contains(&w.len())
                && !STOPWORDS.contains(&w.to_ascii_lowercase().as_str())
                && (w.bytes().all(|b| b.is_ascii_lowercase())
                    || w.bytes().all(|b| b.is_ascii_uppercase())
                    || (first
                        && w.as_bytes()[0].is_ascii_uppercase()
                        && w[1..].bytes().all(|b| b.is_ascii_lowercase())))
        };
        if cleaned.len() <= 25 {
            for start in 0..cleaned.len().saturating_sub(11) {
                let window = &cleaned[start..start + 12];
                if window
                    .iter()
                    .filter(|w| NATO.contains(&w.to_ascii_lowercase().as_str()))
                    .count()
                    < 2
                    && window
                        .iter()
                        .enumerate()
                        .all(|(idx, w)| plain_word(w, start == 0 && idx == 0))
                    && (matches!(cleaned.len(), 12 | 15 | 18 | 21 | 24 | 25) || cleaned.len() == 13)
                {
                    return true;
                }
            }
        }
    }
    // Known token shapes anywhere in the text, not only at the
    // start: "token is ghp_...", quoted JSON, URLs with embedded
    // credentials and log lines are common copy sources. The
    // trailing-length check keeps a bare mention of a prefix
    // (docs, this comment) from masking.
    for prefix in [
        "ghp_",
        "gho_",
        "github_pat_",
        "sk_live_",
        "rk_live_",
        "AKIA",
        "xoxb-",
        "xoxp-",
        "AIza",
        "glpat-",
        "npm_",
        "pypi-",
        // Leap-3 additions: Shopify, Linear, Notion, Slack
        // app-level, HashiCorp Vault, DigitalOcean, Google
        // OAuth access tokens, SendGrid, age secret keys.
        // The trailing-length check below keeps bare mentions
        // of these prefixes visible, as with the originals.
        "shpat_",
        "shppa_",
        "lin_api_",
        "ntn_",
        "xapp-",
        "hvs.",
        "dop_v1_",
        "ya29.",
        "SG.",
        "AGE-SECRET-KEY-1",
        "ghu_",
        "ghs_",
        "ghr_",
        // Hugging Face, Groq, xAI, Square, Perplexity.
        "hf_",
        "gsk_",
        "xai-",
        "sq0atp-",
        "pplx-",
        // Replicate, Slack config tokens, BIP32 extended
        // private keys (xpub/zpub are public, not listed).
        "r8_",
        "xoxe.",
        "xoxa-",
        "xprv",
        // Fly.io macaroon tokens (`FlyV1 fm1_…`, `fo1_…`):
        // the two-token `FlyV1 fm1_…` form evades the
        // whole-text long-token heuristic.
        "fm1_",
        "fo1_",
        // Google OAuth client secrets, Stripe webhook
        // signing secrets and test keys, Supabase secret
        // keys (the publishable form stays visible).
        "GOCSPX-",
        "whsec_",
        "sb_secret_",
        "sk_test_",
        "rk_test_",
        "zprv",
        "yprv",
        "tprv",
        // Tailscale auth/API keys (`tskey-auth-…`,
        // `tskey-api-…`).
        "tskey-",
        // Round-14: Atlassian, GitLab service account,
        // New Relic, Shopify shared/custom, Mailgun is
        // boundary-checked below (`key-`).
        "ATATT",
        "glsa_",
        "NRAK-",
        "shpss_",
        "shpca_",
        // Nostr private key (bech32); `npub1` is public.
        "nsec1",
    ] {
        if !may(prefix) {
            continue;
        }
        // Every occurrence: a short first mention must not
        // shield a real token later in the same text.
        for (pos, _) in t.match_indices(prefix) {
            let rest = &t[pos + prefix.len()..];
            // Capped count: only >8 matters, and counting
            // a hostile run to its end per occurrence was
            // quadratic (proof19).
            let token_chars = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                .take(9)
                .count();
            if token_chars > 8 {
                return true;
            }
        }
    }
    // OpenAI-style sk-..., but not the "sk-" inside a word
    // ("task-force"): require a non-alphanumeric boundary.
    for prefix in ["sk-", "key-"] {
        if !may(prefix) {
            continue;
        }
        for (pos, _) in t.match_indices(prefix) {
            let boundary = pos == 0 || !t.as_bytes()[pos - 1].is_ascii_alphanumeric();
            let token_chars = t[pos + prefix.len()..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                .take(9)
                .count();
            if boundary && token_chars > 8 {
                return true;
            }
        }
    }
    // Telegram bot token (`123456789:AAE…`) and Discord
    // bot token (three base64url segments) embedded in
    // prose, label-free.
    for token in t.split_whitespace() {
        let token = token.trim_matches(['"', '\'', '`', ',', ';', '(', ')']);
        if let Some((id, rest)) = token.split_once(':') {
            if (8..=10).contains(&id.len())
                && id.bytes().all(|b| b.is_ascii_digit())
                && rest.starts_with("AA")
                && rest.len() >= 33
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            {
                return true;
            }
        }
        let segments: Vec<&str> = token.split('.').collect();
        if segments.len() == 3
            && segments[0].len() >= 24
            && segments[1].len() >= 6
            && segments[2].len() >= 27
            && segments.iter().all(|seg| {
                seg.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            })
            && segments[0].bytes().any(|b| b.is_ascii_digit())
            && segments[0].bytes().any(|b| b.is_ascii_uppercase())
        {
            return true;
        }
    }
    // Bare TOTP seed: whole-text base32 of seed length
    // (16 = 80-bit, 24, 32, ...) in either case, with at
    // least two digits so a plain uppercase serial stays
    // visible (proof19).
    if t.len() >= 16
        && t.len() % 8 == 0
        && (t
            .bytes()
            .all(|b| b.is_ascii_uppercase() || matches!(b, b'2'..=b'7'))
            || t.bytes()
                .all(|b| b.is_ascii_lowercase() || matches!(b, b'2'..=b'7')))
        && t.bytes().filter(|b| b.is_ascii_digit()).count() >= 2
    {
        return true;
    }
    // AWS temporary access key ids (`ASIA…`): the prefix
    // alone is an English word, so require a digit in the
    // trailing token (`ASIAPACIFIC` stays visible).
    if may("asia") {
        for (pos, _) in t.match_indices("ASIA") {
            let rest = &t[pos + 4..];
            let token: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                .take(64)
                .collect();
            if token.len() > 8 && token.bytes().any(|b| b.is_ascii_digit()) {
                return true;
            }
        }
    }
    // Other AWS access-key-id prefixes (`ABIA…` STS,
    // `ACCA…` context-specific, `AGPA…` group, `AIDA…`
    // user, `AIPA…` instance profile, `ANPA…` managed
    // policy, `ANVA…` version, `APKA…` public key,
    // `AROA…` role, `ASCA…` certificate): exactly 20
    // uppercase/digit characters with a digit, at a token
    // boundary, so ordinary uppercase words stay visible.
    for prefix in [
        "ABIA", "ACCA", "AGPA", "AIDA", "AIPA", "ANPA", "ANVA", "APKA", "AROA", "ASCA",
    ] {
        if !may(prefix) {
            continue;
        }
        for (pos, _) in t.match_indices(prefix) {
            let boundary = pos == 0 || !t.as_bytes()[pos - 1].is_ascii_alphanumeric();
            let token: String = t[pos..]
                .chars()
                .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                .take(21)
                .collect();
            if boundary && token.len() == 20 && token.bytes().any(|b| b.is_ascii_digit()) {
                return true;
            }
        }
    }
    // Facebook user access tokens (`EAACEdEose0cBA…`),
    // Alibaba Cloud access key ids (`LTAI…`) and Tencent
    // Cloud secret ids (`AKID…`): prefix plus a long
    // digit-bearing token body, so bare prefix mentions in
    // docs stay visible.
    for prefix in ["EAACEdEose0cBA", "LTAI", "AKID"] {
        for (pos, _) in t.match_indices(prefix) {
            let boundary = pos == 0 || !t.as_bytes()[pos - 1].is_ascii_alphanumeric();
            let token: String = t[pos + prefix.len()..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                .take(128)
                .collect();
            let shaped = match prefix {
                // Long specific prefix: body length is enough.
                "EAACEdEose0cBA" => token.len() > 8,
                "AKID" => {
                    token.len() >= 16
                        && token.bytes().any(|b| b.is_ascii_lowercase())
                        && token.bytes().any(|b| b.is_ascii_uppercase())
                }
                _ => token.len() > 8 && token.bytes().any(|b| b.is_ascii_digit()),
            };
            if boundary && shaped {
                return true;
            }
        }
    }
    // Google OAuth refresh tokens (`1//0g…`): the prefix
    // plus a long token body.
    if may("1//0") {
        for (pos, _) in t.match_indices("1//0") {
            let boundary = pos == 0 || !t.as_bytes()[pos - 1].is_ascii_alphanumeric();
            let token_chars = t[pos + 4..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                .take(20)
                .count();
            if boundary && token_chars >= 20 {
                return true;
            }
        }
    }
    // Authorization headers and bearer/basic credentials.
    // The separator may be a tab or colon, not only a space
    // (`Bearer\t…` in a copied header block). Require an
    // actual credential token after the scheme: prose like
    // "the bearer of this note" is not a secret.
    for scheme in ["bearer", "basic", "negotiate", "ntlm"] {
        if !may(scheme) {
            continue;
        }
        for (pos, _) in lower_early.match_indices(scheme) {
            let boundary = pos == 0 || !t.as_bytes()[pos - 1].is_ascii_alphanumeric();
            let after = &t[pos + scheme.len()..];
            if !boundary || !after.starts_with([' ', '\t', ':']) {
                continue;
            }
            let after = after.trim_start_matches([' ', '\t', ':']);
            let token_chars = after
                .chars()
                .take_while(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+' | '/' | '=')
                })
                .count();
            let token = &after[..token_chars];
            // A long pure-alpha token is also a credential:
            // prose after "bearer"/"basic" is a short word
            // ("bearer of this note", "basic training"), so
            // 20+ token chars with no digit/punctuation is
            // still key-shaped, not a sentence.
            if token_chars >= 8
                && (token_chars >= 20
                    || token.bytes().any(|b| {
                        b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=')
                    })
                    // `Bearer huntertwo` as the whole text:
                    // a plain-alpha lone token after the
                    // scheme is the credential; prose
                    // continues after the word.
                    || (scheme == "bearer"
                        && after[token_chars..]
                            .trim()
                            .trim_matches(['.', ',', ';'])
                            .is_empty()
                        && !is_placeholder_value(token)))
            {
                return true;
            }
        }
    }
    // PASETO local tokens (`v4.local.<base64url>`): the
    // version string alone (`v4.local build`) has no
    // token body and stays visible.
    for prefix in ["v1.local.", "v2.local.", "v3.local.", "v4.local."] {
        for (pos, _) in t.match_indices(prefix) {
            let token_chars = t[pos + prefix.len()..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                .take(20)
                .count();
            if token_chars >= 20 {
                return true;
            }
        }
    }
    // Oracle-thin JDBC carries credentials before the
    // `//` authority (`jdbc:oracle:thin:user/pass@//host`),
    // where the userinfo scan below cannot see them. The
    // wallet form (`thin:@//host`) has no password.
    {
        let lower = lower_early.as_str();
        for (pos, _) in lower.match_indices("jdbc:oracle:thin:") {
            let rest = &t[pos + "jdbc:oracle:thin:".len()..];
            let head = rest
                .split([' ', '\t', '\n', '"', '\''])
                .next()
                .unwrap_or(rest);
            if let Some((user, after)) = head.split_once('/') {
                if !user.is_empty() {
                    if let Some((password, _)) = after.split_once('@') {
                        if password.len() >= 3 && !is_placeholder_value(password) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    // URLs and connection strings with an embedded password:
    // scheme://user:password@host (the password is the secret,
    // even when the rest looks like an ordinary link). A bare
    // user@host (no colon in the userinfo) is not masked.
    // Password-only userinfo (`redis://:pass@host`),
    // protocol-relative URLs (`//user:pass@host`) and a
    // percent-encoded colon (`user%3Apass@host`) carry the
    // same credential.
    if may("//") {
        for (pos, _) in t.match_indices("//") {
            let rest = &t[pos + 2..];
            // Authority only: an '@' in the path/query and a port
            // colon are not userinfo (example.com:8080/@user).
            let authority = rest
                .split(['/', '?', '#', ' ', '\t', '\n', '\r', '"', '\'', '<', '>'])
                .next()
                .unwrap_or(rest);
            if let Some((userinfo, _host)) = authority.rsplit_once('@') {
                let password = userinfo
                    .split_once(':')
                    .map(|(_, password)| password)
                    .or_else(|| {
                        let lower_userinfo = userinfo.to_ascii_lowercase();
                        lower_userinfo.find("%3a").map(|at| &userinfo[at + 3..])
                    });
                if let Some(password) = password {
                    if password.len() >= 3 {
                        return true;
                    }
                } else if userinfo.len() >= 24
                    && userinfo
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                {
                    // Token-as-username (`https://<PAT>@host`):
                    // a 24+ char single-component userinfo is a
                    // credential, not a login name (`alice@host`
                    // stays visible).
                    return true;
                }
            }
        }
    }
    // Token-bearing URL paths and credential parameters,
    // bare or embedded in prose (`go
    // https://example.com/invite/abc123def456 now`): the
    // whole-text slug exemption does not apply inside a
    // sentence, and removing the exemption alone does not
    // mask a pure-alpha token (only two character
    // classes), so scan each URL-shaped token directly.
    // Plain slugs (`/invite/friends`) and short parameter
    // values (`?session=short`) stay visible.
    for token in t.split_whitespace() {
        let token = token.trim_matches(['"', '\'', '`', ',', ';', '(', ')', '<', '>', '[', ']']);
        let rest = match token.split_once("://") {
            Some((_, rest)) => rest,
            None => match token.strip_prefix("//") {
                Some(rest) => rest,
                None => continue,
            },
        };
        let path = rest.split(['?', '#']).next().unwrap_or(rest);
        let segments: Vec<&str> = path.split('/').collect();
        // Webhook URLs are credentials in themselves:
        // Slack `hooks.slack.com/services/T…/B…/<token>`
        // and Discord `/api/webhooks/<id>/<token>`, in
        // prose as much as whole-text (proof19).
        let lower_token = token.to_ascii_lowercase();
        if lower_token.contains("hooks.slack.com/services/")
            && segments
                .last()
                .is_some_and(|last| last.len() >= 16 && last.bytes().any(|b| b.is_ascii_digit()))
        {
            return true;
        }
        if (lower_token.contains("discord.com/api/webhooks/")
            || lower_token.contains("discordapp.com/api/webhooks/"))
            && segments.last().is_some_and(|last| last.len() >= 20)
        {
            return true;
        }
        for pair in segments.windows(2) {
            let value = pair[1].trim_end_matches(['.', ',', ';']);
            if matches!(
                pair[0].to_ascii_lowercase().as_str(),
                "reset"
                    | "password"
                    | "token"
                    | "secret"
                    | "session"
                    | "auth"
                    | "invite"
                    | "verify"
                    | "magic"
                    | "confirm"
                    | "unsubscribe"
                    | "activate"
                    | "claim"
            ) && credential_shaped_url_value(value)
                || (matches!(
                    pair[0].to_ascii_lowercase().as_str(),
                    // Hyphenated magic-link segments are
                    // the same bearer credential (proof19);
                    // dictionary slugs after them carry
                    // no digit and stay visible.
                    "password-reset"
                        | "reset-password"
                        | "verify-email"
                        | "confirm-email"
                        | "activate-account"
                        | "magic-link"
                        | "login"
                        | "join"
                        | "share"
                        | "download"
                ) && ((value.len() >= 8
                    && value.bytes().any(|b| b.is_ascii_digit())
                    && value.bytes().any(|b| b.is_ascii_alphabetic())
                    // Dictionary slugs (`help-article-2024`)
                    // are articles, not bearer <redacted>
                    && !value.split('-').all(|seg| {
                        !seg.is_empty()
                            && (seg.bytes().all(|b| b.is_ascii_alphabetic())
                                || seg.bytes().all(|b| b.is_ascii_digit()))
                    }))
                    // Plain-alpha bearer <redacted> (proof21):
                    // one long unbroken alphabetic token after
                    // a token-bearing segment is a credential,
                    // not a slug.
                    || (value.len() >= 18
                        && value.bytes().all(|b| b.is_ascii_alphabetic()))))
            {
                return true;
            }
        }
        // Credential-named query/fragment parameters
        // (`?session=<token>`, `#token=<token>`), pure-
        // alpha long form only: digit+letter values
        // embedded in prose are stripped by the link
        // redactors rather than refusing the whole text,
        // and a bare URL carrying one is already
        // sensitive via the slug/core rules. The
        // alpha-only form had no other detector.
        let params = rest
            .split_once('?')
            .map(|(_, query)| query)
            .into_iter()
            .chain(rest.split_once('#').map(|(_, fragment)| fragment));
        for part in params {
            for pair in part.split(['&', ';']) {
                if let Some((key, value)) = pair.split_once('=') {
                    if matches!(
                        key.to_ascii_lowercase().as_str(),
                        "key"
                            | "sig"
                            | "signature"
                            | "code"
                            | "otp"
                            | "invite"
                            | "state"
                            | "nonce"
                            | "ticket"
                            | "session"
                            | "sid"
                            | "jwt"
                            | "auth"
                            | "token"
                            | "password"
                            | "secret"
                            | "apikey"
                            | "api_key"
                            | "access_token"
                    ) && pure_alpha_long_url_value(value)
                    {
                        return true;
                    }
                }
            }
        }
        // Presigned/OAuth query secrets embedded in prose
        // (`?sig=<long>`, `?code=<long>`): the path scan
        // above never sees the query (proof19). Short
        // values (`sig=2`, `code=home`) stay visible.
        if let Some((_, query)) = token.split_once('?') {
            let query = query.split('#').next().unwrap_or(query);
            for param in query.split('&') {
                if let Some((name, value)) = param.split_once('=') {
                    let value = value.trim_end_matches(['.', ',', ';']);
                    if matches!(
                        name.to_ascii_lowercase().as_str(),
                        "sig" | "code" | "signature" | "key"
                    ) && ((value.len() >= 16
                        && value.bytes().any(|b| b.is_ascii_digit())
                        && value.bytes().any(|b| b.is_ascii_alphabetic()))
                        // Plain-alpha code on an auth path
                        // (proof21): `/magic?code=huntertwo`
                        // is a bearer link; the same parameter
                        // on a search/help path is navigation.
                        || ((name.eq_ignore_ascii_case("code")
                            || name.eq_ignore_ascii_case("key"))
                            && value.len() >= 9
                            && value.bytes().all(|b| b.is_ascii_alphabetic())
                            && segments.iter().any(|seg| {
                                matches!(
                                    seg.to_ascii_lowercase().as_str(),
                                    "magic"
                                        | "reset"
                                        | "auth"
                                        | "verify"
                                        | "confirm"
                                        | "activate"
                                        | "login"
                                        | "invite"
                                        | "magic-link"
                                        | "password-reset"
                                        | "reset-password"
                                )
                            })))
                    {
                        return true;
                    }
                }
            }
        }
    }
    // pgpass lines (`host:port:database:user:password`):
    // five colon fields with a numeric (or `*`) port and a
    // host-shaped first field. Times, ratios and MAC
    // addresses do not have this shape.
    if t.contains(':') {
        for token in t.split_whitespace() {
            let fields: Vec<&str> = token
                .trim_matches(['"', '\'', '`', ',', ';'])
                .split(':')
                .collect();
            if fields.len() == 5
                && (fields[0].contains('.') || fields[0] == "localhost" || fields[0] == "*")
                && (fields[1] == "*"
                    || (!fields[1].is_empty() && fields[1].bytes().all(|b| b.is_ascii_digit())))
                && !fields[2].is_empty()
                && !fields[3].is_empty()
                && fields[4].len() >= 4
                && fields[4] != "*"
            {
                return true;
            }
        }
    }
    // Cloud / connection-string key assignments. A bare
    // mention of the name (docs, code identifiers) is not a
    // secret; an assignment of a value is.
    for name in [
        "accountkey",
        "sharedaccesskey",
        "sharedaccesssignature",
        "client_secret",
        "private_key",
        "aws_secret_access_key",
        "refresh_token",
        "access_token",
        "private_key_id",
        "database_url",
        "connection_string",
        "master_key",
        "encryption_key",
        "signing_key",
    ] {
        if may(name) && has_secret_assignment(&lower_early, name) {
            return true;
        }
    }
    // Long hex keys (64-char hex secrets, session ids). A
    // 40-char git SHA stays visible; 48+ hex chars with both
    // digits and a-f letters is key-shaped, not prose.
    if t.len() >= 48
        && !contains_whitespace(t, ctx)
        && all_bytes(|b| b.is_ascii_hexdigit())
        && any_byte(|b| b.is_ascii_digit())
        && any_byte(|b| b.is_ascii_alphabetic())
    {
        return true;
    }
    // Long base64/base64url blobs mixing cases and digits
    // (AWS-style secret keys, session tokens). Padding or a
    // +/ character is required so long camelCase identifiers
    // and URLs are not masked.
    if t.len() >= 40
        && !contains_whitespace(t, ctx)
        && all_bytes(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
        && any_byte(|b| matches!(b, b'+' | b'/' | b'='))
        && any_byte(|b| b.is_ascii_lowercase())
        && any_byte(|b| b.is_ascii_uppercase())
        && any_byte(|b| b.is_ascii_digit())
    {
        return true;
    }
    // US SSN shape 123-45-6789 anywhere in the text (never a
    // valid area/group/serial of all zeroes or area 666;
    // those are placeholders in docs). Digit boundaries are
    // required so longer numbers/dates do not match inside.
    {
        let b = t.as_bytes();
        if b.len() >= 11 && has_digit && ctx.is_none_or(|c| c.digit_count >= 9) {
            // Candidate starts only where a separator
            // sits at offset 3 (memchr finds them);
            // walking every byte offset in debug builds
            // dominated digit-bearing large texts.
            let mut candidates: Vec<usize> = Vec::new();
            for sep in ['-', ' ', '/', '.', '\t'] {
                for (pos, _) in t.match_indices(sep) {
                    if pos >= 3 && pos + 8 <= b.len() {
                        candidates.push(pos - 3);
                    }
                }
            }
            for i in candidates {
                let w = &b[i..i + 11];
                let boundary = (i == 0 || !b[i - 1].is_ascii_digit())
                    && (i + 11 == b.len() || !b[i + 11].is_ascii_digit());
                if boundary
                    // Dashed, spaced, slashed or dotted
                    // (`123 45 6789`, `123/45/6789`,
                    // `123.45.6789` are the same SSN typed
                    // with another separator).
                    && ((w[3] == b'\t' && w[6] == b'\t')
                        || (w[3] == b'-' && w[6] == b'-')
                        || (w[3] == b' ' && w[6] == b' ')
                        || (w[3] == b'/' && w[6] == b'/')
                        || (w[3] == b'.' && w[6] == b'.'))
                    && w[0] != b'9'
                    && w.iter()
                        .enumerate()
                        .all(|(j, c)| j == 3 || j == 6 || c.is_ascii_digit())
                    && &t[i..i + 3] != "000"
                    && &t[i + 4..i + 6] != "00"
                    && &t[i + 7..i + 11] != "0000"
                    && &t[i..i + 3] != "666"
                {
                    return true;
                }
            }
        }
    }
    // Labelled bare SSN (`SSN 123456789`) and dashed UK
    // NINO (`AB-12-34-56-C`): same identifiers, other
    // punctuation. Unlabelled 9-digit numbers (order ids)
    // stay visible.
    {
        let lower = lower_early.as_str();
        for (pos, _) in lower.match_indices("ssn") {
            let rest = t[pos + 3..].trim_start_matches([' ', '\t', ':', '#']);
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.len() == 9
                && &digits[..3] != "000"
                && &digits[..3] != "666"
                && digits.as_bytes()[0] != b'9'
                && &digits[3..5] != "00"
                && &digits[5..] != "0000"
            {
                return true;
            }
        }
        let b = t.as_bytes();
        if b.len() >= 13 {
            for i in 0..=b.len() - 13 {
                let w = &b[i..i + 13];
                let boundary = (i == 0 || !b[i - 1].is_ascii_alphanumeric())
                    && (i + 13 == b.len() || !b[i + 13].is_ascii_alphanumeric());
                if boundary
                    && w[0].is_ascii_uppercase()
                    && w[1].is_ascii_uppercase()
                    && matches!(w[2], b'-' | b' ' | b'\t')
                    && w[2] == w[5]
                    && w[2] == w[8]
                    && w[2] == w[11]
                    && [3, 4, 6, 7, 9, 10].iter().all(|&j| w[j].is_ascii_digit())
                    && w[12].is_ascii_uppercase()
                    && !matches!(&t[i..i + 2], "BG" | "GB" | "NK" | "KN" | "TN" | "NT" | "ZZ")
                {
                    return true;
                }
            }
        }
    }
    // JWT anywhere in the text: three base64url segments,
    // header starts with eyJ, each segment non-trivial.
    if may("eyj") {
        let mut jwt_skip_until = 0usize;
        for (pos, _) in t.match_indices("eyJ") {
            if pos < jwt_skip_until {
                continue;
            }
            // Bounded byte scan, no allocation: collecting the
            // token to end-of-run per occurrence was quadratic
            // on `eyJ` repeats (proof19). Occurrences inside
            // an already-scanned run are skipped entirely.
            let bytes = t.as_bytes();
            let mut segment_lens = [0usize; 4];
            let mut segments = 1usize;
            let mut at = pos;
            while at < bytes.len() && at - pos <= 8_192 {
                let b = bytes[at];
                if b == b'.' {
                    segments += 1;
                    if segments > 3 {
                        break;
                    }
                } else if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_') {
                    if segments <= 3 {
                        segment_lens[segments - 1] += 1;
                    }
                } else {
                    break;
                }
                at += 1;
            }
            jwt_skip_until = at;
            if segments == 3 && segment_lens[..3].iter().all(|len| *len >= 8) {
                return true;
            }
        }
    }
    // IBAN anywhere in the text (spaced groups or compact),
    // validated by the ISO 13616 mod-97 check so random
    // uppercase codes stay visible.
    // An IBAN carries a digit pair (`CCdd`); without
    // one the candidate walk cannot match.
    if has_digit && ctx.is_none_or(|c| c.digit_pair && c.letter_digit) && contains_iban(t) {
        return true;
    }
    // Credit-card-like anywhere: a run of digit groups
    // (spaces/dashes between groups) totalling 13-19 digits
    // and Luhn-valid. Group boundaries keep dates and phone
    // numbers from combining into a false card.
    if has_digit && ctx.is_none_or(|c| c.digit_count >= 13) && contains_card_number(t) {
        return true;
    }
    // Long single token with mixed character classes: likely a
    // password or API key rather than a word.
    // A long lowercase hyphenated slug (many short word
    // segments) is a title, not a token: slugifying a
    // benign sentence must not become "sensitive".
    let slug_shaped = t.len() >= 20
        && all_bytes(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && {
            let segments: Vec<&str> = t.split('-').collect();
            segments.len() >= 6
                && segments
                    .iter()
                    .all(|seg| !seg.is_empty() && seg.len() <= 12)
                && segments
                    .iter()
                    .filter(|seg| seg.bytes().all(|b| b.is_ascii_alphabetic()))
                    .count()
                    >= 4
        };
    // A plain code call with a short plain-word argument
    // (`db.getSiblingDB("app")`) is code, not a token:
    // no secret marker in the callee and the argument is
    // a short lowercase word. A credential-shaped or
    // secret-named call keeps the rule.
    let code_call_shaped = {
        let callee_ok = t.split('(').next().is_some_and(|callee| {
            !callee.is_empty()
                && (ctx.is_some_and(|c| {
                    c.present_all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'$' | b'(')
                    })
                }) || callee
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '$')))
                // Marker absence in the whole text proves
                // absence in the callee; otherwise the
                // exact callee check decides.
                && (ctx.is_some_and(|c| !c.may_contain_any(SECRET_MARKERS))
                    || !has_secret_marker(callee))
        });
        let arg_ok = t
            .split_once("(\"")
            .and_then(|(_, rest)| rest.strip_suffix("\")"))
            .is_some_and(|arg| {
                !arg.is_empty() && arg.len() <= 16 && arg.bytes().all(|b| b.is_ascii_lowercase())
            });
        callee_ok && arg_ok
    };
    // An /etc/passwd line (`bob:x:1000:1000:Bob:/home/bob:
    // /bin/bash`) is a long mixed token to the rule below
    // but its password field is the `x` placeholder; a
    // shadow line carries a hash there and keeps the rule
    // (and the crypt-hash detectors).
    let passwd_shaped = {
        let fields: Vec<&str> = t.split(':').collect();
        fields.len() == 7
            && matches!(fields[1], "x" | "*" | "!" | "")
            && !fields[2].is_empty()
            && fields[2].bytes().all(|b| b.is_ascii_digit())
            && !fields[3].is_empty()
            && fields[3].bytes().all(|b| b.is_ascii_digit())
            && fields[5].starts_with('/')
            && fields[6].starts_with('/')
    };
    if !slug_shaped
        && !plain_url_slug(t)
        && !code_call_shaped
        && !passwd_shaped
        && !contains_whitespace(t, ctx)
        && t.len() >= 20
    {
        let classes = [
            any_byte(|b| b.is_ascii_lowercase()),
            any_byte(|b| b.is_ascii_uppercase()),
            any_byte(|b| b.is_ascii_digit()),
            // Non-alphanumeric in the trimmed text: with
            // an ASCII context, margin whitespace is the
            // only non-alphanumeric that may sit outside
            // the trim, so present-set decides exactly.
            match ctx {
                Some(c) if c.is_ascii => {
                    c.present_any(|b| !b.is_ascii_alphanumeric() && !b.is_ascii_whitespace())
                }
                _ => t.bytes().any(|b| !b.is_ascii_alphanumeric()),
            },
        ];
        if classes.iter().filter(|c| **c).count() >= 3 {
            return true;
        }
    }
    // key = value shapes with secret-ish names. The name
    // must be a whole word followed by an assignment, so
    // "secretary: ..." and "tokenizer = ..." stay visible
    // while "password: hunter2" in a long log still masks.
    for name in [
        "password",
        "passphrase",
        "passwd",
        "api_key",
        "apikey",
        "api-key",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "authorization",
        "secret",
        "token",
        "credential",
        "session_id",
        "sessionid",
    ] {
        if may(name) && has_secret_assignment(&lower_early, name) {
            return true;
        }
    }
    false
}

/// True when `name` appears in lowercased `lower` as a whole
/// word or as the final `_`-separated component of an
/// identifier (`DB_PASSWORD=...`, `oauth_client_secret=...`)
/// followed by an optional quote and `=`/`:` plus a
/// non-empty value. The after-name assignment check is what
/// keeps `secretary:` / `tokenizer =` / `password_hint=`
/// visible: there the name is a prefix, not the whole final
/// component.
fn has_secret_assignment(lower: &str, name: &str) -> bool {
    for (pos, _) in lower.match_indices(name) {
        let before_ok = pos == 0 || !matches!(lower.as_bytes()[pos - 1], b'a'..=b'z' | b'0'..=b'9');
        if !before_ok {
            continue;
        }
        let rest = lower[pos + name.len()..].trim_start_matches(['"', '\'', ' ', '\t']);
        // `=`, `:`, and the `:=` / `=>` spellings.
        let Some(value) = rest
            .strip_prefix(":=")
            .or_else(|| rest.strip_prefix("=>"))
            .or_else(|| rest.strip_prefix('='))
            .or_else(|| rest.strip_prefix(':'))
        else {
            continue;
        };
        // A value must follow on the same line (not just
        // punctuation/closing quotes). Marker-first YAML/TOML shapes
        // count too: block scalars (`|`, `>`), anchors and
        // aliases (`&`, `*`), tags (`!`) and flow values
        // (`[`, `{`) all put a non-alphanumeric before the
        // secret, and requiring an alphanumeric first
        // character let every one of them through.
        let (same_line, following) = match value.split_once('\n') {
            Some((line, rest)) => (line, Some(rest)),
            None => (value, None),
        };
        let value = same_line.trim().trim_start_matches(['"', '\'']);
        // References/placeholders are not secrets:
        // `${TOKEN}`, `$(TOKEN)` and JSON-object/array
        // values (`"apiKey": {"type": ...}` — any real
        // secret inside is caught by its own assignment).
        // `value` is lowercased. Null/boolean/redacted
        // placeholders (`token: null`) are not secrets.
        let first_token = value
            .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '}' | ']' | ')'))
            .next()
            .unwrap_or("")
            .trim_matches(['"', '\'', '`']);
        let placeholder = value.starts_with("${")
            || value.starts_with("$(")
            || value.starts_with("{\"")
            || value.starts_with("{'")
            || value.starts_with("[\"")
            || value.starts_with("['")
            || value == "{}"
            || value == "[]"
            || matches!(
                first_token,
                "null"
                    | "none"
                    | "nil"
                    | "true"
                    | "false"
                    | "<redacted>"
                    | "redacted"
                    | "changeme"
                    | "example"
                    | "placeholder"
                    | "your-password"
                    | "your_password"
            )
            || (!first_token.is_empty() && first_token.chars().all(|c| c == '*'))
            // Scheme-only or scheme-plus-placeholder values
            // (`Authorization: Bearer`, `Authorization:
            // Bearer <redacted> are explained…`) carry no
            // credential. A real token after the scheme, or
            // a credential-shaped token later on the line,
            // still counts.
            || (first_token == "digest"
                && value
                    .split_whitespace()
                    .nth(1)
                    .is_some_and(|second| second.contains('='))
                && !value.to_ascii_lowercase().contains("response="))
            || (matches!(
                first_token,
                "bearer" | "basic" | "token" | "apikey" | "api-key" | "digest"
            ) && {
                let mut parts = value.split_whitespace();
                let _scheme = parts.next();
                match parts.next() {
                    None => true,
                    Some(second) => {
                        let second = second.trim_matches(['"', '\'', '`', ',', ';']);
                        let second_placeholder = matches!(
                            second,
                            "<redacted>"
                                | "redacted"
                                | "null"
                                | "none"
                                | "changeme"
                                | "example"
                                | "placeholder"
                                | "your-token"
                                | "your_token"
                        ) || is_placeholder_value(second)
                            || second.starts_with("${")
                            || second.starts_with("$(")
                            || second.starts_with("{{")
                            || (!second.is_empty() && second.chars().all(|c| c == '*'));
                        second_placeholder
                            && !parts.any(|later| {
                                let later =
                                    later.trim_matches(['"', '\'', '`', ',', ';', '}', ']']);
                                later.len() >= 20
                                    || (later.len() >= 12
                                        && later.bytes().any(|b| {
                                            b.is_ascii_digit()
                                                || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/')
                                        }))
                            })
                    }
                }
            });
        if !placeholder
            && value.chars().next().is_some_and(|c| {
                c.is_alphanumeric()
                    || matches!(c, '<' | '*' | '_' | '-' | '|' | '>' | '&' | '!' | '[' | '{')
            })
        {
            return true;
        }
        if !value.is_empty() {
            continue;
        }
        // Empty same-line value: the assigned value may sit
        // on the following line (YAML nested scalar, JSON
        // pretty-printing). It counts only when that line
        // is indented or quoted and is not itself a
        // `key:`/`key=` line, so a bare `password:` label
        // followed by the next field stays visible.
        let Some(following) = following else { continue };
        for line in following.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let trimmed = line.trim();
            let bare = trimmed.trim_start_matches(['"', '\'']);
            let key_like = {
                let head: String = bare
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                    .collect();
                !head.is_empty()
                    && bare[head.len()..]
                        .trim_start_matches(['"', '\'', ' ', '\t'])
                        .starts_with([':', '='])
            };
            if !key_like
                && bare
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_alphanumeric() || matches!(c, '<' | '*' | '_' | '-'))
            {
                return true;
            }
            break;
        }
    }
    false
}

/// IBAN (ISO 13616) anywhere in `t`: two-letter country code
/// from a known set, two check digits, then 11-30
/// alphanumeric BBAN characters, optionally space-grouped.
/// The mod-97 remainder must be 1, which keeps lookalike
/// order/reference codes (a 1-in-97 accident at worst, and
/// only for known country codes) from masking.
/// Grouped product/license key shape: 4-5 groups of five
/// uppercase alphanumerics joined by dashes
/// (`ABCDE-FGHIJ-KLMNO-PQRST-UVWXY`). Distinctive enough
/// to mask bare; UUIDs (8-4-4-4-12 hex) do not match.
pub(crate) fn is_grouped_product_key(token: &str) -> bool {
    let token = token.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
    let groups: Vec<&str> = token.split('-').collect();
    (4..=5).contains(&groups.len())
        && groups.iter().all(|g| {
            g.len() == 5
                && g.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        })
        && groups
            .iter()
            .any(|g| g.bytes().any(|b| b.is_ascii_uppercase()))
}

fn contains_iban(t: &str) -> bool {
    #[rustfmt::skip]
    const COUNTRIES: &[&str] = &[
        "AD", "AE", "AL", "AT", "AZ", "BA", "BE", "BG", "BH", "BR", "BY", "CH", "CR", "CY", "CZ",
        "DE", "DJ", "DK", "DO", "EE", "EG", "ES", "FI", "FO", "FR", "GB", "GE", "GI", "GL", "GR",
        "GT", "HR", "HU", "IE", "IL", "IQ", "IS", "IT", "JO", "KW", "KZ", "LB", "LC", "LI", "LT",
        "LU", "LV", "LY", "MC", "MD", "ME", "MK", "MR", "MT", "MU", "NL", "NO", "PK", "PL", "PS",
        "PT", "QA", "RO", "RS", "SA", "SC", "SD", "SE", "SI", "SK", "SM", "SO", "ST", "SV", "TL",
        "TN", "TR", "UA", "VA", "VG", "XK",
    ];
    let bytes = t.as_bytes();
    let mut i = 0;
    while i + 15 <= bytes.len() {
        // Candidate start: CCdd at a token boundary.
        let boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        // IBANs are canonically uppercase, but a lowercased
        // copy is the same account; the country list plus
        // mod-97 keep prose from matching.
        let country = [
            bytes.get(i).map(|b| b.to_ascii_uppercase()),
            bytes.get(i + 1).map(|b| b.to_ascii_uppercase()),
        ];
        if !boundary
            || !bytes[i].is_ascii_alphabetic()
            || !bytes[i + 1].is_ascii_alphabetic()
            || !bytes[i + 2].is_ascii_digit()
            || !bytes[i + 3].is_ascii_digit()
            || !country
                .iter()
                .all(|b| b.is_some_and(|b| b.is_ascii_uppercase()))
            || !COUNTRIES.contains(
                &std::str::from_utf8(&[country[0].unwrap_or(b' '), country[1].unwrap_or(b' ')])
                    .unwrap_or(""),
            )
        {
            i += 1;
            continue;
        }
        // Collect the compact form: alphanumerics and single
        // spaces between groups, at most 34 significant chars.
        let mut compact = String::new();
        let mut j = i;
        while j < bytes.len() && compact.len() < 34 {
            let b = bytes[j];
            if b.is_ascii_alphanumeric() {
                compact.push(b.to_ascii_uppercase() as char);
                j += 1;
            } else if matches!(b, b' ' | b'-' | b'.' | b'\t' | b'\n' | b'\r')
                && compact.len() >= 4
                && (bytes.get(j + 1).is_some_and(|n| n.is_ascii_alphanumeric())
                    // A two-character separator (`\r\n`,
                    // double space) is one group break;
                    // mod-97 still decides.
                    || (bytes
                        .get(j + 1)
                        .is_some_and(|n| matches!(n, b' ' | b'-' | b'\t' | b'\n' | b'\r'))
                        && bytes.get(j + 2).is_some_and(|n| n.is_ascii_alphanumeric())))
            {
                j += 1; // group separator
            } else {
                break;
            }
        }
        // Try every plausible length: the longest valid IBAN
        // wins, shorter prefixes are tried so a trailing
        // reference group does not hide a real IBAN.
        let mut len = compact.len();
        while len >= 15 {
            if iban_mod97_valid(&compact[..len]) {
                return true;
            }
            len -= 1;
        }
        i += 1;
    }
    false
}

fn iban_mod97_valid(compact: &str) -> bool {
    // Rearranged: BBAN + country + check digits, letters as
    // A=10..Z=35; remainder computed incrementally so no
    // big-integer is needed.
    let mut remainder: u32 = 0;
    for c in compact[4..].chars().chain(compact[..4].chars()) {
        match c {
            '0'..='9' => remainder = (remainder * 10 + (c as u32 - '0' as u32)) % 97,
            'A'..='Z' => {
                let value = c as u32 - 'A' as u32 + 10;
                remainder = (remainder * 100 + value) % 97;
            }
            _ => return false,
        }
    }
    remainder == 1
}

/// Luhn-valid 13-19 digit card number as digit groups
/// separated by single spaces or dashes, anywhere in `t`.
fn contains_card_number(t: &str) -> bool {
    // Collect (digit-group) runs: groups of digits joined by
    // one space or dash, not glued to other digits/letters.
    let bytes = t.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() || (i > 0 && bytes[i - 1].is_ascii_alphanumeric()) {
            i += 1;
            continue;
        }
        // Maximal group sequence starting here.
        let mut groups: Vec<(usize, usize, u8)> = Vec::new(); // ranges + separator before
        let mut j = i;
        let mut sep_before = 0u8;
        loop {
            let start = j;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            groups.push((start, j, sep_before));
            // One separator then another digit group?
            // Colon/slash/tab/double-space groupings are
            // the same card typed with another separator;
            // Luhn plus the 13-19 digit window keep
            // times, dates and ratios from matching.
            let sep_len = if j + 1 < bytes.len()
                && matches!(
                    bytes[j],
                    b' ' | b'-' | b'.' | b'_' | b':' | b'/' | b'\t' | b'\n' | b'\r'
                )
                && bytes[j + 1].is_ascii_digit()
            {
                1
            } else if j + 2 < bytes.len()
                && ((bytes[j] == b' ' && bytes[j + 1] == b' ')
                    // CRLF is one line-break separator.
                    || (bytes[j] == b'\r' && bytes[j + 1] == b'\n'))
                && bytes[j + 2].is_ascii_digit()
            {
                2
            } else {
                0
            };
            if sep_len > 0 {
                // Normalise tab/double-space to space: a
                // card uses one separator throughout, so
                // CIDR/IP dotted-slash runs cannot combine.
                sep_before = match bytes[j] {
                    b'\t' | b'\n' | b'\r' | b' ' => b' ',
                    other => other,
                };
                j += sep_len;
                continue;
            }
            break;
        }
        // Any window of consecutive groups totalling 13-19
        // digits, Luhn-valid, with group shapes a card uses
        /// (no group longer than 8, at most 10 groups so
        // pair-grouped cards count).
        for a in 0..groups.len() {
            let mut digits = String::new();
            for b in a..groups.len().min(a + 10) {
                let (gs, ge, sep) = groups[b];
                if ge - gs > 8 {
                    break;
                }
                // One separator throughout the window, and
                // pair-grouped windows (>5 groups) are
                // uniformly two-digit groups: numeric
                // series and CIDR runs do not combine.
                if b > a && sep != groups[a + 1].2 {
                    break;
                }
                if b - a >= 5 && groups[a..=b].iter().any(|(s0, e0, _)| e0 - s0 != 2) {
                    break;
                }
                digits.push_str(&t[gs..ge]);
                if digits.len() > 19 {
                    break;
                }
                if digits.len() >= 13 && luhn_valid(&digits) {
                    // A single unseparated group must not be
                    // part of a longer alphanumeric token.
                    let end = groups[b].1;
                    if end == bytes.len() || !bytes[end].is_ascii_alphanumeric() {
                        return true;
                    }
                }
            }
        }
        i = groups.last().map(|g| g.1).unwrap_or(i + 1);
    }
    false
}

fn luhn_valid(digits: &str) -> bool {
    let mut sum = 0u32;
    for (i, c) in digits.chars().rev().enumerate() {
        let mut d = c.to_digit(10).unwrap_or(0);
        if i % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    sum % 10 == 0
}

#[derive(Clone, Debug, PartialEq)]
pub enum AddOutcome {
    Added(u64),
    /// Same text already present; moved to front.
    Deduped(u64),
    Rejected(String),
}

pub const MAX_ENTRY_BYTES: usize = 256 * 1024;
pub const DEFAULT_CAP: usize = 200;
/// Default ceiling on the total text bytes held by
/// *unpinned* entries. The count cap alone allows
/// 200 x 256 KiB (~50 MiB) of unpinned text; this budget
/// keeps memory and the on-disk store bounded well inside
/// the persistence load limit. Pinned entries are exempt,
/// exactly as they are from the count cap.
pub const DEFAULT_BYTE_BUDGET: usize = 16 * 1024 * 1024;

#[derive(Clone)]
pub struct History {
    /// Newest first.
    pub entries: Vec<Entry>,
    pub cap: usize,
    /// Ceiling on unpinned text bytes (see
    /// [`DEFAULT_BYTE_BUDGET`]); enforced whenever entries
    /// are added or loaded, oldest unpinned first.
    pub byte_budget: usize,
    next_id: u64,
}

/// Hand-written `Debug`: a history dump must not print
/// every entry's text (see `Entry`'s `Debug`). Counts and
/// caps only.
impl std::fmt::Debug for History {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("History")
            .field("entries", &self.entries.len())
            .field("cap", &self.cap)
            .field("byte_budget", &self.byte_budget)
            .finish()
    }
}

impl Default for History {
    fn default() -> Self {
        Self::new(DEFAULT_CAP)
    }
}

impl History {
    pub fn new(cap: usize) -> Self {
        Self {
            entries: Vec::new(),
            cap: cap.max(1),
            byte_budget: DEFAULT_BYTE_BUDGET,
            next_id: 1,
        }
    }

    /// Set the unpinned byte budget and enforce it now.
    /// Clamped to at least one maximum-size entry, so the
    /// newest entry can always be held. Returns how many
    /// entries were dropped to fit.
    pub fn set_byte_budget(&mut self, byte_budget: usize) -> usize {
        self.byte_budget = byte_budget.max(MAX_ENTRY_BYTES);
        let before = self.entries.len();
        self.enforce_cap();
        before - self.entries.len()
    }

    /// Text bytes held by unpinned entries (the quantity
    /// `byte_budget` bounds). Sensitive entries count: they
    /// occupy memory even though they are never persisted.
    pub fn unpinned_bytes(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| !e.pinned)
            .fold(0usize, |acc, e| acc.saturating_add(e.text.len()))
    }

    pub fn add(&mut self, text: &str, source: Source, now_unix: i64) -> AddOutcome {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return AddOutcome::Rejected("clipboard text is empty".into());
        }
        if text.len() > MAX_ENTRY_BYTES {
            return AddOutcome::Rejected(format!(
                "entry is {} KB; the limit is {} KB",
                text.len() / 1024,
                MAX_ENTRY_BYTES / 1024
            ));
        }
        if let Some(pos) = self.entries.iter().position(|e| e.text == text) {
            let mut entry = self.entries.remove(pos);
            entry.created_unix = now_unix;
            entry.source = source;
            // A hand-built copy may carry a cleared flag or a
            // wrong kind; re-copying must not resurrect it
            // unmasked.
            entry.sensitive = entry.sensitive || looks_sensitive(&entry.text);
            entry.kind = classify(&entry.text);
            let id = entry.id;
            self.entries.insert(0, entry);
            return AddOutcome::Deduped(id);
        }
        // Allocate an unused id, never 0 or u64::MAX (the
        // saturating insert path can leave next_id at MAX;
        // issuing it would overflow on the next add).
        let mut id = self.next_id.max(1);
        while id != u64::MAX && self.entries.iter().any(|e| e.id == id) {
            id += 1;
        }
        if id == u64::MAX {
            return AddOutcome::Rejected("clipboard id space exhausted".into());
        }
        self.next_id = id + 1;
        self.entries.insert(
            0,
            Entry {
                id,
                text: text.to_string(),
                kind: classify(text),
                pinned: false,
                created_unix: now_unix,
                source,
                sensitive: looks_sensitive(text),
                copy_count: 0,
            },
        );
        self.enforce_cap();
        AddOutcome::Added(id)
    }

    /// Insert a fully-formed entry (persistence/demo load).
    /// Invalid entries are refused rather than trusted: empty
    /// or oversized text, a zero/duplicate id, or text that is
    /// already present (the existing copy absorbs the pin and
    /// the larger copy count, mirroring `add`'s dedupe). This
    /// keeps a hand-edited or corrupt store from breaking the
    /// id/text uniqueness the rest of the model relies on.
    pub fn insert_entry(&mut self, mut entry: Entry) {
        // Never trust a stored flag: re-detect so a hand-edited
        // or legacy store cannot smuggle a secret in unmasked.
        entry.sensitive = entry.sensitive || looks_sensitive(&entry.text);
        entry.kind = classify(&entry.text);
        if entry.id == 0
            || entry.text.trim().is_empty()
            || entry.text.len() > MAX_ENTRY_BYTES
            || self.entries.iter().any(|e| e.id == entry.id)
        {
            return;
        }
        self.next_id = self.next_id.max(entry.id.saturating_add(1));
        if let Some(existing) = self.entries.iter_mut().find(|e| e.text == entry.text) {
            existing.pinned |= entry.pinned;
            existing.copy_count = existing.copy_count.max(entry.copy_count);
            existing.sensitive |= entry.sensitive;
            return;
        }
        self.entries.push(entry);
        self.sort_newest_first();
        self.enforce_cap();
    }

    /// Bulk-load fully-formed entries (store recovery): one
    /// sort and one cap pass instead of `insert_entry` per
    /// entry. Newest copy wins each id and each exact text;
    /// a dropped duplicate still contributes its pin and copy
    /// count to the survivor. Returns how many entries were
    /// dropped as duplicates (invalid entries are dropped
    /// silently, as in `insert_entry`).
    pub fn load_entries(&mut self, entries: Vec<Entry>) -> usize {
        let mut incoming: Vec<Entry> = entries
            .into_iter()
            .filter(|e| e.id != 0 && !e.text.trim().is_empty() && e.text.len() <= MAX_ENTRY_BYTES)
            .map(|mut e| {
                e.sensitive = e.sensitive || looks_sensitive(&e.text);
                e.kind = classify(&e.text);
                e
            })
            .collect();
        // Newest first; id breaks ties so the result does not
        // depend on file order for same-second entries.
        incoming.sort_by(|a, b| b.created_unix.cmp(&a.created_unix).then(b.id.cmp(&a.id)));
        // Hash indexes keep a full-store load linear; the
        // naive per-entry scan is quadratic at the store
        // bound (5,000 entries, most of them pinned-exempt).
        let mut index_by_id: std::collections::HashMap<u64, usize> = self
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| (e.id, i))
            .collect();
        let mut index_by_text: std::collections::HashMap<String, usize> = self
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| (e.text.clone(), i))
            .collect();
        let mut duplicates = 0;
        for entry in incoming {
            self.next_id = self.next_id.max(entry.id.saturating_add(1));
            if let Some(&index) = index_by_id.get(&entry.id) {
                // Same id, dropped copy still contributes its
                // pin/copy count/sensitivity to the survivor,
                // exactly as a same-text duplicate does.
                let existing = &mut self.entries[index];
                existing.pinned |= entry.pinned;
                existing.copy_count = existing.copy_count.max(entry.copy_count);
                existing.sensitive |= entry.sensitive;
                duplicates += 1;
                continue;
            }
            if let Some(&index) = index_by_text.get(&entry.text) {
                let existing = &mut self.entries[index];
                existing.pinned |= entry.pinned;
                existing.copy_count = existing.copy_count.max(entry.copy_count);
                existing.sensitive |= entry.sensitive;
                duplicates += 1;
                continue;
            }
            index_by_text.insert(entry.text.clone(), self.entries.len());
            index_by_id.insert(entry.id, self.entries.len());
            self.entries.push(entry);
        }
        self.sort_newest_first();
        self.enforce_cap();
        duplicates
    }

    fn sort_newest_first(&mut self) {
        // Comparator form, not `-created_unix`: a corrupt
        // store can carry i64::MIN, which would overflow.
        self.entries
            .sort_by(|a, b| b.created_unix.cmp(&a.created_unix).then(b.id.cmp(&a.id)));
    }

    fn enforce_cap(&mut self) {
        // Pinned entries are exempt from both bounds; drop
        // oldest unpinned first. Entries are newest-first,
        // so excess unpinned entries are the last ones; one
        // linear pass (bulk load can arrive thousands over).
        let unpinned = self.entries.iter().filter(|e| !e.pinned).count();
        // `cap` is a public field: a hand-built zero cap
        // must not evict the entry `add` just reported.
        let mut excess = unpinned.saturating_sub(self.cap.max(1));
        let mut drop = vec![false; self.entries.len()];
        for (index, entry) in self.entries.iter().enumerate().rev() {
            if excess == 0 {
                break;
            }
            if !entry.pinned {
                drop[index] = true;
                excess -= 1;
            }
        }
        // Byte budget: same oldest-unpinned-first order for
        // whatever the count cap left behind.
        let budget = self.byte_budget.max(MAX_ENTRY_BYTES);
        let mut bytes: usize = self
            .entries
            .iter()
            .zip(&drop)
            .filter(|(e, dropped)| !e.pinned && !**dropped)
            .map(|(e, _)| e.text.len())
            .sum();
        if bytes > budget {
            for (index, entry) in self.entries.iter().enumerate().rev() {
                if bytes <= budget {
                    break;
                }
                if !entry.pinned && !drop[index] {
                    drop[index] = true;
                    bytes -= entry.text.len();
                }
            }
        }
        if drop.iter().any(|d| *d) {
            let mut index = 0;
            self.entries.retain(|_| {
                let keep = !drop[index];
                index += 1;
                keep
            });
        }
    }

    pub fn get(&self, id: u64) -> Option<&Entry> {
        self.entries.iter().find(|e| e.id == id)
    }

    pub fn toggle_pin(&mut self, id: u64) -> Option<bool> {
        let entry = self.entries.iter_mut().find(|e| e.id == id)?;
        entry.pinned = !entry.pinned;
        let pinned = entry.pinned;
        if !pinned {
            // Unpinning can put history over cap; restore the
            // invariant now instead of at the next add.
            self.enforce_cap();
        }
        Some(pinned)
    }

    pub fn delete(&mut self, id: u64) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.id != id);
        self.entries.len() != before
    }

    /// Clear everything except pinned entries. Returns removed.
    pub fn clear_unpinned(&mut self) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| e.pinned);
        before - self.entries.len()
    }

    pub fn clear_all(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        n
    }

    /// Remove every sensitive entry (pinned or not): the
    /// "panic button" for secrets copied by mistake. Returns
    /// how many were removed.
    pub fn clear_sensitive(&mut self) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| !e.is_sensitive());
        before - self.entries.len()
    }

    pub fn sensitive_count(&self) -> usize {
        self.entries.iter().filter(|e| e.is_sensitive()).count()
    }

    pub fn record_copy(&mut self, id: u64) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.id == id) {
            e.copy_count = e.copy_count.saturating_add(1);
        }
    }

    /// Search: whitespace-separated terms, AND semantics,
    /// Unicode case-insensitive substring over text and kind
    /// label, plus `"quoted phrases"`, `-exclude` terms,
    /// `#pin`, `kind:url` (also `kind:color`),
    /// `source:manual`, and the metadata filters
    /// `before:YYYY-MM-DD`, `after:YYYY-MM-DD` (UTC day
    /// boundaries; `after:` is inclusive, `before:` is
    /// exclusive, so the pair partitions history),
    /// `mincopies:N`, `minbytes:N`, `maxbytes:N` and
    /// `minlines:N` — the same grammar as
    /// `search_ranked`, minus fuzzy matching. Sensitive text
    /// is not searched (only its kind label), so a query
    /// cannot probe secret contents.
    pub fn search(&self, query: &str) -> Vec<&Entry> {
        let (phrases, terms) = parse_query(query);
        // Refuse absurd queries outright rather than
        // silently dropping terms (which would widen an
        // AND search) or scanning entries x terms without
        // bound.
        if phrases.len() + terms.len() > 64 {
            return Vec::new();
        }
        self.entries
            .iter()
            .filter(|entry| {
                let lower = if entry.is_sensitive() {
                    String::new()
                } else {
                    entry.text.to_lowercase()
                };
                terms
                    .iter()
                    .all(|term| term_score(entry, &lower, term, false).is_some())
                    && phrases
                        .iter()
                        .all(|phrase| !entry.is_sensitive() && lower.contains(phrase.as_str()))
            })
            .collect()
    }

    pub fn count_kind(&self, kind: EntryKind) -> usize {
        self.entries.iter().filter(|e| e.kind == kind).count()
    }
    pub fn pinned_count(&self) -> usize {
        self.entries.iter().filter(|e| e.pinned).count()
    }
}

/// Retention policy for `History::prune_expired`. Ages in
/// seconds; `None` means keep forever. Sensitive entries get
/// their own (usually much shorter) limit because they are
/// never persisted and should not linger in memory either.
/// Pinned entries are exempt unless `expire_pinned` is set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionPolicy {
    pub max_age_secs: Option<i64>,
    pub sensitive_max_age_secs: Option<i64>,
    pub expire_pinned: bool,
}

impl Default for RetentionPolicy {
    /// 30 days for ordinary entries, 1 hour for sensitive.
    fn default() -> Self {
        Self {
            max_age_secs: Some(30 * 86_400),
            sensitive_max_age_secs: Some(3600),
            expire_pinned: false,
        }
    }
}

/// History statistics for the detail/status area. Byte counts
/// are of stored text; sensitive entries contribute counts
/// only, never content.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HistoryStats {
    pub total: usize,
    pub pinned: usize,
    pub sensitive: usize,
    pub total_bytes: usize,
    /// Unpinned text bytes, against `byte_budget`.
    pub unpinned_bytes: usize,
    pub byte_budget: usize,
    pub total_copies: u32,
}

impl History {
    /// Remove entries older than the policy allows. Returns
    /// how many were removed. Future-dated entries (clock
    /// skew) are kept.
    pub fn prune_expired(&mut self, now_unix: i64, policy: RetentionPolicy) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| {
            if e.pinned && !policy.expire_pinned {
                return true;
            }
            let limit = if e.is_sensitive() {
                policy.sensitive_max_age_secs
            } else {
                policy.max_age_secs
            };
            match limit {
                // Saturating: corrupt i64-extreme timestamps
                // must not overflow; a negative limit behaves
                // as zero rather than expiring the future.
                Some(max_age) => now_unix.saturating_sub(e.created_unix) <= max_age.max(0),
                None => true,
            }
        });
        before - self.entries.len()
    }

    /// Explicit pin/unpin (vs toggle). Returns the new state.
    pub fn set_pin(&mut self, id: u64, pinned: bool) -> Option<bool> {
        let entry = self.entries.iter_mut().find(|e| e.id == id)?;
        entry.pinned = pinned;
        if !pinned {
            self.enforce_cap();
        }
        Some(pinned)
    }

    /// Entries with pinned first, each group newest-first
    /// (the stored order within a group is preserved).
    pub fn pinned_first(&self) -> Vec<&Entry> {
        let mut out: Vec<&Entry> = self.entries.iter().filter(|e| e.pinned).collect();
        out.extend(self.entries.iter().filter(|e| !e.pinned));
        out
    }

    /// Most-copied entries first (ties: newest first).
    pub fn most_copied(&self, limit: usize) -> Vec<&Entry> {
        let mut out: Vec<&Entry> = self.entries.iter().collect();
        out.sort_by(|a, b| {
            b.copy_count
                .cmp(&a.copy_count)
                .then(b.created_unix.cmp(&a.created_unix))
        });
        out.truncate(limit);
        out
    }

    pub fn stats(&self) -> HistoryStats {
        HistoryStats {
            total: self.entries.len(),
            pinned: self.pinned_count(),
            sensitive: self.sensitive_count(),
            total_bytes: self
                .entries
                .iter()
                .fold(0usize, |acc, e| acc.saturating_add(e.text.len())),
            unpinned_bytes: self.unpinned_bytes(),
            byte_budget: self.byte_budget.max(MAX_ENTRY_BYTES),
            total_copies: self
                .entries
                .iter()
                .fold(0u32, |acc, e| acc.saturating_add(e.copy_count)),
        }
    }

    /// Merge another history into this one (import/sync):
    /// duplicates by exact text keep the existing copy (its
    /// timestamp/source are not overwritten by the import)
    /// and absorb the imported pin and larger copy count;
    /// new entries are added with fresh ids, cap enforced.
    /// Sensitive entries from the other history — by flag or
    /// by re-detection — are skipped, never imported.
    /// Returns (added, skipped).
    pub fn merge(&mut self, other: &History) -> (usize, usize) {
        let mut skipped = 0usize;
        // A forged other-history must not turn merge
        // into an unbounded sensitivity scan / dedupe
        // walk; entries past the examined cap are
        // counted skipped, never silently dropped.
        const MAX_MERGE_EXAMINED: usize = 10_000;
        if other.entries.len() > MAX_MERGE_EXAMINED {
            skipped += other.entries.len() - MAX_MERGE_EXAMINED;
        }
        let mut landed: Vec<u64> = Vec::new();
        // Oldest first so add() leaves newest at the front.
        for entry in other.entries.iter().rev().take(MAX_MERGE_EXAMINED) {
            if entry.is_sensitive() {
                skipped += 1;
                continue;
            }
            if let Some(existing) = self.entries.iter_mut().find(|e| e.text == entry.text) {
                existing.pinned |= entry.pinned;
                existing.copy_count = existing.copy_count.max(entry.copy_count);
                skipped += 1;
                continue;
            }
            match self.add(&entry.text, entry.source, entry.created_unix) {
                AddOutcome::Added(id) => {
                    // The cap may have evicted the new entry
                    // immediately (all-pinned history); only
                    // count what actually landed.
                    if self.get(id).is_none() {
                        skipped += 1;
                        continue;
                    }
                    if let Some(e) = self.entries.iter_mut().find(|e| e.id == id) {
                        e.copy_count = entry.copy_count;
                        e.pinned = entry.pinned;
                    }
                    landed.push(id);
                }
                AddOutcome::Deduped(_) | AddOutcome::Rejected(_) => skipped += 1,
            }
        }
        // `added` counts only entries still present at
        // the end: later adds can evict earlier ones
        // under the cap, and reporting those as added
        // would be false-ready.
        let added = landed.iter().filter(|id| self.get(**id).is_some()).count();
        skipped += landed.len() - added;
        (added, skipped)
    }

    /// Ranked search: like `search` (including the
    /// `before:`/`after:`/`mincopies:`/`minbytes:`/
    /// `maxbytes:`/`minlines:` metadata filters), plus fuzzy
    /// subsequence matching as a fallback. Results
    /// are scored (exact substring > phrase > fuzzy, pinned
    /// and recently copied boosted) and returned best-first.
    /// Sensitive text is still never searched: a query cannot
    /// probe secret contents, only kind/source/pin filters
    /// match sensitive entries.
    pub fn search_ranked(&self, query: &str) -> Vec<&Entry> {
        let (phrases, terms) = parse_query(query);
        if phrases.len() + terms.len() > 64 {
            return Vec::new();
        }
        let mut scored: Vec<(i64, &Entry)> = Vec::new();
        for entry in &self.entries {
            let lower = if entry.is_sensitive() {
                String::new()
            } else {
                entry.text.to_lowercase()
            };
            let mut score: i64 = 0;
            let mut matched = true;
            for term in &terms {
                match term_score(entry, &lower, term, true) {
                    Some(s) => score = score.saturating_add(s),
                    None => {
                        matched = false;
                        break;
                    }
                }
            }
            if matched {
                for phrase in &phrases {
                    if entry.is_sensitive() || !lower.contains(phrase.as_str()) {
                        matched = false;
                        break;
                    }
                    score = score.saturating_add(50);
                }
            }
            if matched {
                if entry.pinned {
                    score = score.saturating_add(10);
                }
                // No copy-count boost for sensitive
                // entries: their copy count is not shown
                // in the masked view, and ordering by it
                // would leak it comparatively.
                if !entry.is_sensitive() {
                    score = score.saturating_add((entry.copy_count as i64).min(10));
                }
                scored.push((score, entry));
            }
        }
        scored.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.created_unix.cmp(&a.1.created_unix)));
        scored.into_iter().map(|(_, e)| e).collect()
    }
}

/// Split a query into quoted phrases and bare terms.
fn parse_query(query: &str) -> (Vec<String>, Vec<String>) {
    let mut phrases = Vec::new();
    let mut rest = String::new();
    let mut chars = query.chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            let phrase: String = chars.by_ref().take_while(|c| *c != '"').collect();
            if !phrase.trim().is_empty() {
                phrases.push(phrase.to_lowercase());
            }
        } else {
            rest.push(c);
        }
    }
    let terms = rest.split_whitespace().map(|t| t.to_lowercase()).collect();
    (phrases, terms)
}

/// Score one term against an entry; None = term does not
/// match. `lower_text` is the entry text Unicode-lowercased
/// once by the caller (empty for sensitive entries, whose
/// text is never searched). `fuzzy` enables subsequence
/// matching (ranked search only).
fn term_score(entry: &Entry, lower_text: &str, term: &str, fuzzy: bool) -> Option<i64> {
    // Exclusion prefixes are counted, not recursed into:
    // a hostile query of 100k dashes must not overflow the
    // stack. Odd parity excludes, even parity (double
    // negation) includes with score 0, exactly as the
    // recursive form behaved.
    let dashes = term.bytes().take_while(|b| *b == b'-').count();
    if dashes > 0 {
        let base = &term[dashes..];
        if base.is_empty() {
            return Some(0);
        }
        let matched = term_score(entry, lower_text, base, fuzzy).is_some();
        return if matched == (dashes % 2 == 0) {
            Some(0)
        } else {
            None
        };
    }
    if term == "#pin" || term == "#pinned" || term == "pinned" {
        return if entry.pinned { Some(5) } else { None };
    }
    if let Some(kind) = term.strip_prefix("kind:") {
        // Accept the US spelling for the Colour kind.
        let kind = if kind == "color" { "colour" } else { kind };
        return if entry.kind.label().eq_ignore_ascii_case(kind) {
            Some(5)
        } else {
            None
        };
    }
    if let Some(source) = term.strip_prefix("source:") {
        return if entry.source.label().eq_ignore_ascii_case(source)
            || entry.source.token() == source
        {
            Some(5)
        } else {
            None
        };
    }
    // Metadata filters: date filters match sensitive
    // entries too, since the masked list view already
    // shows creation time. Copy-count / byte-size /
    // line-count filters must NOT match sensitive
    // entries: the masked view shows only a character
    // count, so `mincopies:N`, `minbytes:N maxbytes:N`
    // and `minlines:N` would otherwise be exact-metadata
    // oracles (binary-searchable) on a secret. A
    // malformed value matches nothing rather than being
    // treated as a text term, so a typo cannot silently
    // widen the result set.
    if let Some(date) = term.strip_prefix("before:") {
        return match day_start_unix(date) {
            Some(start) if entry.created_unix < start => Some(5),
            _ => None,
        };
    }
    if let Some(date) = term.strip_prefix("after:") {
        return match day_start_unix(date) {
            Some(start) if entry.created_unix >= start => Some(5),
            _ => None,
        };
    }
    if let Some(n) = term.strip_prefix("mincopies:") {
        if entry.is_sensitive() {
            return None;
        }
        return match n.parse::<u32>() {
            Ok(n) if entry.copy_count >= n => Some(5),
            _ => None,
        };
    }
    if let Some(n) = term.strip_prefix("minbytes:") {
        if entry.is_sensitive() {
            return None;
        }
        return match n.parse::<usize>() {
            Ok(n) if entry.text.len() >= n => Some(5),
            _ => None,
        };
    }
    if let Some(n) = term.strip_prefix("maxbytes:") {
        if entry.is_sensitive() {
            return None;
        }
        return match n.parse::<usize>() {
            Ok(n) if entry.text.len() <= n => Some(5),
            _ => None,
        };
    }
    if let Some(n) = term.strip_prefix("minlines:") {
        if entry.is_sensitive() {
            return None;
        }
        return match n.parse::<usize>() {
            Ok(n) if entry.line_count() >= n => Some(5),
            _ => None,
        };
    }
    if entry.is_sensitive() {
        // Only the kind label is searchable, as in `search`.
        return if entry.kind.label().to_ascii_lowercase().contains(term) {
            Some(1)
        } else {
            None
        };
    }
    if lower_text.starts_with(term) {
        Some(40)
    } else if lower_text.contains(term) {
        Some(30)
    } else if entry.kind.label().to_ascii_lowercase().contains(term) {
        Some(10)
    } else if fuzzy && term.chars().count() >= 3 && is_subsequence(term, lower_text) {
        Some(5)
    } else {
        None
    }
}

/// Fuzzy match: every char of `needle` appears in order.
fn is_subsequence(needle: &str, haystack: &str) -> bool {
    let mut chars = haystack.chars();
    needle
        .chars()
        .all(|want| chars.by_ref().any(|got| got == want))
}

/// UTC day start (Unix seconds) for a strict `YYYY-MM-DD`
/// search-filter date, or `None` for anything malformed or
/// out of range (month/day validated, leap years included).
pub(crate) fn day_start_unix(date: &str) -> Option<i64> {
    let bytes = date.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let field = |range: std::ops::Range<usize>| -> Option<i64> {
        let part = &date[range];
        if part.bytes().all(|b| b.is_ascii_digit()) {
            part.parse().ok()
        } else {
            None
        }
    };
    let (year, month, day) = (field(0..4)?, field(5..7)?, field(8..10)?);
    if !(1900..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if leap {
                29
            } else {
                28
            }
        }
    };
    if day < 1 || day > days_in_month {
        return None;
    }
    // Days-from-civil (Howard Hinnant's algorithm), the
    // inverse of the conversion in `relative_time`.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400)
}

/// `just now`, `5 min ago`, `3 h ago`, `2 d ago`, or a date.
pub fn relative_time(now_unix: i64, then_unix: i64) -> String {
    let delta = now_unix.saturating_sub(then_unix);
    match delta {
        i64::MIN..=-1 => "in the future".into(),
        0..=44 => "just now".into(),
        45..=3599 => format!("{} min ago", (delta + 30) / 60),
        3600..=86_399 => format!("{} h ago", delta / 3600),
        86_400..=2_591_999 => format!("{} d ago", delta / 86_400),
        _ => {
            let days = then_unix.div_euclid(86_400) + 719_468;
            let era = days.div_euclid(146_097);
            let doe = days.rem_euclid(146_097);
            let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
            let y = yoe + era * 400;
            let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
            let mp = (5 * doy + 2) / 153;
            let d = doy - (153 * mp + 2) / 5 + 1;
            let m = if mp < 10 { mp + 3 } else { mp - 9 };
            let y = if m <= 2 { y + 1 } else { y };
            format!("{y:04}-{m:02}-{d:02}")
        }
    }
}

/// Seeded demo history. The sensitive entry is a fake token,
/// labelled Demo, and exists to show masking.
pub fn demo_history(now_unix: i64) -> History {
    let mut h = History::default();
    let seed: [(&str, i64, bool); 9] = [
        ("https://crabbyfiles.com/creators", 120, true),
        (
            "cargo test --manifest-path crates/crabby-clock/Cargo.toml",
            600,
            false,
        ),
        ("#f06423", 1500, false),
        ("hello@crabbyfiles.com", 3600, true),
        (
            "~/workspace/unify-explorer/crates/crabby-paint/src/main.rs",
            5400,
            false,
        ),
        (
            "fn main() {\n    println!(\"hello, crab\");\n}",
            7200,
            false,
        ),
        ("ghp_demoFakeTokenForMasking1234567890", 9000, false),
        (
            "Meeting moved to Friday 4:00 PM EST. Bring the release checklist.",
            14_400,
            false,
        ),
        ("42.1648128", 20_000, false),
    ];
    for (text, ago, pinned) in seed.iter().rev() {
        if let AddOutcome::Added(id) = h.add(text, Source::Demo, now_unix - ago) {
            if *pinned {
                h.toggle_pin(id);
            }
            // Seeded copy counts so Most-copied / insights have
            // something honest to rank in demo data.
            let copies = match *text {
                t if t.starts_with("https://") => 6,
                t if t.contains('@') => 4,
                t if t.starts_with("cargo ") => 3,
                t if t.starts_with('#') => 2,
                _ => 0,
            };
            if let Some(e) = h.entries.iter_mut().find(|e| e.id == id) {
                e.copy_count = copies;
            }
        }
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detail_facts_are_kind_specific_and_never_leak_secrets() {
        let mut h = History::new(50);
        h.add("https://crabbyfiles.com/creators", Source::Demo, 100);
        let facts = h.entries[0].detail_facts();
        assert!(facts
            .iter()
            .any(|(k, v)| *k == "Host" && v == "crabbyfiles.com"));
        assert!(facts.iter().any(|(k, v)| *k == "Scheme" && v == "https"));
        h.add("hello@crabbyfiles.com", Source::Demo, 101);
        assert!(h.entries[0]
            .detail_facts()
            .iter()
            .any(|(k, v)| *k == "Domain" && v == "crabbyfiles.com"));
        h.add("#f06423", Source::Demo, 102);
        assert!(h.entries[0]
            .detail_facts()
            .iter()
            .any(|(k, v)| *k == "RGB" && v == "240 \u{b7} 100 \u{b7} 35"));
        let secret = ["sk", "-1234567890abcdef1234567890"].concat();
        h.add(&secret, Source::Demo, 103);
        let e = &h.entries[0];
        assert!(e.sensitive);
        for (_, v) in e.detail_facts() {
            assert!(!v.contains("1234567890"), "fact leaked secret: {v}");
        }
    }

    #[test]
    fn classification() {
        assert_eq!(classify("https://example.com/x"), EntryKind::Url);
        assert_eq!(classify("crabbyfiles.com/creators"), EntryKind::Url);
        assert_eq!(classify("hello@crabbyfiles.com"), EntryKind::Email);
        assert_eq!(classify("/home/user/file.txt"), EntryKind::Path);
        assert_eq!(classify("C:\\Users\\roshan\\notes.txt"), EntryKind::Path);
        // Windows canonicalize() output (verbatim prefix) is
        // what the agent image-viewer copy actually hands the
        // clipboard history on Windows; it must classify as a
        // path, not text. Same for UNC and backslash-relative.
        assert_eq!(
            classify("\\\\?\\C:\\Users\\runner\\Temp\\workspace\\pic.jpg"),
            EntryKind::Path
        );
        assert_eq!(
            classify("\\\\?\\UNC\\server\\share\\pic.jpg"),
            EntryKind::Path
        );
        assert_eq!(classify("\\\\server\\share\\pic.jpg"), EntryKind::Path);
        assert_eq!(classify("src\\main.rs"), EntryKind::Path);
        assert_eq!(classify("..\\notes.txt"), EntryKind::Path);
        assert_eq!(classify("\\\\"), EntryKind::Text);
        assert_eq!(classify("src/main.rs"), EntryKind::Path);
        // Detail facts split Windows paths on `\` too. (Short
        // path: long mixed-case paths are masked as sensitive
        // by design, which hides detail facts entirely.)
        let mut h = History::new(10);
        h.add("C:\\pics\\pic.jpg", Source::Agent, 100);
        let facts = h.entries[0].detail_facts();
        assert!(
            facts.iter().any(|(k, v)| *k == "Folder" && v == "C:\\pics"),
            "{facts:?}"
        );
        assert!(facts.iter().any(|(k, v)| *k == "Extension" && v == ".jpg"));
        assert_eq!(classify("#f06423"), EntryKind::Color);
        assert_eq!(classify("rgb(240, 100, 35)"), EntryKind::Color);
        assert_eq!(classify("42.5"), EntryKind::Number);
        assert_eq!(classify("fn main() {\n    let x = 1;\n}"), EntryKind::Code);
        assert_eq!(classify("See you at the meeting tomorrow"), EntryKind::Text);
    }

    #[test]
    fn sensitive_detection_and_masking() {
        assert!(looks_sensitive("ghp_1234567890abcdefghij"));
        assert!(looks_sensitive("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(looks_sensitive(
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"
        ));
        assert!(looks_sensitive("4111 1111 1111 1111")); // Luhn-valid test card
        assert!(!looks_sensitive("4111 1111 1111 1112")); // Luhn-invalid
        assert!(looks_sensitive("Xk9$mQ2!vR8#nL5&pW3z"));
        assert!(looks_sensitive("api_key = abc123"));
        assert!(!looks_sensitive("hello world this is a normal sentence"));
        assert!(!looks_sensitive("https://example.com/some/long/path/here"));
        // Embedded tokens (not at offset 0) are still secrets.
        assert!(looks_sensitive(&format!(
            "token is {} ok",
            ["ghp", "_1234567890abcdef"].concat()
        )));
        assert!(looks_sensitive(&format!(
            "{{\"key\": \"{}\"}}",
            ["sk", "-1234567890abcdef"].concat()
        )));
        assert!(looks_sensitive(
            "Authorization: Bearer abcdefghij0123456789"
        ));
        // Bare prefix mentions and words containing sk- are not.
        assert!(!looks_sensitive("the ghp_ prefix means GitHub token"));
        assert!(!looks_sensitive("task-force meeting notes for Friday"));
        let mut h = History::default();
        h.add("ghp_1234567890abcdefghij", Source::Captured, 100);
        let entry = &h.entries[0];
        assert!(entry.sensitive);
        assert!(entry.preview().contains("hidden"));
        assert!(!entry.preview().contains("ghp_"));
        // Search cannot probe sensitive contents.
        assert!(h.search("ghp_1234").is_empty());
    }

    #[test]
    fn sensitive_detection_covers_credentials_and_keys() {
        // Embedded-password URLs / connection strings.
        assert!(looks_sensitive(
            "postgres://app:s3cretpw@db.example.com:5432/prod"
        ));
        assert!(looks_sensitive("https://user:hunter2@example.com/private"));
        assert!(!looks_sensitive("https://user@example.com/profile"));
        assert!(!looks_sensitive("https://crabbyfiles.com/creators"));
        // Basic auth + cloud key assignments.
        assert!(looks_sensitive("Authorization: Basic dXNlcjpwYXNzd29yZA=="));
        assert!(looks_sensitive(
            "AccountKey=abc123def456;EndpointSuffix=core.windows.net"
        ));
        assert!(looks_sensitive(
            "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG"
        ));
        // Long hex / base64 keys; git SHA and identifiers stay visible.
        assert!(looks_sensitive(
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        ));
        assert!(!looks_sensitive("da39a3ee5e6b4b0d3255bfef95601890afd80709"));
        assert!(looks_sensitive("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"));
        assert!(!looks_sensitive(
            "CrabbyClipboardHistoryRetentionPolicyManager"
        ));
        // SSN shape, with doc placeholders exempt.
        assert!(looks_sensitive("078-05-1120"));
        assert!(!looks_sensitive("000-00-0000"));
        assert!(!looks_sensitive("2026-12-16"));
    }

    #[test]
    fn clear_sensitive_removes_even_pinned_secrets() {
        let mut h = History::new(50);
        h.add("ordinary note", Source::Manual, 10);
        let secret = ["ghp", "_1234567890abcdef"].concat();
        if let AddOutcome::Added(id) = h.add(&secret, Source::Captured, 20) {
            h.set_pin(id, true);
        }
        assert_eq!(h.sensitive_count(), 1);
        assert_eq!(h.clear_sensitive(), 1);
        assert_eq!(h.entries.len(), 1);
        assert_eq!(h.sensitive_count(), 0);
    }

    #[test]
    fn add_dedupe_pin_cap_search() {
        let mut h = History::new(3);
        assert_eq!(h.add("one", Source::Manual, 10), AddOutcome::Added(1));
        h.add("two", Source::Manual, 20);
        // Dedupe moves to front, keeps id.
        assert_eq!(h.add("one", Source::Captured, 30), AddOutcome::Deduped(1));
        assert_eq!(h.entries[0].text, "one");
        assert_eq!(h.entries.len(), 2);
        assert!(matches!(
            h.add("  ", Source::Manual, 40),
            AddOutcome::Rejected(_)
        ));
        // Cap: pinned exempt.
        h.toggle_pin(1);
        h.add("three", Source::Manual, 50);
        h.add("four", Source::Manual, 60);
        h.add("five", Source::Manual, 70);
        assert!(h.get(1).is_some(), "pinned survives cap");
        assert_eq!(h.entries.iter().filter(|e| !e.pinned).count(), 3);
        // Search filters.
        h.add("https://example.com", Source::Manual, 80);
        assert_eq!(h.search("kind:url").len(), 1);
        assert_eq!(h.search("#pin").len(), 1);
        assert_eq!(h.search("example").len(), 1);
        // Clear keeps pinned.
        let removed = h.clear_unpinned();
        assert!(removed > 0);
        assert_eq!(h.entries.len(), 1);
        assert!(h.entries[0].pinned);
    }

    #[test]
    fn relative_times_and_demo() {
        assert_eq!(relative_time(1000, 990), "just now");
        assert_eq!(relative_time(1000 + 300, 1000), "5 min ago");
        assert_eq!(relative_time(100_000, 100_000 - 7200), "2 h ago");
        let h = demo_history(1_797_372_330);
        assert_eq!(h.entries.len(), 9);
        assert_eq!(h.pinned_count(), 2);
        assert_eq!(h.entries.iter().filter(|e| e.sensitive).count(), 1);
        assert_eq!(h.entries[0].kind, EntryKind::Url);
    }

    #[test]
    fn expiry_policy_and_pinned_exemption() {
        let mut h = History::new(50);
        h.add("old note", Source::Manual, 0);
        h.add("pinned old", Source::Manual, 0);
        let pinned_id = h.entries[0].id;
        h.set_pin(pinned_id, true);
        h.add(&["ghp", "_1234567890abcdef"].concat(), Source::Captured, 0);
        h.add("fresh note", Source::Manual, 100_000);
        let policy = RetentionPolicy {
            max_age_secs: Some(86_400),
            sensitive_max_age_secs: Some(3600),
            expire_pinned: false,
        };
        // At t=100_000: old note (age 100k > 1d) and the
        // sensitive entry (age > 1h) expire; pinned survives.
        assert_eq!(h.prune_expired(100_000, policy), 2);
        assert_eq!(h.entries.len(), 2);
        assert!(h.get(pinned_id).is_some());
        // expire_pinned removes it too.
        let strict = RetentionPolicy {
            expire_pinned: true,
            ..policy
        };
        assert_eq!(h.prune_expired(100_000, strict), 1);
        assert_eq!(
            RetentionPolicy::default().sensitive_max_age_secs,
            Some(3600)
        );
    }

    #[test]
    fn ranked_search_phrases_exclude_fuzzy() {
        let mut h = History::new(50);
        h.add("release checklist for Friday", Source::Manual, 10);
        h.add("release notes draft", Source::Captured, 20);
        h.add("https://crabbyfiles.com/creators", Source::Captured, 30);
        h.add(&["ghp", "_1234567890abcdef"].concat(), Source::Captured, 40);
        // Phrase must match exactly.
        assert_eq!(h.search_ranked("\"release checklist\"").len(), 1);
        // Exclusion.
        let r = h.search_ranked("release -checklist");
        assert_eq!(r.len(), 1);
        assert!(r[0].text.contains("notes"));
        // Source filter.
        assert_eq!(h.search_ranked("source:manual").len(), 1);
        // Fuzzy subsequence fallback.
        assert!(!h.search_ranked("rlschk").is_empty());
        // Secrets cannot be probed, even fuzzily.
        assert!(h.search_ranked("ghp_1234").is_empty());
        assert!(h.search_ranked("ghp1234").is_empty());
        // Prefix match outranks substring match.
        h.add("checklist release", Source::Manual, 50);
        let r = h.search_ranked("release");
        assert!(r[0].text.starts_with("release"));
    }

    #[test]
    fn stats_merge_and_ordering() {
        let mut h = History::new(50);
        h.add("one", Source::Manual, 10);
        h.add("two", Source::Manual, 20);
        h.record_copy(h.entries[1].id);
        h.record_copy(h.entries[1].id);
        let stats = h.stats();
        assert_eq!(stats.total, 2);
        assert_eq!(stats.total_copies, 2);
        assert_eq!(h.most_copied(1)[0].text, "one");
        h.set_pin(h.entries[1].id, true);
        assert_eq!(h.pinned_first()[0].text, "one");
        // Merge: duplicate skipped, new added, secret skipped.
        let mut other = History::new(50);
        other.add("two", Source::Manual, 25);
        other.add("three", Source::Manual, 26);
        other.add(&["sk", "-1234567890abcdef"].concat(), Source::Captured, 27);
        let (added, skipped) = h.merge(&other);
        assert_eq!((added, skipped), (1, 2));
        assert!(h.entries.iter().all(|e| !e.sensitive));
        assert!(h.search("three").len() == 1);
    }

    #[test]
    fn insert_entry_refuses_invalid_and_merges_duplicates() {
        fn entry(id: u64, text: &str, pinned: bool, copies: u32) -> Entry {
            Entry {
                id,
                text: text.into(),
                kind: classify(text),
                pinned,
                created_unix: id as i64,
                source: Source::Manual,
                sensitive: false,
                copy_count: copies,
            }
        }
        let mut h = History::new(50);
        h.insert_entry(entry(1, "note", false, 1));
        // Duplicate text merges pin/copy count, no second row.
        h.insert_entry(entry(2, "note", true, 5));
        assert_eq!(h.entries.len(), 1);
        assert!(h.entries[0].pinned);
        assert_eq!(h.entries[0].copy_count, 5);
        // Duplicate id, zero id, empty and oversized refused.
        h.insert_entry(entry(1, "other", false, 0));
        h.insert_entry(entry(0, "zero", false, 0));
        h.insert_entry(entry(3, "   ", false, 0));
        h.insert_entry(entry(4, &"x".repeat(MAX_ENTRY_BYTES + 1), false, 0));
        assert_eq!(h.entries.len(), 1);
        // Source tokens round-trip for the v2 store.
        for source in [
            Source::Captured,
            Source::Manual,
            Source::Agent,
            Source::Demo,
        ] {
            assert_eq!(Source::from_token(source.token()), Some(source));
        }
        assert_eq!(Source::from_token("nowhere"), None);
    }
    #[test]
    fn byte_budget_drops_oldest_unpinned_and_exempts_pinned() {
        // Budget clamps to one max entry; use entries just
        // over half that so two unpinned cannot coexist.
        let big = "x".repeat(MAX_ENTRY_BYTES / 2 + 1);
        let mut h = History::new(50);
        assert_eq!(h.set_byte_budget(1), 0);
        assert_eq!(h.byte_budget, MAX_ENTRY_BYTES);
        h.add(&format!("a{big}"), Source::Manual, 10);
        let pinned_id = h.entries[0].id;
        h.set_pin(pinned_id, true);
        h.add(&format!("b{big}"), Source::Manual, 20);
        // Pinned bytes do not count: b fits beside the pin.
        assert_eq!(h.entries.len(), 2);
        assert!(h.unpinned_bytes() <= h.byte_budget);
        // A second unpinned big entry pushes the older
        // unpinned one out; the pin and the newest survive.
        h.add(&format!("c{big}"), Source::Manual, 30);
        assert_eq!(h.entries.len(), 2);
        assert!(h.get(pinned_id).is_some());
        assert!(h.entries.iter().any(|e| e.text.starts_with('c')));
        assert!(!h.entries.iter().any(|e| e.text.starts_with('b')));
        // Sensitive entries count toward the budget too.
        let secret = ["ghp", "_1234567890abcdef"].concat();
        h.add(&secret, Source::Captured, 40);
        assert!(h.unpinned_bytes() <= h.byte_budget);
        // Stats report the budget alongside the usage.
        let stats = h.stats();
        assert_eq!(stats.byte_budget, MAX_ENTRY_BYTES);
        assert_eq!(stats.unpinned_bytes, h.unpinned_bytes());
        // Tightening the budget enforces immediately.
        let mut h2 = History::new(50);
        h2.add(&format!("a{big}"), Source::Manual, 10);
        h2.add(&format!("b{big}"), Source::Manual, 20);
        assert_eq!(h2.entries.len(), 2, "default budget holds both");
        assert_eq!(h2.set_byte_budget(MAX_ENTRY_BYTES), 1);
        assert!(h2.entries[0].text.starts_with('b'), "newest kept");
    }

    #[test]
    fn prune_expired_survives_extreme_timestamps() {
        let mut h = History::new(50);
        h.add("ancient", Source::Manual, i64::MIN);
        h.add("future", Source::Manual, i64::MAX);
        // Saturating age math: no overflow panic, ancient
        // expires, future-dated (clock skew) is kept.
        assert_eq!(h.prune_expired(1_000_000, RetentionPolicy::default()), 1);
        assert_eq!(h.entries[0].text, "future");
    }

    #[test]
    fn cleared_flag_secret_never_leaks_through_model() {
        // Hand-built entry with the flag cleared (public
        // fields): every model surface re-detects.
        let secret = ["ghp", "_1234567890abcdef"].concat();
        let mut h = History::new(50);
        h.entries.push(Entry {
            id: 7,
            text: secret.clone(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 0,
            source: Source::Manual,
            sensitive: false,
            copy_count: 0,
        });
        let e = &h.entries[0];
        assert!(e.is_sensitive());
        assert!(!e.preview().contains("ghp_"));
        assert!(e.detail_facts().iter().all(|(_, v)| !v.contains("ghp_")));
        assert!(h.search("ghp_1234").is_empty());
        assert!(h.search_ranked("ghp1234").is_empty());
        assert!(h.search(&format!("\"{secret}\"")).is_empty());
        assert_eq!(h.stats().sensitive, 1);
        assert_eq!(h.sensitive_count(), 1);
        // Merge never imports it; prune uses the sensitive
        // limit; re-adding dedupes and repairs the flag.
        let mut target = History::new(50);
        assert_eq!(target.merge(&h), (0, 1));
        assert!(target.entries.is_empty());
        assert_eq!(h.add(&secret, Source::Captured, 10), AddOutcome::Deduped(7));
        assert!(h.entries[0].sensitive);
        let policy = RetentionPolicy {
            max_age_secs: None,
            sensitive_max_age_secs: Some(5),
            expire_pinned: false,
        };
        assert_eq!(h.prune_expired(100, policy), 1);
    }

    #[test]
    fn sensitive_detection_embedded_and_false_positives() {
        // A short first prefix mention does not shield a
        // real token later in the text.
        assert!(looks_sensitive(&format!(
            "ghp_short and {}",
            ["ghp", "_1234567890abcdef"].concat()
        )));
        // Bearer/basic prose is not a credential.
        assert!(!looks_sensitive("the bearer of this note should call home"));
        assert!(!looks_sensitive("basic training starts on Monday morning"));
        assert!(looks_sensitive(
            "Authorization: Bearer abcdefghij0123456789"
        ));
        // Port + '@' in path is not userinfo; a password URL
        // after an ordinary URL still masks.
        assert!(!looks_sensitive("ftp://ex.co:21/@u"));
        assert!(looks_sensitive(
            "see https://example.com/a then postgres://app:s3cretpw@db.example.com/prod"
        ));
        // Secret-ish names must be whole-word assignments.
        assert!(!looks_sensitive("secretary: please book the room"));
        assert!(!looks_sensitive("tokenizer = split on whitespace"));
        assert!(!looks_sensitive("the client_secret field is documented"));
        assert!(looks_sensitive("{\"client_secret\": \"abc123def456\"}"));
        assert!(looks_sensitive(&format!(
            "{} password: hunter2",
            "log line ".repeat(50)
        )));
        // Env-style names: the secret name is the final
        // `_`-component of a longer identifier.
        assert!(looks_sensitive("DB_PASSWORD=hunter2"));
        assert!(looks_sensitive("oauth_client_secret=abc123def456"));
        assert!(looks_sensitive("export APP_API_KEY=abc123def456"));
        // ...but a name that is only a prefix component, or
        // a bare mention, stays visible.
        assert!(!looks_sensitive("password_hint=blue"));
        assert!(!looks_sensitive("token_count=5"));
        assert!(!looks_sensitive("the DB_PASSWORD variable is documented"));
        // Header-style assignments.
        assert!(looks_sensitive("X-Api-Key: abc123def456"));
        assert!(looks_sensitive("Authorization: abc123def456ghi789"));
        assert!(!looks_sensitive("the x-api-key header is documented"));
        // Long pure-alpha bearer token; short prose is not.
        assert!(looks_sensitive(
            "Authorization: Bearer abcdefghijklmnopqrstuvwx"
        ));
        assert!(!looks_sensitive("the bearer responsibilities are listed"));
        // Embedded SSN / card / JWT; malformed JWT does not.
        assert!(looks_sensitive("ssn 078-05-1120 on file"));
        assert!(looks_sensitive("card 4111 1111 1111 1111 expires soon"));
        assert!(!looks_sensitive("order 4111 1111 1111 1112 shipped"));
        assert!(looks_sensitive(
            "auth eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature ok"
        ));
        assert!(!looks_sensitive("eyJ.a.b"));
    }

    #[test]
    fn search_grammar_unicode_and_filters() {
        let mut h = History::new(50);
        h.add("Caf\u{e9} \u{dc}ber release checklist", Source::Manual, 10);
        h.add("#f06423", Source::Captured, 20);
        h.add("release notes draft", Source::Captured, 30);
        // Unicode case-insensitive, both directions.
        assert_eq!(h.search("CAF\u{c9}").len(), 1);
        assert_eq!(h.search("\u{fc}ber").len(), 1);
        // Plain search shares the ranked grammar minus fuzzy.
        assert_eq!(h.search("\"release checklist\"").len(), 1);
        assert_eq!(h.search("release -checklist").len(), 1);
        assert_eq!(h.search("source:manual").len(), 1);
        assert_eq!(h.search("kind:color").len(), 1);
        assert_eq!(h.search("kind:colour").len(), 1);
        assert!(h.search("rlschk").is_empty());
        assert!(!h.search_ranked("rlschk").is_empty());
    }

    #[test]
    fn merge_unpin_cap_and_id_exhaustion() {
        let mut h = History::new(50);
        h.add("two", Source::Manual, 20);
        let mut other = History::new(50);
        other.add("two", Source::Captured, 25);
        other.set_pin(other.entries[0].id, true);
        other.entries[0].copy_count = 5;
        assert_eq!(h.merge(&other), (0, 1));
        // Existing copy keeps its timestamp/source, absorbs
        // pin and the larger copy count.
        assert_eq!(h.entries[0].created_unix, 20);
        assert_eq!(h.entries[0].source, Source::Manual);
        assert!(h.entries[0].pinned);
        assert_eq!(h.entries[0].copy_count, 5);
        // Unpinning restores the cap immediately.
        let mut capped = History::new(2);
        capped.add("a", Source::Manual, 1);
        let a = capped.entries[0].id;
        capped.set_pin(a, true);
        capped.add("b", Source::Manual, 2);
        capped.add("c", Source::Manual, 3);
        capped.set_pin(a, false);
        assert_eq!(capped.entries.len(), 2);
        assert!(capped.get(a).is_none());
        // Id exhaustion refuses instead of overflowing.
        let mut full = History::new(50);
        full.insert_entry(Entry {
            id: u64::MAX,
            text: "note".into(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 0,
            source: Source::Manual,
            sensitive: false,
            copy_count: u32::MAX,
        });
        assert!(matches!(
            full.add("other", Source::Manual, 1),
            AddOutcome::Rejected(_)
        ));
        full.record_copy(u64::MAX);
        assert_eq!(full.entries[0].copy_count, u32::MAX);
        assert_eq!(full.stats().total_copies, u32::MAX);
        // Extreme timestamps do not overflow prune/relative.
        let _ = relative_time(i64::MAX, i64::MIN);
        assert_eq!(relative_time(i64::MIN, i64::MAX), "in the future");
    }

    #[test]
    fn preview_sanitises_bidi_and_load_merges_id_duplicates() {
        let mut h = History::new(50);
        h.add("safe\u{202e}evil\u{2066}text", Source::Manual, 10);
        let preview = h.entries[0].preview();
        assert!(!preview.contains('\u{202e}'), "{preview}");
        assert!(!preview.contains('\u{2066}'), "{preview}");
        // Same-id duplicate on bulk load contributes pin and
        // copy count to the survivor, like same-text dupes.
        let mut loaded = History::new(50);
        let entry = |pinned: bool, copies: u32| Entry {
            id: 7,
            text: "note".into(),
            kind: EntryKind::Text,
            pinned,
            created_unix: 10,
            source: Source::Manual,
            sensitive: false,
            copy_count: copies,
        };
        assert_eq!(
            loaded.load_entries(vec![entry(false, 1), entry(true, 9)]),
            1
        );
        assert_eq!(loaded.entries.len(), 1);
        assert!(loaded.entries[0].pinned);
        assert_eq!(loaded.entries[0].copy_count, 9);
    }

    #[test]
    fn search_metadata_filters() {
        // 2026-12-01T00:00:00Z and one second before it.
        let dec1 = day_start_unix("2026-12-01").unwrap();
        assert_eq!(dec1, 1_796_083_200);
        assert_eq!(day_start_unix("1970-01-01"), Some(0));
        assert_eq!(
            day_start_unix("2024-02-29").map(|t| t / 86_400),
            Some(19_782)
        );
        for bad in [
            "2026-13-01",
            "2026-02-30",
            "2023-02-29",
            "2026-1-1",
            "x",
            "2026/12/01",
            "1899-12-31",
        ] {
            assert_eq!(day_start_unix(bad), None, "{bad}");
        }
        let mut h = History::new(50);
        h.add("old short", Source::Manual, dec1 - 1);
        h.add("new longer entry\nwith lines", Source::Manual, dec1);
        if let Some(e) = h.entries.iter_mut().find(|e| e.text.starts_with("new")) {
            e.copy_count = 5;
        }
        let texts = |h: &History, q: &str| {
            h.search(q)
                .iter()
                .map(|e| e.text.lines().next().unwrap_or("").to_string())
                .collect::<Vec<_>>()
        };
        // after: inclusive, before: exclusive: a partition.
        assert_eq!(texts(&h, "after:2026-12-01"), vec!["new longer entry"]);
        assert_eq!(texts(&h, "before:2026-12-01"), vec!["old short"]);
        assert_eq!(texts(&h, "mincopies:5"), vec!["new longer entry"]);
        assert_eq!(texts(&h, "mincopies:6").len(), 0);
        assert_eq!(texts(&h, "minlines:2"), vec!["new longer entry"]);
        assert_eq!(texts(&h, "maxbytes:9"), vec!["old short"]);
        assert_eq!(texts(&h, "minbytes:10"), vec!["new longer entry"]);
        // Malformed filter values match nothing, never widen.
        assert!(texts(&h, "after:not-a-date").is_empty());
        assert!(texts(&h, "mincopies:many").is_empty());
        assert!(texts(&h, "minbytes:-1").is_empty());
        // Exclusion composes, and ranked search agrees.
        assert_eq!(texts(&h, "-after:2026-12-01"), vec!["old short"]);
        assert_eq!(h.search_ranked("after:2026-12-01").len(), 1);
        // Metadata filters may match sensitive entries (they
        // expose only what the masked view shows); content
        // terms still cannot probe them.
        h.add(
            "ghp_1234567890abcdefghij1234567890abcd",
            Source::Captured,
            dec1,
        );
        assert_eq!(texts(&h, "after:2026-12-01").len(), 2);
        assert!(texts(&h, "ghp_1234").is_empty());
    }

    #[test]
    fn sensitive_detection_leap3_patterns() {
        // New known-token prefixes, embedded in prose.
        for text in [
            "shopify token shpat_1234567890abcdef",
            "linear lin_api_1234567890abcdef",
            "notion ntn_1234567890abcdef",
            "vault hvs.CAESIJ1234567890",
            "sendgrid SG.1234567890abcdefghijkl.mnopqrstuvwxyz1234567890",
            "age AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ",
            "oauth ya29.AHES6ZRn1234567890",
            "-----BEGIN PGP MESSAGE-----\nxyz",
            "DATABASE_URL=postgres://user:pass@host/db",
            "private_key_id: abc123",
        ] {
            assert!(looks_sensitive(text), "{text:?} must mask");
        }
        // Bare prefix mentions stay visible.
        for text in [
            "Shopify tokens start with shpat_",
            "the ntn_ prefix is Notion's",
            "database_url is a config key name",
        ] {
            assert!(!looks_sensitive(text), "{text:?} must stay visible");
        }
        // IBANs: spaced and compact, embedded in text.
        assert!(looks_sensitive("pay DE89 3704 0044 0532 0130 00 please"));
        assert!(looks_sensitive("IBAN GB29NWBK60161331926819"));
        // Wrong check digits / unknown country stay visible.
        assert!(!looks_sensitive("DE88 3704 0044 0532 0130 00"));
        assert!(!looks_sensitive("XX89 3704 0044 0532 0130 00"));
        assert!(!looks_sensitive("order DE89 items shipped"));
    }
}

// ------------------------------------------------------------------
// Proof/depth round: secret-assignment detection shapes.
#[cfg(test)]
mod proof_tests {
    use super::*;

    #[test]
    fn proof_secret_assignment_value_shapes() {
        // The value starter set used to require an
        // alphanumeric first character, so YAML/TOML/JSON
        // shapes that put a marker before the secret value
        // were not detected as sensitive at all: block
        // scalars, anchors, aliases, tags and flow values
        // laundered the assignment past every gate that
        // relies on looks_sensitive.
        for text in [
            "password: |\n  hunter2x\n",
            "password: >\n  hunter2x\n",
            "password: &anchor hunter2x\n",
            "password: *anchor\n",
            "password: !!str hunter2x\n",
            "password: !custom hunter2x\n",
            "password: [hunter2x]\n",
            "password: {value: hunter2x}\n",
            "api_key = \"\"\"hunter2x\"\"\"\n",
            "token: 'hunter2x'\n",
            "\"password\": \"hunter2x\"\n",
            "DB_PASSWORD=hunter2x",
            "password:=hunter2x",
        ] {
            assert!(looks_sensitive(text), "must detect {text:?}");
        }
        // Lookalike names and empty assignments stay visible.
        for text in [
            "password_hint: first pet",
            "tokenizer = fast",
            "secretary: ada",
            "the password field is required",
            "password:\nuser: ada\n",
            "token:\nname: build\n",
        ] {
            assert!(!looks_sensitive(text), "must not mask {text:?}");
        }
        // A value on the following indented line is still
        // the assigned value.
        assert!(looks_sensitive("password:\n  hunter2x\n"));
        assert!(looks_sensitive("\"password\":\n\"hunter2x\""));
    }

    #[test]
    fn proof_placeholders_visible_credential_names_hidden() {
        // References/placeholders are not secrets.
        for text in [
            "API_TOKEN=${TOKEN_FROM_ENV}",
            "API_TOKEN := $(TOKEN_FROM_ENV)",
            "api_token=${vault:token}",
            "meeting-moved-to-friday-4-00-pm-est-bring-the-release-checklist",
            "\"apiKey\": {\"type\": \"apiKey\", \"name\": \"X-Key\"}",
        ] {
            assert!(!looks_sensitive(text), "placeholder hidden: {text}");
        }
        // Credential/cookie/session assignment names are.
        for text in [
            "MY_CREDENTIAL=hunter2x",
            "credential: hunter2x",
            "session_id=abc123",
            "password:\nhunter2x",
        ] {
            assert!(looks_sensitive(text), "secret visible: {text}");
        }
    }
}
