//! Migration assistant: first-run wizard that imports pinned/bookmarked
//! folders from other file managers, explains Windows↔Linux path
//! equivalents, and lets the user pick theme/accent/language and the
//! default-file-manager registration before first use.
//!
//! Import sources (all parsed with our own std-only code):
//! - Nautilus / GTK: `~/.config/gtk-3.0/bookmarks` (+ gtk-4.0)
//! - Dolphin / KDE: `~/.local/share/user-places.xbel` (XBEL)
//! - Windows Explorer: a `.reg` export the user points us at
//!   (Quick Access / TypedPaths / User Shell Folders values, UTF-16LE
//!   or UTF-8, plain and `hex(2):` expandable strings). Windows paths
//!   are mapped to their Linux equivalents (`C:\Users\<you>\Documents`
//!   → `~/Documents`, `AppData\Roaming` → `~/.config`, ...).
//!
//! Imported folders land in `library.favorites` and show in the
//! sidebar PINNED section (also toggleable from the context menu /
//! command palette). The wizard opens once on true first run (no
//! settings file yet), can be skipped, and can be reopened any time
//! from the command palette ("Migration Assistant…").
//! Debug hooks: `CRABBY_WIZARD=1` forces it open, `CRABBY_WIZARD_STEP=n`
//! picks the step, `CRABBY_WIZARD_REG=<file>` preloads a .reg export,
//! `CRABBY_WIZARD=0` suppresses the first-run open.

use crate::settings::{ThemePref, ACCENTS};
use crate::*;

// ---------------------------------------------------------------------------
// Import candidates + parsers (pure, unit-tested)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ImportCandidate {
    pub label: String,
    /// Where it came from: "Nautilus", "Dolphin", "Windows Explorer".
    pub source: &'static str,
    /// The path as the other file manager stored it.
    pub original: String,
    /// Where it lands here, if we know an equivalent.
    pub mapped: Option<PathBuf>,
    pub note: String,
    pub selected: bool,
}

impl ImportCandidate {
    fn new(
        label: String,
        source: &'static str,
        original: String,
        mapped: Option<PathBuf>,
        note: String,
    ) -> Self {
        // Labels/originals come from other apps' files: strip
        // control/format (bidi, zero-width, tag) spoofing before
        // they are ever displayed or pinned.
        let label = sanitize_import_text(&label);
        let original = sanitize_import_text(&original);
        let note = sanitize_import_text(&note);
        // Pre-select only imports that resolve to a folder that exists.
        let selected = mapped.as_ref().is_some_and(|p| p.is_dir());
        Self {
            label,
            source,
            original,
            mapped,
            note,
            selected,
        }
    }
    pub(crate) fn exists(&self) -> bool {
        self.mapped.as_ref().is_some_and(|p| p.is_dir())
    }
}

/// Strip control and invisible/format characters (bidi controls,
/// zero-width, tag/variation selectors) from imported text.
fn sanitize_import_text(s: &str) -> String {
    s.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c,
                    '\u{00ad}' | '\u{061c}' | '\u{180e}' | '\u{17b4}' | '\u{17b5}'
                    | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                    | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                    | '\u{fff9}'..='\u{fffb}' | '\u{e0001}'
                    | '\u{e0020}'..='\u{e007f}')
        })
        .collect()
}

/// Percent-decode a URI path component (`%20` → space). Invalid
/// sequences are left literal; result is lossy UTF-8.
pub(crate) fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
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

/// `file:///home/x/My%20Docs` → `/home/x/My Docs`. Accepts an empty or
/// `localhost` host; other hosts (SMB-style) return None.
pub(crate) fn file_uri_to_path(uri: &str) -> Option<PathBuf> {
    // A literal ?/# starts query/fragment, not a path (a real one
    // is %3F/%23); control bytes anywhere refuse the URI whole.
    if uri.contains(['?', '#']) || uri.chars().any(|c| c.is_control()) {
        return None;
    }
    let rest = uri.strip_prefix("file://")?;
    let (host, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if !host.is_empty() && !host.eq_ignore_ascii_case("localhost") {
        return None;
    }
    if path.is_empty() {
        return None;
    }
    let decoded = percent_decode(path);
    // %00/%0A-style escapes must not smuggle control bytes into a
    // path that is later displayed, pinned, or opened.
    if decoded.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(PathBuf::from(decoded))
}

fn label_for_path(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| path.display().to_string())
}

/// Parse a GTK bookmarks file: one `file:///path Optional Label` per
/// line (Nautilus, and every GTK file chooser).
pub(crate) fn parse_gtk_bookmarks(text: &str) -> Vec<ImportCandidate> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (uri, label) = match line.split_once(' ') {
            Some((u, l)) => (u, l.trim()),
            None => (line, ""),
        };
        let Some(path) = file_uri_to_path(uri) else {
            continue;
        };
        let label = if label.is_empty() {
            label_for_path(&path)
        } else {
            label.to_string()
        };
        out.push(ImportCandidate::new(
            label,
            "Nautilus",
            path.display().to_string(),
            Some(path),
            String::new(),
        ));
    }
    out
}

/// Minimal XML entity unescape for XBEL titles/hrefs.
fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

/// Parse Dolphin's `user-places.xbel`: `<bookmark href="file:///...">`
/// elements with a nested `<title>`. System places (trash:, remote:/,
/// search:/) are skipped — they are not folders we can pin.
pub(crate) fn parse_dolphin_places(text: &str) -> Vec<ImportCandidate> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("<bookmark") {
        // <bookmarkfoo> is a different element, not a place.
        let after = &rest[start + "<bookmark".len()..];
        if !after.starts_with([' ', '\t', '\n', '\r', '>', '/']) {
            rest = after;
            continue;
        }
        rest = &rest[start..];
        let Some(tag_end) = rest.find('>') else { break };
        let tag = &rest[..tag_end];
        let href = extract_attr(tag, "href");
        rest = &rest[tag_end..];
        // Title is the first <title>...</title> before </bookmark>.
        let chunk_end = rest.find("</bookmark>").unwrap_or(rest.len());
        let chunk = &rest[..chunk_end];
        let title = chunk
            .find("<title>")
            .and_then(|s| {
                let after = &chunk[s + "<title>".len()..];
                after
                    .find("</title>")
                    .map(|e| xml_unescape(after[..e].trim()))
            })
            .unwrap_or_default();
        let Some(href) = href else { continue };
        let Some(path) = file_uri_to_path(&xml_unescape(&href)) else {
            continue;
        };
        let label = if title.is_empty() {
            label_for_path(&path)
        } else {
            title
        };
        out.push(ImportCandidate::new(
            label,
            "Dolphin",
            path.display().to_string(),
            Some(path),
            String::new(),
        ));
    }
    out
}

fn extract_attr(tag: &str, name: &str) -> Option<String> {
    // Attribute name must start at a word boundary: data-href=
    // must not spoof href=.
    let needle = format!("{name}=\"");
    let mut search = 0;
    let start = loop {
        let idx = tag[search..].find(&needle)? + search;
        if idx == 0 || tag[..idx].ends_with([' ', '\t', '\n', '\r']) {
            break idx + needle.len();
        }
        search = idx + 1;
    };
    let end = tag[start..].find('"')? + start;
    Some(tag[start..end].to_string())
}

/// Map a Windows path to its Linux equivalent under `home`.
/// Returns (mapped, explanation). `None` means "no honest equivalent"
/// (Program Files, the Windows folder itself, ...).
pub(crate) fn map_windows_path(win: &str, home: &Path) -> (Option<PathBuf>, String) {
    let norm = win.trim().trim_matches('"').replace('\\', "/");
    let norm = norm.trim_end_matches('/');
    if norm.is_empty() {
        return (None, i18n::t("mig.empty_path"));
    }
    // Expand the env vars shell-folder values commonly carry
    // (Windows env names are case-insensitive).
    let mut expanded = norm.to_string();
    for (var, value) in [
        ("%USERPROFILE%", "C:/Users/You"),
        ("%APPDATA%", "C:/Users/You/AppData/Roaming"),
        ("%LOCALAPPDATA%", "C:/Users/You/AppData/Local"),
        ("%PUBLIC%", "C:/Users/Public"),
        ("%SystemDrive%", "C:"),
        ("%windir%", "C:/Windows"),
        ("%ProgramFiles%", "C:/Program Files"),
    ] {
        expanded = replace_ascii_ci(&expanded, var, value);
    }
    let parts: Vec<&str> = expanded
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    // A `..` component would map outside the promised base
    // (~/, /media/<user>/<drive>/, ...): no honest equivalent.
    if parts.contains(&"..") {
        return (None, "Parent-directory (..) paths are not imported".into());
    }
    let is_drive = parts.first().is_some_and(|p| {
        p.len() == 2 && p.ends_with(':') && p[..1].chars().all(|c| c.is_ascii_alphabetic())
    });
    if !is_drive {
        // UNC or relative: no local equivalent we can promise.
        return (None, i18n::t("mig.note_network"));
    }
    let drive = parts[0][..1].to_ascii_uppercase();
    let rest = &parts[1..];
    let lower: Vec<String> = rest.iter().map(|p| p.to_ascii_lowercase()).collect();
    let join_from = |base: PathBuf, from: usize| -> PathBuf {
        rest[from..].iter().fold(base, |acc, p| acc.join(p))
    };
    if lower.first().map(|s| s.as_str()) == Some("users") && rest.len() >= 2 {
        let user = rest[1];
        if user.eq_ignore_ascii_case("public") {
            return (
                Some(join_from(home.join("Public"), 2)),
                i18n::t("mig.note_public"),
            );
        }
        if user.eq_ignore_ascii_case("default") || user.eq_ignore_ascii_case("default user") {
            return (None, i18n::t("mig.note_template"));
        }
        // C:\Users\<you>\... → ~/...
        let tail: Vec<&str> = lower[2.min(lower.len())..]
            .iter()
            .map(|s| s.as_str())
            .collect();
        match tail.as_slice() {
            ["appdata", "roaming", ..] => (
                Some(join_from(home.join(".config"), 4)),
                "AppData\\Roaming → ~/.config".into(),
            ),
            ["appdata", "local", ..] => (
                Some(join_from(home.join(".local/share"), 4)),
                "AppData\\Local → ~/.local/share".into(),
            ),
            ["appdata", ..] => (Some(home.join(".config")), "AppData → ~/.config".into()),
            ["onedrive", ..] => (
                Some(join_from(home.join("OneDrive"), 3)),
                i18n::t("mig.note_onedrive"),
            ),
            _ => (
                Some(join_from(home.to_path_buf(), 2)),
                i18n::t("mig.note_profile"),
            ),
        }
    } else if lower.first().map(|s| s.as_str()) == Some("windows") {
        (None, i18n::t("mig.note_windows"))
    } else if matches!(
        lower.first().map(|s| s.as_str()),
        Some("program files") | Some("program files (x86)")
    ) {
        (None, i18n::t("mig.note_programs"))
    } else if lower.first().map(|s| s.as_str()) == Some("programdata") {
        (
            Some(join_from(PathBuf::from("/var/lib"), 1)),
            "ProgramData → /var/lib".into(),
        )
    } else {
        // Another drive / top-level folder: removable media mounts here.
        let user = home
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let base = PathBuf::from(format!("/media/{user}/{drive}"));
        (
            Some(join_from(base, 0)),
            i18n::tf("mig.note_drive", &[("drive", &drive.to_string())]),
        )
    }
}

/// ASCII case-insensitive replace (env-var expansion).
fn replace_ascii_ci(haystack: &str, needle: &str, value: &str) -> String {
    let lower = haystack.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(haystack.len());
    let mut rest = haystack;
    let mut rest_lower = lower.as_str();
    while let Some(idx) = rest_lower.find(&needle_lower) {
        out.push_str(&rest[..idx]);
        out.push_str(value);
        rest = &rest[idx + needle.len()..];
        rest_lower = &rest_lower[idx + needle.len()..];
    }
    out.push_str(rest);
    out
}

/// Decode a `.reg` file's bytes: UTF-16LE with BOM (what regedit
/// writes), UTF-16LE without BOM (heuristic), or plain UTF-8.
pub(crate) fn decode_reg_bytes(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.len() > 4 && bytes[1] == 0 && bytes[3] == 0 {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// Unescape a quoted .reg string body (`\\` and `\"`).
fn reg_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(next) => out.push(next),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Decode a `hex(2):` expandable-string value (UTF-16LE bytes, may be
/// wrapped across lines with trailing `\` continuations already joined).
fn decode_hex2(hex: &str) -> Option<String> {
    // Strict: every token is exactly two hex digits. A bad token
    // refuses the whole value — silently dropping it would shift
    // every following byte into a different path.
    let mut bytes = Vec::new();
    for token in hex.split(',') {
        let token = token.trim();
        if token.len() != 2 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        bytes.push(u8::from_str_radix(token, 16).ok()?);
    }
    if bytes.is_empty() || bytes.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s = String::from_utf16_lossy(&units);
    let s = s.trim_end_matches('\0');
    // Interior NUL / control bytes: not a path regedit wrote.
    if s.is_empty() || s.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(s.to_string())
}

/// Sections of a .reg export that hold folder paths worth importing.
fn reg_section_interesting(section: &str) -> bool {
    let s = section.to_ascii_lowercase();
    s.contains("quickaccess")
        || s.contains("typedpaths")
        || s.contains("user shell folders")
        || s.contains("\\shell folders")
        || s.contains("recentdocs")
        || s.contains("comdlg32\\placesbar")
        || s.contains("explorer\\streams")
}

/// Parse a Windows `.reg` export into import candidates. Only values
/// that look like absolute Windows paths are kept; duplicates (by
/// mapped path) collapse.
pub(crate) fn parse_reg_export(text: &str, home: &Path) -> Vec<ImportCandidate> {
    // Join line continuations first.
    let mut lines: Vec<String> = Vec::new();
    for raw in text.lines() {
        let line = raw.trim_end();
        if let Some(last) = lines.last_mut() {
            if last.ends_with('\\') && !last.ends_with("\\\\") {
                last.pop();
                last.push_str(line.trim());
                continue;
            }
        }
        lines.push(line.to_string());
    }
    let mut section = String::new();
    let mut out: Vec<ImportCandidate> = Vec::new();
    for line in &lines {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].to_string();
            continue;
        }
        if !reg_section_interesting(&section) {
            continue;
        }
        // "Name"="value"  or  "Name"=hex(2):xx,xx,...
        let Some(eq) = line.find('=') else { continue };
        let name_part = line[..eq].trim().trim_matches('"');
        let value_part = line[eq + 1..].trim();
        let value = if value_part.len() > 7 && value_part[..7].eq_ignore_ascii_case("hex(2):") {
            decode_hex2(&value_part[7..])
        } else if value_part.starts_with('"') && value_part.ends_with('"') && value_part.len() >= 2
        {
            Some(reg_unescape(&value_part[1..value_part.len() - 1]))
        } else {
            None
        };
        let Some(value) = value else { continue };
        let value = value.trim().to_string();
        // Keep only absolute drive paths / env-rooted paths.
        let looks_like_path = (value.len() > 3
            && value.as_bytes()[1] == b':'
            && (value.as_bytes()[2] == b'\\' || value.as_bytes()[2] == b'/'))
            || value.starts_with('%');
        if !looks_like_path {
            continue;
        }
        let (mapped, note) = map_windows_path(&value, home);
        let label = if name_part.is_empty()
            || name_part.chars().all(|c| c.is_ascii_digit())
            || name_part == "@"
        {
            mapped
                .as_ref()
                .map(|p| label_for_path(p))
                .unwrap_or_else(|| value.clone())
        } else {
            // Shell-folder value names are friendly already
            // ("Desktop", "Personal", "My Pictures", ...).
            match name_part {
                "Personal" => "Documents".to_string(),
                "My Pictures" => "Pictures".to_string(),
                "My Music" => "Music".to_string(),
                "My Video" => "Videos".to_string(),
                other => other.to_string(),
            }
        };
        if out
            .iter()
            .any(|c: &ImportCandidate| c.mapped.is_some() && c.mapped == mapped)
        {
            continue;
        }
        out.push(ImportCandidate::new(
            label,
            "Windows Explorer",
            value,
            mapped,
            note,
        ));
    }
    out
}

/// Discover importable bookmarks on this machine (GTK + Dolphin).
/// Windows known folders are already sidebar places, so they are not
/// re-imported; the .reg path covers coming *from* Windows.
pub(crate) fn discover_candidates(home: &Path) -> Vec<ImportCandidate> {
    let mut out = Vec::new();
    for rel in [".config/gtk-3.0/bookmarks", ".config/gtk-4.0/bookmarks"] {
        if let Ok(text) = std::fs::read_to_string(home.join(rel)) {
            out.extend(parse_gtk_bookmarks(&text));
        }
    }
    if let Ok(text) = std::fs::read_to_string(home.join(".local/share/user-places.xbel")) {
        out.extend(parse_dolphin_places(&text));
    }
    // De-duplicate by mapped path, first source wins.
    let mut seen: Vec<PathBuf> = Vec::new();
    out.retain(|c| match &c.mapped {
        Some(p) if seen.contains(p) => false,
        Some(p) => {
            seen.push(p.clone());
            true
        }
        None => true,
    });
    out
}

/// The path-equivalents table shown on wizard step 2 (and reused in
/// docs). (Windows, Linux, note)
pub(crate) const PATH_EQUIVALENTS: &[(&str, &str, &str)] = &[
    ("mig.eq_home_win", "mig.eq_home_linux", "mig.eq_home_note"),
    (
        "C:\\Users\\You\\AppData\\Roaming",
        "~/.config",
        "mig.eq_roaming_note",
    ),
    (
        "C:\\Users\\You\\AppData\\Local",
        "~/.local/share",
        "mig.eq_local_note",
    ),
    (
        "C:\\Program Files",
        "/usr/bin, /opt",
        "mig.eq_programs_note",
    ),
    ("C:\\Windows", "/usr, /etc", "mig.eq_windows_note"),
    ("mig.eq_drives_win", "/media/you/D", "mig.eq_drives_note"),
    ("mig.eq_bin_win", "mig.eq_bin_linux", "mig.eq_bin_note"),
    (
        "mig.eq_shortcuts_win",
        "mig.eq_shortcuts_linux",
        "mig.eq_shortcuts_note",
    ),
    (
        "mig.eq_address_win",
        "mig.eq_address_linux",
        "mig.eq_address_note",
    ),
];

// ---------------------------------------------------------------------------
// Shared modal-dialog drawing helpers (also used by folder_tools)
// ---------------------------------------------------------------------------

pub(crate) fn modal_rect(w: f32, h: f32) -> Rect {
    let bw = 880.0f32.min(w - 32.0).max(340.0);
    let bh = 620.0f32.min(h - 32.0).max(340.0);
    Rect::new((w - bw) / 2.0, (h - bh) / 2.0, bw, bh)
}

pub(crate) fn draw_modal_frame(
    app: &App,
    p: &mut Painter,
    text: &TextRenderer,
    w: f32,
    h: f32,
    title: &str,
    subtitle: &str,
) -> Rect {
    let t = &app.theme;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
    let r = modal_rect(w, h);
    p.shadow(
        r,
        8.0,
        Point::new(0.0, 8.0),
        24.0,
        Color::from_argb_u32(0x3800_0000),
    );
    p.rounded_rect(r, 8.0, t.dialog_surface());
    p.border(r, 8.0, 1.0, t.border);
    text.draw(
        p,
        &text.fit(title, 20.0, r.width() - 48.0),
        r.left() + 24.0,
        r.top() + 44.0,
        20.0,
        t.text,
    );
    if !subtitle.is_empty() {
        text.draw(
            p,
            &text.fit(subtitle, 13.0, r.width() - 48.0),
            r.left() + 24.0,
            r.top() + 68.0,
            13.0,
            t.text_muted,
        );
    }
    r
}

pub(crate) fn draw_button(
    app: &App,
    p: &mut Painter,
    text: &TextRenderer,
    rect: Rect,
    label: &str,
    primary: bool,
    enabled: bool,
) {
    let t = &app.theme;
    let bg = if primary && enabled {
        t.accent
    } else if primary {
        t.surface_hover
    } else {
        t.control
    };
    p.rounded_rect(rect, 6.0, bg);
    if !(primary && enabled) {
        p.border(rect, 6.0, 1.0, t.border);
    }
    let color = if primary && enabled {
        t.accent_text
    } else if enabled {
        t.text
    } else {
        t.text_muted.with_alpha(120)
    };
    let label = text.fit(label, 13.5, rect.width() - 16.0);
    let tw = text.width(&label, 13.5);
    text.draw(
        p,
        &label,
        rect.left() + (rect.width() - tw) / 2.0,
        rect.center().y + 5.0,
        13.5,
        color,
    );
}

pub(crate) fn draw_checkbox(
    app: &App,
    p: &mut Painter,
    text: &TextRenderer,
    x: f32,
    y_center: f32,
    checked: bool,
    label: &str,
) {
    let t = &app.theme;
    let box_r = Rect::new(x, y_center - 10.0, 20.0, 20.0);
    p.rounded_rect(box_r, 5.0, if checked { t.accent } else { t.control });
    p.border(box_r, 5.0, 1.0, if checked { t.accent } else { t.border });
    if checked {
        let c = box_r.center();
        p.line(
            Point::new(c.x - 5.0, c.y + 0.5),
            Point::new(c.x - 1.5, c.y + 4.0),
            2.0,
            t.accent_text,
        );
        p.line(
            Point::new(c.x - 1.5, c.y + 4.0),
            Point::new(c.x + 5.5, c.y - 4.5),
            2.0,
            t.accent_text,
        );
    }
    if !label.is_empty() {
        text.draw(p, label, x + 30.0, y_center + 5.0, 13.5, t.text);
    }
}

pub(crate) fn draw_segment(
    app: &App,
    p: &mut Painter,
    text: &TextRenderer,
    rect: Rect,
    label: &str,
    selected: bool,
) {
    let t = &app.theme;
    p.rounded_rect(rect, 6.0, if selected { t.accent } else { t.control });
    if !selected {
        p.border(rect, 6.0, 1.0, t.border);
    }
    let label = text.fit(label, 13.0, rect.width() - 16.0);
    let tw = text.width(&label, 13.0);
    text.draw(
        p,
        &label,
        rect.left() + (rect.width() - tw) / 2.0,
        rect.center().y + 5.0,
        13.0,
        if selected { t.accent_text } else { t.text },
    );
}

// ---------------------------------------------------------------------------
// The wizard
// ---------------------------------------------------------------------------

pub(crate) const WIZARD_STEPS: [&str; 4] = [
    "mig.step_import",
    "mig.step_paths",
    "mig.step_yours",
    "mig.step_default",
];

pub(crate) struct WizardDlg {
    pub step: usize,
    pub candidates: Vec<ImportCandidate>,
    pub reg_field: TextField,
    pub reg_focus: bool,
    pub scroll: f32,
    pub make_default: bool,
    pub context_menus: bool,
    pub status: String,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum WizAct {
    Back,
    Next,
    Skip,
    Finish,
    Candidate(usize),
    SelectAll,
    SelectNone,
    RegField,
    LoadReg,
    Theme(ThemePref),
    Accent(usize),
    Language(usize), // index into order: 0 = system, then LANGUAGES
    ToggleDefault,
    ToggleMenus,
}

fn wizard_layout(dlg: &WizardDlg, w: f32, h: f32) -> (Rect, Vec<(WizAct, Rect)>) {
    let r = modal_rect(w, h);
    let mut acts = Vec::new();
    // Footer buttons.
    let fy = r.bottom() - 60.0;
    acts.push((WizAct::Skip, Rect::new(r.left() + 24.0, fy, 110.0, 36.0)));
    if dlg.step < WIZARD_STEPS.len() - 1 {
        acts.push((
            WizAct::Next,
            Rect::new(r.right() - 24.0 - 110.0, fy, 110.0, 36.0),
        ));
        if dlg.step > 0 {
            acts.push((
                WizAct::Back,
                Rect::new(r.right() - 24.0 - 228.0, fy, 110.0, 36.0),
            ));
        }
    } else {
        acts.push((
            WizAct::Finish,
            Rect::new(r.right() - 24.0 - 160.0, fy, 160.0, 36.0),
        ));
        acts.push((
            WizAct::Back,
            Rect::new(r.right() - 24.0 - 278.0, fy, 110.0, 36.0),
        ));
    }
    let cx = r.left() + 24.0;
    let cw = r.width() - 48.0;
    match dlg.step {
        0 => {
            let list_top = r.top() + 118.0;
            let rows = candidate_rows_visible(r);
            for i in 0..dlg.candidates.len().min(rows) {
                acts.push((
                    WizAct::Candidate(i),
                    Rect::new(cx, list_top + i as f32 * 40.0, cw, 38.0),
                ));
            }
            let by = wizard_import_controls_y(dlg, r);
            acts.push((WizAct::SelectAll, Rect::new(cx, by, 120.0, 36.0)));
            acts.push((WizAct::SelectNone, Rect::new(cx + 132.0, by, 120.0, 36.0)));
            acts.push((WizAct::RegField, Rect::new(cx, by + 48.0, cw - 146.0, 36.0)));
            acts.push((
                WizAct::LoadReg,
                Rect::new(r.right() - 24.0 - 138.0, by + 48.0, 138.0, 36.0),
            ));
        }
        2 => {
            let y0 = r.top() + 128.0;
            for (i, pref) in [
                ThemePref::Light,
                ThemePref::Dark,
                ThemePref::Glass,
                ThemePref::System,
            ]
            .iter()
            .enumerate()
            {
                acts.push((
                    WizAct::Theme(*pref),
                    Rect::new(cx + 170.0 + i as f32 * 146.0, y0, 134.0, 36.0),
                ));
            }
            for i in 0..ACCENTS.len() {
                acts.push((
                    WizAct::Accent(i),
                    Rect::new(cx + 170.0 + i as f32 * 56.0, y0 + 76.0, 46.0, 46.0),
                ));
            }
            // Language: system + 7, two rows of four.
            for i in 0..8 {
                let col = (i % 4) as f32;
                let row = (i / 4) as f32;
                acts.push((
                    WizAct::Language(i),
                    Rect::new(
                        cx + 170.0 + col * 146.0,
                        y0 + 168.0 + row * 48.0,
                        134.0,
                        36.0,
                    ),
                ));
            }
        }
        3 => {
            let y0 = r.top() + 140.0;
            acts.push((WizAct::ToggleDefault, Rect::new(cx, y0, cw, 44.0)));
            acts.push((WizAct::ToggleMenus, Rect::new(cx, y0 + 56.0, cw, 44.0)));
        }
        _ => {}
    }
    (r, acts)
}

/// Y of the Select-all / .reg controls on wizard step 1: directly
/// under the compact empty-state panel when nothing was imported,
/// otherwise pinned above the footer under the candidate list.
fn wizard_import_controls_y(dlg: &WizardDlg, r: Rect) -> f32 {
    if dlg.candidates.is_empty() {
        let list_top = r.top() + 118.0;
        let panel_h = (r.bottom() - 180.0 - list_top).clamp(64.0, 196.0);
        list_top + panel_h + 16.0
    } else {
        r.bottom() - 168.0
    }
}

fn candidate_rows_visible(r: Rect) -> usize {
    // List sits between the intro line and the Select-all row.
    let list_top = r.top() + 118.0;
    let list_bottom = r.bottom() - 180.0;
    (((list_bottom - list_top) / 40.0).floor() as usize).max(1)
}

impl App {
    pub(crate) fn open_wizard(&mut self) {
        let home = crabby_core::home_dir().unwrap_or_else(|| PathBuf::from("/"));
        let mut candidates = discover_candidates(&home);
        // Already-pinned folders start unselected (nothing to do).
        for c in &mut candidates {
            if let Some(p) = &c.mapped {
                if self.library.favorites.contains(p) {
                    c.selected = false;
                    c.note = i18n::t("mig.already_pinned");
                }
            }
        }
        let mut reg_field = TextField::new(ui::WidgetId(60), &i18n::t("mig.reg_placeholder"));
        if let Ok(path) = std::env::var("CRABBY_WIZARD_REG") {
            reg_field.set_text(path);
        }
        let step = std::env::var("CRABBY_WIZARD_STEP")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0)
            .min(WIZARD_STEPS.len() - 1);
        let status = if candidates.is_empty() {
            i18n::t("mig.no_bookmarks")
        } else {
            i18n::tf(
                "mig.found_bookmarks",
                &[("count", &i18n::fmt_int(candidates.len() as i64))],
            )
        };
        self.wizard = Some(WizardDlg {
            step,
            candidates,
            reg_field,
            reg_focus: false,
            scroll: 0.0,
            make_default: self.settings.shell_default,
            context_menus: self.settings.shell_context_menus,
            status,
        });
        if std::env::var_os("CRABBY_WIZARD_REG").is_some() {
            self.wizard_load_reg();
        }
        self.focus = Focus::None;
    }

    fn wizard_load_reg(&mut self) {
        let home = crabby_core::home_dir().unwrap_or_else(|| PathBuf::from("/"));
        let Some(dlg) = &mut self.wizard else { return };
        let path = crate::settings::expand_home(dlg.reg_field.text().trim());
        match std::fs::read(&path) {
            Ok(bytes) => {
                let text = decode_reg_bytes(&bytes);
                let found = parse_reg_export(&text, &home);
                if found.is_empty() {
                    dlg.status =
                        i18n::tf("mig.no_paths_reg", &[("path", &path.display().to_string())]);
                } else {
                    let mut added = 0;
                    for cand in found {
                        if !dlg
                            .candidates
                            .iter()
                            .any(|c| c.mapped.is_some() && c.mapped == cand.mapped)
                        {
                            dlg.candidates.push(cand);
                            added += 1;
                        }
                    }
                    dlg.status = i18n::tf(
                        "mig.loaded_reg",
                        &[
                            ("count", &i18n::fmt_int(added as i64)),
                            ("path", &path.display().to_string()),
                        ],
                    );
                }
            }
            Err(e) => {
                dlg.status = i18n::tf(
                    "mig.could_not_read",
                    &[
                        ("path", &path.display().to_string()),
                        ("error", &e.to_string()),
                    ],
                );
            }
        }
    }

    /// Finish (or skip): pin selected imports, apply shell choices,
    /// remember the wizard ran. Appearance choices were applied live.
    fn wizard_finish(&mut self, apply_choices: bool) {
        let Some(dlg) = self.wizard.take() else {
            return;
        };
        let mut pinned = 0usize;
        if apply_choices {
            for cand in &dlg.candidates {
                if cand.selected {
                    if let Some(path) = &cand.mapped {
                        if path.is_dir() && self.library.favorites.add(path.clone()) {
                            pinned += 1;
                        }
                    }
                }
            }
            if pinned > 0 {
                self.save_library();
            }
            let want_default = dlg.make_default;
            let want_menus = dlg.context_menus;
            if want_default != self.settings.shell_default
                || want_menus != self.settings.shell_context_menus
            {
                self.settings.shell_default = want_default;
                self.settings.shell_context_menus = want_menus;
                self.apply_shell_settings();
            }
        }
        self.settings.wizard_done = true;
        self.save_settings();
        self.tab().status = if pinned > 0 {
            i18n::tf(
                "mig.welcome_pinned",
                &[("count", &i18n::fmt_int(pinned as i64))],
            )
        } else {
            i18n::t("mig.welcome")
        };
    }

    fn wizard_act(&mut self, act: WizAct) {
        match act {
            WizAct::Back => {
                if let Some(d) = &mut self.wizard {
                    d.step = d.step.saturating_sub(1);
                }
            }
            WizAct::Next => {
                if let Some(d) = &mut self.wizard {
                    d.step = (d.step + 1).min(WIZARD_STEPS.len() - 1);
                }
            }
            WizAct::Skip => self.wizard_finish(false),
            WizAct::Finish => self.wizard_finish(true),
            WizAct::Candidate(i) => {
                // Rows are windowed by scroll offset.
                let offset = self
                    .wizard
                    .as_ref()
                    .map(|d| (d.scroll / 40.0).floor() as usize)
                    .unwrap_or(0);
                if let Some(c) = self
                    .wizard
                    .as_mut()
                    .and_then(|d| d.candidates.get_mut(offset + i))
                {
                    if c.exists() {
                        c.selected = !c.selected;
                    }
                }
            }
            WizAct::SelectAll => {
                if let Some(d) = &mut self.wizard {
                    for c in &mut d.candidates {
                        c.selected = c.exists();
                    }
                }
            }
            WizAct::SelectNone => {
                if let Some(d) = &mut self.wizard {
                    for c in &mut d.candidates {
                        c.selected = false;
                    }
                }
            }
            WizAct::RegField => {
                if let Some(d) = &mut self.wizard {
                    d.reg_focus = true;
                }
            }
            WizAct::LoadReg => self.wizard_load_reg(),
            WizAct::Theme(pref) => {
                self.settings.theme_pref = pref;
                self.apply_appearance();
                self.save_settings();
            }
            WizAct::Accent(i) => {
                if let Some((_, hex)) = ACCENTS.get(i) {
                    self.settings.accent_hex = hex.to_string();
                    self.apply_appearance();
                    self.save_settings();
                }
            }
            WizAct::Language(i) => {
                let id = if i == 0 {
                    "system".to_string()
                } else {
                    i18n::LANGUAGES[i - 1].0.to_string()
                };
                self.settings.language = id;
                i18n::init(&self.settings.language);
                self.address.placeholder = i18n::t("field.path");
                self.search.placeholder = i18n::t("field.search_folder");
                self.save_settings();
            }
            WizAct::ToggleDefault => {
                if let Some(d) = &mut self.wizard {
                    d.make_default = !d.make_default;
                }
            }
            WizAct::ToggleMenus => {
                if let Some(d) = &mut self.wizard {
                    d.context_menus = !d.context_menus;
                }
            }
        }
    }

    pub(crate) fn wizard_key(&mut self, key: Key, mods: Modifiers) -> bool {
        if self.wizard.is_none() {
            return false;
        }
        let reg_focus = self.wizard.as_ref().is_some_and(|d| d.reg_focus);
        match key {
            Key::Escape => {
                if reg_focus {
                    if let Some(d) = &mut self.wizard {
                        d.reg_focus = false;
                    }
                } else {
                    self.wizard_finish(false);
                }
            }
            Key::Enter => {
                if reg_focus {
                    self.wizard_load_reg();
                } else {
                    let step = self.wizard.as_ref().map(|d| d.step).unwrap_or(0);
                    if step < WIZARD_STEPS.len() - 1 {
                        self.wizard_act(WizAct::Next);
                    } else {
                        self.wizard_finish(true);
                    }
                }
            }
            Key::Tab => {
                if self.wizard.as_ref().map(|d| d.step) == Some(0) {
                    if let Some(d) = &mut self.wizard {
                        d.reg_focus = !d.reg_focus;
                    }
                }
            }
            Key::Down => {
                if let Some(d) = &mut self.wizard {
                    d.scroll =
                        (d.scroll + 40.0).min((d.candidates.len() as f32 * 40.0 - 200.0).max(0.0));
                }
            }
            Key::Up => {
                if let Some(d) = &mut self.wizard {
                    d.scroll = (d.scroll - 40.0).max(0.0);
                }
            }
            _ => {
                if reg_focus {
                    if let Some(d) = &mut self.wizard {
                        Self::edit_field_key(&mut d.reg_field, key, mods);
                    }
                }
            }
        }
        true
    }

    pub(crate) fn wizard_text(&mut self, s: &str) -> bool {
        let Some(d) = &mut self.wizard else {
            return false;
        };
        if d.reg_focus {
            d.reg_field.insert(s);
        }
        true
    }

    pub(crate) fn wizard_wheel(&mut self, delta_y: f32) -> bool {
        let Some(d) = &mut self.wizard else {
            return false;
        };
        if d.step == 0 {
            let max = (d.candidates.len() as f32 * 40.0 - 200.0).max(0.0);
            d.scroll = (d.scroll + delta_y * 40.0).clamp(0.0, max);
        }
        true
    }

    pub(crate) fn wizard_click(&mut self, x: f32, y: f32, w: f32, h: f32) -> bool {
        let Some(dlg) = &self.wizard else {
            return false;
        };
        let (_, acts) = wizard_layout(dlg, w, h);
        let pt = Point::new(x, y);
        for (act, rect) in acts {
            if rect.contains(pt) {
                if act != WizAct::RegField {
                    if let Some(d) = &mut self.wizard {
                        d.reg_focus = false;
                    }
                }
                self.wizard_act(act);
                return true;
            }
        }
        true // modal
    }

    pub(crate) fn draw_wizard(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(dlg) = &self.wizard else { return };
        let t = &self.theme;
        let title = i18n::tf("mig.title", &[("step", &i18n::t(WIZARD_STEPS[dlg.step]))]);
        let subtitle = i18n::tf(
            "mig.subtitle",
            &[
                ("step", &i18n::fmt_int((dlg.step + 1) as i64)),
                ("total", &i18n::fmt_int(WIZARD_STEPS.len() as i64)),
            ],
        );
        let r = draw_modal_frame(self, p, text, w, h, &title, &subtitle);
        // Step dots.
        for i in 0..WIZARD_STEPS.len() {
            let cx = r.right() - 24.0 - 4.0 - (WIZARD_STEPS.len() - 1 - i) as f32 * 20.0;
            p.circle(
                Point::new(cx, r.top() + 34.0),
                4.0,
                if i == dlg.step {
                    t.accent
                } else {
                    t.surface_hover
                },
            );
        }
        let cx = r.left() + 24.0;
        let cw = r.width() - 48.0;
        match dlg.step {
            0 => self.draw_wizard_import(p, text, r, dlg),
            1 => {
                let mut y = r.top() + 116.0;
                text.draw(p, &i18n::t("mig.coming_from"), cx, y, 13.5, t.text);
                y += 30.0;
                for (win, linux, note) in PATH_EQUIVALENTS {
                    let resolve = |s: &str| {
                        if s.starts_with("mig.") {
                            i18n::t(s)
                        } else {
                            s.to_string()
                        }
                    };
                    let (win, linux, note) = (resolve(win), resolve(linux), resolve(note));
                    text.draw(p, &text.fit(&win, 13.0, 272.0), cx, y, 13.0, t.text);
                    text.draw(p, "→", cx + 282.0, y, 13.0, t.accent);
                    text.draw(
                        p,
                        &text.fit(&linux, 13.0, 205.0),
                        cx + 312.0,
                        y,
                        13.0,
                        t.text,
                    );
                    text.draw(
                        p,
                        &text.fit(&note, 12.0, cw - 525.0),
                        cx + 525.0,
                        y,
                        12.0,
                        t.text_muted,
                    );
                    y += 34.0;
                }
                text.draw(
                    p,
                    &i18n::t("mig.shortcuts_same"),
                    cx,
                    y + 12.0,
                    12.5,
                    t.text_muted,
                );
            }
            2 => {
                let y0 = r.top() + 128.0;
                for (label, y) in [
                    ("settings.theme", y0),
                    ("settings.accent", y0 + 76.0),
                    ("settings.language", y0 + 168.0),
                ] {
                    text.draw(p, &i18n::t(label), cx, y + 23.0, 14.0, t.text);
                }
                for (i, (pref, label)) in [
                    (ThemePref::Light, "settings.light"),
                    (ThemePref::Dark, "settings.dark"),
                    (ThemePref::Glass, "settings.glass"),
                    (ThemePref::System, "common.system_pref"),
                ]
                .iter()
                .enumerate()
                {
                    draw_segment(
                        self,
                        p,
                        text,
                        Rect::new(cx + 170.0 + i as f32 * 146.0, y0, 134.0, 36.0),
                        &i18n::t(label),
                        self.settings.theme_pref == *pref,
                    );
                }
                for (i, (name, hex)) in ACCENTS.iter().enumerate() {
                    let rect = Rect::new(cx + 170.0 + i as f32 * 56.0, y0 + 76.0, 46.0, 46.0);
                    let color = Color::from_hex(hex).unwrap_or(t.accent);
                    p.rounded_rect(rect, 10.0, color);
                    if self.settings.accent_hex.eq_ignore_ascii_case(hex) {
                        p.border(rect, 10.0, 2.0, t.text);
                        let c = rect.center();
                        p.line(
                            Point::new(c.x - 7.0, c.y + 0.5),
                            Point::new(c.x - 2.0, c.y + 5.5),
                            2.5,
                            Color::rgb(255, 255, 255),
                        );
                        p.line(
                            Point::new(c.x - 2.0, c.y + 5.5),
                            Point::new(c.x + 8.0, c.y - 6.0),
                            2.5,
                            Color::rgb(255, 255, 255),
                        );
                    }
                    let name_label = i18n::t(name);
                    let tw = text.width(&name_label, 10.5);
                    text.draw(
                        p,
                        &name_label,
                        rect.center().x - tw / 2.0,
                        rect.bottom() + 16.0,
                        10.5,
                        t.text_muted,
                    );
                }
                let lang_labels: Vec<String> = std::iter::once(i18n::t("common.system_pref"))
                    .chain(i18n::LANGUAGES.iter().map(|(_, n)| n.to_string()))
                    .collect();
                for (i, label) in lang_labels.iter().enumerate() {
                    let col = (i % 4) as f32;
                    let row = (i / 4) as f32;
                    let id = if i == 0 {
                        "system"
                    } else {
                        i18n::LANGUAGES[i - 1].0
                    };
                    draw_segment(
                        self,
                        p,
                        text,
                        Rect::new(
                            cx + 170.0 + col * 146.0,
                            y0 + 168.0 + row * 48.0,
                            134.0,
                            36.0,
                        ),
                        label,
                        self.settings.language == id,
                    );
                }
                text.draw(
                    p,
                    &i18n::t("mig.applied"),
                    cx,
                    y0 + 300.0,
                    12.5,
                    t.text_muted,
                );
            }
            _ => {
                let y0 = r.top() + 140.0;
                text.draw(
                    p,
                    &i18n::t("mig.default_question"),
                    cx,
                    r.top() + 112.0,
                    13.5,
                    t.text,
                );
                draw_checkbox(
                    self,
                    p,
                    text,
                    cx,
                    y0 + 22.0,
                    dlg.make_default,
                    &i18n::t("mig.make_default"),
                );
                draw_checkbox(
                    self,
                    p,
                    text,
                    cx,
                    y0 + 78.0,
                    dlg.context_menus,
                    &i18n::t("mig.context_menus"),
                );
                let selected = dlg.candidates.iter().filter(|c| c.selected).count();
                let summary = i18n::tf(
                    "mig.ready_summary",
                    &[
                        ("selected", &i18n::fmt_int(selected as i64)),
                        (
                            "theme",
                            &i18n::t(match self.settings.theme_pref {
                                ThemePref::Light => "settings.light",
                                ThemePref::Dark => "settings.dark",
                                ThemePref::Glass => "settings.glass",
                                ThemePref::System => "common.system_pref",
                            }),
                        ),
                        (
                            "accent",
                            &ACCENTS
                                .iter()
                                .find(|(_, hex)| self.settings.accent_hex.eq_ignore_ascii_case(hex))
                                .map(|(name, _)| i18n::t(name))
                                .unwrap_or_else(|| i18n::t("common.custom")),
                        ),
                        (
                            "language",
                            &if self.settings.language == "system" {
                                i18n::t("common.system_pref")
                            } else {
                                i18n::LANGUAGES
                                    .iter()
                                    .find(|(id, _)| *id == self.settings.language)
                                    .map(|(_, n)| n.to_string())
                                    .unwrap_or_else(|| self.settings.language.clone())
                            },
                        ),
                    ],
                );
                text.draw(p, &summary, cx, y0 + 150.0, 13.5, t.text);
                text.draw(
                    p,
                    &i18n::t("mig.nothing_uploaded"),
                    cx,
                    y0 + 180.0,
                    12.5,
                    t.text_muted,
                );
            }
        }
        // Footer.
        let fy = r.bottom() - 60.0;
        draw_button(
            self,
            p,
            text,
            Rect::new(r.left() + 24.0, fy, 110.0, 36.0),
            &i18n::t("common.skip"),
            false,
            true,
        );
        if dlg.step < WIZARD_STEPS.len() - 1 {
            if dlg.step > 0 {
                draw_button(
                    self,
                    p,
                    text,
                    Rect::new(r.right() - 24.0 - 228.0, fy, 110.0, 36.0),
                    &i18n::t("common.back"),
                    false,
                    true,
                );
            }
            draw_button(
                self,
                p,
                text,
                Rect::new(r.right() - 24.0 - 110.0, fy, 110.0, 36.0),
                &i18n::t("common.next"),
                true,
                true,
            );
        } else {
            draw_button(
                self,
                p,
                text,
                Rect::new(r.right() - 24.0 - 278.0, fy, 110.0, 36.0),
                "Back",
                false,
                true,
            );
            draw_button(
                self,
                p,
                text,
                Rect::new(r.right() - 24.0 - 160.0, fy, 160.0, 36.0),
                &i18n::t("mig.finish"),
                true,
                true,
            );
        }
        let _ = cw;
    }

    fn draw_wizard_import(&self, p: &mut Painter, text: &TextRenderer, r: Rect, dlg: &WizardDlg) {
        let t = &self.theme;
        let cx = r.left() + 24.0;
        let cw = r.width() - 48.0;
        // Status / intro (two lines max).
        let mut line = String::new();
        let mut y = r.top() + 92.0;
        for word in dlg.status.split_whitespace() {
            if text.width(&line, 12.5) + text.width(word, 12.5) > cw && !line.is_empty() {
                text.draw(p, &line, cx, y, 12.5, t.text_muted);
                y += 18.0;
                line = String::new();
                if y > r.top() + 112.0 {
                    break;
                }
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
        if !line.is_empty() && y <= r.top() + 112.0 {
            text.draw(p, &line, cx, y, 12.5, t.text_muted);
        }
        let list_top = r.top() + 118.0;
        let rows = candidate_rows_visible(r);
        let offset = (dlg.scroll / 40.0).floor() as usize;
        if dlg.candidates.is_empty() {
            // Compact empty state: a short panel naming the import
            // sources, not a giant blank box filling the dialog.
            let panel_h = (r.bottom() - 180.0 - list_top).clamp(64.0, 196.0);
            let panel = Rect::new(cx, list_top, cw, panel_h);
            p.rounded_rect(panel, 8.0, t.background);
            p.border(panel, 8.0, 1.0, t.border);
            let line1 = i18n::t("mig.no_imported");
            let line2 = i18n::t("mig.load_reg_hint");
            text.draw(p, &line1, cx + 20.0, list_top + 34.0, 14.0, t.text);
            text.draw(
                p,
                &text.fit(&line2, 12.5, cw - 40.0),
                cx + 20.0,
                list_top + 58.0,
                12.5,
                t.text_muted,
            );
            // What can be imported, so the step explains itself
            // even when nothing was found on this machine.
            let mut sy = list_top + 94.0;
            for source in [
                i18n::t("mig.source_bookmarks"),
                i18n::t("mig.source_windows"),
                i18n::t("mig.source_finder"),
            ] {
                if sy > panel.bottom() - 14.0 {
                    break;
                }
                p.circle(Point::new(cx + 26.0, sy - 4.0), 3.0, t.accent);
                text.draw(
                    p,
                    &text.fit(&source, 12.5, cw - 64.0),
                    cx + 40.0,
                    sy,
                    12.5,
                    t.text_muted,
                );
                sy += 26.0;
            }
        }
        for (row, cand) in dlg.candidates.iter().skip(offset).take(rows).enumerate() {
            let y = list_top + row as f32 * 40.0;
            let row_r = Rect::new(cx, y, cw, 38.0);
            p.rounded_rect(
                row_r,
                8.0,
                if cand.selected {
                    t.surface_selected
                } else {
                    t.background
                },
            );
            p.border(row_r, 8.0, 1.0, t.border);
            draw_checkbox(self, p, text, cx + 12.0, y + 19.0, cand.selected, "");
            let title = format!("{}  ·  {}", cand.label, cand.source);
            text.draw(
                p,
                &text.fit(&title, 13.5, 296.0),
                cx + 48.0,
                y + 24.0,
                13.5,
                t.text,
            );
            let detail = match &cand.mapped {
                Some(path) => {
                    if cand.original == path.display().to_string() {
                        path.display().to_string()
                    } else {
                        format!("{}  →  {}", cand.original, path.display())
                    }
                }
                None => i18n::tf("mig.no_equivalent", &[("path", &cand.original)]),
            };
            let detail = if cand.note.is_empty() {
                detail
            } else {
                format!("{detail}  ·  {}", cand.note)
            };
            text.draw(
                p,
                &text.fit(
                    &detail,
                    12.0,
                    if cand.exists() {
                        cw - 370.0
                    } else {
                        cw - 470.0
                    },
                ),
                cx + 360.0,
                y + 24.0,
                12.0,
                if cand.exists() {
                    t.text_muted
                } else {
                    t.danger
                },
            );
            if !cand.exists() && cand.mapped.is_some() {
                text.draw(
                    p,
                    &i18n::t("common.not_found"),
                    r.right() - 96.0,
                    y + 24.0,
                    12.0,
                    t.danger,
                );
            }
        }
        if dlg.candidates.len() > rows {
            text.draw(
                p,
                &i18n::tf(
                    "mig.showing",
                    &[
                        ("from", &i18n::fmt_int((offset + 1) as i64)),
                        (
                            "to",
                            &i18n::fmt_int((offset + rows).min(dlg.candidates.len()) as i64),
                        ),
                        ("total", &i18n::fmt_int(dlg.candidates.len() as i64)),
                    ],
                ),
                cx,
                r.bottom() - 176.0,
                11.5,
                t.text_muted,
            );
        }
        let by = wizard_import_controls_y(dlg, r);
        draw_button(
            self,
            p,
            text,
            Rect::new(cx, by, 120.0, 36.0),
            &i18n::t("common.select_all"),
            false,
            true,
        );
        draw_button(
            self,
            p,
            text,
            Rect::new(cx + 132.0, by, 120.0, 36.0),
            &i18n::t("common.select_none"),
            false,
            true,
        );
        self.draw_field(
            p,
            text,
            Rect::new(cx, by + 48.0, cw - 146.0, 36.0),
            &dlg.reg_field,
            dlg.reg_focus,
        );
        draw_button(
            self,
            p,
            text,
            Rect::new(r.right() - 24.0 - 138.0, by + 48.0, 138.0, 36.0),
            &i18n::t("mig.load_reg"),
            false,
            true,
        );
    }

    // ---- pinned (favorites) sidebar --------------------------------------

    /// PINNED section rows; empty (zero height) when nothing is pinned,
    /// so the sidebar layout is unchanged for users without favorites.
    pub(crate) fn pinned_sidebar_rows(&self, h: f32) -> (f32, Vec<(Rect, usize)>) {
        let side_top = TABS_H + TOOLBAR_H;
        let header_y = side_top + 48.0 + self.places.len() as f32 * 42.0 + 14.0;
        let card_y = h - STATUS_H - self.terminal.height() - 104.0;
        let mut rows = Vec::new();
        if self.library.favorites.items.is_empty() {
            return (header_y, rows);
        }
        let mut y = header_y + 18.0;
        for i in 0..self.library.favorites.items.len() {
            if y + 36.0 > card_y - 8.0 {
                break;
            }
            rows.push((
                Rect::new(self.sidebar_x() + 10.0, y, SIDEBAR_W - 20.0, 36.0),
                i,
            ));
            y += 42.0;
        }
        (header_y, rows)
    }

    pub(crate) fn pinned_sidebar_bottom(&self, h: f32) -> f32 {
        let (header_y, rows) = self.pinned_sidebar_rows(h);
        if rows.is_empty() {
            // No pinned section: network header sits where it always did.
            header_y - 14.0
        } else {
            rows.last().map(|(r, _)| r.bottom()).unwrap_or(header_y)
        }
    }

    pub(crate) fn draw_pinned_sidebar(&self, p: &mut Painter, text: &TextRenderer, h: f32) {
        if self.library.favorites.items.is_empty() {
            return;
        }
        let t = &self.theme;
        let (header_y, rows) = self.pinned_sidebar_rows(h);
        let header = text.fit(&i18n::t("mig.pinned_header"), 11.0, SIDEBAR_W - 36.0);
        text.draw(
            p,
            &header,
            sidebar_text_x(text, &header, 11.0, self.win_w, 18.0),
            header_y + 12.0,
            11.0,
            t.text_muted,
        );
        let sx = self.sidebar_x();
        let rtl = i18n::is_rtl();
        for (r, idx) in rows {
            let Some(path) = self.library.favorites.items.get(idx) else {
                continue;
            };
            if *path == self.tab_ref().current {
                p.rounded_rect(r, 8.0, t.surface_selected);
            }
            let label = text.fit(&label_for_path(path), 13.0, SIDEBAR_W - 64.0);
            crate::icons::folder(
                p,
                Rect::new(
                    if rtl {
                        sx + SIDEBAR_W - 40.0
                    } else {
                        sx + 20.0
                    },
                    r.center().y - 10.0,
                    20.0,
                    20.0,
                ),
                t,
            );
            let lx = if rtl {
                sx + SIDEBAR_W - 52.0 - text.width(&label, 13.0)
            } else {
                sx + 52.0
            };
            text.draw(
                p,
                &label,
                lx,
                r.center().y + 5.0,
                13.0,
                if path.is_dir() { t.text } else { t.text_muted },
            );
        }
    }

    pub(crate) fn pinned_sidebar_click(&mut self, x: f32, y: f32, h: f32) -> bool {
        let (_, rows) = self.pinned_sidebar_rows(h);
        let pt = Point::new(x, y);
        for (r, idx) in rows {
            if r.contains(pt) {
                if let Some(path) = self.library.favorites.items.get(idx).cloned() {
                    if path.is_dir() {
                        self.navigate(path);
                    } else {
                        self.tab().status = i18n::tf(
                            "mig.pinned_missing",
                            &[("path", &path.display().to_string())],
                        );
                    }
                }
                return true;
            }
        }
        false
    }

    /// Pin/unpin the selected folder (or the current folder).
    pub(crate) fn toggle_pin_selected(&mut self) {
        let target = self
            .selected_entries()
            .into_iter()
            .find(|e| e.is_dir)
            .map(|e| e.path)
            .unwrap_or_else(|| self.tab_ref().current.clone());
        let now_pinned = self.library.favorites.toggle(target.clone());
        self.save_library();
        self.tab().status = if now_pinned {
            i18n::tf(
                "mig.pinned_status",
                &[("path", &target.display().to_string())],
            )
        } else {
            i18n::tf(
                "mig.unpinned_status",
                &[("path", &target.display().to_string())],
            )
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> PathBuf {
        PathBuf::from("/home/roshan")
    }

    #[test]
    fn gtk_bookmarks_parse() {
        let text = "file:///home/roshan/Documents\n\
                    file:///home/roshan/My%20Projects Work Stuff\n\
                    # comment\n\
                    smb://server/share Remote\n\
                    file://localhost/home/roshan/Downloads Downloads\n";
        let found = parse_gtk_bookmarks(text);
        assert_eq!(found.len(), 3);
        assert_eq!(found[0].label, "Documents");
        assert_eq!(found[0].source, "Nautilus");
        assert_eq!(found[1].label, "Work Stuff");
        assert_eq!(
            found[1].mapped.as_deref(),
            Some(Path::new("/home/roshan/My Projects"))
        );
        assert_eq!(found[2].label, "Downloads");
    }

    #[test]
    fn dolphin_places_parse() {
        let text = r#"<?xml version="1.0"?>
<xbel>
 <bookmark href="file:///home/roshan/Projects">
  <title>Projects &amp; Code</title>
 </bookmark>
 <bookmark href="trash:/"><title>Trash</title></bookmark>
 <bookmark href="file:///mnt/data"><title></title></bookmark>
</xbel>"#;
        let found = parse_dolphin_places(text);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].label, "Projects & Code");
        assert_eq!(found[0].source, "Dolphin");
        assert_eq!(found[1].label, "data");
    }

    #[test]
    fn windows_path_mapping() {
        let h = home();
        assert_eq!(
            map_windows_path(r"C:\Users\Roshan\Documents\Taxes", &h).0,
            Some(PathBuf::from("/home/roshan/Documents/Taxes"))
        );
        assert_eq!(
            map_windows_path(r"C:\Users\Roshan", &h).0,
            Some(PathBuf::from("/home/roshan"))
        );
        assert_eq!(
            map_windows_path(r"C:\Users\Roshan\AppData\Roaming\Code", &h).0,
            Some(PathBuf::from("/home/roshan/.config/Code"))
        );
        assert_eq!(
            map_windows_path(r"%USERPROFILE%\Downloads", &h).0,
            Some(PathBuf::from("/home/roshan/Downloads"))
        );
        assert_eq!(
            map_windows_path(r"D:\Media\Movies", &h).0,
            Some(PathBuf::from("/media/roshan/D/Media/Movies"))
        );
        assert_eq!(map_windows_path(r"C:\Program Files\Git", &h).0, None);
        assert_eq!(map_windows_path(r"C:\Windows\System32", &h).0, None);
        assert_eq!(map_windows_path(r"\\server\share\docs", &h).0, None);
    }

    #[test]
    fn reg_export_parse() {
        // hex(2) for %USERPROFILE%\Pictures, UTF-16LE.
        let pic: Vec<String> = "%USERPROFILE%\\Pictures\0"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .map(|b| format!("{b:02x}"))
            .collect();
        let text = format!(
            "Windows Registry Editor Version 5.00\n\n\
             [HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\QuickAccess]\n\
             \"0\"=\"C:\\\\Users\\\\Roshan\\\\Documents\"\n\
             \"1\"=\"D:\\\\Media\"\n\n\
             [HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders]\n\
             \"Desktop\"=\"%USERPROFILE%\\\\Desktop\"\n\
             \"My Pictures\"=hex(2):{}\n\
             \"Personal\"=\"C:\\\\Users\\\\Roshan\\\\Documents\"\n\n\
             [HKEY_CURRENT_USER\\Software\\Unrelated]\n\
             \"Nope\"=\"C:\\\\Users\\\\Roshan\\\\Secret\"\n",
            pic.join(",")
        );
        let found = parse_reg_export(&text, &home());
        let labels: Vec<&str> = found.iter().map(|c| c.label.as_str()).collect();
        // Documents dedupes (QuickAccess + Personal), unrelated skipped.
        assert_eq!(labels, ["Documents", "Media", "Desktop", "Pictures"]);
        assert_eq!(
            found[3].mapped.as_deref(),
            Some(Path::new("/home/roshan/Pictures"))
        );
        assert!(found.iter().all(|c| c.source == "Windows Explorer"));
    }

    #[test]
    fn reg_utf16_decode() {
        let text = "[HKEY_CURRENT_USER\\x]\r\n\"a\"=\"b\"\r\n";
        let mut bytes = vec![0xFF, 0xFE];
        for u in text.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(decode_reg_bytes(&bytes), text);
        assert_eq!(decode_reg_bytes(text.as_bytes()), text);
    }

    #[test]
    fn percent_and_uri() {
        assert_eq!(percent_decode("/a%20b/%zz"), "/a b/%zz");
        assert_eq!(
            file_uri_to_path("file:///home/x"),
            Some(PathBuf::from("/home/x"))
        );
        assert_eq!(file_uri_to_path("file://server/share"), None);
        assert_eq!(file_uri_to_path("trash:/"), None);
    }

    #[test]
    fn proof67_migration_hostile() {
        let h = home();
        // `..` must not map outside the promised base.
        assert_eq!(map_windows_path(r"C:\Users\Roshan\..\..\etc", &h).0, None);
        assert_eq!(map_windows_path(r"D:\Media\..\..\etc", &h).0, None);
        assert_eq!(map_windows_path(r"C:\Users\..\etc", &h).0, None);
        // Env vars are case-insensitive on Windows.
        assert_eq!(
            map_windows_path(r"%userprofile%\Downloads", &h).0,
            Some(PathBuf::from("/home/roshan/Downloads"))
        );
        // hex(2): a bad token refuses the whole value, never shifts bytes.
        assert_eq!(decode_hex2("43,00,zz,00"), None);
        assert_eq!(decode_hex2("43,00,3a"), None); // odd byte count
        assert_eq!(decode_hex2("43,00,00,00,44,00"), None); // interior NUL
        assert_eq!(decode_hex2(""), None);
        // file URIs: control bytes, query/fragment, spoofed host refused;
        // LOCALHOST is the local host.
        assert_eq!(file_uri_to_path("file:///home/x%00y"), None);
        assert_eq!(file_uri_to_path("file:///home/x%0ay"), None);
        assert_eq!(file_uri_to_path("file:///home/x#frag"), None);
        assert_eq!(file_uri_to_path("file:///home/x?q=1"), None);
        assert_eq!(
            file_uri_to_path("file://LOCALHOST/home/x"),
            Some(PathBuf::from("/home/x"))
        );
        // Dolphin: data-href must not spoof href; <bookmarkfoo> is not
        // a bookmark; labels carry no bidi/format spoofing.
        let text = "<bookmarkfoo href=\"file:///etc\"><title>X</title></bookmarkfoo>\
                    <bookmark data-href=\"file:///etc\" href=\"file:///home/roshan/Docs\">\
                    <title>Docs\u{202e}gpj</title></bookmark>";
        let found = parse_dolphin_places(text);
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].mapped.as_deref(),
            Some(Path::new("/home/roshan/Docs"))
        );
        assert!(!found[0].label.contains('\u{202e}'));
        // GTK label format chars stripped too.
        let found = parse_gtk_bookmarks("file:///home/roshan/Docs Evil\u{2066}Label\n");
        assert!(!found[0].label.contains('\u{2066}'));
    }
}
