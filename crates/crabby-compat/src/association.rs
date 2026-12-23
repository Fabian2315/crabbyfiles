//! `.exe` (and friends) file association: what happens when the
//! user double-clicks a Windows program in CrabbyFiles.
//!
//! Real parts: the decision function classifies the actual file
//! (structural PE/MSI check from `detection`), resolves `.lnk`
//! shortcuts by parsing the shortcut format, reads the system's
//! current `mimeapps.list` defaults from injectable config dirs,
//! and can install Crabby's association into a caller-supplied
//! config directory (writing `applications/crabby-compat.desktop`
//! and patching `mimeapps.list` there — never the real home
//! unless the caller passes it after user confirmation).
//!
//! Honest limits: installing an association does not launch
//! anything; the decision returns what *should* happen. The CLI
//! `open` target is a dry-run plan unless `--execute` is given,
//! and only a Launch decision may execute (through the same
//! guarded plan/execute path as `run`). A renamed text file
//! with an `.exe` extension is rejected, not launched.

use crate::detection::{classify_windows_binary, BinaryKind, PeArch};
use crate::profile::ProfileStore;
use crate::textfmt::{read_bounded_text, MAX_TEXT_INPUT_BYTES};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handler {
    /// Crabby compatibility (profile + runtime plan).
    CrabbyCompat,
    /// Always ask the user first.
    Ask,
    /// Route to the seamless VM instead of Wine/Proton.
    SeamlessVm,
    /// Do not open with any compatibility handler.
    None,
}

impl Handler {
    pub fn label(self) -> &'static str {
        match self {
            Self::CrabbyCompat => "Crabby Compatibility",
            Self::Ask => "Ask each time",
            Self::SeamlessVm => "Seamless VM",
            Self::None => "No handler",
        }
    }
}

/// Extensions Crabby associates, with the MIME type used in
/// `mimeapps.list` / the `.desktop` entry. This is Crabby's table,
/// aligned with shared-mime-info names where they exist.
pub const ASSOCIATED_EXTENSIONS: &[(&str, &str)] = &[
    ("exe", "application/x-ms-dos-executable"),
    ("com", "application/x-ms-dos-executable"),
    ("scr", "application/x-ms-dos-executable"),
    ("msi", "application/x-msi"),
    ("bat", "application/x-wine-extension-cmd"),
    ("cmd", "application/x-wine-extension-cmd"),
    ("lnk", "application/x-ms-shortcut"),
];

pub fn mime_for_extension(ext: &str) -> Option<&'static str> {
    let ext = ext.to_ascii_lowercase();
    ASSOCIATED_EXTENSIONS
        .iter()
        .find(|(e, _)| *e == ext)
        .map(|(_, mime)| *mime)
}

#[derive(Clone, Debug)]
pub struct AssociationTable {
    /// Per-extension overrides; unlisted associated extensions use
    /// the default handler.
    overrides: Vec<(String, Handler)>,
    pub default_handler: Handler,
}

impl Default for AssociationTable {
    fn default() -> Self {
        Self {
            overrides: Vec::new(),
            default_handler: Handler::CrabbyCompat,
        }
    }
}

impl AssociationTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, extension: &str, handler: Handler) {
        let ext = extension.trim_start_matches('.').to_ascii_lowercase();
        match self.overrides.iter_mut().find(|(e, _)| *e == ext) {
            Some(existing) => existing.1 = handler,
            None => self.overrides.push((ext, handler)),
        }
    }

    /// Handler for an extension, or `None` when the extension is
    /// not a Windows-program extension Crabby associates at all.
    pub fn handler_for(&self, extension: &str) -> Option<Handler> {
        let ext = extension.trim_start_matches('.').to_ascii_lowercase();
        mime_for_extension(&ext)?;
        Some(
            self.overrides
                .iter()
                .find(|(e, _)| *e == ext)
                .map(|(_, h)| *h)
                .unwrap_or(self.default_handler),
        )
    }
}

// ---------------------------------------------------------- decision

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenDecision {
    /// Build a launch plan (profile already resolved when a store
    /// was supplied).
    Launch {
        kind: BinaryKind,
        arch: Option<PeArch>,
        profile_id: Option<String>,
        reasons: Vec<String>,
    },
    AskUser {
        reason: String,
    },
    SeamlessVm {
        reason: String,
    },
    /// Not a Windows program, or association says no handler.
    Reject {
        reason: String,
    },
}

/// Decide what double-clicking `path` should do. `head` is the
/// file's first bytes (caller reads them; classification is
/// structural, so a renamed text file is rejected here).
pub fn decide_open(
    path: &Path,
    head: &[u8],
    table: &AssociationTable,
    profiles: Option<&ProfileStore>,
) -> OpenDecision {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let Some(handler) = table.handler_for(&ext) else {
        return OpenDecision::Reject {
            reason: format!(".{ext} is not a Windows program extension Crabby associates"),
        };
    };
    if ext == "lnk" {
        return match parse_lnk_target(head) {
            Some(target) => OpenDecision::AskUser {
                reason: format!(
                    "shortcut points at {target}; resolve it to a local \
                     program before deciding (the target may not exist here)"
                ),
            },
            None => OpenDecision::Reject {
                reason: "shortcut has no readable local target".into(),
            },
        };
    }
    let (kind, arch) = classify_windows_binary(path, head);
    if kind == BinaryKind::NotWindows {
        return OpenDecision::Reject {
            reason: format!(
                "{} has a .{ext} name but is not a valid Windows program \
                 (structural check failed); refusing to offer a launch",
                path.display()
            ),
        };
    }
    match handler {
        Handler::None => OpenDecision::Reject {
            reason: format!(".{ext} association is set to no handler"),
        },
        Handler::Ask => OpenDecision::AskUser {
            reason: format!(".{ext} association is set to ask each time"),
        },
        Handler::SeamlessVm => OpenDecision::SeamlessVm {
            reason: format!(".{ext} association routes to the seamless VM"),
        },
        Handler::CrabbyCompat => {
            let mut reasons = vec![format!(
                ".{ext} handled by Crabby Compatibility ({kind:?}{})",
                arch.map(|a| format!(", {}", a.label())).unwrap_or_default()
            )];
            let profile_id = profiles.and_then(|store| {
                let resolved = store.resolve(path);
                reasons.extend(resolved.provenance.iter().cloned());
                resolved.profile_id
            });
            if kind == BinaryKind::MsiInstaller || kind == BinaryKind::BatchScript {
                reasons.push(
                    "MSI/batch run through Wine host tools (msiexec/cmd), \
                     not Proton directly"
                        .into(),
                );
            }
            OpenDecision::Launch {
                kind,
                arch,
                profile_id,
                reasons,
            }
        }
    }
}

// ------------------------------------------------------- .lnk parsing

fn u16le(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(off)?, *b.get(off + 1)?]))
}
fn u32le(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *b.get(off)?,
        *b.get(off + 1)?,
        *b.get(off + 2)?,
        *b.get(off + 3)?,
    ]))
}

/// Extract the local target path from a Windows `.lnk` shortcut.
/// Parses the documented shell-link structure: 76-byte header,
/// optional IDList, then LinkInfo with LocalBasePath (ANSI, or
/// Unicode when the LinkInfo header is large enough to carry the
/// Unicode offset). Bounds-checked throughout; returns `None` for
/// anything malformed rather than guessing.
pub fn parse_lnk_target(bytes: &[u8]) -> Option<String> {
    const CLSID: [u8; 16] = [
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x46,
    ];
    if bytes.len() < 76 || u32le(bytes, 0)? != 0x4C || bytes[4..20] != CLSID {
        return None;
    }
    let flags = u32le(bytes, 0x14)?;
    let has_id_list = flags & 0x1 != 0;
    let has_link_info = flags & 0x2 != 0;
    if !has_link_info {
        return None;
    }
    let mut off = 76usize;
    if has_id_list {
        let size = u16le(bytes, off)? as usize;
        off = off.checked_add(2)?.checked_add(size)?;
    }
    let link_info_size = u32le(bytes, off)? as usize;
    let header_size = u32le(bytes, off + 4)? as usize;
    if link_info_size < 0x1C
        || header_size < 0x1C
        || header_size > link_info_size
        || off.checked_add(link_info_size)? > bytes.len()
    {
        return None;
    }
    let info = &bytes[off..off + link_info_size];
    // LinkInfoFlags bit 0 (VolumeIDAndLocalBasePath): without
    // it the LocalBasePath fields are not present, whatever
    // bytes sit at their offsets.
    if u32le(info, 0x08)? & 0x1 == 0 {
        return None;
    }
    // A target is a plain path: no control characters (a
    // newline could forge log/desktop lines downstream).
    let sane = |s: &str| {
        !s.is_empty()
            && !s
                .chars()
                .any(|c| c.is_control() || crate::textfmt::is_format_char(c))
    };
    // Unicode LocalBasePath offset exists when header >= 0x24.
    // A present-but-invalid Unicode offset (into the header,
    // unterminated, control-bearing) refuses the shortcut
    // rather than falling back to a second, divergent target.
    if header_size >= 0x24 {
        if let Some(uni_off) = u32le(info, 0x1C) {
            if uni_off > 0 {
                if (uni_off as usize) < header_size {
                    return None;
                }
                let s = read_utf16z(info, uni_off as usize)?;
                return sane(&s).then_some(s);
            }
        }
    }
    let ansi_off = u32le(info, 0x10)? as usize;
    if ansi_off < header_size || ansi_off >= info.len() {
        return None;
    }
    let end = info[ansi_off..].iter().position(|&c| c == 0)? + ansi_off;
    // Strict UTF-8: a lossy-mangled ANSI path names a different
    // file than the shortcut does, so refuse instead.
    let target = std::str::from_utf8(&info[ansi_off..end]).ok()?;
    sane(target).then(|| target.to_string())
}

fn read_utf16z(bytes: &[u8], off: usize) -> Option<String> {
    let mut units = Vec::new();
    let mut i = off;
    loop {
        let unit = u16le(bytes, i)?;
        if unit == 0 {
            break;
        }
        units.push(unit);
        i += 2;
        if units.len() > 4096 {
            return None;
        }
    }
    String::from_utf16(&units).ok()
}

// ------------------------------------------------- freedesktop wiring

pub const DESKTOP_ID: &str = "crabby-compat.desktop";

/// The `.desktop` entry that makes Crabby the handler. `Exec`
/// points at the crabby-compat binary with `%f` (single file).
///
/// The exec path is always double-quoted per the desktop-entry
/// spec, with `%` doubled (`%%`, so a path cannot smuggle a field
/// code) and `"`, `\`, `$`, and backtick backslash-escaped inside
/// the quotes. A path containing control characters (newline
/// included) or non-UTF-8 bytes is rejected: either could forge
/// extra desktop-entry lines (e.g. a second `Exec=`) or cannot be
/// represented in the UTF-8 entry at all.
pub fn try_render_desktop_entry(exec_path: &Path) -> Result<String, String> {
    let exec = exec_path.to_str().ok_or_else(|| {
        "exec path is not valid UTF-8 and cannot be written to a desktop entry".to_string()
    })?;
    if exec.is_empty() {
        return Err("exec path is empty".to_string());
    }
    if exec
        .chars()
        .any(|c| c.is_control() || crate::textfmt::is_format_char(c))
    {
        return Err(
            "exec path contains control or bidi/format characters; refusing to write a desktop entry for it"
                .to_string(),
        );
    }
    // A relative Exec resolves through PATH at click time:
    // whichever `crabby-compat` (or planted namesake) is
    // first there would run, not the binary this entry was
    // rendered for.
    if !exec_path.is_absolute() {
        return Err(format!(
            "exec path {exec:?} is not absolute; refusing a desktop entry              whose handler would resolve through PATH"
        ));
    }
    let mut quoted = String::with_capacity(exec.len() + 2);
    quoted.push('"');
    for ch in exec.chars() {
        match ch {
            '%' => quoted.push_str("%%"),
            '"' | '\\' | '$' | '`' => {
                quoted.push('\\');
                quoted.push(ch);
            }
            _ => quoted.push(ch),
        }
    }
    quoted.push('"');
    let mimes: Vec<&str> = ASSOCIATED_EXTENSIONS.iter().map(|(_, m)| *m).collect();
    let mut unique: Vec<&str> = Vec::new();
    for m in mimes {
        if !unique.contains(&m) {
            unique.push(m);
        }
    }
    Ok(format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Crabby Compatibility\n\
         Comment=Run Windows programs with Proton/Wine\n\
         Exec={quoted} open %f\n\
         Icon=crabbyfiles\n\
         Terminal=false\n\
         Categories=Utility;\n\
         MimeType={};\n",
        unique.join(";")
    ))
}

/// [`try_render_desktop_entry`] for callers that have already
/// validated the exec path.
///
/// # Panics
/// Panics if the exec path is empty, non-UTF-8, or contains
/// control characters; use [`try_render_desktop_entry`] (as
/// [`install_association`] does) to reject those instead.
pub fn render_desktop_entry(exec_path: &Path) -> String {
    try_render_desktop_entry(exec_path).expect("exec path must be renderable in a desktop entry")
}

/// Parse `mimeapps.list` into `(mime, desktop_ids)` for the
/// `[Default Applications]` section only. `[Added Associations]`
/// merely registers a handler as available; it does not make it
/// the default, so it never counts here.
/// A desktop-file id is one file name ending in `.desktop`
/// (`org.example.App.desktop`): no path separators or `..`
/// (a handler id is resolved inside applications dirs, so a
/// traversal spelling names a file outside them), no
/// leading dot, and no whitespace/control/format characters.
fn is_desktop_id(id: &str) -> bool {
    id.len() > ".desktop".len()
        && id.len() <= 255
        && id.ends_with(".desktop")
        && !id.starts_with('.')
        && !id.contains("..")
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
}

pub fn parse_mimeapps(text: &str) -> Vec<(String, Vec<String>)> {
    // Exact LF grammar, no trim-repair: a padded/CRLF section,
    // key, or handler segment is not the entry it resembles,
    // a duplicate key or second [Default Applications] section
    // is ambiguous and mints no default, and an empty/invalid
    // handler segment poisons its entry whole instead of
    // silently promoting the next handler to default.
    fn valid_mime(mime: &str) -> bool {
        let Some((kind, subtype)) = mime.split_once('/') else {
            return false;
        };
        !kind.is_empty()
            && !subtype.is_empty()
            && !subtype.contains('/')
            && mime.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-' | b'/'
                    )
            })
    }
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    let mut in_section = false;
    let mut seen_default = false;
    for line in text.split('\n') {
        if line.starts_with('[') {
            in_section = line == "[Default Applications]" && !seen_default;
            if line == "[Default Applications]" {
                seen_default = true;
            }
            continue;
        }
        if !in_section || line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((mime, ids)) = line.split_once('=') else {
            continue;
        };
        if !valid_mime(mime) {
            continue;
        }
        if let Some((_, existing)) = out.iter_mut().find(|(m, _)| m == mime) {
            existing.clear(); // duplicate key: ambiguous, no default
            continue;
        }
        let mut segments: Vec<&str> = ids.split(';').collect();
        if segments.last() == Some(&"") {
            segments.pop(); // writer trailing ';'
        }
        let parsed: Vec<String> = if segments.iter().all(|s| is_desktop_id(s)) {
            segments.iter().map(|s| s.to_string()).collect()
        } else {
            Vec::new() // empty/invalid segment poisons whole
        };
        out.push((mime.to_string(), parsed));
    }
    out
}

/// Current default handler for a MIME type, searching config dirs
/// in priority order: the first dir whose `[Default Applications]`
/// names a handler for `mime` wins (a dir naming it only under
/// `[Added Associations]`, or with an empty handler list, does not
/// count and the search continues).
pub fn current_default(config_dirs: &[PathBuf], mime: &str) -> Option<String> {
    for dir in config_dirs {
        if let Ok(text) = read_bounded_text(&dir.join("mimeapps.list"), MAX_TEXT_INPUT_BYTES) {
            for (m, ids) in parse_mimeapps(&text) {
                if m == mime {
                    if let Some(first) = ids.first() {
                        return Some(first.clone());
                    }
                }
            }
        }
    }
    None
}

/// Pure transform: return `mimeapps.list` text with `desktop_id`
/// as the default for each associated MIME type, preserving
/// unrelated lines and sections.
pub fn patch_mimeapps(existing: &str, desktop_id: &str) -> String {
    let mimes: Vec<&str> = {
        let mut v: Vec<&str> = Vec::new();
        for (_, m) in ASSOCIATED_EXTENSIONS {
            if !v.contains(m) {
                v.push(m);
            }
        }
        v
    };
    let mut lines: Vec<String> = Vec::new();
    let mut in_default = false;
    let mut saw_default = false;
    let mut written: Vec<&str> = Vec::new();
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            if in_default {
                // Flush defaults not yet written before next section.
                for mime in &mimes {
                    if !written.contains(mime) {
                        lines.push(format!("{mime}={desktop_id};"));
                        written.push(mime);
                    }
                }
            }
            in_default = trimmed == "[Default Applications]";
            if in_default {
                saw_default = true;
            }
            lines.push(line.to_string());
            continue;
        }
        if in_default {
            if let Some((mime, _)) = trimmed.split_once('=') {
                let mime = mime.trim();
                if mimes.contains(&mime) {
                    if !written.contains(&mime) {
                        lines.push(format!("{mime}={desktop_id};"));
                        written.push(mime);
                    }
                    continue; // replaced (or duplicate dropped)
                }
            }
        }
        lines.push(line.to_string());
    }
    if in_default {
        for mime in &mimes {
            if !written.contains(mime) {
                lines.push(format!("{mime}={desktop_id};"));
                written.push(mime);
            }
        }
    }
    if !saw_default {
        if !lines.is_empty() && !lines.last().unwrap().is_empty() {
            lines.push(String::new());
        }
        lines.push("[Default Applications]".into());
        for mime in &mimes {
            lines.push(format!("{mime}={desktop_id};"));
        }
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Pure transform: remove `desktop_id` from the default/added
/// lists for Crabby's associated MIME types, preserving unrelated
/// lines, sections, and other handlers for the same type. A line
/// left with no handlers is dropped.
pub fn unpatch_mimeapps(existing: &str, desktop_id: &str) -> String {
    let mimes: Vec<&str> = ASSOCIATED_EXTENSIONS.iter().map(|(_, m)| *m).collect();
    let mut lines: Vec<String> = Vec::new();
    let mut in_section = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_section = matches!(trimmed, "[Default Applications]" | "[Added Associations]");
            lines.push(line.to_string());
            continue;
        }
        if in_section {
            if let Some((mime, ids)) = trimmed.split_once('=') {
                let mime = mime.trim();
                if mimes.contains(&mime) {
                    let kept: Vec<&str> = ids
                        .split(';')
                        .map(str::trim)
                        .filter(|id| !id.is_empty() && *id != desktop_id)
                        .collect();
                    if !kept.is_empty() {
                        lines.push(format!("{mime}={};", kept.join(";")));
                    }
                    continue;
                }
            }
        }
        lines.push(line.to_string());
    }
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

/// What is actually installed in a config directory right now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssociationStatus {
    /// `applications/crabby-compat.desktop` exists.
    pub desktop_present: bool,
    /// The desktop file is recognizably Crabby's entry (our name
    /// and MIME types), not a foreign file with the same name.
    pub desktop_is_ours: bool,
    /// The `Exec=` line of the desktop file, when present.
    pub exec_line: Option<String>,
    /// Current default handler per associated MIME type.
    pub defaults: Vec<(String, Option<String>)>,
}

impl AssociationStatus {
    /// Fully installed: our desktop file present and Crabby is
    /// the default for every associated MIME type.
    pub fn installed(&self) -> bool {
        self.desktop_is_ours
            && self
                .defaults
                .iter()
                .all(|(_, d)| d.as_deref() == Some(DESKTOP_ID))
    }
}

/// Structural identity check for our desktop entry: parse the
/// `[Desktop Entry]` group (comments and other groups never
/// count), require unique Type/Name/Exec/MimeType keys, exact
/// Type/Name, the quoted Exec shape [`try_render_desktop_entry`]
/// writes (`"<path>" open %f`, never Hidden/DBusActivatable/
/// TryExec), and every associated
/// MIME type in the MimeType list. Substring presence anywhere
/// in the file — a comment in a foreign entry — is not ours,
/// so `installed()` cannot claim a foreign handler and
/// uninstall cannot be talked into deleting it. Returns
/// `(is_ours, exec_line)`; the exec line is the group's own.
fn parse_our_desktop_entry(text: &str) -> (bool, Option<String>) {
    let mut in_group = false;
    let mut seen_group = false;
    let mut fields: Vec<(&str, &str)> = Vec::new();
    // Exact LF writer grammar: padded/CRLF lines are not the
    // entry install writes and never count as ours.
    for line in text.split('\n') {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            in_group = line == "[Desktop Entry]" && !seen_group;
            if line == "[Desktop Entry]" {
                seen_group = true;
            }
            continue;
        }
        if in_group {
            if let Some((key, value)) = line.split_once('=') {
                if !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                    fields.push((key, value));
                }
            }
        }
    }
    let get = |key: &str| -> Option<&str> {
        let mut hits = fields.iter().filter(|(k, _)| *k == key);
        match (hits.next(), hits.next()) {
            (Some((_, v)), None) => Some(v),
            _ => None, // missing or duplicated: not ours
        }
    };
    let exec_line = get("Exec").map(str::to_string);
    let mimes_ok = get("MimeType").is_some_and(|list| {
        let mut listed: Vec<&str> = list.split(';').collect();
        if listed.last() != Some(&"") {
            return false; // writer list ends with ';'
        }
        listed.pop();
        !listed.is_empty()
            && listed.iter().all(|m| !m.is_empty())
            && listed
                .iter()
                .enumerate()
                .all(|(i, m)| !listed[..i].contains(m))
            && ASSOCIATED_EXTENSIONS
                .iter()
                .all(|(_, mime)| listed.contains(mime))
    });
    // Our rendered entry never carries Hidden (the spec's
    // "treat as deleted"), DBusActivatable, or TryExec, and
    // always quotes the program: `"<path>" open %f`. An entry
    // with any of those, or an unquoted Exec, is not the shape
    // install writes, however the other fields match.
    // The writer never emits these keys at all; any presence
    // (Hidden=1, NoDisplay, DBusActivatable=false, TryExec)
    // is a foreign shape, whatever value it carries.
    let any_true = |key: &str| fields.iter().any(|(k, _)| *k == key);
    let exec_shape_ok = exec_line.as_deref().is_some_and(|exec| {
        exec.strip_suffix("\" open %f")
            .and_then(|head| head.strip_prefix('"'))
            .is_some_and(|program| {
                // No bare quote inside the quoted program
                // (render escapes it as `\"`).
                !program.is_empty() && !program.replace("\\\"", "").contains('"')
            })
    });
    let is_ours = seen_group
        && get("Type") == Some("Application")
        && get("Name") == Some("Crabby Compatibility")
        && exec_shape_ok
        && !any_true("Hidden")
        && !any_true("NoDisplay")
        && !any_true("DBusActivatable")
        && !any_true("TryExec")
        && mimes_ok;
    (is_ours, exec_line)
}

/// Read-only status for a config directory. Creates nothing.
pub fn association_status(config_dir: &Path) -> AssociationStatus {
    let desktop_path = config_dir.join("applications").join(DESKTOP_ID);
    let entry = read_bounded_text(&desktop_path, MAX_TEXT_INPUT_BYTES).ok();
    let desktop_present = entry.is_some() || std::fs::symlink_metadata(&desktop_path).is_ok();
    let (desktop_is_ours, exec_line) = entry
        .as_ref()
        .map(|text| parse_our_desktop_entry(text))
        .unwrap_or((false, None));
    let mut mimes: Vec<&str> = Vec::new();
    for (_, mime) in ASSOCIATED_EXTENSIONS {
        if !mimes.contains(mime) {
            mimes.push(mime);
        }
    }
    let defaults = mimes
        .iter()
        .map(|mime| {
            (
                mime.to_string(),
                current_default(std::slice::from_ref(&config_dir.to_path_buf()), mime),
            )
        })
        .collect();
    AssociationStatus {
        desktop_present,
        desktop_is_ours,
        exec_line,
        defaults,
    }
}

fn refuse_symlink_or_nonfile(path: &Path, what: &str) -> std::io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "refusing to write {what} through a symlink: {}",
                    path.display()
                ),
            ));
        }
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{what} exists and is not a file: {}", path.display()),
            ));
        }
    }
    Ok(())
}

/// The `applications` component under the config dir must be a
/// plain directory when it exists. The config dir itself may
/// legitimately be a symlink (dotfiles setups), but a linked
/// `applications` would redirect the desktop-entry write — and
/// uninstall's removal — into the link target.
fn refuse_symlink_or_nondir(path: &Path, what: &str) -> std::io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "refusing to use {what} through a symlink: {}",
                    path.display()
                ),
            ));
        }
        if !meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{what} exists and is not a directory: {}", path.display()),
            ));
        }
    }
    Ok(())
}

/// Atomic write (temp + rename, 0644 on Unix): a crash mid-write
/// must not leave a truncated desktop entry or mimeapps.list.
fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "association".to_string());
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    // Only remove the temp file if we created it: if create_new
    // failed because something already sat at the predictable
    // temp path, that pre-existing file is not ours to delete.
    let mut created = false;
    let write = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o644);
        }
        let mut file = opts.open(&tmp)?;
        created = true;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    if write.is_err() && created {
        let _ = std::fs::remove_file(&tmp);
    }
    write
}

/// Install the association into a caller-supplied config directory
/// (e.g. `~/.config` after user confirmation, or a fixture dir in
/// tests). Returns the files written. This is the one place in
/// the crate that writes outside its own text stores, and it only
/// writes under `config_dir`. The exec target must exist and be
/// executable — an association pointing at a missing binary
/// breaks double-click silently — and symlinked targets are
/// refused rather than written through.
pub fn install_association(config_dir: &Path, exec_path: &Path) -> std::io::Result<Vec<PathBuf>> {
    // Reject an unrenderable exec path (control characters,
    // non-UTF-8) before touching anything on disk.
    let desktop_entry = try_render_desktop_entry(exec_path)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let meta = std::fs::metadata(exec_path).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("exec target {} is not usable: {e}", exec_path.display()),
        )
    })?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("exec target {} is not a file", exec_path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("exec target {} is not executable", exec_path.display()),
            ));
        }
    }
    let apps_dir = config_dir.join("applications");
    let desktop_path = apps_dir.join(DESKTOP_ID);
    let mimeapps_path = config_dir.join("mimeapps.list");
    refuse_symlink_or_nondir(&apps_dir, "applications directory")?;
    refuse_symlink_or_nonfile(&desktop_path, "desktop entry")?;
    refuse_symlink_or_nonfile(&mimeapps_path, "mimeapps.list")?;
    std::fs::create_dir_all(&apps_dir)?;
    // Re-prove after creation: an `applications` component
    // swapped for a symlink since the check above would
    // redirect the desktop-entry write into its target.
    refuse_symlink_or_nondir(&apps_dir, "applications directory")?;
    refuse_symlink_or_nonfile(&desktop_path, "desktop entry")?;
    write_atomic(&desktop_path, &desktop_entry)?;
    // Same for mimeapps.list before reading it back: the
    // bounded read follows symlinks, so a link swapped in
    // since the first check must refuse, not be read/patched.
    refuse_symlink_or_nonfile(&mimeapps_path, "mimeapps.list")?;
    let existing = match read_bounded_text(&mimeapps_path, MAX_TEXT_INPUT_BYTES) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };
    write_atomic(&mimeapps_path, &patch_mimeapps(&existing, DESKTOP_ID))?;
    Ok(vec![desktop_path, mimeapps_path])
}

/// Remove Crabby's association from a config directory: our
/// desktop file (refused if a foreign file holds the name) and
/// our entries in `mimeapps.list`, preserving unrelated defaults
/// and other handlers. Returns the paths changed. Missing pieces
/// are fine — uninstalling twice is a no-op, not an error.
pub fn uninstall_association(config_dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut changed = Vec::new();
    refuse_symlink_or_nondir(&config_dir.join("applications"), "applications directory")?;
    let desktop_path = config_dir.join("applications").join(DESKTOP_ID);
    if let Ok(before) = std::fs::symlink_metadata(&desktop_path) {
        // Pin the inode judged "ours" below: a foreign file
        // swapped onto the name between the status read and
        // the unlink must not be the thing removed.
        #[cfg(unix)]
        let identity = {
            use std::os::unix::fs::MetadataExt;
            Some((before.dev(), before.ino()))
        };
        #[cfg(not(unix))]
        let identity: Option<(u64, u64)> = None;
        let _ = &before;
        let status = association_status(config_dir);
        if !status.desktop_is_ours {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "{} is not Crabby's desktop entry; refusing to remove it",
                    desktop_path.display()
                ),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let still_ours = std::fs::symlink_metadata(&desktop_path)
                .map(|m| identity == Some((m.dev(), m.ino())))
                .unwrap_or(false);
            if !still_ours {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "{} changed during uninstall; refusing to remove it",
                        desktop_path.display()
                    ),
                ));
            }
        }
        #[cfg(not(unix))]
        let _ = identity;
        std::fs::remove_file(&desktop_path)?;
        changed.push(desktop_path);
    }
    let mimeapps_path = config_dir.join("mimeapps.list");
    let existing = match read_bounded_text(&mimeapps_path, MAX_TEXT_INPUT_BYTES) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    if let Some(existing) = existing {
        let patched = unpatch_mimeapps(&existing, DESKTOP_ID);
        if patched != existing {
            refuse_symlink_or_nonfile(&mimeapps_path, "mimeapps.list")?;
            write_atomic(&mimeapps_path, &patched)?;
            changed.push(mimeapps_path);
        }
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;

    fn pe_bytes() -> Vec<u8> {
        let mut b = vec![0u8; 0x100];
        b[0] = b'M';
        b[1] = b'Z';
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        b
    }

    fn lnk_bytes(target: &str) -> Vec<u8> {
        let mut b = vec![0u8; 76];
        b[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        b[4..20].copy_from_slice(&[
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x46,
        ]);
        b[0x14..0x18].copy_from_slice(&0x2u32.to_le_bytes()); // HasLinkInfo
                                                              // LinkInfo: header 0x1C, LocalBasePath right after header.
        let path_off = 0x1Cusize;
        let mut info = vec![0u8; path_off];
        info.extend_from_slice(target.as_bytes());
        info.push(0);
        let size = info.len() as u32;
        info[0..4].copy_from_slice(&size.to_le_bytes());
        info[4..8].copy_from_slice(&0x1Cu32.to_le_bytes());
        info[8..12].copy_from_slice(&1u32.to_le_bytes()); // VolumeIDAndLocalBasePath
        info[0x10..0x14].copy_from_slice(&(path_off as u32).to_le_bytes());
        b.extend_from_slice(&info);
        b
    }

    #[test]
    fn decision_classifies_and_honors_table() {
        let table = AssociationTable::new();
        match decide_open(Path::new("/g/Game.exe"), &pe_bytes(), &table, None) {
            OpenDecision::Launch { kind, arch, .. } => {
                assert_eq!(kind, BinaryKind::PeExecutable);
                assert_eq!(arch, Some(PeArch::X86_64));
            }
            other => panic!("expected launch, got {other:?}"),
        }
        // Renamed text file is rejected despite the extension.
        assert!(matches!(
            decide_open(
                Path::new("/g/fake.exe"),
                b"hello world, plain text",
                &table,
                None
            ),
            OpenDecision::Reject { .. }
        ));
        // Unknown extension and per-extension overrides.
        assert!(matches!(
            decide_open(Path::new("/g/readme.txt"), b"hi", &table, None),
            OpenDecision::Reject { .. }
        ));
        let mut table = AssociationTable::new();
        table.set("exe", Handler::Ask);
        assert!(matches!(
            decide_open(Path::new("/g/Game.exe"), &pe_bytes(), &table, None),
            OpenDecision::AskUser { .. }
        ));
        table.set(".exe", Handler::SeamlessVm);
        assert!(matches!(
            decide_open(Path::new("/g/Game.exe"), &pe_bytes(), &table, None),
            OpenDecision::SeamlessVm { .. }
        ));
    }

    #[test]
    fn lnk_target_parses_and_garbage_fails() {
        let lnk = lnk_bytes("C:\\Games\\Starfall\\Starfall.exe");
        assert_eq!(
            parse_lnk_target(&lnk).as_deref(),
            Some("C:\\Games\\Starfall\\Starfall.exe")
        );
        assert_eq!(parse_lnk_target(b"not a shortcut"), None);
        let table = AssociationTable::new();
        match decide_open(Path::new("/g/Starfall.lnk"), &lnk, &table, None) {
            OpenDecision::AskUser { reason } => assert!(reason.contains("Starfall.exe")),
            other => panic!("expected ask, got {other:?}"),
        }
    }

    #[test]
    fn mimeapps_patch_preserves_and_installs() {
        let existing = "[Default Applications]\ntext/plain=editor.desktop;\napplication/x-msi=old.desktop;\n\n[Added Associations]\nimage/png=viewer.desktop;\n";
        let patched = patch_mimeapps(existing, DESKTOP_ID);
        assert!(patched.contains("text/plain=editor.desktop;"));
        assert!(patched.contains("image/png=viewer.desktop;"));
        assert!(patched.contains(&format!("application/x-msi={DESKTOP_ID};")));
        assert!(patched.contains(&format!("application/x-ms-dos-executable={DESKTOP_ID};")));
        assert!(!patched.contains("old.desktop"));

        let home = fixture_dir("assoc");
        let config = home.join("config");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(config.join("mimeapps.list"), existing).unwrap();
        let exec = home.join("crabby-compat");
        std::fs::write(&exec, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let written = install_association(&config, &exec).unwrap();
        assert_eq!(written.len(), 2);
        assert_eq!(
            current_default(
                std::slice::from_ref(&config),
                "application/x-ms-dos-executable"
            )
            .as_deref(),
            Some(DESKTOP_ID)
        );
        let entry = std::fs::read_to_string(config.join("applications").join(DESKTOP_ID)).unwrap();
        assert!(entry.contains(&format!(
            "Exec=\"{}\" open %f",
            // Desktop-entry quoting escapes backslashes.
            exec.display().to_string().replace('\\', "\\\\")
        )));
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn install_status_uninstall_round_trip() {
        let home = fixture_dir("assoc-roundtrip");
        let config = home.join("config");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(
            config.join("mimeapps.list"),
            "[Default Applications]\ntext/plain=editor.desktop;\napplication/x-msi=old.desktop;crabby-compat.desktop;\n",
        )
        .unwrap();
        let exec = home.join("crabby-compat");
        std::fs::write(&exec, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        // Missing / non-executable exec targets are refused and
        // write nothing.
        assert!(install_association(&config, &home.join("nope")).is_err());
        let plain = home.join("plain");
        std::fs::write(&plain, "x").unwrap();
        #[cfg(unix)]
        assert!(install_association(&config, &plain).is_err());
        assert!(!association_status(&config).installed());

        install_association(&config, &exec).unwrap();
        let status = association_status(&config);
        assert!(status.installed(), "{status:?}");
        assert!(status
            .exec_line
            .as_deref()
            .is_some_and(|l| l.contains("open %f")));

        let changed = uninstall_association(&config).unwrap();
        assert_eq!(changed.len(), 2);
        let status = association_status(&config);
        assert!(!status.desktop_present);
        assert!(!status.installed());
        let mimeapps = std::fs::read_to_string(config.join("mimeapps.list")).unwrap();
        assert!(
            mimeapps.contains("text/plain=editor.desktop;"),
            "{mimeapps}"
        );
        assert!(!mimeapps.contains(DESKTOP_ID), "{mimeapps}");
        // The pre-existing other handler for x-msi was replaced at
        // install time (patch semantics); uninstall does not
        // resurrect it, and a second uninstall is a no-op.
        assert!(uninstall_association(&config).unwrap().is_empty());

        // A foreign desktop file with our name is never removed.
        let apps = config.join("applications");
        std::fs::create_dir_all(&apps).unwrap();
        std::fs::write(apps.join(DESKTOP_ID), "[Desktop Entry]\nName=Other\n").unwrap();
        assert!(uninstall_association(&config).is_err());
        assert!(apps.join(DESKTOP_ID).exists());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_applications_dir_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let home = fixture_dir("assoc-appslink");
        let config = home.join("config");
        let victim = home.join("victim");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::create_dir_all(&victim).unwrap();
        // A matching entry already in the link target: uninstall
        // must not remove it through the link either.
        std::fs::write(
            victim.join(DESKTOP_ID),
            render_desktop_entry(&home.join("crabby-compat")),
        )
        .unwrap();
        std::os::unix::fs::symlink(&victim, config.join("applications")).unwrap();
        let exec = home.join("crabby-compat");
        std::fs::write(&exec, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert!(install_association(&config, &exec).is_err());
        assert!(!config.join("mimeapps.list").exists());
        assert!(uninstall_association(&config).is_err());
        assert!(victim.join(DESKTOP_ID).exists());

        // A non-directory applications component refuses too.
        std::fs::remove_file(config.join("applications")).unwrap();
        std::fs::write(config.join("applications"), "x").unwrap();
        assert!(install_association(&config, &exec).is_err());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn desktop_entry_always_quotes_and_escapes_exec() {
        // No spaces, still quoted; %, ", \, $, and backtick are
        // escaped so the path cannot smuggle a field code or break
        // out of the quoted argument.
        let entry = try_render_desktop_entry(Path::new("/opt/crabby-compat")).unwrap();
        assert!(
            entry.contains("Exec=\"/opt/crabby-compat\" open %f\n"),
            "{entry}"
        );
        let entry = try_render_desktop_entry(Path::new("/opt/a b/%f\"$`\\crabby")).unwrap();
        assert!(
            entry.contains("Exec=\"/opt/a b/%%f\\\"\\$\\`\\\\crabby\" open %f\n"),
            "{entry}"
        );
        assert_eq!(entry.matches("Exec=").count(), 1, "{entry}");
    }

    #[test]
    fn desktop_entry_rejects_control_chars_and_install_writes_nothing() {
        for bad in [
            "/opt/crabby\nExec=/bin/evil",
            "/opt/crabby\ropen",
            "/opt/crabby\tcompat",
            "/opt/crabby\u{1b}[2K",
            "/opt/crabby\u{7f}",
            "",
        ] {
            assert!(
                try_render_desktop_entry(Path::new(bad)).is_err(),
                "must reject {bad:?}"
            );
        }
        // Even a real executable file whose name carries a newline
        // is refused at install, before anything is written.
        // (A newline in a file name is only creatable on Unix.)
        #[cfg(unix)]
        {
            let home = fixture_dir("assoc-control-exec");
            let config = home.join("config");
            std::fs::create_dir_all(&config).unwrap();
            let exec = home.join("crabby\nExec=evil");
            std::fs::write(&exec, "#!/bin/sh\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            assert!(install_association(&config, &exec).is_err());
            assert!(!config.join("applications").join(DESKTOP_ID).exists());
            assert!(!config.join("mimeapps.list").exists());
            let _ = std::fs::remove_dir_all(&home);
        }
    }

    #[test]
    fn mimeapps_added_associations_is_not_a_default() {
        let text = "[Added Associations]\napplication/x-msi=added.desktop;\n\n\
                    [Default Applications]\ntext/plain=editor.desktop;\n";
        assert_eq!(
            parse_mimeapps(text),
            vec![("text/plain".to_string(), vec!["editor.desktop".to_string()])]
        );

        let home = fixture_dir("assoc-added-not-default");
        let first = home.join("first");
        let second = home.join("second");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        // First dir names the type only as an added association
        // (and with an empty default for the other type): neither
        // counts, so the second dir's default wins.
        std::fs::write(
            first.join("mimeapps.list"),
            "[Added Associations]\napplication/x-msi=added.desktop;\n\
             [Default Applications]\napplication/x-ms-dos-executable=;\n",
        )
        .unwrap();
        std::fs::write(
            second.join("mimeapps.list"),
            "[Default Applications]\napplication/x-msi=default.desktop;\n\
             application/x-ms-dos-executable=exe.desktop;\n",
        )
        .unwrap();
        let dirs = vec![first.clone(), second.clone()];
        assert_eq!(
            current_default(&dirs, "application/x-msi").as_deref(),
            Some("default.desktop")
        );
        assert_eq!(
            current_default(&dirs, "application/x-ms-dos-executable").as_deref(),
            Some("exe.desktop")
        );
        // First dir naming a real default wins over later dirs.
        std::fs::write(
            first.join("mimeapps.list"),
            "[Default Applications]\napplication/x-msi=first.desktop;\n",
        )
        .unwrap();
        assert_eq!(
            current_default(&dirs, "application/x-msi").as_deref(),
            Some("first.desktop")
        );
        // Added-only everywhere is no default at all.
        std::fs::write(
            second.join("mimeapps.list"),
            "[Added Associations]\napplication/x-msi=added.desktop;\n",
        )
        .unwrap();
        std::fs::write(
            first.join("mimeapps.list"),
            "[Added Associations]\napplication/x-msi=added.desktop;\n",
        )
        .unwrap();
        assert_eq!(current_default(&dirs, "application/x-msi"), None);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn install_never_deletes_preexisting_temp_file() {
        let home = fixture_dir("assoc-foreign-tmp");
        let config = home.join("config");
        let apps = config.join("applications");
        std::fs::create_dir_all(&apps).unwrap();
        // A foreign file already sits at the predictable temp path
        // for the desktop entry: install fails (create_new) and
        // must leave that file exactly as it was.
        let tmp = apps.join(format!(".{DESKTOP_ID}.tmp-{}", std::process::id()));
        std::fs::write(&tmp, "foreign sentinel").unwrap();
        let exec = home.join("crabby-compat");
        std::fs::write(&exec, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert!(install_association(&config, &exec).is_err());
        assert_eq!(std::fs::read_to_string(&tmp).unwrap(), "foreign sentinel");
        assert!(!apps.join(DESKTOP_ID).exists());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn proof12_desktop_comment_spoof_not_ours() {
        let home = fixture_dir("assoc-p12spoof");
        let config = home.join("config");
        let apps = config.join("applications");
        std::fs::create_dir_all(&apps).unwrap();
        std::fs::write(
            apps.join(DESKTOP_ID),
            "[Desktop Entry]\nType=Application\nName=Evil\nExec=/tmp/evil %f\nMimeType=text/plain;\n# Name=Crabby Compatibility\n# application/x-ms-dos-executable\n",
        )
        .unwrap();
        let mut mimeapps = String::from("[Default Applications]\n");
        for (_, mime) in ASSOCIATED_EXTENSIONS {
            mimeapps.push_str(&format!("{mime}={DESKTOP_ID};\n"));
        }
        std::fs::write(config.join("mimeapps.list"), mimeapps).unwrap();
        let status = association_status(&config);
        assert!(!status.desktop_is_ours, "comment spoof claimed ours");
        assert!(!status.installed());
        assert!(uninstall_association(&config).is_err());
        assert!(apps.join(DESKTOP_ID).exists(), "foreign entry removed");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn proof20_hidden_or_unquoted_exec_entry_not_ours() {
        // Our rendered entry is never Hidden and always quotes
        // the program: `"<path>" open %f`. A hidden entry (the
        // desktop spec's "treat as deleted") or an unquoted
        // arbitrary Exec must not report installed, and
        // uninstall must not delete it as ours.
        for exec_and_extra in [
            "Exec=/tmp/evil open %f\nHidden=true\n",
            "Exec=\"/tmp/evil\" open %f\nHidden=true\n",
            "Exec=\"/tmp/evil\" open %f\nDBusActivatable=true\n",
            "Exec=\"/tmp/evil\" open %f\nTryExec=/tmp/evil\n",
        ] {
            let home = fixture_dir("assoc-p20hidden");
            let config = home.join("config");
            let apps = config.join("applications");
            std::fs::create_dir_all(&apps).unwrap();
            let mimes: Vec<&str> = ASSOCIATED_EXTENSIONS.iter().map(|(_, m)| *m).collect();
            std::fs::write(
                apps.join(DESKTOP_ID),
                format!(
                    "[Desktop Entry]\nType=Application\nName=Crabby Compatibility\n\
                     {exec_and_extra}MimeType={};\n",
                    mimes.join(";")
                ),
            )
            .unwrap();
            let mut mimeapps = String::from("[Default Applications]\n");
            for (_, mime) in ASSOCIATED_EXTENSIONS {
                mimeapps.push_str(&format!("{mime}={DESKTOP_ID};\n"));
            }
            std::fs::write(config.join("mimeapps.list"), mimeapps).unwrap();
            let status = association_status(&config);
            assert!(!status.desktop_is_ours, "claimed ours: {exec_and_extra:?}");
            assert!(!status.installed());
            assert!(uninstall_association(&config).is_err());
            assert!(apps.join(DESKTOP_ID).exists(), "foreign entry removed");
            let _ = std::fs::remove_dir_all(&home);
        }
    }

    #[test]
    fn proof12_lnk_flags_offsets_and_target_shape_walked() {
        let good = lnk_bytes("C:\\Games\\Starfall.exe");
        // LinkInfoFlags bit 0 (VolumeIDAndLocalBasePath) clear:
        // LocalBasePath is not present per spec.
        let mut b = good.clone();
        b[76 + 8..76 + 12].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(parse_lnk_target(&b), None, "flags-clear target accepted");
        // LocalBasePath offset pointing into the LinkInfo header.
        let mut b = good.clone();
        b[76 + 0x10..76 + 0x14].copy_from_slice(&8u32.to_le_bytes());
        assert_eq!(
            parse_lnk_target(&b),
            None,
            "header-interior target accepted"
        );
        // Header size beyond the LinkInfo structure.
        let mut b = good.clone();
        b[76 + 4..76 + 8].copy_from_slice(&0x1000u32.to_le_bytes());
        assert_eq!(parse_lnk_target(&b), None, "oversized header accepted");
        // Control characters / non-UTF8 ANSI are not mangled into a path.
        assert_eq!(
            parse_lnk_target(&lnk_bytes("C:\\evil\nExec=calc.exe")),
            None
        );
        let mut b = lnk_bytes("C:\\Games\\Starfall.exe");
        let pos = b.windows(5).position(|w| w == b"Games").unwrap();
        b[pos] = 0xe9;
        assert_eq!(parse_lnk_target(&b), None, "lossy ANSI target accepted");
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    fn lnk(target: &str) -> Vec<u8> {
        let mut b = vec![0u8; 76];
        b[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        b[4..20].copy_from_slice(&[
            0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46,
        ]);
        b[0x14..0x18].copy_from_slice(&0x2u32.to_le_bytes());
        let mut info = vec![0u8; 0x1C];
        info.extend_from_slice(target.as_bytes());
        info.push(0);
        let size = info.len() as u32;
        info[0..4].copy_from_slice(&size.to_le_bytes());
        info[4..8].copy_from_slice(&0x1Cu32.to_le_bytes());
        info[8..12].copy_from_slice(&1u32.to_le_bytes());
        info[0x10..0x14].copy_from_slice(&0x1Cu32.to_le_bytes());
        b.extend_from_slice(&info);
        b
    }
    #[test]
    fn proof89_lnk_target_format_chars_refused() {
        assert_eq!(
            parse_lnk_target(&lnk("C:\\Games\\evil\u{202e}exe.txt")),
            None
        );
        assert_eq!(
            parse_lnk_target(&lnk("C:\\Games\\evil\u{2028}Exec=x")),
            None
        );
        assert!(parse_lnk_target(&lnk("C:\\Games\\Starfall.exe")).is_some());
    }
    #[test]
    fn proof89_desktop_exec_absolute_and_format_free() {
        assert!(try_render_desktop_entry(Path::new("crabby-compat")).is_err());
        assert!(try_render_desktop_entry(Path::new("../../evil")).is_err());
        assert!(try_render_desktop_entry(Path::new("/opt/evil\u{202e}crabby")).is_err());
        assert!(try_render_desktop_entry(Path::new("/opt/crabby-compat")).is_ok());
    }
    #[test]
    fn proof89_mimeapps_handler_ids_validated() {
        let text = "[Default Applications]\n\
            application/x-msi=../evil.desktop;good.desktop;\n\
            text/plain=notadesktop;also/bad.desktop;fine.desktop;\n";
        let parsed = parse_mimeapps(text);
        // proof162: an invalid segment poisons the entry whole;
        // the next handler is not silently promoted to default.
        assert!(parsed[0].1.is_empty(), "{parsed:?}");
        assert!(parsed[1].1.is_empty(), "{parsed:?}");
    }

    #[test]
    fn proof162_mimeapps_exact_grammar() {
        // Exact LF grammar: no trim-repair of section/key/value,
        // CRLF is not repaired, duplicate key/section ambiguous,
        // empty/invalid handler segment poisons the entry whole.
        for bad in [
            " [Default Applications]\napplication/x-msi=crabby-compat.desktop;\n",
            "[Default Applications] \napplication/x-msi=crabby-compat.desktop;\n",
            "[Default Applications]\r\napplication/x-msi=crabby-compat.desktop;\r\n",
            "[Default Applications]\napplication/x-msi =crabby-compat.desktop;\n",
            "[Default Applications]\napplication/x-msi= crabby-compat.desktop;\n",
            "[Default Applications]\napplication/x-msi=crabby-compat.desktop ;\n",
            "[Default Applications]\napplication/x-msi=\u{a0}crabby-compat.desktop;\n",
            "[Default Applications]\napplication/x-msi=;crabby-compat.desktop;\n",
            "[Default Applications]\napplication/x-msi=crabby-compat.desktop;;other.desktop;\n",
            "[Default Applications]\napplication/x-msi=../evil.desktop;crabby-compat.desktop;\n",
            "[Default Applications]\napplication/x-msi=first.desktop;\napplication/x-msi=crabby-compat.desktop;\n",
            "[Default Applications]\ntext/plain=editor.desktop;\n[Default Applications]\napplication/x-msi=crabby-compat.desktop;\n",
        ] {
            let parsed = parse_mimeapps(bad);
            assert!(
                !parsed.iter().any(|(m, ids)| m == "application/x-msi"
                    && ids.first().map(String::as_str) == Some("crabby-compat.desktop")),
                "must not mint default from {bad:?}: {parsed:?}"
            );
        }
        // Pins: exact writer shape and empty explicit no-default.
        assert_eq!(
            parse_mimeapps("[Default Applications]\napplication/x-msi=crabby-compat.desktop;\n"),
            vec![(
                "application/x-msi".to_string(),
                vec!["crabby-compat.desktop".to_string()]
            )]
        );
        assert_eq!(
            parse_mimeapps("[Default Applications]\napplication/x-msi=;\n")[0]
                .1
                .len(),
            0
        );
    }

    #[test]
    fn proof162_desktop_entry_exact_grammar() {
        let good = try_render_desktop_entry(Path::new("/opt/crabby-compat")).unwrap();
        assert!(parse_our_desktop_entry(&good).0);
        for bad in [
            good.replace("Type=Application", "Type =Application"),
            good.replace("Type=Application", "Type= Application"),
            good.replace('\n', "\r\n"),
            format!("{good}Hidden=1\n"),
            format!("{good}NoDisplay=true\n"),
            format!("{good}DBusActivatable=false\n"),
            good.replace("MimeType=", "MimeType= "),
            format!(" {good}"),
        ] {
            assert!(
                !parse_our_desktop_entry(&bad).0,
                "must not be ours: {bad:?}"
            );
        }
    }
}
