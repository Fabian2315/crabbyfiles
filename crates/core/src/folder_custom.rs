//! Folder customization interop: Windows `desktop.ini` and KDE
//! `.directory` files.
//!
//! Explorer and Dolphin let a folder carry its own display name,
//! tooltip, icon, and folder type in a small INI file inside the
//! folder. CrabbyFiles previously ignored both files entirely
//! (cleanup even had to special-case `desktop.ini` as "carries
//! customization, never a candidate" without being able to read
//! it). This module is the shared core service:
//!
//! - **Parse** both formats with hostile-input bounds (file/line/
//!   value caps, duplicate-key and malformed-line diagnostics,
//!   control characters refused, UTF-16LE/BE + UTF-8 BOM +
//!   legacy single-byte decoding, since Explorer writes UTF-16).
//! - **Classify** icon references without ever loading them:
//!   contained relative paths, escaping relative paths, absolute
//!   and UNC paths, `%VAR%` environment paths (reported
//!   unexpanded), `@module,-id` resource references, and KDE
//!   theme icon names are distinct kinds, so a caller can decide
//!   what it is willing to render. A `desktop.ini` planted in a
//!   downloaded folder must not become a code-loading or
//!   path-probing surface.
//! - **Read** a folder's customization, merging `desktop.ini`
//!   over `.directory` (the Windows file wins field by field),
//!   refusing to follow symlinked customization files.
//! - **Write** `desktop.ini` edits merge-preservingly: unknown
//!   sections, keys, and comments survive byte-for-byte, known
//!   keys are updated or removed, and the write is atomic
//!   (temp file + rename) with symlink targets refused.
//!
//! Honest limits: resource strings (`@shell32.dll,-21779`) are
//! reported, not resolved (no PE resource loader); icon files
//! are classified, not decoded or rendered here; Windows
//! hidden/system attributes on `desktop.ini` and the folder's
//! read-only bit (which Explorer requires before honoring the
//! file) are not set on non-Windows hosts. GUI wiring (listing
//! display names / custom-icon badge, Properties > Customize)
//! lives in the app crate over [`FolderCustomization::
//! resolved_display_name`] and [`scan_listing_customizations`];
//! icon files are still classified, never loaded. Pure `std`,
//! no new dependencies, no telemetry.

use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

/// Largest customization file read. Real files are a few
/// hundred bytes; anything bigger is hostile or corrupt.
pub const MAX_CUSTOM_FILE_BYTES: u64 = 256 * 1024;
/// Most lines parsed; beyond this the tail is ignored with a
/// diagnostic rather than allocating without bound.
pub const MAX_CUSTOM_LINES: usize = 4096;
/// Longest accepted key/value, in chars.
pub const MAX_CUSTOM_VALUE_CHARS: usize = 1024;
/// Most diagnostics retained (a hostile file cannot flood the
/// report).
pub const MAX_CUSTOM_DIAGNOSTICS: usize = 64;

/// Which on-disk file a customization (part) came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustomSource {
    /// Windows Explorer `desktop.ini`.
    DesktopIni,
    /// KDE Dolphin `.directory`.
    DotDirectory,
}

impl CustomSource {
    pub fn label(self) -> &'static str {
        match self {
            CustomSource::DesktopIni => "desktop.ini",
            CustomSource::DotDirectory => ".directory",
        }
    }
    pub fn file_name(self) -> &'static str {
        self.label()
    }
}

/// A display string: literal text, or a Windows resource
/// reference (`@module,-id`) that only the OS can resolve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisplayText {
    Plain(String),
    Resource { module: String, id: i64 },
}

impl DisplayText {
    /// The literal text, when this is not a resource reference.
    pub fn plain(&self) -> Option<&str> {
        match self {
            DisplayText::Plain(text) => Some(text),
            DisplayText::Resource { .. } => None,
        }
    }
    pub fn is_resource(&self) -> bool {
        matches!(self, DisplayText::Resource { .. })
    }
}

/// How an icon reference points at its image. Classification
/// only: nothing here opens the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconKind {
    /// Relative path that stays inside the folder.
    RelativeFile,
    /// Relative path with `..` components escaping the folder.
    EscapingFile,
    /// Absolute local path (`C:\...`, `/usr/...`).
    AbsoluteFile,
    /// UNC path (`\\server\share\...`).
    UncFile,
    /// Path containing `%VAR%` environment references, reported
    /// unexpanded.
    EnvVarFile,
    /// `@module,-id` resource reference.
    Resource,
    /// KDE theme icon name (`folder-music`), no path at all.
    ThemeName,
}

impl IconKind {
    pub fn label(self) -> &'static str {
        match self {
            IconKind::RelativeFile => "relative-file",
            IconKind::EscapingFile => "escaping-file",
            IconKind::AbsoluteFile => "absolute-file",
            IconKind::UncFile => "unc-file",
            IconKind::EnvVarFile => "env-var-file",
            IconKind::Resource => "resource",
            IconKind::ThemeName => "theme-name",
        }
    }
    /// Whether rendering this icon would read outside the
    /// folder (or ask the OS to resolve a resource). Callers
    /// showing untrusted folders should gate on this.
    pub fn leaves_folder(self) -> bool {
        !matches!(self, IconKind::RelativeFile | IconKind::ThemeName)
    }
}

/// One icon reference: the raw stored text, the path part, the
/// icon index (negative = resource id, Explorer convention),
/// and its classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IconRef {
    pub raw: String,
    pub path: String,
    pub index: i64,
    pub kind: IconKind,
}

/// A folder's customization, merged from whichever files exist.
/// Every field is optional; `sources` names the files that were
/// actually read and `diagnostics` everything that was refused
/// or repaired along the way.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FolderCustomization {
    pub display_name: Option<DisplayText>,
    /// Localized display names from `.directory`
    /// (`Name[de]=...`), in file order.
    pub localized_names: Vec<(String, String)>,
    pub info_tip: Option<DisplayText>,
    pub icon: Option<IconRef>,
    /// Explorer `[ViewState] FolderType` (`Generic`,
    /// `Pictures`, ...), kept verbatim when token-shaped.
    pub folder_type: Option<String>,
    /// `ConfirmFileOp`: Explorer asks before file operations.
    pub confirm_file_op: Option<bool>,
    /// `NoSharing`: folder excluded from sharing UI.
    pub no_sharing: Option<bool>,
    /// `CLSID`/`CLSID2` namespace-extension class id, validated
    /// shape only; never instantiated.
    pub clsid: Option<String>,
    /// `DefaultDropEffect` bitmask (1 copy, 2 move, 4 link).
    pub default_drop_effect: Option<u32>,
    /// Dolphin `[Dolphin] SortRole`.
    pub sort_role: Option<String>,
    /// Dolphin `[Dolphin] ViewMode`.
    pub view_mode: Option<String>,
    pub sources: Vec<CustomSource>,
    pub diagnostics: Vec<String>,
}

impl FolderCustomization {
    /// True when no customization field is set (diagnostics and
    /// sources do not count).
    pub fn is_empty(&self) -> bool {
        self.display_name.is_none()
            && self.localized_names.is_empty()
            && self.info_tip.is_none()
            && self.icon.is_none()
            && self.folder_type.is_none()
            && self.confirm_file_op.is_none()
            && self.no_sharing.is_none()
            && self.clsid.is_none()
            && self.default_drop_effect.is_none()
            && self.sort_role.is_none()
            && self.view_mode.is_none()
    }

    /// The display name a listing should show for `locale`
    /// (a BCP-47-ish tag like `de`, `de-DE`, `pt_BR`), or
    /// `None` when the folder has no usable literal name and
    /// the caller must fall back to the real folder name.
    ///
    /// Precedence: exact localized name (case-insensitive,
    /// `_`/`-` equivalent), then a localized name whose
    /// language subtag matches the locale's (so `Name[de]`
    /// serves `de-DE` and `Name[de-DE]` serves `de`), then
    /// the plain `display_name`. A resource reference
    /// (`@shell32.dll,-21779`) is never resolved or faked:
    /// it yields `None` here and stays reportable through
    /// `display_name` itself. Blank localized values are
    /// skipped rather than shown as an empty row.
    pub fn resolved_display_name(&self, locale: &str) -> Option<&str> {
        let wanted = normalize_locale_tag(locale);
        if !wanted.is_empty() {
            for (tag, name) in &self.localized_names {
                if normalize_locale_tag(tag) == wanted && !name.trim().is_empty() {
                    return Some(name.as_str());
                }
            }
            let wanted_lang = wanted.split('-').next().unwrap_or("");
            if !wanted_lang.is_empty() {
                for (tag, name) in &self.localized_names {
                    let tag = normalize_locale_tag(tag);
                    if tag.split('-').next() == Some(wanted_lang) && !name.trim().is_empty() {
                        return Some(name.as_str());
                    }
                }
            }
        }
        self.display_name
            .as_ref()
            .and_then(DisplayText::plain)
            .filter(|name| !name.trim().is_empty())
    }

    /// Literal info tip for tooltips/status, `None` for a
    /// resource reference (reported, never resolved).
    pub fn info_tip_plain(&self) -> Option<&str> {
        self.info_tip
            .as_ref()
            .and_then(DisplayText::plain)
            .filter(|tip| !tip.trim().is_empty())
    }

    fn note(&mut self, message: String) {
        if self.diagnostics.len() < MAX_CUSTOM_DIAGNOSTICS {
            self.diagnostics.push(message);
        }
    }
}

// ---------------------------------------------------------------------
// Decoding + INI parsing
// ---------------------------------------------------------------------

/// Decode customization bytes: UTF-16LE/BE and UTF-8 BOMs are
/// honored (Explorer writes UTF-16LE), plain UTF-8 next, and
/// legacy single-byte text maps byte-to-char (Latin-1) so an
/// old ANSI `desktop.ini` still reads instead of failing.
/// Returns the text and an encoding label; lossy steps are
/// named in the returned diagnostics.
pub fn decode_custom_bytes(bytes: &[u8]) -> (String, &'static str, Vec<String>) {
    let mut diagnostics = Vec::new();
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return (
            decode_utf16(rest, true, &mut diagnostics),
            "utf-16le",
            diagnostics,
        );
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return (
            decode_utf16(rest, false, &mut diagnostics),
            "utf-16be",
            diagnostics,
        );
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return match std::str::from_utf8(rest) {
            Ok(text) => (text.to_string(), "utf-8", diagnostics),
            Err(_) => {
                diagnostics.push("utf-8 BOM but invalid utf-8 body; decoded lossily".into());
                (
                    String::from_utf8_lossy(rest).into_owned(),
                    "utf-8-lossy",
                    diagnostics,
                )
            }
        };
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => (text.to_string(), "utf-8", diagnostics),
        Err(_) => {
            diagnostics.push("not valid utf-8; decoded as legacy single-byte text".into());
            (
                bytes.iter().map(|b| *b as char).collect(),
                "latin-1",
                diagnostics,
            )
        }
    }
}

fn decode_utf16(bytes: &[u8], little_endian: bool, diagnostics: &mut Vec<String>) -> String {
    if bytes.len() % 2 != 0 {
        diagnostics.push("utf-16 body has a trailing odd byte; dropped".into());
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| {
            if little_endian {
                u16::from_le_bytes([pair[0], pair[1]])
            } else {
                u16::from_be_bytes([pair[0], pair[1]])
            }
        })
        .collect();
    match String::from_utf16(&units) {
        Ok(text) => text,
        Err(_) => {
            diagnostics.push("utf-16 body has unpaired surrogates; decoded lossily".into());
            String::from_utf16_lossy(&units)
        }
    }
}

struct IniEntry {
    section: String, // lowercased
    key: String,     // lowercased, locale suffix kept
    value: String,
}

struct IniDoc {
    entries: Vec<IniEntry>,
    diagnostics: Vec<String>,
}

fn parse_ini(text: &str) -> IniDoc {
    let mut entries = Vec::new();
    let mut diagnostics = Vec::new();
    let note = |diagnostics: &mut Vec<String>, message: String| {
        if diagnostics.len() < MAX_CUSTOM_DIAGNOSTICS {
            diagnostics.push(message);
        }
    };
    let mut section = String::new();
    let mut seen: Vec<(String, String)> = Vec::new();
    for (index, raw_line) in text.lines().enumerate() {
        if index >= MAX_CUSTOM_LINES {
            note(
                &mut diagnostics,
                format!("more than {MAX_CUSTOM_LINES} lines; tail ignored"),
            );
            break;
        }
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            match rest.strip_suffix(']') {
                Some(name) if !name.trim().is_empty() => {
                    section = name.trim().to_lowercase();
                }
                _ => note(
                    &mut diagnostics,
                    format!("line {}: malformed section header ignored", index + 1),
                ),
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            note(
                &mut diagnostics,
                format!("line {}: no '='; line ignored", index + 1),
            );
            continue;
        };
        let key = key.trim().to_lowercase();
        let mut value = value.trim().to_string();
        if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
            value = value[1..value.len() - 1].to_string();
        }
        if key.is_empty() || key.chars().count() > MAX_CUSTOM_VALUE_CHARS {
            note(
                &mut diagnostics,
                format!("line {}: empty or oversized key ignored", index + 1),
            );
            continue;
        }
        if value.chars().count() > MAX_CUSTOM_VALUE_CHARS {
            note(
                &mut diagnostics,
                format!(
                    "line {}: value over {MAX_CUSTOM_VALUE_CHARS} chars ignored",
                    index + 1
                ),
            );
            continue;
        }
        if value.chars().any(|c| c.is_control() && c != '\t') {
            note(
                &mut diagnostics,
                format!(
                    "line {}: value contains control characters; ignored",
                    index + 1
                ),
            );
            continue;
        }
        let identity = (section.clone(), key.clone());
        if seen.contains(&identity) {
            note(
                &mut diagnostics,
                format!(
                    "line {}: duplicate key {key:?} in [{section}]; last value wins",
                    index + 1
                ),
            );
        } else {
            seen.push(identity);
        }
        entries.push(IniEntry {
            section: section.clone(),
            key,
            value,
        });
    }
    IniDoc {
        entries,
        diagnostics,
    }
}

impl IniDoc {
    /// Last value for `section`/`key` (both lowercased), matching
    /// the duplicate rule the diagnostics announce.
    fn get(&self, section: &str, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .rev()
            .find(|e| e.section == section && e.key == key)
            .map(|e| e.value.as_str())
    }
}

// ---------------------------------------------------------------------
// Field parsing
// ---------------------------------------------------------------------

/// Parse a Windows resource string (`@module,-id`). Returns
/// `None` for plain text. The module part is kept verbatim and
/// never opened.
pub fn parse_resource_string(value: &str) -> Option<DisplayText> {
    let rest = value.trim().strip_prefix('@')?;
    let (module, id) = rest.rsplit_once(',')?;
    let module = module.trim();
    if module.is_empty() || module.chars().any(|c| c.is_control()) {
        return None;
    }
    let id: i64 = id.trim().parse().ok()?;
    Some(DisplayText::Resource {
        module: module.to_string(),
        id,
    })
}

fn display_text(value: &str) -> Option<DisplayText> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    Some(parse_resource_string(value).unwrap_or_else(|| DisplayText::Plain(value.to_string())))
}

/// Classify an icon path (the part before any `,index`).
/// `theme_names` allows the KDE bare-name form; Windows icon
/// paths always name a file.
pub fn classify_icon_path(path: &str, theme_names: bool) -> IconKind {
    let path = path.trim();
    if path.starts_with('@') {
        return IconKind::Resource;
    }
    if path.starts_with("\\\\") || path.starts_with("//") {
        return IconKind::UncFile;
    }
    if contains_env_var(path) {
        return IconKind::EnvVarFile;
    }
    let bytes = path.as_bytes();
    if path.starts_with('/')
        || path.starts_with('\\')
        || (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/'))
    {
        return IconKind::AbsoluteFile;
    }
    if theme_names
        && !path.contains('/')
        && !path.contains('\\')
        && !path.contains('.')
        && !path.is_empty()
    {
        return IconKind::ThemeName;
    }
    // Relative: does lexical normalization stay inside?
    let mut depth: i64 = 0;
    for component in path.split(['/', '\\']) {
        match component {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return IconKind::EscapingFile;
                }
            }
            _ => depth += 1,
        }
    }
    IconKind::RelativeFile
}

fn contains_env_var(path: &str) -> bool {
    let mut rest = path;
    while let Some(start) = rest.find('%') {
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                let name = &after[..end];
                if name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '(' || c == ')')
                {
                    return true;
                }
                rest = &after[end + 1..];
            }
            _ => return false,
        }
    }
    false
}

/// Parse an `IconResource` value (`path,index`, index optional).
/// The split is on the last comma only when the tail is an
/// integer, so paths containing commas survive.
pub fn parse_icon_resource(value: &str, theme_names: bool) -> Option<IconRef> {
    let raw = value.trim();
    if raw.is_empty() {
        return None;
    }
    let (path, index) = match raw.rsplit_once(',') {
        Some((head, tail)) => match tail.trim().parse::<i64>() {
            Ok(index) if !head.trim().is_empty() => (head.trim(), index),
            _ => (raw, 0),
        },
        None => (raw, 0),
    };
    Some(IconRef {
        raw: raw.to_string(),
        path: path.to_string(),
        index,
        kind: classify_icon_path(path, theme_names),
    })
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Validate a `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` CLSID
/// shape. Shape only: the class is never instantiated.
pub fn valid_clsid(value: &str) -> bool {
    let Some(inner) = value
        .trim()
        .strip_prefix('{')
        .and_then(|v| v.strip_suffix('}'))
    else {
        return false;
    };
    let groups: Vec<&str> = inner.split('-').collect();
    groups.len() == 5
        && [8usize, 4, 4, 4, 12]
            .iter()
            .zip(&groups)
            .all(|(len, group)| group.len() == *len && group.chars().all(|c| c.is_ascii_hexdigit()))
}

fn token_value(value: &str) -> Option<String> {
    let value = value.trim();
    if !value.is_empty()
        && value.chars().count() <= 64
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '))
    {
        Some(value.to_string())
    } else {
        None
    }
}

/// Parse `desktop.ini` bytes into a customization. Never fails:
/// refused fields land in `diagnostics`.
pub fn parse_desktop_ini(bytes: &[u8]) -> FolderCustomization {
    let (text, _encoding, decode_diagnostics) = decode_custom_bytes(bytes);
    let doc = parse_ini(&text);
    let mut out = FolderCustomization {
        sources: vec![CustomSource::DesktopIni],
        diagnostics: decode_diagnostics,
        ..Default::default()
    };
    out.diagnostics.extend(doc.diagnostics.iter().cloned());
    let shell = ".shellclassinfo";
    if let Some(value) = doc.get(shell, "localizedresourcename") {
        out.display_name = display_text(value);
    }
    if let Some(value) = doc.get(shell, "infotip") {
        out.info_tip = display_text(value);
    }
    if let Some(value) = doc.get(shell, "iconresource") {
        out.icon = parse_icon_resource(value, false);
    } else if let Some(file) = doc.get(shell, "iconfile") {
        // Legacy pre-XP pair: IconFile + IconIndex.
        let index = doc
            .get(shell, "iconindex")
            .and_then(|v| v.trim().parse::<i64>().ok())
            .unwrap_or(0);
        out.icon = parse_icon_resource(&format!("{file},{index}"), false);
    }
    for key in ["confirmfileop", "nosharing"] {
        if let Some(value) = doc.get(shell, key) {
            match parse_bool(value) {
                Some(parsed) => {
                    if key == "confirmfileop" {
                        out.confirm_file_op = Some(parsed);
                    } else {
                        out.no_sharing = Some(parsed);
                    }
                }
                None => out.note(format!("{key} value {value:?} is not a boolean; ignored")),
            }
        }
    }
    if let Some(value) = doc.get(shell, "clsid").or_else(|| doc.get(shell, "clsid2")) {
        if valid_clsid(value) {
            out.clsid = Some(value.trim().to_string());
        } else {
            out.note(format!(
                "CLSID value {value:?} is not a valid class id; ignored"
            ));
        }
    }
    if let Some(value) = doc.get(shell, "defaultdropeffect") {
        let parsed = value
            .trim()
            .strip_prefix("0x")
            .map(|hex| u32::from_str_radix(hex, 16))
            .unwrap_or_else(|| value.trim().parse::<u32>());
        match parsed {
            Ok(effect) if effect & !0b111 == 0 => out.default_drop_effect = Some(effect),
            _ => out.note(format!(
                "DefaultDropEffect value {value:?} is not a copy/move/link mask; ignored"
            )),
        }
    }
    if let Some(value) = doc.get("viewstate", "foldertype") {
        match token_value(value) {
            Some(folder_type) => out.folder_type = Some(folder_type),
            None => out.note(format!(
                "FolderType value {value:?} is not a token; ignored"
            )),
        }
    }
    out
}

/// Parse KDE `.directory` bytes into a customization.
pub fn parse_dot_directory(bytes: &[u8]) -> FolderCustomization {
    let (text, _encoding, decode_diagnostics) = decode_custom_bytes(bytes);
    let doc = parse_ini(&text);
    let mut out = FolderCustomization {
        sources: vec![CustomSource::DotDirectory],
        diagnostics: decode_diagnostics,
        ..Default::default()
    };
    out.diagnostics.extend(doc.diagnostics.iter().cloned());
    if let Some(value) = doc.get("desktop entry", "name") {
        out.display_name = display_text(value);
    }
    for entry in &doc.entries {
        if entry.section == "desktop entry" {
            if let Some(locale) = entry
                .key
                .strip_prefix("name[")
                .and_then(|k| k.strip_suffix(']'))
            {
                if !locale.is_empty() && !entry.value.trim().is_empty() {
                    out.localized_names
                        .push((locale.to_string(), entry.value.trim().to_string()));
                }
            }
        }
    }
    if let Some(value) = doc.get("desktop entry", "comment") {
        out.info_tip = display_text(value);
    }
    if let Some(value) = doc.get("desktop entry", "icon") {
        out.icon = parse_icon_resource(value, true);
    }
    if let Some(value) = doc.get("dolphin", "sortrole") {
        out.sort_role = token_value(value);
    }
    if let Some(value) = doc.get("dolphin", "viewmode") {
        out.view_mode = token_value(value);
    }
    out
}

// ---------------------------------------------------------------------
// Reading a folder
// ---------------------------------------------------------------------

fn read_custom_file(
    dir: &Path,
    source: CustomSource,
    out: &mut FolderCustomization,
) -> Option<FolderCustomization> {
    let path = dir.join(source.file_name());
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(_) => return None, // absent is the normal case
    };
    if meta.file_type().is_symlink() {
        out.note(format!("{} is a symlink; not followed", source.file_name()));
        return None;
    }
    if !meta.is_file() {
        out.note(format!(
            "{} is not a regular file; ignored",
            source.file_name()
        ));
        return None;
    }
    if meta.len() > MAX_CUSTOM_FILE_BYTES {
        out.note(format!(
            "{} is {} bytes, over the {MAX_CUSTOM_FILE_BYTES}-byte cap; ignored",
            source.file_name(),
            meta.len()
        ));
        return None;
    }
    match fs::read(&path) {
        Ok(bytes) => Some(match source {
            CustomSource::DesktopIni => parse_desktop_ini(&bytes),
            CustomSource::DotDirectory => parse_dot_directory(&bytes),
        }),
        Err(error) => {
            out.note(format!("{} could not be read: {error}", source.file_name()));
            None
        }
    }
}

fn normalize_locale_tag(tag: &str) -> String {
    tag.trim()
        .trim_matches(|c| c == '[' || c == ']')
        .replace('_', "-")
        .to_ascii_lowercase()
}

/// Most child folders one listing scan will read customization
/// files for. A folder with more customized children than this
/// still lists normally; the tail simply shows real names
/// (Properties reads any single folder on demand, uncapped).
pub const MAX_LISTING_CUSTOM_SCANS: usize = 512;
/// Most child folders one listing scan will even stat for a
/// customization file, so a 100k-folder listing never pays
/// 200k stats on the UI thread. Children past the cap show
/// real names in the listing; Properties reads any single
/// folder on demand, uncapped.
pub const MAX_LISTING_CUSTOM_EXAMINED: usize = 8192;

/// Bounded listing scan: read customization for the child
/// folders in `child_dirs` that actually carry a
/// `desktop.ini` or `.directory` (one `symlink_metadata` per
/// candidate file, so an ordinary listing pays two stats per
/// child folder and no file reads), returning only non-empty
/// results in input order. Duplicate paths collapse, missing
/// or unreadable folders are skipped (a listing must never
/// fail because a child's `desktop.ini` is hostile), and at
/// most [`MAX_LISTING_CUSTOM_SCANS`] folders are read. The
/// symlinked-customization-file refusal lives in
/// [`read_folder_customization`], unchanged.
pub fn scan_listing_customizations(child_dirs: &[PathBuf]) -> Vec<(PathBuf, FolderCustomization)> {
    let mut out: Vec<(PathBuf, FolderCustomization)> = Vec::new();
    let mut seen: Vec<&Path> = Vec::new();
    let mut scanned = 0usize;
    for dir in child_dirs.iter().take(MAX_LISTING_CUSTOM_EXAMINED) {
        if scanned >= MAX_LISTING_CUSTOM_SCANS {
            break;
        }
        if seen.contains(&dir.as_path()) {
            continue;
        }
        seen.push(dir.as_path());
        let carries = ["desktop.ini", ".directory"]
            .iter()
            .any(|name| fs::symlink_metadata(dir.join(name)).is_ok());
        if !carries {
            continue;
        }
        scanned += 1;
        if let Ok(custom) = read_folder_customization(dir) {
            if !custom.is_empty() {
                out.push((dir.clone(), custom));
            }
        }
    }
    out
}

/// Read a folder's customization, merging `desktop.ini` over
/// `.directory` field by field. Missing files are the normal
/// empty result; a missing/non-directory `dir` is an error.
pub fn read_folder_customization(dir: &Path) -> io::Result<FolderCustomization> {
    let meta = fs::metadata(dir)?;
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            format!("{} is not a directory", dir.display()),
        ));
    }
    let mut out = FolderCustomization::default();
    let dot = read_custom_file(dir, CustomSource::DotDirectory, &mut out);
    let ini = read_custom_file(dir, CustomSource::DesktopIni, &mut out);
    // .directory first, desktop.ini overrides per field.
    for part in [dot, ini].into_iter().flatten() {
        if part.display_name.is_some() {
            out.display_name = part.display_name;
        }
        if !part.localized_names.is_empty() {
            out.localized_names = part.localized_names;
        }
        if part.info_tip.is_some() {
            out.info_tip = part.info_tip;
        }
        if part.icon.is_some() {
            out.icon = part.icon;
        }
        if part.folder_type.is_some() {
            out.folder_type = part.folder_type;
        }
        if part.confirm_file_op.is_some() {
            out.confirm_file_op = part.confirm_file_op;
        }
        if part.no_sharing.is_some() {
            out.no_sharing = part.no_sharing;
        }
        if part.clsid.is_some() {
            out.clsid = part.clsid;
        }
        if part.default_drop_effect.is_some() {
            out.default_drop_effect = part.default_drop_effect;
        }
        if part.sort_role.is_some() {
            out.sort_role = part.sort_role;
        }
        if part.view_mode.is_some() {
            out.view_mode = part.view_mode;
        }
        out.sources.extend(part.sources);
        for diagnostic in part.diagnostics {
            out.note(diagnostic);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------
// Writing desktop.ini (merge-preserving)
// ---------------------------------------------------------------------

/// One `desktop.ini` edit. Each field is tri-state: outer
/// `None` leaves the stored value untouched, `Some(None)`
/// removes the key, `Some(Some(value))` sets it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CustomizationEdit {
    pub display_name: Option<Option<String>>,
    pub info_tip: Option<Option<String>>,
    /// `(path, index)`; written as `IconResource=path,index`
    /// and the legacy `IconFile`/`IconIndex` pair is removed.
    pub icon: Option<Option<(String, i64)>>,
    pub folder_type: Option<Option<String>>,
    pub confirm_file_op: Option<Option<bool>>,
    pub no_sharing: Option<Option<bool>>,
}

fn validate_edit_value(what: &str, value: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{what} must not be empty"));
    }
    if value.chars().count() > MAX_CUSTOM_VALUE_CHARS {
        return Err(format!("{what} is over {MAX_CUSTOM_VALUE_CHARS} chars"));
    }
    if value.chars().any(|c| c.is_control()) {
        return Err(format!("{what} contains control characters"));
    }
    Ok(())
}

/// Merge an edit into existing `desktop.ini` text (or a fresh
/// file when `existing` is `None`), preserving unknown
/// sections, keys, and comments. Pure: the caller owns IO.
/// Output uses CRLF line endings like Explorer.
pub fn merge_desktop_ini(
    existing: Option<&str>,
    edit: &CustomizationEdit,
) -> Result<String, String> {
    // (section, key, value-or-remove)
    let mut changes: Vec<(&str, &str, Option<String>)> = Vec::new();
    if let Some(name) = &edit.display_name {
        if let Some(name) = name {
            validate_edit_value("display name", name)?;
        }
        changes.push((".ShellClassInfo", "LocalizedResourceName", name.clone()));
    }
    if let Some(tip) = &edit.info_tip {
        if let Some(tip) = tip {
            validate_edit_value("info tip", tip)?;
        }
        changes.push((".ShellClassInfo", "InfoTip", tip.clone()));
    }
    if let Some(icon) = &edit.icon {
        let value = match icon {
            Some((path, index)) => {
                validate_edit_value("icon path", path)?;
                if path.contains(',') {
                    return Err("icon path must not contain a comma".into());
                }
                Some(format!("{path},{index}"))
            }
            None => None,
        };
        changes.push((".ShellClassInfo", "IconResource", value));
        // The legacy pair must not shadow the new value.
        changes.push((".ShellClassInfo", "IconFile", None));
        changes.push((".ShellClassInfo", "IconIndex", None));
    }
    if let Some(folder_type) = &edit.folder_type {
        if let Some(folder_type) = folder_type {
            if token_value(folder_type).is_none() {
                return Err(format!("folder type {folder_type:?} is not a token"));
            }
        }
        changes.push(("ViewState", "FolderType", folder_type.clone()));
    }
    for (field, key) in [
        (&edit.confirm_file_op, "ConfirmFileOp"),
        (&edit.no_sharing, "NoSharing"),
    ] {
        if let Some(value) = field {
            changes.push((
                ".ShellClassInfo",
                key,
                value.map(|b| if b { "1".to_string() } else { "0".to_string() }),
            ));
        }
    }

    let mut lines: Vec<String> = existing
        .map(|text| text.lines().map(str::to_string).collect())
        .unwrap_or_default();
    for (section, key, value) in changes {
        apply_ini_change(&mut lines, section, key, value);
    }
    let mut out = String::new();
    for line in &lines {
        out.push_str(line);
        out.push_str("\r\n");
    }
    Ok(out)
}

fn apply_ini_change(lines: &mut Vec<String>, section: &str, key: &str, value: Option<String>) {
    let section_lower = section.to_lowercase();
    let key_lower = key.to_lowercase();
    let mut current_section = String::new();
    let mut section_header: Option<usize> = None;
    let mut section_end = lines.len();
    let mut key_line: Option<usize> = None;
    for (index, raw) in lines.iter().enumerate() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix('[') {
            if let Some(name) = rest.strip_suffix(']') {
                if current_section == section_lower && section_header.is_some() {
                    section_end = index;
                    break;
                }
                current_section = name.trim().to_lowercase();
                if current_section == section_lower {
                    section_header = Some(index);
                }
                continue;
            }
        }
        if current_section == section_lower {
            if let Some((existing_key, _)) = line.split_once('=') {
                if existing_key.trim().to_lowercase() == key_lower {
                    key_line = Some(index);
                }
            }
        }
    }
    match (key_line, value) {
        (Some(index), Some(value)) => lines[index] = format!("{key}={value}"),
        (Some(index), None) => {
            lines.remove(index);
        }
        (None, Some(value)) => {
            if let Some(header) = section_header {
                // Insert at the end of the section, before any
                // trailing blank lines that separate sections.
                let mut insert_at = section_end;
                while insert_at > header + 1 && lines[insert_at - 1].trim().is_empty() {
                    insert_at -= 1;
                }
                lines.insert(insert_at, format!("{key}={value}"));
            } else {
                if lines.last().is_some_and(|l| !l.trim().is_empty()) {
                    lines.push(String::new());
                }
                lines.push(format!("[{section}]"));
                lines.push(format!("{key}={value}"));
            }
        }
        (None, None) => {}
    }
}

/// Apply an edit to `dir/desktop.ini` atomically and return the
/// re-read customization. Refuses a symlinked or non-regular
/// existing file; the folder itself must exist. The file is
/// written as UTF-8 with BOM (Explorer reads it; a UTF-16
/// original is converted, unknown content preserved as text).
pub fn write_desktop_ini(dir: &Path, edit: &CustomizationEdit) -> io::Result<FolderCustomization> {
    let meta = fs::metadata(dir)?;
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            format!("{} is not a directory", dir.display()),
        ));
    }
    let path: PathBuf = dir.join("desktop.ini");
    let existing_text = match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "desktop.ini is a symlink; refusing to write through it",
                ));
            }
            if !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "desktop.ini is not a regular file",
                ));
            }
            if meta.len() > MAX_CUSTOM_FILE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "existing desktop.ini is over the size cap; refusing to rewrite it",
                ));
            }
            let bytes = fs::read(&path)?;
            Some(decode_custom_bytes(&bytes).0)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let merged = merge_desktop_ini(existing_text.as_deref(), edit)
        .map_err(|reason| io::Error::new(io::ErrorKind::InvalidInput, reason))?;
    let temp = dir.join(format!(".desktop.ini.crabby-tmp-{}", std::process::id()));
    let write_result = (|| -> io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        file.write_all(&[0xEF, 0xBB, 0xBF])?;
        file.write_all(merged.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, &path)
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    write_result?;
    read_folder_customization(dir)
}

/// True when `path` (a customization icon target) would be
/// read from inside `dir` under lexical normalization. Pure
/// helper for callers deciding whether to render an icon.
pub fn icon_stays_inside(dir: &Path, icon: &IconRef) -> bool {
    if icon.kind != IconKind::RelativeFile {
        return false;
    }
    let mut normalized = PathBuf::new();
    for component in Path::new(&icon.path.replace('\\', "/")).components() {
        match component {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir => {}
            _ => return false,
        }
    }
    !normalized.as_os_str().is_empty() && dir.join(normalized).starts_with(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16le(text: &str) -> Vec<u8> {
        let mut bytes = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn chief0511_desktop_ini_utf16_full_parse() {
        let text = "[.ShellClassInfo]\r\nLocalizedResourceName=@%SystemRoot%\\system32\\shell32.dll,-21779\r\nInfoTip=Family photos\r\nIconResource=C:\\Icons\\family.ico,2\r\nConfirmFileOp=1\r\nNoSharing=0\r\nCLSID={0AFACED1-E828-11D1-9187-B532F1E9575D}\r\nDefaultDropEffect=1\r\n[ViewState]\r\nFolderType=Pictures\r\n";
        let parsed = parse_desktop_ini(&utf16le(text));
        assert_eq!(
            parsed.display_name,
            Some(DisplayText::Resource {
                module: "%SystemRoot%\\system32\\shell32.dll".into(),
                id: -21779,
            })
        );
        assert_eq!(
            parsed.info_tip.as_ref().unwrap().plain(),
            Some("Family photos")
        );
        let icon = parsed.icon.as_ref().unwrap();
        assert_eq!(icon.path, "C:\\Icons\\family.ico");
        assert_eq!(icon.index, 2);
        assert_eq!(icon.kind, IconKind::AbsoluteFile);
        assert_eq!(parsed.confirm_file_op, Some(true));
        assert_eq!(parsed.no_sharing, Some(false));
        assert!(parsed.clsid.is_some());
        assert_eq!(parsed.default_drop_effect, Some(1));
        assert_eq!(parsed.folder_type.as_deref(), Some("Pictures"));
        assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    }

    #[test]
    fn chief0511_legacy_icon_pair_and_plain_name() {
        let parsed = parse_desktop_ini(
            b"[.ShellClassInfo]\nLocalizedResourceName=Downloads\nIconFile=icons\\dl.ico\nIconIndex=-3\n",
        );
        assert_eq!(
            parsed.display_name.as_ref().unwrap().plain(),
            Some("Downloads")
        );
        let icon = parsed.icon.unwrap();
        assert_eq!(icon.path, "icons\\dl.ico");
        assert_eq!(icon.index, -3);
        assert_eq!(icon.kind, IconKind::RelativeFile);
        assert!(!icon.kind.leaves_folder());
    }

    #[test]
    fn chief0511_icon_classification_matrix() {
        let cases = [
            ("icon.ico", IconKind::RelativeFile),
            ("sub/icon.ico", IconKind::RelativeFile),
            ("sub/../icon.ico", IconKind::RelativeFile),
            ("../icon.ico", IconKind::EscapingFile),
            ("sub/../../icon.ico", IconKind::EscapingFile),
            ("C:\\icons\\a.ico", IconKind::AbsoluteFile),
            ("/usr/share/icons/a.png", IconKind::AbsoluteFile),
            ("\\\\server\\share\\a.ico", IconKind::UncFile),
            ("%SystemRoot%\\system32\\shell32.dll", IconKind::EnvVarFile),
            ("@shell32.dll", IconKind::Resource),
        ];
        for (path, want) in cases {
            assert_eq!(classify_icon_path(path, false), want, "{path}");
        }
        assert_eq!(
            classify_icon_path("folder-music", true),
            IconKind::ThemeName
        );
        // A bare name is a relative file in the Windows form.
        assert_eq!(
            classify_icon_path("folder-music", false),
            IconKind::RelativeFile
        );
        // Commas in paths survive when the tail is not an index.
        let icon = parse_icon_resource("my,icons\\a.ico", false).unwrap();
        assert_eq!(icon.path, "my,icons\\a.ico");
        assert_eq!(icon.index, 0);
    }

    #[test]
    fn chief0511_hostile_ini_diagnostics() {
        let long_value = "x".repeat(MAX_CUSTOM_VALUE_CHARS + 1);
        let text = format!(
            "[.ShellClassInfo]\nInfoTip=first\nInfoTip=second\nbogus line\nCLSID=not-a-clsid\nConfirmFileOp=maybe\nDefaultDropEffect=99\nFolderType=Pictures\n[ViewState]\nFolderType=Bad Type!\nLocalizedResourceName={long_value}\n"
        );
        let parsed = parse_desktop_ini(text.as_bytes());
        // Duplicate: last wins, announced.
        assert_eq!(parsed.info_tip.as_ref().unwrap().plain(), Some("second"));
        assert_eq!(parsed.clsid, None);
        assert_eq!(parsed.confirm_file_op, None);
        assert_eq!(parsed.default_drop_effect, None);
        assert_eq!(parsed.folder_type, None);
        assert_eq!(parsed.display_name, None);
        assert!(parsed.diagnostics.len() >= 5, "{:?}", parsed.diagnostics);
    }

    #[test]
    fn chief0511_dot_directory_localized_and_theme_icon() {
        let parsed = parse_dot_directory(
            b"[Desktop Entry]\nName=Music\nName[de]=Musik\nName[fr]=Musique\nComment=Tunes\nIcon=folder-music\n[Dolphin]\nSortRole=modificationtime\nViewMode=1\n",
        );
        assert_eq!(parsed.display_name.as_ref().unwrap().plain(), Some("Music"));
        assert_eq!(
            parsed.localized_names,
            vec![
                ("de".to_string(), "Musik".to_string()),
                ("fr".to_string(), "Musique".to_string())
            ]
        );
        assert_eq!(parsed.icon.unwrap().kind, IconKind::ThemeName);
        assert_eq!(parsed.sort_role.as_deref(), Some("modificationtime"));
    }

    #[test]
    fn chief0511_read_merge_precedence_and_symlink_refusal() {
        let dir = std::env::temp_dir().join(format!("crabby-custom-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(".directory"),
            "[Desktop Entry]\nName=From KDE\nIcon=folder-music\n",
        )
        .unwrap();
        fs::write(
            dir.join("desktop.ini"),
            "[.ShellClassInfo]\nInfoTip=From Windows\n",
        )
        .unwrap();
        let merged = read_folder_customization(&dir).unwrap();
        assert_eq!(
            merged.display_name.as_ref().unwrap().plain(),
            Some("From KDE")
        );
        assert_eq!(
            merged.info_tip.as_ref().unwrap().plain(),
            Some("From Windows")
        );
        assert_eq!(merged.sources.len(), 2);
        // Symlinked desktop.ini is refused, not followed.
        #[cfg(unix)]
        {
            fs::remove_file(dir.join("desktop.ini")).unwrap();
            std::os::unix::fs::symlink("/etc/hostname", dir.join("desktop.ini")).unwrap();
            let refused = read_folder_customization(&dir).unwrap();
            assert_eq!(refused.info_tip, None);
            assert!(refused.diagnostics.iter().any(|d| d.contains("symlink")));
            // And the writer refuses to write through it.
            let edit = CustomizationEdit {
                display_name: Some(Some("Nope".into())),
                ..Default::default()
            };
            assert!(write_desktop_ini(&dir, &edit).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn chief0511_write_merge_preserves_unknown_and_clears() {
        let dir = std::env::temp_dir().join(format!("crabby-custom-w-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("desktop.ini"),
            "[.ShellClassInfo]\n; keep this comment\nIconFile=old.ico\nIconIndex=1\n[LocalizedFileNames]\nfile.txt=@shell32.dll,-1\n[VendorSection]\nCustomKey=keepme\n",
        )
        .unwrap();
        let edit = CustomizationEdit {
            display_name: Some(Some("Family".into())),
            icon: Some(Some(("icons\\family.ico".into(), 0))),
            folder_type: Some(Some("Pictures".into())),
            ..Default::default()
        };
        let written = write_desktop_ini(&dir, &edit).unwrap();
        assert_eq!(
            written.display_name.as_ref().unwrap().plain(),
            Some("Family")
        );
        assert_eq!(written.icon.as_ref().unwrap().path, "icons\\family.ico");
        assert_eq!(written.folder_type.as_deref(), Some("Pictures"));
        let raw = fs::read_to_string(dir.join("desktop.ini")).unwrap();
        assert!(raw.contains("; keep this comment"), "{raw}");
        assert!(raw.contains("CustomKey=keepme"), "{raw}");
        assert!(raw.contains("file.txt=@shell32.dll,-1"), "{raw}");
        assert!(!raw.contains("IconFile"), "{raw}");
        // Clearing removes the keys but keeps the rest.
        let clear = CustomizationEdit {
            display_name: Some(None),
            icon: Some(None),
            ..Default::default()
        };
        let cleared = write_desktop_ini(&dir, &clear).unwrap();
        assert_eq!(cleared.display_name, None);
        assert_eq!(cleared.icon, None);
        let raw = fs::read_to_string(dir.join("desktop.ini")).unwrap();
        assert!(raw.contains("CustomKey=keepme"), "{raw}");
        // CRLF injection through a value is refused.
        let evil = CustomizationEdit {
            display_name: Some(Some("x\r\nIconResource=evil.exe,0".into())),
            ..Default::default()
        };
        assert!(write_desktop_ini(&dir, &evil).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn chief0511_parsers_never_panic_on_truncation_or_mutation() {
        let ini = utf16le(
            "[.ShellClassInfo]\r\nLocalizedResourceName=@shell32.dll,-21779\r\nIconResource=C:\\i.ico,2\r\nCLSID={0AFACED1-E828-11D1-9187-B532F1E9575D}\r\n",
        );
        let dot = b"[Desktop Entry]\nName[de]=Musik\nIcon=folder-music\n".to_vec();
        for sample in [&ini, &dot] {
            for cut in 0..=sample.len() {
                let _ = parse_desktop_ini(&sample[..cut]);
                let _ = parse_dot_directory(&sample[..cut]);
            }
            for pos in 0..sample.len() {
                for flip in [0x00u8, 0xFF, b'[', b'=', b'@', b','] {
                    let mut mutated = sample.clone();
                    mutated[pos] = flip;
                    let _ = parse_desktop_ini(&mutated);
                    let _ = parse_dot_directory(&mutated);
                }
            }
        }
    }

    #[test]
    fn chief0511_decode_legacy_and_bom_forms() {
        let (text, encoding, _) = decode_custom_bytes(b"[.ShellClassInfo]\nInfoTip=Caf\xe9\n");
        assert_eq!(encoding, "latin-1");
        assert!(text.contains("Café"));
        let (text, encoding, _) = decode_custom_bytes(&[0xEF, 0xBB, 0xBF, b'a']);
        assert_eq!((text.as_str(), encoding), ("a", "utf-8"));
        let parsed = parse_desktop_ini(&utf16le("[.ShellClassInfo]\nInfoTip=ok\n"));
        assert_eq!(parsed.info_tip.as_ref().unwrap().plain(), Some("ok"));
    }

    #[test]
    fn chief1241_resolved_display_name_locale_precedence() {
        let custom = FolderCustomization {
            display_name: Some(DisplayText::Plain("Music".into())),
            localized_names: vec![
                ("de".into(), "Musik".into()),
                ("de-DE".into(), "Musik (DE)".into()),
                ("fr".into(), "  ".into()),
                ("pt_BR".into(), "Música".into()),
            ],
            info_tip: Some(DisplayText::Resource {
                module: "shell32.dll".into(),
                id: -12689,
            }),
            ..Default::default()
        };
        // Exact tag wins, case/underscore-insensitively.
        assert_eq!(custom.resolved_display_name("de-DE"), Some("Musik (DE)"));
        assert_eq!(custom.resolved_display_name("DE_de"), Some("Musik (DE)"));
        assert_eq!(custom.resolved_display_name("pt-BR"), Some("Música"));
        // Language-subtag fallback both ways.
        assert_eq!(custom.resolved_display_name("de-AT"), Some("Musik"));
        assert_eq!(custom.resolved_display_name("pt"), Some("Música"));
        // Blank localized value never shadows the plain name.
        assert_eq!(custom.resolved_display_name("fr-FR"), Some("Music"));
        // Unknown / empty locale falls back to the plain name.
        assert_eq!(custom.resolved_display_name("ja"), Some("Music"));
        assert_eq!(custom.resolved_display_name(""), Some("Music"));
        // Resource info tip is reported, not resolved.
        assert_eq!(custom.info_tip_plain(), None);
    }

    #[test]
    fn chief1241_resolved_display_name_resource_and_blank_fall_back() {
        let resource_only = FolderCustomization {
            display_name: Some(DisplayText::Resource {
                module: "shell32.dll".into(),
                id: -21779,
            }),
            ..Default::default()
        };
        // Never fake a resource string as a listing name.
        assert_eq!(resource_only.resolved_display_name("en-US"), None);
        let blank = FolderCustomization {
            display_name: Some(DisplayText::Plain("   ".into())),
            ..Default::default()
        };
        assert_eq!(blank.resolved_display_name("en"), None);
        assert_eq!(
            FolderCustomization::default().resolved_display_name("en"),
            None
        );
        // A localized name still serves when the base is a resource.
        let mut mixed = resource_only.clone();
        mixed.localized_names = vec![("de".into(), "Dokumente".into())];
        assert_eq!(mixed.resolved_display_name("de-DE"), Some("Dokumente"));
        assert_eq!(mixed.resolved_display_name("en-US"), None);
    }

    #[test]
    fn chief1241_scan_listing_customizations_bounded_and_honest() {
        let base =
            std::env::temp_dir().join(format!("crabby-chief1241-scan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let plain = base.join("plain");
        let ini = base.join("ini");
        let dot = base.join("dot");
        let empty = base.join("empty");
        for dir in [&plain, &ini, &dot, &empty] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(
            ini.join("desktop.ini"),
            "[.ShellClassInfo]\nLocalizedResourceName=Family Photos\nIconResource=icons\\f.ico,0\n",
        )
        .unwrap();
        fs::write(
            dot.join(".directory"),
            "[Desktop Entry]\nName[de]=Musik\nIcon=folder-music\n",
        )
        .unwrap();
        // Carries a customization file but sets nothing: omitted.
        fs::write(empty.join("desktop.ini"), "[.ShellClassInfo]\n").unwrap();
        let missing = base.join("missing");
        let input = vec![
            plain.clone(),
            ini.clone(),
            dot.clone(),
            ini.clone(), // duplicate collapses
            empty.clone(),
            missing,
        ];
        let found = scan_listing_customizations(&input);
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0].0, ini);
        assert_eq!(
            found[0].1.resolved_display_name("en"),
            Some("Family Photos")
        );
        assert_eq!(found[1].0, dot);
        assert_eq!(found[1].1.resolved_display_name("de-DE"), Some("Musik"));
        assert_eq!(found[1].1.resolved_display_name("en"), None);
        // Cap: more customized children than the scan budget
        // returns exactly the budget, in input order.
        let mut many = Vec::new();
        for i in 0..(MAX_LISTING_CUSTOM_SCANS + 8) {
            let dir = base.join(format!("c{i:04}"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("desktop.ini"),
                format!("[.ShellClassInfo]\nLocalizedResourceName=N{i}\n"),
            )
            .unwrap();
            many.push(dir);
        }
        let capped = scan_listing_customizations(&many);
        assert_eq!(capped.len(), MAX_LISTING_CUSTOM_SCANS);
        assert_eq!(capped[0].0, many[0]);
        assert_eq!(
            capped[MAX_LISTING_CUSTOM_SCANS - 1].0,
            many[MAX_LISTING_CUSTOM_SCANS - 1]
        );
        let _ = fs::remove_dir_all(&base);
    }
}
