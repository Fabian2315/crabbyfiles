//! File-clipboard wire formats: parse and encode every shape another
//! file manager can put on the clipboard (or hand us as drag data),
//! so copy/cut/paste interoperates instead of only understanding
//! CrabbyFiles' own marker text.
//!
//! Formats, all pure std and defensive (caps on count/length, NUL
//! rejection, no panics on hostile bytes):
//!
//! - CrabbyFiles marker text (`crabbyfiles-clipboard-v1:copy|cut`
//!   followed by one path per line) — the private target that
//!   preserves cut where the OS clipboard has no effect channel
//!   (macOS), and the fallback vocabulary everywhere else.
//! - `text/uri-list` (RFC 2483): CRLF lines, `#` comments,
//!   `file://` URIs with percent-decoding, `localhost`/empty host,
//!   Windows drive URIs (`file:///C:/...`). Non-file URIs are
//!   counted as skipped, never silently turned into paths.
//! - `x-special/gnome-copied-files`: first line `copy` or `cut`,
//!   then `file://` URIs (Nautilus/Nemo/Caja).
//! - Plain path lists: one absolute path per line, optionally
//!   single/double quoted (terminal "copy as path" output).
//! - Windows `CF_HDROP` (`DROPFILES` + double-NUL-terminated
//!   UTF-16LE or ANSI path list) and the companion
//!   `Preferred DropEffect` DWORD (DROPEFFECT copy/move/link).
//! - macOS `NSFilenamesPboardType`: an XML plist array of strings.
//!
//! `FileClipboardOffer` bundles every encoding as one multi-target
//! offer; the platform backends own it per OS (X11/Wayland targets,
//! Windows `CF_HDROP` + `Preferred DropEffect`, macOS filenames
//! plist + marker), and `parse_clipboard_target` is the matching
//! read side for whichever target a paste negotiates.

use std::path::PathBuf;

/// Marker line the app writes as clipboard text today.
pub const CRABBY_CLIP_MARKER: &str = "crabbyfiles-clipboard-v1";
/// Hard cap on paths accepted from one clipboard payload. A hostile
/// or buggy owner must not make paste queue unbounded work.
pub const MAX_CLIPBOARD_PATHS: usize = 10_000;
/// Hard cap on one path's length (bytes/chars as applicable).
pub const MAX_CLIPBOARD_PATH_LEN: usize = 32_768;
/// Hard cap on a whole text payload we will scan line by line.
pub const MAX_CLIPBOARD_TEXT_BYTES: usize = 16 * 1024 * 1024;

/// What the source asked the destination to do with the files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardEffect {
    Copy,
    /// Cut: move, then the source is gone (Explorer/Nautilus cut).
    Move,
    /// Create links/shortcuts (Windows DROPEFFECT_LINK).
    Link,
}

impl ClipboardEffect {
    pub fn is_cut(self) -> bool {
        self == ClipboardEffect::Move
    }
    /// Windows DROPEFFECT value.
    pub fn drop_effect_dword(self) -> u32 {
        match self {
            ClipboardEffect::Copy => 1,
            ClipboardEffect::Move => 2,
            ClipboardEffect::Link => 4,
        }
    }
    pub fn from_drop_effect_dword(v: u32) -> Option<Self> {
        // DROPEFFECT is a bitmask; a paste source sets exactly one
        // of copy/move/link. Prefer move > link > copy when a
        // sender sets several (move is the destructive reading and
        // the one Explorer honors for cut).
        if v & 2 != 0 {
            Some(ClipboardEffect::Move)
        } else if v & 4 != 0 {
            Some(ClipboardEffect::Link)
        } else if v & 1 != 0 {
            Some(ClipboardEffect::Copy)
        } else {
            None
        }
    }
}

/// Which wire format a payload was recognized as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardFormat {
    CrabbyMarker,
    UriList,
    GnomeCopiedFiles,
    PlainPaths,
    CfHdrop,
    MacFilenamesPlist,
}

impl ClipboardFormat {
    pub fn id(self) -> &'static str {
        match self {
            ClipboardFormat::CrabbyMarker => "crabbyfiles-marker",
            ClipboardFormat::UriList => "text/uri-list",
            ClipboardFormat::GnomeCopiedFiles => "x-special/gnome-copied-files",
            ClipboardFormat::PlainPaths => "plain-paths",
            ClipboardFormat::CfHdrop => "CF_HDROP",
            ClipboardFormat::MacFilenamesPlist => "NSFilenamesPboardType",
        }
    }
}

/// A parsed file clipboard payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileClipboard {
    pub effect: ClipboardEffect,
    pub paths: Vec<PathBuf>,
    pub format: ClipboardFormat,
    /// Lines/entries that were present but not usable as local
    /// file paths (non-file URIs, remote hosts, junk lines).
    pub skipped: usize,
    /// True when the path cap stopped collection early.
    pub truncated: bool,
    seen: std::collections::HashSet<PathBuf>,
}

impl FileClipboard {
    fn new(format: ClipboardFormat) -> Self {
        Self {
            effect: ClipboardEffect::Copy,
            paths: Vec::new(),
            format,
            skipped: 0,
            truncated: false,
            seen: std::collections::HashSet::new(),
        }
    }
    fn push(&mut self, path: PathBuf) {
        if self.paths.len() >= MAX_CLIPBOARD_PATHS {
            self.truncated = true;
            return;
        }
        if path.as_os_str().is_empty() || !self.seen.insert(path.clone()) {
            return;
        }
        self.paths.push(path);
    }
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }
}

/// Percent-decode one URI component. Invalid `%` sequences are kept
/// literal (a file really named `100%.txt` copied by a sender that
/// forgot to encode must still paste); decoded bytes must be valid
/// UTF-8 or the whole component is rejected.
pub fn percent_decode(s: &str) -> Option<String> {
    if !s.contains('%') {
        return Some(s.to_string());
    }
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && (bytes[i + 1] as char).is_ascii_hexdigit()
            && (bytes[i + 2] as char).is_ascii_hexdigit()
        {
            let hi = (bytes[i + 1] as char).to_digit(16).unwrap() as u8;
            let lo = (bytes[i + 2] as char).to_digit(16).unwrap() as u8;
            out.push(hi * 16 + lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Percent-encode a path for a `file://` URI: unreserved bytes and
/// `/` (plus `:` for a Windows drive) pass through, everything else
/// is `%XX` uppercase.
pub fn percent_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for &b in path.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' | b':' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// `file://` URI for a local path (Unix `/a b` -> `file:///a%20b`,
/// Windows `C:\a b` -> `file:///C:/a%20b`, UNC `\\srv\sh\f` ->
/// `file://srv/sh/f`).
pub fn file_uri_for_path(path: &std::path::Path) -> String {
    let raw = path.display().to_string();
    if let Some(rest) = raw.strip_prefix("\\\\") {
        let rest = rest.replace('\\', "/");
        return format!("file://{}", percent_encode_path(&rest));
    }
    let normalized = if raw.len() >= 3
        && raw.as_bytes()[1] == b':'
        && (raw.as_bytes()[2] == b'\\' || raw.as_bytes()[2] == b'/')
    {
        raw.replace('\\', "/")
    } else {
        raw
    };
    if normalized.starts_with('/') {
        format!("file://{}", percent_encode_path(&normalized))
    } else {
        format!("file:///{}", percent_encode_path(&normalized))
    }
}

/// Local path from a `file://` URI, or `None` for non-file URIs,
/// remote hosts, and malformed input. Accepts `file:///path`,
/// `file://localhost/path`, `file:/path`, and Windows drive forms
/// (`file:///C:/path`, `file:///C|/path` legacy). A decoded path
/// opening with two separators (`file:////host/share`,
/// `file:///%5C%5Chost%5Cshare`) is a UNC form, however it was
/// spelled, and is refused — mirroring
/// `links::path_from_file_url`.
pub fn path_from_file_uri(uri: &str) -> Option<PathBuf> {
    let uri = uri.trim();
    let rest = uri
        .strip_prefix("file://")
        .or_else(|| uri.strip_prefix("file:"))?;
    // Strip any fragment/query a sender appended; a literal # or ?
    // in a filename arrives percent-encoded in a well-formed URI.
    let rest = rest.split(['#', '?']).next().unwrap_or(rest);
    let path_part = if let Some(after) = rest.strip_prefix("localhost/") {
        format!("/{after}")
    } else if rest.starts_with('/') {
        rest.to_string()
    } else {
        // file://host/path: only an empty/localhost host is local.
        // A UNC-style host becomes \\host\path on Windows-shaped
        // input; on Unix it is not a local path, so reject it
        // rather than inventing one.
        let (host, tail) = rest.split_once('/')?;
        if host.is_empty() {
            format!("/{tail}")
        } else if cfg!(windows) {
            format!("\\\\{host}\\{}", tail.replace('/', "\\"))
        } else {
            return None;
        }
    };
    let decoded = percent_decode(&path_part)?;
    if decoded.contains('\0') || decoded.len() > MAX_CLIPBOARD_PATH_LEN {
        return None;
    }
    // A decoded path opening with two separators (`//host/share`,
    // `/\host\share`, or the percent-encoded spellings) is a UNC
    // remote-host form on Windows and implementation-defined on
    // POSIX. It must not slip past the remote-host refusal above
    // just because the URI authority was empty/localhost: refuse
    // rather than guess which reader's meaning wins (parity with
    // `links::path_from_file_url`). The deliberate Windows
    // `file://host/share` -> `\\host\share` form above opens with
    // backslashes, not `/`, and is unaffected; a backslash deeper
    // in the path stays filename data.
    let db = decoded.as_bytes();
    if db.len() >= 2 && db[0] == b'/' && matches!(db[1], b'/' | b'\\') {
        return None;
    }
    // /C:/... or /C|/... -> C:\... (only when it really looks like
    // a drive, so a Unix folder named "c:" is untouched... it has
    // no slash after the colon in that case).
    let b = decoded.as_bytes();
    if b.len() >= 4
        && b[0] == b'/'
        && b[1].is_ascii_alphabetic()
        && (b[2] == b':' || b[2] == b'|')
        && b[3] == b'/'
    {
        return Some(PathBuf::from(format!(
            "{}:{}",
            b[1] as char,
            decoded[3..].replace('/', "\\")
        )));
    }
    Some(PathBuf::from(decoded))
}

fn clean_path_line(line: &str) -> Option<PathBuf> {
    let mut s = line.trim().trim_end_matches('\r').trim();
    if s.is_empty() || s.contains('\0') || s.len() > MAX_CLIPBOARD_PATH_LEN {
        return None;
    }
    // Quoted paths from terminals / "Copy as path" (Windows quotes
    // each path). Only strip a matched pair around the whole line.
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s = &s[1..s.len() - 1];
    }
    if let Some(p) = path_from_file_uri(s) {
        return Some(p);
    }
    // A URI with another scheme is not a path.
    if s.contains("://") {
        return None;
    }
    Some(PathBuf::from(s))
}

/// Parse clipboard *text* in any recognized format. Returns `None`
/// when the text is not a file list at all (ordinary prose must
/// paste as text, not as a failed file operation): plain-path
/// recognition requires every non-empty line to look like an
/// absolute path or file URI.
pub fn parse_clipboard_text(text: &str) -> Option<FileClipboard> {
    if text.len() > MAX_CLIPBOARD_TEXT_BYTES {
        return None;
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // CrabbyFiles marker (current app payload).
    if let Some(rest) = text.strip_prefix(CRABBY_CLIP_MARKER) {
        let mut lines = rest.lines();
        let mode = lines.next().unwrap_or("");
        let mut out = FileClipboard::new(ClipboardFormat::CrabbyMarker);
        out.effect = if mode == ":cut" {
            ClipboardEffect::Move
        } else {
            ClipboardEffect::Copy
        };
        for line in lines {
            match clean_path_line(line) {
                Some(p) => out.push(p),
                None if !line.trim().is_empty() => out.skipped += 1,
                None => {}
            }
        }
        return Some(out);
    }
    let mut lines = text.lines().peekable();
    // GNOME copied-files: copy|cut header, then URIs.
    if let Some(first) = lines.peek() {
        let first = first.trim();
        if first == "copy" || first == "cut" {
            // Only claim it when the rest really is URIs/paths; a
            // document starting with the word "copy" is prose.
            let rest: Vec<&str> = text.lines().skip(1).collect();
            let uri_lines = rest
                .iter()
                .filter(|l| l.trim_start().starts_with("file:"))
                .count();
            if uri_lines > 0
                && uri_lines * 2 >= rest.iter().filter(|l| !l.trim().is_empty()).count()
            {
                let mut out = FileClipboard::new(ClipboardFormat::GnomeCopiedFiles);
                out.effect = if first == "cut" {
                    ClipboardEffect::Move
                } else {
                    ClipboardEffect::Copy
                };
                for line in rest {
                    match clean_path_line(line) {
                        Some(p) => out.push(p),
                        None if !line.trim().is_empty() => out.skipped += 1,
                        None => {}
                    }
                }
                return Some(out);
            }
        }
    }
    // text/uri-list: comments + URIs. Claim it when at least one
    // file URI is present and no line is plain prose.
    let non_empty: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if non_empty.is_empty() {
        return None;
    }
    let file_uris = non_empty.iter().filter(|l| l.starts_with("file:")).count();
    if file_uris > 0
        && non_empty
            .iter()
            .all(|l| l.starts_with('#') || l.contains("://") || l.starts_with("file:"))
    {
        let mut out = FileClipboard::new(ClipboardFormat::UriList);
        for line in non_empty {
            if line.starts_with('#') {
                continue;
            }
            match path_from_file_uri(line) {
                Some(p) => out.push(p),
                None => out.skipped += 1,
            }
        }
        return Some(out);
    }
    // Plain absolute paths, one per line (quoted or not). Every
    // line must look like a path; one prose line disqualifies the
    // whole payload so pasting text into the list stays inert.
    let looks_absolute = |s: &str| {
        let s = s.trim().trim_matches(|c| c == '"' || c == '\'');
        s.starts_with('/')
            || s.starts_with("\\\\")
            || (s.len() >= 3
                && s.as_bytes()[1] == b':'
                && (s.as_bytes()[2] == b'\\' || s.as_bytes()[2] == b'/'))
            || s.starts_with("file:")
    };
    if non_empty.iter().all(|l| looks_absolute(l)) {
        let mut out = FileClipboard::new(ClipboardFormat::PlainPaths);
        for line in non_empty {
            match clean_path_line(line) {
                Some(p) => out.push(p),
                None => out.skipped += 1,
            }
        }
        return Some(out);
    }
    None
}

/// Encode the marker text the app writes through a text clipboard.
pub fn encode_crabby_marker(paths: &[PathBuf], effect: ClipboardEffect) -> String {
    let mode = if effect.is_cut() { "cut" } else { "copy" };
    let mut out = format!("{CRABBY_CLIP_MARKER}:{mode}");
    for p in paths.iter().take(MAX_CLIPBOARD_PATHS) {
        out.push('\n');
        out.push_str(&p.display().to_string());
    }
    out
}

/// Encode `text/uri-list` (CRLF, per RFC 2483).
pub fn encode_uri_list(paths: &[PathBuf]) -> String {
    let mut out = String::new();
    for p in paths.iter().take(MAX_CLIPBOARD_PATHS) {
        out.push_str(&file_uri_for_path(p));
        out.push_str("\r\n");
    }
    out
}

/// Encode `x-special/gnome-copied-files`.
pub fn encode_gnome_copied_files(paths: &[PathBuf], effect: ClipboardEffect) -> String {
    let mut out = String::from(if effect.is_cut() { "cut\n" } else { "copy\n" });
    for p in paths.iter().take(MAX_CLIPBOARD_PATHS) {
        out.push_str(&file_uri_for_path(p));
        out.push('\n');
    }
    out
}

/// Encode Windows `CF_HDROP`: DROPFILES header (20 bytes: pFiles
/// offset, pt.x, pt.y, fNC, fWide) + double-NUL-terminated
/// UTF-16LE path list.
pub fn encode_cf_hdrop(paths: &[PathBuf]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(&20u32.to_le_bytes()); // pFiles
    out.extend_from_slice(&0i32.to_le_bytes()); // pt.x
    out.extend_from_slice(&0i32.to_le_bytes()); // pt.y
    out.extend_from_slice(&0i32.to_le_bytes()); // fNC
    out.extend_from_slice(&1i32.to_le_bytes()); // fWide = TRUE
    for p in paths.iter().take(MAX_CLIPBOARD_PATHS) {
        for u in p.display().to_string().encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out.extend_from_slice(&[0, 0]);
    }
    out.extend_from_slice(&[0, 0]);
    out
}

/// Decode Windows `CF_HDROP` (wide or ANSI). The header's pFiles
/// offset is honored (an offset into the 20-byte header itself is
/// refused, never reinterpreted as path data); malformed/truncated
/// payloads yield whatever complete paths precede the damage,
/// never a panic.
pub fn decode_cf_hdrop(data: &[u8], effect: ClipboardEffect) -> Option<FileClipboard> {
    if data.len() < 20 {
        return None;
    }
    let offset = u32::from_le_bytes(data[0..4].try_into().ok()?) as usize;
    if offset < 20 {
        return None; // pFiles must not point into the DROPFILES header
    }
    let wide = i32::from_le_bytes(data[16..20].try_into().ok()?) != 0;
    let body = data.get(offset..)?;
    let mut out = FileClipboard::new(ClipboardFormat::CfHdrop);
    out.effect = effect;
    if wide {
        let mut cur: Vec<u16> = Vec::new();
        let mut i = 0;
        while i + 1 < body.len() {
            let u = u16::from_le_bytes([body[i], body[i + 1]]);
            i += 2;
            if u == 0 {
                if cur.is_empty() {
                    break; // double NUL: end of list
                }
                let s = String::from_utf16_lossy(&cur);
                if s.len() <= MAX_CLIPBOARD_PATH_LEN {
                    out.push(PathBuf::from(s));
                } else {
                    out.skipped += 1;
                }
                cur.clear();
            } else {
                cur.push(u);
                if cur.len() > MAX_CLIPBOARD_PATH_LEN {
                    out.skipped += 1;
                    cur.clear();
                    // Resync at the next terminator, consuming it:
                    // leaving it for the outer loop would read as
                    // the double-NUL end of list (empty `cur`) and
                    // silently drop every following path.
                    while i + 1 < body.len() && u16::from_le_bytes([body[i], body[i + 1]]) != 0 {
                        i += 2;
                    }
                    if i + 1 < body.len() {
                        i += 2; // consume the terminator
                    }
                }
            }
        }
    } else {
        // Only NUL-terminated entries are complete paths: an
        // unterminated tail is truncated damage (the wide branch
        // likewise never flushes its unterminated `cur`), not a
        // possibly shortened filename to paste.
        let mut start = 0;
        for (i, &b) in body.iter().enumerate() {
            if b != 0 {
                continue;
            }
            let chunk = &body[start..i];
            start = i + 1;
            if chunk.is_empty() {
                break; // double NUL: end of list
            }
            if chunk.len() > MAX_CLIPBOARD_PATH_LEN {
                out.skipped += 1;
                continue;
            }
            // ANSI paths are in the sender's codepage; lossy UTF-8
            // is the honest best effort without a codepage table.
            out.push(PathBuf::from(String::from_utf8_lossy(chunk).into_owned()));
        }
    }
    Some(out)
}

/// Encode macOS `NSFilenamesPboardType` (XML plist array).
pub fn encode_mac_filenames_plist(paths: &[PathBuf]) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<array>\n",
    );
    for p in paths.iter().take(MAX_CLIPBOARD_PATHS) {
        out.push_str("\t<string>");
        out.push_str(&xml_escape(&p.display().to_string()));
        out.push_str("</string>\n");
    }
    out.push_str("</array>\n</plist>\n");
    out
}

/// Decode macOS `NSFilenamesPboardType`. Only `<string>` entries
/// inside the top array are read; entities are unescaped.
pub fn decode_mac_filenames_plist(text: &str) -> Option<FileClipboard> {
    if !text.contains("<plist") {
        return None;
    }
    // Scope the scan to the top array's content: `<string>`
    // elements elsewhere in the document (a dict before the
    // array, trailing markup after `</array>`) are not filename
    // entries and must not be harvested as paths. A self-closing
    // `<array/>` has no entries. A missing `</array>` is
    // truncated damage; complete entries before it still count,
    // as with the other decoders.
    let mut search = text;
    let array_content = loop {
        let start = search.find("<array")?;
        let after_name = &search[start + "<array".len()..];
        // `<arrayx>` is a different element, not the top array.
        if !after_name.starts_with(['>', '/', ' ', '\t', '\r', '\n']) {
            search = after_name;
            continue;
        }
        let tag_end = after_name.find('>')?;
        if after_name[..tag_end].trim_end().ends_with('/') {
            break "";
        }
        let content = &after_name[tag_end + 1..];
        break match content.find("</array>") {
            Some(end) => &content[..end],
            None => content,
        };
    };
    let mut out = FileClipboard::new(ClipboardFormat::MacFilenamesPlist);
    let mut rest = array_content;
    while let Some(start) = rest.find("<string>") {
        rest = &rest[start + "<string>".len()..];
        let Some(end) = rest.find("</string>") else {
            break;
        };
        let raw = &rest[..end];
        rest = &rest[end + "</string>".len()..];
        let s = xml_unescape(raw);
        if s.is_empty() || s.contains('\0') || s.len() > MAX_CLIPBOARD_PATH_LEN {
            out.skipped += 1;
        } else {
            out.push(PathBuf::from(s));
        }
    }
    Some(out)
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

fn xml_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        let Some(semi) = tail.find(';').filter(|&i| i <= 10) else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let entity = &tail[1..semi];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| entity.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => out.push(c),
            None => out.push_str(&tail[..=semi]),
        }
        rest = &tail[semi + 1..];
    }
    out.push_str(rest);
    out
}

// ---------------------------------------------------------------------------
// Multi-target ownership: one copy/cut, every target a paste target
// might ask for. This is the bundle the platform backends own
// (X11/Wayland selection targets, Windows clipboard formats, macOS
// pasteboard types) so another file manager pastes files — with the
// cut effect where the platform carries one — instead of marker
// prose. Plain-text targets carry plain paths (what a text editor
// should paste); the marker rides its own private target so our own
// paste can still recover the exact effect.
// ---------------------------------------------------------------------------

/// Private target carrying the CrabbyFiles marker (exact effect).
pub const CRABBY_CLIP_TARGET: &str = "application/x-crabbyfiles-files";
/// Cap on summed path bytes in one offer. Each target re-encodes
/// every path, so an unbounded selection would multiply memory by
/// the target count; 4 MiB of paths is far beyond a real selection.
pub const MAX_OFFER_PATH_BYTES: usize = 4 * 1024 * 1024;

/// Which platform's target vocabulary an offer is filtered to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardPlatform {
    /// X11 selections / Wayland data device (MIME-ish target names).
    X11Wayland,
    /// Windows clipboard format names (`CF_HDROP` is format 15;
    /// the rest are registered names).
    Windows,
    /// macOS pasteboard type names.
    MacOs,
    /// Every target (tests, diagnostics, unknown backends).
    Generic,
}

/// One owned target: the name a paste target asks for and the exact
/// bytes to serve for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardOfferTarget {
    pub name: &'static str,
    pub bytes: Vec<u8>,
}

/// A file copy/cut prepared for multi-target clipboard ownership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileClipboardOffer {
    pub paths: Vec<PathBuf>,
    pub effect: ClipboardEffect,
    pub targets: Vec<ClipboardOfferTarget>,
    /// Input paths refused (relative, empty, NUL-bearing, oversize,
    /// duplicates are not counted here — they are just deduped).
    pub skipped: usize,
    /// True when a cap stopped collection early.
    pub truncated: bool,
}

fn is_absolute_like(raw: &str) -> bool {
    raw.starts_with('/')
        || raw.starts_with("\\\\")
        || (raw.len() >= 3
            && raw.as_bytes()[0].is_ascii_alphabetic()
            && raw.as_bytes()[1] == b':'
            && (raw.as_bytes()[2] == b'\\' || raw.as_bytes()[2] == b'/'))
}

impl FileClipboardOffer {
    /// Build the full target bundle for `paths` under `effect`.
    /// Only absolute paths are offered: a relative path cannot
    /// round-trip through `file://` (it would read as a remote
    /// host) and no file manager copies relative paths.
    pub fn new(paths: &[PathBuf], effect: ClipboardEffect) -> Self {
        let mut accepted: Vec<PathBuf> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut skipped = 0usize;
        let mut truncated = false;
        let mut path_bytes = 0usize;
        for path in paths {
            let raw = path.display().to_string();
            if raw.is_empty()
                || raw.contains('\0')
                || raw.len() > MAX_CLIPBOARD_PATH_LEN
                || !is_absolute_like(&raw)
            {
                skipped += 1;
                continue;
            }
            if !seen.insert(path.clone()) {
                continue;
            }
            if accepted.len() >= MAX_CLIPBOARD_PATHS
                || path_bytes.saturating_add(raw.len()) > MAX_OFFER_PATH_BYTES
            {
                truncated = true;
                break;
            }
            path_bytes += raw.len();
            accepted.push(path.clone());
        }
        let mut targets: Vec<ClipboardOfferTarget> = Vec::new();
        if !accepted.is_empty() {
            let mut push = |name: &'static str, bytes: Vec<u8>| {
                targets.push(ClipboardOfferTarget { name, bytes });
            };
            // Line-oriented text targets cannot represent a path
            // containing a newline; omit them rather than serve a
            // payload that pastes as different (more) files. The
            // URI/GNOME/CF_HDROP/plist targets encode it safely.
            let line_safe = accepted
                .iter()
                .all(|p| !p.display().to_string().contains(['\n', '\r']));
            push(
                "x-special/gnome-copied-files",
                encode_gnome_copied_files(&accepted, effect).into_bytes(),
            );
            push("text/uri-list", encode_uri_list(&accepted).into_bytes());
            if line_safe {
                push(
                    CRABBY_CLIP_TARGET,
                    encode_crabby_marker(&accepted, effect).into_bytes(),
                );
                let plain = accepted
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join("\n")
                    .into_bytes();
                for name in [
                    "UTF8_STRING",
                    "text/plain;charset=utf-8",
                    "text/plain",
                    "TEXT",
                    "STRING",
                ] {
                    push(name, plain.clone());
                }
            }
            push("CF_HDROP", encode_cf_hdrop(&accepted));
            push(
                "Preferred DropEffect",
                effect.drop_effect_dword().to_le_bytes().to_vec(),
            );
            if accepted.len() == 1 {
                // Windows FileNameW: single path, UTF-16LE + NUL.
                let mut bytes: Vec<u8> = Vec::new();
                for unit in accepted[0].display().to_string().encode_utf16() {
                    bytes.extend_from_slice(&unit.to_le_bytes());
                }
                bytes.extend_from_slice(&[0, 0]);
                push("FileNameW", bytes);
            }
            push(
                "NSFilenamesPboardType",
                encode_mac_filenames_plist(&accepted).into_bytes(),
            );
            push("public.file-url", encode_uri_list(&accepted).into_bytes());
            // TARGETS is served by X11 backends as an atom list;
            // the bytes here are the newline-joined names, for
            // diagnostics and non-X11 consumers.
            let names = targets
                .iter()
                .map(|t| t.name)
                .chain(["TARGETS"])
                .collect::<Vec<_>>()
                .join("\n");
            targets.insert(
                0,
                ClipboardOfferTarget {
                    name: "TARGETS",
                    bytes: names.into_bytes(),
                },
            );
        }
        Self {
            paths: accepted,
            effect,
            targets,
            skipped,
            truncated,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    /// Target names in offer (preference) order, filtered to one
    /// platform's vocabulary.
    pub fn target_names(&self, platform: ClipboardPlatform) -> Vec<&'static str> {
        self.targets
            .iter()
            .map(|t| t.name)
            .filter(|name| match platform {
                ClipboardPlatform::Generic => true,
                ClipboardPlatform::X11Wayland => matches!(
                    *name,
                    "TARGETS"
                        | "x-special/gnome-copied-files"
                        | "text/uri-list"
                        | CRABBY_CLIP_TARGET
                        | "UTF8_STRING"
                        | "text/plain;charset=utf-8"
                        | "text/plain"
                        | "TEXT"
                        | "STRING"
                ),
                ClipboardPlatform::Windows => matches!(
                    *name,
                    "CF_HDROP"
                        | "Preferred DropEffect"
                        | "FileNameW"
                        | "UTF8_STRING"
                        | "text/plain;charset=utf-8"
                        | "text/plain"
                ),
                ClipboardPlatform::MacOs => matches!(
                    *name,
                    "NSFilenamesPboardType"
                        | "public.file-url"
                        | "UTF8_STRING"
                        | "text/plain;charset=utf-8"
                        | "text/plain"
                ),
            })
            .collect()
    }

    /// Bytes to serve when a paste target asks for `target`
    /// (case-insensitive, parameters after `;` ignored for MIME
    /// targets). `None` refuses the conversion, ICCCM-style.
    pub fn serve(&self, target: &str) -> Option<&[u8]> {
        let essence = target.split(';').next().unwrap_or("").trim();
        self.targets
            .iter()
            .find(|t| {
                t.name.eq_ignore_ascii_case(essence)
                    || t.name
                        .split(';')
                        .next()
                        .is_some_and(|n| n.eq_ignore_ascii_case(essence))
            })
            .map(|t| t.bytes.as_slice())
    }

    pub fn total_bytes(&self) -> usize {
        self.targets.iter().map(|t| t.bytes.len()).sum()
    }

    /// One-line honest summary for status/diagnostics.
    pub fn describe(&self, platform: ClipboardPlatform) -> String {
        if self.is_empty() {
            return "clipboard: no files offered".to_string();
        }
        format!(
            "clipboard: {} {} file(s) as {} target(s) [{}]",
            if self.effect.is_cut() { "cut" } else { "copy" },
            self.paths.len(),
            self.target_names(platform).len(),
            self.target_names(platform).join(", ")
        )
    }
}

/// Pick the best target to request from another owner for a file
/// paste: GNOME first (only Linux target carrying cut), then our
/// marker, `CF_HDROP` (effect arrives via Preferred DropEffect),
/// macOS filenames, URI list, and only then plain text (effect is
/// lost, so it pastes as copy — the safe reading).
pub fn best_file_clipboard_target<'a>(offered: &[&'a str]) -> Option<&'a str> {
    for want in [
        "x-special/gnome-copied-files",
        CRABBY_CLIP_TARGET,
        "CF_HDROP",
        "NSFilenamesPboardType",
        "text/uri-list",
        "public.file-url",
        "UTF8_STRING",
        "text/plain;charset=utf-8",
        "text/plain",
        "TEXT",
        "STRING",
    ] {
        if let Some(found) = offered.iter().find(|o| {
            o.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case(want)
        }) {
            return Some(found);
        }
    }
    None
}

/// Parse bytes served for one clipboard target back into a file
/// payload. `effect_hint` carries the companion effect where the
/// target itself has none (`Preferred DropEffect` next to
/// `CF_HDROP`); targets that encode the effect ignore it.
pub fn parse_clipboard_target(
    target: &str,
    bytes: &[u8],
    effect_hint: Option<ClipboardEffect>,
) -> Option<FileClipboard> {
    if bytes.len() > MAX_CLIPBOARD_TEXT_BYTES && target != "CF_HDROP" {
        return None;
    }
    let essence = target.split(';').next().unwrap_or("").trim();
    if essence.eq_ignore_ascii_case("CF_HDROP") {
        return decode_cf_hdrop(bytes, effect_hint.unwrap_or(ClipboardEffect::Copy));
    }
    if essence.eq_ignore_ascii_case("Preferred DropEffect")
        || essence.eq_ignore_ascii_case("TARGETS")
    {
        return None; // companion/metadata, not a payload
    }
    let text = std::str::from_utf8(bytes).ok()?;
    if essence.eq_ignore_ascii_case("NSFilenamesPboardType") {
        let mut parsed = decode_mac_filenames_plist(text)?;
        if let Some(effect) = effect_hint {
            parsed.effect = effect;
        }
        return Some(parsed);
    }
    if essence.eq_ignore_ascii_case("public.file-url") {
        // One file URL per line, like a uri-list without comments.
        let mut parsed = parse_clipboard_text(text)?;
        if let Some(effect) = effect_hint {
            parsed.effect = effect;
        }
        return Some(parsed);
    }
    let mut parsed = parse_clipboard_text(text)?;
    // URI-list/plain text carry no effect; honor the hint. GNOME
    // and marker payloads encode it and win over any hint.
    if matches!(
        parsed.format,
        ClipboardFormat::UriList | ClipboardFormat::PlainPaths
    ) {
        if let Some(effect) = effect_hint {
            parsed.effect = effect;
        }
    }
    Some(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(v: &[&str]) -> Vec<PathBuf> {
        v.iter().map(PathBuf::from).collect()
    }

    #[test]
    fn marker_round_trip_copy_and_cut() {
        for effect in [ClipboardEffect::Copy, ClipboardEffect::Move] {
            let text = encode_crabby_marker(&paths(&["/a/b.txt", "/c d/e.txt"]), effect);
            let parsed = parse_clipboard_text(&text).unwrap();
            assert_eq!(parsed.effect, effect);
            assert_eq!(parsed.format, ClipboardFormat::CrabbyMarker);
            assert_eq!(parsed.paths, paths(&["/a/b.txt", "/c d/e.txt"]));
        }
    }

    #[test]
    fn uri_list_percent_comments_crlf_and_foreign_schemes() {
        let text = "# copied from somewhere\r\n\
                    file:///home/user/My%20Documents/report%20%231.pdf\r\n\
                    https://example.com/not-a-file\r\n\
                    file://localhost/tmp/a%2Bb.txt\r\n";
        let parsed = parse_clipboard_text(text).unwrap();
        assert_eq!(parsed.format, ClipboardFormat::UriList);
        assert_eq!(
            parsed.paths,
            paths(&["/home/user/My Documents/report #1.pdf", "/tmp/a+b.txt"])
        );
        assert_eq!(parsed.skipped, 1);
    }

    #[test]
    fn gnome_cut_and_copy() {
        let parsed =
            parse_clipboard_text("cut\nfile:///tmp/a.txt\nfile:///tmp/b%20c.txt\n").unwrap();
        assert_eq!(parsed.format, ClipboardFormat::GnomeCopiedFiles);
        assert_eq!(parsed.effect, ClipboardEffect::Move);
        assert_eq!(parsed.paths, paths(&["/tmp/a.txt", "/tmp/b c.txt"]));
        // A document starting with the word "copy" is prose.
        assert!(parse_clipboard_text("copy\nthe meeting notes follow\n").is_none());
    }

    #[test]
    fn plain_paths_quoted_and_windows() {
        let parsed = parse_clipboard_text("\"C:\\Users\\a\\My File.txt\"\n'D:\\b.txt'\n").unwrap();
        assert_eq!(parsed.format, ClipboardFormat::PlainPaths);
        assert_eq!(parsed.paths.len(), 2);
        let parsed = parse_clipboard_text("/tmp/a.txt\n/tmp/b.txt\n").unwrap();
        assert_eq!(parsed.paths, paths(&["/tmp/a.txt", "/tmp/b.txt"]));
        // Prose, relative paths, and mixed content are not files.
        assert!(parse_clipboard_text("hello world\nthis is text\n").is_none());
        assert!(parse_clipboard_text("relative/path.txt\n").is_none());
        assert!(parse_clipboard_text("/tmp/a.txt\nand some prose\n").is_none());
        assert!(parse_clipboard_text("").is_none());
    }

    #[test]
    fn file_uri_windows_drive_and_remote_host() {
        assert_eq!(
            path_from_file_uri("file:///C:/Users/a/My%20File.txt"),
            Some(PathBuf::from("C:\\Users\\a\\My File.txt"))
        );
        assert_eq!(
            path_from_file_uri("file:///c|/legacy.txt"),
            Some(PathBuf::from("c:\\legacy.txt"))
        );
        #[cfg(not(windows))]
        assert_eq!(path_from_file_uri("file://fileserver/share/a.txt"), None);
        assert_eq!(path_from_file_uri("https://example.com/a"), None);
        assert_eq!(
            file_uri_for_path(&PathBuf::from("/a b/c#d.txt")),
            "file:///a%20b/c%23d.txt"
        );
        assert_eq!(
            file_uri_for_path(&PathBuf::from("C:\\a b\\c.txt")),
            "file:///C:/a%20b/c.txt"
        );
    }

    #[test]
    fn seeded_file_uri_double_separator_is_not_a_local_path() {
        // Mirror of the `links::path_from_file_url` refusal: a
        // decoded path opening with two separators is a UNC
        // (remote-host) form on Windows and implementation-defined
        // on POSIX, so it must not slip past the remote-host
        // refusal just because the URI authority was empty or
        // `localhost`. Raw, percent-encoded, and mixed `/` + `\`
        // spellings all name the same remote share.
        for uri in [
            "file:////evil.example/share/x",
            "file://localhost//evil.example/share/x",
            "file:///%5C%5Cevil.example%5Cshare%5Cx",
            "file:///%5cevil.example%5cshare",
            "file:///\\evil.example\\share\\x",
            "file:/%5C%5Cevil.example%5Cshare",
        ] {
            assert_eq!(path_from_file_uri(uri), None, "accepted: {uri}");
        }
        // A single leading separator stays a plain local path, and
        // an encoded backslash inside a component stays filename
        // data on POSIX.
        assert_eq!(
            path_from_file_uri("file:///tmp/a%5Cb"),
            Some(PathBuf::from("/tmp/a\\b"))
        );
        assert_eq!(
            path_from_file_uri("file://localhost/tmp/a"),
            Some(PathBuf::from("/tmp/a"))
        );
    }

    #[test]
    fn uri_list_and_gnome_encode_round_trip() {
        let src = paths(&["/tmp/a b.txt", "/tmp/ünïcode.txt"]);
        let parsed = parse_clipboard_text(&encode_uri_list(&src)).unwrap();
        assert_eq!(parsed.paths, src);
        let parsed =
            parse_clipboard_text(&encode_gnome_copied_files(&src, ClipboardEffect::Move)).unwrap();
        assert_eq!(parsed.paths, src);
        assert_eq!(parsed.effect, ClipboardEffect::Move);
    }

    #[test]
    fn cf_hdrop_wide_round_trip_and_ansi_decode() {
        let src = paths(&["C:\\a\\b.txt", "D:\\My Files\\c.txt"]);
        let bytes = encode_cf_hdrop(&src);
        let parsed = decode_cf_hdrop(&bytes, ClipboardEffect::Move).unwrap();
        assert_eq!(parsed.paths, src);
        assert_eq!(parsed.effect, ClipboardEffect::Move);
        assert_eq!(parsed.format, ClipboardFormat::CfHdrop);
        // ANSI variant, pFiles offset honored with padding.
        let mut ansi: Vec<u8> = Vec::new();
        ansi.extend_from_slice(&24u32.to_le_bytes());
        ansi.extend_from_slice(&[0; 16]); // pt, fNC, fWide=0
        ansi.extend_from_slice(&[0; 4]); // padding to offset 24
        ansi.extend_from_slice(b"C:\\x.txt\0D:\\y.txt\0\0");
        let parsed = decode_cf_hdrop(&ansi, ClipboardEffect::Copy).unwrap();
        assert_eq!(parsed.paths, paths(&["C:\\x.txt", "D:\\y.txt"]));
        // Truncated / garbage never panics.
        assert!(decode_cf_hdrop(&[0; 4], ClipboardEffect::Copy).is_none());
        let _ = decode_cf_hdrop(&bytes[..25], ClipboardEffect::Copy);
    }

    #[test]
    fn seeded_cf_hdrop_wide_oversize_resync_keeps_following_paths() {
        // An oversize wide entry is skipped and decoding resyncs at
        // its NUL terminator. The resync must consume that
        // terminator: leaving it for the outer loop makes it look
        // like the double-NUL end of list (empty `cur`), silently
        // dropping every valid path that follows.
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&20u32.to_le_bytes()); // pFiles
        bytes.extend_from_slice(&[0; 12]); // pt.x, pt.y, fNC
        bytes.extend_from_slice(&1i32.to_le_bytes()); // fWide
        for _ in 0..=MAX_CLIPBOARD_PATH_LEN {
            bytes.extend_from_slice(&(b'a' as u16).to_le_bytes());
        }
        bytes.extend_from_slice(&[0, 0]); // oversize entry terminator
        for path in ["C:\\after.txt", "D:\\also-after.txt"] {
            for u in path.encode_utf16() {
                bytes.extend_from_slice(&u.to_le_bytes());
            }
            bytes.extend_from_slice(&[0, 0]);
        }
        bytes.extend_from_slice(&[0, 0]); // end of list
        let parsed = decode_cf_hdrop(&bytes, ClipboardEffect::Copy).unwrap();
        assert_eq!(parsed.skipped, 1);
        assert_eq!(
            parsed.paths,
            paths(&["C:\\after.txt", "D:\\also-after.txt"])
        );
    }

    #[test]
    fn seeded_cf_hdrop_ansi_unterminated_tail_is_not_a_path() {
        // Truncated ANSI payload: the final entry has no NUL
        // terminator, so it is incomplete damage, not a path. The
        // wide branch already drops an unterminated tail (`cur`
        // never flushed); the ANSI branch must do the same instead
        // of pasting a possibly truncated filename, keeping only
        // the complete paths that precede the damage.
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&20u32.to_le_bytes()); // pFiles
        bytes.extend_from_slice(&[0; 16]); // pt.x, pt.y, fNC, fWide=0
        bytes.extend_from_slice(b"C:\\complete.txt\0D:\\truncated.txt");
        let parsed = decode_cf_hdrop(&bytes, ClipboardEffect::Copy).unwrap();
        assert_eq!(parsed.paths, paths(&["C:\\complete.txt"]));
        // A lone unterminated entry yields no paths at all.
        let mut lone: Vec<u8> = Vec::new();
        lone.extend_from_slice(&20u32.to_le_bytes());
        lone.extend_from_slice(&[0; 16]);
        lone.extend_from_slice(b"C:\\truncated.txt");
        let parsed = decode_cf_hdrop(&lone, ClipboardEffect::Copy).unwrap();
        assert!(parsed.paths.is_empty());
    }

    #[test]
    fn seeded_cf_hdrop_offset_inside_header_is_not_a_path_list() {
        // pFiles is the offset from the start of DROPFILES to the
        // path list, so it can never point inside the 20-byte
        // header itself. Honoring such an offset reinterprets the
        // header fields (offset, point, flags) as path data and
        // pastes bogus control-character "paths"; the platform
        // decoder already refuses this, core must too. A padded
        // offset past the header stays valid (covered above).
        for offset in [0u32, 4, 19] {
            for wide in [true, false] {
                let mut bytes: Vec<u8> = Vec::new();
                bytes.extend_from_slice(&offset.to_le_bytes()); // pFiles
                bytes.extend_from_slice(&[0; 12]); // pt.x, pt.y, fNC
                bytes.extend_from_slice(&(wide as i32).to_le_bytes()); // fWide
                if wide {
                    for u in "C:\\real.txt".encode_utf16() {
                        bytes.extend_from_slice(&u.to_le_bytes());
                    }
                    bytes.extend_from_slice(&[0, 0, 0, 0]);
                } else {
                    bytes.extend_from_slice(b"C:\\real.txt\0\0");
                }
                assert!(
                    decode_cf_hdrop(&bytes, ClipboardEffect::Copy).is_none(),
                    "offset {offset} wide={wide} reinterpreted the header"
                );
            }
        }
    }

    #[test]
    fn drop_effect_dwords() {
        assert_eq!(
            ClipboardEffect::from_drop_effect_dword(2),
            Some(ClipboardEffect::Move)
        );
        assert_eq!(
            ClipboardEffect::from_drop_effect_dword(1),
            Some(ClipboardEffect::Copy)
        );
        assert_eq!(
            ClipboardEffect::from_drop_effect_dword(4),
            Some(ClipboardEffect::Link)
        );
        assert_eq!(ClipboardEffect::from_drop_effect_dword(0), None);
        assert_eq!(ClipboardEffect::Move.drop_effect_dword(), 2);
    }

    #[test]
    fn mac_plist_round_trip_with_escapes() {
        let src = paths(&["/Users/a/Fish & Chips.txt", "/tmp/<tag>.txt"]);
        let text = encode_mac_filenames_plist(&src);
        let parsed = decode_mac_filenames_plist(&text).unwrap();
        assert_eq!(parsed.paths, src);
        assert_eq!(parsed.format, ClipboardFormat::MacFilenamesPlist);
        assert!(decode_mac_filenames_plist("not a plist").is_none());
    }

    #[test]
    fn seeded_mac_plist_strings_outside_top_array_are_not_paths() {
        // Only `<string>` entries inside the top array are
        // filenames. Strings elsewhere in the document (a dict
        // before the array, trailing markup after `</array>`, or
        // any string when the array is empty/self-closing) are
        // not entries and must not be harvested as paths.
        let text = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                    <plist version=\"1.0\">\n\
                    <dict><key>note</key><string>/before.txt</string></dict>\n\
                    <array>\n<string>/real.txt</string>\n</array>\n\
                    <string>/after.txt</string>\n</plist>\n";
        let parsed = decode_mac_filenames_plist(text).unwrap();
        assert_eq!(parsed.paths, paths(&["/real.txt"]));
        let empty = "<plist version=\"1.0\"><array/> \
                     <string>/evil.txt</string></plist>";
        let parsed = decode_mac_filenames_plist(empty).unwrap();
        assert!(parsed.paths.is_empty(), "got {:?}", parsed.paths);
    }

    #[test]
    fn caps_and_dedupe() {
        let mut text = String::from("copy\n");
        for i in 0..(MAX_CLIPBOARD_PATHS + 5) {
            text.push_str(&format!("file:///tmp/f{i}.txt\n"));
        }
        let parsed = parse_clipboard_text(&text).unwrap();
        assert_eq!(parsed.paths.len(), MAX_CLIPBOARD_PATHS);
        assert!(parsed.truncated);
        let parsed = parse_clipboard_text("/tmp/a.txt\n/tmp/a.txt\n").unwrap();
        assert_eq!(parsed.paths.len(), 1);
    }

    #[test]
    fn multi_target_offer_serves_every_platform() {
        let src = paths(&[
            "/tmp/a b.txt",
            "/tmp/c.txt",
            "/tmp/a b.txt",
            "relative.txt",
            "",
        ]);
        let offer = FileClipboardOffer::new(&src, ClipboardEffect::Move);
        assert_eq!(offer.paths, paths(&["/tmp/a b.txt", "/tmp/c.txt"]));
        assert_eq!(offer.skipped, 2);
        // Every platform vocabulary is non-empty and filtered.
        let x11 = offer.target_names(ClipboardPlatform::X11Wayland);
        assert!(x11.contains(&"x-special/gnome-copied-files"));
        assert!(x11.contains(&"text/uri-list"));
        assert!(!x11.contains(&"CF_HDROP"));
        let win = offer.target_names(ClipboardPlatform::Windows);
        assert!(win.contains(&"CF_HDROP") && win.contains(&"Preferred DropEffect"));
        assert!(!win.contains(&"text/uri-list"));
        let mac = offer.target_names(ClipboardPlatform::MacOs);
        assert!(mac.contains(&"NSFilenamesPboardType"));
        // Plain text pastes as paths, never as marker prose.
        assert_eq!(
            offer.serve("UTF8_STRING"),
            Some("/tmp/a b.txt\n/tmp/c.txt".as_bytes())
        );
        assert_eq!(
            offer.serve("text/plain; charset=utf-8"),
            offer.serve("text/plain")
        );
        assert!(offer.serve("image/png").is_none());
        assert!(offer
            .describe(ClipboardPlatform::X11Wayland)
            .contains("cut 2"));
        // Round-trip each payload target; cut survives where the
        // format carries it, and via the hint where it does not.
        for (target, hint) in [
            ("x-special/gnome-copied-files", None),
            (CRABBY_CLIP_TARGET, None),
            ("text/uri-list", Some(ClipboardEffect::Move)),
            ("CF_HDROP", Some(ClipboardEffect::Move)),
            ("NSFilenamesPboardType", Some(ClipboardEffect::Move)),
        ] {
            let parsed =
                parse_clipboard_target(target, offer.serve(target).unwrap(), hint).unwrap();
            assert_eq!(parsed.paths, offer.paths, "{target}");
            assert_eq!(parsed.effect, ClipboardEffect::Move, "{target}");
        }
        // Preferred DropEffect bytes decode to the cut dword.
        let dword = u32::from_le_bytes(
            offer
                .serve("Preferred DropEffect")
                .unwrap()
                .try_into()
                .unwrap(),
        );
        assert_eq!(
            ClipboardEffect::from_drop_effect_dword(dword),
            Some(ClipboardEffect::Move)
        );
        assert!(parse_clipboard_target("Preferred DropEffect", &[2, 0, 0, 0], None).is_none());
    }

    #[test]
    fn offer_newline_paths_omit_line_targets_and_best_target_order() {
        let offer = FileClipboardOffer::new(&paths(&["/tmp/a\nb.txt"]), ClipboardEffect::Copy);
        // URI/GNOME encode the newline; plain/marker would split it.
        assert!(offer.serve("text/uri-list").is_some());
        assert!(offer.serve("UTF8_STRING").is_none());
        assert!(offer.serve(CRABBY_CLIP_TARGET).is_none());
        let parsed =
            parse_clipboard_target("text/uri-list", offer.serve("text/uri-list").unwrap(), None)
                .unwrap();
        assert_eq!(parsed.paths, paths(&["/tmp/a\nb.txt"]));
        // Single file also offers FileNameW.
        assert!(offer.serve("FileNameW").is_some());
        assert_eq!(
            best_file_clipboard_target(&[
                "text/plain",
                "text/uri-list",
                "x-special/gnome-copied-files"
            ]),
            Some("x-special/gnome-copied-files")
        );
        assert_eq!(
            best_file_clipboard_target(&["STRING", "CF_HDROP"]),
            Some("CF_HDROP")
        );
        assert_eq!(best_file_clipboard_target(&["image/png"]), None);
        let empty = FileClipboardOffer::new(&[], ClipboardEffect::Copy);
        assert!(empty.is_empty() && empty.targets.is_empty());
    }
}
