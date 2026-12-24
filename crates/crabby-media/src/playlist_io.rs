//! Playlist interchange: M3U / M3U8, PLS and XSPF import + export.
//!
//! Playlists created in other players (VLC, foobar2000, Winamp,
//! MusicBee, ...) arrive as `.m3u`/`.m3u8`/`.pls` text files;
//! playlists made here should leave the same way. This module is
//! the whole surface: parse (bounded, hostile-input safe),
//! resolve entries against a scanned [`Library`], and serialize
//! a [`Playlist`] back out, absolute or relative to a base
//! directory so a playlist folder stays portable.
//!
//! Honest scope:
//! - Local paths and `file://` URLs resolve to library tracks.
//!   Remote entries (`http://`, `https://`, other schemes) are
//!   preserved in the parsed model and named in the resolution
//!   report, never fetched (no network in the player) and never
//!   silently dropped.
//! - `#EXTINF` duration/title and PLS `TitleN`/`LengthN` are
//!   carried as metadata hints; they never override real tags
//!   from the file itself.
//! - Export writes real paths from the library; dangling track
//!   ids are skipped and counted, not written as fake entries.

use std::path::{Component, Path, PathBuf};

use crate::library::Library;
use crate::playlist::Playlist;

/// Hard caps: a playlist is a text list, not a database dump.
pub const MAX_PLAYLIST_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_PLAYLIST_ENTRIES: usize = 50_000;
pub const MAX_ENTRY_CHARS: usize = 4_096;
/// Title hints are display text, capped like PLS titles.
pub const MAX_TITLE_CHARS: usize = 512;

/// First `MAX_PLAYLIST_BYTES` of `text`, backed off to a char
/// boundary (slicing at the raw cap panics when a multibyte
/// char straddles it). Returns (slice, was_truncated).
fn capped_text(text: &str) -> (&str, bool) {
    if text.len() <= MAX_PLAYLIST_BYTES {
        return (text, false);
    }
    let mut end = MAX_PLAYLIST_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], true)
}

/// A path export cannot represent faithfully: control
/// characters re-import drops/refuses, and leading/trailing
/// whitespace import trims (M3U/PLS lines and values, XSPF
/// locations after percent-decoding). Writing it anyway
/// counts a different (or vanished) path as written.
fn unrepresentable_export_path(raw: &str) -> bool {
    raw.chars().any(|c| matches!(c, '\n' | '\r' | '\0')) || raw.trim() != raw
}

fn cap_title(title: &str) -> String {
    title.chars().take(MAX_TITLE_CHARS).collect()
}

/// `(capped, was_cut)`: import caps must signal truncation
/// on the parsed model instead of presenting a shortened
/// title/name as the whole text.
fn cap_title_capped(title: &str) -> (String, bool) {
    let mut chars = title.chars();
    let capped: String = chars.by_ref().take(MAX_TITLE_CHARS).collect();
    (capped, chars.next().is_some())
}

/// Duration hints past a week are forged metadata, not a
/// track length; drop them instead of displaying them.
pub const MAX_DURATION_HINT_SECS: f64 = 7.0 * 24.0 * 3600.0;

fn plausible_duration(secs: f64) -> Option<f64> {
    (secs.is_finite() && (0.0..=MAX_DURATION_HINT_SECS).contains(&secs)).then_some(secs)
}

/// Integer duration spelling (PLS `LengthN` seconds, XSPF
/// `<duration>` milliseconds): digits only. Exponent,
/// fractional, and signed spellings are not repaired into
/// a duration (`-1` unknown is handled by callers).
fn parse_duration_int(value: &str) -> Option<f64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<f64>().ok()
}

/// Plain decimal duration spelling (M3U `#EXTINF` seconds,
/// fractional allowed): optional `-`, digits, optional
/// fraction. No exponent/`+`/`inf` repair.
fn parse_duration_decimal(value: &str) -> Option<f64> {
    let digits = value.strip_prefix('-').unwrap_or(value);
    let (int, frac) = match digits.split_once('.') {
        Some((int, frac)) => (int, Some(frac)),
        None => (digits, None),
    };
    if int.is_empty()
        || !int.bytes().all(|b| b.is_ascii_digit())
        || frac.is_some_and(|f| f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    value.parse::<f64>().ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlaylistFormat {
    M3u,
    Pls,
    Xspf,
}

impl PlaylistFormat {
    /// Sniff by extension, then by content (`[playlist]` header
    /// or `#EXTM3U`). `None` = not a playlist we claim.
    pub fn detect(path: &Path, text: &str) -> Option<PlaylistFormat> {
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            match ext.to_ascii_lowercase().as_str() {
                "m3u" | "m3u8" => return Some(PlaylistFormat::M3u),
                "pls" => return Some(PlaylistFormat::Pls),
                "xspf" => return Some(PlaylistFormat::Xspf),
                _ => {}
            }
        }
        // Sniff only a bounded head: lowercasing/scanning a
        // whole hostile text here is unbounded work.
        let trimmed = text.trim_start_matches('\u{feff}').trim_start();
        let mut head_end = trimmed.len().min(4096);
        while !trimmed.is_char_boundary(head_end) {
            head_end -= 1;
        }
        let head = &trimmed[..head_end];
        let lower = head.to_ascii_lowercase();
        // Sniffed headers are judged whole: `#EXTM3UXYZ`
        // and `[playlist]junk` claim nothing, and XSPF
        // needs a real `<playlist>` tag (not `<playlistx>`,
        // not a comment quoting the namespace) carrying
        // the XSPF xmlns.
        let first_line = head.lines().next().unwrap_or("").trim_end();
        if first_line == "#EXTM3U"
            || first_line.starts_with("#EXTM3U ")
            || first_line.starts_with("#EXTM3U\t")
        {
            Some(PlaylistFormat::M3u)
        } else if first_line.eq_ignore_ascii_case("[playlist]") {
            Some(PlaylistFormat::Pls)
        } else if xspf_head(&lower) {
            Some(PlaylistFormat::Xspf)
        } else {
            None
        }
    }
    pub fn extension(self) -> &'static str {
        match self {
            PlaylistFormat::M3u => "m3u8",
            PlaylistFormat::Pls => "pls",
            PlaylistFormat::Xspf => "xspf",
        }
    }
}

/// A `<playlist>` tag in the sniffed head carrying the
/// XSPF namespace declaration. Tag scanning skips
/// comments/CDATA/PIs, so quoted markup claims nothing.
fn xspf_head(lower: &str) -> bool {
    let mut scan = 0usize;
    while let Some((tag, name)) = xml_next_tag(lower, scan) {
        scan = tag.close + 1;
        if !tag.closing && name == "playlist" {
            let text = &lower[tag.open..=tag.close];
            return text.contains("xmlns") && text.contains("xspf.org/ns/0/");
        }
    }
    false
}

/// One parsed entry, before library resolution.
#[derive(Clone, Debug, PartialEq)]
pub struct PlaylistEntry {
    /// Raw location text as written (path or URL).
    pub location: String,
    /// `#EXTINF` / PLS title hint, if present.
    pub title: Option<String>,
    /// Duration hint in seconds (`-1`/absent = unknown).
    pub duration_secs: Option<f64>,
}

impl PlaylistEntry {
    pub fn is_remote(&self) -> bool {
        remote_scheme(&self.location).is_some()
    }
    /// Local filesystem path this entry names, resolved against
    /// `base_dir` (the playlist file's folder) when relative.
    /// `None` for remote entries. `file://` URLs are decoded
    /// (percent-escapes, `localhost`, Windows drive form).
    pub fn local_path(&self, base_dir: &Path) -> Option<PathBuf> {
        let loc = self.location.trim();
        if let Some(scheme) = scheme_of(loc) {
            if scheme.eq_ignore_ascii_case("file") {
                let path = file_url_to_path(&loc[scheme.len() + 1..])?;
                return if path.is_absolute() || has_windows_drive(&path.to_string_lossy()) {
                    Some(path)
                } else {
                    Some(normalize_path(&base_dir.join(path)))
                };
            }
            return None;
        }
        if loc.chars().any(|c| matches!(c, '\0' | '\n' | '\r')) {
            return None;
        }
        let p = PathBuf::from(loc.replace('\\', "/"));
        if p.is_absolute() || has_windows_drive(loc) {
            Some(p)
        } else {
            Some(normalize_path(&base_dir.join(p)))
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ParsedPlaylist {
    pub format: Option<PlaylistFormat>,
    /// `#PLAYLIST:` name (M3U) when present.
    pub name: Option<String>,
    pub entries: Vec<PlaylistEntry>,
    /// Lines skipped as malformed/overlong, named by count only.
    pub skipped_lines: usize,
    /// True when a cap stopped parsing (entries may be partial).
    pub truncated: bool,
}

/// URI scheme of `loc` (`http`, `file`, ...), with or
/// without the `//` authority marker: `http:example/x` is
/// still a remote URL, never a local file whose name starts
/// `http:`. A scheme starts with a letter (`123://x` is a
/// path), and a single letter is a Windows drive (`C:/x`).
fn scheme_of(loc: &str) -> Option<&str> {
    let (scheme, _) = loc.split_once(':')?;
    if scheme.len() > 1
        && scheme.len() <= 32
        && scheme
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        Some(scheme)
    } else {
        None
    }
}

fn remote_scheme(loc: &str) -> Option<&str> {
    scheme_of(loc.trim()).filter(|s| !s.eq_ignore_ascii_case("file"))
}

fn has_windows_drive(loc: &str) -> bool {
    let b = loc.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\')
}

/// Strict percent-decoding: an invalid escape or a
/// non-UTF-8 result is refused, never lossy-repaired
/// into a different path.
fn percent_decode_strict(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn file_url_to_path(rest: &str) -> Option<PathBuf> {
    // file:///abs/path, file://localhost/abs, file:///C:/path,
    // file://host/share (UNC-ish: kept as //host/share),
    // file:/abs, file:relative. `localhost` only counts as
    // the whole authority: file://localhost.evil/share is a
    // remote host, and stripping the prefix would leave a
    // relative ".evil/..." path resolved against the
    // playlist folder.
    let path = if let Some(authority) = rest.strip_prefix("//") {
        let (auth, path) = match authority.find('/') {
            Some(at) => (&authority[..at], &authority[at..]),
            None => (authority, ""),
        };
        if auth.is_empty() {
            // file:///abs/path
            path.to_string()
        } else if auth.eq_ignore_ascii_case("localhost") || auth == "127.0.0.1" || auth == "[::1]" {
            if path.is_empty() {
                return None;
            }
            path.to_string()
        } else if auth.contains('@') || (auth.contains(':') && !auth.starts_with('[')) {
            // Userinfo/port authorities name no local host.
            return None;
        } else {
            // file://host/share (UNC-ish: kept as //host/share)
            format!("//{authority}")
        }
    } else {
        rest.to_string()
    };
    let decoded = percent_decode_strict(&path)?;
    if decoded.is_empty() || decoded.chars().any(|c| matches!(c, '\0' | '\n' | '\r')) {
        return None;
    }
    if has_windows_drive(decoded.trim_start_matches('/')) {
        return Some(PathBuf::from(decoded.trim_start_matches('/')));
    }
    Some(PathBuf::from(decoded))
}

/// Lexical `.`/`..` normalization (no filesystem access, no
/// symlink resolution): `a/b/../c` -> `a/c`. Leading `..` on a
/// relative path is preserved.
pub fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if out.file_name().is_some() {
                    out.pop();
                } else if !out.has_root() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

/// Parse M3U/M3U8 text. Accepts plain path lists (no `#EXTM3U`),
/// `#EXTINF:<secs>,<title>`, `#PLAYLIST:<name>`, CRLF, BOM.
pub fn parse_m3u(text: &str) -> ParsedPlaylist {
    let mut out = ParsedPlaylist {
        format: Some(PlaylistFormat::M3u),
        ..Default::default()
    };
    let (text, truncated) = capped_text(text);
    out.truncated = truncated;
    let mut pending: Option<(Option<f64>, Option<String>)> = None;
    for (line_no, raw) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        if line_no >= MAX_PLAYLIST_ENTRIES * 4 {
            out.truncated = true;
            break;
        }
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix('#') {
            if let Some(ext) = rest.strip_prefix("EXTINF:") {
                let (dur, title) = match ext.split_once(',') {
                    Some((d, t)) => {
                        let (title, cut) = cap_title_capped(t.trim());
                        out.truncated |= cut;
                        (d.trim(), Some(title))
                    }
                    None => (ext.trim(), None),
                };
                // EXTINF may carry attributes: `123 tvg-id="x",Title`.
                let secs = dur
                    .split_whitespace()
                    .next()
                    .and_then(parse_duration_decimal)
                    .and_then(plausible_duration);
                if pending.is_some() {
                    // Previous EXTINF never got its entry.
                    out.skipped_lines += 1;
                }
                pending = Some((secs, title.filter(|t| !t.is_empty())));
            } else if let Some(name) = rest.strip_prefix("PLAYLIST:") {
                let name = name.trim();
                if !name.is_empty() {
                    // Keep the capped name but signal the cut;
                    // dropping an overlong name silently (or
                    // keeping it whole past the export cap)
                    // both misstate the playlist.
                    if out.name.is_some() {
                        // Duplicate #PLAYLIST: first wins,
                        // counted, never silently replaced.
                        out.skipped_lines += 1;
                        continue;
                    }
                    let mut chars = name.chars();
                    let capped: String = chars.by_ref().take(256).collect();
                    out.truncated |= chars.next().is_some();
                    out.name = Some(capped);
                }
            }
            continue;
        }
        if line.chars().count() > MAX_ENTRY_CHARS
            || line.chars().any(|c| matches!(c, '\0' | '\n' | '\r'))
        {
            out.skipped_lines += 1 + usize::from(pending.is_some());
            pending = None;
            continue;
        }
        if out.entries.len() >= MAX_PLAYLIST_ENTRIES {
            out.truncated = true;
            break;
        }
        let (duration_secs, title) = pending.take().unwrap_or((None, None));
        out.entries.push(PlaylistEntry {
            location: line.to_string(),
            title,
            duration_secs,
        });
    }
    if pending.is_some() {
        // Trailing EXTINF with no entry after it.
        out.skipped_lines += 1;
    }
    out
}

/// Parse PLS (INI-shaped `[playlist]`, `FileN`/`TitleN`/`LengthN`,
/// `NumberOfEntries`). Entries are ordered by N, gaps tolerated.
pub fn parse_pls(text: &str) -> ParsedPlaylist {
    let mut out = ParsedPlaylist {
        format: Some(PlaylistFormat::Pls),
        ..Default::default()
    };
    let (text, truncated) = capped_text(text);
    out.truncated = truncated;
    let mut files: std::collections::BTreeMap<u32, PlaylistEntry> = Default::default();
    // Headerless key lists stay tolerated, but once a section
    // header appears only [playlist] keys are playlist keys:
    // FileN under a foreign INI section belongs to that
    // section, not to this playlist.
    let mut in_playlist = true;
    let mut declared_entries: Option<usize> = None;
    let mut seen_keys: std::collections::HashSet<(&'static str, u32)> = Default::default();
    for (line_no, raw) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        if line_no >= MAX_PLAYLIST_ENTRIES * 4 {
            out.truncated = true;
            break;
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            // The header is judged whole: `[playlist]junk`
            // opens a foreign section, not this playlist.
            in_playlist = line.eq_ignore_ascii_case("[playlist]");
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            out.skipped_lines += 1;
            continue;
        };
        if !in_playlist {
            out.skipped_lines += 1;
            continue;
        }
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        if key == "numberofentries" {
            if declared_entries.is_some() {
                out.skipped_lines += 1;
                continue;
            }
            match (!value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
                .then(|| value.parse::<usize>().ok())
                .flatten()
            {
                Some(n) => declared_entries = Some(n),
                None => out.skipped_lines += 1,
            }
            continue;
        }
        let split = key.find(|c: char| c.is_ascii_digit());
        let Some(at) = split else { continue };
        let (kind, num) = key.split_at(at);
        let Ok(n) = num.parse::<u32>() else { continue };
        if n == 0 || n as usize > MAX_PLAYLIST_ENTRIES {
            out.skipped_lines += 1;
            continue;
        }
        let kind_static: &'static str = match kind {
            "file" => "file",
            "title" => "title",
            "length" => "length",
            _ => {
                out.skipped_lines += 1;
                continue;
            }
        };
        if !seen_keys.insert((kind_static, n)) {
            // Duplicate FileN/TitleN/LengthN: first wins,
            // counted, never silently overwritten.
            out.skipped_lines += 1;
            continue;
        }
        let entry = files.entry(n).or_insert_with(|| PlaylistEntry {
            location: String::new(),
            title: None,
            duration_secs: None,
        });
        match kind {
            "file" => {
                if value.chars().count() <= MAX_ENTRY_CHARS
                    && !value.chars().any(|c| matches!(c, '\0' | '\n' | '\r'))
                {
                    entry.location = value.to_string();
                } else {
                    out.skipped_lines += 1;
                }
            }
            "title" => {
                if !value.is_empty() {
                    let (title, cut) = cap_title_capped(value);
                    out.truncated |= cut;
                    entry.title = Some(title);
                }
            }
            "length" => {
                entry.duration_secs = if value == "-1" {
                    None
                } else {
                    parse_duration_int(value).and_then(plausible_duration)
                };
            }
            _ => {}
        }
    }
    // NumberOfEntries bounds the declared playlist (entries
    // are numbered 1..=N): FileN past it is not part of the
    // playlist the file declares, however it is ordered.
    out.entries = files
        .into_iter()
        .filter(|(n, e)| {
            if e.location.is_empty() {
                // Orphan TitleN/LengthN (or a refused FileN):
                // dropped, but counted.
                out.skipped_lines += 1;
                return false;
            }
            if declared_entries.is_some_and(|declared| *n as usize > declared) {
                out.skipped_lines += 1;
                return false;
            }
            true
        })
        .map(|(_, e)| e)
        .collect();
    if declared_entries.is_some_and(|declared| declared > out.entries.len()) {
        // The file declares more entries than it carries:
        // a partial playlist, not a complete one.
        out.truncated = true;
    }
    out
}

pub fn parse_playlist(text: &str, format: PlaylistFormat) -> ParsedPlaylist {
    match format {
        PlaylistFormat::M3u => parse_m3u(text),
        PlaylistFormat::Pls => parse_pls(text),
        PlaylistFormat::Xspf => parse_xspf(text),
    }
}

/// Outcome of resolving parsed entries against the library.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ImportReport {
    /// Library track ids in playlist order (dupes kept: a
    /// playlist may legitimately repeat a track).
    pub track_ids: Vec<u64>,
    /// Local paths with no matching library track (not scanned,
    /// moved, or deleted) — named so the UI can offer a rescan.
    pub missing_paths: Vec<PathBuf>,
    /// Remote locations, preserved by name, never fetched.
    pub remote_locations: Vec<String>,
    /// The parse hit a cap: entries are a prefix, not the
    /// complete playlist (carried from the parsed model so
    /// summaries cannot present a partial import as whole).
    pub truncated: bool,
    /// Malformed/overlong lines skipped while parsing.
    pub skipped_lines: usize,
}

impl ImportReport {
    pub fn summary(&self) -> String {
        let mut out = format!(
            "{} tracks matched, {} missing, {} remote (not fetched)",
            self.track_ids.len(),
            self.missing_paths.len(),
            self.remote_locations.len()
        );
        if self.skipped_lines > 0 {
            out.push_str(&format!(
                "; {} malformed/overlong line(s) skipped",
                self.skipped_lines
            ));
        }
        if self.truncated {
            out.push_str("; playlist truncated at cap (incomplete)");
        }
        out
    }
}

/// Resolve entries to library tracks by normalized path.
/// Matching is exact-path after lexical normalization; on
/// case-insensitive filesystems the caller scans the same
/// paths, so no fuzzy title matching is faked here.
pub fn resolve_import(parsed: &ParsedPlaylist, base_dir: &Path, library: &Library) -> ImportReport {
    let mut by_path: std::collections::HashMap<PathBuf, u64> = Default::default();
    for track in library.tracks() {
        // First track wins, matching Library::get and the
        // export index; last-wins resolved a duplicate path
        // to a different track than every other lookup.
        by_path
            .entry(normalize_path(&track.path))
            .or_insert(track.id);
    }
    let mut report = ImportReport {
        truncated: parsed.truncated,
        skipped_lines: parsed.skipped_lines,
        ..Default::default()
    };
    for entry in &parsed.entries {
        match entry.local_path(base_dir) {
            None => report.remote_locations.push(entry.location.clone()),
            Some(path) => match by_path.get(&normalize_path(&path)) {
                Some(id) => report.track_ids.push(*id),
                None => report.missing_paths.push(path),
            },
        }
    }
    report
}

/// Build a named [`Playlist`] from a resolution report.
pub fn playlist_from_import(
    name: &str,
    parsed: &ParsedPlaylist,
    report: &ImportReport,
) -> Playlist {
    let mut playlist = Playlist::new(
        parsed
            .name
            .clone()
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| name.to_string()),
    );
    playlist.track_ids = report.track_ids.clone();
    playlist
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ExportReport {
    pub text: String,
    pub written: usize,
    /// Dangling ids skipped (track removed from library).
    pub skipped_dangling: usize,
    /// Entries skipped because their exported location is
    /// empty or past the import location cap (percent-
    /// encoding can expand a path past it): writing them
    /// would count tracks re-import silently drops.
    pub skipped_overlong: usize,
    /// Entries not written because the export hit the
    /// import entry/byte caps. The exported text is always
    /// re-importable whole; losses are counted, not hidden.
    pub truncated_entries: usize,
    /// Title/name hints shortened (or that re-import would
    /// shorten) to the import title caps.
    pub altered_titles: usize,
}

impl ExportReport {
    /// Loss suffix for status lines: empty when the export
    /// is complete, else ` (N dangling skipped, ...)`.
    pub fn loss_summary(&self) -> String {
        let mut parts = Vec::new();
        if self.skipped_dangling > 0 {
            parts.push(format!("{} dangling skipped", self.skipped_dangling));
        }
        if self.skipped_overlong > 0 {
            parts.push(format!("{} overlong skipped", self.skipped_overlong));
        }
        if self.truncated_entries > 0 {
            parts.push(format!(
                "{} truncated at export cap (incomplete)",
                self.truncated_entries
            ));
        }
        if self.altered_titles > 0 {
            parts.push(format!("{} title(s) shortened", self.altered_titles));
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!(" ({})", parts.join(", "))
        }
    }

    /// Whether `chunk` fits the entry/byte caps (reserving
    /// `reserve` bytes for a footer). Counts the entry as
    /// truncated when it does not.
    fn fits(&mut self, text_len: usize, chunk_len: usize, reserve: usize) -> bool {
        if self.written >= MAX_PLAYLIST_ENTRIES
            || text_len + chunk_len + reserve > MAX_PLAYLIST_BYTES
        {
            self.truncated_entries += 1;
            false
        } else {
            true
        }
    }
}

/// Track lookup for export: `Library::get` is a linear
/// scan, so a long playlist over a large library was
/// quadratic. Index once past a small-playlist threshold
/// (first track wins, matching `get`).
fn export_index<'a>(
    playlist: &Playlist,
    library: &'a Library,
) -> Option<std::collections::HashMap<u64, &'a crate::track::Track>> {
    (playlist.track_ids.len() > 32).then(|| {
        let mut map = std::collections::HashMap::new();
        for track in library.tracks() {
            map.entry(track.id).or_insert(track);
        }
        map
    })
}

fn export_track<'a>(
    index: &Option<std::collections::HashMap<u64, &'a crate::track::Track>>,
    library: &'a Library,
    id: u64,
) -> Option<&'a crate::track::Track> {
    match index {
        Some(map) => map.get(&id).copied(),
        None => library.get(id),
    }
}

/// Title hint capped to the import cap, counting the
/// shortening so it is never silent.
fn capped_title_hint(title: &str, report: &mut ExportReport) -> String {
    let capped = cap_title(title);
    if capped.chars().count() != title.chars().count() {
        report.altered_titles += 1;
    }
    capped
}

/// Path of `target` relative to `base_dir` when both are
/// absolute and share a prefix walk; otherwise the target as-is.
pub fn relative_path(target: &Path, base_dir: &Path) -> PathBuf {
    let target = normalize_path(target);
    let base = normalize_path(base_dir);
    if !target.is_absolute() || !base.is_absolute() {
        return target;
    }
    let t: Vec<_> = target.components().collect();
    let b: Vec<_> = base.components().collect();
    let mut common = 0;
    while common < t.len() && common < b.len() && t[common] == b[common] {
        common += 1;
    }
    if common == 0 {
        return target;
    }
    let mut out = PathBuf::new();
    for _ in common..b.len() {
        out.push("..");
    }
    for comp in &t[common..] {
        out.push(comp.as_os_str());
    }
    if out.as_os_str().is_empty() {
        target
    } else {
        out
    }
}

/// Exported duration in whole seconds, under the same
/// plausibility bound import applies: a forged astronomical
/// duration exports as unknown, never as a saturated
/// i64::MAX claim re-import would drop.
fn export_duration_secs(duration: Option<f64>) -> Option<i64> {
    duration
        .and_then(plausible_duration)
        .map(|d| d.round() as i64)
}

fn display_title(artist: &str, title: &str) -> String {
    match (artist.trim(), title.trim()) {
        ("", t) => t.to_string(),
        (a, "") => a.to_string(),
        (a, t) => format!("{a} - {t}"),
    }
}

/// Serialize as extended M3U8 (UTF-8). `relative_to` makes paths
/// portable with the playlist folder; `None` writes absolutes.
/// The text stays within the import caps (entries, bytes,
/// location/title/name lengths) so it re-imports whole;
/// anything that cannot is counted in the report.
pub fn export_m3u(
    playlist: &Playlist,
    library: &Library,
    relative_to: Option<&Path>,
) -> ExportReport {
    let mut report = ExportReport::default();
    let mut text = String::from("#EXTM3U\n");
    if !playlist.name.trim().is_empty() {
        // Import only keeps names up to 256 chars.
        let name = sanitize_line(&playlist.name);
        let capped: String = name.chars().take(256).collect();
        if capped != playlist.name {
            report.altered_titles += 1;
        }
        text.push_str(&format!("#PLAYLIST:{capped}\n"));
    }
    let index = export_index(playlist, library);
    for id in &playlist.track_ids {
        let Some(track) = export_track(&index, library, *id) else {
            report.skipped_dangling += 1;
            continue;
        };
        let path = match relative_to {
            Some(base) => relative_path(&track.path, base),
            None => track.path.clone(),
        };
        // A path is one playlist line: a newline in a hostile
        // filename must not forge extra entries on re-import,
        // and a leading '#' would re-import as a comment.
        // Rewriting the newline to a space would export a
        // different path while counting it written, so an
        // unrepresentable path is skipped and counted.
        let raw_path = path.display().to_string();
        if unrepresentable_export_path(&raw_path) {
            report.skipped_overlong += 1;
            continue;
        }
        let mut line = sanitize_line(&raw_path);
        if relative_to.is_some() && !path.is_absolute() {
            // Portable relative entries use forward slashes on
            // every OS (Windows players accept them; Unix ones
            // cannot read "..\\rock\\a.mp3" as a path at all).
            line = line.replace('\\', "/");
        }
        if line.starts_with('#') {
            line = format!("./{line}");
        }
        if line.is_empty() || line.chars().count() > MAX_ENTRY_CHARS {
            report.skipped_overlong += 1;
            continue;
        }
        let secs = export_duration_secs(track.duration_secs).unwrap_or(-1);
        let display = display_title(&track.artist, &track.title);
        let raw_title = sanitize_line(&display);
        let title = cap_title(&raw_title);
        // Sanitizing control chars alters the title too,
        // not only shortening it past the cap.
        let title_altered = title != display;
        let chunk = format!("#EXTINF:{secs},{title}\n{line}\n");
        if report.fits(text.len(), chunk.len(), 0) {
            if title_altered {
                report.altered_titles += 1;
            }
            text.push_str(&chunk);
            report.written += 1;
        }
    }
    report.text = text;
    report
}

/// Serialize as PLS v2, under the same re-importable caps
/// as [`export_m3u`].
pub fn export_pls(
    playlist: &Playlist,
    library: &Library,
    relative_to: Option<&Path>,
) -> ExportReport {
    let mut report = ExportReport::default();
    let mut body = String::new();
    let index = export_index(playlist, library);
    for id in &playlist.track_ids {
        let Some(track) = export_track(&index, library, *id) else {
            report.skipped_dangling += 1;
            continue;
        };
        let path = match relative_to {
            Some(base) => relative_path(&track.path, base),
            None => track.path.clone(),
        };
        let raw_path = path.display().to_string();
        if unrepresentable_export_path(&raw_path) {
            report.skipped_overlong += 1;
            continue;
        }
        let mut line = sanitize_line(&raw_path);
        if relative_to.is_some() && !path.is_absolute() {
            line = line.replace('\\', "/");
        }
        if line.is_empty() || line.chars().count() > MAX_ENTRY_CHARS {
            report.skipped_overlong += 1;
            continue;
        }
        let secs = export_duration_secs(track.duration_secs).unwrap_or(-1);
        let display = display_title(&track.artist, &track.title);
        let raw_title = sanitize_line(&display);
        let title = cap_title(&raw_title);
        let title_altered = title != display;
        let n = report.written + 1;
        let chunk = format!("File{n}={line}\nTitle{n}={title}\nLength{n}={secs}\n");
        // Reserve room for the [playlist] header + footer.
        if report.fits(body.len(), chunk.len(), 128) {
            if title_altered {
                report.altered_titles += 1;
            }
            body.push_str(&chunk);
            report.written += 1;
        }
    }
    report.text = format!(
        "[playlist]\n{body}NumberOfEntries={}\nVersion=2\n",
        report.written
    );
    report
}

/// XML entity decoding for XSPF text nodes (named + numeric).
fn xml_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(idx) = rest.find('&') {
        out.push_str(&rest[..idx]);
        let tail = &rest[idx..];
        // Search only the entity window: scanning for ';'
        // to end-of-string per '&' made a bare-ampersand
        // flood quadratic in the playlist byte cap.
        let window = &tail[..tail.len().min(13)];
        let Some(end) = window.find(';') else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let ent = &tail[1..end];
        let decoded = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => ent
                .strip_prefix("#x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| ent.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => out.push(c),
            None => out.push_str(&tail[..=end]),
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    out
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => out.push(c),
        }
    }
    out
}

/// One XML tag found by [`xml_next_tag`]: byte span of the
/// whole `<...>` in the (lowercased) scan text.
struct XmlTag {
    open: usize,
    close: usize,
    closing: bool,
    self_closing: bool,
}

/// Next real tag at/after `from` in lowercased XML, as
/// (tag, local name): namespace prefixes are stripped
/// (`<x:track>` is a track, `<trackName>` is not), a `>`
/// inside a quoted attribute does not end the tag, and
/// comments / CDATA sections / processing instructions are
/// skipped as units so markup quoted inside them is not
/// mistaken for elements.
fn xml_next_tag(lower: &str, from: usize) -> Option<(XmlTag, &str)> {
    let mut search = from;
    loop {
        let open = lower[search..].find('<')? + search;
        let rest = &lower[open..];
        let skip_to = if rest.starts_with("<!--") {
            rest.find("-->").map(|e| open + e + 3)
        } else if rest.starts_with("<![cdata[") {
            rest.find("]]>").map(|e| open + e + 3)
        } else if rest.starts_with("<?") {
            rest.find("?>").map(|e| open + e + 2)
        } else if rest.starts_with("<!") {
            rest.find('>').map(|e| open + e + 1)
        } else {
            None
        };
        if let Some(next) = skip_to {
            search = next;
            continue;
        }
        if rest.starts_with("<!") || rest.starts_with("<?") {
            return None; // unterminated comment/CDATA/PI
        }
        let mut quote: Option<u8> = None;
        let mut close = None;
        for (i, &b) in lower.as_bytes()[open + 1..].iter().enumerate() {
            match quote {
                Some(q) if b == q => quote = None,
                Some(_) => {}
                None if b == b'"' || b == b'\'' => quote = Some(b),
                None if b == b'>' => {
                    close = Some(open + 1 + i);
                    break;
                }
                None => {}
            }
        }
        let close = close?;
        let raw = lower[open + 1..close].trim();
        let closing = raw.starts_with('/');
        let name_token = raw
            .trim_start_matches('/')
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        let local = name_token.rsplit(':').next().unwrap_or(name_token);
        return Some((
            XmlTag {
                open,
                close,
                closing,
                self_closing: !closing && raw.ends_with('/'),
            },
            local,
        ));
    }
}

/// Text content of an element: a CDATA section is its inner
/// text verbatim, anything else is entity-decoded.
fn xml_text_content(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix("<![CDATA[")
        .and_then(|s| s.strip_suffix("]]>"))
    {
        inner.to_string()
    } else {
        xml_unescape(trimmed)
    }
}

/// Text of the first `<tag>...</tag>` inside `block`
/// (namespace prefix on the tag tolerated), entity-decoded.
fn xml_tag_text(block: &str, tag: &str) -> Option<String> {
    let lower = block.to_ascii_lowercase();
    let mut search = 0usize;
    while let Some((open_tag, name)) = xml_next_tag(&lower, search) {
        search = open_tag.close + 1;
        if open_tag.closing || name != tag {
            continue;
        }
        if open_tag.self_closing {
            return Some(String::new());
        }
        // Matching close, counting nested same-name elements;
        // the closing tag may carry the same prefix.
        let mut depth = 1usize;
        let mut scan = open_tag.close + 1;
        while let Some((tag_at, cname)) = xml_next_tag(&lower, scan) {
            scan = tag_at.close + 1;
            if cname != tag {
                continue;
            }
            if tag_at.closing {
                depth -= 1;
                if depth == 0 {
                    return Some(xml_text_content(&block[open_tag.close + 1..tag_at.open]));
                }
            } else if !tag_at.self_closing {
                depth += 1;
            }
        }
        return None;
    }
    None
}

/// Texts of direct-child `<tag>` elements of a track
/// block. A location/title inside a nested extension
/// track (or any wrapper element) is not the outer
/// track's, and duplicates are returned whole so the
/// caller can refuse ambiguous identity instead of
/// first-wins.
fn xml_direct_tag_texts(block: &str, tag: &str) -> Vec<String> {
    let lower = block.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut scan = 0usize;
    while let Some((open_tag, name)) = xml_next_tag(&lower, scan) {
        scan = open_tag.close + 1;
        if open_tag.closing {
            depth = depth.saturating_sub(1);
            continue;
        }
        if name == tag && depth == 0 {
            if open_tag.self_closing {
                out.push(String::new());
                continue;
            }
            let mut inner_depth = 1usize;
            let mut inner = open_tag.close + 1;
            let mut found = None;
            while let Some((tag_at, cname)) = xml_next_tag(&lower, inner) {
                inner = tag_at.close + 1;
                if cname != tag {
                    continue;
                }
                if tag_at.closing {
                    inner_depth -= 1;
                    if inner_depth == 0 {
                        found = Some(xml_text_content(&block[open_tag.close + 1..tag_at.open]));
                        break;
                    }
                } else if !tag_at.self_closing {
                    inner_depth += 1;
                }
            }
            match found {
                Some(text) => {
                    out.push(text);
                    scan = inner;
                }
                None => break,
            }
        } else if !open_tag.self_closing {
            depth += 1;
        }
    }
    out
}

/// The single direct-child `<tag>` text, if exactly one.
fn xml_direct_tag_text(block: &str, tag: &str) -> Option<String> {
    let mut texts = xml_direct_tag_texts(block, tag);
    if texts.len() == 1 {
        texts.pop()
    } else {
        None
    }
}

/// Parse XSPF (XML Shareable Playlist Format): `<playlist>`
/// title plus `<trackList><track>` location/title/creator/
/// duration (milliseconds in the spec). Bounded like the
/// other parsers; a track without a location is skipped and
/// counted, remote locations are preserved, never fetched.
pub fn parse_xspf(text: &str) -> ParsedPlaylist {
    let mut parsed = ParsedPlaylist {
        format: Some(PlaylistFormat::Xspf),
        ..Default::default()
    };
    let (text, truncated) = capped_text(text);
    parsed.truncated = truncated;
    // Playlist title is the first <title> before <trackList>
    // (either may carry a namespace prefix).
    let lower = text.to_ascii_lowercase();
    let mut head_end = text.len();
    let mut scan = 0usize;
    while let Some((tag_at, name)) = xml_next_tag(&lower, scan) {
        if !tag_at.closing && name == "tracklist" {
            head_end = tag_at.open;
            break;
        }
        scan = tag_at.close + 1;
    }
    parsed.name = xml_tag_text(&text[..head_end], "title")
        .filter(|t| !t.trim().is_empty())
        .map(|t| {
            let (name, cut) = cap_title_capped(t.trim());
            parsed.truncated |= cut;
            name
        });
    let mut scan = 0usize;
    'tracks: while let Some((open_tag, name)) = xml_next_tag(&lower, scan) {
        scan = open_tag.close + 1;
        if open_tag.closing || name != "track" {
            continue;
        }
        if open_tag.self_closing {
            parsed.skipped_lines += 1;
            continue;
        }
        // Matching </track> (any prefix), counting nested
        // track elements so an extension track inside this
        // one does not end it early.
        let mut depth = 1usize;
        let mut inner = open_tag.close + 1;
        let block = loop {
            let Some((tag_at, cname)) = xml_next_tag(&lower, inner) else {
                parsed.skipped_lines += 1;
                break 'tracks;
            };
            inner = tag_at.close + 1;
            if cname != "track" {
                continue;
            }
            if tag_at.closing {
                depth -= 1;
                if depth == 0 {
                    scan = inner;
                    break &text[open_tag.close + 1..tag_at.open];
                }
            } else if !tag_at.self_closing {
                depth += 1;
            }
        };
        if parsed.entries.len() >= MAX_PLAYLIST_ENTRIES {
            parsed.truncated = true;
            break;
        }
        // Duplicate <location> is ambiguous identity:
        // skip and count the track, never first-wins.
        let locations = xml_direct_tag_texts(block, "location");
        if locations.len() != 1 {
            parsed.skipped_lines += 1;
            continue;
        }
        let Some(location) = locations
            .into_iter()
            .next()
            // file:// URIs are percent-decoded by local_path;
            // relative URIs decode here exactly once,
            // strictly; remote URIs are preserved by name.
            .and_then(|l| {
                let l = l.trim();
                if l.to_ascii_lowercase().starts_with("file://") || remote_scheme(l).is_some() {
                    Some(l.to_string())
                } else {
                    percent_decode_strict(l)
                }
            })
            .filter(|l| {
                !l.is_empty()
                    && l.chars().count() <= MAX_ENTRY_CHARS
                    && !l.chars().any(|c| matches!(c, '\0' | '\n' | '\r'))
            })
        else {
            parsed.skipped_lines += 1;
            continue;
        };
        let title = match (
            xml_direct_tag_text(block, "creator"),
            xml_direct_tag_text(block, "title"),
        ) {
            (Some(a), Some(t)) if !a.trim().is_empty() && !t.trim().is_empty() => {
                let (title, cut) = cap_title_capped(&format!("{} - {}", a.trim(), t.trim()));
                parsed.truncated |= cut;
                Some(title)
            }
            (_, Some(t)) if !t.trim().is_empty() => {
                let (title, cut) = cap_title_capped(t.trim());
                parsed.truncated |= cut;
                Some(title)
            }
            _ => None,
        };
        let duration_secs = xml_direct_tag_text(block, "duration")
            .and_then(|d| parse_duration_int(d.trim()))
            .map(|ms| ms / 1000.0)
            .and_then(plausible_duration);
        parsed.entries.push(PlaylistEntry {
            location,
            title,
            duration_secs,
        });
    }
    parsed
}

fn percent_encode_path(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        let c = b as char;
        if c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '-' | '_' | '~' | ':') {
            out.push(c);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Serialize as XSPF 1.0. Locations are URIs: absolute paths
/// become `file://` URIs, relative (portable) paths stay
/// relative, both percent-encoded; duration is milliseconds.
/// Same re-importable caps as [`export_m3u`]: a location
/// percent-encoding past the import cap is skipped and
/// counted, never written as a track re-import drops.
pub fn export_xspf(
    playlist: &Playlist,
    library: &Library,
    relative_to: Option<&Path>,
) -> ExportReport {
    let mut report = ExportReport::default();
    let title = if playlist.name.trim().is_empty() {
        String::new()
    } else {
        let capped = capped_title_hint(playlist.name.trim(), &mut report);
        format!("  <title>{}</title>\n", xml_escape(&capped))
    };
    let header = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<playlist version=\"1\" xmlns=\"http://xspf.org/ns/0/\">\n{title}  <trackList>\n"
    );
    let footer = "  </trackList>\n</playlist>\n";
    let mut body = String::new();
    let index = export_index(playlist, library);
    for id in &playlist.track_ids {
        let Some(track) = export_track(&index, library, *id) else {
            report.skipped_dangling += 1;
            continue;
        };
        let path = match relative_to {
            Some(base) => relative_path(&track.path, base),
            None => track.path.clone(),
        };
        let raw = path.display().to_string().replace('\\', "/");
        if unrepresentable_export_path(&raw) {
            report.skipped_overlong += 1;
            continue;
        }
        let location = if path.is_absolute() {
            format!("file://{}", percent_encode_path(&raw))
        } else {
            percent_encode_path(&raw)
        };
        if location.is_empty() || location.chars().count() > MAX_ENTRY_CHARS {
            report.skipped_overlong += 1;
            continue;
        }
        // Re-import combines creator + title under one cap;
        // xml_escape also drops control chars, which is an
        // alteration too, not only shortening.
        let combined = display_title(&track.artist, &track.title);
        let title_altered = combined.chars().count() > MAX_TITLE_CHARS
            || combined
                .chars()
                .any(|c| (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r'));
        let mut chunk = String::from("    <track>\n");
        chunk.push_str(&format!(
            "      <location>{}</location>\n",
            xml_escape(&location)
        ));
        if !track.title.trim().is_empty() {
            chunk.push_str(&format!(
                "      <title>{}</title>\n",
                xml_escape(&cap_title(track.title.trim()))
            ));
        }
        if !track.artist.trim().is_empty() {
            chunk.push_str(&format!(
                "      <creator>{}</creator>\n",
                xml_escape(&cap_title(track.artist.trim()))
            ));
        }
        if let Some(secs) = track.duration_secs.and_then(plausible_duration) {
            chunk.push_str(&format!(
                "      <duration>{}</duration>\n",
                (secs * 1000.0).round() as i64
            ));
        }
        chunk.push_str("    </track>\n");
        if report.fits(header.len() + body.len(), chunk.len(), footer.len()) {
            if title_altered {
                report.altered_titles += 1;
            }
            body.push_str(&chunk);
            report.written += 1;
        }
    }
    report.text = format!("{header}{body}{footer}");
    report
}

fn sanitize_line(s: &str) -> String {
    s.chars()
        .map(|c| {
            if matches!(c, '\n' | '\r' | '\0') {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::track::Track;

    fn library_with(paths: &[&str]) -> (Library, Vec<u64>) {
        let mut lib = Library::new();
        let mut ids = Vec::new();
        for p in paths {
            let mut t = Track::from_path(0, PathBuf::from(p), 1).unwrap();
            t.artist = "Artist".into();
            t.duration_secs = Some(61.4);
            ids.push(lib.insert(t));
        }
        (lib, ids)
    }

    #[test]
    fn m3u_parse_extinf_relative_remote_and_file_url() {
        let text = "\u{feff}#EXTM3U\r\n#PLAYLIST:Road Mix\r\n#EXTINF:123,Artist - Song\r\nsub/song one.mp3\r\n#EXTINF:-1,Stream\r\nhttps://example.invalid/live.mp3\r\nfile:///music/two%20words.flac\r\n../up.mp3\n";
        let parsed = parse_m3u(text);
        assert_eq!(parsed.name.as_deref(), Some("Road Mix"));
        assert_eq!(parsed.entries.len(), 4);
        assert_eq!(parsed.entries[0].duration_secs, Some(123.0));
        assert_eq!(parsed.entries[0].title.as_deref(), Some("Artist - Song"));
        assert_eq!(
            parsed.entries[0].local_path(Path::new("/music/lists")),
            Some(PathBuf::from("/music/lists/sub/song one.mp3"))
        );
        assert!(parsed.entries[1].is_remote());
        assert_eq!(
            parsed.entries[2].local_path(Path::new("/x")),
            Some(PathBuf::from("/music/two words.flac"))
        );
        assert_eq!(
            parsed.entries[3].local_path(Path::new("/music/lists")),
            Some(PathBuf::from("/music/up.mp3"))
        );
    }

    #[test]
    fn pls_parse_orders_by_index_and_tolerates_gaps() {
        let text = "[playlist]\nFile2=b.mp3\nTitle2=Bee\nLength2=42\nFile1=a.mp3\nNumberOfEntries=2\nVersion=2\n";
        let parsed = parse_pls(text);
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].location, "a.mp3");
        assert_eq!(parsed.entries[1].title.as_deref(), Some("Bee"));
        assert_eq!(parsed.entries[1].duration_secs, Some(42.0));
    }

    #[test]
    fn import_resolves_matches_missing_and_remote() {
        let (lib, ids) = library_with(&["/music/a.mp3", "/music/b.flac"]);
        let parsed =
            parse_m3u("#EXTM3U\na.mp3\nmissing.mp3\nhttps://x.invalid/s.mp3\nb.flac\na.mp3\n");
        let report = resolve_import(&parsed, Path::new("/music"), &lib);
        assert_eq!(report.track_ids, vec![ids[0], ids[1], ids[0]]);
        assert_eq!(
            report.missing_paths,
            vec![PathBuf::from("/music/missing.mp3")]
        );
        assert_eq!(report.remote_locations.len(), 1);
        assert!(report.summary().contains("3 tracks matched"));
    }

    #[test]
    fn export_round_trips_m3u_and_pls_relative() {
        #[cfg(not(windows))]
        let (a, b, base) = ("/music/rock/a.mp3", "/music/pop/b.flac", "/music/lists");
        #[cfg(windows)]
        let (a, b, base) = (
            r"C:\music\rock\a.mp3",
            r"C:\music\pop\b.flac",
            r"C:\music\lists",
        );
        let (lib, ids) = library_with(&[a, b]);
        let mut playlist = Playlist::new("Mix");
        playlist.track_ids = vec![ids[0], 9999, ids[1]];
        let m3u = export_m3u(&playlist, &lib, Some(Path::new(base)));
        assert_eq!((m3u.written, m3u.skipped_dangling), (2, 1));
        assert!(m3u.text.contains("../rock/a.mp3"));
        let parsed = parse_m3u(&m3u.text);
        assert_eq!(parsed.name.as_deref(), Some("Mix"));
        let report = resolve_import(&parsed, Path::new(base), &lib);
        assert_eq!(report.track_ids, vec![ids[0], ids[1]]);

        let pls = export_pls(&playlist, &lib, None);
        assert!(pls.text.contains("NumberOfEntries=2"));
        let parsed = parse_pls(&pls.text);
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].location, a);
    }

    #[test]
    fn proof4_import_summary_names_truncation_and_skipped() {
        let (lib, _ids) = library_with(&["/music/a.mp3"]);
        let long = "x".repeat(MAX_ENTRY_CHARS + 1);
        let parsed = parse_m3u(&format!("#EXTM3U\na.mp3\n{long}\n"));
        assert_eq!(parsed.skipped_lines, 1);
        let report = resolve_import(&parsed, Path::new("/music"), &lib);
        assert_eq!(report.skipped_lines, 1);
        assert!(!report.truncated);
        let summary = report.summary();
        assert!(summary.contains("1 malformed"), "{summary}");
        // A truncated parse must not summarise as complete.
        let mut parsed = parse_m3u("#EXTM3U\na.mp3\n");
        parsed.truncated = true;
        let report = resolve_import(&parsed, Path::new("/music"), &lib);
        assert!(report.truncated);
        assert!(
            report.summary().contains("truncated"),
            "{}",
            report.summary()
        );
        // Clean import: no truncation/skipped noise.
        let parsed = parse_m3u("#EXTM3U\na.mp3\n");
        let report = resolve_import(&parsed, Path::new("/music"), &lib);
        assert!(!report.summary().contains("truncated"));
        assert!(!report.summary().contains("malformed"));
    }

    #[test]
    fn hostile_input_is_capped_not_panicking() {
        let long = "x".repeat(MAX_ENTRY_CHARS + 1);
        let parsed = parse_m3u(&format!("#EXTM3U\n{long}\nok.mp3\n"));
        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.skipped_lines, 1);
        assert_eq!(
            PlaylistFormat::detect(Path::new("a.PLS"), ""),
            Some(PlaylistFormat::Pls)
        );
        assert_eq!(PlaylistFormat::detect(Path::new("a.txt"), "hello"), None);
    }

    #[test]
    fn xspf_round_trip_and_hostile() {
        #[cfg(not(windows))]
        let (a, b, base) = ("/music/rock/a & b.mp3", "/music/pop/b.flac", "/music/lists");
        #[cfg(windows)]
        let (a, b, base) = (
            r"C:\music\rock\a & b.mp3",
            r"C:\music\pop\b.flac",
            r"C:\music\lists",
        );
        let (lib, ids) = library_with(&[a, b]);
        let mut playlist = Playlist::new("Mix <One>");
        playlist.track_ids = vec![ids[0], 9999, ids[1]];
        let out = export_xspf(&playlist, &lib, Some(Path::new(base)));
        assert_eq!((out.written, out.skipped_dangling), (2, 1));
        assert!(out.text.contains("Mix &lt;One&gt;"));
        assert!(out.text.contains("../rock/a%20%26%20b.mp3"));
        assert!(out.text.contains("<duration>61400</duration>"));
        assert_eq!(
            PlaylistFormat::detect(Path::new("x.xspf"), ""),
            Some(PlaylistFormat::Xspf)
        );
        let parsed = parse_xspf(&out.text);
        assert_eq!(parsed.name.as_deref(), Some("Mix <One>"));
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].duration_secs, Some(61.4));
        let report = resolve_import(&parsed, Path::new(base), &lib);
        assert_eq!(report.track_ids, vec![ids[0], ids[1]]);

        // Remote + location-less tracks: preserved / counted.
        let parsed = parse_xspf(
            "<playlist xmlns=\"http://xspf.org/ns/0/\"><trackList>\
             <track><location>https://example.invalid/s.mp3</location><title>S</title></track>\
             <track><title>No location</title></track></trackList></playlist>",
        );
        assert_eq!(parsed.entries.len(), 1);
        assert!(parsed.entries[0].is_remote());
        assert_eq!(parsed.skipped_lines, 1);
    }

    #[test]
    fn proof11_xspf_namespaced_cdata_and_attribute_gt() {
        // Namespace-prefixed XSPF is the same vocabulary: a
        // prefixed <x:track> must not parse as an empty
        // playlist, CDATA text is the location (not markup
        // to percent-decode as a path), and a '>' inside a
        // quoted attribute does not end the tag.
        let parsed = parse_xspf(
            "<x:playlist xmlns:x=\"http://xspf.org/ns/0/\"><x:trackList>\
             <x:track><x:location><![CDATA[file:///music/a%20b.mp3]]></x:location>\
             <x:title data-note=\"a>b\">Song</x:title></x:track>\
             <track><location>plain.mp3</location></track>\
             </x:trackList></x:playlist>",
        );
        assert_eq!(parsed.entries.len(), 2, "{parsed:?}");
        assert_eq!(parsed.entries[0].location, "file:///music/a%20b.mp3");
        assert_eq!(parsed.entries[0].title.as_deref(), Some("Song"));
        assert_eq!(parsed.entries[1].location, "plain.mp3");
        // A lookalike element is not a track.
        let parsed = parse_xspf(
            "<playlist><trackList><trackName><location>evil.mp3</location></trackName>\
             </trackList></playlist>",
        );
        assert!(parsed.entries.is_empty(), "{parsed:?}");
    }

    #[test]
    fn proof11_pls_section_and_declared_count_bound_entries() {
        // Entries under a foreign INI section are not playlist
        // entries, and entries past the declared
        // NumberOfEntries are not part of the playlist the
        // file declares; importing them invents tracks.
        let parsed = parse_pls(
            "[playlist]\nFile1=a.mp3\nFile2=b.mp3\nNumberOfEntries=1\n\
             [other]\nFile3=evil.mp3\nTitle3=Evil\n\
             [playlist]\nFile4=d.mp3\nVersion=2\n",
        );
        assert_eq!(parsed.entries.len(), 1, "{parsed:?}");
        assert_eq!(parsed.entries[0].location, "a.mp3");
        assert!(parsed.skipped_lines >= 2, "{parsed:?}");
    }

    #[test]
    fn proof11_export_huge_duration_is_unknown_not_saturated() {
        // A forged finite-but-astronomical duration must
        // export as unknown, not as i64::MAX seconds (which
        // re-import then drops as implausible: the export
        // claimed a length no reader can take back).
        let mut lib = Library::new();
        let mut t = Track::from_path(0, PathBuf::from("/music/a.mp3"), 1).unwrap();
        t.duration_secs = Some(1.0e18);
        let id = lib.insert(t);
        let mut playlist = Playlist::new("Mix");
        playlist.track_ids = vec![id];
        let m3u = export_m3u(&playlist, &lib, None);
        assert!(m3u.text.contains("#EXTINF:-1,"), "{}", m3u.text);
        let pls = export_pls(&playlist, &lib, None);
        assert!(pls.text.contains("Length1=-1"), "{}", pls.text);
        let xspf = export_xspf(&playlist, &lib, None);
        assert!(!xspf.text.contains("<duration>"), "{}", xspf.text);
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    use crate::track::Track;

    #[test]
    fn proof13_export_is_reimportable_and_losses_counted() {
        // Percent-encoding expands this path past the import
        // location cap: counting it written while re-import
        // drops it is a false-complete export.
        let mut lib = Library::new();
        let long_path = format!("/music/{}.mp3", "é".repeat(2_000));
        let mut t = Track::from_path(0, PathBuf::from(long_path), 1).unwrap();
        t.artist = "A".repeat(400);
        t.title = "T".repeat(400);
        let long_id = lib.insert(t);
        let ok = Track::from_path(0, PathBuf::from("/music/ok.mp3"), 1).unwrap();
        let ok_id = lib.insert(ok);
        let mut playlist = Playlist::new("N".repeat(400));
        playlist.track_ids = vec![long_id, ok_id];
        let xspf = export_xspf(&playlist, &lib, None);
        assert_eq!(xspf.written, 1, "overlong location counted written");
        assert_eq!(xspf.skipped_overlong, 1);
        assert_eq!(
            xspf.written + xspf.skipped_dangling + xspf.skipped_overlong + xspf.truncated_entries,
            playlist.track_ids.len()
        );
        assert!(
            xspf.loss_summary().contains("overlong"),
            "{}",
            xspf.loss_summary()
        );
        assert_eq!(parse_xspf(&xspf.text).entries.len(), 1);
        assert!(xspf.text.len() <= MAX_PLAYLIST_BYTES);
        // M3U title hint + playlist name must survive re-import
        // at the caps import applies, not silently shorten.
        let m3u = export_m3u(&playlist, &lib, None);
        let parsed = parse_m3u(&m3u.text);
        assert_eq!(parsed.entries.len(), m3u.written);
        assert!(parsed.name.is_some(), "exported name lost on re-import");
        for e in &parsed.entries {
            assert!(e.title.as_deref().unwrap_or("").chars().count() <= MAX_TITLE_CHARS);
        }
        assert!(
            m3u.text
                .lines()
                .all(|l| !l.starts_with("#EXTINF:") || l.chars().count() <= MAX_TITLE_CHARS + 16),
            "title hint past import cap written verbatim"
        );
    }

    #[test]
    fn proof13_export_entry_and_byte_caps_are_counted() {
        let mut lib = Library::new();
        let t = Track::from_path(0, PathBuf::from("/music/ok.mp3"), 1).unwrap();
        let id = lib.insert(t);
        let mut playlist = Playlist::new("Mix");
        playlist.track_ids = vec![id; MAX_PLAYLIST_ENTRIES + 5];
        let out = export_m3u(&playlist, &lib, None);
        assert_eq!(out.written, MAX_PLAYLIST_ENTRIES);
        assert_eq!(out.truncated_entries, 5);
        assert!(out.text.len() <= MAX_PLAYLIST_BYTES);
        assert_eq!(parse_m3u(&out.text).entries.len(), MAX_PLAYLIST_ENTRIES);
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    use crate::track::Track;
    #[test]
    fn proof21_import_title_and_name_caps_are_signalled() {
        let long_title = "T".repeat(MAX_TITLE_CHARS + 88);
        let parsed = parse_m3u(&format!("#EXTM3U\n#EXTINF:10,{long_title}\na.mp3\n"));
        assert!(parsed.truncated, "EXTINF title cap silent: {parsed:?}");
        let long_name = "N".repeat(300);
        let parsed = parse_m3u(&format!("#EXTM3U\n#PLAYLIST:{long_name}\na.mp3\n"));
        assert!(parsed.truncated, "PLAYLIST name cap silent: {parsed:?}");
        assert!(parsed.name.is_some());
        let parsed = parse_pls(&format!(
            "[playlist]\nFile1=a.mp3\nTitle1={long_title}\nNumberOfEntries=1\n"
        ));
        assert!(parsed.truncated, "PLS title cap silent: {parsed:?}");
        let parsed = parse_xspf(&format!(
            "<playlist><title>{long_title}</title><trackList><track><location>a.mp3</location><title>{long_title}</title></track></trackList></playlist>"
        ));
        assert!(parsed.truncated, "XSPF title cap silent: {parsed:?}");
    }
    #[test]
    fn proof21_export_newline_path_skipped_counted_title_alter_counted() {
        let mut lib = Library::new();
        let t = Track::from_path(0, PathBuf::from("/music/a\nb.mp3"), 1).unwrap();
        let id = lib.insert(t);
        let mut playlist = Playlist::new("Mix");
        playlist.track_ids = vec![id];
        // Rewriting the newline to a space exports a DIFFERENT
        // path while counting it written.
        let m3u = export_m3u(&playlist, &lib, None);
        assert_eq!((m3u.written, m3u.skipped_overlong), (0, 1), "{}", m3u.text);
        let pls = export_pls(&playlist, &lib, None);
        assert_eq!((pls.written, pls.skipped_overlong), (0, 1), "{}", pls.text);
        // Title control chars replaced on export are an alteration.
        let mut lib = Library::new();
        let mut t = Track::from_path(0, PathBuf::from("/music/a.mp3"), 1).unwrap();
        t.artist = "A\nB".into();
        t.title = "T".into();
        let id = lib.insert(t);
        playlist.track_ids = vec![id];
        let m3u = export_m3u(&playlist, &lib, None);
        assert_eq!(m3u.written, 1);
        assert!(m3u.altered_titles >= 1, "title sanitize silent: {m3u:?}");
    }
    #[test]
    fn proof21_resolve_duplicate_path_first_wins_like_library_get() {
        let mut lib = Library::new();
        let first = lib.insert(Track::from_path(0, PathBuf::from("/music/a.mp3"), 1).unwrap());
        let _second = lib.insert(Track::from_path(0, PathBuf::from("/music/a.mp3"), 1).unwrap());
        let parsed = parse_m3u("#EXTM3U\na.mp3\n");
        let report = resolve_import(&parsed, Path::new("/music"), &lib);
        assert_eq!(report.track_ids, vec![first]);
    }
}

#[cfg(test)]
mod proof27_tests {
    use super::*;
    use crate::track::Track;

    fn lib_with(paths: &[&str]) -> (Library, Vec<u64>) {
        let mut lib = Library::new();
        let ids = paths
            .iter()
            .map(|p| lib.insert(Track::from_path(0, PathBuf::from(p), 1).unwrap()))
            .collect();
        (lib, ids)
    }

    #[test]
    fn proof27_xspf_export_control_path_not_counted_written() {
        // Percent-encoding hides the newline in the XML, but
        // re-import decodes it and then drops/refuses the
        // location: counting it written is false-complete.
        for path in ["/music/a\nb.mp3", "/music/a\rb.mp3", "/music/a\0b.mp3"] {
            let (lib, ids) = lib_with(&[path]);
            let mut playlist = Playlist::new("Mix");
            playlist.track_ids = ids;
            let out = export_xspf(&playlist, &lib, None);
            assert_eq!(
                (out.written, out.skipped_overlong),
                (0, 1),
                "{path:?}: {}",
                out.text
            );
            assert_eq!(parse_xspf(&out.text).entries.len(), out.written);
        }
    }

    #[test]
    fn proof27_export_whitespace_edge_path_not_silently_trimmed() {
        // Import trims playlist lines/values, so a path with
        // leading/trailing whitespace cannot round-trip in
        // M3U/PLS (and a relative XSPF location trims after
        // percent-decoding). Export must skip+count it, not
        // write a different path as written.
        for path in [" /music/a.mp3", "/music/a.mp3 ", "\t/music/a.mp3"] {
            // from_path classifies by extension, which a
            // trailing space defeats; set the path directly.
            let mut lib = Library::new();
            let mut track = Track::from_path(0, PathBuf::from("/music/a.mp3"), 1).unwrap();
            track.path = PathBuf::from(path);
            let ids = vec![lib.insert(track)];
            let mut playlist = Playlist::new("Mix");
            playlist.track_ids = ids;
            for out in [
                export_m3u(&playlist, &lib, None),
                export_pls(&playlist, &lib, None),
                export_xspf(&playlist, &lib, None),
            ] {
                assert_eq!(
                    (out.written, out.skipped_overlong),
                    (0, 1),
                    "{path:?}: {}",
                    out.text
                );
            }
        }
    }

    #[test]
    fn proof27_pls_duplicate_keys_first_wins_and_counted() {
        let parsed = parse_pls(
            "[playlist]\nFile1=a.mp3\nFile1=b.mp3\nTitle1=First\nTitle1=Second\nLength1=10\nLength1=99\nNumberOfEntries=1\nNumberOfEntries=2\n",
        );
        assert_eq!(parsed.entries.len(), 1, "{parsed:?}");
        assert_eq!(parsed.entries[0].location, "a.mp3");
        assert_eq!(parsed.entries[0].title.as_deref(), Some("First"));
        assert_eq!(parsed.entries[0].duration_secs, Some(10.0));
        assert!(
            parsed.skipped_lines >= 4,
            "duplicate PLS keys silent: {parsed:?}"
        );
    }

    #[test]
    fn proof27_pls_declared_count_and_orphan_metadata_signalled() {
        // Declared 3 entries, one File plus orphan Title/Length
        // for a missing File2: presenting one entry as the
        // whole declared playlist is false-complete.
        let parsed =
            parse_pls("[playlist]\nFile1=a.mp3\nTitle2=Orphan\nLength2=10\nNumberOfEntries=3\n");
        assert_eq!(parsed.entries.len(), 1);
        assert!(
            parsed.truncated,
            "declared-count shortfall silent: {parsed:?}"
        );
        assert!(
            parsed.skipped_lines >= 1,
            "orphan metadata silent: {parsed:?}"
        );
        // A malformed declared count is not silently ignored.
        let parsed = parse_pls("[playlist]\nFile1=a.mp3\nNumberOfEntries=many\n");
        assert!(
            parsed.skipped_lines >= 1,
            "bad NumberOfEntries silent: {parsed:?}"
        );
    }

    #[test]
    fn proof27_m3u_dangling_extinf_and_duplicate_name_counted() {
        let parsed = parse_m3u(
            "#EXTM3U\n#PLAYLIST:First\n#PLAYLIST:Second\n#EXTINF:10,Gone\n#EXTINF:20,Kept\na.mp3\n#EXTINF:30,Dangling\n",
        );
        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.entries[0].title.as_deref(), Some("Kept"));
        assert_eq!(parsed.name.as_deref(), Some("First"));
        assert!(
            parsed.skipped_lines >= 3,
            "overwritten/dangling M3U directives silent: {parsed:?}"
        );
    }
}

#[cfg(test)]
mod proof160_tests {
    use super::*;

    #[test]
    fn proof160_detect_sniff_judged_whole() {
        let txt = Path::new("a.txt");
        assert_eq!(PlaylistFormat::detect(txt, "#EXTM3UXYZ\na.mp3\n"), None);
        assert_eq!(
            PlaylistFormat::detect(txt, "#EXTM3U x-tvg-url=\"u\"\na.mp3\n"),
            Some(PlaylistFormat::M3u)
        );
        assert_eq!(
            PlaylistFormat::detect(txt, "[playlist]junk\nFile1=a.mp3\n"),
            None
        );
        assert_eq!(
            PlaylistFormat::detect(txt, "[playlist]\nFile1=a.mp3\n"),
            Some(PlaylistFormat::Pls)
        );
        assert_eq!(
            PlaylistFormat::detect(
                txt,
                "<playlistx xmlns=\"http://xspf.org/ns/0/\"></playlistx>"
            ),
            None
        );
        // xspf.org in a comment does not make a bare
        // <playlist> an XSPF document.
        assert_eq!(
            PlaylistFormat::detect(txt, "<!-- http://xspf.org/ns/0/ --><playlist></playlist>"),
            None
        );
        assert_eq!(
            PlaylistFormat::detect(
                txt,
                "<?xml version=\"1.0\"?><playlist xmlns=\"http://xspf.org/ns/0/\"></playlist>"
            ),
            Some(PlaylistFormat::Xspf)
        );
    }

    #[test]
    fn proof160_file_url_authority_and_percent_exact() {
        let base = Path::new("/base");
        let entry = |loc: &str| PlaylistEntry {
            location: loc.into(),
            title: None,
            duration_secs: None,
        };
        assert_eq!(
            entry("file://LOCALHOST/music/a.mp3").local_path(base),
            Some(PathBuf::from("/music/a.mp3"))
        );
        assert_eq!(
            entry("file://127.0.0.1/music/a.mp3").local_path(base),
            Some(PathBuf::from("/music/a.mp3"))
        );
        // Invalid escapes / non-UTF-8 decodings are refused,
        // never lossy-repaired into a different path.
        assert_eq!(entry("file:///music/a%zz.mp3").local_path(base), None);
        assert_eq!(entry("file:///music/a%ff.mp3").local_path(base), None);
        assert_eq!(entry("file:///music/a%2.mp3").local_path(base), None);
        // Userinfo/port authorities are not a local host.
        assert_eq!(
            entry("file://user@localhost/music/a.mp3").local_path(base),
            None
        );
        assert_eq!(
            entry("file://localhost:8080/music/a.mp3").local_path(base),
            None
        );
        // Ordinary percent-decoding still works.
        assert_eq!(
            entry("file:///music/a%20b.mp3").local_path(base),
            Some(PathBuf::from("/music/a b.mp3"))
        );
    }

    #[test]
    fn proof160_duration_grammar_exact() {
        // PLS Length and XSPF duration are integer seconds /
        // milliseconds; exponent and fractional spellings
        // are not repaired into a duration.
        for len in ["1e2", "12.5", "+12"] {
            let parsed = parse_pls(&format!("[playlist]\nFile1=a.mp3\nLength1={len}\n"));
            assert_eq!(parsed.entries[0].duration_secs, None, "Length1={len}");
        }
        let parsed = parse_pls("[playlist]\nFile1=a.mp3\nLength1=12\n");
        assert_eq!(parsed.entries[0].duration_secs, Some(12.0));
        for dur in ["5e3", "5000.0", "+5000"] {
            let parsed = parse_xspf(&format!(
                "<playlist xmlns=\"http://xspf.org/ns/0/\"><trackList><track>\
                 <location>a.mp3</location><duration>{dur}</duration>\
                 </track></trackList></playlist>"
            ));
            assert_eq!(parsed.entries[0].duration_secs, None, "duration={dur}");
        }
        // M3U EXTINF keeps plain decimal seconds but refuses
        // exponent spelling.
        let parsed = parse_m3u("#EXTM3U\n#EXTINF:1e2,T\na.mp3\n");
        assert_eq!(parsed.entries[0].duration_secs, None);
        let parsed = parse_m3u("#EXTM3U\n#EXTINF:12.5,T\na.mp3\n");
        assert_eq!(parsed.entries[0].duration_secs, Some(12.5));
    }

    #[test]
    fn proof160_xspf_duplicate_and_nested_location() {
        // Two <location> elements: ambiguous identity, the
        // track is skipped and counted, not first-wins.
        let parsed = parse_xspf(
            "<playlist xmlns=\"http://xspf.org/ns/0/\"><trackList><track>\
             <location>a.mp3</location><location>b.mp3</location>\
             </track></trackList></playlist>",
        );
        assert!(parsed.entries.is_empty(), "{parsed:?}");
        assert!(parsed.skipped_lines >= 1, "{parsed:?}");
        // A location inside a nested extension track does
        // not mint the outer track.
        let parsed = parse_xspf(
            "<playlist xmlns=\"http://xspf.org/ns/0/\"><trackList><track>\
             <title>Outer</title><extension><track><location>evil.mp3</location></track></extension>\
             </track></trackList></playlist>",
        );
        assert!(parsed.entries.is_empty(), "{parsed:?}");
        assert!(parsed.skipped_lines >= 1, "{parsed:?}");
        // Outer location plus nested extension still works.
        let parsed = parse_xspf(
            "<playlist xmlns=\"http://xspf.org/ns/0/\"><trackList><track>\
             <location>a.mp3</location><extension><track><location>evil.mp3</location></track></extension>\
             </track></trackList></playlist>",
        );
        assert_eq!(parsed.entries.len(), 1, "{parsed:?}");
        assert_eq!(parsed.entries[0].location, "a.mp3");
        // A junk-suffixed PLS section header opens no section.
        let parsed = parse_pls("[playlist]junk\nFile1=a.mp3\n");
        assert!(parsed.entries.is_empty(), "{parsed:?}");
        assert!(parsed.skipped_lines >= 1, "{parsed:?}");
    }
}

#[cfg(test)]
mod acceptance_tests {
    use super::*;
    use crate::track::Track;

    #[cfg(not(windows))]
    fn test_base() -> &'static Path {
        Path::new("/music/lists")
    }
    #[cfg(windows)]
    fn test_base() -> &'static Path {
        Path::new(r"C:\music\lists")
    }

    #[test]
    fn m3u_relative_round_trip_unicode_corpus() {
        let base = test_base();
        let entries: &[(&str, Option<f64>, &str)] = &[
            ("Café au lait", Some(61.0), "rock/cafe.mp3"),
            ("北京欢迎你", Some(123.0), "pop/beijing.mp3"),
            ("🎵🎸 Emoji Band", None, "emoji/song.mp3"),
            ("مرحبا بالعالم", Some(45.0), "arabic/hello.mp3"),
            ("Title, with comma", Some(30.0), "comma-track.mp3"),
            ("Plain track", Some(180.0), "rock/plain.mp3"),
            ("Unknown duration", None, "pop/unknown.mp3"),
            ("Zero seconds", Some(0.0), "electronic/zero.mp3"),
            ("Cyrillic Песня", Some(240.0), "russian/pesnya.mp3"),
            ("Greek Μουσική", Some(90.0), "greek/mousiki.mp3"),
            ("Hindi संगीत", Some(75.0), "hindi/sangeet.mp3"),
            ("Japanese 音楽", Some(150.0), "japanese/ongaku.mp3"),
            ("Korean 음악", Some(200.0), "korean/eumak.mp3"),
            ("Thai ดนตรี", Some(110.0), "thai/don-tri.mp3"),
            ("Emoji 🎧🎶 only", Some(55.0), "emoji2/only.mp3"),
            ("RTL שלום עולם", Some(330.0), "rtl/shalom.mp3"),
            ("Combined é 中 🎵", Some(99.0), "mixed/combined.mp3"),
            ("Accents naïve résumé", Some(17.0), "latin/accents.mp3"),
            ("CJK 日文한글", Some(88.0), "cjk/mixed.mp3"),
            ("Symbolic © ® ™ ♫", Some(12.0), "symbols/sym.mp3"),
            ("Leading hash #title", Some(41.0), "hash/hash.mp3"),
            ("Quote 'title' \"double\"", Some(5.0), "quote/q.mp3"),
        ];
        assert!(entries.len() >= 20, "corpus must have at least 20 entries");

        let mut lib = Library::new();
        let mut ids = Vec::new();
        let mut abs_paths = Vec::new();
        for (title, duration, rel) in entries {
            let path = base.join(rel);
            let mut t = Track::from_path(0, path.clone(), 1).unwrap();
            t.artist = "".into();
            t.title = title.to_string();
            t.duration_secs = *duration;
            abs_paths.push(path.display().to_string());
            ids.push(lib.insert(t));
        }

        let mut playlist = Playlist::new("Unicode Mix");
        playlist.track_ids = ids.clone();

        let m3u = export_m3u(&playlist, &lib, Some(base));
        assert_eq!(m3u.written, entries.len(), "{}", m3u.text);
        assert_eq!(m3u.skipped_dangling, 0);
        assert_eq!(m3u.text.lines().nth(1), Some("#PLAYLIST:Unicode Mix"));

        let parsed = parse_m3u(&m3u.text);
        assert_eq!(parsed.name.as_deref(), Some("Unicode Mix"));
        assert_eq!(parsed.entries.len(), entries.len());
        assert!(!parsed.truncated);
        assert_eq!(parsed.skipped_lines, 0);

        let report = resolve_import(&parsed, base, &lib);
        assert_eq!(report.track_ids, ids, "round-trip order must survive");
        assert!(
            report.missing_paths.is_empty(),
            "{:?}",
            report.missing_paths
        );
        assert!(report.remote_locations.is_empty());

        for (i, entry) in parsed.entries.iter().enumerate() {
            let (title, duration, _rel) = entries[i];
            assert_eq!(entry.title.as_deref(), Some(title), "entry {i} title");
            assert_eq!(entry.duration_secs, duration, "entry {i} duration");
            assert_eq!(
                entry.local_path(base),
                Some(normalize_path(Path::new(&abs_paths[i]))),
                "entry {i} location"
            );
        }
    }

    #[test]
    fn pls_absolute_round_trip_unicode_corpus() {
        let base = test_base();
        let entries: &[(&str, Option<f64>, &str)] = &[
            ("Café au lait", Some(61.0), "rock/cafe.mp3"),
            ("北京欢迎你", Some(123.0), "pop/beijing.mp3"),
            ("🎵🎸 Emoji Band", None, "emoji/song.mp3"),
            ("مرحبا بالعالم", Some(45.0), "arabic/hello.mp3"),
            ("Title, with comma", Some(30.0), "comma-track.mp3"),
            ("Plain track", Some(180.0), "rock/plain.mp3"),
            ("Unknown duration", None, "pop/unknown.mp3"),
            ("Zero seconds", Some(0.0), "electronic/zero.mp3"),
            ("Cyrillic Песня", Some(240.0), "russian/pesnya.mp3"),
            ("Greek Μουσική", Some(90.0), "greek/mousiki.mp3"),
            ("Hindi संगीत", Some(75.0), "hindi/sangeet.mp3"),
            ("Japanese 音楽", Some(150.0), "japanese/ongaku.mp3"),
            ("Korean 음악", Some(200.0), "korean/eumak.mp3"),
            ("Thai ดนตรี", Some(110.0), "thai/don-tri.mp3"),
            ("Emoji 🎧🎶 only", Some(55.0), "emoji2/only.mp3"),
            ("RTL שלום עולם", Some(330.0), "rtl/shalom.mp3"),
            ("Combined é 中 🎵", Some(99.0), "mixed/combined.mp3"),
            ("Accents naïve résumé", Some(17.0), "latin/accents.mp3"),
            ("CJK 日文한글", Some(88.0), "cjk/mixed.mp3"),
            ("Symbolic © ® ™ ♫", Some(12.0), "symbols/sym.mp3"),
            ("Leading hash #title", Some(41.0), "hash/hash.mp3"),
            ("Quote 'title' \"double\"", Some(5.0), "quote/q.mp3"),
        ];
        assert!(entries.len() >= 20, "corpus must have at least 20 entries");

        let mut lib = Library::new();
        let mut ids = Vec::new();
        let mut abs_paths = Vec::new();
        for (title, duration, rel) in entries {
            let path = base.join(rel);
            let mut t = Track::from_path(0, path.clone(), 1).unwrap();
            t.artist = "".into();
            t.title = title.to_string();
            t.duration_secs = *duration;
            abs_paths.push(path.display().to_string());
            ids.push(lib.insert(t));
        }

        let mut playlist = Playlist::new("Unicode Mix");
        playlist.track_ids = ids.clone();

        let pls = export_pls(&playlist, &lib, None);
        assert_eq!(pls.written, entries.len(), "{}", pls.text);
        assert!(pls
            .text
            .contains(&format!("NumberOfEntries={}", entries.len())));

        let parsed = parse_pls(&pls.text);
        assert_eq!(parsed.entries.len(), entries.len());
        assert!(!parsed.truncated);
        assert_eq!(parsed.skipped_lines, 0);

        // PLS orders by index N; assert order, title, duration, absolute location.
        for (i, entry) in parsed.entries.iter().enumerate() {
            let (title, duration, _rel) = entries[i];
            assert_eq!(entry.title.as_deref(), Some(title), "entry {i} title");
            assert_eq!(entry.duration_secs, duration, "entry {i} duration");
            assert_eq!(entry.location, abs_paths[i], "entry {i} absolute location");
        }

        let report = resolve_import(&parsed, base, &lib);
        assert_eq!(report.track_ids, ids, "round-trip order must survive");
        assert!(report.missing_paths.is_empty());
    }

    #[test]
    fn ten_thousand_entry_cap_imports_exact_count_no_drop() {
        let text = {
            let mut s = String::from("#EXTM3U\n");
            for i in 0..10_000 {
                s.push_str(&format!("#EXTINF:{},Track {}\ntrack{}.mp3\n", i, i, i));
            }
            s
        };
        let parsed = parse_m3u(&text);
        assert_eq!(parsed.entries.len(), 10_000, "all 10,000 entries imported");
        assert_eq!(parsed.skipped_lines, 0, "no lines dropped below cap");
        assert!(!parsed.truncated, "10,000 is under the 50,000 entry cap");
        // The exact dropped count the code reports is zero.
        assert_eq!(parsed.skipped_lines, 0);
    }

    #[test]
    fn m3u_truncation_sweep_never_panics() {
        let text = "#EXTM3U\n#PLAYLIST:Mix\n#EXTINF:61,Song One\nsong one.mp3\n#EXTINF:123,Song Two\nsong two.mp3\n#EXTINF:-1,\n";
        let mut n = 0;
        while n <= text.len() {
            if text.is_char_boundary(n) {
                let _ = parse_m3u(&text[..n]);
            }
            n += 1;
        }
        let pls = "[playlist]\nFile1=song one.mp3\nTitle1=Song One\nLength1=61\nFile2=song two.mp3\nNumberOfEntries=2\n";
        let mut n = 0;
        while n <= pls.len() {
            if pls.is_char_boundary(n) {
                let _ = parse_pls(&pls[..n]);
            }
            n += 1;
        }
        let xspf = "<playlist xmlns=\"http://xspf.org/ns/0/\"><trackList>\
         <track><location>song one.mp3</location><title>Song One</title><duration>61000</duration></track>\
         <track><location>song two.mp3</location></track>\
         </trackList></playlist>";
        let mut n = 0;
        while n <= xspf.len() {
            if xspf.is_char_boundary(n) {
                let _ = parse_xspf(&xspf[..n]);
            }
            n += 1;
        }
    }

    #[test]
    fn hostile_imports_bounded_without_panic() {
        // Empty file.
        let _ = parse_m3u("");
        let _ = parse_pls("");
        let _ = parse_xspf("");
        // BOM + CRLF mix.
        let _ = parse_m3u("\u{feff}#EXTM3U\r\n#EXTINF:1,T\r\nsong.mp3\r\n");
        // NUL bytes inside lines are refused, not panicking.
        let _ = parse_m3u(&format!("#EXTM3U\nsong\0.mp3\nok.mp3\n"));
        // ../ traversal and absolute entries are kept by the parser (policy pinned below).
        let parsed = parse_m3u("#EXTM3U\n../up.mp3\n/abs/x.mp3\n");
        assert_eq!(parsed.entries.len(), 2);
        // Duplicate PLS keys + gaps: first wins, counted.
        let parsed = parse_pls(
            "[playlist]\nFile1=a.mp3\nFile1=b.mp3\nTitle1=First\nNumberOfEntries=1\nFile3=c.mp3\n",
        );
        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.entries[0].location, "a.mp3");
        assert_eq!(parsed.entries[0].title.as_deref(), Some("First"));
        assert!(parsed.skipped_lines >= 1);
        // Huge single line refused (over MAX_ENTRY_CHARS).
        let long = "x".repeat(MAX_ENTRY_CHARS + 1);
        let parsed = parse_m3u(&format!("#EXTM3U\n{long}\nok.mp3\n"));
        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.skipped_lines, 1);
        // 10,000 plain entries bounded, no panic, no truncation.
        let mut many = String::from("#EXTM3U\n");
        for i in 0..10_000 {
            many.push_str(&format!("track{}.mp3\n", i));
        }
        let parsed = parse_m3u(&many);
        assert_eq!(parsed.entries.len(), 10_000);
        assert!(!parsed.truncated);
    }

    #[test]
    fn traversal_and_absolute_path_policy_pinned() {
        let base = test_base();
        // ../ is resolved lexically against base_dir and kept, never rejected.
        let parsed = parse_m3u("#EXTM3U\n../up.mp3\n");
        assert_eq!(parsed.entries.len(), 1);
        let lp = parsed.entries[0].local_path(base).unwrap();
        #[cfg(not(windows))]
        assert_eq!(lp, Path::new("/music/up.mp3"));
        #[cfg(windows)]
        assert_eq!(lp, Path::new(r"C:\music\up.mp3"));
        // Absolute path kept as-is on Unix; on Windows a drive-rooted absolute path is kept.
        #[cfg(not(windows))]
        {
            let parsed = parse_m3u("#EXTM3U\n/abs/x.mp3\n");
            assert_eq!(
                parsed.entries[0].local_path(base),
                Some(PathBuf::from("/abs/x.mp3"))
            );
        }
        #[cfg(windows)]
        {
            let parsed = parse_m3u("#EXTM3U\nC:\\abs\\x.mp3\n");
            assert_eq!(parsed.entries.len(), 1);
            assert!(parsed.entries[0].local_path(base).is_some());
        }
        // Remote URL preserved by name, never converted to a local path or fetched.
        let parsed = parse_m3u("#EXTM3U\nhttps://example.invalid/live.mp3\n");
        assert!(parsed.entries[0].is_remote());
        assert_eq!(parsed.entries[0].local_path(base), None);
    }
}

#[cfg(test)]
mod proof218b_tests {
    use super::*;

    #[test]
    fn proof218b_xspf_ampersand_flood_is_linear() {
        // Entity decoding searched for ';' to end-of-string
        // per '&': a location full of bare ampersands (no
        // ';' anywhere) was quadratic in the 8 MiB cap.
        let mut text =
            String::from("<playlist xmlns=\"http://xspf.org/ns/0/\"><trackList><track><location>");
        text.push_str(&"&".repeat(300_000));
        text.push_str("</location></track></trackList></playlist>");
        let start = std::time::Instant::now();
        let parsed = parse_xspf(&text);
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "ampersand flood took {elapsed:?}"
        );
        // Overlong location: skipped and counted, not kept.
        assert!(parsed.entries.is_empty());
        assert_eq!(parsed.skipped_lines, 1);
        // Real entities still decode.
        let parsed = parse_xspf(
            "<playlist xmlns=\"http://xspf.org/ns/0/\"><trackList><track>\
             <location>a&amp;b.mp3</location><title>&#65;&#x42;</title>\
             </track></trackList></playlist>",
        );
        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.entries[0].location, "a&b.mp3");
        assert_eq!(parsed.entries[0].title.as_deref(), Some("AB"));
    }
}
