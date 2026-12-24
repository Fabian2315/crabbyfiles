//! Lyrics: sidecar LRC (synced) and plain-text `.lrc`/`.txt`
//! next to the audio file, same stem, plus embedded tags
//! (ID3 SYLT/USLT, FLAC/Ogg Vorbis-comment LYRICS, MP4 ©lyr)
//! via [`load_embedded`]; [`load_for_track`] prefers the
//! sidecar. Parsing is capped and tolerant: malformed
//! timestamps degrade that line to plain text instead of
//! failing the sheet.

use std::path::{Path, PathBuf};

pub const MAX_LYRIC_LINES: usize = 2000;
/// Per-line stamp cap: a line repeating one chorus stamp a
/// few times is real; thousands of stamps on one line is a
/// flood that must not allocate unboundedly.
const MAX_STAMPS_PER_LINE: usize = 64;
const MAX_LYRIC_TEXT_CHARS: usize = 4096;
const MAX_LYRIC_META_CHARS: usize = 512;

/// `(text, capped)`: `capped` when the char cap cut `s`, so
/// sheets can signal truncation instead of presenting a
/// prefix as the whole text. Exactly `max` chars is not
/// truncation.
fn cap_chars_capped(s: &str, max: usize) -> (String, bool) {
    let mut chars = s.chars();
    let text: String = chars.by_ref().take(max).collect();
    (text, chars.next().is_some())
}

#[derive(Clone, Debug, PartialEq)]
pub struct LyricLine {
    /// Seconds from track start; `None` for plain/unsynced.
    pub at_secs: Option<f64>,
    pub text: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Lyrics {
    pub lines: Vec<LyricLine>,
    pub title: Option<String>,
    pub artist: Option<String>,
    /// Global `[offset:+ms]` shift already applied to times.
    pub offset_ms: i64,
    /// A cap cut the sheet (line/stamp/text/meta/embedded
    /// char cap): retained lines are not the complete
    /// lyrics. Exactly at a cap is not truncation.
    pub truncated: bool,
    /// Lyric lines dropped by the line/stamp caps (exact
    /// where counted; zero when truncation has no exact
    /// line count, e.g. a capped line's text).
    pub dropped_lines: usize,
}

impl Lyrics {
    /// Honest UI/status notice for a capped sheet.
    pub fn truncation_notice(&self) -> Option<String> {
        if self.dropped_lines > 0 {
            Some(format!(
                "lyrics truncated at cap ({} line(s) dropped; incomplete)",
                self.dropped_lines
            ))
        } else if self.truncated {
            Some("lyrics truncated (incomplete)".to_string())
        } else {
            None
        }
    }
    pub fn is_synced(&self) -> bool {
        self.lines.iter().any(|l| l.at_secs.is_some())
    }
    /// Index of the active line at `position_secs` (last synced
    /// line at or before it), for highlight/scroll.
    pub fn active_index(&self, position_secs: f64) -> Option<usize> {
        if !position_secs.is_finite() {
            return None;
        }
        // Scan the whole sheet instead of breaking at the
        // first future stamp: lines are public/restored
        // state and may be unsorted or carry non-finite
        // stamps, and an early future/NaN line must not hide
        // the line that is actually active. The active line
        // is the greatest finite stamp at or before the
        // position (later line wins a tie).
        let mut active: Option<(usize, f64)> = None;
        for (i, l) in self.lines.iter().enumerate() {
            if let Some(t) = l.at_secs {
                if t.is_finite() && t <= position_secs && active.is_none_or(|(_, best)| t >= best) {
                    active = Some((i, t));
                }
            }
        }
        active.map(|(i, _)| i)
    }
}

fn parse_timestamp(tag: &str) -> Option<f64> {
    // [mm:ss.xx] or [mm:ss], strict digits: float
    // expressions ("1.5:30", "1e2:00") are not stamps.
    let (mm, rest) = tag.split_once(':')?;
    let mm = mm.trim();
    let rest = rest.trim();
    if mm.is_empty()
        || !mm.bytes().all(|b| b.is_ascii_digit())
        || rest.is_empty()
        || !rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || rest.matches('.').count() > 1
    {
        return None;
    }
    // Seconds fraction needs digits on both sides of the
    // dot: "[00:.50]" and "[00:05.]" are not stamps.
    if let Some((int, frac)) = rest.split_once('.') {
        if int.is_empty() || frac.is_empty() {
            return None;
        }
    }
    let mins: f64 = mm.parse().ok()?;
    let secs: f64 = rest.parse().ok()?;
    if !(0.0..=599.0).contains(&mins) || !(0.0..60.0).contains(&secs) {
        return None;
    }
    Some(mins * 60.0 + secs)
}

/// `[offset:+ms]`: signed integer milliseconds, clamped to
/// ±60 s. A magnitude past i64 range clamps like any other
/// large offset instead of parse-failing to zero; non-digit
/// junk is no offset.
fn parse_offset_ms(v: &str) -> Option<i64> {
    let (sign, digits) = match v.strip_prefix('-') {
        Some(rest) => (-1i64, rest),
        None => (1i64, v.strip_prefix('+').unwrap_or(v)),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        // Malformed is not zero: a junk [offset:] later in
        // the sheet must not erase a valid earlier offset.
        return None;
    }
    let mut magnitude: i64 = 0;
    for b in digits.bytes() {
        magnitude = magnitude
            .saturating_mul(10)
            .saturating_add((b - b'0') as i64)
            .min(60_000);
    }
    Some(sign * magnitude)
}

pub fn parse_lrc(text: &str) -> Lyrics {
    // A UTF-8 BOM (common from Windows editors) is not
    // whitespace to trim(), and it defeated the first
    // line's [ti:]/stamp tags, demoting a synced sheet to
    // plain text. Other sidecar parsers strip it; do the
    // same here.
    let text = text.trim_start_matches('\u{feff}');
    let mut out = Lyrics::default();
    let mut offset_ms: Option<i64> = None;
    // Differing duplicate [ti:]/[ar:]/[offset:] tags poison
    // the field: last-wins presented a title/shift that
    // depended on which duplicate a reader honours, and a
    // third tag must not remint it. Identical duplicates
    // are unambiguous; empty/malformed tags are no value
    // and neither set nor poison (existing behaviour).
    let mut title_poisoned = false;
    let mut artist_poisoned = false;
    let mut offset_poisoned = false;
    // Every raw line is scanned (input is byte-capped by the
    // loaders, per-line work is linear) so `dropped_lines`
    // is exact: a raw-line scan bound here under-reported
    // the dropped count in the notice (10k lines -> "2000
    // dropped" while 8000 were).
    for raw in text.lines() {
        let mut rest = raw.trim();
        let mut stamps = Vec::new();
        while rest.starts_with('[') {
            // Linear overall: each search either consumes
            // past the ']' it found or breaks the loop.
            let Some(end) = rest.find(']') else { break };
            let tag = &rest[1..end];
            if let Some(t) = parse_timestamp(tag) {
                if stamps.len() < MAX_STAMPS_PER_LINE {
                    stamps.push(t);
                } else {
                    out.truncated = true;
                    out.dropped_lines += 1;
                }
            } else if let Some((k, v)) = tag.split_once(':') {
                // Only known ID tags are metadata. An unknown
                // bracket ([Chorus], [foo:bar], a malformed
                // stamp) is lyric text: consuming it silently
                // deleted lines from the sheet.
                match k.trim().to_ascii_lowercase().as_str() {
                    "ti" => {
                        // An empty [ti:] must not erase a real
                        // title seen earlier in the sheet.
                        if !v.trim().is_empty() && !title_poisoned {
                            let (title, capped) = cap_chars_capped(v.trim(), MAX_LYRIC_META_CHARS);
                            out.truncated |= capped;
                            match &out.title {
                                Some(existing) if *existing != title => {
                                    out.title = None;
                                    title_poisoned = true;
                                }
                                Some(_) => {}
                                None => out.title = Some(title),
                            }
                        }
                    }
                    "ar" => {
                        if !v.trim().is_empty() && !artist_poisoned {
                            let (artist, capped) = cap_chars_capped(v.trim(), MAX_LYRIC_META_CHARS);
                            out.truncated |= capped;
                            match &out.artist {
                                Some(existing) if *existing != artist => {
                                    out.artist = None;
                                    artist_poisoned = true;
                                }
                                Some(_) => {}
                                None => out.artist = Some(artist),
                            }
                        }
                    }
                    "offset" => {
                        if let Some(parsed) = parse_offset_ms(v.trim()) {
                            if !offset_poisoned {
                                match offset_ms {
                                    Some(existing) if existing != parsed => {
                                        offset_ms = None;
                                        offset_poisoned = true;
                                    }
                                    Some(_) => {}
                                    None => offset_ms = Some(parsed),
                                }
                            }
                        }
                    }
                    // Standard ID tags we do not surface.
                    "al" | "au" | "by" | "id" | "length" | "lr" | "re" | "tool" | "ve" => {}
                    _ => break,
                }
            } else {
                break;
            }
            rest = rest[end + 1..].trim_start();
        }
        if rest.is_empty() && stamps.is_empty() {
            continue;
        }
        if stamps.is_empty() {
            if out.lines.len() < MAX_LYRIC_LINES {
                let (text, capped) = cap_chars_capped(rest, MAX_LYRIC_TEXT_CHARS);
                out.truncated |= capped;
                out.lines.push(LyricLine {
                    at_secs: None,
                    text,
                });
            } else {
                out.truncated = true;
                out.dropped_lines += 1;
            }
        } else {
            for t in stamps {
                if out.lines.len() < MAX_LYRIC_LINES {
                    let (text, capped) = cap_chars_capped(rest, MAX_LYRIC_TEXT_CHARS);
                    out.truncated |= capped;
                    out.lines.push(LyricLine {
                        at_secs: Some(t),
                        text,
                    });
                } else {
                    out.truncated = true;
                    out.dropped_lines += 1;
                }
            }
        }
    }
    let offset_ms = offset_ms.unwrap_or(0);
    out.offset_ms = offset_ms;
    if offset_ms != 0 {
        let shift = offset_ms as f64 / 1000.0;
        for l in &mut out.lines {
            if let Some(t) = &mut l.at_secs {
                *t = (*t + shift).max(0.0);
            }
        }
    }
    // Synced lines sort by time; plain lines keep place when
    // the sheet is unsynced (stable sort on synced subset
    // only matters for mixed sheets, which sort synced first
    // by time and keep plain lines after their neighbours is
    // not well-defined — full stable sort with None = +inf
    // would reorder plain sheets, so only sort if synced).
    if out.is_synced() {
        out.lines.sort_by(|a, b| {
            a.at_secs
                .unwrap_or(f64::INFINITY)
                .partial_cmp(&b.at_secs.unwrap_or(f64::INFINITY))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
    }
    out
}

/// Candidate sidecar paths for a track (`.lrc` first).
pub fn sidecar_candidates(track_path: &Path) -> Vec<PathBuf> {
    ["lrc", "txt"]
        .iter()
        .map(|ext| track_path.with_extension(ext))
        .collect()
}

/// Load sidecar lyrics if present. Missing/unreadable/over-cap
/// files return `None` (lyrics are optional, never an error
/// that blocks playback).
pub fn load_sidecar(track_path: &Path) -> Option<Lyrics> {
    for cand in sidecar_candidates(track_path) {
        // Same planted-symlink refusal as subtitle/cover
        // sidecars: lyrics must be a regular file beside
        // the track.
        match std::fs::symlink_metadata(&cand) {
            Ok(m) if m.file_type().is_file() => {}
            _ => continue,
        }
        if let Ok(text) =
            crate::bounded::read_text_capped(&cand, crate::bounded::MAX_SUBTITLE_FILE_BYTES)
        {
            let lyrics = parse_lrc(&text);
            if !lyrics.lines.is_empty() {
                return Some(lyrics);
            }
        }
    }
    None
}

/// Head window for embedded-tag reads (same as track probe).
const MAX_EMBEDDED_HEAD_BYTES: usize = 4 * 1024 * 1024;
/// Embedded lyric text cap before parsing.
const MAX_EMBEDDED_LYRICS_CHARS: usize = 256 * 1024;

/// Load lyrics for a track: sidecar `.lrc`/`.txt` first
/// (the user's own file wins), then embedded tags.
pub fn load_for_track(track_path: &Path) -> Option<Lyrics> {
    load_sidecar(track_path).or_else(|| load_embedded(track_path))
}

/// Embedded lyrics from the file's own tags: ID3v2 `SYLT`
/// (synced, millisecond timestamps) / `USLT`, FLAC and Ogg
/// Vorbis-comment `LYRICS` (LRC text parsed as synced when
/// it carries stamps), MP4/M4A `©lyr`. Missing/unreadable/
/// over-cap tags return `None`, like the sidecar path.
pub fn load_embedded(track_path: &Path) -> Option<Lyrics> {
    // MP4 moov may sit past the head window; the seek-walking
    // probe already extracts ©lyr.
    if crate::track::is_isobmff_path(track_path) {
        if let Ok(info) = crate::mp4::probe_mp4_path(track_path) {
            if let Some(text) = info.metadata.lyrics {
                let (text, capped) = cap_chars_capped(&text, MAX_EMBEDDED_LYRICS_CHARS);
                let mut lyrics = parse_lrc(&text);
                lyrics.truncated |= capped;
                if !lyrics.lines.is_empty() {
                    return Some(lyrics);
                }
            }
        }
    }
    let head = read_head(track_path)?;
    embedded_from_bytes(&head)
}

fn read_head(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut f = crate::bounded::open_regular_file(path).ok()?;
    let mut buf = vec![0u8; MAX_EMBEDDED_HEAD_BYTES];
    let mut filled = 0;
    while filled < buf.len() {
        match f.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(_) => return None,
        }
    }
    buf.truncate(filled);
    Some(buf)
}

/// Embedded lyrics from leading file bytes (magic-dispatched).
pub fn embedded_from_bytes(head: &[u8]) -> Option<Lyrics> {
    if head.starts_with(b"ID3") {
        return id3_lyrics(head);
    }
    if head.starts_with(b"fLaC") {
        return flac_lyrics(head);
    }
    if head.starts_with(b"OggS") {
        let info = crate::ogg::probe_ogg_head(head)?;
        for key in ["LYRICS", "UNSYNCEDLYRICS", "UNSYNCED LYRICS"] {
            if let Some(text) = info.tag(key) {
                // Same embedded cap as the MP4/FLAC/USLT
                // paths; Ogg was the one uncapped route.
                let (text, capped) = cap_chars_capped(text, MAX_EMBEDDED_LYRICS_CHARS);
                let mut lyrics = parse_lrc(&text);
                lyrics.truncated |= capped;
                if !lyrics.lines.is_empty() {
                    return Some(lyrics);
                }
            }
        }
        return None;
    }
    if crate::mp4::looks_like_isobmff(head) {
        let info = crate::mp4::parse_mp4(head).ok()?;
        let text = info.metadata.lyrics?;
        let (text, capped) = cap_chars_capped(&text, MAX_EMBEDDED_LYRICS_CHARS);
        let mut lyrics = parse_lrc(&text);
        lyrics.truncated |= capped;
        if !lyrics.lines.is_empty() {
            return Some(lyrics);
        }
    }
    None
}

/// ID3 text decode: 0 Latin-1, 1 UTF-16 with BOM, 2 UTF-16BE,
/// 3 UTF-8. Lossy, capped; the flag says the cap cut it.
fn id3_text(encoding: u8, bytes: &[u8]) -> (String, bool) {
    let text = match encoding {
        1 | 2 => {
            let (be, body) = if bytes.starts_with(&[0xFF, 0xFE]) {
                (false, &bytes[2..])
            } else if bytes.starts_with(&[0xFE, 0xFF]) {
                (true, &bytes[2..])
            } else {
                (encoding == 2, bytes)
            };
            let units: Vec<u16> = body
                .chunks_exact(2)
                .map(|c| {
                    if be {
                        u16::from_be_bytes([c[0], c[1]])
                    } else {
                        u16::from_le_bytes([c[0], c[1]])
                    }
                })
                .collect();
            String::from_utf16_lossy(&units)
        }
        3 => String::from_utf8_lossy(bytes).into_owned(),
        _ => bytes.iter().map(|&b| b as char).collect(),
    };
    cap_chars_capped(text.trim_end_matches('\0'), MAX_EMBEDDED_LYRICS_CHARS)
}

/// Skip an ID3 terminated description; returns the offset of
/// the text after it.
fn id3_skip_description(encoding: u8, body: &[u8], start: usize) -> Option<usize> {
    let rest = body.get(start..)?;
    if encoding == 1 || encoding == 2 {
        // Double-NUL terminator, aligned to the description.
        let mut i = 0;
        while i + 1 < rest.len() {
            if rest[i] == 0 && rest[i + 1] == 0 {
                return Some(start + i + 2);
            }
            i += 2;
        }
        None
    } else {
        rest.iter().position(|b| *b == 0).map(|i| start + i + 1)
    }
}

fn id3_lyrics(head: &[u8]) -> Option<Lyrics> {
    // Shared normalization: unsynchronisation and
    // extended headers are decoded/stripped exactly;
    // unknown majors, reserved header flags, and
    // non-syncsafe sizes are not extracted rather than
    // extracted wrong (see track::id3_tag_frames).
    let (version, tag) = crate::track::id3_tag_frames(head)?;
    let mut unsynced: Option<Lyrics> = None;
    let mut at = 0usize;
    while at + 10 <= tag.len() {
        let id = &tag[at..at + 4];
        if id[0] == 0 {
            break;
        }
        let Some(size) = crate::track::id3_frame_size(version, &tag[at + 4..at + 8]) else {
            break;
        };
        let Some(body) = tag.get(at + 10..at + 10 + size) else {
            break;
        };
        if id == b"SYLT"
            && body.len() > 6
            && crate::track::id3_frame_body_plain(version, tag[at + 8], tag[at + 9])
        {
            // encoding, language(3), timestamp format,
            // content type, description, then
            // (text, u32 timestamp) entries. An unknown
            // encoding or timestamp format is not SYLT we
            // can read: returning its text unsynced shadowed
            // a real USLT sheet with a guess.
            let encoding = body[0];
            let timestamp_format = body[4];
            if encoding > 3 || !matches!(timestamp_format, 1 | 2) {
                at += 10 + size;
                continue;
            }
            if let Some(mut pos) = id3_skip_description(encoding, body, 6) {
                let mut lines = Vec::new();
                let mut truncated = false;
                let mut dropped_lines = 0usize;
                while pos < body.len() {
                    let Some(text_end) = id3_skip_description(encoding, body, pos) else {
                        break;
                    };
                    // text_end is just past the terminator.
                    let term = if encoding == 1 || encoding == 2 { 2 } else { 1 };
                    let (text, text_capped) =
                        id3_text(encoding, &body[pos..text_end.saturating_sub(term)]);
                    truncated |= text_capped;
                    let Some(ts) = body
                        .get(text_end..text_end + 4)
                        .map(|b| u32::from_be_bytes(b.try_into().unwrap()))
                    else {
                        break;
                    };
                    pos = text_end + 4;
                    if !text.trim().is_empty() && lines.len() >= MAX_LYRIC_LINES {
                        truncated = true;
                        dropped_lines += 1;
                    } else if !text.trim().is_empty() {
                        let (text, capped) = cap_chars_capped(text.trim(), MAX_LYRIC_TEXT_CHARS);
                        truncated |= capped;
                        lines.push(LyricLine {
                            // Format 2 = milliseconds. Format 1
                            // (MPEG frames) has no exact rate
                            // here, so those lines stay unsynced
                            // in order rather than guessed.
                            at_secs: (timestamp_format == 2).then(|| ts as f64 / 1000.0),
                            text,
                        });
                    }
                }
                if !lines.is_empty() {
                    if timestamp_format == 2 {
                        lines.sort_by(|a, b| {
                            a.at_secs
                                .unwrap_or(f64::INFINITY)
                                .total_cmp(&b.at_secs.unwrap_or(f64::INFINITY))
                        });
                    }
                    return Some(Lyrics {
                        lines,
                        truncated,
                        dropped_lines,
                        ..Lyrics::default()
                    });
                }
            }
        }
        if id == b"USLT"
            && body.len() > 4
            && unsynced.is_none()
            && crate::track::id3_frame_body_plain(version, tag[at + 8], tag[at + 9])
        {
            let encoding = body[0];
            if encoding > 3 {
                at += 10 + size;
                continue;
            }
            if let Some(start) = id3_skip_description(encoding, body, 4) {
                let (text, capped) = id3_text(encoding, &body[start..]);
                let mut lyrics = parse_lrc(&text);
                lyrics.truncated |= capped;
                if !lyrics.lines.is_empty() {
                    unsynced = Some(lyrics);
                }
            }
        }
        at += 10 + size;
    }
    unsynced
}

fn flac_lyrics(head: &[u8]) -> Option<Lyrics> {
    let mut at = 4usize;
    while at + 4 <= head.len() {
        let last = head[at] & 0x80 != 0;
        let block_type = head[at] & 0x7f;
        let len = ((head[at + 1] as usize) << 16)
            | ((head[at + 2] as usize) << 8)
            | head[at + 3] as usize;
        let body = head.get(at + 4..at + 4 + len)?;
        if block_type == 4 {
            // Vorbis comment: vendor, count, KEY=value entries.
            let mut pos = 0usize;
            fn take<'a>(body: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
                let len = u32::from_le_bytes(body.get(*pos..*pos + 4)?.try_into().ok()?) as usize;
                *pos += 4;
                let out = body.get(*pos..*pos + len)?;
                *pos += len;
                Some(out)
            }
            take(body, &mut pos)?;
            let count = u32::from_le_bytes(body.get(pos..pos + 4)?.try_into().ok()?) as usize;
            pos += 4;
            // The count cap bounds scanning; an entry that
            // is actually present early still counts even
            // when the claimed count is a flood.
            for _ in 0..count.min(4096) {
                let entry = take(body, &mut pos)?;
                let entry = String::from_utf8_lossy(entry);
                if let Some((key, value)) = entry.split_once('=') {
                    if matches!(
                        key.to_ascii_uppercase().as_str(),
                        "LYRICS" | "UNSYNCEDLYRICS" | "UNSYNCED LYRICS"
                    ) {
                        let (value, capped) = cap_chars_capped(value, MAX_EMBEDDED_LYRICS_CHARS);
                        let mut lyrics = parse_lrc(&value);
                        lyrics.truncated |= capped;
                        if !lyrics.lines.is_empty() {
                            return Some(lyrics);
                        }
                    }
                }
            }
            return None;
        }
        if last {
            break;
        }
        at += 4 + len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lrc_synced_multi_stamp_offset_and_metadata() {
        let l = parse_lrc("[ti:Song]\n[ar:Band]\n[offset:+500]\n[00:01.00]first\n[00:03.50][00:10.00]chorus\nplain line\n[99:99.99]bad stamp stays text\n");
        assert_eq!(l.title.as_deref(), Some("Song"));
        assert_eq!(l.artist.as_deref(), Some("Band"));
        assert!(l.is_synced());
        assert_eq!(l.lines[0].at_secs, Some(1.5));
        assert_eq!(l.active_index(4.2), Some(1));
        assert_eq!(l.active_index(0.5), None);
        assert!(l.lines.iter().filter(|x| x.text == "chorus").count() == 2);
    }
    #[test]
    fn plain_text_sheet_keeps_order() {
        let l = parse_lrc("one\ntwo\nthree\n");
        assert!(!l.is_synced());
        assert_eq!(l.lines[1].text, "two");
        assert_eq!(l.active_index(100.0), None);
    }

    fn id3_with_frames(frames: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let mut tag = Vec::new();
        for (id, body) in frames {
            tag.extend_from_slice(*id);
            tag.extend_from_slice(&(body.len() as u32).to_be_bytes());
            tag.extend_from_slice(&[0, 0]);
            tag.extend_from_slice(body);
        }
        let mut out = b"ID3\x03\x00\x00".to_vec();
        let size = tag.len();
        out.extend_from_slice(&[
            ((size >> 21) & 0x7f) as u8,
            ((size >> 14) & 0x7f) as u8,
            ((size >> 7) & 0x7f) as u8,
            (size & 0x7f) as u8,
        ]);
        out.extend_from_slice(&tag);
        out
    }

    #[test]
    fn embedded_id3_uslt_and_sylt() {
        // USLT UTF-8 with LRC stamps inside.
        let mut uslt = vec![3u8];
        uslt.extend_from_slice(b"eng\0");
        uslt.extend_from_slice(b"[00:01.00]first\n[00:02.50]second");
        let head = id3_with_frames(&[(b"USLT", &uslt)]);
        let lyrics = embedded_from_bytes(&head).unwrap();
        assert!(lyrics.is_synced());
        assert_eq!(lyrics.lines[0].text, "first");
        assert_eq!(lyrics.lines[1].at_secs, Some(2.5));

        // SYLT millisecond entries win over USLT.
        let mut sylt = vec![3u8];
        sylt.extend_from_slice(b"eng");
        sylt.push(2); // timestamp format: ms
        sylt.push(1); // content type: lyrics
        sylt.push(0); // empty description
        sylt.extend_from_slice(b"hello\0");
        sylt.extend_from_slice(&1500u32.to_be_bytes());
        sylt.extend_from_slice(b"world\0");
        sylt.extend_from_slice(&3000u32.to_be_bytes());
        let head = id3_with_frames(&[(b"USLT", &uslt), (b"SYLT", &sylt)]);
        let lyrics = embedded_from_bytes(&head).unwrap();
        assert_eq!(lyrics.lines.len(), 2);
        assert_eq!(lyrics.lines[0].at_secs, Some(1.5));
        assert_eq!(lyrics.lines[1].text, "world");
        assert_eq!(lyrics.active_index(2.0), Some(0));

        // UTF-16 USLT.
        let mut uslt16 = vec![1u8];
        uslt16.extend_from_slice(b"eng");
        uslt16.extend_from_slice(&[0xFF, 0xFE, 0, 0]); // BOM + desc terminator
        for unit in "caf\u{e9} line".encode_utf16() {
            uslt16.extend_from_slice(&unit.to_le_bytes());
        }
        let head = id3_with_frames(&[(b"USLT", &uslt16)]);
        let lyrics = embedded_from_bytes(&head).unwrap();
        assert_eq!(lyrics.lines[0].text, "caf\u{e9} line");
    }

    #[test]
    fn embedded_flac_vorbis_comment_lyrics() {
        let mut comment = Vec::new();
        comment.extend_from_slice(&6u32.to_le_bytes());
        comment.extend_from_slice(b"vendor");
        comment.extend_from_slice(&2u32.to_le_bytes());
        let title = b"TITLE=Song";
        comment.extend_from_slice(&(title.len() as u32).to_le_bytes());
        comment.extend_from_slice(title);
        let lyr = b"LYRICS=[00:00.50]la la\nplain tail";
        comment.extend_from_slice(&(lyr.len() as u32).to_le_bytes());
        comment.extend_from_slice(lyr);
        let mut head = b"fLaC".to_vec();
        // STREAMINFO block (34 zero bytes), then comment (last).
        head.push(0x00);
        head.extend_from_slice(&[0, 0, 34]);
        head.extend_from_slice(&[0u8; 34]);
        head.push(0x84);
        let len = comment.len();
        head.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        head.extend_from_slice(&comment);
        let lyrics = embedded_from_bytes(&head).unwrap();
        assert!(lyrics.is_synced());
        assert_eq!(lyrics.lines[0].text, "la la");
        assert_eq!(lyrics.lines[0].at_secs, Some(0.5));
    }

    #[test]
    fn proof_embedded_lyrics_hostile_containers() {
        // ID3v2.2 uses 6-byte frame headers; parsing it with
        // the v2.3+ 10-byte layout invents frames. Refuse
        // honestly instead of extracting garbage.
        let mut uslt = vec![3u8];
        uslt.extend_from_slice(b"eng\0");
        uslt.extend_from_slice(b"should not extract");
        let mut head = id3_with_frames(&[(b"USLT", &uslt)]);
        head[3] = 2; // claim v2.2
        assert!(embedded_from_bytes(&head).is_none());
        // FLAC comment claiming a huge entry count still
        // yields a LYRICS entry that is actually present
        // early; the count cap bounds scanning, not validity.
        let mut comment = Vec::new();
        comment.extend_from_slice(&0u32.to_le_bytes());
        comment.extend_from_slice(&5000u32.to_le_bytes());
        let lyr = b"LYRICS=early line";
        comment.extend_from_slice(&(lyr.len() as u32).to_le_bytes());
        comment.extend_from_slice(lyr);
        let mut head = b"fLaC".to_vec();
        head.push(0x84);
        let len = comment.len();
        head.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        head.extend_from_slice(&comment);
        let lyrics = embedded_from_bytes(&head).expect("early LYRICS entry");
        assert_eq!(lyrics.lines[0].text, "early line");
    }

    #[test]
    fn proof4_lyric_caps_are_signalled_not_silent() {
        // Line cap: excess lines counted, sheet not complete.
        let mut text = String::new();
        for i in 0..MAX_LYRIC_LINES + 5 {
            text.push_str(&format!("line {i}\n"));
        }
        let l = parse_lrc(&text);
        assert_eq!(l.lines.len(), MAX_LYRIC_LINES);
        assert!(l.truncated, "capped lyric sheet must say so");
        assert_eq!(l.dropped_lines, 5);
        assert!(l.truncation_notice().is_some());
        // Exact cap is complete.
        let text = "x\n".repeat(MAX_LYRIC_LINES);
        let l = parse_lrc(&text);
        assert!(!l.truncated, "exact cap is not truncation");
        assert_eq!(l.dropped_lines, 0);
        assert_eq!(l.truncation_notice(), None);
        // Stamp flood on one line: excess stamps are dropped
        // synced lines, counted.
        let mut line = String::new();
        for i in 0..MAX_STAMPS_PER_LINE + 3 {
            line.push_str(&format!("[00:{:02}.00]", i % 60));
        }
        line.push_str("chorus\n");
        let l = parse_lrc(&line);
        assert_eq!(l.lines.len(), MAX_STAMPS_PER_LINE);
        assert!(l.truncated);
        assert_eq!(l.dropped_lines, 3);
        // Overlong line text is capped and signalled.
        let l = parse_lrc(&"y".repeat(MAX_LYRIC_TEXT_CHARS + 1));
        assert!(l.truncated, "capped lyric text must say so");
    }

    #[test]
    fn sidecar_candidates_same_stem() {
        let c = sidecar_candidates(Path::new("/m/song.flac"));
        assert_eq!(c[0], PathBuf::from("/m/song.lrc"));
        assert_eq!(c[1], PathBuf::from("/m/song.txt"));
    }

    #[test]
    fn proof12_unknown_bracket_tags_are_lyric_text() {
        // Only known ID tags ([ti:], [ar:], [offset:]...) and
        // timestamps are metadata. An unknown bracket at line
        // start is lyric text: consuming it silently deleted
        // section markers and malformed-stamp lines.
        let l = parse_lrc(
            "[ti:Song]\n[Chorus]\n[00:01.00][Verse] sing\n[foo:bar] hum\n[00:99.00] bad stamp\n",
        );
        assert_eq!(l.title.as_deref(), Some("Song"));
        let texts: Vec<_> = l.lines.iter().map(|x| x.text.as_str()).collect();
        assert_eq!(
            texts,
            [
                "[Verse] sing",
                "[Chorus]",
                "[foo:bar] hum",
                "[00:99.00] bad stamp"
            ],
            "{:?}",
            l.lines
        );
        // Raw-line scan cap: content past the cap signals
        // truncation even when the first line past it is
        // blank (only that one line was checked before).
        let mut text = "x\n".repeat(MAX_LYRIC_LINES * 2);
        text.push_str("\nlate line\n");
        let l = parse_lrc(&text);
        assert!(l.truncated, "late content past scan cap not signalled");
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_bom_lrc_is_synced() {
        let lyrics = parse_lrc("\u{feff}[ti:Song]\n[00:01.00]hello\n[00:02.00]world\n");
        assert_eq!(lyrics.title.as_deref(), Some("Song"));
        assert!(
            lyrics.is_synced(),
            "BOM defeated first stamps: {:?}",
            lyrics.lines
        );
        assert_eq!(lyrics.lines[0].text, "hello");
    }

    #[test]
    fn proof19_malformed_offset_and_empty_meta_do_not_erase_valid() {
        let lyrics =
            parse_lrc("[ti:Song]\n[ti:]\n[offset:+5000]\n[offset:junk]\n[00:10.00]hello\n");
        assert_eq!(lyrics.title.as_deref(), Some("Song"));
        assert_eq!(lyrics.offset_ms, 5000);
        assert_eq!(lyrics.lines[0].at_secs, Some(15.0));
    }

    #[test]
    fn proof19_active_index_unsorted_and_nonfinite() {
        let lyrics = Lyrics {
            lines: vec![
                LyricLine {
                    at_secs: Some(30.0),
                    text: "late".into(),
                },
                LyricLine {
                    at_secs: Some(f64::NAN),
                    text: "nan".into(),
                },
                LyricLine {
                    at_secs: Some(10.0),
                    text: "early".into(),
                },
                LyricLine {
                    at_secs: Some(20.0),
                    text: "mid".into(),
                },
            ],
            ..Lyrics::default()
        };
        assert_eq!(lyrics.active_index(25.0), Some(3));
        assert_eq!(lyrics.active_index(f64::NAN), None);
        assert_eq!(lyrics.active_index(5.0), None);
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    fn id3(frames: &[(&[u8; 4], &[u8])], version: u8) -> Vec<u8> {
        let mut tag = Vec::new();
        for (id, body) in frames {
            tag.extend_from_slice(*id);
            tag.extend_from_slice(&(body.len() as u32).to_be_bytes());
            tag.extend_from_slice(&[0, 0]);
            tag.extend_from_slice(body);
        }
        let mut out = vec![b'I', b'D', b'3', version, 0, 0];
        let size = tag.len();
        out.extend_from_slice(&[
            ((size >> 21) & 0x7f) as u8,
            ((size >> 14) & 0x7f) as u8,
            ((size >> 7) & 0x7f) as u8,
            (size & 0x7f) as u8,
        ]);
        out.extend_from_slice(&tag);
        out
    }
    fn uslt() -> Vec<u8> {
        let mut v = vec![3u8];
        v.extend_from_slice(b"eng\0[00:01.00]uslt line");
        v
    }
    fn sylt(encoding: u8, format: u8) -> Vec<u8> {
        let mut v = vec![encoding];
        v.extend_from_slice(b"eng");
        v.push(format);
        v.push(1);
        v.push(0);
        v.extend_from_slice(b"sylt line\0");
        v.extend_from_slice(&1500u32.to_be_bytes());
        v
    }
    #[test]
    fn proof21_invalid_sylt_does_not_shadow_uslt_or_fabricate() {
        // Timestamp format 9 / encoding 9 are not SYLT we can
        // read; returning its text unsynced shadowed the real
        // USLT sheet and presented a guess as the lyrics.
        for (enc, fmt) in [(3u8, 9u8), (9, 2), (3, 0)] {
            let head = id3(&[(b"USLT", &uslt()), (b"SYLT", &sylt(enc, fmt))], 3);
            let lyrics = embedded_from_bytes(&head).expect("USLT fallback");
            assert_eq!(lyrics.lines[0].text, "uslt line", "enc {enc} fmt {fmt}");
            assert_eq!(lyrics.lines[0].at_secs, Some(1.0));
        }
        // Unknown ID3 major version is not v2.4 by default.
        let head = id3(&[(b"USLT", &uslt())], 5);
        assert!(embedded_from_bytes(&head).is_none());
        // Valid SYLT (format 1 = MPEG frames, unsynced order)
        // still extracts.
        let head = id3(&[(b"SYLT", &sylt(3, 1))], 3);
        let lyrics = embedded_from_bytes(&head).expect("format-1 SYLT");
        assert_eq!(lyrics.lines[0].text, "sylt line");
        assert_eq!(lyrics.lines[0].at_secs, None);
    }
}

/// #758 mutation sweep: truncation at every byte (cuts inside
/// multibyte chars), seeded byte flips, defined outcomes for
/// out-of-range/negative/overlapping stamps and offsets, and a
/// 10k-line sheet. Deterministic: in-test xorshift PRNG, no
/// clock, no I/O.
#[cfg(test)]
mod mutation758_tests {
    use super::*;

    const LRC_SEED: &str = "\u{feff}[ti:Şarkı 🎵]\n[ar:Grup]\n[offset:-250]\n\
                            [00:01.00]ilk satır\n[00:03.50][00:10.00]nakarat — çığ\n\
                            [Chorus]\n[00:02.25]araya giren\nplain düz satır\n\
                            [99:59.99]son\n[00:99.00]bozuk damga\n";

    struct XorShift(u64);
    impl XorShift {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// Latest stamp the parser accepts plus the widest offset.
    const MAX_AT_SECS: f64 = 599.0 * 60.0 + 60.0 + 60.0;

    fn assert_lyrics_sane(l: &Lyrics, ctx: &str) {
        assert!(l.lines.len() <= MAX_LYRIC_LINES, "{ctx}");
        assert!(l.dropped_lines == 0 || l.truncated, "{ctx}");
        assert!((-60_000..=60_000).contains(&l.offset_ms), "{ctx}");
        for meta in [&l.title, &l.artist].into_iter().flatten() {
            assert!(meta.chars().count() <= MAX_LYRIC_META_CHARS, "{ctx}");
        }
        for line in &l.lines {
            assert!(line.text.chars().count() <= MAX_LYRIC_TEXT_CHARS, "{ctx}");
            if let Some(t) = line.at_secs {
                assert!(
                    t.is_finite() && (0.0..MAX_AT_SECS).contains(&t),
                    "{ctx}: {t}"
                );
            }
        }
        if l.is_synced() {
            // Synced lines sorted by time, unsynced after.
            let key = |x: &LyricLine| x.at_secs.unwrap_or(f64::INFINITY);
            assert!(
                l.lines.windows(2).all(|w| key(&w[0]) <= key(&w[1])),
                "{ctx}: unsorted"
            );
        }
        for pos in [-1.0, 0.0, 1.0, 3.6, 600.0, 1e9, f64::NAN, f64::NEG_INFINITY] {
            if let Some(i) = l.active_index(pos) {
                let t = l.lines[i].at_secs.expect("active line is synced");
                assert!(t <= pos, "{ctx}: pos {pos} line {t}");
            }
        }
    }

    #[test]
    fn every_byte_truncation_never_panics_and_stays_sane() {
        let bytes = LRC_SEED.as_bytes();
        for n in 0..=bytes.len() {
            let lossy = String::from_utf8_lossy(&bytes[..n]);
            assert_lyrics_sane(&parse_lrc(&lossy), &format!("cut {n}"));
            if let Some(prefix) = LRC_SEED.get(..n) {
                assert_lyrics_sane(&parse_lrc(prefix), &format!("str cut {n}"));
            }
        }
    }

    #[test]
    fn seeded_byte_flips_never_panic_and_stay_sane() {
        let mut rng = XorShift(0x7580_1e1c_5eed_0002);
        for round in 0..2000 {
            let mut m = LRC_SEED.as_bytes().to_vec();
            for _ in 0..1 + rng.below(4) {
                let at = rng.below(m.len());
                m[at] = match rng.below(6) {
                    0 => m[at] ^ (1 << rng.below(8)),
                    1 => {
                        let set = b"[]:.-+\n\r";
                        set[rng.below(set.len())]
                    }
                    2 => b'0' + rng.below(10) as u8,
                    3 => 0xE2,
                    4 => 0x80 | rng.below(64) as u8,
                    _ => rng.next() as u8,
                };
            }
            let text = String::from_utf8_lossy(&m);
            assert_lyrics_sane(&parse_lrc(&text), &format!("flip round {round}"));
        }
    }

    #[test]
    fn out_of_range_and_negative_stamps_are_lyric_text() {
        // In range: the last accepted minute/second.
        let l = parse_lrc("[599:59.99]last\n");
        assert_eq!(l.lines[0].at_secs, Some(599.0 * 60.0 + 59.99));
        // Out of range, negative, signed or overflowing stamps
        // are not stamps: the line stays, unsynced, verbatim.
        for bad in [
            "[600:00.00]x",
            "[-01:00.00]x",
            "[+01:00.00]x",
            "[00:60.00]x",
            "[99999999999999999999999:00.00]x",
            "[00:-1.00]x",
        ] {
            let l = parse_lrc(bad);
            assert!(!l.is_synced(), "{bad}: {:?}", l.lines);
            assert_eq!(l.lines.len(), 1, "{bad}");
            assert_eq!(l.lines[0].text, bad);
            assert!(!l.truncated, "{bad}: text, not a dropped line");
        }
    }

    #[test]
    fn offsets_clamp_with_defined_outcome() {
        // A negative offset that would move a stamp before the
        // track start pins it at 0, never a negative time.
        let l = parse_lrc("[offset:-5000]\n[00:02.00]early\n[00:10.00]late\n");
        assert_eq!(l.offset_ms, -5000);
        assert_eq!(l.lines[0].at_secs, Some(0.0));
        assert_eq!(l.lines[1].at_secs, Some(5.0));
        // Overlong magnitudes clamp to ±60 s, both signs.
        let digits = "9".repeat(40);
        let l = parse_lrc(&format!("[offset:+{digits}]\n[00:01.00]a\n"));
        assert_eq!(l.offset_ms, 60_000);
        assert_eq!(l.lines[0].at_secs, Some(61.0));
        let l = parse_lrc(&format!("[offset:-{digits}]\n[00:01.00]a\n"));
        assert_eq!(l.offset_ms, -60_000);
        assert_eq!(l.lines[0].at_secs, Some(0.0));
    }

    #[test]
    fn overlapping_and_unordered_stamps_have_defined_order() {
        // Duplicate stamps keep file order (stable sort); on a
        // tie the later line is active. Unordered stamps sort.
        let l = parse_lrc("[00:05.00]b\n[00:01.00]a\n[00:05.00]c\n[00:05.00][00:01.00]d\n");
        let got: Vec<_> = l
            .lines
            .iter()
            .map(|x| (x.at_secs.unwrap(), x.text.as_str()))
            .collect();
        assert_eq!(
            got,
            [(1.0, "a"), (1.0, "d"), (5.0, "b"), (5.0, "c"), (5.0, "d")]
        );
        assert_eq!(l.active_index(5.0), Some(4));
        assert_eq!(l.active_index(4.99), Some(1));
        assert_eq!(l.active_index(0.99), None);
    }

    #[test]
    fn ten_thousand_line_sheet_is_capped_with_exact_count() {
        // Memory is bounded by MAX_LYRIC_LINES retained lines
        // of at most MAX_LYRIC_TEXT_CHARS each (sidecars are
        // also byte-capped on read). A 10k-line sheet keeps
        // the first 2000 lines in time order and reports the
        // exact number it dropped.
        const N: usize = 10_000;
        let mut text = String::new();
        for i in 0..N {
            text.push_str(&format!(
                "[{:02}:{:02}.{:02}]line {i}\n",
                i / 6000,
                i / 100 % 60,
                i % 100
            ));
        }
        let l = parse_lrc(&text);
        assert_eq!(l.lines.len(), MAX_LYRIC_LINES);
        assert_eq!(l.lines[0].text, "line 0");
        assert_eq!(l.lines[MAX_LYRIC_LINES - 1].text, "line 1999");
        assert!(l.truncated);
        assert_eq!(l.dropped_lines, N - MAX_LYRIC_LINES);
        let notice = l.truncation_notice().expect("notice");
        assert!(notice.contains("8000 line(s) dropped"), "{notice}");
        assert_lyrics_sane(&l, "10k");
    }
}

#[cfg(test)]
mod proof178_tests {
    use super::*;

    #[test]
    fn proof178_lyrics_differing_duplicate_meta_poisons() {
        // Differing duplicate [ti:]/[offset:] were last-wins:
        // the presented title and every stamp shift depended
        // on which duplicate a reader honours. Poison the
        // field (no title, no shift) and do not let a third
        // tag remint it; identical duplicates are unambiguous.
        let l = parse_lrc(
            "[ti:Song]\n[ti:Other]\n[ti:Song]\n[ar:Band]\n[ar:Band]\n\
             [offset:+1000]\n[offset:-1000]\n[offset:+1000]\n[00:10.00]hello\n",
        );
        assert_eq!(l.title, None, "differing duplicate title presented");
        assert_eq!(l.artist.as_deref(), Some("Band"));
        assert_eq!(l.offset_ms, 0, "differing duplicate offset applied");
        assert_eq!(l.lines[0].at_secs, Some(10.0));
        // Duplicate detection is case-insensitive like the
        // tag names themselves.
        let l = parse_lrc("[TI:Song]\n[ti:Other]\n[00:01.00]hello\n");
        assert_eq!(l.title, None);
        // Identical duplicate offset keeps applying, and an
        // empty/malformed duplicate is still no value, not a
        // differing one (existing pin).
        let l = parse_lrc("[ti:Song]\n[ti:]\n[offset:+1000]\n[offset:+1000]\n[00:10.00]hello\n");
        assert_eq!(l.title.as_deref(), Some("Song"));
        assert_eq!(l.offset_ms, 1000);
        assert_eq!(l.lines[0].at_secs, Some(11.0));
    }
}

#[cfg(test)]
mod proof218b_tests {
    use super::*;

    fn id3_uslt(version: u8, header_flags: u8, frame_format_flags: u8) -> Vec<u8> {
        let mut body = vec![3u8];
        body.extend_from_slice(b"eng\0");
        body.extend_from_slice(b"hello lyric");
        let mut tag = Vec::new();
        tag.extend_from_slice(b"USLT");
        if version >= 4 {
            let size = body.len();
            tag.extend_from_slice(&[
                ((size >> 21) & 0x7f) as u8,
                ((size >> 14) & 0x7f) as u8,
                ((size >> 7) & 0x7f) as u8,
                (size & 0x7f) as u8,
            ]);
        } else {
            tag.extend_from_slice(&(body.len() as u32).to_be_bytes());
        }
        tag.extend_from_slice(&[0, frame_format_flags]);
        tag.extend_from_slice(&body);
        let mut head = b"ID3".to_vec();
        head.extend_from_slice(&[version, 0, header_flags]);
        let total = tag.len();
        head.extend_from_slice(&[
            ((total >> 21) & 0x7f) as u8,
            ((total >> 14) & 0x7f) as u8,
            ((total >> 7) & 0x7f) as u8,
            (total & 0x7f) as u8,
        ]);
        head.extend_from_slice(&tag);
        head
    }

    #[test]
    fn proof218b_id3_lyrics_refuse_unreadable_layouts() {
        // Honest tag still extracts.
        let lyrics = embedded_from_bytes(&id3_uslt(3, 0, 0)).unwrap();
        assert_eq!(lyrics.lines[0].text, "hello lyric");
        // Unsynchronisation / extended-header layouts and
        // compressed/encrypted/grouped frames are not the
        // plain layout parsed here: no invented lyrics.
        for (version, header_flags, format) in [
            (3u8, 0x80u8, 0u8),
            (3, 0x40, 0),
            (3, 0x01, 0),
            (3, 0, 0x80),
            (3, 0, 0x40),
            (4, 0, 0x08),
            (4, 0, 0x02),
        ] {
            assert!(
                embedded_from_bytes(&id3_uslt(version, header_flags, format)).is_none(),
                "v{version} header {header_flags:#04x} format {format:#04x}"
            );
        }
    }
}

#[cfg(test)]
mod proof221b_tests {
    use super::*;

    fn syncsafe(size: usize) -> [u8; 4] {
        [
            ((size >> 21) & 0x7f) as u8,
            ((size >> 14) & 0x7f) as u8,
            ((size >> 7) & 0x7f) as u8,
            (size & 0x7f) as u8,
        ]
    }
    fn frame(version: u8, id: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = id.to_vec();
        if version >= 4 {
            out.extend_from_slice(&syncsafe(body.len()));
        } else {
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        }
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(body);
        out
    }
    fn tag(version: u8, flags: u8, body: &[u8]) -> Vec<u8> {
        let mut out = b"ID3".to_vec();
        out.extend_from_slice(&[version, 0, flags]);
        out.extend_from_slice(&syncsafe(body.len()));
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn proof221b_id3_unsync_extended_lyrics() {
        // v2.3 unsynchronised USLT: Latin-1 text carrying
        // FF E0 is stored FF 00 E0 and must decode exactly.
        let mut body = vec![0u8];
        body.extend_from_slice(b"eng\0");
        body.extend_from_slice(b"a\xff\x00\xe0b");
        // Frame size states the decoded size, one less than
        // the encoded body above.
        let decoded_len = body.len() - 1;
        let mut raw = b"USLT".to_vec();
        raw.extend_from_slice(&(decoded_len as u32).to_be_bytes());
        raw.extend_from_slice(&[0, 0]);
        raw.extend_from_slice(&body);
        let lyrics = embedded_from_bytes(&tag(3, 0x80, &raw)).expect("unsync USLT");
        assert_eq!(lyrics.lines[0].text, "a\u{ff}\u{e0}b");
        // v2.4 extended header before USLT.
        let mut uslt = vec![3u8];
        uslt.extend_from_slice(b"eng\0hello lyric");
        let mut body = vec![0, 0, 0, 6, 1, 0];
        body.extend_from_slice(&frame(4, b"USLT", &uslt));
        let lyrics = embedded_from_bytes(&tag(4, 0x40, &body)).expect("ext USLT");
        assert_eq!(lyrics.lines[0].text, "hello lyric");
        // Unknown USLT text encoding is not Latin-1 by
        // default (SYLT already refuses it).
        let mut uslt = vec![9u8];
        uslt.extend_from_slice(b"eng\0hello lyric");
        assert!(embedded_from_bytes(&tag(3, 0, &frame(3, b"USLT", &uslt))).is_none());
    }
}

#[cfg(test)]
mod proof222b_tests {
    use super::*;

    fn syncsafe(size: usize) -> [u8; 4] {
        [
            ((size >> 21) & 0x7f) as u8,
            ((size >> 14) & 0x7f) as u8,
            ((size >> 7) & 0x7f) as u8,
            (size & 0x7f) as u8,
        ]
    }
    fn frame(version: u8, id: &[u8; 4], format: u8, body: &[u8]) -> Vec<u8> {
        let mut out = id.to_vec();
        if version >= 4 {
            out.extend_from_slice(&syncsafe(body.len()));
        } else {
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        }
        out.extend_from_slice(&[0, format]);
        out.extend_from_slice(body);
        out
    }
    fn tag(version: u8, flags: u8, body: &[u8]) -> Vec<u8> {
        let mut out = b"ID3".to_vec();
        out.extend_from_slice(&[version, 0, flags]);
        out.extend_from_slice(&syncsafe(body.len()));
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn proof222b_id3_grouped_and_v22_lyrics() {
        let mut uslt = vec![3u8];
        uslt.extend_from_slice(b"eng\0hello lyric");
        // Grouping identity prefix: stripped, lyrics read.
        let mut grouped = vec![5u8];
        grouped.extend_from_slice(&uslt);
        let head = tag(3, 0, &frame(3, b"USLT", 0x20, &grouped));
        let lyrics = embedded_from_bytes(&head).expect("grouped USLT");
        assert_eq!(lyrics.lines[0].text, "hello lyric");
        // Compressed USLT is skipped; a later plain one wins.
        let mut body = frame(3, b"USLT", 0x80, &uslt);
        let mut real = vec![3u8];
        real.extend_from_slice(b"eng\0real lyric");
        body.extend_from_slice(&frame(3, b"USLT", 0, &real));
        let lyrics = embedded_from_bytes(&tag(3, 0, &body)).expect("plain USLT");
        assert_eq!(lyrics.lines[0].text, "real lyric");
        // v2.2 ULT (6-byte frame header) reaches lyrics too.
        let mut ult = vec![0u8];
        ult.extend_from_slice(b"eng\0v22 lyric");
        let mut raw = b"ULT".to_vec();
        raw.extend_from_slice(&[
            ((ult.len() >> 16) & 0xff) as u8,
            ((ult.len() >> 8) & 0xff) as u8,
            (ult.len() & 0xff) as u8,
        ]);
        raw.extend_from_slice(&ult);
        let lyrics = embedded_from_bytes(&tag(2, 0, &raw)).expect("v2.2 ULT");
        assert_eq!(lyrics.lines[0].text, "v22 lyric");
    }
}

#[cfg(test)]
mod proof223b_tests {
    use super::*;

    fn syncsafe(size: usize) -> [u8; 4] {
        [
            ((size >> 21) & 0x7f) as u8,
            ((size >> 14) & 0x7f) as u8,
            ((size >> 7) & 0x7f) as u8,
            (size & 0x7f) as u8,
        ]
    }
    fn frame(version: u8, id: &[u8; 4], format: u8, body: &[u8]) -> Vec<u8> {
        let mut out = id.to_vec();
        if version >= 4 {
            out.extend_from_slice(&syncsafe(body.len()));
        } else {
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        }
        out.extend_from_slice(&[0, format]);
        out.extend_from_slice(body);
        out
    }
    fn tag(version: u8, flags: u8, body: &[u8]) -> Vec<u8> {
        let mut out = b"ID3".to_vec();
        out.extend_from_slice(&[version, 0, flags]);
        out.extend_from_slice(&syncsafe(body.len()));
        out.extend_from_slice(body);
        out
    }
    fn adler32(data: &[u8]) -> u32 {
        let (mut a, mut b) = (1u32, 0u32);
        for &byte in data {
            a = (a + byte as u32) % 65521;
            b = (b + a) % 65521;
        }
        (b << 16) | a
    }
    fn zlib(plain: &[u8]) -> Vec<u8> {
        let mut out = vec![0x78, 0x9C];
        out.extend_from_slice(&crabby_core::archive::deflate(plain));
        out.extend_from_slice(&adler32(plain).to_be_bytes());
        out
    }

    #[test]
    fn proof223b_id3_grouping_dli_and_compressed_lyrics() {
        let mut uslt = vec![3u8];
        uslt.extend_from_slice(b"eng\0hello lyric");
        // v2.4 grouping + DLI combined prefixes.
        let mut body = vec![5u8];
        body.extend_from_slice(&syncsafe(uslt.len()));
        body.extend_from_slice(&uslt);
        let head = tag(4, 0, &frame(4, b"USLT", 0x41, &body));
        let lyrics = embedded_from_bytes(&head).expect("grouped DLI USLT");
        assert_eq!(lyrics.lines[0].text, "hello lyric");
        // v2.3 compressed USLT (decompressed size + zlib).
        let mut body = (uslt.len() as u32).to_be_bytes().to_vec();
        body.extend_from_slice(&zlib(&uslt));
        let head = tag(3, 0, &frame(3, b"USLT", 0x80, &body));
        let lyrics = embedded_from_bytes(&head).expect("compressed USLT");
        assert_eq!(lyrics.lines[0].text, "hello lyric");
        // v2.4 grouping + compression + DLI.
        let mut body = vec![5u8];
        body.extend_from_slice(&syncsafe(uslt.len()));
        body.extend_from_slice(&zlib(&uslt));
        let head = tag(4, 0, &frame(4, b"USLT", 0x49, &body));
        let lyrics = embedded_from_bytes(&head).expect("grouped compressed USLT");
        assert_eq!(lyrics.lines[0].text, "hello lyric");
        // Encrypted + compressed USLT is never decoded; a
        // later plain USLT wins.
        let mut body = (uslt.len() as u32).to_be_bytes().to_vec();
        body.push(1); // encryption method
        body.extend_from_slice(&zlib(&uslt));
        let mut frames = frame(3, b"USLT", 0xC0, &body);
        let mut real = vec![3u8];
        real.extend_from_slice(b"eng\0real lyric");
        frames.extend_from_slice(&frame(3, b"USLT", 0, &real));
        let lyrics = embedded_from_bytes(&tag(3, 0, &frames)).expect("plain USLT");
        assert_eq!(lyrics.lines[0].text, "real lyric");
    }
}
