//! Track model, media-kind classification, and metadata extraction.
//!
//! Tag parsing reuses the explorer's own preview parsers
//! (`crabby_core::preview::parse_id3v2` / `parse_flac`, read-only).
//! Duration is the one field those parsers do not surface, so this
//! module adds small, defensive, spec-based duration readers of its
//! own: ID3 `TLEN`, FLAC STREAMINFO (total samples / sample rate),
//! WAV RIFF (`data` size / byte rate), Ogg final granule (via
//! [`crate::ogg`], which also supplies Vorbis-comment/OpusTags
//! tags), and MP4/M4A via [`crate::mp4`] (`ilst` metadata,
//! cover art, `mvhd`/track duration; the path probe
//! seek-walks top-level boxes so moov-at-end files probe
//! past the head window). Truncated or hostile input yields
//! `None`, never a panic.

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use crate::subtitles::SubtitleTrack;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MediaKind {
    Audio,
    Video,
}

impl MediaKind {
    pub fn label(self) -> &'static str {
        match self {
            MediaKind::Audio => "Audio",
            MediaKind::Video => "Video",
        }
    }
}

/// Extensions Crabby Media treats as playable audio (lowercase, no dot).
pub const AUDIO_EXTENSIONS: &[&str] = &[
    "mp3", "flac", "wav", "wave", "ogg", "oga", "opus", "m4a", "m4b", "aac", "wma", "aiff", "aif",
    "ape", "wv", "mpc", "mid", "midi",
];

/// Extensions Crabby Media treats as playable video (lowercase, no dot).
pub const VIDEO_EXTENSIONS: &[&str] = &[
    "mp4", "m4v", "mkv", "webm", "avi", "mov", "wmv", "flv", "mpg", "mpeg", "m2ts", "mts", "ts",
    "3gp", "ogv",
];

/// Classify a path by extension (case-insensitive). `None` = not media.
pub fn classify_path(path: &Path) -> Option<MediaKind> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    classify_extension(&ext)
}

pub fn classify_extension(ext: &str) -> Option<MediaKind> {
    let ext = ext.trim_start_matches('.').to_ascii_lowercase();
    if AUDIO_EXTENSIONS.contains(&ext.as_str()) {
        Some(MediaKind::Audio)
    } else if VIDEO_EXTENSIONS.contains(&ext.as_str()) {
        Some(MediaKind::Video)
    } else {
        None
    }
}

pub fn is_media_path(path: &Path) -> bool {
    classify_path(path).is_some()
}

/// Embedded or folder cover art, as encoded image bytes
/// (JPEG/PNG/...). Decoded by the UI with the render crate;
/// `None` means no art was found, never a fabricated cover.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoverArt {
    pub mime: String,
    pub bytes: Vec<u8>,
}

/// One library item. `id` is stable within a `Library` (assigned at
/// scan/insert time, never reused), so playlists and the queue can
/// reference tracks without holding paths.
#[derive(Clone, Debug, PartialEq)]
pub struct Track {
    pub id: u64,
    pub path: PathBuf,
    pub kind: MediaKind,
    pub title: String,
    pub artist: String,
    pub album: String,
    pub genre: String,
    pub year: Option<u32>,
    pub track_no: Option<u32>,
    /// Seconds. `None` when no parser could determine it (common for
    /// MP3 without TLEN, or MKV/WebM without a Duration element)
    /// — the UI shows `--:--`.
    pub duration_secs: Option<f64>,
    pub size_bytes: u64,
    /// Sidecar/embedded subtitle tracks discovered for this item.
    pub subtitles: Vec<SubtitleTrack>,
    /// Cover art from tags (ID3 APIC, FLAC PICTURE, Ogg
    /// METADATA_BLOCK_PICTURE) or a folder cover image.
    pub cover: Option<CoverArt>,
}

impl Track {
    /// A track with only filename-derived metadata (no file read).
    pub fn from_path(id: u64, path: PathBuf, size_bytes: u64) -> Option<Self> {
        let kind = classify_path(&path)?;
        let (title, artist, track_no) = title_from_filename(&path);
        Some(Self {
            id,
            path,
            kind,
            title,
            artist,
            album: String::new(),
            genre: String::new(),
            year: None,
            track_no,
            duration_secs: None,
            size_bytes,
            subtitles: Vec::new(),
            cover: None,
        })
    }

    /// Read tags + duration from the file itself, falling back to the
    /// filename for anything the tags do not provide.
    pub fn probe(id: u64, path: PathBuf, size_bytes: u64) -> Option<Self> {
        let mut track = Self::from_path(id, path, size_bytes)?;
        let head = read_head(&track.path, 4 * 1024 * 1024).unwrap_or_default();
        track.apply_tags(&head);
        track.duration_secs = duration_from_bytes(&head, &track.path);
        if is_isobmff_path(&track.path) || crate::mp4::looks_like_isobmff(&head) {
            // Seek-walking probe: real metadata/duration even
            // when moov sits at the end of a large file, past
            // the head window. Codec decoding is not claimed.
            if let Ok(info) = crate::mp4::probe_mp4_path(&track.path) {
                track.apply_mp4_info(&info);
                if info.duration_secs.is_some() {
                    track.duration_secs = info.duration_secs;
                }
            }
        }
        if track.duration_secs.is_none()
            && size_bytes > 0
            && size_bytes as usize <= head.len()
            && matches!(
                track.path.extension().and_then(|e| e.to_str()),
                Some(e) if e.eq_ignore_ascii_case("mp3")
            )
        {
            // No TLEN: exact duration from the MPEG frame index
            // (only when the head window is the whole file, so
            // the index cannot under-report).
            use crate::decoder::Decoder;
            if let Ok(index) = crate::mp3::Mp3Index::new(head.clone()) {
                track.duration_secs = index.duration_secs();
            }
        }
        if track.cover.is_none() {
            track.cover = folder_cover(&track.path);
        }
        Some(track)
    }

    /// Overlay ID3v2 / FLAC-Vorbis fields (via crabby-core preview
    /// parsers) or Ogg Vorbis-comment/OpusTags fields (via
    /// [`crate::ogg`]) onto filename-derived defaults. Empty tag
    /// fields never clobber a filename value.
    pub fn apply_tags(&mut self, head: &[u8]) {
        if self.cover.is_none() {
            self.cover = extract_cover_art(head);
        }
        if crate::mp4::looks_like_isobmff(head) {
            // Head-window probe; a moov past the window is
            // picked up by the seek-walking path probe in
            // `Track::probe`.
            if let Ok(info) = crate::mp4::parse_mp4(head) {
                self.apply_mp4_info(&info);
            }
            return;
        }
        if crate::matroska::looks_like_ebml(head) {
            if let Ok(info) = crate::matroska::parse_matroska(head) {
                if let Some(title) = info.title.filter(|t| !t.trim().is_empty()) {
                    self.title = cap_tag_field(&title);
                }
            }
            return;
        }
        if head.starts_with(b"OggS") {
            if let Some(info) = crate::ogg::probe_ogg_head(head) {
                let set = |slot: &mut String, keys: &[&str]| {
                    for key in keys {
                        if let Some(v) = info.tag(key) {
                            if !v.trim().is_empty() {
                                *slot = cap_tag_field(v);
                                return;
                            }
                        }
                    }
                };
                set(&mut self.title, &["TITLE"]);
                set(&mut self.artist, &["ARTIST", "ALBUMARTIST"]);
                set(&mut self.album, &["ALBUM"]);
                set(&mut self.genre, &["GENRE"]);
                if let Some(v) = info.tag("DATE").or_else(|| info.tag("YEAR")) {
                    self.year = v.get(..4).and_then(|y| y.parse().ok()).or(self.year);
                }
                if let Some(v) = info.tag("TRACKNUMBER") {
                    self.track_no = v
                        .split('/')
                        .next()
                        .and_then(|n| n.trim().parse().ok())
                        .or(self.track_no);
                }
            }
            return;
        }
        let meta = if head.starts_with(b"ID3") {
            id3_core_metadata(head)
        } else if head.starts_with(b"fLaC") {
            crabby_core::preview::parse_flac(head)
        } else {
            None
        };
        let Some(meta) = meta else { return };
        // Empty/whitespace tag fields never clobber a
        // filename value (the documented contract).
        for (slot, key) in [
            (&mut self.title, "Title"),
            (&mut self.artist, "Artist"),
            (&mut self.album, "Album"),
            (&mut self.genre, "Genre"),
        ] {
            if let Some(v) = meta.get(key).filter(|v| !v.trim().is_empty()) {
                *slot = cap_tag_field(v);
            }
        }
        if let Some(v) = meta.get("Year") {
            self.year = v.get(..4).and_then(|y| y.parse().ok()).or(self.year);
        }
        if let Some(v) = meta.get("Track") {
            // "3" or "3/12"
            self.track_no = v
                .split('/')
                .next()
                .and_then(|n| n.trim().parse().ok())
                .or(self.track_no);
        }
    }

    /// Overlay MP4/M4A `ilst` metadata onto filename-derived
    /// defaults. Empty fields never clobber a filename value.
    pub fn apply_mp4_info(&mut self, info: &crate::mp4::Mp4Info) {
        let meta = &info.metadata;
        if let Some(title) = meta.title.as_deref().filter(|t| !t.trim().is_empty()) {
            self.title = cap_tag_field(title);
        }
        // A blank artist falls through to album artist.
        if let Some(artist) = meta
            .artist
            .as_deref()
            .filter(|a| !a.trim().is_empty())
            .or_else(|| {
                meta.album_artist
                    .as_deref()
                    .filter(|a| !a.trim().is_empty())
            })
        {
            self.artist = cap_tag_field(artist);
        }
        if let Some(album) = meta.album.as_deref().filter(|a| !a.trim().is_empty()) {
            self.album = cap_tag_field(album);
        }
        if let Some(genre) = meta.genre.as_deref().filter(|g| !g.trim().is_empty()) {
            self.genre = cap_tag_field(genre);
        }
        if let Some(year) = meta.year() {
            self.year = Some(year);
        }
        if let Some(track_no) = meta.track_number {
            self.track_no = Some(track_no);
        }
        if self.cover.is_none() {
            if let Some(cover) = &meta.cover {
                self.cover = cover_from(&cover.mime, &cover.bytes);
            }
        }
    }

    pub fn display_artist(&self) -> &str {
        if self.artist.is_empty() {
            "Unknown artist"
        } else {
            &self.artist
        }
    }

    pub fn display_album(&self) -> &str {
        if self.album.is_empty() {
            "Unknown album"
        } else {
            &self.album
        }
    }

    pub fn duration_label(&self) -> String {
        format_duration(self.duration_secs)
    }
}

const MAX_COVER_BYTES: usize = 4 * 1024 * 1024;

/// Tag text is display metadata; a multi-MB title from a
/// hostile tag must not ride into the library model.
const MAX_TAG_FIELD_CHARS: usize = 512;

fn cap_tag_field(value: &str) -> String {
    value.trim().chars().take(MAX_TAG_FIELD_CHARS).collect()
}

/// Durations past a week from container claims are forged.
const MAX_PLAUSIBLE_DURATION_SECS: f64 = 7.0 * 24.0 * 3600.0;

fn plausible_duration(secs: f64) -> Option<f64> {
    (secs.is_finite() && secs > 0.0 && secs <= MAX_PLAUSIBLE_DURATION_SECS).then_some(secs)
}

/// Image format from magic bytes (JPEG/PNG/GIF/WebP/BMP),
/// or `None` for anything else.
fn sniff_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some("image/png")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else if bytes.starts_with(b"BM") {
        Some("image/bmp")
    } else {
        None
    }
}

/// Declared pixel dimensions from the image header, when
/// parseable. The byte cap alone does not bound decode
/// memory: a tiny PNG/JPEG header can claim 100000x100000
/// and drive a multi-gigabyte allocation in the decoder.
fn image_dimensions(mime: &str, bytes: &[u8]) -> Option<(u32, u32)> {
    let be32 = |at: usize| -> Option<u32> {
        Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
    };
    let le16 = |at: usize| -> Option<u32> {
        Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?) as u32)
    };
    let le32 = |at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
    };
    match mime {
        "image/png" => {
            // Walk chunks to IHDR: the render decoder does,
            // so an ancillary chunk first must not hide a
            // dimension bomb behind a non-IHDR first chunk.
            let mut at = 8usize;
            loop {
                let len = be32(at)? as usize;
                if bytes.get(at + 4..at + 8) == Some(b"IHDR".as_slice()) {
                    if len < 13 {
                        return None;
                    }
                    return Some((be32(at + 8)?, be32(at + 12)?));
                }
                at = at.checked_add(12usize.checked_add(len)?)?;
                if at >= bytes.len() {
                    return None;
                }
            }
        }
        "image/gif" => Some((le16(6)?, le16(8)?)),
        "image/bmp" => {
            let dib = le32(14)?;
            if dib >= 40 {
                let w = le32(18)? as i32;
                let h = le32(22)? as i32;
                Some((w.unsigned_abs(), h.unsigned_abs()))
            } else {
                // Not the DIB layout the decoder reads i32
                // geometry from: its u16 fields can look
                // small while the i32 fields are huge.
                // Fail closed rather than guess geometry.
                Some((u32::MAX, u32::MAX))
            }
        }
        "image/webp" => match bytes.get(12..16)? {
            b"VP8X" => {
                // Canvas dimensions live inside the 10-byte
                // VP8X chunk; a shorter chunk does not hold
                // the bytes after it.
                if le32(16)? < 10 {
                    return None;
                }
                let w = 1
                    + (bytes.get(24).copied()? as u32
                        | (bytes.get(25).copied()? as u32) << 8
                        | (bytes.get(26).copied()? as u32) << 16);
                let h = 1
                    + (bytes.get(27).copied()? as u32
                        | (bytes.get(28).copied()? as u32) << 8
                        | (bytes.get(29).copied()? as u32) << 16);
                Some((w, h))
            }
            b"VP8L" => {
                if le32(16)? < 5 || bytes.get(20) != Some(&0x2F) {
                    return None; // chunk too short / bad signature
                }
                let bits = le32(21)?;
                Some(((bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1))
            }
            b"VP8 " => {
                // Lossy keyframe: 3-byte frame tag, then the
                // 9D 01 2A start code before the dimensions.
                if le32(16)? < 10 || bytes.get(23..26) != Some([0x9D, 0x01, 0x2A].as_slice()) {
                    return None;
                }
                Some((le16(26)? & 0x3FFF, le16(28)? & 0x3FFF))
            }
            _ => None,
        },
        "image/jpeg" => {
            // Walk segments to a Start-Of-Frame marker.
            let mut at = 2usize;
            loop {
                if bytes.get(at) != Some(&0xFF) {
                    return None;
                }
                // Fill bytes: repeated 0xFF before a marker
                // are padding, not a segment; skipping them
                // keeps a fill-hidden SOF inside the cap.
                while bytes.get(at + 1) == Some(&0xFF) {
                    at += 1;
                }
                let marker = *bytes.get(at + 1)?;
                if marker == 0 {
                    return None; // stuffed byte: scan data, no SOF seen
                }
                if marker == 0xD8 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
                    at += 2;
                    continue;
                }
                let len = u16::from_be_bytes(bytes.get(at + 2..at + 4)?.try_into().ok()?) as usize;
                if len < 2 {
                    return None;
                }
                // A SOF segment holds precision, height,
                // width and a component count: at least 8
                // bytes including the length field itself.
                // Shorter, the "dimensions" would be read
                // from whatever segment follows.
                if matches!(
                    marker,
                    0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
                ) && len < 8
                {
                    return None;
                }
                if matches!(
                    marker,
                    0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
                ) {
                    let h = u16::from_be_bytes(bytes.get(at + 5..at + 7)?.try_into().ok()?) as u32;
                    let w = u16::from_be_bytes(bytes.get(at + 7..at + 9)?.try_into().ok()?) as u32;
                    return Some((w, h));
                }
                if marker == 0xDA {
                    return None; // scan data before any SOF
                }
                at = at.checked_add(2 + len)?;
            }
        }
        _ => None,
    }
}

/// Cover-art pixel caps: real covers are at most a few
/// thousand pixels square; past this the decoder allocation
/// is the attack, whatever the encoded byte count.
const MAX_COVER_DIMENSION: u32 = 8192;
const MAX_COVER_PIXELS: u64 = 32 * 1024 * 1024;

fn cover_from(mime: &str, bytes: &[u8]) -> Option<CoverArt> {
    if bytes.is_empty() || bytes.len() > MAX_COVER_BYTES {
        return None;
    }
    if mime.len() > 128 {
        return None; // claimed type is a short token, not a blob
    }
    let mime = mime.trim().to_ascii_lowercase();
    // ID3 sometimes stores "-->" (linked image) or a bare
    // format name; only real embedded image data counts.
    match mime.as_str() {
        "jpg" | "jpeg" | "png" | "gif" | "bmp" => {}
        m if m.starts_with("image/") => {}
        _ => return None,
    }
    // The declared mime/extension is attacker-controlled
    // (embedded tag, planted folder file): only accept bytes
    // whose magic matches a real image format, and report
    // the sniffed type, never the claimed one.
    let sniffed = sniff_image_mime(bytes)?;
    // Dimensions must parse exactly and fit the caps: an
    // unparseable header is not a small image, it is a
    // header some other decoder may read differently, so
    // it is refused rather than waved through uncapped.
    let (w, h) = image_dimensions(sniffed, bytes)?;
    if w == 0
        || h == 0
        || w > MAX_COVER_DIMENSION
        || h > MAX_COVER_DIMENSION
        || w as u64 * h as u64 > MAX_COVER_PIXELS
    {
        return None;
    }
    let mime = sniffed.to_string();
    Some(CoverArt {
        mime,
        bytes: bytes.to_vec(),
    })
}

/// FLAC PICTURE block body (also the payload of Ogg
/// METADATA_BLOCK_PICTURE after base64 decoding).
fn parse_flac_picture(data: &[u8]) -> Option<(u32, CoverArt)> {
    let mut at = 0usize;
    let u32be = |data: &[u8], at: &mut usize| -> Option<u32> {
        let v = u32::from_be_bytes(data.get(*at..*at + 4)?.try_into().ok()?);
        *at += 4;
        Some(v)
    };
    let pic_type = u32be(data, &mut at)?;
    let mime_len = u32be(data, &mut at)? as usize;
    let mime = std::str::from_utf8(data.get(at..at + mime_len)?).ok()?;
    at += mime_len;
    let desc_len = u32be(data, &mut at)? as usize;
    at = at.checked_add(desc_len).filter(|end| *end <= data.len())?;
    at += 16; // width, height, depth, colors
    let data_len = u32be(data, &mut at)? as usize;
    let bytes = data.get(at..at + data_len)?;
    Some((pic_type, cover_from(mime, bytes)?))
}

/// Remove ID3 unsynchronisation escapes: a 0x00 inserted
/// between 0xFF and a byte with the top three bits set (a
/// would-be MPEG frame sync). A pre-existing FF 00 not
/// followed by such a byte is data and is kept. Returns
/// the decoded bytes and the escape count.
fn id3_deunsync(data: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(data.len());
    let mut escapes = 0usize;
    let mut i = 0usize;
    while i < data.len() {
        if data[i] == 0xFF
            && data.get(i + 1) == Some(&0)
            && (i + 2 == data.len() || data.get(i + 2).is_some_and(|b| b & 0xE0 == 0xE0))
        {
            // FF 00 at the very end is the escape for a
            // trailing FF: no following byte exists inside
            // the encoded area.
            out.push(0xFF);
            i += 2;
            escapes += 1;
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    (out, escapes)
}

/// v2.3 extended header: u32 size (6, or 10 with CRC)
/// excluding the size field, 2 flag bytes, u32 padding
/// size, optional CRC. Returns the frame area past it;
/// inconsistent sizes/flags are refused, not guessed.
fn id3_strip_extended_v3(tag: &[u8]) -> Option<&[u8]> {
    let size = u32::from_be_bytes(tag.get(0..4)?.try_into().ok()?) as usize;
    if size != 6 && size != 10 {
        return None;
    }
    let flags = tag.get(4..6)?;
    if flags[0] & !0x80 != 0 || flags[1] != 0 {
        return None; // reserved extended-flag bits
    }
    if (size == 10) != (flags[0] & 0x80 != 0) {
        return None; // CRC flag and CRC field disagree
    }
    let total = 4 + size;
    let padding = u32::from_be_bytes(tag.get(6..10)?.try_into().ok()?) as usize;
    if padding > tag.len().saturating_sub(total) {
        return None;
    }
    tag.get(total..)
}

/// v2.4 extended header: syncsafe size including itself
/// (minimum 6), flag-byte count (1), flag byte (update /
/// CRC / restrictions), then the flagged fields. Returns
/// the frame area past it.
fn id3_strip_extended_v4(tag: &[u8]) -> Option<&[u8]> {
    let size = id3_frame_size(4, tag.get(0..4)?)?;
    if size < 6 || size > tag.len() || tag.get(4) != Some(&1) {
        return None;
    }
    let flags = *tag.get(5)?;
    if flags & !0x70 != 0 {
        return None; // reserved extended-flag bits
    }
    let expected =
        6 + if flags & 0x20 != 0 { 5 } else { 0 } + if flags & 0x10 != 0 { 1 } else { 0 };
    if size != expected {
        return None;
    }
    tag.get(size..)
}

/// Strip a frame-body prefix that leaves the plain layout
/// behind: grouping identity (one group byte; v2.3 flag
/// 0x20, v2.4 flag 0x40) or, v2.4 only, a data-length
/// indicator alone (syncsafe plain-body length, no
/// compression to undo). Combinations and prefixes that
/// do not validate stay flagged, so the plain-body walks
/// skip them; compression/encryption bodies are never
/// stripped or parsed.
fn id3_strip_frame_prefix<'a>(version: u8, format: u8, body: &'a [u8]) -> (u8, &'a [u8]) {
    let grouping = if version >= 4 { 0x40 } else { 0x20 };
    if format == grouping {
        if let Some((_, rest)) = body.split_first() {
            return (0, rest);
        }
    }
    if version >= 4 && format == 0x01 && body.len() >= 4 {
        if let Some(stated) = id3_frame_size(4, &body[0..4]) {
            if stated == body.len() - 4 {
                return (0, &body[4..]);
            }
        }
    }
    (format, body)
}

fn id3_push_frame(out: &mut Vec<u8>, version: u8, id: &[u8], status: u8, format: u8, body: &[u8]) {
    out.extend_from_slice(id);
    if version >= 4 {
        let size = body.len();
        out.extend_from_slice(&[
            ((size >> 21) & 0x7f) as u8,
            ((size >> 14) & 0x7f) as u8,
            ((size >> 7) & 0x7f) as u8,
            (size & 0x7f) as u8,
        ]);
    } else {
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    }
    out.extend_from_slice(&[status, format]);
    out.extend_from_slice(body);
}

/// Rebuild a v2.3 frame area with grouping-identity
/// prefixes stripped. Other flagged frames (compressed,
/// encrypted, reserved bits) are copied still-flagged so
/// the walks skip them without losing later frames.
fn id3_normalize_v3_frames(tag: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(tag.len());
    let mut at = 0usize;
    while at + 10 <= tag.len() {
        let id = &tag[at..at + 4];
        if id[0] == 0 {
            out.extend_from_slice(&tag[at..]); // padding
            break;
        }
        let Some(size) = id3_frame_size(3, &tag[at + 4..at + 8]) else {
            break;
        };
        let Some(body) = tag.get(at + 10..at + 10 + size) else {
            break;
        };
        let (format, body) = id3_strip_frame_prefix(3, tag[at + 9], body);
        id3_push_frame(&mut out, 3, id, tag[at + 8], format, body);
        at += 10 + size;
    }
    out
}

/// Rebuild a v2.4 frame area with unsynchronised frame
/// bodies decoded. Frame sizes state the decoded size,
/// so an encoded body is scanned until that many decoded
/// bytes are produced; the rebuilt frame clears the
/// unsync bit. A frame combining unsync with compression,
/// encryption, grouping, a data-length indicator, or
/// reserved bits is still step-over-able this way: the
/// unsync layer is decoded, the other bits stay set, and
/// the plain-body walks skip the body instead of the
/// whole tag truncating at that frame.
fn id3_normalize_v4_frames(tag: &[u8], tag_unsync: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(tag.len());
    let mut escapes = 0usize;
    let mut at = 0usize;
    while at + 10 <= tag.len() {
        let id = &tag[at..at + 4];
        if id[0] == 0 {
            out.extend_from_slice(&tag[at..]); // padding
            break;
        }
        let Some(size) = id3_frame_size(4, &tag[at + 4..at + 8]) else {
            break;
        };
        let format = tag[at + 9];
        if tag_unsync || format & 0x02 != 0 {
            // Decoded bytes cannot outnumber encoded bytes.
            if size > tag.len() - (at + 10) {
                break;
            }
            let mut body = Vec::with_capacity(size);
            let mut frame_escapes = 0usize;
            let mut i = at + 10;
            while body.len() < size {
                let Some(&b) = tag.get(i) else { break };
                if b == 0xFF
                    && tag.get(i + 1) == Some(&0)
                    && (body.len() + 1 == size || tag.get(i + 2).is_some_and(|n| n & 0xE0 == 0xE0))
                {
                    // FF 00 as the last decoded byte is the
                    // escape for a trailing FF; consuming
                    // only the FF would land the walk on
                    // the 00 and lose every later frame.
                    body.push(0xFF);
                    i += 2;
                    frame_escapes += 1;
                } else {
                    body.push(b);
                    i += 1;
                }
            }
            if body.len() < size {
                break;
            }
            if !tag_unsync && frame_escapes == 0 {
                // Flag claims an encoding the bytes do not
                // evidence: leave the frame flagged so the
                // plain-body walks skip it (proof218b pin),
                // without poisoning later frames.
                out.extend_from_slice(&tag[at..at + 10 + size]);
                at += 10 + size;
                continue;
            }
            escapes += frame_escapes;
            let (format, body) = id3_strip_frame_prefix(4, format & !0x02, &body);
            id3_push_frame(&mut out, 4, id, tag[at + 8], format, body);
            at = i;
        } else {
            let Some(body) = tag.get(at + 10..at + 10 + size) else {
                break;
            };
            let (format, body) = id3_strip_frame_prefix(4, format, body);
            id3_push_frame(&mut out, 4, id, tag[at + 8], format, body);
            at += 10 + size;
        }
    }
    if tag_unsync && escapes == 0 {
        // Same fail-closed pin as v2.3: an unsync claim
        // with no escape anywhere is not decoded on trust.
        return None;
    }
    Some(out)
}

/// Translate a v2.2 frame area (3-char IDs, 3-byte sizes,
/// no frame flags) into the v2.3 layout every consumer
/// here walks. Only frames with a defined v2.3 equivalent
/// are carried over; unknown frames are stepped over by
/// size, never guessed. PIC becomes APIC (3-char format
/// named as a mime type; linked "-->" and unknown formats
/// are dropped). v2.2 text encodings are only 0 (Latin-1)
/// and 1 (UTF-16 with BOM); a frame claiming another is
/// dropped rather than reinterpreted.
fn id3_translate_v22_frames(tag: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(tag.len());
    let mut at = 0usize;
    while at + 6 <= tag.len() {
        let id = &tag[at..at + 3];
        if id[0] == 0 {
            break; // padding
        }
        let size =
            ((tag[at + 3] as usize) << 16) | ((tag[at + 4] as usize) << 8) | tag[at + 5] as usize;
        let Some(body) = tag.get(at + 6..at + 6 + size) else {
            break;
        };
        at += 6 + size;
        if !id
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            continue;
        }
        let mapped: &[u8; 4] = match id {
            b"TT2" => b"TIT2",
            b"TP1" => b"TPE1",
            b"TAL" => b"TALB",
            b"TYE" => b"TYER",
            b"TRK" => b"TRCK",
            b"TCO" => b"TCON",
            b"TCM" => b"TCOM",
            b"TLE" => b"TLEN",
            b"ULT" => b"USLT",
            b"SLT" => b"SYLT",
            b"PIC" => {
                if body.len() < 5 || body[0] > 1 {
                    continue;
                }
                let mime: &[u8] = match &body[1..4] {
                    b"JPG" => b"image/jpeg",
                    b"PNG" => b"image/png",
                    b"GIF" => b"image/gif",
                    b"BMP" => b"image/bmp",
                    _ => continue,
                };
                // Description terminator, aligned for
                // UTF-16; no terminator, no image offset.
                let desc = &body[5..];
                let image_at = if body[0] == 1 {
                    desc.chunks_exact(2)
                        .position(|w| w == [0, 0])
                        .map(|i| 5 + i * 2 + 2)
                } else {
                    desc.iter().position(|b| *b == 0).map(|i| 5 + i + 1)
                };
                let Some(image_at) = image_at else { continue };
                let mut apic = vec![body[0]];
                apic.extend_from_slice(mime);
                apic.push(0);
                apic.push(body[4]); // picture type
                apic.extend_from_slice(&body[5..image_at]);
                apic.extend_from_slice(&body[image_at..]);
                id3_push_frame(&mut out, 3, b"APIC", 0, 0, &apic);
                continue;
            }
            _ => continue,
        };
        if body.is_empty() || body[0] > 1 {
            continue;
        }
        id3_push_frame(&mut out, 3, mapped, 0, 0, body);
    }
    out
}

/// ID3v2 tag frame area in plain layout, or `None` when
/// the tag layout cannot be read exactly: unknown majors
/// have no defined layout, reserved header flags are
/// undefined, v2.2 whole-tag compression is not decoded,
/// and a tag size with a high bit set is not the syncsafe
/// integer the format states (masking it repaired a size
/// the file does not claim). Unsynchronisation and
/// extended headers are decoded/stripped (v2.3: whole-tag
/// de-unsync, then extended header; v2.4: extended header,
/// then per-frame de-unsync); a malformed extended header
/// or an unsync claim with no escape present stays
/// refused (proof218b pins). The experimental flag (and
/// v2.4 footer, which sits past the tag size) do not
/// change the frame layout. Tag size is the stored byte
/// count, as `mp3::audio_start` also treats it.
pub(crate) fn id3_tag_frames(head: &[u8]) -> Option<(u8, Cow<'_, [u8]>)> {
    if !head.starts_with(b"ID3") || head.len() < 10 {
        return None;
    }
    let version = head[3];
    if !(2..=4).contains(&version) {
        return None;
    }
    let flags = head[5];
    // v2.2: unsynchronisation only (0x40 is whole-tag
    // compression, refused); v2.3: unsync/extended/
    // experimental; v2.4 adds the footer bit.
    let allowed_flags = match version {
        2 => 0x80,
        3 => 0xE0,
        _ => 0xF0,
    };
    if flags & !allowed_flags != 0 {
        return None;
    }
    let size_bytes = &head[6..10];
    if size_bytes.iter().any(|b| b & 0x80 != 0) {
        return None;
    }
    let tag_size = ((size_bytes[0] as usize) << 21)
        | ((size_bytes[1] as usize) << 14)
        | ((size_bytes[2] as usize) << 7)
        | (size_bytes[3] as usize);
    let tag = head.get(10..(10 + tag_size).min(head.len()))?;
    if version == 2 {
        let mut owned: Option<Vec<u8>> = None;
        if flags & 0x80 != 0 {
            let (decoded, escapes) = id3_deunsync(tag);
            if escapes == 0 {
                return None;
            }
            owned = Some(decoded);
        }
        let frames = id3_translate_v22_frames(owned.as_deref().unwrap_or(tag));
        return Some((3, Cow::Owned(frames)));
    }
    if version == 3 {
        let mut owned: Option<Vec<u8>> = None;
        if flags & 0x80 != 0 {
            let (decoded, escapes) = id3_deunsync(tag);
            if escapes == 0 {
                return None;
            }
            owned = Some(decoded);
        }
        let frames = if flags & 0x40 != 0 {
            id3_strip_extended_v3(owned.as_deref().unwrap_or(tag))?
        } else {
            owned.as_deref().unwrap_or(tag)
        };
        return Some((version, Cow::Owned(id3_normalize_v3_frames(frames))));
    }
    let frames = if flags & 0x40 != 0 {
        id3_strip_extended_v4(tag)?
    } else {
        tag
    };
    Some((
        version,
        Cow::Owned(id3_normalize_v4_frames(frames, flags & 0x80 != 0)?),
    ))
}

/// Core-parser metadata for an ID3 head, fed a rebuilt
/// plain tag (normalized frame area, plain-body frames
/// only) so title/artist/etc. obey the same layout rules
/// as cover/TLEN/lyrics instead of the core parser's
/// masking, flag-blind walk.
fn id3_core_metadata(head: &[u8]) -> Option<crabby_core::preview::Metadata> {
    let (version, tag) = id3_tag_frames(head)?;
    let mut frames = Vec::new();
    let mut at = 0usize;
    while at + 10 <= tag.len() {
        let id = &tag[at..at + 4];
        if id[0] == 0 {
            break;
        }
        let Some(size) = id3_frame_size(version, &tag[at + 4..at + 8]) else {
            break;
        };
        let Some(body) = tag.get(at + 10..at + 10 + size) else {
            break;
        };
        // The core parser decodes an unknown text encoding
        // as Latin-1 and strips two bytes from a BOM-less
        // UTF-16 frame: a core-labelled text frame whose
        // encoding is not exactly readable here is left
        // out of the rebuilt tag, not reinterpreted.
        let core_text_readable = !matches!(
            id,
            b"TIT2" | b"TPE1" | b"TALB" | b"TYER" | b"TDRC" | b"TRCK" | b"TCON" | b"TCOM"
        ) || matches!(body.first(), Some(0 | 2 | 3))
            || (body.first() == Some(&1)
                && (body.get(1..3) == Some([0xFE, 0xFF].as_slice())
                    || body.get(1..3) == Some([0xFF, 0xFE].as_slice())));
        if core_text_readable && id3_frame_body_plain(version, tag[at + 8], tag[at + 9]) {
            frames.extend_from_slice(id);
            if version >= 4 {
                frames.extend_from_slice(&[
                    ((size >> 21) & 0x7f) as u8,
                    ((size >> 14) & 0x7f) as u8,
                    ((size >> 7) & 0x7f) as u8,
                    (size & 0x7f) as u8,
                ]);
            } else {
                frames.extend_from_slice(&(size as u32).to_be_bytes());
            }
            frames.extend_from_slice(&[tag[at + 8], 0]);
            frames.extend_from_slice(body);
        }
        at += 10 + size;
    }
    let mut rebuilt = b"ID3".to_vec();
    rebuilt.extend_from_slice(&[version, 0, 0]);
    let total = frames.len();
    rebuilt.extend_from_slice(&[
        ((total >> 21) & 0x7f) as u8,
        ((total >> 14) & 0x7f) as u8,
        ((total >> 7) & 0x7f) as u8,
        (total & 0x7f) as u8,
    ]);
    rebuilt.extend_from_slice(&frames);
    crabby_core::preview::parse_id3v2(&rebuilt)
}

/// ID3 frame body size: plain u32 in v2.3, syncsafe in
/// v2.4 (a high bit there is refused, not masked).
pub(crate) fn id3_frame_size(version: u8, bytes: &[u8]) -> Option<usize> {
    let bytes: [u8; 4] = bytes.try_into().ok()?;
    if version >= 4 {
        if bytes.iter().any(|b| b & 0x80 != 0) {
            return None;
        }
        Some(
            ((bytes[0] as usize) << 21)
                | ((bytes[1] as usize) << 14)
                | ((bytes[2] as usize) << 7)
                | (bytes[3] as usize),
        )
    } else {
        Some(u32::from_be_bytes(bytes) as usize)
    }
}

/// Whether a frame body is the plain layout the parsers
/// here read. Any format flag left after normalization
/// (compression, encryption, an unstripped grouping or
/// data-length prefix, frame unsynchronisation that
/// evidenced no escape, or a reserved bit) prefixes or
/// transforms the body, and reserved status-flag bits
/// are undefined layout: such a frame is skipped, never
/// parsed as if it were plain. Defined status bits
/// (discard-on-alter, read-only) do not change the body.
pub(crate) fn id3_frame_body_plain(version: u8, status_flags: u8, format_flags: u8) -> bool {
    let allowed_status = if version >= 4 { 0x70 } else { 0xE0 };
    format_flags == 0 && status_flags & !allowed_status == 0
}

/// Extract embedded cover art from a file head: ID3v2 APIC,
/// FLAC PICTURE metadata block, Ogg METADATA_BLOCK_PICTURE,
/// or MP4/M4A `covr`.
/// Front cover (picture type 3) wins over other pictures.
pub fn extract_cover_art(head: &[u8]) -> Option<CoverArt> {
    if head.starts_with(b"ID3") {
        let (version, tag) = id3_tag_frames(head)?;
        let mut at = 0usize;
        let mut fallback: Option<CoverArt> = None;
        while at + 10 <= tag.len() {
            let id = &tag[at..at + 4];
            if id[0] == 0 {
                break;
            }
            let Some(size) = id3_frame_size(version, &tag[at + 4..at + 8]) else {
                break;
            };
            let Some(body) = tag.get(at + 10..at + 10 + size) else {
                break;
            };
            if id == b"APIC"
                && body.len() > 4
                && body[0] <= 3
                && id3_frame_body_plain(version, tag[at + 8], tag[at + 9])
            {
                let encoding = body[0];
                if let Some(mime_end) = body[1..].iter().position(|b| *b == 0) {
                    let mime = String::from_utf8_lossy(&body[1..1 + mime_end]).into_owned();
                    let pic_type = body.get(2 + mime_end).copied().unwrap_or(0);
                    let desc_start = 3 + mime_end;
                    // Description is NUL-terminated (double NUL
                    // for UTF-16 encodings 1/2). The mime NUL
                    // can be the last byte: desc_start may be
                    // past the body (slicing there panicked).
                    let Some(desc) = body.get(desc_start..) else {
                        at += 10 + size;
                        continue;
                    };
                    let data_start = if encoding == 1 || encoding == 2 {
                        // Terminator aligned to the UTF-16
                        // units: an unaligned 00 00 crossing
                        // two units is text, not the end.
                        desc.chunks_exact(2)
                            .position(|w| w == [0, 0])
                            .map(|i| desc_start + i * 2 + 2)
                    } else {
                        desc.iter()
                            .position(|b| *b == 0)
                            .map(|i| desc_start + i + 1)
                    };
                    if let Some(start) = data_start {
                        if let Some(art) = cover_from(&mime, &body[start..]) {
                            if pic_type == 3 {
                                return Some(art);
                            }
                            fallback.get_or_insert(art);
                        }
                    }
                }
            }
            at += 10 + size;
        }
        return fallback;
    }
    if head.starts_with(b"fLaC") {
        let mut at = 4usize;
        let mut fallback: Option<CoverArt> = None;
        while at + 4 <= head.len() {
            let last = head[at] & 0x80 != 0;
            let block_type = head[at] & 0x7f;
            let len = ((head[at + 1] as usize) << 16)
                | ((head[at + 2] as usize) << 8)
                | head[at + 3] as usize;
            let Some(body) = head.get(at + 4..at + 4 + len) else {
                break;
            };
            if block_type == 6 {
                if let Some((pic_type, art)) = parse_flac_picture(body) {
                    if pic_type == 3 {
                        return Some(art);
                    }
                    fallback.get_or_insert(art);
                }
            }
            at += 4 + len;
            if last {
                break;
            }
        }
        return fallback;
    }
    if head.starts_with(b"OggS") {
        if let Some(info) = crate::ogg::probe_ogg_head(head) {
            if let Some(encoded) = info.tag("METADATA_BLOCK_PICTURE") {
                if let Some(raw) = crabby_core::base64_decode(encoded.trim()) {
                    return parse_flac_picture(&raw).map(|(_, art)| art);
                }
            }
        }
    }
    if crate::mp4::looks_like_isobmff(head) {
        if let Ok(info) = crate::mp4::parse_mp4(head) {
            if let Some(cover) = &info.metadata.cover {
                return cover_from(&cover.mime, &cover.bytes);
            }
        }
    }
    None
}

/// Folder cover image next to the track (`cover.jpg`,
/// `folder.png`, `front.jpg`, `albumart.jpg`, ...).
fn folder_cover(path: &Path) -> Option<CoverArt> {
    let dir = path.parent()?;
    for stem in ["cover", "folder", "front", "albumart", "album"] {
        for (ext, mime) in [
            ("jpg", "image/jpeg"),
            ("jpeg", "image/jpeg"),
            ("png", "image/png"),
            ("webp", "image/webp"),
            ("gif", "image/gif"),
            ("bmp", "image/bmp"),
        ] {
            for candidate in [
                dir.join(format!("{stem}.{ext}")),
                // Case variants common on Windows rips.
                dir.join(format!("{}.{ext}", stem.to_ascii_uppercase())),
            ] {
                // A planted cover symlink must not pull an
                // arbitrary file in as "art"; real folder
                // covers are regular files. Capped read: an
                // oversized folder image is skipped, never
                // read whole into memory.
                match std::fs::symlink_metadata(&candidate) {
                    Ok(m) if m.file_type().is_file() => {}
                    _ => continue,
                }
                if let Ok(bytes) =
                    crate::bounded::read_file_capped(&candidate, MAX_COVER_BYTES as u64)
                {
                    if let Some(art) = cover_from(mime, &bytes) {
                        return Some(art);
                    }
                }
            }
        }
    }
    None
}

/// `3:07`, `1:02:03`, or `--:--` when unknown.
pub fn format_duration(secs: Option<f64>) -> String {
    // Past the plausible cap is unknown, not a saturated
    // u64 hour count presented as a real duration.
    let Some(secs) =
        secs.filter(|s| s.is_finite() && *s >= 0.0 && *s <= MAX_PLAUSIBLE_DURATION_SECS)
    else {
        return "--:--".to_string();
    };
    let total = secs.round() as u64;
    let (h, m, s) = (total / 3600, (total % 3600) / 60, total % 60);
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m}:{s:02}")
    }
}

/// Filename heuristics: strip a leading track number (`03 - `, `03.`,
/// `03_`), then split `Artist - Title` when present. Underscores
/// become spaces. Returns (title, artist, track_no).
pub fn title_from_filename(path: &Path) -> (String, String, Option<u32>) {
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut rest = stem.replace('_', " ");
    let mut track_no = None;
    // Leading "NN" followed by a separator.
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if !digits.is_empty() && digits.len() <= 3 {
        // A separator must follow the digits: "123abc" is
        // a title, not track 123 + "abc".
        let tail = &rest[digits.len()..];
        let after = tail.trim_start_matches([' ', '-', '.', ')']);
        if tail.starts_with([' ', '-', '.', ')']) && !after.is_empty() {
            track_no = digits.parse().ok();
            rest = after.to_string();
        }
    }
    if let Some((artist, title)) = rest.split_once(" - ") {
        let (artist, title) = (artist.trim(), title.trim());
        if !artist.is_empty() && !title.is_empty() {
            return (title.to_string(), artist.to_string(), track_no);
        }
    }
    let title = rest.trim().to_string();
    (
        if title.is_empty() {
            "Untitled".to_string()
        } else {
            title
        },
        String::new(),
        track_no,
    )
}

/// Extensions whose container is ISO-BMFF/QuickTime.
pub fn is_isobmff_path(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref(),
        Some("mp4" | "m4a" | "m4v" | "m4b" | "mov" | "3gp")
    )
}

fn read_head(path: &Path, max: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    // Refuse non-regular files before opening (FIFO/device).
    let mut f = crate::bounded::open_regular_file(path).ok()?;
    let mut buf = vec![0u8; max];
    let n = f.read(&mut buf).ok()?;
    buf.truncate(n);
    Some(buf)
}

/// Best-effort duration from leading bytes, dispatched on magic.
/// MP4 `moov` can sit past the head window in non-faststart
/// files; that yields `None` here, and `Track::probe` then
/// seek-walks the file with [`crate::mp4::probe_mp4_path`].
pub fn duration_from_bytes(data: &[u8], path: &Path) -> Option<f64> {
    if data.starts_with(b"fLaC") {
        return flac_duration(data);
    }
    if data.starts_with(b"ID3") {
        return id3_tlen_duration(data);
    }
    if data.starts_with(b"RIFF") && data.get(8..12) == Some(b"WAVE".as_slice()) {
        return wav_duration(data);
    }
    if crate::matroska::looks_like_ebml(data) {
        // Info Duration x TimestampScale; metadata sits before
        // the first Cluster, so the head window suffices.
        return crate::matroska::parse_matroska(data)
            .ok()
            .and_then(|info| info.duration_secs);
    }
    if data.starts_with(b"OggS") {
        // Granule duration, only when EOS is inside the window
        // (a truncated head must not under-report track length).
        return crate::ogg::probe_ogg_head(data).and_then(|info| info.duration_secs);
    }
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(ext.as_str(), "mp4" | "m4v" | "mov" | "m4a" | "m4b" | "3gp")
        || crate::mp4::looks_like_isobmff(data)
    {
        // Full box-walk probe first; the mvhd scan remains a
        // fallback for a head window that cuts moov short.
        return crate::mp4::parse_mp4(data)
            .ok()
            .and_then(|info| info.duration_secs)
            .or_else(|| mp4_duration(data));
    }
    if ext == "avi" {
        return avi_duration(data);
    }
    None
}

/// FLAC STREAMINFO: sample rate (20 bits) + total samples (36 bits).
pub fn flac_duration(data: &[u8]) -> Option<f64> {
    if !data.starts_with(b"fLaC") {
        return None;
    }
    // STREAMINFO is defined as the first metadata block and
    // is exactly 34 bytes: a type-0 block later in the chain,
    // or a truncated one, is not a streaminfo to trust.
    let header = *data.get(4)?;
    if header & 0x7F != 0 {
        return None;
    }
    let len = ((data.get(5).copied()? as usize) << 16)
        | ((data.get(6).copied()? as usize) << 8)
        | (data.get(7).copied()? as usize);
    if len != 34 {
        return None;
    }
    let body = data.get(8..8 + len)?;
    let rate = ((body[10] as u64) << 12) | ((body[11] as u64) << 4) | ((body[12] as u64) >> 4);
    let total = (((body[13] & 0x0F) as u64) << 32)
        | ((body[14] as u64) << 24)
        | ((body[15] as u64) << 16)
        | ((body[16] as u64) << 8)
        | (body[17] as u64);
    if (1_000..=768_000).contains(&rate) && total > 0 {
        plausible_duration(total as f64 / rate as f64)
    } else {
        None
    }
}

/// Decode an ID3 text frame body (encoding byte + text):
/// 0 = Latin-1, 1 = UTF-16 with BOM, 2 = UTF-16BE, 3 = UTF-8.
/// `None` for an unknown encoding or undecodable text.
fn decode_id3_text(body: &[u8]) -> Option<String> {
    let (encoding, bytes) = body.split_first()?;
    match encoding {
        0 => Some(bytes.iter().map(|b| *b as char).collect()),
        3 => String::from_utf8(bytes.to_vec()).ok(),
        1 | 2 => {
            let (big_endian, bytes) = if *encoding == 1 {
                match bytes {
                    [0xFE, 0xFF, rest @ ..] => (true, rest),
                    [0xFF, 0xFE, rest @ ..] => (false, rest),
                    _ => return None,
                }
            } else {
                (true, bytes)
            };
            if bytes.len() % 2 != 0 {
                return None;
            }
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| {
                    if big_endian {
                        u16::from_be_bytes([c[0], c[1]])
                    } else {
                        u16::from_le_bytes([c[0], c[1]])
                    }
                })
                .collect();
            String::from_utf16(&units).ok()
        }
        _ => None,
    }
}

/// ID3v2 `TLEN` frame: track length in milliseconds, as text.
pub fn id3_tlen_duration(data: &[u8]) -> Option<f64> {
    let (version, tag) = id3_tag_frames(data)?;
    let mut pos = 0usize;
    while pos + 10 <= tag.len() {
        let id = &tag[pos..pos + 4];
        if id[0] == 0 {
            break;
        }
        let size = id3_frame_size(version, &tag[pos + 4..pos + 8])?;
        let body = tag.get(pos + 10..pos + 10 + size)?;
        if id == b"TLEN"
            && !body.is_empty()
            && id3_frame_body_plain(version, tag[pos + 8], tag[pos + 9])
        {
            // TLEN is a numeric string in the frame encoding.
            // Decode that encoding and require digits only:
            // filtering digit bytes out of junk fabricated a
            // duration ("abc123def456" -> 123.456s, "-5000" ->
            // 5s, "1.5" -> 15ms).
            let text = decode_id3_text(body)?;
            let text = text.trim().trim_end_matches('\0').trim();
            if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let ms: f64 = text.parse().ok()?;
            return plausible_duration(ms / 1000.0);
        }
        pos += 10 + size;
    }
    None
}

/// WAV: walk RIFF chunks for `fmt ` rate/channels/block
/// align and `data` size. The claimed byte_rate is
/// redundant and forgeable (byte_rate=1 claims days of
/// audio); duration derives from rate x block_align.
pub fn wav_duration(data: &[u8]) -> Option<f64> {
    if data.len() < 12 || !data.starts_with(b"RIFF") || &data[8..12] != b"WAVE" {
        return None;
    }
    let le32 = |off: usize| -> Option<u32> {
        let b = data.get(off..off + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let le16 = |off: usize| -> Option<u16> {
        let b = data.get(off..off + 2)?;
        Some(u16::from_le_bytes([b[0], b[1]]))
    };
    let mut format: Option<(u32, u32)> = None; // rate, block_align
    let mut data_len: Option<u32> = None;
    let mut pos = 12usize;
    let mut chunks = 0usize;
    while pos + 8 <= data.len() {
        chunks += 1;
        if chunks > 100_000 {
            return None;
        }
        let id = &data[pos..pos + 4];
        let size = le32(pos + 4)? as usize;
        let body_start = pos + 8;
        match id {
            b"fmt " if size >= 16 => {
                let channels = le16(body_start + 2)? as u32;
                let rate = le32(body_start + 4)?;
                let block_align = le16(body_start + 12)? as u32;
                if channels == 0
                    || channels > 64
                    || !(1_000..=768_000).contains(&rate)
                    || block_align < channels
                    || block_align > 65_535
                {
                    return None;
                }
                // A second, conflicting fmt is a forged file,
                // not a duration to guess between.
                if let Some(existing) = format {
                    if existing != (rate, block_align) {
                        return None;
                    }
                }
                format = Some((rate, block_align));
            }
            b"data" => {
                if let Some(existing) = data_len {
                    if existing != size as u32 {
                        return None;
                    }
                }
                data_len = Some(size as u32);
                // fmt normally precedes data; once both are
                // known there is nothing more to learn. (Data
                // first still scans on for a later fmt.)
                if format.is_some() {
                    break;
                }
            }
            _ => {}
        }
        // Chunks are word-aligned.
        pos = body_start + size + (size % 2);
    }
    match (format, data_len) {
        (Some((rate, block_align)), Some(len)) => {
            plausible_duration(len as f64 / (rate as f64 * block_align as f64))
        }
        _ => None,
    }
}

/// AVI: `avih` microseconds-per-frame x total frames, from the
/// head window (the header sits at the front of the file).
pub fn avi_duration(data: &[u8]) -> Option<f64> {
    if data.len() < 12 || &data[0..4] != b"RIFF" || &data[8..12] != b"AVI " {
        return None;
    }
    // Walk RIFF chunks to LIST/hdrl/avih: an "avih" byte
    // pattern inside a JUNK/metadata payload is data, not the
    // header, and must not fabricate a duration.
    fn find_avih(data: &[u8], mut pos: usize, end: usize, depth: usize) -> Option<&[u8]> {
        if depth > 4 {
            return None;
        }
        let mut chunks = 0usize;
        while pos + 8 <= end.min(data.len()) {
            chunks += 1;
            if chunks > 100_000 {
                return None;
            }
            let id = &data[pos..pos + 4];
            let size =
                u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
                    as usize;
            let body = pos + 8;
            let body_end = body.saturating_add(size).min(data.len());
            if id == b"avih" && depth > 0 {
                // Declared avih is 56 bytes; the two fields
                // used must be present in the window.
                if size >= 56 && body_end - body >= 20 {
                    return data.get(body..body + 20);
                }
                return None;
            }
            if id == b"LIST" && body_end - body >= 4 && &data[body..body + 4] == b"hdrl" {
                if let Some(found) = find_avih(data, body + 4, body_end, depth + 1) {
                    return Some(found);
                }
            }
            pos = body.saturating_add(size).saturating_add(size % 2);
        }
        None
    }
    let body = find_avih(data, 12, data.len(), 0)?;
    let le32 =
        |off: usize| u32::from_le_bytes([body[off], body[off + 1], body[off + 2], body[off + 3]]);
    let usec_per_frame = le32(0) as f64;
    let total_frames = le32(16) as f64;
    if usec_per_frame > 0.0 && total_frames > 0.0 {
        plausible_duration(usec_per_frame * total_frames / 1_000_000.0)
    } else {
        None
    }
}

/// MP4/MOV: find `mvhd` inside the head window; version 0 and 1.
pub fn mp4_duration(data: &[u8]) -> Option<f64> {
    // Walk top-level boxes to moov, then its children to
    // mvhd: an "mvhd" pattern inside free/mdat payload is
    // data, not the movie header.
    fn box_at(data: &[u8], pos: usize, end: usize) -> Option<(&[u8], usize, usize)> {
        // (type, body_start, body_end clamped to window)
        let end = end.min(data.len());
        if pos + 8 > end {
            return None;
        }
        let size32 = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        let kind = &data[pos + 4..pos + 8];
        let (header, size) = match size32 {
            1 => {
                if pos + 16 > end {
                    return None;
                }
                let large = u64::from_be_bytes([
                    data[pos + 8],
                    data[pos + 9],
                    data[pos + 10],
                    data[pos + 11],
                    data[pos + 12],
                    data[pos + 13],
                    data[pos + 14],
                    data[pos + 15],
                ]);
                (16usize, usize::try_from(large).ok()?)
            }
            0 => (8usize, end - pos),
            n => (8usize, n as usize),
        };
        if size < header {
            return None;
        }
        let body_end = pos.saturating_add(size).min(end);
        Some((kind, pos + header, body_end))
    }
    let mut pos = 0usize;
    let mut moov = None;
    for _ in 0..100_000 {
        let Some((kind, body, body_end)) = box_at(data, pos, data.len()) else {
            break;
        };
        if kind == b"moov" {
            moov = Some((body, body_end));
            break;
        }
        if body_end <= pos {
            break;
        }
        pos = body_end;
        // A box claiming past the window ends the walk: the
        // next box header is not in the head.
        if pos >= data.len() {
            break;
        }
    }
    let (mut pos, moov_end) = moov?;
    let body = loop {
        let (kind, body, body_end) = box_at(data, pos, moov_end)?;
        if kind == b"mvhd" {
            // Declared size must cover the fields read; the
            // window may cut the box after them.
            break data.get(body..body_end)?;
        }
        if body_end <= pos {
            return None;
        }
        pos = body_end;
    };
    let version = *body.first()?;
    let be32 = |off: usize| -> Option<u32> {
        let b = body.get(off..off + 4)?;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    };
    let be64 = |off: usize| -> Option<u64> {
        let b = body.get(off..off + 8)?;
        Some(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    };
    // body: version/flags(4), then created/modified, timescale, duration.
    let (timescale, duration) = match version {
        1 => (be32(4 + 16)? as u64, be64(4 + 20)?),
        0 => (be32(4 + 8)? as u64, be32(4 + 12)? as u64),
        _ => return None,
    };
    if timescale == 0 || duration == 0 {
        return None;
    }
    plausible_duration(duration as f64 / timescale as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_folder_cover_is_skipped_not_read_whole() {
        let dir = std::env::temp_dir().join(format!("crabby-track-cover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Sparse cover one byte over MAX_COVER_BYTES.
        let cover = dir.join("cover.jpg");
        let f = std::fs::File::create(&cover).unwrap();
        f.set_len(MAX_COVER_BYTES as u64 + 1).unwrap();
        drop(f);
        assert!(folder_cover(&dir.join("song.mp3")).is_none());
        // A small cover at the same path is picked up.
        std::fs::write(
            &cover,
            b"\xff\xd8\xff\xe0\0\x04JF\xff\xc0\0\x0b\x08\0\x08\0\x08\x01\x01\x11\0",
        )
        .unwrap();
        let art = folder_cover(&dir.join("song.mp3")).unwrap();
        assert_eq!(art.mime, "image/jpeg");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cover_magic_must_match_real_image() {
        // Claimed image/png with non-image bytes: rejected.
        assert!(cover_from("image/png", b"not an image").is_none());
        // Mismatched claim: sniffed type wins.
        let art = cover_from(
            "image/png",
            b"\xff\xd8\xff\xe0\0\x04JF\xff\xc0\0\x0b\x08\0\x08\0\x08\x01\x01\x11\0",
        )
        .unwrap();
        assert_eq!(art.mime, "image/jpeg");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_folder_cover_is_refused() {
        let dir =
            std::env::temp_dir().join(format!("crabby-track-cover-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.jpg");
        std::fs::write(
            &victim,
            b"\xff\xd8\xff\xe0\0\x04JF\xff\xc0\0\x0b\x08\0\x08\0\x08\x01\x01\x11\0",
        )
        .unwrap();
        std::os::unix::fs::symlink(&victim, dir.join("cover.jpg")).unwrap();
        assert!(folder_cover(&dir.join("song.mp3")).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn classify_extensions_case_insensitive() {
        assert_eq!(classify_extension("MP3"), Some(MediaKind::Audio));
        assert_eq!(classify_extension(".flac"), Some(MediaKind::Audio));
        assert_eq!(classify_extension("mkv"), Some(MediaKind::Video));
        assert_eq!(classify_extension("txt"), None);
        assert_eq!(
            classify_path(Path::new("/music/Song.FLAC")),
            Some(MediaKind::Audio)
        );
        assert_eq!(classify_path(Path::new("/music/noext")), None);
    }

    #[test]
    fn cover_art_id3_apic_and_flac_picture() {
        // ID3v2.3 with one APIC (front cover, PNG bytes).
        let png: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\0\x08\0\0\0\x08\x08\x06\0\0\0";
        let mut apic = vec![0u8]; // latin1 encoding
        apic.extend_from_slice(b"image/png\0");
        apic.push(3); // front cover
        apic.extend_from_slice(b"cover\0");
        apic.extend_from_slice(png);
        let mut tag = Vec::new();
        tag.extend_from_slice(b"APIC");
        tag.extend_from_slice(&(apic.len() as u32).to_be_bytes());
        tag.extend_from_slice(&[0, 0]);
        tag.extend_from_slice(&apic);
        let mut head = Vec::new();
        head.extend_from_slice(b"ID3");
        head.extend_from_slice(&[3, 0, 0]);
        let size = tag.len();
        head.extend_from_slice(&[
            ((size >> 21) & 0x7f) as u8,
            ((size >> 14) & 0x7f) as u8,
            ((size >> 7) & 0x7f) as u8,
            (size & 0x7f) as u8,
        ]);
        head.extend_from_slice(&tag);
        let art = extract_cover_art(&head).expect("APIC art");
        assert_eq!(art.mime, "image/png");
        assert_eq!(art.bytes, png);

        // FLAC with a PICTURE block (type 3, JPEG).
        let jpeg: &[u8] = b"\xff\xd8\xff\xe0\0\x04JF\xff\xc0\0\x0b\x08\0\x08\0\x08\x01\x01\x11\0";
        let mut pic = Vec::new();
        pic.extend_from_slice(&3u32.to_be_bytes());
        pic.extend_from_slice(&10u32.to_be_bytes());
        pic.extend_from_slice(b"image/jpeg");
        pic.extend_from_slice(&0u32.to_be_bytes()); // desc
        pic.extend_from_slice(&[0; 16]); // w/h/depth/colors
        pic.extend_from_slice(&(jpeg.len() as u32).to_be_bytes());
        pic.extend_from_slice(jpeg);
        let mut flac = Vec::new();
        flac.extend_from_slice(b"fLaC");
        flac.push(0x86); // last block, type 6
        flac.extend_from_slice(&[
            ((pic.len() >> 16) & 0xff) as u8,
            ((pic.len() >> 8) & 0xff) as u8,
            (pic.len() & 0xff) as u8,
        ]);
        flac.extend_from_slice(&pic);
        let art = extract_cover_art(&flac).expect("FLAC art");
        assert_eq!(art.mime, "image/jpeg");
        assert_eq!(art.bytes, jpeg);

        // No art in plain data; linked APIC ("-->") rejected.
        assert!(extract_cover_art(b"not audio at all").is_none());
    }

    #[test]
    fn filename_title_artist_track_number() {
        let (t, a, n) = title_from_filename(Path::new("03 - Nina Simone - Feeling Good.mp3"));
        // First " - " splits artist/title after the track number strip:
        // "Nina Simone - Feeling Good" -> artist Nina Simone.
        assert_eq!(
            (t.as_str(), a.as_str(), n),
            ("Feeling Good", "Nina Simone", Some(3))
        );
        let (t, a, n) = title_from_filename(Path::new("Blue_in_Green.flac"));
        assert_eq!((t.as_str(), a.as_str(), n), ("Blue in Green", "", None));
        let (t, _, n) = title_from_filename(Path::new("12. So What.mp3"));
        assert_eq!((t.as_str(), n), ("So What", Some(12)));
    }

    #[test]
    fn format_durations() {
        assert_eq!(format_duration(None), "--:--");
        assert_eq!(format_duration(Some(187.4)), "3:07");
        assert_eq!(format_duration(Some(3723.0)), "1:02:03");
        assert_eq!(format_duration(Some(f64::NAN)), "--:--");
    }

    fn id3_with_tlen(ms: &str) -> Vec<u8> {
        // ID3v2.3, one TLEN frame (UTF-8 encoding byte 3).
        let mut frame = b"TLEN".to_vec();
        let body_len = 1 + ms.len();
        frame.extend_from_slice(&(body_len as u32).to_be_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.push(3);
        frame.extend_from_slice(ms.as_bytes());
        let mut data = b"ID3".to_vec();
        data.extend_from_slice(&[3, 0, 0]);
        let size = frame.len();
        data.extend_from_slice(&[
            ((size >> 21) & 0x7F) as u8,
            ((size >> 14) & 0x7F) as u8,
            ((size >> 7) & 0x7F) as u8,
            (size & 0x7F) as u8,
        ]);
        data.extend_from_slice(&frame);
        data
    }

    #[test]
    fn id3_tlen_duration_parsed() {
        assert_eq!(id3_tlen_duration(&id3_with_tlen("187000")), Some(187.0));
        assert_eq!(id3_tlen_duration(b"ID3"), None);
        assert_eq!(id3_tlen_duration(b"not a tag at all"), None);
    }

    #[test]
    fn flac_streaminfo_duration() {
        // fLaC + STREAMINFO (last block, type 0, len 34):
        // rate 44100, total samples 44100*200 = 8_820_000.
        let mut body = vec![0u8; 34];
        let rate: u32 = 44100;
        body[10] = (rate >> 12) as u8;
        body[11] = (rate >> 4) as u8;
        body[12] = ((rate & 0xF) << 4) as u8; // + channels/bps zero bits
        let total: u64 = 8_820_000;
        body[13] = ((total >> 32) & 0xF) as u8;
        body[14] = (total >> 24) as u8;
        body[15] = (total >> 16) as u8;
        body[16] = (total >> 8) as u8;
        body[17] = total as u8;
        let mut data = b"fLaC".to_vec();
        data.push(0x80);
        data.extend_from_slice(&[0, 0, 34]);
        data.extend_from_slice(&body);
        assert_eq!(flac_duration(&data), Some(200.0));
        assert_eq!(flac_duration(b"fLaC"), None);
    }

    #[test]
    fn wav_and_mp4_durations() {
        // WAV: fmt byte_rate 176400, data 176400*10 bytes -> 10s.
        let mut wav = b"RIFF".to_vec();
        wav.extend_from_slice(&0u32.to_le_bytes());
        wav.extend_from_slice(b"WAVE");
        wav.extend_from_slice(b"fmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        let mut fmt = vec![0u8; 16];
        fmt[0..2].copy_from_slice(&1u16.to_le_bytes()); // PCM
        fmt[2..4].copy_from_slice(&2u16.to_le_bytes()); // channels
        fmt[4..8].copy_from_slice(&44100u32.to_le_bytes());
        fmt[8..12].copy_from_slice(&176400u32.to_le_bytes());
        fmt[12..14].copy_from_slice(&4u16.to_le_bytes()); // block align
        fmt[14..16].copy_from_slice(&16u16.to_le_bytes()); // bits
        wav.extend_from_slice(&fmt);
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&(1764000u32).to_le_bytes());
        assert_eq!(wav_duration(&wav), Some(10.0));

        // MP4 moov>mvhd v0: timescale 600, duration 72000 -> 120s.
        let mut mp4 = Vec::new();
        mp4.extend_from_slice(&36u32.to_be_bytes()); // moov size
        mp4.extend_from_slice(b"moov");
        mp4.extend_from_slice(&28u32.to_be_bytes()); // mvhd size
        mp4.extend_from_slice(b"mvhd");
        mp4.extend_from_slice(&[0, 0, 0, 0]); // version/flags
        mp4.extend_from_slice(&0u32.to_be_bytes()); // created
        mp4.extend_from_slice(&0u32.to_be_bytes()); // modified
        mp4.extend_from_slice(&600u32.to_be_bytes());
        mp4.extend_from_slice(&72000u32.to_be_bytes());
        assert_eq!(mp4_duration(&mp4), Some(120.0));
        assert_eq!(mp4_duration(b"junk"), None);
    }

    #[test]
    fn ogg_tags_and_duration_from_head() {
        use crate::ogg::test_fixtures::*;
        let id = vorbis_id(2, 44_100);
        let mut comment = b"\x03vorbis".to_vec();
        comment.extend(comment_body(
            "crabby-test",
            &[
                ("TITLE", "Ogg Title"),
                ("ARTIST", "Ogg Artist"),
                ("ALBUM", "Ogg Album"),
                ("DATE", "2024-05-01"),
                ("TRACKNUMBER", "7/12"),
            ],
            true,
        ));
        let mut data = packet_page(7, 0, BOS, 0, &[&id]);
        data.extend(packet_page(7, 1, 0, 0, &[&comment]));
        data.extend(packet_page(7, 2, EOS, 132_300, &[&[0u8; 10]]));

        let mut track =
            Track::from_path(1, PathBuf::from("unknown.ogg"), data.len() as u64).unwrap();
        track.apply_tags(&data);
        assert_eq!(track.title, "Ogg Title");
        assert_eq!(track.artist, "Ogg Artist");
        assert_eq!(track.album, "Ogg Album");
        assert_eq!(track.year, Some(2024));
        assert_eq!(track.track_no, Some(7));
        assert_eq!(
            duration_from_bytes(&data, &track.path),
            Some(3.0),
            "132300 frames at 44.1 kHz"
        );
    }

    #[test]
    fn apply_tags_overlays_filename_defaults() {
        // Build an ID3v2.3 with TIT2/TPE1 via crabby-core's parser.
        let frame = |id: &[u8; 4], text: &str| {
            let mut f = id.to_vec();
            f.extend_from_slice(&((1 + text.len()) as u32).to_be_bytes());
            f.extend_from_slice(&[0, 0, 3]);
            f.extend_from_slice(text.as_bytes());
            f
        };
        let mut frames = frame(b"TIT2", "So What");
        frames.extend(frame(b"TPE1", "Miles Davis"));
        frames.extend(frame(b"TRCK", "1/5"));
        let mut data = b"ID3".to_vec();
        data.extend_from_slice(&[3, 0, 0]);
        let size = frames.len();
        data.extend_from_slice(&[
            ((size >> 21) & 0x7F) as u8,
            ((size >> 14) & 0x7F) as u8,
            ((size >> 7) & 0x7F) as u8,
            (size & 0x7F) as u8,
        ]);
        data.extend_from_slice(&frames);
        let mut track = Track::from_path(1, PathBuf::from("/m/unknown.mp3"), 10).expect("audio");
        track.apply_tags(&data);
        assert_eq!(track.title, "So What");
        assert_eq!(track.artist, "Miles Davis");
        assert_eq!(track.track_no, Some(1));
    }
    #[test]
    fn m4a_tags_duration_and_cover_from_head() {
        let data = crate::mp4::test_fixtures::sample_m4a();
        let path = PathBuf::from("/music/unknown.m4a");
        assert_eq!(duration_from_bytes(&data, &path), Some(187.0));
        let mut track = Track::from_path(1, path, data.len() as u64).expect("audio");
        track.apply_tags(&data);
        assert_eq!(track.title, "Blue in Green");
        assert_eq!(track.artist, "Miles Davis");
        assert_eq!(track.album, "Kind of Blue");
        assert_eq!(track.genre, "Jazz");
        assert_eq!(track.year, Some(1959));
        assert_eq!(track.track_no, Some(3));
        let cover = track.cover.as_ref().expect("covr cover art");
        assert_eq!(cover.mime, "image/jpeg");
    }

    #[test]
    fn m4a_moov_at_end_probes_past_head_window() {
        // 5 MiB of mdat before moov: the 4 MiB head window
        // cannot see the metadata, the seek-walking path
        // probe must.
        let dir = std::env::temp_dir().join(format!("crabby-track-mp4-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("song.m4a");
        let data = crate::mp4::test_fixtures::sample_m4a_moov_at_end(5 * 1024 * 1024);
        std::fs::write(&path, &data).unwrap();
        let track = Track::probe(1, path, data.len() as u64).expect("audio track");
        assert_eq!(track.title, "Blue in Green");
        assert_eq!(track.artist, "Miles Davis");
        assert_eq!(track.duration_secs, Some(187.0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn matroska_duration_and_title_from_head() {
        let data = crate::matroska::test_fixtures::sample_mkv();
        let path = PathBuf::from("/v/harbor.mkv");
        assert_eq!(duration_from_bytes(&data, &path), Some(5400.0));
        let mut track = Track::from_path(1, path, data.len() as u64).expect("video");
        track.apply_tags(&data);
        assert_eq!(track.title, "The Quiet Harbor");
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    fn id3_tlen(body: &[u8]) -> Vec<u8> {
        let mut frame = b"TLEN".to_vec();
        frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(body);
        let mut data = b"ID3".to_vec();
        data.extend_from_slice(&[3, 0, 0]);
        let size = frame.len();
        data.extend_from_slice(&[
            ((size >> 21) & 0x7F) as u8,
            ((size >> 14) & 0x7F) as u8,
            ((size >> 7) & 0x7F) as u8,
            (size & 0x7F) as u8,
        ]);
        data.extend_from_slice(&frame);
        data
    }
    #[test]
    fn proof15_tlen_digits_are_not_fabricated() {
        // Digits embedded in junk are not a duration.
        for body in [
            &b"\x03abc123def456"[..],
            b"\x03-5000",
            b"\x031.5",
            b"\x0312x",
            b"\x09",
        ] {
            assert_eq!(id3_tlen_duration(&id3_tlen(body)), None, "{body:?}");
        }
        assert_eq!(id3_tlen_duration(&id3_tlen(b"\x03187000")), Some(187.0));
        assert_eq!(id3_tlen_duration(&id3_tlen(b"\x03 187000 ")), Some(187.0));
        // UTF-16BE with BOM (encoding 1) still decodes.
        let mut body = vec![1u8, 0xFE, 0xFF];
        for c in "5000".chars() {
            body.extend_from_slice(&(c as u16).to_be_bytes());
        }
        assert_eq!(id3_tlen_duration(&id3_tlen(&body)), Some(5.0));
    }
    #[test]
    fn proof15_flac_streaminfo_must_be_first_and_full() {
        // A later type-0 block after padding is not STREAMINFO.
        let mut data = b"fLaC".to_vec();
        data.push(0x01); // padding, not last
        data.extend_from_slice(&[0, 0, 4]);
        data.extend_from_slice(&[0; 4]);
        data.push(0x80);
        data.extend_from_slice(&[0, 0, 34]);
        let mut body = vec![0u8; 34];
        body[10] = (44100u32 >> 12) as u8;
        body[11] = (44100u32 >> 4) as u8;
        body[12] = ((44100u32 & 0xF) << 4) as u8;
        body[17] = 1;
        data.extend_from_slice(&body);
        assert_eq!(flac_duration(&data), None);
        // Truncated STREAMINFO (18 of 34 bytes) is refused.
        let mut data = b"fLaC".to_vec();
        data.push(0x80);
        data.extend_from_slice(&[0, 0, 18]);
        data.extend_from_slice(&body[..18]);
        assert_eq!(flac_duration(&data), None);
    }
    #[test]
    fn proof15_avi_mp4_magic_inside_payload_is_not_a_header() {
        // "avih" inside a JUNK chunk must not be read as the
        // AVI header; the real avih in hdrl wins.
        let mut avi = b"RIFF".to_vec();
        avi.extend_from_slice(&0u32.to_le_bytes());
        avi.extend_from_slice(b"AVI ");
        avi.extend_from_slice(b"JUNK");
        avi.extend_from_slice(&24u32.to_le_bytes());
        avi.extend_from_slice(b"avih");
        avi.extend_from_slice(&[0; 20]); // fake: usec=0 would fail; make it plausible
        let fake_at = avi.len() - 20;
        avi[fake_at..fake_at + 4].copy_from_slice(&1_000_000u32.to_le_bytes());
        avi[fake_at + 16..fake_at + 20].copy_from_slice(&999u32.to_le_bytes());
        avi.extend_from_slice(b"LIST");
        avi.extend_from_slice(&64u32.to_le_bytes());
        avi.extend_from_slice(b"hdrl");
        avi.extend_from_slice(b"avih");
        avi.extend_from_slice(&56u32.to_le_bytes());
        let mut avih = vec![0u8; 56];
        avih[0..4].copy_from_slice(&40_000u32.to_le_bytes()); // 25fps
        avih[16..20].copy_from_slice(&250u32.to_le_bytes()); // 10s
        avi.extend_from_slice(&avih);
        assert_eq!(avi_duration(&avi), Some(10.0));
        // "mvhd" inside a free box is payload, not the header.
        let mut mp4 = Vec::new();
        let mut free = b"free".to_vec();
        free.extend_from_slice(b"mvhd");
        free.extend_from_slice(&[0; 4]);
        free.extend_from_slice(&0u32.to_be_bytes());
        free.extend_from_slice(&0u32.to_be_bytes());
        free.extend_from_slice(&600u32.to_be_bytes());
        free.extend_from_slice(&72000u32.to_be_bytes());
        mp4.extend_from_slice(&((free.len() + 4) as u32).to_be_bytes());
        mp4.extend_from_slice(&free);
        // Real moov>mvhd: timescale 1000, duration 5000 -> 5s.
        let mut mvhd = b"mvhd".to_vec();
        mvhd.extend_from_slice(&[0; 4]);
        mvhd.extend_from_slice(&0u32.to_be_bytes());
        mvhd.extend_from_slice(&0u32.to_be_bytes());
        mvhd.extend_from_slice(&1000u32.to_be_bytes());
        mvhd.extend_from_slice(&5000u32.to_be_bytes());
        let mut moov = b"moov".to_vec();
        moov.extend_from_slice(&((mvhd.len() + 4) as u32).to_be_bytes());
        moov.extend_from_slice(&mvhd);
        mp4.extend_from_slice(&((moov.len() + 4) as u32).to_be_bytes());
        mp4.extend_from_slice(&moov);
        assert_eq!(mp4_duration(&mp4), Some(5.0));
        // Bare mvhd with no box structure is not a header.
        assert_eq!(mp4_duration(&mvhd), None);
        assert_eq!(format_duration(Some(1.0e30)), "--:--");
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_filename_digits_need_a_separator() {
        // "123abc" is a title, not track 123 + "abc".
        let (title, _, no) = title_from_filename(Path::new("/m/123abc.mp3"));
        assert_eq!((title.as_str(), no), ("123abc", None));
        let (title, _, no) = title_from_filename(Path::new("/m/03 - Song.mp3"));
        assert_eq!((title.as_str(), no), ("Song", Some(3)));
        let (title, _, no) = title_from_filename(Path::new("/m/03.Song.mp3"));
        assert_eq!((title.as_str(), no), ("Song", Some(3)));
    }
    #[test]
    fn proof24_whitespace_tags_do_not_clobber_filename() {
        let mut track = Track::from_path(0, PathBuf::from("/m/Real Title.m4a"), 1).unwrap();
        track.artist = "Real Artist".into();
        let mut info = crate::mp4::parse_mp4(&crate::mp4::test_fixtures::sample_mp4()).unwrap();
        info.metadata.title = Some("   ".into());
        info.metadata.artist = Some("  ".into());
        info.metadata.album_artist = Some("Album Artist".into());
        track.apply_mp4_info(&info);
        assert_eq!(track.title, "Real Title");
        assert_eq!(track.artist, "Album Artist", "blank artist falls through");
    }
}

#[cfg(test)]
mod proof218b_tests {
    use super::*;

    /// One-frame ID3 tag with caller-chosen header/frame
    /// mutations, for the refusal cases below.
    fn id3_one_frame(
        version: u8,
        header_flags: u8,
        tag_size_high_bit: bool,
        frame_id: &[u8; 4],
        frame_format_flags: u8,
        frame_size_high_bit: bool,
        body: &[u8],
    ) -> Vec<u8> {
        let mut tag = Vec::new();
        tag.extend_from_slice(frame_id);
        let size = body.len();
        if version >= 4 {
            tag.extend_from_slice(&[
                ((size >> 21) & 0x7f) as u8,
                ((size >> 14) & 0x7f) as u8,
                ((size >> 7) & 0x7f) as u8,
                (size & 0x7f) as u8,
            ]);
        } else {
            tag.extend_from_slice(&(size as u32).to_be_bytes());
        }
        if frame_size_high_bit {
            let last = tag.len() - 1;
            tag[last] |= 0x80;
        }
        tag.extend_from_slice(&[0, frame_format_flags]);
        tag.extend_from_slice(body);
        let mut head = b"ID3".to_vec();
        head.extend_from_slice(&[version, 0, header_flags]);
        let total = tag.len();
        let mut size_bytes = [
            ((total >> 21) & 0x7f) as u8,
            ((total >> 14) & 0x7f) as u8,
            ((total >> 7) & 0x7f) as u8,
            (total & 0x7f) as u8,
        ];
        if tag_size_high_bit {
            size_bytes[3] |= 0x80;
        }
        head.extend_from_slice(&size_bytes);
        head.extend_from_slice(&tag);
        head
    }

    fn apic_body() -> Vec<u8> {
        let mut apic = vec![0u8];
        apic.extend_from_slice(b"image/png\0");
        apic.push(3);
        apic.extend_from_slice(b"cover\0");
        apic.extend_from_slice(
            b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\0\x08\0\0\0\x08\x08\x06\0\0\0",
        );
        apic
    }

    #[test]
    fn proof218b_id3_cover_refuses_unreadable_layouts() {
        let body = apic_body();
        // Honest v2.3/v2.4 tags still extract.
        for version in [3u8, 4] {
            let head = id3_one_frame(version, 0, false, b"APIC", 0, false, &body);
            assert!(extract_cover_art(&head).is_some(), "v2.{version}");
        }
        // v2.2 uses 6-byte frame headers (PIC, not APIC) and
        // unknown majors have no defined layout here: parsing
        // either with the v2.3 layout invents frames, the
        // same refusal lyrics/TLEN already make.
        for version in [0u8, 2, 5] {
            let head = id3_one_frame(version, 0, false, b"APIC", 0, false, &body);
            assert!(extract_cover_art(&head).is_none(), "version {version}");
        }
        // Unsynchronisation / extended-header / reserved
        // header flags change the byte layout this walk does
        // not implement: refuse, never extract shifted bytes.
        for flags in [0x80u8, 0x40, 0x01] {
            let head = id3_one_frame(3, flags, false, b"APIC", 0, false, &body);
            assert!(extract_cover_art(&head).is_none(), "flags {flags:#04x}");
        }
        // Syncsafe sizes with a high bit set are not syncsafe:
        // masking repaired them into a size the file does
        // not state (tag size, and v2.4 frame size).
        let head = id3_one_frame(3, 0, true, b"APIC", 0, false, &body);
        assert!(extract_cover_art(&head).is_none(), "tag size high bit");
        let head = id3_one_frame(4, 0, false, b"APIC", 0, true, &body);
        assert!(extract_cover_art(&head).is_none(), "frame size high bit");
        // A compressed/encrypted/grouped APIC body is not the
        // plain layout parsed here.
        for format in [0x80u8, 0x40, 0x20] {
            let head = id3_one_frame(3, 0, false, b"APIC", format, false, &body);
            assert!(extract_cover_art(&head).is_none(), "format {format:#04x}");
        }
        // v2.4 format flags: grouping/compression/encryption/
        // frame-unsync/data-length-indicator all shift the body.
        for format in [0x40u8, 0x08, 0x04, 0x02, 0x01] {
            let head = id3_one_frame(4, 0, false, b"APIC", format, false, &body);
            assert!(
                extract_cover_art(&head).is_none(),
                "v4 format {format:#04x}"
            );
        }
    }

    #[test]
    fn proof218b_id3_tlen_refuses_unreadable_layouts() {
        let body = b"\x03187000";
        let head = id3_one_frame(3, 0, false, b"TLEN", 0, false, body);
        assert_eq!(id3_tlen_duration(&head), Some(187.0));
        for (version, header_flags, tag_high, format, frame_high) in [
            (3u8, 0x80u8, false, 0u8, false), // unsynchronisation
            (3, 0x40, false, 0, false),       // extended header
            (3, 0, true, 0, false),           // tag size not syncsafe
            (4, 0, false, 0, true),           // frame size not syncsafe
            (3, 0, false, 0x80, false),       // compressed frame
            (4, 0, false, 0x08, false),       // compressed frame v2.4
        ] {
            let head = id3_one_frame(
                version,
                header_flags,
                tag_high,
                b"TLEN",
                format,
                frame_high,
                body,
            );
            assert_eq!(
                id3_tlen_duration(&head),
                None,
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
    /// ID3 unsynchronisation encoding: insert 0x00 after a
    /// 0xFF that precedes a byte with the top three bits set.
    fn unsync_encode(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, &b) in data.iter().enumerate() {
            out.push(b);
            if b == 0xFF && data.get(i + 1).is_some_and(|n| n & 0xE0 == 0xE0) {
                out.push(0);
            }
        }
        out
    }
    fn jpeg(w: u16, h: u16) -> Vec<u8> {
        // SOI, APP0, SOF0 with the given geometry.
        let mut out = vec![0xFF, 0xD8, 0xFF, 0xE0, 0, 4, b'J', b'F'];
        out.extend_from_slice(&[0xFF, 0xC0, 0, 11, 8]);
        out.extend_from_slice(&h.to_be_bytes());
        out.extend_from_slice(&w.to_be_bytes());
        out.extend_from_slice(&[1, 1, 0x11, 0]);
        out
    }
    fn apic(image: &[u8]) -> Vec<u8> {
        let mut body = vec![0u8];
        body.extend_from_slice(b"image/jpeg\0");
        body.push(3);
        body.extend_from_slice(b"cover\0");
        body.extend_from_slice(image);
        body
    }

    #[test]
    fn proof221b_id3_unsync_and_extended_cover_and_tlen() {
        let image = jpeg(8, 8);
        // v2.3 tag-level unsynchronisation: the whole frame
        // area is encoded (JPEG FF E0 / FF C0 gain a 00);
        // extraction must return the exact original bytes.
        let plain = frame(3, b"APIC", 0, &apic(&image));
        let head = tag(3, 0x80, &unsync_encode(&plain));
        let art = extract_cover_art(&head).expect("unsync APIC");
        assert_eq!(art.bytes, image);
        // v2.3 extended header (size 6: flags + padding size)
        // precedes the frames.
        let mut body = vec![0, 0, 0, 6, 0, 0, 0, 0, 0, 0];
        body.extend_from_slice(&plain);
        let head = tag(3, 0x40, &body);
        assert_eq!(extract_cover_art(&head).expect("ext APIC").bytes, image);
        // v2.4 extended header (syncsafe size 6 incl. itself,
        // one flag byte) precedes TLEN.
        let mut body = vec![0, 0, 0, 6, 1, 0];
        body.extend_from_slice(&frame(4, b"TLEN", 0, b"\x03187000"));
        assert_eq!(id3_tlen_duration(&tag(4, 0x40, &body)), Some(187.0));
        // v2.4 tag-level unsync: every frame body is encoded;
        // frame sizes state the decoded size. TIT2 carries
        // the escape, TLEN is identity-encoded.
        let tit2 = frame(4, b"TIT2", 0, b"\x00A\xff\xe0B");
        let tlen = frame(4, b"TLEN", 0, b"\x03187000");
        let mut body = unsync_encode(&tit2[..10]);
        body.extend_from_slice(&unsync_encode(&tit2[10..]));
        body.extend_from_slice(&tlen);
        assert_eq!(id3_tlen_duration(&tag(4, 0x80, &body)), Some(187.0));
        // Malformed extended headers stay refused: v2.3 size
        // other than 6/10, CRC flag without the CRC field,
        // v2.4 size below the 6-byte minimum, reserved
        // extended-flag bits.
        for (version, ext) in [
            (3u8, vec![0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0]),
            (3, vec![0, 0, 0, 6, 0x80, 0, 0, 0, 0, 0]),
            (4, vec![0, 0, 0, 5, 1, 0]),
            (4, vec![0, 0, 0, 6, 1, 0x01]),
        ] {
            let mut body = ext;
            body.extend_from_slice(&frame(version, b"APIC", 0, &apic(&image)));
            assert!(
                extract_cover_art(&tag(version, 0x40, &body)).is_none(),
                "v{version} malformed extended header accepted"
            );
        }
    }

    #[test]
    fn proof221b_id3_v4_frame_unsync_apic() {
        // Frame-level unsynchronisation (v2.4 format flag
        // 0x02) without the tag flag: body is encoded, the
        // size field states the decoded size.
        let image = jpeg(8, 8);
        let body = apic(&image);
        let mut raw = b"APIC".to_vec();
        raw.extend_from_slice(&syncsafe(body.len()));
        raw.extend_from_slice(&[0, 0x02]);
        raw.extend_from_slice(&unsync_encode(&body));
        let art = extract_cover_art(&tag(4, 0, &raw)).expect("frame-unsync APIC");
        assert_eq!(art.bytes, image);
    }

    #[test]
    fn proof221b_id3_core_overlay_consistent() {
        let title_of = |head: &[u8]| {
            let mut track = Track::from_path(0, PathBuf::from("/m/Filename Title.mp3"), 1).unwrap();
            track.apply_tags(head);
            track.title
        };
        // Unsynchronised TIT2 decodes exactly (no NUL-split
        // truncation at the inserted escape byte).
        let plain = frame(3, b"TIT2", 0, b"\x00A\xff\xe0B");
        assert_eq!(
            title_of(&tag(3, 0x80, &unsync_encode(&plain))),
            "A\u{ff}\u{e0}B"
        );
        // Extended-header TIT2 is found past the header.
        let mut body = vec![0, 0, 0, 6, 0, 0, 0, 0, 0, 0];
        body.extend_from_slice(&frame(3, b"TIT2", 0, b"\x03Real Title"));
        assert_eq!(title_of(&tag(3, 0x40, &body)), "Real Title");
        // Layouts the media walks refuse must not leak in
        // through the core parser: reserved header flag,
        // compressed frame body, non-syncsafe tag size.
        let plain = frame(3, b"TIT2", 0, b"\x03Forged");
        assert_eq!(title_of(&tag(3, 0x01, &plain)), "Filename Title");
        let compressed = frame(3, b"TIT2", 0x80, b"\x03Forged");
        assert_eq!(title_of(&tag(3, 0, &compressed)), "Filename Title");
        let mut head = tag(3, 0, &plain);
        head[9] |= 0x80;
        assert_eq!(title_of(&head), "Filename Title");
    }

    #[test]
    fn proof221b_cover_dimensions_hidden_headers() {
        // JPEG fill bytes (repeated 0xFF) before SOF0 must
        // not hide a dimension bomb from the cap.
        let mut bomb = vec![0xFF, 0xD8, 0xFF, 0xFF, 0xFF, 0xC0, 0, 11, 8];
        bomb.extend_from_slice(&60_000u16.to_be_bytes());
        bomb.extend_from_slice(&60_000u16.to_be_bytes());
        bomb.extend_from_slice(&[1, 1, 0x11, 0]);
        assert!(cover_from("image/jpeg", &bomb).is_none(), "fill-hidden SOF");
        let mut small = vec![0xFF, 0xD8, 0xFF, 0xFF, 0xC0, 0, 11, 8];
        small.extend_from_slice(&8u16.to_be_bytes());
        small.extend_from_slice(&8u16.to_be_bytes());
        small.extend_from_slice(&[1, 1, 0x11, 0]);
        assert!(cover_from("image/jpeg", &small).is_some());
        // PNG: an ancillary chunk before IHDR (the render
        // decoder walks chunks to IHDR) must not hide it.
        let png = |w: u32, h: u32| {
            let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
            out.extend_from_slice(&4u32.to_be_bytes());
            out.extend_from_slice(b"tEXt");
            out.extend_from_slice(b"k\0v\0");
            out.extend_from_slice(&[0, 0, 0, 0]); // CRC (unchecked here)
            out.extend_from_slice(&13u32.to_be_bytes());
            out.extend_from_slice(b"IHDR");
            out.extend_from_slice(&w.to_be_bytes());
            out.extend_from_slice(&h.to_be_bytes());
            out.extend_from_slice(&[8, 6, 0, 0, 0]);
            out
        };
        assert!(cover_from("image/png", &png(100_000, 100_000)).is_none());
        assert!(cover_from("image/png", &png(8, 8)).is_some());
        // BMP whose DIB header is not the >=40-byte layout
        // the decoder reads i32 geometry from: the u16
        // fields look small while the i32 fields are huge.
        let mut bmp = b"BM".to_vec();
        bmp.resize(14, 0);
        bmp.extend_from_slice(&12u32.to_le_bytes()); // DIB size
        bmp.extend_from_slice(&100_000u32.to_le_bytes());
        bmp.extend_from_slice(&100_000u32.to_le_bytes());
        assert!(cover_from("image/bmp", &bmp).is_none(), "core-BMP geometry");
    }

    #[test]
    fn proof221b_apic_unknown_text_encoding_refused() {
        // APIC description encoding is 0..=3; an unknown
        // encoding has no defined terminator, so the image
        // offset would be a guess.
        let mut body = vec![9u8];
        body.extend_from_slice(b"image/jpeg\0");
        body.push(3);
        body.extend_from_slice(b"cover\0");
        body.extend_from_slice(&jpeg(8, 8));
        let head = tag(3, 0, &frame(3, b"APIC", 0, &body));
        assert!(extract_cover_art(&head).is_none());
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
    fn frame(version: u8, id: &[u8; 4], status: u8, format: u8, body: &[u8]) -> Vec<u8> {
        let mut out = id.to_vec();
        if version >= 4 {
            out.extend_from_slice(&syncsafe(body.len()));
        } else {
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        }
        out.extend_from_slice(&[status, format]);
        out.extend_from_slice(body);
        out
    }
    /// Frame whose size states the decoded body length while
    /// the stored body is unsync-encoded (v2.4 frame/tag
    /// unsynchronisation, v2.3 whole-tag).
    fn frame_encoded(
        version: u8,
        id: &[u8; 4],
        format: u8,
        decoded: &[u8],
        encoded: &[u8],
    ) -> Vec<u8> {
        let mut out = id.to_vec();
        if version >= 4 {
            out.extend_from_slice(&syncsafe(decoded.len()));
        } else {
            out.extend_from_slice(&(decoded.len() as u32).to_be_bytes());
        }
        out.extend_from_slice(&[0, format]);
        out.extend_from_slice(encoded);
        out
    }
    fn tag(version: u8, flags: u8, body: &[u8]) -> Vec<u8> {
        let mut out = b"ID3".to_vec();
        out.extend_from_slice(&[version, 0, flags]);
        out.extend_from_slice(&syncsafe(body.len()));
        out.extend_from_slice(body);
        out
    }
    fn unsync_encode(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, &b) in data.iter().enumerate() {
            out.push(b);
            if b == 0xFF && data.get(i + 1).is_some_and(|n| n & 0xE0 == 0xE0) {
                out.push(0);
            }
        }
        out
    }
    fn jpeg(w: u16, h: u16) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8, 0xFF, 0xE0, 0, 4, b'J', b'F'];
        out.extend_from_slice(&[0xFF, 0xC0, 0, 11, 8]);
        out.extend_from_slice(&h.to_be_bytes());
        out.extend_from_slice(&w.to_be_bytes());
        out.extend_from_slice(&[1, 1, 0x11, 0]);
        out
    }
    fn apic(image: &[u8]) -> Vec<u8> {
        let mut body = vec![0u8];
        body.extend_from_slice(b"image/jpeg\0");
        body.push(3);
        body.extend_from_slice(b"cover\0");
        body.extend_from_slice(image);
        body
    }
    fn title_of(head: &[u8]) -> String {
        let mut track = Track::from_path(0, PathBuf::from("/m/Filename Title.mp3"), 1).unwrap();
        track.apply_tags(head);
        track.title
    }
    fn frame22(id: &[u8; 3], body: &[u8]) -> Vec<u8> {
        let mut out = id.to_vec();
        out.extend_from_slice(&[
            ((body.len() >> 16) & 0xff) as u8,
            ((body.len() >> 8) & 0xff) as u8,
            (body.len() & 0xff) as u8,
        ]);
        out.extend_from_slice(body);
        out
    }
    fn pic(format: &[u8; 3], image: &[u8]) -> Vec<u8> {
        let mut body = vec![0u8];
        body.extend_from_slice(format);
        body.push(3);
        body.extend_from_slice(b"cover\0");
        body.extend_from_slice(image);
        body
    }

    #[test]
    fn proof222b_id3_unsync_no_escape_pins_and_tail_escape() {
        let image = jpeg(8, 8);
        // Pins: an unsync claim with no escape anywhere is
        // not decoded on trust (v2.3 tag, v2.4 tag), and a
        // no-escape frame-unsync APIC is skipped without
        // poisoning the plain frame after it.
        let plain = frame(3, b"APIC", 0, 0, &apic(&image));
        assert!(extract_cover_art(&tag(3, 0x80, &plain)).is_none());
        let tlen = frame(4, b"TLEN", 0, 0, b"\x03187000");
        assert_eq!(id3_tlen_duration(&tag(4, 0x80, &tlen)), None);
        let mut body = frame(4, b"APIC", 0, 0x02, &apic(&image));
        body.extend_from_slice(&tlen);
        let head = tag(4, 0, &body);
        assert!(extract_cover_art(&head).is_none());
        assert_eq!(id3_tlen_duration(&head), Some(187.0));
        // A body ending in 0xFF is stored FF 00 (the escape
        // has no following byte inside the frame): the walk
        // must consume it, not land on the 00 and lose every
        // later frame.
        let mut tail_image = image.clone();
        tail_image.push(0xFF);
        let decoded = apic(&tail_image);
        let mut encoded = unsync_encode(&decoded);
        encoded.push(0);
        let mut body = frame_encoded(4, b"APIC", 0x02, &decoded, &encoded);
        body.extend_from_slice(&tlen);
        let head = tag(4, 0, &body);
        assert_eq!(
            extract_cover_art(&head).expect("tail APIC").bytes,
            tail_image
        );
        assert_eq!(id3_tlen_duration(&head), Some(187.0));
        // Same tail escape as the only escape in a v2.3
        // whole-tag unsync area: it evidences the encoding.
        let mut body = frame(3, b"TLEN", 0, 0, b"\x03187000");
        body.extend_from_slice(&[0xFF, 0x00]);
        assert_eq!(id3_tlen_duration(&tag(3, 0x80, &body)), Some(187.0));
    }

    #[test]
    fn proof222b_id3_grouping_and_dli_prefixes_decoded() {
        let image = jpeg(8, 8);
        // Grouping identity is a one-byte prefix; the rest
        // of the body is the plain frame layout.
        let mut grouped = vec![7u8];
        grouped.extend_from_slice(&apic(&image));
        let head = tag(3, 0, &frame(3, b"APIC", 0, 0x20, &grouped));
        assert_eq!(extract_cover_art(&head).expect("grouped APIC").bytes, image);
        let mut grouped = vec![3u8];
        grouped.extend_from_slice(b"\x03187000");
        let head = tag(4, 0, &frame(4, b"TLEN", 0, 0x40, &grouped));
        assert_eq!(id3_tlen_duration(&head), Some(187.0));
        let mut grouped = vec![1u8];
        grouped.extend_from_slice(b"\x03Grouped Title");
        let head = tag(4, 0, &frame(4, b"TIT2", 0, 0x40, &grouped));
        assert_eq!(title_of(&head), "Grouped Title");
        // Data-length indicator alone (no compression): a
        // syncsafe prefix stating the plain body length.
        let plain = b"\x03187000";
        let mut dli = syncsafe(plain.len()).to_vec();
        dli.extend_from_slice(plain);
        let head = tag(4, 0, &frame(4, b"TLEN", 0, 0x01, &dli));
        assert_eq!(id3_tlen_duration(&head), Some(187.0));
        // A DLI that disagrees with the stored body, or is
        // not syncsafe, is not a prefix we can strip.
        let mut bad = syncsafe(999).to_vec();
        bad.extend_from_slice(plain);
        let head = tag(4, 0, &frame(4, b"TLEN", 0, 0x01, &bad));
        assert_eq!(id3_tlen_duration(&head), None);
        let mut bad = vec![0, 0, 0, 0x87];
        bad.extend_from_slice(plain);
        let head = tag(4, 0, &frame(4, b"TLEN", 0, 0x01, &bad));
        assert_eq!(id3_tlen_duration(&head), None);
        // Grouping with an empty body has no prefix to strip.
        let head = tag(4, 0, &frame(4, b"TLEN", 0, 0x40, &[]));
        assert_eq!(id3_tlen_duration(&head), None);
    }

    #[test]
    fn proof222b_id3_compression_encryption_do_not_poison() {
        let image = jpeg(8, 8);
        // v2.4 tag unsync with a compressed frame first: its
        // body is still unsync-encoded, so the walk can step
        // over it (skipping the unreadable body) and reach
        // the APIC after it instead of truncating the tag.
        let compressed = b"\x03A\xff\xe0B";
        let mut body = frame_encoded(4, b"TIT2", 0x08, compressed, &unsync_encode(compressed));
        let apic_body = apic(&image);
        body.extend_from_slice(&frame_encoded(
            4,
            b"APIC",
            0,
            &apic_body,
            &unsync_encode(&apic_body),
        ));
        let head = tag(4, 0x80, &body);
        assert_eq!(
            extract_cover_art(&head)
                .expect("APIC past compressed")
                .bytes,
            image
        );
        assert_eq!(title_of(&head), "Filename Title");
        // Frame unsync combined with encryption: decode the
        // unsync layer to step over it; the encrypted body
        // itself is never parsed, later frames survive.
        let encrypted = b"\x03A\xff\xe0B";
        let mut body = frame_encoded(4, b"TIT2", 0x06, encrypted, &unsync_encode(encrypted));
        body.extend_from_slice(&frame(4, b"TLEN", 0, 0, b"\x03187000"));
        let head = tag(4, 0, &body);
        assert_eq!(id3_tlen_duration(&head), Some(187.0));
        assert_eq!(title_of(&head), "Filename Title");
        // Pins: compressed/encrypted frames are skipped, a
        // later plain frame of the same kind still wins.
        let mut body = frame(3, b"TIT2", 0, 0x80, b"\x03Forged");
        body.extend_from_slice(&frame(3, b"TIT2", 0, 0, b"\x03Real Title"));
        assert_eq!(title_of(&tag(3, 0, &body)), "Real Title");
        let mut body = frame(4, b"APIC", 0, 0x09, &apic(&image));
        body.extend_from_slice(&frame(4, b"TLEN", 0, 0, b"\x03187000"));
        let head = tag(4, 0, &body);
        assert!(extract_cover_art(&head).is_none());
        assert_eq!(id3_tlen_duration(&head), Some(187.0));
    }

    #[test]
    fn proof222b_id3v22_pic_and_text() {
        let image = jpeg(8, 8);
        // v2.2 PIC: encoding, 3-char format, picture type,
        // terminated description, image data; 6-byte frame
        // headers (3-char ID, 3-byte size, no flags).
        let head = tag(2, 0, &frame22(b"PIC", &pic(b"JPG", &image)));
        let art = extract_cover_art(&head).expect("v2.2 PIC");
        assert_eq!(art.mime, "image/jpeg");
        assert_eq!(art.bytes, image);
        // v2.2 text/duration frames reach the same consumers.
        // v2.2 text encoding is Latin-1 (0) or UTF-16 (1).
        let mut body = frame22(b"TT2", b"\x00Real Title");
        body.extend_from_slice(&frame22(b"TP1", b"\x00An Artist"));
        body.extend_from_slice(&frame22(b"TLE", b"\x00187000"));
        let head = tag(2, 0, &body);
        assert_eq!(title_of(&head), "Real Title");
        assert_eq!(id3_tlen_duration(&head), Some(187.0));
        // Linked PIC ("-->") and an unknown format claim are
        // not embedded art we can name.
        let head = tag(2, 0, &frame22(b"PIC", &pic(b"-->", &image)));
        assert!(extract_cover_art(&head).is_none());
        let head = tag(2, 0, &frame22(b"PIC", &pic(b"XYZ", &image)));
        assert!(extract_cover_art(&head).is_none());
        // Whole-tag compression (v2.2 header flag 0x40) is a
        // layout we do not decode; reserved flags likewise.
        let head = tag(2, 0x40, &frame22(b"PIC", &pic(b"JPG", &image)));
        assert!(extract_cover_art(&head).is_none());
        let head = tag(2, 0x01, &frame22(b"PIC", &pic(b"JPG", &image)));
        assert!(extract_cover_art(&head).is_none());
        // v2.2 unsynchronisation decodes exactly; with no
        // escape present the claim stays refused.
        let plain = frame22(b"PIC", &pic(b"JPG", &image));
        let head = tag(2, 0x80, &unsync_encode(&plain));
        assert_eq!(extract_cover_art(&head).expect("unsync PIC").bytes, image);
        assert!(extract_cover_art(&tag(2, 0x80, &plain)).is_none());
    }

    #[test]
    fn proof222b_cover_unparseable_dimensions_refused() {
        // Magic bytes alone do not bound decode memory: a
        // header whose dimensions cannot be parsed exactly
        // is refused, never waved through uncapped.
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("image/png", b"\x89PNG\r\n\x1a\nfake-png-body".to_vec()),
            ("image/jpeg", b"\xff\xd8\xff\xe0jpeg".to_vec()),
            // Scan data before any SOF.
            (
                "image/jpeg",
                vec![0xFF, 0xD8, 0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 0x3F, 0],
            ),
            // SOF segment too short to hold the dimensions
            // that follow it in the stream.
            (
                "image/jpeg",
                vec![0xFF, 0xD8, 0xFF, 0xC0, 0, 2, 8, 0, 8, 0, 8, 1, 1, 0x11, 0],
            ),
            ("image/gif", b"GIF89a".to_vec()),
            ("image/bmp", b"BM".to_vec()),
            // WebP with an unknown first chunk.
            (
                "image/webp",
                b"RIFF\x10\0\0\0WEBPXXXX\x04\0\0\0abcd".to_vec(),
            ),
        ];
        for (mime, bytes) in &cases {
            assert!(cover_from(mime, bytes).is_none(), "{mime} {bytes:?}");
        }
        // PNG IHDR shorter than the 13-byte layout.
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend_from_slice(&5u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&8u32.to_be_bytes());
        png.extend_from_slice(&8u32.to_be_bytes());
        assert!(cover_from("image/png", &png).is_none(), "short IHDR");
        // WebP VP8 with a bad frame magic but small claimed
        // dimensions after it.
        let mut webp = b"RIFF".to_vec();
        webp.extend_from_slice(&22u32.to_le_bytes());
        webp.extend_from_slice(b"WEBPVP8 ");
        webp.extend_from_slice(&10u32.to_le_bytes());
        webp.extend_from_slice(&[0, 0, 0, 0x9D, 0x01, 0x2B]); // wrong magic
        webp.extend_from_slice(&8u16.to_le_bytes());
        webp.extend_from_slice(&8u16.to_le_bytes());
        assert!(cover_from("image/webp", &webp).is_none(), "VP8 bad magic");
        // WebP VP8X whose chunk is too short to hold the
        // canvas dimensions that follow it.
        let mut webp = b"RIFF".to_vec();
        webp.extend_from_slice(&22u32.to_le_bytes());
        webp.extend_from_slice(b"WEBPVP8X");
        webp.extend_from_slice(&4u32.to_le_bytes());
        webp.extend_from_slice(&[0; 4]);
        webp.extend_from_slice(&[7, 0, 0, 7, 0, 0]);
        assert!(cover_from("image/webp", &webp).is_none(), "short VP8X");
        // Honest small headers in each format still pass.
        assert!(cover_from("image/jpeg", &jpeg(8, 8)).is_some());
        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&8u16.to_le_bytes());
        gif.extend_from_slice(&8u16.to_le_bytes());
        gif.extend_from_slice(&[0, 0, 0]);
        assert!(cover_from("image/gif", &gif).is_some());
        let mut bmp = b"BM".to_vec();
        bmp.resize(14, 0);
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&8i32.to_le_bytes());
        bmp.extend_from_slice(&8i32.to_le_bytes());
        bmp.resize(54, 0);
        assert!(cover_from("image/bmp", &bmp).is_some());
        let mut webp = b"RIFF".to_vec();
        webp.extend_from_slice(&17u32.to_le_bytes());
        webp.extend_from_slice(b"WEBPVP8L");
        webp.extend_from_slice(&5u32.to_le_bytes());
        webp.push(0x2F);
        webp.extend_from_slice(&(7u32 | (7u32 << 14)).to_le_bytes());
        assert!(cover_from("image/webp", &webp).is_some());
    }

    #[test]
    fn proof222b_id3_core_overlay_flag_blind_consumers() {
        // The core preview parser decodes unknown text
        // encodings as Latin-1 and strips two bytes from a
        // BOM-less UTF-16 frame: neither may leak a title
        // the media walks would refuse.
        let head = tag(3, 0, &frame(3, b"TIT2", 0, 0, b"\x09Forged"));
        assert_eq!(title_of(&head), "Filename Title");
        let head = tag(3, 0, &frame(3, b"TIT2", 0, 0, b"\x01\0F\0o\0r\0g\0e\0d"));
        assert_eq!(title_of(&head), "Filename Title");
        // Reserved frame status-flag bits are undefined
        // layout, in both versions.
        let head = tag(3, 0, &frame(3, b"TIT2", 0x01, 0, b"\x03Forged"));
        assert_eq!(title_of(&head), "Filename Title");
        let head = tag(4, 0, &frame(4, b"TIT2", 0x80, 0, b"\x03Forged"));
        assert_eq!(title_of(&head), "Filename Title");
        // Defined status bits (read-only etc.) do not change
        // the body layout and still parse.
        let head = tag(3, 0, &frame(3, b"TIT2", 0x20, 0, b"\x03Real Title"));
        assert_eq!(title_of(&head), "Real Title");
        let head = tag(4, 0, &frame(4, b"TIT2", 0x20, 0, b"\x03Real Title"));
        assert_eq!(title_of(&head), "Real Title");
    }

    #[test]
    fn proof222b_id3_reserved_flags_skip_not_poison() {
        let image = jpeg(8, 8);
        // Reserved status bits on APIC: skipped, and the
        // plain TLEN after it is still read.
        let mut body = frame(3, b"APIC", 0x01, 0, &apic(&image));
        body.extend_from_slice(&frame(3, b"TLEN", 0, 0, b"\x03187000"));
        let head = tag(3, 0, &body);
        assert!(extract_cover_art(&head).is_none());
        assert_eq!(id3_tlen_duration(&head), Some(187.0));
        // Reserved format bits on TLEN (v2.4 0x10): skipped,
        // APIC after it still extracted.
        let mut body = frame(4, b"TLEN", 0, 0x10, b"\x03187000");
        body.extend_from_slice(&frame(4, b"APIC", 0, 0, &apic(&image)));
        let head = tag(4, 0, &body);
        assert_eq!(id3_tlen_duration(&head), None);
        assert_eq!(extract_cover_art(&head).expect("APIC").bytes, image);
    }
}
